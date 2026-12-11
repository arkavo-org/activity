//! Role-bound, non-exporting ML-DSA mirror cosigner trait and backend selector.
//!
//! Matches `arkavo-ca`'s `Signer` abstraction so `activity-mtcd` can operate
//! over `software` (`aws-lc-rs`), `pkcs11` (hardware/cloud HSM),
//! `kms-envelope` (AES-256-GCM sealed PKCS#8 unwrapped into zeroized memory),
//! and `aws-kms` (native AWS KMS FIPS 140-3 Level 3 ML-DSA-44 signing).

use std::fmt;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use serde::{Deserialize, Serialize};

use crate::keys::{KeyError, MlDsaKey, MlDsaLevel, MlDsaPublicKey};
pub use crate::signer_aws_kms::{AwsKmsConfig, AwsKmsSigner, kms_key_spec_for_level};
pub use crate::signer_envelope::{
    CommandKmsUnwrapper, DEFAULT_KMS_COMMAND_TIMEOUT, DEFAULT_PBKDF2_ITERATIONS,
    EnvelopeSealedSigner, FileKekUnwrapper, KeyUnwrapper, MAX_PBKDF2_ITERATIONS,
    MIN_PBKDF2_ITERATIONS, SEALED_KEY_AAD_PREFIX, SEALED_KEY_VERSION, SealedKeyEnvelope,
    WrapMetadata, seal_key_with_kms_dek, seal_key_with_passphrase, unwrap_dek_with_kek,
    wrap_dek_with_kek, write_envelope_file,
};
pub use crate::signer_pkcs11::{MockPkcs11Session, Pkcs11Config, Pkcs11Session, Pkcs11Signer};

/// Why a signer could not be constructed or used.
///
/// Never embeds private key material, PINs, passphrases, or DEKs.
#[derive(Debug, thiserror::Error)]
pub enum SignerError {
    /// The key file could not be read or did not pass permission/encoding checks.
    #[error("signer key: {0}")]
    Key(#[from] KeyError),
    /// The key's ML-DSA parameter set is not the one this role requires.
    #[error("role {role} requires {expected}, key has {actual}")]
    Level {
        /// The requested role.
        role: SignerRole,
        /// The parameter set mandated for `role`.
        expected: MlDsaLevel,
        /// The parameter set found in the key/token.
        actual: MlDsaLevel,
    },
    /// The signer returned a signature of the wrong length.
    #[error("signature length mismatch")]
    SignatureLength,
    /// Two configured identities share one SubjectPublicKeyInfo.
    #[error("public key of {role} is also {other}")]
    SharedSpki {
        /// The identity being checked.
        role: String,
        /// The earlier identity with the same SPKI.
        other: String,
    },
    /// A configured identity has an empty SPKI.
    #[error("public key of {0} is empty")]
    EmptySpki(String),
    /// A signer backend (HSM, PKCS#11, or KMS envelope) rejected the operation.
    #[error("signer backend: {0}")]
    Backend(&'static str),
}

/// Signer backend selection (`software` | `pkcs11` | `kms-envelope` | `aws-kms`).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum SignerBackend {
    /// `0600` PKCS#8 PEM (or legacy 32-byte seed) file backed by `aws-lc-rs` ([`SoftwareSigner`]).
    #[default]
    Software,
    /// PKCS#11 hardware/cloud HSM token ([`Pkcs11Signer`]).
    Pkcs11,
    /// Envelope-sealed PKCS#8 key unwrapped into zeroized memory ([`EnvelopeSealedSigner`]).
    KmsEnvelope,
    /// Native AWS KMS ML-DSA-44 hardware-backed signer ([`AwsKmsSigner`]).
    AwsKms,
}

impl SignerBackend {
    /// Parses a CLI/config signer backend name (`software`, `pkcs11`, `kms-envelope`, `aws-kms`).
    #[must_use]
    pub fn parse(raw: &str) -> Option<Self> {
        match raw {
            "software" => Some(Self::Software),
            "pkcs11" => Some(Self::Pkcs11),
            "kms-envelope" => Some(Self::KmsEnvelope),
            "aws-kms" => Some(Self::AwsKms),
            _ => None,
        }
    }

    /// Canonical kebab-case backend name.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Software => "software",
            Self::Pkcs11 => "pkcs11",
            Self::KmsEnvelope => "kms-envelope",
            Self::AwsKms => "aws-kms",
        }
    }
}

impl fmt::Display for SignerBackend {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Envelope-sealed signer configuration (`kms-envelope`).
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct KmsEnvelopeConfig {
    /// Path to the `0600` non-symlink JSON sealed-key envelope file.
    pub envelope_path: PathBuf,
    /// Optional `0600` non-symlink passphrase file (for `passphrase-pbkdf2` envelopes).
    #[serde(default)]
    pub passphrase_file: Option<PathBuf>,
    /// Optional `0600` non-symlink 32-byte local KEK file (for `kms-dek` envelopes).
    #[serde(default)]
    pub kek_file: Option<PathBuf>,
    /// Optional external KMS decrypt helper program (e.g., AWS/GCP/Azure KMS wrapper).
    #[serde(default)]
    pub kms_command: Option<PathBuf>,
    /// Arguments passed to `kms_command`.
    #[serde(default)]
    pub kms_args: Vec<String>,
    /// Whether `kms_command` writes standard base64 DEK to stdout (default: raw 32 bytes).
    #[serde(default)]
    pub kms_base64_output: bool,
}

impl fmt::Debug for KmsEnvelopeConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("KmsEnvelopeConfig")
            .field("envelope_path", &self.envelope_path)
            .field("passphrase_file", &self.passphrase_file)
            .field("kek_file", &self.kek_file)
            .field("kms_command", &self.kms_command)
            .field("kms_args_len", &self.kms_args.len())
            .field("kms_base64_output", &self.kms_base64_output)
            .finish()
    }
}

/// Complete signer backend configuration for the mirror cosigner.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum SignerConfig {
    /// Software `0600` PKCS#8 PEM file (`PRIVATE KEY`).
    Software {
        /// Path to the `0600` PKCS#8 PEM private key.
        path: PathBuf,
    },
    /// Legacy software `0600` raw 32-byte ML-DSA-44 seed file (loaded via `aws-lc-rs`).
    SoftwareSeed {
        /// Path to the `0600` 32-byte raw seed file.
        path: PathBuf,
    },
    /// Feature-gated PKCS#11 HSM token.
    Pkcs11(Pkcs11Config),
    /// Envelope-sealed key unwrapped into zeroized memory on startup.
    KmsEnvelope(KmsEnvelopeConfig),
    /// Native AWS KMS ML-DSA-44 signer (`EXTERNAL_MU` + SPKI pin).
    AwsKms(AwsKmsConfig),
}

impl SignerConfig {
    /// Returns the backend kind for policy checks.
    #[must_use]
    pub const fn backend(&self) -> SignerBackend {
        match self {
            Self::Software { .. } | Self::SoftwareSeed { .. } => SignerBackend::Software,
            Self::Pkcs11(_) => SignerBackend::Pkcs11,
            Self::KmsEnvelope(_) => SignerBackend::KmsEnvelope,
            Self::AwsKms(_) => SignerBackend::AwsKms,
        }
    }

    /// Returns `true` when private-key custody relies solely on local filesystem
    /// files (raw software key/seed, a `kms-envelope` unwrapped by a local
    /// `passphrase_file` or `kek_file`, or an `aws-kms` backend configured with a
    /// custom `ca_bundle` that could point at a local KMS emulator rather than
    /// Amazon-rooted AWS KMS / PrivateLink endpoints).
    #[must_use]
    pub const fn requires_production_opt_in(&self) -> bool {
        match self {
            Self::Software { .. } | Self::SoftwareSeed { .. } => true,
            Self::KmsEnvelope(cfg) => cfg.kms_command.is_none(),
            Self::Pkcs11(_) => false,
            Self::AwsKms(cfg) => cfg.ca_bundle.is_some(),
        }
    }
}

/// Role bound to a [`Signer`] handle at construction time.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SignerRole {
    /// ML-DSA-44 mirror cosigner (`subtree/v1` checkpoint and subtree cosignatures only).
    MirrorCosigner,
}

impl fmt::Display for SignerRole {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::MirrorCosigner => "mirror-cosigner",
        })
    }
}

impl SignerRole {
    /// The only ML-DSA parameter set this role may hold.
    #[must_use]
    pub const fn level(self) -> MlDsaLevel {
        match self {
            Self::MirrorCosigner => MlDsaLevel::L44,
        }
    }
}

/// A role-bound signing handle that cannot export private key material or seeds.
pub trait Signer: Send + Sync {
    /// The role fixed when this handle was built.
    fn role(&self) -> SignerRole;
    /// The public key. Callers inspect/compare SPKIs and never obtain private bytes.
    fn public_key(&self) -> &MlDsaPublicKey;
    /// Pure ML-DSA over `msg`, empty context, hedged.
    ///
    /// `msg` is the full encoded input, never a prehash.
    ///
    /// # Errors
    /// Fails if the backend fails or produces a signature of the wrong length.
    fn sign(&self, msg: &[u8]) -> Result<Vec<u8>, SignerError>;
}

/// Software backend backed by `aws-lc-rs`. The PKCS#8 key stays private to this struct.
pub struct SoftwareSigner {
    role: SignerRole,
    key: MlDsaKey,
}

impl fmt::Debug for SoftwareSigner {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SoftwareSigner")
            .field("role", &self.role)
            .field("key_id", &self.key.public_key().key_id())
            .finish()
    }
}

impl SoftwareSigner {
    /// Loads a `0600` non-symlink PKCS#8 PEM file and enforces [`SignerRole::level`].
    ///
    /// # Errors
    /// Fails if the file is missing, is a symlink, does not have mode `0600`,
    /// is not ML-DSA PKCS#8 PEM, or has the wrong ML-DSA level.
    pub fn open(role: SignerRole, path: &Path) -> Result<Self, SignerError> {
        let key = MlDsaKey::load_pem_file(path)?;
        Self::from_key(role, key)
    }

    /// Loads a legacy `0600` non-symlink 32-byte raw ML-DSA seed file into `aws-lc-rs`.
    ///
    /// # Errors
    /// Fails if the file is missing, is a symlink, does not have mode `0600`,
    /// or is not 32 bytes.
    pub fn open_seed(role: SignerRole, path: &Path) -> Result<Self, SignerError> {
        let key = MlDsaKey::load_seed_file(role.level(), path)?;
        Self::from_key(role, key)
    }

    /// Wraps an in-memory [`MlDsaKey`] after enforcing [`SignerRole::level`].
    ///
    /// # Errors
    /// Returns [`SignerError::Level`] if `key.level() != role.level()`.
    pub fn from_key(role: SignerRole, key: MlDsaKey) -> Result<Self, SignerError> {
        let actual = key.level();
        let expected = role.level();
        if actual != expected {
            return Err(SignerError::Level {
                role,
                expected,
                actual,
            });
        }
        Ok(Self { role, key })
    }
}

impl Signer for SoftwareSigner {
    fn role(&self) -> SignerRole {
        self.role
    }

    fn public_key(&self) -> &MlDsaPublicKey {
        self.key.public_key()
    }

    fn sign(&self, msg: &[u8]) -> Result<Vec<u8>, SignerError> {
        let sig = self.key.sign(msg)?;
        if sig.len() != self.role.level().signature_len() {
            return Err(SignerError::SignatureLength);
        }
        Ok(sig)
    }
}

/// Constructs a role-bound [`Signer`] from [`SignerConfig`] without leaking key material.
///
/// # Errors
/// Fails closed if backend configuration is ambiguous/missing, permissions are
/// invalid, or the key cannot be opened for `role`.
pub fn open_signer(
    role: SignerRole,
    config: &SignerConfig,
) -> Result<Arc<dyn Signer>, SignerError> {
    match config {
        SignerConfig::Software { path } => {
            Ok(Arc::new(SoftwareSigner::open(role, path)?) as Arc<dyn Signer>)
        }
        SignerConfig::SoftwareSeed { path } => {
            Ok(Arc::new(SoftwareSigner::open_seed(role, path)?) as Arc<dyn Signer>)
        }
        SignerConfig::Pkcs11(cfg) => {
            Ok(Arc::new(Pkcs11Signer::open(role, cfg)?) as Arc<dyn Signer>)
        }
        SignerConfig::AwsKms(cfg) => {
            Ok(Arc::new(AwsKmsSigner::open(role, cfg)?) as Arc<dyn Signer>)
        }
        SignerConfig::KmsEnvelope(cfg) => {
            let modes = usize::from(cfg.passphrase_file.is_some())
                + usize::from(cfg.kek_file.is_some())
                + usize::from(cfg.kms_command.is_some());
            if modes != 1 {
                return Err(SignerError::Backend(
                    "kms-envelope requires exactly one of passphrase_file, kek_file, or kms_command",
                ));
            }
            if let Some(passphrase_file) = &cfg.passphrase_file {
                let signer = EnvelopeSealedSigner::open_passphrase_file(
                    role,
                    &cfg.envelope_path,
                    passphrase_file,
                )?;
                return Ok(Arc::new(signer) as Arc<dyn Signer>);
            }
            if let Some(kek_file) = &cfg.kek_file {
                let unwrapper = FileKekUnwrapper::new(kek_file.clone());
                let signer = EnvelopeSealedSigner::open_with_unwrapper(
                    role,
                    &cfg.envelope_path,
                    &unwrapper,
                )?;
                return Ok(Arc::new(signer) as Arc<dyn Signer>);
            }
            if let Some(program) = &cfg.kms_command {
                let unwrapper = CommandKmsUnwrapper::new(
                    program.clone(),
                    cfg.kms_args.clone(),
                    cfg.kms_base64_output,
                );
                let signer = EnvelopeSealedSigner::open_with_unwrapper(
                    role,
                    &cfg.envelope_path,
                    &unwrapper,
                )?;
                return Ok(Arc::new(signer) as Arc<dyn Signer>);
            }
            Err(SignerError::Backend("unconfigured kms-envelope unwrapper"))
        }
    }
}

/// Refuses startup when any two configured identities share a `SubjectPublicKeyInfo`.
///
/// Covers all configured CA verifying keys, the mirror cosigner, the optional
/// log-operator SPKI, and TLS keys.
///
/// # Errors
/// Fails on an empty SPKI or any repeated SPKI.
pub fn require_distinct_spkis<'a>(
    keys: impl IntoIterator<Item = (&'a str, &'a [u8])>,
) -> Result<(), SignerError> {
    let mut seen: Vec<(&'a str, &'a [u8])> = Vec::new();
    for (name, spki) in keys {
        if spki.is_empty() {
            return Err(SignerError::EmptySpki(name.to_owned()));
        }
        if let Some((other, _)) = seen.iter().find(|(_, prev)| *prev == spki) {
            return Err(SignerError::SharedSpki {
                role: name.to_owned(),
                other: (*other).to_owned(),
            });
        }
        seen.push((name, spki));
    }
    Ok(())
}
