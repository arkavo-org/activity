//! ML-DSA keys (FIPS 204, pure ML-DSA, empty context) backed by `aws-lc-rs`,
//! hardened `0600` + `O_NOFOLLOW` private-file I/O, and `subtree/v1` verification.
//!
//! Private keys are PKCS#8 (RFC 5208) in the RFC 9881 seed form, stored as
//! PEM `PRIVATE KEY` (or legacy 32-byte seed files when explicitly loaded as
//! raw seeds). Public keys travel as DER SubjectPublicKeyInfo whose
//! `AlgorithmIdentifier` is byte-for-byte the RFC 9881 encoding (parameters
//! absent), matching `arkavo-ca` and `mtc-rustls`.

use aws_lc_rs::digest;
use aws_lc_rs::encoding::AsDer;
use aws_lc_rs::signature::{
    self, KeyPair, PqdsaKeyPair, PqdsaSigningAlgorithm, PqdsaVerificationAlgorithm,
    UnparsedPublicKey,
};
use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use signed_note::{KeyName, NoteError, NoteVerifier, SignatureType};
use std::fmt;
use std::fs::{File, OpenOptions};
use std::io::Read as _;
use std::path::Path;
use tlog_checkpoint::CheckpointText;
use tlog_core::{EMPTY_HASH, Hash, Subtree};
use tlog_cosignature::subtree_v1::build_cosigned_message;
use zeroize::Zeroizing;

/// Maximum size in bytes accepted when reading a private key or secret file.
pub const MAX_PRIVATE_KEY_FILE_BYTES: u64 = 64 * 1024;
/// Maximum size in bytes accepted when reading a public key PEM file.
const MAX_PUBLIC_KEY_FILE_BYTES: u64 = 64 * 1024;
/// Length of an ML-DSA-44 checkpoint cosignature blob (`BE u64 timestamp || 2420-byte sig`).
const CHECKPOINT_COSIGNATURE_LEN: usize = 8 + 2420;

/// Errors from key handling and hardened private-file access.
#[derive(Debug, thiserror::Error)]
pub enum KeyError {
    /// Reading or writing a key file failed.
    #[error("key file {path}: {source}")]
    Io {
        /// The file.
        path: String,
        /// The cause.
        source: std::io::Error,
    },
    /// The key file is a symlink, not a regular file, or does not have mode `0600`.
    #[error("key file {0} must be a regular non-symlink file with mode 0600")]
    Permissions(String),
    /// The encoding is not valid for the expected algorithm.
    #[error("invalid key encoding: {0}")]
    Encoding(&'static str),
    /// The cryptographic module failed.
    #[error("cryptographic operation failed")]
    Crypto,
}

/// ML-DSA parameter set (FIPS 204).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum MlDsaLevel {
    /// ML-DSA-44 (NIST category 2). OID `2.16.840.1.101.3.4.3.17`.
    L44,
    /// ML-DSA-65 (NIST category 3). OID `2.16.840.1.101.3.4.3.18`.
    L65,
    /// ML-DSA-87 (NIST category 5). OID `2.16.840.1.101.3.4.3.19`.
    L87,
}

impl MlDsaLevel {
    /// All levels, smallest first.
    pub const ALL: [Self; 3] = [Self::L44, Self::L65, Self::L87];

    /// Last OID arc (`17`, `18`, or `19`).
    #[must_use]
    pub const fn oid_arc(self) -> u8 {
        match self {
            Self::L44 => 0x11,
            Self::L65 => 0x12,
            Self::L87 => 0x13,
        }
    }

    /// Dotted OID string.
    #[must_use]
    pub const fn oid(self) -> &'static str {
        match self {
            Self::L44 => "2.16.840.1.101.3.4.3.17",
            Self::L65 => "2.16.840.1.101.3.4.3.18",
            Self::L87 => "2.16.840.1.101.3.4.3.19",
        }
    }

    /// Algorithm name used in envelopes and trust bundles.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::L44 => "ML-DSA-44",
            Self::L65 => "ML-DSA-65",
            Self::L87 => "ML-DSA-87",
        }
    }

    /// Parses [`Self::name`].
    #[must_use]
    pub fn from_name(name: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|l| l.name() == name)
    }

    /// Raw FIPS 204 public key length in bytes.
    #[must_use]
    pub const fn public_key_len(self) -> usize {
        match self {
            Self::L44 => 1312,
            Self::L65 => 1952,
            Self::L87 => 2592,
        }
    }

    /// Raw FIPS 204 signature length in bytes.
    #[must_use]
    pub const fn signature_len(self) -> usize {
        match self {
            Self::L44 => 2420,
            Self::L65 => 3309,
            Self::L87 => 4627,
        }
    }

    /// DER `AlgorithmIdentifier`, parameters absent (RFC 9881).
    #[must_use]
    pub const fn algorithm_identifier_der(self) -> [u8; 13] {
        [
            0x30,
            0x0b,
            0x06,
            0x09,
            0x60,
            0x86,
            0x48,
            0x01,
            0x65,
            0x03,
            0x04,
            0x03,
            self.oid_arc(),
        ]
    }

    fn signing(self) -> &'static PqdsaSigningAlgorithm {
        match self {
            Self::L44 => &signature::ML_DSA_44_SIGNING,
            Self::L65 => &signature::ML_DSA_65_SIGNING,
            Self::L87 => &signature::ML_DSA_87_SIGNING,
        }
    }

    fn verification(self) -> &'static PqdsaVerificationAlgorithm {
        match self {
            Self::L44 => &signature::ML_DSA_44,
            Self::L65 => &signature::ML_DSA_65,
            Self::L87 => &signature::ML_DSA_87,
        }
    }
}

impl fmt::Display for MlDsaLevel {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.name())
    }
}

/// An ML-DSA public key backed by `aws-lc-rs`.
#[derive(Clone, PartialEq, Eq)]
pub struct MlDsaPublicKey {
    level: MlDsaLevel,
    raw: Vec<u8>,
}

impl fmt::Debug for MlDsaPublicKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("MlDsaPublicKey")
            .field("level", &self.level)
            .field("key_id", &self.key_id())
            .finish()
    }
}

impl MlDsaPublicKey {
    /// Wraps a raw FIPS 204 encoded public key.
    ///
    /// # Errors
    /// Fails if the length does not match `level`.
    pub fn from_raw(level: MlDsaLevel, raw: &[u8]) -> Result<Self, KeyError> {
        if raw.len() != level.public_key_len() {
            return Err(KeyError::Encoding("ML-DSA public key length"));
        }
        Ok(Self {
            level,
            raw: raw.to_vec(),
        })
    }

    /// Parses a DER `SubjectPublicKeyInfo`, requiring the exact RFC 9881 encoding.
    ///
    /// # Errors
    /// Fails for any other algorithm, non-canonical encoding, or trailing data.
    pub fn from_spki_der(der: &[u8]) -> Result<Self, KeyError> {
        for level in MlDsaLevel::ALL {
            let n = level.public_key_len();
            if der.len() == spki_len(level) && der.len() > n {
                let (prefix, raw) = der.split_at(der.len() - n);
                if prefix == spki_prefix(level).as_slice() {
                    return Self::from_raw(level, raw);
                }
            }
        }
        Err(KeyError::Encoding(
            "not an RFC 9881 ML-DSA SubjectPublicKeyInfo",
        ))
    }

    /// Parses a PEM `PUBLIC KEY` (`SubjectPublicKeyInfo`).
    ///
    /// # Errors
    /// Fails if the PEM block is missing/malformed or is not an RFC 9881 ML-DSA SPKI.
    pub fn from_spki_pem(pem: &str) -> Result<Self, KeyError> {
        let blocks = pem_decode_all(pem, "PUBLIC KEY")?;
        if blocks.len() != 1 {
            return Err(KeyError::Encoding(
                "expected exactly one PUBLIC KEY PEM block",
            ));
        }
        Self::from_spki_der(&blocks[0])
    }

    /// Reads and parses a PEM `PUBLIC KEY` (`SubjectPublicKeyInfo`) file from disk.
    ///
    /// # Errors
    /// Fails on I/O, oversized file, invalid UTF-8, or invalid SPKI PEM.
    pub fn load_spki_pem_file(path: &Path) -> Result<Self, KeyError> {
        let io = |source| KeyError::Io {
            path: path.display().to_string(),
            source,
        };
        let file = File::open(path).map_err(io)?;
        let mut bytes = Vec::new();
        file.take(MAX_PUBLIC_KEY_FILE_BYTES.saturating_add(1))
            .read_to_end(&mut bytes)
            .map_err(io)?;
        if bytes.len() as u64 > MAX_PUBLIC_KEY_FILE_BYTES {
            return Err(KeyError::Encoding("public key file too large"));
        }
        let text = String::from_utf8(bytes)
            .map_err(|_| KeyError::Encoding("public key PEM must be UTF-8"))?;
        Self::from_spki_pem(&text)
    }

    /// The parameter set.
    #[must_use]
    pub const fn level(&self) -> MlDsaLevel {
        self.level
    }

    /// The raw FIPS 204 public key bytes.
    #[must_use]
    pub fn raw(&self) -> &[u8] {
        &self.raw
    }

    /// DER `SubjectPublicKeyInfo` (RFC 9881).
    #[must_use]
    pub fn spki_der(&self) -> Vec<u8> {
        let mut out = spki_prefix(self.level);
        out.extend_from_slice(&self.raw);
        out
    }

    /// PEM-encoded `PUBLIC KEY` (`SubjectPublicKeyInfo`).
    #[must_use]
    pub fn to_spki_pem(&self) -> String {
        pem_encode("PUBLIC KEY", &self.spki_der())
    }

    /// Key ID: lower-case hex of the first 16 bytes of `SHA-256(SPKI DER)`.
    #[must_use]
    pub fn key_id(&self) -> String {
        let d = digest::digest(&digest::SHA256, &self.spki_der());
        hex::encode(&d.as_ref()[..16])
    }

    /// Verifies a pure ML-DSA signature with an empty context.
    ///
    /// # Errors
    /// Fails if the signature length is wrong or verification fails.
    pub fn verify(&self, msg: &[u8], sig: &[u8]) -> Result<(), KeyError> {
        if sig.len() != self.level.signature_len() {
            return Err(KeyError::Crypto);
        }
        UnparsedPublicKey::new(self.level.verification(), &self.raw)
            .verify(msg, sig)
            .map_err(|_| KeyError::Crypto)
    }
}

/// An ML-DSA key pair backed by `aws-lc-rs`.
pub struct MlDsaKey {
    level: MlDsaLevel,
    pair: PqdsaKeyPair,
    public: MlDsaPublicKey,
}

impl fmt::Debug for MlDsaKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("MlDsaKey")
            .field("public", &self.public)
            .finish_non_exhaustive()
    }
}

impl MlDsaKey {
    /// Generates a fresh ML-DSA key pair.
    ///
    /// # Errors
    /// Fails if the cryptographic module fails.
    pub fn generate(level: MlDsaLevel) -> Result<Self, KeyError> {
        let pair = PqdsaKeyPair::generate(level.signing()).map_err(|_| KeyError::Crypto)?;
        Self::wrap(level, pair)
    }

    /// Constructs an ML-DSA key pair from a 32-byte FIPS 204 seed (`ξ`) by
    /// wrapping it in RFC 9881 seed-form PKCS#8 DER inside a zeroizing buffer.
    ///
    /// # Errors
    /// Fails if `aws-lc-rs` rejects the seed encoding.
    pub fn from_seed(level: MlDsaLevel, seed: &[u8; 32]) -> Result<Self, KeyError> {
        let mut pkcs8 = Zeroizing::new(Vec::with_capacity(54));
        // RFC 9881 OneAsymmetricKey (PKCS#8 v1) with `[0] IMPLICIT OCTET STRING` seed:
        // SEQUENCE (52 bytes) {
        //   INTEGER 0,
        //   AlgorithmIdentifier (13 bytes),
        //   OCTET STRING (34 bytes) { [0] IMPLICIT OCTET STRING (32 bytes) }
        // }
        pkcs8.extend_from_slice(&[0x30, 0x34, 0x02, 0x01, 0x00]);
        pkcs8.extend_from_slice(&level.algorithm_identifier_der());
        pkcs8.extend_from_slice(&[0x04, 0x22, 0x80, 0x20]);
        pkcs8.extend_from_slice(seed);
        Self::from_pkcs8_der(level, &pkcs8)
    }

    /// Parses PKCS#8 DER for the given level.
    ///
    /// # Errors
    /// Fails if the DER is not a valid ML-DSA key of `level`.
    pub fn from_pkcs8_der(level: MlDsaLevel, der: &[u8]) -> Result<Self, KeyError> {
        let pair = PqdsaKeyPair::from_pkcs8(level.signing(), der)
            .map_err(|_| KeyError::Encoding("PKCS#8 ML-DSA private key"))?;
        Self::wrap(level, pair)
    }

    /// Parses PKCS#8 DER, detecting the ML-DSA parameter set.
    ///
    /// # Errors
    /// Fails if the DER is not an ML-DSA PKCS#8 key.
    pub fn from_pkcs8_der_any(der: &[u8]) -> Result<Self, KeyError> {
        MlDsaLevel::ALL
            .into_iter()
            .find_map(|l| Self::from_pkcs8_der(l, der).ok())
            .ok_or(KeyError::Encoding("PKCS#8 ML-DSA private key"))
    }

    /// Loads a PEM `PRIVATE KEY` file with `O_NOFOLLOW` and strict mode `0600`.
    ///
    /// # Errors
    /// Fails on I/O, permission/symlink violation, or encoding errors.
    pub fn load_pem_file(path: &Path) -> Result<Self, KeyError> {
        let text = read_private_string(path, MAX_PRIVATE_KEY_FILE_BYTES)?;
        let der = pem_decode_private(&text, "PRIVATE KEY")?;
        Self::from_pkcs8_der_any(&der)
    }

    /// Loads a legacy 32-byte raw seed file with `O_NOFOLLOW` and strict mode `0600`.
    ///
    /// # Errors
    /// Fails on I/O, permission/symlink violation, or wrong seed length.
    pub fn load_seed_file(level: MlDsaLevel, path: &Path) -> Result<Self, KeyError> {
        let raw = read_private_bytes(path, 64)?;
        let seed: [u8; 32] = raw
            .as_slice()
            .try_into()
            .map_err(|_| KeyError::Encoding("raw mirror seed must be exactly 32 bytes"))?;
        let seed = Zeroizing::new(seed);
        Self::from_seed(level, &seed)
    }

    /// Writes this key as a PEM `PRIVATE KEY` file with mode `0600`, refusing to
    /// overwrite an existing file.
    ///
    /// # Errors
    /// Fails on I/O errors or if the file already exists.
    pub fn write_pem_file(&self, path: &Path) -> Result<(), KeyError> {
        let pem = self.to_pkcs8_pem()?;
        write_private_file(path, pem.as_bytes())
    }

    /// PKCS#8 DER (seed form), zeroized on drop.
    ///
    /// # Errors
    /// Fails if the module cannot serialize the key.
    pub fn to_pkcs8_der(&self) -> Result<Zeroizing<Vec<u8>>, KeyError> {
        self.pair
            .to_pkcs8v1()
            .map(|d| Zeroizing::new(d.as_ref().to_vec()))
            .map_err(|_| KeyError::Crypto)
    }

    /// PKCS#8 PEM, zeroized on drop.
    ///
    /// # Errors
    /// Fails if the module cannot serialize the key.
    pub fn to_pkcs8_pem(&self) -> Result<Zeroizing<String>, KeyError> {
        let der = self.to_pkcs8_der()?;
        Ok(pem_encode_private("PRIVATE KEY", &der))
    }

    /// The parameter set.
    #[must_use]
    pub const fn level(&self) -> MlDsaLevel {
        self.level
    }

    /// The public key.
    #[must_use]
    pub const fn public_key(&self) -> &MlDsaPublicKey {
        &self.public
    }

    /// Signs `msg` with pure ML-DSA and an empty context (hedged).
    ///
    /// # Errors
    /// Fails if `aws-lc-rs` fails or produces a signature of the wrong length.
    pub fn sign(&self, msg: &[u8]) -> Result<Vec<u8>, KeyError> {
        let mut sig = vec![0u8; self.level.signature_len()];
        let n = self
            .pair
            .sign(msg, &mut sig)
            .map_err(|_| KeyError::Crypto)?;
        if n != sig.len() {
            return Err(KeyError::Crypto);
        }
        Ok(sig)
    }

    fn wrap(level: MlDsaLevel, pair: PqdsaKeyPair) -> Result<Self, KeyError> {
        let der = pair.public_key().as_der().map_err(|_| KeyError::Crypto)?;
        let public = MlDsaPublicKey::from_spki_der(der.as_ref())?;
        if public.level != level {
            return Err(KeyError::Encoding("ML-DSA level mismatch"));
        }
        Ok(Self {
            level,
            pair,
            public,
        })
    }
}

/// `aws-lc-rs`-backed ML-DSA-44 `subtree/v1` verifier implementing [`NoteVerifier`].
///
/// Mirrors `tlog_cosignature::SubtreeV1NoteVerifier` wire semantics while
/// executing verification through `aws-lc-rs` (`ML_DSA_44`).
#[derive(Clone, Debug)]
pub struct SubtreeV1Verifier {
    name: KeyName,
    id: u32,
    public_key: MlDsaPublicKey,
}

impl SubtreeV1Verifier {
    /// Builds a `subtree/v1` verifier for `name` and an ML-DSA-44 public key.
    ///
    /// # Errors
    /// Fails if `public_key.level() != MlDsaLevel::L44`.
    pub fn new(name: KeyName, public_key: MlDsaPublicKey) -> Result<Self, KeyError> {
        if public_key.level() != MlDsaLevel::L44 {
            return Err(KeyError::Encoding("subtree/v1 requires ML-DSA-44"));
        }
        let id =
            signed_note::compute_key_id(&name, &[SignatureType::MlDsa44 as u8], public_key.raw());
        Ok(Self {
            name,
            id,
            public_key,
        })
    }

    /// The underlying ML-DSA-44 public key.
    #[must_use]
    pub const fn public_key(&self) -> &MlDsaPublicKey {
        &self.public_key
    }

    /// Verifies a raw 2420-byte ML-DSA-44 `subtree/v1` signature over `(log_origin, subtree, hash)`.
    #[must_use]
    pub fn verify_subtree(
        &self,
        log_origin: &str,
        subtree: &Subtree,
        hash: &Hash,
        sig_blob: &[u8],
    ) -> bool {
        if !(1..=255).contains(&log_origin.len()) {
            return false;
        }
        let msg =
            build_cosigned_message(&self.name, 0, log_origin, subtree.lo(), subtree.hi(), hash);
        self.public_key.verify(&msg, sig_blob).is_ok()
    }
}

impl NoteVerifier for SubtreeV1Verifier {
    fn name(&self) -> &KeyName {
        &self.name
    }

    fn key_id(&self) -> u32 {
        self.id
    }

    fn verify(&self, msg: &[u8], sig_blob: &[u8]) -> bool {
        let Ok(checkpoint) = CheckpointText::from_bytes(msg) else {
            return false;
        };
        if checkpoint.size() == 0 && checkpoint.hash() != &EMPTY_HASH {
            return false;
        }
        if !(1..=255).contains(&checkpoint.origin().len()) {
            return false;
        }
        if sig_blob.len() != CHECKPOINT_COSIGNATURE_LEN {
            return false;
        }
        let Ok(ts_bytes) = <[u8; 8]>::try_from(&sig_blob[..8]) else {
            return false;
        };
        let timestamp = u64::from_be_bytes(ts_bytes);
        // Zero marks a subtree signature, which makes no statement about the log.
        if timestamp == 0 {
            return false;
        }
        let cosigned = build_cosigned_message(
            &self.name,
            timestamp,
            checkpoint.origin(),
            0,
            checkpoint.size(),
            checkpoint.hash(),
        );
        self.public_key.verify(&cosigned, &sig_blob[8..]).is_ok()
    }

    fn extract_timestamp_millis(&self, sig_blob: &[u8]) -> Result<Option<u64>, NoteError> {
        if sig_blob.len() != CHECKPOINT_COSIGNATURE_LEN {
            return Err(NoteError::Timestamp);
        }
        let ts_bytes = <[u8; 8]>::try_from(&sig_blob[..8]).map_err(|_| NoteError::Timestamp)?;
        let secs = u64::from_be_bytes(ts_bytes);
        secs.checked_mul(1000).map(Some).ok_or(NoteError::Timestamp)
    }
}

fn spki_len(level: MlDsaLevel) -> usize {
    4 + 13 + 4 + 1 + level.public_key_len()
}

fn spki_prefix(level: MlDsaLevel) -> Vec<u8> {
    let n = level.public_key_len();
    let bit_len = n + 1;
    let inner = 13 + 4 + bit_len;
    let mut out = Vec::with_capacity(4 + inner);
    out.extend_from_slice(&[0x30, 0x82]);
    out.extend_from_slice(&u16::try_from(inner).unwrap_or(u16::MAX).to_be_bytes());
    out.extend_from_slice(&level.algorithm_identifier_der());
    out.extend_from_slice(&[0x03, 0x82]);
    out.extend_from_slice(&u16::try_from(bit_len).unwrap_or(u16::MAX).to_be_bytes());
    out.push(0x00);
    out
}

/// Encodes PEM with 64-column lines.
#[must_use]
pub fn pem_encode(label: &str, der: &[u8]) -> String {
    let b64 = STANDARD.encode(der);
    let mut out = format!("-----BEGIN {label}-----\n");
    for chunk in b64.as_bytes().chunks(64) {
        out.push_str(std::str::from_utf8(chunk).unwrap_or_default());
        out.push('\n');
    }
    out.push_str(&format!("-----END {label}-----\n"));
    out
}

/// Decodes the first PEM block with the given label.
///
/// # Errors
/// Fails if no such block exists or the base64 is invalid.
pub fn pem_decode(text: &str, label: &str) -> Result<Vec<u8>, KeyError> {
    pem_decode_all(text, label)?
        .into_iter()
        .next()
        .ok_or(KeyError::Encoding("missing PEM block"))
}

/// Decodes every PEM block with the given label, in order.
///
/// # Errors
/// Fails if a block is unterminated or its base64 is invalid.
pub fn pem_decode_all(text: &str, label: &str) -> Result<Vec<Vec<u8>>, KeyError> {
    let begin = format!("-----BEGIN {label}-----");
    let end = format!("-----END {label}-----");
    let mut out = Vec::new();
    let mut rest = text;
    while let Some(start) = rest.find(&begin) {
        let after = &rest[start + begin.len()..];
        let stop = after
            .find(&end)
            .ok_or(KeyError::Encoding("unterminated PEM block"))?;
        let body: String = after[..stop]
            .chars()
            .filter(|c| !c.is_whitespace())
            .collect();
        out.push(
            STANDARD
                .decode(body)
                .map_err(|_| KeyError::Encoding("PEM base64"))?,
        );
        rest = &after[stop + end.len()..];
    }
    Ok(out)
}

fn pem_encode_private(label: &str, der: &[u8]) -> Zeroizing<String> {
    let b64 = Zeroizing::new(STANDARD.encode(der));
    let mut out = Zeroizing::new(format!("-----BEGIN {label}-----\n"));
    for chunk in b64.as_bytes().chunks(64) {
        out.push_str(std::str::from_utf8(chunk).unwrap_or_default());
        out.push('\n');
    }
    out.push_str(&format!("-----END {label}-----\n"));
    out
}

pub(crate) fn pem_decode_private(text: &str, label: &str) -> Result<Zeroizing<Vec<u8>>, KeyError> {
    let begin = format!("-----BEGIN {label}-----");
    let end = format!("-----END {label}-----");
    let start = text
        .find(&begin)
        .ok_or(KeyError::Encoding("missing PEM block"))?;
    let after = &text[start + begin.len()..];
    let stop = after
        .find(&end)
        .ok_or(KeyError::Encoding("unterminated PEM block"))?;
    let body: Zeroizing<String> = Zeroizing::new(
        after[..stop]
            .chars()
            .filter(|c| !c.is_whitespace())
            .collect(),
    );
    STANDARD
        .decode(body.as_str())
        .map(Zeroizing::new)
        .map_err(|_| KeyError::Encoding("PEM base64"))
}

/// Opens a private file atomically with `O_NOFOLLOW`, verifies via `fstat` that
/// it is a regular file with exact mode `0600`, and enforces `max_bytes`.
///
/// # Errors
/// Fails closed if the file is a symlink, not a regular file, does not have
/// exact mode `0600`, exceeds `max_bytes`, or cannot be opened.
pub fn open_private_file(path: &Path, max_bytes: u64) -> Result<File, KeyError> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
        let mut opts = OpenOptions::new();
        // O_NONBLOCK prevents hanging on a FIFO before fstat verifies S_ISREG.
        opts.read(true)
            .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
        let file = opts.open(path).map_err(|source| {
            if source.raw_os_error() == Some(libc::ELOOP) {
                KeyError::Permissions(path.display().to_string())
            } else {
                KeyError::Io {
                    path: path.display().to_string(),
                    source,
                }
            }
        })?;
        let meta = file.metadata().map_err(|source| KeyError::Io {
            path: path.display().to_string(),
            source,
        })?;
        if !meta.is_file() || meta.permissions().mode() & 0o7777 != 0o600 {
            return Err(KeyError::Permissions(path.display().to_string()));
        }
        if meta.len() > max_bytes {
            return Err(KeyError::Encoding("private file too large"));
        }
        Ok(file)
    }
    #[cfg(not(unix))]
    {
        let _ = (path, max_bytes);
        Err(KeyError::Permissions(path.display().to_string()))
    }
}

/// Opens a private file once with `O_NOFOLLOW` + `0600` validation on the open
/// descriptor and reads up to `max_bytes` into a zeroizing buffer (no TOCTOU).
///
/// # Errors
/// Fails closed on permission/symlink, size, or I/O errors.
pub fn read_private_bytes(path: &Path, max_bytes: u64) -> Result<Zeroizing<Vec<u8>>, KeyError> {
    let io = |source| KeyError::Io {
        path: path.display().to_string(),
        source,
    };
    let file = open_private_file(path, max_bytes)?;
    let mut raw = Zeroizing::new(Vec::new());
    file.take(max_bytes.saturating_add(1))
        .read_to_end(&mut raw)
        .map_err(io)?;
    if raw.len() as u64 > max_bytes {
        return Err(KeyError::Encoding("private file too large"));
    }
    Ok(raw)
}

/// Opens a private UTF-8 file once with `O_NOFOLLOW` + `0600` validation and
/// reads up to `max_bytes` into a zeroizing string.
///
/// # Errors
/// Fails closed on permission/symlink, size, UTF-8, or I/O errors.
pub fn read_private_string(path: &Path, max_bytes: u64) -> Result<Zeroizing<String>, KeyError> {
    let mut raw = read_private_bytes(path, max_bytes)?;
    let text = String::from_utf8(std::mem::take(&mut *raw))
        .map_err(|_| KeyError::Encoding("private file UTF-8"))?;
    Ok(Zeroizing::new(text))
}

/// Refuses symlinks, non-regular files, and files whose mode is not `0600`.
///
/// # Errors
/// Fails if the file cannot be opened safely or does not have exact mode `0600`.
pub fn check_private_permissions(path: &Path) -> Result<(), KeyError> {
    let _ = open_private_file(path, MAX_PRIVATE_KEY_FILE_BYTES)?;
    Ok(())
}

/// Creates a new file with mode `0600` (`O_NOFOLLOW`, `create_new`), refusing to
/// overwrite an existing file or follow a symlink.
///
/// # Errors
/// Fails on I/O errors or if the file already exists.
pub fn write_private_file(path: &Path, bytes: &[u8]) -> Result<(), KeyError> {
    use std::io::Write as _;
    let mut opts = OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600).custom_flags(libc::O_NOFOLLOW);
    }
    let io = |source| KeyError::Io {
        path: path.display().to_string(),
        source,
    };
    let mut f = opts.open(path).map_err(io)?;
    f.write_all(bytes).map_err(io)?;
    f.sync_all().map_err(io)
}

/// Extracts the exact DER `SubjectPublicKeyInfo` bytes from a DER-encoded X.509
/// certificate (`Certificate -> TBSCertificate -> subjectPublicKeyInfo`).
///
/// # Errors
/// Fails if the input is not a canonical DER X.509 certificate.
pub fn extract_cert_spki_der(cert_der: &[u8]) -> Result<Vec<u8>, KeyError> {
    let cert = read_der_tlv(cert_der)?;
    if cert.tag != 0x30 || !cert.rest.is_empty() {
        return Err(KeyError::Encoding("invalid X.509 Certificate SEQUENCE"));
    }
    let tbs_tlv = read_der_tlv(cert.value)?;
    if tbs_tlv.tag != 0x30 {
        return Err(KeyError::Encoding("invalid TBSCertificate SEQUENCE"));
    }
    let mut tbs = tbs_tlv.value;
    // Optional explicit [0] version tag.
    if tbs.first() == Some(&0xA0) {
        tbs = read_der_tlv(tbs)?.rest;
    }
    // serialNumber (INTEGER), signature (SEQUENCE), issuer (SEQUENCE),
    // validity (SEQUENCE), subject (SEQUENCE).
    for expected_tag in [0x02u8, 0x30, 0x30, 0x30, 0x30] {
        let field = read_der_tlv(tbs)?;
        if field.tag != expected_tag {
            return Err(KeyError::Encoding("unexpected TBSCertificate field"));
        }
        tbs = field.rest;
    }
    let spki = read_der_tlv(tbs)?;
    if spki.tag != 0x30 {
        return Err(KeyError::Encoding("invalid SubjectPublicKeyInfo SEQUENCE"));
    }
    Ok(spki.full.to_vec())
}

/// Validates that a DER-encoded X.509 v3 certificate is a structurally valid
/// ML-DSA CA certificate and returns its canonical SPKI DER.
///
/// Enforces:
/// - Canonical DER framing for `Certificate` (`TBSCertificate`,
///   `signatureAlgorithm`, and byte-aligned `signatureValue` `BIT STRING`) with
///   zero trailing bytes.
/// - An ML-DSA signature algorithm, the same inside and outside `TBSCertificate`,
///   with a `signatureValue` of that algorithm's length. The signature itself is
///   not verified: a root is trusted by configuration, and peers verify chains.
/// - Explicit X.509 v3 version (`[0] INTEGER 2`).
/// - No duplicate extensions, and `keyCertSign` in `KeyUsage` (if present).
/// - Valid canonical ML-DSA-44/65/87 `SubjectPublicKeyInfo`.
/// - Non-duplicate `BasicConstraints` with canonical `cA = TRUE` and canonical
///   non-negative `pathLenConstraint` (if present).
/// - Canonical `critical` `BOOLEAN` encoding on extensions and non-empty,
///   non-duplicate `ExtendedKeyUsage` (RFC 5280 §4.2.1.12).
/// - If `require_client_auth_compatible` is true and an `ExtendedKeyUsage`
///   extension is present, it must include `id-kp-clientAuth`
///   (`1.3.6.1.5.5.7.3.2`) and must not include `id-kp-serverAuth`
///   (`1.3.6.1.5.5.7.3.1`) or `anyExtendedKeyUsage` (`2.5.29.37.0`).
///
/// # Errors
/// Fails closed on malformed or non-canonical DER, non-v3 certificates,
/// non-ML-DSA SPKIs, missing/false/duplicate `BasicConstraints`, empty or
/// duplicate `ExtendedKeyUsage`, or incompatible client-auth `ExtendedKeyUsage`.
pub fn validate_ca_root_cert(
    cert_der: &[u8],
    require_client_auth_compatible: bool,
) -> Result<Vec<u8>, KeyError> {
    const OID_BASIC_CONSTRAINTS: &[u8] = &[0x55, 0x1D, 0x13];
    const OID_KEY_USAGE: &[u8] = &[0x55, 0x1D, 0x0F];
    const OID_EXTENDED_KEY_USAGE: &[u8] = &[0x55, 0x1D, 0x25];
    const OID_EKU_ANY: &[u8] = &[0x55, 0x1D, 0x25, 0x00];
    const OID_EKU_SERVER_AUTH: &[u8] = &[0x2B, 0x06, 0x01, 0x05, 0x05, 0x07, 0x03, 0x01];
    const OID_EKU_CLIENT_AUTH: &[u8] = &[0x2B, 0x06, 0x01, 0x05, 0x05, 0x07, 0x03, 0x02];

    let cert = read_der_tlv(cert_der)?;
    if cert.tag != 0x30 || !cert.rest.is_empty() {
        return Err(KeyError::Encoding("invalid X.509 Certificate SEQUENCE"));
    }
    let tbs_tlv = read_der_tlv(cert.value)?;
    if tbs_tlv.tag != 0x30 {
        return Err(KeyError::Encoding("invalid TBSCertificate SEQUENCE"));
    }
    let sig_alg = read_der_tlv(tbs_tlv.rest)?;
    if sig_alg.tag != 0x30 || sig_alg.value.is_empty() {
        return Err(KeyError::Encoding(
            "invalid X.509 signatureAlgorithm SEQUENCE",
        ));
    }
    let sig_val = read_der_tlv(sig_alg.rest)?;
    if sig_val.tag != 0x03
        || !sig_val.rest.is_empty()
        || sig_val.value.len() < 2
        || sig_val.value[0] != 0x00
    {
        return Err(KeyError::Encoding(
            "invalid X.509 signatureValue BIT STRING",
        ));
    }

    let mut tbs = tbs_tlv.value;
    if tbs.first() != Some(&0xA0) {
        return Err(KeyError::Encoding("CA certificate must be X.509 v3"));
    }
    let version = read_der_tlv(tbs)?;
    if version.value != [0x02, 0x01, 0x02] {
        return Err(KeyError::Encoding(
            "CA certificate must have explicit X.509 v3 version",
        ));
    }
    tbs = version.rest;

    for (position, expected_tag) in [0x02u8, 0x30, 0x30, 0x30, 0x30].into_iter().enumerate() {
        let field = read_der_tlv(tbs)?;
        if field.tag != expected_tag {
            return Err(KeyError::Encoding("unexpected TBSCertificate field"));
        }
        // RFC 5280 §4.1.1.2: tbsCertificate.signature repeats signatureAlgorithm.
        if position == 1 && field.full != sig_alg.full {
            return Err(KeyError::Encoding(
                "X.509 signature algorithms differ inside and outside TBSCertificate",
            ));
        }
        tbs = field.rest;
    }
    let sig_level = MlDsaLevel::ALL
        .into_iter()
        .find(|level| sig_alg.full == level.algorithm_identifier_der())
        .ok_or(KeyError::Encoding(
            "CA certificate must be signed with ML-DSA",
        ))?;
    if sig_val.value.len() != 1 + sig_level.signature_len() {
        return Err(KeyError::Encoding("wrong ML-DSA signatureValue length"));
    }
    let spki = read_der_tlv(tbs)?;
    if spki.tag != 0x30 {
        return Err(KeyError::Encoding("invalid SubjectPublicKeyInfo SEQUENCE"));
    }
    let spki_der = spki.full.to_vec();
    let _ = MlDsaPublicKey::from_spki_der(&spki_der)?;

    let mut rest = spki.rest;
    if rest.first() == Some(&0x81) {
        rest = read_der_tlv(rest)?.rest;
    }
    if rest.first() == Some(&0x82) {
        rest = read_der_tlv(rest)?.rest;
    }
    let mut is_ca = false;
    let mut seen_exts: Vec<&[u8]> = Vec::new();
    if rest.first() == Some(&0xA3) {
        let exts_wrapper = read_der_tlv(rest)?;
        if !exts_wrapper.rest.is_empty() {
            return Err(KeyError::Encoding("trailing bytes after X.509 extensions"));
        }
        let exts_seq = read_der_tlv(exts_wrapper.value)?;
        if exts_seq.tag != 0x30 || !exts_seq.rest.is_empty() {
            return Err(KeyError::Encoding("invalid X.509 Extensions SEQUENCE"));
        }
        let mut ext_cursor = exts_seq.value;
        while !ext_cursor.is_empty() {
            let ext = read_der_tlv(ext_cursor)?;
            if ext.tag != 0x30 {
                return Err(KeyError::Encoding("invalid X.509 Extension SEQUENCE"));
            }
            ext_cursor = ext.rest;
            let oid = read_der_tlv(ext.value)?;
            if oid.tag != 0x06 || oid.value.is_empty() {
                return Err(KeyError::Encoding("invalid X.509 Extension OID"));
            }
            // RFC 5280 §4.2: at most one instance of any extension.
            if seen_exts.contains(&oid.value) {
                return Err(KeyError::Encoding("duplicate X.509 extension"));
            }
            seen_exts.push(oid.value);
            let mut ext_rest = oid.rest;
            if ext_rest.first() == Some(&0x01) {
                let crit = read_der_tlv(ext_rest)?;
                // RFC 5280 / X.690 DER: critical has DEFAULT FALSE, so an
                // explicit BOOLEAN must be canonical TRUE (0xFF).
                if crit.value != [0xFF] {
                    return Err(KeyError::Encoding(
                        "non-canonical X.509 Extension critical BOOLEAN",
                    ));
                }
                ext_rest = crit.rest;
            }
            let octets = read_der_tlv(ext_rest)?;
            if octets.tag != 0x04 || !octets.rest.is_empty() {
                return Err(KeyError::Encoding("invalid X.509 Extension extnValue"));
            }
            if oid.value == OID_BASIC_CONSTRAINTS {
                let bc_seq = read_der_tlv(octets.value)?;
                if bc_seq.tag != 0x30 || !bc_seq.rest.is_empty() {
                    return Err(KeyError::Encoding("invalid BasicConstraints SEQUENCE"));
                }
                if bc_seq.value.is_empty() {
                    is_ca = false;
                } else {
                    let first = read_der_tlv(bc_seq.value)?;
                    let tail = if first.tag == 0x01 {
                        if first.value == [0xFF] {
                            is_ca = true;
                        } else if first.value == [0x00] {
                            is_ca = false;
                        } else {
                            return Err(KeyError::Encoding("non-canonical BasicConstraints cA"));
                        }
                        first.rest
                    } else if first.tag == 0x02 {
                        is_ca = false;
                        bc_seq.value
                    } else {
                        return Err(KeyError::Encoding("invalid BasicConstraints field"));
                    };
                    if !tail.is_empty() {
                        let pathlen = read_der_tlv(tail)?;
                        if pathlen.tag != 0x02
                            || !pathlen.rest.is_empty()
                            || pathlen.value.is_empty()
                            || (pathlen.value[0] & 0x80) != 0
                            || (pathlen.value.len() > 1
                                && pathlen.value[0] == 0x00
                                && (pathlen.value[1] & 0x80) == 0)
                        {
                            return Err(KeyError::Encoding("invalid BasicConstraints pathLen"));
                        }
                    }
                }
            } else if oid.value == OID_KEY_USAGE {
                let bits = read_der_tlv(octets.value)?;
                if bits.tag != 0x03
                    || !bits.rest.is_empty()
                    || bits.value.len() < 2
                    || bits.value[0] > 7
                {
                    return Err(KeyError::Encoding("invalid KeyUsage BIT STRING"));
                }
                // webpki drops KeyUsage from trust anchors, so check it here.
                if bits.value[1] & 0x04 == 0 {
                    return Err(KeyError::Encoding("CA KeyUsage must include keyCertSign"));
                }
            } else if oid.value == OID_EXTENDED_KEY_USAGE {
                let eku_seq = read_der_tlv(octets.value)?;
                if eku_seq.tag != 0x30 || !eku_seq.rest.is_empty() || eku_seq.value.is_empty() {
                    return Err(KeyError::Encoding("invalid ExtendedKeyUsage SEQUENCE"));
                }
                let mut eku_cursor = eku_seq.value;
                let mut has_client_auth = false;
                let mut has_server_auth = false;
                let mut has_any_eku = false;
                while !eku_cursor.is_empty() {
                    let kp = read_der_tlv(eku_cursor)?;
                    if kp.tag != 0x06 || kp.value.is_empty() {
                        return Err(KeyError::Encoding("invalid ExtendedKeyUsage OID"));
                    }
                    if kp.value == OID_EKU_CLIENT_AUTH {
                        has_client_auth = true;
                    } else if kp.value == OID_EKU_SERVER_AUTH {
                        has_server_auth = true;
                    } else if kp.value == OID_EKU_ANY {
                        has_any_eku = true;
                    }
                    eku_cursor = kp.rest;
                }
                if require_client_auth_compatible
                    && (has_server_auth || has_any_eku || !has_client_auth)
                {
                    return Err(KeyError::Encoding(
                        "client-auth root ExtendedKeyUsage must allow clientAuth without serverAuth or anyExtendedKeyUsage",
                    ));
                }
            }
        }
    } else if !rest.is_empty() {
        return Err(KeyError::Encoding(
            "unexpected trailing TBSCertificate fields",
        ));
    }

    if !is_ca {
        return Err(KeyError::Encoding(
            "CA certificate must carry BasicConstraints CA:TRUE",
        ));
    }
    Ok(spki_der)
}

/// Whether `cert_der` carries a valid ML-DSA signature by `issuer`.
///
/// # Errors
/// Fails if the certificate framing is not canonical DER.
pub fn cert_is_signed_by(cert_der: &[u8], issuer: &MlDsaPublicKey) -> Result<bool, KeyError> {
    let cert = read_der_tlv(cert_der)?;
    let tbs = read_der_tlv(cert.value)?;
    let sig_alg = read_der_tlv(tbs.rest)?;
    let sig_val = read_der_tlv(sig_alg.rest)?;
    let signature = match sig_val.value.split_first() {
        Some((0x00, signature)) if sig_val.tag == 0x03 => signature,
        _ => {
            return Err(KeyError::Encoding(
                "invalid X.509 signatureValue BIT STRING",
            ));
        }
    };
    Ok(issuer.verify(tbs.full, signature).is_ok())
}

struct DerTlv<'a> {
    tag: u8,
    full: &'a [u8],
    value: &'a [u8],
    rest: &'a [u8],
}

/// Reads one canonical DER Tag-Length-Value element.
fn read_der_tlv(input: &[u8]) -> Result<DerTlv<'_>, KeyError> {
    let (&tag, after_tag) = input
        .split_first()
        .ok_or(KeyError::Encoding("truncated DER TLV"))?;
    let (&first_len, mut rest) = after_tag
        .split_first()
        .ok_or(KeyError::Encoding("truncated DER length"))?;
    let (header_len, value_len) = if first_len < 0x80 {
        (2usize, usize::from(first_len))
    } else {
        let count = usize::from(first_len & 0x7f);
        if count == 0 || count > 4 {
            return Err(KeyError::Encoding("unsupported DER length"));
        }
        let (len_bytes, tail) = rest
            .split_at_checked(count)
            .ok_or(KeyError::Encoding("truncated DER length bytes"))?;
        if len_bytes[0] == 0 {
            return Err(KeyError::Encoding("non-canonical DER length"));
        }
        let mut len = 0usize;
        for &b in len_bytes {
            len = (len << 8) | usize::from(b);
        }
        if len < 0x80 {
            return Err(KeyError::Encoding("non-minimal DER length"));
        }
        rest = tail;
        (2 + count, len)
    };
    let (value, remainder) = rest
        .split_at_checked(value_len)
        .ok_or(KeyError::Encoding("truncated DER value"))?;
    let total = header_len
        .checked_add(value_len)
        .ok_or(KeyError::Encoding("DER length overflow"))?;
    Ok(DerTlv {
        tag,
        full: &input[..total],
        value,
        rest: remainder,
    })
}
