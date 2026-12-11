//! Strict TOML configuration schema (`--config <PATH>`) for `activity-mtcd`.
//!
//! All tables enforce `#[serde(deny_unknown_fields)]` so typos or obsolete keys
//! fail closed at startup. CLI flags override individual fields from the file.

use std::io::Read as _;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

use crate::signer::{AwsKmsConfig, KmsEnvelopeConfig, Pkcs11Config, SignerBackend};

/// Maximum TOML configuration file size accepted on startup.
const MAX_CONFIG_FILE_BYTES: u64 = 256 * 1024;

/// Why a TOML configuration file could not be read or parsed.
#[derive(Debug, thiserror::Error)]
pub enum ConfigError {
    /// Reading the configuration file failed.
    #[error("config file {path}: {source}")]
    Io {
        /// Path that failed to read.
        path: String,
        /// Underlying I/O error.
        source: std::io::Error,
    },
    /// File exceeded [`MAX_CONFIG_FILE_BYTES`].
    #[error("config file exceeds maximum size")]
    TooLarge,
    /// TOML syntax, type, or unknown-field error.
    #[error("invalid TOML configuration: {0}")]
    Toml(#[from] toml::de::Error),
}

/// Top-level `activity-mtcd` TOML configuration file.
///
/// Every field is optional in the file so operators can combine a base TOML
/// file with CLI overrides; required runtime fields are validated after merging.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MirrorFileConfig {
    /// Public directory for tiles, entry bundles, checkpoints, and landmarks.
    /// Must never contain secret material such as `ticket.key`.
    #[serde(default)]
    pub dir: Option<PathBuf>,
    /// Explicit path for the `0600` 32-byte `ticket.key` (outside `dir`).
    #[serde(default)]
    pub ticket_key: Option<PathBuf>,
    /// Dedicated private state directory (outside `dir`) storing `ticket.key`.
    #[serde(default)]
    pub private_state_dir: Option<PathBuf>,

    // --- Trust Anchor Identity (#10) ---
    /// CA Trust Anchor ID (`RELATIVE-OID`, e.g. `54321.1001`).
    #[serde(default)]
    pub ca_trust_anchor_id: Option<String>,
    /// Mirror Trust Anchor ID (`RELATIVE-OID`, e.g. `54321.1002`).
    #[serde(default)]
    pub mirror_trust_anchor_id: Option<String>,
    /// Issuance log number (`>= 1`, default `1`).
    #[serde(default)]
    pub log_number: Option<u16>,
    /// Explicit opt-in allowing documentation PEN `32473.*` outside `--dev-mode`.
    #[serde(default)]
    pub allow_documentation_pen: Option<bool>,
    /// Optional explicit log origin (must match derived `oid/1.3.6.1.4.1.<ca_id>.0.<log_number>`).
    #[serde(default)]
    pub origin: Option<String>,

    // --- Mirror Cosigner Backend (#13) ---
    /// Mirror cosigner backend (`software` | `pkcs11` | `kms-envelope` | `aws-kms`).
    #[serde(default)]
    pub mirror_signer_backend: Option<SignerBackend>,
    /// Software mirror cosigner PKCS#8 PEM path (`PRIVATE KEY`, mode `0600`, ML-DSA-44).
    #[serde(default)]
    pub mirror_key: Option<PathBuf>,
    /// Legacy software 32-byte raw ML-DSA-44 seed path (mode `0600`).
    #[serde(default)]
    pub mirror_seed: Option<PathBuf>,
    /// PKCS#11 HSM configuration (when `mirror_signer_backend = "pkcs11"`).
    #[serde(default)]
    pub mirror_signer_pkcs11: Option<Pkcs11Config>,
    /// Envelope-sealed key configuration (when `mirror_signer_backend = "kms-envelope"`).
    #[serde(default)]
    pub mirror_signer_envelope: Option<KmsEnvelopeConfig>,
    /// Native AWS KMS ML-DSA-44 configuration (when `mirror_signer_backend = "aws-kms"`).
    #[serde(default)]
    pub mirror_signer_aws_kms: Option<AwsKmsConfig>,
    /// Explicit dev/test mode opt-in (loopback only; allows local signers and documentation PEN).
    #[serde(default)]
    pub dev_mode: Option<bool>,
    /// Explicit production opt-in allowing local-disk signers outside dev/test mode.
    #[serde(default, alias = "allow_local_signer_in_production")]
    pub allow_software_signer_in_production: Option<bool>,

    // --- CA Cosigner, Log Operator & Key Distinctness (#11, #14) ---
    /// Active and retiring CA cosigner ML-DSA-44 SPKI PEM paths (`PUBLIC KEY`).
    #[serde(default)]
    pub ca_public_keys: Option<Vec<PathBuf>>,
    /// Optional log-operator ML-DSA-87 SPKI PEM path authenticating `POST /mtc/mirror/landmarks`.
    #[serde(default)]
    pub log_operator_spki: Option<PathBuf>,

    // --- Split Listeners, Separate TLS & Operational Admin (#12) ---
    /// Submission listener socket address (`POST /mtc/mirror/*` only).
    #[serde(default)]
    pub listen: Option<SocketAddr>,
    /// Public tile listener socket address (read-only `GET` checkpoint/tile/landmarks only).
    #[serde(default)]
    pub public_listen: Option<SocketAddr>,
    /// Optional loopback/admin plain HTTP listener (`/healthz`, `/readyz`, `/metrics`).
    #[serde(default)]
    pub admin_listen: Option<SocketAddr>,
    /// Bounded graceful shutdown drain timeout in seconds (default `15`).
    #[serde(default)]
    pub shutdown_timeout_secs: Option<u64>,
    /// Submission listener TLS certificate chain PEM path.
    #[serde(default)]
    pub submit_cert: Option<PathBuf>,
    /// Submission listener TLS private key PEM path (mode `0600`, `O_NOFOLLOW`, ML-DSA PKCS#8).
    #[serde(default)]
    pub submit_key: Option<PathBuf>,
    /// Optional mTLS client-auth root CA PEM for the submission listener.
    #[serde(default, alias = "client_auth_root")]
    pub submit_client_auth_root: Option<PathBuf>,
    /// Public listener TLS certificate chain PEM path.
    #[serde(default)]
    pub public_cert: Option<PathBuf>,
    /// Public listener TLS private key PEM path (mode `0600`, `O_NOFOLLOW`, ML-DSA PKCS#8).
    #[serde(default)]
    pub public_key: Option<PathBuf>,
}

impl MirrorFileConfig {
    /// Parses a TOML string with strict unknown-field rejection.
    ///
    /// # Errors
    /// Fails if the TOML is invalid or contains any unknown key.
    pub fn from_toml_str(text: &str) -> Result<Self, ConfigError> {
        Ok(toml::from_str(text)?)
    }

    /// Reads and parses a TOML configuration file from disk.
    ///
    /// # Errors
    /// Fails if the file cannot be read, exceeds [`MAX_CONFIG_FILE_BYTES`], or
    /// fails strict TOML deserialization.
    pub fn load(path: &Path) -> Result<Self, ConfigError> {
        let (cfg, _) = Self::load_with_metadata(path, false)?;
        Ok(cfg)
    }

    /// Reads and parses a TOML configuration file from a single opened file handle,
    /// returning both the parsed config and its `fstat` metadata so callers can
    /// validate permissions on the exact descriptor that was parsed (avoiding
    /// check-then-use TOCTOU races).
    ///
    /// When `nofollow` is `true`, opens with `O_NOFOLLOW` on Unix.
    ///
    /// # Errors
    /// Fails if the file cannot be opened/read, exceeds [`MAX_CONFIG_FILE_BYTES`],
    /// or fails strict TOML deserialization.
    pub fn load_with_metadata(
        path: &Path,
        nofollow: bool,
    ) -> Result<(Self, std::fs::Metadata), ConfigError> {
        let io = |source| ConfigError::Io {
            path: path.display().to_string(),
            source,
        };
        let mut opts = std::fs::OpenOptions::new();
        opts.read(true);
        #[cfg(unix)]
        if nofollow {
            use std::os::unix::fs::OpenOptionsExt;
            opts.custom_flags(libc::O_NOFOLLOW);
        }
        #[cfg(not(unix))]
        let _ = nofollow;
        let file = opts.open(path).map_err(io)?;
        let meta = file.metadata().map_err(io)?;
        let mut bytes = Vec::new();
        file.take(MAX_CONFIG_FILE_BYTES.saturating_add(1))
            .read_to_end(&mut bytes)
            .map_err(io)?;
        if bytes.len() as u64 > MAX_CONFIG_FILE_BYTES {
            return Err(ConfigError::TooLarge);
        }
        let text = String::from_utf8(bytes).map_err(|_| ConfigError::Io {
            path: path.display().to_string(),
            source: std::io::Error::new(std::io::ErrorKind::InvalidData, "config is not UTF-8"),
        })?;
        Ok((Self::from_toml_str(&text)?, meta))
    }
}
