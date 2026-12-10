//! Command line and the files it names.

use std::fs;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};

use clap::Parser;

use crate::keys::ML_DSA_44_PUBLIC_KEY_LEN;

/// `activity-mtcd`: an independent SHA-256 tlog mirror for Arkavo's Merkle
/// Tree Certificate CA.
#[derive(Debug, Parser)]
#[command(name = "activity-mtcd", version, about)]
pub struct Args {
    /// Data directory: tiles, entry bundles and checkpoints.
    #[arg(long)]
    pub dir: PathBuf,
    /// File holding the mirror's raw 32-byte ML-DSA-44 seed (mode 0600).
    #[arg(long)]
    pub mirror_seed: PathBuf,
    /// File holding the CA cosigner's raw 1312-byte ML-DSA-44 public key.
    #[arg(long)]
    pub ca_public: PathBuf,
    /// Submission listener (`add-checkpoint`, `add-entries`, `sign-subtree`).
    #[arg(long, default_value = "127.0.0.1:8701")]
    pub listen: SocketAddr,
    /// Monitoring listener (checkpoint, tiles, landmarks).
    #[arg(long, default_value = "127.0.0.1:8700")]
    pub public_listen: SocketAddr,
    /// PEM certificate chain served on both listeners (ML-DSA).
    #[arg(long)]
    pub tls_cert: PathBuf,
    /// PKCS#8 PEM ML-DSA private key for `--tls-cert` (mode 0600).
    #[arg(long)]
    pub tls_key: PathBuf,
}

/// A configured file could not be used.
#[derive(Debug, thiserror::Error)]
pub enum ConfigError {
    /// Reading the file failed.
    #[error("{path}: {source}")]
    Io {
        /// The file.
        path: PathBuf,
        /// The I/O error.
        source: std::io::Error,
    },
    /// The file is readable by group or others.
    #[error("{0}: secret files must not be readable by group or others (chmod 600)")]
    Permissions(PathBuf),
    /// The file has the wrong length.
    #[error("{path}: expected {expected} bytes, found {found}")]
    Length {
        /// The file.
        path: PathBuf,
        /// Required length.
        expected: usize,
        /// Actual length.
        found: usize,
    },
}

/// Reads the mirror seed: exactly 32 bytes, private to its owner.
///
/// # Errors
///
/// Fails on I/O errors, loose permissions or a wrong length.
pub fn read_seed(path: &Path) -> Result<[u8; 32], ConfigError> {
    let bytes = read_secret(path)?;
    <[u8; 32]>::try_from(bytes.as_slice()).map_err(|_| ConfigError::Length {
        path: path.to_owned(),
        expected: 32,
        found: bytes.len(),
    })
}

/// Reads the CA's raw ML-DSA-44 public key.
///
/// # Errors
///
/// Fails on I/O errors or a wrong length.
pub fn read_ca_public(path: &Path) -> Result<Vec<u8>, ConfigError> {
    let bytes = read(path)?;
    if bytes.len() != ML_DSA_44_PUBLIC_KEY_LEN {
        return Err(ConfigError::Length {
            path: path.to_owned(),
            expected: ML_DSA_44_PUBLIC_KEY_LEN,
            found: bytes.len(),
        });
    }
    Ok(bytes)
}

/// Reads a file holding a secret, refusing one that group or others can
/// access.
///
/// # Errors
///
/// Fails on I/O errors or loose permissions.
pub fn read_secret(path: &Path) -> Result<Vec<u8>, ConfigError> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        let metadata = fs::metadata(path).map_err(|source| ConfigError::Io {
            path: path.to_owned(),
            source,
        })?;
        if metadata.permissions().mode() & 0o077 != 0 {
            return Err(ConfigError::Permissions(path.to_owned()));
        }
    }
    read(path)
}

/// Reads a whole file.
///
/// # Errors
///
/// Fails on I/O errors.
pub fn read(path: &Path) -> Result<Vec<u8>, ConfigError> {
    fs::read(path).map_err(|source| ConfigError::Io {
        path: path.to_owned(),
        source,
    })
}
