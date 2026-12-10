//! SHA-256 tlog mirror, mirror cosigner, and public tile server for MTC.
//!
//! Checkpoint signatures are `subtree/v1` (ML-DSA-44, pure, empty context),
//! signed through a role-bound non-exporting [`Signer`] (`aws-lc-rs`, PKCS#11,
//! or KMS-envelope). This crate does not enable azul's `sha384` feature and
//! does not depend on `activity-core` or `activity-log`.

pub mod config;
mod durable;
mod error;
mod http;
pub mod keys;
mod mirror;
pub mod signer;
pub mod signer_envelope;
pub mod signer_pkcs11;
mod tree;

pub use config::{ConfigError, MirrorFileConfig};
pub use durable::{check_private_dir_permissions, ensure_path_outside_dir};
pub use error::MirrorError;
pub use keys::{KeyError, MlDsaKey, MlDsaLevel, MlDsaPublicKey, SubtreeV1Verifier};
pub use mirror::MirrorHandle;
pub use signer::{
    KmsEnvelopeConfig, MockPkcs11Session, Pkcs11Config, Pkcs11Session, Pkcs11Signer, Signer,
    SignerBackend, SignerConfig, SignerError, SignerRole, SoftwareSigner, open_signer,
    require_distinct_spkis,
};

/// Mirror cosigner name for trust anchor `32473.1002`.
pub const MIRROR_COSIGNER_NAME: &str = "oid/1.3.6.1.4.1.32473.1002";

/// CA cosigner name for trust anchor `32473.1001`.
pub const CA_COSIGNER_NAME: &str = "oid/1.3.6.1.4.1.32473.1001";

/// Origin line of issuance log 1.
pub const LOG_ORIGIN: &str = "oid/1.3.6.1.4.1.32473.1001.0.1";

/// mtc-tlog landmarks document served before any landmark is allocated.
pub const EMPTY_LANDMARKS: &str = "0\n0 0\n";

/// Lowercase hex SHA-256 of a log origin, as tlog-tiles uses in URL paths.
#[must_use]
pub fn origin_hash(origin: &str) -> String {
    use sha2::Digest;
    hex::encode(sha2::Sha256::digest(origin.as_bytes()))
}

/// Axum router for the mirror submission API and the public tile prefixes.
///
/// Mounted paths are absolute (`/mtc/...`). The router is `tower::Service`.
pub fn router(handle: &MirrorHandle) -> axum::Router {
    handle.router()
}

#[cfg(test)]
mod tests;
