//! SHA-256 tlog mirror, mirror cosigner, authenticated `/landmarks` serving,
//! and hardened public tile server for MTC.
//!
//! Checkpoint signatures are `subtree/v1` (ML-DSA-44, pure, empty context),
//! signed through a role-bound non-exporting [`Signer`] (`aws-lc-rs`, PKCS#11,
//! KMS-envelope, or native AWS KMS ML-DSA). This crate does not enable azul's `sha384` feature and
//! does not depend on `activity-core` or `activity-log`.

pub mod config;
mod durable;
mod error;
pub mod fs_guard;
pub mod http;
pub mod identity;
pub mod keys;
pub mod landmarks;
pub mod metrics;
mod mirror;
pub mod pqtls;
pub mod signer;
pub mod signer_aws_kms;
pub mod signer_envelope;
pub mod signer_pkcs11;
mod tree;

pub use config::{ConfigError, MirrorFileConfig};
pub use durable::{check_private_dir_permissions, ensure_path_outside_dir};
pub use error::MirrorError;
pub use fs_guard::{
    FileGuardError, check_hardened_file, check_hardened_library, check_open_file_hardened,
};
pub use http::{
    MAX_ADMIN_CONNECTIONS, MAX_PUBLIC_CONNECTIONS, MAX_SUBMIT_CONNECTIONS, admin_router,
    public_router, serve_http_until, serve_tls_until, submission_router,
};
pub use identity::{
    DEFAULT_CA_TRUST_ANCHOR_ID, DEFAULT_LOG_NUMBER, DEFAULT_MIRROR_TRUST_ANCHOR_ID,
    DOCUMENTATION_PEN, IdentityError, MAX_TRUST_ANCHOR_LEN, MirrorIdentity, TrustAnchorId,
};
pub use keys::{KeyError, MlDsaKey, MlDsaLevel, MlDsaPublicKey, SubtreeV1Verifier};
pub use landmarks::{
    COSE_SIGN1_MEDIA_TYPE, LANDMARKS_AAD_PREFIX, LANDMARKS_COSE_CONTENT_TYPE, Landmark,
    LandmarkDocument, LandmarksCoseError, LandmarksParseError, LandmarksTransitionError,
    MAX_LANDMARK_VALUE, MAX_LANDMARKS_COSE_BYTES, MAX_LANDMARKS_DOC_BYTES, MAX_LANDMARKS_LINES,
    landmarks_aad, sign_landmarks_cose, verify_landmarks_cose,
};
pub use metrics::{MirrorGaugeSnapshot, MirrorMetrics, PROMETHEUS_CONTENT_TYPE};
pub use mirror::MirrorHandle;
pub use pqtls::{
    LoadedServerTls, MAX_TLS_CERT_PEM_BYTES, TlsError, build_client_config, build_server_config,
    load_cert_chain, load_cert_chain_spkis, load_root_store, load_server_tls,
    load_server_tls_detailed, pq_provider, verify_chain_not_signed_by_client_auth_roots,
};
pub use signer::{
    AwsKmsConfig, AwsKmsSigner, KmsEnvelopeConfig, MockPkcs11Session, Pkcs11Config, Pkcs11Session,
    Pkcs11Signer, Signer, SignerBackend, SignerConfig, SignerError, SignerRole, SoftwareSigner,
    kms_key_spec_for_level, open_signer, require_distinct_spkis,
};

/// `c2sp.org/mtc-tlog@v0.2.0` landmarks document served before any landmark is published.
pub const EMPTY_LANDMARKS: &str = "0\n0 0\n";

/// Lowercase hex SHA-256 of a log origin, as tlog-tiles uses in URL paths.
#[must_use]
pub fn origin_hash(origin: &str) -> String {
    use sha2::Digest;
    hex::encode(sha2::Sha256::digest(origin.as_bytes()))
}

/// Combined Axum router for embedded callers (submission + public routes).
///
/// The `activity-mtcd` daemon mounts [`MirrorHandle::submission_router`] and
/// [`MirrorHandle::public_router`] on separate listeners instead.
pub fn router(handle: &MirrorHandle) -> axum::Router {
    handle.router()
}

#[cfg(test)]
mod tests;
