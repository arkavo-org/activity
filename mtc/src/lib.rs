//! `activity-mtcd`: an independent [tlog-mirror] for Arkavo's Merkle Tree
//! Certificate CA (trust anchor `32473.1001`, log 1).
//!
//! The CA pushes its CA-signed checkpoints and log entries to the mirror. The
//! mirror verifies every entry against the checkpoint, stores the log as
//! [tlog-tiles] on disk, and only then cosigns the checkpoint with its own
//! ML-DSA-44 `subtree/v1` key (cosigner `oid/1.3.6.1.4.1.32473.1002`). The
//! CA embeds the mirror's subtree cosignatures in the certificates it issues,
//! so a relying party that trusts the mirror knows the entries are public.
//!
//! The tree hash is SHA-256, as Merkle Tree Certificates require. This crate
//! is its own Cargo workspace so that the parent workspace's SHA-384 azul
//! feature can never be unified into it.
//!
//! Modules:
//!
//! - [`config`]: command line and key files.
//! - [`keys`]: the mirror signing key, the CA verifier and the ticket key.
//! - [`storage`]: durable files and tiles in the data directory.
//! - [`mirror`]: the `add-checkpoint`, `add-entries` and `sign-subtree`
//!   protocol, independent of HTTP.
//! - [`http`]: routers and the PQ-TLS listener.
//!
//! [tlog-mirror]: https://c2sp.org/tlog-mirror
//! [tlog-tiles]: https://c2sp.org/tlog-tiles

pub mod config;
pub mod http;
pub mod keys;
pub mod mirror;
pub mod storage;

/// Checkpoint origin of the CA's log 1.
pub const LOG_ORIGIN: &str = "oid/1.3.6.1.4.1.32473.1001.0.1";

/// Signed-note key name of the CA cosigner (trust anchor `32473.1001`).
pub const CA_COSIGNER_NAME: &str = "oid/1.3.6.1.4.1.32473.1001";

/// Signed-note key name of this mirror's cosigner (trust anchor `32473.1002`).
pub const MIRROR_COSIGNER_NAME: &str = "oid/1.3.6.1.4.1.32473.1002";

/// Path prefix of the submission endpoints (`add-checkpoint`, `add-entries`,
/// `sign-subtree`).
pub const SUBMISSION_PREFIX: &str = "/mtc/mirror";

/// Monitoring prefix under which the log is published by CA anchor and log
/// number. The log is also published under `/mtc/<origin hash>`.
pub const CA_LOG_PREFIX: &str = "/mtc/ca/32473.1001/1";

/// The `mtc-tlog` landmarks document served before the first landmark: no
/// landmarks yet, and landmark 0 at tree size 0.
pub const EMPTY_LANDMARKS: &str = "0\n0 0\n";

/// Lowercase hex SHA-256 of [`LOG_ORIGIN`], with no trailing newline. The log
/// is published at `/mtc/<origin hash>`.
#[must_use]
pub fn origin_hash() -> String {
    use sha2::{Digest as _, Sha256};
    Sha256::digest(LOG_ORIGIN.as_bytes())
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect()
}
