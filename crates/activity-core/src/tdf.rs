//! Hashes the parts of a TDF-CBOR document that a log entry commits to.
//!
//! The document is never decrypted or changed.

use crate::entry::EntryError;
use opentdf_protocol::tdf_cbor::StrictTdfCbor;
use sha2::{Digest, Sha384};

/// SHA-384 hashes of a TDF-CBOR document.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TdfDigests {
    /// The whole document.
    pub tdf: [u8; 48],
    /// The encrypted payload.
    pub ciphertext: [u8; 48],
    /// The policy.
    pub policy: [u8; 48],
}

/// Hashes a TDF-CBOR document with an inline encrypted payload.
///
/// # Errors
///
/// Returns an error for anything else, including unencrypted payloads.
pub fn digests(tdf: &[u8]) -> Result<TdfDigests, EntryError> {
    let doc = StrictTdfCbor::from_bytes(tdf).map_err(|_| EntryError::Malformed("TDF-CBOR part"))?;
    let payload = doc.payload();
    let is_inline_binary = payload.payload_type == "inline" && payload.protocol == "binary";
    if is_inline_binary && payload.is_encrypted {
        Ok(TdfDigests {
            tdf: Sha384::digest(tdf).into(),
            ciphertext: Sha384::digest(doc.ciphertext()).into(),
            policy: Sha384::digest(doc.raw_policy()).into(),
        })
    } else {
        Err(EntryError::Malformed("TDF-CBOR part"))
    }
}

/// Returns the policy of a TDF-CBOR document, which anyone can read.
#[must_use]
pub fn policy(tdf: &[u8]) -> Option<Vec<u8>> {
    StrictTdfCbor::from_bytes(tdf)
        .ok()
        .map(|doc| doc.raw_policy)
}
