//! Hashes the parts of a TDF-CBOR document that a log entry commits to.
//!
//! The document is never decrypted or changed.

use crate::entry::EntryError;
use ciborium::Value;
use sha2::{Digest, Sha384};

const SELF_DESCRIBED_CBOR: u64 = 55799;
/// Where the policy is in the document.
const POLICY: [u64; 3] = [4, 1, 5];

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
    let root = parse(tdf).ok_or(EntryError::Malformed("TDF-CBOR part"))?;
    let policy = get(&root, &POLICY).and_then(Value::as_bytes);
    let payload = get(&root, &[5]);
    let field = |key| payload.and_then(|p| get(p, &[key]));
    let ciphertext = field(6).and_then(Value::as_bytes);
    let is_inline_binary =
        field(1).and_then(as_u64) == Some(0) && field(2).and_then(as_u64) == Some(0);
    let is_encrypted = field(4).and_then(Value::as_bool) == Some(true);
    let is_cbor_tdf = get(&root, &[1]).and_then(Value::as_text) == Some("cbor");
    match (policy, ciphertext) {
        (Some(policy), Some(ciphertext)) if is_cbor_tdf && is_inline_binary && is_encrypted => {
            Ok(TdfDigests {
                tdf: Sha384::digest(tdf).into(),
                ciphertext: Sha384::digest(ciphertext).into(),
                policy: Sha384::digest(policy).into(),
            })
        }
        _ => Err(EntryError::Malformed("TDF-CBOR part")),
    }
}

/// Returns the policy of a TDF-CBOR document, which anyone can read.
#[must_use]
pub fn policy(tdf: &[u8]) -> Option<Vec<u8>> {
    get(&parse(tdf)?, &POLICY)?.as_bytes().cloned()
}

fn parse(mut tdf: &[u8]) -> Option<Value> {
    let root = ciborium::from_reader(&mut tdf).ok()?;
    if !tdf.is_empty() {
        return None;
    }
    match root {
        Value::Tag(SELF_DESCRIBED_CBOR, inner) => Some(*inner),
        root => Some(root),
    }
}

fn as_u64(value: &Value) -> Option<u64> {
    value.as_integer().and_then(|i| u64::try_from(i).ok())
}

/// Follows integer map keys from `value`. Duplicate keys count as missing, because other readers
/// might pick a different one.
fn get<'a>(value: &'a Value, path: &[u64]) -> Option<&'a Value> {
    path.iter().try_fold(value, |value, key| {
        let mut found = value
            .as_map()?
            .iter()
            .filter(|(k, _)| as_u64(k) == Some(*key));
        let (_, value) = found.next()?;
        found.next().is_none().then_some(value)
    })
}
