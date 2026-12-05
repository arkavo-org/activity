//! Reads the policies of encrypted parts.

use serde::{Deserialize, de::IgnoredAny};

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Policy {
    uuid: String,
    body: Body,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
struct Body {
    // SDKs write `null` for empty lists.
    data_attributes: Option<Vec<Attribute>>,
    dissem: Option<Vec<IgnoredAny>>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Attribute {
    attribute: String,
}

/// Attribute listing who may read a part.
const READER: &str = "https://arkavo.net/attr/log-reader/value/";
/// The authorization service refuses to decide about parts with more.
const MAX_READERS: usize = 20;

/// Returns the readers in a TDF's policy, if that's all it has. Anything else is refused, because
/// the KAS ignores case and merges repeated fields.
#[must_use]
pub fn readers(tdf: &[u8]) -> Option<Vec<String>> {
    let policy = activity_core::tdf::policy(tdf)?;
    let policy = serde_json::from_slice::<Policy>(&policy).ok()?;
    if !is_policy_uuid(&policy.uuid) {
        return None;
    }
    let body = policy.body;
    let attributes = body.data_attributes.unwrap_or_default().into_iter();
    let readers: Vec<String> = attributes.map(|a| a.attribute).collect();
    let is_valid = readers.len() <= MAX_READERS
        && readers.iter().all(|r| is_reader(r))
        && body.dissem.unwrap_or_default().is_empty();
    is_valid.then_some(readers)
}

fn is_policy_uuid(uuid: &str) -> bool {
    !uuid.is_empty() && uuid.len() <= 36 && uuid.bytes().all(|b| b.is_ascii_hexdigit() || b == b'-')
}

/// Whether this is a reader attribute that the authorization service accepts.
fn is_reader(attribute: &str) -> bool {
    let name = attribute.strip_prefix(READER).unwrap_or_default();
    let is_inner = |b: u8| b.is_ascii_alphanumeric() || b == b'-' || b == b'_';
    let is_end = |b: Option<&u8>| b.is_some_and(u8::is_ascii_alphanumeric);
    let bytes = name.as_bytes();
    bytes.len() <= 253
        && bytes.iter().copied().all(is_inner)
        && is_end(bytes.first())
        && is_end(bytes.last())
}
