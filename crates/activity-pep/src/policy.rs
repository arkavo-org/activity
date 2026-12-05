//! Reads the policies of encrypted parts.

use serde::{Deserialize, de::IgnoredAny};

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Policy {
    #[serde(rename = "uuid")]
    _uuid: IgnoredAny,
    body: Body,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
struct Body {
    data_attributes: Vec<Attribute>,
    dissem: Vec<IgnoredAny>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Attribute {
    attribute: String,
}

/// Returns the attributes in a TDF's policy, if that's all it has. Anything else is refused,
/// because the KAS ignores case and merges repeated fields.
#[must_use]
pub fn readers(tdf: &[u8]) -> Option<Vec<String>> {
    let policy = activity_core::tdf::policy(tdf)?;
    let Body {
        data_attributes,
        dissem,
    } = serde_json::from_slice::<Policy>(&policy).ok()?.body;
    let attributes = data_attributes.into_iter().map(|a| a.attribute);
    dissem.is_empty().then(|| attributes.collect())
}
