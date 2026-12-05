//! Which entries each reader is listed on.

use crate::policy;
use activity_core::entry::Entry;
use std::collections::HashMap;

/// Finds the entries that list a reader. It only uses what anyone can read in an entry.
#[derive(Default)]
pub struct Index {
    /// Each reader's entries, oldest first.
    entries: HashMap<String, Vec<u64>>,
}

impl Index {
    /// Adds the next entry. Parts with policies it can't read have no readers.
    pub fn add(&mut self, index: u64, entry: &[u8]) {
        let parts = Entry::decode(entry).map(|e| e.parts).unwrap_or_default();
        for reader in parts.values().filter_map(|p| policy::readers(p)).flatten() {
            let entries = self.entries.entry(reader).or_default();
            if entries.last() != Some(&index) {
                entries.push(index);
            }
        }
    }

    /// Adds an index of later entries.
    pub fn append(&mut self, later: Self) {
        for (reader, entries) in later.entries {
            self.entries.entry(reader).or_default().extend(entries);
        }
    }

    /// Returns up to `limit` entries before `before` that list any of `readers`, newest first.
    #[must_use]
    pub fn find(&self, readers: &[String], before: u64, limit: usize) -> Vec<u64> {
        let mut found: Vec<u64> = readers
            .iter()
            .filter_map(|reader| self.entries.get(reader))
            .flat_map(|entries| {
                let end = entries.partition_point(|&index| index < before);
                entries[..end].iter().rev().take(limit).copied()
            })
            .collect();
        found.sort_unstable_by(|a, b| b.cmp(a));
        found.dedup();
        found.truncate(limit);
        found
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use activity_core::entry::{Entry, PartKind};
    use base64::{Engine, prelude::BASE64_STANDARD};
    use opentdf_protocol::{
        CborPayload, EncryptionInformation, EncryptionMethod, IntegrityInformation, KeyAccess,
        PolicyBinding, RootSignature, TdfCbor, TdfCborManifest,
    };
    use std::collections::BTreeMap;

    fn tdf(policy: &str) -> Vec<u8> {
        TdfCbor {
            tdf: "cbor".into(),
            version: [1, 0, 0],
            created: None,
            manifest: TdfCborManifest {
                encryption_information: EncryptionInformation {
                    encryption_type: "split".into(),
                    key_access: vec![KeyAccess {
                        access_type: "wrapped".into(),
                        url: "https://kas.example.com/api/kas".into(),
                        protocol: "kas".into(),
                        wrapped_key: BASE64_STANDARD.encode([0x33; 60]),
                        policy_binding: PolicyBinding {
                            alg: "HS384".into(),
                            hash: BASE64_STANDARD.encode([0x30; 48]),
                        },
                        encrypted_metadata: None,
                        kid: None,
                        sid: None,
                        ephemeral_public_key: None,
                        schema_version: None,
                    }],
                    method: EncryptionMethod {
                        algorithm: "AES-256-GCM".into(),
                        iv: BASE64_STANDARD.encode([0; 12]),
                        is_streamable: true,
                    },
                    integrity_information: IntegrityInformation {
                        root_signature: RootSignature {
                            alg: "HS384".into(),
                            sig: BASE64_STANDARD.encode([0x66; 48]),
                        },
                        segment_hash_alg: "GMAC".into(),
                        segments: vec![],
                        segment_size_default: 0,
                        encrypted_segment_size_default: 0,
                    },
                    policy: BASE64_STANDARD.encode(policy),
                },
                assertions: None,
            },
            payload: CborPayload {
                payload_type: "inline".into(),
                protocol: "binary".into(),
                mime_type: None,
                is_encrypted: true,
                value: vec![9; 50],
            },
        }
        .to_bytes()
        .unwrap()
    }

    fn name(reader: &str) -> String {
        format!("https://arkavo.net/attr/log-reader/value/{reader}")
    }

    fn policy(readers: &[&str]) -> String {
        let attributes: Vec<_> = readers
            .iter()
            .map(|r| format!(r#"{{"attribute":"{}"}}"#, name(r)))
            .collect();
        let attributes = attributes.join(",");
        format!(r#"{{"uuid":"1","body":{{"dataAttributes":[{attributes}],"dissem":[]}}}}"#)
    }

    fn entry(policies: &[&str]) -> Vec<u8> {
        let kinds = [PartKind::Core, PartKind::Identity];
        let parts: BTreeMap<_, _> = kinds
            .into_iter()
            .zip(policies.iter().map(|p| tdf(p)))
            .collect();
        let entry = Entry {
            envelope_bytes: vec![],
            signature: vec![],
            parts,
        };
        entry.encode()
    }

    fn find(index: &Index, readers: &[&str], before: u64, limit: usize) -> Vec<u64> {
        let readers: Vec<_> = readers.iter().map(|r| name(r)).collect();
        index.find(&readers, before, limit)
    }

    #[test]
    fn finds_newest_first() {
        let mut index = Index::default();
        for (i, core) in (0..).zip([&["a"][..], &["c"], &["a", "b"], &["b"], &["a"]]) {
            // `a` is listed on both parts of entries it can read, which must not repeat them.
            let identity = if core.contains(&"a") { &["a"] } else { &["c"] };
            index.add(i, &entry(&[&policy(core), &policy(identity)]));
        }
        assert_eq!(find(&index, &["a", "b"], 4, 2), [3, 2]);
        assert_eq!(find(&index, &["a", "b"], 2, 2), [0]);
        assert_eq!(find(&index, &["b", "a"], u64::MAX, 10), [4, 3, 2, 0]);
        assert!(find(&index, &["d"], u64::MAX, 10).is_empty());
        assert!(find(&index, &[], u64::MAX, 10).is_empty());
    }

    #[test]
    fn skips_policies_it_cant_read() {
        let a = policy(&["a"]);
        let body = &a[r#"{"uuid":"1","#.len()..];
        let repeated = format!("{},{body}", &a[..a.len() - 1]);
        let long = "a".repeat(254);
        let mut index = Index::default();
        let unreadable = [
            policy(&[]),
            "junk".into(),
            repeated,
            a.replace(r#""dissem":[]"#, r#""dissem":["x"]"#),
            policy(&["a", "b"]).replace(&name("b"), "junk"),
            policy(&["a", "b"]).replace(&name("b"), "https://arkavo.net/attr/other/value/b"),
            policy(&["a", "b/c"]),
            policy(&["a", "-b"]),
            policy(&["a", ""]),
            policy(&["a", &long]),
            policy(&["a"; 21]), // the platform's limit is 20
            a.replace(r#""uuid":"1""#, r#""uuid":{"pii":"alice@example.com"}"#),
            a.replace(r#""uuid":"1""#, r#""uuid":"alice@example.com""#),
            a.replace(r#""uuid":"1""#, r#""uuid":"""#),
            a.replace(r#""uuid":"1""#, &format!(r#""uuid":"{}""#, "a".repeat(37))),
        ];
        for (i, policy) in (0..).zip(&unreadable) {
            index.add(i, &entry(&[policy]));
        }
        index.add(50, b"junk");
        assert!(find(&index, &["a", "b", ""], u64::MAX, 20).is_empty());

        index.add(51, &entry(&["junk", &a]));
        index.add(52, &entry(&[&policy(&["a"; 20])]));
        // What opentdf-rs writes
        index.add(
            53,
            &entry(&[&a.replace(r#""dissem":[]"#, r#""dissem":null"#)]),
        );
        assert_eq!(find(&index, &["a"], u64::MAX, 20), [53, 52, 51]);
    }
}
