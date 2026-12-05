//! Entries for tests.

use activity_core::entry::Entry;

/// The published test vector.
pub fn vector() -> Entry {
    let hex = include_str!("../../../activity-core/testdata/entry-v1.hex").trim();
    let bytes: Vec<u8> = (0..hex.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&hex[i..i + 2], 16).unwrap())
        .collect();
    Entry::decode(&bytes).unwrap()
}

/// Different entries with valid parts. Their signatures are invalid, which only ingest checks.
#[allow(dead_code)] // not every test file uses this
pub fn batch(n: usize, tag: &str) -> Vec<Vec<u8>> {
    let mut entry = vector();
    (0..n)
        .map(|i| {
            entry.signature = format!("{tag}-{i}").into_bytes();
            entry.encode()
        })
        .collect()
}
