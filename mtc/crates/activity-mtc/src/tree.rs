//! In-memory RFC 6962 hashes. Package subtree hashes are computed on a
//! local index space: an absolute index would pull a sibling that sits
//! outside the 256-aligned package.

use std::collections::HashMap;
use tlog_core::{
    Hash, HashReader, Subtree, TlogError, record_hash, stored_hash_index,
    stored_hashes_for_record_hash, tree_hash, verify_subtree_consistency_proof,
};
use tlog_mirror::{EntryPackage, PACKAGE_ALIGNMENT};

pub(crate) struct MapReader<'a> {
    pub(crate) hashes: &'a HashMap<u64, Hash>,
}

impl HashReader for MapReader<'_> {
    fn read_hashes(&self, indexes: &[u64]) -> Result<Vec<Hash>, TlogError> {
        indexes
            .iter()
            .map(|index| {
                self.hashes
                    .get(index)
                    .copied()
                    .ok_or(TlogError::IndexesNotInTree)
            })
            .collect()
    }
}

pub(crate) fn absorb(
    hashes: &mut HashMap<u64, Hash>,
    index: u64,
    entry: &[u8],
) -> Result<(), TlogError> {
    let reader = MapReader { hashes };
    let fresh = stored_hashes_for_record_hash(index, record_hash(entry), &reader)?;
    let start = stored_hash_index(0, index);
    for (at, hash) in (start..).zip(fresh) {
        hashes.insert(at, hash);
    }
    Ok(())
}

#[cfg(test)]
pub(crate) fn subtree_hash_of(entries: &[Vec<u8>]) -> Result<Hash, TlogError> {
    let mut hashes = HashMap::new();
    for (index, entry) in entries.iter().enumerate() {
        let index = u64::try_from(index).map_err(|_| TlogError::BadMath)?;
        absorb(&mut hashes, index, entry)?;
    }
    let count = u64::try_from(entries.len()).map_err(|_| TlogError::BadMath)?;
    tree_hash(count, &MapReader { hashes: &hashes })
}

/// Check one entry package against the checkpoint at `target_size`.
///
/// The proof covers `[start` rounded down to 256, `end`)`, including any
/// leaves already stored before `start`.
pub(crate) fn verify_package<'a>(
    stored_len: usize,
    get_stored: impl Fn(usize) -> Option<&'a [u8]>,
    start: u64,
    end: u64,
    package: &EntryPackage,
    target_size: u64,
    target_hash: Hash,
) -> Result<(), TlogError> {
    let received = u64::try_from(package.entries.len()).map_err(|_| TlogError::BadMath)?;
    if received != end.saturating_sub(start) {
        return Err(TlogError::InvalidProof);
    }
    let subtree_start = start / PACKAGE_ALIGNMENT * PACKAGE_ALIGNMENT;
    let prefix_start = usize::try_from(subtree_start).map_err(|_| TlogError::BadMath)?;
    let prefix_end = usize::try_from(start).map_err(|_| TlogError::BadMath)?;
    if stored_len < prefix_end {
        return Err(TlogError::InvalidProof);
    }
    let mut hashes = HashMap::new();
    let mut local_index = 0u64;
    for idx in prefix_start..prefix_end {
        let entry = get_stored(idx).ok_or(TlogError::InvalidProof)?;
        absorb(&mut hashes, local_index, entry)?;
        local_index += 1;
    }
    for entry in &package.entries {
        absorb(&mut hashes, local_index, entry)?;
        local_index += 1;
    }
    let subtree_hash = tree_hash(local_index, &MapReader { hashes: &hashes })?;
    let subtree = Subtree::new(subtree_start, end)?;
    verify_subtree_consistency_proof(
        &package.proof,
        target_size,
        target_hash,
        &subtree,
        subtree_hash,
    )
}
