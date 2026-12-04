use crate::LogError;
use crate::tiles::{read_bundle, read_hash_tile};
use activity_core::note::{MlDsa87NoteVerifier, open_signed_checkpoint};
use std::{fs, path::Path};
use tlog_checkpoint::CheckpointText;
use tlog_core::{Hash, HashReader, TlogError, stored_hashes, tree_hash};
use tlog_tiles::TlogTile;

const BUNDLE_LEN: u64 = TlogTile::FULL_WIDTH as u64;

/// Reads the log's current checkpoint and checks its signature.
///
/// # Errors
///
/// Returns an error if the checkpoint is missing or invalid.
pub fn read_checkpoint(
    dir: &Path,
    origin: &str,
    verifier: &MlDsa87NoteVerifier,
) -> Result<CheckpointText, LogError> {
    let bytes = fs::read(dir.join("checkpoint"))?;
    Ok(open_signed_checkpoint(&bytes, origin, verifier)?)
}

/// Reads one entry. Check it with an inclusion proof.
///
/// # Errors
///
/// Returns an error if the checkpoint doesn't cover `index` or the entry can't be read.
pub fn read_entry(
    dir: &Path,
    checkpoint: &CheckpointText,
    index: u64,
) -> Result<Vec<u8>, LogError> {
    if index >= checkpoint.size() {
        return Err(LogError::NoSuchEntry);
    }
    let n = index / BUNDLE_LEN;
    read_bundle(dir, n, bundle_width(checkpoint, n))?
        .into_iter()
        .nth((index % BUNDLE_LEN) as usize)
        .ok_or(LogError::NoSuchEntry)
}

fn bundle_width(checkpoint: &CheckpointText, n: u64) -> u32 {
    (checkpoint.size() - n * BUNDLE_LEN).min(BUNDLE_LEN) as u32
}

/// Reads every entry and checks that they match the signed checkpoint and all the hash tiles.
///
/// `f` gets each index and entry before anything is checked, so discard what it collected if this
/// returns an error.
///
/// # Errors
///
/// Returns an error if the checkpoint is invalid or anything doesn't match it.
pub fn replay(
    dir: &Path,
    origin: &str,
    verifier: &MlDsa87NoteVerifier,
    mut f: impl FnMut(u64, &[u8]),
) -> Result<CheckpointText, LogError> {
    let checkpoint = read_checkpoint(dir, origin, verifier)?;

    let mut hashes = StoredHashes(Vec::new());
    for n in 0..checkpoint.size().div_ceil(BUNDLE_LEN) {
        let width = bundle_width(&checkpoint, n);
        for (index, entry) in (n * BUNDLE_LEN..).zip(read_bundle(dir, n, width)?) {
            f(index, &entry);
            let new = stored_hashes(index, &entry, &hashes)?;
            hashes.0.extend(new);
        }
    }
    if tree_hash(checkpoint.size(), &hashes)? != *checkpoint.hash() {
        return Err(LogError::Corrupt("entries don't match the checkpoint"));
    }
    for tile in TlogTile::new_tiles(0, checkpoint.size()) {
        let data = read_hash_tile(dir, tile.level(), tile.level_index(), tile.width())?;
        if data != tile.read_data(&hashes)? {
            return Err(LogError::Corrupt("hash tile"));
        }
    }
    Ok(checkpoint)
}

/// Every hash in the tree, in storage order.
struct StoredHashes(Vec<Hash>);

impl HashReader for StoredHashes {
    fn read_hashes(&self, indexes: &[u64]) -> Result<Vec<Hash>, TlogError> {
        indexes
            .iter()
            .map(|i| self.0.get(*i as usize).copied())
            .collect::<Option<_>>()
            .ok_or(TlogError::IndexesNotInTree)
    }
}
