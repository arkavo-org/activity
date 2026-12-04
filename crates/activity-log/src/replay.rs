use crate::{LogError, tiles::read_bundle};
use activity_core::note::{MlDsa87NoteVerifier, open_signed_checkpoint};
use std::{fs, path::Path};
use tlog_checkpoint::CheckpointText;
use tlog_core::{EMPTY_HASH, Hash, node_hash, record_hash};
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

/// Reads every entry and checks that together they produce the signed checkpoint's root hash.
///
/// `f` gets each index and entry before the root is checked, so discard what it collected if this
/// returns an error.
///
/// # Errors
///
/// Returns an error if the checkpoint is invalid or the entries don't match it.
pub fn replay(
    dir: &Path,
    origin: &str,
    verifier: &MlDsa87NoteVerifier,
    mut f: impl FnMut(u64, &[u8]),
) -> Result<CheckpointText, LogError> {
    let checkpoint = read_checkpoint(dir, origin, verifier)?;

    // Roots of the complete subtrees so far, largest first.
    let mut subtrees: Vec<Hash> = Vec::new();
    for n in 0..checkpoint.size().div_ceil(BUNDLE_LEN) {
        let width = bundle_width(&checkpoint, n);
        for (index, entry) in (n * BUNDLE_LEN..).zip(read_bundle(dir, n, width)?) {
            f(index, &entry);
            let mut hash = record_hash(&entry);
            for _ in 0..(index + 1).trailing_zeros() {
                let left = subtrees.pop().ok_or(LogError::Corrupt("tree shape"))?;
                hash = node_hash(left, hash);
            }
            subtrees.push(hash);
        }
    }
    let root = subtrees
        .into_iter()
        .rev()
        .reduce(|right, left| node_hash(left, right))
        .unwrap_or(EMPTY_HASH);
    if root != *checkpoint.hash() {
        return Err(LogError::Corrupt("entries don't match the checkpoint"));
    }
    Ok(checkpoint)
}
