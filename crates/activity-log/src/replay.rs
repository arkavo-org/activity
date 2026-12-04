use crate::{LogError, tiles::read_bundle};
use activity_core::note::{MlDsa87NoteVerifier, open_signed_checkpoint};
use std::{fs, path::Path};
use tlog_checkpoint::CheckpointText;
use tlog_core::{EMPTY_HASH, Hash, node_hash, record_hash};
use tlog_tiles::TlogTile;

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
    let bytes = fs::read(dir.join("checkpoint"))?;
    let checkpoint = open_signed_checkpoint(&bytes, origin, verifier)?;
    let full = u64::from(TlogTile::FULL_WIDTH);

    // Roots of the complete subtrees so far, largest first.
    let mut subtrees: Vec<Hash> = Vec::new();
    for start in (0..checkpoint.size()).step_by(TlogTile::FULL_WIDTH as usize) {
        let width = (checkpoint.size() - start).min(full) as u32;
        for (index, entry) in (start..).zip(read_bundle(dir, start / full, width)?) {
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
