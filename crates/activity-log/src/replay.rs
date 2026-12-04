use crate::LogError;
use crate::tiles::{read_bundle_entry, read_hash_tile, visit_bundle};
use activity_core::note::{MlDsa87NoteVerifier, open_signed_checkpoint};
use std::collections::BTreeMap;
use std::{fs, path::Path};
use tlog_checkpoint::CheckpointText;
use tlog_core::{EMPTY_HASH, HASH_SIZE, Hash, node_hash, record_hash};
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
    read_bundle_entry(
        dir,
        n,
        bundle_width(checkpoint, n),
        (index % BUNDLE_LEN) as u32,
    )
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

    // Roots of the complete subtrees so far, largest first.
    let mut subtrees: Vec<Hash> = Vec::new();
    // The hashes of the newest tile at each level, until it's full.
    let mut tiles: BTreeMap<u8, Vec<u8>> = BTreeMap::new();
    let check_tile = |level, n, hashes: &[u8]| {
        let width = (hashes.len() / HASH_SIZE) as u32;
        if read_hash_tile(dir, level, n, width)? == hashes {
            Ok(())
        } else {
            Err(LogError::Corrupt("hash tile"))
        }
    };

    for n in 0..checkpoint.size().div_ceil(BUNDLE_LEN) {
        let width = bundle_width(&checkpoint, n);
        let base = n * BUNDLE_LEN;
        visit_bundle(dir, n, width, |offset, entry| {
            let index = base + u64::from(offset);
            f(index, entry);
            let mut hash = record_hash(entry);
            for height in 0..=(index + 1).trailing_zeros() {
                if height > 0 {
                    let left = subtrees.pop().ok_or(LogError::Corrupt("tree shape"))?;
                    hash = node_hash(left, hash);
                }
                if height % u32::from(TlogTile::HEIGHT) == 0 {
                    let level = (height / u32::from(TlogTile::HEIGHT)) as u8;
                    let tile = tiles.entry(level).or_default();
                    tile.extend(hash.0);
                    if tile.len() == TlogTile::FULL_WIDTH as usize * HASH_SIZE {
                        check_tile(level, (index >> height) / BUNDLE_LEN, tile)?;
                        tile.clear();
                    }
                }
            }
            subtrees.push(hash);
            Ok(())
        })?;
    }

    let root = subtrees
        .into_iter()
        .rev()
        .reduce(|right, left| node_hash(left, right))
        .unwrap_or(EMPTY_HASH);
    if root != *checkpoint.hash() {
        return Err(LogError::Corrupt("entries don't match the checkpoint"));
    }
    for (level, tile) in tiles.iter().filter(|(_, tile)| !tile.is_empty()) {
        let nodes = checkpoint.size() >> (level * TlogTile::HEIGHT);
        check_tile(*level, nodes / BUNDLE_LEN, tile)?;
    }
    Ok(checkpoint)
}
