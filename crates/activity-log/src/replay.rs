use crate::tiles::{read_bundle_entry, read_hash_tile, visit_bundle};
use crate::{LogError, leaf_hash};
use activity_core::note::{MlDsa87NoteVerifier, open_signed_checkpoint};
use std::collections::BTreeMap;
use std::{fs, path::Path};
use tlog_checkpoint::CheckpointText;
use tlog_core::{EMPTY_HASH, HASH_SIZE, Hash, node_hash};
use tlog_tiles::TlogTile;

pub(crate) const BUNDLE_LEN: u64 = TlogTile::FULL_WIDTH as u64;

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

pub(crate) fn bundle_width(checkpoint: &CheckpointText, n: u64) -> u32 {
    (checkpoint.size() - n * BUNDLE_LEN).min(BUNDLE_LEN) as u32
}

/// Computes the tree's root hash one entry at a time.
#[derive(Clone, Default)]
pub(crate) struct Subtrees {
    size: u64,
    /// Roots of the complete subtrees so far, largest first.
    roots: Vec<Hash>,
}

impl Subtrees {
    pub(crate) fn size(&self) -> u64 {
        self.size
    }

    /// Adds an entry's hash. `f` gets the height and hash of each tree node this completes.
    pub(crate) fn push(
        &mut self,
        mut hash: Hash,
        mut f: impl FnMut(u32, Hash) -> Result<(), LogError>,
    ) -> Result<(), LogError> {
        self.size += 1;
        f(0, hash)?;
        for height in 1..=self.size.trailing_zeros() {
            let left = self.roots.pop().ok_or(LogError::Corrupt("tree shape"))?;
            hash = node_hash(left, hash);
            f(height, hash)?;
        }
        self.roots.push(hash);
        Ok(())
    }

    pub(crate) fn root(&self) -> Hash {
        let roots = self.roots.iter().copied().rev();
        roots
            .reduce(|right, left| node_hash(left, right))
            .unwrap_or(EMPTY_HASH)
    }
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

    let mut subtrees = Subtrees::default();
    // The hashes of the newest tile at each level, until it's full.
    let mut tiles: BTreeMap<u8, Vec<u8>> = BTreeMap::new();
    let check_tile = |level, n, hashes: &[u8]| {
        let width = (hashes.len() / HASH_SIZE) as u32;
        match read_hash_tile(dir, level, n, width) {
            Ok(data) if data == hashes => Ok(()),
            Ok(_) => Err(LogError::Corrupt("hash tile")),
            Err(e) if e.kind() == std::io::ErrorKind::InvalidData => {
                Err(LogError::Corrupt("hash tile"))
            }
            Err(e) => Err(e.into()),
        }
    };

    for n in 0..checkpoint.size().div_ceil(BUNDLE_LEN) {
        let width = bundle_width(&checkpoint, n);
        let base = n * BUNDLE_LEN;
        visit_bundle(dir, n, width, |offset, entry| {
            let index = base + u64::from(offset);
            f(index, entry);
            subtrees.push(leaf_hash(entry, origin)?, |height, hash| {
                if height % u32::from(TlogTile::HEIGHT) == 0 {
                    let level = (height / u32::from(TlogTile::HEIGHT)) as u8;
                    let tile = tiles.entry(level).or_default();
                    tile.extend(hash.0);
                    if tile.len() == TlogTile::FULL_WIDTH as usize * HASH_SIZE {
                        check_tile(level, (index >> height) / BUNDLE_LEN, tile)?;
                        tile.clear();
                    }
                }
                Ok(())
            })
        })?;
    }

    if subtrees.root() != *checkpoint.hash() {
        return Err(LogError::Corrupt("entries don't match the checkpoint"));
    }
    for (level, tile) in tiles.iter().filter(|(_, tile)| !tile.is_empty()) {
        let nodes = checkpoint.size() >> (level * TlogTile::HEIGHT);
        check_tile(*level, nodes / BUNDLE_LEN, tile)?;
    }
    Ok(checkpoint)
}
