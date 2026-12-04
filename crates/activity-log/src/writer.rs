use crate::LogError;
use crate::tiles::{
    DirTiles, bundle_path, create_dir_durably, encode_bundle, read_bundle, write_durably,
};
use activity_core::entry::MAX_ENTRY_LEN;
use activity_core::note::{MlDsa87NoteSigner, sign_checkpoint};
use std::cell::RefCell;
use std::collections::HashMap;
use std::fs::{self, File, TryLockError};
use std::ops::Range;
use std::path::{Path, PathBuf};
use tlog_checkpoint::CheckpointText;
use tlog_core::{
    EMPTY_HASH, Hash, HashReader, TlogError, record_hash, stored_hash_index, stored_hashes,
    tree_hash,
};
use tlog_tiles::{TileHashReader, TlogTile};

/// The only writer of a log directory.
pub struct LogWriter {
    dir: PathBuf,
    origin: String,
    signer: MlDsa87NoteSigner,
    _lock: File,
}

impl LogWriter {
    /// Opens a log, or creates one if the directory has none.
    ///
    /// # Errors
    ///
    /// Returns an error if another writer has the log open, or if its checkpoint or the tiles
    /// needed to extend it are invalid.
    pub fn open(dir: &Path, origin: &str, signer: MlDsa87NoteSigner) -> Result<Self, LogError> {
        let dir = &std::path::absolute(dir)?;
        create_dir_durably(dir)?;
        let lock = File::create(dir.join("writer.lock"))?;
        lock.try_lock().map_err(|e| match e {
            TryLockError::WouldBlock => LogError::Locked,
            TryLockError::Error(e) => LogError::Io(e),
        })?;
        let writer = Self {
            dir: dir.into(),
            origin: origin.into(),
            signer,
            _lock: lock,
        };
        // An earlier run may have stopped before its last checkpoint was durable.
        File::open(dir)?.sync_all()?;
        if !dir.join("checkpoint").try_exists()? {
            if dir.join("tile").try_exists()? {
                return Err(LogError::MissingCheckpoint);
            }
            writer.write_checkpoint(0, EMPTY_HASH)?;
        }
        let checkpoint = writer.checkpoint()?;
        let tiles = DirTiles::new(dir);
        let hashes = Hashes::new(&checkpoint, &tiles);
        tree_hash(checkpoint.size(), &hashes)?;
        Ok(writer)
    }

    /// Appends entries and returns their indexes. They're durable and covered by a signed
    /// checkpoint when this returns.
    ///
    /// # Errors
    ///
    /// If this fails, the entries may still be in the log. Check with [`Self::entries_from`] before
    /// trying again.
    pub fn append(&mut self, entries: &[Vec<u8>]) -> Result<Range<u64>, LogError> {
        if entries.iter().any(|e| e.len() > MAX_ENTRY_LEN) {
            return Err(LogError::EntryTooLarge);
        }
        // An earlier append may have failed partway, so start from the checkpoint on disk.
        let checkpoint = self.checkpoint()?;
        let old_size = checkpoint.size();
        let new_size = old_size + entries.len() as u64;
        if entries.is_empty() {
            return Ok(old_size..new_size);
        }

        let tiles = DirTiles::new(&self.dir);
        let hashes = Hashes::new(&checkpoint, &tiles);
        for (index, entry) in (old_size..).zip(entries) {
            let new = stored_hashes(index, entry, &hashes)?;
            let mut known = hashes.known.borrow_mut();
            known.extend((stored_hash_index(0, index)..).zip(new));
        }

        self.write_bundles(old_size, entries, &hashes)?;
        let new_tiles = TlogTile::new_tiles(old_size, new_size);
        for tile in &new_tiles {
            write_durably(&self.dir.join(tile.path()), &tile.read_data(&hashes)?)?;
        }
        self.write_checkpoint(new_size, tree_hash(new_size, &hashes)?)?;

        for tile in new_tiles
            .iter()
            .filter(|t| t.width() == TlogTile::FULL_WIDTH)
        {
            self.remove_partials(&tile.path());
            if tile.level() == 0 {
                self.remove_partials(&bundle_path(tile.level_index(), TlogTile::FULL_WIDTH));
            }
        }
        Ok(old_size..new_size)
    }

    /// Reads the entries from index `start` on, after making sure they're durable.
    ///
    /// # Errors
    ///
    /// Returns an error if they can't be read or made durable.
    pub fn entries_from(&self, start: u64) -> Result<Vec<Vec<u8>>, LogError> {
        File::open(&self.dir)?.sync_all()?;
        let checkpoint = self.checkpoint()?;
        (start..checkpoint.size())
            .map(|index| crate::read_entry(&self.dir, &checkpoint, index))
            .collect()
    }

    /// The log's origin name.
    #[must_use]
    pub fn origin(&self) -> &str {
        &self.origin
    }

    /// Runs [`crate::replay()`] on this log.
    ///
    /// # Errors
    ///
    /// Returns an error if the log is corrupt.
    pub fn replay(&self, f: impl FnMut(u64, &[u8])) -> Result<CheckpointText, LogError> {
        crate::replay(&self.dir, &self.origin, &self.signer.verifier(), f)
    }

    fn write_bundles(
        &self,
        old_size: u64,
        entries: &[Vec<u8>],
        hashes: &Hashes,
    ) -> Result<(), LogError> {
        let full = u64::from(TlogTile::FULL_WIDTH);
        let first = old_size / full;
        let partial_width = (old_size % full) as u32;
        let mut bundle = Vec::new();
        if partial_width > 0 {
            bundle = read_bundle(&self.dir, first, partial_width)?;
            for (index, entry) in (first * full..).zip(&bundle) {
                if hashes.read_hashes(&[stored_hash_index(0, index)])? != [record_hash(entry)] {
                    return Err(LogError::Corrupt("entry bundle"));
                }
            }
        }
        bundle.extend_from_slice(entries);
        for (n, entries) in (first..).zip(bundle.chunks(TlogTile::FULL_WIDTH as usize)) {
            let path = bundle_path(n, entries.len() as u32);
            write_durably(&self.dir.join(path), &encode_bundle(entries)?)?;
        }
        Ok(())
    }

    fn checkpoint(&self) -> Result<CheckpointText, LogError> {
        crate::read_checkpoint(&self.dir, &self.origin, &self.signer.verifier())
    }

    fn write_checkpoint(&self, size: u64, root: Hash) -> Result<(), LogError> {
        let text = CheckpointText::new(&self.origin, size, root, &[])?;
        let note = sign_checkpoint(&text, &self.signer)?;
        Ok(write_durably(&self.dir.join("checkpoint"), &note)?)
    }

    /// Deletes the partial versions of a full tile. Leftovers only cost space, so errors don't
    /// matter.
    fn remove_partials(&self, full_path: &str) {
        let _ = fs::remove_dir_all(self.dir.join(format!("{full_path}.p")));
    }
}

/// Reads tree hashes: new ones from memory, existing ones from tiles checked against the
/// checkpoint.
struct Hashes<'a> {
    known: RefCell<HashMap<u64, Hash>>,
    tiles: TileHashReader<'a>,
}

impl<'a> Hashes<'a> {
    fn new(checkpoint: &CheckpointText, tiles: &'a DirTiles) -> Self {
        Self {
            known: RefCell::default(),
            tiles: TileHashReader::new(checkpoint.size(), *checkpoint.hash(), tiles),
        }
    }
}

impl HashReader for Hashes<'_> {
    fn read_hashes(&self, indexes: &[u64]) -> Result<Vec<Hash>, TlogError> {
        let mut known = self.known.borrow_mut();
        let missing: Vec<u64> = indexes
            .iter()
            .copied()
            .filter(|i| !known.contains_key(i))
            .collect();
        // TileHashReader panics on an empty tree.
        if !missing.is_empty() {
            known.extend(
                missing
                    .iter()
                    .copied()
                    .zip(self.tiles.read_hashes(&missing)?),
            );
        }
        indexes
            .iter()
            .map(|i| known.get(i).copied().ok_or(TlogError::IndexesNotInTree))
            .collect()
    }
}
