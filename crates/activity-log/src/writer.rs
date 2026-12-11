use crate::tiles::{
    DirTiles, append_encoded_entries, bundle_path, create_dir_durably, encode_bundle,
    parse_bundle_prefix, read_bundle_raw, write_durably, write_file_and_rename,
};
use crate::{LogError, leaf_hash};
use activity_core::entry::MAX_ENTRY_LEN;
use activity_core::note::{MlDsa87NoteSigner, sign_checkpoint};
use std::cell::RefCell;
use std::collections::{BTreeSet, HashMap};
use std::fs::{self, File, TryLockError};
use std::ops::Range;
use std::path::{Path, PathBuf};
use tlog_checkpoint::CheckpointText;
use tlog_core::{
    EMPTY_HASH, Hash, HashReader, TlogError, stored_hash_index, stored_hashes_for_record_hash,
    tree_hash,
};
use tlog_tiles::{TileHashReader, TlogTile};

/// The only writer of a log directory.
pub struct LogWriter {
    dir: PathBuf,
    origin: String,
    signer: MlDsa87NoteSigner,
    /// Cached verified checkpoint from the last successful open/append.
    /// Cleared before any write so a failed append always reloads from disk.
    last_checkpoint: Option<CheckpointText>,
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
        let mut writer = Self {
            dir: dir.into(),
            origin: origin.into(),
            signer,
            last_checkpoint: None,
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
        let hashes = Hashes::new(&checkpoint, &tiles, 0);
        if tree_hash(checkpoint.size(), &hashes)? != *checkpoint.hash() {
            return Err(LogError::Corrupt("checkpoint hash doesn't match tree"));
        }
        writer.last_checkpoint = Some(checkpoint);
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
        // Take the cached checkpoint so any error below forces a verified disk reload next time.
        let checkpoint = match self.last_checkpoint.take() {
            Some(cp) => cp,
            None => self.checkpoint()?,
        };
        let old_size = checkpoint.size();
        let new_size = old_size + entries.len() as u64;
        if entries.is_empty() {
            self.last_checkpoint = Some(checkpoint);
            return Ok(old_size..new_size);
        }

        let tiles = DirTiles::new(&self.dir);
        let hashes = Hashes::new(&checkpoint, &tiles, entries.len());
        for (index, entry) in (old_size..).zip(entries) {
            let new =
                stored_hashes_for_record_hash(index, leaf_hash(entry, &self.origin)?, &hashes)?;
            let mut known = hashes.known.borrow_mut();
            known.extend((stored_hash_index(0, index)..).zip(new));
        }

        let mut dirty_dirs = BTreeSet::new();
        self.write_bundles(old_size, entries, &hashes, &mut dirty_dirs)?;
        let new_tiles = TlogTile::new_tiles(old_size, new_size);
        for tile in &new_tiles {
            let dir =
                write_file_and_rename(&self.dir.join(tile.path()), &tile.read_data(&hashes)?)?;
            dirty_dirs.insert(dir);
        }
        for dir in dirty_dirs {
            File::open(dir)?.sync_all()?;
        }
        let new_checkpoint = self.write_checkpoint(new_size, tree_hash(new_size, &hashes)?)?;
        self.last_checkpoint = Some(new_checkpoint);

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
        dirty_dirs: &mut BTreeSet<PathBuf>,
    ) -> Result<(), LogError> {
        let full = u64::from(TlogTile::FULL_WIDTH);
        let full_usize = TlogTile::FULL_WIDTH as usize;
        let mut n = old_size / full;
        let partial_width = (old_size % full) as u32;
        let mut remaining = entries;

        if partial_width > 0 {
            let mut raw = read_bundle_raw(&self.dir, n, partial_width)?;
            let prefix_len = {
                let (existing, prefix_len) = parse_bundle_prefix(&raw, partial_width)?;
                let base = n * full;
                let leaf_indexes: Vec<u64> = (base..base + u64::from(partial_width))
                    .map(|idx| stored_hash_index(0, idx))
                    .collect();
                let expected_hashes = hashes.read_hashes(&leaf_indexes)?;
                for (entry, expected) in existing.iter().zip(expected_hashes) {
                    if leaf_hash(entry, &self.origin)? != expected {
                        return Err(LogError::Corrupt("entry bundle"));
                    }
                }
                prefix_len
            };
            raw.truncate(prefix_len);

            let take = remaining.len().min(full_usize - partial_width as usize);
            let (head, tail) = remaining.split_at(take);
            append_encoded_entries(&mut raw, head)?;
            let path = bundle_path(n, partial_width + take as u32);
            let dir = write_file_and_rename(&self.dir.join(path), &raw)?;
            dirty_dirs.insert(dir);
            remaining = tail;
            n += 1;
        }

        for chunk in remaining.chunks(full_usize) {
            let path = bundle_path(n, chunk.len() as u32);
            let dir = write_file_and_rename(&self.dir.join(path), &encode_bundle(chunk)?)?;
            dirty_dirs.insert(dir);
            n += 1;
        }
        Ok(())
    }

    fn checkpoint(&self) -> Result<CheckpointText, LogError> {
        crate::read_checkpoint(&self.dir, &self.origin, &self.signer.verifier())
    }

    fn write_checkpoint(&self, size: u64, root: Hash) -> Result<CheckpointText, LogError> {
        let text = CheckpointText::new(&self.origin, size, root, &[])?;
        let note = sign_checkpoint(&text, &self.signer)?;
        write_durably(&self.dir.join("checkpoint"), &note)?;
        Ok(text)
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
    fn new(checkpoint: &CheckpointText, tiles: &'a DirTiles, new_entries: usize) -> Self {
        Self {
            known: RefCell::new(HashMap::with_capacity(new_entries * 2 + 256)),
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
