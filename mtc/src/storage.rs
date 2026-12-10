//! The mirror's data directory.
//!
//! ```text
//! <dir>/lock                advisory lock: one process per directory
//! <dir>/pending-checkpoint  the CA-signed pending checkpoint (signed note)
//! <dir>/next-entry          stored-entry frontier: "<size>\n<base64 root>\n"
//! <dir>/checkpoint          the published checkpoint: CA and mirror signatures
//! <dir>/tile/...            tlog-tiles hash tiles and entry bundles
//! ```
//!
//! Every file is replaced durably: a uniquely named temporary file is written
//! and synced, renamed over the target, and the directory is synced. Tiles are
//! written before the frontier that covers them, and the frontier before any
//! checkpoint at that size, so a crash never leaves a published checkpoint
//! without its tiles.
//!
//! Tile reads used to extend the tree are authenticated against the frontier
//! root with [`TileHashReader`], so a damaged tile is reported as a storage
//! fault instead of being extended or blamed on the client.

use std::cell::RefCell;
use std::collections::HashMap;
use std::fs::{self, File, OpenOptions};
use std::io::{self, ErrorKind, Write as _};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use tlog_core::{
    EMPTY_HASH, HASH_SIZE, Hash, HashReader, TlogError, record_hash, stored_hash_count,
    stored_hash_index, stored_hashes_for_record_hash, tree_hash, tree_hash_indexes,
};
use tlog_tiles::{PathElem, Tile, TileHashReader, TileReader, TlogTile};

const LOCK_FILE: &str = "lock";
const PENDING_FILE: &str = "pending-checkpoint";
const FRONTIER_FILE: &str = "next-entry";
const CHECKPOINT_FILE: &str = "checkpoint";

/// Entries per full tile and per entry bundle.
const TILE_WIDTH: u64 = TlogTile::FULL_WIDTH as u64;

static TMP_COUNTER: AtomicU64 = AtomicU64::new(0);

/// A storage operation failed.
#[derive(Debug, thiserror::Error)]
pub enum StorageError {
    /// Reading or writing a file failed.
    #[error("{path}: {source}")]
    Io {
        /// The file or directory.
        path: PathBuf,
        /// The underlying error.
        source: io::Error,
    },
    /// Another process holds the data directory.
    #[error("{0} is in use by another process")]
    Locked(PathBuf),
    /// Stored data does not match the tree it belongs to.
    #[error("corrupt storage: {0}")]
    Corrupt(String),
    /// A Merkle tree computation failed.
    #[error("tree: {0}")]
    Tree(#[from] TlogError),
}

fn io_error(path: &Path, source: io::Error) -> StorageError {
    StorageError::Io {
        path: path.to_path_buf(),
        source,
    }
}

/// The size and root hash of the entries the mirror has durably stored.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct Frontier {
    /// Number of stored entries.
    pub size: u64,
    /// Merkle tree hash of those entries.
    pub hash: Hash,
}

impl Frontier {
    /// The empty tree.
    pub const EMPTY: Self = Self {
        size: 0,
        hash: EMPTY_HASH,
    };

    fn encode(&self) -> Vec<u8> {
        format!("{}\n{}\n", self.size, self.hash).into_bytes()
    }

    fn decode(bytes: &[u8]) -> Option<Self> {
        let text = std::str::from_utf8(bytes).ok()?;
        let mut lines = text.strip_suffix('\n')?.split('\n');
        let size = lines.next()?.parse().ok()?;
        let hash = Hash::parse_hash(lines.next()?).ok()?;
        lines.next().is_none().then_some(Self { size, hash })
    }
}

/// The locked data directory.
pub struct Storage {
    root: PathBuf,
    _lock: File,
}

impl Storage {
    /// Opens (creating if needed, mode `0700` on Unix) and locks `root`.
    ///
    /// # Errors
    ///
    /// Fails if the directory can't be created or another process holds it.
    pub fn open(root: &Path) -> Result<Self, StorageError> {
        let mut builder = fs::DirBuilder::new();
        builder.recursive(true);
        #[cfg(unix)]
        std::os::unix::fs::DirBuilderExt::mode(&mut builder, 0o700);
        builder.create(root).map_err(|e| io_error(root, e))?;
        let lock_path = root.join(LOCK_FILE);
        let lock = OpenOptions::new()
            .create(true)
            .truncate(false)
            .write(true)
            .open(&lock_path)
            .map_err(|e| io_error(&lock_path, e))?;
        lock.try_lock()
            .map_err(|_| StorageError::Locked(root.to_path_buf()))?;
        Ok(Self {
            root: root.to_path_buf(),
            _lock: lock,
        })
    }

    /// The pending checkpoint note, if any.
    ///
    /// # Errors
    ///
    /// Fails on I/O errors other than a missing file.
    pub fn read_pending(&self) -> Result<Option<Vec<u8>>, StorageError> {
        self.read_optional(Path::new(PENDING_FILE))
    }

    /// Durably replaces the pending checkpoint note.
    ///
    /// # Errors
    ///
    /// Fails on I/O errors.
    pub fn write_pending(&self, note: &[u8]) -> Result<(), StorageError> {
        self.write_durably(Path::new(PENDING_FILE), note)
    }

    /// The published checkpoint note, if any.
    ///
    /// # Errors
    ///
    /// Fails on I/O errors other than a missing file.
    pub fn read_checkpoint(&self) -> Result<Option<Vec<u8>>, StorageError> {
        self.read_optional(Path::new(CHECKPOINT_FILE))
    }

    /// Durably replaces the published checkpoint note.
    ///
    /// # Errors
    ///
    /// Fails on I/O errors.
    pub fn write_checkpoint(&self, note: &[u8]) -> Result<(), StorageError> {
        self.write_durably(Path::new(CHECKPOINT_FILE), note)
    }

    /// The persisted-entry frontier. An absent file is the empty tree.
    ///
    /// # Errors
    ///
    /// Fails on I/O errors or a malformed file.
    pub fn read_frontier(&self) -> Result<Frontier, StorageError> {
        match self.read_optional(Path::new(FRONTIER_FILE))? {
            None => Ok(Frontier::EMPTY),
            Some(bytes) => Frontier::decode(&bytes)
                .ok_or_else(|| StorageError::Corrupt(format!("malformed {FRONTIER_FILE}"))),
        }
    }

    /// A published tile or entry bundle by its tlog-tiles path, such as
    /// `tile/0/000.p/3` or `tile/entries/000`.
    ///
    /// Returns `None` for a malformed or non-canonical path, or a tile that
    /// was never written.
    ///
    /// # Errors
    ///
    /// Fails on I/O errors other than a missing file.
    pub fn read_tile_path(&self, path: &str) -> Result<Option<Vec<u8>>, StorageError> {
        // `from_path` only accepts the canonical encoding of a height-8 tile,
        // so the path has no `..`, empty or other surprising components.
        if Tile::from_path(path, false, PathElem::Entries).is_err() {
            return Ok(None);
        }
        self.read_optional(Path::new(path))
    }

    /// Verifies that the stored tiles hash to `frontier`.
    ///
    /// # Errors
    ///
    /// Fails if a tile is missing or does not authenticate.
    pub fn verify_frontier(&self, frontier: Frontier) -> Result<(), StorageError> {
        if frontier.size == 0 {
            return if frontier.hash == EMPTY_HASH {
                Ok(())
            } else {
                Err(StorageError::Corrupt(
                    "empty tree with a non-empty hash".into(),
                ))
            };
        }
        let tiles = DiskTiles::new(self);
        TileHashReader::new(frontier.size, frontier.hash, &tiles)
            .read_hashes(&tree_hash_indexes(frontier.size)?)
            .map(|_| ())
            .map_err(|e| StorageError::Corrupt(format!("tiles at size {}: {e}", frontier.size)))
    }

    /// The root hash of the first `size` stored entries, authenticated
    /// against `frontier`.
    ///
    /// # Errors
    ///
    /// Fails if `size` exceeds the frontier or the tiles don't authenticate.
    pub fn tree_hash_at(&self, frontier: Frontier, size: u64) -> Result<Hash, StorageError> {
        if size > frontier.size {
            return Err(StorageError::Corrupt(format!(
                "size {size} is past the stored {}",
                frontier.size
            )));
        }
        if size == frontier.size {
            return Ok(frontier.hash);
        }
        let tiles = DiskTiles::new(self);
        Ok(tree_hash(
            size,
            &TileHashReader::new(frontier.size, frontier.hash, &tiles),
        )?)
    }

    /// Reads the stored leaves `[start, start + count)`, which must lie in
    /// one entry bundle and below the frontier, and authenticates each one
    /// against the frontier root.
    ///
    /// # Errors
    ///
    /// Fails if the bundle is missing, malformed or doesn't authenticate.
    pub fn read_leaves(
        &self,
        frontier: Frontier,
        start: u64,
        count: u64,
    ) -> Result<Vec<Vec<u8>>, StorageError> {
        let bundle = start / TILE_WIDTH;
        let end = start
            .checked_add(count)
            .filter(|end| *end <= frontier.size && (*end - bundle * TILE_WIDTH) <= TILE_WIDTH);
        if end.is_none() {
            return Err(StorageError::Corrupt(format!(
                "leaves [{start}, +{count}) are not in one stored bundle"
            )));
        }
        let mut leaves = self.read_bundle(frontier, bundle)?;
        let skip = usize::try_from(start - bundle * TILE_WIDTH).map_err(|_| overflow())?;
        let take = usize::try_from(count).map_err(|_| overflow())?;
        leaves.drain(..skip);
        leaves.truncate(take);
        Ok(leaves)
    }

    /// Computes the tiles that append `entries` to the stored tree at
    /// `frontier`, without writing anything.
    ///
    /// # Errors
    ///
    /// Fails if the stored tiles or bundle don't authenticate.
    pub fn prepare_append(
        &self,
        frontier: Frontier,
        entries: &[Vec<u8>],
    ) -> Result<Append, StorageError> {
        let disk = DiskTiles::new(self);
        let stored = TileHashReader::new(frontier.size, frontier.hash, &disk);
        let mut new_hashes = NewHashes {
            stored_count: stored_hash_count(frontier.size)?,
            stored: &stored,
            new: HashMap::new(),
        };
        let added = u64::try_from(entries.len()).map_err(|_| overflow())?;
        let size = frontier.size.checked_add(added).ok_or_else(overflow)?;
        let mut next_index = stored_hash_index(0, frontier.size);
        for (leaf, entry) in (frontier.size..size).zip(entries) {
            for hash in stored_hashes_for_record_hash(leaf, record_hash(entry), &new_hashes)? {
                new_hashes.new.insert(next_index, hash);
                next_index += 1;
            }
        }
        let hash = tree_hash(size, &new_hashes)?;

        let mut files = Vec::new();
        for tile in TlogTile::new_tiles(frontier.size, size) {
            files.push((tile.path(), tile.read_data(&new_hashes)?));
            if tile.level() != 0 {
                continue;
            }
            let first = tile.level_index() * TILE_WIDTH;
            let mut bundle = Vec::new();
            if first < frontier.size {
                for leaf in self.read_bundle(frontier, tile.level_index())? {
                    append_entry(&mut bundle, &leaf)?;
                }
            }
            let from = usize::try_from(first.max(frontier.size) - frontier.size)
                .map_err(|_| overflow())?;
            let to = usize::try_from(first + u64::from(tile.width()) - frontier.size)
                .map_err(|_| overflow())?;
            for entry in entries.get(from..to).ok_or_else(overflow)? {
                append_entry(&mut bundle, entry)?;
            }
            files.push((tile.with_data_path(PathElem::Entries).path(), bundle));
        }
        Ok(Append {
            frontier: Frontier { size, hash },
            files,
        })
    }

    /// Durably writes the tiles of `append`, then the new frontier.
    ///
    /// # Errors
    ///
    /// Fails on I/O errors. A failure leaves the old frontier in place.
    pub fn commit_append(&self, append: &Append) -> Result<(), StorageError> {
        for (path, data) in &append.files {
            self.write_durably(Path::new(path), data)?;
        }
        self.write_durably(Path::new(FRONTIER_FILE), &append.frontier.encode())
    }

    /// Reads and authenticates the whole entry bundle `bundle` as stored at
    /// `frontier`.
    fn read_bundle(&self, frontier: Frontier, bundle: u64) -> Result<Vec<Vec<u8>>, StorageError> {
        let first = bundle * TILE_WIDTH;
        if first >= frontier.size {
            return Err(StorageError::Corrupt(format!(
                "bundle {bundle} is not stored"
            )));
        }
        let width = (frontier.size - first).min(TILE_WIDTH);
        let tile = TlogTile::new(
            0,
            bundle,
            u32::try_from(width).map_err(|_| overflow())?,
            None,
        )
        .with_data_path(PathElem::Entries);
        let path = tile.path();
        let bytes = self
            .read_optional(Path::new(&path))?
            .ok_or_else(|| StorageError::Corrupt(format!("{path} is missing")))?;
        let leaves = parse_bundle(&bytes, width)
            .ok_or_else(|| StorageError::Corrupt(format!("{path} is malformed")))?;
        let indexes: Vec<u64> = (first..first + width)
            .map(|leaf| stored_hash_index(0, leaf))
            .collect();
        let disk = DiskTiles::new(self);
        let want =
            TileHashReader::new(frontier.size, frontier.hash, &disk).read_hashes(&indexes)?;
        if leaves
            .iter()
            .zip(&want)
            .any(|(leaf, hash)| record_hash(leaf) != *hash)
        {
            return Err(StorageError::Corrupt(format!(
                "{path} does not match its hash tile"
            )));
        }
        Ok(leaves)
    }

    fn read_optional(&self, relative: &Path) -> Result<Option<Vec<u8>>, StorageError> {
        let path = self.root.join(relative);
        match fs::read(&path) {
            Ok(bytes) => Ok(Some(bytes)),
            Err(e) if e.kind() == ErrorKind::NotFound => Ok(None),
            Err(e) => Err(io_error(&path, e)),
        }
    }

    /// Writes `data` to a synced temporary file, renames it over `relative`
    /// and syncs the directory.
    fn write_durably(&self, relative: &Path, data: &[u8]) -> Result<(), StorageError> {
        let path = self.root.join(relative);
        let parent = path
            .parent()
            .ok_or_else(|| io_error(&path, ErrorKind::InvalidInput.into()))?;
        create_dir_durably(parent).map_err(|e| io_error(parent, e))?;
        let mut tmp = path.as_os_str().to_owned();
        tmp.push(format!(
            ".tmp.{}.{}",
            std::process::id(),
            TMP_COUNTER.fetch_add(1, Ordering::Relaxed)
        ));
        let tmp = PathBuf::from(tmp);
        let written = (|| {
            let mut file = OpenOptions::new().write(true).create_new(true).open(&tmp)?;
            file.write_all(data)?;
            file.sync_all()?;
            drop(file);
            fs::rename(&tmp, &path)
        })();
        if let Err(e) = written {
            let _ = fs::remove_file(&tmp);
            return Err(io_error(&path, e));
        }
        File::open(parent)
            .and_then(|dir| dir.sync_all())
            .map_err(|e| io_error(parent, e))
    }
}

/// Tiles and bundles that extend the stored tree, ready to be committed.
pub struct Append {
    /// The frontier after the append.
    pub frontier: Frontier,
    files: Vec<(String, Vec<u8>)>,
}

fn create_dir_durably(dir: &Path) -> io::Result<()> {
    if dir.is_dir() {
        return Ok(());
    }
    let parent = dir.parent().ok_or(ErrorKind::InvalidInput)?;
    create_dir_durably(parent)?;
    match fs::create_dir(dir) {
        Ok(()) => {}
        Err(e) if e.kind() == ErrorKind::AlreadyExists => {}
        Err(e) => return Err(e),
    }
    File::open(parent)?.sync_all()
}

fn overflow() -> StorageError {
    StorageError::Corrupt("index overflow".into())
}

/// Appends a tlog-tiles bundle entry: big-endian `u16` length, then the bytes.
fn append_entry(out: &mut Vec<u8>, entry: &[u8]) -> Result<(), StorageError> {
    let len = u16::try_from(entry.len())
        .map_err(|_| StorageError::Corrupt("entry longer than 65535 bytes".into()))?;
    out.extend_from_slice(&len.to_be_bytes());
    out.extend_from_slice(entry);
    Ok(())
}

/// Splits a bundle into exactly `count` entries with no trailing bytes.
fn parse_bundle(mut bytes: &[u8], count: u64) -> Option<Vec<Vec<u8>>> {
    let mut leaves = Vec::new();
    for _ in 0..count {
        let (len, rest) = bytes.split_first_chunk::<2>()?;
        let len = usize::from(u16::from_be_bytes(*len));
        let (leaf, rest) = rest.split_at_checked(len)?;
        leaves.push(leaf.to_vec());
        bytes = rest;
    }
    bytes.is_empty().then_some(leaves)
}

/// Reads hash tiles from the data directory, caching them for one operation.
///
/// Callers wrap this in a [`TileHashReader`], which authenticates every tile
/// against the tree root before using it.
struct DiskTiles<'a> {
    storage: &'a Storage,
    cache: RefCell<HashMap<TlogTile, Vec<u8>>>,
}

impl<'a> DiskTiles<'a> {
    fn new(storage: &'a Storage) -> Self {
        Self {
            storage,
            cache: RefCell::new(HashMap::new()),
        }
    }
}

impl TileReader for DiskTiles<'_> {
    fn height(&self) -> u8 {
        TlogTile::HEIGHT
    }

    fn read_tiles(&self, tiles: &[Tile]) -> Result<Vec<Vec<u8>>, TlogError> {
        let mut out = Vec::with_capacity(tiles.len());
        for tile in tiles {
            if tile.height() != TlogTile::HEIGHT || tile.is_data() {
                return Err(TlogError::InvalidTile);
            }
            let tile = TlogTile::new(tile.level(), tile.level_index(), tile.width(), None);
            if let Some(data) = self.cache.borrow().get(&tile) {
                out.push(data.clone());
                continue;
            }
            let data = self
                .storage
                .read_optional(Path::new(&tile.path()))
                .ok()
                .flatten()
                .filter(|data| data.len() == tile.width() as usize * HASH_SIZE)
                .ok_or(TlogError::InvalidTile)?;
            self.cache.borrow_mut().insert(tile, data.clone());
            out.push(data);
        }
        Ok(out)
    }

    fn save_tiles(&self, _tiles: &[Tile], _data: &[Vec<u8>]) {}
}

/// Stored hashes of a tree being extended: those below `stored_count` come
/// from the authenticated stored tiles, the rest from `new`.
struct NewHashes<'a> {
    stored_count: u64,
    stored: &'a TileHashReader<'a>,
    new: HashMap<u64, Hash>,
}

impl HashReader for NewHashes<'_> {
    fn read_hashes(&self, indexes: &[u64]) -> Result<Vec<Hash>, TlogError> {
        let old: Vec<u64> = indexes
            .iter()
            .copied()
            .filter(|index| *index < self.stored_count)
            .collect();
        let mut old = if old.is_empty() {
            Vec::new()
        } else {
            self.stored.read_hashes(&old)?
        }
        .into_iter();
        indexes
            .iter()
            .map(|index| {
                if *index < self.stored_count {
                    old.next().ok_or(TlogError::BadMath)
                } else {
                    self.new
                        .get(index)
                        .copied()
                        .ok_or(TlogError::IndexesNotInTree)
                }
            })
            .collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn entry(i: u64) -> Vec<u8> {
        format!("entry {i}").into_bytes()
    }

    /// Appends in uneven batches across tile boundaries and checks the root,
    /// the leaves and the hash tiles against a one-shot computation.
    #[test]
    fn appends_match_one_shot_tree() {
        let dir = tempfile::tempdir().unwrap();
        let storage = Storage::open(dir.path()).unwrap();
        let all: Vec<Vec<u8>> = (0..600).map(entry).collect();
        let mut frontier = Frontier::EMPTY;
        for batch in [1usize, 2, 250, 3, 1, 300, 43] {
            let from = usize::try_from(frontier.size).unwrap();
            let append = storage
                .prepare_append(frontier, &all[from..from + batch])
                .unwrap();
            storage.commit_append(&append).unwrap();
            frontier = append.frontier;
            assert_eq!(storage.read_frontier().unwrap(), frontier);
            storage.verify_frontier(frontier).unwrap();
        }
        assert_eq!(frontier.size, 600);

        let fresh_dir = tempfile::tempdir().unwrap();
        let fresh = Storage::open(fresh_dir.path()).unwrap();
        let one_shot = fresh.prepare_append(Frontier::EMPTY, &all).unwrap();
        assert_eq!(one_shot.frontier, frontier);
        for (path, data) in &one_shot.files {
            assert_eq!(storage.read_tile_path(path).unwrap().as_ref(), Some(data));
        }
        assert_eq!(
            storage.tree_hash_at(frontier, 300).unwrap(),
            fresh
                .prepare_append(Frontier::EMPTY, &all[..300])
                .unwrap()
                .frontier
                .hash
        );
        assert_eq!(
            storage.read_leaves(frontier, 512, 3).unwrap(),
            all[512..515]
        );
    }

    #[test]
    fn damaged_tiles_fail_closed() {
        let dir = tempfile::tempdir().unwrap();
        let storage = Storage::open(dir.path()).unwrap();
        let entries: Vec<Vec<u8>> = (0..5).map(entry).collect();
        let append = storage.prepare_append(Frontier::EMPTY, &entries).unwrap();
        storage.commit_append(&append).unwrap();
        let frontier = append.frontier;

        fs::write(dir.path().join("tile/entries/000.p/5"), b"\x00\x01x").unwrap();
        assert!(storage.read_leaves(frontier, 0, 2).is_err());

        let mut tile = fs::read(dir.path().join("tile/0/000.p/5")).unwrap();
        tile[0] ^= 1;
        fs::write(dir.path().join("tile/0/000.p/5"), tile).unwrap();
        assert!(storage.verify_frontier(frontier).is_err());
        assert!(storage.prepare_append(frontier, &[entry(5)]).is_err());
    }

    #[test]
    fn second_process_is_refused() {
        let dir = tempfile::tempdir().unwrap();
        let _first = Storage::open(dir.path()).unwrap();
        assert!(matches!(
            Storage::open(dir.path()),
            Err(StorageError::Locked(_))
        ));
    }

    #[test]
    fn tile_paths_must_be_canonical() {
        let dir = tempfile::tempdir().unwrap();
        let storage = Storage::open(dir.path()).unwrap();
        for path in [
            "tile/../lock",
            "tile/0/0",
            "lock",
            "tile/0/000/",
            "tile/entries/x000",
        ] {
            assert_eq!(storage.read_tile_path(path).unwrap(), None, "{path}");
        }
    }
}
