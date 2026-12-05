//! Reading and writing tile files.

use crate::LogError;
use std::fs::{self, File};
use std::io::{self, ErrorKind, Write};
use std::path::{Path, PathBuf};
use tlog_core::{HASH_SIZE, TlogError};
use tlog_tiles::{PathElem, Tile, TileReader, TlogTile};

/// Reads hash tiles from a log directory.
///
/// These come straight from disk, so always verify proofs built from them.
pub struct DirTiles {
    dir: PathBuf,
}

impl DirTiles {
    #[must_use]
    pub fn new(dir: &Path) -> Self {
        Self { dir: dir.into() }
    }
}

impl TileReader for DirTiles {
    fn height(&self) -> u8 {
        TlogTile::HEIGHT
    }

    fn read_tiles(&self, tiles: &[Tile]) -> Result<Vec<Vec<u8>>, TlogError> {
        tiles
            .iter()
            .map(|tile| {
                read_hash_tile(&self.dir, tile.level(), tile.level_index(), tile.width())
                    .map_err(|e| TlogError::ConditionNotMet(e.to_string()))
            })
            .collect()
    }

    fn save_tiles(&self, _tiles: &[Tile], _data: &[Vec<u8>]) {}
}

/// Reads the first `width` hashes of a tile.
pub(crate) fn read_hash_tile(dir: &Path, level: u8, n: u64, width: u32) -> io::Result<Vec<u8>> {
    let path = |width| TlogTile::new(level, n, width, None).path();
    let expected_partial = width as usize * HASH_SIZE;
    let expected_full = TlogTile::FULL_WIDTH as usize * HASH_SIZE;
    let (mut data, expected) = match fs::read(dir.join(path(width))) {
        Ok(data) => (data, expected_partial),
        Err(e) if e.kind() == ErrorKind::NotFound && width < TlogTile::FULL_WIDTH => (
            fs::read(dir.join(path(TlogTile::FULL_WIDTH)))?,
            expected_full,
        ),
        Err(e) => return Err(e),
    };
    if data.len() != expected {
        return Err(io::Error::new(
            ErrorKind::InvalidData,
            "unexpected hash tile length",
        ));
    }
    data.truncate(expected_partial);
    Ok(data)
}

/// Reads a partial tile, or the full tile that replaced it. Both start with the same items.
fn read_tile(dir: &Path, partial: &str, full: &str) -> io::Result<Vec<u8>> {
    match fs::read(dir.join(partial)) {
        Err(e) if e.kind() == ErrorKind::NotFound => fs::read(dir.join(full)),
        result => result,
    }
}

/// The path of the bundle holding `width` entries from index `n * 256`.
pub(crate) fn bundle_path(n: u64, width: u32) -> String {
    TlogTile::new(0, n, width, Some(PathElem::Entries)).path()
}

/// Reads the raw bytes of a bundle file (partial or full).
pub(crate) fn read_bundle_raw(dir: &Path, n: u64, width: u32) -> Result<Vec<u8>, LogError> {
    let full = bundle_path(n, TlogTile::FULL_WIDTH);
    Ok(read_tile(dir, &bundle_path(n, width), &full)?)
}

/// Parses the first `width` entries of a raw bundle as borrowed slices, returning them along
/// with the exact byte length of those `width` entries.
pub(crate) fn parse_bundle_prefix(
    data: &[u8],
    width: u32,
) -> Result<(Vec<&[u8]>, usize), LogError> {
    let mut rest = data;
    let mut entries = Vec::with_capacity(width as usize);
    for _ in 0..width {
        let (len, tail) = rest
            .split_first_chunk()
            .ok_or(LogError::Corrupt("entry bundle"))?;
        let (entry, tail) = tail
            .split_at_checked(u16::from_be_bytes(*len).into())
            .ok_or(LogError::Corrupt("entry bundle"))?;
        entries.push(entry);
        rest = tail;
    }
    Ok((entries, data.len() - rest.len()))
}

/// Visits the first `width` entries of a bundle without copying each entry.
pub(crate) fn visit_bundle(
    dir: &Path,
    n: u64,
    width: u32,
    mut f: impl FnMut(u32, &[u8]) -> Result<(), LogError>,
) -> Result<(), LogError> {
    let data = read_bundle_raw(dir, n, width)?;
    let mut rest = data.as_slice();
    for offset in 0..width {
        let (len, tail) = rest
            .split_first_chunk()
            .ok_or(LogError::Corrupt("entry bundle"))?;
        let (entry, tail) = tail
            .split_at_checked(u16::from_be_bytes(*len).into())
            .ok_or(LogError::Corrupt("entry bundle"))?;
        rest = tail;
        f(offset, entry)?;
    }
    Ok(())
}

/// Reads a single entry at `offset` within bundle `n` without allocating the other entries.
pub(crate) fn read_bundle_entry(
    dir: &Path,
    n: u64,
    width: u32,
    offset: u32,
) -> Result<Vec<u8>, LogError> {
    if offset >= width {
        return Err(LogError::NoSuchEntry);
    }
    let data = read_bundle_raw(dir, n, width)?;
    let mut rest = data.as_slice();
    for i in 0..=offset {
        let (len, tail) = rest
            .split_first_chunk()
            .ok_or(LogError::Corrupt("entry bundle"))?;
        let (entry, tail) = tail
            .split_at_checked(u16::from_be_bytes(*len).into())
            .ok_or(LogError::Corrupt("entry bundle"))?;
        if i == offset {
            return Ok(entry.to_vec());
        }
        rest = tail;
    }
    Err(LogError::NoSuchEntry)
}

/// Appends length-prefixed entries onto an existing bundle buffer.
pub(crate) fn append_encoded_entries(
    out: &mut Vec<u8>,
    entries: &[Vec<u8>],
) -> Result<(), LogError> {
    let extra: usize = entries.iter().map(|e| 2 + e.len()).sum();
    out.reserve(extra);
    for entry in entries {
        let len = u16::try_from(entry.len()).map_err(|_| LogError::EntryTooLarge)?;
        out.extend(len.to_be_bytes());
        out.extend(entry);
    }
    Ok(())
}

/// Encodes entries as a bundle.
pub(crate) fn encode_bundle(entries: &[Vec<u8>]) -> Result<Vec<u8>, LogError> {
    let mut out = Vec::new();
    append_encoded_entries(&mut out, entries)?;
    Ok(out)
}

/// Writes and syncs a temporary file and atomically renames it to `path`.
///
/// The caller must sync the returned parent directory before committing a checkpoint that
/// references `path`.
pub(crate) fn write_file_and_rename(path: &Path, data: &[u8]) -> io::Result<PathBuf> {
    let dir = path.parent().ok_or(ErrorKind::InvalidInput)?;
    create_dir_durably(dir)?;
    let mut tmp = path.as_os_str().to_owned();
    tmp.push(".tmp");
    let mut file = File::create(&tmp)?;
    file.write_all(data)?;
    file.sync_all()?;
    fs::rename(&tmp, path)?;
    Ok(dir.to_path_buf())
}

/// Replaces a file so that a crash leaves either the old or the new content.
pub(crate) fn write_durably(path: &Path, data: &[u8]) -> io::Result<()> {
    let dir = write_file_and_rename(path, data)?;
    File::open(dir)?.sync_all()
}

pub(crate) fn create_dir_durably(dir: &Path) -> io::Result<()> {
    if dir.is_dir() {
        return Ok(());
    }
    let parent = dir.parent().ok_or(ErrorKind::InvalidInput)?;
    create_dir_durably(parent)?;
    let parent = File::open(parent)?;
    fs::create_dir(dir)?;
    parent.sync_all()
}
