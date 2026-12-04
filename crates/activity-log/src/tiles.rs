//! Reading and writing tile files.

use crate::LogError;
use std::fs::{self, File};
use std::io::{self, ErrorKind, Write};
use std::path::{Path, PathBuf};
use tlog_core::{HASH_SIZE, TlogError};
use tlog_tiles::{PathElem, Tile, TileReader, TlogTile};

/// Reads hash tiles from a log directory.
///
/// `TileHashReader` doesn't check every tile it reads, so verify any proof built from these.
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
    let mut data = read_tile(dir, &path(width), &path(TlogTile::FULL_WIDTH))?;
    data.truncate(width as usize * HASH_SIZE);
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

/// Reads the first `width` entries of a bundle.
pub(crate) fn read_bundle(dir: &Path, n: u64, width: u32) -> Result<Vec<Vec<u8>>, LogError> {
    let full = bundle_path(n, TlogTile::FULL_WIDTH);
    let data = read_tile(dir, &bundle_path(n, width), &full)?;
    let mut rest = data.as_slice();
    (0..width)
        .map(|_| {
            let (len, tail) = rest
                .split_first_chunk()
                .ok_or(LogError::Corrupt("entry bundle"))?;
            let (entry, tail) = tail
                .split_at_checked(u16::from_be_bytes(*len).into())
                .ok_or(LogError::Corrupt("entry bundle"))?;
            rest = tail;
            Ok(entry.to_vec())
        })
        .collect()
}

/// Encodes entries as a bundle.
pub(crate) fn encode_bundle(entries: &[Vec<u8>]) -> Result<Vec<u8>, LogError> {
    let mut out = Vec::new();
    for entry in entries {
        let len = u16::try_from(entry.len()).map_err(|_| LogError::EntryTooLarge)?;
        out.extend(len.to_be_bytes());
        out.extend(entry);
    }
    Ok(out)
}

/// Replaces a file so that a crash leaves either the old or the new content.
pub(crate) fn write_durably(path: &Path, data: &[u8]) -> io::Result<()> {
    let dir = path.parent().ok_or(ErrorKind::InvalidInput)?;
    create_dir_durably(dir)?;
    let mut tmp = path.as_os_str().to_owned();
    tmp.push(".tmp");
    let mut file = File::create(&tmp)?;
    file.write_all(data)?;
    file.sync_all()?;
    fs::rename(&tmp, path)?;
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
