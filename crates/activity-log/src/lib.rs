//! A single-writer, append-only activity log stored as C2SP tiles on disk.

mod follow;
pub mod ingest;
mod replay;
mod tiles;
mod writer;

pub use follow::{Checkpoint, Follower};
pub use replay::{read_checkpoint, read_entry, replay};
pub use tiles::DirTiles;
pub use writer::LogWriter;

/// Checks an entry's origin and parts and returns the hash that the log stores for it.
fn leaf_hash(entry: &[u8], origin: &str) -> Result<tlog_core::Hash, LogError> {
    let entry = activity_core::entry::Entry::decode(entry)?;
    entry.check_complete_for(origin)?;
    Ok(tlog_core::record_hash(&entry.leaf()))
}

/// Why the log couldn't be read or written.
#[derive(Debug, thiserror::Error)]
pub enum LogError {
    #[error("another process is writing to this log")]
    Locked,
    #[error("entry is larger than {} bytes", activity_core::entry::MAX_ENTRY_LEN)]
    EntryTooLarge,
    #[error("the log has no entry with that index")]
    NoSuchEntry,
    #[error("log has tiles but no checkpoint")]
    MissingCheckpoint,
    #[error("invalid entry: {0}")]
    Entry(#[from] activity_core::entry::EntryError),
    #[error("log is corrupt: {0}")]
    Corrupt(&'static str),
    #[error("can't access log files: {0}")]
    Io(#[from] std::io::Error),
    #[error("tiles don't match the checkpoint: {0}")]
    Tiles(#[from] tlog_core::TlogError),
    #[error("invalid checkpoint: {0}")]
    Checkpoint(#[from] tlog_checkpoint::CheckpointError),
    #[error("can't create checkpoint: {0}")]
    CheckpointText(#[from] tlog_checkpoint::MalformedCheckpointTextError),
    #[error("can't sign checkpoint: {0}")]
    Sign(#[from] signed_note::NoteError),
}
