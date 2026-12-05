use crate::replay::{BUNDLE_LEN, Subtrees, bundle_width};
use crate::tiles::visit_bundle;
use crate::{LogError, leaf_hash};
use activity_core::note::{MlDsa87NoteVerifier, open_signed_checkpoint};
use std::fs;
use std::path::{Path, PathBuf};
use tlog_checkpoint::CheckpointText;

/// Follows a log as it grows, and checks that it only ever adds entries.
pub struct Follower {
    dir: PathBuf,
    origin: String,
    key: MlDsa87NoteVerifier,
    subtrees: Subtrees,
    latest: Option<(CheckpointText, Vec<u8>)>,
}

impl Follower {
    #[must_use]
    pub fn new(dir: &Path, origin: &str, key: MlDsa87NoteVerifier) -> Self {
        Self {
            dir: dir.into(),
            origin: origin.into(),
            key,
            subtrees: Subtrees::default(),
            latest: None,
        }
    }

    /// Passes on the entries added since the last call, and returns whether there were any.
    ///
    /// `f` gets each index and entry before anything is checked, so discard what it collected if
    /// this returns an error. The next call then starts from the same place.
    ///
    /// # Errors
    ///
    /// Returns [`LogError::Io`] if the log can't be read now. Any other error means that the log
    /// is corrupt, or that entries from an earlier call were changed or removed.
    pub fn poll(&mut self, mut f: impl FnMut(u64, &[u8])) -> Result<bool, LogError> {
        let signed = fs::read(self.dir.join("checkpoint"))?;
        let checkpoint = open_signed_checkpoint(&signed, &self.origin, &self.key)?;
        let old_size = self.subtrees.size();
        if checkpoint.size() < old_size {
            return Err(LogError::Corrupt("entries were removed"));
        }

        let mut subtrees = self.subtrees.clone();
        for n in old_size / BUNDLE_LEN..checkpoint.size().div_ceil(BUNDLE_LEN) {
            let width = bundle_width(&checkpoint, n);
            visit_bundle(&self.dir, n, width, |offset, entry| {
                let index = n * BUNDLE_LEN + u64::from(offset);
                if index < old_size {
                    return Ok(());
                }
                f(index, entry);
                subtrees.push(leaf_hash(entry)?, |_, _| Ok(()))
            })?;
        }
        // The old subtrees are part of this, so it also proves that older entries didn't change.
        if subtrees.root() != *checkpoint.hash() {
            return Err(LogError::Corrupt("entries don't match the checkpoint"));
        }
        self.subtrees = subtrees;
        self.latest = Some((checkpoint, signed));
        Ok(self.subtrees.size() > old_size)
    }

    /// The last checkpoint that passed every check, and its signed bytes.
    #[must_use]
    pub fn checkpoint(&self) -> Option<&(CheckpointText, Vec<u8>)> {
        self.latest.as_ref()
    }
}
