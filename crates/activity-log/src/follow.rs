use crate::replay::{BUNDLE_LEN, Subtrees, bundle_width};
use crate::tiles::visit_bundle;
use crate::{LogError, leaf_hash};
use activity_core::note::{MlDsa87NoteVerifier, open_signed_checkpoint};
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use tlog_checkpoint::CheckpointText;

/// A signed checkpoint.
pub struct Checkpoint {
    pub text: CheckpointText,
    pub signed: String,
}

/// Follows a log as it grows, and checks that it only ever adds entries.
pub struct Follower {
    dir: PathBuf,
    origin: String,
    key: MlDsa87NoteVerifier,
    subtrees: Subtrees,
}

impl Follower {
    #[must_use]
    pub fn new(dir: &Path, origin: &str, key: MlDsa87NoteVerifier) -> Self {
        Self {
            dir: dir.into(),
            origin: origin.into(),
            key,
            subtrees: Subtrees::default(),
        }
    }

    /// Passes on the entries added since the last call, and returns the checkpoint they match.
    ///
    /// `f` gets each index and entry before anything is checked, so discard what it collected if
    /// this returns an error. The next call then starts from the same place.
    ///
    /// # Errors
    ///
    /// Returns [`LogError::Io`] if the log can't be read now. Any other error means that the log
    /// is corrupt, or that entries from an earlier call were changed or removed.
    pub fn poll(&mut self, mut f: impl FnMut(u64, &[u8])) -> Result<Arc<Checkpoint>, LogError> {
        let signed = fs::read_to_string(self.dir.join("checkpoint"))?;
        let checkpoint = open_signed_checkpoint(signed.as_bytes(), &self.origin, &self.key)?;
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
        Ok(Arc::new(Checkpoint {
            text: checkpoint,
            signed,
        }))
    }
}
