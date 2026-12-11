use crate::replay::{BUNDLE_LEN, Subtrees, bundle_width};
use crate::tiles::{visit_bundle, write_durably};
use crate::{LogError, leaf_hash};
use activity_core::note::{MlDsa87NoteVerifier, open_signed_checkpoint};
use std::fs;
use std::io::ErrorKind;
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
    /// File with the newest checkpoint that passed every check.
    seen: PathBuf,
    /// What that file held at the start.
    earlier: Option<CheckpointText>,
}

impl Follower {
    /// `seen` is a file that remembers the newest checkpoint between runs. Keep it outside the log
    /// directory.
    ///
    /// # Errors
    ///
    /// Returns an error if `seen` exists but isn't valid.
    pub fn open(
        dir: &Path,
        origin: &str,
        key: MlDsa87NoteVerifier,
        seen: &Path,
    ) -> Result<Self, LogError> {
        let earlier = match fs::read(seen) {
            Ok(signed) => Some(open_signed_checkpoint(&signed, origin, &key)?),
            Err(e) if e.kind() == ErrorKind::NotFound => None,
            Err(e) => return Err(e.into()),
        };
        Ok(Self {
            seen: std::path::absolute(seen)?,
            earlier,
            dir: dir.into(),
            origin: origin.into(),
            key,
            subtrees: Subtrees::default(),
        })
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
        let signed = String::from_utf8(fs::read(self.dir.join("checkpoint"))?)
            .map_err(|_| LogError::Corrupt("checkpoint"))?;
        let checkpoint = open_signed_checkpoint(signed.as_bytes(), &self.origin, &self.key)?;
        let old_size = self.subtrees.size();
        let earlier = self.earlier.as_ref().map_or(0, CheckpointText::size);
        if checkpoint.size() < old_size.max(earlier) {
            return Err(LogError::Corrupt("entries were removed"));
        }
        if checkpoint.size() == old_size {
            if self.subtrees.root() != *checkpoint.hash() {
                return Err(LogError::Corrupt("entries don't match the checkpoint"));
            }
            if let Some(e) = &self.earlier
                && e.size() == old_size
                && *e.hash() != self.subtrees.root()
            {
                return Err(LogError::Corrupt("entries were changed"));
            }
            return Ok(Arc::new(Checkpoint {
                text: checkpoint,
                signed,
            }));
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
                subtrees.push(leaf_hash(entry, &self.origin)?, |_, _| Ok(()))?;
                match &self.earlier {
                    Some(e) if e.size() == subtrees.size() && *e.hash() != subtrees.root() => {
                        Err(LogError::Corrupt("entries were changed"))
                    }
                    _ => Ok(()),
                }
            })?;
        }
        // The old subtrees are part of this, so it also proves that older entries didn't change.
        if subtrees.root() != *checkpoint.hash() {
            return Err(LogError::Corrupt("entries don't match the checkpoint"));
        }
        if subtrees.size() > old_size {
            write_durably(&self.seen, signed.as_bytes())?;
        }
        self.subtrees = subtrees;
        Ok(Arc::new(Checkpoint {
            text: checkpoint,
            signed,
        }))
    }
}
