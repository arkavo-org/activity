//! The tlog-mirror protocol, independent of HTTP.
//!
//! The CA drives each checkpoint through three calls:
//!
//! 1. `add-checkpoint` ([c2sp.org/tlog-witness]): the CA-signed checkpoint
//!    becomes the mirror's *pending* checkpoint once its consistency proof
//!    from the previous pending checkpoint verifies. The response is empty:
//!    the mirror has not stored the entries yet, so it does not cosign.
//! 2. `add-entries` ([c2sp.org/tlog-mirror]): entry packages are verified
//!    against the pending checkpoint with subtree consistency proofs and
//!    stored as tiles. Once every entry up to the checkpoint is durably
//!    stored, the mirror cosigns the checkpoint, publishes it with both the
//!    CA and the mirror signature, and returns its cosignature line.
//! 3. `sign-subtree` ([c2sp.org/tlog-witness]): given a checkpoint that
//!    carries a valid mirror cosignature, the mirror cosigns a subtree of it
//!    (timestamp 0) for embedding in a certificate.
//!
//! Everything fails closed. A request that doesn't verify changes nothing,
//! and the published checkpoint never moves backwards.
//!
//! [c2sp.org/tlog-witness]: https://c2sp.org/tlog-witness
//! [c2sp.org/tlog-mirror]: https://c2sp.org/tlog-mirror

use std::io::{Cursor, ErrorKind};
use std::path::Path;
use std::sync::{Mutex, MutexGuard};
use std::time::{SystemTime, UNIX_EPOCH};

use http::StatusCode;
use signed_note::{Note, NoteError, NoteSignature, VerifierList};
use tlog_checkpoint::{CheckpointSigner as _, CheckpointText};
use tlog_core::{Hash, Subtree, node_hash, record_hash, verify_subtree_consistency_proof};
use tlog_mirror::{
    AddEntriesRequestHeader, EntryPackage, MIRROR_INFO_CONTENT_TYPE, MirrorInfo, PACKAGE_ALIGNMENT,
    ParseError, package_ranges,
};
use tlog_witness::{
    CONTENT_TYPE_TLOG_SIZE, CheckpointState, CheckpointTransitionError, MAX_CHECKPOINT_SIGNATURES,
    parse_sign_subtree_request, serialize_add_checkpoint_response, serialize_sign_subtree_response,
    validate_add_checkpoint_request, validate_checkpoint_transition,
};

use crate::keys::Keys;
use crate::storage::{Frontier, Storage, StorageError};
use crate::{LOG_ORIGIN, MIRROR_COSIGNER_NAME};

/// `Content-Type` of plain-text responses.
pub const TEXT_PLAIN: &str = "text/plain; charset=utf-8";

/// An HTTP-independent response.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Reply {
    /// Status code.
    pub status: StatusCode,
    /// `Content-Type`, if the body has one.
    pub content_type: Option<&'static str>,
    /// Response body.
    pub body: Vec<u8>,
}

impl Reply {
    fn new(status: StatusCode, content_type: Option<&'static str>, body: Vec<u8>) -> Self {
        Self {
            status,
            content_type,
            body,
        }
    }

    fn error(status: StatusCode, message: impl std::fmt::Display) -> Self {
        Self::new(
            status,
            Some(TEXT_PLAIN),
            format!("{message}\n").into_bytes(),
        )
    }

    fn bad_request(message: impl std::fmt::Display) -> Self {
        Self::error(StatusCode::BAD_REQUEST, message)
    }

    fn unprocessable(message: impl std::fmt::Display) -> Self {
        Self::error(StatusCode::UNPROCESSABLE_ENTITY, message)
    }

    fn unknown_origin() -> Self {
        Self::error(StatusCode::NOT_FOUND, "unknown log origin")
    }

    /// Logs an internal failure and hides its details from the client.
    fn internal(error: impl std::fmt::Display) -> Self {
        eprintln!("activity-mtcd: internal error: {error}");
        Self::error(StatusCode::INTERNAL_SERVER_ERROR, "internal error")
    }
}

/// Every refusal is a [`Reply`], so handlers can use `?` on them.
type Handled = Result<Reply, Reply>;

/// The mirror could not open its data directory.
#[derive(Debug, thiserror::Error)]
pub enum OpenError {
    /// The data directory could not be read.
    #[error(transparent)]
    Storage(#[from] StorageError),
    /// A stored checkpoint is not valid.
    #[error("stored {file}: {reason}")]
    Checkpoint {
        /// Which file.
        file: &'static str,
        /// What is wrong with it.
        reason: String,
    },
}

/// A checkpoint of [`LOG_ORIGIN`] that carries only verified CA signatures.
#[derive(Clone)]
struct CaCheckpoint {
    text: Vec<u8>,
    signatures: Vec<NoteSignature>,
    size: u64,
    hash: Hash,
}

impl CaCheckpoint {
    fn note(&self) -> Result<Note, NoteError> {
        Note::new(&self.text, &self.signatures)
    }

    fn state(&self) -> CheckpointState {
        CheckpointState {
            size: self.size,
            hash: self.hash,
        }
    }
}

/// Mutable protocol state. The files in [`Storage`] are its durable copy.
struct State {
    /// The latest checkpoint accepted by `add-checkpoint`.
    pending: Option<CaCheckpoint>,
    /// The CA checkpoint behind the published checkpoint.
    published: Option<CaCheckpoint>,
    /// The entries stored so far.
    frontier: Frontier,
}

/// The mirror: keys, storage and protocol state.
pub struct Mirror {
    keys: Keys,
    storage: Storage,
    state: Mutex<State>,
}

impl Mirror {
    /// Opens the data directory at `dir` and checks what it holds: the tiles
    /// must hash to the stored frontier, the published checkpoint must carry
    /// valid CA and mirror signatures and match the tiles, and the pending
    /// checkpoint must be CA-signed and not older than the published one.
    ///
    /// # Errors
    ///
    /// Fails if the directory is in use or any of those checks fails.
    pub fn open(dir: &Path, keys: Keys) -> Result<Self, OpenError> {
        let storage = Storage::open(dir)?;
        let frontier = storage.read_frontier()?;
        storage.verify_frontier(frontier)?;

        let published = match storage.read_checkpoint()? {
            None => None,
            Some(bytes) => {
                let bad = |reason: String| OpenError::Checkpoint {
                    file: "checkpoint",
                    reason,
                };
                let note = Note::from_bytes(&bytes).map_err(|e| bad(e.to_string()))?;
                note.verify(&keys.mirror_verifiers())
                    .map_err(|e| bad(format!("mirror signature: {e}")))?;
                let checkpoint = verify_ca(&keys, &note).map_err(|_| bad("CA signature".into()))?;
                if storage.tree_hash_at(frontier, checkpoint.size)? != checkpoint.hash {
                    return Err(bad("does not match the stored tiles".into()));
                }
                Some(checkpoint)
            }
        };

        let pending = match storage.read_pending()? {
            None => None,
            Some(bytes) => {
                let bad = |reason: String| OpenError::Checkpoint {
                    file: "pending-checkpoint",
                    reason,
                };
                let note = Note::from_bytes(&bytes).map_err(|e| bad(e.to_string()))?;
                let checkpoint = verify_ca(&keys, &note).map_err(|_| bad("CA signature".into()))?;
                if published.as_ref().is_some_and(|p| p.size > checkpoint.size) {
                    return Err(bad("older than the published checkpoint".into()));
                }
                Some(checkpoint)
            }
        };
        if pending.is_none() && published.is_some() {
            return Err(OpenError::Checkpoint {
                file: "pending-checkpoint",
                reason: "missing while a checkpoint is published".into(),
            });
        }

        Ok(Self {
            keys,
            storage,
            state: Mutex::new(State {
                pending,
                published,
                frontier,
            }),
        })
    }

    /// The mirror's keys.
    #[must_use]
    pub fn keys(&self) -> &Keys {
        &self.keys
    }

    /// The published checkpoint, with the CA and the mirror signatures.
    ///
    /// # Errors
    ///
    /// Fails on I/O errors.
    pub fn published_checkpoint(&self) -> Result<Option<Vec<u8>>, StorageError> {
        self.storage.read_checkpoint()
    }

    /// A tile or entry bundle by its tlog-tiles path (`tile/...`).
    ///
    /// # Errors
    ///
    /// Fails on I/O errors.
    pub fn tile(&self, path: &str) -> Result<Option<Vec<u8>>, StorageError> {
        self.storage.read_tile_path(path)
    }

    /// Handles a tlog-witness `add-checkpoint` request body.
    ///
    /// `200` with an empty body: the checkpoint is now pending. `400`
    /// malformed, `403` no valid CA signature, `404` unknown origin, `409`
    /// (`text/x.tlog.size`) when `old` is not the pending size, or the same
    /// size with another root, and `422` for a bad consistency proof.
    pub fn add_checkpoint(&self, body: &[u8]) -> Reply {
        self.try_add_checkpoint(body).unwrap_or_else(|reply| reply)
    }

    fn try_add_checkpoint(&self, body: &[u8]) -> Handled {
        let (old_size, proof, note, _) = validate_add_checkpoint_request(body)
            .map_err(Reply::bad_request)?
            .into_parts();
        let checkpoint = verify_ca(&self.keys, &note)?;
        let mut state = self.lock()?;
        let current = state.pending.as_ref().map(CaCheckpoint::state);
        match validate_checkpoint_transition(current, old_size, checkpoint.state(), &proof) {
            Ok(()) => {}
            Err(
                CheckpointTransitionError::OldSizeMismatch
                | CheckpointTransitionError::HashMismatch,
            ) => {
                let size = current.map_or(0, |current| current.size);
                return Err(Reply::new(
                    StatusCode::CONFLICT,
                    Some(CONTENT_TYPE_TLOG_SIZE),
                    format!("{size}\n").into_bytes(),
                ));
            }
            Err(e) => return Err(Reply::unprocessable(e)),
        }
        let stored = checkpoint.note().map_err(Reply::internal)?.to_bytes();
        self.storage
            .write_pending(&stored)
            .map_err(Reply::internal)?;
        state.pending = Some(checkpoint);
        Ok(Reply::new(StatusCode::OK, None, Vec::new()))
    }

    /// Handles a tlog-mirror `add-entries` request body. The caller checks
    /// that the `Content-Type` is `application/octet-stream`.
    ///
    /// `200` with the mirror's checkpoint cosignature line once every entry
    /// through `upload_end` is stored and the checkpoint is published. `202`
    /// (`text/x.tlog.mirror-info`) after storing a prefix of a truncated
    /// upload. `409` (`text/x.tlog.mirror-info`) when the upload does not fit
    /// the mirror's state. `400` for a malformed body, `404` for an unknown
    /// origin and `422` when there is no pending checkpoint or a package
    /// fails verification. A `422` stores nothing from the request.
    pub fn add_entries(&self, body: &[u8]) -> Reply {
        self.try_add_entries(body).unwrap_or_else(|reply| reply)
    }

    fn try_add_entries(&self, body: &[u8]) -> Handled {
        let mut cursor = Cursor::new(body);
        let header = AddEntriesRequestHeader::read_from(&mut cursor).map_err(Reply::bad_request)?;
        if header.log_origin != LOG_ORIGIN {
            return Err(Reply::unknown_origin());
        }
        let mut state = self.lock()?;
        let Some(pending) = state.pending.as_ref() else {
            return Err(Reply::unprocessable("no pending checkpoint"));
        };
        let published_size = state.published.as_ref().map(|p| p.size);
        let conflict =
            |state: &State| self.mirror_info(state, StatusCode::CONFLICT, state.frontier.size);

        // The checkpoint the entries are verified against.
        let target = if header.upload_end == pending.size {
            pending.clone()
        } else if let Some(published) = state
            .published
            .as_ref()
            .filter(|published| published.size == header.upload_end)
        {
            published.clone()
        } else {
            match self.open_ticket(&header, published_size) {
                Some(checkpoint) => checkpoint,
                None => return Err(conflict(&state)),
            }
        };

        let frontier = state.frontier;
        // Uploads must start at or below the stored entries, re-send at most
        // one package of stored entries, and not end below them unless they
        // end at the published checkpoint.
        let excess = header
            .upload_end
            .min(frontier.size)
            .saturating_sub(header.upload_start);
        if header.upload_start > frontier.size
            || excess > PACKAGE_ALIGNMENT
            || (header.upload_end < frontier.size && Some(header.upload_end) != published_size)
        {
            return Err(conflict(&state));
        }

        let packages = read_packages(&self.storage, &mut cursor, &header, frontier, &target)?;
        if !packages.new_entries.is_empty() {
            let append = self
                .storage
                .prepare_append(frontier, &packages.new_entries)
                .map_err(Reply::internal)?;
            if append.frontier.size == target.size && append.frontier.hash != target.hash {
                return Err(Reply::internal(
                    "verified entries do not hash to the target checkpoint",
                ));
            }
            self.storage
                .commit_append(&append)
                .map_err(Reply::internal)?;
            state.frontier = append.frontier;
        }
        if packages.truncated || state.frontier.size < header.upload_end {
            return Ok(self.mirror_info(&state, StatusCode::ACCEPTED, state.frontier.size));
        }

        // Every entry through `upload_end` is stored: cosign and publish.
        let stored_hash = self
            .storage
            .tree_hash_at(state.frontier, header.upload_end)
            .map_err(Reply::internal)?;
        if stored_hash != target.hash {
            return Err(Reply::internal(
                "stored entries do not hash to the target checkpoint",
            ));
        }
        if published_size.is_some_and(|size| size > header.upload_end) {
            return Err(conflict(&state));
        }
        let (published, signature) = self.cosign(&target)?;
        self.storage
            .write_checkpoint(&published)
            .map_err(Reply::internal)?;
        let response = serialize_add_checkpoint_response(std::slice::from_ref(&signature));
        state.published = Some(target);
        Ok(Reply::new(StatusCode::OK, Some(TEXT_PLAIN), response))
    }

    /// Handles a tlog-witness `sign-subtree` request body.
    ///
    /// `200` with the base64 ML-DSA-44 subtree cosignature (timestamp 0).
    /// `400` malformed, `403` when the reference checkpoint carries no valid
    /// mirror cosignature (a CA-only note is refused), `404` unknown origin,
    /// `422` bad subtree consistency proof.
    pub fn sign_subtree(&self, body: &[u8]) -> Reply {
        self.try_sign_subtree(body).unwrap_or_else(|reply| reply)
    }

    fn try_sign_subtree(&self, body: &[u8]) -> Handled {
        let request = parse_sign_subtree_request(body).map_err(Reply::bad_request)?;
        if request.checkpoint.signatures().len() > MAX_CHECKPOINT_SIGNATURES {
            return Err(Reply::bad_request("too many checkpoint signatures"));
        }
        let text = CheckpointText::from_bytes(request.checkpoint.text())
            .map_err(|_| Reply::bad_request("malformed checkpoint"))?;
        if text.origin() != LOG_ORIGIN {
            return Err(Reply::unknown_origin());
        }
        if request.subtree_end > text.size() {
            return Err(Reply::bad_request("subtree ends past the checkpoint"));
        }
        let subtree = Subtree::new(request.subtree_start, request.subtree_end)
            .map_err(|e| Reply::bad_request(format!("invalid subtree: {e}")))?;
        // Only a checkpoint this mirror cosigned, after storing its entries,
        // authorizes a subtree cosignature.
        verify_signed_by(&request.checkpoint, &self.keys.mirror_verifiers())?;
        verify_subtree_consistency_proof(
            &request.consistency_proof,
            text.size(),
            *text.hash(),
            &subtree,
            request.subtree_hash,
        )
        .map_err(|_| Reply::unprocessable("subtree consistency proof failed"))?;
        let signature =
            self.keys
                .mirror()
                .sign_subtree(LOG_ORIGIN, &subtree, &request.subtree_hash);
        Ok(Reply::new(
            StatusCode::OK,
            Some(TEXT_PLAIN),
            serialize_sign_subtree_response(signature.signature()),
        ))
    }

    fn lock(&self) -> Result<MutexGuard<'_, State>, Reply> {
        self.state
            .lock()
            .map_err(|_| Reply::internal("state lock poisoned"))
    }

    /// Recovers an earlier pending checkpoint of size `upload_end` from the
    /// request's ticket, which this mirror sealed. It must still be CA-signed
    /// and not older than the published checkpoint.
    fn open_ticket(
        &self,
        header: &AddEntriesRequestHeader,
        published_size: Option<u64>,
    ) -> Option<CaCheckpoint> {
        if header.ticket.is_empty() {
            return None;
        }
        let bytes = self
            .keys
            .tickets()
            .open(&header.ticket, LOG_ORIGIN.as_bytes())
            .ok()?;
        let checkpoint = verify_ca(&self.keys, &Note::from_bytes(&bytes).ok()?).ok()?;
        (checkpoint.size == header.upload_end
            && published_size.is_none_or(|size| checkpoint.size >= size))
        .then_some(checkpoint)
    }

    /// A `text/x.tlog.mirror-info` reply: the pending size, the next entry
    /// the mirror expects, and a ticket for the pending checkpoint.
    fn mirror_info(&self, state: &State, status: StatusCode, next_entry: u64) -> Reply {
        let (tree_size, ticket) = match state.pending.as_ref().map(|p| (p.size, p.note())) {
            Some((size, Ok(note))) => (
                size,
                self.keys
                    .tickets()
                    .seal(&note.to_bytes(), LOG_ORIGIN.as_bytes()),
            ),
            Some((size, Err(_))) => (size, Vec::new()),
            None => (0, Vec::new()),
        };
        let info = MirrorInfo {
            tree_size,
            next_entry,
            ticket,
        };
        Reply::new(status, Some(MIRROR_INFO_CONTENT_TYPE), info.to_body())
    }

    /// Cosigns `checkpoint` with the mirror key at the current time. Returns
    /// the published note (CA signatures, then the mirror's) and the mirror
    /// signature.
    fn cosign(&self, checkpoint: &CaCheckpoint) -> Result<(Vec<u8>, NoteSignature), Reply> {
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .ok()
            .and_then(|elapsed| u64::try_from(elapsed.as_millis()).ok())
            .filter(|millis| *millis >= 1000)
            .ok_or_else(|| Reply::internal("system clock is before 1970"))?;
        let text = CheckpointText::from_bytes(&checkpoint.text).map_err(Reply::internal)?;
        let signature = self
            .keys
            .mirror()
            .sign(now, &text)
            .map_err(Reply::internal)?;
        debug_assert_eq!(signature.name().as_str(), MIRROR_COSIGNER_NAME);
        let mut signatures = checkpoint.signatures.clone();
        signatures.push(signature.clone());
        let note = Note::new(&checkpoint.text, &signatures).map_err(Reply::internal)?;
        Ok((note.to_bytes(), signature))
    }
}

/// Checks that `note` is a checkpoint of [`LOG_ORIGIN`] with at least one
/// valid CA signature, and keeps only the CA signatures.
fn verify_ca(keys: &Keys, note: &Note) -> Result<CaCheckpoint, Reply> {
    let text = CheckpointText::from_bytes(note.text())
        .map_err(|_| Reply::bad_request("malformed checkpoint"))?;
    if text.origin() != LOG_ORIGIN {
        return Err(Reply::unknown_origin());
    }
    let signatures = verify_signed_by(note, &keys.ca_verifiers())?;
    Ok(CaCheckpoint {
        text: note.text().to_vec(),
        signatures,
        size: text.size(),
        hash: *text.hash(),
    })
}

/// Returns the signatures on `note` that `verifiers` verify. `403` if there
/// are none or one of them is invalid.
fn verify_signed_by(note: &Note, verifiers: &VerifierList) -> Result<Vec<NoteSignature>, Reply> {
    match note.verify(verifiers) {
        Ok((verified, _unknown)) => Ok(verified),
        Err(e @ (NoteError::UnverifiedNote | NoteError::InvalidSignature { .. })) => {
            Err(Reply::error(StatusCode::FORBIDDEN, e))
        }
        Err(e) => Err(Reply::bad_request(e)),
    }
}

/// The verified packages of one `add-entries` request.
struct Packages {
    /// Verified entries from the frontier on, in order.
    new_entries: Vec<Vec<u8>>,
    /// The body ended before the last package.
    truncated: bool,
}

/// Reads the entry packages for `[upload_start, upload_end)` and verifies
/// each against `target` with its subtree consistency proof.
///
/// A body that ends, or turns malformed, after at least one complete package
/// is a truncated upload: the verified packages are kept. Before the first
/// package it is `400`. Any package that fails verification is `422` and
/// nothing from the request is kept.
fn read_packages(
    storage: &Storage,
    cursor: &mut Cursor<&[u8]>,
    header: &AddEntriesRequestHeader,
    frontier: Frontier,
    target: &CaCheckpoint,
) -> Result<Packages, Reply> {
    let mut packages = Packages {
        new_entries: Vec::new(),
        truncated: false,
    };
    for (index, (start, end)) in package_ranges(header.upload_start, header.upload_end).enumerate()
    {
        let package = match EntryPackage::read_from(&mut *cursor, end - start) {
            Ok(package) => package,
            Err(e) if index == 0 => {
                return Err(Reply::bad_request(match e {
                    ParseError::Io(io) if io.kind() == ErrorKind::UnexpectedEof => {
                        "no complete entry package".to_owned()
                    }
                    other => other.to_string(),
                }));
            }
            Err(_) => {
                packages.truncated = true;
                break;
            }
        };
        // A package covers the subtree from `start` rounded down to the
        // package alignment. Only the first package can start mid-subtree;
        // its leading leaves are already stored.
        let subtree_start = start / PACKAGE_ALIGNMENT * PACKAGE_ALIGNMENT;
        let mut leaves = if subtree_start < start {
            storage
                .read_leaves(frontier, subtree_start, start - subtree_start)
                .map_err(Reply::internal)?
        } else {
            Vec::new()
        };
        let received = u64::try_from(package.entries.len()).map_err(Reply::internal)?;
        if received != end - start {
            return Err(Reply::bad_request("wrong number of entries in a package"));
        }
        leaves.extend(package.entries.iter().cloned());
        let hashes: Vec<Hash> = leaves.iter().map(|leaf| record_hash(leaf)).collect();
        let subtree = Subtree::new(subtree_start, end).map_err(Reply::internal)?;
        verify_subtree_consistency_proof(
            &package.proof,
            target.size,
            target.hash,
            &subtree,
            merkle_root(&hashes),
        )
        .map_err(|_| {
            Reply::unprocessable(format!("entry package [{start}, {end}) does not verify"))
        })?;
        let skip = usize::try_from(frontier.size.saturating_sub(start)).map_err(Reply::internal)?;
        packages
            .new_entries
            .extend(package.entries.into_iter().skip(skip));
    }
    Ok(packages)
}

/// RFC 6962 Merkle tree hash of a list of leaf hashes.
fn merkle_root(leaves: &[Hash]) -> Hash {
    match leaves {
        [] => tlog_core::EMPTY_HASH,
        [leaf] => *leaf,
        _ => {
            // The largest power of two smaller than the number of leaves.
            let split = 1 << (usize::BITS - 1 - (leaves.len() - 1).leading_zeros());
            let (left, right) = leaves.split_at(split);
            node_hash(merkle_root(left), merkle_root(right))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn merkle_root_matches_stored_tree() {
        let dir = tempfile::tempdir().unwrap();
        let storage = Storage::open(dir.path()).unwrap();
        for n in 1..=20u64 {
            let entries: Vec<Vec<u8>> = (0..n).map(|i| vec![u8::try_from(i).unwrap()]).collect();
            let hashes: Vec<Hash> = entries.iter().map(|e| record_hash(e)).collect();
            let append = storage.prepare_append(Frontier::EMPTY, &entries).unwrap();
            assert_eq!(merkle_root(&hashes), append.frontier.hash, "n = {n}");
        }
    }
}
