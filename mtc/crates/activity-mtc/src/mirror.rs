//! Pending checkpoint, entry packages, and the published mirror note.
//!
//! `add-checkpoint` stores the CA-signed note and does not cosign. The mirror
//! key signs only after every entry through that size is durable.
//!
//! Signing runs exclusively through the role-bound, non-exporting [`Signer`]
//! trait (`aws-lc-rs`, PKCS#11 HSM, or KMS-envelope). Multiple active/retiring
//! CA verifying keys may be configured for zero-downtime CA cosigner rotation
//! while preserving strict monotonic progression and anti-equivocation across
//! all keys.

use crate::durable::{
    create_dir_durably, load_entries, load_or_create_ticket_key_at, read_frontier, read_if_present,
    u64_len, write_durably, write_frontier,
};
use crate::error::MirrorError;
use crate::keys::{KeyError, MlDsaLevel, MlDsaPublicKey, SubtreeV1Verifier};
use crate::signer::{Signer, SignerError, SignerRole, require_distinct_spkis};
use crate::tree::{self, MapReader};
use crate::{CA_COSIGNER_NAME, EMPTY_LANDMARKS, MIRROR_COSIGNER_NAME, origin_hash};
use signed_note::{KeyName, Note, NoteError, NoteSignature, NoteVerifier, VerifierList};
use std::collections::{HashMap, HashSet};
use std::fs;
use std::io::{Cursor, Read};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::{SystemTime, UNIX_EPOCH};
use tlog_checkpoint::CheckpointText;
use tlog_core::{EMPTY_HASH, Hash, Subtree, tree_hash};
use tlog_cosignature::subtree_v1::{build_cosigned_message, checkpoint_cosignature};
use tlog_mirror::{
    AddEntriesRequestHeader, EntryPackage, MirrorInfo, PACKAGE_ALIGNMENT, TicketSealer,
};
use tlog_tiles::{PathElem, Tile, TlogTile};
use tlog_witness::{
    CheckpointState, CheckpointTransitionError, SignSubtreeValidationError,
    serialize_add_checkpoint_response, serialize_sign_subtree_response,
    validate_add_checkpoint_request, validate_checkpoint_transition, validate_sign_subtree_proof,
    validate_sign_subtree_request, verify_trusted_checkpoint_signature,
};

const KNOWN_LIMIT: usize = 8;
pub(crate) const MAX_ENTRIES_BODY: usize = 32 * 1024 * 1024;

#[derive(Clone)]
struct Known {
    size: u64,
    hash: Hash,
    /// CA-signed checkpoint note. The mirror signature is not in these bytes.
    note: Vec<u8>,
}

enum Ingest {
    Complete,
    NeedMore,
    BadRequest,
    Rejected { saved: bool },
}

pub(crate) enum AddCheckpoint {
    Stored,
    UnknownOrigin,
    Forbidden,
    BadRequest,
    Unprocessable,
    Conflict { size: u64 },
}

pub(crate) enum AddEntries {
    Signed(Vec<u8>),
    Accepted(Vec<u8>),
    Conflict(Vec<u8>),
    UnknownOrigin,
    BadRequest,
    Unprocessable,
}

pub(crate) enum SignSubtree {
    Signed(Vec<u8>),
    UnknownOrigin,
    Forbidden,
    BadRequest,
    Unprocessable,
}

/// Role-bound `subtree/v1` mirror cosigner backed by [`Signer`].
struct MirrorCosigner {
    signer: Arc<dyn Signer>,
    name: KeyName,
    key_id: u32,
    verifier: SubtreeV1Verifier,
}

impl MirrorCosigner {
    fn new(name: KeyName, signer: Arc<dyn Signer>) -> Result<Self, MirrorError> {
        if signer.role() != SignerRole::MirrorCosigner
            || signer.public_key().level() != MlDsaLevel::L44
        {
            return Err(MirrorError::InvalidRole);
        }
        let verifier = SubtreeV1Verifier::new(name.clone(), signer.public_key().clone())?;
        let key_id = verifier.key_id();
        Ok(Self {
            signer,
            name,
            key_id,
            verifier,
        })
    }

    fn name(&self) -> &KeyName {
        &self.name
    }

    fn key_id(&self) -> u32 {
        self.key_id
    }

    fn public_key(&self) -> &MlDsaPublicKey {
        self.signer.public_key()
    }

    fn verifier(&self) -> SubtreeV1Verifier {
        self.verifier.clone()
    }

    fn sign_checkpoint(
        &self,
        timestamp_millis: u64,
        checkpoint: &CheckpointText,
    ) -> Result<NoteSignature, MirrorError> {
        if checkpoint.size() == 0 && checkpoint.hash() != &EMPTY_HASH {
            return Err(MirrorError::Note(NoteError::Format));
        }
        if !(1..=255).contains(&checkpoint.origin().len()) {
            return Err(MirrorError::Origin);
        }
        let timestamp_secs = timestamp_millis / 1000;
        let msg = build_cosigned_message(
            &self.name,
            timestamp_secs,
            checkpoint.origin(),
            0,
            checkpoint.size(),
            checkpoint.hash(),
        );
        let raw = self.signer.sign(&msg)?;
        if raw.len() != MlDsaLevel::L44.signature_len() {
            return Err(MirrorError::Signer(SignerError::SignatureLength));
        }
        // Fail closed if the underlying signer returns an invalid signature.
        self.signer.public_key().verify(&msg, &raw).map_err(|_| {
            MirrorError::Signer(SignerError::Backend(
                "mirror checkpoint signature failed self-verification",
            ))
        })?;
        let blob = checkpoint_cosignature(timestamp_secs, &raw);
        Ok(NoteSignature::new(self.name.clone(), self.key_id, blob))
    }

    fn sign_subtree(
        &self,
        log_origin: &str,
        subtree: &Subtree,
        hash: &Hash,
    ) -> Result<NoteSignature, MirrorError> {
        if !(1..=255).contains(&log_origin.len()) {
            return Err(MirrorError::Origin);
        }
        let msg =
            build_cosigned_message(&self.name, 0, log_origin, subtree.lo(), subtree.hi(), hash);
        let raw = self.signer.sign(&msg)?;
        if raw.len() != MlDsaLevel::L44.signature_len() {
            return Err(MirrorError::Signer(SignerError::SignatureLength));
        }
        self.signer.public_key().verify(&msg, &raw).map_err(|_| {
            MirrorError::Signer(SignerError::Backend(
                "mirror subtree signature failed self-verification",
            ))
        })?;
        Ok(NoteSignature::new(self.name.clone(), self.key_id, raw))
    }
}

struct Mirror {
    dir: PathBuf,
    origin: String,
    origin_hash: String,
    signer: MirrorCosigner,
    ca_verifiers: Vec<SubtreeV1Verifier>,
    sealer: TicketSealer,
    pending: Option<Known>,
    known: Vec<Known>,
    published: Option<Vec<u8>>,
    mirror_size: u64,
    last_mirror_ts_secs: u64,
    entries: Vec<Vec<u8>>,
    hashes: HashMap<u64, Hash>,
}

/// In-process handle. Clone shares the same directory and cosigner.
#[derive(Clone)]
pub struct MirrorHandle {
    inner: Arc<Mutex<Mirror>>,
}

impl MirrorHandle {
    /// Opens `dir`, creating it if needed, and loads or creates `ticket.key` at
    /// `ticket_key_path` (which must lie strictly outside `dir`).
    ///
    /// `mirror_signer` is a role-bound ML-DSA-44 [`Signer`] for
    /// [`MIRROR_COSIGNER_NAME`](crate::MIRROR_COSIGNER_NAME).
    /// `ca_public_keys` is the non-empty set of active/retiring ML-DSA-44 CA
    /// verifying keys trusted for `origin`.
    ///
    /// # Errors
    ///
    /// Returns an error if `origin` is invalid, `ca_public_keys` is empty,
    /// any key has the wrong ML-DSA level or duplicates another configured SPKI,
    /// `ticket_key_path` is inside `dir` or has invalid permissions, the
    /// directory cannot be created, or an existing checkpoint does not match
    /// its tiles or trusted keys.
    pub fn open(
        dir: &Path,
        ticket_key_path: &Path,
        origin: &str,
        mirror_signer: Arc<dyn Signer>,
        ca_public_keys: Vec<MlDsaPublicKey>,
    ) -> Result<Self, MirrorError> {
        Ok(Self {
            inner: Arc::new(Mutex::new(Mirror::open(
                dir,
                ticket_key_path,
                origin,
                mirror_signer,
                ca_public_keys,
            )?)),
        })
    }

    /// Returns the mirror cosigner's ML-DSA-44 public key.
    #[must_use]
    pub fn mirror_public_key(&self) -> MlDsaPublicKey {
        self.lock().signer.public_key().clone()
    }

    pub fn router(&self) -> axum::Router {
        crate::http::router(self.clone())
    }

    pub(crate) fn add_checkpoint(&self, body: &[u8]) -> Result<AddCheckpoint, MirrorError> {
        self.lock().add_checkpoint(body)
    }

    pub(crate) fn add_entries(&self, body: &[u8]) -> Result<AddEntries, MirrorError> {
        if body.len() > MAX_ENTRIES_BODY {
            return Ok(AddEntries::BadRequest);
        }
        self.lock().add_entries(body)
    }

    pub(crate) fn sign_subtree(&self, body: &[u8]) -> Result<SignSubtree, MirrorError> {
        self.lock().sign_subtree(body)
    }

    pub(crate) fn published(&self, origin_hash: Option<&str>) -> Option<Vec<u8>> {
        let mirror = self.lock();
        if origin_hash.is_some_and(|hash| hash != mirror.origin_hash) {
            return None;
        }
        mirror.published.clone()
    }

    pub(crate) fn tile(&self, origin_hash: Option<&str>, path: &str) -> Option<Vec<u8>> {
        let mirror = self.lock();
        if origin_hash.is_some_and(|hash| hash != mirror.origin_hash) {
            return None;
        }
        mirror.read_tile(path)
    }

    fn lock(&self) -> MutexGuard<'_, Mirror> {
        self.inner
            .lock()
            .unwrap_or_else(|poison| poison.into_inner())
    }
}

impl Mirror {
    fn open(
        dir: &Path,
        ticket_key_path: &Path,
        origin: &str,
        mirror_signer: Arc<dyn Signer>,
        ca_public_keys: Vec<MlDsaPublicKey>,
    ) -> Result<Self, MirrorError> {
        if !valid_origin(origin) {
            return Err(MirrorError::Origin);
        }
        if ca_public_keys.is_empty() {
            return Err(MirrorError::NoCaKeys);
        }
        for ca_key in &ca_public_keys {
            if ca_key.level() != MlDsaLevel::L44 {
                return Err(MirrorError::Key(KeyError::Encoding(
                    "CA cosigner public key must be ML-DSA-44",
                )));
            }
        }

        let mirror_name = KeyName::new(MIRROR_COSIGNER_NAME.to_owned())?;
        let ca_name = KeyName::new(CA_COSIGNER_NAME.to_owned())?;
        let signer = MirrorCosigner::new(mirror_name, mirror_signer)?;

        // Enforce pairwise SPKI distinctness across mirror cosigner and all CA keys.
        let mirror_spki = signer.public_key().spki_der();
        let ca_spkis: Vec<(String, Vec<u8>)> = ca_public_keys
            .iter()
            .enumerate()
            .map(|(i, k)| (format!("ca-cosigner[{i}]"), k.spki_der()))
            .collect();
        let mut checks: Vec<(&str, &[u8])> = Vec::with_capacity(1 + ca_spkis.len());
        checks.push(("mirror-cosigner", mirror_spki.as_slice()));
        for (label, spki) in &ca_spkis {
            checks.push((label.as_str(), spki.as_slice()));
        }
        require_distinct_spkis(checks)?;

        let mut ca_verifiers = Vec::with_capacity(ca_public_keys.len());
        let mut seen_key_ids = HashSet::with_capacity(ca_public_keys.len());
        for ca_key in ca_public_keys {
            let verifier = SubtreeV1Verifier::new(ca_name.clone(), ca_key)?;
            if !seen_key_ids.insert(verifier.key_id()) {
                return Err(MirrorError::DuplicateCaKeyId);
            }
            ca_verifiers.push(verifier);
        }

        let dir = std::path::absolute(dir)?;
        create_dir_durably(&dir)?;
        let ticket_key = load_or_create_ticket_key_at(&dir, ticket_key_path)?;
        let sealer = TicketSealer::new(&ticket_key);
        drop(ticket_key);

        let mut mirror = Self {
            dir,
            origin_hash: origin_hash(origin),
            origin: origin.to_owned(),
            signer,
            ca_verifiers,
            sealer,
            pending: None,
            known: Vec::new(),
            published: None,
            mirror_size: 0,
            last_mirror_ts_secs: 0,
            entries: Vec::new(),
            hashes: HashMap::new(),
        };
        write_durably(
            &mirror.dir.join("landmarks.txt"),
            EMPTY_LANDMARKS.as_bytes(),
        )?;
        if read_frontier(&mirror.dir)? == 0 && !mirror.dir.join("next-entry").try_exists()? {
            write_frontier(&mirror.dir, 0)?;
        }
        mirror.reload()?;
        Ok(mirror)
    }

    fn reload(&mut self) -> Result<(), MirrorError> {
        let count = read_frontier(&self.dir)?;
        self.entries = load_entries(&self.dir, count)?;
        self.rebuild_hashes()?;
        if let Some(bytes) = read_if_present(&self.dir.join("checkpoint"))? {
            self.install_published(&bytes)?;
        }
        if let Some(bytes) = read_if_present(&self.dir.join("pending-checkpoint"))? {
            self.install_pending(&bytes)?;
        } else if let Some(known) = self.known.iter().find(|item| item.size == self.mirror_size) {
            self.pending = Some(known.clone());
        }
        Ok(())
    }

    fn rebuild_hashes(&mut self) -> Result<(), MirrorError> {
        self.hashes.clear();
        for (index, entry) in self.entries.iter().enumerate() {
            let index = u64_len(index)?;
            tree::absorb(&mut self.hashes, index, entry)?;
        }
        Ok(())
    }

    fn add_checkpoint(&mut self, body: &[u8]) -> Result<AddCheckpoint, MirrorError> {
        let validated = match validate_add_checkpoint_request(body) {
            Ok(validated) => validated,
            Err(_) => return Ok(AddCheckpoint::BadRequest),
        };
        let (old_size, proof, checkpoint, text) = validated.into_parts();
        if text.origin() != self.origin {
            return Ok(AddCheckpoint::UnknownOrigin);
        }
        let Ok((verified_ca_sigs, _)) = checkpoint.verify(&self.ca_list()) else {
            return Ok(AddCheckpoint::Forbidden);
        };
        let current_size = self.pending.as_ref().map(|pending| pending.size);
        let current = self.pending.as_ref().map(|pending| CheckpointState {
            size: pending.size,
            hash: pending.hash,
        });
        let new = CheckpointState {
            size: text.size(),
            hash: *text.hash(),
        };
        if let Err(error) = validate_checkpoint_transition(current, old_size, new, &proof) {
            return Ok(transition_status(error, current_size.unwrap_or(0)));
        }
        // Retain only cryptographically verified CA cosigner signature(s).
        // This response is not a mirror cosignature.
        let clean_note = Note::new(checkpoint.text(), &verified_ca_sigs)?;
        let known = Known {
            size: text.size(),
            hash: *text.hash(),
            note: clean_note.to_bytes(),
        };
        write_durably(&self.dir.join("pending-checkpoint"), &known.note)?;
        self.pending = Some(known.clone());
        self.remember(known);
        Ok(AddCheckpoint::Stored)
    }

    fn add_entries(&mut self, body: &[u8]) -> Result<AddEntries, MirrorError> {
        let mut cursor = Cursor::new(body);
        let header = match AddEntriesRequestHeader::read_from(&mut cursor) {
            Ok(header) => header,
            Err(_) => return Ok(AddEntries::BadRequest),
        };
        if header.log_origin != self.origin {
            return Ok(AddEntries::UnknownOrigin);
        }
        let Some(pending) = self.pending.clone() else {
            return Ok(AddEntries::Unprocessable);
        };
        let next_entry = self.entry_count()?;
        let Some(target) = self.find_target(header.upload_end, &header.ticket) else {
            return Ok(AddEntries::Conflict(self.mirror_info(
                pending.size,
                next_entry,
                &pending.note,
            )));
        };
        if header.upload_start > next_entry {
            return Ok(AddEntries::Conflict(self.mirror_info(
                pending.size,
                next_entry,
                &pending.note,
            )));
        }
        let excess = next_entry
            .min(header.upload_end)
            .saturating_sub(header.upload_start);
        if excess > PACKAGE_ALIGNMENT {
            return Ok(AddEntries::Conflict(self.mirror_info(
                pending.size,
                next_entry,
                &pending.note,
            )));
        }
        match self.ingest(&mut cursor, &header, &target)? {
            Ingest::BadRequest => Ok(AddEntries::BadRequest),
            Ingest::Rejected { saved } => {
                if saved {
                    self.persist_entries_from(header.upload_start)?;
                }
                Ok(AddEntries::Unprocessable)
            }
            Ingest::NeedMore => {
                self.persist_entries_from(header.upload_start)?;
                let next_entry = self.entry_count()?;
                Ok(AddEntries::Accepted(self.mirror_info(
                    header.upload_end,
                    next_entry,
                    &target.note,
                )))
            }
            Ingest::Complete => self.finish_upload(&header, &target),
        }
    }

    fn sign_subtree(&mut self, body: &[u8]) -> Result<SignSubtree, MirrorError> {
        let validated = match validate_sign_subtree_request(body) {
            Ok(validated) => validated,
            Err(_) => return Ok(SignSubtree::BadRequest),
        };
        if validated.checkpoint_text().origin() != self.origin {
            return Ok(SignSubtree::UnknownOrigin);
        }
        // The single signature selects the key. A CA signature is not this key.
        if verify_trusted_checkpoint_signature(validated.checkpoint(), &self.mirror_list()).is_err()
        {
            return Ok(SignSubtree::Forbidden);
        }
        if let Err(error) = validate_sign_subtree_proof(&validated) {
            return Ok(match error {
                SignSubtreeValidationError::ConsistencyProofFailed => SignSubtree::Unprocessable,
                _ => SignSubtree::BadRequest,
            });
        }
        let signature = self.signer.sign_subtree(
            self.origin.as_str(),
            validated.subtree(),
            validated.subtree_hash(),
        )?;
        Ok(SignSubtree::Signed(serialize_sign_subtree_response(
            signature.signature(),
        )))
    }

    fn ingest(
        &mut self,
        reader: &mut dyn Read,
        header: &AddEntriesRequestHeader,
        target: &Known,
    ) -> Result<Ingest, MirrorError> {
        let mut saved = false;
        let mut saw_range = false;
        for (start, end) in package_ranges_of(header.upload_start, header.upload_end) {
            saw_range = true;
            let count = end - start;
            let package = match EntryPackage::read_from(&mut *reader, count) {
                Ok(package) => package,
                Err(_) => {
                    return Ok(if saved {
                        Ingest::NeedMore
                    } else {
                        Ingest::BadRequest
                    });
                }
            };
            if tree::verify_package(
                &self.entries,
                start,
                end,
                &package,
                target.size,
                target.hash,
            )
            .is_err()
            {
                return Ok(Ingest::Rejected { saved });
            }
            self.append_package(start, &package)?;
            saved = true;
        }
        if saw_range || header.upload_start == header.upload_end {
            Ok(Ingest::Complete)
        } else {
            Ok(Ingest::BadRequest)
        }
    }

    fn append_package(&mut self, start: u64, package: &EntryPackage) -> Result<(), MirrorError> {
        let start_index = usize::try_from(start).map_err(|_| MirrorError::Corrupt("index"))?;
        if start_index > self.entries.len() {
            return Err(MirrorError::Corrupt("entry gap"));
        }
        let overlap = self.entries.len() - start_index;
        if overlap > package.entries.len()
            || package.entries[..overlap] != self.entries[start_index..]
        {
            return Err(MirrorError::Corrupt("stored entry mismatch"));
        }
        for (offset, entry) in package.entries.iter().enumerate().skip(overlap) {
            let index = start + u64_len(offset)?;
            tree::absorb(&mut self.hashes, index, entry)?;
            self.entries.push(entry.clone());
        }
        Ok(())
    }

    fn finish_upload(
        &mut self,
        header: &AddEntriesRequestHeader,
        target: &Known,
    ) -> Result<AddEntries, MirrorError> {
        let count = self.entry_count()?;
        if count < header.upload_end || header.upload_end < self.mirror_size {
            let pending_size = self.pending.as_ref().map(|pending| pending.size);
            let note = self
                .pending
                .as_ref()
                .map(|pending| pending.note.clone())
                .unwrap_or_else(|| target.note.clone());
            return Ok(AddEntries::Conflict(self.mirror_info(
                pending_size.unwrap_or(header.upload_end),
                count,
                &note,
            )));
        }
        self.persist_entries_from(header.upload_start)?;
        let root = tree_hash(
            header.upload_end,
            &MapReader {
                hashes: &self.hashes,
            },
        )?;
        if root != target.hash {
            return Ok(AddEntries::Unprocessable);
        }
        self.write_hash_tiles(self.mirror_size, header.upload_end)?;
        let lines = self.sign_and_publish(target)?;
        Ok(AddEntries::Signed(lines))
    }

    fn sign_and_publish(&mut self, target: &Known) -> Result<Vec<u8>, MirrorError> {
        let ca_note = Note::from_bytes(&target.note)?;
        let text = CheckpointText::from_bytes(ca_note.text())?;
        let ts_millis = now_millis()?.max(self.last_mirror_ts_secs.saturating_mul(1000));
        let signature = self.signer.sign_checkpoint(ts_millis, &text)?;
        let lines = serialize_add_checkpoint_response(std::slice::from_ref(&signature));
        let published = note_with_mirror(&ca_note, &self.signer, signature)?;
        let bytes = published.to_bytes();
        // The mirror checkpoint is durable before the signature line is returned.
        write_durably(&self.dir.join("checkpoint"), &bytes)?;
        self.published = Some(bytes);
        self.mirror_size = text.size();
        self.last_mirror_ts_secs = ts_millis / 1000;
        self.remember(target.clone());
        self.remove_replaced_partials();
        Ok(lines)
    }

    fn install_published(&mut self, bytes: &[u8]) -> Result<(), MirrorError> {
        let note = Note::from_bytes(bytes)?;
        note.verify(&self.ca_list()).map_err(|err| match err {
            NoteError::UnverifiedNote => {
                MirrorError::PersistedCheckpointUntrustedCa { file: "checkpoint" }
            }
            _ => MirrorError::Corrupt("published CA signature"),
        })?;
        let (mirror_sigs, _) = note
            .verify(&self.mirror_list())
            .map_err(|_| MirrorError::Corrupt("published mirror signature"))?;
        let mirror_verifier = self.signer.verifier();
        let mirror_ts_secs = mirror_sigs
            .iter()
            .filter_map(|sig| {
                mirror_verifier
                    .extract_timestamp_millis(sig.signature())
                    .ok()
                    .flatten()
            })
            .map(|ms| ms / 1000)
            .max()
            .unwrap_or(0);
        let text = CheckpointText::from_bytes(note.text())?;
        if text.origin() != self.origin {
            return Err(MirrorError::Corrupt("checkpoint origin"));
        }
        if text.size() > self.entry_count()? {
            return Err(MirrorError::Corrupt("checkpoint ahead of entries"));
        }
        let root = tree_hash(
            text.size(),
            &MapReader {
                hashes: &self.hashes,
            },
        )?;
        if root != *text.hash() {
            return Err(MirrorError::Corrupt("checkpoint hash"));
        }
        let ca_note = note_without_mirror(&note, &self.signer)?;
        self.mirror_size = text.size();
        self.last_mirror_ts_secs = self.last_mirror_ts_secs.max(mirror_ts_secs);
        self.published = Some(bytes.to_vec());
        self.remember(Known {
            size: text.size(),
            hash: *text.hash(),
            note: ca_note.to_bytes(),
        });
        Ok(())
    }

    fn install_pending(&mut self, bytes: &[u8]) -> Result<(), MirrorError> {
        let known = self.known_from_ca_note(bytes, "pending-checkpoint")?;
        if known.size < self.mirror_size {
            return Err(MirrorError::Corrupt(
                "pending checkpoint is behind the mirror",
            ));
        }
        if let Some(published) = self.known.iter().find(|item| item.size == known.size)
            && published.hash != known.hash
        {
            return Err(MirrorError::Corrupt(
                "pending checkpoint diverges from published checkpoint",
            ));
        }
        self.pending = Some(known.clone());
        self.remember(known);
        Ok(())
    }

    fn known_from_ca_note(&self, bytes: &[u8], file: &'static str) -> Result<Known, MirrorError> {
        let note = Note::from_bytes(bytes)?;
        let text = CheckpointText::from_bytes(note.text())?;
        if text.origin() != self.origin {
            return Err(MirrorError::Corrupt("pending origin"));
        }
        let (verified_ca_sigs, _) = note.verify(&self.ca_list()).map_err(|err| match err {
            NoteError::UnverifiedNote => MirrorError::PersistedCheckpointUntrustedCa { file },
            _ => MirrorError::Corrupt("pending CA signature"),
        })?;
        let clean_note = Note::new(note.text(), &verified_ca_sigs)?;
        Ok(Known {
            size: text.size(),
            hash: *text.hash(),
            note: clean_note.to_bytes(),
        })
    }

    fn find_target(&self, upload_end: u64, ticket: &[u8]) -> Option<Known> {
        if upload_end < self.mirror_size {
            return None;
        }
        if let Some(pending) = self
            .pending
            .as_ref()
            .filter(|pending| pending.size == upload_end)
        {
            return Some(pending.clone());
        }
        if let Some(known) = self.known.iter().find(|item| item.size == upload_end) {
            return Some(known.clone());
        }
        let bytes = self.sealer.open(ticket, self.origin.as_bytes()).ok()?;
        let known = self.known_from_ca_note(&bytes, "ticket").ok()?;
        (known.size == upload_end && known.size >= self.mirror_size).then_some(known)
    }

    fn persist_entries_from(&self, from: u64) -> Result<(), MirrorError> {
        let count = self.entry_count()?;
        let full = u64::from(TlogTile::FULL_WIDTH);
        let mut index = from / full * full;
        while index < count {
            let tile_index = index / full;
            let window_end = index.saturating_add(full).min(count);
            let start = usize::try_from(index).map_err(|_| MirrorError::Corrupt("index"))?;
            let end = usize::try_from(window_end).map_err(|_| MirrorError::Corrupt("index"))?;
            let width = u32::try_from(end - start).map_err(|_| MirrorError::Corrupt("width"))?;
            let bytes = crate::durable::encode_bundle(&self.entries[start..end])?;
            let path = bundle_file(tile_index, width);
            write_durably(&self.dir.join(path), &bytes)?;
            index = window_end;
        }
        write_frontier(&self.dir, count)
    }

    fn write_hash_tiles(&self, old_size: u64, new_size: u64) -> Result<(), MirrorError> {
        let reader = MapReader {
            hashes: &self.hashes,
        };
        for tile in TlogTile::new_tiles(old_size, new_size) {
            let data = tile.read_data(&reader)?;
            write_durably(&self.dir.join(tile.path()), &data)?;
        }
        Ok(())
    }

    fn remove_replaced_partials(&self) {
        for tile in TlogTile::new_tiles(0, self.mirror_size) {
            if tile.width() == TlogTile::FULL_WIDTH {
                let _ = fs::remove_dir_all(self.dir.join(format!("{}.p", tile.path())));
            }
        }
        let full = u64::from(TlogTile::FULL_WIDTH);
        for index in 0..self.mirror_size / full {
            let path = bundle_file(index, TlogTile::FULL_WIDTH);
            let _ = fs::remove_dir_all(self.dir.join(format!("{path}.p")));
        }
    }

    fn read_tile(&self, path: &str) -> Option<Vec<u8>> {
        if path.contains("..") || Tile::from_path(path, false, PathElem::Entries).is_err() {
            return None;
        }
        fs::read(self.dir.join(path)).ok()
    }

    fn mirror_info(&self, tree_size: u64, next_entry: u64, note: &[u8]) -> Vec<u8> {
        let ticket = self.sealer.seal(note, self.origin.as_bytes());
        MirrorInfo {
            tree_size,
            next_entry,
            ticket,
        }
        .to_body()
    }

    fn remember(&mut self, known: Known) {
        if let Some(slot) = self.known.iter_mut().find(|item| item.size == known.size) {
            *slot = known;
            return;
        }
        self.known.push(known);
        while self.known.len() > KNOWN_LIMIT {
            let pending_size = self.pending.as_ref().map(|pending| pending.size);
            let mirror_size = self.mirror_size;
            let Some(position) = self
                .known
                .iter()
                .position(|item| item.size != mirror_size && Some(item.size) != pending_size)
            else {
                break;
            };
            self.known.remove(position);
        }
    }

    fn entry_count(&self) -> Result<u64, MirrorError> {
        u64_len(self.entries.len())
    }

    fn ca_list(&self) -> VerifierList {
        VerifierList::new(
            self.ca_verifiers
                .iter()
                .map(|verifier| Box::new(verifier.clone()) as Box<dyn NoteVerifier>)
                .collect(),
        )
    }

    fn mirror_list(&self) -> VerifierList {
        VerifierList::new(vec![Box::new(self.signer.verifier())])
    }
}

fn package_ranges_of(start: u64, end: u64) -> impl Iterator<Item = (u64, u64)> {
    tlog_mirror::package_ranges(start, end)
}

fn bundle_file(index: u64, width: u32) -> String {
    crate::durable::bundle_path(index, width)
}

fn transition_status(error: CheckpointTransitionError, current_size: u64) -> AddCheckpoint {
    match error {
        CheckpointTransitionError::OldSizeMismatch => {
            AddCheckpoint::Conflict { size: current_size }
        }
        CheckpointTransitionError::HashMismatch
        | CheckpointTransitionError::InvalidEmptyTreeHash
        | CheckpointTransitionError::ProofMustBeEmpty(_)
        | CheckpointTransitionError::ConsistencyProofFailed => AddCheckpoint::Unprocessable,
    }
}

fn note_with_mirror(
    ca_note: &Note,
    signer: &MirrorCosigner,
    mirror_signature: NoteSignature,
) -> Result<Note, MirrorError> {
    let mut signatures = Vec::new();
    for signature in ca_note.signatures() {
        if !is_mirror_sig(signer, signature) {
            signatures.push(signature.clone());
        }
    }
    signatures.push(mirror_signature);
    Ok(Note::new(ca_note.text(), &signatures)?)
}

fn note_without_mirror(note: &Note, signer: &MirrorCosigner) -> Result<Note, MirrorError> {
    let signatures: Vec<_> = note
        .signatures()
        .iter()
        .filter(|signature| !is_mirror_sig(signer, signature))
        .cloned()
        .collect();
    if signatures.is_empty() {
        return Err(MirrorError::Corrupt(
            "published checkpoint has no CA signature",
        ));
    }
    Ok(Note::new(note.text(), &signatures)?)
}

fn is_mirror_sig(signer: &MirrorCosigner, signature: &NoteSignature) -> bool {
    signature.name() == signer.name() && signature.id() == signer.key_id()
}

fn now_millis() -> Result<u64, MirrorError> {
    let millis = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(|_| MirrorError::Clock)?
        .as_millis();
    u64::try_from(millis).map_err(|_| MirrorError::Clock)
}

fn valid_origin(origin: &str) -> bool {
    (1..=255).contains(&origin.len()) && origin.bytes().all(|byte| byte >= 0x20 && byte != b'+')
}
