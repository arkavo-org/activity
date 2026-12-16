//! Pending checkpoint, entry packages, authenticated landmarks, and the
//! published mirror note.
//!
//! `add-checkpoint` stores the CA-signed note and does not cosign. The mirror
//! key signs only after every entry through that size is durable.
//!
//! Signing runs exclusively through the role-bound, non-exporting [`Signer`]
//! trait (`aws-lc-rs`, PKCS#11 HSM, or KMS-envelope). Multiple active/retiring
//! CA verifying keys may be configured for zero-downtime CA cosigner rotation
//! while preserving strict monotonic progression and anti-equivocation across
//! all keys.
//!
//! Public read paths (`GET checkpoint`, `GET landmarks`, `GET tile/...`,
//! `/readyz`, `/metrics`) never contend on the submission mutex.

use crate::EMPTY_LANDMARKS;
use crate::durable::{
    create_dir_durably, load_entries, load_or_create_ticket_key_at, lock_mirror_dir, read_frontier,
    read_if_present, read_regular_nofollow, u64_len, write_durably, write_frontier,
};
use crate::error::MirrorError;
use crate::identity::MirrorIdentity;
use crate::keys::{KeyError, MlDsaLevel, MlDsaPublicKey, SubtreeV1Verifier};
use crate::landmarks::{
    LandmarkDocument, LandmarksCoseError, LandmarksTransitionError, unverified_payload,
    verify_landmarks_cose,
};
use crate::metrics::{MirrorGaugeSnapshot, MirrorMetrics};
use crate::signer::{Signer, SignerError, SignerRole, require_distinct_spkis};
use crate::tree::{self, MapReader};
use signed_note::{KeyName, Note, NoteError, NoteSignature, NoteVerifier, VerifierList};
use std::collections::{HashMap, HashSet};
use std::fs::{self, File};
use std::io::Cursor;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, MutexGuard, RwLock};
use std::time::{SystemTime, UNIX_EPOCH};
use tlog_checkpoint::CheckpointText;
use tlog_core::{
    EMPTY_HASH, Hash, HashReader, Subtree, TlogError, record_hash, stored_hash_index,
    stored_hashes_for_record_hash, tree_hash, verify_subtree_consistency_proof,
};
use tlog_cosignature::subtree_v1::{build_cosigned_message, checkpoint_cosignature};
use tlog_mirror::{
    AddEntriesRequestHeader, EntryPackage, MirrorInfo, PACKAGE_ALIGNMENT, TicketSealer,
};
use tlog_tiles::{PathElem, Tile, TlogTile};
use tlog_witness::{
    CheckpointState, CheckpointTransitionError, parse_sign_subtree_request,
    serialize_add_checkpoint_response, serialize_sign_subtree_response,
    validate_add_checkpoint_request, validate_checkpoint_transition,
    verify_trusted_checkpoint_signature,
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

pub(crate) enum UpdateLandmarks {
    Stored,
    Forbidden,
    BadRequest,
    PayloadTooLarge,
    Rollback,
    AheadOfCommittedTree,
    Equivocation,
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

/// The last accepted `COSE_Sign1` landmarks envelope, signature included.
const LANDMARKS_FILE: &str = "landmarks.cose";
/// Where versions up to 0.2.4 stored the landmarks text without its signature.
const UNSIGNED_LANDMARKS_FILE: &str = "landmarks.txt";

/// Lock-isolated read snapshot served on the public tile/checkpoint/landmarks
/// listener and admin `/readyz` + `/metrics` endpoints without taking the
/// submission mutex.
struct PublishedSnapshot {
    checkpoint: Option<Vec<u8>>,
    /// `None` while the stored document is not verified.
    landmarks: Option<Vec<u8>>,
    gauges: MirrorGaugeSnapshot,
}

struct Mirror {
    dir: PathBuf,
    _lock: File,
    identity: MirrorIdentity,
    signer: MirrorCosigner,
    ca_verifiers: Vec<SubtreeV1Verifier>,
    sealer: TicketSealer,
    pending: Option<Known>,
    known: Vec<Known>,
    published: Option<Vec<u8>>,
    /// Last stored document. A new one must be consistent with it.
    landmarks: Option<LandmarkDocument>,
    /// Document to serve, or `None` while the stored one is not verified.
    landmarks_bytes: Option<Vec<u8>>,
    mirror_size: u64,
    last_mirror_ts_secs: u64,
    entries: Vec<Vec<u8>>,
    hashes: HashMap<u64, Hash>,
}

/// In-process mirror handle. Clone shares the same directory, cosigner, and
/// operational metrics.
#[derive(Clone)]
pub struct MirrorHandle {
    inner: Arc<Mutex<Mirror>>,
    snapshot: Arc<RwLock<PublishedSnapshot>>,
    dir: Arc<PathBuf>,
    identity: Arc<MirrorIdentity>,
    mirror_public: MlDsaPublicKey,
    log_operator_key: Option<Arc<MlDsaPublicKey>>,
    metrics: Arc<MirrorMetrics>,
}

impl MirrorHandle {
    /// Opens `dir`, creating it if needed, and loads or creates `ticket.key` at
    /// `ticket_key_path` (which must lie strictly outside `dir`).
    ///
    /// `identity` provides the validated CA/mirror Trust Anchor IDs, cosigner
    /// names, log origin, and public route prefixes. `mirror_signer` is a
    /// role-bound ML-DSA-44 [`Signer`]. `ca_public_keys` is the non-empty set
    /// of active/retiring ML-DSA-44 CA verifying keys trusted for `identity`.
    /// `log_operator_key`, when provided, is the ML-DSA-87 public key
    /// authenticating `POST /mtc/mirror/landmarks`.
    ///
    /// # Errors
    ///
    /// Returns an error if `ca_public_keys` is empty, any key has the wrong
    /// ML-DSA level or duplicates another configured SPKI, `ticket_key_path` is
    /// inside `dir` or has invalid permissions, the directory cannot be created
    /// or is already opened by another mirror instance, or persisted
    /// checkpoints/landmarks fail integrity checks.
    pub fn open(
        dir: &Path,
        ticket_key_path: &Path,
        identity: MirrorIdentity,
        mirror_signer: Arc<dyn Signer>,
        ca_public_keys: Vec<MlDsaPublicKey>,
        log_operator_key: Option<MlDsaPublicKey>,
    ) -> Result<Self, MirrorError> {
        let mirror = Mirror::open(
            dir,
            ticket_key_path,
            identity.clone(),
            mirror_signer,
            ca_public_keys,
            log_operator_key.as_ref(),
        )?;
        let snapshot = PublishedSnapshot {
            checkpoint: mirror.published.clone(),
            landmarks: mirror.landmarks_bytes.clone(),
            gauges: mirror.gauge_snapshot(),
        };
        let abs_dir = mirror.dir.clone();
        let mirror_public = mirror.signer.public_key().clone();
        Ok(Self {
            inner: Arc::new(Mutex::new(mirror)),
            snapshot: Arc::new(RwLock::new(snapshot)),
            dir: Arc::new(abs_dir),
            identity: Arc::new(identity),
            mirror_public,
            log_operator_key: log_operator_key.map(Arc::new),
            metrics: Arc::new(MirrorMetrics::new()),
        })
    }

    /// Returns the validated CA/mirror identity for this mirror.
    #[must_use]
    pub fn identity(&self) -> &MirrorIdentity {
        &self.identity
    }

    /// Returns the mirror cosigner's ML-DSA-44 public key.
    #[must_use]
    pub fn mirror_public_key(&self) -> MlDsaPublicKey {
        self.mirror_public.clone()
    }

    /// Returns the operational Prometheus metrics registry.
    #[must_use]
    pub fn metrics(&self) -> &MirrorMetrics {
        &self.metrics
    }

    /// Submission-only Axum router (`POST /mtc/mirror/*`).
    ///
    /// Mount ONLY on the restricted `--listen` address.
    pub fn submission_router(&self) -> axum::Router {
        crate::http::submission_router(self.clone())
    }

    /// Public read-only Axum router (`GET` checkpoint, landmarks, and tiles).
    ///
    /// Mount ONLY on `--public-listen`. Never exposes `POST /mtc/mirror/*`.
    pub fn public_router(&self) -> axum::Router {
        crate::http::public_router(self.clone())
    }

    /// Admin operational router (`GET /healthz`, `GET /readyz`, `GET /metrics`).
    ///
    /// Mount ONLY on the optional loopback `--admin-listen` address.
    pub fn admin_router(&self) -> axum::Router {
        crate::http::admin_router(self.clone())
    }

    /// Combined in-process router (submission + public) for embedded callers.
    ///
    /// The `activity-mtcd` daemon never uses this merged router; it mounts
    /// [`Self::submission_router`] and [`Self::public_router`] on separate
    /// listeners and runtimes.
    pub fn router(&self) -> axum::Router {
        self.submission_router().merge(self.public_router())
    }

    /// Returns a live gauge snapshot without locking the submission mutex.
    #[must_use]
    pub fn gauges(&self) -> MirrorGaugeSnapshot {
        self.snapshot
            .read()
            .unwrap_or_else(|poison| poison.into_inner())
            .gauges
    }

    /// Verifies that the mirror storage directory is accessible and returns the
    /// current gauge snapshot for `/readyz`.
    ///
    /// # Errors
    /// Returns an I/O error if the storage directory is no longer accessible.
    pub fn health_check(&self) -> Result<MirrorGaugeSnapshot, MirrorError> {
        let meta = fs::metadata(&*self.dir)?;
        if !meta.is_dir() {
            return Err(MirrorError::Corrupt("mirror directory missing"));
        }
        Ok(self.gauges())
    }

    pub(crate) fn add_checkpoint(&self, body: &[u8]) -> Result<AddCheckpoint, MirrorError> {
        let mut mirror = self.lock();
        let result = mirror.add_checkpoint(body);
        self.refresh_snapshot(&mirror);
        result
    }

    pub(crate) fn add_entries(&self, body: &[u8]) -> Result<AddEntries, MirrorError> {
        if body.len() > MAX_ENTRIES_BODY {
            return Ok(AddEntries::BadRequest);
        }
        let mut mirror = self.lock();
        let result = mirror.add_entries(body);
        self.refresh_snapshot(&mirror);
        result
    }

    pub(crate) fn sign_subtree(&self, body: &[u8]) -> Result<SignSubtree, MirrorError> {
        self.lock().sign_subtree(body)
    }

    pub(crate) fn update_landmarks(
        &self,
        cose_bytes: &[u8],
    ) -> Result<UpdateLandmarks, MirrorError> {
        let Some(log_op_key) = &self.log_operator_key else {
            return Ok(UpdateLandmarks::Forbidden);
        };
        let payload =
            match verify_landmarks_cose(cose_bytes, self.identity.log_origin(), log_op_key) {
                Ok(bytes) => bytes,
                Err(LandmarksCoseError::TooLarge) => return Ok(UpdateLandmarks::PayloadTooLarge),
                Err(LandmarksCoseError::Malformed(_)) => return Ok(UpdateLandmarks::BadRequest),
                Err(LandmarksCoseError::Unauthorized(_)) => return Ok(UpdateLandmarks::Forbidden),
            };
        let now_secs = now_millis()? / 1000;
        let doc = match LandmarkDocument::parse(&payload, now_secs) {
            Ok(doc) => doc,
            Err(_) => return Ok(UpdateLandmarks::BadRequest),
        };

        let mut mirror = self.lock();
        match LandmarkDocument::check_transition(
            mirror.landmarks.as_ref(),
            &doc,
            mirror.mirror_size,
        ) {
            Ok(()) => {}
            Err(LandmarksTransitionError::Rollback) => return Ok(UpdateLandmarks::Rollback),
            Err(LandmarksTransitionError::AheadOfCommittedTree) => {
                return Ok(UpdateLandmarks::AheadOfCommittedTree);
            }
            Err(LandmarksTransitionError::Equivocation) => {
                return Ok(UpdateLandmarks::Equivocation);
            }
        }
        write_durably(&mirror.dir.join(LANDMARKS_FILE), cose_bytes)?;
        // Ignored from now on, so a failure to remove it does no harm.
        let _ = std::fs::remove_file(mirror.dir.join(UNSIGNED_LANDMARKS_FILE));
        mirror.landmarks = Some(doc);
        mirror.landmarks_bytes = Some(payload);
        self.refresh_snapshot(&mirror);
        Ok(UpdateLandmarks::Stored)
    }

    pub(crate) fn published(&self, origin_hash: Option<&str>) -> Option<Vec<u8>> {
        if origin_hash.is_some_and(|hash| hash != self.identity.origin_hash()) {
            return None;
        }
        self.snapshot
            .read()
            .unwrap_or_else(|poison| poison.into_inner())
            .checkpoint
            .clone()
    }

    /// Returns the document to serve, or `None` while the stored one is not verified.
    pub(crate) fn landmarks_bytes(&self) -> Option<Vec<u8>> {
        self.snapshot
            .read()
            .unwrap_or_else(|poison| poison.into_inner())
            .landmarks
            .clone()
    }

    pub(crate) fn tile(&self, origin_hash: Option<&str>, path: &str) -> Option<Vec<u8>> {
        if origin_hash.is_some_and(|hash| hash != self.identity.origin_hash()) {
            return None;
        }
        if path.contains("..") || Tile::from_path(path, false, PathElem::Entries).is_err() {
            return None;
        }
        read_regular_nofollow(&self.dir.join(path), MAX_ENTRIES_BODY as u64).ok()
    }

    fn refresh_snapshot(&self, mirror: &Mirror) {
        let mut snap = self
            .snapshot
            .write()
            .unwrap_or_else(|poison| poison.into_inner());
        snap.checkpoint = mirror.published.clone();
        snap.landmarks = mirror.landmarks_bytes.clone();
        snap.gauges = mirror.gauge_snapshot();
    }

    fn lock(&self) -> MutexGuard<'_, Mirror> {
        self.inner
            .lock()
            .unwrap_or_else(|poison| poison.into_inner())
    }
}

/// Parses a stored checkpoint. Versions before this check could store one with
/// extension lines, which the signatures don't cover.
fn persisted_checkpoint_text(note: &Note) -> Result<CheckpointText, MirrorError> {
    let text = CheckpointText::from_bytes(note.text())?;
    if !text.extension().is_empty() {
        return Err(MirrorError::Corrupt(
            "checkpoint has unsigned lines after the root hash; remove them from the file",
        ));
    }
    Ok(text)
}

impl Mirror {
    fn open(
        dir: &Path,
        ticket_key_path: &Path,
        identity: MirrorIdentity,
        mirror_signer: Arc<dyn Signer>,
        ca_public_keys: Vec<MlDsaPublicKey>,
        log_operator_key: Option<&MlDsaPublicKey>,
    ) -> Result<Self, MirrorError> {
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
        if let Some(log_op) = log_operator_key
            && log_op.level() != MlDsaLevel::L87
        {
            return Err(MirrorError::Key(KeyError::Encoding(
                "log-operator public key must be ML-DSA-87",
            )));
        }

        let mirror_name = KeyName::new(identity.mirror_cosigner_name().to_owned())?;
        let ca_name = KeyName::new(identity.ca_cosigner_name().to_owned())?;
        let signer = MirrorCosigner::new(mirror_name, mirror_signer)?;

        // Enforce pairwise SPKI distinctness across mirror cosigner, all CA
        // verifying keys, and optional log-operator SPKI.
        let mirror_spki = signer.public_key().spki_der();
        let ca_spkis: Vec<(String, Vec<u8>)> = ca_public_keys
            .iter()
            .enumerate()
            .map(|(i, k)| (format!("ca-cosigner[{i}]"), k.spki_der()))
            .collect();
        let log_op_spki = log_operator_key.map(MlDsaPublicKey::spki_der);
        let mut checks: Vec<(&str, &[u8])> = Vec::with_capacity(2 + ca_spkis.len());
        checks.push(("mirror-cosigner", mirror_spki.as_slice()));
        for (label, spki) in &ca_spkis {
            checks.push((label.as_str(), spki.as_slice()));
        }
        if let Some(spki) = &log_op_spki {
            checks.push(("log-operator", spki.as_slice()));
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
        let lock = lock_mirror_dir(&dir)?;
        let ticket_key = load_or_create_ticket_key_at(&dir, ticket_key_path)?;
        let sealer = TicketSealer::new(&ticket_key);
        drop(ticket_key);

        let mut mirror = Self {
            dir,
            _lock: lock,
            identity,
            signer,
            ca_verifiers,
            sealer,
            pending: None,
            known: Vec::new(),
            published: None,
            landmarks: None,
            landmarks_bytes: Some(EMPTY_LANDMARKS.as_bytes().to_vec()),
            mirror_size: 0,
            last_mirror_ts_secs: 0,
            entries: Vec::new(),
            hashes: HashMap::new(),
        };
        if read_frontier(&mirror.dir)? == 0 && !mirror.dir.join("next-entry").try_exists()? {
            write_frontier(&mirror.dir, 0)?;
        }
        mirror.reload()?;
        mirror.reload_landmarks(log_operator_key)?;
        Ok(mirror)
    }

    fn gauge_snapshot(&self) -> MirrorGaugeSnapshot {
        MirrorGaugeSnapshot {
            committed_tree_size: self.mirror_size,
            pending_tree_size: self
                .pending
                .as_ref()
                .map_or(self.mirror_size, |pending| pending.size),
            stored_entries: u64::try_from(self.entries.len()).unwrap_or(u64::MAX),
            latest_landmark: match (&self.landmarks, &self.landmarks_bytes) {
                (Some(doc), Some(_)) => doc.latest_landmark,
                _ => 0,
            },
        }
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

    /// Loads the stored landmarks. They are served only if `log_operator_key` signed
    /// them. Otherwise, such as after a key change or an upgrade from a version that
    /// stored no signature, they only limit what the next signed document may say.
    fn reload_landmarks(
        &mut self,
        log_operator_key: Option<&MlDsaPublicKey>,
    ) -> Result<(), MirrorError> {
        let (payload, verified) = match read_if_present(&self.dir.join(LANDMARKS_FILE))? {
            Some(cose) => {
                let verified = log_operator_key.is_some_and(|key| {
                    verify_landmarks_cose(&cose, self.identity.log_origin(), key).is_ok()
                });
                let payload = unverified_payload(&cose).ok_or(MirrorError::Corrupt("landmarks"))?;
                (payload, verified)
            }
            None => match read_if_present(&self.dir.join(UNSIGNED_LANDMARKS_FILE))? {
                Some(text) => (text, false),
                None => return Ok(()),
            },
        };
        let doc = LandmarkDocument::parse_persisted(&payload)
            .map_err(|_| MirrorError::Corrupt("landmarks"))?;
        if doc.latest_tree_size() > self.mirror_size {
            return Err(MirrorError::Corrupt("landmarks ahead of checkpoint"));
        }
        if !verified {
            tracing::warn!(
                latest_landmark = doc.latest_landmark,
                "stored landmarks are not signed by the configured log operator; not serving landmarks until the CA sends a signed document"
            );
        }
        self.landmarks = Some(doc);
        self.landmarks_bytes = verified.then_some(payload);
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
        // Signatures don't cover extension lines, so anyone could add them to a
        // signed checkpoint. The CA and relying parties refuse such checkpoints.
        if !text.extension().is_empty() {
            return Ok(AddCheckpoint::BadRequest);
        }
        if text.origin() != self.identity.log_origin() {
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
        if header.log_origin != self.identity.log_origin() {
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
        let body_len = u64_len(body.len())?;
        let mut staged = StagedEntries::new(&self.entries, &self.hashes);
        match ingest(&mut cursor, &header, &target, body_len, &mut staged)? {
            Ingest::BadRequest => Ok(AddEntries::BadRequest),
            Ingest::Rejected { saved } => {
                if saved {
                    persist_staged_entries(&self.dir, &staged)?;
                    let (added_entries, added_hashes) = staged.into_parts();
                    self.entries.extend(added_entries);
                    self.hashes.extend(added_hashes);
                }
                Ok(AddEntries::Unprocessable)
            }
            Ingest::NeedMore => {
                persist_staged_entries(&self.dir, &staged)?;
                let (added_entries, added_hashes) = staged.into_parts();
                self.entries.extend(added_entries);
                self.hashes.extend(added_hashes);
                let next_entry = self.entry_count()?;
                let (info_size, info_note) = if next_entry > header.upload_end {
                    (pending.size, pending.note.as_slice())
                } else {
                    (header.upload_end, target.note.as_slice())
                };
                Ok(AddEntries::Accepted(
                    self.mirror_info(info_size, next_entry, info_note),
                ))
            }
            Ingest::Complete => {
                let count = u64_len(staged.len())?;
                if count < header.upload_end || header.upload_end < self.mirror_size {
                    let pending_size = self.pending.as_ref().map(|pending| pending.size);
                    let note = self
                        .pending
                        .as_ref()
                        .map(|pending| pending.note.clone())
                        .unwrap_or_else(|| target.note.clone());
                    return Ok(AddEntries::Conflict(self.mirror_info(
                        pending_size.unwrap_or(header.upload_end),
                        self.entry_count()?,
                        &note,
                    )));
                }
                let root = tree_hash(header.upload_end, &staged)?;
                if root != target.hash {
                    return Ok(AddEntries::Unprocessable);
                }
                persist_staged_entries(&self.dir, &staged)?;
                let (added_entries, added_hashes) = staged.into_parts();
                self.entries.extend(added_entries);
                self.hashes.extend(added_hashes);
                self.finish_upload(header.upload_end, &target)
            }
        }
    }

    fn sign_subtree(&mut self, body: &[u8]) -> Result<SignSubtree, MirrorError> {
        let request = match parse_sign_subtree_request(body) {
            Ok(request) => request,
            Err(_) => return Ok(SignSubtree::BadRequest),
        };
        // tlog-witness: the reference checkpoint carries exactly one signature,
        // and it is this mirror's.
        if request.checkpoint.signatures().len() != 1 {
            return Ok(SignSubtree::BadRequest);
        }
        let Ok(text) = CheckpointText::from_bytes(request.checkpoint.text()) else {
            return Ok(SignSubtree::BadRequest);
        };
        if !text.extension().is_empty() {
            return Ok(SignSubtree::BadRequest);
        }
        if text.origin() != self.identity.log_origin() {
            return Ok(SignSubtree::UnknownOrigin);
        }
        if request.subtree_end > text.size() {
            return Ok(SignSubtree::BadRequest);
        }
        let Ok(subtree) = Subtree::new(request.subtree_start, request.subtree_end) else {
            return Ok(SignSubtree::BadRequest);
        };
        // Reject a CA-signed or forged note with 403.
        if verify_trusted_checkpoint_signature(&request.checkpoint, &self.mirror_list()).is_err() {
            return Ok(SignSubtree::Forbidden);
        }
        if verify_subtree_consistency_proof(
            &request.consistency_proof,
            text.size(),
            *text.hash(),
            &subtree,
            request.subtree_hash,
        )
        .is_err()
        {
            return Ok(SignSubtree::Unprocessable);
        }
        let signature = self.signer.sign_subtree(
            self.identity.log_origin(),
            &subtree,
            &request.subtree_hash,
        )?;
        Ok(SignSubtree::Signed(serialize_sign_subtree_response(
            signature.signature(),
        )))
    }

    fn finish_upload(
        &mut self,
        upload_end: u64,
        target: &Known,
    ) -> Result<AddEntries, MirrorError> {
        self.ensure_target_entry_bundle(upload_end)?;
        self.write_hash_tiles(self.mirror_size, upload_end)?;
        let lines = self.sign_and_publish(target)?;
        Ok(AddEntries::Signed(lines))
    }

    /// Materializes the partial entry bundle for `target_size` when the stored
    /// entry frontier already exceeds `target_size` (e.g. a retry of an older
    /// known checkpoint after a larger upload persisted entries but failed
    /// before publishing), so the published checkpoint's entry tile is always
    /// readable.
    fn ensure_target_entry_bundle(&self, target_size: u64) -> Result<(), MirrorError> {
        let full = u64::from(TlogTile::FULL_WIDTH);
        let partial_width = (target_size % full) as u32;
        if partial_width == 0 {
            return Ok(());
        }
        let tile_index = target_size / full;
        let path = self.dir.join(bundle_file(tile_index, partial_width));
        if path.try_exists()? {
            return Ok(());
        }
        let start =
            usize::try_from(tile_index * full).map_err(|_| MirrorError::Corrupt("index"))?;
        let end = usize::try_from(target_size).map_err(|_| MirrorError::Corrupt("index"))?;
        if end > self.entries.len() {
            return Err(MirrorError::Corrupt("entry count behind target"));
        }
        let bytes =
            crate::durable::encode_bundle(self.entries[start..end].iter().map(Vec::as_slice))?;
        write_durably(&path, &bytes)?;
        Ok(())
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
        let text = persisted_checkpoint_text(&note)?;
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
        if text.origin() != self.identity.log_origin() {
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
        let text = persisted_checkpoint_text(&note)?;
        if text.origin() != self.identity.log_origin() {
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
        let bytes = self
            .sealer
            .open(ticket, self.identity.log_origin().as_bytes())
            .ok()?;
        let known = self.known_from_ca_note(&bytes, "ticket").ok()?;
        // A ticket can be newer than this mirror's state, for example after a
        // restore. The CA then has to submit that checkpoint again, with proof
        // that it extends the pending one.
        let pending_size = self.pending.as_ref().map_or(0, |pending| pending.size);
        (known.size == upload_end && known.size >= self.mirror_size && known.size <= pending_size)
            .then_some(known)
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

    fn mirror_info(&self, tree_size: u64, next_entry: u64, note: &[u8]) -> Vec<u8> {
        let ticket = self
            .sealer
            .seal(note, self.identity.log_origin().as_bytes());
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

/// Uncommitted entries and tree hashes staged during a single `add-entries`
/// request so a failed disk write never advances in-memory state ahead of
/// durable storage.
struct StagedEntries<'a> {
    base: &'a [Vec<u8>],
    added: Vec<Vec<u8>>,
    base_hashes: &'a HashMap<u64, Hash>,
    added_hashes: HashMap<u64, Hash>,
}

impl<'a> StagedEntries<'a> {
    fn new(base: &'a [Vec<u8>], base_hashes: &'a HashMap<u64, Hash>) -> Self {
        Self {
            base,
            added: Vec::new(),
            base_hashes,
            added_hashes: HashMap::new(),
        }
    }

    fn len(&self) -> usize {
        self.base.len() + self.added.len()
    }

    fn get(&self, index: usize) -> Option<&[u8]> {
        if index < self.base.len() {
            self.base.get(index).map(Vec::as_slice)
        } else {
            self.added.get(index - self.base.len()).map(Vec::as_slice)
        }
    }

    fn absorb(&mut self, index: u64, entry: &[u8]) -> Result<(), TlogError> {
        let fresh = stored_hashes_for_record_hash(index, record_hash(entry), self)?;
        let start = stored_hash_index(0, index);
        for (at, hash) in (start..).zip(fresh) {
            self.added_hashes.insert(at, hash);
        }
        Ok(())
    }

    fn append_package(&mut self, start: u64, package: &EntryPackage) -> Result<(), MirrorError> {
        let start_index = usize::try_from(start).map_err(|_| MirrorError::Corrupt("index"))?;
        if start_index > self.len() {
            return Err(MirrorError::Corrupt("entry gap"));
        }
        let overlap = (self.len() - start_index).min(package.entries.len());
        for (offset, entry) in package.entries.iter().enumerate().take(overlap) {
            if self.get(start_index + offset) != Some(entry.as_slice()) {
                return Err(MirrorError::Corrupt("stored entry mismatch"));
            }
        }
        for (offset, entry) in package.entries.iter().enumerate().skip(overlap) {
            let index = start + u64_len(offset)?;
            self.absorb(index, entry)?;
            self.added.push(entry.clone());
        }
        Ok(())
    }

    fn into_parts(self) -> (Vec<Vec<u8>>, HashMap<u64, Hash>) {
        (self.added, self.added_hashes)
    }
}

impl HashReader for StagedEntries<'_> {
    fn read_hashes(&self, indexes: &[u64]) -> Result<Vec<Hash>, TlogError> {
        indexes
            .iter()
            .map(|index| {
                self.added_hashes
                    .get(index)
                    .or_else(|| self.base_hashes.get(index))
                    .copied()
                    .ok_or(TlogError::IndexesNotInTree)
            })
            .collect()
    }
}

fn ingest(
    reader: &mut Cursor<&[u8]>,
    header: &AddEntriesRequestHeader,
    target: &Known,
    body_len: u64,
    staged: &mut StagedEntries<'_>,
) -> Result<Ingest, MirrorError> {
    let mut parsed = Vec::new();
    let mut saw_range = false;
    let mut completed_ranges = true;
    for (start, end) in package_ranges_of(header.upload_start, header.upload_end) {
        saw_range = true;
        let count = end - start;
        match EntryPackage::read_from(&mut *reader, count) {
            Ok(package) => parsed.push((start, end, package)),
            Err(_) => {
                completed_ranges = false;
                break;
            }
        }
    }
    if !saw_range && header.upload_start != header.upload_end {
        return Ok(Ingest::BadRequest);
    }
    if completed_ranges && reader.position() != body_len {
        return Ok(Ingest::BadRequest);
    }
    if !completed_ranges && parsed.is_empty() {
        return Ok(Ingest::BadRequest);
    }
    let mut saved = false;
    for (start, end, package) in parsed {
        if tree::verify_package(
            staged.len(),
            |idx| staged.get(idx),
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
        staged.append_package(start, &package)?;
        saved = true;
    }
    if completed_ranges {
        Ok(Ingest::Complete)
    } else {
        Ok(Ingest::NeedMore)
    }
}

fn persist_staged_entries(dir: &Path, staged: &StagedEntries<'_>) -> Result<(), MirrorError> {
    if staged.added.is_empty() {
        return Ok(());
    }
    let persisted = u64_len(staged.base.len())?;
    let count = u64_len(staged.len())?;
    let full = u64::from(TlogTile::FULL_WIDTH);
    let mut index = persisted / full * full;
    while index < count {
        let tile_index = index / full;
        let window_end = index.saturating_add(full).min(count);
        let start = usize::try_from(index).map_err(|_| MirrorError::Corrupt("index"))?;
        let end = usize::try_from(window_end).map_err(|_| MirrorError::Corrupt("index"))?;
        let width = u32::try_from(end - start).map_err(|_| MirrorError::Corrupt("width"))?;
        let mut slice = Vec::with_capacity(end - start);
        for i in start..end {
            slice.push(staged.get(i).ok_or(MirrorError::Corrupt("index"))?);
        }
        let bytes = crate::durable::encode_bundle(slice)?;
        let path = bundle_file(tile_index, width);
        write_durably(&dir.join(path), &bytes)?;
        index = window_end;
    }
    write_frontier(dir, count)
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
