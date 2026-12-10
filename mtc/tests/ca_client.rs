//! Drives `activity-mtcd`'s routers with the requests Arkavo's CA mirror
//! client (`arkavo-ca/src/mirror.rs`) sends: the same azul wire types, the
//! same one-package-per-request uploads, the same retry rules.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

use activity_mtc::keys::Keys;
use activity_mtc::mirror::Mirror;
use activity_mtc::{
    CA_COSIGNER_NAME, CA_LOG_PREFIX, EMPTY_LANDMARKS, LOG_ORIGIN, MIRROR_COSIGNER_NAME, origin_hash,
};
use axum::Router;
use axum::body::Body;
use http::{Request, StatusCode};
use ml_dsa::{B32, ExpandedSigningKey, MlDsa44};
use signed_note::{KeyName, Note, NoteSignature, NoteVerifier as _, VerifierList, compute_key_id};
use tlog_checkpoint::{CheckpointSigner as _, CheckpointText};
use tlog_core::{
    Hash, HashReader, Subtree, TlogError, consistency_proof, record_hash, stored_hashes,
    subtree_consistency_proof, subtree_hash, tree_hash,
};
use tlog_cosignature::{SubtreeV1CheckpointSigner, SubtreeV1NoteVerifier};
use tlog_mirror::{
    AddEntriesRequestHeader, EntryPackage, MIRROR_INFO_CONTENT_TYPE, MirrorInfo, PACKAGE_ALIGNMENT,
    package_ranges,
};
use tlog_witness::{
    CONTENT_TYPE_TLOG_SIZE, parse_sign_subtree_response, serialize_add_checkpoint_request,
    serialize_sign_subtree_request,
};
use tower::ServiceExt as _;

const MIRROR_SEED: [u8; 32] = [7; 32];
const CA_SEED: [u8; 32] = [9; 32];
/// Raw ML-DSA-44 signature length (FIPS 204).
const ML_DSA_44_SIGNATURE_LEN: usize = 2420;
/// A `subtree/v1` checkpoint cosignature: 8-byte timestamp, then the
/// ML-DSA-44 signature.
const CHECKPOINT_COSIGNATURE_LEN: usize = 8 + ML_DSA_44_SIGNATURE_LEN;

fn verifier(seed: [u8; 32], name: &str) -> SubtreeV1NoteVerifier {
    let key = ExpandedSigningKey::<MlDsa44>::from_seed(&B32::from(seed));
    SubtreeV1NoteVerifier::new(KeyName::new(name.to_owned()).unwrap(), key.verifying_key())
}

fn mirror_verifier() -> SubtreeV1NoteVerifier {
    verifier(MIRROR_SEED, MIRROR_COSIGNER_NAME)
}

fn ca_verifier() -> SubtreeV1NoteVerifier {
    verifier(CA_SEED, CA_COSIGNER_NAME)
}

/// The CA side: an in-memory issuance log that signs checkpoints with the
/// CA's ML-DSA-44 `subtree/v1` cosigner key.
struct FakeCa {
    entries: Vec<Vec<u8>>,
    hashes: Vec<Hash>,
    signer: SubtreeV1CheckpointSigner,
}

impl HashReader for FakeCa {
    fn read_hashes(&self, indexes: &[u64]) -> Result<Vec<Hash>, TlogError> {
        Ok(indexes
            .iter()
            .map(|&index| self.hashes[usize::try_from(index).unwrap()])
            .collect())
    }
}

impl FakeCa {
    fn new() -> Self {
        let key = ExpandedSigningKey::<MlDsa44>::from_seed(&B32::from(CA_SEED));
        Self {
            entries: Vec::new(),
            hashes: Vec::new(),
            signer: SubtreeV1CheckpointSigner::new(
                KeyName::new(CA_COSIGNER_NAME.to_owned()).unwrap(),
                key,
            ),
        }
    }

    fn ca_public() -> Vec<u8> {
        let key = ExpandedSigningKey::<MlDsa44>::from_seed(&B32::from(CA_SEED));
        key.verifying_key().encode().to_vec()
    }

    /// Grows the log to `size` entries of varying length.
    fn grow(&mut self, size: u64) {
        while (self.entries.len() as u64) < size {
            let index = self.entries.len();
            let entry = format!("entry {index} {}", "x".repeat(index % 37)).into_bytes();
            let new = stored_hashes(index as u64, &entry, self).unwrap();
            self.hashes.extend(new);
            self.entries.push(entry);
        }
    }

    fn root(&self, size: u64) -> Hash {
        tree_hash(size, self).unwrap()
    }

    fn text(&self, size: u64) -> CheckpointText {
        CheckpointText::new(LOG_ORIGIN, size, self.root(size), &[]).unwrap()
    }

    /// A CA-signed checkpoint note of the first `size` entries.
    fn checkpoint(&self, size: u64) -> Note {
        let text = self.text(size);
        let now = SystemTime::now().duration_since(UNIX_EPOCH).unwrap();
        let signature = self
            .signer
            .sign(u64::try_from(now.as_millis()).unwrap(), &text)
            .unwrap();
        Note::new(&text.to_bytes(), &[signature]).unwrap()
    }

    fn add_checkpoint_body(&self, old: u64, note: &Note) -> Vec<u8> {
        let size = CheckpointText::from_bytes(note.text()).unwrap().size();
        let proof = if old == 0 || old == size {
            Vec::new()
        } else {
            consistency_proof(size, old, self).unwrap()
        };
        serialize_add_checkpoint_request(old, &proof, note).unwrap()
    }

    /// One `add-entries` body, built as the CA client's `upload_body` does:
    /// the header and the first package of `[start, end)`.
    fn upload_body(&self, start: u64, end: u64, ticket: &[u8]) -> Vec<u8> {
        let mut body = Vec::new();
        AddEntriesRequestHeader {
            log_origin: LOG_ORIGIN.to_owned(),
            upload_start: start,
            upload_end: end,
            ticket: ticket.to_vec(),
        }
        .write_to(&mut body)
        .unwrap();
        if let Some((range_start, range_end)) = package_ranges(start, end).next() {
            body.extend(self.package(range_start, range_end, end));
        }
        body
    }

    /// One serialized package of `[start, end)` against the tree of `size`.
    fn package(&self, start: u64, end: u64, size: u64) -> Vec<u8> {
        let aligned = start / PACKAGE_ALIGNMENT * PACKAGE_ALIGNMENT;
        let proof =
            subtree_consistency_proof(size, &Subtree::new(aligned, end).unwrap(), self).unwrap();
        let entries =
            self.entries[usize::try_from(start).unwrap()..usize::try_from(end).unwrap()].to_vec();
        let mut out = Vec::new();
        EntryPackage { entries, proof }.write_to(&mut out).unwrap();
        out
    }
}

/// A mirror over a temporary data directory, with both routers.
struct Fixture {
    dir: tempfile::TempDir,
    submission: Router,
    monitoring: Router,
}

impl Fixture {
    fn new() -> Self {
        let dir = tempfile::tempdir().unwrap();
        let (submission, monitoring) = Self::open(dir.path());
        Self {
            dir,
            submission,
            monitoring,
        }
    }

    fn open(dir: &std::path::Path) -> (Router, Router) {
        let keys = Keys::new(&MIRROR_SEED, &FakeCa::ca_public()).unwrap();
        let mirror = Arc::new(Mirror::open(dir, keys).unwrap());
        (
            activity_mtc::http::submission_router(Arc::clone(&mirror)),
            activity_mtc::http::monitoring_router(mirror),
        )
    }

    /// Simulates a restart: drops the mirror, then opens the directory again.
    fn restart(&mut self) {
        self.submission = Router::new();
        self.monitoring = Router::new();
        let (submission, monitoring) = Self::open(self.dir.path());
        self.submission = submission;
        self.monitoring = monitoring;
    }

    async fn post(
        &self,
        endpoint: &str,
        content_type: Option<&str>,
        body: Vec<u8>,
    ) -> (StatusCode, Option<String>, Vec<u8>) {
        let mut request = Request::post(format!("/mtc/mirror/{endpoint}"));
        if let Some(content_type) = content_type {
            request = request.header("content-type", content_type);
        }
        call(&self.submission, request.body(Body::from(body)).unwrap()).await
    }

    async fn get(&self, path: &str) -> (StatusCode, Option<String>, Vec<u8>) {
        call(
            &self.monitoring,
            Request::get(path).body(Body::empty()).unwrap(),
        )
        .await
    }

    async fn add_checkpoint(&self, body: Vec<u8>) -> (StatusCode, Option<String>, Vec<u8>) {
        self.post("add-checkpoint", None, body).await
    }

    async fn add_entries(&self, body: Vec<u8>) -> (StatusCode, Option<String>, Vec<u8>) {
        self.post("add-entries", Some("application/octet-stream"), body)
            .await
    }

    async fn sign_subtree(&self, body: Vec<u8>) -> (StatusCode, Option<String>, Vec<u8>) {
        self.post("sign-subtree", None, body).await
    }

    /// The published checkpoint, which both monitoring prefixes serve.
    async fn published(&self) -> Option<Vec<u8>> {
        let (status, _, body) = self.get(&format!("{CA_LOG_PREFIX}/checkpoint")).await;
        let (by_origin, _, same) = self
            .get(&format!("/mtc/{}/checkpoint", origin_hash()))
            .await;
        assert_eq!(status, by_origin);
        assert_eq!(body, same);
        match status {
            StatusCode::OK => Some(body),
            StatusCode::NOT_FOUND => None,
            other => panic!("GET checkpoint: {other}"),
        }
    }

    /// Pushes the CA's checkpoint of `size` the way the CA client does:
    /// `add-checkpoint` from `old`, then `add-entries` from `acknowledged`,
    /// following `202`/`409` mirror-info until the mirror answers `200`.
    /// Returns the mirror's signature and the statuses seen.
    async fn push(
        &self,
        ca: &FakeCa,
        old: u64,
        acknowledged: u64,
        size: u64,
    ) -> (NoteSignature, Vec<StatusCode>) {
        let note = ca.checkpoint(size);
        let (mut status, mut content_type, mut body) = self
            .add_checkpoint(ca.add_checkpoint_body(old, &note))
            .await;
        if status == StatusCode::CONFLICT {
            // Like the CA client: retry once from the size the mirror holds.
            assert_eq!(content_type.as_deref(), Some(CONTENT_TYPE_TLOG_SIZE));
            let held: u64 = std::str::from_utf8(&body)
                .unwrap()
                .trim_end()
                .parse()
                .unwrap();
            (status, content_type, body) = self
                .add_checkpoint(ca.add_checkpoint_body(held, &note))
                .await;
        }
        assert_eq!(status, StatusCode::OK, "{}", String::from_utf8_lossy(&body));
        assert!(
            body.is_empty(),
            "add-checkpoint must not return a signature"
        );
        assert_eq!(content_type, None);

        let mut statuses = Vec::new();
        let mut start = acknowledged;
        let mut ticket = Vec::new();
        for _ in 0..64 {
            let (status, content_type, body) =
                self.add_entries(ca.upload_body(start, size, &ticket)).await;
            statuses.push(status);
            match status {
                StatusCode::OK => {
                    let signature = mirror_signature(&body, note.text());
                    return (signature, statuses);
                }
                StatusCode::ACCEPTED | StatusCode::CONFLICT => {
                    assert_eq!(content_type.as_deref(), Some(MIRROR_INFO_CONTENT_TYPE));
                    let info = MirrorInfo::parse(&body).unwrap();
                    assert_eq!(info.tree_size, size);
                    start = info.next_entry;
                    ticket = info.ticket;
                }
                other => panic!("add-entries {other}: {}", String::from_utf8_lossy(&body)),
            }
        }
        panic!("add-entries did not finish");
    }
}

async fn call(router: &Router, request: Request<Body>) -> (StatusCode, Option<String>, Vec<u8>) {
    let response = router.clone().oneshot(request).await.unwrap();
    let status = response.status();
    let content_type = response
        .headers()
        .get("content-type")
        .map(|value| value.to_str().unwrap().to_owned());
    let body = axum::body::to_bytes(response.into_body(), usize::MAX)
        .await
        .unwrap()
        .to_vec();
    (status, content_type, body)
}

/// Checks a `200 add-entries` body as the CA client's
/// `select_mirror_signature` does, and that the signature is pure ML-DSA-44
/// `subtree/v1`.
fn mirror_signature(body: &[u8], checkpoint_text: &[u8]) -> NoteSignature {
    let text = std::str::from_utf8(body).unwrap();
    assert!(text.ends_with('\n'));
    let lines: Vec<&str> = text.split_terminator('\n').collect();
    assert_eq!(lines.len(), 1, "one mirror cosignature line");
    assert!(lines[0].starts_with("\u{2014} "));
    let signature = NoteSignature::from_bytes(lines[0].as_bytes()).unwrap();
    assert_pure_ml_dsa_44(&signature, &mirror_verifier(), checkpoint_text);
    signature
}

/// The signature is a `subtree/v1` checkpoint cosignature by `verifier`'s
/// ML-DSA-44 key: matching key ID (which commits to the `subtree/v1`
/// signature type), a nonzero timestamp and an ML-DSA-44-sized signature.
fn assert_pure_ml_dsa_44(
    signature: &NoteSignature,
    verifier: &SubtreeV1NoteVerifier,
    checkpoint_text: &[u8],
) {
    assert_eq!(signature.name(), verifier.name());
    assert_eq!(signature.id(), verifier.key_id());
    let blob = signature.signature();
    assert_eq!(blob.len(), CHECKPOINT_COSIGNATURE_LEN);
    assert_ne!(u64::from_be_bytes(blob[..8].try_into().unwrap()), 0);
    assert!(verifier.verify(checkpoint_text, blob));
}

fn note_with(text: &[u8], signatures: &[NoteSignature]) -> Note {
    Note::new(text, signatures).unwrap()
}

#[tokio::test]
async fn ca_client_round_trip_publishes_both_ml_dsa_44_signatures() {
    let mirror = Fixture::new();
    let mut ca = FakeCa::new();
    assert_eq!(mirror.published().await, None);

    ca.grow(5);
    let (_, statuses) = mirror.push(&ca, 0, 0, 5).await;
    assert_eq!(statuses, [StatusCode::OK]);

    // 600 entries take three one-package requests: two partial uploads
    // answered 202 with mirror-info, then the 200 with the signature.
    ca.grow(600);
    let note = ca.checkpoint(600);
    let (status, _, body) = mirror
        .add_checkpoint(ca.add_checkpoint_body(5, &note))
        .await;
    assert_eq!(status, StatusCode::OK);
    assert!(body.is_empty());
    // add-checkpoint alone publishes nothing new.
    let published = Note::from_bytes(&mirror.published().await.unwrap()).unwrap();
    assert_eq!(
        CheckpointText::from_bytes(published.text()).unwrap().size(),
        5
    );

    // The CA client re-sends the checkpoint (answered 409, retried from the
    // mirror's size), then uploads.
    let (signature, statuses) = mirror.push(&ca, 5, 5, 600).await;
    assert_eq!(
        statuses,
        [StatusCode::ACCEPTED, StatusCode::ACCEPTED, StatusCode::OK]
    );

    // The public checkpoint carries the CA's and the mirror's signatures,
    // both pure ML-DSA-44 subtree/v1.
    let published = Note::from_bytes(&mirror.published().await.unwrap()).unwrap();
    assert_eq!(published.text(), ca.text(600).to_bytes());
    let [ca_signature, mirror_signature] = published.signatures() else {
        panic!("expected two signatures");
    };
    assert_pure_ml_dsa_44(ca_signature, &ca_verifier(), published.text());
    assert_pure_ml_dsa_44(mirror_signature, &mirror_verifier(), published.text());
    assert_eq!(mirror_signature, &signature);
    let both = VerifierList::new(vec![Box::new(ca_verifier()), Box::new(mirror_verifier())]);
    let (verified, unverified) = published.verify(&both).unwrap();
    assert_eq!((verified.len(), unverified.len()), (2, 0));

    // Tiles and entry bundles are served for monitors.
    let (status, content_type, bundle) = mirror
        .get(&format!("{CA_LOG_PREFIX}/tile/entries/000"))
        .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(content_type.as_deref(), Some("application/octet-stream"));
    let mut expected = Vec::new();
    for entry in &ca.entries[..256] {
        expected.extend(u16::try_from(entry.len()).unwrap().to_be_bytes());
        expected.extend(entry);
    }
    assert_eq!(bundle, expected);
    let (status, _, tile) = mirror
        .get(&format!("/mtc/{}/tile/0/001", origin_hash()))
        .await;
    assert_eq!(status, StatusCode::OK);
    let leaf_hashes: Vec<u8> = ca.entries[256..512]
        .iter()
        .flat_map(|entry| record_hash(entry).0)
        .collect();
    assert_eq!(tile, leaf_hashes);
    let (status, _, _) = mirror
        .get(&format!("{CA_LOG_PREFIX}/tile/0/002.p/88"))
        .await;
    assert_eq!(status, StatusCode::OK);
    let (status, _, _) = mirror.get(&format!("{CA_LOG_PREFIX}/tile/0/003")).await;
    assert_eq!(status, StatusCode::NOT_FOUND);
}

#[tokio::test]
async fn resumed_upload_with_a_truncated_body_is_accepted_partially() {
    let mirror = Fixture::new();
    let mut ca = FakeCa::new();
    ca.grow(300);
    let note = ca.checkpoint(300);
    let (status, _, _) = mirror
        .add_checkpoint(ca.add_checkpoint_body(0, &note))
        .await;
    assert_eq!(status, StatusCode::OK);

    // Both packages, the second cut short: the first is stored.
    let mut body = ca.upload_body(0, 300, &[]);
    let second = ca.package(256, 300, 300);
    body.extend(&second[..second.len() - 10]);
    let (status, content_type, info) = mirror.add_entries(body).await;
    assert_eq!(status, StatusCode::ACCEPTED);
    assert_eq!(content_type.as_deref(), Some(MIRROR_INFO_CONTENT_TYPE));
    let info = MirrorInfo::parse(&info).unwrap();
    assert_eq!((info.tree_size, info.next_entry), (300, 256));
    assert_eq!(mirror.published().await, None);

    // Resuming mid-package reuses the stored prefix of the subtree.
    let (_, statuses) = mirror.push(&ca, 300, 280, 300).await;
    assert_eq!(statuses, [StatusCode::CONFLICT, StatusCode::OK]);
}

#[tokio::test]
async fn tampered_entries_and_bad_proofs_fail_closed() {
    let mirror = Fixture::new();
    let mut ca = FakeCa::new();
    ca.grow(5);
    mirror.push(&ca, 0, 0, 5).await;
    let before = mirror.published().await.unwrap();

    ca.grow(10);
    let note = ca.checkpoint(10);
    let (status, _, _) = mirror
        .add_checkpoint(ca.add_checkpoint_body(5, &note))
        .await;
    assert_eq!(status, StatusCode::OK);

    // One modified entry byte. The package starts mid-subtree, so the
    // mirror recomputes the subtree root over its stored prefix too.
    let header = AddEntriesRequestHeader {
        log_origin: LOG_ORIGIN.to_owned(),
        upload_start: 5,
        upload_end: 10,
        ticket: Vec::new(),
    };
    let proof = subtree_consistency_proof(10, &Subtree::new(0, 10).unwrap(), &ca).unwrap();
    let mut entries = ca.entries[5..10].to_vec();
    entries[2][0] ^= 1;
    let mut tampered = Vec::new();
    header.write_to(&mut tampered).unwrap();
    EntryPackage {
        entries,
        proof: proof.clone(),
    }
    .write_to(&mut tampered)
    .unwrap();
    let (status, _, _) = mirror.add_entries(tampered).await;
    assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY);
    assert_eq!(mirror.published().await.unwrap(), before);

    // An invalid subtree consistency proof.
    let mut body = Vec::new();
    header.write_to(&mut body).unwrap();
    let mut proof = proof;
    proof.push(Hash([0; 32]));
    EntryPackage {
        entries: ca.entries[5..10].to_vec(),
        proof,
    }
    .write_to(&mut body)
    .unwrap();
    let (status, _, _) = mirror.add_entries(body).await;
    assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY);
    assert_eq!(mirror.published().await.unwrap(), before);

    // Malformed bodies.
    let (status, _, _) = mirror.add_entries(b"\x00\x01".to_vec()).await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    let (status, _, _) = mirror
        .post(
            "add-entries",
            Some("text/plain"),
            ca.upload_body(5, 10, &[]),
        )
        .await;
    assert_eq!(status, StatusCode::UNSUPPORTED_MEDIA_TYPE);
    assert_eq!(mirror.published().await.unwrap(), before);

    // Nothing from the rejected requests was stored: the genuine upload
    // still verifies and completes.
    let (_, statuses) = mirror.push(&ca, 10, 5, 10).await;
    assert_eq!(statuses, [StatusCode::OK]);
}

#[tokio::test]
async fn checkpoints_need_a_valid_ml_dsa_44_ca_signature() {
    let mirror = Fixture::new();
    let mut ca = FakeCa::new();
    ca.grow(5);
    let note = ca.checkpoint(5);
    let text = note.text().to_vec();
    let name = KeyName::new(CA_COSIGNER_NAME.to_owned()).unwrap();

    // An Ed25519-shaped signature under the CA's name: no Ed25519 key is
    // trusted, so the note has no valid CA signature.
    let ed25519_id = compute_key_id(&name, &[0x01], &[0x11; 32]);
    let ed25519 = NoteSignature::new(name.clone(), ed25519_id, vec![0x22; 64]);
    let body = ca.add_checkpoint_body(0, &note_with(&text, &[ed25519]));
    let (status, _, _) = mirror.add_checkpoint(body).await;
    assert_eq!(status, StatusCode::FORBIDDEN);

    // The CA's key ID with a bad signature.
    let mut blob = note.signatures()[0].signature().to_vec();
    blob[20] ^= 1;
    let forged = NoteSignature::new(name, ca_verifier().key_id(), blob);
    let body = ca.add_checkpoint_body(0, &note_with(&text, &[forged]));
    let (status, _, _) = mirror.add_checkpoint(body).await;
    assert_eq!(status, StatusCode::FORBIDDEN);

    // Signed by the mirror key instead of the CA key.
    let mirror_only = SubtreeV1CheckpointSigner::new(
        KeyName::new(MIRROR_COSIGNER_NAME.to_owned()).unwrap(),
        ExpandedSigningKey::<MlDsa44>::from_seed(&B32::from(MIRROR_SEED)),
    )
    .sign(1_700_000_000_000, &ca.text(5))
    .unwrap();
    let body = ca.add_checkpoint_body(0, &note_with(&text, &[mirror_only]));
    let (status, _, _) = mirror.add_checkpoint(body).await;
    assert_eq!(status, StatusCode::FORBIDDEN);

    // Another log's checkpoint.
    let other = CheckpointText::new("example.com/other-log", 5, ca.root(5), &[]).unwrap();
    let signature = ca.signer.sign(1_700_000_000_000, &other).unwrap();
    let body = ca.add_checkpoint_body(0, &note_with(&other.to_bytes(), &[signature]));
    let (status, _, _) = mirror.add_checkpoint(body).await;
    assert_eq!(status, StatusCode::NOT_FOUND);

    // Nothing became pending.
    let (status, _, _) = mirror.add_entries(ca.upload_body(0, 5, &[])).await;
    assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY);
    assert_eq!(mirror.published().await, None);
}

#[tokio::test]
async fn stale_submissions_conflict_and_never_roll_back() {
    let mirror = Fixture::new();
    let mut ca = FakeCa::new();
    ca.grow(12);
    mirror.push(&ca, 0, 0, 5).await;
    mirror.push(&ca, 5, 5, 10).await;
    let published = mirror.published().await.unwrap();

    // A stale `old` size: the mirror answers with its pending size.
    let (status, content_type, body) = mirror
        .add_checkpoint(ca.add_checkpoint_body(5, &ca.checkpoint(12)))
        .await;
    assert_eq!(status, StatusCode::CONFLICT);
    assert_eq!(content_type.as_deref(), Some(CONTENT_TYPE_TLOG_SIZE));
    assert_eq!(body, b"10\n");

    // An older tree size, whatever `old` claims.
    for old in [0, 5] {
        let (status, content_type, body) = mirror
            .add_checkpoint(ca.add_checkpoint_body(old, &ca.checkpoint(5)))
            .await;
        assert_eq!(status, StatusCode::CONFLICT);
        assert_eq!(content_type.as_deref(), Some(CONTENT_TYPE_TLOG_SIZE));
        assert_eq!(body, b"10\n");
    }

    // The same size with a different root.
    let mut forked = FakeCa::new();
    forked.grow(9);
    forked.entries.push(b"fork".to_vec());
    let index = forked.entries.len() as u64 - 1;
    let new = stored_hashes(index, b"fork", &forked).unwrap();
    forked.hashes.extend(new);
    let (status, _, body) = mirror
        .add_checkpoint(forked.add_checkpoint_body(10, &forked.checkpoint(10)))
        .await;
    assert_eq!(status, StatusCode::CONFLICT);
    assert_eq!(body, b"10\n");

    // Uploads for sizes that are neither pending nor published.
    for end in [5, 7, 12] {
        let (status, content_type, body) = mirror.add_entries(ca.upload_body(0, end, &[])).await;
        assert_eq!(status, StatusCode::CONFLICT, "upload_end {end}");
        assert_eq!(content_type.as_deref(), Some(MIRROR_INFO_CONTENT_TYPE));
        let info = MirrorInfo::parse(&body).unwrap();
        assert_eq!((info.tree_size, info.next_entry), (10, 10));
    }
    assert_eq!(mirror.published().await.unwrap(), published);

    // The pending checkpoint is still 10, so the CA's next push works.
    let (_, statuses) = mirror.push(&ca, 10, 10, 12).await;
    assert_eq!(statuses, [StatusCode::OK]);
}

#[tokio::test]
async fn sign_subtree_needs_a_mirror_signature() {
    let mirror = Fixture::new();
    let mut ca = FakeCa::new();
    ca.grow(600);
    mirror.push(&ca, 0, 0, 600).await;
    let published = Note::from_bytes(&mirror.published().await.unwrap()).unwrap();
    let [ca_signature, mirror_signature] = published.signatures() else {
        panic!("expected two signatures");
    };
    let text = published.text();

    let subtree = Subtree::new(256, 512).unwrap();
    let hash = subtree_hash(&subtree, &ca).unwrap();
    let proof = subtree_consistency_proof(600, &subtree, &ca).unwrap();
    let request = |signatures: &[NoteSignature], proof: &[Hash]| {
        serialize_sign_subtree_request(256, 512, &hash, proof, &note_with(text, signatures))
            .unwrap()
    };

    // Not cosigned by the mirror: refused.
    for signatures in [vec![ca_signature.clone()], Vec::new()] {
        let (status, _, _) = mirror.sign_subtree(request(&signatures, &proof)).await;
        assert_eq!(status, StatusCode::FORBIDDEN);
    }

    // Cosigned by the mirror, alone or beside the CA: signed.
    for signatures in [
        vec![mirror_signature.clone()],
        vec![ca_signature.clone(), mirror_signature.clone()],
    ] {
        let (status, _, body) = mirror.sign_subtree(request(&signatures, &proof)).await;
        assert_eq!(status, StatusCode::OK, "{}", String::from_utf8_lossy(&body));
        let signature = parse_sign_subtree_response(&body).unwrap();
        // A raw ML-DSA-44 signature over a timestamp-0 subtree message.
        assert_eq!(signature.len(), ML_DSA_44_SIGNATURE_LEN);
        assert!(mirror_verifier().verify_subtree(LOG_ORIGIN, &subtree, &hash, &signature));
        assert!(!ca_verifier().verify_subtree(LOG_ORIGIN, &subtree, &hash, &signature));
    }

    // A bad consistency proof.
    let mut bad = proof.clone();
    bad[0] = Hash([1; 32]);
    let (status, _, _) = mirror
        .sign_subtree(request(std::slice::from_ref(mirror_signature), &bad))
        .await;
    assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY);

    // A forged mirror signature.
    let mut blob = mirror_signature.signature().to_vec();
    blob[30] ^= 1;
    let forged = NoteSignature::new(mirror_signature.name().clone(), mirror_signature.id(), blob);
    let (status, _, _) = mirror.sign_subtree(request(&[forged], &proof)).await;
    assert_eq!(status, StatusCode::FORBIDDEN);
}

#[tokio::test]
async fn landmarks_are_empty_and_read_only() {
    let mirror = Fixture::new();
    let (status, _, body) = mirror.get(&format!("{CA_LOG_PREFIX}/landmarks")).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body, EMPTY_LANDMARKS.as_bytes());
    assert_eq!(body, b"0\n0 0\n");

    let (status, _, _) = mirror
        .post("landmarks", Some("application/cose"), vec![0xd2])
        .await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    let response = call(
        &mirror.monitoring,
        Request::post(format!("{CA_LOG_PREFIX}/landmarks"))
            .body(Body::from(vec![0xd2]))
            .unwrap(),
    )
    .await;
    assert_eq!(response.0, StatusCode::METHOD_NOT_ALLOWED);
}

#[tokio::test]
async fn state_survives_a_restart() {
    let mut mirror = Fixture::new();
    let mut ca = FakeCa::new();
    ca.grow(300);
    mirror.push(&ca, 0, 0, 5).await;
    let published = mirror.published().await.unwrap();

    // Pending 300, entries stored through 256, then a restart.
    let note = ca.checkpoint(300);
    let (status, _, _) = mirror
        .add_checkpoint(ca.add_checkpoint_body(5, &note))
        .await;
    assert_eq!(status, StatusCode::OK);
    let (status, _, _) = mirror.add_entries(ca.upload_body(5, 300, &[])).await;
    assert_eq!(status, StatusCode::ACCEPTED);
    mirror.restart();

    assert_eq!(mirror.published().await.unwrap(), published);
    let (status, _, body) = mirror
        .add_checkpoint(ca.add_checkpoint_body(5, &ca.checkpoint(300)))
        .await;
    assert_eq!(
        (status, body.as_slice()),
        (StatusCode::CONFLICT, &b"300\n"[..])
    );
    // Entries resume from what was stored before the restart.
    let (_, statuses) = mirror.push(&ca, 5, 5, 300).await;
    assert_eq!(statuses, [StatusCode::ACCEPTED, StatusCode::OK]);
}
