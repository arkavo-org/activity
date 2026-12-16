#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use crate::config::{ConfigError, MirrorFileConfig};
use crate::identity::{IdentityError, MirrorIdentity, TrustAnchorId};
use crate::keys::{
    KeyError, MlDsaKey, MlDsaLevel, MlDsaPublicKey, SubtreeV1Verifier, write_private_file,
};
use crate::landmarks::{
    COSE_SIGN1_MEDIA_TYPE, LandmarkDocument, MAX_LANDMARKS_COSE_BYTES, sign_landmarks_cose,
    verify_landmarks_cose,
};
use crate::metrics::PROMETHEUS_CONTENT_TYPE;
use crate::pqtls::pq_provider;
use crate::signer::{
    CommandKmsUnwrapper, EnvelopeSealedSigner, FileKekUnwrapper, KmsEnvelopeConfig,
    MAX_PBKDF2_ITERATIONS, MIN_PBKDF2_ITERATIONS, MockPkcs11Session, Pkcs11Signer, Signer,
    SignerBackend, SignerConfig, SignerError, SignerRole, SoftwareSigner, open_signer,
    require_distinct_spkis, seal_key_with_kms_dek, seal_key_with_passphrase, wrap_dek_with_kek,
    write_envelope_file,
};
use crate::tree::{self, MapReader};
use crate::{EMPTY_LANDMARKS, MirrorError, MirrorHandle, origin_hash};
use aws_lc_rs::signature::{ML_DSA_44, UnparsedPublicKey};
use axum::body::{Body, Bytes};
use axum::http::{HeaderMap, Request, StatusCode, header};
use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use flate2::Compression;
use flate2::write::GzEncoder;
use ml_dsa::{B32, EncodedVerifyingKey, ExpandedSigningKey, MlDsa44, VerifyingKey};
use signed_note::{KeyName, Note, NoteSignature, NoteVerifier, SignatureType, VerifierList};
use std::collections::HashMap;
use std::fs;
use std::io::Write as _;
use std::path::Path;
use std::sync::Arc;
use tlog_checkpoint::CheckpointText;
use tlog_core::{Hash, Subtree, consistency_proof, subtree_consistency_proof, tree_hash};
use tlog_cosignature::subtree_v1::{
    SubtreeV1NoteVerifier, build_cosigned_message, checkpoint_cosignature,
};
use tlog_mirror::{AddEntriesRequestHeader, EntryPackage, MirrorInfo, package_ranges};
use tlog_tiles::{PathElem, TlogTile};
use tlog_witness::{
    parse_add_checkpoint_response, parse_sign_subtree_response, serialize_add_checkpoint_request,
    serialize_sign_subtree_request,
};
use tower::ServiceExt;

const TREE: u64 = 257;
const CA_TIMESTAMP_SECS: u64 = 1_700_000_000;
const CA_TIMESTAMP_MILLIS: u64 = CA_TIMESTAMP_SECS * 1000;

fn default_identity() -> MirrorIdentity {
    MirrorIdentity::documentation_default()
}

/// Signs a `subtree/v1` checkpoint note using `aws-lc-rs` (`arkavo-ca` signing path).
fn sign_ca_checkpoint_for(
    identity: &MirrorIdentity,
    ca_key: &MlDsaKey,
    timestamp_secs: u64,
    text: &CheckpointText,
) -> NoteSignature {
    let name = KeyName::new(identity.ca_cosigner_name().to_owned()).unwrap();
    let msg = build_cosigned_message(
        &name,
        timestamp_secs,
        text.origin(),
        0,
        text.size(),
        text.hash(),
    );
    let raw = ca_key.sign(&msg).unwrap();
    let key_id = signed_note::compute_key_id(
        &name,
        &[SignatureType::MlDsa44 as u8],
        ca_key.public_key().raw(),
    );
    NoteSignature::new(name, key_id, checkpoint_cosignature(timestamp_secs, &raw))
}

fn sign_ca_checkpoint(
    ca_key: &MlDsaKey,
    timestamp_secs: u64,
    text: &CheckpointText,
) -> NoteSignature {
    sign_ca_checkpoint_for(&default_identity(), ca_key, timestamp_secs, text)
}

struct TestKeys {
    identity: MirrorIdentity,
    ca_key: MlDsaKey,
    ca_verifier: SubtreeV1Verifier,
    mirror_signer: Arc<dyn Signer>,
    mirror_public: MlDsaPublicKey,
    mirror_verifier: SubtreeV1Verifier,
    mirror_azul_verifier: SubtreeV1NoteVerifier,
}

fn test_keys_for(identity: MirrorIdentity) -> TestKeys {
    let ca_key = MlDsaKey::from_seed(MlDsaLevel::L44, &[1u8; 32]).unwrap();
    let mirror_key = MlDsaKey::from_seed(MlDsaLevel::L44, &[2u8; 32]).unwrap();
    let mirror_public = mirror_key.public_key().clone();
    let ca_name = KeyName::new(identity.ca_cosigner_name().to_owned()).unwrap();
    let mirror_name = KeyName::new(identity.mirror_cosigner_name().to_owned()).unwrap();

    let encoded_mirror_vk = EncodedVerifyingKey::<MlDsa44>::try_from(mirror_public.raw()).unwrap();
    let mirror_azul_verifier = SubtreeV1NoteVerifier::new(
        mirror_name.clone(),
        VerifyingKey::decode(&encoded_mirror_vk),
    );

    let mirror_signer: Arc<dyn Signer> =
        Arc::new(SoftwareSigner::from_key(SignerRole::MirrorCosigner, mirror_key).unwrap());

    TestKeys {
        identity,
        ca_verifier: SubtreeV1Verifier::new(ca_name, ca_key.public_key().clone()).unwrap(),
        ca_key,
        mirror_signer,
        mirror_verifier: SubtreeV1Verifier::new(mirror_name, mirror_public.clone()).unwrap(),
        mirror_public,
        mirror_azul_verifier,
    }
}

fn test_keys() -> TestKeys {
    test_keys_for(default_identity())
}

fn build_log(size: u64) -> (Vec<Vec<u8>>, Hash, HashMap<u64, Hash>) {
    let entries = (0..size)
        .map(|index| format!("entry-{index:04}").into_bytes())
        .collect::<Vec<_>>();
    let mut hashes = HashMap::new();
    for (index, entry) in entries.iter().enumerate() {
        let index = u64::try_from(index).unwrap();
        tree::absorb(&mut hashes, index, entry).unwrap();
    }
    let root = tree_hash(size, &MapReader { hashes: &hashes }).unwrap();
    (entries, root, hashes)
}

fn build_log_with_prefix(prefix: &str, size: u64) -> (Vec<Vec<u8>>, Hash, HashMap<u64, Hash>) {
    let entries = (0..size)
        .map(|index| format!("{prefix}-{index:04}").into_bytes())
        .collect::<Vec<_>>();
    let mut hashes = HashMap::new();
    for (index, entry) in entries.iter().enumerate() {
        let index = u64::try_from(index).unwrap();
        tree::absorb(&mut hashes, index, entry).unwrap();
    }
    let root = tree_hash(size, &MapReader { hashes: &hashes }).unwrap();
    (entries, root, hashes)
}

fn package_for(
    entries: &[Vec<u8>],
    tree_size: u64,
    start: u64,
    end: u64,
    reader: &MapReader<'_>,
) -> EntryPackage {
    let subtree_start = start / tlog_mirror::PACKAGE_ALIGNMENT * tlog_mirror::PACKAGE_ALIGNMENT;
    let to = usize::try_from(end).unwrap();
    let subtree = Subtree::new(subtree_start, end).unwrap();
    let proof = subtree_consistency_proof(tree_size, &subtree, reader).unwrap();
    let entry_from = usize::try_from(start).unwrap();
    EntryPackage {
        entries: entries[entry_from..to].to_vec(),
        proof,
    }
}

fn upload_for_origin(
    origin: &str,
    start: u64,
    end: u64,
    ticket: &[u8],
    packages: &[EntryPackage],
) -> Vec<u8> {
    let mut body = Vec::new();
    AddEntriesRequestHeader {
        log_origin: origin.to_owned(),
        upload_start: start,
        upload_end: end,
        ticket: ticket.to_vec(),
    }
    .write_to(&mut body)
    .unwrap();
    for package in packages {
        package.write_to(&mut body).unwrap();
    }
    body
}

fn upload_for(start: u64, end: u64, ticket: &[u8], packages: &[EntryPackage]) -> Vec<u8> {
    upload_for_origin(
        default_identity().log_origin(),
        start,
        end,
        ticket,
        packages,
    )
}

async fn send(app: &axum::Router, request: Request<Body>) -> (StatusCode, HeaderMap, Bytes) {
    let response = app.clone().oneshot(request).await.expect("router");
    let status = response.status();
    let headers = response.headers().clone();
    let body = axum::body::to_bytes(response.into_body(), usize::MAX)
        .await
        .expect("body");
    (status, headers, body)
}

fn post(uri: &str, content_type: Option<&str>, body: Vec<u8>) -> Request<Body> {
    let mut builder = Request::builder().method("POST").uri(uri);
    if let Some(content_type) = content_type {
        builder = builder.header(header::CONTENT_TYPE, content_type);
    }
    builder.body(Body::from(body)).expect("request")
}

fn get(uri: &str) -> Request<Body> {
    Request::builder()
        .uri(uri)
        .body(Body::empty())
        .expect("request")
}

fn contains_filename_recursive(dir: &Path, target: &str) -> bool {
    let Ok(entries) = fs::read_dir(dir) else {
        return false;
    };
    for entry in entries.flatten() {
        let path = entry.path();
        if entry.file_name() == target {
            return true;
        }
        if path.is_dir() && contains_filename_recursive(&path, target) {
            return true;
        }
    }
    false
}

#[allow(clippy::too_many_arguments)]
async fn push_tree_with_identity(
    app: &axum::Router,
    identity: &MirrorIdentity,
    ca_key: &MlDsaKey,
    entries: &[Vec<u8>],
    hashes: &HashMap<u64, Hash>,
    old_size: u64,
    new_size: u64,
    timestamp_secs: u64,
) -> (Note, Vec<NoteSignature>) {
    let reader = MapReader { hashes };
    let root = tree_hash(new_size, &reader).unwrap();
    let text = CheckpointText::new(identity.log_origin(), new_size, root, &[]).unwrap();
    let ca_sig = sign_ca_checkpoint_for(identity, ca_key, timestamp_secs, &text);
    let ca_note = Note::new(&text.to_bytes(), std::slice::from_ref(&ca_sig)).unwrap();
    let proof = if old_size == 0 || old_size == new_size {
        Vec::new()
    } else {
        consistency_proof(new_size, old_size, &reader).unwrap()
    };

    let add_cp = serialize_add_checkpoint_request(old_size, &proof, &ca_note).unwrap();
    let (status, _, body) = send(app, post("/mtc/mirror/add-checkpoint", None, add_cp)).await;
    assert_eq!(
        status,
        StatusCode::OK,
        "add-checkpoint {old_size}->{new_size}"
    );
    assert!(body.is_empty());

    let ranges: Vec<_> = package_ranges(old_size, new_size).collect();
    let packages: Vec<_> = ranges
        .iter()
        .map(|&(start, end)| package_for(entries, new_size, start, end, &reader))
        .collect();
    let (status, _, body) = send(
        app,
        post(
            "/mtc/mirror/add-entries",
            Some("application/octet-stream"),
            upload_for_origin(identity.log_origin(), old_size, new_size, &[], &packages),
        ),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "add-entries {old_size}->{new_size}");
    let mirror_sigs = parse_add_checkpoint_response(&body).unwrap();
    assert_eq!(mirror_sigs.len(), 1);
    (ca_note, mirror_sigs)
}

async fn push_tree_with_ca(
    app: &axum::Router,
    ca_key: &MlDsaKey,
    entries: &[Vec<u8>],
    hashes: &HashMap<u64, Hash>,
    old_size: u64,
    new_size: u64,
    timestamp_secs: u64,
) -> (Note, Vec<NoteSignature>) {
    push_tree_with_identity(
        app,
        &default_identity(),
        ca_key,
        entries,
        hashes,
        old_size,
        new_size,
        timestamp_secs,
    )
    .await
}

#[tokio::test]
#[allow(clippy::too_many_lines)]
async fn handshake_cosigns_after_entries_and_serves_both_signatures() {
    let keys = test_keys();
    let origin = keys.identity.log_origin();
    let (entries, root, hashes) = build_log(TREE);
    let reader = MapReader { hashes: &hashes };
    let text = CheckpointText::new(origin, TREE, root, &[]).unwrap();
    let ca_signature = sign_ca_checkpoint(&keys.ca_key, CA_TIMESTAMP_SECS, &text);
    let ca_note = Note::new(&text.to_bytes(), std::slice::from_ref(&ca_signature)).unwrap();
    let ranges: Vec<_> = package_ranges(0, TREE).collect();
    assert_eq!(ranges.len(), 2, "257 entries span two packages");
    let packages: Vec<_> = ranges
        .iter()
        .map(|&(start, end)| package_for(&entries, TREE, start, end, &reader))
        .collect();

    let root_dir = tempfile::tempdir().unwrap();
    let public_dir = root_dir.path().join("public");
    let ticket_key_path = root_dir.path().join("private/ticket.key");

    let handle = MirrorHandle::open(
        &public_dir,
        &ticket_key_path,
        keys.identity.clone(),
        Arc::clone(&keys.mirror_signer),
        vec![keys.ca_key.public_key().clone()],
        None,
    )
    .unwrap();
    let submit = handle.submission_router();
    let public_app = handle.public_router();
    let hash = origin_hash(origin);
    let checkpoint = format!("/mtc/{hash}/checkpoint");

    let add_checkpoint = serialize_add_checkpoint_request(0, &[], &ca_note).unwrap();
    let (status, _, body) = send(
        &submit,
        post("/mtc/mirror/add-checkpoint", None, add_checkpoint),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert!(body.is_empty());
    let (status, _, _) = send(&public_app, get(&checkpoint)).await;
    assert_eq!(status, StatusCode::NOT_FOUND);

    let (status, headers, body) = send(
        &submit,
        post(
            "/mtc/mirror/add-entries",
            Some("application/octet-stream"),
            upload_for(0, TREE, &[], &packages[..1]),
        ),
    )
    .await;
    assert_eq!(status, StatusCode::ACCEPTED);
    assert_eq!(
        headers
            .get(header::CONTENT_TYPE)
            .and_then(|value| value.to_str().ok()),
        Some(tlog_mirror::MIRROR_INFO_CONTENT_TYPE)
    );
    let info = MirrorInfo::parse(&body).unwrap();
    assert_eq!(info.tree_size, TREE);
    assert_eq!(info.next_entry, ranges[0].1);

    let (status, _, body) = send(
        &submit,
        post(
            "/mtc/mirror/add-entries",
            Some("application/octet-stream"),
            upload_for(info.next_entry, TREE, &info.ticket, &packages[1..]),
        ),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let mirror_sigs = parse_add_checkpoint_response(&body).unwrap();
    assert_eq!(mirror_sigs.len(), 1);
    assert_eq!(
        mirror_sigs[0].name().as_str(),
        keys.identity.mirror_cosigner_name()
    );
    let mirror_note = Note::new(ca_note.text(), &mirror_sigs).unwrap();
    let dual_note = Note::new(
        ca_note.text(),
        &[ca_signature.clone(), mirror_sigs[0].clone()],
    )
    .unwrap();

    // Verify mirror checkpoint signature via both aws-lc-rs and azul/ml-dsa verifiers.
    mirror_note
        .verify(&VerifierList::new(vec![Box::new(
            keys.mirror_verifier.clone(),
        )]))
        .unwrap();
    mirror_note
        .verify(&VerifierList::new(vec![Box::new(
            keys.mirror_azul_verifier.clone(),
        )]))
        .unwrap();
    let timestamp = keys
        .mirror_verifier
        .extract_timestamp_millis(mirror_sigs[0].signature())
        .unwrap();
    assert_ne!(timestamp, Some(CA_TIMESTAMP_MILLIS));

    let whole = Subtree::new(0, TREE).unwrap();
    let proof = subtree_consistency_proof(TREE, &whole, &reader).unwrap();

    // CA-only and forged mirror notes are refused with 403. Notes without exactly
    // one signature are refused with 400.
    let ca_subtree = serialize_sign_subtree_request(0, TREE, &root, &proof, &ca_note).unwrap();
    let (status, _, _) = send(&submit, post("/mtc/mirror/sign-subtree", None, ca_subtree)).await;
    assert_eq!(status, StatusCode::FORBIDDEN);

    let unsigned_note = Note::new(ca_note.text(), &[]).unwrap();
    let unsigned_req =
        serialize_sign_subtree_request(0, TREE, &root, &proof, &unsigned_note).unwrap();
    let (status, _, _) = send(
        &submit,
        post("/mtc/mirror/sign-subtree", None, unsigned_req),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);

    let mut forged_blob = mirror_sigs[0].signature().to_vec();
    forged_blob[30] ^= 1;
    let forged_sig = NoteSignature::new(
        mirror_sigs[0].name().clone(),
        mirror_sigs[0].id(),
        forged_blob,
    );
    let forged_note = Note::new(ca_note.text(), &[forged_sig]).unwrap();
    let forged_req = serialize_sign_subtree_request(0, TREE, &root, &proof, &forged_note).unwrap();
    let (status, _, _) = send(&submit, post("/mtc/mirror/sign-subtree", None, forged_req)).await;
    assert_eq!(status, StatusCode::FORBIDDEN);

    let dual_req = serialize_sign_subtree_request(0, TREE, &root, &proof, &dual_note).unwrap();
    let (status, _, _) = send(&submit, post("/mtc/mirror/sign-subtree", None, dual_req)).await;
    assert_eq!(status, StatusCode::BAD_REQUEST);

    // The mirror-only note returns 200 with a valid ML-DSA-44 subtree signature.
    {
        let ref_note = &mirror_note;
        let req = serialize_sign_subtree_request(0, TREE, &root, &proof, ref_note).unwrap();
        let (status, _, body) = send(&submit, post("/mtc/mirror/sign-subtree", None, req)).await;
        assert_eq!(status, StatusCode::OK);
        let subtree_sig = parse_sign_subtree_response(&body).unwrap();

        assert!(
            keys.mirror_verifier
                .verify_subtree(origin, &whole, &root, &subtree_sig)
        );
        assert!(
            keys.mirror_azul_verifier
                .verify_subtree(origin, &whole, &root, &subtree_sig)
        );
        let mtc_rustls_msg = build_cosigned_message(
            &KeyName::new(keys.identity.mirror_cosigner_name().to_owned()).unwrap(),
            0,
            origin,
            whole.lo(),
            whole.hi(),
            &root,
        );
        UnparsedPublicKey::new(&ML_DSA_44, keys.mirror_public.raw())
            .verify(&mtc_rustls_msg, &subtree_sig)
            .expect("mtc-rustls aws-lc-rs ML-DSA-44 verification must succeed");
    }

    let (status, headers, published) = send(&public_app, get(&checkpoint)).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(
        headers
            .get(header::CONTENT_TYPE)
            .and_then(|value| value.to_str().ok()),
        Some("text/plain; charset=utf-8")
    );
    let (ca_status, _, ca_published) =
        send(&public_app, get(&keys.identity.ca_checkpoint_path())).await;
    assert_eq!(ca_status, StatusCode::OK);
    assert_eq!(published, ca_published);
    let public = Note::from_bytes(&published).unwrap();
    assert_eq!(public.text(), ca_note.text());
    assert_eq!(public.signatures().len(), 2);
    let ca_list = VerifierList::new(vec![Box::new(keys.ca_verifier.clone())]);
    let mirror_list = VerifierList::new(vec![Box::new(keys.mirror_verifier.clone())]);
    public.verify(&ca_list).unwrap();
    public.verify(&mirror_list).unwrap();

    let (status, _, landmarks) = send(&public_app, get(&keys.identity.ca_landmarks_path())).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(landmarks.as_ref(), EMPTY_LANDMARKS.as_bytes());

    let full = TlogTile::new(0, 0, TlogTile::FULL_WIDTH, None).path();
    let partial = TlogTile::new(0, 1, 1, None).path();
    let bundle = TlogTile::new(0, 0, TlogTile::FULL_WIDTH, Some(PathElem::Entries)).path();
    for prefix in [format!("/mtc/{hash}"), keys.identity.ca_log_prefix()] {
        let (status, _, tile) = send(&public_app, get(&format!("{prefix}/{full}"))).await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(tile.len(), 256 * 32);
        let (status, _, tile) = send(&public_app, get(&format!("{prefix}/{partial}"))).await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(tile.len(), 32);
        let (status, _, tile) = send(&public_app, get(&format!("{prefix}/{bundle}"))).await;
        assert_eq!(status, StatusCode::OK);
        assert!(!tile.is_empty());
    }

    // Public tile directory must never contain ticket.key.
    assert!(!contains_filename_recursive(&public_dir, "ticket.key"));
    assert!(ticket_key_path.exists());

    drop(submit);
    drop(public_app);
    drop(handle);

    let reopened = MirrorHandle::open(
        &public_dir,
        &ticket_key_path,
        keys.identity.clone(),
        Arc::clone(&keys.mirror_signer),
        vec![keys.ca_key.public_key().clone()],
        None,
    )
    .unwrap();
    let (status, _, again) = send(&reopened.public_router(), get(&checkpoint)).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(again, published);
}

fn gzip_bytes(input: &[u8]) -> Vec<u8> {
    let mut encoder = GzEncoder::new(Vec::new(), Compression::fast());
    encoder.write_all(input).unwrap();
    encoder.finish().unwrap()
}

fn post_encoded(
    uri: &str,
    content_type: Option<&str>,
    encoding: &str,
    body: Vec<u8>,
) -> Request<Body> {
    let mut builder = Request::builder()
        .method("POST")
        .uri(uri)
        .header(header::CONTENT_ENCODING, encoding);
    if let Some(content_type) = content_type {
        builder = builder.header(header::CONTENT_TYPE, content_type);
    }
    builder.body(Body::from(body)).expect("request")
}

#[tokio::test]
async fn add_entries_accepts_gzip_and_advertises_accept_encoding() {
    let keys = test_keys();
    let origin = keys.identity.log_origin();
    let (entries, root, hashes) = build_log(TREE);
    let reader = MapReader { hashes: &hashes };
    let text = CheckpointText::new(origin, TREE, root, &[]).unwrap();
    let ca_signature = sign_ca_checkpoint(&keys.ca_key, CA_TIMESTAMP_SECS, &text);
    let ca_note = Note::new(&text.to_bytes(), std::slice::from_ref(&ca_signature)).unwrap();
    let ranges: Vec<_> = package_ranges(0, TREE).collect();
    let packages: Vec<_> = ranges
        .iter()
        .map(|&(start, end)| package_for(&entries, TREE, start, end, &reader))
        .collect();

    let root_dir = tempfile::tempdir().unwrap();
    let handle = MirrorHandle::open(
        &root_dir.path().join("public"),
        &root_dir.path().join("private/ticket.key"),
        keys.identity.clone(),
        keys.mirror_signer,
        vec![keys.ca_key.public_key().clone()],
        None,
    )
    .unwrap();
    let app = handle.submission_router();

    let add_checkpoint = serialize_add_checkpoint_request(0, &[], &ca_note).unwrap();
    let (status, _, _) = send(
        &app,
        post("/mtc/mirror/add-checkpoint", None, add_checkpoint),
    )
    .await;
    assert_eq!(status, StatusCode::OK);

    let (status, headers, body) = send(
        &app,
        post_encoded(
            "/mtc/mirror/add-entries",
            Some("application/octet-stream"),
            "gzip",
            gzip_bytes(&upload_for(0, TREE, &[], &packages[..1])),
        ),
    )
    .await;
    assert_eq!(status, StatusCode::ACCEPTED);
    assert_eq!(
        headers
            .get(header::ACCEPT_ENCODING)
            .and_then(|value| value.to_str().ok()),
        Some("gzip")
    );
    let info = MirrorInfo::parse(&body).unwrap();
    assert_eq!(info.next_entry, ranges[0].1);

    let (status, headers, body) = send(
        &app,
        post_encoded(
            "/mtc/mirror/add-entries",
            Some("application/octet-stream"),
            "x-gzip",
            gzip_bytes(&upload_for(
                info.next_entry,
                TREE,
                &info.ticket,
                &packages[1..],
            )),
        ),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(
        headers
            .get(header::ACCEPT_ENCODING)
            .and_then(|value| value.to_str().ok()),
        Some("gzip")
    );
    let mirror_sigs = parse_add_checkpoint_response(&body).unwrap();
    assert_eq!(mirror_sigs.len(), 1);
    let mirror_note = Note::new(ca_note.text(), &mirror_sigs).unwrap();
    mirror_note
        .verify(&VerifierList::new(vec![Box::new(keys.mirror_verifier)]))
        .unwrap();
}

#[tokio::test]
async fn add_entries_rejects_bad_gzip_unsupported_encodings_and_decompression_bombs() {
    let keys = test_keys();
    let root_dir = tempfile::tempdir().unwrap();
    let handle = MirrorHandle::open(
        &root_dir.path().join("public"),
        &root_dir.path().join("private/ticket.key"),
        keys.identity.clone(),
        keys.mirror_signer,
        vec![keys.ca_key.public_key().clone()],
        None,
    )
    .unwrap();
    let app = handle.submission_router();

    for encoding in ["br", "gzip, gzip", ""] {
        let (status, headers, _) = send(
            &app,
            post_encoded(
                "/mtc/mirror/add-entries",
                Some("application/octet-stream"),
                encoding,
                gzip_bytes(b"hello"),
            ),
        )
        .await;
        assert_eq!(status, StatusCode::UNSUPPORTED_MEDIA_TYPE, "{encoding}");
        assert_eq!(
            headers
                .get(header::ACCEPT_ENCODING)
                .and_then(|value| value.to_str().ok()),
            Some("gzip")
        );
    }

    for path in ["/mtc/mirror/add-checkpoint", "/mtc/mirror/sign-subtree"] {
        let (status, _, _) =
            send(&app, post_encoded(path, None, "gzip", gzip_bytes(b"test"))).await;
        assert_eq!(status, StatusCode::UNSUPPORTED_MEDIA_TYPE, "{path}");
    }

    let mut trailing = gzip_bytes(b"valid");
    trailing.extend_from_slice(b"garbage");
    for payload in [Vec::new(), b"not-gzip".to_vec(), trailing] {
        let (status, headers, _) = send(
            &app,
            post_encoded(
                "/mtc/mirror/add-entries",
                Some("application/octet-stream"),
                "gzip",
                payload,
            ),
        )
        .await;
        assert_eq!(status, StatusCode::BAD_REQUEST);
        assert_eq!(
            headers
                .get(header::ACCEPT_ENCODING)
                .and_then(|value| value.to_str().ok()),
            Some("gzip")
        );
    }

    let mut encoder = GzEncoder::new(Vec::new(), Compression::best());
    let zeros = vec![0u8; 64 * 1024];
    let target = crate::mirror::MAX_ENTRIES_BODY + 1024;
    let mut written = 0usize;
    while written < target {
        let chunk = (target - written).min(zeros.len());
        encoder.write_all(&zeros[..chunk]).unwrap();
        written += chunk;
    }
    let bomb = encoder.finish().unwrap();
    assert!(bomb.len() < 128 * 1024);
    let (status, headers, _) = send(
        &app,
        post_encoded(
            "/mtc/mirror/add-entries",
            Some("application/octet-stream"),
            "gzip",
            bomb,
        ),
    )
    .await;
    assert_eq!(status, StatusCode::PAYLOAD_TOO_LARGE);
    assert_eq!(
        headers
            .get(header::ACCEPT_ENCODING)
            .and_then(|value| value.to_str().ok()),
        Some("gzip")
    );
}

#[test]
fn aws_lc_rs_seed_and_pkcs8_interoperate_with_ml_dsa_arkavo_ca_and_mtc_rustls() {
    let seed = [0x42u8; 32];
    let aws_key = MlDsaKey::from_seed(MlDsaLevel::L44, &seed).unwrap();
    let rustcrypto_key = ExpandedSigningKey::<MlDsa44>::from_seed(&B32::from(seed));
    assert_eq!(
        aws_key.public_key().raw(),
        rustcrypto_key.verifying_key().encode().as_slice(),
        "FIPS 204 seed expansion must match between aws-lc-rs and RustCrypto ml-dsa"
    );

    // SPKI PEM round-trip matches RFC 9881 AlgorithmIdentifier.
    let pem = aws_key.public_key().to_spki_pem();
    let parsed = MlDsaPublicKey::from_spki_pem(&pem).unwrap();
    assert_eq!(&parsed, aws_key.public_key());
    assert_eq!(
        &parsed.spki_der()[4..17],
        MlDsaLevel::L44.algorithm_identifier_der().as_slice()
    );

    // Signatures produced by SoftwareSigner verify under arkavo-ca, mtc-rustls, and azul.
    let dir = tempfile::tempdir().unwrap();
    let pem_path = dir.path().join("mirror.pem");
    aws_key.write_pem_file(&pem_path).unwrap();
    let signer = SoftwareSigner::open(SignerRole::MirrorCosigner, &pem_path).unwrap();
    let handle: &dyn Signer = &signer;
    assert_eq!(handle.role(), SignerRole::MirrorCosigner);

    let identity = default_identity();
    let mirror_name = KeyName::new(identity.mirror_cosigner_name().to_owned()).unwrap();
    let subtree = Subtree::new(0, 16).unwrap();
    let hash = Hash([0xAB; 32]);
    let msg = build_cosigned_message(&mirror_name, 0, identity.log_origin(), 0, 16, &hash);
    let sig = handle.sign(&msg).unwrap();
    assert_eq!(sig.len(), MlDsaLevel::L44.signature_len());

    // 1. arkavo-ca verification path (`MlDsaPublicKey::verify`).
    handle.public_key().verify(&msg, &sig).unwrap();
    // 2. mtc-rustls verification path (`UnparsedPublicKey::new(&ML_DSA_44, raw)`).
    UnparsedPublicKey::new(&ML_DSA_44, handle.public_key().raw())
        .verify(&msg, &sig)
        .unwrap();
    // 3. azul `tlog_cosignature::SubtreeV1NoteVerifier` path (`ml-dsa`).
    let azul_verifier = SubtreeV1NoteVerifier::new(mirror_name, rustcrypto_key.verifying_key());
    assert!(azul_verifier.verify_subtree(identity.log_origin(), &subtree, &hash, &sig));

    // Wrong ML-DSA parameter set is refused for MirrorCosigner.
    let l87_path = dir.path().join("l87.pem");
    MlDsaKey::generate(MlDsaLevel::L87)
        .unwrap()
        .write_pem_file(&l87_path)
        .unwrap();
    assert!(matches!(
        SoftwareSigner::open(SignerRole::MirrorCosigner, &l87_path),
        Err(SignerError::Level {
            role: SignerRole::MirrorCosigner,
            expected: MlDsaLevel::L44,
            actual: MlDsaLevel::L87,
        })
    ));

    // Legacy 32-byte raw seed file loads via aws-lc-rs and enforces 0600.
    let seed_path = dir.path().join("mirror.seed");
    write_private_file(&seed_path, &seed).unwrap();
    let seed_signer = SoftwareSigner::open_seed(SignerRole::MirrorCosigner, &seed_path).unwrap();
    assert_eq!(seed_signer.public_key(), aws_key.public_key());
}

#[tokio::test]
async fn pkcs11_mock_signer_full_mirror_handshake_and_fail_closed() {
    // Wrong level in HSM token is refused.
    let wrong_session = MockPkcs11Session::generate(MlDsaLevel::L87).unwrap();
    assert!(matches!(
        Pkcs11Signer::from_session(SignerRole::MirrorCosigner, Box::new(wrong_session)),
        Err(SignerError::Level {
            role: SignerRole::MirrorCosigner,
            expected: MlDsaLevel::L44,
            actual: MlDsaLevel::L87,
        })
    ));

    // Fault injection checks fail-closed behavior on session error, truncation, and bit flip.
    let fault_session = Arc::new(MockPkcs11Session::generate(MlDsaLevel::L44).unwrap());
    struct SharedMock(Arc<MockPkcs11Session>);
    impl crate::signer::Pkcs11Session for SharedMock {
        fn public_key(&self) -> &MlDsaPublicKey {
            self.0.public_key()
        }
        fn sign_pure_ml_dsa(&self, msg: &[u8]) -> Result<Vec<u8>, SignerError> {
            self.0.sign_pure_ml_dsa(msg)
        }
    }
    let pkcs11_signer = Arc::new(
        Pkcs11Signer::from_session(
            SignerRole::MirrorCosigner,
            Box::new(SharedMock(Arc::clone(&fault_session))),
        )
        .unwrap(),
    );

    fault_session.set_fail_sign(true);
    assert!(matches!(
        pkcs11_signer.sign(b"test"),
        Err(SignerError::Backend(_))
    ));
    fault_session.set_fail_sign(false);

    fault_session.set_truncate_sig(true);
    assert!(matches!(
        pkcs11_signer.sign(b"test"),
        Err(SignerError::SignatureLength)
    ));
    fault_session.set_truncate_sig(false);

    fault_session.set_corrupt_sig(true);
    assert!(matches!(
        pkcs11_signer.sign(b"test"),
        Err(SignerError::Backend(_))
    ));
    fault_session.set_corrupt_sig(false);

    // Full mirror handshake backed by Pkcs11Signer.
    let identity = default_identity();
    let ca_key = MlDsaKey::generate(MlDsaLevel::L44).unwrap();
    let (entries, root, hashes) = build_log(16);
    let reader = MapReader { hashes: &hashes };
    let root_dir = tempfile::tempdir().unwrap();
    let handle = MirrorHandle::open(
        &root_dir.path().join("public"),
        &root_dir.path().join("private/ticket.key"),
        identity.clone(),
        Arc::clone(&pkcs11_signer) as Arc<dyn Signer>,
        vec![ca_key.public_key().clone()],
        None,
    )
    .unwrap();
    let app = handle.submission_router();

    let (ca_note, mirror_sigs) =
        push_tree_with_ca(&app, &ca_key, &entries, &hashes, 0, 16, CA_TIMESTAMP_SECS).await;
    let mirror_note = Note::new(ca_note.text(), &mirror_sigs).unwrap();

    // Verify mirror signature with mtc-rustls raw aws-lc-rs verification path.
    let whole = Subtree::new(0, 16).unwrap();
    let proof = subtree_consistency_proof(16, &whole, &reader).unwrap();
    let req = serialize_sign_subtree_request(0, 16, &root, &proof, &mirror_note).unwrap();
    let (status, _, body) = send(&app, post("/mtc/mirror/sign-subtree", None, req.clone())).await;
    assert_eq!(status, StatusCode::OK);
    let subtree_sig = parse_sign_subtree_response(&body).unwrap();
    let msg = build_cosigned_message(
        &KeyName::new(identity.mirror_cosigner_name().to_owned()).unwrap(),
        0,
        identity.log_origin(),
        0,
        16,
        &root,
    );
    UnparsedPublicKey::new(&ML_DSA_44, pkcs11_signer.public_key().raw())
        .verify(&msg, &subtree_sig)
        .unwrap();

    // When HSM session fails mid-flight, sign-subtree fails closed (500).
    fault_session.set_fail_sign(true);
    let (status, _, _) = send(&app, post("/mtc/mirror/sign-subtree", None, req)).await;
    assert_eq!(status, StatusCode::INTERNAL_SERVER_ERROR);
}

#[tokio::test]
async fn kms_envelope_signer_passphrase_kek_and_command_unwrappers() {
    let dir = tempfile::tempdir().unwrap();
    let mirror_key = MlDsaKey::generate(MlDsaLevel::L44).unwrap();
    let ca_key = MlDsaKey::generate(MlDsaLevel::L44).unwrap();

    // 1. Passphrase-PBKDF2 envelope.
    let env_pass_path = dir.path().join("pass.sealed.json");
    let pass_file = dir.path().join("pass.txt");
    let envelope = seal_key_with_passphrase(
        SignerRole::MirrorCosigner,
        &mirror_key,
        b"mirror-envelope-secret",
        MIN_PBKDF2_ITERATIONS,
    )
    .unwrap();
    write_envelope_file(&env_pass_path, &envelope).unwrap();
    write_private_file(&pass_file, b"mirror-envelope-secret\n").unwrap();

    let signer_pass = EnvelopeSealedSigner::open_passphrase_file(
        SignerRole::MirrorCosigner,
        &env_pass_path,
        &pass_file,
    )
    .unwrap();
    assert_eq!(signer_pass.public_key(), mirror_key.public_key());

    // Wrong passphrase fails closed.
    assert!(matches!(
        EnvelopeSealedSigner::from_envelope_with_passphrase(
            SignerRole::MirrorCosigner,
            &envelope,
            b"wrong-passphrase"
        ),
        Err(SignerError::Backend(_))
    ));

    // Weak PBKDF2 iterations fail closed.
    assert!(matches!(
        seal_key_with_passphrase(
            SignerRole::MirrorCosigner,
            &mirror_key,
            b"mirror-envelope-secret",
            MIN_PBKDF2_ITERATIONS - 1,
        ),
        Err(SignerError::Backend(_))
    ));

    // Role tamper (e.g., ca-cosigner envelope fed to mirror-cosigner) fails closed.
    let mut wrong_role_env = envelope.clone();
    wrong_role_env.role = "ca-cosigner".to_owned();
    assert!(matches!(
        EnvelopeSealedSigner::from_envelope_with_passphrase(
            SignerRole::MirrorCosigner,
            &wrong_role_env,
            b"mirror-envelope-secret",
        ),
        Err(SignerError::Backend(_))
    ));

    // 2. KMS-DEK envelope with FileKekUnwrapper.
    let kek = [0x11u8; 32];
    let dek = [0x22u8; 32];
    let wrapped_dek =
        wrap_dek_with_kek(&kek, "arn:aws:kms:us-east-1:111122223333:key/abc", &dek).unwrap();
    let kms_env = seal_key_with_kms_dek(
        SignerRole::MirrorCosigner,
        &mirror_key,
        "local-kek",
        "arn:aws:kms:us-east-1:111122223333:key/abc",
        &dek,
        &wrapped_dek,
    )
    .unwrap();
    let kms_env_path = dir.path().join("kms.sealed.json");
    let kek_path = dir.path().join("kek.bin");
    write_envelope_file(&kms_env_path, &kms_env).unwrap();
    write_private_file(&kek_path, &kek).unwrap();

    let file_unwrapper = FileKekUnwrapper::new(kek_path);
    let signer_kms = EnvelopeSealedSigner::open_with_unwrapper(
        SignerRole::MirrorCosigner,
        &kms_env_path,
        &file_unwrapper,
    )
    .unwrap();
    assert_eq!(signer_kms.public_key(), mirror_key.public_key());

    // 3. KMS-DEK envelope with CommandKmsUnwrapper (base64 stdout).
    #[cfg(unix)]
    {
        let dek_b64 = STANDARD.encode(dek);
        let cmd_unwrapper = CommandKmsUnwrapper::new(
            shell(),
            vec![
                "-c".to_owned(),
                format!(
                    "cat >/dev/null && test \"$ARKAVO_KMS_KEY_ID\" = \"arn:aws:kms:us-east-1:111122223333:key/abc\" && printf '%s' '{dek_b64}'"
                ),
            ],
            true,
        );
        let signer_cmd = EnvelopeSealedSigner::open_with_unwrapper(
            SignerRole::MirrorCosigner,
            &kms_env_path,
            &cmd_unwrapper,
        )
        .unwrap();
        assert_eq!(signer_cmd.public_key(), mirror_key.public_key());

        // Non-zero exit fails closed.
        let failing_cmd =
            CommandKmsUnwrapper::new(shell(), vec!["-c".to_owned(), "exit 1".to_owned()], true);
        assert!(matches!(
            EnvelopeSealedSigner::open_with_unwrapper(
                SignerRole::MirrorCosigner,
                &kms_env_path,
                &failing_cmd,
            ),
            Err(SignerError::Backend(_))
        ));

        // Hanging helper exceeds timeout and is killed cleanly.
        let hanging_cmd =
            CommandKmsUnwrapper::new(shell(), vec!["-c".to_owned(), "sleep 5".to_owned()], true)
                .with_timeout(std::time::Duration::from_millis(120));
        assert!(matches!(
            EnvelopeSealedSigner::open_with_unwrapper(
                SignerRole::MirrorCosigner,
                &kms_env_path,
                &hanging_cmd,
            ),
            Err(SignerError::Backend(_))
        ));

        // Grandchild holding stdout pipe open after parent exits 0 still respects deadline.
        let grandchild_cmd = CommandKmsUnwrapper::new(
            shell(),
            vec!["-c".to_owned(), "sleep 5 & exit 0".to_owned()],
            true,
        )
        .with_timeout(std::time::Duration::from_millis(120));
        assert!(matches!(
            EnvelopeSealedSigner::open_with_unwrapper(
                SignerRole::MirrorCosigner,
                &kms_env_path,
                &grandchild_cmd,
            ),
            Err(SignerError::Backend(_))
        ));

        // Oversized stdout is rejected cleanly without unbounded allocation.
        let huge_cmd = CommandKmsUnwrapper::new(
            shell(),
            vec![
                "-c".to_owned(),
                "dd if=/dev/zero bs=1024 count=16 2>/dev/null".to_owned(),
            ],
            false,
        );
        assert!(matches!(
            EnvelopeSealedSigner::open_with_unwrapper(
                SignerRole::MirrorCosigner,
                &kms_env_path,
                &huge_cmd,
            ),
            Err(SignerError::Backend(_))
        ));
    }

    // End-to-end mirror handshake using EnvelopeSealedSigner.
    let identity = default_identity();
    let (entries, _, hashes) = build_log(8);
    let handle = MirrorHandle::open(
        &dir.path().join("public"),
        &dir.path().join("private/ticket.key"),
        identity.clone(),
        Arc::new(signer_kms),
        vec![ca_key.public_key().clone()],
        None,
    )
    .unwrap();
    let app = handle.submission_router();
    let (ca_note, mirror_sigs) =
        push_tree_with_ca(&app, &ca_key, &entries, &hashes, 0, 8, CA_TIMESTAMP_SECS).await;
    let mirror_note = Note::new(ca_note.text(), &mirror_sigs).unwrap();
    let mirror_verifier = SubtreeV1Verifier::new(
        KeyName::new(identity.mirror_cosigner_name().to_owned()).unwrap(),
        mirror_key.public_key().clone(),
    )
    .unwrap();
    mirror_note
        .verify(&VerifierList::new(vec![Box::new(mirror_verifier)]))
        .unwrap();
}

#[cfg(unix)]
#[test]
fn private_files_refuse_bad_permissions_and_symlinks() {
    use std::os::unix::fs::{PermissionsExt, symlink};

    let dir = tempfile::tempdir().unwrap();
    let mirror_key = MlDsaKey::generate(MlDsaLevel::L44).unwrap();
    let ca_key = MlDsaKey::generate(MlDsaLevel::L44).unwrap();

    // 1. SoftwareSigner PKCS#8 PEM: bad modes and symlink refused.
    let pem_path = dir.path().join("mirror.pem");
    mirror_key.write_pem_file(&pem_path).unwrap();
    for bad_mode in [0o644, 0o400, 0o700, 0o640] {
        fs::set_permissions(&pem_path, fs::Permissions::from_mode(bad_mode)).unwrap();
        assert!(
            matches!(
                SoftwareSigner::open(SignerRole::MirrorCosigner, &pem_path),
                Err(SignerError::Key(KeyError::Permissions(_)))
            ),
            "mode {bad_mode:04o} must be refused"
        );
    }
    fs::set_permissions(&pem_path, fs::Permissions::from_mode(0o600)).unwrap();
    let pem_link = dir.path().join("mirror.link.pem");
    symlink(&pem_path, &pem_link).unwrap();
    assert!(matches!(
        SoftwareSigner::open(SignerRole::MirrorCosigner, &pem_link),
        Err(SignerError::Key(KeyError::Permissions(_)))
    ));

    // 2. Legacy raw seed: bad mode and symlink refused.
    let seed_path = dir.path().join("mirror.seed");
    write_private_file(&seed_path, &[7u8; 32]).unwrap();
    fs::set_permissions(&seed_path, fs::Permissions::from_mode(0o644)).unwrap();
    assert!(matches!(
        SoftwareSigner::open_seed(SignerRole::MirrorCosigner, &seed_path),
        Err(SignerError::Key(KeyError::Permissions(_)))
    ));
    fs::set_permissions(&seed_path, fs::Permissions::from_mode(0o600)).unwrap();
    let seed_link = dir.path().join("mirror.seed.link");
    symlink(&seed_path, &seed_link).unwrap();
    assert!(matches!(
        SoftwareSigner::open_seed(SignerRole::MirrorCosigner, &seed_link),
        Err(SignerError::Key(KeyError::Permissions(_)))
    ));

    // 3. Sealed envelope & passphrase file: bad modes and symlinks refused.
    let env_path = dir.path().join("sealed.json");
    let pass_path = dir.path().join("pass.secret");
    let envelope = seal_key_with_passphrase(
        SignerRole::MirrorCosigner,
        &mirror_key,
        b"secret-pass",
        MIN_PBKDF2_ITERATIONS,
    )
    .unwrap();
    write_envelope_file(&env_path, &envelope).unwrap();
    write_private_file(&pass_path, b"secret-pass").unwrap();

    fs::set_permissions(&env_path, fs::Permissions::from_mode(0o644)).unwrap();
    assert!(matches!(
        EnvelopeSealedSigner::open_passphrase_file(
            SignerRole::MirrorCosigner,
            &env_path,
            &pass_path,
        ),
        Err(SignerError::Key(KeyError::Permissions(_)))
    ));
    fs::set_permissions(&env_path, fs::Permissions::from_mode(0o600)).unwrap();
    let env_link = dir.path().join("sealed.link.json");
    symlink(&env_path, &env_link).unwrap();
    assert!(matches!(
        EnvelopeSealedSigner::open_passphrase_file(
            SignerRole::MirrorCosigner,
            &env_link,
            &pass_path,
        ),
        Err(SignerError::Key(KeyError::Permissions(_)))
    ));

    fs::set_permissions(&pass_path, fs::Permissions::from_mode(0o644)).unwrap();
    assert!(matches!(
        EnvelopeSealedSigner::open_passphrase_file(
            SignerRole::MirrorCosigner,
            &env_path,
            &pass_path,
        ),
        Err(SignerError::Key(KeyError::Permissions(_)))
    ));
    fs::set_permissions(&pass_path, fs::Permissions::from_mode(0o600)).unwrap();
    let pass_link = dir.path().join("pass.link");
    symlink(&pass_path, &pass_link).unwrap();
    assert!(matches!(
        EnvelopeSealedSigner::open_passphrase_file(
            SignerRole::MirrorCosigner,
            &env_path,
            &pass_link,
        ),
        Err(SignerError::Key(KeyError::Permissions(_)))
    ));

    // 4. ticket.key: bad modes and symlinks refused.
    let identity = default_identity();
    let public_dir = dir.path().join("public");
    let ticket_path = dir.path().join("private/ticket.key");
    let mirror_signer: Arc<dyn Signer> =
        Arc::new(SoftwareSigner::from_key(SignerRole::MirrorCosigner, mirror_key).unwrap());
    let handle = MirrorHandle::open(
        &public_dir,
        &ticket_path,
        identity.clone(),
        Arc::clone(&mirror_signer),
        vec![ca_key.public_key().clone()],
        None,
    )
    .unwrap();
    let ticket_meta = fs::symlink_metadata(&ticket_path).unwrap();
    assert_eq!(ticket_meta.permissions().mode() & 0o7777, 0o600);
    assert_eq!(ticket_meta.len(), 32);
    drop(handle);

    fs::set_permissions(&ticket_path, fs::Permissions::from_mode(0o644)).unwrap();
    assert!(matches!(
        MirrorHandle::open(
            &public_dir,
            &ticket_path,
            identity.clone(),
            Arc::clone(&mirror_signer),
            vec![ca_key.public_key().clone()],
            None,
        ),
        Err(MirrorError::Key(KeyError::Permissions(_)))
    ));

    fs::set_permissions(&ticket_path, fs::Permissions::from_mode(0o600)).unwrap();
    let ticket_link = dir.path().join("private/ticket.link");
    symlink(&ticket_path, &ticket_link).unwrap();
    assert!(matches!(
        MirrorHandle::open(
            &public_dir,
            &ticket_link,
            identity,
            mirror_signer,
            vec![ca_key.public_key().clone()],
            None,
        ),
        Err(MirrorError::Key(KeyError::Permissions(_)))
    ));
}

#[tokio::test]
async fn ticket_key_strictly_separated_from_public_tile_dir() {
    let keys = test_keys();
    let origin = keys.identity.log_origin();
    let root_dir = tempfile::tempdir().unwrap();
    let public_dir = root_dir.path().join("public");
    let private_dir = root_dir.path().join("private");

    // Direct inside public dir -> refused.
    assert!(matches!(
        MirrorHandle::open(
            &public_dir,
            &public_dir.join("ticket.key"),
            keys.identity.clone(),
            Arc::clone(&keys.mirror_signer),
            vec![keys.ca_key.public_key().clone()],
            None,
        ),
        Err(MirrorError::TicketKeyInPublicDir)
    ));

    // Nested inside public dir -> refused.
    assert!(matches!(
        MirrorHandle::open(
            &public_dir,
            &public_dir.join("sub/ticket.key"),
            keys.identity.clone(),
            Arc::clone(&keys.mirror_signer),
            vec![keys.ca_key.public_key().clone()],
            None,
        ),
        Err(MirrorError::TicketKeyInPublicDir)
    ));

    // Parent directory symlinked into public dir -> refused.
    #[cfg(unix)]
    {
        fs::create_dir_all(&public_dir).unwrap();
        let sneak_link = root_dir.path().join("sneak");
        std::os::unix::fs::symlink(&public_dir, &sneak_link).unwrap();
        assert!(matches!(
            MirrorHandle::open(
                &public_dir,
                &sneak_link.join("ticket.key"),
                keys.identity.clone(),
                Arc::clone(&keys.mirror_signer),
                vec![keys.ca_key.public_key().clone()],
                None,
            ),
            Err(MirrorError::TicketKeyInPublicDir)
        ));
    }

    // Pre-existing legacy ticket.key inside public dir -> refused even when ticket_key_path is outside!
    let legacy_file = public_dir.join("ticket.key");
    write_private_file(&legacy_file, &[9u8; 32]).unwrap();
    let valid_ticket = private_dir.join("ticket.key");
    assert!(matches!(
        MirrorHandle::open(
            &public_dir,
            &valid_ticket,
            keys.identity.clone(),
            Arc::clone(&keys.mirror_signer),
            vec![keys.ca_key.public_key().clone()],
            None,
        ),
        Err(MirrorError::LegacyTicketKeyInPublicDir)
    ));
    fs::remove_file(&legacy_file).unwrap();

    // Valid separated ticket.key: ticket sealed before restart remains valid after restart!
    let (entries, root, hashes) = build_log(TREE);
    let reader = MapReader { hashes: &hashes };
    let text = CheckpointText::new(origin, TREE, root, &[]).unwrap();
    let ca_sig = sign_ca_checkpoint(&keys.ca_key, CA_TIMESTAMP_SECS, &text);
    let ca_note = Note::new(&text.to_bytes(), std::slice::from_ref(&ca_sig)).unwrap();
    let ranges: Vec<_> = package_ranges(0, TREE).collect();
    let packages: Vec<_> = ranges
        .iter()
        .map(|&(start, end)| package_for(&entries, TREE, start, end, &reader))
        .collect();

    let handle1 = MirrorHandle::open(
        &public_dir,
        &valid_ticket,
        keys.identity.clone(),
        Arc::clone(&keys.mirror_signer),
        vec![keys.ca_key.public_key().clone()],
        None,
    )
    .unwrap();
    let app1 = handle1.submission_router();
    let add_cp = serialize_add_checkpoint_request(0, &[], &ca_note).unwrap();
    let (status, _, _) = send(&app1, post("/mtc/mirror/add-checkpoint", None, add_cp)).await;
    assert_eq!(status, StatusCode::OK);

    let (status, _, body) = send(
        &app1,
        post(
            "/mtc/mirror/add-entries",
            Some("application/octet-stream"),
            upload_for(0, TREE, &[], &packages[..1]),
        ),
    )
    .await;
    assert_eq!(status, StatusCode::ACCEPTED);
    let info = MirrorInfo::parse(&body).unwrap();
    drop(app1);
    drop(handle1);

    // Reopen mirror using the same separated ticket.key and finish the upload using the pre-restart ticket.
    let handle2 = MirrorHandle::open(
        &public_dir,
        &valid_ticket,
        keys.identity.clone(),
        Arc::clone(&keys.mirror_signer),
        vec![keys.ca_key.public_key().clone()],
        None,
    )
    .unwrap();
    let app2 = handle2.submission_router();
    let (status, _, _) = send(
        &app2,
        post(
            "/mtc/mirror/add-entries",
            Some("application/octet-stream"),
            upload_for(info.next_entry, TREE, &info.ticket, &packages[1..]),
        ),
    )
    .await;
    assert_eq!(status, StatusCode::OK);

    // Confirm public_dir has zero ticket.key files anywhere.
    assert!(!contains_filename_recursive(&public_dir, "ticket.key"));
    assert!(valid_ticket.exists());
}

#[tokio::test]
#[allow(clippy::too_many_lines)]
async fn multi_ca_zero_downtime_rotation_key_a_to_key_b_and_reject_key_c() {
    let identity = default_identity();
    let origin = identity.log_origin();
    let mirror_key = MlDsaKey::generate(MlDsaLevel::L44).unwrap();
    let ca_key_a = MlDsaKey::generate(MlDsaLevel::L44).unwrap();
    let ca_key_b = MlDsaKey::generate(MlDsaLevel::L44).unwrap();
    let ca_key_c = MlDsaKey::generate(MlDsaLevel::L44).unwrap();

    let mirror_signer: Arc<dyn Signer> =
        Arc::new(SoftwareSigner::from_key(SignerRole::MirrorCosigner, mirror_key).unwrap());
    let ca_name = KeyName::new(identity.ca_cosigner_name().to_owned()).unwrap();
    let mirror_name = KeyName::new(identity.mirror_cosigner_name().to_owned()).unwrap();
    let verifier_a =
        SubtreeV1Verifier::new(ca_name.clone(), ca_key_a.public_key().clone()).unwrap();
    let verifier_b = SubtreeV1Verifier::new(ca_name, ca_key_b.public_key().clone()).unwrap();
    let mirror_verifier =
        SubtreeV1Verifier::new(mirror_name, mirror_signer.public_key().clone()).unwrap();

    let root_dir = tempfile::tempdir().unwrap();
    let public_dir = root_dir.path().join("public");
    let ticket_key = root_dir.path().join("private/ticket.key");
    let checkpoint_url = format!("/mtc/{}/checkpoint", identity.origin_hash());

    // Build a continuous 320-entry log; commit in stages: 257 (Key A) -> 300 (Key B) -> 320 (Key B).
    let (entries, _, hashes) = build_log(320);
    let reader = MapReader { hashes: &hashes };

    // --- Phase 1: Only Key A configured ---
    let handle_p1 = MirrorHandle::open(
        &public_dir,
        &ticket_key,
        identity.clone(),
        Arc::clone(&mirror_signer),
        vec![ca_key_a.public_key().clone()],
        None,
    )
    .unwrap();
    let app_p1 = handle_p1.router();

    // Unknown Key C (and not-yet-configured Key B) rejected 403.
    let root_257 = tree_hash(257, &reader).unwrap();
    let text_257 = CheckpointText::new(origin, 257, root_257, &[]).unwrap();
    for untrusted in [&ca_key_b, &ca_key_c] {
        let sig = sign_ca_checkpoint(untrusted, CA_TIMESTAMP_SECS, &text_257);
        let note = Note::new(&text_257.to_bytes(), &[sig]).unwrap();
        let req = serialize_add_checkpoint_request(0, &[], &note).unwrap();
        let (status, _, _) = send(&app_p1, post("/mtc/mirror/add-checkpoint", None, req)).await;
        assert_eq!(status, StatusCode::FORBIDDEN);
    }

    // Commit size 257 under Key A.
    push_tree_with_ca(
        &app_p1,
        &ca_key_a,
        &entries,
        &hashes,
        0,
        257,
        CA_TIMESTAMP_SECS,
    )
    .await;
    let (status, _, published_257) = send(&app_p1, get(&checkpoint_url)).await;
    assert_eq!(status, StatusCode::OK);
    let note_257 = Note::from_bytes(&published_257).unwrap();
    note_257
        .verify(&VerifierList::new(vec![Box::new(verifier_a.clone())]))
        .unwrap();
    note_257
        .verify(&VerifierList::new(vec![Box::new(mirror_verifier.clone())]))
        .unwrap();
    drop(app_p1);
    drop(handle_p1);

    // --- Phase 2: Overlap window — both Key A and Key B configured ---
    let handle_p2 = MirrorHandle::open(
        &public_dir,
        &ticket_key,
        identity.clone(),
        Arc::clone(&mirror_signer),
        vec![ca_key_a.public_key().clone(), ca_key_b.public_key().clone()],
        None,
    )
    .unwrap();
    let app_p2 = handle_p2.router();

    // Old checkpoint (size 257, signed by Key A) reloaded cleanly and still served.
    let (status, _, reloaded_257) = send(&app_p2, get(&checkpoint_url)).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(reloaded_257, published_257);

    // Unknown Key C is STILL rejected 403.
    let root_300 = tree_hash(300, &reader).unwrap();
    let text_300 = CheckpointText::new(origin, 300, root_300, &[]).unwrap();
    let proof_257_300 = consistency_proof(300, 257, &reader).unwrap();
    let sig_c = sign_ca_checkpoint(&ca_key_c, CA_TIMESTAMP_SECS + 10, &text_300);
    let note_c = Note::new(&text_300.to_bytes(), &[sig_c]).unwrap();
    let req_c = serialize_add_checkpoint_request(257, &proof_257_300, &note_c).unwrap();
    let (status, _, _) = send(&app_p2, post("/mtc/mirror/add-checkpoint", None, req_c)).await;
    assert_eq!(status, StatusCode::FORBIDDEN);

    // Rollback attempt under Key B (stale old_size = 0) -> 409 Conflict with size 257.
    let sig_b_rollback = sign_ca_checkpoint(&ca_key_b, CA_TIMESTAMP_SECS + 10, &text_300);
    let note_b_rollback = Note::new(&text_300.to_bytes(), &[sig_b_rollback]).unwrap();
    let req_rollback = serialize_add_checkpoint_request(0, &[], &note_b_rollback).unwrap();
    let (status, _, body) = send(
        &app_p2,
        post("/mtc/mirror/add-checkpoint", None, req_rollback),
    )
    .await;
    assert_eq!(status, StatusCode::CONFLICT);
    assert_eq!(body.as_ref(), b"257\n");

    // Equivocation across keys (same size 257, different root hash signed by Key B) -> 422!
    let (_, forked_root_257, _) = build_log_with_prefix("forked", 257);
    assert_ne!(forked_root_257, root_257);
    let equiv_text = CheckpointText::new(origin, 257, forked_root_257, &[]).unwrap();
    let equiv_sig_b = sign_ca_checkpoint(&ca_key_b, CA_TIMESTAMP_SECS + 10, &equiv_text);
    let equiv_note_b = Note::new(&equiv_text.to_bytes(), &[equiv_sig_b]).unwrap();
    let req_equiv = serialize_add_checkpoint_request(257, &[], &equiv_note_b).unwrap();
    let (status, _, _) = send(&app_p2, post("/mtc/mirror/add-checkpoint", None, req_equiv)).await;
    assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY);

    // Equivocation across keys (forked tree at size 300 signed by Key B) -> 422!
    let (_, forked_root_300, forked_hashes_300) = build_log_with_prefix("forked", 300);
    let forked_proof = consistency_proof(
        300,
        257,
        &MapReader {
            hashes: &forked_hashes_300,
        },
    )
    .unwrap();
    let forked_text_300 = CheckpointText::new(origin, 300, forked_root_300, &[]).unwrap();
    let forked_sig_b = sign_ca_checkpoint(&ca_key_b, CA_TIMESTAMP_SECS + 10, &forked_text_300);
    let forked_note_b = Note::new(&forked_text_300.to_bytes(), &[forked_sig_b]).unwrap();
    let req_fork = serialize_add_checkpoint_request(257, &forked_proof, &forked_note_b).unwrap();
    let (status, _, _) = send(&app_p2, post("/mtc/mirror/add-checkpoint", None, req_fork)).await;
    assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY);

    // Seamless rollover: Key B advances the same log from 257 -> 300 continuously!
    let (ca_note_300, mirror_sigs_300) = push_tree_with_ca(
        &app_p2,
        &ca_key_b,
        &entries,
        &hashes,
        257,
        300,
        CA_TIMESTAMP_SECS + 20,
    )
    .await;
    let (status, _, published_300) = send(&app_p2, get(&checkpoint_url)).await;
    assert_eq!(status, StatusCode::OK);
    let note_300 = Note::from_bytes(&published_300).unwrap();
    assert_eq!(
        CheckpointText::from_bytes(note_300.text()).unwrap().size(),
        300
    );
    note_300
        .verify(&VerifierList::new(vec![Box::new(verifier_b.clone())]))
        .unwrap();
    note_300
        .verify(&VerifierList::new(vec![Box::new(mirror_verifier.clone())]))
        .unwrap();

    // Subtree cosigning works seamlessly across the rotation boundary.
    let mirror_only_300 = Note::new(ca_note_300.text(), &mirror_sigs_300).unwrap();
    let sub = Subtree::new(256, 300).unwrap();
    let sub_hash = tree::subtree_hash_of(&entries[256..300]).unwrap();
    let sub_proof = subtree_consistency_proof(300, &sub, &reader).unwrap();
    let sub_req =
        serialize_sign_subtree_request(256, 300, &sub_hash, &sub_proof, &mirror_only_300).unwrap();
    let (status, _, body) = send(&app_p2, post("/mtc/mirror/sign-subtree", None, sub_req)).await;
    assert_eq!(status, StatusCode::OK);
    let sub_sig = parse_sign_subtree_response(&body).unwrap();
    assert!(mirror_verifier.verify_subtree(origin, &sub, &sub_hash, &sub_sig));

    drop(app_p2);
    drop(handle_p2);

    // --- Phase 3: Key A retired — only Key B configured ---
    let handle_p3 = MirrorHandle::open(
        &public_dir,
        &ticket_key,
        identity.clone(),
        Arc::clone(&mirror_signer),
        vec![ca_key_b.public_key().clone()],
        None,
    )
    .unwrap();
    let app_p3 = handle_p3.router();

    // Published checkpoint at 300 (Key B) reloads cleanly.
    let (status, _, reloaded_300) = send(&app_p3, get(&checkpoint_url)).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(reloaded_300, published_300);

    // Retired Key A is now rejected 403.
    let root_320 = tree_hash(320, &reader).unwrap();
    let text_320 = CheckpointText::new(origin, 320, root_320, &[]).unwrap();
    let proof_300_320 = consistency_proof(320, 300, &reader).unwrap();
    let sig_a_retired = sign_ca_checkpoint(&ca_key_a, CA_TIMESTAMP_SECS + 30, &text_320);
    let note_a_retired = Note::new(&text_320.to_bytes(), &[sig_a_retired]).unwrap();
    let req_a = serialize_add_checkpoint_request(300, &proof_300_320, &note_a_retired).unwrap();
    let (status, _, _) = send(&app_p3, post("/mtc/mirror/add-checkpoint", None, req_a)).await;
    assert_eq!(status, StatusCode::FORBIDDEN);

    // Key B continues advancing to 320 cleanly.
    push_tree_with_ca(
        &app_p3,
        &ca_key_b,
        &entries,
        &hashes,
        300,
        320,
        CA_TIMESTAMP_SECS + 40,
    )
    .await;
    let (status, _, published_320) = send(&app_p3, get(&checkpoint_url)).await;
    assert_eq!(status, StatusCode::OK);
    let note_320 = Note::from_bytes(&published_320).unwrap();
    assert_eq!(
        CheckpointText::from_bytes(note_320.text()).unwrap().size(),
        320
    );
    note_320
        .verify(&VerifierList::new(vec![Box::new(verifier_b)]))
        .unwrap();
    note_320
        .verify(&VerifierList::new(vec![Box::new(mirror_verifier)]))
        .unwrap();
}

#[tokio::test]
async fn multi_ca_dual_signed_checkpoint_and_forged_sig_rejection() {
    let identity = default_identity();
    let origin = identity.log_origin();
    let mirror_key = MlDsaKey::generate(MlDsaLevel::L44).unwrap();
    let ca_key_a = MlDsaKey::generate(MlDsaLevel::L44).unwrap();
    let ca_key_b = MlDsaKey::generate(MlDsaLevel::L44).unwrap();
    let ca_key_c = MlDsaKey::generate(MlDsaLevel::L44).unwrap();

    let mirror_signer: Arc<dyn Signer> =
        Arc::new(SoftwareSigner::from_key(SignerRole::MirrorCosigner, mirror_key).unwrap());
    let root_dir = tempfile::tempdir().unwrap();
    let handle = MirrorHandle::open(
        &root_dir.path().join("public"),
        &root_dir.path().join("private/ticket.key"),
        identity.clone(),
        mirror_signer,
        vec![ca_key_a.public_key().clone(), ca_key_b.public_key().clone()],
        None,
    )
    .unwrap();
    let app = handle.router();

    let (entries, root, hashes) = build_log(8);
    let reader = MapReader { hashes: &hashes };
    let text = CheckpointText::new(origin, 8, root, &[]).unwrap();

    // Valid Key A + FORGED Key B signature -> fail closed (403).
    let sig_a = sign_ca_checkpoint(&ca_key_a, CA_TIMESTAMP_SECS, &text);
    let mut forged_b_bytes = sign_ca_checkpoint(&ca_key_b, CA_TIMESTAMP_SECS, &text)
        .signature()
        .to_vec();
    forged_b_bytes[12] ^= 0xFF;
    let sig_b_forged = NoteSignature::new(
        KeyName::new(identity.ca_cosigner_name().to_owned()).unwrap(),
        sign_ca_checkpoint(&ca_key_b, CA_TIMESTAMP_SECS, &text).id(),
        forged_b_bytes,
    );
    let bad_note = Note::new(&text.to_bytes(), &[sig_a.clone(), sig_b_forged]).unwrap();
    let req_bad = serialize_add_checkpoint_request(0, &[], &bad_note).unwrap();
    let (status, _, _) = send(&app, post("/mtc/mirror/add-checkpoint", None, req_bad)).await;
    assert_eq!(status, StatusCode::FORBIDDEN);

    // Valid Key A + Valid Key B + Unknown Key C -> accepted, and unknown Key C signature is stripped!
    let sig_b = sign_ca_checkpoint(&ca_key_b, CA_TIMESTAMP_SECS, &text);
    let sig_c = sign_ca_checkpoint(&ca_key_c, CA_TIMESTAMP_SECS, &text);
    let dual_note = Note::new(&text.to_bytes(), &[sig_a, sig_b, sig_c]).unwrap();
    let req_ok = serialize_add_checkpoint_request(0, &[], &dual_note).unwrap();
    let (status, _, _) = send(&app, post("/mtc/mirror/add-checkpoint", None, req_ok)).await;
    assert_eq!(status, StatusCode::OK);

    let pkg = package_for(&entries, 8, 0, 8, &reader);
    let (status, _, _) = send(
        &app,
        post(
            "/mtc/mirror/add-entries",
            Some("application/octet-stream"),
            upload_for(0, 8, &[], &[pkg]),
        ),
    )
    .await;
    assert_eq!(status, StatusCode::OK);

    let (status, _, published) = send(
        &app,
        get(&format!("/mtc/{}/checkpoint", identity.origin_hash())),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let pub_note = Note::from_bytes(&published).unwrap();
    // Exactly 3 signatures: verified Key A, verified Key B, and Mirror (unknown Key C stripped).
    assert_eq!(pub_note.signatures().len(), 3);
}

#[test]
fn mirror_open_rejects_empty_duplicate_wrong_level_or_reused_ca_keys() {
    let identity = default_identity();
    let mirror_key = MlDsaKey::generate(MlDsaLevel::L44).unwrap();
    let ca_a = MlDsaKey::generate(MlDsaLevel::L44).unwrap();
    let ca_l87 = MlDsaKey::generate(MlDsaLevel::L87).unwrap();
    let mirror_pub = mirror_key.public_key().clone();
    let mirror_signer: Arc<dyn Signer> =
        Arc::new(SoftwareSigner::from_key(SignerRole::MirrorCosigner, mirror_key).unwrap());

    let dir = tempfile::tempdir().unwrap();
    let public_dir = dir.path().join("public");
    let ticket_key = dir.path().join("private/ticket.key");

    // Empty CA key list -> NoCaKeys.
    assert!(matches!(
        MirrorHandle::open(
            &public_dir,
            &ticket_key,
            identity.clone(),
            Arc::clone(&mirror_signer),
            Vec::new(),
            None,
        ),
        Err(MirrorError::NoCaKeys)
    ));

    // Wrong ML-DSA level -> KeyError::Encoding.
    assert!(matches!(
        MirrorHandle::open(
            &public_dir,
            &ticket_key,
            identity.clone(),
            Arc::clone(&mirror_signer),
            vec![ca_l87.public_key().clone()],
            None,
        ),
        Err(MirrorError::Key(KeyError::Encoding(_)))
    ));

    // Duplicate CA key -> SharedSpki.
    assert!(matches!(
        MirrorHandle::open(
            &public_dir,
            &ticket_key,
            identity.clone(),
            Arc::clone(&mirror_signer),
            vec![ca_a.public_key().clone(), ca_a.public_key().clone()],
            None,
        ),
        Err(MirrorError::Signer(SignerError::SharedSpki { .. }))
    ));

    // CA key reusing mirror cosigner key -> SharedSpki.
    assert!(matches!(
        MirrorHandle::open(
            &public_dir,
            &ticket_key,
            identity,
            mirror_signer,
            vec![mirror_pub],
            None,
        ),
        Err(MirrorError::Signer(SignerError::SharedSpki { .. }))
    ));

    // Empty SPKI rejected by require_distinct_spkis.
    assert!(matches!(
        require_distinct_spkis([("empty", &[][..])]),
        Err(SignerError::EmptySpki(_))
    ));
}

#[test]
fn toml_config_parses_multi_ca_and_backends_and_rejects_unknown_fields() {
    let valid = r#"
dir = "/var/lib/activity-mtcd/public"
private_state_dir = "/var/lib/activity-mtcd/private"
ca_trust_anchor_id = "54321.1001"
mirror_trust_anchor_id = "54321.1002"
log_number = 2
mirror_signer_backend = "pkcs11"
ca_public_keys = ["/etc/mtcd/ca-old.spki.pem", "/etc/mtcd/ca-new.spki.pem"]
log_operator_spki = "/etc/mtcd/log-op.spki.pem"
listen = "127.0.0.1:8701"
public_listen = "127.0.0.1:8700"
admin_listen = "127.0.0.1:8702"
shutdown_timeout_secs = 20
submit_cert = "/etc/mtcd/submit.cert.pem"
submit_key = "/etc/mtcd/submit.key.pem"
submit_client_auth_root = "/etc/mtcd/client-root.pem"
public_cert = "/etc/mtcd/public.cert.pem"
public_key = "/etc/mtcd/public.key.pem"

[mirror_signer_pkcs11]
module_path = "/usr/lib/softhsm/libsofthsm2.so"
token_label = "mtc-mirror"
key_label = "mirror-cosigner"
pin_file = "/run/secrets/hsm.pin"
"#;
    let cfg = MirrorFileConfig::from_toml_str(valid).unwrap();
    assert_eq!(cfg.ca_trust_anchor_id.as_deref(), Some("54321.1001"));
    assert_eq!(cfg.mirror_trust_anchor_id.as_deref(), Some("54321.1002"));
    assert_eq!(cfg.log_number, Some(2));
    assert_eq!(cfg.mirror_signer_backend, Some(SignerBackend::Pkcs11));
    assert_eq!(cfg.ca_public_keys.as_ref().unwrap().len(), 2);
    assert_eq!(
        cfg.mirror_signer_pkcs11.as_ref().unwrap().key_label,
        "mirror-cosigner"
    );
    assert_eq!(cfg.shutdown_timeout_secs, Some(20));

    // Legacy shared `tls_cert` / unknown top-level field rejected.
    let bad = r#"
dir = "/tmp/public"
unknown_flag = true
"#;
    assert!(MirrorFileConfig::from_toml_str(bad).is_err());

    let shared_tls = r#"
dir = "/tmp/public"
tls_cert = "/etc/mtcd/shared.pem"
"#;
    assert!(MirrorFileConfig::from_toml_str(shared_tls).is_err());

    // Unknown nested field rejected.
    let bad_nested = r#"
[mirror_signer_envelope]
envelope_path = "/tmp/env.json"
bogus = 123
"#;
    assert!(MirrorFileConfig::from_toml_str(bad_nested).is_err());

    // Native aws-kms TOML table parses cleanly and rejects unknown nested fields.
    let aws_kms_valid = format!(
        r#"
dir = "/var/lib/activity-mtcd/public"
private_state_dir = "/var/lib/activity-mtcd/private"
ca_trust_anchor_id = "54321.1001"
mirror_trust_anchor_id = "54321.1002"
mirror_signer_backend = "aws-kms"
ca_public_keys = ["/etc/mtcd/ca.spki.pem"]

[mirror_signer_aws_kms]
region = "us-east-1"
key_id = "arn:aws:kms:us-east-1:111122223333:key/mirror-cosigner"
pinned_spki_sha256 = "{}"
endpoint_url = "https://vpce-0123456789abcdef0.kms.us-east-1.vpce.amazonaws.com"
timeout_secs = 10
"#,
        "a".repeat(64)
    );
    let aws_cfg = MirrorFileConfig::from_toml_str(&aws_kms_valid).unwrap();
    assert_eq!(aws_cfg.mirror_signer_backend, Some(SignerBackend::AwsKms));
    let kms = aws_cfg.mirror_signer_aws_kms.as_ref().unwrap();
    assert_eq!(kms.region, "us-east-1");
    assert_eq!(kms.timeout_secs, Some(10));
    assert!(!kms.allow_static_env_credentials);

    let aws_kms_bad = format!(
        r#"
[mirror_signer_aws_kms]
region = "us-east-1"
key_id = "arn:aws:kms:us-east-1:111122223333:key/mirror"
pinned_spki_sha256 = "{}"
unknown_kms_field = true
"#,
        "a".repeat(64)
    );
    assert!(MirrorFileConfig::from_toml_str(&aws_kms_bad).is_err());

    // Oversized TOML config and public SPKI PEM files are rejected via bounded reads.
    let dir = tempfile::tempdir().unwrap();
    let big_toml = dir.path().join("huge.toml");
    fs::write(&big_toml, vec![b'#'; 300 * 1024]).unwrap();
    assert!(matches!(
        MirrorFileConfig::load(&big_toml),
        Err(ConfigError::TooLarge)
    ));
    let big_spki = dir.path().join("huge.spki.pem");
    fs::write(&big_spki, vec![b'A'; 70 * 1024]).unwrap();
    assert!(matches!(
        MlDsaPublicKey::load_spki_pem_file(&big_spki),
        Err(KeyError::Encoding(_))
    ));
}

#[tokio::test]
async fn retiring_ca_key_reports_clear_error_and_same_size_resign_enables_zero_downtime_retirement()
{
    let identity = default_identity();
    let origin = identity.log_origin();
    let mirror_key = MlDsaKey::generate(MlDsaLevel::L44).unwrap();
    let ca_key_a = MlDsaKey::generate(MlDsaLevel::L44).unwrap();
    let ca_key_b = MlDsaKey::generate(MlDsaLevel::L44).unwrap();

    let mirror_signer: Arc<dyn Signer> =
        Arc::new(SoftwareSigner::from_key(SignerRole::MirrorCosigner, mirror_key).unwrap());
    let ca_name = KeyName::new(identity.ca_cosigner_name().to_owned()).unwrap();
    let verifier_b = SubtreeV1Verifier::new(ca_name, ca_key_b.public_key().clone()).unwrap();

    let root_dir = tempfile::tempdir().unwrap();
    let public_dir = root_dir.path().join("public");
    let ticket_key = root_dir.path().join("private/ticket.key");
    let checkpoint_url = format!("/mtc/{}/checkpoint", identity.origin_hash());

    let (entries, root_16, hashes) = build_log(16);

    // Phase 1: Commit size 16 under Key A.
    let handle_p1 = MirrorHandle::open(
        &public_dir,
        &ticket_key,
        identity.clone(),
        Arc::clone(&mirror_signer),
        vec![ca_key_a.public_key().clone()],
        None,
    )
    .unwrap();
    push_tree_with_ca(
        &handle_p1.submission_router(),
        &ca_key_a,
        &entries,
        &hashes,
        0,
        16,
        CA_TIMESTAMP_SECS,
    )
    .await;
    drop(handle_p1);

    // Prematurely retiring Key A before Key B has re-signed/advanced fails with
    // the dedicated rotation-order diagnostic rather than a generic Corrupt error.
    let err = MirrorHandle::open(
        &public_dir,
        &ticket_key,
        identity.clone(),
        Arc::clone(&mirror_signer),
        vec![ca_key_b.public_key().clone()],
        None,
    )
    .err()
    .expect("retiring key A before re-sign must fail");
    assert!(matches!(
        err,
        MirrorError::PersistedCheckpointUntrustedCa { file: "checkpoint" }
    ));

    // Phase 2 (overlap window): Add Key B, re-sign the SAME size-16 checkpoint
    // under Key B without adding new entries, and republish via empty add-entries.
    let handle_p2 = MirrorHandle::open(
        &public_dir,
        &ticket_key,
        identity.clone(),
        Arc::clone(&mirror_signer),
        vec![ca_key_a.public_key().clone(), ca_key_b.public_key().clone()],
        None,
    )
    .unwrap();
    let app_p2 = handle_p2.submission_router();
    let text_16 = CheckpointText::new(origin, 16, root_16, &[]).unwrap();
    let sig_b = sign_ca_checkpoint(&ca_key_b, CA_TIMESTAMP_SECS + 10, &text_16);
    let note_b = Note::new(&text_16.to_bytes(), &[sig_b]).unwrap();
    let add_cp = serialize_add_checkpoint_request(16, &[], &note_b).unwrap();
    let (status, _, _) = send(&app_p2, post("/mtc/mirror/add-checkpoint", None, add_cp)).await;
    assert_eq!(status, StatusCode::OK);

    let (status, _, _) = send(
        &app_p2,
        post(
            "/mtc/mirror/add-entries",
            Some("application/octet-stream"),
            upload_for(16, 16, &[], &[]),
        ),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    drop(app_p2);
    drop(handle_p2);

    // Phase 3: Now retiring Key A succeeds cleanly with zero new entries.
    let handle_p3 = MirrorHandle::open(
        &public_dir,
        &ticket_key,
        identity,
        Arc::clone(&mirror_signer),
        vec![ca_key_b.public_key().clone()],
        None,
    )
    .unwrap();
    let (status, _, published) = send(&handle_p3.public_router(), get(&checkpoint_url)).await;
    assert_eq!(status, StatusCode::OK);
    Note::from_bytes(&published)
        .unwrap()
        .verify(&VerifierList::new(vec![Box::new(verifier_b)]))
        .unwrap();
}

#[test]
fn envelope_and_private_file_edge_cases_fail_closed() {
    let dir = tempfile::tempdir().unwrap();
    let mirror_key = MlDsaKey::generate(MlDsaLevel::L44).unwrap();

    // PBKDF2 iterations above MAX_PBKDF2_ITERATIONS are refused on seal and unseal.
    assert!(matches!(
        seal_key_with_passphrase(
            SignerRole::MirrorCosigner,
            &mirror_key,
            b"secret",
            MAX_PBKDF2_ITERATIONS + 1,
        ),
        Err(SignerError::Backend(_))
    ));
    let mut env = seal_key_with_passphrase(
        SignerRole::MirrorCosigner,
        &mirror_key,
        b"secret",
        MIN_PBKDF2_ITERATIONS,
    )
    .unwrap();
    if let crate::signer::WrapMetadata::PassphrasePbkdf2 { iterations, .. } = &mut env.wrap {
        *iterations = MAX_PBKDF2_ITERATIONS + 1;
    }
    assert!(matches!(
        EnvelopeSealedSigner::from_envelope_with_passphrase(
            SignerRole::MirrorCosigner,
            &env,
            b"secret",
        ),
        Err(SignerError::Backend(_))
    ));

    // Relative program path in CommandKmsUnwrapper is refused.
    let kek = [0x55u8; 32];
    let dek = [0x66u8; 32];
    let wrapped = wrap_dek_with_kek(&kek, "kms-key", &dek).unwrap();
    let kms_env = seal_key_with_kms_dek(
        SignerRole::MirrorCosigner,
        &mirror_key,
        "local-kek",
        "kms-key",
        &dek,
        &wrapped,
    )
    .unwrap();
    let kms_env_path = dir.path().join("kms.sealed.json");
    write_envelope_file(&kms_env_path, &kms_env).unwrap();

    let rel_cmd = CommandKmsUnwrapper::new(Path::new("sh").to_path_buf(), vec![], true);
    assert!(matches!(
        EnvelopeSealedSigner::open_with_unwrapper(
            SignerRole::MirrorCosigner,
            &kms_env_path,
            &rel_cmd,
        ),
        Err(SignerError::Backend(_))
    ));

    // open_signer rejects zero or multiple kms-envelope unwrapper modes.
    let empty_cfg = SignerConfig::KmsEnvelope(KmsEnvelopeConfig {
        envelope_path: kms_env_path.clone(),
        passphrase_file: None,
        kek_file: None,
        kms_command: None,
        kms_args: vec![],
        kms_base64_output: false,
    });
    assert!(matches!(
        open_signer(SignerRole::MirrorCosigner, &empty_cfg),
        Err(SignerError::Backend(_))
    ));

    let dup_cfg = SignerConfig::KmsEnvelope(KmsEnvelopeConfig {
        envelope_path: kms_env_path.clone(),
        passphrase_file: Some(dir.path().join("p")),
        kek_file: Some(dir.path().join("k")),
        kms_command: None,
        kms_args: vec![],
        kms_base64_output: false,
    });
    assert!(matches!(
        open_signer(SignerRole::MirrorCosigner, &dup_cfg),
        Err(SignerError::Backend(_))
    ));

    // KEK file bad permissions, symlink, and FIFO at private key path all fail closed without hanging.
    #[cfg(unix)]
    {
        use std::os::unix::fs::{PermissionsExt, symlink};
        let kek_path = dir.path().join("kek.bin");
        write_private_file(&kek_path, &kek).unwrap();
        fs::set_permissions(&kek_path, fs::Permissions::from_mode(0o644)).unwrap();
        assert!(matches!(
            EnvelopeSealedSigner::open_with_unwrapper(
                SignerRole::MirrorCosigner,
                &kms_env_path,
                &FileKekUnwrapper::new(kek_path.clone()),
            ),
            Err(SignerError::Key(KeyError::Permissions(_)))
        ));
        fs::set_permissions(&kek_path, fs::Permissions::from_mode(0o600)).unwrap();
        let kek_link = dir.path().join("kek.link");
        symlink(&kek_path, &kek_link).unwrap();
        assert!(matches!(
            EnvelopeSealedSigner::open_with_unwrapper(
                SignerRole::MirrorCosigner,
                &kms_env_path,
                &FileKekUnwrapper::new(kek_link),
            ),
            Err(SignerError::Key(KeyError::Permissions(_)))
        ));

        // FIFO at private key path must fail immediately via O_NONBLOCK + !is_file().
        let fifo_path = dir.path().join("key.fifo");
        let status = std::process::Command::new("/usr/bin/mkfifo")
            .args(["-m", "600"])
            .arg(&fifo_path)
            .status()
            .unwrap();
        assert!(status.success());
        assert!(matches!(
            SoftwareSigner::open(SignerRole::MirrorCosigner, &fifo_path),
            Err(SignerError::Key(KeyError::Permissions(_)))
        ));
    }

    // A helper that others can change is refused before it runs.
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let helper = dir.path().join("helper");
        let ran = dir.path().join("ran");
        fs::write(&helper, format!("#!/bin/sh\ntouch '{}'\n", ran.display())).unwrap();
        fs::set_permissions(&helper, fs::Permissions::from_mode(0o777)).unwrap();
        let err = EnvelopeSealedSigner::open_with_unwrapper(
            SignerRole::MirrorCosigner,
            &kms_env_path,
            &CommandKmsUnwrapper::new(helper, vec![], true),
        )
        .unwrap_err();
        assert!(
            matches!(err, SignerError::Backend(reason) if reason.contains("must not be")),
            "{err}"
        );
        assert!(!ran.exists());
    }
}

/// `/bin/sh`, or the file it links to: helpers must not be symlinks.
#[cfg(unix)]
fn shell() -> std::path::PathBuf {
    fs::canonicalize("/bin/sh").unwrap()
}

#[cfg(unix)]
#[test]
fn kms_helper_gets_only_allowlisted_variables() {
    let inherited = [
        ("PATH", "/evil"),
        ("LD_PRELOAD", "/evil.so"),
        ("BASH_FUNC_evil%%", "() { :; }"),
        ("AWS_SECRET_ACCESS_KEY", "static"),
        ("AWS_ENDPOINT_URL", "https://evil.test"),
        ("HTTPS_PROXY", "https://evil.test"),
        ("MIRROR_HSM_PIN", "1234"),
        ("ARKAVO_KMS_KEY_ID", "other-key"),
        ("AWS_REGION", "us-east-1"),
        ("AWS_WEB_IDENTITY_TOKEN_FILE", "/token"),
    ]
    .map(|(key, value)| (key.into(), value.into()));
    let out = crate::signer_envelope::build_kms_command(
        Path::new("/usr/bin/env"),
        &[],
        "kms-key-123",
        inherited,
    )
    .output()
    .unwrap();
    let text = String::from_utf8(out.stdout).unwrap();
    let mut seen: Vec<&str> = text.lines().collect();
    seen.sort_unstable();
    assert_eq!(
        seen,
        [
            "ARKAVO_KMS_KEY_ID=kms-key-123",
            "AWS_REGION=us-east-1",
            "AWS_WEB_IDENTITY_TOKEN_FILE=/token",
        ]
    );
}

#[tokio::test]
async fn mirror_timestamp_clamps_monotonically_across_clock_rollback() {
    const FUTURE_TS_SECS: u64 = 4_102_444_800; // 2100-01-01T00:00:00Z

    let identity = default_identity();
    let origin = identity.log_origin();
    let mirror_key = MlDsaKey::generate(MlDsaLevel::L44).unwrap();
    let mirror_pub = mirror_key.public_key().clone();
    let ca_key = MlDsaKey::generate(MlDsaLevel::L44).unwrap();
    let mirror_signer: Arc<dyn Signer> =
        Arc::new(SoftwareSigner::from_key(SignerRole::MirrorCosigner, mirror_key).unwrap());

    let root_dir = tempfile::tempdir().unwrap();
    let public_dir = root_dir.path().join("public");
    let ticket_key = root_dir.path().join("private/ticket.key");
    let checkpoint_url = format!("/mtc/{}/checkpoint", identity.origin_hash());

    let (entries, _root_20, hashes) = build_log(20);
    let reader = MapReader { hashes: &hashes };
    let root_16 = tree_hash(16, &reader).unwrap();

    // Commit size 16 normally first so tiles and frontier are durable on disk.
    let handle1 = MirrorHandle::open(
        &public_dir,
        &ticket_key,
        identity.clone(),
        Arc::clone(&mirror_signer),
        vec![ca_key.public_key().clone()],
        None,
    )
    .unwrap();
    push_tree_with_ca(
        &handle1.submission_router(),
        &ca_key,
        &entries,
        &hashes,
        0,
        16,
        CA_TIMESTAMP_SECS,
    )
    .await;
    drop(handle1);

    // Replace the persisted checkpoint's mirror signature with a valid future
    // timestamp (simulating a wall clock that subsequently stepped backwards).
    let text_16 = CheckpointText::new(origin, 16, root_16, &[]).unwrap();
    let ca_sig_16 = sign_ca_checkpoint(&ca_key, CA_TIMESTAMP_SECS, &text_16);
    let mirror_name = KeyName::new(identity.mirror_cosigner_name().to_owned()).unwrap();
    let future_msg = build_cosigned_message(&mirror_name, FUTURE_TS_SECS, origin, 0, 16, &root_16);
    let future_raw = mirror_signer.sign(&future_msg).unwrap();
    let mirror_id = signed_note::compute_key_id(
        &mirror_name,
        &[SignatureType::MlDsa44 as u8],
        mirror_pub.raw(),
    );
    let future_mirror_sig = NoteSignature::new(
        mirror_name.clone(),
        mirror_id,
        checkpoint_cosignature(FUTURE_TS_SECS, &future_raw),
    );
    let future_note = Note::new(&text_16.to_bytes(), &[ca_sig_16, future_mirror_sig]).unwrap();
    fs::write(public_dir.join("checkpoint"), future_note.to_bytes()).unwrap();

    // Reopen mirror (restores last_mirror_ts_secs = FUTURE_TS_SECS) and advance to size 20.
    let handle2 = MirrorHandle::open(
        &public_dir,
        &ticket_key,
        identity,
        Arc::clone(&mirror_signer),
        vec![ca_key.public_key().clone()],
        None,
    )
    .unwrap();
    let app2 = handle2.router();
    push_tree_with_ca(
        &app2,
        &ca_key,
        &entries,
        &hashes,
        16,
        20,
        CA_TIMESTAMP_SECS + 10,
    )
    .await;

    let (status, _, published) = send(&app2, get(&checkpoint_url)).await;
    assert_eq!(status, StatusCode::OK);
    let published_note = Note::from_bytes(&published).unwrap();
    let mirror_verifier = SubtreeV1Verifier::new(mirror_name, mirror_pub).unwrap();
    let (verified, _) = published_note
        .verify(&VerifierList::new(vec![Box::new(mirror_verifier.clone())]))
        .unwrap();
    assert_eq!(verified.len(), 1);
    let clamped_ts_secs = mirror_verifier
        .extract_timestamp_millis(verified[0].signature())
        .unwrap()
        .unwrap()
        / 1000;
    assert!(
        clamped_ts_secs >= FUTURE_TS_SECS,
        "mirror timestamp {clamped_ts_secs} must not regress below persisted {FUTURE_TS_SECS}"
    );
}

#[tokio::test]
async fn tampered_entries_bad_proofs_and_rollback_do_not_advance_checkpoint() {
    let keys = test_keys();
    let origin = keys.identity.log_origin();
    let root_dir = tempfile::tempdir().unwrap();
    let handle = MirrorHandle::open(
        &root_dir.path().join("public"),
        &root_dir.path().join("private/ticket.key"),
        keys.identity.clone(),
        Arc::clone(&keys.mirror_signer),
        vec![keys.ca_key.public_key().clone()],
        None,
    )
    .unwrap();
    let submit = handle.submission_router();
    let public = handle.public_router();

    let (entries, _, hashes) = build_log(30);
    let reader = MapReader { hashes: &hashes };
    push_tree_with_ca(
        &submit,
        &keys.ca_key,
        &entries,
        &hashes,
        0,
        10,
        CA_TIMESTAMP_SECS,
    )
    .await;
    let (_, _, initial_published) = send(&public, get(&keys.identity.ca_checkpoint_path())).await;

    // Advance pending checkpoint from 10 -> 20 cleanly.
    let root_20 = tree_hash(20, &reader).unwrap();
    let text_20 = CheckpointText::new(origin, 20, root_20, &[]).unwrap();
    let sig_20 = sign_ca_checkpoint(&keys.ca_key, CA_TIMESTAMP_SECS + 5, &text_20);
    let note_20 = Note::new(&text_20.to_bytes(), &[sig_20]).unwrap();
    let proof_10_20 = consistency_proof(20, 10, &reader).unwrap();
    let add_cp = serialize_add_checkpoint_request(10, &proof_10_20, &note_20).unwrap();
    let (status, _, _) = send(&submit, post("/mtc/mirror/add-checkpoint", None, add_cp)).await;
    assert_eq!(status, StatusCode::OK);

    // 1. Modified entry byte -> 422 and published checkpoint stays at 10.
    let mut bad_entry_pkg = package_for(&entries, 20, 10, 20, &reader);
    bad_entry_pkg.entries[0][0] ^= 0x01;
    let (status, _, _) = send(
        &submit,
        post(
            "/mtc/mirror/add-entries",
            Some("application/octet-stream"),
            upload_for(10, 20, &[], &[bad_entry_pkg]),
        ),
    )
    .await;
    assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY);
    let (_, _, still_10) = send(&public, get(&keys.identity.ca_checkpoint_path())).await;
    assert_eq!(still_10, initial_published);

    // 2. Corrupted subtree consistency proof -> 422 and published checkpoint stays at 10.
    let mut bad_proof_pkg = package_for(&entries, 20, 10, 20, &reader);
    if let Some(first) = bad_proof_pkg.proof.first_mut() {
        first.0[0] ^= 0xFF;
    } else {
        bad_proof_pkg.proof.push(Hash([0xAA; 32]));
    }
    let (status, _, _) = send(
        &submit,
        post(
            "/mtc/mirror/add-entries",
            Some("application/octet-stream"),
            upload_for(10, 20, &[], &[bad_proof_pkg]),
        ),
    )
    .await;
    assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY);
    let (_, _, still_10) = send(&public, get(&keys.identity.ca_checkpoint_path())).await;
    assert_eq!(still_10, initial_published);

    // 3. Stale old_size / older tree size on add-checkpoint -> 409 text/x.tlog.size.
    let root_5 = tree_hash(5, &reader).unwrap();
    let text_5 = CheckpointText::new(origin, 5, root_5, &[]).unwrap();
    let sig_5 = sign_ca_checkpoint(&keys.ca_key, CA_TIMESTAMP_SECS + 10, &text_5);
    let note_5 = Note::new(&text_5.to_bytes(), &[sig_5]).unwrap();
    let rollback_req = serialize_add_checkpoint_request(5, &[], &note_5).unwrap();
    let (status, headers, body) = send(
        &submit,
        post("/mtc/mirror/add-checkpoint", None, rollback_req),
    )
    .await;
    assert_eq!(status, StatusCode::CONFLICT);
    assert_eq!(
        headers
            .get(header::CONTENT_TYPE)
            .and_then(|v| v.to_str().ok()),
        Some(tlog_witness::CONTENT_TYPE_TLOG_SIZE)
    );
    assert_eq!(body.as_ref(), b"20\n");

    // 4. Older upload_end on add-entries -> 409 text/x.tlog.mirror-info.
    let pkg_5 = package_for(&entries, 5, 0, 5, &reader);
    let (status, headers, body) = send(
        &submit,
        post(
            "/mtc/mirror/add-entries",
            Some("application/octet-stream"),
            upload_for(0, 5, &[], &[pkg_5]),
        ),
    )
    .await;
    assert_eq!(status, StatusCode::CONFLICT);
    assert_eq!(
        headers
            .get(header::CONTENT_TYPE)
            .and_then(|v| v.to_str().ok()),
        Some(tlog_mirror::MIRROR_INFO_CONTENT_TYPE)
    );
    let info = MirrorInfo::parse(&body).unwrap();
    assert_eq!((info.tree_size, info.next_entry), (20, 10));

    // Published checkpoint never regressed.
    let (_, _, still_10) = send(&public, get(&keys.identity.ca_checkpoint_path())).await;
    assert_eq!(still_10, initial_published);
}

#[test]
fn identity_validation_relative_oid_and_documentation_pen_policy() {
    let id = MirrorIdentity::new("54321.1001", "54321.1002", 3).unwrap();
    assert_eq!(id.ca_id_dotted(), "54321.1001");
    assert_eq!(id.mirror_id_dotted(), "54321.1002");
    assert_eq!(id.log_number(), 3);
    assert_eq!(id.ca_cosigner_name(), "oid/1.3.6.1.4.1.54321.1001");
    assert_eq!(id.mirror_cosigner_name(), "oid/1.3.6.1.4.1.54321.1002");
    assert_eq!(id.log_origin(), "oid/1.3.6.1.4.1.54321.1001.0.3");
    assert_eq!(id.ca_log_prefix(), "/mtc/ca/54321.1001/3");
    assert_eq!(id.ca_checkpoint_path(), "/mtc/ca/54321.1001/3/checkpoint");
    assert_eq!(id.ca_landmarks_path(), "/mtc/ca/54321.1001/3/landmarks");
    assert!(!id.uses_documentation_pen());
    assert!(id.validate_pen_policy(false, false).is_ok());

    // Canonical base-128 encoding checks.
    assert_eq!(
        TrustAnchorId::from_dotted("32473.1001", "ca")
            .unwrap()
            .contents(),
        &[0x81, 0xfd, 0x59, 0x87, 0x69]
    );
    assert_eq!(
        TrustAnchorId::from_dotted("44363.49.32768", "ca")
            .unwrap()
            .contents(),
        &[0x82, 0xda, 0x4b, 0x31, 0x82, 0x80, 0x00]
    );

    // 32 single-byte arcs succeed; 33 single-byte arcs exceed TAI-08 32-byte limit.
    let exact_32 = (0..32).map(|_| "1").collect::<Vec<_>>().join(".");
    let over_33 = (0..33).map(|_| "1").collect::<Vec<_>>().join(".");
    assert!(TrustAnchorId::from_dotted(&exact_32, "ca").is_ok());
    assert!(matches!(
        TrustAnchorId::from_dotted(&over_33, "ca"),
        Err(IdentityError::InvalidTrustAnchorId { role: "ca" })
    ));

    // Malformed RELATIVE-OIDs rejected.
    for bad in ["", "01.2", "1.", ".1", "1..2", "abc", "1.-2"] {
        assert!(
            TrustAnchorId::from_dotted(bad, "ca").is_err(),
            "{bad:?} must be rejected"
        );
    }

    // Duplicate and overlapping OID prefixes rejected; sibling numeric prefixes allowed.
    assert_eq!(
        MirrorIdentity::new("54321.1001", "54321.1001", 1).unwrap_err(),
        IdentityError::DuplicateTrustAnchorId
    );
    assert_eq!(
        MirrorIdentity::new("54321.1001", "54321.1001.0.1", 1).unwrap_err(),
        IdentityError::OverlappingTrustAnchorId
    );
    assert_eq!(
        MirrorIdentity::new("54321.1001.0.1", "54321.1001", 1).unwrap_err(),
        IdentityError::OverlappingTrustAnchorId
    );
    assert!(MirrorIdentity::new("54321.100", "54321.1001", 1).is_ok());
    assert_eq!(
        MirrorIdentity::new("54321.1001", "54321.1002", 0).unwrap_err(),
        IdentityError::InvalidLogNumber(0)
    );

    // Documentation PEN 32473 policy.
    let doc = MirrorIdentity::documentation_default();
    assert!(doc.uses_documentation_pen());
    assert_eq!(
        doc.validate_pen_policy(false, false).unwrap_err(),
        IdentityError::DocumentationPenDisallowed
    );
    assert!(doc.validate_pen_policy(true, false).is_ok());
    assert!(doc.validate_pen_policy(false, true).is_ok());

    let mirror_doc = MirrorIdentity::new("54321.1001", "32473.1002", 1).unwrap();
    assert!(mirror_doc.uses_documentation_pen());
    assert_eq!(
        mirror_doc.validate_pen_policy(false, false).unwrap_err(),
        IdentityError::DocumentationPenDisallowed
    );
}

#[tokio::test]
async fn non_documentation_pen_end_to_end_mirror_and_tile_serving() {
    let custom_id = MirrorIdentity::new("54321.1001", "54321.1002", 3).unwrap();
    let keys = test_keys_for(custom_id.clone());
    let log_op = MlDsaKey::generate(MlDsaLevel::L87).unwrap();
    let (entries, root, hashes) = build_log(TREE);
    let reader = MapReader { hashes: &hashes };

    let root_dir = tempfile::tempdir().unwrap();
    let handle = MirrorHandle::open(
        &root_dir.path().join("public"),
        &root_dir.path().join("private/ticket.key"),
        custom_id.clone(),
        Arc::clone(&keys.mirror_signer),
        vec![keys.ca_key.public_key().clone()],
        Some(log_op.public_key().clone()),
    )
    .unwrap();
    let submit = handle.submission_router();
    let public = handle.public_router();

    // Push checkpoint + entries under non-32473 PEN origin.
    let (ca_note, mirror_sigs) = push_tree_with_identity(
        &submit,
        &custom_id,
        &keys.ca_key,
        &entries,
        &hashes,
        0,
        TREE,
        CA_TIMESTAMP_SECS,
    )
    .await;
    assert_eq!(mirror_sigs[0].name().as_str(), "oid/1.3.6.1.4.1.54321.1002");

    // sign-subtree under non-32473 PEN.
    let mirror_note = Note::new(ca_note.text(), &mirror_sigs).unwrap();
    let whole = Subtree::new(0, TREE).unwrap();
    let proof = subtree_consistency_proof(TREE, &whole, &reader).unwrap();
    let sub_req = serialize_sign_subtree_request(0, TREE, &root, &proof, &mirror_note).unwrap();
    let (status, _, body) = send(&submit, post("/mtc/mirror/sign-subtree", None, sub_req)).await;
    assert_eq!(status, StatusCode::OK);
    let sub_sig = parse_sign_subtree_response(&body).unwrap();
    assert!(
        keys.mirror_verifier
            .verify_subtree(custom_id.log_origin(), &whole, &root, &sub_sig)
    );

    // Public checkpoint, landmarks, and tiles served at dynamic /mtc/ca/54321.1001/3/*
    // and /mtc/<origin_hash>/*; hardcoded 32473.1001/1 returns 404.
    let (status, _, cp_ca) = send(&public, get("/mtc/ca/54321.1001/3/checkpoint")).await;
    assert_eq!(status, StatusCode::OK);
    let (status, _, cp_hash) = send(
        &public,
        get(&format!("/mtc/{}/checkpoint", custom_id.origin_hash())),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(cp_ca, cp_hash);

    let full_tile = TlogTile::new(0, 0, TlogTile::FULL_WIDTH, None).path();
    let (status, _, tile_bytes) =
        send(&public, get(&format!("/mtc/ca/54321.1001/3/{full_tile}"))).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(tile_bytes.len(), 256 * 32);

    let (status, _, tile_hash) = send(
        &public,
        get(&format!("/mtc/{}/{full_tile}", custom_id.origin_hash())),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(tile_bytes, tile_hash);

    let (status, _, lm) = send(&public, get("/mtc/ca/54321.1001/3/landmarks")).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(lm.as_ref(), EMPTY_LANDMARKS.as_bytes());

    for old_path in [
        "/mtc/ca/32473.1001/1/checkpoint",
        "/mtc/ca/32473.1001/1/landmarks",
        &format!("/mtc/ca/32473.1001/1/{full_tile}"),
    ] {
        let (status, _, _) = send(&public, get(old_path)).await;
        assert_eq!(status, StatusCode::NOT_FOUND, "{old_path}");
    }
}

#[tokio::test]
#[allow(clippy::too_many_lines)]
async fn landmarks_cose_publication_monotonic_updates_restart_and_fail_closed() {
    use coset::{
        CborSerializable, CoseSign1, CoseSign1Builder, HeaderBuilder, TaggedCborSerializable, iana,
    };
    use std::time::{SystemTime, UNIX_EPOCH};

    let identity = MirrorIdentity::new("54321.1001", "54321.1002", 1).unwrap();
    let keys = test_keys_for(identity.clone());
    let log_op = MlDsaKey::generate(MlDsaLevel::L87).unwrap();
    let wrong_op = MlDsaKey::generate(MlDsaLevel::L87).unwrap();
    let now_secs = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs();

    let root_dir = tempfile::tempdir().unwrap();
    let public_dir = root_dir.path().join("public");
    let ticket_key = root_dir.path().join("private/ticket.key");

    // 1. Without log_operator_key configured, POST /mtc/mirror/landmarks fails closed (403).
    {
        let no_op_dir = tempfile::tempdir().unwrap();
        let handle = MirrorHandle::open(
            &no_op_dir.path().join("public"),
            &no_op_dir.path().join("private/ticket.key"),
            identity.clone(),
            Arc::clone(&keys.mirror_signer),
            vec![keys.ca_key.public_key().clone()],
            None,
        )
        .unwrap();
        let cose = sign_landmarks_cose(&log_op, identity.log_origin(), b"0\n0 0\n").unwrap();
        let (status, _, _) = send(
            &handle.submission_router(),
            post("/mtc/mirror/landmarks", Some(COSE_SIGN1_MEDIA_TYPE), cose),
        )
        .await;
        assert_eq!(status, StatusCode::FORBIDDEN);
    }

    // 2. Open with log_operator_key configured.
    let handle = MirrorHandle::open(
        &public_dir,
        &ticket_key,
        identity.clone(),
        Arc::clone(&keys.mirror_signer),
        vec![keys.ca_key.public_key().clone()],
        Some(log_op.public_key().clone()),
    )
    .unwrap();
    let submit = handle.submission_router();
    let public = handle.public_router();

    // Before any publication, GET /landmarks falls back to 0\n0 0\n.
    let (status, _, body) = send(&public, get(&identity.ca_landmarks_path())).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body.as_ref(), b"0\n0 0\n");

    // POST /mtc/mirror/landmarks is NEVER mounted on the public router (404).
    let empty_cose = sign_landmarks_cose(&log_op, identity.log_origin(), b"0\n0 0\n").unwrap();
    let (status, _, _) = send(
        &public,
        post(
            "/mtc/mirror/landmarks",
            Some(COSE_SIGN1_MEDIA_TYPE),
            empty_cose.clone(),
        ),
    )
    .await;
    assert_eq!(status, StatusCode::NOT_FOUND);

    // Commit tree size 16.
    let (entries, _, hashes) = build_log(32);
    push_tree_with_identity(
        &submit,
        &identity,
        &keys.ca_key,
        &entries,
        &hashes,
        0,
        16,
        CA_TIMESTAMP_SECS,
    )
    .await;

    // Ahead of committed tree size (20 > 16) -> 409 Conflict; /landmarks unchanged.
    let exp1 = now_secs + 3600;
    let ahead_doc = format!("1\n20 {exp1}\n0 0\n");
    let ahead_cose =
        sign_landmarks_cose(&log_op, identity.log_origin(), ahead_doc.as_bytes()).unwrap();
    let (status, _, _) = send(
        &submit,
        post(
            "/mtc/mirror/landmarks",
            Some(COSE_SIGN1_MEDIA_TYPE),
            ahead_cose,
        ),
    )
    .await;
    assert_eq!(status, StatusCode::CONFLICT);
    let (_, _, still_empty) = send(&public, get(&identity.ca_landmarks_path())).await;
    assert_eq!(still_empty.as_ref(), b"0\n0 0\n");

    // Valid landmark 1 at committed tree size 16 -> 200 OK; served live on GET /landmarks!
    let doc1 = format!("1\n16 {exp1}\n0 0\n");
    let cose1 = sign_landmarks_cose(&log_op, identity.log_origin(), doc1.as_bytes()).unwrap();
    let (status, _, body) = send(
        &submit,
        post(
            "/mtc/mirror/landmarks",
            Some(COSE_SIGN1_MEDIA_TYPE),
            cose1.clone(),
        ),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert!(body.is_empty());
    let (status, _, served1) = send(&public, get(&identity.ca_landmarks_path())).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(served1.as_ref(), doc1.as_bytes());

    // Advance committed tree to 32 and publish monotonic landmark 2 (using plain `application/cose`).
    push_tree_with_identity(
        &submit,
        &identity,
        &keys.ca_key,
        &entries,
        &hashes,
        16,
        32,
        CA_TIMESTAMP_SECS + 10,
    )
    .await;
    let exp2 = exp1 + 3600;
    let doc2 = format!("2\n32 {exp2}\n16 {exp1}\n0 0\n");
    let cose2 = sign_landmarks_cose(&log_op, identity.log_origin(), doc2.as_bytes()).unwrap();
    let (status, _, _) = send(
        &submit,
        post(
            "/mtc/mirror/landmarks",
            Some("application/cose"),
            cose2.clone(),
        ),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let (_, _, served2) = send(&public, get(&identity.ca_landmarks_path())).await;
    assert_eq!(served2.as_ref(), doc2.as_bytes());

    // Idempotent retry of landmark 2 -> 200 OK.
    let (status, _, _) = send(
        &submit,
        post(
            "/mtc/mirror/landmarks",
            Some(COSE_SIGN1_MEDIA_TYPE),
            cose2.clone(),
        ),
    )
    .await;
    assert_eq!(status, StatusCode::OK);

    // Rollback to landmark 1 -> 409 Conflict.
    let (status, _, _) = send(
        &submit,
        post(
            "/mtc/mirror/landmarks",
            Some(COSE_SIGN1_MEDIA_TYPE),
            cose1.clone(),
        ),
    )
    .await;
    assert_eq!(status, StatusCode::CONFLICT);

    // Equivocation (mutating landmark 1's tree_size from 16 to 15) -> 422 Unprocessable Entity.
    let equiv_doc = format!("2\n32 {exp2}\n15 {exp1}\n0 0\n");
    let equiv_cose =
        sign_landmarks_cose(&log_op, identity.log_origin(), equiv_doc.as_bytes()).unwrap();
    let (status, _, _) = send(
        &submit,
        post(
            "/mtc/mirror/landmarks",
            Some(COSE_SIGN1_MEDIA_TYPE),
            equiv_cose,
        ),
    )
    .await;
    assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY);

    // Invalid signature cases -> 403 Forbidden:
    // (a) Wrong log-operator key.
    let wrong_key_cose =
        sign_landmarks_cose(&wrong_op, identity.log_origin(), doc2.as_bytes()).unwrap();
    let (status, _, _) = send(
        &submit,
        post(
            "/mtc/mirror/landmarks",
            Some(COSE_SIGN1_MEDIA_TYPE),
            wrong_key_cose,
        ),
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN);

    // (b) Wrong log_origin AAD.
    let wrong_origin_cose =
        sign_landmarks_cose(&log_op, "oid/1.3.6.1.4.1.54321.1001.0.2", doc2.as_bytes()).unwrap();
    let (status, _, _) = send(
        &submit,
        post(
            "/mtc/mirror/landmarks",
            Some(COSE_SIGN1_MEDIA_TYPE),
            wrong_origin_cose,
        ),
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN);

    // (c) Bit-flipped signature.
    let mut tampered =
        sign_landmarks_cose(&log_op, identity.log_origin(), doc2.as_bytes()).unwrap();
    let last = tampered.len() - 1;
    tampered[last] ^= 0x01;
    let (status, _, _) = send(
        &submit,
        post(
            "/mtc/mirror/landmarks",
            Some(COSE_SIGN1_MEDIA_TYPE),
            tampered,
        ),
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN);

    // Malformed COSE & mtc-tlog syntax -> 400 Bad Request:
    // (a) Garbage CBOR.
    let (status, _, _) = send(
        &submit,
        post(
            "/mtc/mirror/landmarks",
            Some(COSE_SIGN1_MEDIA_TYPE),
            b"not-cbor".to_vec(),
        ),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);

    // (b) Untagged COSE_Sign1.
    let parsed_cose = CoseSign1::from_tagged_slice(&empty_cose).unwrap();
    let untagged = parsed_cose.to_vec().unwrap();
    let (status, _, _) = send(
        &submit,
        post(
            "/mtc/mirror/landmarks",
            Some(COSE_SIGN1_MEDIA_TYPE),
            untagged,
        ),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);

    // (c) Unprotected header present.
    let mut with_unprotected = CoseSign1::from_tagged_slice(&empty_cose).unwrap();
    with_unprotected.unprotected.iv = vec![1, 2, 3];
    let (status, _, _) = send(
        &submit,
        post(
            "/mtc/mirror/landmarks",
            Some(COSE_SIGN1_MEDIA_TYPE),
            with_unprotected.to_tagged_vec().unwrap(),
        ),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);

    // (d) Wrong COSE protected content_type.
    let bad_ct_cose = CoseSign1Builder::new()
        .protected(
            HeaderBuilder::new()
                .algorithm(iana::Algorithm::ML_DSA_87)
                .key_id(log_op.public_key().key_id().into_bytes())
                .content_type("application/json".to_owned())
                .build(),
        )
        .payload(doc2.as_bytes().to_vec())
        .signature(vec![0u8; MlDsaLevel::L87.signature_len()])
        .build()
        .to_tagged_vec()
        .unwrap();
    let (status, _, _) = send(
        &submit,
        post(
            "/mtc/mirror/landmarks",
            Some(COSE_SIGN1_MEDIA_TYPE),
            bad_ct_cose,
        ),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);

    // (e) Valid COSE signature over malformed mtc-tlog syntax (missing expired tail).
    let no_expired = format!("1\n16 {exp1}\n");
    let bad_syntax_cose =
        sign_landmarks_cose(&log_op, identity.log_origin(), no_expired.as_bytes()).unwrap();
    let (status, _, _) = send(
        &submit,
        post(
            "/mtc/mirror/landmarks",
            Some(COSE_SIGN1_MEDIA_TYPE),
            bad_syntax_cose,
        ),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);

    // (f) Oversized body -> 413 Payload Too Large.
    let oversized = vec![0xD2u8; MAX_LANDMARKS_COSE_BYTES + 1];
    let (status, _, _) = send(
        &submit,
        post(
            "/mtc/mirror/landmarks",
            Some(COSE_SIGN1_MEDIA_TYPE),
            oversized,
        ),
    )
    .await;
    assert_eq!(status, StatusCode::PAYLOAD_TOO_LARGE);

    // (g) Wrong HTTP Content-Type -> 415 Unsupported Media Type.
    let (status, _, _) = send(
        &submit,
        post("/mtc/mirror/landmarks", Some("text/plain"), empty_cose),
    )
    .await;
    assert_eq!(status, StatusCode::UNSUPPORTED_MEDIA_TYPE);

    // 3. Restart durability: persisted landmarks reload cleanly and still enforce anti-rollback.
    drop(submit);
    drop(public);
    drop(handle);

    let reopened = MirrorHandle::open(
        &public_dir,
        &ticket_key,
        identity.clone(),
        Arc::clone(&keys.mirror_signer),
        vec![keys.ca_key.public_key().clone()],
        Some(log_op.public_key().clone()),
    )
    .unwrap();
    let (status, _, after_restart) = send(
        &reopened.public_router(),
        get(&identity.ca_landmarks_path()),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(after_restart.as_ref(), doc2.as_bytes());
    let (status, _, _) = send(
        &reopened.submission_router(),
        post("/mtc/mirror/landmarks", Some(COSE_SIGN1_MEDIA_TYPE), cose1),
    )
    .await;
    assert_eq!(status, StatusCode::CONFLICT);

    drop(reopened);

    // 4. Stored landmarks are served only with the log operator's signature.
    let stored = public_dir.join("landmarks.cose");
    let legacy = public_dir.join("landmarks.txt");
    assert_eq!(fs::read(&stored).unwrap(), cose2);
    let landmarks_path = identity.ca_landmarks_path();
    let open = |key: Option<&MlDsaKey>| {
        MirrorHandle::open(
            &public_dir,
            &ticket_key,
            identity.clone(),
            Arc::clone(&keys.mirror_signer),
            vec![keys.ca_key.public_key().clone()],
            key.map(|key| key.public_key().clone()),
        )
    };
    let publish = |doc: &str, key: &MlDsaKey| {
        let cose = sign_landmarks_cose(key, identity.log_origin(), doc.as_bytes()).unwrap();
        post("/mtc/mirror/landmarks", Some(COSE_SIGN1_MEDIA_TYPE), cose)
    };
    let mut forged = CoseSign1::from_tagged_slice(&cose2).unwrap();
    let forged_doc = format!("2\n31 {exp2}\n16 {exp1}\n0 0\n");
    forged.payload = Some(forged_doc.clone().into_bytes());
    let forged = forged.to_tagged_vec().unwrap();

    // Changed on disk, signed by a replaced key, or with no key to check them.
    for (bytes, key) in [
        (&forged, Some(&log_op)),
        (&cose2, Some(&wrong_op)),
        (&cose2, None),
    ] {
        fs::write(&stored, bytes).unwrap();
        let handle = open(key).unwrap();
        let (status, _, body) = send(&handle.public_router(), get(&landmarks_path)).await;
        assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE);
        assert!(body.is_empty());
        assert_eq!(handle.gauges().latest_landmark, 0);
    }

    // An unsigned file from an older version is not served either, but still prevents
    // a rollback. The next signed document replaces it.
    fs::remove_file(&stored).unwrap();
    fs::write(&legacy, &doc2).unwrap();
    let handle = open(Some(&wrong_op)).unwrap();
    let (submit, public) = (handle.submission_router(), handle.public_router());
    let (status, _, _) = send(&public, get(&landmarks_path)).await;
    assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE);
    let (status, _, _) = send(&submit, publish(&doc1, &wrong_op)).await;
    assert_eq!(status, StatusCode::CONFLICT);
    let (status, _, _) = send(&submit, publish(&doc2, &wrong_op)).await;
    assert_eq!(status, StatusCode::OK);
    let (status, _, served) = send(&public, get(&landmarks_path)).await;
    assert_eq!((status, served.as_ref()), (StatusCode::OK, doc2.as_bytes()));
    assert_eq!(handle.gauges().latest_landmark, 2);
    assert!(stored.exists() && !legacy.exists());
    drop((submit, public, handle));

    // A file that can't be read stops startup instead of losing the rollback check.
    fs::write(&stored, b"garbage").unwrap();
    assert!(matches!(
        open(Some(&wrong_op)),
        Err(MirrorError::Corrupt("landmarks"))
    ));

    // Direct COSE verification helper check.
    let valid_cose = sign_landmarks_cose(&log_op, identity.log_origin(), doc2.as_bytes()).unwrap();
    let verified =
        verify_landmarks_cose(&valid_cose, identity.log_origin(), log_op.public_key()).unwrap();
    assert_eq!(verified, doc2.as_bytes());
    assert_eq!(
        LandmarkDocument::parse(&verified, now_secs)
            .unwrap()
            .latest_landmark,
        2
    );
}

#[tokio::test]
async fn split_routers_and_admin_endpoints_enforce_strict_boundaries_and_metrics() {
    let identity = MirrorIdentity::new("54321.1001", "54321.1002", 1).unwrap();
    let keys = test_keys_for(identity.clone());
    let root_dir = tempfile::tempdir().unwrap();
    let handle = MirrorHandle::open(
        &root_dir.path().join("public"),
        &root_dir.path().join("private/ticket.key"),
        identity.clone(),
        Arc::clone(&keys.mirror_signer),
        vec![keys.ca_key.public_key().clone()],
        None,
    )
    .unwrap();

    let submit = handle.submission_router();
    let public = handle.public_router();
    let admin = handle.admin_router();

    // Every POST /mtc/mirror/* endpoint MUST return 404 on public_router.
    for path in [
        "/mtc/mirror/add-checkpoint",
        "/mtc/mirror/add-entries",
        "/mtc/mirror/sign-subtree",
        "/mtc/mirror/landmarks",
    ] {
        let (status, _, _) = send(&public, post(path, None, Vec::new())).await;
        assert_eq!(
            status,
            StatusCode::NOT_FOUND,
            "public router must return 404 for POST {path}"
        );
    }

    // Read-only GET routes MUST return 404 on submission_router.
    for path in [
        identity.ca_checkpoint_path(),
        identity.ca_landmarks_path(),
        format!("/mtc/{}/checkpoint", identity.origin_hash()),
        "/healthz".to_owned(),
        "/metrics".to_owned(),
    ] {
        let (status, _, _) = send(&submit, get(&path)).await;
        assert_eq!(
            status,
            StatusCode::NOT_FOUND,
            "submission router must return 404 for GET {path}"
        );
    }

    // Trigger one valid commit and one rejected submission, then verify admin endpoints.
    let (entries, _, hashes) = build_log(12);
    push_tree_with_identity(
        &submit,
        &identity,
        &keys.ca_key,
        &entries,
        &hashes,
        0,
        12,
        CA_TIMESTAMP_SECS,
    )
    .await;
    let (status, _, _) = send(
        &submit,
        post("/mtc/mirror/add-checkpoint", None, b"bad".to_vec()),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);

    let (status, _, body) = send(&admin, get("/healthz")).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(
        serde_json::from_slice::<serde_json::Value>(&body).unwrap(),
        serde_json::json!({ "status": "ok" })
    );

    let (status, _, body) = send(&admin, get("/readyz")).await;
    assert_eq!(status, StatusCode::OK);
    let ready: serde_json::Value = serde_json::from_slice(&body).unwrap();
    assert_eq!(ready["ready"], true);
    assert_eq!(ready["committed_tree_size"], 12);
    assert_eq!(ready["pending_tree_size"], 12);
    assert_eq!(ready["stored_entries"], 12);
    assert_eq!(ready["latest_landmark"], 0);

    let (status, headers, body) = send(&admin, get("/metrics")).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(
        headers
            .get(header::CONTENT_TYPE)
            .and_then(|v| v.to_str().ok()),
        Some(PROMETHEUS_CONTENT_TYPE)
    );
    let text = String::from_utf8(body.to_vec()).unwrap();
    assert!(text.contains("mtcd_committed_tree_size 12\n"));
    assert!(text.contains("mtcd_pending_tree_size 12\n"));
    assert!(text.contains("mtcd_stored_entries 12\n"));
    assert!(
        text.contains("mtcd_submissions_total{endpoint=\"add-checkpoint\",status=\"200\"} 1\n")
    );
    assert!(
        text.contains("mtcd_submissions_total{endpoint=\"add-checkpoint\",status=\"400\"} 1\n")
    );
    assert!(text.contains("mtcd_submissions_total{endpoint=\"add-entries\",status=\"200\"} 1\n"));
    assert!(text.contains(
        "mtcd_rejected_transitions_total{endpoint=\"add-checkpoint\",reason=\"bad_request\"} 1\n"
    ));
}

#[test]
fn pqtls_provider_rejects_classical_keys_and_enforces_pq_groups() {
    use aws_lc_rs::rand::SystemRandom;
    use aws_lc_rs::signature::{ECDSA_P256_SHA256_ASN1_SIGNING, EcdsaKeyPair};
    use rustls_pki_types::{PrivateKeyDer, PrivatePkcs8KeyDer};

    let p = pq_provider();
    let groups: Vec<_> = p.kx_groups.iter().map(|g| g.name()).collect();
    assert_eq!(
        groups,
        vec![
            rustls::NamedGroup::X25519MLKEM768,
            rustls::NamedGroup::MLKEM1024,
        ]
    );
    assert!(
        p.cipher_suites
            .iter()
            .all(|s| s.version() == &rustls::version::TLS13)
    );

    let ecdsa = EcdsaKeyPair::generate_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, &SystemRandom::new())
        .unwrap();
    let ecdsa_der = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(ecdsa.as_ref().to_vec()));
    assert!(p.key_provider.load_private_key(ecdsa_der).is_err());

    let mldsa = MlDsaKey::generate(MlDsaLevel::L65).unwrap();
    let mldsa_der = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(
        mldsa.to_pkcs8_der().unwrap().to_vec(),
    ));
    assert!(p.key_provider.load_private_key(mldsa_der).is_ok());
}

#[test]
fn review_regressions_identity_pen0_default_parity_and_landmark_tail_regrowth() {
    use crate::{
        DEFAULT_CA_TRUST_ANCHOR_ID, DEFAULT_LOG_NUMBER, DEFAULT_MIRROR_TRUST_ANCHOR_ID,
        LandmarksTransitionError,
    };

    // MirrorIdentity::documentation_default() must match validated MirrorIdentity::new().
    assert_eq!(
        MirrorIdentity::documentation_default(),
        MirrorIdentity::new(
            DEFAULT_CA_TRUST_ANCHOR_ID,
            DEFAULT_MIRROR_TRUST_ANCHOR_ID,
            DEFAULT_LOG_NUMBER,
        )
        .unwrap()
    );

    // Reserved PEN 0 must be rejected.
    assert!(matches!(
        TrustAnchorId::from_dotted("0.1001", "ca"),
        Err(IdentityError::InvalidTrustAnchorId { role: "ca" })
    ));
    assert!(matches!(
        TrustAnchorId::from_dotted("0", "mirror"),
        Err(IdentityError::InvalidTrustAnchorId { role: "mirror" })
    ));

    // Landmark tail regrowth across a latest_landmark advance must be rejected
    // as equivocation (prev={10,9,8} -> next={11,10,9,8,7} must fail).
    let now_secs = 1_750_000_000u64;
    let prev = LandmarkDocument::parse(
        format!(
            "10\n100 {}\n90 {}\n80 {}\n",
            now_secs + 300,
            now_secs + 200,
            now_secs - 10
        )
        .as_bytes(),
        now_secs,
    )
    .unwrap();
    let regrown = LandmarkDocument::parse(
        format!(
            "11\n110 {}\n100 {}\n90 {}\n80 {}\n50 {}\n",
            now_secs + 400,
            now_secs + 300,
            now_secs + 200,
            now_secs - 10,
            now_secs - 50
        )
        .as_bytes(),
        now_secs,
    )
    .unwrap();
    assert_eq!(
        LandmarkDocument::check_transition(Some(&prev), &regrown, 200),
        Err(LandmarksTransitionError::Equivocation)
    );

    // Non-regrowing advance (same or higher oldest landmark) must succeed.
    let valid_advance = LandmarkDocument::parse(
        format!(
            "11\n110 {}\n100 {}\n90 {}\n80 {}\n",
            now_secs + 400,
            now_secs + 300,
            now_secs + 200,
            now_secs - 10
        )
        .as_bytes(),
        now_secs,
    )
    .unwrap();
    assert_eq!(
        LandmarkDocument::check_transition(Some(&prev), &valid_advance, 200),
        Ok(())
    );
}

#[tokio::test]
async fn add_entries_trailing_bytes_rejected_without_mutating_mirror_state() {
    let identity = MirrorIdentity::new("54321.1001", "54321.1002", 1).unwrap();
    let keys = test_keys_for(identity.clone());
    let root_dir = tempfile::tempdir().unwrap();
    let handle = MirrorHandle::open(
        &root_dir.path().join("public"),
        &root_dir.path().join("private/ticket.key"),
        identity.clone(),
        Arc::clone(&keys.mirror_signer),
        vec![keys.ca_key.public_key().clone()],
        None,
    )
    .unwrap();
    let submit = handle.submission_router();

    let (entries, root, hashes) = build_log(8);
    let text = CheckpointText::new(identity.log_origin(), 8, root, &[]).unwrap();
    let sig = sign_ca_checkpoint_for(&identity, &keys.ca_key, CA_TIMESTAMP_SECS, &text);
    let note = Note::new(&text.to_bytes(), &[sig]).unwrap();
    let add_cp = serialize_add_checkpoint_request(0, &[], &note).unwrap();
    let (status, _, _) = send(&submit, post("/mtc/mirror/add-checkpoint", None, add_cp)).await;
    assert_eq!(status, StatusCode::OK);

    // Send valid entry package followed by trailing junk bytes.
    let pkg = package_for(&entries, 8, 0, 8, &MapReader { hashes: &hashes });
    let mut bad_upload = upload_for_origin(identity.log_origin(), 0, 8, &[], &[pkg]);
    bad_upload.extend_from_slice(b"junk");
    let (status, _, _) = send(
        &submit,
        post(
            "/mtc/mirror/add-entries",
            Some("application/octet-stream"),
            bad_upload,
        ),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);

    // Mirror state must remain completely untouched (0 stored entries, 0 committed).
    let gauges = handle.gauges();
    assert_eq!(gauges.stored_entries, 0);
    assert_eq!(gauges.committed_tree_size, 0);
    assert_eq!(gauges.pending_tree_size, 8);
}

#[cfg(unix)]
#[test]
fn load_cert_chain_and_tile_refuse_symlinks() {
    use crate::load_cert_chain;
    use std::os::unix::fs::symlink;

    let dir = tempfile::tempdir().unwrap();
    let real_file = dir.path().join("real.pem");
    fs::write(&real_file, b"not-a-cert").unwrap();
    let link_file = dir.path().join("link.pem");
    symlink(&real_file, &link_file).unwrap();
    assert!(load_cert_chain(&link_file).is_err());

    let identity = MirrorIdentity::new("54321.1001", "54321.1002", 1).unwrap();
    let keys = test_keys_for(identity.clone());
    let public_dir = dir.path().join("public");
    let handle = MirrorHandle::open(
        &public_dir,
        &dir.path().join("private/ticket.key"),
        identity,
        Arc::clone(&keys.mirror_signer),
        vec![keys.ca_key.public_key().clone()],
        None,
    )
    .unwrap();
    let tile_dir = public_dir.join("tile/0");
    fs::create_dir_all(&tile_dir).unwrap();
    let outside = dir.path().join("outside-secret");
    fs::write(&outside, b"secret-bytes").unwrap();
    symlink(&outside, tile_dir.join("000")).unwrap();
    assert!(handle.tile(None, "tile/0/000").is_none());
}

#[tokio::test]
#[allow(clippy::too_many_lines)]
async fn failed_disk_write_does_not_advance_in_memory_progress_or_sign_missing_bundles() {
    const SIZE: u64 = 513;
    let keys = test_keys();
    let origin = keys.identity.log_origin();
    let (entries, root, hashes) = build_log(SIZE);
    let reader = MapReader { hashes: &hashes };
    let text = CheckpointText::new(origin, SIZE, root, &[]).unwrap();
    let ca_sig = sign_ca_checkpoint(&keys.ca_key, CA_TIMESTAMP_SECS, &text);
    let ca_note = Note::new(&text.to_bytes(), std::slice::from_ref(&ca_sig)).unwrap();
    let ranges: Vec<_> = package_ranges(0, SIZE).collect();
    assert_eq!(ranges, vec![(0, 256), (256, 512), (512, 513)]);
    let packages: Vec<_> = ranges
        .iter()
        .map(|&(start, end)| package_for(&entries, SIZE, start, end, &reader))
        .collect();

    // Case A: Full 513-entry upload fails during disk persistence (mirror.rs:842).
    // Uses a directory at `tile/entries/000.tmp` so failure is deterministic even as root.
    {
        let root_dir = tempfile::tempdir().unwrap();
        let public_dir = root_dir.path().join("public");
        let ticket_key = root_dir.path().join("private/ticket.key");
        let handle = MirrorHandle::open(
            &public_dir,
            &ticket_key,
            keys.identity.clone(),
            Arc::clone(&keys.mirror_signer),
            vec![keys.ca_key.public_key().clone()],
            None,
        )
        .unwrap();
        let submit = handle.submission_router();

        let add_cp = serialize_add_checkpoint_request(0, &[], &ca_note).unwrap();
        let (status, _, _) = send(&submit, post("/mtc/mirror/add-checkpoint", None, add_cp)).await;
        assert_eq!(status, StatusCode::OK);

        let blocked_tmp = public_dir.join("tile/entries/000.tmp");
        fs::create_dir_all(&blocked_tmp).unwrap();

        let (status, _, _) = send(
            &submit,
            post(
                "/mtc/mirror/add-entries",
                Some("application/octet-stream"),
                upload_for(0, SIZE, &[], &packages),
            ),
        )
        .await;
        fs::remove_dir(&blocked_tmp).unwrap();
        assert_eq!(status, StatusCode::INTERNAL_SERVER_ERROR);

        // In-memory frontier must still reflect disk (0 stored, 0 committed).
        let gauges = handle.gauges();
        assert_eq!(gauges.stored_entries, 0);
        assert_eq!(gauges.committed_tree_size, 0);

        // Attempting to resume at entry 512 must return 409 Conflict with next_entry=0,
        // NOT sign a 513-entry checkpoint with missing bundles 000 and 001.
        let (status, _, body) = send(
            &submit,
            post(
                "/mtc/mirror/add-entries",
                Some("application/octet-stream"),
                upload_for(512, SIZE, &[], &packages[2..]),
            ),
        )
        .await;
        assert_eq!(status, StatusCode::CONFLICT);
        let info = MirrorInfo::parse(&body).unwrap();
        assert_eq!((info.tree_size, info.next_entry), (SIZE, 0));

        // Resuming from 0 persists all bundles, signs the 513-entry checkpoint, and restarts cleanly.
        let (status, _, _) = send(
            &submit,
            post(
                "/mtc/mirror/add-entries",
                Some("application/octet-stream"),
                upload_for(0, SIZE, &info.ticket, &packages),
            ),
        )
        .await;
        assert_eq!(status, StatusCode::OK);

        drop(submit);
        drop(handle);

        let reopened = MirrorHandle::open(
            &public_dir,
            &ticket_key,
            keys.identity.clone(),
            Arc::clone(&keys.mirror_signer),
            vec![keys.ca_key.public_key().clone()],
            None,
        )
        .unwrap();
        assert_eq!(reopened.gauges().committed_tree_size, SIZE);
        assert_eq!(reopened.gauges().stored_entries, SIZE);
    }

    // Case B: Partial upload (0..512 -> NeedMore) writes bundle 000 then fails on bundle 001.
    // Restarting immediately (with orphan bundle 000 on disk beyond next-entry=0) must reload cleanly.
    {
        let root_dir = tempfile::tempdir().unwrap();
        let public_dir = root_dir.path().join("public");
        let ticket_key = root_dir.path().join("private/ticket.key");
        let handle = MirrorHandle::open(
            &public_dir,
            &ticket_key,
            keys.identity.clone(),
            Arc::clone(&keys.mirror_signer),
            vec![keys.ca_key.public_key().clone()],
            None,
        )
        .unwrap();
        let submit = handle.submission_router();

        let add_cp = serialize_add_checkpoint_request(0, &[], &ca_note).unwrap();
        let (status, _, _) = send(&submit, post("/mtc/mirror/add-checkpoint", None, add_cp)).await;
        assert_eq!(status, StatusCode::OK);

        let blocked_tmp = public_dir.join("tile/entries/001.tmp");
        fs::create_dir_all(&blocked_tmp).unwrap();

        let (status, _, _) = send(
            &submit,
            post(
                "/mtc/mirror/add-entries",
                Some("application/octet-stream"),
                upload_for(0, SIZE, &[], &packages[..2]),
            ),
        )
        .await;
        fs::remove_dir(&blocked_tmp).unwrap();
        assert_eq!(status, StatusCode::INTERNAL_SERVER_ERROR);
        assert_eq!(handle.gauges().stored_entries, 0);
        assert!(
            public_dir.join("tile/entries/000").exists(),
            "orphan bundle 000 exists beyond next-entry=0"
        );

        let (status, _, body) = send(
            &submit,
            post(
                "/mtc/mirror/add-entries",
                Some("application/octet-stream"),
                upload_for(512, SIZE, &[], &packages[2..]),
            ),
        )
        .await;
        assert_eq!(status, StatusCode::CONFLICT);
        let info = MirrorInfo::parse(&body).unwrap();
        assert_eq!(info.next_entry, 0);

        // Restart directly without retrying first.
        drop(submit);
        drop(handle);
        let reopened = MirrorHandle::open(
            &public_dir,
            &ticket_key,
            keys.identity.clone(),
            Arc::clone(&keys.mirror_signer),
            vec![keys.ca_key.public_key().clone()],
            None,
        )
        .unwrap();
        assert_eq!(reopened.gauges().stored_entries, 0);
        assert_eq!(reopened.gauges().committed_tree_size, 0);
    }

    // Case C: Bundle writes succeed, but updating `next-entry` fails deterministically.
    // Restarting immediately (with all three orphan bundles on disk) must reload cleanly at 0.
    {
        let root_dir = tempfile::tempdir().unwrap();
        let public_dir = root_dir.path().join("public");
        let ticket_key = root_dir.path().join("private/ticket.key");
        let handle = MirrorHandle::open(
            &public_dir,
            &ticket_key,
            keys.identity.clone(),
            Arc::clone(&keys.mirror_signer),
            vec![keys.ca_key.public_key().clone()],
            None,
        )
        .unwrap();
        let submit = handle.submission_router();

        let add_cp = serialize_add_checkpoint_request(0, &[], &ca_note).unwrap();
        let (status, _, _) = send(&submit, post("/mtc/mirror/add-checkpoint", None, add_cp)).await;
        assert_eq!(status, StatusCode::OK);

        let blocked_frontier = public_dir.join("next-entry.tmp");
        fs::create_dir_all(&blocked_frontier).unwrap();

        let (status, _, _) = send(
            &submit,
            post(
                "/mtc/mirror/add-entries",
                Some("application/octet-stream"),
                upload_for(0, SIZE, &[], &packages),
            ),
        )
        .await;
        fs::remove_dir(&blocked_frontier).unwrap();
        assert_eq!(status, StatusCode::INTERNAL_SERVER_ERROR);
        assert_eq!(handle.gauges().stored_entries, 0);

        // Restart immediately before retrying: must cleanly reload at frontier 0.
        drop(submit);
        drop(handle);
        let reopened = MirrorHandle::open(
            &public_dir,
            &ticket_key,
            keys.identity.clone(),
            Arc::clone(&keys.mirror_signer),
            vec![keys.ca_key.public_key().clone()],
            None,
        )
        .unwrap();
        assert_eq!(reopened.gauges().stored_entries, 0);
        assert_eq!(reopened.gauges().committed_tree_size, 0);

        let (status, _, _) = send(
            &reopened.submission_router(),
            post(
                "/mtc/mirror/add-entries",
                Some("application/octet-stream"),
                upload_for(0, SIZE, &[], &packages),
            ),
        )
        .await;
        assert_eq!(status, StatusCode::OK);
        drop(reopened);

        let reopened2 = MirrorHandle::open(
            &public_dir,
            &ticket_key,
            keys.identity.clone(),
            Arc::clone(&keys.mirror_signer),
            vec![keys.ca_key.public_key().clone()],
            None,
        )
        .unwrap();
        assert_eq!(reopened2.gauges().committed_tree_size, SIZE);
    }

    // Case D: Valid first package + invalid second package (`Ingest::Rejected { saved: true }`)
    // fails during disk persistence; in-memory progress stays 0 and restart reloads cleanly.
    {
        let root_dir = tempfile::tempdir().unwrap();
        let public_dir = root_dir.path().join("public");
        let ticket_key = root_dir.path().join("private/ticket.key");
        let handle = MirrorHandle::open(
            &public_dir,
            &ticket_key,
            keys.identity.clone(),
            Arc::clone(&keys.mirror_signer),
            vec![keys.ca_key.public_key().clone()],
            None,
        )
        .unwrap();
        let submit = handle.submission_router();

        let add_cp = serialize_add_checkpoint_request(0, &[], &ca_note).unwrap();
        let (status, _, _) = send(&submit, post("/mtc/mirror/add-checkpoint", None, add_cp)).await;
        assert_eq!(status, StatusCode::OK);

        let mut bad_second = packages[1].clone();
        bad_second.entries[0][0] ^= 0x01;

        let blocked_tmp = public_dir.join("tile/entries/000.tmp");
        fs::create_dir_all(&blocked_tmp).unwrap();

        let (status, _, _) = send(
            &submit,
            post(
                "/mtc/mirror/add-entries",
                Some("application/octet-stream"),
                upload_for(0, SIZE, &[], &[packages[0].clone(), bad_second]),
            ),
        )
        .await;
        fs::remove_dir(&blocked_tmp).unwrap();
        assert_eq!(status, StatusCode::INTERNAL_SERVER_ERROR);
        assert_eq!(handle.gauges().stored_entries, 0);

        drop(submit);
        drop(handle);
        let reopened = MirrorHandle::open(
            &public_dir,
            &ticket_key,
            keys.identity.clone(),
            Arc::clone(&keys.mirror_signer),
            vec![keys.ca_key.public_key().clone()],
            None,
        )
        .unwrap();
        assert_eq!(reopened.gauges().stored_entries, 0);
        assert_eq!(reopened.gauges().committed_tree_size, 0);
    }
}

#[tokio::test]
async fn second_mirror_instance_cannot_open_same_directory_or_rollback_checkpoint() {
    let keys = test_keys();
    let root_dir = tempfile::tempdir().unwrap();
    let public_dir = root_dir.path().join("public");
    let ticket_key = root_dir.path().join("private/ticket.key");
    let other_ticket_key = root_dir.path().join("private2/ticket.key");

    let handle1 = MirrorHandle::open(
        &public_dir,
        &ticket_key,
        keys.identity.clone(),
        Arc::clone(&keys.mirror_signer),
        vec![keys.ca_key.public_key().clone()],
        None,
    )
    .unwrap();

    // A second open on the same directory must fail closed with MirrorError::Locked.
    assert!(
        matches!(
            MirrorHandle::open(
                &public_dir,
                &ticket_key,
                keys.identity.clone(),
                Arc::clone(&keys.mirror_signer),
                vec![keys.ca_key.public_key().clone()],
                None,
            ),
            Err(MirrorError::Locked)
        ),
        "second mirror instance must not open the same directory"
    );
    assert!(
        matches!(
            MirrorHandle::open(
                &public_dir,
                &other_ticket_key,
                keys.identity.clone(),
                Arc::clone(&keys.mirror_signer),
                vec![keys.ca_key.public_key().clone()],
                None,
            ),
            Err(MirrorError::Locked)
        ),
        "second mirror instance with a different ticket key must not open the same directory"
    );

    // Symlink alias to the same directory must also be refused with MirrorError::Locked.
    #[cfg(unix)]
    {
        let alias = root_dir.path().join("public-alias");
        std::os::unix::fs::symlink(&public_dir, &alias).unwrap();
        assert!(
            matches!(
                MirrorHandle::open(
                    &alias,
                    &ticket_key,
                    keys.identity.clone(),
                    Arc::clone(&keys.mirror_signer),
                    vec![keys.ca_key.public_key().clone()],
                    None,
                ),
                Err(MirrorError::Locked)
            ),
            "second mirror instance via symlink alias must not open the same directory"
        );
    }

    // Commit size 2 through handle1, keep only its router alive, verify lock is still held.
    let (entries, _, hashes) = build_log(2);
    let submit1 = handle1.submission_router();
    push_tree_with_ca(
        &submit1,
        &keys.ca_key,
        &entries,
        &hashes,
        0,
        2,
        CA_TIMESTAMP_SECS,
    )
    .await;
    drop(handle1);
    assert!(
        matches!(
            MirrorHandle::open(
                &public_dir,
                &ticket_key,
                keys.identity.clone(),
                Arc::clone(&keys.mirror_signer),
                vec![keys.ca_key.public_key().clone()],
                None,
            ),
            Err(MirrorError::Locked)
        ),
        "directory lock must remain held while any cloned handle or router is alive"
    );

    // Once all handles/routers are dropped, reopening succeeds and preserves committed size 2.
    drop(submit1);
    let reopened = MirrorHandle::open(
        &public_dir,
        &ticket_key,
        keys.identity.clone(),
        Arc::clone(&keys.mirror_signer),
        vec![keys.ca_key.public_key().clone()],
        None,
    )
    .unwrap();
    assert_eq!(reopened.gauges().committed_tree_size, 2);
    drop(reopened);

    // Loose permissions and symlinks at mirror.lock must fail closed.
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;

        let lock_path = public_dir.join("mirror.lock");
        fs::set_permissions(&lock_path, fs::Permissions::from_mode(0o644)).unwrap();
        assert!(matches!(
            MirrorHandle::open(
                &public_dir,
                &ticket_key,
                keys.identity.clone(),
                Arc::clone(&keys.mirror_signer),
                vec![keys.ca_key.public_key().clone()],
                None,
            ),
            Err(MirrorError::Io(_))
        ));

        let outside = root_dir.path().join("outside-lock");
        fs::write(&outside, b"").unwrap();
        fs::remove_file(&lock_path).unwrap();
        std::os::unix::fs::symlink(&outside, &lock_path).unwrap();
        assert!(matches!(
            MirrorHandle::open(
                &public_dir,
                &ticket_key,
                keys.identity.clone(),
                Arc::clone(&keys.mirror_signer),
                vec![keys.ca_key.public_key().clone()],
                None,
            ),
            Err(MirrorError::Io(_))
        ));
    }
}

#[tokio::test]
async fn retrying_accepted_upload_spanning_package_boundary_succeeds() {
    let keys = test_keys();
    let origin = keys.identity.log_origin();
    let (entries, _, hashes) = build_log(350);
    let reader = MapReader { hashes: &hashes };

    let root_dir = tempfile::tempdir().unwrap();
    let handle = MirrorHandle::open(
        &root_dir.path().join("public"),
        &root_dir.path().join("private/ticket.key"),
        keys.identity.clone(),
        Arc::clone(&keys.mirror_signer),
        vec![keys.ca_key.public_key().clone()],
        None,
    )
    .unwrap();
    let submit = handle.submission_router();

    // Commit entries 0..100 first.
    push_tree_with_ca(
        &submit,
        &keys.ca_key,
        &entries,
        &hashes,
        0,
        100,
        CA_TIMESTAMP_SECS,
    )
    .await;

    // Advance pending checkpoint to 300.
    let root_300 = tree_hash(300, &reader).unwrap();
    let text_300 = CheckpointText::new(origin, 300, root_300, &[]).unwrap();
    let sig_300 = sign_ca_checkpoint(&keys.ca_key, CA_TIMESTAMP_SECS + 10, &text_300);
    let note_300 = Note::new(&text_300.to_bytes(), &[sig_300]).unwrap();
    let proof_100_300 = consistency_proof(300, 100, &reader).unwrap();
    let add_cp_300 = serialize_add_checkpoint_request(100, &proof_100_300, &note_300).unwrap();
    let (status, _, _) = send(
        &submit,
        post("/mtc/mirror/add-checkpoint", None, add_cp_300),
    )
    .await;
    assert_eq!(status, StatusCode::OK);

    // Upload entries 100..300 (indices 100..=299), spanning package boundary at 256.
    let ranges_300: Vec<_> = package_ranges(100, 300).collect();
    assert_eq!(ranges_300, vec![(100, 256), (256, 300)]);
    let packages_300: Vec<_> = ranges_300
        .iter()
        .map(|&(start, end)| package_for(&entries, 300, start, end, &reader))
        .collect();
    let body_100_300 = upload_for(100, 300, &[], &packages_300);

    let (status, _, _) = send(
        &submit,
        post(
            "/mtc/mirror/add-entries",
            Some("application/octet-stream"),
            body_100_300.clone(),
        ),
    )
    .await;
    assert_eq!(status, StatusCode::OK);

    // Retrying the exact already-accepted upload 100..300 must return 200 OK (not 500).
    let (status, _, retry_body) = send(
        &submit,
        post(
            "/mtc/mirror/add-entries",
            Some("application/octet-stream"),
            body_100_300,
        ),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let mirror_sigs = parse_add_checkpoint_response(&retry_body).unwrap();
    assert_eq!(mirror_sigs.len(), 1);
    Note::new(note_300.text(), &mirror_sigs)
        .unwrap()
        .verify(&VerifierList::new(vec![Box::new(
            keys.mirror_verifier.clone(),
        )]))
        .unwrap();

    // Also verify partial overlap + extension across the package boundary:
    // pending=350 while next_entry=300, upload 100..350 (excess=200 <= 256).
    let root_350 = tree_hash(350, &reader).unwrap();
    let text_350 = CheckpointText::new(origin, 350, root_350, &[]).unwrap();
    let sig_350 = sign_ca_checkpoint(&keys.ca_key, CA_TIMESTAMP_SECS + 20, &text_350);
    let note_350 = Note::new(&text_350.to_bytes(), &[sig_350]).unwrap();
    let proof_300_350 = consistency_proof(350, 300, &reader).unwrap();
    let add_cp_350 = serialize_add_checkpoint_request(300, &proof_300_350, &note_350).unwrap();
    let (status, _, _) = send(
        &submit,
        post("/mtc/mirror/add-checkpoint", None, add_cp_350),
    )
    .await;
    assert_eq!(status, StatusCode::OK);

    let ranges_350: Vec<_> = package_ranges(100, 350).collect();
    assert_eq!(ranges_350, vec![(100, 256), (256, 350)]);
    let packages_350: Vec<_> = ranges_350
        .iter()
        .map(|&(start, end)| package_for(&entries, 350, start, end, &reader))
        .collect();

    // First send only the first (already-stored) package of 100..350 -> 202 Accepted.
    let (status, _, info_body) = send(
        &submit,
        post(
            "/mtc/mirror/add-entries",
            Some("application/octet-stream"),
            upload_for(100, 350, &[], &packages_350[..1]),
        ),
    )
    .await;
    assert_eq!(status, StatusCode::ACCEPTED);
    let info = MirrorInfo::parse(&info_body).unwrap();
    assert_eq!((info.tree_size, info.next_entry), (350, 300));

    // Then send both packages 100..350 (full overlap in pkg 0, partial overlap + new entries in pkg 1) -> 200 OK.
    let (status, _, _) = send(
        &submit,
        post(
            "/mtc/mirror/add-entries",
            Some("application/octet-stream"),
            upload_for(100, 350, &info.ticket, &packages_350),
        ),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(handle.gauges().committed_tree_size, 350);
    assert_eq!(handle.gauges().stored_entries, 350);
}

#[tokio::test]
#[allow(clippy::too_many_lines)]
async fn older_target_overlap_retry_materializes_partial_bundle_and_avoids_inverted_resume() {
    let keys = test_keys();
    let origin = keys.identity.log_origin();
    let (entries, _, hashes) = build_log(350);
    let reader = MapReader { hashes: &hashes };

    let root_dir = tempfile::tempdir().unwrap();
    let public_dir = root_dir.path().join("public");
    let ticket_key = root_dir.path().join("private/ticket.key");
    let handle = MirrorHandle::open(
        &public_dir,
        &ticket_key,
        keys.identity.clone(),
        Arc::clone(&keys.mirror_signer),
        vec![keys.ca_key.public_key().clone()],
        None,
    )
    .unwrap();
    let submit = handle.submission_router();
    let public = handle.public_router();

    // Register known checkpoint at size 300, then advance pending checkpoint to size 350
    // before any entries are uploaded (mirror_size remains 0).
    let root_300 = tree_hash(300, &reader).unwrap();
    let text_300 = CheckpointText::new(origin, 300, root_300, &[]).unwrap();
    let sig_300 = sign_ca_checkpoint(&keys.ca_key, CA_TIMESTAMP_SECS, &text_300);
    let note_300 = Note::new(&text_300.to_bytes(), &[sig_300]).unwrap();
    let add_cp_300 = serialize_add_checkpoint_request(0, &[], &note_300).unwrap();
    let (status, _, _) = send(
        &submit,
        post("/mtc/mirror/add-checkpoint", None, add_cp_300),
    )
    .await;
    assert_eq!(status, StatusCode::OK);

    let root_350 = tree_hash(350, &reader).unwrap();
    let text_350 = CheckpointText::new(origin, 350, root_350, &[]).unwrap();
    let sig_350 = sign_ca_checkpoint(&keys.ca_key, CA_TIMESTAMP_SECS + 10, &text_350);
    let note_350 = Note::new(&text_350.to_bytes(), &[sig_350]).unwrap();
    let proof_300_350 = consistency_proof(350, 300, &reader).unwrap();
    let add_cp_350 = serialize_add_checkpoint_request(300, &proof_300_350, &note_350).unwrap();
    let (status, _, _) = send(
        &submit,
        post("/mtc/mirror/add-checkpoint", None, add_cp_350),
    )
    .await;
    assert_eq!(status, StatusCode::OK);

    // Upload all 350 entries while forcing hash-tile write to fail after entry bundles
    // (000 and 001.p/94) and next-entry=350 are durably persisted.
    let packages_350: Vec<_> = package_ranges(0, 350)
        .map(|(start, end)| package_for(&entries, 350, start, end, &reader))
        .collect();
    let blocked_hash_tile = public_dir.join("tile/0/000.tmp");
    fs::create_dir_all(&blocked_hash_tile).unwrap();
    let (status, _, _) = send(
        &submit,
        post(
            "/mtc/mirror/add-entries",
            Some("application/octet-stream"),
            upload_for(0, 350, &[], &packages_350),
        ),
    )
    .await;
    fs::remove_dir(&blocked_hash_tile).unwrap();
    assert_eq!(status, StatusCode::INTERNAL_SERVER_ERROR);
    assert_eq!(handle.gauges().stored_entries, 350);
    assert_eq!(handle.gauges().committed_tree_size, 0);
    assert!(!public_dir.join("tile/entries/001.p/44").exists());

    // Build packages for an overlapping upload targeting the older known checkpoint (size 300).
    let packages_300: Vec<_> = package_ranges(100, 300)
        .map(|(start, end)| package_for(&entries, 300, start, end, &reader))
        .collect();
    assert_eq!(packages_300.len(), 2);

    // 1. Truncated upload (only package 0 of 100..300) must advertise a non-inverted
    //    resumable MirrorInfo pointing at pending size 350 (not tree_size=300, next_entry=350).
    let (status, _, info_body) = send(
        &submit,
        post(
            "/mtc/mirror/add-entries",
            Some("application/octet-stream"),
            upload_for(100, 300, &[], &packages_300[..1]),
        ),
    )
    .await;
    assert_eq!(status, StatusCode::ACCEPTED);
    let resume_info = MirrorInfo::parse(&info_body).unwrap();
    assert_eq!((resume_info.tree_size, resume_info.next_entry), (350, 350));

    // 2. Completing the overlapping upload for older target 300 must materialize
    //    tile/entries/001.p/44 before signing checkpoint size 300 so public reads succeed.
    let (status, _, _) = send(
        &submit,
        post(
            "/mtc/mirror/add-entries",
            Some("application/octet-stream"),
            upload_for(100, 300, &[], &packages_300),
        ),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(handle.gauges().committed_tree_size, 300);

    let partial_bundle_path = format!(
        "{}/{}",
        keys.identity.ca_log_prefix(),
        TlogTile::new(0, 1, 44, Some(PathElem::Entries)).path()
    );
    let (status, _, bundle_bytes) = send(&public, get(&partial_bundle_path)).await;
    assert_eq!(status, StatusCode::OK);
    let decoded = crate::durable::decode_bundle_prefix(&bundle_bytes, 44).unwrap();
    assert_eq!(decoded, entries[256..300]);

    let partial_hash_path = format!(
        "{}/{}",
        keys.identity.ca_log_prefix(),
        TlogTile::new(0, 1, 44, None).path()
    );
    let (status, _, hash_bytes) = send(&public, get(&partial_hash_path)).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(hash_bytes.len(), 44 * 32);

    // 3. The MirrorInfo ticket from step 1 cleanly finishes publishing size 350.
    let (status, _, _) = send(
        &submit,
        post(
            "/mtc/mirror/add-entries",
            Some("application/octet-stream"),
            upload_for(
                resume_info.next_entry,
                resume_info.tree_size,
                &resume_info.ticket,
                &[],
            ),
        ),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(handle.gauges().committed_tree_size, 350);

    drop(submit);
    drop(public);
    drop(handle);
    let reopened = MirrorHandle::open(
        &public_dir,
        &ticket_key,
        keys.identity.clone(),
        Arc::clone(&keys.mirror_signer),
        vec![keys.ca_key.public_key().clone()],
        None,
    )
    .unwrap();
    assert_eq!(reopened.gauges().committed_tree_size, 350);
    assert_eq!(reopened.gauges().stored_entries, 350);
}

fn copy_dir(from: &Path, to: &Path) {
    fs::create_dir_all(to).unwrap();
    for item in fs::read_dir(from).unwrap() {
        let item = item.unwrap();
        let target = to.join(item.file_name());
        if item.file_type().unwrap().is_dir() {
            copy_dir(&item.path(), &target);
        } else {
            fs::copy(item.path(), target).unwrap();
        }
    }
}

fn open_mirror(
    dir: &Path,
    ticket_key: &Path,
    keys: &TestKeys,
) -> Result<MirrorHandle, MirrorError> {
    MirrorHandle::open(
        dir,
        ticket_key,
        keys.identity.clone(),
        Arc::clone(&keys.mirror_signer),
        vec![keys.ca_key.public_key().clone()],
        None,
    )
}

#[tokio::test]
async fn checkpoints_with_unsigned_lines_or_zero_timestamp_are_refused() {
    let keys = test_keys();
    let (entries, root, hashes) = build_log(TREE);
    let root_dir = tempfile::tempdir().unwrap();
    let public_dir = root_dir.path().join("public");
    let ticket_key = root_dir.path().join("private/ticket.key");
    let handle = open_mirror(&public_dir, &ticket_key, &keys).unwrap();
    let submit = handle.submission_router();
    let (ca_note, mirror_sigs) = push_tree_with_ca(
        &submit,
        &keys.ca_key,
        &entries,
        &hashes,
        0,
        TREE,
        CA_TIMESTAMP_SECS,
    )
    .await;
    let pending = fs::read(public_dir.join("pending-checkpoint")).unwrap();
    let published = fs::read(public_dir.join("checkpoint")).unwrap();

    // The CA's signature still verifies after someone adds a line.
    let origin = keys.identity.log_origin();
    let extended = CheckpointText::new(origin, TREE, root, &["added later"]).unwrap();
    let extended_note = Note::new(&extended.to_bytes(), ca_note.signatures()).unwrap();
    let ca_list = VerifierList::new(vec![Box::new(keys.ca_verifier.clone())]);
    extended_note.verify(&ca_list).unwrap();
    let body = serialize_add_checkpoint_request(TREE, &[], &extended_note).unwrap();
    let (status, _, _) = send(&submit, post("/mtc/mirror/add-checkpoint", None, body)).await;
    assert_eq!(status, StatusCode::BAD_REQUEST);

    // A signature with timestamp zero is a subtree signature.
    let text = CheckpointText::from_bytes(ca_note.text()).unwrap();
    let zero = sign_ca_checkpoint(&keys.ca_key, 0, &text);
    let zero_note = Note::new(ca_note.text(), &[zero]).unwrap();
    let body = serialize_add_checkpoint_request(TREE, &[], &zero_note).unwrap();
    let (status, _, _) = send(&submit, post("/mtc/mirror/add-checkpoint", None, body)).await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    assert_eq!(
        fs::read(public_dir.join("pending-checkpoint")).unwrap(),
        pending
    );

    // Neither is accepted as the reference checkpoint for a subtree signature.
    let whole = Subtree::new(0, TREE).unwrap();
    let reader = MapReader { hashes: &hashes };
    let proof = subtree_consistency_proof(TREE, &whole, &reader).unwrap();
    let extended_reference = Note::new(&extended.to_bytes(), &mirror_sigs).unwrap();
    let body = serialize_sign_subtree_request(0, TREE, &root, &proof, &extended_reference).unwrap();
    let (status, _, _) = send(&submit, post("/mtc/mirror/sign-subtree", None, body)).await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    let reference = Note::new(ca_note.text(), &mirror_sigs).unwrap();
    let body = serialize_sign_subtree_request(0, TREE, &root, &proof, &reference).unwrap();
    let (status, _, body) = send(&submit, post("/mtc/mirror/sign-subtree", None, body)).await;
    assert_eq!(status, StatusCode::OK);
    let subtree_signature = parse_sign_subtree_response(&body).unwrap();
    let as_checkpoint = NoteSignature::new(
        mirror_sigs[0].name().clone(),
        mirror_sigs[0].id(),
        checkpoint_cosignature(0, &subtree_signature),
    );
    let reference = Note::new(ca_note.text(), &[as_checkpoint]).unwrap();
    let body = serialize_sign_subtree_request(0, TREE, &root, &proof, &reference).unwrap();
    let (status, _, _) = send(&submit, post("/mtc/mirror/sign-subtree", None, body)).await;
    assert_eq!(status, StatusCode::FORBIDDEN);

    // Files an older version stored are refused until the lines are removed.
    drop((submit, handle));
    let add_line = |note: &[u8]| {
        String::from_utf8(note.to_vec())
            .unwrap()
            .replacen("\n\n", "\nadded later\n\n", 1)
    };
    for (file, original) in [("checkpoint", &published), ("pending-checkpoint", &pending)] {
        fs::write(public_dir.join(file), add_line(original)).unwrap();
        assert!(matches!(
            open_mirror(&public_dir, &ticket_key, &keys),
            Err(MirrorError::Corrupt(message)) if message.contains("unsigned lines")
        ));
        fs::write(public_dir.join(file), original).unwrap();
    }
    fs::write(public_dir.join("pending-checkpoint"), zero_note.to_bytes()).unwrap();
    assert!(matches!(
        open_mirror(&public_dir, &ticket_key, &keys),
        Err(MirrorError::Corrupt("pending CA signature"))
    ));
    fs::write(public_dir.join("pending-checkpoint"), &pending).unwrap();
    open_mirror(&public_dir, &ticket_key, &keys).unwrap();
}

#[tokio::test]
async fn ticket_newer_than_a_restored_mirror_needs_the_checkpoint_again() {
    let keys = test_keys();
    let (entries, _, hashes) = build_log(20);
    let reader = MapReader { hashes: &hashes };
    let root_dir = tempfile::tempdir().unwrap();
    let live = root_dir.path().join("live");
    let restored = root_dir.path().join("restored");
    let ticket_key = root_dir.path().join("private/ticket.key");
    let handle = open_mirror(&live, &ticket_key, &keys).unwrap();
    let submit = handle.submission_router();
    push_tree_with_ca(
        &submit,
        &keys.ca_key,
        &entries,
        &hashes,
        0,
        10,
        CA_TIMESTAMP_SECS,
    )
    .await;
    copy_dir(&live, &restored);

    // The CA submits a larger checkpoint and gets a ticket for it.
    let root = tree_hash(20, &reader).unwrap();
    let text = CheckpointText::new(keys.identity.log_origin(), 20, root, &[]).unwrap();
    let signature = sign_ca_checkpoint(&keys.ca_key, CA_TIMESTAMP_SECS + 10, &text);
    let note = Note::new(&text.to_bytes(), &[signature]).unwrap();
    let proof = consistency_proof(20, 10, &reader).unwrap();
    let add_checkpoint = serialize_add_checkpoint_request(10, &proof, &note).unwrap();
    let (status, _, _) = send(
        &submit,
        post("/mtc/mirror/add-checkpoint", None, add_checkpoint.clone()),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let packages: Vec<_> = package_ranges(10, 20)
        .map(|(start, end)| package_for(&entries, 20, start, end, &reader))
        .collect();
    let add_entries = |ticket: &[u8]| {
        post(
            "/mtc/mirror/add-entries",
            Some("application/octet-stream"),
            upload_for(10, 20, ticket, &packages),
        )
    };
    // Starting past the stored entries asks the mirror where to resume.
    let ahead = post(
        "/mtc/mirror/add-entries",
        Some("application/octet-stream"),
        upload_for(11, 20, &[], &[]),
    );
    let (status, _, info) = send(&submit, ahead).await;
    assert_eq!(status, StatusCode::CONFLICT);
    let ticket = MirrorInfo::parse(&info).unwrap().ticket;
    drop((submit, handle));

    // The restored mirror doesn't know that checkpoint, so the ticket isn't enough.
    let handle = open_mirror(&restored, &ticket_key, &keys).unwrap();
    let submit = handle.submission_router();
    let (status, _, info) = send(&submit, add_entries(&ticket)).await;
    assert_eq!(status, StatusCode::CONFLICT);
    assert_eq!(MirrorInfo::parse(&info).unwrap().tree_size, 10);
    assert_eq!(handle.gauges().committed_tree_size, 10);

    // With the checkpoint submitted again it continues, and it can restart.
    let (status, _, _) = send(
        &submit,
        post("/mtc/mirror/add-checkpoint", None, add_checkpoint),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let (status, _, _) = send(&submit, add_entries(&ticket)).await;
    assert_eq!(status, StatusCode::OK);
    drop((submit, handle));
    let handle = open_mirror(&restored, &ticket_key, &keys).unwrap();
    assert_eq!(handle.gauges().committed_tree_size, 20);
}

fn test_der_tlv(tag: u8, value: &[u8]) -> Vec<u8> {
    let mut out = vec![tag];
    if value.len() < 0x80 {
        out.push(u8::try_from(value.len()).unwrap());
    } else if value.len() <= 0xff {
        out.push(0x81);
        out.push(u8::try_from(value.len()).unwrap());
    } else {
        out.push(0x82);
        out.extend_from_slice(&u16::try_from(value.len()).unwrap().to_be_bytes());
    }
    out.extend_from_slice(value);
    out
}

fn build_test_cert_der_with_raw_exts(
    version_override: Option<&[u8]>,
    alg_id: &[u8],
    spki_der: &[u8],
    raw_exts: &[u8],
    sig_unused_bits: u8,
    sign_fn: impl FnOnce(&[u8]) -> Vec<u8>,
) -> Vec<u8> {
    let dn = test_der_tlv(
        0x30,
        &test_der_tlv(
            0x31,
            &test_der_tlv(
                0x30,
                &[
                    0x06, 0x03, 0x55, 0x04, 0x03, 0x0C, 0x09, b't', b'e', b's', b't', b'-', b'c',
                    b'e', b'r', b't',
                ],
            ),
        ),
    );
    let mut validity_inner = test_der_tlv(0x17, b"250101000000Z");
    validity_inner.extend_from_slice(&test_der_tlv(0x17, b"350101000000Z"));
    let validity = test_der_tlv(0x30, &validity_inner);

    let mut tbs_inner = Vec::new();
    if let Some(ver) = version_override {
        tbs_inner.extend_from_slice(ver);
    } else {
        tbs_inner.extend_from_slice(&test_der_tlv(0xA0, &[0x02, 0x01, 0x02]));
    }
    tbs_inner.extend_from_slice(&[0x02, 0x01, 0x01]);
    tbs_inner.extend_from_slice(alg_id);
    tbs_inner.extend_from_slice(&dn);
    tbs_inner.extend_from_slice(&validity);
    tbs_inner.extend_from_slice(&dn);
    tbs_inner.extend_from_slice(spki_der);
    if !raw_exts.is_empty() {
        tbs_inner.extend_from_slice(&test_der_tlv(0xA3, &test_der_tlv(0x30, raw_exts)));
    }
    let tbs = test_der_tlv(0x30, &tbs_inner);
    let sig = sign_fn(&tbs);
    let mut sig_bits = Vec::with_capacity(1 + sig.len());
    sig_bits.push(sig_unused_bits);
    sig_bits.extend_from_slice(&sig);
    let mut cert_inner = Vec::new();
    cert_inner.extend_from_slice(&tbs);
    cert_inner.extend_from_slice(alg_id);
    cert_inner.extend_from_slice(&test_der_tlv(0x03, &sig_bits));
    test_der_tlv(0x30, &cert_inner)
}

fn build_test_cert_der(
    alg_id: &[u8],
    spki_der: &[u8],
    is_ca: Option<bool>,
    eku_oids: Option<&[&[u8]]>,
    sign_fn: impl FnOnce(&[u8]) -> Vec<u8>,
) -> Vec<u8> {
    let mut exts = Vec::new();
    if let Some(ca) = is_ca {
        let bc_val = if ca {
            test_der_tlv(0x30, &[0x01, 0x01, 0xFF])
        } else {
            test_der_tlv(0x30, &[])
        };
        exts.extend_from_slice(&test_der_tlv(
            0x30,
            &[
                test_der_tlv(0x06, &[0x55, 0x1D, 0x13]),
                vec![0x01, 0x01, 0xFF],
                test_der_tlv(0x04, &bc_val),
            ]
            .concat(),
        ));
    }
    if let Some(oids) = eku_oids {
        let mut inner = Vec::new();
        for oid in oids {
            inner.extend_from_slice(&test_der_tlv(0x06, oid));
        }
        exts.extend_from_slice(&test_der_tlv(
            0x30,
            &[
                test_der_tlv(0x06, &[0x55, 0x1D, 0x25]),
                test_der_tlv(0x04, &test_der_tlv(0x30, &inner)),
            ]
            .concat(),
        ));
    }
    build_test_cert_der_with_raw_exts(None, alg_id, spki_der, &exts, 0x00, sign_fn)
}

#[test]
fn load_root_store_and_validate_ca_root_enforce_canonical_mldsa_ca_and_eku() {
    use crate::keys::{pem_encode, validate_ca_root_cert};
    use crate::pqtls::load_root_store;
    use aws_lc_rs::rand::SystemRandom;
    use aws_lc_rs::signature::{ECDSA_P256_SHA256_ASN1_SIGNING, EcdsaKeyPair, KeyPair as _};

    const OID_SERVER_AUTH: &[u8] = &[0x2B, 0x06, 0x01, 0x05, 0x05, 0x07, 0x03, 0x01];
    const OID_CLIENT_AUTH: &[u8] = &[0x2B, 0x06, 0x01, 0x05, 0x05, 0x07, 0x03, 0x02];
    const OID_ANY_EKU: &[u8] = &[0x55, 0x1D, 0x25, 0x00];

    let dir = tempfile::tempdir().unwrap();

    // 1. Valid ML-DSA-44 / 65 / 87 CA:TRUE roots succeed in load_root_store.
    let mut valid_bundle = String::new();
    for level in [MlDsaLevel::L44, MlDsaLevel::L65, MlDsaLevel::L87] {
        let key = MlDsaKey::generate(level).unwrap();
        let der = build_test_cert_der(
            &key.level().algorithm_identifier_der(),
            &key.public_key().spki_der(),
            Some(true),
            None,
            |tbs| key.sign(tbs).unwrap(),
        );
        valid_bundle.push_str(&pem_encode("CERTIFICATE", &der));
    }
    let valid_path = dir.path().join("valid-roots.pem");
    fs::write(&valid_path, &valid_bundle).unwrap();
    assert!(load_root_store(&valid_path).is_ok());

    // 2. Classical ECDSA P-256 CA root is rejected by load_root_store.
    let rng = SystemRandom::new();
    let ecdsa_pkcs8 = EcdsaKeyPair::generate_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, &rng).unwrap();
    let ecdsa =
        EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, ecdsa_pkcs8.as_ref()).unwrap();
    let ecdsa_alg = test_der_tlv(
        0x30,
        &[
            test_der_tlv(0x06, &[0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x02, 0x01]),
            test_der_tlv(0x06, &[0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x03, 0x01, 0x07]),
        ]
        .concat(),
    );
    let mut ecdsa_pub_bits = vec![0x00];
    ecdsa_pub_bits.extend_from_slice(ecdsa.public_key().as_ref());
    let ecdsa_spki = test_der_tlv(
        0x30,
        &[ecdsa_alg, test_der_tlv(0x03, &ecdsa_pub_bits)].concat(),
    );
    let ecdsa_sig_alg = test_der_tlv(
        0x30,
        &test_der_tlv(0x06, &[0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x04, 0x03, 0x02]),
    );
    let ecdsa_der = build_test_cert_der(&ecdsa_sig_alg, &ecdsa_spki, Some(true), None, |tbs| {
        ecdsa.sign(&rng, tbs).unwrap().as_ref().to_vec()
    });
    let ecdsa_pem = pem_encode("CERTIFICATE", &ecdsa_der);
    let classical_path = dir.path().join("classical-root.pem");
    fs::write(&classical_path, &ecdsa_pem).unwrap();
    assert!(
        load_root_store(&classical_path).is_err(),
        "classical ECDSA root must be rejected"
    );

    // 3. Mixed [ML-DSA CA root, classical ECDSA root] bundle is rejected.
    let mixed_path = dir.path().join("mixed-roots.pem");
    fs::write(&mixed_path, format!("{valid_bundle}{ecdsa_pem}")).unwrap();
    assert!(
        load_root_store(&mixed_path).is_err(),
        "mixed ML-DSA + classical root bundle must be rejected"
    );

    // 4. Malformed DER / SPKI is rejected.
    let bad_der_path = dir.path().join("malformed.pem");
    fs::write(
        &bad_der_path,
        pem_encode("CERTIFICATE", &[0x30, 0x03, 0x02, 0x01, 0x00]),
    )
    .unwrap();
    assert!(load_root_store(&bad_der_path).is_err());

    // 5. CA:FALSE ML-DSA leaf cert passed as root is rejected.
    let leaf_key = MlDsaKey::generate(MlDsaLevel::L65).unwrap();
    let leaf_der = build_test_cert_der(
        &leaf_key.level().algorithm_identifier_der(),
        &leaf_key.public_key().spki_der(),
        Some(false),
        None,
        |tbs| leaf_key.sign(tbs).unwrap(),
    );
    let leaf_as_root_path = dir.path().join("leaf-as-root.pem");
    fs::write(&leaf_as_root_path, pem_encode("CERTIFICATE", &leaf_der)).unwrap();
    assert!(
        load_root_store(&leaf_as_root_path).is_err(),
        "CA:FALSE leaf cert must not be accepted as trust root"
    );

    // 6. Strict canonical X.509 v3 DER & EKU regressions on validate_ca_root_cert:
    let ca_key = MlDsaKey::generate(MlDsaLevel::L87).unwrap();
    let alg = ca_key.level().algorithm_identifier_der();
    let spki = ca_key.public_key().spki_der();
    let bc_true_ext = test_der_tlv(
        0x30,
        &[
            test_der_tlv(0x06, &[0x55, 0x1D, 0x13]),
            vec![0x01, 0x01, 0xFF],
            test_der_tlv(0x04, &test_der_tlv(0x30, &[0x01, 0x01, 0xFF])),
        ]
        .concat(),
    );

    // 6a. Non-v3 version rejected.
    let v2_cert = build_test_cert_der_with_raw_exts(
        Some(&test_der_tlv(0xA0, &[0x02, 0x01, 0x01])),
        &alg,
        &spki,
        &bc_true_ext,
        0x00,
        |tbs| ca_key.sign(tbs).unwrap(),
    );
    assert!(validate_ca_root_cert(&v2_cert, false).is_err());

    // 6b. Non-zero unused bits in outer signatureValue BIT STRING rejected.
    let bad_sig_bits =
        build_test_cert_der_with_raw_exts(None, &alg, &spki, &bc_true_ext, 0x01, |tbs| {
            ca_key.sign(tbs).unwrap()
        });
    assert!(validate_ca_root_cert(&bad_sig_bits, false).is_err());

    // 6c. Non-canonical critical BOOLEAN (0x01 instead of 0xFF) rejected.
    let bad_crit_ext = test_der_tlv(
        0x30,
        &[
            test_der_tlv(0x06, &[0x55, 0x1D, 0x13]),
            vec![0x01, 0x01, 0x01],
            test_der_tlv(0x04, &test_der_tlv(0x30, &[0x01, 0x01, 0xFF])),
        ]
        .concat(),
    );
    let bad_crit_cert =
        build_test_cert_der_with_raw_exts(None, &alg, &spki, &bad_crit_ext, 0x00, |tbs| {
            ca_key.sign(tbs).unwrap()
        });
    assert!(validate_ca_root_cert(&bad_crit_cert, false).is_err());

    // 6d. Negative pathLenConstraint rejected.
    let neg_pathlen_ext = test_der_tlv(
        0x30,
        &[
            test_der_tlv(0x06, &[0x55, 0x1D, 0x13]),
            vec![0x01, 0x01, 0xFF],
            test_der_tlv(
                0x04,
                &test_der_tlv(0x30, &[0x01, 0x01, 0xFF, 0x02, 0x01, 0xFF]),
            ),
        ]
        .concat(),
    );
    let neg_pathlen_cert =
        build_test_cert_der_with_raw_exts(None, &alg, &spki, &neg_pathlen_ext, 0x00, |tbs| {
            ca_key.sign(tbs).unwrap()
        });
    assert!(validate_ca_root_cert(&neg_pathlen_cert, false).is_err());

    // 6d2. A canonical zero pathLenConstraint, as arkavo-mtc-ctl roots carry, is accepted.
    let zero_pathlen_ext = test_der_tlv(
        0x30,
        &[
            test_der_tlv(0x06, &[0x55, 0x1D, 0x13]),
            vec![0x01, 0x01, 0xFF],
            test_der_tlv(
                0x04,
                &test_der_tlv(0x30, &[0x01, 0x01, 0xFF, 0x02, 0x01, 0x00]),
            ),
        ]
        .concat(),
    );
    let zero_pathlen_cert =
        build_test_cert_der_with_raw_exts(None, &alg, &spki, &zero_pathlen_ext, 0x00, |tbs| {
            ca_key.sign(tbs).unwrap()
        });
    assert_eq!(
        validate_ca_root_cert(&zero_pathlen_cert, true).unwrap(),
        spki
    );

    // 6e. Duplicate BasicConstraints rejected.
    let dup_bc_exts = [bc_true_ext.clone(), bc_true_ext.clone()].concat();
    let dup_bc_cert =
        build_test_cert_der_with_raw_exts(None, &alg, &spki, &dup_bc_exts, 0x00, |tbs| {
            ca_key.sign(tbs).unwrap()
        });
    assert!(validate_ca_root_cert(&dup_bc_cert, false).is_err());

    // 6f. Empty EKU SEQUENCE rejected unconditionally (even when client_auth check is false).
    let empty_eku_cert = build_test_cert_der(&alg, &spki, Some(true), Some(&[]), |tbs| {
        ca_key.sign(tbs).unwrap()
    });
    assert!(validate_ca_root_cert(&empty_eku_cert, false).is_err());

    // 6g. Duplicate EKU extension rejected.
    let eku_client_ext = test_der_tlv(
        0x30,
        &[
            test_der_tlv(0x06, &[0x55, 0x1D, 0x25]),
            test_der_tlv(
                0x04,
                &test_der_tlv(0x30, &test_der_tlv(0x06, OID_CLIENT_AUTH)),
            ),
        ]
        .concat(),
    );
    let dup_eku_exts = [bc_true_ext, eku_client_ext.clone(), eku_client_ext].concat();
    let dup_eku_cert =
        build_test_cert_der_with_raw_exts(None, &alg, &spki, &dup_eku_exts, 0x00, |tbs| {
            ca_key.sign(tbs).unwrap()
        });
    assert!(validate_ca_root_cert(&dup_eku_cert, true).is_err());

    // 6h. Combined [clientAuth, serverAuth] and [clientAuth, anyExtendedKeyUsage] rejected for client-auth roots.
    let dual_eku = build_test_cert_der(
        &alg,
        &spki,
        Some(true),
        Some(&[OID_CLIENT_AUTH, OID_SERVER_AUTH]),
        |tbs| ca_key.sign(tbs).unwrap(),
    );
    assert!(validate_ca_root_cert(&dual_eku, true).is_err());
    let any_eku = build_test_cert_der(
        &alg,
        &spki,
        Some(true),
        Some(&[OID_CLIENT_AUTH, OID_ANY_EKU]),
        |tbs| ca_key.sign(tbs).unwrap(),
    );
    assert!(validate_ca_root_cert(&any_eku, true).is_err());
}

#[cfg(unix)]
#[test]
fn load_server_tls_detailed_enforces_client_auth_eku_and_validates_intermediates() {
    use crate::keys::pem_encode;
    use crate::pqtls::load_server_tls_detailed;

    const OID_SERVER_AUTH: &[u8] = &[0x2B, 0x06, 0x01, 0x05, 0x05, 0x07, 0x03, 0x01];
    const OID_CLIENT_AUTH: &[u8] = &[0x2B, 0x06, 0x01, 0x05, 0x05, 0x07, 0x03, 0x02];

    let dir = tempfile::tempdir().unwrap();
    let srv_key = MlDsaKey::generate(MlDsaLevel::L65).unwrap();
    let srv_cert_der = build_test_cert_der(
        &srv_key.level().algorithm_identifier_der(),
        &srv_key.public_key().spki_der(),
        Some(false),
        None,
        |tbs| srv_key.sign(tbs).unwrap(),
    );
    let srv_cert_pem = pem_encode("CERTIFICATE", &srv_cert_der);
    let srv_cert_path = dir.path().join("submit.pem");
    let srv_key_path = dir.path().join("submit.key");
    fs::write(&srv_cert_path, &srv_cert_pem).unwrap();
    srv_key.write_pem_file(&srv_key_path).unwrap();

    // 1. serverAuth-only and dual [clientAuth, serverAuth] roots are rejected as submit client-auth root.
    for (name, ekus) in [
        ("server-only", &[OID_SERVER_AUTH][..]),
        ("dual", &[OID_CLIENT_AUTH, OID_SERVER_AUTH][..]),
    ] {
        let root_key = MlDsaKey::generate(MlDsaLevel::L87).unwrap();
        let root_der = build_test_cert_der(
            &root_key.level().algorithm_identifier_der(),
            &root_key.public_key().spki_der(),
            Some(true),
            Some(ekus),
            |tbs| root_key.sign(tbs).unwrap(),
        );
        let root_path = dir.path().join(format!("{name}-root.pem"));
        fs::write(&root_path, pem_encode("CERTIFICATE", &root_der)).unwrap();
        assert!(
            load_server_tls_detailed(&srv_cert_path, &srv_key_path, Some(&root_path)).is_err(),
            "{name} root must be rejected as submit client-auth root"
        );
    }

    // 2. clientAuth-only ML-DSA CA root + valid ML-DSA CA:TRUE intermediate succeeds
    //    and reports leaf, intermediate, and client-auth root SPKIs from one load.
    let client_root_key = MlDsaKey::generate(MlDsaLevel::L87).unwrap();
    let client_root_der = build_test_cert_der(
        &client_root_key.level().algorithm_identifier_der(),
        &client_root_key.public_key().spki_der(),
        Some(true),
        Some(&[OID_CLIENT_AUTH]),
        |tbs| client_root_key.sign(tbs).unwrap(),
    );
    let client_root_path = dir.path().join("client-root.pem");
    fs::write(
        &client_root_path,
        pem_encode("CERTIFICATE", &client_root_der),
    )
    .unwrap();

    let inter_key = MlDsaKey::generate(MlDsaLevel::L87).unwrap();
    let inter_der = build_test_cert_der(
        &inter_key.level().algorithm_identifier_der(),
        &inter_key.public_key().spki_der(),
        Some(true),
        None,
        |tbs| inter_key.sign(tbs).unwrap(),
    );
    let chain_path = dir.path().join("submit-chain.pem");
    fs::write(
        &chain_path,
        format!("{srv_cert_pem}{}", pem_encode("CERTIFICATE", &inter_der)),
    )
    .unwrap();
    let loaded = load_server_tls_detailed(&chain_path, &srv_key_path, Some(&client_root_path))
        .expect("valid leaf + ML-DSA CA:TRUE intermediate + clientAuth root must succeed");
    assert_eq!(loaded.leaf_spki, srv_key.public_key().spki_der());
    assert_eq!(
        loaded.extra_chain_spkis,
        vec![inter_key.public_key().spki_der()]
    );
    assert_eq!(
        loaded.client_auth_root_spkis,
        vec![client_root_key.public_key().spki_der()]
    );

    // 3. CA:FALSE intermediate in server chain fails closed with contextual error.
    let bad_inter_der = build_test_cert_der(
        &inter_key.level().algorithm_identifier_der(),
        &inter_key.public_key().spki_der(),
        Some(false),
        None,
        |tbs| inter_key.sign(tbs).unwrap(),
    );
    let bad_chain_path = dir.path().join("bad-submit-chain.pem");
    fs::write(
        &bad_chain_path,
        format!(
            "{srv_cert_pem}{}",
            pem_encode("CERTIFICATE", &bad_inter_der)
        ),
    )
    .unwrap();
    let err = load_server_tls_detailed(&bad_chain_path, &srv_key_path, Some(&client_root_path))
        .err()
        .expect("CA:FALSE intermediate must fail closed")
        .to_string();
    assert!(
        err.contains("intermediate certificate[1]"),
        "error should identify bundle and intermediate index: {err}"
    );
}

#[test]
fn mirror_lock_refuses_non_regular_directory_path() {
    let keys = test_keys();
    let root_dir = tempfile::tempdir().unwrap();
    let public_dir = root_dir.path().join("public");
    let ticket_key = root_dir.path().join("private/ticket.key");
    fs::create_dir_all(public_dir.join("mirror.lock")).unwrap();
    assert!(matches!(
        MirrorHandle::open(
            &public_dir,
            &ticket_key,
            keys.identity,
            keys.mirror_signer,
            vec![keys.ca_key.public_key().clone()],
            None,
        ),
        Err(MirrorError::Io(_))
    ));
}

/// A FIFO opens successfully with `O_RDWR | O_NONBLOCK`, so only the explicit
/// regular-file check can refuse it (a directory already fails in `open`).
#[cfg(unix)]
#[test]
fn mirror_lock_refuses_fifo_by_file_type() {
    let dir = tempfile::tempdir().unwrap();
    let status = std::process::Command::new("/usr/bin/mkfifo")
        .args(["-m", "600"])
        .arg(dir.path().join("mirror.lock"))
        .status()
        .unwrap();
    assert!(status.success());
    let err = crate::durable::lock_mirror_dir(dir.path()).unwrap_err();
    assert!(
        matches!(&err, MirrorError::Io(io) if io.kind() == std::io::ErrorKind::InvalidInput),
        "{err:?}"
    );
}

/// The hand-written DER walk must never panic, must refuse every truncation, and
/// must read the same public key as webpki. The SPKI distinctness checks use this
/// walk while TLS verification uses webpki, so a disagreement would bypass them.
#[test]
fn validate_ca_root_cert_survives_mutation_and_agrees_with_webpki() {
    use crate::keys::validate_ca_root_cert;

    const OID_CLIENT_AUTH: &[u8] = &[0x2B, 0x06, 0x01, 0x05, 0x05, 0x07, 0x03, 0x02];
    let key = MlDsaKey::generate(MlDsaLevel::L87).unwrap();
    let cert = build_test_cert_der(
        &key.level().algorithm_identifier_der(),
        &key.public_key().spki_der(),
        Some(true),
        Some(&[OID_CLIENT_AUTH]),
        |tbs| key.sign(tbs).unwrap(),
    );
    assert!(validate_ca_root_cert(&cert, true).is_ok());
    for len in 0..cert.len() {
        assert!(
            validate_ca_root_cert(&cert[..len], true).is_err(),
            "truncated to {len} bytes"
        );
    }

    let mut compared = 0usize;
    for at in 0..cert.len() {
        for flip in [0x01u8, 0x80, 0xFF] {
            let mut mutated = cert.clone();
            mutated[at] ^= flip;
            let Ok(spki) = validate_ca_root_cert(&mutated, true) else {
                continue;
            };
            let mut roots = rustls::RootCertStore::empty();
            if roots.add(mutated.into()).is_err() {
                continue;
            }
            // webpki keeps the SPKI contents without the outer SEQUENCE header.
            assert!(
                spki.ends_with(roots.roots[0].subject_public_key_info.as_ref()),
                "byte {at} ^ {flip:#04x}: SPKI differs from webpki"
            );
            compared += 1;
        }
    }
    assert!(compared > 0);
}

#[test]
fn validate_ca_root_cert_checks_signature_algorithm_key_usage_and_duplicates() {
    use crate::keys::validate_ca_root_cert;

    let key = MlDsaKey::generate(MlDsaLevel::L87).unwrap();
    let alg = key.level().algorithm_identifier_der();
    let spki = key.public_key().spki_der();
    let ext = |oid_last: u8, value: &[u8]| {
        test_der_tlv(
            0x30,
            &[
                test_der_tlv(0x06, &[0x55, 0x1D, oid_last]),
                vec![0x01, 0x01, 0xFF],
                test_der_tlv(0x04, value),
            ]
            .concat(),
        )
    };
    let bc = ext(0x13, &[0x30, 0x03, 0x01, 0x01, 0xFF]);
    let build = |exts: &[Vec<u8>]| {
        build_test_cert_der_with_raw_exts(None, &alg, &spki, &exts.concat(), 0x00, |tbs| {
            key.sign(tbs).unwrap()
        })
    };
    let refusal = |cert: &[u8]| validate_ca_root_cert(cert, true).unwrap_err().to_string();

    // KeyUsage: keyCertSign | cRLSign (as arkavo-mtc-ctl issues), then without keyCertSign.
    let cert_sign = ext(0x0F, &[0x03, 0x02, 0x01, 0x06]);
    let good = build(&[bc.clone(), cert_sign.clone()]);
    assert_eq!(validate_ca_root_cert(&good, true).unwrap(), spki);
    for usage in [[0x03, 0x02, 0x07, 0x80], [0x03, 0x02, 0x01, 0x02]] {
        let err = refusal(&build(&[bc.clone(), ext(0x0F, &usage)]));
        assert!(err.contains("keyCertSign"), "{err}");
    }
    let err = refusal(&build(&[bc.clone(), cert_sign.clone(), cert_sign]));
    assert!(err.contains("duplicate X.509 extension"), "{err}");

    // A different signature algorithm outside TBSCertificate (last arc of its OID).
    let mut outer_differs = good;
    let sig_bit_string = 4 + 1 + key.level().signature_len();
    let arc = outer_differs.len() - sig_bit_string - 1;
    outer_differs[arc] ^= 0x01;
    let err = refusal(&outer_differs);
    assert!(err.contains("signature algorithms differ"), "{err}");

    // An ML-DSA key certified by a classical signature, then a signature of the wrong size.
    let ecdsa_with_sha256 = [
        0x30, 0x0A, 0x06, 0x08, 0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x04, 0x03, 0x02,
    ];
    let classical = build_test_cert_der(&ecdsa_with_sha256, &spki, Some(true), None, |_| {
        vec![0x30; 70]
    });
    let err = refusal(&classical);
    assert!(err.contains("must be signed with ML-DSA"), "{err}");
    let short = build_test_cert_der(&alg, &spki, Some(true), None, |_| vec![0x42]);
    let err = refusal(&short);
    assert!(err.contains("signatureValue length"), "{err}");
}

#[test]
fn server_chain_signed_by_a_client_auth_root_is_refused() {
    use crate::pqtls::verify_chain_not_signed_by_client_auth_roots;

    let root = MlDsaKey::generate(MlDsaLevel::L87).unwrap();
    let other = MlDsaKey::generate(MlDsaLevel::L87).unwrap();
    let leaf = MlDsaKey::generate(MlDsaLevel::L65).unwrap();
    let chain = [build_test_cert_der(
        &root.level().algorithm_identifier_der(),
        &leaf.public_key().spki_der(),
        Some(false),
        None,
        |tbs| root.sign(tbs).unwrap(),
    )
    .into()];
    let spki = |key: &MlDsaKey| key.public_key().spki_der();
    assert!(verify_chain_not_signed_by_client_auth_roots(&chain, &[]).is_ok());
    assert!(verify_chain_not_signed_by_client_auth_roots(&chain, &[spki(&other)]).is_ok());
    let err = verify_chain_not_signed_by_client_auth_roots(&chain, &[spki(&other), spki(&root)])
        .unwrap_err()
        .to_string();
    assert!(err.contains("dedicated to clients"), "{err}");
}
