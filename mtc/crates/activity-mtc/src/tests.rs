#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use crate::config::{ConfigError, MirrorFileConfig};
use crate::keys::{
    KeyError, MlDsaKey, MlDsaLevel, MlDsaPublicKey, SubtreeV1Verifier, write_private_file,
};
use crate::signer::{
    CommandKmsUnwrapper, EnvelopeSealedSigner, FileKekUnwrapper, KmsEnvelopeConfig,
    MAX_PBKDF2_ITERATIONS, MIN_PBKDF2_ITERATIONS, MockPkcs11Session, Pkcs11Signer, Signer,
    SignerBackend, SignerConfig, SignerError, SignerRole, SoftwareSigner, open_signer,
    require_distinct_spkis, seal_key_with_kms_dek, seal_key_with_passphrase, wrap_dek_with_kek,
    write_envelope_file,
};
use crate::tree::{self, MapReader};
use crate::{
    CA_COSIGNER_NAME, LOG_ORIGIN, MIRROR_COSIGNER_NAME, MirrorError, MirrorHandle, origin_hash,
};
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

/// Signs a `subtree/v1` checkpoint note using `aws-lc-rs` (`arkavo-ca` signing path).
fn sign_ca_checkpoint(
    ca_key: &MlDsaKey,
    timestamp_secs: u64,
    text: &CheckpointText,
) -> NoteSignature {
    let name = KeyName::new(CA_COSIGNER_NAME.to_owned()).unwrap();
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

struct TestKeys {
    ca_key: MlDsaKey,
    ca_verifier: SubtreeV1Verifier,
    mirror_signer: Arc<dyn Signer>,
    mirror_public: MlDsaPublicKey,
    mirror_verifier: SubtreeV1Verifier,
    mirror_azul_verifier: SubtreeV1NoteVerifier,
}

fn test_keys() -> TestKeys {
    let ca_key = MlDsaKey::from_seed(MlDsaLevel::L44, &[1u8; 32]).unwrap();
    let mirror_key = MlDsaKey::from_seed(MlDsaLevel::L44, &[2u8; 32]).unwrap();
    let mirror_public = mirror_key.public_key().clone();
    let ca_name = KeyName::new(CA_COSIGNER_NAME.to_owned()).unwrap();
    let mirror_name = KeyName::new(MIRROR_COSIGNER_NAME.to_owned()).unwrap();

    let encoded_mirror_vk = EncodedVerifyingKey::<MlDsa44>::try_from(mirror_public.raw()).unwrap();
    let mirror_azul_verifier = SubtreeV1NoteVerifier::new(
        mirror_name.clone(),
        VerifyingKey::decode(&encoded_mirror_vk),
    );

    let mirror_signer: Arc<dyn Signer> =
        Arc::new(SoftwareSigner::from_key(SignerRole::MirrorCosigner, mirror_key).unwrap());

    TestKeys {
        ca_verifier: SubtreeV1Verifier::new(ca_name, ca_key.public_key().clone()).unwrap(),
        ca_key,
        mirror_signer,
        mirror_verifier: SubtreeV1Verifier::new(mirror_name, mirror_public.clone()).unwrap(),
        mirror_public,
        mirror_azul_verifier,
    }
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

fn upload_for(start: u64, end: u64, ticket: &[u8], packages: &[EntryPackage]) -> Vec<u8> {
    let mut body = Vec::new();
    AddEntriesRequestHeader {
        log_origin: LOG_ORIGIN.to_owned(),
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

async fn push_tree_with_ca(
    app: &axum::Router,
    ca_key: &MlDsaKey,
    entries: &[Vec<u8>],
    hashes: &HashMap<u64, Hash>,
    old_size: u64,
    new_size: u64,
    timestamp_secs: u64,
) -> (Note, Vec<NoteSignature>) {
    let reader = MapReader { hashes };
    let root = tree_hash(new_size, &reader).unwrap();
    let text = CheckpointText::new(LOG_ORIGIN, new_size, root, &[]).unwrap();
    let ca_sig = sign_ca_checkpoint(ca_key, timestamp_secs, &text);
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
            upload_for(old_size, new_size, &[], &packages),
        ),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "add-entries {old_size}->{new_size}");
    let mirror_sigs = parse_add_checkpoint_response(&body).unwrap();
    assert_eq!(mirror_sigs.len(), 1);
    (ca_note, mirror_sigs)
}

#[tokio::test]
#[allow(clippy::too_many_lines)]
async fn handshake_cosigns_after_entries_and_serves_both_signatures() {
    let keys = test_keys();
    let (entries, root, hashes) = build_log(TREE);
    let reader = MapReader { hashes: &hashes };
    let text = CheckpointText::new(LOG_ORIGIN, TREE, root, &[]).unwrap();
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
        LOG_ORIGIN,
        Arc::clone(&keys.mirror_signer),
        vec![keys.ca_key.public_key().clone()],
    )
    .unwrap();
    let app = handle.router();
    let hash = origin_hash(LOG_ORIGIN);
    let checkpoint = format!("/mtc/{hash}/checkpoint");

    let add_checkpoint = serialize_add_checkpoint_request(0, &[], &ca_note).unwrap();
    let (status, _, body) = send(
        &app,
        post("/mtc/mirror/add-checkpoint", None, add_checkpoint),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert!(body.is_empty());
    let (status, _, _) = send(&app, get(&checkpoint)).await;
    assert_eq!(status, StatusCode::NOT_FOUND);

    let (status, headers, body) = send(
        &app,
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
        &app,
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
    assert_eq!(mirror_sigs[0].name().as_str(), MIRROR_COSIGNER_NAME);
    let mirror_note = Note::new(ca_note.text(), &mirror_sigs).unwrap();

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
    let ca_subtree = serialize_sign_subtree_request(0, TREE, &root, &proof, &ca_note).unwrap();
    let (status, _, _) = send(&app, post("/mtc/mirror/sign-subtree", None, ca_subtree)).await;
    assert_eq!(status, StatusCode::FORBIDDEN);

    let mirror_subtree =
        serialize_sign_subtree_request(0, TREE, &root, &proof, &mirror_note).unwrap();
    let (status, _, body) =
        send(&app, post("/mtc/mirror/sign-subtree", None, mirror_subtree)).await;
    assert_eq!(status, StatusCode::OK);
    let subtree_sig = parse_sign_subtree_response(&body).unwrap();

    // Verify subtree signature via aws-lc-rs verifier, azul verifier, AND mtc-rustls raw verification path.
    assert!(
        keys.mirror_verifier
            .verify_subtree(LOG_ORIGIN, &whole, &root, &subtree_sig)
    );
    assert!(
        keys.mirror_azul_verifier
            .verify_subtree(LOG_ORIGIN, &whole, &root, &subtree_sig)
    );
    let mtc_rustls_msg = build_cosigned_message(
        &KeyName::new(MIRROR_COSIGNER_NAME.to_owned()).unwrap(),
        0,
        LOG_ORIGIN,
        whole.lo(),
        whole.hi(),
        &root,
    );
    UnparsedPublicKey::new(&ML_DSA_44, keys.mirror_public.raw())
        .verify(&mtc_rustls_msg, &subtree_sig)
        .expect("mtc-rustls aws-lc-rs ML-DSA-44 verification must succeed");

    let (status, headers, published) = send(&app, get(&checkpoint)).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(
        headers
            .get(header::CONTENT_TYPE)
            .and_then(|value| value.to_str().ok()),
        Some("text/plain; charset=utf-8")
    );
    let (ca_status, _, ca_published) = send(&app, get("/mtc/ca/32473.1001/1/checkpoint")).await;
    assert_eq!(ca_status, StatusCode::OK);
    assert_eq!(published, ca_published);
    let public = Note::from_bytes(&published).unwrap();
    assert_eq!(public.text(), ca_note.text());
    assert_eq!(public.signatures().len(), 2);
    let ca_list = VerifierList::new(vec![Box::new(keys.ca_verifier.clone())]);
    let mirror_list = VerifierList::new(vec![Box::new(keys.mirror_verifier.clone())]);
    public.verify(&ca_list).unwrap();
    public.verify(&mirror_list).unwrap();

    let (status, _, landmarks) = send(&app, get("/mtc/ca/32473.1001/1/landmarks")).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(landmarks.as_ref(), b"0\n0 0\n");

    let full = TlogTile::new(0, 0, TlogTile::FULL_WIDTH, None).path();
    let partial = TlogTile::new(0, 1, 1, None).path();
    let bundle = TlogTile::new(0, 0, TlogTile::FULL_WIDTH, Some(PathElem::Entries)).path();
    for prefix in [format!("/mtc/{hash}"), "/mtc/ca/32473.1001/1".to_owned()] {
        let (status, _, tile) = send(&app, get(&format!("{prefix}/{full}"))).await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(tile.len(), 256 * 32);
        let (status, _, tile) = send(&app, get(&format!("{prefix}/{partial}"))).await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(tile.len(), 32);
        let (status, _, tile) = send(&app, get(&format!("{prefix}/{bundle}"))).await;
        assert_eq!(status, StatusCode::OK);
        assert!(!tile.is_empty());
    }

    // Public tile directory must never contain ticket.key.
    assert!(!contains_filename_recursive(&public_dir, "ticket.key"));
    assert!(ticket_key_path.exists());

    let reopened = MirrorHandle::open(
        &public_dir,
        &ticket_key_path,
        LOG_ORIGIN,
        Arc::clone(&keys.mirror_signer),
        vec![keys.ca_key.public_key().clone()],
    )
    .unwrap();
    let (status, _, again) = send(&reopened.router(), get(&checkpoint)).await;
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
    let (entries, root, hashes) = build_log(TREE);
    let reader = MapReader { hashes: &hashes };
    let text = CheckpointText::new(LOG_ORIGIN, TREE, root, &[]).unwrap();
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
        LOG_ORIGIN,
        keys.mirror_signer,
        vec![keys.ca_key.public_key().clone()],
    )
    .unwrap();
    let app = handle.router();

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
        LOG_ORIGIN,
        keys.mirror_signer,
        vec![keys.ca_key.public_key().clone()],
    )
    .unwrap();
    let app = handle.router();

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

    let mirror_name = KeyName::new(MIRROR_COSIGNER_NAME.to_owned()).unwrap();
    let subtree = Subtree::new(0, 16).unwrap();
    let hash = Hash([0xAB; 32]);
    let msg = build_cosigned_message(&mirror_name, 0, LOG_ORIGIN, 0, 16, &hash);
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
    assert!(azul_verifier.verify_subtree(LOG_ORIGIN, &subtree, &hash, &sig));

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
    let ca_key = MlDsaKey::generate(MlDsaLevel::L44).unwrap();
    let (entries, root, hashes) = build_log(16);
    let reader = MapReader { hashes: &hashes };
    let root_dir = tempfile::tempdir().unwrap();
    let handle = MirrorHandle::open(
        &root_dir.path().join("public"),
        &root_dir.path().join("private/ticket.key"),
        LOG_ORIGIN,
        Arc::clone(&pkcs11_signer) as Arc<dyn Signer>,
        vec![ca_key.public_key().clone()],
    )
    .unwrap();
    let app = handle.router();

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
        &KeyName::new(MIRROR_COSIGNER_NAME.to_owned()).unwrap(),
        0,
        LOG_ORIGIN,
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
            Path::new("/bin/sh").to_path_buf(),
            vec![
                "-c".to_owned(),
                format!(
                    "test \"$ARKAVO_KMS_KEY_ID\" = \"arn:aws:kms:us-east-1:111122223333:key/abc\" && printf '%s' '{dek_b64}'"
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
        let failing_cmd = CommandKmsUnwrapper::new(
            Path::new("/bin/sh").to_path_buf(),
            vec!["-c".to_owned(), "exit 1".to_owned()],
            true,
        );
        assert!(matches!(
            EnvelopeSealedSigner::open_with_unwrapper(
                SignerRole::MirrorCosigner,
                &kms_env_path,
                &failing_cmd,
            ),
            Err(SignerError::Backend(_))
        ));

        // Hanging helper exceeds timeout and is killed cleanly.
        let hanging_cmd = CommandKmsUnwrapper::new(
            Path::new("/bin/sh").to_path_buf(),
            vec!["-c".to_owned(), "sleep 5".to_owned()],
            true,
        )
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
            Path::new("/bin/sh").to_path_buf(),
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
            Path::new("/bin/sh").to_path_buf(),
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
    let (entries, _, hashes) = build_log(8);
    let handle = MirrorHandle::open(
        &dir.path().join("public"),
        &dir.path().join("private/ticket.key"),
        LOG_ORIGIN,
        Arc::new(signer_kms),
        vec![ca_key.public_key().clone()],
    )
    .unwrap();
    let app = handle.router();
    let (ca_note, mirror_sigs) =
        push_tree_with_ca(&app, &ca_key, &entries, &hashes, 0, 8, CA_TIMESTAMP_SECS).await;
    let mirror_note = Note::new(ca_note.text(), &mirror_sigs).unwrap();
    let mirror_verifier = SubtreeV1Verifier::new(
        KeyName::new(MIRROR_COSIGNER_NAME.to_owned()).unwrap(),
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
    let public_dir = dir.path().join("public");
    let ticket_path = dir.path().join("private/ticket.key");
    let mirror_signer: Arc<dyn Signer> =
        Arc::new(SoftwareSigner::from_key(SignerRole::MirrorCosigner, mirror_key).unwrap());
    let _handle = MirrorHandle::open(
        &public_dir,
        &ticket_path,
        LOG_ORIGIN,
        Arc::clone(&mirror_signer),
        vec![ca_key.public_key().clone()],
    )
    .unwrap();
    let ticket_meta = fs::symlink_metadata(&ticket_path).unwrap();
    assert_eq!(ticket_meta.permissions().mode() & 0o7777, 0o600);
    assert_eq!(ticket_meta.len(), 32);

    fs::set_permissions(&ticket_path, fs::Permissions::from_mode(0o644)).unwrap();
    assert!(matches!(
        MirrorHandle::open(
            &public_dir,
            &ticket_path,
            LOG_ORIGIN,
            Arc::clone(&mirror_signer),
            vec![ca_key.public_key().clone()],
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
            LOG_ORIGIN,
            mirror_signer,
            vec![ca_key.public_key().clone()],
        ),
        Err(MirrorError::Key(KeyError::Permissions(_)))
    ));
}

#[tokio::test]
async fn ticket_key_strictly_separated_from_public_tile_dir() {
    let keys = test_keys();
    let root_dir = tempfile::tempdir().unwrap();
    let public_dir = root_dir.path().join("public");
    let private_dir = root_dir.path().join("private");

    // Direct inside public dir -> refused.
    assert!(matches!(
        MirrorHandle::open(
            &public_dir,
            &public_dir.join("ticket.key"),
            LOG_ORIGIN,
            Arc::clone(&keys.mirror_signer),
            vec![keys.ca_key.public_key().clone()],
        ),
        Err(MirrorError::TicketKeyInPublicDir)
    ));

    // Nested inside public dir -> refused.
    assert!(matches!(
        MirrorHandle::open(
            &public_dir,
            &public_dir.join("sub/ticket.key"),
            LOG_ORIGIN,
            Arc::clone(&keys.mirror_signer),
            vec![keys.ca_key.public_key().clone()],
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
                LOG_ORIGIN,
                Arc::clone(&keys.mirror_signer),
                vec![keys.ca_key.public_key().clone()],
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
            LOG_ORIGIN,
            Arc::clone(&keys.mirror_signer),
            vec![keys.ca_key.public_key().clone()],
        ),
        Err(MirrorError::LegacyTicketKeyInPublicDir)
    ));
    fs::remove_file(&legacy_file).unwrap();

    // Valid separated ticket.key: ticket sealed before restart remains valid after restart!
    let (entries, root, hashes) = build_log(TREE);
    let reader = MapReader { hashes: &hashes };
    let text = CheckpointText::new(LOG_ORIGIN, TREE, root, &[]).unwrap();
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
        LOG_ORIGIN,
        Arc::clone(&keys.mirror_signer),
        vec![keys.ca_key.public_key().clone()],
    )
    .unwrap();
    let app1 = handle1.router();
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
        LOG_ORIGIN,
        Arc::clone(&keys.mirror_signer),
        vec![keys.ca_key.public_key().clone()],
    )
    .unwrap();
    let app2 = handle2.router();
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
    let mirror_key = MlDsaKey::generate(MlDsaLevel::L44).unwrap();
    let ca_key_a = MlDsaKey::generate(MlDsaLevel::L44).unwrap();
    let ca_key_b = MlDsaKey::generate(MlDsaLevel::L44).unwrap();
    let ca_key_c = MlDsaKey::generate(MlDsaLevel::L44).unwrap();

    let mirror_signer: Arc<dyn Signer> =
        Arc::new(SoftwareSigner::from_key(SignerRole::MirrorCosigner, mirror_key).unwrap());
    let ca_name = KeyName::new(CA_COSIGNER_NAME.to_owned()).unwrap();
    let mirror_name = KeyName::new(MIRROR_COSIGNER_NAME.to_owned()).unwrap();
    let verifier_a =
        SubtreeV1Verifier::new(ca_name.clone(), ca_key_a.public_key().clone()).unwrap();
    let verifier_b = SubtreeV1Verifier::new(ca_name, ca_key_b.public_key().clone()).unwrap();
    let mirror_verifier =
        SubtreeV1Verifier::new(mirror_name, mirror_signer.public_key().clone()).unwrap();

    let root_dir = tempfile::tempdir().unwrap();
    let public_dir = root_dir.path().join("public");
    let ticket_key = root_dir.path().join("private/ticket.key");
    let checkpoint_url = format!("/mtc/{}/checkpoint", origin_hash(LOG_ORIGIN));

    // Build a continuous 320-entry log; commit in stages: 257 (Key A) -> 300 (Key B) -> 320 (Key B).
    let (entries, _, hashes) = build_log(320);
    let reader = MapReader { hashes: &hashes };

    // --- Phase 1: Only Key A configured ---
    let handle_p1 = MirrorHandle::open(
        &public_dir,
        &ticket_key,
        LOG_ORIGIN,
        Arc::clone(&mirror_signer),
        vec![ca_key_a.public_key().clone()],
    )
    .unwrap();
    let app_p1 = handle_p1.router();

    // Unknown Key C (and not-yet-configured Key B) rejected 403.
    let root_257 = tree_hash(257, &reader).unwrap();
    let text_257 = CheckpointText::new(LOG_ORIGIN, 257, root_257, &[]).unwrap();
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
        LOG_ORIGIN,
        Arc::clone(&mirror_signer),
        vec![ca_key_a.public_key().clone(), ca_key_b.public_key().clone()],
    )
    .unwrap();
    let app_p2 = handle_p2.router();

    // Old checkpoint (size 257, signed by Key A) reloaded cleanly and still served.
    let (status, _, reloaded_257) = send(&app_p2, get(&checkpoint_url)).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(reloaded_257, published_257);

    // Unknown Key C is STILL rejected 403.
    let root_300 = tree_hash(300, &reader).unwrap();
    let text_300 = CheckpointText::new(LOG_ORIGIN, 300, root_300, &[]).unwrap();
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
    let equiv_text = CheckpointText::new(LOG_ORIGIN, 257, forked_root_257, &[]).unwrap();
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
    let forked_text_300 = CheckpointText::new(LOG_ORIGIN, 300, forked_root_300, &[]).unwrap();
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
    assert!(mirror_verifier.verify_subtree(LOG_ORIGIN, &sub, &sub_hash, &sub_sig));

    drop(app_p2);
    drop(handle_p2);

    // --- Phase 3: Key A retired — only Key B configured ---
    let handle_p3 = MirrorHandle::open(
        &public_dir,
        &ticket_key,
        LOG_ORIGIN,
        Arc::clone(&mirror_signer),
        vec![ca_key_b.public_key().clone()],
    )
    .unwrap();
    let app_p3 = handle_p3.router();

    // Published checkpoint at 300 (Key B) reloads cleanly.
    let (status, _, reloaded_300) = send(&app_p3, get(&checkpoint_url)).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(reloaded_300, published_300);

    // Retired Key A is now rejected 403.
    let root_320 = tree_hash(320, &reader).unwrap();
    let text_320 = CheckpointText::new(LOG_ORIGIN, 320, root_320, &[]).unwrap();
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
        LOG_ORIGIN,
        mirror_signer,
        vec![ca_key_a.public_key().clone(), ca_key_b.public_key().clone()],
    )
    .unwrap();
    let app = handle.router();

    let (entries, root, hashes) = build_log(8);
    let reader = MapReader { hashes: &hashes };
    let text = CheckpointText::new(LOG_ORIGIN, 8, root, &[]).unwrap();

    // Valid Key A + FORGED Key B signature -> fail closed (403).
    let sig_a = sign_ca_checkpoint(&ca_key_a, CA_TIMESTAMP_SECS, &text);
    let mut forged_b_bytes = sign_ca_checkpoint(&ca_key_b, CA_TIMESTAMP_SECS, &text)
        .signature()
        .to_vec();
    forged_b_bytes[12] ^= 0xFF;
    let sig_b_forged = NoteSignature::new(
        KeyName::new(CA_COSIGNER_NAME.to_owned()).unwrap(),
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
        get(&format!("/mtc/{}/checkpoint", origin_hash(LOG_ORIGIN))),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let pub_note = Note::from_bytes(&published).unwrap();
    // Exactly 3 signatures: verified Key A, verified Key B, and Mirror (unknown Key C stripped).
    assert_eq!(pub_note.signatures().len(), 3);
}

#[test]
fn mirror_open_rejects_empty_duplicate_wrong_level_or_reused_ca_keys() {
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
            LOG_ORIGIN,
            Arc::clone(&mirror_signer),
            Vec::new(),
        ),
        Err(MirrorError::NoCaKeys)
    ));

    // Wrong ML-DSA level -> KeyError::Encoding.
    assert!(matches!(
        MirrorHandle::open(
            &public_dir,
            &ticket_key,
            LOG_ORIGIN,
            Arc::clone(&mirror_signer),
            vec![ca_l87.public_key().clone()],
        ),
        Err(MirrorError::Key(KeyError::Encoding(_)))
    ));

    // Duplicate CA key -> SharedSpki.
    assert!(matches!(
        MirrorHandle::open(
            &public_dir,
            &ticket_key,
            LOG_ORIGIN,
            Arc::clone(&mirror_signer),
            vec![ca_a.public_key().clone(), ca_a.public_key().clone()],
        ),
        Err(MirrorError::Signer(SignerError::SharedSpki { .. }))
    ));

    // CA key reusing mirror cosigner key -> SharedSpki.
    assert!(matches!(
        MirrorHandle::open(
            &public_dir,
            &ticket_key,
            LOG_ORIGIN,
            mirror_signer,
            vec![mirror_pub],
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
mirror_signer_backend = "pkcs11"
ca_public_keys = ["/etc/mtcd/ca-old.spki.pem", "/etc/mtcd/ca-new.spki.pem"]
log_operator_spki = "/etc/mtcd/log-op.spki.pem"
listen = "127.0.0.1:8701"
public_listen = "127.0.0.1:8700"
tls_cert = "/etc/mtcd/tls.cert.pem"
tls_key = "/etc/mtcd/tls.key.pem"

[mirror_signer_pkcs11]
module_path = "/usr/lib/softhsm/libsofthsm2.so"
token_label = "mtc-mirror"
key_label = "mirror-cosigner"
pin_file = "/run/secrets/hsm.pin"
"#;
    let cfg = MirrorFileConfig::from_toml_str(valid).unwrap();
    assert_eq!(cfg.mirror_signer_backend, Some(SignerBackend::Pkcs11));
    assert_eq!(cfg.ca_public_keys.as_ref().unwrap().len(), 2);
    assert_eq!(
        cfg.mirror_signer_pkcs11.as_ref().unwrap().key_label,
        "mirror-cosigner"
    );

    // Unknown top-level field rejected.
    let bad = r#"
dir = "/tmp/public"
unknown_flag = true
"#;
    assert!(MirrorFileConfig::from_toml_str(bad).is_err());

    // Unknown nested field rejected.
    let bad_nested = r#"
[mirror_signer_envelope]
envelope_path = "/tmp/env.json"
bogus = 123
"#;
    assert!(MirrorFileConfig::from_toml_str(bad_nested).is_err());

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
    let mirror_key = MlDsaKey::generate(MlDsaLevel::L44).unwrap();
    let ca_key_a = MlDsaKey::generate(MlDsaLevel::L44).unwrap();
    let ca_key_b = MlDsaKey::generate(MlDsaLevel::L44).unwrap();

    let mirror_signer: Arc<dyn Signer> =
        Arc::new(SoftwareSigner::from_key(SignerRole::MirrorCosigner, mirror_key).unwrap());
    let ca_name = KeyName::new(CA_COSIGNER_NAME.to_owned()).unwrap();
    let verifier_b = SubtreeV1Verifier::new(ca_name, ca_key_b.public_key().clone()).unwrap();

    let root_dir = tempfile::tempdir().unwrap();
    let public_dir = root_dir.path().join("public");
    let ticket_key = root_dir.path().join("private/ticket.key");
    let checkpoint_url = format!("/mtc/{}/checkpoint", origin_hash(LOG_ORIGIN));

    let (entries, root_16, hashes) = build_log(16);

    // Phase 1: Commit size 16 under Key A.
    let handle_p1 = MirrorHandle::open(
        &public_dir,
        &ticket_key,
        LOG_ORIGIN,
        Arc::clone(&mirror_signer),
        vec![ca_key_a.public_key().clone()],
    )
    .unwrap();
    push_tree_with_ca(
        &handle_p1.router(),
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
        LOG_ORIGIN,
        Arc::clone(&mirror_signer),
        vec![ca_key_b.public_key().clone()],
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
        LOG_ORIGIN,
        Arc::clone(&mirror_signer),
        vec![ca_key_a.public_key().clone(), ca_key_b.public_key().clone()],
    )
    .unwrap();
    let app_p2 = handle_p2.router();
    let text_16 = CheckpointText::new(LOG_ORIGIN, 16, root_16, &[]).unwrap();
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
        LOG_ORIGIN,
        Arc::clone(&mirror_signer),
        vec![ca_key_b.public_key().clone()],
    )
    .unwrap();
    let (status, _, published) = send(&handle_p3.router(), get(&checkpoint_url)).await;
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

    // KMS unwrap helper command strips loader, interpreter-hook, and BASH_FUNC_*
    // env vars while setting ARKAVO_KMS_KEY_ID and leaving cloud-SDK vars untouched.
    let inherited: Vec<std::ffi::OsString> = [
        "LD_PRELOAD",
        "LD_AUDIT",
        "DYLD_FALLBACK_LIBRARY_PATH",
        "PYTHONPATH",
        "NODE_OPTIONS",
        "BASH_FUNC_evil%%",
        "AWS_REGION",
    ]
    .into_iter()
    .map(std::ffi::OsString::from)
    .collect();
    let cmd = crate::signer_envelope::build_kms_command(
        Path::new("/usr/local/bin/kms-unwrap"),
        &["--region".to_owned(), "us-east-1".to_owned()],
        "kms-key-123",
        inherited,
    );
    let env_map: HashMap<std::ffi::OsString, Option<std::ffi::OsString>> = cmd
        .get_envs()
        .map(|(k, v)| (k.to_os_string(), v.map(std::ffi::OsStr::to_os_string)))
        .collect();
    for removed in [
        "LD_PRELOAD",
        "LD_LIBRARY_PATH",
        "LD_AUDIT",
        "DYLD_INSERT_LIBRARIES",
        "DYLD_LIBRARY_PATH",
        "DYLD_FRAMEWORK_PATH",
        "DYLD_FALLBACK_LIBRARY_PATH",
        "PYTHONPATH",
        "NODE_OPTIONS",
        "BASH_ENV",
        "ENV",
        "IFS",
        "CDPATH",
        "BASH_FUNC_evil%%",
    ] {
        assert_eq!(
            env_map.get(std::ffi::OsStr::new(removed)),
            Some(&None),
            "{removed} must be explicitly removed from KMS helper env"
        );
    }
    assert_eq!(
        env_map.get(std::ffi::OsStr::new("ARKAVO_KMS_KEY_ID")),
        Some(&Some(std::ffi::OsString::from("kms-key-123")))
    );
    assert!(!env_map.contains_key(std::ffi::OsStr::new("AWS_REGION")));
}

#[tokio::test]
async fn mirror_timestamp_clamps_monotonically_across_clock_rollback() {
    const FUTURE_TS_SECS: u64 = 4_102_444_800; // 2100-01-01T00:00:00Z

    let mirror_key = MlDsaKey::generate(MlDsaLevel::L44).unwrap();
    let mirror_pub = mirror_key.public_key().clone();
    let ca_key = MlDsaKey::generate(MlDsaLevel::L44).unwrap();
    let mirror_signer: Arc<dyn Signer> =
        Arc::new(SoftwareSigner::from_key(SignerRole::MirrorCosigner, mirror_key).unwrap());

    let root_dir = tempfile::tempdir().unwrap();
    let public_dir = root_dir.path().join("public");
    let ticket_key = root_dir.path().join("private/ticket.key");
    let checkpoint_url = format!("/mtc/{}/checkpoint", origin_hash(LOG_ORIGIN));

    let (entries, _root_20, hashes) = build_log(20);
    let reader = MapReader { hashes: &hashes };
    let root_16 = tree_hash(16, &reader).unwrap();

    // Commit size 16 normally first so tiles and frontier are durable on disk.
    let handle1 = MirrorHandle::open(
        &public_dir,
        &ticket_key,
        LOG_ORIGIN,
        Arc::clone(&mirror_signer),
        vec![ca_key.public_key().clone()],
    )
    .unwrap();
    push_tree_with_ca(
        &handle1.router(),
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
    let text_16 = CheckpointText::new(LOG_ORIGIN, 16, root_16, &[]).unwrap();
    let ca_sig_16 = sign_ca_checkpoint(&ca_key, CA_TIMESTAMP_SECS, &text_16);
    let mirror_name = KeyName::new(MIRROR_COSIGNER_NAME.to_owned()).unwrap();
    let future_msg =
        build_cosigned_message(&mirror_name, FUTURE_TS_SECS, LOG_ORIGIN, 0, 16, &root_16);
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
        LOG_ORIGIN,
        Arc::clone(&mirror_signer),
        vec![ca_key.public_key().clone()],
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
