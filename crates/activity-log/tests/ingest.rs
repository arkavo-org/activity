#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use activity_core::entry::{Entry, PartKind};
use activity_core::note::MlDsa87NoteSigner;
use activity_log::{LogWriter, ingest, replay};
use axum::{Router, body::Body, http::Request};
use ml_dsa::SigningKey;
use serde_json::{Value, json};
use signed_note::KeyName;
use std::collections::HashMap;
use std::fs;
use std::os::unix::fs::PermissionsExt;
use tempfile::{TempDir, tempdir};
use tower::ServiceExt;

const ORIGIN: &str = "activity.arkavo.net/test";
const PRODUCER: &str = "kas.example.com";
const APP: &str = "app-000102030405060708090a0b0c0d0e0f";

fn note_signer(name: &str, seed: u8) -> MlDsa87NoteSigner {
    MlDsa87NoteSigner::from_seed(KeyName::new(name.into()).unwrap(), &[seed; 32])
}

fn service(dir: &TempDir) -> Router {
    service_with(dir, false)
}

fn service_with(dir: &TempDir, refuse_identity: bool) -> Router {
    let writer = LogWriter::open(dir.path(), ORIGIN, note_signer(ORIGIN, 7)).unwrap();
    let config = ingest::Config {
        producers: HashMap::from([(PRODUCER.to_owned(), note_signer(PRODUCER, 9).verifier())]),
        app_keys: dir.path().join("apps"),
        refuse_identity,
    };
    ingest::router(writer, config).unwrap()
}

/// An entry based on the published test vector.
fn signed_by(producer: &str, seed: u8, seq: u64) -> Vec<u8> {
    build(producer, seed, seq, &[PartKind::Core, PartKind::Identity])
}

fn build(producer: &str, seed: u8, seq: u64, kinds: &[PartKind]) -> Vec<u8> {
    let hex = include_str!("../../activity-core/testdata/entry-v1.hex").trim();
    let vector: Vec<u8> = (0..hex.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&hex[i..i + 2], 16).unwrap())
        .collect();
    let mut vector = Entry::decode(&vector).unwrap();
    let mut envelope = vector.envelope().unwrap();
    envelope.producer_id = producer.into();
    envelope.producer_seq = seq;
    envelope.parts.retain(|kind, _| kinds.contains(kind));
    vector.parts.retain(|kind, _| kinds.contains(kind));
    let key = SigningKey::from_seed(&[seed; 32].into());
    Entry::sign(&envelope, vector.parts, &key).unwrap().encode()
}

fn signed(seq: u64) -> Vec<u8> {
    signed_by(PRODUCER, 9, seq)
}

async fn post(router: &Router, body: Vec<u8>) -> (u16, Value) {
    let request = Request::post("/v1/entries").body(Body::from(body)).unwrap();
    let response = router.clone().oneshot(request).await.unwrap();
    let status = response.status().as_u16();
    let body = axum::body::to_bytes(response.into_body(), 10_000)
        .await
        .unwrap();
    (status, serde_json::from_slice(&body).unwrap_or_default())
}

fn check(dir: &TempDir) -> u64 {
    let verifier = note_signer(ORIGIN, 7).verifier();
    replay(dir.path(), ORIGIN, &verifier, |_, _| ())
        .unwrap()
        .size()
}

#[tokio::test]
async fn accepts_in_order_and_is_safe_to_retry() {
    let dir = tempdir().unwrap();
    let s = service(&dir);
    let first = signed(0);
    assert_eq!(post(&s, first.clone()).await, (200, json!({"index": 0})));
    assert_eq!(post(&s, first.clone()).await, (200, json!({"index": 0})));
    assert_eq!(post(&s, signed(2)).await, (409, json!({"expected": 1})));
    assert_eq!(check(&dir), 1);
    drop(s);
    let s = service(&dir); // numbering survives a restart
    assert_eq!(post(&s, first).await, (200, json!({"index": 0})));
    assert_eq!(post(&s, signed(1)).await, (200, json!({"index": 1})));
}

#[tokio::test]
async fn resending_after_a_failed_append_does_not_duplicate() {
    let dir = tempdir().unwrap();
    let set_mode = |mode| {
        fs::set_permissions(dir.path(), fs::Permissions::from_mode(mode)).unwrap();
    };
    let s = service(&dir);
    assert_eq!(post(&s, signed(0)).await.0, 200);
    let entry = signed(1);
    // The new checkpoint is written, but syncing its directory fails.
    set_mode(0o300);
    assert_eq!(post(&s, entry.clone()).await.0, 500);
    assert_eq!(post(&s, entry.clone()).await.0, 500);
    set_mode(0o700);
    assert_eq!(post(&s, entry).await, (200, json!({"index": 1})));
    assert_eq!(post(&s, signed(2)).await, (200, json!({"index": 2})));
    assert_eq!(check(&dir), 3);
}

#[tokio::test]
async fn rejects_unknown_producers_and_bad_input() {
    let dir = tempdir().unwrap();
    let s = service(&dir);
    assert_eq!(post(&s, signed_by("stranger.example", 9, 0)).await.0, 401);
    assert_eq!(post(&s, signed_by(PRODUCER, 8, 0)).await.0, 401);
    assert_eq!(post(&s, b"junk".to_vec()).await.0, 400);
    assert_eq!(post(&s, vec![0; 65_536]).await.0, 413);
    assert_eq!(check(&dir), 0);
}

#[tokio::test]
async fn accepts_app_keys_added_while_running() {
    let dir = tempdir().unwrap();
    let s = service(&dir);
    let entry = signed_by(APP, 3, 0);
    assert_eq!(post(&s, entry.clone()).await.0, 401);
    let keys = dir.path().join("apps");
    let vkey = note_signer(APP, 3).verifier().to_vkey();
    fs::create_dir(&keys).unwrap();
    fs::write(keys.join(format!("{APP}.vkey")), &vkey).unwrap();
    assert_eq!(post(&s, entry).await, (200, json!({"index": 0})));

    // A key file only counts for the producer it names.
    let other = APP.replace("app-00", "app-ff");
    fs::write(keys.join(format!("{other}.vkey")), vkey).unwrap();
    assert_eq!(post(&s, signed_by(&other, 3, 0)).await.0, 401);
}

#[tokio::test]
async fn eu_logs_refuse_identity_parts() {
    let dir = tempdir().unwrap();
    let s = service_with(&dir, true);
    assert_eq!(post(&s, signed(0)).await.0, 400);
    let core_only = build(PRODUCER, 9, 0, &[PartKind::Core]);
    assert_eq!(post(&s, core_only).await, (200, json!({"index": 0})));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn concurrent_producers_and_duplicate_retries_group_commit() {
    let dir = tempdir().unwrap();
    let mut producers = HashMap::new();
    for p in 0..8u8 {
        let name = format!("producer-{p}.example");
        producers.insert(name.clone(), note_signer(&name, 20 + p).verifier());
    }
    let config = |producers| ingest::Config {
        producers,
        app_keys: dir.path().join("apps"),
        refuse_identity: false,
    };
    let writer = LogWriter::open(dir.path(), ORIGIN, note_signer(ORIGIN, 7)).unwrap();
    let router = ingest::router(writer, config(producers.clone())).unwrap();

    // 8 producers each submit 10 entries in order, plus a concurrent duplicate retry of seq 0.
    let mut handles = Vec::new();
    for p in 0..8u8 {
        let name = format!("producer-{p}.example");
        let seed = 20 + p;
        let r = router.clone();
        handles.push(tokio::spawn(async move {
            let first = signed_by(&name, seed, 0);
            let (a, b) = tokio::join!(post(&r, first.clone()), post(&r, first));
            assert_eq!(a.0, 200);
            assert_eq!(b.0, 200);
            assert_eq!(
                a.1, b.1,
                "concurrent duplicate retry must return same index"
            );

            let mut indexes = vec![a.1["index"].as_u64().unwrap()];
            for seq in 1..10u64 {
                let (status, body) = post(&r, signed_by(&name, seed, seq)).await;
                assert_eq!(status, 200);
                indexes.push(body["index"].as_u64().unwrap());
            }
            indexes
        }));
    }

    let mut all_indexes = Vec::new();
    for h in handles {
        all_indexes.extend(h.await.unwrap());
    }
    all_indexes.sort_unstable();
    let expected: Vec<u64> = (0..80).collect();
    assert_eq!(all_indexes, expected);
    assert_eq!(check(&dir), 80);

    // Dropping router releases writer.lock synchronously so restart succeeds immediately.
    drop(router);
    let writer = LogWriter::open(dir.path(), ORIGIN, note_signer(ORIGIN, 7)).unwrap();
    let router = ingest::router(writer, config(producers)).unwrap();
    assert_eq!(
        post(&router, signed_by("producer-0.example", 20, 10)).await,
        (200, json!({"index": 80}))
    );
}
