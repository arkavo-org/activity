//! Plays the part of an app, against a real log.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

mod common;

use activity_core::app::{self, OWNER, PUBLISHED};
use activity_core::entry::{Entry, Envelope, PartKind};
use activity_core::note::MlDsa87NoteSigner;
use activity_log::{LogWriter, ingest, replay};
use activity_pep::{api, registry::Registry, token::TokenVerifier};
use axum::{Router, body::Body, http::Request};
use base64::{Engine, prelude::BASE64_STANDARD};
use common::{ALICE, AUDIENCE, BOB, ISSUER, KeyServer, claims, mint};
use ml_dsa::SigningKey;
use serde_json::{Value, json};
use signed_note::KeyName;
use std::collections::HashMap;
use std::time::{SystemTime, UNIX_EPOCH};
use tempfile::{TempDir, tempdir};
use tokio::{net::TcpListener, task::JoinHandle};
use tower::ServiceExt;

const ORIGIN: &str = "activity.arkavo.net/test";
const APP: &str = "app-000102030405060708090a0b0c0d0e0f";

/// An attribute that lots of people have.
const OTHER_ATTRIBUTE: &str = "https://arkavo.ai/attr/tdf/value/create";

/// The attribute that lets an account read its own entries.
fn owner(account: &str) -> String {
    format!("{OWNER}{}", account.replace('-', ""))
}

type Change = fn(&mut Envelope);

fn now() -> i64 {
    let now = SystemTime::now().duration_since(UNIX_EPOCH).unwrap();
    now.as_secs().try_into().unwrap()
}

fn note_signer(name: &str, seed: u8) -> MlDsa87NoteSigner {
    MlDsa87NoteSigner::from_seed(KeyName::new(name.into()).unwrap(), &[seed; 32])
}

struct Services {
    dir: TempDir,
    pep: Router,
    log: JoinHandle<()>,
    _keys: KeyServer,
}

impl Services {
    async fn start() -> Self {
        let dir = tempdir().unwrap();
        let app_keys = dir.path().join("producers/apps");
        let writer =
            LogWriter::open(&dir.path().join("log"), ORIGIN, note_signer(ORIGIN, 7)).unwrap();
        let config = ingest::Config {
            producers: HashMap::new(),
            app_keys: app_keys.clone(),
            refuse_identity: false,
        };
        let log = ingest::router(writer, config).unwrap();
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let log_url = format!("http://{}", listener.local_addr().unwrap());
        let log = tokio::spawn(async move { axum::serve(listener, log).await.unwrap() });

        let keys = KeyServer::start("a", "b").await;
        let tokens = TokenVerifier::new(keys.url.clone(), ISSUER.into(), AUDIENCE.into()).unwrap();
        let registry = Registry::open(&dir.path().join("db"), &app_keys).unwrap();
        let pep = api::router(tokens, registry, ORIGIN, &log_url).unwrap();
        Self {
            dir,
            pep,
            log,
            _keys: keys,
        }
    }

    async fn send(&self, request: &str, account: &str, body: Vec<u8>) -> (u16, Value) {
        let (method, path) = request.split_once(' ').unwrap();
        let mut claims = claims(account, now());
        let entitlements = [owner(account), OTHER_ATTRIBUTE.into()].map(Into::into);
        let entitlements = ciborium::Value::Array(entitlements.into());
        claims.push(("arkavo_entitlements".into(), entitlements));
        let token = mint("a", claims);
        let request = Request::builder()
            .method(method)
            .uri(path)
            .header("authorization", format!("Bearer {token}"))
            .body(Body::from(body))
            .unwrap();
        self.call(request).await
    }

    async fn call(&self, request: Request<Body>) -> (u16, Value) {
        let response = self.pep.clone().oneshot(request).await.unwrap();
        let status = response.status().as_u16();
        let body = axum::body::to_bytes(response.into_body(), 10_000)
            .await
            .unwrap();
        (status, serde_json::from_slice(&body).unwrap_or_default())
    }

    async fn register(&self, account: &str) -> (u16, Value) {
        self.register_with_proof_for(account, account).await
    }

    async fn register_with_proof_for(&self, proof: &str, account: &str) -> (u16, Value) {
        let vkey = note_signer(APP, 3).verifier().to_vkey();
        let key = SigningKey::from_seed(&[3; 32].into());
        let signature = app::sign_registration(&key, &vkey, ORIGIN, proof).unwrap();
        let signature = BASE64_STANDARD.encode(signature);
        let body = json!({"vkey": vkey, "signature": signature}).to_string();
        self.send("POST /v1/producers", account, body.into()).await
    }

    async fn publish(&self, account: &str, entry: Vec<u8>) -> (u16, Value) {
        self.send("POST /v1/activity", account, entry).await
    }
}

/// A published-a-recording entry. Its encrypted part comes from the entry format's test vector.
fn entry(seq: u64, change: impl FnOnce(&mut Envelope)) -> Vec<u8> {
    let hex = include_str!("../../activity-core/testdata/entry-v1.hex").trim();
    let vector: Vec<u8> = (0..hex.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&hex[i..i + 2], 16).unwrap())
        .collect();
    let mut vector = Entry::decode(&vector).unwrap();
    let mut envelope = vector.envelope().unwrap();
    envelope.producer_id = APP.into();
    envelope.producer_seq = seq;
    envelope.profile_id = PUBLISHED.into();
    envelope.time_bucket = u64::try_from(now() / 3600 * 3600).unwrap();
    let identity = envelope.parts.remove(&PartKind::Identity).unwrap();
    change(&mut envelope);
    if envelope.parts.contains_key(&PartKind::Identity) {
        envelope.parts.insert(PartKind::Identity, identity);
    }
    vector
        .parts
        .retain(|kind, _| envelope.parts.contains_key(kind));
    let key = SigningKey::from_seed(&[3; 32].into());
    Entry::sign(&envelope, vector.parts, &key).unwrap().encode()
}

/// An entry whose core part has this policy.
fn entry_with_policy(policy: &str) -> Vec<u8> {
    let old = br#"X5{"uuid":"1","body":{"dataAttributes":[],"dissem":[]}}"#;
    let mut entry = Entry::decode(&entry(0, |_| ())).unwrap();
    let mut envelope = entry.envelope().unwrap();
    let part = entry.parts.get_mut(&PartKind::Core).unwrap();
    let at = part.windows(old.len()).position(|w| w == old).unwrap();
    let new = [&[b'X', policy.len().try_into().unwrap()], policy.as_bytes()].concat();
    part.splice(at..at + old.len(), new);
    let digests = activity_core::tdf::digests(part).unwrap();
    let part_ref = envelope.parts.get_mut(&PartKind::Core).unwrap();
    part_ref.tdf_hash = digests.tdf;
    part_ref.policy_hash = digests.policy;
    let key = SigningKey::from_seed(&[3; 32].into());
    Entry::sign(&envelope, entry.parts, &key).unwrap().encode()
}

#[tokio::test]
async fn app_registers_and_publishes() {
    let s = Services::start().await;
    assert_eq!(s.register(ALICE).await, (200, json!({"producer": APP})));
    let first = entry(0, |_| ());
    for _ in 0..2 {
        let result = s.publish(ALICE, first.clone()).await;
        assert_eq!(result, (200, json!({"index": 0})));
    }
    let result = s.publish(ALICE, entry(5, |_| ())).await;
    assert_eq!(result, (409, json!({"expected": 1})));

    let mut logged = vec![];
    let log_key = note_signer(ORIGIN, 7).verifier();
    replay(&s.dir.path().join("log"), ORIGIN, &log_key, |_, bytes| {
        logged.push(bytes.to_vec());
    })
    .unwrap();
    assert_eq!(logged, [first]);
}

#[tokio::test]
async fn refuses_what_apps_may_not_publish() {
    let s = Services::start().await;
    assert_eq!(s.register_with_proof_for(BOB, ALICE).await.0, 400);
    assert_eq!(s.register(ALICE).await.0, 200);
    assert_eq!(s.register(BOB).await.0, 409);
    let no_token = Request::post("/v1/activity").body(Body::empty()).unwrap();
    assert_eq!(s.call(no_token).await.0, 401);
    assert_eq!(s.publish(BOB, entry(0, |_| ())).await.0, 403);
    assert_eq!(s.publish(ALICE, b"junk".to_vec()).await.0, 400);
    let cases: [(&str, Change); 4] = [
        ("profile", |e| e.profile_id = "finra-records".into()),
        ("origin", |e| {
            e.log_origin = "activity.arkavo.net/log1".into()
        }),
        ("no parts", |e| e.parts.clear()),
        ("identity", |e| {
            let part = e.parts[&PartKind::Core].clone();
            e.parts.insert(PartKind::Identity, part);
        }),
    ];
    for (name, change) in cases {
        assert_eq!(s.publish(ALICE, entry(0, change)).await.0, 400, "{name}");
    }
}

#[tokio::test]
async fn policies_can_only_name_the_caller() {
    let s = Services::start().await;
    assert_eq!(s.register(ALICE).await.0, 200);
    let policy = |attribute: &str| {
        let attributes = json!([{"attribute": attribute}]);
        json!({"uuid": "1", "body": {"dataAttributes": attributes, "dissem": []}}).to_string()
    };
    let own = json!({"attribute": owner(ALICE)});
    let body = json!({"dataAttributes": [own, own], "dissem": []});
    let refused = [
        // Naming two months' pseudonyms would link them.
        json!({"uuid": "", "body": body}).to_string(),
        policy(&owner(BOB)),
        policy(OTHER_ATTRIBUTE),
        policy("bob@example.com"),
        r#"{"uuid":"1","body":{"dataAttributes":[],"dissem":["bob@example.com"]}}"#.into(),
        // The KAS ignores case and merges repeated keys.
        r#"{"uuid":"1","body":{"dataAttributes":[],"dissem":[],"Dissem":[1]}}"#.into(),
        r#"{"uuid":"1","body":{"dissem":[1]},"body":{"dataAttributes":[],"dissem":[]}}"#.into(),
        r#"{"uuid":{"pii":"alice@example.com"},"body":{"dataAttributes":[],"dissem":[]}}"#.into(),
        r#"{"uuid":"alice@example.com","body":{"dataAttributes":[],"dissem":[]}}"#.into(),
        "junk".into(),
    ];
    for policy in refused {
        let result = s.publish(ALICE, entry_with_policy(&policy)).await;
        assert_eq!(result.0, 400, "{policy}");
    }
    let result = s.publish(ALICE, entry_with_policy(&policy(&owner(ALICE))));
    assert_eq!(result.await.0, 200);
}

#[tokio::test]
async fn forgotten_keys_stop_working() {
    let s = Services::start().await;
    assert_eq!(s.register(ALICE).await.0, 200);
    let result = s.send("DELETE /v1/producers", ALICE, vec![]).await;
    assert_eq!(result.0, 204);
    assert_eq!(s.publish(ALICE, entry(0, |_| ())).await.0, 403);
}

#[tokio::test]
async fn limits_requests_per_hour() {
    let s = Services::start().await;
    for _ in 0..100 {
        assert_eq!(s.publish(ALICE, vec![]).await.0, 400);
    }
    assert_eq!(s.publish(ALICE, vec![]).await.0, 429);
    assert_eq!(s.publish(BOB, vec![]).await.0, 400);
    // Otherwise a thief could use up the limit to stop the owner unlinking a lost device.
    let result = s.send("DELETE /v1/producers", ALICE, vec![]).await;
    assert_eq!(result.0, 204);
}

#[tokio::test]
async fn says_when_the_log_is_unreachable() {
    let s = Services::start().await;
    assert_eq!(s.register(ALICE).await.0, 200);
    s.log.abort();
    while !s.log.is_finished() {
        tokio::task::yield_now().await;
    }
    assert_eq!(s.publish(ALICE, entry(0, |_| ())).await.0, 502);
}

#[tokio::test]
async fn refuses_production_logs() {
    let dir = tempdir().unwrap();
    let tokens = TokenVerifier::new(String::new(), ISSUER.into(), AUDIENCE.into()).unwrap();
    let registry = Registry::open(&dir.path().join("db"), dir.path()).unwrap();
    let result = api::router(tokens, registry, "activity.arkavo.net/log1", "");
    assert!(result.is_err());
}
