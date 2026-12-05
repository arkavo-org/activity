//! Plays the part of an app reading activity from a real log.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

mod common;

use activity_core::app::OWNER;
use activity_core::entry::{Entry, Envelope, PartKind, PartRef};
use activity_core::note::{MlDsa87NoteSigner, open_signed_checkpoint};
use activity_core::verify::{verify_consistency, verify_inclusion};
use activity_log::LogWriter;
use activity_pep::{read, token::TokenVerifier};
use axum::{Router, body::Body, http::Request, http::StatusCode};
use base64::{Engine, prelude::BASE64_STANDARD};
use common::{ALICE, AUDIENCE, DecisionServer, ISSUER, KeyServer, claims, mint};
use ml_dsa::SigningKey;
use serde_json::{Value, json};
use signed_note::KeyName;
use std::fs;
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};
use tempfile::{TempDir, tempdir};
use tlog_checkpoint::CheckpointText;
use tlog_core::Hash;
use tower::ServiceExt;

const ORIGIN: &str = "activity.arkavo.net/test";

fn signer() -> MlDsa87NoteSigner {
    MlDsa87NoteSigner::from_seed(KeyName::new(ORIGIN.into()).unwrap(), &[7; 32])
}

fn alice() -> String {
    format!("{OWNER}{}", "a".repeat(32))
}

fn bob() -> String {
    format!("{OWNER}{}", "b".repeat(32))
}

fn part(readers: &[String]) -> Vec<u8> {
    use opentdf_protocol::{
        CborPayload, EncryptionInformation, EncryptionMethod, IntegrityInformation, KeyAccess,
        PolicyBinding, RootSignature, TdfCbor, TdfCborManifest,
    };

    let readers: Vec<_> = readers.iter().map(|r| json!({"attribute": r})).collect();
    let policy = json!({"uuid": "1", "body": {"dataAttributes": readers, "dissem": []}});
    let doc = TdfCbor {
        tdf: "cbor".into(),
        version: [1, 0, 0],
        created: None,
        manifest: TdfCborManifest {
            encryption_information: EncryptionInformation {
                encryption_type: "split".into(),
                key_access: vec![KeyAccess {
                    access_type: "wrapped".into(),
                    url: "https://kas.example.com/api/kas".into(),
                    protocol: "kas".into(),
                    wrapped_key: BASE64_STANDARD.encode([0x33; 60]),
                    policy_binding: PolicyBinding {
                        alg: "HS384".into(),
                        hash: BASE64_STANDARD.encode([0x30; 48]),
                    },
                    encrypted_metadata: None,
                    kid: None,
                    sid: None,
                    ephemeral_public_key: None,
                    schema_version: None,
                }],
                method: EncryptionMethod {
                    algorithm: "AES-256-GCM".into(),
                    iv: BASE64_STANDARD.encode([0; 12]),
                    is_streamable: true,
                },
                integrity_information: IntegrityInformation {
                    root_signature: RootSignature {
                        alg: "HS384".into(),
                        sig: BASE64_STANDARD.encode([0x66; 48]),
                    },
                    segment_hash_alg: "GMAC".into(),
                    segments: vec![],
                    segment_size_default: 0,
                    encrypted_segment_size_default: 0,
                },
                policy: BASE64_STANDARD.encode(policy.to_string()),
            },
            assertions: None,
        },
        payload: CborPayload {
            payload_type: "inline".into(),
            protocol: "binary".into(),
            mime_type: None,
            is_encrypted: true,
            value: vec![9; 50],
        },
    };
    doc.to_bytes().unwrap()
}

fn entry(parts: &[(PartKind, &[String])]) -> Vec<u8> {
    let parts: Vec<_> = parts.iter().map(|(kind, r)| (*kind, part(r))).collect();
    let part_ref = |part: &[u8]| {
        let digests = activity_core::tdf::digests(part).unwrap();
        PartRef {
            tdf_hash: digests.tdf,
            ciphertext_hash: digests.ciphertext,
            policy_hash: digests.policy,
            plaintext_commitment: [0; 48],
            key_commitment: [0; 48],
        }
    };
    let envelope = Envelope {
        log_origin: ORIGIN.into(),
        producer_id: "kas.example.com".into(),
        producer_seq: 0,
        time_bucket: 0,
        profile_id: "test".into(),
        owner_tag: [0; 48],
        parts: parts.iter().map(|(k, p)| (*k, part_ref(p))).collect(),
    };
    let key = SigningKey::from_seed(&[1; 32].into());
    let entry = Entry::sign(&envelope, parts.into_iter().collect(), &key);
    entry.unwrap().encode()
}

struct World {
    dir: TempDir,
    log: Arc<read::Log>,
    router: Router,
    authz: DecisionServer,
    _keys: KeyServer,
}

impl World {
    /// Starts with one entry for each list of core readers.
    async fn start(readers: &[&[String]]) -> Self {
        let dir = tempdir().unwrap();
        append(&dir, readers);
        let seen = dir.path().join("seen");
        let log = read::Log::open(dir.path(), ORIGIN, signer().verifier(), &seen).unwrap();
        let log = Arc::new(log);
        let keys = KeyServer::start("a", "b").await;
        let tokens = TokenVerifier::new(keys.url.clone(), ISSUER.into(), AUDIENCE.into()).unwrap();
        let authz = DecisionServer::start().await;
        Self {
            dir,
            router: read::router(log.clone(), tokens, authz.decisions()),
            log,
            authz,
            _keys: keys,
        }
    }

    fn append(&self, readers: &[&[String]]) {
        append(&self.dir, readers);
        self.log.refresh().unwrap();
    }

    async fn get(&self, path: &str, entitlements: &[String]) -> (u16, Value) {
        let now = SystemTime::now().duration_since(UNIX_EPOCH).unwrap();
        let mut claims = claims(ALICE, now.as_secs().try_into().unwrap());
        let entitlements = entitlements.iter().map(|e| e.as_str().into()).collect();
        let entitlements = ciborium::Value::Array(entitlements);
        claims.push(("arkavo_entitlements".into(), entitlements));
        let (status, body) = self.get_with(path, &mint("a", claims)).await;
        (status, serde_json::from_slice(&body).unwrap())
    }

    async fn get_with(&self, path: &str, token: &str) -> (u16, Vec<u8>) {
        let request = Request::get(path).header("authorization", format!("Bearer {token}"));
        let request = request.body(Body::empty()).unwrap();
        let response = self.router.clone().oneshot(request).await.unwrap();
        let status = response.status().as_u16();
        let body = axum::body::to_bytes(response.into_body(), 1_000_000).await;
        (status, body.unwrap().to_vec())
    }
}

fn append(dir: &TempDir, readers: &[&[String]]) {
    let entries: Vec<_> = readers
        .iter()
        .map(|readers| entry(&[(PartKind::Core, readers)]))
        .collect();
    let mut writer = LogWriter::open(dir.path(), ORIGIN, signer()).unwrap();
    writer.append(&entries).unwrap();
}

fn open(checkpoint: &Value) -> CheckpointText {
    let signed = checkpoint.as_str().unwrap().as_bytes();
    open_signed_checkpoint(signed, ORIGIN, &signer().verifier()).unwrap()
}

fn hashes(proof: &Value) -> Vec<Hash> {
    let hash = |h: &Value| BASE64_STANDARD.decode(h.as_str().unwrap()).unwrap();
    let proof = proof.as_array().unwrap().iter();
    proof.map(|h| Hash(hash(h).try_into().unwrap())).collect()
}

/// Checks a page of entries like an app would, and returns their indexes and contents.
fn check(page: &Value) -> Vec<(u64, Entry)> {
    let checkpoint = open(&page["checkpoint"]);
    let check_one = |e: &Value| {
        let index = e["index"].as_u64().unwrap();
        let entry = BASE64_STANDARD
            .decode(e["entry"].as_str().unwrap())
            .unwrap();
        verify_inclusion(&checkpoint, index, &entry, &hashes(&e["proof"])).unwrap();
        (index, Entry::decode(&entry).unwrap())
    };
    let entries = page["entries"].as_array().unwrap();
    entries.iter().map(check_one).collect()
}

fn indexes(page: &Value) -> Vec<u64> {
    check(page).into_iter().map(|(index, _)| index).collect()
}

fn contains(haystack: &[u8], needle: &str) -> bool {
    let needle = needle.as_bytes();
    haystack.windows(needle.len()).any(|w| w == needle)
}

#[tokio::test]
async fn owners_read_only_their_own_entries() {
    let world = World::start(&[&[alice()], &[bob()], &[alice(), bob()], &[]]).await;
    let (status, page) = world.get("/v1/activity", &[alice()]).await;
    assert_eq!((status, &page["next"]), (200, &Value::Null));
    assert_eq!(indexes(&page), [2, 0]);
}

#[tokio::test]
async fn hides_parts_the_caller_may_not_see() {
    let world = World::start(&[]).await;
    let for_bob = [
        (PartKind::Core, &[alice()][..]),
        (PartKind::Identity, &[bob()]),
    ];
    let for_nobody = [(PartKind::Core, &[alice()][..]), (PartKind::Identity, &[])];
    let mut writer = LogWriter::open(world.dir.path(), ORIGIN, signer()).unwrap();
    let entries = [entry(&for_bob), entry(&for_nobody)];
    writer.append(&entries).unwrap();
    world.log.refresh().unwrap();

    let (_, page) = world.get("/v1/activity", &[alice()]).await;
    let entries = check(&page);
    assert_eq!(entries.len(), 2);
    for (_, entry) in entries {
        assert!(entry.parts.keys().eq([&PartKind::Core]));
        assert!(contains(&entry.encode(), &alice()));
        assert!(!contains(&entry.encode(), &bob()));
    }
}

#[tokio::test]
async fn an_entry_the_platform_refuses_doesnt_block_the_rest() {
    let junk = [alice(), "junk".into()];
    let others = (0..20).map(|i| format!("{OWNER}{i}"));
    let crowd: Vec<_> = others.chain([alice()]).collect();
    let world = World::start(&[&[alice()], &junk, &crowd, &[alice()]]).await;
    let (status, page) = world.get("/v1/activity", &[alice()]).await;
    assert_eq!((status, indexes(&page)), (200, vec![3, 0]));
}

#[tokio::test]
async fn sends_only_the_pseudonyms_it_has_to() {
    let for_both = [
        (PartKind::Core, &[alice()][..]),
        (PartKind::Identity, &[bob()]),
    ];
    let world = World::start(&[]).await;
    let mut writer = LogWriter::open(world.dir.path(), ORIGIN, signer()).unwrap();
    writer.append(&[entry(&for_both)]).unwrap();
    world.log.refresh().unwrap();
    let another_month = format!("{OWNER}{}", "c".repeat(32));
    let others = [
        "https://arkavo.ai/attr/tdf/value/create",
        "https://arkavo.net/attr/log-reader/value/audit-finra-us-2026-12",
    ];
    let has = [
        others[0].into(),
        another_month.clone(),
        alice(),
        others[1].into(),
    ];
    let (_, page) = world.get("/v1/activity", &has).await;
    assert_eq!(indexes(&page), [0]);
    let requests = format!("{:?}", world.authz.requests.lock().unwrap());
    assert!(requests.contains(&alice()));
    for private in [others[0], others[1], ALICE, &another_month, &bob()] {
        assert!(!requests.contains(private), "{private}");
    }
}

#[tokio::test]
async fn never_links_two_months_in_one_authz_request() {
    let month1 = format!("{OWNER}{}", "1".repeat(32));
    let month2 = format!("{OWNER}{}", "2".repeat(32));
    let world = World::start(&[std::slice::from_ref(&month1), std::slice::from_ref(&month2)]).await;
    let (status, page) = world.get("/v1/activity", &[month1, month2]).await;
    assert_eq!(status, 200);
    assert_eq!(indexes(&page), [1, 0]);

    let requests = world.authz.requests.lock().unwrap();
    assert_eq!(requests.len(), 2);
    for req in requests.iter() {
        let entitlements = req["subject"]["properties"]["arkavo_entitlements"]
            .as_array()
            .unwrap();
        assert_eq!(
            entitlements.len(),
            1,
            "must send one pseudonym per request: {req}"
        );
    }
}

#[tokio::test]
async fn never_returns_changed_entries() {
    let world = World::start(&[&[alice()]]).await;
    let bundle = world.dir.path().join("tile/entries/000.p/1");
    let original = fs::read(&bundle).unwrap()[2..].to_vec(); // after its length
    let mut changed = original.clone();
    *changed.last_mut().unwrap() ^= 1; // in the encrypted part
    let mut missing = Entry::decode(&original).unwrap();
    missing.parts.clear();
    let other = entry(&[(PartKind::Core, &[alice(), bob()])]);
    for (entry, expected) in [
        (original, 200),
        (changed, 500),
        (missing.encode(), 500),
        (other, 500),
    ] {
        let len = (entry.len() as u16).to_be_bytes();
        fs::write(&bundle, [&len[..], &entry].concat()).unwrap();
        let (status, page) = world.get("/v1/activity", &[alice()]).await;
        assert_eq!(
            (status, page["entries"].is_null()),
            (expected, expected == 500)
        );
    }
}

#[tokio::test]
async fn pages_are_stable_while_the_log_grows() {
    let (a, b) = ([alice()], [bob()]);
    let world = World::start(&[&a, &a, &b, &a, &a, &a]).await;
    let mut seen = Vec::new();
    let mut path = "/v1/activity?limit=2".to_owned();
    loop {
        let (status, page) = world.get(&path, &[alice()]).await;
        assert_eq!(status, 200);
        seen.push(indexes(&page));
        world.append(&[&a]);
        let Some(next) = page["next"].as_u64() else {
            break;
        };
        path = format!("/v1/activity?limit=2&before={next}");
    }
    assert_eq!(seen, [vec![5, 4], vec![3, 1], vec![0]]);
    for limit in ["0", "101"] {
        let path = format!("/v1/activity?limit={limit}");
        assert_eq!(world.get(&path, &[alice()]).await.0, 400);
    }
}

#[tokio::test]
async fn no_pseudonyms_means_no_entries() {
    let world = World::start(&[&[alice()], &[]]).await;
    let (status, page) = world.get("/v1/activity", &[]).await;
    assert_eq!((status, &page["next"]), (200, &Value::Null));
    assert!(indexes(&page).is_empty());
    assert!(world.authz.requests.lock().unwrap().is_empty());
}

#[tokio::test]
async fn returns_nothing_when_unsure() {
    let world = World::start(&[&[alice()]]).await;
    world
        .authz
        .answer_with(StatusCode::INTERNAL_SERVER_ERROR, json!({}));
    let (status, page) = world.get("/v1/activity", &[alice()]).await;
    assert_eq!((status, &page["entries"]), (503, &Value::Null));
    let denied = json!({"evaluations": [{"decision": false}]});
    world.authz.answer_with(StatusCode::OK, denied);
    let (status, page) = world.get("/v1/activity", &[alice()]).await;
    assert_eq!((status, indexes(&page).len()), (200, 0));
}

#[tokio::test]
async fn proves_the_log_only_grew() {
    let a = [alice()];
    let world = World::start(&[&a, &a, &a]).await;
    let (status, old) = world.get_with("/v1/checkpoint", "").await;
    assert_eq!(status, 200);
    let old = open(&String::from_utf8(old).unwrap().into());
    world.append(&[&a, &a]);
    let (_, answer) = world.get("/v1/consistency?from=3", &[]).await;
    let new = open(&answer["checkpoint"]);
    assert_eq!((old.size(), new.size()), (3, 5));
    verify_consistency(&old, &new, &hashes(&answer["proof"])).unwrap();

    for (from, expected) in [(0, 200), (5, 200), (6, 400)] {
        let path = format!("/v1/consistency?from={from}");
        assert_eq!(world.get(&path, &[]).await.0, expected, "{from}");
    }
}

#[tokio::test]
async fn needs_a_valid_token() {
    let world = World::start(&[&[alice()]]).await;
    for path in [
        "/v1/activity",
        "/v1/activity?limit=abc",
        "/v1/consistency?from=1",
        "/v1/consistency",
        "/v1/consistency?from=abc",
    ] {
        assert_eq!(world.get_with(path, "").await.0, 401, "{path}");
        let expired = mint("a", claims(ALICE, 0));
        assert_eq!(world.get_with(path, &expired).await.0, 401, "{path}");
    }
    for bad in [
        "/v1/activity?limit=abc",
        "/v1/consistency",
        "/v1/consistency?from=abc",
    ] {
        let (status, body) = world.get(bad, &[alice()]).await;
        assert_eq!(status, 400, "{bad}");
        assert!(body["error"].is_string(), "{bad}: {body}");
    }
}

#[tokio::test]
async fn refuses_a_log_that_was_rolled_back() {
    let world = World::start(&[&[alice()]]).await;
    let old = fs::read(world.dir.path().join("checkpoint")).unwrap();
    world.append(&[&[alice()]]);
    fs::write(world.dir.path().join("checkpoint"), old).unwrap();
    assert!(world.log.refresh().is_err());
}
