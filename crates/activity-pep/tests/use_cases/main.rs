//! Runs the activity log's use cases end to end. To see each check, use `--nocapture`.
//!
//! The log, publishing service, read service, signatures, encryption and proofs are real. Sign-in,
//! the authorization rules, the KAS and auditors' access are stand-ins. So checks of who can read
//! what partly test the design, not the real services.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

#[path = "../common/mod.rs"]
mod common;

mod tdf;
mod world;

use activity_core::app::{self, PUBLISHED};
use activity_core::entry::PartKind::{Core, Identity};
use activity_core::note::open_signed_checkpoint;
use activity_core::verify::verify_consistency;
use activity_log::{DirTiles, read_checkpoint, replay};
use activity_pep::{api, registry::Registry, token::TokenVerifier};
use base64::{Engine, prelude::BASE64_STANDARD};
use ciborium::Value;
use serde_json::json;
use std::fs;
use tempfile::tempdir;
use tlog_core::consistency_proof;
use tlog_tiles::TileHashReader;
use world::{Kas, Producer, Seen, SignIn, Zone, hex, random, reader};

/// Months are numbered, so that the second one can be tried without waiting for it.
const THIS_MONTH: u32 = 1;
const NEXT_MONTH: u32 = 2;

fn check(what: &str, ok: bool) {
    assert!(ok, "{what}");
    println!("  ok    {what}");
}

/// An app on someone's device, publishing through the real publishing service.
struct App {
    pep: String,
    account: &'static str,
    /// What the access token says the user can read.
    entitlements: Vec<String>,
    producer: Producer,
}

impl App {
    async fn send(&self, method: reqwest::Method, path: &str, body: Vec<u8>) -> u16 {
        let mut claims = common::claims(self.account, world::now().cast_signed());
        let entitlements = self.entitlements.iter().cloned().map(Value::from);
        let entitlements = Value::Array(entitlements.collect());
        claims.push(("arkavo_entitlements".into(), entitlements));
        let request = reqwest::Client::new()
            .request(method, format!("{}{path}", self.pep))
            .header(
                "authorization",
                format!("Bearer {}", common::mint("a", claims)),
            )
            .body(body);
        request.send().await.unwrap().status().as_u16()
    }

    async fn register(&self, zone: &Zone) -> u16 {
        let vkey = self.producer.verifier().to_vkey();
        let key = self.producer.signing_key();
        let proof = app::sign_registration(&key, &vkey, &zone.origin, self.account).unwrap();
        let body = json!({"vkey": vkey, "signature": BASE64_STANDARD.encode(proof)});
        let body = body.to_string().into_bytes();
        self.send(reqwest::Method::POST, "/v1/producers", body)
            .await
    }

    async fn publish(&self, entry: Vec<u8>) -> u16 {
        self.send(reqwest::Method::POST, "/v1/activity", entry)
            .await
    }
}

fn cores(seen: &[Seen]) -> Vec<&[u8]> {
    seen.iter().filter_map(|s| s.core.as_deref()).collect()
}

#[tokio::test]
async fn use_cases() {
    let root = tempdir().unwrap();
    let mut sign_in = SignIn::default();
    let mut kas = Kas::new();
    let mut camera = Producer::new("c2pa.example.com");
    let mut pep = Producer::new("pep.example.com");
    let producers = [&kas.producer, &camera, &pep];
    let eu = Zone::start(root.path(), "eu", true, &producers).await;
    let us = Zone::start(root.path(), "us", false, &producers).await;
    let kas_key = kas.public_key();

    println!("1. App publishing (EU): a creator's app says it published a stream");
    let keys = common::KeyServer::start("a", "b").await;
    let tokens = TokenVerifier::new(
        keys.url.clone(),
        common::ISSUER.into(),
        common::AUDIENCE.into(),
    );
    let registry = Registry::open(&root.path().join("accounts.db"), &eu.app_keys).unwrap();
    let router = api::router(tokens.unwrap(), registry, &eu.origin, &eu.url).unwrap();
    let alice = [sign_in.owner("alice", THIS_MONTH)];
    let bob = [sign_in.owner("bob", THIS_MONTH)];
    let app = App {
        pep: world::serve(router).await,
        account: common::ALICE,
        entitlements: alice.to_vec(),
        producer: Producer::new(&format!("app-{}", hex(&random::<16>()))),
    };
    let mut stream = vec![];
    ciborium::into_writer(&Value::Map(vec![(1.into(), 2.into())]), &mut stream).unwrap();
    check("the app registers its key", app.register(&eu).await == 200);
    let part = (Core, stream.as_slice(), bob.as_slice());
    let entry = app.producer.entry(&eu, PUBLISHED, &kas_key, &[part]);
    check(
        "it can't publish under someone else's pseudonym",
        app.publish(entry).await == 400,
    );
    let part = (Core, stream.as_slice(), alice.as_slice());
    let entry = app.producer.entry(&eu, PUBLISHED, &kas_key, &[part]);
    check(
        "the app publishes the entry",
        app.publish(entry).await == 200,
    );
    let seen = eu.read(&kas, &alice).await;
    check(
        "the creator reads it back",
        cores(&seen) == [stream.as_slice()],
    );
    check(
        "someone else sees nothing",
        eu.read(&kas, &bob).await.is_empty(),
    );

    println!("\n2. Streaming (EU): viewers open the stream");
    let subscriber = ["https://arkavo.net/attr/subscription/value/alice".to_owned()];
    let content = tdf::encrypt(b"live video", &subscriber, &kas_key).0;
    let viewer = ("bob", subscriber.as_slice());
    let opened = kas.open_content(&eu, "streaming", &content, viewer, &alice, &[]);
    let opened = opened.await;
    check(
        "a subscriber gets the stream",
        opened == Ok(b"live video".into()),
    );
    let stranger = kas.open_content(&eu, "streaming", &content, ("carol", &[]), &alice, &[]);
    check(
        "a non-subscriber is refused",
        stranger.await == Err("denied"),
    );
    let seen = eu.read(&kas, &alice).await;
    let expected: [&[u8]; 2] = [b"key released", b"denied"];
    check(
        "the creator sees both attempts",
        cores(&seen)[1..] == expected,
    );
    check(
        "but not who made them",
        seen.iter().all(|s| s.identity.is_none()),
    );
    println!("  todo  creators should get counts only, with small ones hidden");
    let named = kas.open_content(&eu, "streaming", &content, viewer, &alice, &alice);
    check(
        "no key without a log entry: the EU log refuses names, so the KAS refuses the key",
        named.await == Err("couldn't log it"),
    );
    let next = [sign_in.owner("alice", NEXT_MONTH)];
    let opened = kas.open_content(&eu, "streaming", &content, viewer, &next, &[]);
    opened.await.unwrap();
    check("next month has a new pseudonym", alice != next);
    let both = [alice.clone(), next.clone()].concat();
    let mut counts = vec![];
    for who in [&alice[..], &next, &both] {
        counts.push(eu.read(&kas, who).await.len());
    }
    check("a token for both months reads both", counts == [3, 1, 4]);

    println!("\n3. FINRA records (US): an employee opens a firm's record");
    let firm = [sign_in.owner("firm", THIS_MONTH)];
    let auditor = [reader("audit-finra-records-us-2026-12")];
    let other_auditor = [reader("audit-finra-records-us-2026-11")];
    let readers = [firm.clone(), auditor.clone()].concat();
    let record = tdf::encrypt(b"trade blotter", &firm, &kas_key).0;
    let employee = ("employee 42", firm.as_slice());
    let opened = kas.open_content(&us, "finra-records", &record, employee, &readers, &readers);
    check("the employee gets the record", opened.await.is_ok());
    let sees_who = |seen: Vec<Seen>| {
        seen.len() == 1 && seen[0].identity.as_deref() == Some(b"employee 42".as_slice())
    };
    check(
        "the firm sees who opened it",
        sees_who(us.read(&kas, &firm).await),
    );
    check(
        "so does the auditor for that month",
        sees_who(us.read_as_auditor(&kas, &auditor)),
    );
    check(
        "another month's auditor doesn't",
        us.read_as_auditor(&kas, &other_auditor).is_empty(),
    );
    check("another firm doesn't", us.read(&kas, &bob).await.is_empty());
    let part = (
        Core,
        b"an auditor read your entries".as_slice(),
        firm.as_slice(),
    );
    pep.log(&us, "audit.access", &kas_key, &[part])
        .await
        .unwrap();
    let seen = us.read(&kas, &firm).await;
    check(
        "the firm can read an 'auditor looked' entry (written by hand here)",
        seen.len() == 2,
    );

    println!("\n4. EU evidence: a court reads what it's entitled to");
    let court = [reader("audit-eu-evidence-de-2026-12")];
    let other_court = [reader("audit-eu-evidence-fr-2026-12")];
    let readers = [alice.clone(), court.clone()].concat();
    let part = (Core, b"document opened".as_slice(), readers.as_slice());
    let logged = kas
        .producer
        .log(&eu, "eu-evidence", &kas_key, &[part])
        .await;
    let found = eu.read_as_auditor(&kas, &court);
    let only_that = found.len() == 1 && Ok(found[0].index) == logged;
    check("a German court reads that entry and no other", only_that);
    check(
        "a French court reads nothing",
        eu.read_as_auditor(&kas, &other_court).is_empty(),
    );
    let name = (Identity, b"alice".as_slice(), readers.as_slice());
    let refused = kas
        .producer
        .log(&eu, "eu-evidence", &kas_key, &[part, name])
        .await;
    check(
        "the EU log refuses an entry that says who",
        refused == Err(400),
    );

    println!("\n5. C2PA capture (US): a camera's content signature was valid when captured");
    let part = (Core, b"signature valid".as_slice(), alice.as_slice());
    let logged = camera.log(&us, "c2pa-capture", &kas_key, &[part]).await;
    check("the capture is logged", logged.is_ok());
    let public = us.read(&kas, &[]).await;
    check("the public can read nothing", public.is_empty());
    // Checks the inclusion proof, without decrypting anything.
    let entry = us.proven_entry(logged.unwrap());
    check(
        "but anyone given the entry can prove it's in the log",
        !entry.is_empty(),
    );

    println!("\n6. Forged and altered entries");
    let mut forger = Producer::new("kas.example.com");
    let part = (Core, b"nothing happened".as_slice(), alice.as_slice());
    let forged = forger.log(&us, "streaming", &kas_key, &[part]).await;
    check(
        "an entry with a forged signature is refused",
        forged == Err(401),
    );
    let wrong_zone = kas.producer.entry(&eu, "streaming", &kas_key, &[part]);
    let request = reqwest::Client::new().post(format!("{}/v1/entries", us.url));
    let status = request.body(wrong_zone).send().await.unwrap().status();
    check("an EU entry is refused by the US log", status == 400);
    let old = fs::read(us.dir.join("checkpoint")).unwrap();
    let part = (Core, b"one more".as_slice(), alice.as_slice());
    camera
        .log(&us, "c2pa-capture", &kas_key, &[part])
        .await
        .unwrap();
    let old = open_signed_checkpoint(&old, &us.origin, &us.key).unwrap();
    let new = read_checkpoint(&us.dir, &us.origin, &us.key).unwrap();
    let tiles = DirTiles::new(&us.dir);
    let hashes = TileHashReader::new(new.size(), *new.hash(), &tiles);
    let proof = consistency_proof(new.size(), old.size(), &hashes).unwrap();
    let grew = verify_consistency(&old, &new, &proof).is_ok();
    check("the log only grew: nothing older changed", grew);
    let entries = us.dir.join("tile/entries");
    let bundle = fs::read_dir(entries.join("000.p")).unwrap();
    let bundle = bundle.map(|f| f.unwrap().path()).max().unwrap();
    let mut data = fs::read(&bundle).unwrap();
    data[5000] ^= 1;
    fs::write(&bundle, data).unwrap();
    let altered = replay(&us.dir, &us.origin, &us.key, |_, _| ());
    check("the verifier notices an altered entry", altered.is_err());

    println!("\n7. Erasure (EU): the creator asks to be forgotten");
    let status = app.send(reqwest::Method::DELETE, "/v1/producers", vec![]);
    check(
        "the publishing service forgets their keys",
        status.await == 204,
    );
    sign_in.forget("alice");
    let after = [sign_in.owner("alice", THIS_MONTH)];
    check(
        "their new pseudonym opens none of the old entries",
        eu.read(&kas, &after).await.is_empty(),
    );
    let intact = replay(&eu.dir, &eu.origin, &eu.key, |_, _| ());
    check("the log still verifies", intact.is_ok());
    println!("  todo  the old pseudonym still links that month's entries to each other");
}
