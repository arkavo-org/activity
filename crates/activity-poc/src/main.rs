//! Runs the activity log's use cases end to end on one machine.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

#[path = "../../activity-pep/tests/common/mod.rs"]
mod tokens;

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
use std::cell::Cell;
use std::fs;
use std::process::ExitCode;
use tempfile::tempdir;
use tlog_core::consistency_proof;
use tlog_tiles::TileHashReader;
use world::{Kas, Producer, Seen, SignIn, Zone, hex, random, reader};

/// Months are numbered, so that the second one can be tried without waiting for it.
const THIS_MONTH: u32 = 1;
const NEXT_MONTH: u32 = 2;

#[derive(Default)]
struct Report {
    failed: Cell<u32>,
}

impl Report {
    fn check(&self, what: &str, ok: bool) {
        println!("  {}  {what}", if ok { "ok  " } else { "FAIL" });
        self.failed.set(self.failed.get() + u32::from(!ok));
    }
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
        let mut claims = tokens::claims(self.account, world::now().cast_signed());
        let entitlements = self.entitlements.iter().cloned().map(Value::from);
        let entitlements = Value::Array(entitlements.collect());
        claims.push(("arkavo_entitlements".into(), entitlements));
        let request = reqwest::Client::new()
            .request(method, format!("{}{path}", self.pep))
            .header(
                "authorization",
                format!("Bearer {}", tokens::mint("a", claims)),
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

#[tokio::main]
async fn main() -> ExitCode {
    println!("Real:      log, publishing service, ML-DSA-87 signatures, ML-KEM-1024 TDFs, proofs");
    println!("Stand-ins: sign-in, authorization rules, KAS. Sketch: read service");
    println!("So checks of who can read what test the design, not the real services.\n");
    let report = Report::default();
    run(&report).await;
    match report.failed.get() {
        0 => {
            println!("\nEvery check passed.");
            ExitCode::SUCCESS
        }
        n => {
            println!("\n{n} checks failed.");
            ExitCode::FAILURE
        }
    }
}

async fn run(report: &Report) {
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
    let keys = tokens::KeyServer::start("a", "b").await;
    let tokens = TokenVerifier::new(
        keys.url.clone(),
        tokens::ISSUER.into(),
        tokens::AUDIENCE.into(),
    );
    let registry = Registry::open(&root.path().join("accounts.db"), &eu.app_keys).unwrap();
    let router = api::router(tokens.unwrap(), registry, &eu.origin, &eu.url).unwrap();
    let alice = [sign_in.owner("alice", THIS_MONTH)];
    let bob = [sign_in.owner("bob", THIS_MONTH)];
    let app = App {
        pep: world::serve(router).await,
        account: tokens::ALICE,
        entitlements: alice.to_vec(),
        producer: Producer::new(&format!("app-{}", hex(&random::<16>()))),
    };
    let mut stream = vec![];
    ciborium::into_writer(&Value::Map(vec![(1.into(), 2.into())]), &mut stream).unwrap();
    report.check("the app registers its key", app.register(&eu).await == 200);
    let part = (Core, stream.as_slice(), bob.as_slice());
    let entry = app.producer.entry(&eu, PUBLISHED, &kas_key, &[part]);
    report.check(
        "it can't publish under someone else's pseudonym",
        app.publish(entry).await == 400,
    );
    let part = (Core, stream.as_slice(), alice.as_slice());
    let entry = app.producer.entry(&eu, PUBLISHED, &kas_key, &[part]);
    report.check(
        "the app publishes the entry",
        app.publish(entry).await == 200,
    );
    let seen = eu.read(&kas, &alice);
    report.check(
        "the creator reads it back",
        cores(&seen) == [stream.as_slice()],
    );
    report.check("someone else sees nothing", eu.read(&kas, &bob).is_empty());

    println!("\n2. Streaming (EU): viewers open the stream");
    let subscriber = ["https://arkavo.net/attr/subscription/value/alice".to_owned()];
    let content = tdf::encrypt(b"live video", &subscriber, &kas_key).0;
    let viewer = ("bob", subscriber.as_slice());
    let opened = kas.open_content(&eu, "streaming", &content, viewer, &alice, &[]);
    let opened = opened.await;
    report.check(
        "a subscriber gets the stream",
        opened == Ok(b"live video".into()),
    );
    let stranger = kas.open_content(&eu, "streaming", &content, ("carol", &[]), &alice, &[]);
    report.check(
        "a non-subscriber is refused",
        stranger.await == Err("denied"),
    );
    let seen = eu.read(&kas, &alice);
    let expected: [&[u8]; 2] = [b"key released", b"denied"];
    report.check(
        "the creator sees both attempts",
        cores(&seen)[1..] == expected,
    );
    report.check(
        "but not who made them",
        seen.iter().all(|s| s.identity.is_none()),
    );
    println!("  todo  creators should get counts only, with small ones hidden");
    let named = kas.open_content(&eu, "streaming", &content, viewer, &alice, &alice);
    report.check(
        "no key without a log entry: the EU log refuses names, so the KAS refuses the key",
        named.await == Err("couldn't log it"),
    );
    let next = [sign_in.owner("alice", NEXT_MONTH)];
    let opened = kas.open_content(&eu, "streaming", &content, viewer, &next, &[]);
    opened.await.unwrap();
    report.check("next month has a new pseudonym", alice != next);
    let both = [alice.clone(), next.clone()].concat();
    let count = |who: &[String]| eu.read(&kas, who).len();
    report.check(
        "a token for both months reads both",
        (count(&alice), count(&next), count(&both)) == (3, 1, 4),
    );

    println!("\n3. FINRA records (US): an employee opens a firm's record");
    let firm = [sign_in.owner("firm", THIS_MONTH)];
    let auditor = [reader("audit-finra-records-us-2026-12")];
    let other_auditor = [reader("audit-finra-records-us-2026-11")];
    let readers = [firm.clone(), auditor.clone()].concat();
    let record = tdf::encrypt(b"trade blotter", &firm, &kas_key).0;
    let employee = ("employee 42", firm.as_slice());
    let opened = kas.open_content(&us, "finra-records", &record, employee, &readers, &readers);
    report.check("the employee gets the record", opened.await.is_ok());
    let sees_who = |seen: Vec<Seen>| {
        seen.len() == 1 && seen[0].identity.as_deref() == Some(b"employee 42".as_slice())
    };
    report.check(
        "the firm sees who opened it",
        sees_who(us.read(&kas, &firm)),
    );
    report.check(
        "so does the auditor for that month",
        sees_who(us.read(&kas, &auditor)),
    );
    report.check(
        "another month's auditor doesn't",
        us.read(&kas, &other_auditor).is_empty(),
    );
    report.check("another firm doesn't", us.read(&kas, &bob).is_empty());
    let part = (
        Core,
        b"an auditor read your entries".as_slice(),
        firm.as_slice(),
    );
    pep.log(&us, "audit.access", &kas_key, &[part])
        .await
        .unwrap();
    let seen = us.read(&kas, &firm);
    report.check(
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
    let found = eu.read(&kas, &court);
    let only_that = found.len() == 1 && Ok(found[0].index) == logged;
    report.check("a German court reads that entry and no other", only_that);
    report.check(
        "a French court reads nothing",
        eu.read(&kas, &other_court).is_empty(),
    );
    let name = (Identity, b"alice".as_slice(), readers.as_slice());
    let refused = kas
        .producer
        .log(&eu, "eu-evidence", &kas_key, &[part, name])
        .await;
    report.check(
        "the EU log refuses an entry that says who",
        refused == Err(400),
    );

    println!("\n5. C2PA capture (US): a camera's content signature was valid when captured");
    let part = (Core, b"signature valid".as_slice(), alice.as_slice());
    let logged = camera.log(&us, "c2pa-capture", &kas_key, &[part]).await;
    report.check("the capture is logged", logged.is_ok());
    let public = us.read(&kas, &[]);
    report.check("the public can read nothing", public.is_empty());
    // Checks the inclusion proof, without decrypting anything.
    let entry = us.proven_entry(logged.unwrap());
    report.check(
        "but anyone given the entry can prove it's in the log",
        !entry.is_empty(),
    );

    println!("\n6. Forged and altered entries");
    let mut forger = Producer::new("kas.example.com");
    let part = (Core, b"nothing happened".as_slice(), alice.as_slice());
    let forged = forger.log(&us, "streaming", &kas_key, &[part]).await;
    report.check(
        "an entry with a forged signature is refused",
        forged == Err(401),
    );
    let wrong_zone = kas.producer.entry(&eu, "streaming", &kas_key, &[part]);
    let request = reqwest::Client::new().post(format!("{}/v1/entries", us.url));
    let status = request.body(wrong_zone).send().await.unwrap().status();
    report.check("an EU entry is refused by the US log", status == 400);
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
    report.check("the log only grew: nothing older changed", grew);
    let entries = us.dir.join("tile/entries");
    let bundle = fs::read_dir(entries.join("000.p")).unwrap();
    let bundle = bundle.map(|f| f.unwrap().path()).max().unwrap();
    let mut data = fs::read(&bundle).unwrap();
    data[5000] ^= 1;
    fs::write(&bundle, data).unwrap();
    let altered = replay(&us.dir, &us.origin, &us.key, |_, _| ());
    report.check("the verifier notices an altered entry", altered.is_err());

    println!("\n7. Erasure (EU): the creator asks to be forgotten");
    let status = app.send(reqwest::Method::DELETE, "/v1/producers", vec![]);
    report.check(
        "the publishing service forgets their keys",
        status.await == 204,
    );
    sign_in.forget("alice");
    let after = [sign_in.owner("alice", THIS_MONTH)];
    report.check(
        "their new pseudonym opens none of the old entries",
        eu.read(&kas, &after).is_empty(),
    );
    let intact = replay(&eu.dir, &eu.origin, &eu.key, |_, _| ());
    report.check("the log still verifies", intact.is_ok());
    println!("  todo  the old pseudonym still links that month's entries to each other");
}
