//! The services, and the stand-ins for the ones that don't exist yet.

use crate::{common, tdf};
use activity_core::entry::{Entry, Envelope, PartKind, PartRef};
use activity_core::note::{MlDsa87NoteSigner, MlDsa87NoteVerifier};
use activity_core::verify::verify_inclusion;
use activity_log::{DirTiles, LogWriter, ingest, read_checkpoint, read_entry, replay};
use activity_pep::{read, token::TokenVerifier};
use base64::{Engine, prelude::BASE64_STANDARD};
use getrandom::SysRng;
use getrandom::rand_core::TryRng;
use ml_dsa::{MlDsa87, SigningKey};
use opentdf_kas::KasMlKemKeypair;
use serde_json::Value;
use signed_note::KeyName;
use std::collections::{BTreeMap, HashMap};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};
use tlog_core::inclusion_proof;
use tlog_tiles::TileHashReader;
use tokio::net::TcpListener;

/// Attribute listing who may read a part. The reader needs any one of the values.
const READER: &str = "https://arkavo.net/attr/log-reader/value/";

/// An encrypted part before encryption: what it is, what it says, and who may read it.
pub type Part<'a> = (PartKind, &'a [u8], &'a [String]);

pub fn now() -> u64 {
    let now = SystemTime::now().duration_since(UNIX_EPOCH).unwrap();
    now.as_secs()
}

pub fn random<const N: usize>() -> [u8; N] {
    let mut bytes = [0; N];
    SysRng.try_fill_bytes(&mut bytes).unwrap();
    bytes
}

pub fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

pub fn reader(name: &str) -> String {
    format!("{READER}{name}")
}

pub fn note_signer(name: &str, seed: [u8; 32]) -> MlDsa87NoteSigner {
    MlDsa87NoteSigner::from_seed(KeyName::new(name.into()).unwrap(), &seed)
}

/// STAND-IN for authnz-rs: links accounts to monthly pseudonyms, and can forget them.
#[derive(Default)]
pub struct SignIn {
    pseudonyms: HashMap<(String, u32), String>,
}

impl SignIn {
    /// The attribute that lets an account read its own entries for one month.
    pub fn owner(&mut self, account: &str, month: u32) -> String {
        self.pseudonyms
            .entry((account.into(), month))
            .or_insert_with(|| reader(&format!("owner-{}", hex(&random::<16>()))))
            .clone()
    }

    pub fn forget(&mut self, account: &str) {
        self.pseudonyms.retain(|(a, _), _| a != account);
    }
}

/// STAND-IN for the authorization service. A test against the real platform code gave the same
/// answers for an any-of attribute.
fn may_read(entitlements: &[String], attributes: &[String]) -> bool {
    attributes.iter().any(|a| entitlements.contains(a))
}

/// A log for one legal zone.
pub struct Zone {
    pub dir: PathBuf,
    pub origin: String,
    pub url: String,
    pub key: MlDsa87NoteVerifier,
    pub app_keys: PathBuf,
    log: Arc<read::Log>,
    /// Where the read service listens.
    read_url: String,
    _keys: common::KeyServer,
}

impl Zone {
    pub async fn start(
        root: &Path,
        name: &str,
        refuse_identity: bool,
        producers: &[&Producer],
    ) -> Self {
        let dir = root.join(name);
        let origin = format!("activity.arkavo.net/{name}/test");
        let signer = note_signer(&origin, random());
        let key = signer.verifier();
        let writer = LogWriter::open(&dir, &origin, signer).unwrap();
        let app_keys = root.join(format!("{name}-producers/apps"));
        let keys = producers.iter().map(|p| (p.id.clone(), p.verifier()));
        let config = ingest::Config {
            producers: keys.collect(),
            app_keys: app_keys.clone(),
            refuse_identity,
        };
        let url = serve(ingest::router(writer, config).unwrap()).await;

        let seen = root.join(format!("{name}-seen"));
        let log = Arc::new(read::Log::open(&dir, &origin, key.clone(), &seen).unwrap());
        let keys = common::KeyServer::start("a", "b").await;
        let (issuer, audience) = (common::ISSUER.into(), common::AUDIENCE.into());
        let tokens = TokenVerifier::new(keys.url.clone(), issuer, audience).unwrap();
        let decisions = common::DecisionServer::start().await.decisions();
        Self {
            dir,
            origin,
            url,
            key,
            app_keys,
            read_url: serve(read::router(log.clone(), tokens, decisions)).await,
            log,
            _keys: keys,
        }
    }

    /// The entry at `index`, checked against the log's signed checkpoint.
    pub fn proven_entry(&self, index: u64) -> Vec<u8> {
        let checkpoint = read_checkpoint(&self.dir, &self.origin, &self.key).unwrap();
        let entry = read_entry(&self.dir, &checkpoint, index).unwrap();
        let tiles = DirTiles::new(&self.dir);
        let hashes = TileHashReader::new(checkpoint.size(), *checkpoint.hash(), &tiles);
        let proof = inclusion_proof(checkpoint.size(), index, &hashes).unwrap();
        verify_inclusion(&checkpoint, index, &entry, &proof).unwrap();
        entry
    }

    /// What a person with these pseudonyms sees, oldest first. This uses the real read service.
    pub async fn read(&self, kas: &Kas, pseudonyms: &[String]) -> Vec<Seen> {
        self.log.refresh().unwrap(); // activity-readd does this every second
        let mut claims = common::claims(common::ALICE, now().cast_signed());
        let entitlements = pseudonyms.iter().cloned().map(ciborium::Value::from);
        let entitlements = ciborium::Value::Array(entitlements.collect());
        claims.push(("arkavo_entitlements".into(), entitlements));
        let response = reqwest::Client::new()
            .get(format!("{}/v1/activity?limit=100", self.read_url))
            .bearer_auth(common::mint("a", claims))
            .send()
            .await
            .unwrap();
        let page: Value = serde_json::from_slice(&response.bytes().await.unwrap()).unwrap();
        let entries = page["entries"].as_array().unwrap().iter().rev();
        entries
            .map(|e| {
                let entry = BASE64_STANDARD.decode(e["entry"].as_str().unwrap());
                let index = e["index"].as_u64().unwrap();
                see(kas, index, &entry.unwrap(), pseudonyms).unwrap()
            })
            .collect()
    }

    /// STAND-IN for auditor access, which the read service doesn't have yet.
    pub fn read_as_auditor(&self, kas: &Kas, entitlements: &[String]) -> Vec<Seen> {
        let mut size = 0;
        replay(&self.dir, &self.origin, &self.key, |_, _| size += 1).unwrap();
        (0..size)
            .filter_map(|index| see(kas, index, &self.proven_entry(index), entitlements))
            .collect()
    }
}

/// Decrypts the parts of an entry that someone may read, if there are any.
fn see(kas: &Kas, index: u64, entry: &[u8], entitlements: &[String]) -> Option<Seen> {
    let entry = Entry::decode(entry).unwrap();
    let envelope = entry.envelope().unwrap();
    let open = |kind| {
        let data = kas.open_part(entry.parts.get(&kind)?, entitlements)?;
        Some(check_part(&data, &envelope.parts[&kind]))
    };
    let (core, identity) = (open(PartKind::Core), open(PartKind::Identity));
    (core.is_some() || identity.is_some()).then_some(Seen {
        index,
        core,
        identity,
    })
}

/// Checks a decrypted part against what its producer signed, and returns the record.
fn check_part((data, key): &(Vec<u8>, Vec<u8>), part: &PartRef) -> Vec<u8> {
    let (salt, record) = data.split_at(48);
    assert_eq!(tdf::hmac384(salt, record), part.plaintext_commitment);
    assert_eq!(key_commitment(key), part.key_commitment);
    record.to_vec()
}

fn key_commitment(key: &[u8]) -> [u8; 48] {
    tdf::hmac384(key, b"activity.arkavo.net/key-commitment/v1")
}

/// An entry as a reader sees it. Parts they may not read are missing.
pub struct Seen {
    pub index: u64,
    pub core: Option<Vec<u8>>,
    pub identity: Option<Vec<u8>>,
}

pub async fn serve(router: axum::Router) -> String {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}", listener.local_addr().unwrap());
    tokio::spawn(async move { axum::serve(listener, router).await.unwrap() });
    url
}

/// Whoever creates and signs an entry.
pub struct Producer {
    pub id: String,
    seed: [u8; 32],
    next: HashMap<String, u64>,
}

impl Producer {
    pub fn new(id: &str) -> Self {
        Self {
            id: id.into(),
            seed: random(),
            next: HashMap::new(),
        }
    }

    pub fn verifier(&self) -> MlDsa87NoteVerifier {
        note_signer(&self.id, self.seed).verifier()
    }

    pub fn signing_key(&self) -> SigningKey<MlDsa87> {
        SigningKey::from_seed(&self.seed.into())
    }

    pub fn entry(&self, zone: &Zone, profile: &str, kas_key: &str, parts: &[Part]) -> Vec<u8> {
        let mut refs = BTreeMap::new();
        let mut tdfs = BTreeMap::new();
        for (kind, record, readers) in parts {
            let salt = random::<48>();
            let (part, key) = tdf::encrypt(&[&salt, *record].concat(), readers, kas_key);
            let digests = activity_core::tdf::digests(&part).unwrap();
            let part_ref = PartRef {
                tdf_hash: digests.tdf,
                ciphertext_hash: digests.ciphertext,
                policy_hash: digests.policy,
                plaintext_commitment: tdf::hmac384(&salt, record),
                key_commitment: key_commitment(&key),
            };
            refs.insert(*kind, part_ref);
            tdfs.insert(*kind, part);
        }
        let envelope = Envelope {
            log_origin: zone.origin.clone(),
            producer_id: self.id.clone(),
            producer_seq: self.next.get(&zone.origin).copied().unwrap_or_default(),
            time_bucket: now() / 3600 * 3600,
            profile_id: profile.into(),
            owner_tag: random(),
            parts: refs,
        };
        let entry = Entry::sign(&envelope, tdfs, &self.signing_key()).unwrap();
        entry.encode()
    }

    /// Writes an entry to the log. Returns its place, or the log's status code.
    pub async fn log(
        &mut self,
        zone: &Zone,
        profile: &str,
        kas_key: &str,
        parts: &[Part<'_>],
    ) -> Result<u64, u16> {
        let entry = self.entry(zone, profile, kas_key, parts);
        let request = reqwest::Client::new().post(format!("{}/v1/entries", zone.url));
        let response = request.body(entry).send().await.map_err(|_| 0_u16)?;
        let status = response.status().as_u16();
        let body = response.bytes().await.unwrap_or_default();
        let body: Value = serde_json::from_slice(&body).unwrap_or_default();
        let index = body["index"].as_u64().ok_or(status)?;
        *self.next.entry(zone.origin.clone()).or_default() += 1;
        Ok(index)
    }
}

/// STAND-IN for a key server. It logs every attempt to open content before it gives out the key.
pub struct Kas {
    key: KasMlKemKeypair,
    pub producer: Producer,
}

impl Kas {
    pub fn new() -> Self {
        Self {
            key: tdf::new_kas_key(),
            producer: Producer::new("kas.example.com"),
        }
    }

    pub fn public_key(&self) -> String {
        self.key.public_key_pem().to_owned()
    }

    /// Opens content for someone, if they're entitled to it and the attempt can be logged.
    /// `owner` is who may see that it happened, and `who` is who may see who did it.
    pub async fn open_content(
        &mut self,
        zone: &Zone,
        profile: &str,
        content: &[u8],
        person: (&str, &[String]),
        owner: &[String],
        who: &[String],
    ) -> Result<Vec<u8>, &'static str> {
        let (name, entitlements) = person;
        let allowed = may_read(entitlements, &tdf::attributes(content));
        let outcome: &[u8] = if allowed { b"key released" } else { b"denied" };
        let mut parts = vec![(PartKind::Core, outcome, owner)];
        if !who.is_empty() {
            parts.push((PartKind::Identity, name.as_bytes(), who));
        }
        let key = self.public_key();
        let logged = self.producer.log(zone, profile, &key, &parts).await;
        match (logged, allowed) {
            (Err(_), _) => Err("couldn't log it"),
            (Ok(_), false) => Err("denied"),
            (Ok(_), true) => Ok(tdf::decrypt(content, &self.key).0),
        }
    }

    /// Opens part of a log entry, if the reader is entitled to it.
    fn open_part(&self, part: &[u8], entitlements: &[String]) -> Option<(Vec<u8>, Vec<u8>)> {
        may_read(entitlements, &tdf::attributes(part)).then(|| tdf::decrypt(part, &self.key))
    }
}
