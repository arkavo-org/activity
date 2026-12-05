//! Checks access tokens issued by the identity service.
//!
//! Tokens are CWTs (RFC 8392) signed with ES256, sent as unpadded base64url.

use base64::{Engine, prelude::BASE64_URL_SAFE_NO_PAD};
use ciborium::Value;
use coset::iana::{self, Ec2KeyParameter, EnumI64};
use coset::{Algorithm, AsCborValue, CborSerializable, CoseKey, CoseSign1, KeyType, Label};
use p256::ecdsa::{Signature, VerifyingKey, signature::Verifier};
use reqwest::{Client, Url, redirect};
use std::collections::HashMap;
use std::sync::{PoisonError, RwLock};
use std::time::Duration;
use tokio::sync::Mutex;

/// Tag #6.61, which marks a CWT.
const CWT_TAG: [u8; 2] = [0xd8, 0x3d];
/// Allowed difference between clocks, in seconds.
const SKEW: i64 = 60;
const REFETCH_SECS: u64 = 10;
/// How long keys are trusted before checking that they haven't been withdrawn.
const MAX_KEY_AGE_SECS: u64 = 300;

/// Why a token wasn't accepted.
#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
pub enum TokenError {
    #[error("invalid access token")]
    Invalid,
    #[error("can't get the identity service's keys")]
    KeysUnavailable,
}

/// Who a token belongs to.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Person {
    pub account: String,
    /// Attributes that decide what they can read.
    pub entitlements: Vec<String>,
}

/// Checks people's access tokens.
pub struct TokenVerifier {
    keys_url: String,
    issuer: String,
    audience: String,
    http: Client,
    /// The keys, and when they were fetched.
    keys: RwLock<(i64, HashMap<Vec<u8>, VerifyingKey>)>,
    last_fetch: Mutex<Option<(i64, Result<(), TokenError>)>>,
}

impl TokenVerifier {
    /// `keys_url` serves the identity service's COSE key set. It must use https, unless it's on
    /// this machine.
    ///
    /// # Errors
    ///
    /// Returns an error if the HTTP client can't start.
    pub fn new(keys_url: String, issuer: String, audience: String) -> Result<Self, reqwest::Error> {
        Ok(Self {
            http: http_client(&keys_url)?,
            keys_url,
            issuer,
            audience,
            keys: RwLock::default(),
            last_fetch: Mutex::default(),
        })
    }

    /// Returns the person the token belongs to. `now` is in Unix seconds.
    ///
    /// # Errors
    ///
    /// Returns an error if the token isn't valid or the keys to check it can't be fetched.
    pub async fn person(&self, token: &str, now: i64) -> Result<Person, TokenError> {
        let sign1 = decode(token).ok_or(TokenError::Invalid)?;
        let key = self.key(&sign1.protected.header.key_id, now).await?;
        sign1
            .verify_signature(b"", |signature, data| {
                key.verify(data, &Signature::from_slice(signature)?)
            })
            .map_err(|_| TokenError::Invalid)?;
        let payload = sign1.payload.as_deref().unwrap_or_default();
        self.read_person(payload, now).ok_or(TokenError::Invalid)
    }

    fn read_person(&self, mut payload: &[u8], now: i64) -> Option<Person> {
        let claims: Value = ciborium::from_reader(&mut payload).ok()?;
        if !payload.is_empty() {
            return None;
        }
        let claims = claims.as_map()?;
        let repeats = |i: usize| claims[..i].iter().any(|(k, _)| *k == claims[i].0);
        if (0..claims.len()).any(repeats) {
            return None;
        }
        let get = |key: Value| claims.iter().find(|(k, _)| *k == key).map(|(_, v)| v);
        let time = |key: i64| get(key.into()).map(|v| i64::try_from(v.as_integer()?).ok());

        let is_issuer = get(1.into())?.as_text() == Some(&self.issuer);
        let is_audience = |v: &Value| v.as_text() == Some(&self.audience);
        let for_us = match get(3.into())? {
            Value::Array(all) => all.iter().any(is_audience),
            one => is_audience(one),
        };
        let started = |time: Option<i64>| time.is_some_and(|t| t <= now + SKEW);
        let live = time(4)?? > now - SKEW && started(time(6)?) && time(5).is_none_or(started);
        // Devices and agents have the user's account ID too, and passkey attestations are signed
        // with the same keys.
        let is_person = get("arkavo_npe".into()).is_none() && get("typ".into()).is_none();
        if !(is_issuer && for_us && live && is_person) {
            return None;
        }
        // Service accounts have IDs like `client:<name>`.
        let account = get("arkavo_account_id".into())?.as_text()?;
        let entitlements = get("arkavo_entitlements".into()).and_then(Value::as_array);
        let entitlements = entitlements
            .into_iter()
            .flatten()
            .filter_map(Value::as_text);
        is_uuid(account).then(|| Person {
            account: account.to_owned(),
            entitlements: entitlements.map(str::to_owned).collect(),
        })
    }

    async fn key(&self, kid: &[u8], now: i64) -> Result<VerifyingKey, TokenError> {
        if let Some(key) = self.known_key(kid, now) {
            return Ok(key);
        }
        // The identity service may have changed its keys. Others wait here for the same answer.
        let mut last_fetch = self.last_fetch.lock().await;
        let recent = last_fetch.filter(|(at, _)| now.abs_diff(*at) < REFETCH_SECS);
        let result = match recent {
            Some((_, result)) => result,
            None => {
                let result = self
                    .fetch_keys(now)
                    .await
                    .ok_or(TokenError::KeysUnavailable);
                *last_fetch = Some((now, result));
                result
            }
        };
        self.known_key(kid, now)
            .ok_or(result.err().unwrap_or(TokenError::Invalid))
    }

    fn known_key(&self, kid: &[u8], now: i64) -> Option<VerifyingKey> {
        let keys = self.keys.read().unwrap_or_else(PoisonError::into_inner);
        let (fetched, keys) = &*keys;
        let is_fresh = now.abs_diff(*fetched) < MAX_KEY_AGE_SECS;
        keys.get(kid).filter(|_| is_fresh).copied()
    }

    async fn fetch_keys(&self, now: i64) -> Option<()> {
        let response = self.http.get(&self.keys_url).send().await.ok()?;
        let body = response.error_for_status().ok()?.bytes().await.ok()?;
        let keys: Value = ciborium::from_reader(&body[..]).ok()?;
        let keys: HashMap<_, _> = keys
            .into_array()
            .ok()?
            .into_iter()
            .filter_map(read_key)
            .collect();
        if keys.is_empty() {
            return None;
        }
        *self.keys.write().unwrap_or_else(PoisonError::into_inner) = (now, keys);
        Some(())
    }
}

fn is_uuid(id: &str) -> bool {
    let groups: Vec<&str> = id.split('-').collect();
    groups.iter().map(|g| g.len()).eq([8, 4, 4, 4, 12])
        && groups.concat().bytes().all(|b| b.is_ascii_hexdigit())
}

/// A client for calling `url`. It requires https, unless `url` is on this machine.
pub(crate) fn http_client(url: &str) -> Result<Client, reqwest::Error> {
    Client::builder()
        .https_only(!is_local(url))
        .redirect(redirect::Policy::none())
        .timeout(Duration::from_secs(10))
        .build()
}

fn is_local(url: &str) -> bool {
    let url = Url::parse(url).ok();
    let host = url.as_ref().and_then(Url::host_str);
    host.is_some_and(|h| ["localhost", "127.0.0.1", "[::1]"].contains(&h))
}

fn decode(token: &str) -> Option<CoseSign1> {
    let bytes = BASE64_URL_SAFE_NO_PAD.decode(token).ok()?;
    let sign1 = CoseSign1::from_slice(bytes.strip_prefix(&CWT_TAG)?).ok()?;
    let header = &sign1.protected.header;
    let is_es256 = header.alg == Some(Algorithm::Assigned(iana::Algorithm::ES256));
    let is_plain = header.crit.is_empty() && header.content_type.is_none();
    (is_es256 && is_plain && !header.key_id.is_empty()).then_some(sign1)
}

/// Reads a P-256 public key and its ID.
fn read_key(value: Value) -> Option<(Vec<u8>, VerifyingKey)> {
    let key = CoseKey::from_cbor_value(value).ok()?;
    let param = |name: Ec2KeyParameter| {
        let label = Label::Int(name.to_i64());
        key.params.iter().find(|(l, _)| *l == label).map(|(_, v)| v)
    };
    let is_es256_key = key
        .alg
        .as_ref()
        .is_none_or(|alg| *alg == Algorithm::Assigned(iana::Algorithm::ES256));
    let allows_verify = key.key_ops.is_empty()
        || key
            .key_ops
            .contains(&coset::KeyOperation::Assigned(iana::KeyOperation::Verify));
    let is_p256 = key.kty == KeyType::Assigned(iana::KeyType::EC2)
        && param(Ec2KeyParameter::Crv)? == &Value::from(iana::EllipticCurve::P_256.to_i64());
    let x = param(Ec2KeyParameter::X)?.as_bytes()?;
    let y = param(Ec2KeyParameter::Y)?.as_bytes()?;
    if !is_p256 || !is_es256_key || !allows_verify || key.key_id.is_empty() {
        return None;
    }
    let point = [&[4], x.as_slice(), y].concat();
    let public_key = VerifyingKey::from_sec1_bytes(&point).ok()?;
    Some((key.key_id, public_key))
}
