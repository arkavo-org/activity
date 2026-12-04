#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

mod common;

use activity_pep::token::{TokenError, TokenVerifier};
use base64::{Engine, prelude::BASE64_URL_SAFE_NO_PAD};
use ciborium::Value;
use common::{ALICE, AUDIENCE, BOB, Claims, ISSUER, KeyServer, claims, mint};
use std::sync::atomic::Ordering;

const NOW: i64 = 1_796_342_400;

fn verifier(url: &str) -> TokenVerifier {
    TokenVerifier::new(url.into(), ISSUER.into(), AUDIENCE.into()).unwrap()
}

async fn account(tokens: &TokenVerifier, token: &str, now: i64) -> Result<String, TokenError> {
    tokens.person(token, now).await.map(|person| person.account)
}

#[tokio::test]
async fn returns_the_account() {
    let server = KeyServer::start("a", "b").await;
    let token = mint("a", claims(ALICE, NOW));
    let account = account(&verifier(&server.url), &token, NOW).await;
    assert_eq!(account, Ok(ALICE.into()));
}

#[tokio::test]
async fn refuses_other_tokens() {
    let server = KeyServer::start("a", "b").await;
    let tokens = verifier(&server.url);
    let set = |key: Value, value: Option<Value>| -> Claims {
        let mut all = claims(ALICE, NOW);
        all.retain(|(k, _)| *k != key);
        all.extend(value.map(|value| (key, value)));
        all
    };
    let mut duplicate = claims(ALICE, NOW);
    duplicate.push(("arkavo_account_id".into(), BOB.into()));
    let cases = [
        ("issuer", set(1.into(), Some("https://evil.example".into()))),
        ("audience", set(3.into(), Some("arkavo".into()))),
        ("expired", set(4.into(), Some((NOW - 61).into()))),
        ("no expiry", set(4.into(), None)),
        ("not yet valid", set(5.into(), Some((NOW + 61).into()))),
        ("no account", set("arkavo_account_id".into(), None)),
        (
            "service account",
            set("arkavo_account_id".into(), Some("client:arkavo-kas".into())),
        ),
        (
            "device or agent",
            set("arkavo_npe".into(), Some(Value::Map(vec![]))),
        ),
        (
            "passkey attestation",
            set("typ".into(), Some("arkavo-passkey-credential".into())),
        ),
        ("duplicate", duplicate),
    ];
    for (name, claims) in cases {
        let result = account(&tokens, &mint("a", claims), NOW).await;
        assert_eq!(result, Err(TokenError::Invalid), "{name}");
    }

    let good = mint("a", claims(ALICE, NOW));
    let bytes = BASE64_URL_SAFE_NO_PAD.decode(&good).unwrap();
    let mut changed = bytes.clone();
    let alice = changed.windows(5).rposition(|w| w == b"a11ce").unwrap();
    changed[alice] = b'b';
    for (name, bytes) in [("changed", &changed[..]), ("untagged", &bytes[2..])] {
        let token = BASE64_URL_SAFE_NO_PAD.encode(bytes);
        let result = account(&tokens, &token, NOW).await;
        assert_eq!(result, Err(TokenError::Invalid), "{name}");
    }
    assert_eq!(account(&tokens, &good, NOW).await, Ok(ALICE.into()));
}

#[tokio::test]
async fn fetches_new_keys_at_most_every_10_seconds() {
    let server = KeyServer::start("a", "b").await;
    let requests = server.requests.clone();
    let tokens = verifier(&server.url);
    let [old, new, unknown] = ["a", "b", "c"].map(|kid| mint(kid, claims(ALICE, NOW)));
    assert_eq!(account(&tokens, &old, NOW).await, Ok(ALICE.into()));
    for token in [&new, &unknown] {
        let result = account(&tokens, token, NOW + 9).await;
        assert_eq!(result, Err(TokenError::Invalid));
    }
    assert_eq!(requests.load(Ordering::SeqCst), 1);
    assert_eq!(account(&tokens, &new, NOW + 10).await, Ok(ALICE.into()));
    assert_eq!(requests.load(Ordering::SeqCst), 2);

    server.stop().await;
    assert_eq!(account(&tokens, &old, NOW + 60).await, Ok(ALICE.into()));
    let result = account(&tokens, &unknown, NOW + 60).await;
    assert_eq!(result, Err(TokenError::KeysUnavailable));
}

#[tokio::test]
async fn withdrawn_keys_stop_working_after_5_minutes() {
    let server = KeyServer::start("a", "b").await;
    let tokens = verifier(&server.url);
    let [old, new] = ["a", "b"].map(|kid| mint(kid, claims(ALICE, NOW)));
    for (after, requests) in [(0, 1), (299, 1), (300, 2), (599, 2)] {
        let result = account(&tokens, &old, NOW + after).await;
        assert_eq!(result, Ok(ALICE.into()), "{after}");
        assert_eq!(server.requests.load(Ordering::SeqCst), requests, "{after}");
    }
    let result = account(&tokens, &old, NOW + 600).await;
    assert_eq!(result, Err(TokenError::Invalid));
    assert_eq!(account(&tokens, &new, NOW + 600).await, Ok(ALICE.into()));

    server.stop().await;
    assert_eq!(account(&tokens, &new, NOW + 899).await, Ok(ALICE.into()));
    let result = account(&tokens, &new, NOW + 900).await;
    assert_eq!(result, Err(TokenError::KeysUnavailable));
}

#[tokio::test]
async fn reports_missing_keys() {
    let server = KeyServer::start("a", "b").await;
    let tokens = verifier(&server.url);
    server.stop().await;
    let token = mint("a", claims(ALICE, NOW));
    for _ in 0..2 {
        let result = account(&tokens, &token, NOW).await;
        assert_eq!(result, Err(TokenError::KeysUnavailable));
    }
}
