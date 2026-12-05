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

#[tokio::test]
async fn rejects_empty_kid_without_fetching_keys() {
    use coset::{CborSerializable, CoseSign1Builder, HeaderBuilder, iana};
    use p256::ecdsa::{Signature, SigningKey, signature::Signer};

    let server = KeyServer::start("a", "b").await;
    let tokens = verifier(&server.url);
    server.stop().await;

    let mut payload = Vec::new();
    ciborium::into_writer(&Value::Map(claims(ALICE, NOW)), &mut payload).unwrap();
    let header = HeaderBuilder::new()
        .algorithm(iana::Algorithm::ES256)
        .build();
    let key = SigningKey::from_slice(&[b'a'; 32]).unwrap();
    let sign1 = CoseSign1Builder::new()
        .protected(header)
        .payload(payload)
        .create_signature(b"", |data| {
            let sig: Signature = key.sign(data);
            sig.to_bytes().to_vec()
        })
        .build();
    let mut raw = vec![0xd8, 0x3d];
    raw.extend(sign1.to_vec().unwrap());
    let empty_kid = BASE64_URL_SAFE_NO_PAD.encode(raw);
    assert_eq!(
        account(&tokens, &empty_kid, NOW).await,
        Err(TokenError::Invalid)
    );
}

#[tokio::test]
async fn ignores_non_es256_or_non_verify_cose_keys() {
    use axum::{Router, routing::get};
    use coset::{AsCborValue, CoseKeyBuilder, iana};
    use p256::ecdsa::SigningKey;
    use tokio::net::TcpListener;

    let signing = SigningKey::from_slice(&[b'a'; 32]).unwrap();
    let point = signing.verifying_key().to_sec1_point(false);
    let (x, y) = (point.x().unwrap().to_vec(), point.y().unwrap().to_vec());

    let wrong_alg =
        CoseKeyBuilder::new_ec2_pub_key(iana::EllipticCurve::P_256, x.clone(), y.clone())
            .key_id(b"wrong-alg".to_vec())
            .algorithm(iana::Algorithm::ECDH_ES_HKDF_256)
            .build()
            .to_cbor_value()
            .unwrap();
    let wrong_ops =
        CoseKeyBuilder::new_ec2_pub_key(iana::EllipticCurve::P_256, x.clone(), y.clone())
            .key_id(b"wrong-ops".to_vec())
            .add_key_op(iana::KeyOperation::DeriveBits)
            .build()
            .to_cbor_value()
            .unwrap();
    let valid = CoseKeyBuilder::new_ec2_pub_key(iana::EllipticCurve::P_256, x, y)
        .key_id(b"a".to_vec())
        .algorithm(iana::Algorithm::ES256)
        .add_key_op(iana::KeyOperation::Verify)
        .build()
        .to_cbor_value()
        .unwrap();
    let mut body = Vec::new();
    ciborium::into_writer(&Value::Array(vec![wrong_alg, wrong_ops, valid]), &mut body).unwrap();

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}/cose-keys", listener.local_addr().unwrap());
    let router = Router::new().route("/cose-keys", get(move || std::future::ready(body.clone())));
    let task = tokio::spawn(async move { axum::serve(listener, router).await.unwrap() });

    let tokens = verifier(&url);
    assert_eq!(
        account(&tokens, &mint("a", claims(ALICE, NOW)), NOW).await,
        Ok(ALICE.into())
    );
    assert_eq!(
        account(&tokens, &mint("wrong-alg", claims(ALICE, NOW)), NOW).await,
        Err(TokenError::Invalid)
    );
    assert_eq!(
        account(&tokens, &mint("wrong-ops", claims(ALICE, NOW)), NOW).await,
        Err(TokenError::Invalid)
    );
    task.abort();
}
