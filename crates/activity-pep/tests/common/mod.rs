//! A stand-in for the identity service.
#![allow(dead_code)]

use axum::{Router, routing::get};
use base64::{Engine, prelude::BASE64_URL_SAFE_NO_PAD};
use ciborium::Value;
use coset::{AsCborValue, CborSerializable, CoseKeyBuilder, CoseSign1Builder, HeaderBuilder, iana};
use p256::ecdsa::{Signature, SigningKey, signature::Signer};
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use tokio::{net::TcpListener, task::JoinHandle};

pub const ISSUER: &str = "https://identity.arkavo.net";
pub const AUDIENCE: &str = "https://platform.arkavo.net";
pub const ALICE: &str = "a11ce000-0000-4000-8000-000000000000";
pub const BOB: &str = "b0b00000-0000-4000-8000-000000000000";

pub type Claims = Vec<(Value, Value)>;

fn signing_key(kid: &str) -> SigningKey {
    SigningKey::from_slice(&[kid.as_bytes()[0]; 32]).unwrap()
}

/// What authnz-rs puts in a person's token.
pub fn claims(account: &str, now: i64) -> Claims {
    let audience = Value::Array(vec!["arkavo".into(), AUDIENCE.into()]);
    vec![
        (1.into(), ISSUER.into()),
        (2.into(), account.into()),
        (3.into(), audience),
        (4.into(), (now + 3600).into()),
        (6.into(), now.into()),
        ("arkavo_account_id".into(), account.into()),
    ]
}

/// Signs a token with the key called `kid`.
pub fn mint(kid: &str, claims: Claims) -> String {
    let mut payload = Vec::new();
    ciborium::into_writer(&Value::Map(claims), &mut payload).unwrap();
    let header = HeaderBuilder::new()
        .algorithm(iana::Algorithm::ES256)
        .key_id(kid.into())
        .build();
    let sign1 = CoseSign1Builder::new()
        .protected(header)
        .payload(payload)
        .create_signature(b"", |data| {
            let signature: Signature = signing_key(kid).sign(data);
            signature.to_bytes().to_vec()
        })
        .build();
    let mut token = vec![0xd8, 0x3d];
    token.extend(sign1.to_vec().unwrap());
    BASE64_URL_SAFE_NO_PAD.encode(token)
}

pub struct KeyServer {
    pub url: String,
    pub requests: Arc<AtomicUsize>,
    task: JoinHandle<()>,
}

impl KeyServer {
    /// Replaces the key called `first` with `second`. The first request gets `first`, the next gets
    /// both, and the rest get `second`.
    pub async fn start(first: &'static str, second: &'static str) -> Self {
        let requests = Arc::new(AtomicUsize::new(0));
        let count = requests.clone();
        let keys = move || async move {
            let kids = match count.fetch_add(1, Ordering::SeqCst) {
                0 => vec![first],
                1 => vec![first, second],
                _ => vec![second],
            };
            let keys = kids.into_iter().map(|kid| {
                let point = signing_key(kid).verifying_key().to_sec1_point(false);
                let (x, y) = (point.x().unwrap().to_vec(), point.y().unwrap().to_vec());
                CoseKeyBuilder::new_ec2_pub_key(iana::EllipticCurve::P_256, x, y)
                    .key_id(kid.into())
                    .build()
                    .to_cbor_value()
                    .unwrap()
            });
            let mut body = Vec::new();
            ciborium::into_writer(&Value::Array(keys.collect()), &mut body).unwrap();
            body
        };
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://{}/cose-keys", listener.local_addr().unwrap());
        let router = Router::new().route("/cose-keys", get(keys));
        let task = tokio::spawn(async move { axum::serve(listener, router).await.unwrap() });
        Self {
            url,
            requests,
            task,
        }
    }

    pub async fn stop(self) {
        self.task.abort();
        let _ = self.task.await;
    }
}
