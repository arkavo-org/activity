//! HTTP API for apps.

use crate::registry::{Registry, RegistryError};
use crate::token::{Person, TokenError, TokenVerifier};
use activity_core::app::{self, OWNER, PUBLISHED};
use activity_core::entry::{Entry, MAX_ENTRY_LEN, PartKind};
use activity_core::note::MlDsa87NoteVerifier;
use axum::body::Bytes;
use axum::extract::{DefaultBodyLimit, State};
use axum::http::{HeaderMap, StatusCode, header};
use axum::response::{IntoResponse, Response};
use axum::routing::post;
use axum::{Json, Router};
use base64::{Engine, prelude::BASE64_STANDARD};
use serde::{Deserialize, de::IgnoredAny};
use serde_json::{Value, json};
use signed_note::NoteVerifier;
use std::collections::HashMap;
use std::sync::{Arc, Mutex, PoisonError};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

const REQUESTS_PER_HOUR: u32 = 100;

/// The log is for production, which has to wait for post-quantum TDFs.
#[derive(Debug, thiserror::Error)]
#[error("apps can only publish to logs whose origin ends in /test")]
pub struct NotATestLog;

struct Service {
    tokens: TokenVerifier,
    registry: Registry,
    origin: String,
    entries_url: String,
    http: reqwest::Client,
    /// The current hour, and how many requests each account has made in it.
    usage: Mutex<(i64, HashMap<String, u32>)>,
}

/// Serves `/v1/producers` and `/v1/activity`. `log_url` is where `activity-logd` listens.
///
/// # Errors
///
/// Returns an error if `origin` isn't a test log.
pub fn router(
    tokens: TokenVerifier,
    registry: Registry,
    origin: &str,
    log_url: &str,
) -> Result<Router, NotATestLog> {
    if !origin.ends_with("/test") {
        return Err(NotATestLog);
    }
    let service = Service {
        tokens,
        registry,
        origin: origin.to_owned(),
        entries_url: format!("{log_url}/v1/entries"),
        http: reqwest::Client::new(),
        usage: Mutex::default(),
    };
    Ok(Router::new()
        .route("/v1/producers", post(register).delete(forget))
        .route("/v1/activity", post(publish))
        .layer(DefaultBodyLimit::max(MAX_ENTRY_LEN))
        .with_state(Arc::new(service)))
}

async fn register(
    State(service): State<Arc<Service>>,
    headers: HeaderMap,
    body: Bytes,
) -> Result<Response, Response> {
    let (Person { account, .. }, now) = service.limited_caller(&headers).await?;
    let bad_request = |message| error(StatusCode::BAD_REQUEST, message);
    let body: Value = serde_json::from_slice(&body).map_err(|_| bad_request("malformed JSON"))?;
    let field = |name: &str| body[name].as_str().unwrap_or_default();
    let key =
        MlDsa87NoteVerifier::from_vkey(field("vkey")).map_err(|_| bad_request("malformed vkey"))?;
    let signature = BASE64_STANDARD
        .decode(field("signature"))
        .unwrap_or_default();
    if !app::verify_registration(&key, &service.origin, &account, &signature) {
        return Err(bad_request("the signature doesn't match the key"));
    }
    let producer = key.name().to_string();
    service
        .with_registry(move |registry| registry.register(&account, &key, now))
        .await?;
    Ok(Json(json!({"producer": producer})).into_response())
}

async fn forget(
    State(service): State<Arc<Service>>,
    headers: HeaderMap,
) -> Result<Response, Response> {
    let (Person { account, .. }, _) = service.caller(&headers).await?;
    service
        .with_registry(move |registry| registry.forget(&account))
        .await?;
    Ok(StatusCode::NO_CONTENT.into_response())
}

async fn publish(
    State(service): State<Arc<Service>>,
    headers: HeaderMap,
    body: Bytes,
) -> Result<Response, Response> {
    let (person, now) = service.limited_caller(&headers).await?;
    let malformed = |e| error(StatusCode::BAD_REQUEST, e);
    // The log checks the signature.
    let entry = Entry::decode(&body).map_err(malformed)?;
    let envelope = entry.envelope().map_err(malformed)?;
    if envelope.log_origin != service.origin {
        return Err(error(StatusCode::BAD_REQUEST, "entry is for another log"));
    }
    if envelope.profile_id != PUBLISHED || !envelope.parts.keys().eq([&PartKind::Core]) {
        let message = format!("apps can only publish {PUBLISHED} entries with just a core part");
        return Err(error(StatusCode::BAD_REQUEST, message));
    }
    if !entry.parts.values().all(|part| names_only(&person, part)) {
        let message = "the policy can only have one log-reader attribute, from the access token";
        return Err(error(StatusCode::BAD_REQUEST, message));
    }
    let hour = i64::try_from(envelope.time_bucket).unwrap_or(i64::MAX);
    let allowed = service
        .with_registry(move |r| r.may_publish(&person.account, &envelope.producer_id, hour, now))
        .await?;
    if !allowed {
        let message = "this key isn't registered to you, or doesn't cover the entry's time";
        return Err(error(StatusCode::FORBIDDEN, message));
    }
    service.forward(body).await.map_err(|e| {
        eprintln!("can't reach the log: {e}");
        error(
            StatusCode::BAD_GATEWAY,
            "can't reach the log; resend the same entry",
        )
    })
}

impl Service {
    /// Returns the caller and the time.
    async fn caller(&self, headers: &HeaderMap) -> Result<(Person, i64), Response> {
        let now = SystemTime::now().duration_since(UNIX_EPOCH);
        let now = now.map_or(0, |now| now.as_secs().cast_signed());
        let token = headers
            .get(header::AUTHORIZATION)
            .and_then(|value| value.to_str().ok()?.strip_prefix("Bearer "))
            .unwrap_or_default();
        let person = self.tokens.person(token, now).await.map_err(|e| {
            let status = match e {
                TokenError::Invalid => StatusCode::UNAUTHORIZED,
                TokenError::KeysUnavailable => StatusCode::SERVICE_UNAVAILABLE,
            };
            error(status, e)
        })?;
        Ok((person, now))
    }

    /// Like `caller`, but only if they may make another request this hour.
    async fn limited_caller(&self, headers: &HeaderMap) -> Result<(Person, i64), Response> {
        let (person, now) = self.caller(headers).await?;
        let mut usage = self.usage.lock().unwrap_or_else(PoisonError::into_inner);
        if usage.0 != now / 3600 {
            *usage = (now / 3600, HashMap::new());
        }
        let requests = usage.1.entry(person.account.clone()).or_default();
        if *requests >= REQUESTS_PER_HOUR {
            return Err(error(StatusCode::TOO_MANY_REQUESTS, "try again in an hour"));
        }
        *requests += 1;
        Ok((person, now))
    }

    /// Runs a registry call where it can block.
    async fn with_registry<T: Send + 'static>(
        self: &Arc<Self>,
        f: impl FnOnce(&Registry) -> Result<T, RegistryError> + Send + 'static,
    ) -> Result<T, Response> {
        let service = self.clone();
        let result = tokio::task::spawn_blocking(move || f(&service.registry)).await;
        match result {
            Ok(Ok(value)) => Ok(value),
            Ok(Err(e @ RegistryError::BadId)) => Err(error(StatusCode::BAD_REQUEST, e)),
            Ok(Err(e @ RegistryError::Taken)) => Err(error(StatusCode::CONFLICT, e)),
            Ok(Err(e)) => {
                eprintln!("registry error: {e}");
                Err(error(StatusCode::INTERNAL_SERVER_ERROR, "internal error"))
            }
            Err(_) => Err(error(StatusCode::INTERNAL_SERVER_ERROR, "internal error")),
        }
    }

    /// Sends an entry to the log and returns the log's answer.
    async fn forward(&self, entry: Bytes) -> reqwest::Result<Response> {
        let request = self.http.post(&self.entries_url).body(entry);
        let response = request.timeout(Duration::from_secs(30)).send().await?;
        let status = response.status();
        let json = [(header::CONTENT_TYPE, "application/json")];
        Ok((status, json, response.bytes().await?).into_response())
    }
}

/// Whether a TDF's policy names nobody else. Fields this doesn't know are refused, because the KAS
/// ignores case and merges repeated keys.
fn names_only(person: &Person, tdf: &[u8]) -> bool {
    #[derive(Deserialize)]
    #[serde(deny_unknown_fields)]
    struct Policy {
        #[serde(rename = "uuid")]
        _uuid: IgnoredAny,
        body: Body,
    }
    #[derive(Deserialize)]
    #[serde(deny_unknown_fields, rename_all = "camelCase")]
    struct Body {
        data_attributes: Vec<Attribute>,
        dissem: Vec<IgnoredAny>,
    }
    #[derive(Deserialize)]
    #[serde(deny_unknown_fields)]
    struct Attribute {
        attribute: String,
    }
    let is_own = |a: &Attribute| {
        a.attribute.starts_with(OWNER) && person.entitlements.contains(&a.attribute)
    };
    activity_core::tdf::policy(tdf)
        .and_then(|policy| serde_json::from_slice::<Policy>(&policy).ok())
        .is_some_and(|p| {
            let attributes = &p.body.data_attributes;
            attributes.len() <= 1 && attributes.iter().all(is_own) && p.body.dissem.is_empty()
        })
}

fn error(status: StatusCode, message: impl ToString) -> Response {
    (status, Json(json!({"error": message.to_string()}))).into_response()
}
