//! HTTP API for apps.

use crate::callers::{Callers, error};
use crate::policy;
use crate::registry::{Registry, RegistryError};
use crate::token::{Person, TokenVerifier};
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
use serde_json::{Value, json};
use signed_note::NoteVerifier;
use std::sync::Arc;
use std::time::Duration;

const REQUESTS_PER_HOUR: u32 = 100;

/// The log is for production, which has to wait for post-quantum TDFs.
#[derive(Debug, thiserror::Error)]
#[error("apps can only publish to logs whose origin ends in /test")]
pub struct NotATestLog;

struct Service {
    callers: Callers,
    registry: Registry,
    origin: String,
    entries_url: String,
    http: reqwest::Client,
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
        callers: Callers::new(tokens, REQUESTS_PER_HOUR),
        registry,
        origin: origin.to_owned(),
        entries_url: format!("{log_url}/v1/entries"),
        http: reqwest::Client::new(),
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
    let (Person { account, .. }, now) = service.callers.limited_caller(&headers).await?;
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
    let (Person { account, .. }, _) = service.callers.caller(&headers).await?;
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
    let (person, now) = service.callers.limited_caller(&headers).await?;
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

/// Whether a TDF's policy names nobody else.
fn names_only(person: &Person, tdf: &[u8]) -> bool {
    let is_own = |a: &String| a.starts_with(OWNER) && person.entitlements.contains(a);
    policy::readers(tdf).is_some_and(|readers| readers.len() <= 1 && readers.iter().all(is_own))
}
