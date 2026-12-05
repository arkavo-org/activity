//! Who is calling, and how often.

use crate::token::{Person, TokenError, TokenVerifier};
use axum::Json;
use axum::http::{HeaderMap, StatusCode, header};
use axum::response::{IntoResponse, Response};
use serde_json::json;
use std::collections::HashMap;
use std::sync::{Mutex, PoisonError};
use std::time::{SystemTime, UNIX_EPOCH};

pub(crate) struct Callers {
    tokens: TokenVerifier,
    requests_per_hour: u32,
    /// The current hour, and how many requests each account has made in it.
    usage: Mutex<(i64, HashMap<String, u32>)>,
}

impl Callers {
    pub(crate) fn new(tokens: TokenVerifier, requests_per_hour: u32) -> Self {
        Self {
            tokens,
            requests_per_hour,
            usage: Mutex::default(),
        }
    }

    /// Returns the caller and the time.
    pub(crate) async fn caller(&self, headers: &HeaderMap) -> Result<(Person, i64), Response> {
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
    pub(crate) async fn limited_caller(
        &self,
        headers: &HeaderMap,
    ) -> Result<(Person, i64), Response> {
        let (person, now) = self.caller(headers).await?;
        let mut usage = self.usage.lock().unwrap_or_else(PoisonError::into_inner);
        if usage.0 != now / 3600 {
            *usage = (now / 3600, HashMap::new());
        }
        let requests = usage.1.entry(person.account.clone()).or_default();
        if *requests >= self.requests_per_hour {
            return Err(error(StatusCode::TOO_MANY_REQUESTS, "try again in an hour"));
        }
        *requests += 1;
        Ok((person, now))
    }
}

pub(crate) fn error(status: StatusCode, message: impl ToString) -> Response {
    (status, Json(json!({"error": message.to_string()}))).into_response()
}
