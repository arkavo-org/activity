//! Asks the authorization service who may read what.

use crate::token::http_client;
use reqwest::{Client, RequestBuilder, header};
use serde_json::{Value, json};
use std::time::{Duration, Instant};
use tokio::sync::Mutex;

/// The authorization service couldn't be asked, or its answer made no sense.
#[derive(Debug, thiserror::Error)]
#[error("can't check permissions")]
pub struct Unavailable;

pub struct DecisionsConfig {
    /// The authorization service, such as `https://platform.arkavo.net`.
    pub url: String,
    /// Who issues access tokens, including this service's own.
    pub issuer: String,
    pub client_id: String,
    pub client_secret: String,
}

pub struct Decisions {
    config: DecisionsConfig,
    platform: Client,
    identity: Client,
    /// This service's access token, and when to get a new one.
    token: Mutex<Option<(String, Instant)>>,
}

impl Decisions {
    /// # Errors
    ///
    /// Returns an error if the HTTP client can't start.
    pub fn new(config: DecisionsConfig) -> Result<Self, reqwest::Error> {
        Ok(Self {
            platform: http_client(&config.url)?,
            identity: http_client(&config.issuer)?,
            config,
            token: Mutex::default(),
        })
    }

    /// Returns whether someone with these pseudonyms may read each part, given its readers.
    ///
    /// This doesn't send their account ID. The authorization service logs who it was asked about,
    /// which would link accounts to pseudonyms.
    ///
    /// # Errors
    ///
    /// Returns an error if there isn't a clear answer for every part.
    pub async fn may_read(
        &self,
        pseudonyms: &[String],
        parts: &[Vec<String>],
    ) -> Result<Vec<bool>, Unavailable> {
        if parts.is_empty() {
            return Ok(Vec::new());
        }
        if pseudonyms.is_empty() {
            return Ok(vec![false; parts.len()]);
        }
        let mut distinct: Vec<&Vec<String>> = parts.iter().collect();
        distinct.sort_unstable();
        distinct.dedup();
        let resource = |(id, readers): (usize, &&Vec<String>)| {
            let properties = json!({"attribute_value_fqns": readers});
            json!({"resource": {
                "type": "activity", "id": id.to_string(), "properties": properties,
            }})
        };
        let request = json!({
            "subject": {"type": "identity", "id": pseudonyms.first(), "properties": {
                "iss": self.config.issuer,
                "arkavo_entitlements": pseudonyms,
            }},
            "action": {"name": "read"},
            "evaluations": distinct.iter().enumerate().map(resource).collect::<Vec<_>>(),
            "options": {"evaluations_semantic": "execute_all"},
        });
        let allowed = self.evaluate(&request).await.ok_or(Unavailable)?;
        if allowed.len() != distinct.len() {
            return Err(Unavailable);
        }
        let answer = |readers| distinct.binary_search(&readers).is_ok_and(|i| allowed[i]);
        Ok(parts.iter().map(answer).collect())
    }

    async fn evaluate(&self, request: &Value) -> Option<Vec<bool>> {
        let url = format!(
            "{}/access/v1/evaluations",
            self.config.url.trim_end_matches('/')
        );
        let used_token = self.token().await?;
        let request = self
            .platform
            .post(url)
            .bearer_auth(&used_token)
            .header(header::CONTENT_TYPE, "application/json")
            .body(request.to_string());
        let Some(answer) = send(request).await else {
            // The token may have stopped working; only clear it if another request hasn't already
            // refreshed it.
            let mut cached = self.token.lock().await;
            if cached.as_ref().is_some_and(|(t, _)| t == &used_token) {
                *cached = None;
            }
            return None;
        };
        // The gateway also answers `false` when there was no decision, but then it adds an error.
        let decision = |d: &Value| {
            let is_decided = d["context"]["error"].is_null();
            d["decision"].as_bool().filter(|_| is_decided)
        };
        answer["evaluations"]
            .as_array()?
            .iter()
            .map(decision)
            .collect()
    }

    async fn token(&self) -> Option<String> {
        let mut token = self.token.lock().await;
        if let Some((token, renew)) = &*token
            && Instant::now() < *renew
        {
            return Some(token.clone());
        }
        let DecisionsConfig {
            issuer,
            client_id,
            client_secret,
            ..
        } = &self.config;
        let request = self
            .identity
            .post(format!("{}/oauth/token", issuer.trim_end_matches('/')))
            .basic_auth(client_id, Some(client_secret))
            .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
            .body("grant_type=client_credentials");
        let answer = send(request).await?;
        let new = answer["access_token"].as_str()?.to_owned();
        let lifetime = answer["expires_in"].as_u64()?.min(3600).saturating_sub(60);
        *token = Some((new.clone(), Instant::now() + Duration::from_secs(lifetime)));
        Some(new)
    }
}

async fn send(request: RequestBuilder) -> Option<Value> {
    let result = async { request.send().await?.error_for_status()?.bytes().await };
    match result.await {
        Ok(body) => serde_json::from_slice(&body).ok(),
        Err(e) => {
            eprintln!("can't check permissions: {e}");
            None
        }
    }
}
