//! HTTP API for reading activity.

use crate::callers::{Callers, error};
use crate::decisions::{Decisions, Unavailable};
use crate::index::Index;
use crate::policy;
use crate::token::TokenVerifier;
use activity_core::app::OWNER;
use activity_core::entry::{Entry, PartKind};
use activity_core::note::MlDsa87NoteVerifier;
use activity_core::verify::verify_inclusion;
use activity_log::{Checkpoint, DirTiles, Follower, LogError, read_entry};
use axum::extract::{Query, State};
use axum::http::{HeaderMap, StatusCode, Uri};
use axum::response::Response;
use axum::routing::get;
use axum::{Json, Router};
use base64::{Engine, prelude::BASE64_STANDARD};
use serde::Deserialize;
use serde_json::{Value, json};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, PoisonError, RwLock};
use tlog_core::{Hash, consistency_proof, inclusion_proof};
use tlog_tiles::TileHashReader;

const REQUESTS_PER_HOUR: u32 = 600;
const DEFAULT_LIMIT: usize = 20;
const MAX_LIMIT: usize = 100;

/// A log on disk, and who may read what in it.
pub struct Log {
    dir: PathBuf,
    follower: Mutex<Follower>,
    /// What passed every check.
    current: RwLock<(Arc<Checkpoint>, Index)>,
}

impl Log {
    /// Opens a log and checks all of it.
    ///
    /// # Errors
    ///
    /// Returns an error if the log is corrupt or can't be read.
    pub fn open(
        dir: &Path,
        origin: &str,
        key: MlDsa87NoteVerifier,
        seen: &Path,
    ) -> Result<Self, LogError> {
        let mut follower = Follower::open(dir, origin, key, seen)?;
        let mut index = Index::default();
        let checkpoint = follower.poll(|i, entry| index.add(i, entry))?;
        Ok(Self {
            dir: dir.into(),
            follower: Mutex::new(follower),
            current: RwLock::new((checkpoint, index)),
        })
    }

    /// Adds what's new in the log.
    ///
    /// # Errors
    ///
    /// Returns [`LogError::Io`] if the log can't be read now. After any other error, the log can't
    /// be trusted.
    pub fn refresh(&self) -> Result<(), LogError> {
        let mut follower = self.follower.lock().unwrap_or_else(PoisonError::into_inner);
        let mut new = Index::default();
        let checkpoint = follower.poll(|i, entry| new.add(i, entry))?;
        let mut current = self.current.write().unwrap_or_else(PoisonError::into_inner);
        current.0 = checkpoint;
        current.1.append(new);
        Ok(())
    }

    fn checkpoint(&self) -> Arc<Checkpoint> {
        let current = self.current.read().unwrap_or_else(PoisonError::into_inner);
        current.0.clone()
    }

    /// Returns the caller's entries, checked against the log's checkpoint.
    fn page(&self, readers: &[String], before: u64, limit: usize) -> Result<Page, LogError> {
        let (checkpoint, mut found) = {
            let current = self.current.read().unwrap_or_else(PoisonError::into_inner);
            let found = current.1.find(readers, before, limit + 1);
            (current.0.clone(), found)
        };
        let more = found.len() > limit;
        found.truncate(limit);
        let next = found.last().copied().filter(|_| more);
        let tiles = DirTiles::new(&self.dir);
        let text = &checkpoint.text;
        let hashes = TileHashReader::new(text.size(), *text.hash(), &tiles);
        let read = |index| {
            let bytes = read_entry(&self.dir, text, index)?;
            let proof = inclusion_proof(text.size(), index, &hashes)?;
            verify_inclusion(text, index, &bytes, &proof)?;
            let entry = Entry::decode(&bytes)?;
            entry.check_complete()?;
            Ok((index, entry, proof))
        };
        let entries = found.into_iter().map(read).collect::<Result<_, LogError>>();
        Ok(Page {
            entries: entries?,
            checkpoint,
            next,
        })
    }

    /// Proves that the log only grew since it had `from` entries.
    fn consistency(&self, checkpoint: &Checkpoint, from: u64) -> Result<Vec<Hash>, LogError> {
        if from == 0 {
            return Ok(Vec::new()); // TileHashReader panics on an empty tree.
        }
        let tiles = DirTiles::new(&self.dir);
        let text = &checkpoint.text;
        let hashes = TileHashReader::new(text.size(), *text.hash(), &tiles);
        Ok(consistency_proof(text.size(), from, &hashes)?)
    }
}

struct Page {
    checkpoint: Arc<Checkpoint>,
    entries: Vec<(u64, Entry, Vec<Hash>)>,
    /// Where the next page starts, if there is one.
    next: Option<u64>,
}

struct Service {
    log: Arc<Log>,
    callers: Callers,
    decisions: Decisions,
}

/// Serves `/v1/activity`, `/v1/consistency` and `/v1/checkpoint`.
pub fn router(log: Arc<Log>, tokens: TokenVerifier, decisions: Decisions) -> Router {
    let callers = Callers::new(tokens, REQUESTS_PER_HOUR);
    Router::new()
        .route("/v1/activity", get(activity))
        .route("/v1/consistency", get(consistency))
        .route("/v1/checkpoint", get(checkpoint))
        .with_state(Arc::new(Service {
            log,
            callers,
            decisions,
        }))
}

#[derive(Deserialize)]
struct PageQuery {
    before: Option<u64>,
    limit: Option<usize>,
}

async fn activity(
    State(service): State<Arc<Service>>,
    headers: HeaderMap,
    uri: Uri,
) -> Result<Json<Value>, Response> {
    let (person, _) = service.callers.limited_caller(&headers).await?;
    let Query(query) = Query::<PageQuery>::try_from_uri(&uri)
        .map_err(|_| error(StatusCode::BAD_REQUEST, "invalid query parameters"))?;
    let limit = query.limit.unwrap_or(DEFAULT_LIMIT);
    if !(1..=MAX_LIMIT).contains(&limit) {
        let message = format!("limit must be from 1 to {MAX_LIMIT}");
        return Err(error(StatusCode::BAD_REQUEST, message));
    }
    let mut pseudonyms = person.entitlements;
    pseudonyms.retain(|e| e.starts_with(OWNER));
    pseudonyms.sort_unstable();
    pseudonyms.dedup();
    let before = query.before.unwrap_or(u64::MAX);
    let readers = pseudonyms.clone();
    let mut page = service
        .with_log(move |log| log.page(&readers, before, limit))
        .await?;

    // Parts that don't list the caller stay hidden. Ask once per pseudonym so entries from
    // different months never link the caller's pseudonyms together in authorization logs.
    let mut parts: Vec<(u64, PartKind, Vec<String>)> = Vec::new();
    for (index, entry, _) in &page.entries {
        for (kind, part) in &entry.parts {
            let readers = policy::readers(part).unwrap_or_default();
            if readers.iter().any(|r| pseudonyms.contains(r)) {
                parts.push((*index, *kind, readers));
            }
        }
    }
    let mut allowed: Vec<(u64, PartKind)> = Vec::new();
    for pseudonym in &pseudonyms {
        let matching: Vec<_> = parts
            .iter()
            .filter(|(index, kind, readers)| {
                !allowed.contains(&(*index, *kind)) && readers.contains(pseudonym)
            })
            .collect();
        if matching.is_empty() {
            continue;
        }
        let group_readers: Vec<_> = matching
            .iter()
            .map(|(.., readers)| readers.clone())
            .collect();
        let decisions = service
            .decisions
            .may_read(std::slice::from_ref(pseudonym), &group_readers)
            .await
            .map_err(|e: Unavailable| error(StatusCode::SERVICE_UNAVAILABLE, e))?;
        for ((index, kind, _), is_allowed) in matching.into_iter().zip(decisions) {
            if is_allowed {
                allowed.push((*index, *kind));
            }
        }
    }

    for (index, entry, _) in &mut page.entries {
        entry
            .parts
            .retain(|kind, _| allowed.contains(&(*index, *kind)));
    }
    page.entries.retain(|(_, entry, _)| !entry.parts.is_empty());
    let entries: Vec<_> = page
        .entries
        .iter()
        .map(|(index, entry, proof)| {
            json!({
                "index": index,
                "entry": BASE64_STANDARD.encode(entry.encode()),
                "proof": encode(proof),
            })
        })
        .collect();
    Ok(Json(json!({
        "checkpoint": page.checkpoint.signed,
        "entries": entries,
        "next": page.next,
    })))
}

#[derive(Deserialize)]
struct ConsistencyQuery {
    from: u64,
}

async fn consistency(
    State(service): State<Arc<Service>>,
    headers: HeaderMap,
    uri: Uri,
) -> Result<Json<Value>, Response> {
    service.callers.limited_caller(&headers).await?;
    let Query(ConsistencyQuery { from }) = Query::<ConsistencyQuery>::try_from_uri(&uri)
        .map_err(|_| error(StatusCode::BAD_REQUEST, "invalid query parameters"))?;
    let checkpoint = service.log.checkpoint();
    if from > checkpoint.text.size() {
        let message = "the log has fewer entries than that";
        return Err(error(StatusCode::BAD_REQUEST, message));
    }
    let signed = checkpoint.signed.clone();
    let proof = service
        .with_log(move |log| log.consistency(&checkpoint, from))
        .await?;
    Ok(Json(json!({"checkpoint": signed, "proof": encode(&proof)})))
}

async fn checkpoint(State(service): State<Arc<Service>>) -> String {
    service.log.checkpoint().signed.clone()
}

impl Service {
    /// Reads the log where it can block.
    async fn with_log<T: Send + 'static>(
        &self,
        f: impl FnOnce(&Log) -> Result<T, LogError> + Send + 'static,
    ) -> Result<T, Response> {
        let log = self.log.clone();
        match tokio::task::spawn_blocking(move || f(&log)).await {
            Ok(Ok(value)) => Ok(value),
            result => {
                if let Ok(Err(e)) = result {
                    eprintln!("can't read the log: {e}");
                }
                Err(error(
                    StatusCode::INTERNAL_SERVER_ERROR,
                    "can't read the log",
                ))
            }
        }
    }
}

fn encode(proof: &[Hash]) -> Vec<String> {
    proof.iter().map(|h| BASE64_STANDARD.encode(h.0)).collect()
}
