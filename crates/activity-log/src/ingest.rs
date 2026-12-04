//! HTTP service that accepts signed entries from registered producers.

use crate::{LogError, LogWriter};
use activity_core::app;
use activity_core::entry::{Entry, EntryError, MAX_ENTRY_LEN, PartKind};
use activity_core::note::MlDsa87NoteVerifier;
use axum::body::Bytes;
use axum::extract::{DefaultBodyLimit, State};
use axum::http::StatusCode;
use axum::{Json, Router, routing::post};
use serde_json::{Value, json};
use signed_note::NoteVerifier;
use std::collections::{HashMap, VecDeque};
use std::path::PathBuf;
use std::sync::{Arc, Condvar, Mutex, PoisonError};
use tlog_tiles::TlogTile;

/// Upper bound on entries committed in a single group-commit batch (one full tile).
const MAX_BATCH_SIZE: usize = TlogTile::FULL_WIDTH as usize;

type Reply = (StatusCode, Json<Value>);

/// Which entries the log accepts.
pub struct Config {
    /// Producer IDs and their keys.
    pub producers: HashMap<String, MlDsa87NoteVerifier>,
    /// App producers' keys, one `<producer ID>.vkey` file each. Read for every entry.
    pub app_keys: PathBuf,
    /// Refuse identity parts, as EU logs must.
    pub refuse_identity: bool,
}

impl Config {
    fn key(&self, producer: &str) -> Option<MlDsa87NoteVerifier> {
        if !app::is_producer_id(producer) {
            return self.producers.get(producer).cloned();
        }
        let file = self.app_keys.join(format!("{producer}.vkey"));
        let vkey = std::fs::read_to_string(file).ok()?;
        let key = MlDsa87NoteVerifier::from_vkey(&vkey).ok()?;
        (key.name().as_str() == producer).then_some(key)
    }
}

struct Service {
    origin: String,
    config: Config,
    queue: Mutex<QueueState>,
    turn: Condvar,
    log: Mutex<Log>,
}

struct QueueState {
    next_id: u64,
    leader_active: bool,
    pending: VecDeque<Pending>,
    done: HashMap<u64, Reply>,
}

struct Pending {
    id: u64,
    producer: String,
    seq: u64,
    envelope_bytes: Vec<u8>,
    body: Vec<u8>,
}

/// Ensures `leader_active` is always cleared even if committing a batch unwinds.
struct LeaderGuard<'a> {
    queue: &'a Mutex<QueueState>,
    turn: &'a Condvar,
    active: bool,
}

impl Drop for LeaderGuard<'_> {
    fn drop(&mut self) {
        if self.active {
            let mut state = lock(self.queue);
            state.leader_active = false;
            self.turn.notify_all();
        }
    }
}

struct Log {
    writer: LogWriter,
    /// Each producer's last entry.
    latest: HashMap<String, Latest>,
    /// Whether the last append failed. Its entry may be in the log but not in `latest`.
    failed: bool,
}

impl Log {
    /// Adds anything a failed append left in the log to `latest`.
    fn recover(&mut self) -> Result<(), LogError> {
        if self.failed {
            let next = self.latest.values().map(|l| l.index + 1).max().unwrap_or(0);
            for (index, bytes) in (next..).zip(self.writer.entries_from(next)?) {
                let (producer, latest) =
                    read_numbering(index, &bytes).map_err(|_| LogError::Corrupt("entry"))?;
                self.latest.insert(producer, latest);
            }
            self.failed = false;
        }
        Ok(())
    }
}

struct Latest {
    seq: u64,
    index: u64,
    envelope: Vec<u8>,
}

/// Provisional per-producer state while staging a group-commit batch.
struct StagedLatest {
    seq: u64,
    envelope: Vec<u8>,
    /// Offset into the current `LogWriter::append` batch.
    offset: usize,
}

/// Serves `POST /v1/entries`.
///
/// # Errors
///
/// Returns an error if the existing log is corrupt.
pub fn router(writer: LogWriter, config: Config) -> Result<Router, LogError> {
    let mut latest = HashMap::new();
    let mut result = Ok(());
    writer.replay(|index, bytes| match read_numbering(index, bytes) {
        Ok((producer, entry)) => {
            latest.insert(producer, entry);
        }
        Err(_) => result = Err(LogError::Corrupt("entry")),
    })?;
    result?;
    let service = Service {
        origin: writer.origin().to_owned(),
        config,
        queue: Mutex::new(QueueState {
            next_id: 0,
            leader_active: false,
            pending: VecDeque::new(),
            done: HashMap::new(),
        }),
        turn: Condvar::new(),
        log: Mutex::new(Log {
            writer,
            latest,
            failed: false,
        }),
    };
    Ok(Router::new()
        .route("/v1/entries", post(submit))
        .layer(DefaultBodyLimit::max(MAX_ENTRY_LEN))
        .with_state(Arc::new(service)))
}

fn read_numbering(index: u64, bytes: &[u8]) -> Result<(String, Latest), EntryError> {
    let entry = Entry::decode(bytes)?;
    let envelope = entry.envelope()?;
    let latest = Latest {
        seq: envelope.producer_seq,
        index,
        envelope: entry.envelope_bytes,
    };
    Ok((envelope.producer_id, latest))
}

async fn submit(State(service): State<Arc<Service>>, body: Bytes) -> Reply {
    // Signature checks and fsync both block.
    tokio::task::spawn_blocking(move || service.submit(body))
        .await
        .unwrap_or_else(|_| error(StatusCode::INTERNAL_SERVER_ERROR, "internal error"))
}

impl Service {
    fn submit(&self, body: Bytes) -> Reply {
        let entry = match Entry::decode(&body) {
            Ok(entry) => entry,
            Err(e) => return error(StatusCode::BAD_REQUEST, e),
        };
        let envelope = match entry.verify_with(&self.origin, |producer| self.config.key(producer)) {
            Ok(Some(envelope)) => envelope,
            Ok(None) => return error(StatusCode::UNAUTHORIZED, "unknown producer"),
            Err(e @ EntryError::BadSignature) => return error(StatusCode::UNAUTHORIZED, e),
            Err(e) => return error(StatusCode::BAD_REQUEST, e),
        };
        if self.config.refuse_identity && envelope.parts.contains_key(&PartKind::Identity) {
            let message = "this log doesn't accept identity parts";
            return error(StatusCode::BAD_REQUEST, message);
        }

        self.commit_entry(Pending {
            id: 0,
            producer: envelope.producer_id,
            seq: envelope.producer_seq,
            envelope_bytes: entry.envelope_bytes,
            body: Vec::from(body),
        })
    }

    /// Group-commits verified entries using leader-follower handoff: concurrent arrivals
    /// batch into a single `LogWriter::append` call while sequential callers commit immediately.
    fn commit_entry(&self, mut item: Pending) -> Reply {
        let mut state = lock(&self.queue);
        let id = state.next_id;
        state.next_id += 1;
        item.id = id;
        state.pending.push_back(item);

        loop {
            if let Some(reply) = state.done.remove(&id) {
                return reply;
            }
            if !state.leader_active {
                state.leader_active = true;
                let count = state.pending.len().min(MAX_BATCH_SIZE);
                let batch: Vec<Pending> = state.pending.drain(..count).collect();
                drop(state);

                let mut guard = LeaderGuard {
                    queue: &self.queue,
                    turn: &self.turn,
                    active: true,
                };
                let replies = self.commit_batch(batch);

                state = lock(&self.queue);
                state.done.extend(replies);
                state.leader_active = false;
                guard.active = false;
                self.turn.notify_all();
                continue;
            }
            state = self
                .turn
                .wait(state)
                .unwrap_or_else(PoisonError::into_inner);
        }
    }

    fn commit_batch(&self, batch: Vec<Pending>) -> Vec<(u64, Reply)> {
        let mut log = lock(&self.log);
        if let Err(e) = log.recover() {
            return batch
                .into_iter()
                .map(|item| (item.id, write_error(&e)))
                .collect();
        }

        let mut replies = Vec::with_capacity(batch.len());
        let mut bodies: Vec<Vec<u8>> = Vec::new();
        let mut waiting: Vec<(u64, usize)> = Vec::new();
        let mut staged: HashMap<String, StagedLatest> = HashMap::new();

        for item in batch {
            if let Some(prev) = staged.get(&item.producer) {
                if prev.envelope == item.envelope_bytes {
                    waiting.push((item.id, prev.offset));
                    continue;
                }
                let expected = prev.seq + 1;
                if item.seq != expected {
                    replies.push((
                        item.id,
                        (StatusCode::CONFLICT, Json(json!({"expected": expected}))),
                    ));
                    continue;
                }
            } else {
                let latest = log.latest.get(&item.producer);
                if let Some(latest) = latest.filter(|l| l.envelope == item.envelope_bytes) {
                    replies.push((item.id, index(latest.index)));
                    continue;
                }
                let expected = latest.map_or(0, |l| l.seq + 1);
                if item.seq != expected {
                    replies.push((
                        item.id,
                        (StatusCode::CONFLICT, Json(json!({"expected": expected}))),
                    ));
                    continue;
                }
            }

            let offset = bodies.len();
            bodies.push(item.body);
            waiting.push((item.id, offset));
            staged.insert(
                item.producer,
                StagedLatest {
                    seq: item.seq,
                    envelope: item.envelope_bytes,
                    offset,
                },
            );
        }

        if bodies.is_empty() {
            return replies;
        }

        log.failed = true;
        match log.writer.append(&bodies) {
            Ok(range) => {
                log.failed = false;
                for (producer, latest) in staged {
                    log.latest.insert(
                        producer,
                        Latest {
                            seq: latest.seq,
                            index: range.start + latest.offset as u64,
                            envelope: latest.envelope,
                        },
                    );
                }
                for (id, offset) in waiting {
                    replies.push((id, index(range.start + offset as u64)));
                }
            }
            Err(e) => {
                for (id, _) in waiting {
                    replies.push((id, write_error(&e)));
                }
            }
        }
        replies
    }
}

fn lock<T>(mutex: &Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}

fn write_error(e: &LogError) -> Reply {
    eprintln!("can't write to the log: {e}");
    error(StatusCode::INTERNAL_SERVER_ERROR, "can't write to the log")
}

fn index(index: u64) -> Reply {
    (StatusCode::OK, Json(json!({"index": index})))
}

fn error(status: StatusCode, message: impl ToString) -> Reply {
    (status, Json(json!({"error": message.to_string()})))
}
