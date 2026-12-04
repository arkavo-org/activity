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
use std::collections::HashMap;
use std::path::PathBuf;
use std::sync::Arc;
use tokio::sync::Mutex;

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
    log: Mutex<Log>,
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
    tokio::task::spawn_blocking(move || service.submit(&body))
        .await
        .unwrap_or_else(|_| error(StatusCode::INTERNAL_SERVER_ERROR, "internal error"))
}

impl Service {
    fn submit(&self, body: &[u8]) -> Reply {
        let entry = match Entry::decode(body) {
            Ok(entry) => entry,
            Err(e) => return error(StatusCode::BAD_REQUEST, e),
        };
        let producer = match entry.envelope() {
            Ok(envelope) => envelope.producer_id,
            Err(e) => return error(StatusCode::BAD_REQUEST, e),
        };
        let Some(key) = self.config.key(&producer) else {
            return error(StatusCode::UNAUTHORIZED, "unknown producer");
        };
        let envelope = match entry.verify(&self.origin, key.public_key()) {
            Ok(envelope) => envelope,
            Err(e @ EntryError::BadSignature) => return error(StatusCode::UNAUTHORIZED, e),
            Err(e) => return error(StatusCode::BAD_REQUEST, e),
        };
        if self.config.refuse_identity && envelope.parts.contains_key(&PartKind::Identity) {
            let message = "this log doesn't accept identity parts";
            return error(StatusCode::BAD_REQUEST, message);
        }

        let mut log = self.log.blocking_lock();
        if let Err(e) = log.recover() {
            return write_error(&e);
        }
        let latest = log.latest.get(&producer);
        if let Some(latest) = latest.filter(|l| l.envelope == entry.envelope_bytes) {
            return index(latest.index);
        }
        let expected = latest.map_or(0, |l| l.seq + 1);
        if envelope.producer_seq != expected {
            return (StatusCode::CONFLICT, Json(json!({"expected": expected})));
        }
        log.failed = true;
        match log.writer.append(&[body.to_vec()]) {
            Ok(range) => {
                log.failed = false;
                let latest = Latest {
                    seq: expected,
                    index: range.start,
                    envelope: entry.envelope_bytes,
                };
                log.latest.insert(producer, latest);
                index(range.start)
            }
            Err(e) => write_error(&e),
        }
    }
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
