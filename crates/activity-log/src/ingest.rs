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

/// Ensures `leader_active` is cleared and every drained follower gets an error reply if
/// committing a batch unwinds.
struct LeaderGuard<'a> {
    queue: &'a Mutex<QueueState>,
    turn: &'a Condvar,
    leader_id: u64,
    follower_ids: Vec<u64>,
    active: bool,
}

impl Drop for LeaderGuard<'_> {
    fn drop(&mut self) {
        if self.active {
            let mut state = lock(self.queue);
            for id in self.follower_ids.drain(..) {
                state
                    .done
                    .entry(id)
                    .or_insert_with(|| error(StatusCode::INTERNAL_SERVER_ERROR, "internal error"));
            }
            state.pending.retain(|item| item.id != self.leader_id);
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
    fn commit_entry(&self, item: Pending) -> Reply {
        commit_with_group_queue(&self.queue, &self.turn, item, |batch| {
            self.commit_batch(batch)
        })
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
        let mut staged_conflicts: Vec<(u64, u64)> = Vec::new();
        let mut staged: HashMap<String, StagedLatest> = HashMap::new();

        for item in batch {
            if let Some(prev) = staged.get(&item.producer) {
                if prev.envelope == item.envelope_bytes {
                    waiting.push((item.id, prev.offset));
                    continue;
                }
                let expected = prev.seq + 1;
                if item.seq != expected {
                    // Defer conflict replies that depend on uncommitted staged entries until
                    // `append` succeeds, so a failed batch never reports uncommitted progress.
                    staged_conflicts.push((item.id, expected));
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
                log.failed = false;
                for (id, offset) in waiting {
                    replies.push((id, index(range.start + offset as u64)));
                }
                for (id, expected) in staged_conflicts {
                    replies.push((
                        id,
                        (StatusCode::CONFLICT, Json(json!({"expected": expected}))),
                    ));
                }
            }
            Err(e) => {
                for (id, _) in waiting {
                    replies.push((id, write_error(&e)));
                }
                for (id, _) in staged_conflicts {
                    replies.push((id, write_error(&e)));
                }
            }
        }
        replies
    }
}

fn commit_with_group_queue(
    queue: &Mutex<QueueState>,
    turn: &Condvar,
    mut item: Pending,
    mut commit_batch: impl FnMut(Vec<Pending>) -> Vec<(u64, Reply)>,
) -> Reply {
    let mut state = lock(queue);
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
            let follower_ids: Vec<u64> = batch
                .iter()
                .map(|p| p.id)
                .filter(|&item_id| item_id != id)
                .collect();
            drop(state);

            let mut guard = LeaderGuard {
                queue,
                turn,
                leader_id: id,
                follower_ids,
                active: true,
            };
            let replies = commit_batch(batch);

            state = lock(queue);
            state.done.extend(replies);
            state.leader_active = false;
            guard.active = false;
            turn.notify_all();
            continue;
        }
        state = turn.wait(state).unwrap_or_else(PoisonError::into_inner);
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

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Barrier;

    fn dummy_pending(seq: u64) -> Pending {
        Pending {
            id: 0,
            producer: "p".into(),
            seq,
            envelope_bytes: Vec::new(),
            body: Vec::new(),
        }
    }

    #[test]
    fn leader_panic_unblocks_batched_followers_without_leaking() {
        let queue = Arc::new(Mutex::new(QueueState {
            next_id: 0,
            leader_active: false,
            pending: VecDeque::new(),
            done: HashMap::new(),
        }));
        let turn = Arc::new(Condvar::new());

        // Hold leader_active while two requests enqueue so both are drained in one batch.
        let gate = Arc::new(Barrier::new(3));
        {
            let mut state = lock(&queue);
            state.leader_active = true;
        }

        let q1 = Arc::clone(&queue);
        let t1 = Arc::clone(&turn);
        let g1 = Arc::clone(&gate);
        let h1 = std::thread::spawn(move || {
            g1.wait();
            std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                commit_with_group_queue(&q1, &t1, dummy_pending(0), |_batch| {
                    panic!("simulated leader panic");
                })
            }))
        });

        let q2 = Arc::clone(&queue);
        let t2 = Arc::clone(&turn);
        let g2 = Arc::clone(&gate);
        let h2 = std::thread::spawn(move || {
            g2.wait();
            std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                commit_with_group_queue(&q2, &t2, dummy_pending(1), |_batch| {
                    panic!("simulated leader panic");
                })
            }))
        });

        gate.wait();
        // Wait until both threads have enqueued their Pending items before releasing the gate.
        loop {
            let mut state = lock(&queue);
            if state.pending.len() == 2 {
                state.leader_active = false;
                turn.notify_all();
                break;
            }
            drop(state);
            std::thread::yield_now();
        }

        let r1 = h1.join().unwrap();
        let r2 = h2.join().unwrap();

        // One thread became leader and panicked; the other was batched as a follower and got 500.
        let (panics, follower_reply) = match (r1, r2) {
            (Err(_), Ok(reply)) | (Ok(reply), Err(_)) => (1, reply),
            other => panic!("expected one panic and one 500 reply, got {other:?}"),
        };
        assert_eq!(panics, 1);
        assert_eq!(follower_reply.0, StatusCode::INTERNAL_SERVER_ERROR);

        // Queue state must be clean with no leaked entries in `done` or `pending`.
        let state = lock(&queue);
        assert!(!state.leader_active);
        assert!(state.pending.is_empty());
        assert!(state.done.is_empty());
        drop(state);

        // Subsequent commits work normally after recovery from a leader panic.
        let ok = commit_with_group_queue(&queue, &turn, dummy_pending(2), |batch| {
            batch.into_iter().map(|p| (p.id, index(42))).collect()
        });
        assert_eq!(ok.0, StatusCode::OK);
    }

    #[test]
    fn failed_batch_does_not_return_speculative_conflict_for_uncommitted_entries() {
        use activity_core::note::MlDsa87NoteSigner;
        use ml_dsa::SigningKey;
        use signed_note::KeyName;
        use std::fs;
        use std::os::unix::fs::PermissionsExt;
        use tempfile::tempdir;

        const ORIGIN: &str = "activity.arkavo.net/test";
        const PRODUCER: &str = "kas.example.com";

        let make_pending = |id: u64, seq: u64| {
            let hex = include_str!("../../activity-core/testdata/entry-v1.hex").trim();
            let raw: Vec<u8> = (0..hex.len())
                .step_by(2)
                .map(|i| u8::from_str_radix(&hex[i..i + 2], 16).unwrap())
                .collect();
            let vector = Entry::decode(&raw).unwrap();
            let mut envelope = vector.envelope().unwrap();
            envelope.producer_id = PRODUCER.into();
            envelope.producer_seq = seq;
            let key = SigningKey::from_seed(&[9; 32].into());
            let entry = Entry::sign(&envelope, vector.parts, &key).unwrap();
            let body = entry.encode();
            Pending {
                id,
                producer: PRODUCER.into(),
                seq,
                envelope_bytes: entry.envelope_bytes,
                body,
            }
        };

        let dir = tempdir().unwrap();
        let signer = MlDsa87NoteSigner::from_seed(KeyName::new(ORIGIN.into()).unwrap(), &[7; 32]);
        let writer = LogWriter::open(dir.path(), ORIGIN, signer).unwrap();
        let service = Service {
            origin: ORIGIN.into(),
            config: Config {
                producers: HashMap::new(),
                app_keys: dir.path().join("apps"),
                refuse_identity: false,
            },
            queue: Mutex::new(QueueState {
                next_id: 0,
                leader_active: false,
                pending: VecDeque::new(),
                done: HashMap::new(),
            }),
            turn: Condvar::new(),
            log: Mutex::new(Log {
                writer,
                latest: HashMap::new(),
                failed: false,
            }),
        };

        // Commit seq 0.
        let r = service.commit_batch(vec![make_pending(0, 0)]);
        assert_eq!(r.len(), 1);
        assert_eq!(r[0].1.0, StatusCode::OK);

        // Force checkpoint write to fail while batching [seq 1, retry of committed seq 0].
        fs::set_permissions(dir.path(), fs::Permissions::from_mode(0o500)).unwrap();
        let replies: HashMap<u64, StatusCode> = service
            .commit_batch(vec![make_pending(1, 1), make_pending(2, 0)])
            .into_iter()
            .map(|(id, (status, _))| (id, status))
            .collect();
        fs::set_permissions(dir.path(), fs::Permissions::from_mode(0o700)).unwrap();

        assert_eq!(replies.get(&1), Some(&StatusCode::INTERNAL_SERVER_ERROR));
        assert_eq!(
            replies.get(&2),
            Some(&StatusCode::INTERNAL_SERVER_ERROR),
            "retry in failed batch must not receive speculative 409"
        );

        // Seq 0 is still the latest committed entry; retry succeeds and seq 1 commits cleanly.
        let retry = service.commit_batch(vec![make_pending(3, 0)]);
        assert_eq!(retry[0].1.0, StatusCode::OK);
        assert_eq!(retry[0].1.1.0, json!({"index": 0}));

        // When append succeeds, a staged conflict in the same batch still reports 409.
        let ok_batch: HashMap<u64, (StatusCode, Value)> = service
            .commit_batch(vec![make_pending(4, 1), make_pending(5, 0)])
            .into_iter()
            .map(|(id, (status, Json(body)))| (id, (status, body)))
            .collect();
        assert_eq!(
            ok_batch.get(&4),
            Some(&(StatusCode::OK, json!({"index": 1})))
        );
        assert_eq!(
            ok_batch.get(&5),
            Some(&(StatusCode::CONFLICT, json!({"expected": 2})))
        );
    }
}
