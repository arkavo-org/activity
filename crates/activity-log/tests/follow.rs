#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

mod common;

use activity_core::note::MlDsa87NoteSigner;
use activity_log::{Follower, LogError, LogWriter};
use common::batch;
use signed_note::KeyName;
use std::fs;
use std::path::Path;
use tempfile::tempdir;

const ORIGIN: &str = "activity.arkavo.net/test";

fn signer() -> MlDsa87NoteSigner {
    MlDsa87NoteSigner::from_seed(KeyName::new(ORIGIN.into()).unwrap(), &[7; 32])
}

fn append(dir: &Path, n: usize, tag: &str) {
    let mut writer = LogWriter::open(dir, ORIGIN, signer()).unwrap();
    writer.append(&batch(n, tag)).unwrap();
}

/// Polls and returns the new entries.
fn poll(follower: &mut Follower) -> Result<Vec<(u64, Vec<u8>)>, LogError> {
    let mut new = Vec::new();
    let any = follower.poll(|index, entry| new.push((index, entry.to_vec())))?;
    assert_eq!(any, !new.is_empty());
    Ok(new)
}

fn size(follower: &Follower) -> u64 {
    follower.checkpoint().unwrap().0.size()
}

#[test]
fn follows_new_entries() {
    let dir = tempdir().unwrap();
    append(dir.path(), 3, "a");
    let mut follower = Follower::new(dir.path(), ORIGIN, signer().verifier());
    assert!(follower.checkpoint().is_none());
    let first = poll(&mut follower).unwrap();
    assert_eq!(first, (0..).zip(batch(3, "a")).collect::<Vec<_>>());

    append(dir.path(), 300, "b");
    let second = poll(&mut follower).unwrap();
    assert_eq!(second, (3..).zip(batch(300, "b")).collect::<Vec<_>>());
    assert_eq!(size(&follower), 303);
    let signed = fs::read(dir.path().join("checkpoint")).unwrap();
    assert_eq!(follower.checkpoint().unwrap().1, signed);

    assert!(poll(&mut follower).unwrap().is_empty());
}

#[test]
fn follows_a_log_that_starts_empty() {
    let dir = tempdir().unwrap();
    append(dir.path(), 0, "a");
    let mut follower = Follower::new(dir.path(), ORIGIN, signer().verifier());
    assert!(poll(&mut follower).unwrap().is_empty());
    assert_eq!(size(&follower), 0);
    append(dir.path(), 1, "a");
    assert_eq!(poll(&mut follower).unwrap().len(), 1);
}

#[test]
fn notices_rewritten_and_shortened_logs() {
    for (new_size, tag) in [(6, "other"), (5, "other"), (2, "a")] {
        let dir = tempdir().unwrap();
        let log = dir.path().join("log");
        append(&log, 5, "a");
        let mut follower = Follower::new(&log, ORIGIN, signer().verifier());
        poll(&mut follower).unwrap();

        fs::remove_dir_all(&log).unwrap();
        append(&log, new_size, tag); // same origin and key
        for _ in 0..2 {
            let error = poll(&mut follower).unwrap_err();
            assert!(matches!(error, LogError::Corrupt(_)), "{error}");
            assert_eq!(size(&follower), 5);
        }
    }
}

#[test]
fn recovers_when_files_become_readable_again() {
    let dir = tempdir().unwrap();
    append(dir.path(), 3, "a");
    let mut follower = Follower::new(dir.path(), ORIGIN, signer().verifier());
    let (entries, hidden) = (dir.path().join("tile/entries"), dir.path().join("hidden"));
    fs::rename(&entries, &hidden).unwrap();
    assert!(matches!(poll(&mut follower), Err(LogError::Io(_))));
    fs::rename(&hidden, &entries).unwrap();
    assert_eq!(poll(&mut follower).unwrap().len(), 3);
}
