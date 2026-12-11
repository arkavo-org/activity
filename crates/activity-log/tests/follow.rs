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

fn follow(log: &Path, seen: &Path) -> Result<Follower, LogError> {
    Follower::open(log, ORIGIN, signer().verifier(), seen)
}

/// Polls and returns the new entries.
fn poll(follower: &mut Follower) -> Result<Vec<(u64, Vec<u8>)>, LogError> {
    let mut new = Vec::new();
    follower.poll(|index, entry| new.push((index, entry.to_vec())))?;
    Ok(new)
}

#[test]
fn follows_new_entries() {
    let dir = tempdir().unwrap();
    append(dir.path(), 3, "a");
    let mut follower = follow(dir.path(), &dir.path().join("seen")).unwrap();
    let first = poll(&mut follower).unwrap();
    assert_eq!(first, (0..).zip(batch(3, "a")).collect::<Vec<_>>());

    append(dir.path(), 300, "b");
    let second = poll(&mut follower).unwrap();
    assert_eq!(second, (3..).zip(batch(300, "b")).collect::<Vec<_>>());

    let checkpoint = follower.poll(|_, _| panic!("nothing is new")).unwrap();
    assert_eq!(checkpoint.text.size(), 303);
    let signed = fs::read_to_string(dir.path().join("checkpoint")).unwrap();
    assert_eq!(checkpoint.signed, signed);
}

#[test]
fn idle_poll_does_not_reread_partial_bundle() {
    let dir = tempdir().unwrap();
    append(dir.path(), 3, "a");
    let mut follower = follow(dir.path(), &dir.path().join("seen")).unwrap();
    assert_eq!(poll(&mut follower).unwrap().len(), 3);

    // Removing the partial bundle proves an idle poll does not touch it.
    fs::remove_file(dir.path().join("tile/entries/000.p/3")).unwrap();
    let checkpoint = follower.poll(|_, _| panic!("nothing is new")).unwrap();
    assert_eq!(checkpoint.text.size(), 3);
}

#[test]
fn follows_a_log_that_starts_empty() {
    let dir = tempdir().unwrap();
    append(dir.path(), 0, "a");
    let mut follower = follow(dir.path(), &dir.path().join("seen")).unwrap();
    assert!(poll(&mut follower).unwrap().is_empty());
    append(dir.path(), 1, "a");
    assert_eq!(poll(&mut follower).unwrap().len(), 1);
}

#[test]
fn notices_rewritten_and_shortened_logs() {
    for (new_size, tag) in [(6, "other"), (5, "other"), (2, "a")] {
        let dir = tempdir().unwrap();
        let log = dir.path().join("log");
        append(&log, 5, "a");
        let mut follower = follow(&log, &dir.path().join("seen")).unwrap();
        poll(&mut follower).unwrap();

        fs::remove_dir_all(&log).unwrap();
        append(&log, new_size, tag); // same origin and key
        for _ in 0..2 {
            let error = poll(&mut follower).unwrap_err();
            assert!(matches!(error, LogError::Corrupt(_)), "{error}");
        }
    }
}

#[test]
fn recovers_when_files_become_readable_again() {
    let dir = tempdir().unwrap();
    append(dir.path(), 3, "a");
    let mut follower = follow(dir.path(), &dir.path().join("seen")).unwrap();
    let (entries, hidden) = (dir.path().join("tile/entries"), dir.path().join("hidden"));
    fs::rename(&entries, &hidden).unwrap();
    assert!(matches!(poll(&mut follower), Err(LogError::Io(_))));
    fs::rename(&hidden, &entries).unwrap();
    assert_eq!(poll(&mut follower).unwrap().len(), 3);
}

#[test]
fn notices_changes_made_while_it_wasnt_running() {
    for (new_size, tag, is_valid) in [
        (6, "other", false),
        (5, "other", false),
        (2, "a", false),
        (0, "a", false),
        (3, "more", true),
    ] {
        let dir = tempdir().unwrap();
        let (log, seen) = (dir.path().join("log"), dir.path().join("seen"));
        append(&log, 5, "a");
        poll(&mut follow(&log, &seen).unwrap()).unwrap();

        if !is_valid {
            fs::remove_dir_all(&log).unwrap();
        }
        append(&log, new_size, tag);
        for _ in 0..2 {
            let result = poll(&mut follow(&log, &seen).unwrap());
            assert_eq!(result.is_ok(), is_valid, "{new_size} {tag}");
            assert!(!matches!(result, Err(LogError::Io(_))));
        }
    }
}

#[test]
fn damaged_checkpoints_arent_read_errors() {
    let dir = tempdir().unwrap();
    append(dir.path(), 1, "a");
    let seen = dir.path().join("seen");
    let mut follower = follow(dir.path(), &seen).unwrap();
    fs::write(dir.path().join("checkpoint"), b"\xff").unwrap();
    let error = poll(&mut follower).unwrap_err();
    assert!(!matches!(error, LogError::Io(_)), "{error}");
    fs::write(&seen, b"\xff").unwrap();
    assert!(follow(dir.path(), &seen).is_err());
}

#[test]
fn rejects_entries_belonging_to_another_log() {
    use activity_core::entry::EntryError;
    use activity_core::note::sign_checkpoint;
    use activity_log::read_checkpoint;
    use tlog_checkpoint::CheckpointText;

    const OTHER_ORIGIN: &str = "activity.arkavo.net/other";

    let dir = tempdir().unwrap();
    let log = dir.path().join("log");
    append(&log, 1, "a");
    let orig_cp = read_checkpoint(&log, ORIGIN, &signer().verifier()).unwrap();
    let other_signer =
        MlDsa87NoteSigner::from_seed(KeyName::new(OTHER_ORIGIN.into()).unwrap(), &[8; 32]);
    let forged_cp =
        CheckpointText::new(OTHER_ORIGIN, orig_cp.size(), *orig_cp.hash(), &[]).unwrap();
    let forged_note = sign_checkpoint(&forged_cp, &other_signer).unwrap();
    fs::write(log.join("checkpoint"), forged_note).unwrap();

    let mut follower = Follower::open(
        &log,
        OTHER_ORIGIN,
        other_signer.verifier(),
        &dir.path().join("seen"),
    )
    .unwrap();
    let err = poll(&mut follower).unwrap_err();
    assert!(
        matches!(err, LogError::Entry(EntryError::WrongOrigin)),
        "expected WrongOrigin from Follower::poll, got {err:?}"
    );
}
