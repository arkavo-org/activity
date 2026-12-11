#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

#[path = "../../activity-log/tests/common/mod.rs"]
mod common;

use activity_core::entry::{Entry, PartKind};
use activity_core::note::MlDsa87NoteSigner;
use activity_log::LogWriter;
use signed_note::KeyName;
use std::path::Path;
use std::{fs, process::Command};
use tempfile::{TempDir, tempdir};

const ORIGIN: &str = "activity.arkavo.net/test";

fn signer() -> MlDsa87NoteSigner {
    MlDsa87NoteSigner::from_seed(KeyName::new(ORIGIN.into()).unwrap(), &[7; 32])
}

fn append(dir: &TempDir, n: u64, tag: &str) {
    let entries = common::batch(n as usize, tag);
    let mut writer = LogWriter::open(dir.path(), ORIGIN, signer()).unwrap();
    writer.append(&entries).unwrap();
}

/// Grows a log to `size`, and returns the path of a copy of its checkpoint from `old_size`.
fn log_with_old_checkpoint(old_size: u64, size: u64) -> (TempDir, String) {
    let dir = tempdir().unwrap();
    append(&dir, old_size, "a");
    let old = dir.path().join("old-checkpoint");
    fs::copy(dir.path().join("checkpoint"), &old).unwrap();
    append(&dir, size - old_size, "b");
    (dir, old.to_str().unwrap().to_owned())
}

fn log_with_different_entries(size: u64) -> TempDir {
    let dir = tempdir().unwrap();
    append(&dir, size, "c");
    dir
}

fn run(dir: &TempDir, args: &[&str]) -> bool {
    Command::new(env!("CARGO_BIN_EXE_activity-verify"))
        .args(args)
        .arg("--dir")
        .arg(dir.path())
        .args(["--origin", ORIGIN, "--vkey", &signer().verifier().to_vkey()])
        .status()
        .unwrap()
        .success()
}

fn flip_byte(path: &Path) {
    let mut bytes = fs::read(path).unwrap();
    *bytes.last_mut().unwrap() ^= 1;
    fs::write(path, bytes).unwrap();
}

#[test]
fn accepts_a_valid_log_and_its_history() {
    let (dir, old) = log_with_old_checkpoint(5, 300);
    assert!(run(&dir, &["log"]));
    assert!(run(&dir, &["inclusion", "--index", "299"]));
    assert!(!run(&dir, &["inclusion", "--index", "300"]));
    assert!(run(&dir, &["consistency", "--old", &old]));
}

#[test]
fn handles_empty_and_unchanged_logs() {
    let (dir, old) = log_with_old_checkpoint(0, 0);
    assert!(run(&dir, &["log"]));
    assert!(!run(&dir, &["inclusion", "--index", "0"]));
    assert!(run(&dir, &["consistency", "--old", &old]));
    append(&dir, 3, "a");
    assert!(run(&dir, &["consistency", "--old", &old]));
}

#[test]
fn detects_rewritten_history() {
    let (_first, old) = log_with_old_checkpoint(5, 6);
    let rewritten = log_with_different_entries(300); // same origin and key
    assert!(run(&rewritten, &["log"]));
    assert!(!run(&rewritten, &["consistency", "--old", &old]));
}

#[test]
fn detects_a_log_that_shrank() {
    let (first, _) = log_with_old_checkpoint(5, 6);
    let newest = first.path().join("checkpoint");
    let shorter = log_with_different_entries(5);
    assert!(!run(
        &shorter,
        &["consistency", "--old", newest.to_str().unwrap()]
    ));
}

#[test]
fn detects_a_missing_part() {
    let dir = tempdir().unwrap();
    append(&dir, 1, "a");
    assert!(run(&dir, &["inclusion", "--index", "0"]));
    let mut entry = Entry::decode(&common::batch(1, "a")[0]).unwrap();
    entry.parts.remove(&PartKind::Identity);
    let bytes = entry.encode();
    let bundle = [&(bytes.len() as u16).to_be_bytes()[..], &bytes].concat();
    fs::write(dir.path().join("tile/entries/000.p/1"), bundle).unwrap();
    assert!(!run(&dir, &["log"]));
    assert!(!run(&dir, &["inclusion", "--index", "0"]));
}

#[test]
fn detects_altered_entry() {
    let (dir, _) = log_with_old_checkpoint(5, 300);
    flip_byte(&dir.path().join("tile/entries/000"));
    assert!(!run(&dir, &["log"]));
    assert!(!run(&dir, &["inclusion", "--index", "255"]));
}

#[test]
fn detects_entry_belonging_to_another_log() {
    use signed_note::Note;

    const OTHER_ORIGIN: &str = "activity.arkavo.net/other";

    let dir = tempdir().unwrap();
    append(&dir, 1, "a");
    let orig_bytes = fs::read(dir.path().join("checkpoint")).unwrap();
    let orig_note = Note::from_bytes(&orig_bytes).unwrap();
    let orig_text = std::str::from_utf8(orig_note.text()).unwrap();
    let other_text = orig_text.replacen(ORIGIN, OTHER_ORIGIN, 1);

    let other_signer =
        MlDsa87NoteSigner::from_seed(KeyName::new(OTHER_ORIGIN.into()).unwrap(), &[8; 32]);
    let mut forged_note = Note::new(other_text.as_bytes(), &[]).unwrap();
    forged_note.add_sigs(&[&other_signer]).unwrap();
    fs::write(dir.path().join("checkpoint"), forged_note.to_bytes()).unwrap();

    let run_other = |args: &[&str]| {
        Command::new(env!("CARGO_BIN_EXE_activity-verify"))
            .args(args)
            .arg("--dir")
            .arg(dir.path())
            .args([
                "--origin",
                OTHER_ORIGIN,
                "--vkey",
                &other_signer.verifier().to_vkey(),
            ])
            .status()
            .unwrap()
            .success()
    };

    assert!(!run_other(&["inclusion", "--index", "0"]));
    assert!(!run_other(&["log"]));
}
