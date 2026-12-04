#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use activity_core::note::MlDsa87NoteSigner;
use activity_log::{LogError, LogWriter, replay};
use signed_note::KeyName;
use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::Path;
use tempfile::{TempDir, tempdir};

const ORIGIN: &str = "activity.arkavo.net/test";

fn signer() -> MlDsa87NoteSigner {
    MlDsa87NoteSigner::from_seed(KeyName::new(ORIGIN.into()).unwrap(), &[7; 32])
}

fn try_open(dir: &TempDir) -> Result<LogWriter, LogError> {
    LogWriter::open(dir.path(), ORIGIN, signer())
}

fn open(dir: &TempDir) -> LogWriter {
    try_open(dir).unwrap()
}

/// Replays the log and returns its size.
fn check(dir: &TempDir) -> u64 {
    let mut seen = 0;
    let checkpoint = replay(dir.path(), ORIGIN, &signer().verifier(), |index, _| {
        assert_eq!(index, seen);
        seen += 1;
    })
    .unwrap();
    assert_eq!(checkpoint.size(), seen);
    seen
}

fn batch(n: usize, tag: &str) -> Vec<Vec<u8>> {
    (0..n).map(|i| format!("{tag}-{i}").into_bytes()).collect()
}

fn flip_byte(path: &Path) {
    let mut bytes = fs::read(path).unwrap();
    *bytes.last_mut().unwrap() ^= 1;
    fs::write(path, bytes).unwrap();
}

fn set_mode(path: &Path, mode: u32) {
    fs::set_permissions(path, fs::Permissions::from_mode(mode)).unwrap();
}

#[test]
fn appends_across_tile_boundaries_and_restarts() {
    let dir = tempdir().unwrap();
    drop(open(&dir));
    assert_eq!(check(&dir), 0);
    let mut total = 0;
    for n in [1, 254, 1, 1, 600] {
        let range = open(&dir).append(&batch(n, "a")).unwrap();
        assert_eq!(range, total..total + n as u64);
        total += n as u64;
        assert_eq!(check(&dir), total);
    }
    assert!(dir.path().join("tile/entries/000").exists());
    assert!(dir.path().join("tile/0/000").exists());
    assert!(!dir.path().join("tile/entries/000.p/255").exists()); // superseded
}

#[test]
fn recovers_when_checkpoint_was_never_written() {
    let dir = tempdir().unwrap();
    open(&dir).append(&batch(5, "a")).unwrap();
    let old = fs::read(dir.path().join("checkpoint")).unwrap();
    open(&dir).append(&batch(300, "lost")).unwrap();
    fs::write(dir.path().join("checkpoint"), old).unwrap();
    assert_eq!(open(&dir).append(&batch(300, "b")).unwrap(), 5..305);
    assert_eq!(check(&dir), 305);
}

#[test]
fn failed_write_does_not_corrupt_later_appends() {
    let dir = tempdir().unwrap();
    let mut w = open(&dir);
    w.append(&batch(3, "a")).unwrap();
    set_mode(&dir.path().join("tile/entries/000.p"), 0o555);
    assert!(w.append(&batch(3, "b")).is_err());
    set_mode(&dir.path().join("tile/entries/000.p"), 0o755);
    assert_eq!(w.append(&batch(2, "c")).unwrap(), 3..5);
    assert_eq!(check(&dir), 5);
}

#[test]
fn refuses_altered_tile_second_writer_and_oversized_entry() {
    let dir = tempdir().unwrap();
    let mut w = open(&dir);
    assert!(matches!(try_open(&dir), Err(LogError::Locked)));
    assert!(w.append(&[vec![0; 65_536]]).is_err());
    assert_eq!(w.append(&[vec![0; 65_535]]).unwrap(), 0..1);
    drop(w);
    flip_byte(&dir.path().join("tile/0/000.p/1"));
    assert!(try_open(&dir).is_err());
}

#[test]
fn refuses_to_extend_an_altered_entry_bundle() {
    let dir = tempdir().unwrap();
    let mut w = open(&dir);
    w.append(&batch(1, "a")).unwrap();
    flip_byte(&dir.path().join("tile/entries/000.p/1"));
    assert!(w.append(&batch(1, "b")).is_err());
}

#[test]
fn refuses_to_restart_a_log_that_lost_its_checkpoint() {
    let dir = tempdir().unwrap();
    open(&dir).append(&batch(1, "a")).unwrap();
    fs::remove_file(dir.path().join("checkpoint")).unwrap();
    assert!(try_open(&dir).is_err());
}

#[test]
fn replay_detects_altered_and_missing_hash_tiles() {
    let dir = tempdir().unwrap();
    open(&dir).append(&batch(600, "a")).unwrap();
    let is_valid = || replay(dir.path(), ORIGIN, &signer().verifier(), |_, _| ()).is_ok();
    for tile in ["0/000", "0/001", "0/002.p/88", "1/000.p/2"] {
        let path = dir.path().join("tile").join(tile);
        flip_byte(&path);
        assert!(!is_valid(), "altered {tile}");
        flip_byte(&path);
        assert!(is_valid());
    }
    fs::remove_file(dir.path().join("tile/0/000")).unwrap();
    assert!(!is_valid());
}

#[test]
fn creates_a_log_at_a_relative_path() {
    let dir = tempdir().unwrap();
    std::env::set_current_dir(&dir).unwrap(); // other tests use absolute paths
    LogWriter::open(Path::new("log"), ORIGIN, signer()).unwrap();
    assert!(dir.path().join("log/checkpoint").exists());
}
