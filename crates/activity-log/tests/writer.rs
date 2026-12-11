#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

mod common;

use activity_core::entry::PartKind;
use activity_core::note::MlDsa87NoteSigner;
use activity_log::{LogError, LogWriter, replay};
use common::{batch, vector};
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

/// The test vector, made `len` bytes long by its signature.
fn entry_of(len: usize) -> Vec<u8> {
    let mut entry = vector();
    entry.signature.clear();
    // A signature this long has a 3-byte header instead of a 1-byte one.
    entry.signature = vec![0; len - entry.encode().len() - 2];
    let bytes = entry.encode();
    assert_eq!(bytes.len(), len);
    bytes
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
    assert!(w.append(&[entry_of(65_536)]).is_err());
    assert_eq!(w.append(&[entry_of(65_535)]).unwrap(), 0..1);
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
fn replay_rejects_hash_tiles_with_trailing_bytes() {
    let dir = tempdir().unwrap();
    open(&dir).append(&batch(300, "a")).unwrap();
    for tile in ["0/000", "0/001.p/44"] {
        let path = dir.path().join("tile").join(tile);
        let original = fs::read(&path).unwrap();
        let mut extended = original.clone();
        extended.push(0);
        fs::write(&path, &extended).unwrap();
        assert!(
            matches!(
                replay(dir.path(), ORIGIN, &signer().verifier(), |_, _| ()),
                Err(LogError::Corrupt(_))
            ),
            "extended {tile}"
        );
        fs::write(&path, &original).unwrap();
    }
    assert!(replay(dir.path(), ORIGIN, &signer().verifier(), |_, _| ()).is_ok());
}

#[test]
fn open_rejects_size_zero_checkpoint_with_wrong_hash() {
    use activity_core::note::sign_checkpoint;
    use tlog_checkpoint::CheckpointText;
    use tlog_core::record_hash;

    let dir = tempdir().unwrap();
    drop(open(&dir));
    let bogus = CheckpointText::new(ORIGIN, 0, record_hash(b"not empty"), &[]).unwrap();
    let note = sign_checkpoint(&bogus, &signer()).unwrap();
    fs::write(dir.path().join("checkpoint"), note).unwrap();
    assert!(matches!(try_open(&dir), Err(LogError::Corrupt(_))));
}

#[test]
fn notices_changed_missing_and_extended_parts() {
    // The tree hash doesn't cover parts, so these only differ in what the envelope says.
    let mut changed = vector();
    *changed
        .parts
        .get_mut(&PartKind::Core)
        .unwrap()
        .last_mut()
        .unwrap() ^= 1;
    let mut missing = vector();
    missing.parts.remove(&PartKind::Identity);
    let mut extended = vector();
    extended.parts.get_mut(&PartKind::Core).unwrap().push(0);

    for bad in [changed, missing, extended] {
        let dir = tempdir().unwrap();
        let mut w = open(&dir);
        assert!(w.append(&[bad.encode()]).is_err());
        assert_eq!(w.append(&[vector().encode()]).unwrap(), 0..1);
        let bad = bad.encode();
        let bundle = [&(bad.len() as u16).to_be_bytes()[..], &bad].concat();
        fs::write(dir.path().join("tile/entries/000.p/1"), bundle).unwrap();
        assert!(replay(dir.path(), ORIGIN, &signer().verifier(), |_, _| ()).is_err());
        assert!(w.append(&batch(1, "b")).is_err());
    }
}

#[test]
fn creates_a_log_at_a_relative_path() {
    let dir = tempdir().unwrap();
    std::env::set_current_dir(&dir).unwrap(); // other tests use absolute paths
    LogWriter::open(Path::new("log"), ORIGIN, signer()).unwrap();
    assert!(dir.path().join("log/checkpoint").exists());
}

#[test]
fn rejects_entries_belonging_to_another_log_in_writer_and_replay() {
    use activity_core::entry::EntryError;
    use activity_core::note::sign_checkpoint;
    use activity_log::read_checkpoint;
    use tlog_checkpoint::CheckpointText;

    const OTHER_ORIGIN: &str = "activity.arkavo.net/other";
    let other_signer =
        MlDsa87NoteSigner::from_seed(KeyName::new(OTHER_ORIGIN.into()).unwrap(), &[8; 32]);

    // 1. Writer API must reject appending an entry whose envelope belongs to ORIGIN into OTHER_ORIGIN.
    let other_dir = tempdir().unwrap();
    let mut other_writer = LogWriter::open(other_dir.path(), OTHER_ORIGIN, other_signer).unwrap();
    let err = other_writer.append(&[vector().encode()]).unwrap_err();
    assert!(
        matches!(err, LogError::Entry(EntryError::WrongOrigin)),
        "expected WrongOrigin from LogWriter::append, got {err:?}"
    );
    assert_eq!(
        read_checkpoint(
            other_dir.path(),
            OTHER_ORIGIN,
            &MlDsa87NoteSigner::from_seed(KeyName::new(OTHER_ORIGIN.into()).unwrap(), &[8; 32])
                .verifier()
        )
        .unwrap()
        .size(),
        0
    );

    // 2. Full-log verifier (`replay`) must reject a log whose tiles/checkpoint cover an entry from another log.
    let forged_dir = tempdir().unwrap();
    open(&forged_dir).append(&[vector().encode()]).unwrap();
    let orig_cp = read_checkpoint(forged_dir.path(), ORIGIN, &signer().verifier()).unwrap();
    let other_signer =
        MlDsa87NoteSigner::from_seed(KeyName::new(OTHER_ORIGIN.into()).unwrap(), &[8; 32]);
    let forged_cp =
        CheckpointText::new(OTHER_ORIGIN, orig_cp.size(), *orig_cp.hash(), &[]).unwrap();
    let forged_note = sign_checkpoint(&forged_cp, &other_signer).unwrap();
    fs::write(forged_dir.path().join("checkpoint"), forged_note).unwrap();

    let err = replay(
        forged_dir.path(),
        OTHER_ORIGIN,
        &other_signer.verifier(),
        |_, _| (),
    )
    .unwrap_err();
    assert!(
        matches!(err, LogError::Entry(EntryError::WrongOrigin)),
        "expected WrongOrigin from replay, got {err:?}"
    );
}
