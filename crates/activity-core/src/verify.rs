//! Checks proofs about the log against signed checkpoints.

use crate::entry::{Entry, EntryError};
use tlog_checkpoint::CheckpointText;
use tlog_core::{
    Hash, Proof, TlogError, record_hash, verify_consistency_proof, verify_inclusion_proof,
};

/// Checks that an encoded entry is in the log at `index`, and that its parts weren't changed.
///
/// Parts may be missing, because readers only get the ones they may see.
///
/// # Errors
///
/// Returns an error if the entry or the proof is invalid.
pub fn verify_inclusion(
    checkpoint: &CheckpointText,
    index: u64,
    entry: &[u8],
    proof: &Proof,
) -> Result<(), EntryError> {
    let entry = Entry::decode(entry)?;
    let envelope = entry.envelope()?;
    if envelope.log_origin != checkpoint.origin() {
        return Err(EntryError::WrongOrigin);
    }
    entry.check_parts(&envelope)?;
    let (size, root) = (checkpoint.size(), *checkpoint.hash());
    let leaf = record_hash(&entry.leaf());
    Ok(verify_inclusion_proof(proof, size, root, index, leaf)?)
}

/// Checks that the log only grew between two checkpoints.
///
/// # Errors
///
/// Returns an error if the proof is invalid.
pub fn verify_consistency(
    old: &CheckpointText,
    new: &CheckpointText,
    proof: &[Hash],
) -> Result<(), TlogError> {
    if old.origin() != new.origin() {
        return Err(TlogError::InvalidProof);
    }
    verify_consistency_proof(proof, new.size(), *new.hash(), old.size(), *old.hash())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::entry::PartKind;

    #[test]
    fn inclusion_also_checks_the_parts_that_are_present() {
        let hex = include_str!("../testdata/entry-v1.hex").trim();
        let bytes: Vec<u8> = (0..hex.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&hex[i..i + 2], 16).unwrap())
            .collect();
        let mut entry = Entry::decode(&bytes).unwrap();
        let root = record_hash(&entry.leaf());
        let checkpoint = CheckpointText::new("activity.arkavo.net/test", 1, root, &[]).unwrap();
        let check = |entry: &Entry| verify_inclusion(&checkpoint, 0, &entry.encode(), &vec![]);

        check(&entry).unwrap();
        entry.parts.remove(&PartKind::Identity); // a reader who may not see it
        check(&entry).unwrap();
        let core = entry.parts.get_mut(&PartKind::Core).unwrap();
        *core.last_mut().unwrap() ^= 1;
        assert!(check(&entry).is_err());
    }

    #[test]
    fn rejects_wrong_origin_for_inclusion_and_consistency() {
        let hex = include_str!("../testdata/entry-v1.hex").trim();
        let bytes: Vec<u8> = (0..hex.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&hex[i..i + 2], 16).unwrap())
            .collect();
        let entry = Entry::decode(&bytes).unwrap();
        let root = record_hash(&entry.leaf());
        let other = CheckpointText::new("activity.arkavo.net/other", 1, root, &[]).unwrap();
        assert!(matches!(
            verify_inclusion(&other, 0, &bytes, &vec![]),
            Err(EntryError::WrongOrigin)
        ));

        let matching = CheckpointText::new("activity.arkavo.net/test", 1, root, &[]).unwrap();
        assert!(verify_consistency(&matching, &matching, &[]).is_ok());
        assert!(verify_consistency(&matching, &other, &[]).is_err());
    }
}
