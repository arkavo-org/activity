//! Checks proofs about the log against signed checkpoints.

use tlog_checkpoint::CheckpointText;
use tlog_core::{
    Hash, Proof, TlogError, record_hash, verify_consistency_proof, verify_inclusion_proof,
};

/// Checks that an encoded entry is in the log at `index`.
///
/// # Errors
///
/// Returns an error if the proof is invalid.
pub fn verify_inclusion(
    checkpoint: &CheckpointText,
    index: u64,
    entry: &[u8],
    proof: &Proof,
) -> Result<(), TlogError> {
    let (size, root) = (checkpoint.size(), *checkpoint.hash());
    verify_inclusion_proof(proof, size, root, index, record_hash(entry))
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
    verify_consistency_proof(proof, new.size(), *new.hash(), old.size(), *old.hash())
}
