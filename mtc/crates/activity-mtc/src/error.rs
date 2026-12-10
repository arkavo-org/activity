use crate::keys::KeyError;
use crate::signer::SignerError;
use signed_note::NoteError;
use tlog_checkpoint::MalformedCheckpointTextError;
use tlog_core::TlogError;

/// Failure to open or update a mirror directory.
#[derive(Debug, thiserror::Error)]
pub enum MirrorError {
    #[error("cannot access mirror files: {0}")]
    Io(#[from] std::io::Error),
    #[error("mirror data is corrupt: {0}")]
    Corrupt(&'static str),
    #[error("entry exceeds 65535 bytes")]
    EntryTooLarge,
    #[error("origin is not a valid log origin")]
    Origin,
    #[error("system clock is unavailable")]
    Clock,
    #[error("randomness failed")]
    Random,
    #[error("key: {0}")]
    Key(#[from] KeyError),
    #[error("signer: {0}")]
    Signer(#[from] SignerError),
    #[error("ticket key path must be outside the public tile directory")]
    TicketKeyInPublicDir,
    #[error(
        "legacy secret ticket.key found inside public tile directory; move it to --ticket-key or --private-state-dir"
    )]
    LegacyTicketKeyInPublicDir,
    #[error("at least one CA verifying key is required")]
    NoCaKeys,
    #[error("configured CA verifying keys collide on signed-note key ID")]
    DuplicateCaKeyId,
    #[error("mirror cosigner handle has invalid role or parameter set")]
    InvalidRole,
    #[error("signed note: {0}")]
    Note(#[from] NoteError),
    #[error("checkpoint text: {0}")]
    Checkpoint(#[from] MalformedCheckpointTextError),
    #[error("tree: {0}")]
    Tree(#[from] TlogError),
}
