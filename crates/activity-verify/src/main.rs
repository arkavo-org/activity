//! Checks an activity log on disk.

use activity_core::entry::Entry;
use activity_core::note::{MlDsa87NoteVerifier, open_signed_checkpoint};
use activity_core::verify::{verify_consistency, verify_inclusion};
use activity_log::{DirTiles, read_checkpoint, read_entry, replay};
use clap::{Args, Parser};
use std::error::Error;
use std::path::PathBuf;
use std::{fs, process::ExitCode};
use tlog_core::{consistency_proof, inclusion_proof};
use tlog_tiles::TileHashReader;

#[derive(Parser)]
#[command(version, about)]
enum Command {
    /// Check every entry against the current checkpoint.
    Log(Log),
    /// Check that one entry is in the log.
    Inclusion {
        #[command(flatten)]
        log: Log,
        #[arg(long)]
        index: u64,
    },
    /// Check that the log still contains everything an older checkpoint covered.
    Consistency {
        #[command(flatten)]
        log: Log,
        /// File holding the older signed checkpoint.
        #[arg(long)]
        old: PathBuf,
    },
}

#[derive(Args)]
struct Log {
    /// Log directory.
    #[arg(long)]
    dir: PathBuf,
    #[arg(long)]
    origin: String,
    /// The log's verifier key, as printed by activity-logd.
    #[arg(long)]
    vkey: String,
}

fn main() -> ExitCode {
    match run(Command::parse()) {
        Ok(size) => {
            println!("OK size={size}");
            ExitCode::SUCCESS
        }
        Err(e) => {
            eprintln!("INVALID: {e}");
            ExitCode::FAILURE
        }
    }
}

/// Returns the size of the log if the check passes.
fn run(command: Command) -> Result<u64, Box<dyn Error>> {
    match &command {
        Command::Log(log) => {
            let verifier = MlDsa87NoteVerifier::from_vkey(&log.vkey)?;
            let checkpoint = replay(&log.dir, &log.origin, &verifier, |_, _| ())?;
            Ok(checkpoint.size())
        }
        Command::Inclusion { log, index } => {
            let verifier = MlDsa87NoteVerifier::from_vkey(&log.vkey)?;
            let checkpoint = read_checkpoint(&log.dir, &log.origin, &verifier)?;
            let size = checkpoint.size();
            let tiles = DirTiles::new(&log.dir);
            let hashes = TileHashReader::new(size, *checkpoint.hash(), &tiles);
            let entry = read_entry(&log.dir, &checkpoint, *index)?;
            Entry::decode(&entry)?.check_complete_for(checkpoint.origin())?;
            let proof = inclusion_proof(size, *index, &hashes)?;
            verify_inclusion(&checkpoint, *index, &entry, &proof)?;
            Ok(size)
        }
        Command::Consistency { log, old } => {
            let verifier = MlDsa87NoteVerifier::from_vkey(&log.vkey)?;
            let checkpoint = read_checkpoint(&log.dir, &log.origin, &verifier)?;
            let size = checkpoint.size();
            let tiles = DirTiles::new(&log.dir);
            let hashes = TileHashReader::new(size, *checkpoint.hash(), &tiles);
            let old = open_signed_checkpoint(&fs::read(old)?, &log.origin, &verifier)?;
            if old.size() > size {
                return Err("the log has fewer entries than the older checkpoint".into());
            }
            // TileHashReader panics on an empty tree.
            let proof = match old.size() {
                0 => Vec::new(),
                old_size => consistency_proof(size, old_size, &hashes)?,
            };
            verify_consistency(&old, &checkpoint, &proof)?;
            Ok(size)
        }
    }
}
