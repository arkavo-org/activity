//! Accepts signed activity entries over HTTP and writes them to the log.

use activity_core::note::{MlDsa87NoteSigner, MlDsa87NoteVerifier};
use activity_log::{LogWriter, ingest};
use clap::Parser;
use signed_note::{KeyName, NoteVerifier};
use std::collections::HashMap;
use std::error::Error;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::{fs, process::ExitCode};

#[derive(Parser)]
#[command(version, about)]
struct Args {
    /// Log directory. Created if it doesn't exist.
    #[arg(long)]
    dir: PathBuf,
    /// Log origin, such as activity.arkavo.net/log1
    #[arg(long)]
    origin: String,
    /// File holding the 32-byte ML-DSA-87 seed that signs checkpoints.
    #[arg(long)]
    seed_file: PathBuf,
    /// Directory of producer verifier keys, one per .vkey file.
    #[arg(long)]
    producers: PathBuf,
    #[arg(long, default_value = "127.0.0.1:8600")]
    listen: SocketAddr,
}

#[tokio::main]
async fn main() -> ExitCode {
    match run(Args::parse()).await {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("error: {e}");
            ExitCode::FAILURE
        }
    }
}

async fn run(args: Args) -> Result<(), Box<dyn Error>> {
    let seed = <[u8; 32]>::try_from(fs::read(&args.seed_file)?)
        .map_err(|_| "the seed file must be exactly 32 bytes")?;
    let signer = MlDsa87NoteSigner::from_seed(KeyName::new(args.origin.clone())?, &seed);
    let vkey = signer.verifier().to_vkey();
    let writer = LogWriter::open(&args.dir, &args.origin, signer)?;
    let router = ingest::router(writer, read_producers(&args.producers)?)?;
    let listener = tokio::net::TcpListener::bind(args.listen).await?;
    println!("Listening on {}\nLog key: {vkey}", listener.local_addr()?);
    axum::serve(listener, router).await?;
    Ok(())
}

fn read_producers(dir: &Path) -> Result<HashMap<String, MlDsa87NoteVerifier>, Box<dyn Error>> {
    let mut producers = HashMap::new();
    for file in fs::read_dir(dir)? {
        let path = file?.path();
        if path.extension().is_some_and(|e| e == "vkey") {
            let key = MlDsa87NoteVerifier::from_vkey(&fs::read_to_string(&path)?)
                .map_err(|e| format!("{}: {e}", path.display()))?;
            producers.insert(key.name().to_string(), key);
        }
    }
    Ok(producers)
}
