//! Lets people read their own activity in a log.

use activity_core::note::MlDsa87NoteVerifier;
use activity_log::LogError;
use activity_pep::decisions::{Decisions, DecisionsConfig};
use activity_pep::read::{self, Log};
use activity_pep::token::TokenVerifier;
use clap::Parser;
use std::error::Error;
use std::fs;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::process::ExitCode;
use std::sync::Arc;
use std::time::Duration;

#[derive(Parser)]
#[command(version, about)]
struct Args {
    /// Log directory.
    #[arg(long)]
    dir: PathBuf,
    /// Log origin, such as activity.arkavo.net/test
    #[arg(long)]
    origin: String,
    /// The log's verifier key, as printed by activity-logd.
    #[arg(long)]
    vkey: String,
    /// File that remembers the newest checkpoint, so that removed entries are noticed after a
    /// restart. Keep it outside the log directory. Created if it doesn't exist.
    #[arg(long)]
    seen: PathBuf,
    /// This service's client ID at the issuer.
    #[arg(long)]
    client_id: String,
    /// File holding this service's client secret.
    #[arg(long)]
    client_secret_file: PathBuf,
    /// Who decides who may read what.
    #[arg(long, default_value = "https://platform.arkavo.net")]
    authz_url: String,
    /// Who issues access tokens.
    #[arg(long, default_value = "https://identity.arkavo.net")]
    issuer: String,
    /// Audience that access tokens must have.
    #[arg(long, default_value = "https://platform.arkavo.net")]
    audience: String,
    #[arg(long, default_value = "127.0.0.1:8602")]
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
    let keys_url = format!(
        "{}/.well-known/cose-keys",
        args.issuer.trim_end_matches('/')
    );
    let tokens = TokenVerifier::new(keys_url, args.issuer.clone(), args.audience)?;
    let decisions = Decisions::new(DecisionsConfig {
        url: args.authz_url,
        issuer: args.issuer,
        client_id: args.client_id,
        client_secret: fs::read_to_string(args.client_secret_file)?.trim().into(),
    })?;
    let key = MlDsa87NoteVerifier::from_vkey(&args.vkey)?;
    let log = Arc::new(Log::open(&args.dir, &args.origin, key, &args.seen)?);
    let router = read::router(log.clone(), tokens, decisions);
    let listener = tokio::net::TcpListener::bind(args.listen).await?;
    println!("Listening on {}", listener.local_addr()?);
    tokio::select! {
        result = axum::serve(listener, router) => Ok(result?),
        error = follow(log) => Err(error),
    }
}

/// Keeps up with the log until it can't be trusted.
async fn follow(log: Arc<Log>) -> Box<dyn Error> {
    loop {
        tokio::time::sleep(Duration::from_secs(1)).await;
        let log = log.clone();
        match tokio::task::spawn_blocking(move || log.refresh()).await {
            Ok(Ok(())) => {}
            Ok(Err(e @ LogError::Io(_))) => eprintln!("can't read the log, trying again: {e}"),
            Ok(Err(e)) => return e.into(),
            Err(e) => return e.into(),
        }
    }
}
