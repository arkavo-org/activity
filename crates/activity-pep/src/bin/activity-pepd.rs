//! Lets apps publish their own activity to a test log.

use activity_pep::{api, registry::Registry, token::TokenVerifier};
use clap::Parser;
use std::error::Error;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::process::ExitCode;

#[derive(Parser)]
#[command(version, about)]
struct Args {
    /// Database linking accounts to their app keys. Created if it doesn't exist.
    #[arg(long)]
    db: PathBuf,
    /// The producers directory that activity-logd uses.
    #[arg(long)]
    producers: PathBuf,
    /// Log origin, such as activity.arkavo.net/test
    #[arg(long)]
    origin: String,
    /// Where activity-logd listens.
    #[arg(long, default_value = "http://127.0.0.1:8600")]
    log_url: String,
    /// Who issues access tokens.
    #[arg(long, default_value = "https://identity.arkavo.net")]
    issuer: String,
    /// Audience that access tokens must have.
    #[arg(long, default_value = "https://platform.arkavo.net")]
    audience: String,
    #[arg(long, default_value = "127.0.0.1:8601")]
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
    let tokens = TokenVerifier::new(keys_url, args.issuer, args.audience)?;
    let registry = Registry::open(&args.db, &args.producers.join("apps"))?;
    let router = api::router(tokens, registry, &args.origin, &args.log_url)?;
    let listener = tokio::net::TcpListener::bind(args.listen).await?;
    println!("Listening on {}", listener.local_addr()?);
    axum::serve(listener, router).await?;
    Ok(())
}
