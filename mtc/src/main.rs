//! `activity-mtcd`: an independent SHA-256 tlog mirror for Arkavo's Merkle
//! Tree Certificate CA. See the crate documentation of `activity_mtc`.

use std::process::ExitCode;
use std::sync::Arc;

use activity_mtc::config::{self, Args};
use activity_mtc::http::{monitoring_router, serve_tls, submission_router, tls_config};
use activity_mtc::keys::Keys;
use activity_mtc::mirror::Mirror;
use activity_mtc::{CA_LOG_PREFIX, SUBMISSION_PREFIX, origin_hash};
use clap::Parser as _;
use tokio::net::TcpListener;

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

async fn run(args: Args) -> Result<(), Box<dyn std::error::Error>> {
    let seed = config::read_seed(&args.mirror_seed)?;
    let ca_public = config::read_ca_public(&args.ca_public)?;
    let keys = Keys::new(&seed, &ca_public)?;
    let tls = Arc::new(tls_config(
        &config::read(&args.tls_cert)?,
        &config::read_secret(&args.tls_key)?,
    )?);
    eprintln!("activity-mtcd: mirror key {}", keys.mirror_vkey());
    let mirror = Arc::new(Mirror::open(&args.dir, keys)?);

    let submission = TcpListener::bind(args.listen).await?;
    let monitoring = TcpListener::bind(args.public_listen).await?;
    eprintln!(
        "activity-mtcd: submission https://{}{SUBMISSION_PREFIX}",
        submission.local_addr()?
    );
    let public = monitoring.local_addr()?;
    eprintln!(
        "activity-mtcd: monitoring https://{public}/mtc/{} and https://{public}{CA_LOG_PREFIX}",
        origin_hash()
    );
    tokio::join!(
        serve_tls(
            submission,
            Arc::clone(&tls),
            submission_router(Arc::clone(&mirror))
        ),
        serve_tls(monitoring, tls, monitoring_router(mirror)),
    );
    Ok(())
}
