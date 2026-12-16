//! SHA-256 tlog mirror daemon (`activity-mtcd`).
//!
//! - Parameterized CA/mirror Trust Anchor IDs, cosigner names, log origin, and
//!   public routes (no hardcoded documentation PEN `32473` in production).
//! - Split listeners and routers: `POST /mtc/mirror/*` (including authenticated
//!   ML-DSA-87 `COSE_Sign1` `POST /mtc/mirror/landmarks`) mounted ONLY on
//!   `--listen`; read-only `GET` checkpoint/tile/landmarks routes mounted ONLY
//!   on `--public-listen` inside an isolated bounded Tokio runtime.
//! - Separate PQ-TLS 1.3 (`X25519MLKEM768` / `MLKEM1024`, ML-DSA PKCS#8)
//!   certificates/keys for submission and public listeners, plus optional mTLS
//!   client-auth root for submission.
//! - Optional loopback `--admin-listen` exposing `/healthz`, `/readyz`, and
//!   Prometheus `/metrics`, plus graceful `SIGTERM`/`SIGINT` connection drain.

use activity_mtc::signer_aws_kms::MAX_AWS_KMS_TIMEOUT_SECS;
use activity_mtc::{
    AwsKmsConfig, ConfigError, DEFAULT_CA_TRUST_ANCHOR_ID, DEFAULT_LOG_NUMBER,
    DEFAULT_MIRROR_TRUST_ANCHOR_ID, IdentityError, KeyError, KmsEnvelopeConfig,
    MAX_ADMIN_CONNECTIONS, MAX_PUBLIC_CONNECTIONS, MAX_SUBMIT_CONNECTIONS, MirrorError,
    MirrorFileConfig, MirrorHandle, MirrorIdentity, MlDsaLevel, MlDsaPublicKey, Pkcs11Config,
    SignerBackend, SignerConfig, SignerError, SignerRole, TlsError, check_open_file_hardened,
    check_private_dir_permissions, ensure_path_outside_dir, load_server_tls_detailed, open_signer,
    require_distinct_spkis, serve_http_until, serve_tls_until,
    verify_chain_not_signed_by_client_auth_roots,
};
use clap::Parser;
use rustls::ServerConfig;
use std::io::{self, Write};
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::sync::Arc;
use std::time::Duration;
use tokio::net::TcpListener;
use tracing_subscriber::EnvFilter;

const DEFAULT_LISTEN: SocketAddr = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 8701);
const DEFAULT_SHUTDOWN_TIMEOUT_SECS: u64 = 15;
const MAX_SHUTDOWN_TIMEOUT_SECS: u64 = 3600;
const PRIMARY_RUNTIME_MAX_BLOCKING_THREADS: usize = 32;
const PUBLIC_RUNTIME_WORKERS: usize = 2;
const PUBLIC_RUNTIME_MAX_BLOCKING_THREADS: usize = 16;
const RUNTIME_SHUTDOWN_GRACE: Duration = Duration::from_secs(2);

#[derive(Debug, thiserror::Error)]
enum StartupError {
    #[error(transparent)]
    Config(#[from] ConfigError),
    #[error(transparent)]
    Identity(#[from] IdentityError),
    #[error(transparent)]
    Key(#[from] KeyError),
    #[error(transparent)]
    Tls(#[from] TlsError),
    #[error(transparent)]
    Signer(#[from] SignerError),
    #[error(transparent)]
    Mirror(#[from] MirrorError),
    #[error(transparent)]
    Io(#[from] io::Error),
    #[error(transparent)]
    Join(#[from] tokio::task::JoinError),
    #[error("{0}")]
    Validation(&'static str),
}

#[derive(Parser, Debug)]
#[command(name = "activity-mtcd", version, about)]
struct Args {
    /// Optional TOML configuration file (strict unknown-field rejection; CLI flags override).
    #[arg(long)]
    config: Option<PathBuf>,

    /// Public directory for tiles, checkpoints, and landmarks (never holds secrets).
    #[arg(long)]
    dir: Option<PathBuf>,

    /// Path to the `0600` non-symlink 32-byte `ticket.key` (must lie outside `--dir`).
    #[arg(long)]
    ticket_key: Option<PathBuf>,

    /// Dedicated private state directory (outside `--dir`) storing `ticket.key`.
    #[arg(long)]
    private_state_dir: Option<PathBuf>,

    /// CA Trust Anchor ID (`RELATIVE-OID`, e.g. `54321.1001`). Defaults to `32473.1001` in `--dev-mode`.
    #[arg(long)]
    ca_trust_anchor_id: Option<String>,

    /// Mirror Trust Anchor ID (`RELATIVE-OID`, e.g. `54321.1002`). Defaults to `32473.1002` in `--dev-mode`.
    #[arg(long)]
    mirror_trust_anchor_id: Option<String>,

    /// Issuance log number (`>= 1`, default `1`).
    #[arg(long)]
    log_number: Option<u16>,

    /// Explicit opt-in permitting IANA documentation PEN `32473.*` outside `--dev-mode`.
    #[arg(long, num_args = 0..=1, default_missing_value = "true")]
    allow_documentation_pen: Option<bool>,

    /// Optional explicit log origin (must equal derived `oid/1.3.6.1.4.1.<ca_id>.0.<log_number>`).
    #[arg(long)]
    origin: Option<String>,

    /// Mirror cosigner backend (`software` | `pkcs11` | `kms-envelope` | `aws-kms`).
    #[arg(long)]
    mirror_signer_backend: Option<String>,

    /// Software mirror cosigner ML-DSA-44 PKCS#8 PEM file (`PRIVATE KEY`, mode `0600`).
    #[arg(long)]
    mirror_key: Option<PathBuf>,

    /// Legacy software 32-byte ML-DSA-44 raw seed file (mode `0600`, loaded via `aws-lc-rs`).
    #[arg(long)]
    mirror_seed: Option<PathBuf>,

    /// Envelope-sealed JSON key file (`0600`) when `--mirror-signer-backend kms-envelope`.
    #[arg(long)]
    mirror_envelope: Option<PathBuf>,

    /// Passphrase file (`0600`) for `kms-envelope` (`passphrase-pbkdf2`).
    #[arg(long)]
    mirror_passphrase_file: Option<PathBuf>,

    /// Local 32-byte KEK file (`0600`) for `kms-envelope` (`kms-dek`).
    #[arg(long)]
    mirror_kek_file: Option<PathBuf>,

    /// External KMS unwrap command for `kms-envelope` (`kms-dek`).
    #[arg(long)]
    mirror_kms_command: Option<PathBuf>,

    /// Arguments passed to `--mirror-kms-command` (repeatable).
    #[arg(long = "mirror-kms-arg")]
    mirror_kms_args: Vec<String>,

    /// Whether `--mirror-kms-command` prints standard base64 DEK to stdout.
    #[arg(long, num_args = 0..=1, default_missing_value = "true")]
    mirror_kms_base64_output: Option<bool>,

    /// PKCS#11 shared library path when `--mirror-signer-backend pkcs11`.
    #[arg(long)]
    mirror_pkcs11_module: Option<PathBuf>,

    /// PKCS#11 slot ID (alternative to `--mirror-pkcs11-token-label`).
    #[arg(long)]
    mirror_pkcs11_slot_id: Option<u64>,

    /// PKCS#11 token label.
    #[arg(long)]
    mirror_pkcs11_token_label: Option<String>,

    /// PKCS#11 private key `CKA_LABEL`.
    #[arg(long)]
    mirror_pkcs11_key_label: Option<String>,

    /// Optional hex-encoded PKCS#11 `CKA_ID`.
    #[arg(long)]
    mirror_pkcs11_key_id_hex: Option<String>,

    /// Optional `0600` non-symlink PKCS#11 user PIN file.
    #[arg(long)]
    mirror_pkcs11_pin_file: Option<PathBuf>,

    /// Optional environment variable name supplying the PKCS#11 user PIN.
    #[arg(long)]
    mirror_pkcs11_pin_env: Option<String>,

    /// Optional expected ML-DSA-44 SPKI PEM for PKCS#11 startup verification.
    #[arg(long)]
    mirror_pkcs11_spki_pem: Option<PathBuf>,

    /// AWS region when `--mirror-signer-backend aws-kms` (e.g. `us-east-1`).
    #[arg(long)]
    mirror_aws_kms_region: Option<String>,

    /// AWS KMS Key ARN or key ID for the ML-DSA-44 mirror cosigner.
    #[arg(long)]
    mirror_aws_kms_key_id: Option<String>,

    /// Mandatory 64-char lowercase hex SHA-256 of the ceremony-pinned ML-DSA-44 SPKI DER.
    #[arg(long)]
    mirror_aws_kms_pinned_spki_sha256: Option<String>,

    /// Optional explicit HTTPS AWS KMS endpoint URL (e.g. PrivateLink VPC Endpoint).
    #[arg(long)]
    mirror_aws_kms_endpoint_url: Option<String>,

    /// Optional hardened PEM CA bundle overriding embedded Amazon Trust Services roots.
    #[arg(long)]
    mirror_aws_kms_ca_bundle: Option<PathBuf>,

    /// Optional AWS KMS request timeout in seconds (default `15`).
    #[arg(long)]
    mirror_aws_kms_timeout_secs: Option<u64>,

    /// Allow static `AWS_ACCESS_KEY_ID`/`AWS_SECRET_ACCESS_KEY` env vars (`--dev-mode` only).
    #[arg(long, num_args = 0..=1, default_missing_value = "true")]
    mirror_aws_kms_allow_static_env_credentials: Option<bool>,

    /// Active/retiring CA verifying key SPKI PEM file (`PUBLIC KEY`, ML-DSA-44; repeatable).
    #[arg(long = "ca-public")]
    ca_public: Vec<PathBuf>,

    /// Optional log-operator ML-DSA-87 SPKI PEM (`PUBLIC KEY`) authenticating `POST /mtc/mirror/landmarks`.
    #[arg(long)]
    log_operator_spki: Option<PathBuf>,

    /// Submission listener address (`POST /mtc/mirror/*` only; default `127.0.0.1:8701`).
    #[arg(long)]
    listen: Option<SocketAddr>,

    /// Public tile listener address (read-only `GET` checkpoint/tile/landmarks only).
    #[arg(long)]
    public_listen: Option<SocketAddr>,

    /// Optional loopback plain HTTP admin listener exposing `/healthz`, `/readyz`, `/metrics`.
    #[arg(long)]
    admin_listen: Option<SocketAddr>,

    /// Bounded graceful shutdown drain timeout in seconds (default `15`).
    #[arg(long)]
    shutdown_timeout_secs: Option<u64>,

    /// Submission listener PQ-TLS certificate chain PEM.
    #[arg(long)]
    submit_cert: Option<PathBuf>,

    /// Submission listener PQ-TLS private key PEM (`0600`, `O_NOFOLLOW`, PKCS#8 ML-DSA).
    #[arg(long)]
    submit_key: Option<PathBuf>,

    /// mTLS client-auth root CA PEM for the submission listener. Required outside `--dev-mode`.
    #[arg(long, visible_alias = "client-auth-root")]
    submit_client_auth_root: Option<PathBuf>,

    /// Public listener PQ-TLS certificate chain PEM.
    #[arg(long)]
    public_cert: Option<PathBuf>,

    /// Public listener PQ-TLS private key PEM (`0600`, `O_NOFOLLOW`, PKCS#8 ML-DSA).
    #[arg(long)]
    public_key: Option<PathBuf>,

    /// Explicit dev/test mode (loopback listeners only; permits local signers and PEN `32473`).
    #[arg(long, num_args = 0..=1, default_missing_value = "true")]
    dev_mode: Option<bool>,

    /// Explicit production opt-in permitting local software/file signers outside `--dev-mode`.
    #[arg(
        long,
        visible_alias = "allow-local-signer-in-production",
        num_args = 0..=1,
        default_missing_value = "true"
    )]
    allow_software_signer_in_production: Option<bool>,
}

#[derive(Debug)]
struct SubmitTlsPaths {
    cert: PathBuf,
    key: PathBuf,
    client_auth_root: Option<PathBuf>,
}

#[derive(Debug)]
struct PublicTlsPaths {
    cert: PathBuf,
    key: PathBuf,
}

#[derive(Debug)]
struct PublicListenerConfig {
    addr: SocketAddr,
    tls: Option<PublicTlsPaths>,
}

#[derive(Debug)]
struct ResolvedConfig {
    dir: PathBuf,
    ticket_key_path: PathBuf,
    private_state_dir: Option<PathBuf>,
    identity: MirrorIdentity,
    signer: SignerConfig,
    ca_public_paths: Vec<PathBuf>,
    log_operator_spki: Option<PathBuf>,
    listen: SocketAddr,
    submit_tls: Option<SubmitTlsPaths>,
    public_listener: Option<PublicListenerConfig>,
    admin_listen: Option<SocketAddr>,
    shutdown_timeout: Duration,
    dev_mode: bool,
    allow_software_signer_in_production: bool,
}

struct OpenedPublicListener {
    addr: SocketAddr,
    tls: Option<Arc<ServerConfig>>,
}

struct OpenedRuntime {
    handle: MirrorHandle,
    listen: SocketAddr,
    submit_tls: Option<Arc<ServerConfig>>,
    submit_mtls: bool,
    public_listener: Option<OpenedPublicListener>,
    admin_listen: Option<SocketAddr>,
    shutdown_timeout: Duration,
}

fn main() -> ExitCode {
    let args = match Args::try_parse() {
        Ok(args) => args,
        Err(error) => {
            let _ = write!(io::stderr(), "{error}");
            return error_code(error.exit_code());
        }
    };
    match run(args) {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            eprintln!("activity-mtcd: {error}");
            ExitCode::FAILURE
        }
    }
}

fn error_code(code: i32) -> ExitCode {
    u8::try_from(code).map_or(ExitCode::FAILURE, ExitCode::from)
}

fn run(args: Args) -> Result<(), StartupError> {
    let filter = EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("info"));
    tracing_subscriber::fmt().with_env_filter(filter).init();

    let cli_dev_mode = args.dev_mode == Some(true);
    let (file_cfg, config_meta) = match &args.config {
        Some(path) => {
            let (cfg, meta) = MirrorFileConfig::load_with_metadata(path, !cli_dev_mode)?;
            (cfg, Some(meta))
        }
        None => (MirrorFileConfig::default(), None),
    };
    let resolved = resolve_config(&args, &file_cfg)?;
    validate_config_file_hardening(cli_dev_mode, args.config.as_deref(), config_meta.as_ref())?;
    let opened = open_runtime(&resolved)?;

    let runtime = tokio::runtime::Builder::new_multi_thread()
        .max_blocking_threads(PRIMARY_RUNTIME_MAX_BLOCKING_THREADS)
        .enable_all()
        .build()?;
    let result = runtime.block_on(serve_all(opened));
    runtime.shutdown_timeout(RUNTIME_SHUTDOWN_GRACE);
    result
}

fn resolve_config(
    args: &Args,
    file_cfg: &MirrorFileConfig,
) -> Result<ResolvedConfig, StartupError> {
    let dir = args
        .dir
        .clone()
        .or_else(|| file_cfg.dir.clone())
        .ok_or(StartupError::Validation(
            "--dir (or TOML `dir`) is required",
        ))?;

    let (ticket_key_path, private_state_dir) = resolve_ticket_key_path(args, file_cfg)?;

    let dev_mode = args.dev_mode.or(file_cfg.dev_mode).unwrap_or(false);
    let allow_software_signer_in_production = args
        .allow_software_signer_in_production
        .or(file_cfg.allow_software_signer_in_production)
        .unwrap_or(false);
    let allow_documentation_pen = args
        .allow_documentation_pen
        .or(file_cfg.allow_documentation_pen)
        .unwrap_or(false);

    let ca_id_opt = args
        .ca_trust_anchor_id
        .as_deref()
        .or(file_cfg.ca_trust_anchor_id.as_deref());
    let mirror_id_opt = args
        .mirror_trust_anchor_id
        .as_deref()
        .or(file_cfg.mirror_trust_anchor_id.as_deref());
    let (ca_id, mirror_id) = match (ca_id_opt, mirror_id_opt) {
        (Some(ca), Some(mirror)) => (ca, mirror),
        (None, None) => (DEFAULT_CA_TRUST_ANCHOR_ID, DEFAULT_MIRROR_TRUST_ANCHOR_ID),
        _ => {
            return Err(StartupError::Validation(
                "--ca-trust-anchor-id and --mirror-trust-anchor-id must be set together",
            ));
        }
    };
    let log_number = args
        .log_number
        .or(file_cfg.log_number)
        .unwrap_or(DEFAULT_LOG_NUMBER);
    let identity = MirrorIdentity::new(ca_id, mirror_id, log_number)?;
    identity.validate_pen_policy(dev_mode, allow_documentation_pen)?;

    if let Some(explicit_origin) = args.origin.as_deref().or(file_cfg.origin.as_deref())
        && explicit_origin != identity.log_origin()
    {
        return Err(StartupError::Validation(
            "--origin does not match derived oid/1.3.6.1.4.1.<ca_id>.0.<log_number>",
        ));
    }

    let listen = args.listen.or(file_cfg.listen).unwrap_or(DEFAULT_LISTEN);
    let public_listen = args.public_listen.or(file_cfg.public_listen);
    let admin_listen = args.admin_listen.or(file_cfg.admin_listen);
    let shutdown_timeout_secs = args
        .shutdown_timeout_secs
        .or(file_cfg.shutdown_timeout_secs)
        .unwrap_or(DEFAULT_SHUTDOWN_TIMEOUT_SECS);
    if !(1..=MAX_SHUTDOWN_TIMEOUT_SECS).contains(&shutdown_timeout_secs) {
        return Err(StartupError::Validation(
            "--shutdown-timeout-secs must be between 1 and 3600",
        ));
    }

    let submit_cert = args
        .submit_cert
        .clone()
        .or_else(|| file_cfg.submit_cert.clone());
    let submit_key = args
        .submit_key
        .clone()
        .or_else(|| file_cfg.submit_key.clone());
    let submit_client_auth_root = args
        .submit_client_auth_root
        .clone()
        .or_else(|| file_cfg.submit_client_auth_root.clone());
    let submit_tls = match (submit_cert, submit_key, submit_client_auth_root) {
        (None, None, None) => None,
        (Some(cert), Some(key), client_auth_root) => Some(SubmitTlsPaths {
            cert,
            key,
            client_auth_root,
        }),
        (_, _, Some(_)) => {
            return Err(StartupError::Validation(
                "--submit-client-auth-root requires --submit-cert and --submit-key",
            ));
        }
        _ => {
            return Err(StartupError::Validation(
                "--submit-cert and --submit-key must be set together",
            ));
        }
    };

    let public_cert = args
        .public_cert
        .clone()
        .or_else(|| file_cfg.public_cert.clone());
    let public_key = args
        .public_key
        .clone()
        .or_else(|| file_cfg.public_key.clone());
    let public_listener = match (public_listen, public_cert, public_key) {
        (None, None, None) => None,
        (Some(addr), Some(cert), Some(key)) => Some(PublicListenerConfig {
            addr,
            tls: Some(PublicTlsPaths { cert, key }),
        }),
        (Some(addr), None, None) => {
            if !dev_mode {
                return Err(StartupError::Validation(
                    "--public-listen requires --public-cert and --public-key outside --dev-mode",
                ));
            }
            if submit_tls.is_some() {
                return Err(StartupError::Validation(
                    "--public-listen requires --public-cert and --public-key when submission TLS is enabled",
                ));
            }
            Some(PublicListenerConfig { addr, tls: None })
        }
        (None, _, _) => {
            return Err(StartupError::Validation(
                "--public-cert and --public-key require --public-listen",
            ));
        }
        (Some(_), _, _) => {
            return Err(StartupError::Validation(
                "--public-cert and --public-key must be set together",
            ));
        }
    };

    if let Some(admin) = admin_listen
        && !admin.ip().is_loopback()
    {
        return Err(StartupError::Validation(
            "--admin-listen must bind a loopback address",
        ));
    }

    if let Some(public) = &public_listener
        && same_fixed_socket(listen, public.addr)
    {
        return Err(StartupError::Validation(
            "--listen and --public-listen must be distinct addresses",
        ));
    }
    if let Some(admin) = admin_listen {
        if same_fixed_socket(listen, admin) {
            return Err(StartupError::Validation(
                "--listen and --admin-listen must be distinct addresses",
            ));
        }
        if let Some(public) = &public_listener
            && same_fixed_socket(public.addr, admin)
        {
            return Err(StartupError::Validation(
                "--public-listen and --admin-listen must be distinct addresses",
            ));
        }
    }

    if dev_mode
        && (!listen.ip().is_loopback()
            || public_listener
                .as_ref()
                .is_some_and(|p| !p.addr.ip().is_loopback())
            || admin_listen.is_some_and(|a| !a.ip().is_loopback()))
    {
        return Err(StartupError::Validation(
            "--dev-mode requires loopback listen addresses",
        ));
    }

    let signer = resolve_signer_config(args, file_cfg)?;
    if signer.requires_production_opt_in() && !dev_mode && !allow_software_signer_in_production {
        return Err(StartupError::Validation(
            "local-disk signer (software or passphrase/KEK-file kms-envelope) is refused outside explicit --dev-mode unless --allow-software-signer-in-production is set; use aws-kms, pkcs11, or kms-envelope with kms_command in production",
        ));
    }
    if let SignerConfig::AwsKms(kms) = &signer
        && kms.allow_static_env_credentials
        && args.dev_mode != Some(true)
    {
        return Err(StartupError::Validation(
            "aws-kms allow_static_env_credentials is only permitted with explicit CLI --dev-mode; use EKS Pod Identity or ECS Task IAM Role in production",
        ));
    }

    let ca_public_paths = if !args.ca_public.is_empty() {
        args.ca_public.clone()
    } else if let Some(paths) = &file_cfg.ca_public_keys {
        paths.clone()
    } else {
        Vec::new()
    };
    if ca_public_paths.is_empty() {
        return Err(StartupError::Validation(
            "at least one --ca-public (or TOML `ca_public_keys`) SPKI PEM is required",
        ));
    }

    let log_operator_spki = args
        .log_operator_spki
        .clone()
        .or_else(|| file_cfg.log_operator_spki.clone());

    // Loopback is no exception: any local program could submit there.
    if !dev_mode
        && submit_tls
            .as_ref()
            .is_none_or(|tls| tls.client_auth_root.is_none())
    {
        return Err(StartupError::Validation(
            "--listen requires --submit-cert, --submit-key and --submit-client-auth-root outside --dev-mode, so that only the CA can submit",
        ));
    }

    Ok(ResolvedConfig {
        dir,
        ticket_key_path,
        private_state_dir,
        identity,
        signer,
        ca_public_paths,
        log_operator_spki,
        listen,
        submit_tls,
        public_listener,
        admin_listen,
        shutdown_timeout: Duration::from_secs(shutdown_timeout_secs),
        dev_mode,
        allow_software_signer_in_production,
    })
}

fn same_fixed_socket(a: SocketAddr, b: SocketAddr) -> bool {
    if a.port() == 0 || a.port() != b.port() {
        return false;
    }
    a.ip() == b.ip() || a.ip().is_unspecified() || b.ip().is_unspecified()
}

fn resolve_ticket_key_path(
    args: &Args,
    file_cfg: &MirrorFileConfig,
) -> Result<(PathBuf, Option<PathBuf>), StartupError> {
    if args.ticket_key.is_some() && args.private_state_dir.is_some() {
        return Err(StartupError::Validation(
            "--ticket-key and --private-state-dir are mutually exclusive",
        ));
    }
    if let Some(path) = &args.ticket_key {
        return Ok((path.clone(), None));
    }
    if let Some(dir) = &args.private_state_dir {
        return Ok((dir.join("ticket.key"), Some(dir.clone())));
    }
    match (&file_cfg.ticket_key, &file_cfg.private_state_dir) {
        (Some(_), Some(_)) => Err(StartupError::Validation(
            "TOML `ticket_key` and `private_state_dir` are mutually exclusive",
        )),
        (Some(path), None) => Ok((path.clone(), None)),
        (None, Some(dir)) => Ok((dir.join("ticket.key"), Some(dir.clone()))),
        (None, None) => Err(StartupError::Validation(
            "either --ticket-key or --private-state-dir (outside --dir) is required",
        )),
    }
}

fn has_software_flags(args: &Args, file_cfg: &MirrorFileConfig) -> bool {
    args.mirror_key.is_some()
        || args.mirror_seed.is_some()
        || file_cfg.mirror_key.is_some()
        || file_cfg.mirror_seed.is_some()
}

fn has_envelope_flags(args: &Args, file_cfg: &MirrorFileConfig) -> bool {
    args.mirror_envelope.is_some()
        || args.mirror_passphrase_file.is_some()
        || args.mirror_kek_file.is_some()
        || args.mirror_kms_command.is_some()
        || !args.mirror_kms_args.is_empty()
        || args.mirror_kms_base64_output.is_some()
        || file_cfg.mirror_signer_envelope.is_some()
}

fn has_pkcs11_flags(args: &Args, file_cfg: &MirrorFileConfig) -> bool {
    args.mirror_pkcs11_module.is_some()
        || args.mirror_pkcs11_slot_id.is_some()
        || args.mirror_pkcs11_token_label.is_some()
        || args.mirror_pkcs11_key_label.is_some()
        || args.mirror_pkcs11_key_id_hex.is_some()
        || args.mirror_pkcs11_pin_file.is_some()
        || args.mirror_pkcs11_pin_env.is_some()
        || args.mirror_pkcs11_spki_pem.is_some()
        || file_cfg.mirror_signer_pkcs11.is_some()
}

fn has_aws_kms_flags(args: &Args, file_cfg: &MirrorFileConfig) -> bool {
    args.mirror_aws_kms_region.is_some()
        || args.mirror_aws_kms_key_id.is_some()
        || args.mirror_aws_kms_pinned_spki_sha256.is_some()
        || args.mirror_aws_kms_endpoint_url.is_some()
        || args.mirror_aws_kms_ca_bundle.is_some()
        || args.mirror_aws_kms_timeout_secs.is_some()
        || args.mirror_aws_kms_allow_static_env_credentials == Some(true)
        || file_cfg.mirror_signer_aws_kms.is_some()
}

fn validate_config_file_hardening(
    cli_dev_mode: bool,
    config_path: Option<&Path>,
    config_meta: Option<&std::fs::Metadata>,
) -> Result<(), StartupError> {
    // Only an explicit CLI `--dev-mode` exempts config-file hardening; TOML `dev_mode = true`
    // inside the config file itself MUST NOT disable hardening of that same file.
    if cli_dev_mode {
        return Ok(());
    }
    let (Some(cfg_path), Some(meta)) = (config_path, config_meta) else {
        return Ok(());
    };
    if let Err(err) = check_open_file_hardened(cfg_path, meta) {
        tracing::error!(
            path = %cfg_path.display(),
            error = %err.message(),
            "config_file.hardening_rejected"
        );
        return Err(StartupError::Validation(
            "outside --dev-mode, the mirror user must not be able to change the config file or its directory, and the file must not be a symlink",
        ));
    }
    Ok(())
}

fn resolve_signer_config(
    args: &Args,
    file_cfg: &MirrorFileConfig,
) -> Result<SignerConfig, StartupError> {
    let backend = match &args.mirror_signer_backend {
        Some(raw) => SignerBackend::parse(raw).ok_or(StartupError::Validation(
            "--mirror-signer-backend must be one of: software, pkcs11, kms-envelope, aws-kms",
        ))?,
        None => file_cfg.mirror_signer_backend.unwrap_or_default(),
    };

    match backend {
        SignerBackend::Software => {
            if has_envelope_flags(args, file_cfg)
                || has_pkcs11_flags(args, file_cfg)
                || has_aws_kms_flags(args, file_cfg)
            {
                return Err(StartupError::Validation(
                    "conflicting signer options for non-selected backend with software signer",
                ));
            }
            if args.mirror_key.is_some() && args.mirror_seed.is_some() {
                return Err(StartupError::Validation(
                    "--mirror-key and --mirror-seed are mutually exclusive",
                ));
            }
            if let Some(path) = &args.mirror_key {
                return Ok(SignerConfig::Software { path: path.clone() });
            }
            if let Some(path) = &args.mirror_seed {
                return Ok(SignerConfig::SoftwareSeed { path: path.clone() });
            }
            match (&file_cfg.mirror_key, &file_cfg.mirror_seed) {
                (Some(_), Some(_)) => Err(StartupError::Validation(
                    "TOML `mirror_key` and `mirror_seed` are mutually exclusive",
                )),
                (Some(path), None) => Ok(SignerConfig::Software { path: path.clone() }),
                (None, Some(path)) => Ok(SignerConfig::SoftwareSeed { path: path.clone() }),
                (None, None) => Err(StartupError::Validation(
                    "software backend requires --mirror-key (PKCS#8 PEM) or --mirror-seed",
                )),
            }
        }
        SignerBackend::KmsEnvelope => {
            if has_software_flags(args, file_cfg)
                || has_pkcs11_flags(args, file_cfg)
                || has_aws_kms_flags(args, file_cfg)
            {
                return Err(StartupError::Validation(
                    "conflicting signer options for non-selected backend with kms-envelope signer",
                ));
            }
            let base = file_cfg.mirror_signer_envelope.as_ref();
            let envelope_path = args
                .mirror_envelope
                .clone()
                .or_else(|| base.map(|c| c.envelope_path.clone()))
                .ok_or(StartupError::Validation(
                    "kms-envelope backend requires --mirror-envelope (or TOML `mirror_signer_envelope.envelope_path`)",
                ))?;
            let passphrase_file = args
                .mirror_passphrase_file
                .clone()
                .or_else(|| base.and_then(|c| c.passphrase_file.clone()));
            let kek_file = args
                .mirror_kek_file
                .clone()
                .or_else(|| base.and_then(|c| c.kek_file.clone()));
            let kms_command = args
                .mirror_kms_command
                .clone()
                .or_else(|| base.and_then(|c| c.kms_command.clone()));
            let kms_args = if !args.mirror_kms_args.is_empty() {
                args.mirror_kms_args.clone()
            } else {
                base.map(|c| c.kms_args.clone()).unwrap_or_default()
            };
            let kms_base64_output = args
                .mirror_kms_base64_output
                .unwrap_or_else(|| base.is_some_and(|c| c.kms_base64_output));
            Ok(SignerConfig::KmsEnvelope(KmsEnvelopeConfig {
                envelope_path,
                passphrase_file,
                kek_file,
                kms_command,
                kms_args,
                kms_base64_output,
            }))
        }
        SignerBackend::Pkcs11 => {
            if has_software_flags(args, file_cfg)
                || has_envelope_flags(args, file_cfg)
                || has_aws_kms_flags(args, file_cfg)
            {
                return Err(StartupError::Validation(
                    "conflicting signer options for non-selected backend with pkcs11 signer",
                ));
            }
            let base = file_cfg.mirror_signer_pkcs11.as_ref();
            let module_path = args
                .mirror_pkcs11_module
                .clone()
                .or_else(|| base.map(|c| c.module_path.clone()))
                .ok_or(StartupError::Validation(
                    "pkcs11 backend requires --mirror-pkcs11-module (or TOML `mirror_signer_pkcs11.module_path`)",
                ))?;
            let key_label = args
                .mirror_pkcs11_key_label
                .clone()
                .or_else(|| base.map(|c| c.key_label.clone()))
                .ok_or(StartupError::Validation(
                    "pkcs11 backend requires --mirror-pkcs11-key-label (or TOML `mirror_signer_pkcs11.key_label`)",
                ))?;
            let slot_id = args
                .mirror_pkcs11_slot_id
                .or_else(|| base.and_then(|c| c.slot_id));
            let token_label = args
                .mirror_pkcs11_token_label
                .clone()
                .or_else(|| base.and_then(|c| c.token_label.clone()));
            let key_id_hex = args
                .mirror_pkcs11_key_id_hex
                .clone()
                .or_else(|| base.and_then(|c| c.key_id_hex.clone()));
            let pin_file = args
                .mirror_pkcs11_pin_file
                .clone()
                .or_else(|| base.and_then(|c| c.pin_file.clone()));
            let pin_env = args
                .mirror_pkcs11_pin_env
                .clone()
                .or_else(|| base.and_then(|c| c.pin_env.clone()));
            let spki_pem = args
                .mirror_pkcs11_spki_pem
                .clone()
                .or_else(|| base.and_then(|c| c.spki_pem.clone()));
            Ok(SignerConfig::Pkcs11(Pkcs11Config {
                module_path,
                slot_id,
                token_label,
                key_label,
                key_id_hex,
                pin_file,
                pin_env,
                spki_pem,
            }))
        }
        SignerBackend::AwsKms => {
            if has_software_flags(args, file_cfg)
                || has_envelope_flags(args, file_cfg)
                || has_pkcs11_flags(args, file_cfg)
            {
                return Err(StartupError::Validation(
                    "conflicting signer options for non-selected backend with aws-kms signer",
                ));
            }
            let base = file_cfg.mirror_signer_aws_kms.as_ref();
            let region = args
                .mirror_aws_kms_region
                .clone()
                .or_else(|| base.map(|c| c.region.clone()))
                .ok_or(StartupError::Validation(
                    "aws-kms backend requires --mirror-aws-kms-region (or TOML `mirror_signer_aws_kms.region`)",
                ))?;
            let key_id = args
                .mirror_aws_kms_key_id
                .clone()
                .or_else(|| base.map(|c| c.key_id.clone()))
                .ok_or(StartupError::Validation(
                    "aws-kms backend requires --mirror-aws-kms-key-id (or TOML `mirror_signer_aws_kms.key_id`)",
                ))?;
            let pinned_spki_sha256 = args
                .mirror_aws_kms_pinned_spki_sha256
                .clone()
                .or_else(|| base.map(|c| c.pinned_spki_sha256.clone()))
                .ok_or(StartupError::Validation(
                    "aws-kms backend requires --mirror-aws-kms-pinned-spki-sha256 (or TOML `mirror_signer_aws_kms.pinned_spki_sha256`)",
                ))?;
            let endpoint_url = args
                .mirror_aws_kms_endpoint_url
                .clone()
                .or_else(|| base.and_then(|c| c.endpoint_url.clone()));
            let ca_bundle = args
                .mirror_aws_kms_ca_bundle
                .clone()
                .or_else(|| base.and_then(|c| c.ca_bundle.clone()));
            let timeout_secs = args
                .mirror_aws_kms_timeout_secs
                .or_else(|| base.and_then(|c| c.timeout_secs));
            if let Some(secs) = timeout_secs
                && !(1..=MAX_AWS_KMS_TIMEOUT_SECS).contains(&secs)
            {
                return Err(StartupError::Validation(
                    "aws-kms timeout_secs must be between 1 and 60",
                ));
            }
            let allow_static_env_credentials = args
                .mirror_aws_kms_allow_static_env_credentials
                .unwrap_or_else(|| base.is_some_and(|c| c.allow_static_env_credentials));
            Ok(SignerConfig::AwsKms(AwsKmsConfig {
                region,
                key_id,
                pinned_spki_sha256,
                endpoint_url,
                ca_bundle,
                timeout_secs,
                allow_static_env_credentials,
            }))
        }
    }
}

fn ensure_all_private_files_outside_public_dir(
    resolved: &ResolvedConfig,
) -> Result<(), StartupError> {
    let dir = &resolved.dir;
    if let Some(private_dir) = &resolved.private_state_dir {
        ensure_path_outside_dir(dir, private_dir)?;
        check_private_dir_permissions(private_dir)?;
    }
    match &resolved.signer {
        SignerConfig::Software { path } | SignerConfig::SoftwareSeed { path } => {
            ensure_path_outside_dir(dir, path)?;
        }
        SignerConfig::KmsEnvelope(cfg) => {
            ensure_path_outside_dir(dir, &cfg.envelope_path)?;
            if let Some(pass) = &cfg.passphrase_file {
                ensure_path_outside_dir(dir, pass)?;
            }
            if let Some(kek) = &cfg.kek_file {
                ensure_path_outside_dir(dir, kek)?;
            }
        }
        SignerConfig::Pkcs11(cfg) => {
            if let Some(pin) = &cfg.pin_file {
                ensure_path_outside_dir(dir, pin)?;
            }
        }
        SignerConfig::AwsKms(cfg) => {
            if let Some(ca_bundle) = &cfg.ca_bundle {
                ensure_path_outside_dir(dir, ca_bundle)?;
            }
        }
    }
    if let Some(tls) = &resolved.submit_tls {
        ensure_path_outside_dir(dir, &tls.key)?;
    }
    if let Some(public) = &resolved.public_listener
        && let Some(tls) = &public.tls
    {
        ensure_path_outside_dir(dir, &tls.key)?;
    }
    Ok(())
}

/// Refuses keys and roots that the mirror checks others with inside `--dir`. Whoever can
/// write there could otherwise replace a stored document together with the key for it.
fn ensure_trust_files_outside_public_dir(resolved: &ResolvedConfig) -> Result<(), StartupError> {
    let ca_public = resolved
        .ca_public_paths
        .iter()
        .map(|path| ("--ca-public", path));
    let log_operator = resolved
        .log_operator_spki
        .iter()
        .map(|path| ("--log-operator-spki", path));
    let client_root = resolved
        .submit_tls
        .iter()
        .filter_map(|tls| tls.client_auth_root.as_ref())
        .map(|path| ("--submit-client-auth-root", path));
    for (setting, path) in ca_public.chain(log_operator).chain(client_root) {
        match ensure_path_outside_dir(&resolved.dir, path) {
            Err(MirrorError::PrivateFileInPublicDir(_)) => {
                tracing::error!(setting, path = %path.display(), "trust_file.in_public_dir");
                return Err(StartupError::Validation(
                    "--ca-public, --log-operator-spki and --submit-client-auth-root must be outside --dir",
                ));
            }
            other => other?,
        }
    }
    Ok(())
}

fn open_runtime(resolved: &ResolvedConfig) -> Result<OpenedRuntime, StartupError> {
    if resolved.signer.requires_production_opt_in()
        && !resolved.dev_mode
        && resolved.allow_software_signer_in_production
    {
        tracing::warn!(
            "running mirror cosigner with local-disk signer in production via --allow-software-signer-in-production"
        );
    }

    ensure_all_private_files_outside_public_dir(resolved)?;
    ensure_trust_files_outside_public_dir(resolved)?;

    let mirror_signer = open_signer(SignerRole::MirrorCosigner, &resolved.signer)?;
    let ca_keys = load_ca_keys(&resolved.ca_public_paths)?;
    let log_operator_key = match &resolved.log_operator_spki {
        Some(path) => Some(load_log_operator_key(path)?),
        None => None,
    };

    let submit_tls_loaded = match &resolved.submit_tls {
        Some(paths) => Some(load_server_tls_detailed(
            &paths.cert,
            &paths.key,
            paths.client_auth_root.as_deref(),
        )?),
        None => None,
    };

    let public_loaded = match &resolved.public_listener {
        Some(cfg) => {
            let tls_loaded = match &cfg.tls {
                Some(paths) => Some(load_server_tls_detailed(&paths.cert, &paths.key, None)?),
                None => None,
            };
            Some((cfg.addr, tls_loaded))
        }
        None => None,
    };

    let client_auth_root_spkis: Vec<(String, Vec<u8>)> = match &submit_tls_loaded {
        Some(loaded) => loaded
            .client_auth_root_spkis
            .iter()
            .enumerate()
            .map(|(i, spki)| (format!("submit-client-auth-root[{i}]"), spki.clone()))
            .collect(),
        None => Vec::new(),
    };
    let submit_mtls = !client_auth_root_spkis.is_empty();

    // Server-TLS intermediates are one role. The same key may legitimately appear
    // more than once: both listeners can share an issuing CA, and a chain can
    // carry cross-signed certificates for one key during a CA migration. Record
    // each intermediate key once, then check it against every other role.
    let mut tls_chain_spkis: Vec<(String, &[u8])> = Vec::new();
    let public_tls_loaded = public_loaded.as_ref().and_then(|(_, tls)| tls.as_ref());
    for (listener, loaded) in [
        ("submit", submit_tls_loaded.as_ref()),
        ("public", public_tls_loaded),
    ] {
        let spkis = loaded.map_or(&[][..], |tls| tls.extra_chain_spkis.as_slice());
        for (i, spki) in spkis.iter().enumerate() {
            if !tls_chain_spkis.iter().any(|(_, seen)| *seen == spki) {
                tls_chain_spkis.push((format!("{listener}-tls-chain[{i}]"), spki));
            }
        }
    }

    // Enforce pairwise SPKI distinctness across all configured identities:
    // mirror cosigner, all CA verifying keys, optional log-operator, submit TLS
    // leaf & intermediates, mTLS client-auth root(s), and public TLS leaf & intermediates.
    let mirror_spki = mirror_signer.public_key().spki_der();
    let ca_spkis: Vec<(String, Vec<u8>)> = ca_keys
        .iter()
        .enumerate()
        .map(|(i, key)| (format!("ca-cosigner[{i}]"), key.spki_der()))
        .collect();
    let log_op_spki = log_operator_key.as_ref().map(MlDsaPublicKey::spki_der);

    let mut spki_checks: Vec<(&str, &[u8])> = Vec::with_capacity(
        4 + ca_spkis.len() + client_auth_root_spkis.len() + tls_chain_spkis.len(),
    );
    spki_checks.push(("mirror-cosigner", mirror_spki.as_slice()));
    for (label, spki) in &ca_spkis {
        spki_checks.push((label.as_str(), spki.as_slice()));
    }
    if let Some(spki) = &log_op_spki {
        spki_checks.push(("log-operator", spki.as_slice()));
    }
    if let Some(loaded) = &submit_tls_loaded {
        spki_checks.push(("submit-tls-leaf", loaded.leaf_spki.as_slice()));
    }
    for (label, spki) in &client_auth_root_spkis {
        spki_checks.push((label.as_str(), spki.as_slice()));
    }
    if let Some((_, Some(loaded))) = &public_loaded {
        spki_checks.push(("public-tls-leaf", loaded.leaf_spki.as_slice()));
    }
    for (label, spki) in &tls_chain_spkis {
        spki_checks.push((label.as_str(), spki));
    }
    require_distinct_spkis(spki_checks)?;
    if let Some(submit) = &submit_tls_loaded {
        let public = public_loaded.as_ref().and_then(|(_, tls)| tls.as_ref());
        for server in [Some(submit), public].into_iter().flatten() {
            verify_chain_not_signed_by_client_auth_roots(
                &server.chain,
                &submit.client_auth_root_spkis,
            )?;
        }
    }

    let handle = MirrorHandle::open(
        &resolved.dir,
        &resolved.ticket_key_path,
        resolved.identity.clone(),
        mirror_signer,
        ca_keys,
        log_operator_key,
    )?;

    Ok(OpenedRuntime {
        handle,
        listen: resolved.listen,
        submit_tls: submit_tls_loaded.map(|loaded| loaded.config),
        submit_mtls,
        public_listener: public_loaded.map(|(addr, tls)| OpenedPublicListener {
            addr,
            tls: tls.map(|loaded| loaded.config),
        }),
        admin_listen: resolved.admin_listen,
        shutdown_timeout: resolved.shutdown_timeout,
    })
}

fn load_ca_keys(paths: &[PathBuf]) -> Result<Vec<MlDsaPublicKey>, StartupError> {
    let mut keys = Vec::with_capacity(paths.len());
    for path in paths {
        let key = MlDsaPublicKey::load_spki_pem_file(path)?;
        if key.level() != MlDsaLevel::L44 {
            return Err(StartupError::Key(KeyError::Encoding(
                "CA public key SPKI PEM must be ML-DSA-44",
            )));
        }
        keys.push(key);
    }
    Ok(keys)
}

fn load_log_operator_key(path: &Path) -> Result<MlDsaPublicKey, StartupError> {
    let key = MlDsaPublicKey::load_spki_pem_file(path)?;
    if key.level() != MlDsaLevel::L87 {
        return Err(StartupError::Key(KeyError::Encoding(
            "log-operator SPKI PEM must be ML-DSA-87",
        )));
    }
    Ok(key)
}

async fn serve_all(opened: OpenedRuntime) -> Result<(), StartupError> {
    // Install signal handlers before binding/logging startup so an early
    // SIGTERM/SIGINT never terminates the process without a graceful drain.
    let mut signals = ShutdownSignals::install();
    let (shutdown_tx, shutdown_rx) = tokio::sync::watch::channel(false);
    let drain_timeout = opened.shutdown_timeout;

    // Bind submission listener on the primary runtime.
    let submit_listener = TcpListener::bind(opened.listen).await?;
    let submit_local_addr = submit_listener.local_addr()?;

    // Bind optional admin listener on the primary runtime.
    let admin_bound = match opened.admin_listen {
        Some(addr) => {
            let listener = TcpListener::bind(addr).await?;
            let local = listener.local_addr()?;
            Some((listener, local))
        }
        None => None,
    };

    // Pre-bind optional public listener before spawning the isolated runtime so
    // bind failures are reported immediately.
    let public_bound = match opened.public_listener {
        Some(cfg) => {
            let std_listener = std::net::TcpListener::bind(cfg.addr)?;
            std_listener.set_nonblocking(true)?;
            let local = std_listener.local_addr()?;
            Some((std_listener, local, cfg.tls))
        }
        None => None,
    };

    tracing::info!(
        origin = opened.handle.identity().log_origin(),
        ca_prefix = opened.handle.identity().ca_log_prefix(),
        submit_listen = %submit_local_addr,
        submit_tls = opened.submit_tls.is_some(),
        submit_mtls = opened.submit_mtls,
        public_listen = public_bound.as_ref().map(|(_, addr, _)| tracing::field::display(addr)),
        admin_listen = admin_bound.as_ref().map(|(_, addr)| tracing::field::display(addr)),
        "activity-mtcd.started"
    );

    // Isolate the unauthenticated public tile listener onto its own bounded
    // Tokio runtime so public traffic bursts cannot starve CA submissions.
    let (public_thread, mut public_rx) = match public_bound {
        Some((std_listener, _local, public_tls)) => {
            let (tx, rx) = tokio::sync::oneshot::channel::<io::Result<()>>();
            let public_router = opened.handle.public_router();
            let mut public_shutdown = shutdown_rx.clone();
            let thread = std::thread::spawn(move || {
                match tokio::runtime::Builder::new_multi_thread()
                    .worker_threads(PUBLIC_RUNTIME_WORKERS)
                    .max_blocking_threads(PUBLIC_RUNTIME_MAX_BLOCKING_THREADS)
                    .enable_all()
                    .build()
                {
                    Ok(rt) => {
                        let result = rt.block_on(async move {
                            let listener = TcpListener::from_std(std_listener)?;
                            match public_tls {
                                Some(tls) => {
                                    serve_tls_until(
                                        listener,
                                        tls,
                                        public_router,
                                        MAX_PUBLIC_CONNECTIONS,
                                        drain_timeout,
                                        wait_shutdown(&mut public_shutdown),
                                    )
                                    .await
                                }
                                None => {
                                    serve_http_until(
                                        listener,
                                        public_router,
                                        MAX_PUBLIC_CONNECTIONS,
                                        drain_timeout,
                                        wait_shutdown(&mut public_shutdown),
                                    )
                                    .await
                                }
                            }
                        });
                        // Report listener completion before bounded runtime teardown.
                        let _ = tx.send(result);
                        rt.shutdown_timeout(RUNTIME_SHUTDOWN_GRACE);
                    }
                    Err(err) => {
                        let _ = tx.send(Err(err));
                    }
                }
            });
            (Some(thread), Some(rx))
        }
        None => (None, None),
    };

    let mut admin_handle = admin_bound.map(|(listener, _local)| {
        let admin_router = opened.handle.admin_router();
        let mut admin_shutdown = shutdown_rx.clone();
        tokio::spawn(async move {
            serve_http_until(
                listener,
                admin_router,
                MAX_ADMIN_CONNECTIONS,
                drain_timeout,
                wait_shutdown(&mut admin_shutdown),
            )
            .await
        })
    });

    let submit_router = opened.handle.submission_router();
    let submit_tls = opened.submit_tls;
    let mut submit_shutdown = shutdown_rx.clone();
    let mut submit_handle = tokio::spawn(async move {
        match submit_tls {
            Some(tls) => {
                serve_tls_until(
                    submit_listener,
                    tls,
                    submit_router,
                    MAX_SUBMIT_CONNECTIONS,
                    drain_timeout,
                    wait_shutdown(&mut submit_shutdown),
                )
                .await
            }
            None => {
                serve_http_until(
                    submit_listener,
                    submit_router,
                    MAX_SUBMIT_CONNECTIONS,
                    drain_timeout,
                    wait_shutdown(&mut submit_shutdown),
                )
                .await
            }
        }
    });

    let mut fatal_error: Option<StartupError> = None;
    let mut submit_done = false;
    let mut public_done = public_rx.is_none();
    let mut admin_done = admin_handle.is_none();

    tokio::select! {
        () = signals.recv() => {
            tracing::info!("activity-mtcd.shutdown.signal");
        }
        result = &mut submit_handle => {
            submit_done = true;
            match result {
                Ok(Ok(())) => {
                    fatal_error = Some(StartupError::Validation(
                        "submission listener exited unexpectedly",
                    ));
                }
                Ok(Err(err)) => fatal_error = Some(err.into()),
                Err(err) => fatal_error = Some(err.into()),
            }
        }
        result = async {
            match public_rx.as_mut() {
                Some(rx) => rx.await,
                None => std::future::pending().await,
            }
        } => {
            public_done = true;
            match result {
                Ok(Ok(())) => {
                    fatal_error = Some(StartupError::Validation(
                        "public listener exited unexpectedly",
                    ));
                }
                Ok(Err(err)) => fatal_error = Some(err.into()),
                Err(_) => fatal_error = Some(StartupError::Validation("public listener stopped")),
            }
        }
        result = async {
            match admin_handle.as_mut() {
                Some(handle) => handle.await,
                None => std::future::pending().await,
            }
        } => {
            admin_done = true;
            match result {
                Ok(Ok(())) => {
                    fatal_error = Some(StartupError::Validation(
                        "admin listener exited unexpectedly",
                    ));
                }
                Ok(Err(err)) => fatal_error = Some(err.into()),
                Err(err) => fatal_error = Some(err.into()),
            }
        }
    }

    // Signal all listeners to stop accepting new connections and drain cleanly.
    let _ = shutdown_tx.send(true);
    let drain_window = drain_timeout.saturating_add(Duration::from_millis(500));
    let drain_deadline = tokio::time::Instant::now()
        .checked_add(drain_window)
        .unwrap_or_else(|| {
            tokio::time::Instant::now() + Duration::from_secs(DEFAULT_SHUTDOWN_TIMEOUT_SECS)
        });

    let public_stopped = {
        let submit_drain = async {
            if !submit_done {
                match tokio::time::timeout_at(drain_deadline, &mut submit_handle).await {
                    Ok(Ok(Ok(()))) => {}
                    Ok(Ok(Err(err))) => {
                        tracing::warn!(error = %err, "submission listener drain error");
                    }
                    Ok(Err(err)) => {
                        tracing::warn!(error = %err, "submission listener task join error");
                    }
                    Err(_) => {
                        submit_handle.abort();
                        tracing::warn!("submission listener drain timed out");
                    }
                }
            }
        };
        let admin_drain = async {
            if !admin_done && let Some(handle) = admin_handle.as_mut() {
                match tokio::time::timeout_at(drain_deadline, &mut *handle).await {
                    Ok(Ok(Ok(()))) => {}
                    Ok(Ok(Err(err))) => {
                        tracing::warn!(error = %err, "admin listener drain error");
                    }
                    Ok(Err(err)) => {
                        tracing::warn!(error = %err, "admin listener task join error");
                    }
                    Err(_) => {
                        handle.abort();
                        tracing::warn!("admin listener drain timed out");
                    }
                }
            }
        };
        let public_drain = async {
            if public_done {
                true
            } else if let Some(rx) = public_rx.as_mut() {
                match tokio::time::timeout_at(drain_deadline, rx).await {
                    Ok(Ok(Ok(()))) => true,
                    Ok(Ok(Err(err))) => {
                        tracing::warn!(error = %err, "public listener drain error");
                        true
                    }
                    Ok(Err(_)) => {
                        tracing::warn!("public listener channel closed during drain");
                        true
                    }
                    Err(_) => false,
                }
            } else {
                true
            }
        };

        let drain_all = async { tokio::join!(submit_drain, admin_drain, public_drain) };
        tokio::select! {
            ((), (), stopped) = drain_all => stopped,
            () = signals.recv() => {
                tracing::warn!("second shutdown signal received; aborting drain");
                false
            }
        }
    };

    if !public_stopped {
        if !submit_done {
            submit_handle.abort();
        }
        if !admin_done && let Some(handle) = admin_handle.as_ref() {
            handle.abort();
        }
        tracing::warn!("public listener drain timed out or aborted");
    } else if let Some(thread) = public_thread {
        let _ = thread.join();
    }

    tracing::info!("activity-mtcd.shutdown.complete");
    match fatal_error {
        Some(err) => Err(err),
        None => Ok(()),
    }
}

async fn wait_shutdown(rx: &mut tokio::sync::watch::Receiver<bool>) {
    let _ = rx.wait_for(|&stopped| stopped).await;
}

struct ShutdownSignals {
    #[cfg(unix)]
    sigterm: Option<tokio::signal::unix::Signal>,
    #[cfg(unix)]
    sigint: Option<tokio::signal::unix::Signal>,
}

impl ShutdownSignals {
    fn install() -> Self {
        #[cfg(unix)]
        {
            use tokio::signal::unix::{SignalKind, signal};
            let sigterm = match signal(SignalKind::terminate()) {
                Ok(sig) => Some(sig),
                Err(err) => {
                    tracing::warn!(error = %err, "failed to install SIGTERM handler");
                    None
                }
            };
            let sigint = match signal(SignalKind::interrupt()) {
                Ok(sig) => Some(sig),
                Err(err) => {
                    tracing::warn!(error = %err, "failed to install SIGINT handler");
                    None
                }
            };
            Self { sigterm, sigint }
        }
        #[cfg(not(unix))]
        {
            Self {}
        }
    }

    async fn recv(&mut self) {
        #[cfg(unix)]
        {
            tokio::select! {
                _ = async {
                    match self.sigterm.as_mut() {
                        Some(sig) => {
                            let _ = sig.recv().await;
                        }
                        None => std::future::pending::<()>().await,
                    }
                } => {}
                _ = async {
                    match self.sigint.as_mut() {
                        Some(sig) => {
                            let _ = sig.recv().await;
                        }
                        None => std::future::pending::<()>().await,
                    }
                } => {}
            }
        }
        #[cfg(not(unix))]
        {
            let _ = tokio::signal::ctrl_c().await;
        }
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
mod tests {
    use super::*;
    use activity_mtc::keys::{MlDsaKey, pem_encode, write_private_file};
    use activity_mtc::signer::{
        MIN_PBKDF2_ITERATIONS, seal_key_with_kms_dek, seal_key_with_passphrase, wrap_dek_with_kek,
        write_envelope_file,
    };
    use base64::Engine as _;
    use base64::engine::general_purpose::STANDARD;
    use std::fs;

    fn create_private_dir(path: &Path) {
        fs::create_dir_all(path).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(path, fs::Permissions::from_mode(0o700)).unwrap();
        }
    }

    fn write_spki_pem(path: &Path, key: &MlDsaPublicKey) {
        fs::write(path, key.to_spki_pem()).unwrap();
    }

    fn write_minimal_self_signed_ml_dsa_cert_pem(path: &Path, key: &MlDsaKey) {
        fn der_tlv(tag: u8, value: &[u8]) -> Vec<u8> {
            let mut out = vec![tag];
            if value.len() < 0x80 {
                out.push(u8::try_from(value.len()).unwrap());
            } else if value.len() <= 0xff {
                out.push(0x81);
                out.push(u8::try_from(value.len()).unwrap());
            } else {
                out.push(0x82);
                out.extend_from_slice(&u16::try_from(value.len()).unwrap().to_be_bytes());
            }
            out.extend_from_slice(value);
            out
        }

        let alg_id = key.level().algorithm_identifier_der();
        let dn = der_tlv(
            0x30,
            &der_tlv(
                0x31,
                &der_tlv(
                    0x30,
                    &[
                        0x06, 0x03, 0x55, 0x04, 0x03, 0x0C, 0x09, b't', b'e', b's', b't', b'-',
                        b'r', b'o', b'o', b't',
                    ],
                ),
            ),
        );
        let mut validity_inner = der_tlv(0x17, b"250101000000Z");
        validity_inner.extend_from_slice(&der_tlv(0x17, b"350101000000Z"));
        let validity = der_tlv(0x30, &validity_inner);
        let mut tbs_inner = Vec::new();
        tbs_inner.extend_from_slice(&der_tlv(0xA0, &[0x02, 0x01, 0x02]));
        tbs_inner.extend_from_slice(&[0x02, 0x01, 0x01]);
        tbs_inner.extend_from_slice(&alg_id);
        tbs_inner.extend_from_slice(&dn);
        tbs_inner.extend_from_slice(&validity);
        tbs_inner.extend_from_slice(&dn);
        tbs_inner.extend_from_slice(&key.public_key().spki_der());

        let tbs = der_tlv(0x30, &tbs_inner);
        let sig = key.sign(&tbs).unwrap();
        let mut sig_bits = Vec::with_capacity(1 + sig.len());
        sig_bits.push(0x00);
        sig_bits.extend_from_slice(&sig);

        let mut cert_inner = Vec::new();
        cert_inner.extend_from_slice(&tbs);
        cert_inner.extend_from_slice(&alg_id);
        cert_inner.extend_from_slice(&der_tlv(0x03, &sig_bits));
        let cert_der = der_tlv(0x30, &cert_inner);
        fs::write(path, pem_encode("CERTIFICATE", &cert_der)).unwrap();
    }

    fn write_minimal_ca_root_cert_pem(path: &Path, key: &MlDsaKey) {
        write_minimal_ca_cert_pem_issued_by(path, key, key);
    }

    fn write_minimal_ca_cert_pem_issued_by(path: &Path, key: &MlDsaKey, issuer: &MlDsaKey) {
        fn der_tlv(tag: u8, value: &[u8]) -> Vec<u8> {
            let mut out = vec![tag];
            if value.len() < 0x80 {
                out.push(u8::try_from(value.len()).unwrap());
            } else if value.len() <= 0xff {
                out.push(0x81);
                out.push(u8::try_from(value.len()).unwrap());
            } else {
                out.push(0x82);
                out.extend_from_slice(&u16::try_from(value.len()).unwrap().to_be_bytes());
            }
            out.extend_from_slice(value);
            out
        }

        let alg_id = issuer.level().algorithm_identifier_der();
        let bc_ext = der_tlv(
            0x30,
            &[
                der_tlv(0x06, &[0x55, 0x1D, 0x13]),
                vec![0x01, 0x01, 0xFF],
                der_tlv(0x04, &der_tlv(0x30, &[0x01, 0x01, 0xFF])),
            ]
            .concat(),
        );
        let dn = der_tlv(
            0x30,
            &der_tlv(
                0x31,
                &der_tlv(
                    0x30,
                    &[
                        0x06, 0x03, 0x55, 0x04, 0x03, 0x0C, 0x09, b't', b'e', b's', b't', b'-',
                        b'r', b'o', b'o', b't',
                    ],
                ),
            ),
        );
        let mut validity_inner = der_tlv(0x17, b"250101000000Z");
        validity_inner.extend_from_slice(&der_tlv(0x17, b"350101000000Z"));
        let validity = der_tlv(0x30, &validity_inner);
        let mut tbs_inner = Vec::new();
        tbs_inner.extend_from_slice(&der_tlv(0xA0, &[0x02, 0x01, 0x02]));
        tbs_inner.extend_from_slice(&[0x02, 0x01, 0x01]);
        tbs_inner.extend_from_slice(&alg_id);
        tbs_inner.extend_from_slice(&dn);
        tbs_inner.extend_from_slice(&validity);
        tbs_inner.extend_from_slice(&dn);
        tbs_inner.extend_from_slice(&key.public_key().spki_der());
        tbs_inner.extend_from_slice(&der_tlv(0xA3, &der_tlv(0x30, &bc_ext)));

        let tbs = der_tlv(0x30, &tbs_inner);
        let sig = issuer.sign(&tbs).unwrap();
        let mut sig_bits = Vec::with_capacity(1 + sig.len());
        sig_bits.push(0x00);
        sig_bits.extend_from_slice(&sig);

        let mut cert_inner = Vec::new();
        cert_inner.extend_from_slice(&tbs);
        cert_inner.extend_from_slice(&alg_id);
        cert_inner.extend_from_slice(&der_tlv(0x03, &sig_bits));
        let cert_der = der_tlv(0x30, &cert_inner);
        fs::write(path, pem_encode("CERTIFICATE", &cert_der)).unwrap();
    }

    /// Adds the submission TLS settings that are required outside `--dev-mode`.
    /// Why `resolve_config` refused. A test that only asks for a refusal keeps passing when
    /// its own check is gone and a later one refuses instead.
    fn refusal(args: &Args, file_cfg: &MirrorFileConfig) -> String {
        match resolve_config(args, file_cfg) {
            Ok(_) => panic!("accepted"),
            Err(err) => err.to_string(),
        }
    }

    fn with_submit_mtls(mut args: Args) -> Args {
        args.submit_cert = Some("/tmp/mtcd-certs/submit.cert.pem".into());
        args.submit_key = Some("/tmp/mtcd-private/submit.key.pem".into());
        args.submit_client_auth_root = Some("/tmp/mtcd-certs/client-root.pem".into());
        args
    }

    #[test]
    fn refuses_software_signer_without_dev_mode_or_production_opt_in() {
        let none = MirrorFileConfig::default();
        let args = Args::try_parse_from([
            "activity-mtcd",
            "--dir",
            "/tmp/mtcd-public",
            "--ticket-key",
            "/tmp/mtcd-private/ticket.key",
            "--ca-trust-anchor-id",
            "54321.1001",
            "--mirror-trust-anchor-id",
            "54321.1002",
            "--mirror-key",
            "/tmp/mtcd-private/mirror.pem",
            "--ca-public",
            "/tmp/mtcd-public/ca.spki.pem",
        ])
        .unwrap();
        let err = resolve_config(&args, &MirrorFileConfig::default()).unwrap_err();
        assert!(matches!(err, StartupError::Validation(_)));
        assert!(
            err.to_string()
                .contains("--allow-software-signer-in-production")
        );

        // Explicit --dev-mode on loopback permits software signer and documentation PEN.
        let dev_args = Args::try_parse_from([
            "activity-mtcd",
            "--dir",
            "/tmp/mtcd-public",
            "--ticket-key",
            "/tmp/mtcd-private/ticket.key",
            "--mirror-key",
            "/tmp/mtcd-private/mirror.pem",
            "--ca-public",
            "/tmp/mtcd-public/ca.spki.pem",
            "--dev-mode",
        ])
        .unwrap();
        resolve_config(&dev_args, &MirrorFileConfig::default()).unwrap();

        // --dev-mode on non-loopback listener is refused.
        let non_loopback = Args::try_parse_from([
            "activity-mtcd",
            "--dir",
            "/tmp/mtcd-public",
            "--ticket-key",
            "/tmp/mtcd-private/ticket.key",
            "--mirror-key",
            "/tmp/mtcd-private/mirror.pem",
            "--ca-public",
            "/tmp/mtcd-public/ca.spki.pem",
            "--listen",
            "0.0.0.0:8701",
            "--dev-mode",
        ])
        .unwrap();
        assert!(resolve_config(&non_loopback, &MirrorFileConfig::default()).is_err());

        // Explicit --allow-software-signer-in-production (and visible alias
        // --allow-local-signer-in-production) permits software signer on non-loopback
        // when submission TLS is configured.
        for opt_flag in [
            "--allow-software-signer-in-production",
            "--allow-local-signer-in-production",
        ] {
            let opt_in = Args::try_parse_from([
                "activity-mtcd",
                "--dir",
                "/tmp/mtcd-public",
                "--ticket-key",
                "/tmp/mtcd-private/ticket.key",
                "--ca-trust-anchor-id",
                "54321.1001",
                "--mirror-trust-anchor-id",
                "54321.1002",
                "--mirror-key",
                "/tmp/mtcd-private/mirror.pem",
                "--ca-public",
                "/tmp/mtcd-public/ca.spki.pem",
                "--listen",
                "0.0.0.0:8701",
                "--submit-cert",
                "/tmp/mtcd-public/submit.cert.pem",
                "--submit-key",
                "/tmp/mtcd-private/submit.key.pem",
                "--submit-client-auth-root",
                "/tmp/mtcd-public/client-root.pem",
                opt_flag,
            ])
            .unwrap();
            resolve_config(&opt_in, &MirrorFileConfig::default()).unwrap();
        }

        // TOML alias `allow_local_signer_in_production = true` also works.
        let toml_alias = MirrorFileConfig::from_toml_str(
            r#"
dir = "/tmp/mtcd-public"
ticket_key = "/tmp/mtcd-private/ticket.key"
ca_trust_anchor_id = "54321.1001"
mirror_trust_anchor_id = "54321.1002"
mirror_key = "/tmp/mtcd-private/mirror.pem"
ca_public_keys = ["/tmp/mtcd-public/ca.spki.pem"]
listen = "0.0.0.0:8701"
submit_cert = "/tmp/mtcd-public/submit.cert.pem"
submit_key = "/tmp/mtcd-private/submit.key.pem"
submit_client_auth_root = "/tmp/mtcd-public/client-root.pem"
allow_local_signer_in_production = true
"#,
        )
        .unwrap();
        let empty_args = Args::try_parse_from(["activity-mtcd"]).unwrap();
        resolve_config(&empty_args, &toml_alias).unwrap();

        // CLI `--dev-mode=false` overrides TOML `dev_mode = true`.
        let toml_dev = MirrorFileConfig::from_toml_str(
            r#"
dir = "/tmp/mtcd-public"
ticket_key = "/tmp/mtcd-private/ticket.key"
ca_trust_anchor_id = "54321.1001"
mirror_trust_anchor_id = "54321.1002"
mirror_key = "/tmp/mtcd-private/mirror.pem"
ca_public_keys = ["/tmp/mtcd-public/ca.spki.pem"]
dev_mode = true
"#,
        )
        .unwrap();
        let override_off = Args::try_parse_from(["activity-mtcd", "--dev-mode=false"]).unwrap();
        assert!(
            refusal(&override_off, &toml_dev).contains("--allow-software-signer-in-production")
        );

        // Cross-backend conflicting flags are rejected.
        let conflicting = Args::try_parse_from([
            "activity-mtcd",
            "--dir",
            "/tmp/mtcd-public",
            "--ticket-key",
            "/tmp/mtcd-private/ticket.key",
            "--ca-trust-anchor-id",
            "54321.1001",
            "--mirror-trust-anchor-id",
            "54321.1002",
            "--mirror-signer-backend",
            "pkcs11",
            "--mirror-pkcs11-module",
            "/usr/lib/libsofthsm2.so",
            "--mirror-pkcs11-key-label",
            "mirror",
            "--mirror-key",
            "/tmp/mtcd-private/mirror.pem",
            "--ca-public",
            "/tmp/mtcd-public/ca.spki.pem",
        ])
        .unwrap();
        assert!(refusal(&conflicting, &none).contains("conflicting signer options"));
    }

    #[test]
    fn enforces_documentation_pen_policy_and_identity_validation() {
        let none = MirrorFileConfig::default();
        // Default 32473.* outside --dev-mode without --allow-documentation-pen is refused.
        let doc_pen_prod = Args::try_parse_from([
            "activity-mtcd",
            "--dir",
            "/tmp/mtcd-public",
            "--ticket-key",
            "/tmp/mtcd-private/ticket.key",
            "--mirror-key",
            "/tmp/mtcd-private/mirror.pem",
            "--ca-public",
            "/tmp/mtcd-public/ca.spki.pem",
            "--allow-software-signer-in-production",
        ])
        .unwrap();
        assert!(matches!(
            resolve_config(&doc_pen_prod, &MirrorFileConfig::default()),
            Err(StartupError::Identity(
                IdentityError::DocumentationPenDisallowed
            ))
        ));

        // Explicit --allow-documentation-pen opts in outside --dev-mode.
        let doc_pen_opt_in = Args::try_parse_from([
            "activity-mtcd",
            "--dir",
            "/tmp/mtcd-public",
            "--ticket-key",
            "/tmp/mtcd-private/ticket.key",
            "--mirror-key",
            "/tmp/mtcd-private/mirror.pem",
            "--ca-public",
            "/tmp/mtcd-public/ca.spki.pem",
            "--allow-software-signer-in-production",
            "--allow-documentation-pen",
        ])
        .unwrap();
        resolve_config(
            &with_submit_mtls(doc_pen_opt_in),
            &MirrorFileConfig::default(),
        )
        .unwrap();

        // Explicit --origin mismatching derived origin is refused.
        let bad_origin = Args::try_parse_from([
            "activity-mtcd",
            "--dir",
            "/tmp/mtcd-public",
            "--ticket-key",
            "/tmp/mtcd-private/ticket.key",
            "--ca-trust-anchor-id",
            "54321.1001",
            "--mirror-trust-anchor-id",
            "54321.1002",
            "--log-number",
            "2",
            "--origin",
            "oid/1.3.6.1.4.1.54321.1001.0.1",
            "--mirror-key",
            "/tmp/mtcd-private/mirror.pem",
            "--ca-public",
            "/tmp/mtcd-public/ca.spki.pem",
            "--dev-mode",
        ])
        .unwrap();
        assert!(matches!(
            resolve_config(&bad_origin, &MirrorFileConfig::default()),
            Err(StartupError::Validation(_))
        ));

        // Non-loopback --admin-listen is refused.
        let bad_admin = Args::try_parse_from([
            "activity-mtcd",
            "--dir",
            "/tmp/mtcd-public",
            "--ticket-key",
            "/tmp/mtcd-private/ticket.key",
            "--ca-trust-anchor-id",
            "54321.1001",
            "--mirror-trust-anchor-id",
            "54321.1002",
            "--mirror-key",
            "/tmp/mtcd-private/mirror.pem",
            "--ca-public",
            "/tmp/mtcd-public/ca.spki.pem",
            "--admin-listen",
            "0.0.0.0:8702",
            "--allow-software-signer-in-production",
        ])
        .unwrap();
        assert!(refusal(&bad_admin, &none).contains("--admin-listen must bind a loopback"));

        // --public-listen without --public-cert/--public-key is refused outside --dev-mode.
        let public_no_tls = Args::try_parse_from([
            "activity-mtcd",
            "--dir",
            "/tmp/mtcd-public",
            "--ticket-key",
            "/tmp/mtcd-private/ticket.key",
            "--ca-trust-anchor-id",
            "54321.1001",
            "--mirror-trust-anchor-id",
            "54321.1002",
            "--mirror-key",
            "/tmp/mtcd-private/mirror.pem",
            "--ca-public",
            "/tmp/mtcd-public/ca.spki.pem",
            "--public-listen",
            "127.0.0.1:8700",
            "--allow-software-signer-in-production",
        ])
        .unwrap();
        assert!(refusal(&public_no_tls, &none).contains("--public-listen requires --public-cert"));
    }

    #[test]
    fn kms_envelope_production_gate_and_toml_startup() {
        let dir = tempfile::tempdir().unwrap();
        let public_dir = dir.path().join("public");
        let private_dir = dir.path().join("private");
        create_private_dir(&private_dir);

        let mirror_key = MlDsaKey::generate(MlDsaLevel::L44).unwrap();
        let ca_a = MlDsaKey::generate(MlDsaLevel::L44).unwrap();
        let ca_b = MlDsaKey::generate(MlDsaLevel::L44).unwrap();
        let log_op = MlDsaKey::generate(MlDsaLevel::L87).unwrap();

        let env_path = private_dir.join("mirror.sealed.json");
        let pass_path = private_dir.join("mirror.pass");
        let envelope = seal_key_with_passphrase(
            SignerRole::MirrorCosigner,
            &mirror_key,
            b"strong-mirror-passphrase",
            MIN_PBKDF2_ITERATIONS,
        )
        .unwrap();
        write_envelope_file(&env_path, &envelope).unwrap();
        write_private_file(&pass_path, b"strong-mirror-passphrase\n").unwrap();

        let ca_a_path = dir.path().join("ca-a.spki.pem");
        let ca_b_path = dir.path().join("ca-b.spki.pem");
        let log_op_path = dir.path().join("log-op.spki.pem");
        write_spki_pem(&ca_a_path, ca_a.public_key());
        write_spki_pem(&ca_b_path, ca_b.public_key());
        write_spki_pem(&log_op_path, log_op.public_key());

        let submit_tls_key = MlDsaKey::generate(MlDsaLevel::L65).unwrap();
        let submit_key_path = private_dir.join("submit.key.pem");
        let submit_cert_path = dir.path().join("submit.cert.pem");
        write_private_file(
            &submit_key_path,
            submit_tls_key.to_pkcs8_pem().unwrap().as_bytes(),
        )
        .unwrap();
        write_minimal_self_signed_ml_dsa_cert_pem(&submit_cert_path, &submit_tls_key);
        let client_root_path = dir.path().join("client-root.pem");
        let client_root_key = MlDsaKey::generate(MlDsaLevel::L87).unwrap();
        write_minimal_ca_root_cert_pem(&client_root_path, &client_root_key);

        let toml_local_pass = format!(
            r#"
dir = "{}"
private_state_dir = "{}"
ca_trust_anchor_id = "54321.1001"
mirror_trust_anchor_id = "54321.1002"
mirror_signer_backend = "kms-envelope"
ca_public_keys = ["{}", "{}"]
log_operator_spki = "{}"
listen = "0.0.0.0:8701"
submit_cert = "{}"
submit_key = "{}"
submit_client_auth_root = "{}"

[mirror_signer_envelope]
envelope_path = "{}"
passphrase_file = "{}"
"#,
            public_dir.display(),
            private_dir.display(),
            ca_a_path.display(),
            ca_b_path.display(),
            log_op_path.display(),
            submit_cert_path.display(),
            submit_key_path.display(),
            client_root_path.display(),
            env_path.display(),
            pass_path.display(),
        );
        let file_cfg = MirrorFileConfig::from_toml_str(&toml_local_pass).unwrap();
        let args = Args::try_parse_from(["activity-mtcd"]).unwrap();
        assert!(matches!(
            resolve_config(&args, &file_cfg),
            Err(StartupError::Validation(_))
        ));

        // Explicit production opt-in permits local passphrase-file kms-envelope.
        let args_opt_in =
            Args::try_parse_from(["activity-mtcd", "--allow-software-signer-in-production"])
                .unwrap();
        let resolved = resolve_config(&args_opt_in, &file_cfg).unwrap();
        let opened = open_runtime(&resolved).unwrap();
        assert_eq!(opened.handle.mirror_public_key(), *mirror_key.public_key());
        assert!(!public_dir.join("ticket.key").exists());
        assert!(private_dir.join("ticket.key").exists());
        drop(opened);

        // External kms_command kms-envelope is allowed on 0.0.0.0 WITHOUT opt-in!
        #[cfg(unix)]
        {
            let kek = [0x33u8; 32];
            let dek = [0x44u8; 32];
            let wrapped = wrap_dek_with_kek(&kek, "kms-prod-key", &dek).unwrap();
            let kms_env = seal_key_with_kms_dek(
                SignerRole::MirrorCosigner,
                &mirror_key,
                "aws-kms",
                "kms-prod-key",
                &dek,
                &wrapped,
            )
            .unwrap();
            let kms_env_path = private_dir.join("mirror-kms.sealed.json");
            write_envelope_file(&kms_env_path, &kms_env).unwrap();
            let dek_b64 = STANDARD.encode(dek);
            let toml_kms_cmd = format!(
                r#"
dir = "{}"
private_state_dir = "{}"
ca_trust_anchor_id = "54321.1001"
mirror_trust_anchor_id = "54321.1002"
mirror_signer_backend = "kms-envelope"
ca_public_keys = ["{}", "{}"]
log_operator_spki = "{}"
listen = "0.0.0.0:8701"
submit_cert = "{}"
submit_key = "{}"
submit_client_auth_root = "{}"

[mirror_signer_envelope]
envelope_path = "{}"
kms_command = "{}"
kms_args = ["-c", "cat >/dev/null && printf '%s' '{}'"]
kms_base64_output = true
"#,
                public_dir.display(),
                private_dir.display(),
                ca_a_path.display(),
                ca_b_path.display(),
                log_op_path.display(),
                submit_cert_path.display(),
                submit_key_path.display(),
                client_root_path.display(),
                kms_env_path.display(),
                // The file `/bin/sh` links to: helpers must not be symlinks.
                fs::canonicalize("/bin/sh").unwrap().display(),
                dek_b64,
            );
            let kms_cfg = MirrorFileConfig::from_toml_str(&toml_kms_cmd).unwrap();
            let resolved_kms = resolve_config(&args, &kms_cfg).unwrap();
            let opened_kms = open_runtime(&resolved_kms).unwrap();
            assert_eq!(
                opened_kms.handle.mirror_public_key(),
                *mirror_key.public_key()
            );
        }
    }

    #[test]
    fn startup_enforces_pairwise_spki_distinctness_across_all_keys_and_split_tls() {
        let dir = tempfile::tempdir().unwrap();
        let public_dir = dir.path().join("public");
        let private_dir = dir.path().join("private");
        create_private_dir(&private_dir);

        let mirror_key = MlDsaKey::generate(MlDsaLevel::L44).unwrap();
        let ca_a = MlDsaKey::generate(MlDsaLevel::L44).unwrap();
        let log_op = MlDsaKey::generate(MlDsaLevel::L87).unwrap();
        let submit_tls_key = MlDsaKey::generate(MlDsaLevel::L65).unwrap();
        let public_tls_key = MlDsaKey::generate(MlDsaLevel::L65).unwrap();

        let mirror_path = private_dir.join("mirror.pem");
        mirror_key.write_pem_file(&mirror_path).unwrap();
        let ca_a_path = dir.path().join("ca-a.spki.pem");
        let ca_dup_path = dir.path().join("ca-dup.spki.pem");
        let log_op_path = dir.path().join("log-op.spki.pem");
        write_spki_pem(&ca_a_path, ca_a.public_key());
        write_spki_pem(&ca_dup_path, ca_a.public_key());
        write_spki_pem(&log_op_path, log_op.public_key());

        // Duplicate CA verifying key -> SharedSpki.
        let args_dup_ca = Args::try_parse_from([
            "activity-mtcd",
            "--dir",
            public_dir.to_str().unwrap(),
            "--private-state-dir",
            private_dir.to_str().unwrap(),
            "--mirror-key",
            mirror_path.to_str().unwrap(),
            "--ca-public",
            ca_a_path.to_str().unwrap(),
            "--ca-public",
            ca_dup_path.to_str().unwrap(),
            "--dev-mode",
        ])
        .unwrap();
        let resolved = resolve_config(&args_dup_ca, &MirrorFileConfig::default()).unwrap();
        assert!(matches!(
            open_runtime(&resolved),
            Err(StartupError::Signer(SignerError::SharedSpki { .. }))
        ));

        // CA key reusing mirror cosigner key -> SharedSpki.
        let mirror_spki_path = dir.path().join("mirror.spki.pem");
        write_spki_pem(&mirror_spki_path, mirror_key.public_key());
        let args_reuse_mirror = Args::try_parse_from([
            "activity-mtcd",
            "--dir",
            public_dir.to_str().unwrap(),
            "--private-state-dir",
            private_dir.to_str().unwrap(),
            "--mirror-key",
            mirror_path.to_str().unwrap(),
            "--ca-public",
            mirror_spki_path.to_str().unwrap(),
            "--dev-mode",
        ])
        .unwrap();
        let resolved = resolve_config(&args_reuse_mirror, &MirrorFileConfig::default()).unwrap();
        assert!(matches!(
            open_runtime(&resolved),
            Err(StartupError::Signer(SignerError::SharedSpki { .. }))
        ));

        // Submit TLS and Public TLS sharing the same leaf key -> SharedSpki.
        let submit_cert = dir.path().join("submit.cert.pem");
        let submit_key = private_dir.join("submit.key.pem");
        let public_cert = dir.path().join("public.cert.pem");
        let public_key = private_dir.join("public.key.pem");
        submit_tls_key.write_pem_file(&submit_key).unwrap();
        write_minimal_self_signed_ml_dsa_cert_pem(&submit_cert, &submit_tls_key);
        public_tls_key.write_pem_file(&public_key).unwrap();
        write_minimal_self_signed_ml_dsa_cert_pem(&public_cert, &public_tls_key);

        let args_shared_tls = Args::try_parse_from([
            "activity-mtcd",
            "--dir",
            public_dir.to_str().unwrap(),
            "--private-state-dir",
            private_dir.to_str().unwrap(),
            "--mirror-key",
            mirror_path.to_str().unwrap(),
            "--ca-public",
            ca_a_path.to_str().unwrap(),
            "--log-operator-spki",
            log_op_path.to_str().unwrap(),
            "--public-listen",
            "127.0.0.1:8700",
            "--submit-cert",
            submit_cert.to_str().unwrap(),
            "--submit-key",
            submit_key.to_str().unwrap(),
            "--public-cert",
            submit_cert.to_str().unwrap(),
            "--public-key",
            submit_key.to_str().unwrap(),
            "--dev-mode",
        ])
        .unwrap();
        let resolved = resolve_config(&args_shared_tls, &MirrorFileConfig::default()).unwrap();
        assert!(matches!(
            open_runtime(&resolved),
            Err(StartupError::Signer(SignerError::SharedSpki { .. }))
        ));

        // Submit TLS reusing log-operator key -> SharedSpki.
        let tls_cert_reused = dir.path().join("tls-reused.cert.pem");
        let tls_key_reused = private_dir.join("tls-reused.key.pem");
        log_op.write_pem_file(&tls_key_reused).unwrap();
        write_minimal_self_signed_ml_dsa_cert_pem(&tls_cert_reused, &log_op);
        let args_tls_reuse = Args::try_parse_from([
            "activity-mtcd",
            "--dir",
            public_dir.to_str().unwrap(),
            "--private-state-dir",
            private_dir.to_str().unwrap(),
            "--mirror-key",
            mirror_path.to_str().unwrap(),
            "--ca-public",
            ca_a_path.to_str().unwrap(),
            "--log-operator-spki",
            log_op_path.to_str().unwrap(),
            "--submit-cert",
            tls_cert_reused.to_str().unwrap(),
            "--submit-key",
            tls_key_reused.to_str().unwrap(),
            "--dev-mode",
        ])
        .unwrap();
        let resolved = resolve_config(&args_tls_reuse, &MirrorFileConfig::default()).unwrap();
        assert!(matches!(
            open_runtime(&resolved),
            Err(StartupError::Signer(SignerError::SharedSpki { .. }))
        ));

        // Distinct submit and public TLS keys (0600) succeed.
        let args_ok = Args::try_parse_from([
            "activity-mtcd",
            "--dir",
            public_dir.to_str().unwrap(),
            "--private-state-dir",
            private_dir.to_str().unwrap(),
            "--mirror-key",
            mirror_path.to_str().unwrap(),
            "--ca-public",
            ca_a_path.to_str().unwrap(),
            "--log-operator-spki",
            log_op_path.to_str().unwrap(),
            "--public-listen",
            "127.0.0.1:8700",
            "--submit-cert",
            submit_cert.to_str().unwrap(),
            "--submit-key",
            submit_key.to_str().unwrap(),
            "--public-cert",
            public_cert.to_str().unwrap(),
            "--public-key",
            public_key.to_str().unwrap(),
            "--dev-mode",
        ])
        .unwrap();
        let resolved = resolve_config(&args_ok, &MirrorFileConfig::default()).unwrap();
        open_runtime(&resolved).unwrap();

        // Distinct submit and public leaf certificates sharing the same server-TLS
        // intermediate CA succeed, as do two certificates for that intermediate's
        // key in one chain (cross-signing), while colliding that intermediate with
        // --submit-client-auth-root fails closed with SharedSpki.
        let shared_inter_key = MlDsaKey::generate(MlDsaLevel::L87).unwrap();
        let shared_inter_path = dir.path().join("shared-inter.pem");
        write_minimal_ca_root_cert_pem(&shared_inter_path, &shared_inter_key);
        let shared_inter_pem = fs::read_to_string(&shared_inter_path).unwrap();
        let cross_signed_path = dir.path().join("cross-signed-inter.pem");
        write_minimal_ca_root_cert_pem(&cross_signed_path, &shared_inter_key);
        let cross_signed_pem = fs::read_to_string(&cross_signed_path).unwrap();
        assert_ne!(shared_inter_pem, cross_signed_pem);
        let submit_chain = dir.path().join("submit-chain.cert.pem");
        let public_chain = dir.path().join("public-chain.cert.pem");
        fs::write(
            &submit_chain,
            format!(
                "{}{shared_inter_pem}{cross_signed_pem}",
                fs::read_to_string(&submit_cert).unwrap(),
            ),
        )
        .unwrap();
        fs::write(
            &public_chain,
            format!(
                "{}{}",
                fs::read_to_string(&public_cert).unwrap(),
                shared_inter_pem
            ),
        )
        .unwrap();
        let dedicated_client_root_key = MlDsaKey::generate(MlDsaLevel::L87).unwrap();
        let dedicated_client_root = dir.path().join("dedicated-client-root.pem");
        write_minimal_ca_root_cert_pem(&dedicated_client_root, &dedicated_client_root_key);

        let args_shared_inter_ok = Args::try_parse_from([
            "activity-mtcd",
            "--dir",
            public_dir.to_str().unwrap(),
            "--private-state-dir",
            private_dir.to_str().unwrap(),
            "--mirror-key",
            mirror_path.to_str().unwrap(),
            "--ca-public",
            ca_a_path.to_str().unwrap(),
            "--log-operator-spki",
            log_op_path.to_str().unwrap(),
            "--public-listen",
            "127.0.0.1:8700",
            "--submit-cert",
            submit_chain.to_str().unwrap(),
            "--submit-key",
            submit_key.to_str().unwrap(),
            "--submit-client-auth-root",
            dedicated_client_root.to_str().unwrap(),
            "--public-cert",
            public_chain.to_str().unwrap(),
            "--public-key",
            public_key.to_str().unwrap(),
            "--dev-mode",
        ])
        .unwrap();
        let resolved_shared_inter =
            resolve_config(&args_shared_inter_ok, &MirrorFileConfig::default()).unwrap();
        open_runtime(&resolved_shared_inter).unwrap();

        let args_inter_collides_client_root = Args::try_parse_from([
            "activity-mtcd",
            "--dir",
            public_dir.to_str().unwrap(),
            "--private-state-dir",
            private_dir.to_str().unwrap(),
            "--mirror-key",
            mirror_path.to_str().unwrap(),
            "--ca-public",
            ca_a_path.to_str().unwrap(),
            "--log-operator-spki",
            log_op_path.to_str().unwrap(),
            "--public-listen",
            "127.0.0.1:8700",
            "--submit-cert",
            submit_chain.to_str().unwrap(),
            "--submit-key",
            submit_key.to_str().unwrap(),
            "--submit-client-auth-root",
            shared_inter_path.to_str().unwrap(),
            "--public-cert",
            public_chain.to_str().unwrap(),
            "--public-key",
            public_key.to_str().unwrap(),
            "--dev-mode",
        ])
        .unwrap();
        let resolved_collide = resolve_config(
            &args_inter_collides_client_root,
            &MirrorFileConfig::default(),
        )
        .unwrap();
        assert!(matches!(
            open_runtime(&resolved_collide),
            Err(StartupError::Signer(SignerError::SharedSpki { .. }))
        ));

        // A client-auth root that issued a served certificate is refused on either
        // listener, even though no key appears twice.
        let issuing_root_key = MlDsaKey::generate(MlDsaLevel::L87).unwrap();
        let issuing_root = dir.path().join("issuing-root.pem");
        write_minimal_ca_root_cert_pem(&issuing_root, &issuing_root_key);
        for (cert, key_path) in [(&submit_cert, &submit_key), (&public_cert, &public_key)] {
            let original = fs::read(cert).unwrap();
            let key = MlDsaKey::load_pem_file(key_path).unwrap();
            write_minimal_ca_cert_pem_issued_by(cert, &key, &issuing_root_key);
            let args = Args::try_parse_from([
                "activity-mtcd",
                "--dir",
                public_dir.to_str().unwrap(),
                "--private-state-dir",
                private_dir.to_str().unwrap(),
                "--mirror-key",
                mirror_path.to_str().unwrap(),
                "--ca-public",
                ca_a_path.to_str().unwrap(),
                "--public-listen",
                "127.0.0.1:8700",
                "--submit-cert",
                submit_cert.to_str().unwrap(),
                "--submit-key",
                submit_key.to_str().unwrap(),
                "--submit-client-auth-root",
                issuing_root.to_str().unwrap(),
                "--public-cert",
                public_cert.to_str().unwrap(),
                "--public-key",
                public_key.to_str().unwrap(),
                "--dev-mode",
            ])
            .unwrap();
            let resolved_issuer = resolve_config(&args, &MirrorFileConfig::default()).unwrap();
            assert!(matches!(
                open_runtime(&resolved_issuer),
                Err(StartupError::Tls(TlsError::Validation(msg))) if msg.contains("dedicated to clients")
            ));
            fs::write(cert, original).unwrap();
        }

        // Loose permissions or symlink on TLS private key -> refused.
        #[cfg(unix)]
        {
            use std::os::unix::fs::{PermissionsExt, symlink};
            fs::set_permissions(&public_key, fs::Permissions::from_mode(0o644)).unwrap();
            assert!(matches!(
                open_runtime(&resolved),
                Err(StartupError::Tls(TlsError::Key(KeyError::Permissions(_))))
            ));
            fs::set_permissions(&public_key, fs::Permissions::from_mode(0o600)).unwrap();
            let public_key_link = private_dir.join("public.link.pem");
            symlink(&public_key, &public_key_link).unwrap();
            let args_tls_link = Args::try_parse_from([
                "activity-mtcd",
                "--dir",
                public_dir.to_str().unwrap(),
                "--private-state-dir",
                private_dir.to_str().unwrap(),
                "--mirror-key",
                mirror_path.to_str().unwrap(),
                "--ca-public",
                ca_a_path.to_str().unwrap(),
                "--public-listen",
                "127.0.0.1:8700",
                "--submit-cert",
                submit_cert.to_str().unwrap(),
                "--submit-key",
                submit_key.to_str().unwrap(),
                "--public-cert",
                public_cert.to_str().unwrap(),
                "--public-key",
                public_key_link.to_str().unwrap(),
                "--dev-mode",
            ])
            .unwrap();
            let resolved_link =
                resolve_config(&args_tls_link, &MirrorFileConfig::default()).unwrap();
            assert!(matches!(
                open_runtime(&resolved_link),
                Err(StartupError::Tls(TlsError::Key(KeyError::Permissions(_))))
            ));
        }
    }

    #[test]
    fn refuses_private_files_in_public_dir_and_loose_private_state_dir() {
        let dir = tempfile::tempdir().unwrap();
        let public_dir = dir.path().join("public");
        let private_dir = dir.path().join("private");
        fs::create_dir_all(&public_dir).unwrap();
        create_private_dir(&private_dir);
        let mirror_key = MlDsaKey::generate(MlDsaLevel::L44).unwrap();
        let ca_a = MlDsaKey::generate(MlDsaLevel::L44).unwrap();
        let mirror_path = private_dir.join("mirror.pem");
        mirror_key.write_pem_file(&mirror_path).unwrap();
        let ca_a_path = dir.path().join("ca-a.spki.pem");
        write_spki_pem(&ca_a_path, ca_a.public_key());

        // Missing both --ticket-key and --private-state-dir -> refused.
        let args_missing = Args::try_parse_from([
            "activity-mtcd",
            "--dir",
            public_dir.to_str().unwrap(),
            "--mirror-key",
            mirror_path.to_str().unwrap(),
            "--ca-public",
            ca_a_path.to_str().unwrap(),
            "--dev-mode",
        ])
        .unwrap();
        assert!(resolve_config(&args_missing, &MirrorFileConfig::default()).is_err());

        // --ticket-key inside --dir -> refused.
        let bad_ticket = public_dir.join("ticket.key");
        let args_inside = Args::try_parse_from([
            "activity-mtcd",
            "--dir",
            public_dir.to_str().unwrap(),
            "--ticket-key",
            bad_ticket.to_str().unwrap(),
            "--mirror-key",
            mirror_path.to_str().unwrap(),
            "--ca-public",
            ca_a_path.to_str().unwrap(),
            "--dev-mode",
        ])
        .unwrap();
        let resolved = resolve_config(&args_inside, &MirrorFileConfig::default()).unwrap();
        assert!(matches!(
            open_runtime(&resolved),
            Err(StartupError::Mirror(MirrorError::TicketKeyInPublicDir))
        ));

        // --mirror-key inside --dir -> refused.
        let in_dir_mirror = public_dir.join("mirror.pem");
        mirror_key.write_pem_file(&in_dir_mirror).unwrap();
        let args_mirror_in_dir = Args::try_parse_from([
            "activity-mtcd",
            "--dir",
            public_dir.to_str().unwrap(),
            "--private-state-dir",
            private_dir.to_str().unwrap(),
            "--mirror-key",
            in_dir_mirror.to_str().unwrap(),
            "--ca-public",
            ca_a_path.to_str().unwrap(),
            "--dev-mode",
        ])
        .unwrap();
        let resolved = resolve_config(&args_mirror_in_dir, &MirrorFileConfig::default()).unwrap();
        assert!(matches!(
            open_runtime(&resolved),
            Err(StartupError::Mirror(MirrorError::PrivateFileInPublicDir(_)))
        ));

        // Files the mirror checks others with inside --dir -> refused, links included.
        let outside = ca_a_path.to_str().unwrap();
        let inside = public_dir.join("trusted.pem");
        fs::copy(&ca_a_path, &inside).unwrap();
        let link = dir.path().join("link.pem");
        std::os::unix::fs::symlink(&inside, &link).unwrap();
        for path in [&inside, &link] {
            let path = path.to_str().unwrap();
            for (ca_public, extra) in [
                (path, &[][..]),
                (outside, &["--ca-public", path][..]),
                (outside, &["--log-operator-spki", path][..]),
                (
                    outside,
                    &[
                        "--submit-client-auth-root",
                        path,
                        "--submit-cert",
                        outside,
                        "--submit-key",
                        mirror_path.to_str().unwrap(),
                    ][..],
                ),
            ] {
                let mut argv = vec![
                    "activity-mtcd",
                    "--dir",
                    public_dir.to_str().unwrap(),
                    "--private-state-dir",
                    private_dir.to_str().unwrap(),
                    "--mirror-key",
                    mirror_path.to_str().unwrap(),
                    "--ca-public",
                    ca_public,
                    "--dev-mode",
                ];
                argv.extend_from_slice(extra);
                let args = Args::try_parse_from(&argv).unwrap();
                let resolved = resolve_config(&args, &MirrorFileConfig::default()).unwrap();
                assert!(
                    matches!(
                        open_runtime(&resolved),
                        Err(StartupError::Validation(text)) if text.contains("outside --dir")
                    ),
                    "{argv:?}"
                );
            }
        }

        // --submit-key and --public-key inside --dir -> refused.
        let tls_key = MlDsaKey::generate(MlDsaLevel::L65).unwrap();
        let in_dir_tls_key = public_dir.join("tls.key.pem");
        let tls_cert = dir.path().join("tls.cert.pem");
        tls_key.write_pem_file(&in_dir_tls_key).unwrap();
        write_minimal_self_signed_ml_dsa_cert_pem(&tls_cert, &tls_key);

        let args_submit_tls_in_dir = Args::try_parse_from([
            "activity-mtcd",
            "--dir",
            public_dir.to_str().unwrap(),
            "--private-state-dir",
            private_dir.to_str().unwrap(),
            "--mirror-key",
            mirror_path.to_str().unwrap(),
            "--ca-public",
            ca_a_path.to_str().unwrap(),
            "--submit-cert",
            tls_cert.to_str().unwrap(),
            "--submit-key",
            in_dir_tls_key.to_str().unwrap(),
            "--dev-mode",
        ])
        .unwrap();
        let resolved =
            resolve_config(&args_submit_tls_in_dir, &MirrorFileConfig::default()).unwrap();
        assert!(matches!(
            open_runtime(&resolved),
            Err(StartupError::Mirror(MirrorError::PrivateFileInPublicDir(_)))
        ));

        let args_public_tls_in_dir = Args::try_parse_from([
            "activity-mtcd",
            "--dir",
            public_dir.to_str().unwrap(),
            "--private-state-dir",
            private_dir.to_str().unwrap(),
            "--mirror-key",
            mirror_path.to_str().unwrap(),
            "--ca-public",
            ca_a_path.to_str().unwrap(),
            "--public-listen",
            "127.0.0.1:8700",
            "--public-cert",
            tls_cert.to_str().unwrap(),
            "--public-key",
            in_dir_tls_key.to_str().unwrap(),
            "--dev-mode",
        ])
        .unwrap();
        let resolved =
            resolve_config(&args_public_tls_in_dir, &MirrorFileConfig::default()).unwrap();
        assert!(matches!(
            open_runtime(&resolved),
            Err(StartupError::Mirror(MirrorError::PrivateFileInPublicDir(_)))
        ));

        // --mirror-envelope, --mirror-passphrase-file, --mirror-kek-file, and
        // --mirror-pkcs11-pin-file inside --dir -> all refused.
        let in_dir_envelope = public_dir.join("mirror.sealed.json");
        let in_dir_pass = public_dir.join("mirror.pass");
        let in_dir_kek = public_dir.join("mirror.kek");
        let in_dir_pin = public_dir.join("hsm.pin");
        let ok_envelope = private_dir.join("mirror.sealed.json");
        for args_vec in [
            vec![
                "activity-mtcd",
                "--dir",
                public_dir.to_str().unwrap(),
                "--private-state-dir",
                private_dir.to_str().unwrap(),
                "--mirror-signer-backend",
                "kms-envelope",
                "--mirror-envelope",
                in_dir_envelope.to_str().unwrap(),
                "--mirror-passphrase-file",
                private_dir.join("ok.pass").to_str().unwrap(),
                "--ca-public",
                ca_a_path.to_str().unwrap(),
                "--dev-mode",
            ],
            vec![
                "activity-mtcd",
                "--dir",
                public_dir.to_str().unwrap(),
                "--private-state-dir",
                private_dir.to_str().unwrap(),
                "--mirror-signer-backend",
                "kms-envelope",
                "--mirror-envelope",
                ok_envelope.to_str().unwrap(),
                "--mirror-passphrase-file",
                in_dir_pass.to_str().unwrap(),
                "--ca-public",
                ca_a_path.to_str().unwrap(),
                "--dev-mode",
            ],
            vec![
                "activity-mtcd",
                "--dir",
                public_dir.to_str().unwrap(),
                "--private-state-dir",
                private_dir.to_str().unwrap(),
                "--mirror-signer-backend",
                "kms-envelope",
                "--mirror-envelope",
                ok_envelope.to_str().unwrap(),
                "--mirror-kek-file",
                in_dir_kek.to_str().unwrap(),
                "--ca-public",
                ca_a_path.to_str().unwrap(),
                "--dev-mode",
            ],
            vec![
                "activity-mtcd",
                "--dir",
                public_dir.to_str().unwrap(),
                "--private-state-dir",
                private_dir.to_str().unwrap(),
                "--ca-trust-anchor-id",
                "54321.1001",
                "--mirror-trust-anchor-id",
                "54321.1002",
                "--mirror-signer-backend",
                "pkcs11",
                "--mirror-pkcs11-module",
                "/usr/lib/libsofthsm2.so",
                "--mirror-pkcs11-token-label",
                "mtc-mirror",
                "--mirror-pkcs11-key-label",
                "mirror",
                "--mirror-pkcs11-pin-file",
                in_dir_pin.to_str().unwrap(),
                "--ca-public",
                ca_a_path.to_str().unwrap(),
            ],
        ] {
            let parsed = with_submit_mtls(Args::try_parse_from(args_vec).unwrap());
            let resolved = resolve_config(&parsed, &MirrorFileConfig::default()).unwrap();
            assert!(matches!(
                open_runtime(&resolved),
                Err(StartupError::Mirror(MirrorError::PrivateFileInPublicDir(_)))
            ));
        }

        // World/group-readable existing --private-state-dir or --ticket-key parent dir -> refused.
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&private_dir, fs::Permissions::from_mode(0o755)).unwrap();
            let args_loose_dir = Args::try_parse_from([
                "activity-mtcd",
                "--dir",
                public_dir.to_str().unwrap(),
                "--private-state-dir",
                private_dir.to_str().unwrap(),
                "--mirror-key",
                mirror_path.to_str().unwrap(),
                "--ca-public",
                ca_a_path.to_str().unwrap(),
                "--dev-mode",
            ])
            .unwrap();
            let resolved = resolve_config(&args_loose_dir, &MirrorFileConfig::default()).unwrap();
            assert!(matches!(
                open_runtime(&resolved),
                Err(StartupError::Mirror(MirrorError::Key(
                    KeyError::Permissions(_)
                )))
            ));

            let loose_ticket_parent = dir.path().join("loose-ticket-parent");
            fs::create_dir_all(&loose_ticket_parent).unwrap();
            fs::set_permissions(&loose_ticket_parent, fs::Permissions::from_mode(0o755)).unwrap();
            fs::set_permissions(&private_dir, fs::Permissions::from_mode(0o700)).unwrap();
            let args_loose_ticket_parent = Args::try_parse_from([
                "activity-mtcd",
                "--dir",
                public_dir.to_str().unwrap(),
                "--ticket-key",
                loose_ticket_parent.join("ticket.key").to_str().unwrap(),
                "--mirror-key",
                mirror_path.to_str().unwrap(),
                "--ca-public",
                ca_a_path.to_str().unwrap(),
                "--dev-mode",
            ])
            .unwrap();
            let resolved_ticket =
                resolve_config(&args_loose_ticket_parent, &MirrorFileConfig::default()).unwrap();
            assert!(matches!(
                open_runtime(&resolved_ticket),
                Err(StartupError::Mirror(MirrorError::Key(
                    KeyError::Permissions(_)
                )))
            ));
        }
    }

    #[test]
    fn review_regressions_daemon_config_and_spki_hardening() {
        let dir = tempfile::tempdir().unwrap();
        let public_dir = dir.path().join("public");
        let private_dir = dir.path().join("private");
        create_private_dir(&private_dir);

        let mirror_key = MlDsaKey::generate(MlDsaLevel::L44).unwrap();
        let ca_key = MlDsaKey::generate(MlDsaLevel::L44).unwrap();
        let submit_tls_key = MlDsaKey::generate(MlDsaLevel::L65).unwrap();
        let mirror_path = private_dir.join("mirror.key.pem");
        let ca_path = dir.path().join("ca.spki.pem");
        let submit_key_path = private_dir.join("submit.key.pem");
        let submit_cert_path = dir.path().join("submit.cert.pem");
        let shared_root_cert_path = dir.path().join("shared-root.cert.pem");
        write_private_file(&mirror_path, mirror_key.to_pkcs8_pem().unwrap().as_bytes()).unwrap();
        write_spki_pem(&ca_path, ca_key.public_key());
        write_private_file(
            &submit_key_path,
            submit_tls_key.to_pkcs8_pem().unwrap().as_bytes(),
        )
        .unwrap();
        write_minimal_self_signed_ml_dsa_cert_pem(&submit_cert_path, &submit_tls_key);
        // Client-auth root reusing the mirror cosigner key must be rejected.
        write_minimal_ca_root_cert_pem(&shared_root_cert_path, &mirror_key);

        // 1. Plaintext submission listener refused outside --dev-mode.
        let args = Args::try_parse_from([
            "activity-mtcd",
            "--dir",
            public_dir.to_str().unwrap(),
            "--private-state-dir",
            private_dir.to_str().unwrap(),
            "--ca-trust-anchor-id",
            "54321.1001",
            "--mirror-trust-anchor-id",
            "54321.1002",
            "--mirror-key",
            mirror_path.to_str().unwrap(),
            "--ca-public",
            ca_path.to_str().unwrap(),
            "--allow-software-signer-in-production",
            "--listen",
            "0.0.0.0:8701",
        ])
        .unwrap();
        assert!(matches!(
            resolve_config(&args, &MirrorFileConfig::default()),
            Err(StartupError::Validation(msg)) if msg.contains("so that only the CA can submit")
        ));

        // The same listener with TLS but no client root would accept anyone.
        let with_tls = |extra: &[&str]| {
            let mut argv = vec![
                "activity-mtcd",
                "--dir",
                public_dir.to_str().unwrap(),
                "--private-state-dir",
                private_dir.to_str().unwrap(),
                "--ca-trust-anchor-id",
                "54321.1001",
                "--mirror-trust-anchor-id",
                "54321.1002",
                "--mirror-key",
                mirror_path.to_str().unwrap(),
                "--ca-public",
                ca_path.to_str().unwrap(),
                "--allow-software-signer-in-production",
                "--submit-cert",
                submit_cert_path.to_str().unwrap(),
                "--submit-key",
                submit_key_path.to_str().unwrap(),
            ];
            argv.extend_from_slice(extra);
            resolve_config(
                &Args::try_parse_from(argv).unwrap(),
                &MirrorFileConfig::default(),
            )
        };
        for listen in ["0.0.0.0:8701", "127.0.0.1:8701"] {
            assert!(matches!(
                with_tls(&["--listen", listen]),
                Err(StartupError::Validation(msg)) if msg.contains("so that only the CA can submit")
            ));
            with_tls(&[
                "--listen",
                listen,
                "--submit-client-auth-root",
                shared_root_cert_path.to_str().unwrap(),
            ])
            .unwrap();
        }

        // 2. Excessively large --shutdown-timeout-secs refused (no Instant overflow panic).
        let args_huge_timeout = Args::try_parse_from([
            "activity-mtcd",
            "--dir",
            public_dir.to_str().unwrap(),
            "--private-state-dir",
            private_dir.to_str().unwrap(),
            "--mirror-key",
            mirror_path.to_str().unwrap(),
            "--ca-public",
            ca_path.to_str().unwrap(),
            "--dev-mode",
            "--shutdown-timeout-secs",
            "18446744073709551615",
        ])
        .unwrap();
        assert!(matches!(
            resolve_config(&args_huge_timeout, &MirrorFileConfig::default()),
            Err(StartupError::Validation(msg)) if msg.contains("3600")
        ));

        // 3. Wildcard vs loopback socket collision refused.
        let args_wildcard_collision = Args::try_parse_from([
            "activity-mtcd",
            "--dir",
            public_dir.to_str().unwrap(),
            "--private-state-dir",
            private_dir.to_str().unwrap(),
            "--ca-trust-anchor-id",
            "54321.1001",
            "--mirror-trust-anchor-id",
            "54321.1002",
            "--mirror-key",
            mirror_path.to_str().unwrap(),
            "--ca-public",
            ca_path.to_str().unwrap(),
            "--allow-software-signer-in-production",
            "--listen",
            "0.0.0.0:8701",
            "--submit-cert",
            submit_cert_path.to_str().unwrap(),
            "--submit-key",
            submit_key_path.to_str().unwrap(),
            "--submit-client-auth-root",
            shared_root_cert_path.to_str().unwrap(),
            "--admin-listen",
            "127.0.0.1:8701",
        ])
        .unwrap();
        assert!(matches!(
            resolve_config(&args_wildcard_collision, &MirrorFileConfig::default()),
            Err(StartupError::Validation(msg)) if msg.contains("distinct")
        ));

        // 4. --log-number 0 refused.
        let args_log_zero = Args::try_parse_from([
            "activity-mtcd",
            "--dir",
            public_dir.to_str().unwrap(),
            "--private-state-dir",
            private_dir.to_str().unwrap(),
            "--mirror-key",
            mirror_path.to_str().unwrap(),
            "--ca-public",
            ca_path.to_str().unwrap(),
            "--log-number",
            "0",
            "--dev-mode",
        ])
        .unwrap();
        assert!(matches!(
            resolve_config(&args_log_zero, &MirrorFileConfig::default()),
            Err(StartupError::Identity(IdentityError::InvalidLogNumber(0)))
        ));

        // 5. Partial TAID specification (only CA ID without mirror ID) refused cleanly.
        let args_partial_taid = Args::try_parse_from([
            "activity-mtcd",
            "--dir",
            public_dir.to_str().unwrap(),
            "--private-state-dir",
            private_dir.to_str().unwrap(),
            "--ca-trust-anchor-id",
            "54321.1001",
            "--mirror-key",
            mirror_path.to_str().unwrap(),
            "--ca-public",
            ca_path.to_str().unwrap(),
            "--dev-mode",
        ])
        .unwrap();
        assert!(matches!(
            resolve_config(&args_partial_taid, &MirrorFileConfig::default()),
            Err(StartupError::Validation(msg)) if msg.contains("set together")
        ));

        // 6. --submit-client-auth-root without --submit-cert/--submit-key refused.
        let args_orphan_mtls = Args::try_parse_from([
            "activity-mtcd",
            "--dir",
            public_dir.to_str().unwrap(),
            "--private-state-dir",
            private_dir.to_str().unwrap(),
            "--mirror-key",
            mirror_path.to_str().unwrap(),
            "--ca-public",
            ca_path.to_str().unwrap(),
            "--submit-client-auth-root",
            shared_root_cert_path.to_str().unwrap(),
            "--dev-mode",
        ])
        .unwrap();
        assert!(matches!(
            resolve_config(&args_orphan_mtls, &MirrorFileConfig::default()),
            Err(StartupError::Validation(msg)) if msg.contains("--submit-client-auth-root")
        ));

        // 7. TOML vs CLI precedence for TAIDs and allow_documentation_pen.
        let file_cfg = MirrorFileConfig {
            dir: Some(public_dir.clone()),
            private_state_dir: Some(private_dir.clone()),
            ca_trust_anchor_id: Some("32473.1001".to_owned()),
            mirror_trust_anchor_id: Some("32473.1002".to_owned()),
            allow_documentation_pen: Some(true),
            mirror_key: Some(mirror_path.clone()),
            ca_public_keys: Some(vec![ca_path.clone()]),
            allow_software_signer_in_production: Some(true),
            ..MirrorFileConfig::default()
        };
        let args_override_pen_false =
            Args::try_parse_from(["activity-mtcd", "--allow-documentation-pen=false"]).unwrap();
        assert!(matches!(
            resolve_config(&args_override_pen_false, &file_cfg),
            Err(StartupError::Identity(
                IdentityError::DocumentationPenDisallowed
            ))
        ));
        let args_override_taid = Args::try_parse_from([
            "activity-mtcd",
            "--ca-trust-anchor-id",
            "54321.1001",
            "--mirror-trust-anchor-id",
            "54321.1002",
            "--allow-documentation-pen=false",
        ])
        .unwrap();
        let resolved_override =
            resolve_config(&with_submit_mtls(args_override_taid), &file_cfg).unwrap();
        assert_eq!(resolved_override.identity.ca_id_dotted(), "54321.1001");
        assert_eq!(resolved_override.identity.mirror_id_dotted(), "54321.1002");

        // 8. mTLS client-auth root reusing mirror cosigner key is rejected by SPKI distinctness.
        let args_reused_root = Args::try_parse_from([
            "activity-mtcd",
            "--dir",
            public_dir.to_str().unwrap(),
            "--private-state-dir",
            private_dir.to_str().unwrap(),
            "--mirror-key",
            mirror_path.to_str().unwrap(),
            "--ca-public",
            ca_path.to_str().unwrap(),
            "--submit-cert",
            submit_cert_path.to_str().unwrap(),
            "--submit-key",
            submit_key_path.to_str().unwrap(),
            "--submit-client-auth-root",
            shared_root_cert_path.to_str().unwrap(),
            "--dev-mode",
        ])
        .unwrap();
        let resolved_reused_root =
            resolve_config(&args_reused_root, &MirrorFileConfig::default()).unwrap();
        assert!(matches!(
            open_runtime(&resolved_reused_root),
            Err(StartupError::Signer(SignerError::SharedSpki { .. }))
        ));
    }

    #[test]
    fn resolves_and_hardens_aws_kms_mirror_signer() {
        let none = MirrorFileConfig::default();
        let pin = "a".repeat(64);
        // 1. Accepted in production without --allow-software-signer-in-production.
        let prod_args = Args::try_parse_from([
            "activity-mtcd",
            "--dir",
            "/tmp/mtcd-public",
            "--ticket-key",
            "/tmp/mtcd-private/ticket.key",
            "--ca-trust-anchor-id",
            "54321.1001",
            "--mirror-trust-anchor-id",
            "54321.1002",
            "--mirror-signer-backend",
            "aws-kms",
            "--mirror-aws-kms-region",
            "us-east-1",
            "--mirror-aws-kms-key-id",
            "arn:aws:kms:us-east-1:111122223333:key/mirror",
            "--mirror-aws-kms-pinned-spki-sha256",
            &pin,
            "--ca-public",
            "/tmp/mtcd-public/ca.spki.pem",
        ])
        .unwrap();
        let resolved =
            resolve_config(&with_submit_mtls(prod_args), &MirrorFileConfig::default()).unwrap();
        assert_eq!(resolved.signer.backend(), SignerBackend::AwsKms);
        assert!(!resolved.signer.requires_production_opt_in());

        // 2. Static env credentials refused outside --dev-mode, permitted in --dev-mode.
        let prod_static = Args::try_parse_from([
            "activity-mtcd",
            "--dir",
            "/tmp/mtcd-public",
            "--ticket-key",
            "/tmp/mtcd-private/ticket.key",
            "--ca-trust-anchor-id",
            "54321.1001",
            "--mirror-trust-anchor-id",
            "54321.1002",
            "--mirror-signer-backend",
            "aws-kms",
            "--mirror-aws-kms-region",
            "us-east-1",
            "--mirror-aws-kms-key-id",
            "arn:aws:kms:us-east-1:111122223333:key/mirror",
            "--mirror-aws-kms-pinned-spki-sha256",
            &pin,
            "--mirror-aws-kms-allow-static-env-credentials",
            "--ca-public",
            "/tmp/mtcd-public/ca.spki.pem",
        ])
        .unwrap();
        let err = resolve_config(&prod_static, &MirrorFileConfig::default()).unwrap_err();
        assert!(err.to_string().contains("allow_static_env_credentials"));

        let dev_static = Args::try_parse_from([
            "activity-mtcd",
            "--dir",
            "/tmp/mtcd-public",
            "--ticket-key",
            "/tmp/mtcd-private/ticket.key",
            "--mirror-signer-backend",
            "aws-kms",
            "--mirror-aws-kms-region",
            "us-east-1",
            "--mirror-aws-kms-key-id",
            "arn:aws:kms:us-east-1:111122223333:key/mirror",
            "--mirror-aws-kms-pinned-spki-sha256",
            &pin,
            "--mirror-aws-kms-allow-static-env-credentials",
            "--ca-public",
            "/tmp/mtcd-public/ca.spki.pem",
            "--dev-mode",
        ])
        .unwrap();
        resolve_config(&dev_static, &MirrorFileConfig::default()).unwrap();

        // 3. Conflicting backend flags refused in both directions.
        let mixed_kms_sw = Args::try_parse_from([
            "activity-mtcd",
            "--dir",
            "/tmp/mtcd-public",
            "--ticket-key",
            "/tmp/mtcd-private/ticket.key",
            "--ca-trust-anchor-id",
            "54321.1001",
            "--mirror-trust-anchor-id",
            "54321.1002",
            "--mirror-signer-backend",
            "aws-kms",
            "--mirror-aws-kms-region",
            "us-east-1",
            "--mirror-aws-kms-key-id",
            "arn:aws:kms:us-east-1:111122223333:key/mirror",
            "--mirror-aws-kms-pinned-spki-sha256",
            &pin,
            "--mirror-key",
            "/tmp/mtcd-private/mirror.pem",
            "--ca-public",
            "/tmp/mtcd-public/ca.spki.pem",
        ])
        .unwrap();
        assert!(refusal(&mixed_kms_sw, &none).contains("conflicting signer options"));

        let mixed_sw_kms = Args::try_parse_from([
            "activity-mtcd",
            "--dir",
            "/tmp/mtcd-public",
            "--ticket-key",
            "/tmp/mtcd-private/ticket.key",
            "--mirror-key",
            "/tmp/mtcd-private/mirror.pem",
            "--mirror-aws-kms-region",
            "us-east-1",
            "--ca-public",
            "/tmp/mtcd-public/ca.spki.pem",
            "--dev-mode",
        ])
        .unwrap();
        assert!(refusal(&mixed_sw_kms, &none).contains("conflicting signer options"));

        // 4. Zero and out-of-range (>60) timeouts rejected.
        for bad_timeout in ["0", "61", "999999999999"] {
            let bad_args = Args::try_parse_from([
                "activity-mtcd",
                "--dir",
                "/tmp/mtcd-public",
                "--ticket-key",
                "/tmp/mtcd-private/ticket.key",
                "--ca-trust-anchor-id",
                "54321.1001",
                "--mirror-trust-anchor-id",
                "54321.1002",
                "--mirror-signer-backend",
                "aws-kms",
                "--mirror-aws-kms-region",
                "us-east-1",
                "--mirror-aws-kms-key-id",
                "arn:aws:kms:us-east-1:111122223333:key/mirror",
                "--mirror-aws-kms-pinned-spki-sha256",
                &pin,
                "--mirror-aws-kms-timeout-secs",
                bad_timeout,
                "--ca-public",
                "/tmp/mtcd-public/ca.spki.pem",
            ])
            .unwrap();
            assert!(refusal(&bad_args, &none).contains("timeout_secs must be between 1 and 60"));
        }

        // 5. TOML `dev_mode = true` MUST NOT enable `allow_static_env_credentials` without CLI `--dev-mode`.
        let toml_dev_static = MirrorFileConfig::from_toml_str(&format!(
            r#"
dir = "/tmp/mtcd-public"
ticket_key = "/tmp/mtcd-private/ticket.key"
mirror_signer_backend = "aws-kms"
ca_public_keys = ["/tmp/mtcd-public/ca.spki.pem"]
dev_mode = true

[mirror_signer_aws_kms]
region = "us-east-1"
key_id = "arn:aws:kms:us-east-1:111122223333:key/mirror"
pinned_spki_sha256 = "{pin}"
allow_static_env_credentials = true
"#
        ))
        .unwrap();
        let empty_args = Args::try_parse_from(["activity-mtcd"]).unwrap();
        assert!(resolve_config(&empty_args, &toml_dev_static).is_err());

        // 6. Custom ca_bundle in production requires --allow-software-signer-in-production
        //    (blocks LocalStack/moto KMS emulators while AWS PrivateLink without ca_bundle passes).
        let custom_ca_prod = Args::try_parse_from([
            "activity-mtcd",
            "--dir",
            "/tmp/mtcd-public",
            "--ticket-key",
            "/tmp/mtcd-private/ticket.key",
            "--ca-trust-anchor-id",
            "54321.1001",
            "--mirror-trust-anchor-id",
            "54321.1002",
            "--mirror-signer-backend",
            "aws-kms",
            "--mirror-aws-kms-region",
            "us-east-1",
            "--mirror-aws-kms-key-id",
            "arn:aws:kms:us-east-1:111122223333:key/mirror",
            "--mirror-aws-kms-pinned-spki-sha256",
            &pin,
            "--mirror-aws-kms-ca-bundle",
            "/etc/mtcd/emulator-ca.pem",
            "--ca-public",
            "/tmp/mtcd-public/ca.spki.pem",
        ])
        .unwrap();
        assert!(refusal(&custom_ca_prod, &none).contains("--allow-software-signer-in-production"));

        // 7. Custom ca_bundle inside public --dir refused, and so is an unhardened --config.
        let tmp = tempfile::tempdir().unwrap();
        let pub_dir = tmp.path().join("public");
        let priv_dir = tmp.path().join("private");
        fs::create_dir_all(&pub_dir).unwrap();
        fs::create_dir_all(&priv_dir).unwrap();
        let cfg_file = tmp.path().join("mirror.toml");
        fs::write(&cfg_file, b"# test config\n").unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&cfg_file, fs::Permissions::from_mode(0o666)).unwrap();
        }
        let cfg_meta = fs::metadata(&cfg_file).unwrap();
        let bad_ca_bundle = pub_dir.join("ca.pem");
        fs::write(&bad_ca_bundle, b"pem").unwrap();

        let in_pub_args = Args::try_parse_from([
            "activity-mtcd",
            "--dir",
            pub_dir.to_str().unwrap(),
            "--ticket-key",
            priv_dir.join("ticket.key").to_str().unwrap(),
            "--ca-trust-anchor-id",
            "54321.1001",
            "--mirror-trust-anchor-id",
            "54321.1002",
            "--mirror-signer-backend",
            "aws-kms",
            "--mirror-aws-kms-region",
            "us-east-1",
            "--mirror-aws-kms-key-id",
            "arn:aws:kms:us-east-1:111122223333:key/mirror",
            "--mirror-aws-kms-pinned-spki-sha256",
            &pin,
            "--mirror-aws-kms-ca-bundle",
            bad_ca_bundle.to_str().unwrap(),
            "--allow-software-signer-in-production",
            "--ca-public",
            pub_dir.join("ca.spki.pem").to_str().unwrap(),
        ])
        .unwrap();
        let in_pub_resolved =
            resolve_config(&with_submit_mtls(in_pub_args), &MirrorFileConfig::default()).unwrap();
        assert!(ensure_all_private_files_outside_public_dir(&in_pub_resolved).is_err());

        // Any signer: only `--dev-mode` on the command line permits a config file that the
        // mirror user can change.
        let check =
            |dev_mode| validate_config_file_hardening(dev_mode, Some(&cfg_file), Some(&cfg_meta));
        assert!(check(false).is_err());
        assert!(check(true).is_ok());
        assert!(validate_config_file_hardening(false, None, None).is_ok());
    }
}
