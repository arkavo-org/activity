//! SHA-256 tlog mirror daemon (`activity-mtcd`).
//!
//! Cosigner names are fixed; keys are loaded through the role-bound,
//! non-exporting [`Signer`](activity_mtc::Signer) abstraction (`aws-lc-rs`
//! software, PKCS#11 HSM, or KMS-envelope), with `ticket.key` kept strictly
//! outside the public tile directory and multiple active/retiring CA verifying
//! keys supported for zero-downtime CA cosigner rotation.

use activity_mtc::keys::{MAX_PRIVATE_KEY_FILE_BYTES, extract_cert_spki_der, read_private_bytes};
use activity_mtc::{
    ConfigError, KeyError, KmsEnvelopeConfig, LOG_ORIGIN, MirrorError, MirrorFileConfig,
    MirrorHandle, MlDsaKey, MlDsaLevel, MlDsaPublicKey, Pkcs11Config, SignerBackend, SignerConfig,
    SignerError, SignerRole, check_private_dir_permissions, ensure_path_outside_dir, open_signer,
    require_distinct_spkis,
};
use axum::serve;
use axum_server::tls_rustls::RustlsConfig;
use clap::Parser;
use rustls::ServerConfig;
use rustls::SignatureScheme;
use rustls::crypto::{CryptoProvider, WebPkiSupportedAlgorithms, aws_lc_rs};
use rustls_pki_types::pem::PemObject;
use rustls_pki_types::{CertificateDer, PrivateKeyDer};
use std::fs::File;
use std::io::{self, ErrorKind, Read as _, Write};
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::sync::Arc;
use tokio::net::TcpListener;
use tracing_subscriber::EnvFilter;
use webpki::aws_lc_rs::{ML_DSA_44, ML_DSA_65, ML_DSA_87};

const DEFAULT_LISTEN: SocketAddr = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 8701);
const MAX_TLS_CERT_PEM_BYTES: u64 = 256 * 1024;

#[derive(Debug, thiserror::Error)]
enum StartupError {
    #[error(transparent)]
    Config(#[from] ConfigError),
    #[error(transparent)]
    Key(#[from] KeyError),
    #[error(transparent)]
    Signer(#[from] SignerError),
    #[error(transparent)]
    Mirror(#[from] MirrorError),
    #[error(transparent)]
    Io(#[from] io::Error),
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

    /// Log origin line. Cosigner names stay the fixed MTC OIDs.
    #[arg(long)]
    origin: Option<String>,

    /// Mirror cosigner backend (`software` | `pkcs11` | `kms-envelope`).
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

    /// Active/retiring CA verifying key SPKI PEM file (`PUBLIC KEY`, ML-DSA-44; repeatable).
    #[arg(long = "ca-public")]
    ca_public: Vec<PathBuf>,

    /// Optional log-operator ML-DSA-87 SPKI PEM (`PUBLIC KEY`) checked for key distinctness.
    #[arg(long)]
    log_operator_spki: Option<PathBuf>,

    /// Submission address. Without TLS material this is the only listener.
    #[arg(long)]
    listen: Option<SocketAddr>,

    /// Public tile address. Used only together with `--tls-cert` and `--tls-key`.
    #[arg(long)]
    public_listen: Option<SocketAddr>,

    /// TLS certificate chain PEM for both listeners.
    #[arg(long)]
    tls_cert: Option<PathBuf>,

    /// TLS private key PEM (`0600`, `O_NOFOLLOW`) for both listeners.
    #[arg(long)]
    tls_key: Option<PathBuf>,

    /// Explicit dev/test mode (loopback listeners only; permits local software/file signers).
    #[arg(long, num_args = 0..=1, default_missing_value = "true")]
    dev_mode: Option<bool>,

    /// Explicit production opt-in permitting local software/file signers outside `--dev-mode`.
    #[arg(
        long,
        alias = "allow-local-signer-in-production",
        num_args = 0..=1,
        default_missing_value = "true"
    )]
    allow_software_signer_in_production: Option<bool>,
}

#[derive(Debug)]
struct ResolvedConfig {
    dir: PathBuf,
    ticket_key_path: PathBuf,
    private_state_dir: Option<PathBuf>,
    origin: String,
    signer: SignerConfig,
    ca_public_paths: Vec<PathBuf>,
    log_operator_spki: Option<PathBuf>,
    listen: SocketAddr,
    tls: Option<TlsPaths>,
    dev_mode: bool,
    allow_software_signer_in_production: bool,
}

#[derive(Debug)]
struct TlsPaths {
    cert: PathBuf,
    key: PathBuf,
    public_listen: SocketAddr,
}

struct OpenedRuntime {
    handle: MirrorHandle,
    listen: SocketAddr,
    tls: Option<(Arc<ServerConfig>, SocketAddr)>,
}

static PQ_SIGNATURE_ALGORITHMS: WebPkiSupportedAlgorithms = WebPkiSupportedAlgorithms {
    all: &[ML_DSA_44, ML_DSA_65, ML_DSA_87],
    mapping: &[
        (SignatureScheme::ML_DSA_44, &[ML_DSA_44]),
        (SignatureScheme::ML_DSA_65, &[ML_DSA_65]),
        (SignatureScheme::ML_DSA_87, &[ML_DSA_87]),
    ],
};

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

    let file_cfg = match &args.config {
        Some(path) => MirrorFileConfig::load(path)?,
        None => MirrorFileConfig::default(),
    };
    let resolved = resolve_config(&args, &file_cfg)?;
    let opened = open_runtime(&resolved)?;

    let runtime = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()?;
    let router = opened.handle.router();
    match opened.tls {
        None => runtime.block_on(listen_plain(opened.listen, router))?,
        Some((tls_config, public)) => {
            runtime.block_on(listen_tls(opened.listen, public, router, tls_config))?;
        }
    }
    Ok(())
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

    let origin = args
        .origin
        .clone()
        .or_else(|| file_cfg.origin.clone())
        .unwrap_or_else(|| LOG_ORIGIN.to_owned());

    let dev_mode = args.dev_mode.or(file_cfg.dev_mode).unwrap_or(false);
    let allow_software_signer_in_production = args
        .allow_software_signer_in_production
        .or(file_cfg.allow_software_signer_in_production)
        .unwrap_or(false);

    let listen = args.listen.or(file_cfg.listen).unwrap_or(DEFAULT_LISTEN);
    let public_listen = args.public_listen.or(file_cfg.public_listen);
    let tls_cert = args.tls_cert.clone().or_else(|| file_cfg.tls_cert.clone());
    let tls_key = args.tls_key.clone().or_else(|| file_cfg.tls_key.clone());

    let tls = match (tls_cert, tls_key, public_listen) {
        (None, None, None) => None,
        (Some(cert), Some(key), Some(public_listen)) => Some(TlsPaths {
            cert,
            key,
            public_listen,
        }),
        (None, None, Some(_)) => {
            return Err(StartupError::Validation(
                "public listen requires tls certificate and key",
            ));
        }
        _ => {
            return Err(StartupError::Validation(
                "tls certificate, key, and public listen must be set together",
            ));
        }
    };

    if dev_mode
        && (!listen.ip().is_loopback()
            || tls
                .as_ref()
                .is_some_and(|t| !t.public_listen.ip().is_loopback()))
    {
        return Err(StartupError::Validation(
            "--dev-mode requires loopback listen addresses",
        ));
    }

    let signer = resolve_signer_config(args, file_cfg)?;
    if signer.requires_production_opt_in() && !dev_mode && !allow_software_signer_in_production {
        return Err(StartupError::Validation(
            "local-disk signer (software or passphrase/KEK-file kms-envelope) is refused outside explicit --dev-mode unless --allow-software-signer-in-production is set; use pkcs11 or kms-envelope with kms_command in production",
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

    Ok(ResolvedConfig {
        dir,
        ticket_key_path,
        private_state_dir,
        origin,
        signer,
        ca_public_paths,
        log_operator_spki,
        listen,
        tls,
        dev_mode,
        allow_software_signer_in_production,
    })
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

fn resolve_signer_config(
    args: &Args,
    file_cfg: &MirrorFileConfig,
) -> Result<SignerConfig, StartupError> {
    let backend = match &args.mirror_signer_backend {
        Some(raw) => SignerBackend::parse(raw).ok_or(StartupError::Validation(
            "--mirror-signer-backend must be one of: software, pkcs11, kms-envelope",
        ))?,
        None => file_cfg.mirror_signer_backend.unwrap_or_default(),
    };

    match backend {
        SignerBackend::Software => {
            if has_envelope_flags(args, file_cfg) || has_pkcs11_flags(args, file_cfg) {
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
            if has_software_flags(args, file_cfg) || has_pkcs11_flags(args, file_cfg) {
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
            if has_software_flags(args, file_cfg) || has_envelope_flags(args, file_cfg) {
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
    }
    if let Some(tls) = &resolved.tls {
        ensure_path_outside_dir(dir, &tls.key)?;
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

    let mirror_signer = open_signer(SignerRole::MirrorCosigner, &resolved.signer)?;
    let ca_keys = load_ca_keys(&resolved.ca_public_paths)?;
    let log_operator_key = match &resolved.log_operator_spki {
        Some(path) => Some(load_log_operator_key(path)?),
        None => None,
    };

    let tls_loaded = match &resolved.tls {
        Some(paths) => {
            let (server_cfg, leaf_spki) = load_tls(&paths.cert, &paths.key)?;
            Some((server_cfg, paths.public_listen, leaf_spki))
        }
        None => None,
    };

    // Enforce pairwise SPKI distinctness across all configured keys at startup:
    // mirror cosigner, all CA verifying keys, optional log-operator, and TLS leaf.
    let mirror_spki = mirror_signer.public_key().spki_der();
    let ca_spkis: Vec<(String, Vec<u8>)> = ca_keys
        .iter()
        .enumerate()
        .map(|(i, key)| (format!("ca-cosigner[{i}]"), key.spki_der()))
        .collect();
    let log_op_spki = log_operator_key.as_ref().map(MlDsaPublicKey::spki_der);

    let mut spki_checks: Vec<(&str, &[u8])> = Vec::with_capacity(3 + ca_spkis.len());
    spki_checks.push(("mirror-cosigner", mirror_spki.as_slice()));
    for (label, spki) in &ca_spkis {
        spki_checks.push((label.as_str(), spki.as_slice()));
    }
    if let Some(spki) = &log_op_spki {
        spki_checks.push(("log-operator", spki.as_slice()));
    }
    if let Some((_, _, leaf_spki)) = &tls_loaded {
        spki_checks.push(("tls-leaf", leaf_spki.as_slice()));
    }
    require_distinct_spkis(spki_checks)?;

    let handle = MirrorHandle::open(
        &resolved.dir,
        &resolved.ticket_key_path,
        &resolved.origin,
        mirror_signer,
        ca_keys,
    )?;

    Ok(OpenedRuntime {
        handle,
        listen: resolved.listen,
        tls: tls_loaded.map(|(cfg, addr, _)| (cfg, addr)),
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

async fn listen_plain(addr: SocketAddr, router: axum::Router) -> io::Result<()> {
    let listener = TcpListener::bind(addr).await?;
    serve(listener, router).await
}

async fn listen_tls(
    submit: SocketAddr,
    public: SocketAddr,
    router: axum::Router,
    config: Arc<ServerConfig>,
) -> io::Result<()> {
    let tls = RustlsConfig::from_config(config);
    let submit_router = router.clone();
    let submit_tls = tls.clone();
    let submit_task = tokio::spawn(async move {
        axum_server::bind_rustls(submit, submit_tls)
            .serve(submit_router.into_make_service())
            .await
    });
    let public_task = tokio::spawn(async move {
        axum_server::bind_rustls(public, tls)
            .serve(router.into_make_service())
            .await
    });
    tokio::select! {
        result = submit_task => result.map_err(io::Error::other)?,
        result = public_task => result.map_err(io::Error::other)?,
    }
}

fn load_tls(
    cert_path: &Path,
    key_path: &Path,
) -> Result<(Arc<ServerConfig>, Vec<u8>), StartupError> {
    if rustls::crypto::CryptoProvider::get_default().is_none() {
        let _ = aws_lc_rs::default_provider().install_default();
    }
    let mut cert_pem = Vec::new();
    File::open(cert_path)?
        .take(MAX_TLS_CERT_PEM_BYTES.saturating_add(1))
        .read_to_end(&mut cert_pem)?;
    if cert_pem.len() as u64 > MAX_TLS_CERT_PEM_BYTES {
        return Err(
            io::Error::new(ErrorKind::InvalidData, "tls certificate file too large").into(),
        );
    }
    // Enforce strict 0600 + O_NOFOLLOW on TLS private key file.
    let key_pem = read_private_bytes(key_path, MAX_PRIVATE_KEY_FILE_BYTES)?;
    let certs = CertificateDer::pem_slice_iter(&cert_pem)
        .collect::<Result<Vec<_>, _>>()
        .map_err(|err| io::Error::new(ErrorKind::InvalidData, err.to_string()))?;
    if certs.is_empty() {
        return Err(io::Error::new(ErrorKind::InvalidData, "tls certificate").into());
    }
    let leaf_spki = extract_cert_spki_der(certs[0].as_ref())?;
    let key = PrivateKeyDer::from_pem_slice(&key_pem)
        .map_err(|err| io::Error::new(ErrorKind::InvalidData, err.to_string()))?;
    // If the TLS private key is ML-DSA PKCS#8, verify it matches the leaf cert SPKI.
    if let PrivateKeyDer::Pkcs8(pkcs8) = &key
        && let Ok(ml_dsa_key) = MlDsaKey::from_pkcs8_der_any(pkcs8.secret_pkcs8_der())
        && ml_dsa_key.public_key().spki_der() != leaf_spki
    {
        return Err(StartupError::Validation(
            "tls private key does not match tls leaf certificate SPKI",
        ));
    }
    let provider = Arc::new(pq_provider());
    let builder = ServerConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13])
        .map_err(io::Error::other)?;
    let mut config = builder
        .with_no_client_auth()
        .with_single_cert(certs, key)
        .map_err(io::Error::other)?;
    config.alpn_protocols = vec![b"http/1.1".to_vec()];
    Ok((Arc::new(config), leaf_spki))
}

fn pq_provider() -> CryptoProvider {
    let base = aws_lc_rs::default_provider();
    CryptoProvider {
        cipher_suites: vec![
            aws_lc_rs::cipher_suite::TLS13_AES_256_GCM_SHA384,
            aws_lc_rs::cipher_suite::TLS13_AES_128_GCM_SHA256,
            aws_lc_rs::cipher_suite::TLS13_CHACHA20_POLY1305_SHA256,
        ],
        kx_groups: vec![
            aws_lc_rs::kx_group::X25519MLKEM768,
            aws_lc_rs::kx_group::MLKEM1024,
        ],
        signature_verification_algorithms: PQ_SIGNATURE_ALGORITHMS,
        ..base
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
mod tests {
    use super::*;
    use activity_mtc::keys::{pem_encode, write_private_file};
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
        // Minimal canonical DER X.509 v3 Certificate whose TBSCertificate carries
        // `key.public_key().spki_der()` and a dummy signatureValue (used only to
        // test SPKI extraction & pairwise distinctness without rcgen).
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
        let mut tbs_inner = Vec::new();
        // [0] EXPLICIT Version v3 (INTEGER 2)
        tbs_inner.extend_from_slice(&der_tlv(0xA0, &[0x02, 0x01, 0x02]));
        // serialNumber = 1
        tbs_inner.extend_from_slice(&[0x02, 0x01, 0x01]);
        // signature AlgorithmIdentifier
        tbs_inner.extend_from_slice(&alg_id);
        // issuer = empty SEQUENCE
        tbs_inner.extend_from_slice(&[0x30, 0x00]);
        // validity = empty SEQUENCE
        tbs_inner.extend_from_slice(&[0x30, 0x00]);
        // subject = empty SEQUENCE
        tbs_inner.extend_from_slice(&[0x30, 0x00]);
        // subjectPublicKeyInfo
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

    #[test]
    fn refuses_software_signer_without_dev_mode_or_production_opt_in() {
        let args = Args::try_parse_from([
            "activity-mtcd",
            "--dir",
            "/tmp/mtcd-public",
            "--ticket-key",
            "/tmp/mtcd-private/ticket.key",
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

        // Explicit --dev-mode on loopback permits software signer.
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

        // Explicit --allow-software-signer-in-production (and its alias
        // --allow-local-signer-in-production) permits software signer on non-loopback.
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
                "--mirror-key",
                "/tmp/mtcd-private/mirror.pem",
                "--ca-public",
                "/tmp/mtcd-public/ca.spki.pem",
                "--listen",
                "0.0.0.0:8701",
                opt_flag,
            ])
            .unwrap();
            resolve_config(&opt_in, &MirrorFileConfig::default()).unwrap();
        }

        // CLI `--dev-mode=false` overrides TOML `dev_mode = true`.
        let toml_dev = MirrorFileConfig::from_toml_str(
            r#"
dir = "/tmp/mtcd-public"
ticket_key = "/tmp/mtcd-private/ticket.key"
mirror_key = "/tmp/mtcd-private/mirror.pem"
ca_public_keys = ["/tmp/mtcd-public/ca.spki.pem"]
dev_mode = true
"#,
        )
        .unwrap();
        let override_off = Args::try_parse_from(["activity-mtcd", "--dev-mode=false"]).unwrap();
        assert!(resolve_config(&override_off, &toml_dev).is_err());

        // Cross-backend conflicting flags are rejected.
        let conflicting = Args::try_parse_from([
            "activity-mtcd",
            "--dir",
            "/tmp/mtcd-public",
            "--ticket-key",
            "/tmp/mtcd-private/ticket.key",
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
        assert!(resolve_config(&conflicting, &MirrorFileConfig::default()).is_err());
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

        // Local passphrase-file kms-envelope on 0.0.0.0 is refused without opt-in (M1).
        let toml_local_pass = format!(
            r#"
dir = "{}"
private_state_dir = "{}"
mirror_signer_backend = "kms-envelope"
ca_public_keys = ["{}", "{}"]
log_operator_spki = "{}"
listen = "0.0.0.0:8701"

[mirror_signer_envelope]
envelope_path = "{}"
passphrase_file = "{}"
"#,
            public_dir.display(),
            private_dir.display(),
            ca_a_path.display(),
            ca_b_path.display(),
            log_op_path.display(),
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
mirror_signer_backend = "kms-envelope"
ca_public_keys = ["{}", "{}"]
log_operator_spki = "{}"
listen = "0.0.0.0:8701"

[mirror_signer_envelope]
envelope_path = "{}"
kms_command = "/bin/sh"
kms_args = ["-c", "printf '%s' '{}'"]
kms_base64_output = true
"#,
                public_dir.display(),
                private_dir.display(),
                ca_a_path.display(),
                ca_b_path.display(),
                log_op_path.display(),
                kms_env_path.display(),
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
    fn startup_enforces_pairwise_spki_distinctness_across_all_keys_and_tls() {
        let dir = tempfile::tempdir().unwrap();
        let public_dir = dir.path().join("public");
        let private_dir = dir.path().join("private");
        create_private_dir(&private_dir);

        let mirror_key = MlDsaKey::generate(MlDsaLevel::L44).unwrap();
        let ca_a = MlDsaKey::generate(MlDsaLevel::L44).unwrap();
        let log_op = MlDsaKey::generate(MlDsaLevel::L87).unwrap();
        let tls_key = MlDsaKey::generate(MlDsaLevel::L65).unwrap();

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

        // TLS key reusing log-operator key -> SharedSpki.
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
            "--public-listen",
            "127.0.0.1:8700",
            "--tls-cert",
            tls_cert_reused.to_str().unwrap(),
            "--tls-key",
            tls_key_reused.to_str().unwrap(),
            "--dev-mode",
        ])
        .unwrap();
        let resolved = resolve_config(&args_tls_reuse, &MirrorFileConfig::default()).unwrap();
        assert!(matches!(
            open_runtime(&resolved),
            Err(StartupError::Signer(SignerError::SharedSpki { .. }))
        ));

        // Distinct TLS key (0600) succeeds.
        let tls_cert_ok = dir.path().join("tls-ok.cert.pem");
        let tls_key_ok = private_dir.join("tls-ok.key.pem");
        tls_key.write_pem_file(&tls_key_ok).unwrap();
        write_minimal_self_signed_ml_dsa_cert_pem(&tls_cert_ok, &tls_key);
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
            "--tls-cert",
            tls_cert_ok.to_str().unwrap(),
            "--tls-key",
            tls_key_ok.to_str().unwrap(),
            "--dev-mode",
        ])
        .unwrap();
        let resolved = resolve_config(&args_ok, &MirrorFileConfig::default()).unwrap();
        open_runtime(&resolved).unwrap();

        // Loose permissions or symlink on TLS private key -> refused.
        #[cfg(unix)]
        {
            use std::os::unix::fs::{PermissionsExt, symlink};
            fs::set_permissions(&tls_key_ok, fs::Permissions::from_mode(0o644)).unwrap();
            assert!(matches!(
                open_runtime(&resolved),
                Err(StartupError::Key(KeyError::Permissions(_)))
            ));
            fs::set_permissions(&tls_key_ok, fs::Permissions::from_mode(0o600)).unwrap();
            let tls_key_link = private_dir.join("tls-ok.link.pem");
            symlink(&tls_key_ok, &tls_key_link).unwrap();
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
                "--tls-cert",
                tls_cert_ok.to_str().unwrap(),
                "--tls-key",
                tls_key_link.to_str().unwrap(),
                "--dev-mode",
            ])
            .unwrap();
            let resolved_link =
                resolve_config(&args_tls_link, &MirrorFileConfig::default()).unwrap();
            assert!(matches!(
                open_runtime(&resolved_link),
                Err(StartupError::Key(KeyError::Permissions(_)))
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

        // --mirror-key inside --dir -> refused (M3).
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

        // --tls-key inside --dir -> refused (M3).
        let tls_key = MlDsaKey::generate(MlDsaLevel::L65).unwrap();
        let in_dir_tls_key = public_dir.join("tls.key.pem");
        let tls_cert = dir.path().join("tls.cert.pem");
        tls_key.write_pem_file(&in_dir_tls_key).unwrap();
        write_minimal_self_signed_ml_dsa_cert_pem(&tls_cert, &tls_key);
        let args_tls_in_dir = Args::try_parse_from([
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
            "--tls-cert",
            tls_cert.to_str().unwrap(),
            "--tls-key",
            in_dir_tls_key.to_str().unwrap(),
            "--dev-mode",
        ])
        .unwrap();
        let resolved = resolve_config(&args_tls_in_dir, &MirrorFileConfig::default()).unwrap();
        assert!(matches!(
            open_runtime(&resolved),
            Err(StartupError::Mirror(MirrorError::PrivateFileInPublicDir(_)))
        ));

        // --mirror-envelope, --mirror-passphrase-file, --mirror-kek-file, and
        // --mirror-pkcs11-pin-file inside --dir -> all refused (M3).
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
            let parsed = Args::try_parse_from(args_vec).unwrap();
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
}
