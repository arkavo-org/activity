//! HTTPS front end: two routers and a TLS 1.3 server restricted to
//! post-quantum key exchange and ML-DSA certificates.
//!
//! - Submission (`--listen`, port 8701) under [`SUBMISSION_PREFIX`]:
//!   `POST add-checkpoint`, `POST add-entries`, `POST sign-subtree`.
//! - Monitoring (`--public-listen`, port 8700), read only, under both
//!   `/mtc/<sha256 hex of the origin>` and [`CA_LOG_PREFIX`]: `GET
//!   checkpoint` and `GET tile/...`, plus `GET landmarks` under
//!   [`CA_LOG_PREFIX`]. The mirror publishes no landmarks of its own, so
//!   that document is always the empty [`EMPTY_LANDMARKS`]. There is no
//!   endpoint to upload landmarks.

use std::io;
use std::sync::Arc;
use std::time::Duration;

use axum::Router;
use axum::body::Bytes;
use axum::error_handling::HandleErrorLayer;
use axum::extract::{DefaultBodyLimit, Path, State};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use http::header::{CACHE_CONTROL, CONTENT_TYPE};
use http::{HeaderMap, HeaderValue, StatusCode};
use rustls::crypto::{CryptoProvider, KeyProvider, aws_lc_rs};
use rustls::pki_types::pem::PemObject as _;
use rustls::pki_types::{CertificateDer, PrivateKeyDer};
use rustls::sign::SigningKey;
use rustls::{ServerConfig, SignatureScheme};
use tokio::net::TcpListener;
use tokio::sync::Semaphore;
use tokio_rustls::TlsAcceptor;
use tower::ServiceBuilder;
use tower::limit::ConcurrencyLimitLayer;
use tower::load_shed::LoadShedLayer;
use tower::timeout::TimeoutLayer;

use crate::mirror::{Mirror, Reply, TEXT_PLAIN};
use crate::{CA_LOG_PREFIX, EMPTY_LANDMARKS, SUBMISSION_PREFIX, origin_hash};

/// Largest `add-checkpoint` or `sign-subtree` body (from tlog-witness).
const WITNESS_BODY_LIMIT: usize = tlog_witness::MAX_REQUEST_BODY_SIZE;
/// Largest `add-entries` body: the header and one maximal package (256
/// entries of up to 64 KiB each and 63 proof hashes, just under 16.1 MiB).
/// The CA client sends one package per request; a larger body is refused
/// with `413`.
const ADD_ENTRIES_BODY_LIMIT: usize = 17 * 1024 * 1024;
/// Monitoring requests carry no body.
const MONITORING_BODY_LIMIT: usize = 0;
/// Concurrent submission requests. Submissions serialize on the mirror
/// state anyway; this only bounds queued work.
const SUBMISSION_CONCURRENCY: usize = 16;
/// Concurrent monitoring requests.
const MONITORING_CONCURRENCY: usize = 64;
/// Deadline for one submission request, body upload included.
const SUBMISSION_TIMEOUT: Duration = Duration::from_secs(60);
/// Deadline for one monitoring request.
const MONITORING_TIMEOUT: Duration = Duration::from_secs(10);
/// Open connections per listener.
pub const MAX_CONNECTIONS: usize = 128;
const TLS_HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);
const HEADER_READ_TIMEOUT: Duration = Duration::from_secs(10);
const MAX_HEADERS: usize = 32;
const MAX_BUF_SIZE: usize = 64 * 1024;
const ACCEPT_ERROR_BACKOFF: Duration = Duration::from_millis(100);

impl IntoResponse for Reply {
    fn into_response(self) -> Response {
        let mut response = (self.status, self.body).into_response();
        let headers = response.headers_mut();
        match self.content_type {
            Some(content_type) => {
                headers.insert(CONTENT_TYPE, HeaderValue::from_static(content_type));
            }
            None => {
                headers.remove(CONTENT_TYPE);
            }
        }
        response
    }
}

/// Router for the submission listener.
pub fn submission_router(mirror: Arc<Mirror>) -> Router {
    let witness = Router::new()
        .route(
            &format!("{SUBMISSION_PREFIX}/add-checkpoint"),
            post(add_checkpoint),
        )
        .route(
            &format!("{SUBMISSION_PREFIX}/sign-subtree"),
            post(sign_subtree),
        )
        .layer(DefaultBodyLimit::max(WITNESS_BODY_LIMIT));
    let entries = Router::new()
        .route(
            &format!("{SUBMISSION_PREFIX}/add-entries"),
            post(add_entries),
        )
        .layer(DefaultBodyLimit::max(ADD_ENTRIES_BODY_LIMIT));
    with_limits(
        witness.merge(entries).with_state(mirror),
        SUBMISSION_CONCURRENCY,
        SUBMISSION_TIMEOUT,
    )
}

/// Router for the monitoring listener.
pub fn monitoring_router(mirror: Arc<Mirror>) -> Router {
    let mut router = Router::new();
    for prefix in [format!("/mtc/{}", origin_hash()), CA_LOG_PREFIX.to_owned()] {
        router = router
            .route(&format!("{prefix}/checkpoint"), get(checkpoint))
            .route(&format!("{prefix}/tile/{{*path}}"), get(tile));
    }
    let router = router
        .route(&format!("{CA_LOG_PREFIX}/landmarks"), get(landmarks))
        .with_state(mirror)
        .layer(DefaultBodyLimit::max(MONITORING_BODY_LIMIT));
    with_limits(router, MONITORING_CONCURRENCY, MONITORING_TIMEOUT)
}

/// Adds load shedding, a concurrency cap and a per-request deadline.
fn with_limits(router: Router, concurrency: usize, timeout: Duration) -> Router {
    router.layer(
        ServiceBuilder::new()
            .layer(HandleErrorLayer::new(middleware_error))
            .layer(LoadShedLayer::new())
            .layer(ConcurrencyLimitLayer::new(concurrency))
            .layer(TimeoutLayer::new(timeout)),
    )
}

async fn middleware_error(error: tower::BoxError) -> Response {
    if error.is::<tower::timeout::error::Elapsed>() {
        (StatusCode::REQUEST_TIMEOUT, "request timed out\n").into_response()
    } else if error.is::<tower::load_shed::error::Overloaded>() {
        (StatusCode::SERVICE_UNAVAILABLE, "overloaded\n").into_response()
    } else {
        eprintln!("activity-mtcd: middleware error: {error}");
        (StatusCode::INTERNAL_SERVER_ERROR, "internal error\n").into_response()
    }
}

/// Runs a protocol call off the async runtime: it verifies ML-DSA
/// signatures and writes files with fsync.
async fn blocking(
    mirror: Arc<Mirror>,
    call: impl FnOnce(&Mirror) -> Reply + Send + 'static,
) -> Reply {
    tokio::task::spawn_blocking(move || call(&mirror))
        .await
        .unwrap_or_else(|e| {
            eprintln!("activity-mtcd: request task failed: {e}");
            Reply {
                status: StatusCode::INTERNAL_SERVER_ERROR,
                content_type: Some(TEXT_PLAIN),
                body: b"internal error\n".to_vec(),
            }
        })
}

async fn add_checkpoint(State(mirror): State<Arc<Mirror>>, body: Bytes) -> Reply {
    blocking(mirror, move |mirror| mirror.add_checkpoint(&body)).await
}

async fn sign_subtree(State(mirror): State<Arc<Mirror>>, body: Bytes) -> Reply {
    blocking(mirror, move |mirror| mirror.sign_subtree(&body)).await
}

async fn add_entries(
    State(mirror): State<Arc<Mirror>>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    let octet_stream = headers
        .get(CONTENT_TYPE)
        .and_then(|value| value.to_str().ok())
        .and_then(|value| value.split(';').next())
        .is_some_and(|value| {
            value
                .trim()
                .eq_ignore_ascii_case("application/octet-stream")
        });
    if !octet_stream {
        return (
            StatusCode::UNSUPPORTED_MEDIA_TYPE,
            "add-entries requires application/octet-stream\n",
        )
            .into_response();
    }
    blocking(mirror, move |mirror| mirror.add_entries(&body))
        .await
        .into_response()
}

async fn checkpoint(State(mirror): State<Arc<Mirror>>) -> Response {
    match mirror.published_checkpoint() {
        Ok(Some(note)) => (
            [
                (CONTENT_TYPE, HeaderValue::from_static(TEXT_PLAIN)),
                (CACHE_CONTROL, HeaderValue::from_static("public, max-age=5")),
            ],
            note,
        )
            .into_response(),
        Ok(None) => (StatusCode::NOT_FOUND, "no checkpoint yet\n").into_response(),
        Err(e) => {
            eprintln!("activity-mtcd: reading the checkpoint: {e}");
            (StatusCode::INTERNAL_SERVER_ERROR, "internal error\n").into_response()
        }
    }
}

async fn tile(State(mirror): State<Arc<Mirror>>, Path(path): Path<String>) -> Response {
    match mirror.tile(&format!("tile/{path}")) {
        Ok(Some(data)) => (
            [
                (
                    CONTENT_TYPE,
                    HeaderValue::from_static("application/octet-stream"),
                ),
                (
                    CACHE_CONTROL,
                    HeaderValue::from_static("public, max-age=31536000, immutable"),
                ),
            ],
            data,
        )
            .into_response(),
        Ok(None) => (StatusCode::NOT_FOUND, "no such tile\n").into_response(),
        Err(e) => {
            eprintln!("activity-mtcd: reading a tile: {e}");
            (StatusCode::INTERNAL_SERVER_ERROR, "internal error\n").into_response()
        }
    }
}

async fn landmarks() -> Response {
    (
        [(CONTENT_TYPE, HeaderValue::from_static(TEXT_PLAIN))],
        EMPTY_LANDMARKS,
    )
        .into_response()
}

/// TLS could not be configured.
#[derive(Debug, thiserror::Error)]
pub enum TlsError {
    /// The PEM files could not be parsed.
    #[error("TLS PEM: {0}")]
    Pem(#[from] rustls::pki_types::pem::Error),
    /// rustls refused the configuration.
    #[error("TLS configuration: {0}")]
    Rustls(#[from] rustls::Error),
}

/// Only PKCS#8 ML-DSA keys may sign handshakes.
#[derive(Debug)]
struct MlDsaKeyProvider;

impl KeyProvider for MlDsaKeyProvider {
    fn load_private_key(
        &self,
        key_der: PrivateKeyDer<'static>,
    ) -> Result<Arc<dyn SigningKey>, rustls::Error> {
        if !matches!(key_der, PrivateKeyDer::Pkcs8(_)) {
            return Err(rustls::Error::General(
                "only PKCS#8 ML-DSA private keys are allowed".into(),
            ));
        }
        let key = aws_lc_rs::default_provider()
            .key_provider
            .load_private_key(key_der)?;
        let schemes = [
            SignatureScheme::ML_DSA_44,
            SignatureScheme::ML_DSA_65,
            SignatureScheme::ML_DSA_87,
        ];
        if key.choose_scheme(&schemes).is_none() {
            return Err(rustls::Error::General(
                "non-ML-DSA TLS signing key rejected".into(),
            ));
        }
        Ok(key)
    }
}

/// The aws-lc-rs provider narrowed to TLS 1.3 suites, hybrid or pure
/// ML-KEM key exchange and ML-DSA signing keys. A client that can't do
/// post-quantum key exchange fails the handshake.
fn provider() -> CryptoProvider {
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
        key_provider: &MlDsaKeyProvider,
        ..aws_lc_rs::default_provider()
    }
}

/// Builds the server TLS configuration from a PEM certificate chain and a
/// PKCS#8 PEM ML-DSA key.
///
/// # Errors
///
/// Fails on malformed PEM or a key or configuration rustls refuses.
pub fn tls_config(cert_pem: &[u8], key_pem: &[u8]) -> Result<ServerConfig, TlsError> {
    let certs = CertificateDer::pem_slice_iter(cert_pem).collect::<Result<Vec<_>, _>>()?;
    let key = PrivateKeyDer::from_pem_slice(key_pem)?;
    let mut config = ServerConfig::builder_with_provider(Arc::new(provider()))
        .with_protocol_versions(&[&rustls::version::TLS13])?
        .with_no_client_auth()
        .with_single_cert(certs, key)?;
    config.alpn_protocols = vec![b"http/1.1".to_vec()];
    Ok(config)
}

/// Serves `router` over TLS on `listener`.
///
/// Each connection gets a TLS handshake deadline, a header read deadline
/// and header size limits; connections past [`MAX_CONNECTIONS`] are
/// dropped. Runs until the task is dropped.
pub async fn serve_tls(listener: TcpListener, tls: Arc<ServerConfig>, router: Router) {
    let acceptor = TlsAcceptor::from(tls);
    let permits = Arc::new(Semaphore::new(MAX_CONNECTIONS));
    loop {
        let stream = match listener.accept().await {
            Ok((stream, _)) => stream,
            Err(e) if is_per_connection_error(&e) => continue,
            Err(e) => {
                // Usually descriptor exhaustion: back off and retry.
                eprintln!("activity-mtcd: accept: {e}");
                tokio::time::sleep(ACCEPT_ERROR_BACKOFF).await;
                continue;
            }
        };
        let Ok(permit) = Arc::clone(&permits).try_acquire_owned() else {
            continue;
        };
        let acceptor = acceptor.clone();
        let service = hyper_util::service::TowerToHyperService::new(router.clone());
        tokio::spawn(async move {
            let _permit = permit;
            let Ok(Ok(tls)) =
                tokio::time::timeout(TLS_HANDSHAKE_TIMEOUT, acceptor.accept(stream)).await
            else {
                return;
            };
            let io = hyper_util::rt::TokioIo::new(tls);
            let mut builder = hyper::server::conn::http1::Builder::new();
            builder
                .timer(hyper_util::rt::TokioTimer::new())
                .header_read_timeout(HEADER_READ_TIMEOUT)
                .max_headers(MAX_HEADERS)
                .max_buf_size(MAX_BUF_SIZE);
            // Errors here are a single client's problem.
            let _ = builder.serve_connection(io, service).await;
        });
    }
}

/// Accept errors that concern one connection, not the listener.
fn is_per_connection_error(error: &io::Error) -> bool {
    matches!(
        error.kind(),
        io::ErrorKind::ConnectionAborted
            | io::ErrorKind::ConnectionReset
            | io::ErrorKind::Interrupted
    )
}
