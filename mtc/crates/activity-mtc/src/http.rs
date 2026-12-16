//! Split HTTP routers and hardened PQ-TLS / HTTP/1.1 servers.
//!
//! - [`submission_router`] (`--listen`): `POST /mtc/mirror/add-checkpoint`,
//!   `POST /mtc/mirror/add-entries`, `POST /mtc/mirror/sign-subtree`,
//!   `POST /mtc/mirror/landmarks`.
//! - [`public_router`] (`--public-listen`): read-only `GET` routes under the
//!   configured `/mtc/ca/<ca_id>/<log_number>/*` and `/mtc/{origin_hash}/*`
//!   prefixes. Never exposes `POST /mtc/mirror/*`.
//! - [`admin_router`] (optional `--admin-listen`): `GET /healthz`,
//!   `GET /readyz`, `GET /metrics`.
//!
//! [`serve_tls_until`] and [`serve_http_until`] enforce bounded concurrent
//! connections via a [`Semaphore`], TLS handshake timeout, HTTP/1.1 header
//! read timeout, header/buffer caps, and graceful connection drain on shutdown.

use crate::landmarks::MAX_LANDMARKS_COSE_BYTES;
use crate::metrics::PROMETHEUS_CONTENT_TYPE;
use crate::mirror::{
    AddCheckpoint, AddEntries, MAX_ENTRIES_BODY, MirrorHandle, SignSubtree, UpdateLandmarks,
};
use axum::Router;
use axum::body::{Body, Bytes};
use axum::error_handling::HandleErrorLayer;
use axum::extract::{DefaultBodyLimit, Path, State};
use axum::http::{HeaderMap, HeaderValue, StatusCode, header};
use axum::response::Response;
use axum::routing::{get, post};
use flate2::read::MultiGzDecoder;
use rustls::ServerConfig;
use serde::Serialize;
use std::borrow::Cow;
use std::future::Future;
use std::io::{self, Read as _};
use std::sync::Arc;
use std::time::Duration;
use tlog_mirror::MIRROR_INFO_CONTENT_TYPE;
use tlog_witness::CONTENT_TYPE_TLOG_SIZE;
use tokio::net::TcpListener;
use tokio::sync::Semaphore;
use tokio_rustls::TlsAcceptor;
use tower::ServiceBuilder;
use tower::limit::GlobalConcurrencyLimitLayer;
use tower::load_shed::LoadShedLayer;
use tower::timeout::TimeoutLayer;

const PLAIN: &str = "text/plain; charset=utf-8";
const JSON_TYPE: &str = "application/json";
const SHORT_CACHE: &str = "public, max-age=5";
const NO_STORE: &str = "no-store";
const TILE_TYPE: &str = "application/octet-stream";
const TILE_CACHE: &str = "public, max-age=31536000, immutable";

const WITNESS_BODY_LIMIT: usize = tlog_witness::MAX_REQUEST_BODY_SIZE;
const PUBLIC_BODY_LIMIT: usize = 0;
const ADMIN_BODY_LIMIT: usize = 0;

/// Maximum concurrent TCP/TLS connections on the submission listener.
pub const MAX_SUBMIT_CONNECTIONS: usize = 64;
/// Maximum concurrent TCP/TLS connections on the public tile listener.
pub const MAX_PUBLIC_CONNECTIONS: usize = 128;
/// Maximum concurrent HTTP connections on the optional admin listener.
pub const MAX_ADMIN_CONNECTIONS: usize = 32;

const SUBMISSION_CONCURRENCY: usize = 16;
const PUBLIC_CONCURRENCY: usize = 64;
const SUBMISSION_TIMEOUT: Duration = Duration::from_secs(60);
const PUBLIC_TIMEOUT: Duration = Duration::from_secs(10);
const ADMIN_TIMEOUT: Duration = Duration::from_secs(10);

const TLS_HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);
const HTTP1_HEADER_READ_TIMEOUT: Duration = Duration::from_secs(10);
const MAX_CONNECTION_LIFETIME: Duration = Duration::from_secs(300);
const HTTP1_MAX_HEADERS: usize = 32;
const HTTP1_MAX_BUF_SIZE: usize = 64 * 1024;
const ACCEPT_BACKOFF_INITIAL: Duration = Duration::from_millis(5);
const ACCEPT_BACKOFF_MAX: Duration = Duration::from_secs(1);
const ACCEPT_WARN_INTERVAL: Duration = Duration::from_secs(5);

#[derive(Clone)]
struct BoundedState {
    handle: MirrorHandle,
    blocking_permits: Arc<Semaphore>,
}

/// Submission-only router (`POST /mtc/mirror/*`).
pub fn submission_router(handle: MirrorHandle) -> Router {
    let metrics_handle = handle.clone();
    let state = BoundedState {
        handle,
        blocking_permits: Arc::new(Semaphore::new(SUBMISSION_CONCURRENCY)),
    };
    let witness = Router::new()
        .route("/mtc/mirror/add-checkpoint", post(add_checkpoint))
        .route("/mtc/mirror/sign-subtree", post(sign_subtree))
        .layer(DefaultBodyLimit::max(WITNESS_BODY_LIMIT));
    let entries = Router::new()
        .route("/mtc/mirror/add-entries", post(add_entries))
        .layer(DefaultBodyLimit::max(MAX_ENTRIES_BODY));
    let landmarks = Router::new()
        .route("/mtc/mirror/landmarks", post(post_landmarks))
        .layer(DefaultBodyLimit::max(MAX_LANDMARKS_COSE_BYTES));
    with_limits(
        witness.merge(entries).merge(landmarks).with_state(state),
        SUBMISSION_CONCURRENCY,
        SUBMISSION_TIMEOUT,
        Some(metrics_handle),
    )
}

/// Public read-only router (`GET` checkpoint, landmarks, and tiles).
///
/// Routes are dynamically derived from `handle.identity()` using the exact
/// configured CA prefix and SHA-256 origin hash so non-matching paths
/// (including `POST /mtc/mirror/*`) always return `404 Not Found`.
pub fn public_router(handle: MirrorHandle) -> Router {
    let ca_prefix = handle.identity().ca_log_prefix();
    let origin_prefix = handle.identity().origin_log_prefix();
    let state = BoundedState {
        handle,
        blocking_permits: Arc::new(Semaphore::new(PUBLIC_CONCURRENCY)),
    };

    let mut router = Router::new();
    for prefix in [ca_prefix.as_str(), origin_prefix.as_str()] {
        router = router
            .route(&format!("{prefix}/checkpoint"), get(checkpoint))
            .route(&format!("{prefix}/tile/{{*tile_path}}"), get(tile));
    }
    let router = router
        .route(&format!("{ca_prefix}/landmarks"), get(landmarks))
        .layer(DefaultBodyLimit::max(PUBLIC_BODY_LIMIT))
        .with_state(state);
    with_limits(router, PUBLIC_CONCURRENCY, PUBLIC_TIMEOUT, None)
}

/// Optional loopback/admin operational router (`GET /healthz`, `/readyz`, `/metrics`).
pub fn admin_router(handle: MirrorHandle) -> Router {
    let router = Router::new()
        .route("/healthz", get(healthz))
        .route("/readyz", get(readyz))
        .route("/metrics", get(metrics_text))
        .layer(DefaultBodyLimit::max(ADMIN_BODY_LIMIT))
        .with_state(handle);
    with_limits(router, MAX_ADMIN_CONNECTIONS, ADMIN_TIMEOUT, None)
}

fn with_limits(
    router: Router,
    concurrency: usize,
    timeout: Duration,
    submission_handle: Option<MirrorHandle>,
) -> Router {
    router.layer(
        ServiceBuilder::new()
            .layer(HandleErrorLayer::new(move |error| {
                middleware_error(error, submission_handle.clone())
            }))
            .layer(LoadShedLayer::new())
            .layer(GlobalConcurrencyLimitLayer::new(concurrency))
            .layer(TimeoutLayer::new(timeout)),
    )
}

async fn middleware_error(
    error: tower::BoxError,
    submission_handle: Option<MirrorHandle>,
) -> Response {
    if error.is::<tower::timeout::error::Elapsed>() {
        if let Some(handle) = submission_handle {
            handle
                .metrics()
                .record_submission("middleware", StatusCode::GATEWAY_TIMEOUT.as_u16());
            handle
                .metrics()
                .record_rejected_transition("middleware", "timeout");
        }
        empty(StatusCode::GATEWAY_TIMEOUT)
    } else if error.is::<tower::load_shed::error::Overloaded>() {
        if let Some(handle) = submission_handle {
            handle
                .metrics()
                .record_submission("middleware", StatusCode::SERVICE_UNAVAILABLE.as_u16());
            handle
                .metrics()
                .record_rejected_transition("middleware", "overloaded");
        }
        service_unavailable()
    } else {
        tracing::error!("http middleware error: {error}");
        if let Some(handle) = submission_handle {
            handle
                .metrics()
                .record_submission("middleware", StatusCode::INTERNAL_SERVER_ERROR.as_u16());
            handle
                .metrics()
                .record_rejected_transition("middleware", "internal");
        }
        empty(StatusCode::INTERNAL_SERVER_ERROR)
    }
}

fn service_unavailable() -> Response {
    let mut resp = empty(StatusCode::SERVICE_UNAVAILABLE);
    insert(&mut resp, header::RETRY_AFTER, "1");
    resp
}

/// Serves `router` over PQ-TLS 1.3 on `listener` with a hard concurrent
/// connection cap, TLS handshake timeout, HTTP/1.1 header read timeout, and
/// bounded graceful connection drain when `shutdown` resolves.
///
/// # Errors
/// Returns an I/O error only if `listener.accept` fails with a fatal
/// listener-invalidating error.
pub async fn serve_tls_until<F>(
    listener: TcpListener,
    tls: Arc<ServerConfig>,
    router: Router,
    max_connections: usize,
    drain_timeout: Duration,
    shutdown: F,
) -> io::Result<()>
where
    F: Future<Output = ()>,
{
    let acceptor = TlsAcceptor::from(tls);
    let permits = Arc::new(Semaphore::new(max_connections));
    let mut connections = tokio::task::JoinSet::new();
    let (shutdown_tx, shutdown_rx) = tokio::sync::watch::channel(false);
    let mut shutdown = std::pin::pin!(shutdown);
    let mut accept_backoff = ACCEPT_BACKOFF_INITIAL;
    let mut last_accept_warn: Option<tokio::time::Instant> = None;
    let mut suppressed_accept_errors: u64 = 0;

    loop {
        let stream = tokio::select! {
            biased;
            () = &mut shutdown => break,
            Some(joined) = connections.join_next(), if !connections.is_empty() => {
                log_connection_join(joined);
                continue;
            }
            accepted = listener.accept() => match accepted {
                Ok((stream, _)) => {
                    accept_backoff = ACCEPT_BACKOFF_INITIAL;
                    stream
                }
                Err(err) if is_fatal_accept_error(&err) => {
                    drop(listener);
                    shutdown_connections(&shutdown_tx, &mut connections, drain_timeout).await;
                    return Err(err);
                }
                Err(err) if is_connection_accept_error(&err) => continue,
                Err(err) => {
                    log_accept_backoff(
                        &err,
                        &mut last_accept_warn,
                        &mut suppressed_accept_errors,
                        accept_backoff,
                    );
                    let delay = accept_backoff;
                    accept_backoff = accept_backoff.saturating_mul(2).min(ACCEPT_BACKOFF_MAX);
                    tokio::select! {
                        biased;
                        () = &mut shutdown => break,
                        () = tokio::time::sleep(delay) => continue,
                    }
                }
            },
        };
        let Ok(permit) = Arc::clone(&permits).try_acquire_owned() else {
            drop(stream);
            continue;
        };
        let acceptor = acceptor.clone();
        let router = router.clone();
        let mut conn_shutdown = shutdown_rx.clone();
        connections.spawn(async move {
            let _permit = permit;
            let tls_stream = tokio::select! {
                biased;
                () = wait_shutdown(&mut conn_shutdown) => return,
                accepted = tokio::time::timeout(TLS_HANDSHAKE_TIMEOUT, acceptor.accept(stream)) => {
                    let Ok(Ok(tls_stream)) = accepted else {
                        return;
                    };
                    tls_stream
                }
            };
            serve_http1_connection(tls_stream, router, &mut conn_shutdown, drain_timeout).await;
        });
    }
    drop(listener);
    shutdown_connections(&shutdown_tx, &mut connections, drain_timeout).await;
    Ok(())
}

/// Serves plain HTTP/1.1 on `listener` (for loopback `--admin-listen` or
/// `--dev-mode` loopback listeners) with bounded concurrency, header read
/// timeout, and graceful drain when `shutdown` resolves.
///
/// # Errors
/// Returns an I/O error only if `listener.accept` fails with a fatal
/// listener-invalidating error.
pub async fn serve_http_until<F>(
    listener: TcpListener,
    router: Router,
    max_connections: usize,
    drain_timeout: Duration,
    shutdown: F,
) -> io::Result<()>
where
    F: Future<Output = ()>,
{
    let permits = Arc::new(Semaphore::new(max_connections));
    let mut connections = tokio::task::JoinSet::new();
    let (shutdown_tx, shutdown_rx) = tokio::sync::watch::channel(false);
    let mut shutdown = std::pin::pin!(shutdown);
    let mut accept_backoff = ACCEPT_BACKOFF_INITIAL;
    let mut last_accept_warn: Option<tokio::time::Instant> = None;
    let mut suppressed_accept_errors: u64 = 0;

    loop {
        let stream = tokio::select! {
            biased;
            () = &mut shutdown => break,
            Some(joined) = connections.join_next(), if !connections.is_empty() => {
                log_connection_join(joined);
                continue;
            }
            accepted = listener.accept() => match accepted {
                Ok((stream, _)) => {
                    accept_backoff = ACCEPT_BACKOFF_INITIAL;
                    stream
                }
                Err(err) if is_fatal_accept_error(&err) => {
                    drop(listener);
                    shutdown_connections(&shutdown_tx, &mut connections, drain_timeout).await;
                    return Err(err);
                }
                Err(err) if is_connection_accept_error(&err) => continue,
                Err(err) => {
                    log_accept_backoff(
                        &err,
                        &mut last_accept_warn,
                        &mut suppressed_accept_errors,
                        accept_backoff,
                    );
                    let delay = accept_backoff;
                    accept_backoff = accept_backoff.saturating_mul(2).min(ACCEPT_BACKOFF_MAX);
                    tokio::select! {
                        biased;
                        () = &mut shutdown => break,
                        () = tokio::time::sleep(delay) => continue,
                    }
                }
            },
        };
        let Ok(permit) = Arc::clone(&permits).try_acquire_owned() else {
            drop(stream);
            continue;
        };
        let router = router.clone();
        let mut conn_shutdown = shutdown_rx.clone();
        connections.spawn(async move {
            let _permit = permit;
            serve_http1_connection(stream, router, &mut conn_shutdown, drain_timeout).await;
        });
    }
    drop(listener);
    shutdown_connections(&shutdown_tx, &mut connections, drain_timeout).await;
    Ok(())
}

async fn serve_http1_connection<S>(
    stream: S,
    router: Router,
    conn_shutdown: &mut tokio::sync::watch::Receiver<bool>,
    drain_timeout: Duration,
) where
    S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send + 'static,
{
    let io = hyper_util::rt::TokioIo::new(stream);
    let service = hyper_util::service::TowerToHyperService::new(router);
    let mut builder = hyper::server::conn::http1::Builder::new();
    builder
        .timer(hyper_util::rt::TokioTimer::new())
        .header_read_timeout(HTTP1_HEADER_READ_TIMEOUT)
        .keep_alive(true)
        .max_headers(HTTP1_MAX_HEADERS)
        .max_buf_size(HTTP1_MAX_BUF_SIZE);
    let mut conn = std::pin::pin!(builder.serve_connection(io, service));
    let lifetime = tokio::time::sleep(MAX_CONNECTION_LIFETIME);
    tokio::pin!(lifetime);
    tokio::select! {
        biased;
        () = wait_shutdown(conn_shutdown) => {
            conn.as_mut().graceful_shutdown();
            let _ = tokio::time::timeout(drain_timeout, conn.as_mut()).await;
        }
        () = &mut lifetime => {
            conn.as_mut().graceful_shutdown();
            let _ = tokio::time::timeout(
                drain_timeout.min(HTTP1_HEADER_READ_TIMEOUT),
                conn.as_mut(),
            )
            .await;
        }
        _ = conn.as_mut() => {}
    }
}

async fn wait_shutdown(rx: &mut tokio::sync::watch::Receiver<bool>) {
    let _ = rx.wait_for(|&stopped| stopped).await;
}

async fn shutdown_connections(
    shutdown_tx: &tokio::sync::watch::Sender<bool>,
    connections: &mut tokio::task::JoinSet<()>,
    drain_timeout: Duration,
) {
    let _ = shutdown_tx.send(true);
    let _ = tokio::time::timeout(drain_timeout, async {
        while let Some(joined) = connections.join_next().await {
            log_connection_join(joined);
        }
    })
    .await;
    connections.abort_all();
    while let Some(joined) = connections.join_next().await {
        log_connection_join(joined);
    }
}

fn log_connection_join(result: Result<(), tokio::task::JoinError>) {
    if let Err(err) = result
        && err.is_panic()
    {
        tracing::error!(error = %err, "connection task panicked");
    }
}

fn log_accept_backoff(
    err: &io::Error,
    last_warn: &mut Option<tokio::time::Instant>,
    suppressed: &mut u64,
    backoff: Duration,
) {
    let now = tokio::time::Instant::now();
    let should_warn = last_warn.is_none_or(|prev| now.duration_since(prev) >= ACCEPT_WARN_INTERVAL);
    if should_warn {
        tracing::warn!(
            error = %err,
            suppressed = *suppressed,
            backoff_ms = backoff.as_millis(),
            "accept error; backing off"
        );
        *last_warn = Some(now);
        *suppressed = 0;
    } else {
        *suppressed = suppressed.saturating_add(1);
    }
}

fn is_fatal_accept_error(err: &io::Error) -> bool {
    #[cfg(unix)]
    {
        matches!(
            err.raw_os_error(),
            Some(libc::EBADF | libc::EINVAL | libc::ENOTSOCK | libc::EFAULT)
        )
    }
    #[cfg(not(unix))]
    {
        matches!(err.kind(), io::ErrorKind::InvalidInput)
    }
}

fn is_connection_accept_error(err: &io::Error) -> bool {
    if matches!(
        err.kind(),
        io::ErrorKind::ConnectionRefused
            | io::ErrorKind::ConnectionAborted
            | io::ErrorKind::ConnectionReset
            | io::ErrorKind::Interrupted
            | io::ErrorKind::WouldBlock
            | io::ErrorKind::TimedOut
    ) {
        return true;
    }
    #[cfg(unix)]
    if matches!(
        err.raw_os_error(),
        Some(
            libc::ECONNABORTED
                | libc::ECONNRESET
                | libc::EPIPE
                | libc::ETIMEDOUT
                | libc::ENETDOWN
                | libc::ENETUNREACH
                | libc::EHOSTDOWN
                | libc::EHOSTUNREACH
                | libc::EPROTO
                | libc::ENOPROTOOPT
                | libc::EOPNOTSUPP
        )
    ) {
        return true;
    }
    #[cfg(target_os = "linux")]
    if matches!(err.raw_os_error(), Some(libc::ENONET)) {
        return true;
    }
    false
}

// --- Submission handlers ---

async fn add_checkpoint(
    State(state): State<BoundedState>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    const EP: &str = "add-checkpoint";
    let handle = &state.handle;
    if !identity_encoding(&headers) {
        handle
            .metrics()
            .record_submission(EP, StatusCode::UNSUPPORTED_MEDIA_TYPE.as_u16());
        handle
            .metrics()
            .record_rejected_transition(EP, "unsupported_media_type");
        return empty(StatusCode::UNSUPPORTED_MEDIA_TYPE);
    }
    let Ok(permit) = Arc::clone(&state.blocking_permits).try_acquire_owned() else {
        handle
            .metrics()
            .record_submission(EP, StatusCode::SERVICE_UNAVAILABLE.as_u16());
        handle
            .metrics()
            .record_rejected_transition(EP, "overloaded");
        return service_unavailable();
    };
    let h = handle.clone();
    let result = tokio::task::spawn_blocking(move || {
        let _permit = permit;
        h.add_checkpoint(&body)
    })
    .await;
    let (resp, reason) = match result {
        Ok(Ok(AddCheckpoint::Stored)) => (empty(StatusCode::OK), None),
        Ok(Ok(AddCheckpoint::UnknownOrigin)) => {
            (empty(StatusCode::NOT_FOUND), Some("unknown_origin"))
        }
        Ok(Ok(AddCheckpoint::Forbidden)) => (empty(StatusCode::FORBIDDEN), Some("forbidden")),
        Ok(Ok(AddCheckpoint::BadRequest)) => (empty(StatusCode::BAD_REQUEST), Some("bad_request")),
        Ok(Ok(AddCheckpoint::Unprocessable)) => (
            empty(StatusCode::UNPROCESSABLE_ENTITY),
            Some("unprocessable"),
        ),
        Ok(Ok(AddCheckpoint::Conflict { size })) => (
            typed(
                StatusCode::CONFLICT,
                CONTENT_TYPE_TLOG_SIZE,
                None,
                format!("{size}\n"),
            ),
            Some("conflict"),
        ),
        Ok(Err(error)) => (internal(&error), Some("internal")),
        Err(join_err) => (internal(&join_err), Some("internal")),
    };
    handle
        .metrics()
        .record_submission(EP, resp.status().as_u16());
    if let Some(reason) = reason {
        handle.metrics().record_rejected_transition(EP, reason);
    }
    resp
}

async fn add_entries(
    State(state): State<BoundedState>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    const EP: &str = "add-entries";
    let (mut response, reason) = add_entries_inner(state.clone(), headers, body).await;
    insert(&mut response, header::ACCEPT_ENCODING, "gzip");
    state
        .handle
        .metrics()
        .record_submission(EP, response.status().as_u16());
    if let Some(reason) = reason {
        state
            .handle
            .metrics()
            .record_rejected_transition(EP, reason);
    }
    response
}

async fn add_entries_inner(
    state: BoundedState,
    headers: HeaderMap,
    body: Bytes,
) -> (Response, Option<&'static str>) {
    if !is_octet_stream(headers.get(header::CONTENT_TYPE)) {
        return (
            empty(StatusCode::UNSUPPORTED_MEDIA_TYPE),
            Some("unsupported_media_type"),
        );
    }
    let Ok(permit) = Arc::clone(&state.blocking_permits).try_acquire_owned() else {
        return (service_unavailable(), Some("overloaded"));
    };
    let handle = state.handle;
    let result = tokio::task::spawn_blocking(move || {
        let _permit = permit;
        let decoded = decode_entries_body(&headers, &body, MAX_ENTRIES_BODY)?;
        Ok::<_, StatusCode>(handle.add_entries(&decoded))
    })
    .await;
    match result {
        Ok(Err(status)) => {
            let reason = match status {
                StatusCode::PAYLOAD_TOO_LARGE => "payload_too_large",
                StatusCode::UNSUPPORTED_MEDIA_TYPE => "unsupported_media_type",
                StatusCode::BAD_REQUEST => "bad_request",
                _ => "internal",
            };
            (empty(status), Some(reason))
        }
        Ok(Ok(Ok(AddEntries::Signed(lines)))) => (typed(StatusCode::OK, PLAIN, None, lines), None),
        Ok(Ok(Ok(AddEntries::Accepted(info)))) => (
            typed(StatusCode::ACCEPTED, MIRROR_INFO_CONTENT_TYPE, None, info),
            None,
        ),
        Ok(Ok(Ok(AddEntries::Conflict(info)))) => (
            typed(StatusCode::CONFLICT, MIRROR_INFO_CONTENT_TYPE, None, info),
            Some("conflict"),
        ),
        Ok(Ok(Ok(AddEntries::UnknownOrigin))) => {
            (empty(StatusCode::NOT_FOUND), Some("unknown_origin"))
        }
        Ok(Ok(Ok(AddEntries::BadRequest))) => (empty(StatusCode::BAD_REQUEST), Some("bad_request")),
        Ok(Ok(Ok(AddEntries::Unprocessable))) => (
            empty(StatusCode::UNPROCESSABLE_ENTITY),
            Some("unprocessable"),
        ),
        Ok(Ok(Err(error))) => (internal(&error), Some("internal")),
        Err(join_err) => (internal(&join_err), Some("internal")),
    }
}

async fn sign_subtree(
    State(state): State<BoundedState>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    const EP: &str = "sign-subtree";
    let handle = &state.handle;
    if !identity_encoding(&headers) {
        handle
            .metrics()
            .record_submission(EP, StatusCode::UNSUPPORTED_MEDIA_TYPE.as_u16());
        handle
            .metrics()
            .record_rejected_transition(EP, "unsupported_media_type");
        return empty(StatusCode::UNSUPPORTED_MEDIA_TYPE);
    }
    let Ok(permit) = Arc::clone(&state.blocking_permits).try_acquire_owned() else {
        handle
            .metrics()
            .record_submission(EP, StatusCode::SERVICE_UNAVAILABLE.as_u16());
        handle
            .metrics()
            .record_rejected_transition(EP, "overloaded");
        return service_unavailable();
    };
    let h = handle.clone();
    let result = tokio::task::spawn_blocking(move || {
        let _permit = permit;
        h.sign_subtree(&body)
    })
    .await;
    let (resp, reason) = match result {
        Ok(Ok(SignSubtree::Signed(signature))) => {
            (typed(StatusCode::OK, PLAIN, None, signature), None)
        }
        Ok(Ok(SignSubtree::UnknownOrigin)) => {
            (empty(StatusCode::NOT_FOUND), Some("unknown_origin"))
        }
        Ok(Ok(SignSubtree::Forbidden)) => (empty(StatusCode::FORBIDDEN), Some("forbidden")),
        Ok(Ok(SignSubtree::BadRequest)) => (empty(StatusCode::BAD_REQUEST), Some("bad_request")),
        Ok(Ok(SignSubtree::Unprocessable)) => (
            empty(StatusCode::UNPROCESSABLE_ENTITY),
            Some("unprocessable"),
        ),
        Ok(Err(error)) => (internal(&error), Some("internal")),
        Err(join_err) => (internal(&join_err), Some("internal")),
    };
    handle
        .metrics()
        .record_submission(EP, resp.status().as_u16());
    if let Some(reason) = reason {
        handle.metrics().record_rejected_transition(EP, reason);
    }
    resp
}

async fn post_landmarks(
    State(state): State<BoundedState>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    const EP: &str = "landmarks";
    let handle = &state.handle;
    if !identity_encoding(&headers)
        || !is_cose_sign1_content_type(headers.get(header::CONTENT_TYPE))
    {
        handle
            .metrics()
            .record_submission(EP, StatusCode::UNSUPPORTED_MEDIA_TYPE.as_u16());
        handle
            .metrics()
            .record_rejected_transition(EP, "unsupported_media_type");
        return empty(StatusCode::UNSUPPORTED_MEDIA_TYPE);
    }
    let Ok(permit) = Arc::clone(&state.blocking_permits).try_acquire_owned() else {
        handle
            .metrics()
            .record_submission(EP, StatusCode::SERVICE_UNAVAILABLE.as_u16());
        handle
            .metrics()
            .record_rejected_transition(EP, "overloaded");
        return service_unavailable();
    };
    let h = handle.clone();
    let result = tokio::task::spawn_blocking(move || {
        let _permit = permit;
        h.update_landmarks(&body)
    })
    .await;
    let (resp, reason) = match result {
        Ok(Ok(UpdateLandmarks::Stored)) => (empty(StatusCode::OK), None),
        Ok(Ok(UpdateLandmarks::Forbidden)) => (empty(StatusCode::FORBIDDEN), Some("forbidden")),
        Ok(Ok(UpdateLandmarks::BadRequest)) => {
            (empty(StatusCode::BAD_REQUEST), Some("bad_request"))
        }
        Ok(Ok(UpdateLandmarks::PayloadTooLarge)) => (
            empty(StatusCode::PAYLOAD_TOO_LARGE),
            Some("payload_too_large"),
        ),
        Ok(Ok(UpdateLandmarks::Rollback)) => (empty(StatusCode::CONFLICT), Some("rollback")),
        Ok(Ok(UpdateLandmarks::AheadOfCommittedTree)) => {
            (empty(StatusCode::CONFLICT), Some("ahead_of_tree"))
        }
        Ok(Ok(UpdateLandmarks::Equivocation)) => (
            empty(StatusCode::UNPROCESSABLE_ENTITY),
            Some("equivocation"),
        ),
        Ok(Err(error)) => (internal(&error), Some("internal")),
        Err(join_err) => (internal(&join_err), Some("internal")),
    };
    handle
        .metrics()
        .record_submission(EP, resp.status().as_u16());
    if let Some(reason) = reason {
        handle.metrics().record_rejected_transition(EP, reason);
    }
    resp
}

// --- Public read-only handlers ---

async fn landmarks(State(state): State<BoundedState>) -> Response {
    match state.handle.landmarks_bytes() {
        Some(bytes) => typed(StatusCode::OK, PLAIN, Some(SHORT_CACHE), bytes),
        None => service_unavailable(),
    }
}

async fn checkpoint(State(state): State<BoundedState>) -> Response {
    match state.handle.published(None) {
        Some(bytes) => typed(StatusCode::OK, PLAIN, Some(SHORT_CACHE), bytes),
        None => empty(StatusCode::NOT_FOUND),
    }
}

async fn tile(State(state): State<BoundedState>, Path(tile_path): Path<String>) -> Response {
    let Ok(permit) = Arc::clone(&state.blocking_permits).try_acquire_owned() else {
        return service_unavailable();
    };
    let handle = state.handle;
    let full_path = format!("tile/{tile_path}");
    match tokio::task::spawn_blocking(move || {
        let _permit = permit;
        handle.tile(None, &full_path)
    })
    .await
    {
        Ok(Some(bytes)) => typed(StatusCode::OK, TILE_TYPE, Some(TILE_CACHE), bytes),
        Ok(None) => empty(StatusCode::NOT_FOUND),
        Err(join_err) => internal(&join_err),
    }
}

// --- Admin handlers ---

#[derive(Serialize)]
struct HealthResponse {
    status: &'static str,
}

#[derive(Serialize)]
struct ReadyResponse {
    ready: bool,
    committed_tree_size: u64,
    pending_tree_size: u64,
    stored_entries: u64,
    latest_landmark: u64,
}

async fn healthz() -> Response {
    json_response(StatusCode::OK, &HealthResponse { status: "ok" })
}

async fn readyz(State(handle): State<MirrorHandle>) -> Response {
    let h = handle.clone();
    match tokio::task::spawn_blocking(move || h.health_check()).await {
        Ok(Ok(gauges)) => json_response(
            StatusCode::OK,
            &ReadyResponse {
                ready: true,
                committed_tree_size: gauges.committed_tree_size,
                pending_tree_size: gauges.pending_tree_size,
                stored_entries: gauges.stored_entries,
                latest_landmark: gauges.latest_landmark,
            },
        ),
        Ok(Err(err)) => {
            tracing::warn!(error = %err, "readyz.unhealthy");
            json_response(
                StatusCode::SERVICE_UNAVAILABLE,
                &ReadyResponse {
                    ready: false,
                    committed_tree_size: 0,
                    pending_tree_size: 0,
                    stored_entries: 0,
                    latest_landmark: 0,
                },
            )
        }
        Err(join_err) => internal(&join_err),
    }
}

async fn metrics_text(State(handle): State<MirrorHandle>) -> Response {
    let gauges = handle.gauges();
    let body = handle.metrics().render_prometheus(gauges);
    typed(
        StatusCode::OK,
        PROMETHEUS_CONTENT_TYPE,
        Some(NO_STORE),
        body,
    )
}

// --- Content-Type & Content-Encoding helpers ---

#[derive(Clone, Copy, PartialEq, Eq)]
enum ContentEncoding {
    Identity,
    Gzip,
}

fn parse_content_encoding(headers: &HeaderMap) -> Result<ContentEncoding, StatusCode> {
    let mut found: Option<ContentEncoding> = None;
    for value in headers.get_all(header::CONTENT_ENCODING) {
        let Ok(text) = value.to_str() else {
            return Err(StatusCode::UNSUPPORTED_MEDIA_TYPE);
        };
        for raw_token in text.split(',') {
            let token = raw_token.trim();
            if token.is_empty() || found.is_some() {
                return Err(StatusCode::UNSUPPORTED_MEDIA_TYPE);
            }
            if token.eq_ignore_ascii_case("identity") {
                found = Some(ContentEncoding::Identity);
            } else if token.eq_ignore_ascii_case("gzip") || token.eq_ignore_ascii_case("x-gzip") {
                found = Some(ContentEncoding::Gzip);
            } else {
                return Err(StatusCode::UNSUPPORTED_MEDIA_TYPE);
            }
        }
    }
    Ok(found.unwrap_or(ContentEncoding::Identity))
}

fn decode_entries_body<'a>(
    headers: &HeaderMap,
    body: &'a [u8],
    max_bytes: usize,
) -> Result<Cow<'a, [u8]>, StatusCode> {
    match parse_content_encoding(headers)? {
        ContentEncoding::Identity => {
            if body.len() > max_bytes {
                return Err(StatusCode::PAYLOAD_TOO_LARGE);
            }
            Ok(Cow::Borrowed(body))
        }
        ContentEncoding::Gzip => {
            if body.is_empty() {
                return Err(StatusCode::BAD_REQUEST);
            }
            let limit = u64::try_from(max_bytes)
                .ok()
                .and_then(|n| n.checked_add(1))
                .ok_or(StatusCode::INTERNAL_SERVER_ERROR)?;
            let mut decoder = MultiGzDecoder::new(body).take(limit);
            let mut out = Vec::with_capacity(body.len().min(max_bytes));
            decoder
                .read_to_end(&mut out)
                .map_err(|_| StatusCode::BAD_REQUEST)?;
            if out.len() > max_bytes {
                return Err(StatusCode::PAYLOAD_TOO_LARGE);
            }
            Ok(Cow::Owned(out))
        }
    }
}

fn identity_encoding(headers: &HeaderMap) -> bool {
    matches!(
        parse_content_encoding(headers),
        Ok(ContentEncoding::Identity)
    )
}

fn is_octet_stream(value: Option<&HeaderValue>) -> bool {
    let Some(value) = value else {
        return false;
    };
    let Ok(text) = value.to_str() else {
        return false;
    };
    text.split(';')
        .next()
        .unwrap_or(text)
        .trim()
        .eq_ignore_ascii_case("application/octet-stream")
}

/// Accepts `application/cose` with no `cose-type` parameter or with
/// `cose-type="cose-sign1"` / `cose-type=cose-sign1`.
fn is_cose_sign1_content_type(value: Option<&HeaderValue>) -> bool {
    let Some(value) = value else {
        return false;
    };
    let Ok(text) = value.to_str() else {
        return false;
    };
    let mut parts = text.split(';');
    let Some(media_type) = parts.next() else {
        return false;
    };
    if !media_type.trim().eq_ignore_ascii_case("application/cose") {
        return false;
    }
    for param in parts {
        let param = param.trim();
        if param.is_empty() {
            continue;
        }
        let Some((key, val)) = param.split_once('=') else {
            return false;
        };
        if key.trim().eq_ignore_ascii_case("cose-type") {
            let val = val.trim().trim_matches('"');
            if !val.eq_ignore_ascii_case("cose-sign1") {
                return false;
            }
        }
    }
    true
}

fn json_response<T: Serialize>(status: StatusCode, payload: &T) -> Response {
    match serde_json::to_vec(payload) {
        Ok(bytes) => typed(status, JSON_TYPE, Some(NO_STORE), bytes),
        Err(err) => internal(&err),
    }
}

fn typed(
    status: StatusCode,
    content_type: &'static str,
    cache: Option<&'static str>,
    body: impl AsRef<[u8]>,
) -> Response {
    let mut response = Response::new(Body::from(body.as_ref().to_vec()));
    *response.status_mut() = status;
    insert(&mut response, header::CONTENT_TYPE, content_type);
    if let Some(cache) = cache {
        insert(&mut response, header::CACHE_CONTROL, cache);
    }
    response
}

fn insert(response: &mut Response, name: header::HeaderName, value: &str) {
    if let Ok(value) = HeaderValue::from_str(value) {
        response.headers_mut().insert(name, value);
    }
}

fn empty(status: StatusCode) -> Response {
    let mut response = Response::new(Body::empty());
    *response.status_mut() = status;
    response
}

fn internal(error: &impl std::fmt::Display) -> Response {
    tracing::error!("{error}");
    empty(StatusCode::INTERNAL_SERVER_ERROR)
}
