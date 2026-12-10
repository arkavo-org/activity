//! Submission routes and the public tile prefixes.
//!
//! `add-checkpoint` answers before the mirror signs. `add-entries` returns
//! mirror signature lines only after the published checkpoint is durable,
//! supports bounded `Content-Encoding: gzip` per `tlog-mirror@v0.1.0`, and
//! advertises `Accept-Encoding: gzip` on responses.

use crate::EMPTY_LANDMARKS;
use crate::mirror::{AddCheckpoint, AddEntries, MAX_ENTRIES_BODY, MirrorHandle, SignSubtree};
use axum::Router;
use axum::body::{Body, Bytes};
use axum::extract::{DefaultBodyLimit, Path, State};
use axum::http::{HeaderMap, HeaderValue, StatusCode, header};
use axum::response::Response;
use axum::routing::{get, post};
use flate2::read::MultiGzDecoder;
use std::borrow::Cow;
use std::io::Read as _;
use tlog_mirror::MIRROR_INFO_CONTENT_TYPE;
use tlog_witness::CONTENT_TYPE_TLOG_SIZE;

const PLAIN: &str = "text/plain; charset=utf-8";
const SHORT_CACHE: &str = "max-age=5";
const TILE_TYPE: &str = "application/octet-stream";
const TILE_CACHE: &str = "public, max-age=31536000, immutable";

pub(crate) fn router(handle: MirrorHandle) -> Router {
    Router::new()
        .route("/mtc/mirror/add-checkpoint", post(add_checkpoint))
        .route(
            "/mtc/mirror/add-entries",
            post(add_entries).layer(DefaultBodyLimit::max(MAX_ENTRIES_BODY)),
        )
        .route("/mtc/mirror/sign-subtree", post(sign_subtree))
        .route("/mtc/ca/32473.1001/1/checkpoint", get(ca_checkpoint))
        .route("/mtc/ca/32473.1001/1/landmarks", get(landmarks))
        .route("/mtc/ca/32473.1001/1/{*tile_path}", get(ca_tile))
        .route("/mtc/{origin_hash}/checkpoint", get(origin_checkpoint))
        .route("/mtc/{origin_hash}/{*tile_path}", get(origin_tile))
        .with_state(handle)
}

async fn add_checkpoint(
    State(handle): State<MirrorHandle>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    if !identity_encoding(&headers) {
        return empty(StatusCode::UNSUPPORTED_MEDIA_TYPE);
    }
    let result = tokio::task::spawn_blocking(move || handle.add_checkpoint(&body)).await;
    match result {
        Ok(Ok(AddCheckpoint::Stored)) => empty(StatusCode::OK),
        Ok(Ok(AddCheckpoint::UnknownOrigin)) => empty(StatusCode::NOT_FOUND),
        Ok(Ok(AddCheckpoint::Forbidden)) => empty(StatusCode::FORBIDDEN),
        Ok(Ok(AddCheckpoint::BadRequest)) => empty(StatusCode::BAD_REQUEST),
        Ok(Ok(AddCheckpoint::Unprocessable)) => empty(StatusCode::UNPROCESSABLE_ENTITY),
        Ok(Ok(AddCheckpoint::Conflict { size })) => typed(
            StatusCode::CONFLICT,
            CONTENT_TYPE_TLOG_SIZE,
            None,
            format!("{size}\n"),
        ),
        Ok(Err(error)) => internal(&error),
        Err(join_err) => internal(&join_err),
    }
}

async fn add_entries(
    State(handle): State<MirrorHandle>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    let mut response = add_entries_inner(handle, headers, body).await;
    insert(&mut response, header::ACCEPT_ENCODING, "gzip");
    response
}

async fn add_entries_inner(handle: MirrorHandle, headers: HeaderMap, body: Bytes) -> Response {
    if !is_octet_stream(headers.get(header::CONTENT_TYPE)) {
        return empty(StatusCode::UNSUPPORTED_MEDIA_TYPE);
    }
    let result = tokio::task::spawn_blocking(move || {
        let decoded = decode_entries_body(&headers, &body, MAX_ENTRIES_BODY)?;
        Ok::<_, StatusCode>(handle.add_entries(&decoded))
    })
    .await;
    match result {
        Ok(Err(status)) => empty(status),
        Ok(Ok(Ok(AddEntries::Signed(lines)))) => typed(StatusCode::OK, PLAIN, None, lines),
        Ok(Ok(Ok(AddEntries::Accepted(info)))) => {
            typed(StatusCode::ACCEPTED, MIRROR_INFO_CONTENT_TYPE, None, info)
        }
        Ok(Ok(Ok(AddEntries::Conflict(info)))) => {
            typed(StatusCode::CONFLICT, MIRROR_INFO_CONTENT_TYPE, None, info)
        }
        Ok(Ok(Ok(AddEntries::UnknownOrigin))) => empty(StatusCode::NOT_FOUND),
        Ok(Ok(Ok(AddEntries::BadRequest))) => empty(StatusCode::BAD_REQUEST),
        Ok(Ok(Ok(AddEntries::Unprocessable))) => empty(StatusCode::UNPROCESSABLE_ENTITY),
        Ok(Ok(Err(error))) => internal(&error),
        Err(join_err) => internal(&join_err),
    }
}

async fn sign_subtree(
    State(handle): State<MirrorHandle>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    if !identity_encoding(&headers) {
        return empty(StatusCode::UNSUPPORTED_MEDIA_TYPE);
    }
    let result = tokio::task::spawn_blocking(move || handle.sign_subtree(&body)).await;
    match result {
        Ok(Ok(SignSubtree::Signed(signature))) => typed(StatusCode::OK, PLAIN, None, signature),
        Ok(Ok(SignSubtree::UnknownOrigin)) => empty(StatusCode::NOT_FOUND),
        Ok(Ok(SignSubtree::Forbidden)) => empty(StatusCode::FORBIDDEN),
        Ok(Ok(SignSubtree::BadRequest)) => empty(StatusCode::BAD_REQUEST),
        Ok(Ok(SignSubtree::Unprocessable)) => empty(StatusCode::UNPROCESSABLE_ENTITY),
        Ok(Err(error)) => internal(&error),
        Err(join_err) => internal(&join_err),
    }
}

async fn origin_checkpoint(
    State(handle): State<MirrorHandle>,
    Path(origin_hash): Path<String>,
) -> Response {
    checkpoint(handle, Some(origin_hash)).await
}

async fn ca_checkpoint(State(handle): State<MirrorHandle>) -> Response {
    checkpoint(handle, None).await
}

async fn origin_tile(
    State(handle): State<MirrorHandle>,
    Path((origin_hash, tile_path)): Path<(String, String)>,
) -> Response {
    tile(handle, Some(origin_hash), tile_path).await
}

async fn ca_tile(State(handle): State<MirrorHandle>, Path(tile_path): Path<String>) -> Response {
    tile(handle, None, tile_path).await
}

async fn landmarks() -> Response {
    typed(StatusCode::OK, PLAIN, Some(SHORT_CACHE), EMPTY_LANDMARKS)
}

async fn checkpoint(handle: MirrorHandle, origin_hash: Option<String>) -> Response {
    match tokio::task::spawn_blocking(move || handle.published(origin_hash.as_deref())).await {
        Ok(Some(bytes)) => typed(StatusCode::OK, PLAIN, Some(SHORT_CACHE), bytes),
        Ok(None) => empty(StatusCode::NOT_FOUND),
        Err(join_err) => internal(&join_err),
    }
}

async fn tile(handle: MirrorHandle, origin_hash: Option<String>, path: String) -> Response {
    match tokio::task::spawn_blocking(move || handle.tile(origin_hash.as_deref(), &path)).await {
        Ok(Some(bytes)) => typed(StatusCode::OK, TILE_TYPE, Some(TILE_CACHE), bytes),
        Ok(None) => empty(StatusCode::NOT_FOUND),
        Err(join_err) => internal(&join_err),
    }
}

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
