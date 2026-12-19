//! The bundle retrieval route: `GET /.well-known/ahu/…`.
//!
//! A node with `server.publish_bundles = true` serves the bundles it holds
//! so other nodes can pull them (design §6.3). Two names for the same bytes:
//!
//! - `/.well-known/ahu/<label>.ahu` — whatever this node serves for the CA
//!   now;
//! - `/.well-known/ahu/by-digest/<hex>` — the bundle whose manifest has that
//!   SHA-256, the identity a generation announcement carries. Immutable.
//!
//! What is sent is the **committed snapshot** under `state_db/generations/`,
//! never the configured bundle path, which a writer may be replacing. The
//! route is unauthenticated by design — a bundle is public, sealed data and
//! the reader authenticates it — but it is off by default and bounded:
//! bundles are large, and this is the one place the OCSP listener sends
//! megabytes in answer to a short request.

use axum::extract::{Path, State};
use axum::http::{HeaderMap, HeaderValue, StatusCode, header};
use axum::response::{IntoResponse, Response};
use tokio::sync::Semaphore;

use crate::state::AppState;

/// The route prefix, shared with the URL an announcement carries.
pub const WELL_KNOWN_PREFIX: &str = "/.well-known/ahu";
/// Media type of an ahu bundle.
pub const MEDIA_TYPE: &str = "application/vnd.hoike.ahu";
/// Transfers in flight at once. Each holds a whole bundle in memory.
const MAX_CONCURRENT_TRANSFERS: usize = 8;

static TRANSFERS: Semaphore = Semaphore::const_new(MAX_CONCURRENT_TRANSFERS);

/// The URL of a bundle on a node whose base URL is `base`.
pub fn by_digest_url(base: &str, manifest_digest: &[u8; 32]) -> String {
    format!(
        "{}{WELL_KNOWN_PREFIX}/by-digest/{}",
        base.trim_end_matches('/'),
        hex::encode(manifest_digest)
    )
}

fn plain(status: StatusCode, result: &'static str, text: &'static str) -> Response {
    crate::obs::record_bundle_publish(result);
    (status, text).into_response()
}

pub async fn by_label(
    State(state): State<AppState>,
    Path(name): Path<String>,
    headers: HeaderMap,
) -> Response {
    let Some(label) = name.strip_suffix(".ahu") else {
        return plain(StatusCode::NOT_FOUND, "not_found", "not found\n");
    };
    let found = state
        .responder
        .committed_bundles()
        .into_iter()
        .find(|b| b.label == label);
    send(found, &headers, false).await
}

pub async fn by_digest(
    State(state): State<AppState>,
    Path(digest): Path<String>,
    headers: HeaderMap,
) -> Response {
    let found = (digest.len() == 64)
        .then(|| {
            state
                .responder
                .committed_bundles()
                .into_iter()
                .find(|b| hex::encode(b.manifest_digest) == digest)
        })
        .flatten();
    send(found, &headers, true).await
}

/// `bytes=a-b`, `bytes=a-` or `bytes=-n` over a body of `len` bytes, as an
/// inclusive range. `None`: the header is absent or not a single byte range,
/// and the whole body is sent. `Some(Err(()))`: it cannot be satisfied.
fn parse_range(headers: &HeaderMap, len: u64) -> Option<Result<(u64, u64), ()>> {
    let spec = headers
        .get(header::RANGE)?
        .to_str()
        .ok()?
        .strip_prefix("bytes=")?;
    if spec.contains(',') {
        return None;
    }
    let (start, end) = spec.split_once('-')?;
    let range = if start.is_empty() {
        let suffix: u64 = end.parse().ok()?;
        if suffix == 0 || len == 0 {
            return Some(Err(()));
        }
        (len.saturating_sub(suffix), len - 1)
    } else {
        let start: u64 = start.parse().ok()?;
        let end: u64 = if end.is_empty() {
            len.saturating_sub(1)
        } else {
            end.parse::<u64>().ok()?.min(len.saturating_sub(1))
        };
        if start >= len || start > end {
            return Some(Err(()));
        }
        (start, end)
    };
    Some(Ok(range))
}

async fn send(
    found: Option<hoike_core::CommittedBundle>,
    headers: &HeaderMap,
    immutable: bool,
) -> Response {
    let Some(bundle) = found else {
        return plain(StatusCode::NOT_FOUND, "not_found", "not found\n");
    };
    let etag = format!("\"{}\"", hex::encode(bundle.manifest_digest));
    if headers
        .get(header::IF_NONE_MATCH)
        .and_then(|v| v.to_str().ok())
        .is_some_and(|v| v.split(',').any(|tag| tag.trim() == etag))
    {
        crate::obs::record_bundle_publish("not_modified");
        return (StatusCode::NOT_MODIFIED, [(header::ETAG, etag)]).into_response();
    }
    // Refuse rather than queue: a puller has other peers and a backoff.
    let Ok(_permit) = TRANSFERS.try_acquire() else {
        crate::obs::record_bundle_publish("busy");
        return (
            StatusCode::SERVICE_UNAVAILABLE,
            [(header::RETRY_AFTER, "5")],
            "too many bundle transfers in progress\n",
        )
            .into_response();
    };
    let path = bundle.path.clone();
    let bytes = match tokio::task::spawn_blocking(move || std::fs::read(path)).await {
        Ok(Ok(bytes)) => bytes,
        _ => return plain(StatusCode::NOT_FOUND, "not_found", "not found\n"),
    };
    let len = bytes.len() as u64;
    let mut out = HeaderMap::new();
    out.insert(header::CONTENT_TYPE, HeaderValue::from_static(MEDIA_TYPE));
    out.insert(header::ACCEPT_RANGES, HeaderValue::from_static("bytes"));
    if let Ok(value) = HeaderValue::from_str(&etag) {
        out.insert(header::ETAG, value);
    }
    out.insert(
        header::CACHE_CONTROL,
        HeaderValue::from_static(if immutable {
            "public, max-age=86400, immutable"
        } else {
            "no-cache"
        }),
    );
    match parse_range(headers, len) {
        None => {
            crate::obs::record_bundle_publish("ok");
            (StatusCode::OK, out, bytes).into_response()
        }
        Some(Ok((start, end))) => {
            if let Ok(value) = HeaderValue::from_str(&format!("bytes {start}-{end}/{len}")) {
                out.insert(header::CONTENT_RANGE, value);
            }
            crate::obs::record_bundle_publish("partial");
            let body = bytes[start as usize..=end as usize].to_vec();
            (StatusCode::PARTIAL_CONTENT, out, body).into_response()
        }
        Some(Err(())) => {
            if let Ok(value) = HeaderValue::from_str(&format!("bytes */{len}")) {
                out.insert(header::CONTENT_RANGE, value);
            }
            crate::obs::record_bundle_publish("bad_range");
            (StatusCode::RANGE_NOT_SATISFIABLE, out).into_response()
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn range(value: &str, len: u64) -> Option<Result<(u64, u64), ()>> {
        let mut headers = HeaderMap::new();
        headers.insert(header::RANGE, HeaderValue::from_str(value).unwrap());
        parse_range(&headers, len)
    }

    #[test]
    fn byte_ranges() {
        assert_eq!(parse_range(&HeaderMap::new(), 10), None);
        assert_eq!(range("bytes=0-3", 10), Some(Ok((0, 3))));
        assert_eq!(range("bytes=4-", 10), Some(Ok((4, 9))));
        assert_eq!(range("bytes=4-99", 10), Some(Ok((4, 9))));
        assert_eq!(range("bytes=-3", 10), Some(Ok((7, 9))));
        assert_eq!(range("bytes=-99", 10), Some(Ok((0, 9))));
        assert_eq!(range("bytes=10-", 10), Some(Err(())));
        assert_eq!(range("bytes=5-2", 10), Some(Err(())));
        assert_eq!(range("bytes=-0", 10), Some(Err(())));
        // Not a single byte range: the whole body.
        assert_eq!(range("bytes=0-1,4-5", 10), None);
        assert_eq!(range("items=0-1", 10), None);
        assert_eq!(range("bytes=a-b", 10), None);
    }

    #[test]
    fn announced_url() {
        assert_eq!(
            by_digest_url("https://ocsp-1.example/", &[0xab; 32]),
            format!(
                "https://ocsp-1.example/.well-known/ahu/by-digest/{}",
                "ab".repeat(32)
            )
        );
    }
}
