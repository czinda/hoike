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

/// URL fragment an announcing node adds to a bundle's URL when it also
/// holds a delta that produces the bundle: `#delta-from=<base manifest
/// SHA-256 hex>`. A fragment is never sent to a server, so a node that does
/// not know it fetches the bundle as before.
const DELTA_HINT: &str = "delta-from=";

/// The delta this node holds that produces the bundle with manifest digest
/// `target`: the file beside a CA's bundle, when it is that delta.
fn held_delta(config: &hoike_core::Config, target: &[u8; 32]) -> Option<(ahu::DeltaLink, Vec<u8>)> {
    config.ca.iter().find_map(|ca| {
        let path = config.delta_destination(&ca.label).ok()?;
        let bytes = std::fs::read(path).ok()?;
        let link = ahu::delta_link(&ahu::Bundle::from_bytes(&bytes).ok()?).ok()??;
        (link.target == *target).then_some((link, bytes))
    })
}

/// The URL this node announces for a bundle it holds: the by-digest URL,
/// marked with the base of the delta it can also serve for it, if any.
pub fn offer_url(config: &hoike_core::Config, base: &str, manifest_digest: &[u8; 32]) -> String {
    let url = by_digest_url(base, manifest_digest);
    match held_delta(config, manifest_digest) {
        Some((link, _)) => format!("{url}#{DELTA_HINT}{}", hex::encode(link.base)),
        None => url,
    }
}

/// Where to fetch the delta for an announced bundle, for a node that holds
/// the generation with manifest digest `held`. `None` unless the announcing
/// node said it has a delta from exactly that generation.
pub fn delta_url_for(announced_url: &str, held: &[u8; 32]) -> Option<String> {
    let (url, fragment) = announced_url.split_once('#')?;
    if fragment.strip_prefix(DELTA_HINT)? != hex::encode(held) {
        return None;
    }
    let marker = format!("{WELL_KNOWN_PREFIX}/by-digest/");
    let at = url.rfind(&marker)?;
    Some(format!(
        "{}{WELL_KNOWN_PREFIX}/delta/{}",
        &url[..at],
        &url[at + marker.len()..]
    ))
}

/// `GET /.well-known/ahu/delta/<hex>`: the delta this node holds that
/// produces the bundle with that manifest digest — the file beside a CA's
/// bundle, `<label>.delta.ahu`, when it is that delta. A signer has one
/// after a delta pass, and a node that installed a generation from a delta
/// keeps the delta it used. Anything else is 404, and the caller fetches the
/// full bundle.
pub async fn delta(State(state): State<AppState>, Path(digest): Path<String>) -> Response {
    if digest.len() != 64 {
        return plain(StatusCode::NOT_FOUND, "not_found", "not found\n");
    }
    let Ok(_permit) = TRANSFERS.try_acquire() else {
        crate::obs::record_bundle_publish("busy");
        return (
            StatusCode::SERVICE_UNAVAILABLE,
            [(header::RETRY_AFTER, "5")],
            "too many bundle transfers in progress\n",
        )
            .into_response();
    };
    let config = state.admin.config.clone();
    let Some(target) = hex::decode(&digest)
        .ok()
        .and_then(|d| <[u8; 32]>::try_from(d.as_slice()).ok())
    else {
        return plain(StatusCode::NOT_FOUND, "not_found", "not found\n");
    };
    let found = tokio::task::spawn_blocking(move || held_delta(&config, &target))
        .await
        .ok()
        .flatten()
        .map(|(_, bytes)| bytes);
    match found {
        Some(bytes) => {
            crate::obs::record_bundle_publish("delta");
            (
                StatusCode::OK,
                [
                    (header::CONTENT_TYPE, MEDIA_TYPE),
                    (header::CACHE_CONTROL, "public, max-age=86400, immutable"),
                ],
                bytes,
            )
                .into_response()
        }
        None => plain(StatusCode::NOT_FOUND, "not_found", "not found\n"),
    }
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
    #[test]
    fn a_delta_is_asked_for_only_when_announced_for_the_held_generation() {
        let (held, other) = ([0x11u8; 32], [0x22u8; 32]);
        let bundle = by_digest_url("https://ocsp-1.example", &[0x33; 32]);
        let hinted = format!("{bundle}#{DELTA_HINT}{}", hex::encode(held));
        assert_eq!(
            delta_url_for(&hinted, &held).unwrap(),
            format!(
                "https://ocsp-1.example{WELL_KNOWN_PREFIX}/delta/{}",
                hex::encode([0x33u8; 32])
            )
        );
        // No hint, a hint for another generation, or some other fragment.
        assert_eq!(delta_url_for(&bundle, &held), None);
        assert_eq!(delta_url_for(&hinted, &other), None);
        assert_eq!(delta_url_for(&format!("{bundle}#top"), &held), None);
        // Not a by-digest URL.
        let odd = format!("https://ocsp-1.example/x#{DELTA_HINT}{}", hex::encode(held));
        assert_eq!(delta_url_for(&odd, &held), None);
    }
}
