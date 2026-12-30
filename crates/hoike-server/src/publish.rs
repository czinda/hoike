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

use std::sync::{Arc, Mutex};
use std::time::Duration;

use axum::body::{Body, Bytes};
use axum::extract::{Path, State};
use axum::http::{HeaderMap, HeaderValue, StatusCode, header};
use axum::response::{IntoResponse, Response};
use tokio::sync::{Semaphore, SemaphorePermit};

use crate::state::AppState;

/// The route prefix, shared with the URL an announcement carries.
pub const WELL_KNOWN_PREFIX: &str = "/.well-known/ahu";
/// Media type of an ahu bundle.
pub const MEDIA_TYPE: &str = "application/vnd.hoike.ahu";
/// Transfers in flight at once. Each holds a whole bundle in memory, from
/// the read of the file until the last of it has been handed to the
/// connection — or until [`TRANSFER_DEADLINE`], whichever is first.
const MAX_CONCURRENT_TRANSFERS: usize = 8;
/// How long one transfer may take. A client that has not taken the whole
/// body by then loses the rest: the memory and the transfer slot are given
/// back and the connection is closed. The puller's own default for a whole
/// transfer is two minutes (`gossip.pull.timeout_secs`).
const TRANSFER_DEADLINE: Duration = Duration::from_secs(300);
/// The body is handed to the connection in pieces of this size, so that what
/// a slow client has not read yet stays here, where the deadline can free
/// it, and not in the connection's write buffer.
const TRANSFER_CHUNK: usize = 64 * 1024;

static TRANSFERS: Semaphore = Semaphore::const_new(MAX_CONCURRENT_TRANSFERS);
/// Searches of the delta files in progress at once.
static DELTA_LOOKUPS: Semaphore = Semaphore::const_new(2);

/// A response body that keeps its transfer slot for as long as it keeps its
/// bytes.
///
/// The slot used to be a local of the handler, given back when the handler
/// returned — before the connection had written any of the body. The limit
/// then bounded how many files were being *read* at once, not how many
/// bundles were in memory: any number of clients could each ask for a bundle
/// and not read it. Here the bytes and the slot live and die together.
struct Transfer {
    held: Arc<Mutex<Held>>,
    timer: tokio::task::JoinHandle<()>,
}

enum Held {
    /// What has not been handed to the connection yet, and the slot.
    Sending(Bytes, #[allow(dead_code)] SemaphorePermit<'static>),
    /// All of it was handed over.
    Sent,
    /// The deadline passed first; the rest was dropped.
    Expired,
}

impl Transfer {
    fn new(bytes: Bytes, permit: SemaphorePermit<'static>, deadline: Duration) -> Self {
        let held = Arc::new(Mutex::new(Held::Sending(bytes, permit)));
        let expired = Arc::downgrade(&held);
        let timer = tokio::spawn(async move {
            tokio::time::sleep(deadline).await;
            // The connection may be stuck writing and never ask again: free
            // the bundle from here.
            if let Some(held) = expired.upgrade() {
                let mut held = held.lock().unwrap_or_else(|e| e.into_inner());
                if matches!(*held, Held::Sending(..)) {
                    *held = Held::Expired;
                }
            }
        });
        Transfer { held, timer }
    }

    fn body(bytes: Bytes, permit: SemaphorePermit<'static>) -> Body {
        Body::new(Transfer::new(bytes, permit, TRANSFER_DEADLINE))
    }
}

impl Drop for Transfer {
    fn drop(&mut self) {
        self.timer.abort();
    }
}

impl hyper::body::Body for Transfer {
    type Data = Bytes;
    type Error = std::io::Error;

    fn poll_frame(
        self: std::pin::Pin<&mut Self>,
        _cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<Option<Result<hyper::body::Frame<Bytes>, Self::Error>>> {
        use std::task::Poll;
        let mut held = self.held.lock().unwrap_or_else(|e| e.into_inner());
        match &mut *held {
            Held::Sending(bytes, _) if !bytes.is_empty() => {
                let chunk = bytes.split_to(bytes.len().min(TRANSFER_CHUNK));
                if bytes.is_empty() {
                    // Nothing left to protect: give the slot back.
                    *held = Held::Sent;
                }
                Poll::Ready(Some(Ok(hyper::body::Frame::data(chunk))))
            }
            Held::Sending(..) | Held::Sent => {
                *held = Held::Sent;
                Poll::Ready(None)
            }
            // An error closes the connection; ending quietly would leave the
            // client waiting for the rest of its Content-Length.
            Held::Expired => Poll::Ready(Some(Err(std::io::Error::new(
                std::io::ErrorKind::TimedOut,
                "bundle transfer took too long",
            )))),
        }
    }

    fn is_end_stream(&self) -> bool {
        matches!(
            *self.held.lock().unwrap_or_else(|e| e.into_inner()),
            Held::Sent
        )
    }

    fn size_hint(&self) -> hyper::body::SizeHint {
        match &*self.held.lock().unwrap_or_else(|e| e.into_inner()) {
            Held::Sending(bytes, _) => hyper::body::SizeHint::with_exact(bytes.len() as u64),
            Held::Sent | Held::Expired => hyper::body::SizeHint::with_exact(0),
        }
    }
}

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
    let busy = || {
        crate::obs::record_bundle_publish("busy");
        (
            StatusCode::SERVICE_UNAVAILABLE,
            [(header::RETRY_AFTER, "5")],
            "too many bundle transfers in progress\n",
        )
            .into_response()
    };
    let Some(target) = (digest.len() == 64)
        .then(|| hex::decode(&digest).ok())
        .flatten()
        .and_then(|d| <[u8; 32]>::try_from(d.as_slice()).ok())
    else {
        return plain(StatusCode::NOT_FOUND, "not_found", "not found\n");
    };
    // Finding out whether this node holds the delta means reading the delta
    // files, for any 64 hex digits a client cares to send. That is bounded
    // on its own, and takes no transfer slot: asking for deltas that do not
    // exist must not be a way to have the bundle route answer 503.
    let Ok(lookup) = DELTA_LOOKUPS.try_acquire() else {
        return busy();
    };
    let config = state.admin.config.clone();
    let found = tokio::task::spawn_blocking(move || held_delta(&config, &target))
        .await
        .ok()
        .flatten()
        .map(|(_, bytes)| bytes);
    drop(lookup);
    let Some(bytes) = found else {
        return plain(StatusCode::NOT_FOUND, "not_found", "not found\n");
    };
    let Ok(permit) = TRANSFERS.try_acquire() else {
        return busy();
    };
    crate::obs::record_bundle_publish("delta");
    (
        StatusCode::OK,
        [
            (header::CONTENT_TYPE, MEDIA_TYPE),
            (header::CACHE_CONTROL, "public, max-age=86400, immutable"),
        ],
        Transfer::body(Bytes::from(bytes), permit),
    )
        .into_response()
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
    let Ok(permit) = TRANSFERS.try_acquire() else {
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
        Ok(Ok(bytes)) => Bytes::from(bytes),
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
            (StatusCode::OK, out, Transfer::body(bytes, permit)).into_response()
        }
        Some(Ok((start, end))) => {
            if let Ok(value) = HeaderValue::from_str(&format!("bytes {start}-{end}/{len}")) {
                out.insert(header::CONTENT_RANGE, value);
            }
            crate::obs::record_bundle_publish("partial");
            // A slice of the same allocation: the whole bundle stays in
            // memory for as long as the part is being sent.
            let body = bytes.slice(start as usize..=end as usize);
            (
                StatusCode::PARTIAL_CONTENT,
                out,
                Transfer::body(body, permit),
            )
                .into_response()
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

    async fn frames(body: &mut Transfer) -> Option<Result<Bytes, std::io::Error>> {
        std::future::poll_fn(|cx| hyper::body::Body::poll_frame(std::pin::Pin::new(&mut *body), cx))
            .await
            .map(|frame| frame.map(|f| f.into_data().unwrap()))
    }

    /// The slot is the body's: held while any of it is unsent, given back
    /// with the last piece, on drop, or at the deadline — whichever is first.
    #[tokio::test]
    async fn a_transfer_keeps_its_slot_until_the_body_is_sent_or_the_deadline() {
        let slots: &'static Semaphore = Box::leak(Box::new(Semaphore::new(1)));
        let payload = Bytes::from(vec![7u8; TRANSFER_CHUNK * 2 + 5]);
        let long = Duration::from_secs(3600);

        // Sent in pieces; the slot comes back with the last one.
        let mut body = Transfer::new(payload.clone(), slots.try_acquire().unwrap(), long);
        assert_eq!(
            hyper::body::Body::size_hint(&body).exact(),
            Some(payload.len() as u64)
        );
        let first = frames(&mut body).await.unwrap().unwrap();
        assert_eq!(first.len(), TRANSFER_CHUNK);
        assert_eq!(slots.available_permits(), 0, "the rest is still held");
        assert!(slots.try_acquire().is_err());
        let mut sent = first.len();
        while let Some(frame) = frames(&mut body).await {
            sent += frame.unwrap().len();
        }
        assert_eq!(sent, payload.len());
        assert_eq!(slots.available_permits(), 1);

        // A client that goes away.
        let body = Transfer::new(payload.clone(), slots.try_acquire().unwrap(), long);
        assert_eq!(slots.available_permits(), 0);
        drop(body);
        assert_eq!(slots.available_permits(), 1);

        // A client that stops reading: at the deadline the slot and the
        // bytes are given back without the body being polled, and the
        // next poll fails the connection.
        let mut body = Transfer::new(
            payload,
            slots.try_acquire().unwrap(),
            Duration::from_millis(50),
        );
        frames(&mut body).await.unwrap().unwrap();
        let waited = tokio::time::Instant::now();
        while slots.available_permits() == 0 {
            assert!(waited.elapsed() < Duration::from_secs(10));
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        let error = frames(&mut body).await.unwrap().unwrap_err();
        assert_eq!(error.kind(), std::io::ErrorKind::TimedOut);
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
