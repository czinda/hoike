use axum::body::Bytes;
use axum::extract::{Path, State};
use axum::http::header::{CACHE_CONTROL, CONTENT_TYPE, ETAG, EXPIRES, LAST_MODIFIED};
use axum::http::{HeaderMap, HeaderValue, StatusCode};
use axum::response::{IntoResponse, Response};
use sha2::{Digest, Sha256};
use tracing::{debug, warn};

use hoike_core::{
    CONTENT_TYPE_OCSP_REQUEST, CONTENT_TYPE_OCSP_RESPONSE, INTERNAL_ERROR, LookupResult,
    MALFORMED_REQUEST, NonceAction, Resolution, TRY_LATER, UNAUTHORIZED, decode_get_path,
    parse_ocsp_request, validate_nonce,
};

use crate::state::AppState;

pub async fn handle_get_root() -> Response {
    ocsp_error_response(MALFORMED_REQUEST)
}

pub async fn handle_get(State(state): State<AppState>, Path(path): Path<String>) -> Response {
    let der_bytes = match decode_get_path(&path) {
        Ok(b) => b,
        Err(e) => {
            debug!(error = %e, "GET path decode failed");
            crate::obs::record_request("unknown", "get", "malformed");
            return ocsp_error_response(MALFORMED_REQUEST);
        }
    };

    let max = state.responder.config.server.max_request;
    if der_bytes.len() > max {
        debug!(size = der_bytes.len(), max, "GET decoded request too large");
        crate::obs::record_request("unknown", "get", "malformed");
        return ocsp_error_response(MALFORMED_REQUEST);
    }

    process_request(&state, &der_bytes, "get").await
}

pub async fn handle_post(
    State(state): State<AppState>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    if let Some(ct) = headers.get(CONTENT_TYPE) {
        if let Ok(ct_str) = ct.to_str() {
            if !ct_str
                .split(';')
                .next()
                .is_some_and(|t| t.trim().eq_ignore_ascii_case(CONTENT_TYPE_OCSP_REQUEST))
            {
                debug!(content_type = ct_str, "unexpected Content-Type on POST");
            }
        }
    }

    let max = state.responder.config.server.max_request;
    if body.len() > max {
        debug!(size = body.len(), max, "POST body too large");
        crate::obs::record_request("unknown", "post", "malformed");
        return ocsp_error_response(MALFORMED_REQUEST);
    }

    process_request(&state, &body, "post").await
}

/// Time and record every processed request. The inner function returns the
/// resolved CA label and a `&'static str` status so the counter/histogram get
/// accurate `{ca,method,status}` labels without threading metrics through every
/// early-return branch.
async fn process_request(state: &AppState, der_bytes: &[u8], method: &'static str) -> Response {
    let start = std::time::Instant::now();
    let (resp, ca, status) = process_request_inner(state, der_bytes).await;
    crate::obs::record_request(&ca, method, status);
    crate::obs::record_request_duration(&ca, start.elapsed().as_secs_f64());
    resp
}

/// Log a multi-CertID request, at most once every ten seconds: a client that
/// does this does it on every request.
fn log_multi_certid(ca: &str, cert_ids: usize, handling: hoike_core::config::MultiCertId) {
    use std::sync::atomic::{AtomicU64, Ordering};
    static LAST: AtomicU64 = AtomicU64::new(0);
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs();
    let last = LAST.load(Ordering::Relaxed);
    if now.saturating_sub(last) >= 10
        && LAST
            .compare_exchange(last, now, Ordering::Relaxed, Ordering::Relaxed)
            .is_ok()
    {
        tracing::info!(
            ca,
            cert_ids,
            handling = handling.as_str(),
            "OCSP request carries more than one CertID (RFC 9919 allows one); \
             see hoike_requests_multi_certid_total"
        );
    }
}

async fn process_request_inner(
    state: &AppState,
    der_bytes: &[u8],
) -> (Response, String, &'static str) {
    let unknown = || "unknown".to_string();

    let parsed = match parse_ocsp_request(der_bytes) {
        Ok(p) => p,
        Err(e) => {
            debug!(error = %e, "OCSP request parse failed");
            return (
                ocsp_error_response(MALFORMED_REQUEST),
                unknown(),
                "malformed",
            );
        }
    };

    // RFC 9654 nonce validation — applies regardless of policy.
    let nonce_action = parsed.nonce.as_ref().map(|n| validate_nonce(n));
    if let Some(NonceAction::MalformedRequest) = nonce_action {
        debug!(
            nonce_len = parsed.nonce.as_ref().map(|n| n.len()),
            "nonce length rejected"
        );
        crate::obs::record_nonce("unknown", "unknown", "rejected");
        return (
            ocsp_error_response(MALFORMED_REQUEST),
            unknown(),
            "malformed",
        );
    }

    let cert_id = match parsed.cert_ids.first() {
        Some(cid) => cid,
        None => {
            return (
                ocsp_error_response(MALFORMED_REQUEST),
                unknown(),
                "malformed",
            );
        }
    };

    let has_nonce = parsed.nonce.is_some();

    // One resolution against one loaded generation: the entry search and the
    // scope a miss is judged by cannot come from different generations.
    let resolution = state.responder.resolve(cert_id, &parsed.preferred_sig_algs);

    // RFC 9919 §4.1: a client sends exactly one Request, and a pre-signed
    // answer cannot cover several. Whatever the setting, a request with more
    // is counted and logged so an operator can see that a client does this.
    let extra_cert_ids = parsed.cert_ids.len() - 1;
    let multi_certid = state.responder.config.server.multi_certid;
    if extra_cert_ids > 0 {
        let ca = match &resolution {
            Resolution::Hit(result) => result.ca_label.clone(),
            Resolution::Miss(scope) => scope.ca_label.clone(),
            Resolution::OutOfScope => unknown(),
        };
        crate::obs::record_multi_certid(&ca, multi_certid.as_str());
        log_multi_certid(&ca, parsed.cert_ids.len(), multi_certid);
        if multi_certid == hoike_core::config::MultiCertId::Reject {
            return (ocsp_error_response(MALFORMED_REQUEST), ca, "malformed");
        }
    }

    match resolution {
        Resolution::Hit(result) => {
            let ca = result.ca_label.clone();
            let now = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap_or_default()
                .as_secs();
            if now < result.window.this_update_min || now >= result.window.next_update_min {
                return (ocsp_error_response(TRY_LATER), ca, "tryLater");
            }
            crate::obs::record_certid_alg(&ca, &cert_id.hash_alg_oid);
            // Design §3.2: a serial answered by more than one configured scope
            // is a misconfiguration (re-keyed CA, cross-signing, a key shared
            // across a hierarchy migration) that must be visible as a metric,
            // not only in the router's log line.
            if result.scopes_matched > 1 {
                crate::obs::record_routing_collision(&ca, result.scopes_matched);
            }

            // Nonce policy only matters when the request carries a nonce.
            if has_nonce {
                match result.nonce_policy.as_str() {
                    "live" => {
                        crate::obs::record_nonce(&ca, "live", "live");
                        if let Some(live) = state.live_signer_for(&ca) {
                            let nonce_bytes = parsed.nonce.as_ref().unwrap();
                            let source = match hoike_sign::live::extract_status_for_cert(
                                &result.response_bytes,
                                &cert_id.certid_der,
                            ) {
                                Ok(s) => s,
                                Err(e) => {
                                    warn!(error = %e, "failed to extract status for live signing");
                                    return (
                                        ocsp_error_response(INTERNAL_ERROR),
                                        ca,
                                        "internalError",
                                    );
                                }
                            };
                            let mut signer = live.signer.lock().await;
                            let now = std::time::SystemTime::now()
                                .duration_since(std::time::UNIX_EPOCH)
                                .unwrap_or_default()
                                .as_secs();
                            match hoike_sign::live::sign_live_response_with_window::<
                                _,
                                hoike_sign::live::LiveEcdsaSignature,
                            >(
                                &cert_id.certid_der,
                                source.status,
                                nonce_bytes,
                                &live.responder_key_bytes,
                                &mut *signer,
                                now,
                                source.this_update,
                                source
                                    .next_update
                                    .min(result.window.next_update_min)
                                    .min(now.saturating_add(live.validity_secs)),
                                live.responder_cert_der.as_deref(),
                            ) {
                                Ok(response_der) => {
                                    debug!(
                                        ca = result.ca_label,
                                        nonce_len = nonce_bytes.len(),
                                        "signed live response with nonce"
                                    );
                                    return (live_response(&response_der), ca, "live");
                                }
                                Err(e) => {
                                    warn!(error = %e, "live signing failed");
                                    return (
                                        ocsp_error_response(INTERNAL_ERROR),
                                        ca,
                                        "internalError",
                                    );
                                }
                            }
                        }
                        debug!(
                            ca = result.ca_label,
                            "live nonce policy but no signer configured"
                        );
                        return (ocsp_error_response(INTERNAL_ERROR), ca, "internalError");
                    }
                    "forward" => {
                        crate::obs::record_nonce(&ca, "forward", "forwarded");
                        if let Some(url) = &result.forward_to {
                            // F10/S8: select the startup-validated client built
                            // for this CA's trust policy (pinned forward_ca
                            // roots or bundled WebPKI defaults). A missing
                            // client is a config mismatch — never a fallback
                            // to another CA's roots.
                            let Some(client) = state.forward_client_for(&ca) else {
                                warn!(
                                    ca = result.ca_label,
                                    "forward policy but no forwarding client was built for this CA"
                                );
                                return (ocsp_error_response(INTERNAL_ERROR), ca, "internalError");
                            };
                            let insecure = forward_insecure_for(state, &ca);
                            let (response, outcome) =
                                forward_request(client, url, der_bytes, insecure).await;
                            return (response, ca, outcome.status());
                        }
                        // forward_to missing should be caught at config validation,
                        // but handle gracefully at runtime.
                        warn!(ca = result.ca_label, "forward policy but no forward_to URL");
                        return (ocsp_error_response(INTERNAL_ERROR), ca, "internalError");
                    }
                    _ => {
                        // "ignore" — serve pre-signed response without nonce.
                        // RFC 9919 §3.2.1 blesses this.
                        crate::obs::record_nonce(&ca, &result.nonce_policy, "ignored");
                    }
                }
            }

            debug!(
                entry_key = hex::encode(cert_id.entry_key),
                ca = result.ca_label,
                size = result.response_bytes.len(),
                "serving pre-signed response"
            );
            let status = presigned_status_label(&result.response_bytes);
            (ocsp_success_response(&result), ca, status)
        }
        Resolution::Miss(scope) => {
            // Authoritative-complete live path: when the matching scope sees
            // the full certificate population, a serial with no entry is
            // provably never-issued — RFC 6960 certStatus `unknown`, signed
            // on demand with the delegated responder key rather than the
            // unsigned `unauthorized` a partial scope must fall back to.
            // On nodes without a live signer (edges), forward the nonce
            // request to the scope's signer, which synthesizes it.
            //
            // "Authoritative" is the generation's claim as well as the local
            // policy's: a generation the signer downgraded to `partial` is
            // answered `unauthorized` here, with no signing and no
            // forwarding, until a complete generation is admitted again.
            if has_nonce && scope.is_authoritative() {
                let ca = scope.ca_label.clone();
                let now = std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .unwrap_or_default()
                    .as_secs();
                // The same rule a stored entry is served under: nothing is
                // stated about a generation that has not started or has
                // expired, so no fresh `unknown` outlives what was admitted.
                if !scope.window_is_active(now) {
                    return (ocsp_error_response(TRY_LATER), ca, "tryLater");
                }
                if let Some(live) = state.live_signer_for(&ca) {
                    let nonce_bytes = parsed.nonce.as_ref().unwrap();
                    crate::obs::record_nonce(&ca, "live", "live");
                    // thisUpdate is now; nextUpdate never passes the
                    // generation's own deadline (the responder certificate's
                    // notAfter is applied inside the signer).
                    let next_update = now
                        .saturating_add(live.validity_secs)
                        .min(scope.window.next_update_min);
                    return match hoike_sign::live::sign_live_response_with_window::<
                        _,
                        hoike_sign::live::LiveEcdsaSignature,
                    >(
                        &cert_id.certid_der,
                        hoike_sign::live::LiveCertStatus::Unknown,
                        nonce_bytes,
                        &live.responder_key_bytes,
                        &mut *live.signer.lock().await,
                        now,
                        now,
                        next_update,
                        live.responder_cert_der.as_deref(),
                    ) {
                        Ok(response_der) => (live_response(&response_der), ca, "unknown"),
                        Err(e) => {
                            warn!(error = %e, "live unknown signing failed");
                            (ocsp_error_response(INTERNAL_ERROR), ca, "internalError")
                        }
                    };
                } else if let Some(url) = &scope.forward_to {
                    // Edge node: no live signer here — forward the nonce
                    // request to the scope's signer, which synthesizes the
                    // signed unknown.
                    if let Some(client) = state.forward_client_for(&ca) {
                        crate::obs::record_nonce(&ca, &scope.nonce_policy, "forwarded");
                        let insecure = forward_insecure_for(state, &ca);
                        let (response, outcome) =
                            forward_request(client, url, der_bytes, insecure).await;
                        return (response, ca, outcome.status());
                    }
                }
            }
            unauthorized_miss(cert_id)
        }
        Resolution::OutOfScope => unauthorized_miss(cert_id),
    }
}

/// `unauthorized` for a serial this node cannot answer for: an issuer it does
/// not serve, or a serial its bundle does not hold in a scope that cannot
/// prove the serial was never issued.
fn unauthorized_miss(cert_id: &hoike_core::ParsedCertId) -> (Response, String, &'static str) {
    debug!(
        entry_key = hex::encode(cert_id.entry_key),
        serial = hex::encode(&cert_id.serial_number),
        "no entry — returning unauthorized"
    );
    crate::obs::record_certid_alg("unknown", &cert_id.hash_alg_oid);
    crate::obs::audit!(
        event = "request_rejected",
        reason = "unauthorized",
        serial = %hex::encode(&cert_id.serial_number),
        "no bundle entry for requested serial"
    );
    (
        ocsp_error_response(UNAUTHORIZED),
        "unknown".to_string(),
        "unauthorized",
    )
}

/// Whether the CA allows a cleartext `forward_to` (`forward_insecure`).
fn forward_insecure_for(state: &AppState, ca: &str) -> bool {
    state
        .admin
        .config
        .ca
        .iter()
        .find(|c| c.label == ca)
        .is_some_and(|c| c.forward_insecure)
}

/// How a forwarded request ended. The request counter records this, so an
/// error this node produced while forwarding is counted as that error and
/// not as a relayed upstream answer.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ForwardOutcome {
    /// The upstream answered and its body was relayed.
    Relayed,
    /// This node answered `tryLater`: the upstream was unreachable, returned
    /// a non-success HTTP status or the wrong media type, or its body could
    /// not be read.
    TryLater,
    /// This node answered `internalError`: the target is not permitted, or
    /// the upstream body exceeded the size bound.
    InternalError,
}

impl ForwardOutcome {
    /// The `status` label of `hoike_requests_total`.
    fn status(self) -> &'static str {
        match self {
            Self::Relayed => "forwarded",
            Self::TryLater => "tryLater",
            Self::InternalError => "internalError",
        }
    }
}

/// Classify a pre-signed OCSP response into a `{good,revoked}` status label for
/// the request counter. Decoding is skipped entirely (returns `"served"`) when
/// the `metrics` feature is off, keeping the serving hot path allocation-free.
#[cfg(feature = "metrics")]
fn presigned_status_label(response_bytes: &[u8]) -> &'static str {
    match hoike_sign::extract_status_from_response(response_bytes) {
        Ok(hoike_sign::LiveCertStatus::Good) => "good",
        Ok(hoike_sign::LiveCertStatus::Unknown) => "unknown",
        Ok(hoike_sign::LiveCertStatus::Revoked { .. }) => "revoked",
        Err(_) => "served",
    }
}

#[cfg(not(feature = "metrics"))]
#[inline]
fn presigned_status_label(_response_bytes: &[u8]) -> &'static str {
    "served"
}

/// Forward a nonce-bearing OCSP request upstream over `client` — the
/// startup-validated per-CA client selected by the resolved lookup's CA label
/// (F10/S8), so the upstream certificate is validated against exactly that
/// CA's configured trust policy (pinned `forward_ca` roots or the bundled
/// WebPKI defaults). Timeout, redirect, and response-validation policy are
/// those of `forwarding::build_forward_clients` plus the checks below.
async fn forward_request(
    client: &reqwest::Client,
    url: &str,
    der_bytes: &[u8],
    allow_insecure: bool,
) -> (Response, ForwardOutcome) {
    let try_later = || (ocsp_error_response(TRY_LATER), ForwardOutcome::TryLater);
    let internal_error = || {
        (
            ocsp_error_response(INTERNAL_ERROR),
            ForwardOutcome::InternalError,
        )
    };

    let permitted = reqwest::Url::parse(url)
        .is_ok_and(|u| u.scheme() == "https" || (allow_insecure && u.scheme() == "http"));
    if !permitted {
        return internal_error();
    }
    // Defense in depth: `hoike check` refuses a cleartext `forward_to` unless
    // `forward_insecure` is set, but warn at runtime too so an operator who
    // bypassed validation still sees the trusted-channel violation.
    if !url.starts_with("https://") {
        warn!(
            url = url,
            "forwarding OCSP request over a non-TLS channel — bind password/nonce \
             traffic is not confidentiality-protected (FTP_ITC.1)"
        );
    }

    debug!(url = url, "forwarding nonce-bearing request upstream");
    match client
        .post(url)
        .header("Content-Type", CONTENT_TYPE_OCSP_REQUEST)
        .body(der_bytes.to_vec())
        .send()
        .await
    {
        Ok(mut upstream_resp) => {
            let status = upstream_resp.status();
            if !status.is_success() {
                warn!(
                    url = url,
                    status = %status,
                    "upstream OCSP responder returned non-success status"
                );
                return try_later();
            }

            // Validate Content-Type — upstream should return application/ocsp-response.
            let ct_ok = upstream_resp
                .headers()
                .get(CONTENT_TYPE)
                .and_then(|v| v.to_str().ok())
                .map(|ct| {
                    ct.split(';')
                        .next()
                        .is_some_and(|t| t.trim().eq_ignore_ascii_case(CONTENT_TYPE_OCSP_RESPONSE))
                })
                .unwrap_or(false);

            if !ct_ok {
                warn!(
                    url = url,
                    "upstream response has unexpected Content-Type, not application/ocsp-response"
                );
                return try_later();
            }

            const MAX_FORWARD_RESPONSE: usize = 65536;
            if upstream_resp
                .content_length()
                .is_some_and(|n| n > MAX_FORWARD_RESPONSE as u64)
            {
                return internal_error();
            }
            let mut body = Vec::new();
            loop {
                match upstream_resp.chunk().await {
                    Ok(Some(chunk)) => {
                        if chunk.len() > MAX_FORWARD_RESPONSE.saturating_sub(body.len()) {
                            return internal_error();
                        }
                        body.extend_from_slice(&chunk);
                    }
                    Ok(None) => break,
                    Err(e) => {
                        warn!(error = %e, "upstream body read failed");
                        return try_later();
                    }
                }
            }
            (live_response(&body), ForwardOutcome::Relayed)
        }
        Err(e) => {
            warn!(url = url, error = %e, "failed to forward request upstream");
            try_later()
        }
    }
}

fn ocsp_success_response(result: &LookupResult) -> Response {
    let window = &result.window;

    // Per-result expiry check (the bundle-level check in process_request
    // catches most cases, but a multi-CA deployment may have bundles with
    // different windows).
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs();
    if now < window.this_update_min || now >= window.next_update_min {
        return ocsp_error_response(TRY_LATER);
    }

    let etag = format!(
        "\"{}\"",
        hex::encode(Sha256::digest(&result.response_bytes))
    );

    let validity_secs = window
        .next_update_min
        .saturating_sub(window.this_update_min);
    // Advertise a configurable fraction of the validity window (CaConfig
    // max_age_fraction, default 0.5), never exceeding the time actually left
    // until nextUpdate.
    let scaled = (validity_secs as f64 * result.max_age_fraction) as u64;
    let max_age = scaled.min(window.next_update_min.saturating_sub(now));

    let cache_control = format!("max-age={max_age}, public, no-transform, must-revalidate");

    let mut headers = HeaderMap::new();
    headers.insert(
        CONTENT_TYPE,
        HeaderValue::from_static(CONTENT_TYPE_OCSP_RESPONSE),
    );
    headers.insert(ETAG, HeaderValue::from_str(&etag).unwrap());
    headers.insert(
        CACHE_CONTROL,
        HeaderValue::from_str(&cache_control).unwrap(),
    );

    // Last-Modified: thisUpdate (RFC 9919 §7.2)
    if let Ok(last_modified_time) = std::time::SystemTime::UNIX_EPOCH
        .checked_add(std::time::Duration::from_secs(window.this_update_min))
        .ok_or(())
    {
        if let Ok(formatted) = httpdate_format(last_modified_time) {
            headers.insert(LAST_MODIFIED, HeaderValue::from_str(&formatted).unwrap());
        }
    }

    // Expires: nextUpdate
    if let Ok(expires_time) = std::time::SystemTime::UNIX_EPOCH
        .checked_add(std::time::Duration::from_secs(window.next_update_min))
        .ok_or(())
    {
        if let Ok(formatted) = httpdate_format(expires_time) {
            headers.insert(EXPIRES, HeaderValue::from_str(&formatted).unwrap());
        }
    }

    (StatusCode::OK, headers, result.response_bytes.clone()).into_response()
}

fn ocsp_error_response(status_der: &[u8]) -> Response {
    let mut headers = HeaderMap::new();
    headers.insert(
        CONTENT_TYPE,
        HeaderValue::from_static(CONTENT_TYPE_OCSP_RESPONSE),
    );
    headers.insert(
        CACHE_CONTROL,
        HeaderValue::from_static("no-cache, no-store"),
    );

    (StatusCode::OK, headers, status_der.to_vec()).into_response()
}

/// HTTP response for a live-signed OCSP response (nonce-bearing).
/// Not cached — the nonce makes it unique.
fn live_response(response_bytes: &[u8]) -> Response {
    let mut headers = HeaderMap::new();
    headers.insert(
        CONTENT_TYPE,
        HeaderValue::from_static(CONTENT_TYPE_OCSP_RESPONSE),
    );
    headers.insert(
        CACHE_CONTROL,
        HeaderValue::from_static("no-cache, no-store"),
    );
    (StatusCode::OK, headers, response_bytes.to_vec()).into_response()
}

fn httpdate_format(time: std::time::SystemTime) -> std::result::Result<String, ()> {
    let duration = time.duration_since(std::time::UNIX_EPOCH).map_err(|_| ())?;
    let secs = duration.as_secs();

    let days = secs / 86400;
    let time_of_day = secs % 86400;
    let hours = time_of_day / 3600;
    let minutes = (time_of_day % 3600) / 60;
    let seconds = time_of_day % 60;

    let weekday = ["Thu", "Fri", "Sat", "Sun", "Mon", "Tue", "Wed"][(days % 7) as usize];

    let (year, month, day) = days_to_ymd(days);
    let month_name = [
        "Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec",
    ][(month - 1) as usize];

    Ok(format!(
        "{weekday}, {day:02} {month_name} {year} {hours:02}:{minutes:02}:{seconds:02} GMT"
    ))
}

fn days_to_ymd(days: u64) -> (u64, u64, u64) {
    let z = days + 719468;
    let era = z / 146097;
    let doe = z - era * 146097;
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = if m <= 2 { y + 1 } else { y };
    (y, m, d)
}

#[cfg(test)]
mod forwarding_regressions {
    use super::*;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    /// A client mirroring `forwarding::base_client_builder` (same timeout and
    /// no-redirect policy); root material is irrelevant for the cleartext
    /// regressions below.
    fn test_client() -> reqwest::Client {
        reqwest::Client::builder()
            .timeout(std::time::Duration::from_secs(10))
            .redirect(reqwest::redirect::Policy::none())
            .build()
            .expect("test client")
    }

    async fn body(response: Response) -> Vec<u8> {
        axum::body::to_bytes(response.into_body(), 1024)
            .await
            .unwrap()
            .to_vec()
    }

    #[tokio::test]
    async fn cleartext_forwarding_requires_explicit_opt_in() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://{}/", listener.local_addr().unwrap());
        let (response, outcome) = forward_request(&test_client(), &url, b"request", false).await;
        assert_eq!(body(response).await, INTERNAL_ERROR);
        assert_eq!(outcome, ForwardOutcome::InternalError);
        assert!(
            tokio::time::timeout(std::time::Duration::from_millis(50), listener.accept())
                .await
                .is_err()
        );
    }

    #[tokio::test]
    async fn redirects_are_not_followed() {
        let target = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://{}/", listener.local_addr().unwrap());
        let location = format!("http://{}/", target.local_addr().unwrap());
        let server = tokio::spawn(async move {
            let (mut socket, _) = listener.accept().await.unwrap();
            let mut request = [0u8; 4096];
            let _ = socket.read(&mut request).await.unwrap();
            socket.write_all(format!("HTTP/1.1 307 Temporary Redirect\r\nLocation: {location}\r\nContent-Length: 0\r\n\r\n").as_bytes()).await.unwrap();
        });
        let (response, outcome) = forward_request(&test_client(), &url, b"request", true).await;
        assert_eq!(body(response).await, TRY_LATER);
        assert_eq!(outcome, ForwardOutcome::TryLater);
        server.await.unwrap();
        assert!(
            tokio::time::timeout(std::time::Duration::from_millis(50), target.accept())
                .await
                .is_err()
        );
    }

    #[tokio::test]
    async fn chunked_response_is_rejected_before_unbounded_buffering() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://{}/", listener.local_addr().unwrap());
        let server = tokio::spawn(async move {
            let (mut socket, _) = listener.accept().await.unwrap();
            let mut request = [0u8; 4096];
            let _ = socket.read(&mut request).await.unwrap();
            socket.write_all(b"HTTP/1.1 200 OK\r\nContent-Type: application/ocsp-response\r\nTransfer-Encoding: chunked\r\n\r\n").await.unwrap();
            for _ in 0..17 {
                if socket.write_all(b"1000\r\n").await.is_err() {
                    return;
                }
                if socket.write_all(&[42; 4096]).await.is_err() {
                    return;
                }
                if socket.write_all(b"\r\n").await.is_err() {
                    return;
                }
            }
            // No terminating chunk: the bound must trigger without waiting for EOF.
            std::future::pending::<()>().await;
        });
        let (response, outcome) = tokio::time::timeout(
            std::time::Duration::from_secs(2),
            forward_request(&test_client(), &url, b"request", true),
        )
        .await
        .unwrap();
        assert_eq!(body(response).await, INTERNAL_ERROR);
        assert_eq!(outcome, ForwardOutcome::InternalError);
        server.abort();
    }
}
