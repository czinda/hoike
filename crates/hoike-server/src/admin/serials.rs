//! Read-only serial-number query API over the issuance mirror (design §4).
//!
//! Three Viewer+ routes expose the signer's mirror of the CA directory's
//! issued-serial population. The route shapes, status codes, and `detail`
//! bodies are an external contract (Ted's proof-set tooling codes against
//! them); `tests/serials_api.rs` freezes it:
//!
//! - `GET /serials?ca=&cursor=&limit=` — servable rows ordered by serial,
//!   keyset pagination. The cursor is the last returned serial (hex);
//!   `next_cursor` is null when no more pages remain.
//! - `GET /serials/{serial-hex}?ca=` — point lookup, including `excluded`
//!   rows: the diagnostic truth about one serial.
//! - `GET /serials/changes?ca=&since=` — rows ordered by
//!   `(changed_at, serial)`. `since` is `<changed_at>:<serial-hex>`; absent
//!   means "from the beginning", and a well-formed cursor that predates
//!   available history naturally pages from its position. `next_cursor` is
//!   the resume position of the last returned row (null only for an empty
//!   page), so incremental consumers can persist it across polls.
//!
//! Every request that passes RBAC is audit-logged (`event =
//! "serials_query"`, with the raw requested label) and counted
//! (`hoike_serials_query_total{ca,kind}`) under the resolved CA label —
//! the fixed `"unknown"` sentinel when resolution fails, so counter
//! cardinality bounds to the configured CA set plus one. These handlers
//! never mutate the mirror.

use axum::Json;
use axum::extract::{Path, Query, State};
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use serde::{Deserialize, Serialize};
use std::sync::Arc;

use hoike_core::config::SourceConfig;
use hoike_sign::mirror::{MirrorRow, MirrorStatus, Store};

use super::rbac::Authenticated;
use crate::state::{AppState, OperatorRole};

/// Default page size for enumeration and change pages.
const DEFAULT_LIMIT: u32 = 10_000;
/// Largest accepted `limit` value.
const MAX_LIMIT: u32 = 50_000;

/// Longest accepted `?ca=` value. Real labels are short, and config
/// validation already bounds them; this bounds what an *unresolved* label can
/// cost before it is rejected.
const MAX_CA_LEN: usize = 256;
/// Longest accepted serial, cursor or `since` value, in bytes.
///
/// Comfortably above any real serial (RFC 5280 caps them at 20 octets, so 40
/// hex characters) while keeping `hex::decode` allocations and audit lines
/// bounded. Hyper applies no default URI-length cap, so without this an
/// authenticated Viewer could spend arbitrary request body on allocation and
/// log volume.
const MAX_PARAM_LEN: usize = 1024;

/// Reject an over-long query parameter before it reaches `hex::decode`, an
/// allocation, or the audit log.
fn bounded<'a>(name: &str, value: &'a str, max: usize) -> Result<&'a str, String> {
    if value.len() > max {
        return Err(format!(
            "invalid {name}: longer than {max} bytes ({} given)",
            value.len()
        ));
    }
    Ok(value)
}

/// Bound every parameter a request carries, before anything is logged or
/// decoded. Returns the detail string for a 400 on the first violation.
fn bounded_all(ca: &str, params: &[(&str, Option<&str>)]) -> Result<(), String> {
    bounded("ca", ca, MAX_CA_LEN)?;
    for (name, value) in params {
        if let Some(value) = value {
            bounded(name, value, MAX_PARAM_LEN)?;
        }
    }
    Ok(())
}

#[derive(Deserialize)]
pub struct EnumerateParams {
    #[serde(default)]
    ca: String,
    #[serde(default)]
    cursor: Option<String>,
    #[serde(default)]
    limit: Option<String>,
}

#[derive(Deserialize)]
pub struct PointParams {
    #[serde(default)]
    ca: String,
}

#[derive(Deserialize)]
pub struct ChangesParams {
    #[serde(default)]
    ca: String,
    #[serde(default)]
    since: Option<String>,
}

/// One page of rows plus the continuation cursor.
#[derive(Serialize)]
struct SerialsPage {
    ca: String,
    rows: Vec<SerialRow>,
    next_cursor: Option<String>,
}

/// One mirrored serial as served over the API. Field names and value shapes
/// are the external contract: `serial` is hex; `status` is
/// `"good" | "revoked" | "excluded"`; `revoked_on`/`rev_reason` are null
/// unless revoked; `not_after` is unix seconds or null; `changed_at` is
/// unix seconds.
///
/// Deliberately local to this module (not derived on the `hoike-sign`
/// types) so the mirror crate stays serialization-free and the wire format
/// has exactly one owner: this route table.
#[derive(Serialize)]
struct SerialRow {
    serial: String,
    status: &'static str,
    revoked_on: Option<u64>,
    rev_reason: Option<u32>,
    not_after: Option<u64>,
    changed_at: u64,
}

impl From<MirrorRow> for SerialRow {
    fn from(row: MirrorRow) -> Self {
        let (status, revoked_on, rev_reason) = match row.status {
            MirrorStatus::Good => ("good", None, None),
            MirrorStatus::Revoked {
                revoked_on,
                rev_reason,
            } => ("revoked", Some(revoked_on), rev_reason),
            MirrorStatus::Excluded => ("excluded", None, None),
        };
        SerialRow {
            serial: hex::encode(&row.serial),
            status,
            revoked_on,
            rev_reason,
            not_after: row.not_after,
            changed_at: row.changed_at,
        }
    }
}

pub async fn enumerate(
    State(state): State<AppState>,
    auth: Authenticated,
    Query(params): Query<EnumerateParams>,
) -> impl IntoResponse {
    if let Err(e) = auth.require_role(OperatorRole::Viewer) {
        return e;
    }
    // Bound before the audit line: an over-long `ca` must not be written to
    // the log at full length on its way to being rejected.
    if let Err(detail) = bounded_all(
        &params.ca,
        &[
            ("cursor", params.cursor.as_deref()),
            ("limit", params.limit.as_deref()),
        ],
    ) {
        return bad_request(&detail);
    }
    crate::obs::audit!(
        event = "serials_query",
        ca = %params.ca,
        kind = "enumerate",
        operator = %auth.operator_name,
        "serial enumeration queried"
    );

    let store = match resolve_and_count(&state, &params.ca, "enumerate").await {
        Ok(store) => store,
        Err(e) => return e,
    };
    let after = match parse_serial_cursor(params.cursor.as_deref()) {
        Ok(after) => after,
        Err(detail) => return bad_request(&detail),
    };
    let limit = match parse_limit(params.limit.as_deref()) {
        Ok(limit) => limit,
        Err(detail) => return bad_request(&detail),
    };

    match store.page_servable(&params.ca, after.as_deref(), limit) {
        Ok((rows, next)) => Json(SerialsPage {
            ca: params.ca.clone(),
            rows: rows.into_iter().map(Into::into).collect(),
            next_cursor: next.map(hex::encode),
        })
        .into_response(),
        Err(e) => mirror_error(e),
    }
}

pub async fn point(
    State(state): State<AppState>,
    auth: Authenticated,
    Path(serial_hex): Path<String>,
    Query(params): Query<PointParams>,
) -> impl IntoResponse {
    if let Err(e) = auth.require_role(OperatorRole::Viewer) {
        return e;
    }
    if let Err(detail) = bounded_all(&params.ca, &[("serial", Some(&serial_hex))]) {
        return bad_request(&detail);
    }
    crate::obs::audit!(
        event = "serials_query",
        ca = %params.ca,
        kind = "point",
        operator = %auth.operator_name,
        serial = %serial_hex,
        "serial point lookup queried"
    );

    let store = match resolve_and_count(&state, &params.ca, "point").await {
        Ok(store) => store,
        Err(e) => return e,
    };
    let serial = match hex::decode(&serial_hex) {
        Ok(serial) => serial,
        Err(e) => return bad_request(&format!("invalid serial hex: {e}")),
    };

    match store.point_lookup(&params.ca, &serial) {
        Ok(Some(row)) => Json(SerialRow::from(row)).into_response(),
        Ok(None) => not_found("serial not found"),
        Err(e) => mirror_error(e),
    }
}

pub async fn changes(
    State(state): State<AppState>,
    auth: Authenticated,
    Query(params): Query<ChangesParams>,
) -> impl IntoResponse {
    if let Err(e) = auth.require_role(OperatorRole::Viewer) {
        return e;
    }
    if let Err(detail) = bounded_all(&params.ca, &[("since", params.since.as_deref())]) {
        return bad_request(&detail);
    }
    crate::obs::audit!(
        event = "serials_query",
        ca = %params.ca,
        kind = "changes",
        operator = %auth.operator_name,
        "serial change page queried"
    );

    let store = match resolve_and_count(&state, &params.ca, "changes").await {
        Ok(store) => store,
        Err(e) => return e,
    };
    let after = match parse_since(params.since.as_deref()) {
        Ok(after) => after,
        Err(detail) => return bad_request(&detail),
    };

    match store.page_changes(
        &params.ca,
        after.as_ref().map(|(t, s)| (*t, s.as_slice())),
        DEFAULT_LIMIT,
    ) {
        Ok((rows, next)) => {
            // The changes cursor is the resume position, not a "more pages"
            // flag: an incremental consumer that exhausts the history must
            // still learn where it ended so it can poll from there. Derive
            // it from the last row when the page is the final one (the
            // store only reports a cursor while more rows remain).
            let next_cursor = next
                .or_else(|| rows.last().map(|r| (r.changed_at, r.serial.clone())))
                .map(|(changed_at, serial)| format!("{changed_at}:{}", hex::encode(serial)));
            Json(SerialsPage {
                ca: params.ca.clone(),
                rows: rows.into_iter().map(Into::into).collect(),
                next_cursor,
            })
            .into_response()
        }
        Err(e) => mirror_error(e),
    }
}

/// Resolve a CA label to its issuance mirror, or the contract's 404.
///
/// Precedence: an edge node (no signer context) cannot answer for any
/// label, so that fact dominates; then the label must exist in this node's
/// configuration; then the scope must actually be mirror-backed — a CRL
/// source holds no issued-serial population at all, and a dogtag-sync scope
/// whose mirror is absent (e.g. a build without the feature) is equally
/// unanswerable here. All three carry 404 with distinct `detail` bodies.
// The Err variant is a full axum Response by design (handlers `return` it
// directly), matching `Authenticated::require_role`'s accepted large-move.
#[allow(clippy::result_large_err)]
async fn resolve_mirror(state: &AppState, label: &str) -> Result<Arc<Store>, Response> {
    let Some(ctx) = state.signer.as_ref() else {
        return Err(not_found("no issuance mirror on this node"));
    };
    let Some(ca_config) = state.admin.config.ca.iter().find(|ca| ca.label == label) else {
        return Err(not_found("unknown CA label"));
    };
    if !matches!(
        ca_config.source.as_ref(),
        Some(SourceConfig::DogtagSync { .. })
    ) {
        return Err(not_found("CA scope has no issuance mirror"));
    }
    // Clone the Arc out and drop the lock before querying: the same mutex
    // serializes the background signer loop, and the store has its own
    // internal lock.
    let store = {
        let sources = ctx.sources.lock().await;
        sources.mirrors().get(label).cloned()
    };
    store.ok_or_else(|| not_found("CA scope has no issuance mirror"))
}

/// Sentinel `ca` label for serials queries whose label did not resolve:
/// bounds the request counter's cardinality to the configured CA set plus
/// one, whatever clients send.
const UNRESOLVED_CA_LABEL: &str = "unknown";

/// Resolve `label` to its issuance mirror for a `kind` query and count the
/// request under the resolution outcome.
///
/// The counter's `ca` value is the RESOLVED label — on success the
/// configured CA label (the requested label, which resolution matched
/// against `config.ca`), on any resolution 404 the fixed
/// [`UNRESOLVED_CA_LABEL`] sentinel — never raw query input: an
/// authenticated client must not be able to mint unbounded or unboundedly
/// long `hoike_serials_query_total` series. Every request is still
/// counted, resolved or not; the raw requested label stays in the audit
/// event.
// The Err variant is a full axum Response by design (handlers `return` it
// directly), matching `Authenticated::require_role`'s accepted large-move.
#[allow(clippy::result_large_err)]
async fn resolve_and_count(
    state: &AppState,
    label: &str,
    kind: &'static str,
) -> Result<Arc<Store>, Response> {
    let resolved = resolve_mirror(state, label).await;
    let counted_ca = if resolved.is_ok() {
        label
    } else {
        UNRESOLVED_CA_LABEL
    };
    crate::obs::record_serials_query(counted_ca, kind);
    resolved
}

/// Keyset cursor for enumeration: the hex serial of the last returned row.
/// Absent means "from the beginning"; a present value must be non-empty
/// valid hex (the API only ever emits non-empty hex cursors — anything else
/// is a client error, failing loud rather than silently restarting the
/// walk).
fn parse_serial_cursor(raw: Option<&str>) -> Result<Option<Vec<u8>>, String> {
    let Some(raw) = raw else {
        return Ok(None);
    };
    if raw.is_empty() {
        return Err("invalid cursor: expected non-empty serial hex".into());
    }
    hex::decode(raw)
        .map(Some)
        .map_err(|e| format!("invalid cursor hex: {e}"))
}

/// Page size: absent means the default; a present value must be an integer
/// in 1..=50000.
fn parse_limit(raw: Option<&str>) -> Result<u32, String> {
    let Some(raw) = raw else {
        return Ok(DEFAULT_LIMIT);
    };
    raw.parse::<u32>()
        .ok()
        .filter(|limit| (1..=MAX_LIMIT).contains(limit))
        .ok_or_else(|| {
            format!("invalid limit '{raw}': must be an integer between 1 and {MAX_LIMIT}")
        })
}

/// Change cursor: `<changed_at>:<serial-hex>`. Absent means "from the
/// beginning". A well-formed cursor is used as-is (one that predates
/// available history naturally yields the full set with a fresh cursor);
/// malformed values are client errors.
fn parse_since(raw: Option<&str>) -> Result<Option<(u64, Vec<u8>)>, String> {
    let Some(raw) = raw else {
        return Ok(None);
    };
    let invalid = || format!("invalid since cursor '{raw}': expected <changed_at>:<serial-hex>");
    let Some((changed_at, serial_hex)) = raw.split_once(':') else {
        return Err(invalid());
    };
    let changed_at: u64 = changed_at.parse().map_err(|_| invalid())?;
    if serial_hex.is_empty() {
        return Err(invalid());
    }
    let serial = hex::decode(serial_hex).map_err(|_| invalid())?;
    Ok(Some((changed_at, serial)))
}

fn bad_request(detail: &str) -> Response {
    (
        StatusCode::BAD_REQUEST,
        Json(serde_json::json!({ "detail": detail })),
    )
        .into_response()
}

fn not_found(detail: &str) -> Response {
    (
        StatusCode::NOT_FOUND,
        Json(serde_json::json!({ "detail": detail })),
    )
        .into_response()
}

fn mirror_error(e: hoike_sign::SignError) -> Response {
    (
        StatusCode::INTERNAL_SERVER_ERROR,
        Json(serde_json::json!({ "detail": format!("mirror query failed: {e}") })),
    )
        .into_response()
}
