//! Liveness and readiness probes.
//!
//! `GET /healthz` answers 200 while the process serves HTTP. `GET /readyz`
//! answers 200 when every configured CA has a bundle loaded and the clock is
//! inside that bundle's validity window, and 503 otherwise, with the reason
//! per CA in the body. A node outside the window still answers OCSP — with
//! responses clients reject as stale — so readiness is what lets a load
//! balancer take it out of rotation.
//!
//! The routes live on `server.health_listen` and on `server.metrics_listen`,
//! never on the OCSP port: every path there is an OCSP request (RFC 6960
//! appendix A.1).

use axum::Router;
use axum::extract::State;
use axum::http::{StatusCode, header};
use axum::response::{IntoResponse, Response};
use axum::routing::get;

use crate::AppState;

/// The two probe routes.
pub fn routes() -> Router<AppState> {
    Router::new()
        .route("/healthz", get(healthz))
        .route("/readyz", get(readyz))
}

/// A router with only the probes, for `server.health_listen`.
pub fn build_health_router(state: AppState) -> Router {
    routes().with_state(state)
}

async fn healthz() -> Response {
    text(StatusCode::OK, "ok\n".into())
}

async fn readyz(State(state): State<AppState>) -> Response {
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs();
    let (status, body) = readiness_at(&state, now);
    text(status, body)
}

/// The readiness answer at `now`: the status and a JSON body. Separate from
/// the handler so a test can ask about a clock other than the real one.
pub fn readiness_at(state: &AppState, now: u64) -> (StatusCode, String) {
    let cas = state.responder.readiness(now);
    let ready = !cas.is_empty() && cas.iter().all(|ca| ca.state.is_ready());
    let body = serde_json::json!({
        "ready": ready,
        "cas": cas
            .iter()
            .map(|ca| {
                serde_json::json!({
                    "ca": ca.label,
                    "state": ca.state.as_str(),
                    "valid_until": ca.valid_until,
                })
            })
            .collect::<Vec<_>>(),
    });
    let status = if ready {
        StatusCode::OK
    } else {
        StatusCode::SERVICE_UNAVAILABLE
    };
    (status, format!("{body}\n"))
}

fn text(status: StatusCode, body: String) -> Response {
    let content_type = if body.starts_with('{') {
        "application/json"
    } else {
        "text/plain; charset=utf-8"
    };
    (
        status,
        [
            (header::CONTENT_TYPE, content_type),
            // A probe answer is about this instant.
            (header::CACHE_CONTROL, "no-store"),
        ],
        body,
    )
        .into_response()
}
