//! Signer state and activation.
//!
//! `GET /api/admin/signer` reports whether this node is signing, and every
//! other signer it has seen. `POST /api/admin/signer/activate` is the one way
//! a standby or stalled signer starts signing without a restart — the
//! operator's statement that every other signer for these CAs is stopped.

use axum::Json;
use axum::extract::State;
use axum::http::StatusCode;
use axum::response::IntoResponse;

use super::rbac::Authenticated;
use crate::signer_control::SignerHold;
use crate::state::{AppState, OperatorRole};

fn detail(status: StatusCode, detail: impl Into<String>) -> axum::response::Response {
    (status, Json(serde_json::json!({"detail": detail.into()}))).into_response()
}

/// One CA where another node has announced a generation this node does not
/// hold.
#[derive(serde::Serialize)]
struct Behind {
    ca: String,
    origin_node: String,
    announced_epoch: u64,
    local_epoch: Option<u64>,
}

/// Announcements in the gossip generation table that are ahead of, or forked
/// from, what this node holds for a CA it signs. A signer activated in that
/// position would number its next generation below — or level with — one the
/// fleet may already hold.
async fn behind_the_fleet(state: &AppState) -> Vec<Behind> {
    let Some(gossip) = state.gossip.as_ref() else {
        return Vec::new();
    };
    let scopes = crate::signed_scopes(&state.admin.config);
    let me = gossip.identity().name.clone();
    let mut out = Vec::new();
    for record in gossip.generations().await {
        if record.origin_node == me {
            continue;
        }
        let Some((ca, _)) = scopes
            .iter()
            .find(|(_, ikh)| hex::encode(ikh) == record.issuer_key_hash)
        else {
            continue;
        };
        let local = state
            .responder
            .generation_mark(&record.producer_id, &record.issuer_key_hash);
        let ahead = match local {
            None => true,
            Some((epoch, digest)) => {
                record.epoch > epoch
                    || (record.epoch == epoch && record.manifest_digest != hex::encode(digest))
            }
        };
        if ahead {
            out.push(Behind {
                ca: ca.clone(),
                origin_node: record.origin_node.clone(),
                announced_epoch: record.epoch,
                local_epoch: local.map(|(e, _)| e),
            });
        }
    }
    out.sort_by(|a, b| (&a.ca, &a.origin_node).cmp(&(&b.ca, &b.origin_node)));
    out
}

pub async fn get_signer(State(state): State<AppState>, auth: Authenticated) -> impl IntoResponse {
    if let Err(e) = auth.require_role(OperatorRole::Viewer) {
        return e;
    }
    let Some(ctx) = state.signer.as_ref() else {
        return Json(serde_json::json!({"signs": false})).into_response();
    };
    let hold = ctx.control.hold();
    let stalled_by = match &hold {
        Some(SignerHold::Stalled(seen)) => Some(seen.clone()),
        _ => None,
    };
    Json(serde_json::json!({
        "signs": true,
        "state": ctx.control.state_name(),
        "detail": hold.as_ref().map(|h| h.to_string()),
        "stalled_by": stalled_by,
        "on_foreign_signer": ctx.control.policy().as_str(),
        "chain_generations": state.admin.config.signer.chain_generations,
        "foreign_generation_total": ctx.control.foreign_total(),
        "foreign_generations": ctx.control.foreign_seen(),
        "behind_fleet": behind_the_fleet(&state).await,
    }))
    .into_response()
}

#[derive(serde::Deserialize, Default)]
#[serde(deny_unknown_fields)]
struct ActivateRequest {
    /// Activate even though another node has announced a generation this
    /// node does not hold.
    #[serde(default)]
    force: bool,
}

pub async fn activate(
    State(state): State<AppState>,
    auth: Authenticated,
    body: axum::body::Bytes,
) -> impl IntoResponse {
    if let Err(e) = auth.require_role(OperatorRole::Administrator) {
        return e;
    }
    let request: ActivateRequest = if body.iter().all(u8::is_ascii_whitespace) {
        ActivateRequest::default()
    } else {
        match serde_json::from_slice(&body) {
            Ok(r) => r,
            Err(e) => {
                return detail(
                    StatusCode::BAD_REQUEST,
                    format!("invalid request body: {e}"),
                );
            }
        }
    };
    let Some(ctx) = state.signer.as_ref() else {
        return detail(
            StatusCode::BAD_REQUEST,
            "server mode does not sign (requires combined or signer mode)",
        );
    };

    // Under the signing lock: activation never lands in the middle of a
    // pass, a standby reload, or an on-demand sign.
    let _sources = ctx.sources.lock().await;
    let Some(hold) = ctx.control.hold() else {
        return Json(serde_json::json!({"status": "ok", "state": "active", "was": "active"}))
            .into_response();
    };

    // Take in whatever was delivered to the bundle directory since the last
    // poll, so the first epoch this node signs follows the newest generation
    // it could have known about.
    if let Err(e) = state.responder.reload() {
        crate::obs::record_bundle_load_failure("all", crate::obs::load_failure_reason(&e));
        if !request.force {
            return detail(
                StatusCode::CONFLICT,
                format!(
                    "not activated: the bundles on disk could not be loaded ({e}). Fix the \
                     bundle directory, or send {{\"force\": true}} to activate on the \
                     generation already loaded"
                ),
            );
        }
    }
    let behind = behind_the_fleet(&state).await;
    if !behind.is_empty() && !request.force {
        return (
            StatusCode::CONFLICT,
            Json(serde_json::json!({
                "detail": "not activated: another node has announced a generation this node \
                           does not hold. Import the latest published bundle for each CA \
                           listed (hoike import, or copy it to the bundle directory), or send \
                           {\"force\": true} once the other signer is known to be stopped and \
                           its generation is to be superseded",
                "behind_fleet": behind,
            })),
        )
            .into_response();
    }

    ctx.control.activate();
    crate::obs::audit!(
        event = "signer_activated",
        operator = %auth.operator_name,
        was = hold.as_str(),
        forced = request.force,
        behind = behind.len(),
        "signer activated by an operator"
    );
    tracing::warn!(
        operator = %auth.operator_name,
        was = hold.as_str(),
        forced = request.force,
        "signer activated: this node now signs at its next pass"
    );
    Json(serde_json::json!({
        "status": "ok",
        "state": "active",
        "was": hold.as_str(),
        "forced": request.force,
        "behind_fleet": behind,
        "next": "the next scheduled pass signs; POST /api/admin/sign/all signs now",
    }))
    .into_response()
}
