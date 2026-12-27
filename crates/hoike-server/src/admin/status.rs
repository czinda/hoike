use axum::Json;
use axum::extract::{Path, State};
use axum::response::IntoResponse;
use serde::Serialize;

use super::rbac::Authenticated;
use crate::state::{AppState, OperatorRole};

#[derive(Serialize)]
struct ServerStatus {
    version: &'static str,
    mode: String,
    listen: String,
    uptime_secs: u64,
    bundle_count: usize,
    total_entries: u64,
    scope_count: usize,
}

pub async fn get_status(State(state): State<AppState>, auth: Authenticated) -> impl IntoResponse {
    if let Err(e) = auth.require_role(OperatorRole::Viewer) {
        return e;
    }
    let uptime = state.admin.started_at.elapsed().as_secs();
    Json(ServerStatus {
        version: env!("CARGO_PKG_VERSION"),
        mode: state.admin.config.server.mode.to_string(),
        listen: state.admin.config.server.listen.clone(),
        uptime_secs: uptime,
        bundle_count: state.responder.bundle_count(),
        total_entries: state.responder.total_entries(),
        scope_count: state.responder.scope_count(),
    })
    .into_response()
}

#[derive(Serialize)]
struct BundleInfo {
    ca_label: String,
    producer_id: String,
    bundle_id: String,
    epoch: u64,
    /// The completeness in force: `authoritative-complete` only when both
    /// the configuration and the admitted generation claim it.
    completeness: String,
    /// What the configuration asks for. Differs from `completeness` while a
    /// downgraded generation is in service.
    configured_completeness: String,
    entry_count: u64,
    window: Option<WindowInfo>,
    /// Latest revocation time in the generation (unix seconds), when the
    /// signer recorded one.
    newest_revocation: Option<u64>,
    /// Seconds from that time to this node serving it; `null` until a
    /// generation with a later revocation has arrived in this process.
    revocation_lag_secs: Option<u64>,
}

#[derive(Serialize, Clone)]
struct WindowInfo {
    produced_at: u64,
    this_update_min: u64,
    next_update_min: u64,
    next_update_max: u64,
}

pub async fn get_bundles(State(state): State<AppState>, auth: Authenticated) -> impl IntoResponse {
    if let Err(e) = auth.require_role(OperatorRole::Viewer) {
        return e;
    }
    // `bundle_scopes` yields one record per CertID scope, and a bundle signed
    // with `certid_compat = "dual"` has two scopes for one CA (the SHA-1 and
    // SHA-256 forms of the same issuer). This route lists bundles, so each
    // loaded bundle appears once.
    let mut seen = std::collections::HashSet::new();
    let bundles: Vec<BundleInfo> = state
        .responder
        .bundle_scopes()
        .into_iter()
        .filter(|s| seen.insert((s.ca_label.clone(), s.bundle_id.clone())))
        .map(|s| BundleInfo {
            ca_label: s.ca_label,
            producer_id: s.producer_id,
            bundle_id: s.bundle_id,
            epoch: s.epoch,
            completeness: s.completeness,
            configured_completeness: s.configured_completeness,
            entry_count: s.entry_count,
            window: Some(WindowInfo {
                produced_at: s.window.produced_at,
                this_update_min: s.window.this_update_min,
                next_update_min: s.window.next_update_min,
                next_update_max: s.window.next_update_max,
            }),
            newest_revocation: s.newest_revocation,
            revocation_lag_secs: s.revocation_lag_secs,
        })
        .collect();

    Json(serde_json::json!({
        "bundles": bundles,
        "total_entries": state.responder.total_entries(),
    }))
    .into_response()
}

pub async fn get_bundle_detail(
    State(state): State<AppState>,
    auth: Authenticated,
    Path(label): Path<String>,
) -> impl IntoResponse {
    if let Err(e) = auth.require_role(OperatorRole::Viewer) {
        return e;
    }
    let scopes = state.responder.scope_info();
    let scope = scopes.iter().find(|(l, _, _)| l == &label);
    match scope {
        Some((ca_label, epoch, completeness)) => Json(serde_json::json!({
            "ca_label": ca_label,
            "epoch": epoch,
            "completeness": completeness,
        }))
        .into_response(),
        None => (
            axum::http::StatusCode::NOT_FOUND,
            Json(serde_json::json!({"detail": format!("CA '{label}' not found")})),
        )
            .into_response(),
    }
}

pub async fn get_certs(State(state): State<AppState>, auth: Authenticated) -> impl IntoResponse {
    if let Err(e) = auth.require_role(OperatorRole::Viewer) {
        return e;
    }
    let mut certs = Vec::new();
    for ca in &state.admin.config.ca {
        if let Some(cert_path) = &ca.responder_cert {
            if let Ok(cert_der) = std::fs::read(cert_path) {
                if let Ok(info) = hoike_sign::rotation::format_cert_info(&cert_der) {
                    certs.push(serde_json::json!({
                        "ca_label": ca.label,
                        "subject": info.subject,
                        "issuer": info.issuer,
                        "not_before": info.not_before,
                        "not_after": info.not_after,
                        "is_expired": info.is_expired,
                        "days_remaining": info.days_remaining,
                        "has_ocsp_signing_eku": info.has_ocsp_signing_eku,
                    }));
                }
            }
        }
    }
    Json(serde_json::json!({ "certs": certs })).into_response()
}

pub async fn get_rotation(State(state): State<AppState>, auth: Authenticated) -> impl IntoResponse {
    if let Err(e) = auth.require_role(OperatorRole::Viewer) {
        return e;
    }
    let mut statuses = Vec::new();
    for ca in &state.admin.config.ca {
        if let Some(cert_path) = &ca.responder_cert {
            if let Ok(cert_der) = std::fs::read(cert_path) {
                let renew_before = ca
                    .key_rotation
                    .as_ref()
                    .map(|kr| kr.renew_before_days * 86400)
                    .unwrap_or(7 * 86400);
                match hoike_sign::rotation::check_rotation_needed(&cert_der, renew_before) {
                    Ok(status) => {
                        let (status_str, expires_in) = match status {
                            hoike_sign::rotation::RotationStatus::Ok { expires_in_secs } => {
                                ("ok", Some(expires_in_secs))
                            }
                            hoike_sign::rotation::RotationStatus::RenewSoon { expires_in_secs } => {
                                ("renew_soon", Some(expires_in_secs))
                            }
                            hoike_sign::rotation::RotationStatus::Expired => ("expired", None),
                        };
                        statuses.push(serde_json::json!({
                            "ca_label": ca.label,
                            "status": status_str,
                            "expires_in_secs": expires_in,
                        }));
                    }
                    Err(e) => {
                        statuses.push(serde_json::json!({
                            "ca_label": ca.label,
                            "status": "error",
                            "error": e.to_string(),
                        }));
                    }
                }
            }
        }
    }
    Json(serde_json::json!({ "rotation": statuses })).into_response()
}

pub async fn get_gossip(State(state): State<AppState>, auth: Authenticated) -> impl IntoResponse {
    if let Err(e) = auth.require_role(OperatorRole::Viewer) {
        return e;
    }

    let Some(gossip) = state.gossip.as_ref() else {
        // Config may mark gossip enabled, but if no live node is attached the
        // fleet view has nothing to show — report disabled rather than fabricate.
        let configured = state
            .admin
            .config
            .gossip
            .as_ref()
            .is_some_and(|g| g.enabled);
        return Json(serde_json::json!({
            "enabled": false,
            "configured": configured,
            "message": if configured {
                "gossip is enabled in config but no gossip node is running"
            } else {
                "gossip is disabled"
            },
            "members": [],
            "generations": [],
        }))
        .into_response();
    };

    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);

    let members = gossip.members().await;
    let gens = gossip.generations().await;

    // Highest epoch seen for each scope (producer_id, issuer_key_hash), across
    // every node. A node's distance below this is its propagation lag.
    let mut scope_max: std::collections::HashMap<(String, String), u64> =
        std::collections::HashMap::new();
    for g in &gens {
        let key = (g.producer_id.clone(), g.issuer_key_hash.clone());
        let e = scope_max.entry(key).or_insert(0);
        if g.epoch > *e {
            *e = g.epoch;
        }
    }

    let members_json: Vec<_> = members
        .iter()
        .map(|m| {
            serde_json::json!({
                "name": m.name,
                "addr": m.addr.to_string(),
                "incarnation": m.incarnation,
                "state": m.state,
                "is_self": m.is_self,
            })
        })
        .collect();

    let generations_json: Vec<_> = gens
        .iter()
        .map(|g| {
            let scope_key = (g.producer_id.clone(), g.issuer_key_hash.clone());
            let max_epoch = scope_max.get(&scope_key).copied().unwrap_or(g.epoch);
            let epochs_behind = max_epoch.saturating_sub(g.epoch);
            let age_secs = now.saturating_sub(g.last_seen_unix);
            serde_json::json!({
                "origin_node": g.origin_node,
                "producer_id": g.producer_id,
                "issuer_key_hash": g.issuer_key_hash,
                "epoch": g.epoch,
                "manifest_digest": g.manifest_digest,
                "last_seen_unix": g.last_seen_unix,
                "age_secs": age_secs,
                "epochs_behind": epochs_behind,
                "stale": epochs_behind > 0,
            })
        })
        .collect();

    let nodes_json: Vec<_> = crate::fleet::node_freshness(&gens)
        .into_iter()
        .map(|n| {
            serde_json::json!({
                "node": n.node,
                "epochs_behind": n.epochs_behind,
                "last_seen_unix": n.last_seen_unix,
                "age_secs": now.saturating_sub(n.last_seen_unix),
            })
        })
        .collect();

    let id = gossip.identity();
    Json(serde_json::json!({
        "enabled": true,
        "configured": true,
        "nodes": nodes_json,
        "self": {
            "name": id.name,
            "addr": id.addr.to_string(),
            "incarnation": id.incarnation,
        },
        "member_count": members.len(),
        "members": members_json,
        "generations": generations_json,
    }))
    .into_response()
}

pub async fn get_config(State(state): State<AppState>, auth: Authenticated) -> impl IntoResponse {
    if let Err(e) = auth.require_role(OperatorRole::Viewer) {
        return e;
    }
    let config = &state.admin.config;
    let crl_fetch = hoike_sign::crl_fetch::statuses();
    Json(serde_json::json!({
        "server": {
            "mode": config.server.mode,
            "listen": config.server.listen,
            "max_request": config.server.max_request,
        },
        "storage": {
            "bundle_dir": config.storage.bundle_dir.display().to_string(),
            "state_db": config.storage.state_db.display().to_string(),
            "seal_trust_anchors": config.storage.seal_trust_anchors.as_ref().map(|v| v.iter().map(|p| p.display().to_string()).collect::<Vec<_>>()),
        },
        "cas": config.ca.iter().map(|ca| serde_json::json!({
            "label": ca.label,
            "nonce_policy": ca.nonce_policy,
            "completeness": ca.completeness,
            "sig_alg": ca.sig_alg,
            "batch_interval": ca.batch_interval,
            "validity_secs": ca.validity_secs,
            "has_signing_key": ca.signing_key.is_some(),
            "has_responder_cert": ca.responder_cert.is_some(),
            "has_seal_key": ca.seal_key.is_some() || ca.seal_signing_key.is_some(),
            "source_type": ca.source.as_ref().map(|s| match s {
                hoike_core::config::SourceConfig::Crl { .. } => "crl",
                hoike_core::config::SourceConfig::DogtagSync { .. } => "dogtag-sync",
            }),
            // For a CRL source configured by URL: the fetcher's state (last
            // attempt and result, the cached CRL's window and number).
            "crl_fetch": crl_fetch.iter().find(|(label, _)| *label == ca.label).map(|(_, status)| status),
        })).collect::<Vec<_>>(),
        "gossip": config.gossip.as_ref().map(|g| serde_json::json!({
            "enabled": g.enabled,
            "bind": g.bind,
            "seeds": g.seeds,
            "node_name": g.node_name,
        })),
    }))
    .into_response()
}

pub async fn get_state(State(state): State<AppState>, auth: Authenticated) -> impl IntoResponse {
    if let Err(e) = auth.require_role(OperatorRole::Viewer) {
        return e;
    }
    let state_path = state.admin.config.storage.state_db.join("state.json");
    match std::fs::read_to_string(&state_path) {
        Ok(contents) => match serde_json::from_str::<serde_json::Value>(&contents) {
            Ok(val) => Json(val).into_response(),
            Err(_) => Json(serde_json::json!({"raw": contents})).into_response(),
        },
        Err(_) => Json(serde_json::json!({"detail": "no state file found"})).into_response(),
    }
}
