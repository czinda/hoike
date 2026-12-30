use axum::Json;
use axum::extract::{Path, State};
use axum::response::IntoResponse;

use super::rbac::Authenticated;
use crate::state::{AppState, OperatorRole};

pub async fn sign_ca(
    State(state): State<AppState>,
    auth: Authenticated,
    Path(label): Path<String>,
) -> impl IntoResponse {
    if let Err(e) = auth.require_role(OperatorRole::Operator) {
        return e;
    }
    if !state.admin.config.needs_signing() {
        return (
            axum::http::StatusCode::BAD_REQUEST,
            Json(serde_json::json!({"detail": "server mode does not support signing (requires combined or signer mode)"})),
        )
            .into_response();
    }
    let ca_config = match state.admin.config.ca.iter().find(|ca| ca.label == label) {
        Some(ca) => ca,
        None => {
            return (
                axum::http::StatusCode::NOT_FOUND,
                Json(serde_json::json!({"detail": format!("CA '{label}' not found")})),
            )
                .into_response();
        }
    };
    let ctx = match &state.signer {
        Some(ctx) => ctx,
        None => {
            return (
                axum::http::StatusCode::INTERNAL_SERVER_ERROR,
                Json(serde_json::json!({"detail": "signing context not initialized"})),
            )
                .into_response();
        }
    };

    // Lock the shared signing mutex so on-demand signing and the background loop
    // never interleave epoch derivation (from the state store) with `.ahu` writes.
    let sources = ctx.sources.lock().await;
    if let Some(hold) = ctx.control.hold() {
        return (
            axum::http::StatusCode::CONFLICT,
            Json(serde_json::json!({"detail": hold.to_string(), "signer_state": hold.as_str()})),
        )
            .into_response();
    }
    let gen_start = std::time::Instant::now();
    // Off the worker, like the signer loop's passes: the lease renewal is a
    // task of this runtime.
    let signed = match crate::lease::off_the_worker(|| {
        hoike_sign::sign_and_write_scope(&state.admin.config, &sources, ca_config)
    }) {
        Ok(signed) => signed,
        Err(e) => {
            crate::obs::record_signer_generation_failure("on_demand");
            crate::obs::audit!(
                event = "signer_generation_failed",
                ca = %label,
                trigger = "on_demand",
                operator = %auth.operator_name,
                error = %e,
                "on-demand signing failed"
            );
            return (
                axum::http::StatusCode::INTERNAL_SERVER_ERROR,
                Json(serde_json::json!({"detail": format!("signing failed: {e}")})),
            )
                .into_response();
        }
    };
    crate::obs::record_signer_generation(&signed.label, gen_start.elapsed().as_secs_f64());
    let (signed_now, kept) = signed.signed_and_kept();
    crate::obs::record_signer_certificates(&signed.label, signed_now, kept);
    if signed.completeness_downgrade.is_some() {
        crate::obs::record_completeness_downgrade(&signed.label);
    }
    crate::obs::audit!(
        event = "signer_generation",
        ca = %signed.label,
        trigger = "on_demand",
        operator = %auth.operator_name,
        epoch = signed.epoch,
        bundle_id = %signed.bundle_id,
        entry_count = signed.entry_count,
        signed = signed_now,
        kept,
        "produced bundle on demand"
    );

    // Hot-reload the freshly written bundle into the serving router.
    if let Err(e) = state.responder.reload() {
        crate::obs::record_bundle_load_failure(&label, crate::obs::load_failure_reason(&e));
        crate::obs::audit!(
            event = "bundle_load_failed",
            ca = %label,
            trigger = "on_demand_reload",
            operator = %auth.operator_name,
            reason = crate::obs::load_failure_reason(&e),
            error = %e,
            "reload failed after on-demand signing"
        );
        return (
            axum::http::StatusCode::INTERNAL_SERVER_ERROR,
            Json(serde_json::json!({"detail": format!("signed but reload failed: {e}")})),
        )
            .into_response();
    }
    // Announce the new generation to the mesh (best-effort; never fails the API).
    crate::announce_bundle(&state, &signed.bytes).await;
    Json(serde_json::json!({
        "status": "ok",
        "ca_label": signed.label,
        "epoch": signed.epoch,
        "bundle_id": signed.bundle_id.to_string(),
        "entry_count": signed.entry_count,
        "completeness_downgrade": signed.completeness_downgrade,
        "bundle_count": state.responder.bundle_count(),
        "total_entries": state.responder.total_entries(),
    }))
    .into_response()
}

pub async fn sign_all(State(state): State<AppState>, auth: Authenticated) -> impl IntoResponse {
    if let Err(e) = auth.require_role(OperatorRole::Operator) {
        return e;
    }
    if !state.admin.config.needs_signing() {
        return (
            axum::http::StatusCode::BAD_REQUEST,
            Json(serde_json::json!({"detail": "server mode does not support signing (requires combined or signer mode)"})),
        )
            .into_response();
    }
    let ctx = match &state.signer {
        Some(ctx) => ctx,
        None => {
            return (
                axum::http::StatusCode::INTERNAL_SERVER_ERROR,
                Json(serde_json::json!({"detail": "signing context not initialized"})),
            )
                .into_response();
        }
    };

    let sources = ctx.sources.lock().await;
    if let Some(hold) = ctx.control.hold() {
        return (
            axum::http::StatusCode::CONFLICT,
            Json(serde_json::json!({"detail": hold.to_string(), "signer_state": hold.as_str()})),
        )
            .into_response();
    }
    let gen_start = std::time::Instant::now();
    // Every CA is tried, and what was signed is loaded and announced below
    // whether or not another CA failed: it is in the bundle directory.
    let pass = crate::lease::off_the_worker(|| {
        hoike_sign::sign_and_write_each(&state.admin.config, &sources)
    });
    for (label, e) in &pass.failed {
        crate::obs::record_signer_generation_failure("on_demand_all");
        crate::obs::audit!(
            event = "signer_generation_failed",
            ca = %label,
            trigger = "on_demand_all",
            operator = %auth.operator_name,
            error = %e,
            "on-demand signing (all scopes) failed"
        );
    }
    let failure = pass.failure();
    let failed: Vec<serde_json::Value> = pass
        .failed
        .iter()
        .map(|(label, e)| serde_json::json!({"ca_label": label, "error": e}))
        .collect();
    let signed = pass.signed;
    if signed.is_empty() {
        if let Some(failure) = failure {
            return (
                axum::http::StatusCode::INTERNAL_SERVER_ERROR,
                Json(serde_json::json!({
                    "detail": format!("signing failed: {failure}"),
                    "failed": failed,
                })),
            )
                .into_response();
        }
    }
    // Attribute the elapsed time to each produced scope. `sign_and_write_each`
    // does not time scopes individually, so this records the whole-pass duration
    // per label — a conservative upper bound useful for alerting on slow passes.
    let gen_secs = gen_start.elapsed().as_secs_f64();
    for s in &signed {
        crate::obs::record_signer_generation(&s.label, gen_secs);
        let (signed_now, kept) = s.signed_and_kept();
        crate::obs::record_signer_certificates(&s.label, signed_now, kept);
        if s.completeness_downgrade.is_some() {
            crate::obs::record_completeness_downgrade(&s.label);
        }
        crate::obs::audit!(
            event = "signer_generation",
            ca = %s.label,
            trigger = "on_demand_all",
            operator = %auth.operator_name,
            epoch = s.epoch,
            bundle_id = %s.bundle_id,
            entry_count = s.entry_count,
            signed = signed_now,
            kept,
            "produced bundle on demand (all scopes)"
        );
    }

    if let Err(e) = state.responder.reload() {
        crate::obs::record_bundle_load_failure("all", crate::obs::load_failure_reason(&e));
        crate::obs::audit!(
            event = "bundle_load_failed",
            trigger = "on_demand_all_reload",
            operator = %auth.operator_name,
            reason = crate::obs::load_failure_reason(&e),
            error = %e,
            "reload failed after on-demand signing (all scopes)"
        );
        return (
            axum::http::StatusCode::INTERNAL_SERVER_ERROR,
            Json(serde_json::json!({"detail": format!("signed but reload failed: {e}")})),
        )
            .into_response();
    }
    for s in &signed {
        crate::announce_bundle(&state, &s.bytes).await;
    }
    let scopes: Vec<serde_json::Value> = signed
        .iter()
        .map(|s| {
            serde_json::json!({
                "ca_label": s.label,
                "epoch": s.epoch,
                "bundle_id": s.bundle_id.to_string(),
                "entry_count": s.entry_count,
                "completeness_downgrade": s.completeness_downgrade,
            })
        })
        .collect();
    if let Some(failure) = failure {
        // Not `ok`: a caller that reads only the status must not take a
        // pass that left a CA unsigned for one that signed them all.
        return (
            axum::http::StatusCode::INTERNAL_SERVER_ERROR,
            Json(serde_json::json!({
                "detail": format!("signing failed: {failure}"),
                "failed": failed,
                "signed_count": signed.len(),
                "scopes": scopes,
            })),
        )
            .into_response();
    }
    Json(serde_json::json!({
        "status": "ok",
        "signed_count": signed.len(),
        "scopes": scopes,
        "bundle_count": state.responder.bundle_count(),
        "total_entries": state.responder.total_entries(),
    }))
    .into_response()
}

pub async fn rotate_ca(
    State(state): State<AppState>,
    auth: Authenticated,
    Path(label): Path<String>,
) -> impl IntoResponse {
    if let Err(e) = auth.require_role(OperatorRole::Administrator) {
        return e;
    }
    let ca = state.admin.config.ca.iter().find(|ca| ca.label == label);
    let ca = match ca {
        Some(ca) => ca,
        None => {
            return (
                axum::http::StatusCode::NOT_FOUND,
                Json(serde_json::json!({"detail": format!("CA '{label}' not found")})),
            )
                .into_response();
        }
    };
    let Some(ctx) = &state.signer else {
        return (
            axum::http::StatusCode::BAD_REQUEST,
            Json(serde_json::json!({"detail":"rotation requires a signer node"})),
        )
            .into_response();
    };
    let _guard = ctx.sources.lock().await;
    let command = ca
        .key_rotation
        .as_ref()
        .and_then(|kr| kr.rotation_command.as_deref());
    match command {
        Some(cmd) => {
            let name = label.clone(); let command = cmd.to_owned();
            let result = tokio::task::spawn_blocking(move || hoike_sign::rotation::run_rotation_command(&name, &command))
                .await.map_err(|e| e.to_string()).and_then(|r| r);
            crate::obs::audit!(
                event = "key_rotation",
                ca = %label,
                trigger = "admin",
                operator = %auth.operator_name,
                outcome = if result.is_ok() { "ok" } else { "failed" },
                "operator ran the rotation command"
            );
            match result {
            Ok(()) => match state.reload_live_signer(ca) {
                Ok(()) => Json(serde_json::json!({"status":"ok", "ca_label":label})).into_response(),
                Err(e) => (axum::http::StatusCode::INTERNAL_SERVER_ERROR, Json(serde_json::json!({"detail":format!("rotation completed but replacement material was rejected: {e}")}))).into_response(),
            },
            Err(e) => (
                axum::http::StatusCode::INTERNAL_SERVER_ERROR,
                Json(serde_json::json!({"detail": format!("rotation command failed: {e}")})),
            )
                .into_response(),
            }
        },
        None => (
            axum::http::StatusCode::BAD_REQUEST,
            Json(serde_json::json!({"detail": format!("no rotation_command configured for CA '{label}'")})),
        )
            .into_response(),
    }
}
