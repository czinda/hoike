mod admin;
pub mod audit_log;
pub mod fleet;
mod forwarding;
mod handlers;
pub mod health;
pub mod lease;
pub mod obs;
pub mod publish;
pub mod pull;
pub mod signer_control;
mod state;
#[cfg(feature = "tls")]
pub mod tls;

pub use forwarding::build_forward_clients;
pub use state::{AppState, LiveSignerState, NONCE_WORK_PER_CA, SignerContext};

use axum::Router;

/// Announce every CA scope in a freshly produced bundle to the gossip mesh.
///
/// Parses the sealed bundle bytes to recover each scope's `producer_id`,
/// `issuer_key_hash`, and `epoch`, then broadcasts one `GenerationAnnouncement`
/// per scope. The generation identity is `ahu::manifest_digest` of the
/// serialized manifest — it changes whenever any signed manifest metadata
/// (epoch, window, continuity) changes, unlike the index digest, which only
/// covers the index section. No URL is announced: use [`announce_bundle`]
/// on a node that publishes its bundles. Failures are logged, never fatal —
/// gossip is best-effort and must not break a successful signing pass.
/// Centralized here because this is the only crate that depends on both
/// `ahu` (to parse) and `hoike-gossip` (to send).
pub async fn announce_bundle_scopes(gossip: &hoike_gossip::GossipNode, bytes: &[u8]) {
    announce_scopes(gossip, bytes, None).await;
}

/// Announce a bundle this node has just produced and installed. When
/// `gossip.advertise_bundle_url` is set (which requires
/// `server.publish_bundles`), the announcement carries the bundle's
/// by-digest URL on this node, so peers can pull it. A no-op without gossip.
pub async fn announce_bundle(state: &AppState, bytes: &[u8]) {
    let Some(gossip) = state.gossip.as_ref() else {
        return;
    };
    let config = &state.admin.config;
    let base = config
        .gossip
        .as_ref()
        .and_then(|g| g.advertise_bundle_url.as_deref());
    announce_scopes(gossip, bytes, base.map(|base| (config, base))).await;
}

async fn announce_scopes(
    gossip: &hoike_gossip::GossipNode,
    bytes: &[u8],
    base: Option<(&hoike_core::Config, &str)>,
) {
    let bundle = match ahu::Bundle::from_bytes(bytes) {
        Ok(b) => b,
        Err(e) => {
            tracing::warn!(error = %e, "gossip announce: failed to parse produced bundle");
            return;
        }
    };
    let producer_id = bundle.manifest.producer_id.clone();
    let manifest_digest = ahu::manifest_digest(&bundle.manifest_bytes);
    let url = base.map(|(config, base)| publish::offer_url(config, base, &manifest_digest));
    for scope in &bundle.manifest.ca_scopes {
        if let Err(e) = gossip
            .announce_generation(
                producer_id.clone(),
                scope.issuer_key_hash.clone(),
                scope.epoch,
                manifest_digest,
                url.clone(),
            )
            .await
        {
            tracing::warn!(error = %e, epoch = scope.epoch, "gossip announce failed");
        }
    }
}

/// Pick up delta files delivered beside the bundles (`<label>.delta.ahu`)
/// and install what they stand for. Called from the directory poll of a
/// serving node, before it re-reads the bundles. A delta for a generation
/// this node does not hold is counted and otherwise ignored.
pub fn follow_delta_files(state: &AppState) {
    for found in state.responder.follow_delta_files() {
        record_delta_outcome(
            &found.label,
            "file",
            &found.path.display().to_string(),
            &found.outcome,
        );
    }
}

/// Count and log what became of one delta. `true`: it was installed.
pub(crate) fn record_delta_outcome(
    label: &str,
    via: &'static str,
    from: &str,
    outcome: &hoike_core::error::Result<hoike_core::DeltaOutcome>,
) -> bool {
    match outcome {
        Ok(hoike_core::DeltaOutcome::Installed(result)) => {
            obs::record_bundle_delta(label, "applied");
            obs::audit!(
                event = "bundle_delta_applied",
                ca = label,
                via,
                from,
                "installed the generation a delta stands for"
            );
            if let Some(warning) = &result.publication_warning {
                tracing::warn!(ca = label, "{warning}");
            }
            true
        }
        Ok(hoike_core::DeltaOutcome::NotApplicable(why)) => {
            obs::record_bundle_delta(label, why.as_str());
            tracing::info!(
                ca = label,
                via,
                from,
                reason = why.as_str(),
                "a delta does not apply to the generation held; waiting for a full bundle"
            );
            false
        }
        Err(error) => {
            obs::record_bundle_delta(label, "rejected");
            obs::record_bundle_load_failure(label, obs::load_failure_reason(error));
            obs::audit!(
                event = "bundle_delta_rejected",
                ca = label,
                via,
                from,
                error = %error,
                "a delta was refused; serving the generation already held"
            );
            false
        }
    }
}

/// The CAs this node signs, with the SHA-256 of each issuer key — the scope
/// identity generation announcements carry.
pub fn signed_scopes(config: &hoike_core::Config) -> Vec<(String, Vec<u8>)> {
    use sha2::Digest as _;
    if !config.needs_signing() {
        return Vec::new();
    }
    config
        .ca
        .iter()
        .filter(|ca| ca.source.is_some())
        .filter_map(|ca| {
            let key = hoike_sign::decode_issuer_key(ca).ok()?;
            Some((ca.label.clone(), sha2::Sha256::digest(&key).to_vec()))
        })
        .collect()
}

/// Weigh a received generation announcement as evidence of a second signer.
///
/// Only a signing node has anything to weigh, and only for a CA it signs:
/// nothing but a signer announces generations, so an announcement from
/// another node for one of this node's own CAs — ahead of this node, or level
/// with it under a different manifest — means two signers are producing for
/// that CA. That is logged at error, written to the audit log
/// (`foreign_signer_seen`) and counted; with `signer.on_foreign_signer =
/// "stall"` the node also stops signing (`signer_stalled`) until an operator
/// activates it.
pub fn weigh_generation_announcement(
    state: &AppState,
    msg: &hoike_gossip::GossipMessage,
) -> signer_control::ForeignVerdict {
    use signer_control::ForeignVerdict;
    let (Some(ctx), Some(gossip)) = (state.signer.as_ref(), state.gossip.as_ref()) else {
        return ForeignVerdict::Ignored;
    };
    let hoike_gossip::GossipMessage::GenerationAnnouncement {
        producer_id,
        issuer_key_hash,
        epoch,
        manifest_digest,
        origin_node,
        ..
    } = msg
    else {
        return ForeignVerdict::Ignored;
    };
    if *origin_node == gossip.identity().name {
        return ForeignVerdict::Ignored;
    }
    let Some((ca, _)) = signed_scopes(&state.admin.config)
        .into_iter()
        .find(|(_, ikh)| ikh == issuer_key_hash)
    else {
        return ForeignVerdict::Ignored;
    };
    let local = state
        .responder
        .generation_mark(producer_id, &hex::encode(issuer_key_hash));
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs();
    let verdict = ctx.control.observe(
        signer_control::Announced {
            ca: &ca,
            origin_node,
            producer_id,
            issuer_key_hash,
            epoch: *epoch,
            manifest_digest,
        },
        local,
        now,
    );
    let (seen, stalled) = match &verdict {
        ForeignVerdict::Ignored => return verdict,
        ForeignVerdict::Reported(seen) => (seen, false),
        ForeignVerdict::Stalled(seen) => (seen, true),
    };
    obs::record_foreign_signer(&ca);
    obs::audit!(
        event = "foreign_signer_seen",
        ca = %seen.ca,
        origin_node = %seen.origin_node,
        producer = %seen.producer_id,
        epoch = seen.epoch,
        local_epoch = seen.local_epoch.map(|e| e as i64).unwrap_or(-1),
        manifest_digest = %seen.manifest_digest,
        action = if stalled { "stall" } else { "alert" },
        "another node announced a generation for a CA this node signs"
    );
    tracing::error!(
        ca = %seen.ca,
        origin_node = %seen.origin_node,
        epoch = seen.epoch,
        local_epoch = ?seen.local_epoch,
        "a second signer is producing for this CA; only one signer may be active"
    );
    if stalled {
        obs::audit!(
            event = "signer_stalled",
            ca = %seen.ca,
            origin_node = %seen.origin_node,
            epoch = seen.epoch,
            "signing stopped until an operator activates this node"
        );
    }
    verdict
}

use axum::extract::State;
use axum::http::{StatusCode, header};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};

/// Install the global Prometheus recorder. No-op (returns `false`) unless the
/// `metrics` feature is enabled. Call once at startup before serving.
pub fn install_metrics() -> bool {
    obs::install()
}

/// Build a minimal router exposing `GET /metrics` in Prometheus text format.
///
/// Kept separate from the main OCSP router so operators bind it on a private
/// listener (`server.metrics_listen`), never the public OCSP port.
pub fn build_metrics_router(state: AppState) -> Router {
    Router::new()
        .route("/metrics", get(metrics_handler))
        .merge(health::routes())
        .with_state(state)
}

async fn metrics_handler(State(state): State<AppState>) -> Response {
    // Collect-on-scrape: refresh the freshness gauges from the loaded scopes so
    // age/next-update reflect the scrape-time clock, not the last request.
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs();
    obs::update_bundle_gauges(&state.responder.bundle_scopes(), now);
    obs::update_crl_fetch(&hoike_sign::crl_fetch::statuses(), now);
    obs::update_audit_log();
    if let Some(ctx) = state.signer.as_ref() {
        let cas: Vec<String> = signed_scopes(&state.admin.config)
            .into_iter()
            .map(|(label, _)| label)
            .collect();
        obs::update_signer_state(ctx.control.state_name(), &cas);
        if let Some(lease) = ctx.control.lease() {
            obs::update_signer_lease(lease.holds(), lease.unpublished_epochs());
        }
    }

    // Census the gossip fleet on scrape, if a node is attached.
    if let Some(gossip) = state.gossip.as_ref() {
        use hoike_gossip::node::MemberState;
        let members = gossip.members().await;
        let (mut alive, mut suspect, mut down) = (0u64, 0u64, 0u64);
        for m in &members {
            match m.state {
                MemberState::Alive => alive += 1,
                MemberState::Suspect => suspect += 1,
                MemberState::Down => down += 1,
            }
        }
        obs::record_gossip_members(alive, suspect, down);
        obs::update_fleet(&fleet::node_freshness(&gossip.generations().await), now);
    }

    match obs::render() {
        Some(body) => (
            StatusCode::OK,
            [(header::CONTENT_TYPE, "text/plain; version=0.0.4")],
            body,
        )
            .into_response(),
        None => (
            StatusCode::SERVICE_UNAVAILABLE,
            "metrics not enabled (build with --features metrics)",
        )
            .into_response(),
    }
}

/// Build the public OCSP router.
///
/// When no dedicated admin listener is configured (`server.admin_listen`
/// unset), the admin API and web UI are nested onto this same router for
/// backward compatibility — the legacy single-port layout. When `admin_listen`
/// *is* set, the management surface moves to its own listener
/// (`build_admin_router`) so it can be given a trusted path (TLS, FTP_TRP.1)
/// without wrapping the plaintext OCSP data plane; this router then serves OCSP
/// only.
pub fn build_router(state: AppState) -> Router {
    let mut app = Router::new()
        .route("/", post(handlers::handle_post))
        .route("/", get(handlers::handle_get_root));
    // Off by default. Registered ahead of the OCSP-over-GET catch-all, which
    // would otherwise answer these paths with `malformedRequest`.
    if state.admin.config.server.publish_bundles {
        app = app
            .route("/.well-known/ahu/{name}", get(publish::by_label))
            .route(
                "/.well-known/ahu/by-digest/{digest}",
                get(publish::by_digest),
            )
            .route("/.well-known/ahu/delta/{digest}", get(publish::delta));
    }
    let mut app = app
        .route("/{*path}", get(handlers::handle_get))
        .route("/{*path}", post(handlers::handle_post))
        .with_state(state.clone());

    // Legacy layout: admin + UI ride the OCSP port only when no dedicated admin
    // listener is configured.
    if state.admin.config.server.admin_listen.is_none() {
        let admin_router = admin_api(&state);
        app = app.nest("/api/admin", admin_router);
        app = mount_webui(app, &state);
    }

    app
}

/// Build the standalone admin router (admin API + web UI) for a dedicated
/// management listener. Contains no OCSP routes, so it can be TLS-terminated
/// independently of the plaintext OCSP data plane.
pub fn build_admin_router_standalone(state: AppState) -> Router {
    // `admin::build_admin_router` already applies `.with_state`, yielding a
    // fully-stated `Router<()>`; nesting it needs no further state.
    let admin_router = admin_api(&state);
    let app = Router::new().nest("/api/admin", admin_router);
    mount_webui(app, &state)
}

/// The admin API router with its response headers. Admin responses carry
/// session tokens, configuration and certificate inventory: they are marked
/// uncacheable and not to be content-sniffed, whichever listener serves them.
fn admin_api(state: &AppState) -> Router {
    admin::build_admin_router(state.clone()).layer(axum::middleware::map_response(
        |mut resp: axum::response::Response| async move {
            ui_headers::apply_api(resp.headers_mut());
            resp
        },
    ))
}

/// Response headers for the web UI and the admin API behind it.
///
/// The UI is a script-driven single-page application that holds an admin
/// session token in the page, so what the page may load and where it may be
/// framed is restricted here, in the server, for the embedded build and a
/// `static_dir` alike.
mod ui_headers {
    use axum::http::{HeaderMap, HeaderName, HeaderValue, header};

    /// Scripts, styles, fonts, images and API calls from this origin only.
    /// `style-src` allows inline styles because the component library sets
    /// `style` attributes; no inline script is allowed. `frame-ancestors`
    /// forbids embedding the console in another page.
    pub const CONTENT_SECURITY_POLICY: &str = "default-src 'self'; script-src 'self'; \
        style-src 'self' 'unsafe-inline'; img-src 'self' data:; font-src 'self' data:; \
        connect-src 'self'; object-src 'none'; base-uri 'self'; form-action 'self'; \
        frame-ancestors 'none'";

    fn common(headers: &mut HeaderMap) {
        headers.insert(
            header::X_CONTENT_TYPE_OPTIONS,
            HeaderValue::from_static("nosniff"),
        );
        headers.insert(header::X_FRAME_OPTIONS, HeaderValue::from_static("DENY"));
        headers.insert(
            header::REFERRER_POLICY,
            HeaderValue::from_static("no-referrer"),
        );
    }

    /// Headers for a UI document or asset served at `path` (with or without
    /// the `/ui/` prefix).
    pub fn apply(headers: &mut HeaderMap, path: &str) {
        common(headers);
        headers.insert(
            header::CONTENT_SECURITY_POLICY,
            HeaderValue::from_static(CONTENT_SECURITY_POLICY),
        );
        headers.insert(
            HeaderName::from_static("cross-origin-opener-policy"),
            HeaderValue::from_static("same-origin"),
        );
        // Vite names everything under assets/ by content hash, so those may be
        // cached for good. The shell that points at them must be revalidated,
        // or an upgraded server keeps serving the old application.
        let relative = path.trim_start_matches("/ui/").trim_start_matches('/');
        let cache = if relative.starts_with("assets/") {
            "public, max-age=31536000, immutable"
        } else {
            "no-cache"
        };
        headers.insert(header::CACHE_CONTROL, HeaderValue::from_static(cache));
    }

    /// Headers for an admin API response.
    pub fn apply_api(headers: &mut HeaderMap) {
        common(headers);
        headers.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    }
}

/// Mount the web UI (disk-served `static_dir`, or the embedded SPA) onto a
/// router. Shared by the legacy single-port layout and the standalone admin
/// router so both surface the UI identically.
fn mount_webui(mut app: Router, state: &AppState) -> Router {
    if let Some(webui_config) = &state.admin.config.server.webui {
        if let Some(static_dir) = &webui_config.static_dir {
            let serve = tower_http::services::ServeDir::new(static_dir).fallback(
                tower_http::services::ServeFile::new(
                    std::path::Path::new(static_dir).join("index.html"),
                ),
            );
            let ui = Router::new().nest_service("/ui", serve).layer(
                axum::middleware::map_response_with_state(
                    (),
                    |uri: axum::http::Uri, mut resp: axum::response::Response| async move {
                        ui_headers::apply(resp.headers_mut(), uri.path());
                        resp
                    },
                ),
            );
            app = app.merge(ui);
        }
    }

    #[cfg(feature = "embed-webui")]
    {
        if state
            .admin
            .config
            .server
            .webui
            .as_ref()
            .is_some_and(|w| w.static_dir.is_none())
        {
            app = embedded_ui::mount(app);
        }
    }

    app
}

#[cfg(feature = "embed-webui")]
mod embedded_ui {
    use axum::Router;
    use axum::extract::Path;
    use axum::http::{StatusCode, header};
    use axum::response::{IntoResponse, Redirect};
    use axum::routing::get;
    use include_dir::{Dir, include_dir};

    static WEBUI_DIR: Dir<'_> = include_dir!("$CARGO_MANIFEST_DIR/../../webui/dist");

    /// Mount the embedded SPA on the main router.
    ///
    /// The OCSP protocol occupies a greedy `GET /{*path}` catch-all (OCSP-over-GET
    /// carries a base64 request in the path). Nesting a sub-router for the SPA is
    /// unreliable under axum 0.8: `GET /ui/` (the directory root, trailing slash)
    /// loses to the catch-all and returns the 5-byte OCSP `malformedRequest` error.
    /// Registering explicit static routes — which outrank the wildcard in matchit —
    /// keeps the SPA entry point (`/ui`, `/ui/`) and its assets (`/ui/{*path}`)
    /// deterministically routed. `/ui` and `/ui/` redirect to the app index.
    pub fn mount<S>(app: Router<S>) -> Router<S>
    where
        S: Clone + Send + Sync + 'static,
    {
        app.route("/ui", get(|| async { Redirect::permanent("/ui/") }))
            .route("/ui/", get(serve_index))
            .route("/ui/{*path}", get(serve_file))
    }

    async fn serve_index() -> axum::response::Response {
        serve_path("index.html")
    }

    async fn serve_file(Path(path): Path<String>) -> axum::response::Response {
        serve_path(&path)
    }

    fn serve_path(path: &str) -> axum::response::Response {
        match WEBUI_DIR.get_file(path) {
            Some(file) => {
                let mime = mime_from_path(path);
                let mut resp = (
                    StatusCode::OK,
                    [(header::CONTENT_TYPE, mime)],
                    file.contents().to_vec(),
                )
                    .into_response();
                super::ui_headers::apply(resp.headers_mut(), path);
                resp
            }
            // A missing asset is a 404, not the application shell: an HTML
            // body under a script or stylesheet URL is refused by the browser
            // (`nosniff`) and would be cached as that asset.
            None if path.starts_with("assets/") => StatusCode::NOT_FOUND.into_response(),
            None => {
                if let Some(index) = WEBUI_DIR.get_file("index.html") {
                    let mut resp = (
                        StatusCode::OK,
                        [(header::CONTENT_TYPE, "text/html; charset=utf-8")],
                        index.contents().to_vec(),
                    )
                        .into_response();
                    super::ui_headers::apply(resp.headers_mut(), "index.html");
                    resp
                } else {
                    StatusCode::NOT_FOUND.into_response()
                }
            }
        }
    }

    /// The built application shell, for tests that follow its asset links.
    #[cfg(test)]
    pub fn index_html() -> &'static str {
        WEBUI_DIR
            .get_file("index.html")
            .and_then(|f| f.contents_utf8())
            .unwrap_or("")
    }

    fn mime_from_path(path: &str) -> &'static str {
        match path.rsplit('.').next() {
            Some("html") => "text/html; charset=utf-8",
            Some("js") => "application/javascript; charset=utf-8",
            Some("css") => "text/css; charset=utf-8",
            Some("json") => "application/json",
            Some("svg") => "image/svg+xml",
            Some("png") => "image/png",
            Some("ico") => "image/x-icon",
            Some("woff2") => "font/woff2",
            Some("woff") => "font/woff",
            _ => "application/octet-stream",
        }
    }
}

#[cfg(all(test, feature = "embed-webui"))]
mod embedded_ui_tests {
    use axum::Router;
    use axum::body::Body;
    use axum::http::{Request, StatusCode, header};
    use axum::routing::get;
    use tower::ServiceExt; // for `oneshot`

    /// Reproduce the production route layout: the SPA is mounted alongside the
    /// greedy OCSP-over-GET catch-all (`GET /{*path}`). This guards against two
    /// regressions: (1) a matchit wildcard-conflict panic at router-build time,
    /// and (2) `GET /ui/` falling through to the OCSP handler (which returns the
    /// 5-byte `malformedRequest` DER, not the SPA).
    fn test_router() -> Router {
        async fn ocsp_catch_all() -> &'static [u8] {
            // The static OCSP malformedRequest response is 5 bytes.
            &[0x30, 0x03, 0x0a, 0x01, 0x01]
        }
        let app = Router::new().route("/{*path}", get(ocsp_catch_all));
        super::embedded_ui::mount(app)
    }

    #[tokio::test]
    async fn ui_root_serves_spa_not_ocsp() {
        let resp = test_router()
            .oneshot(Request::get("/ui/").body(Body::empty()).unwrap())
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        let ctype = resp
            .headers()
            .get(header::CONTENT_TYPE)
            .and_then(|v| v.to_str().ok())
            .unwrap_or("");
        assert!(
            ctype.starts_with("text/html"),
            "GET /ui/ must serve the SPA index (text/html), got content-type {ctype:?}"
        );
    }

    #[tokio::test]
    async fn ui_bare_redirects_to_slash() {
        let resp = test_router()
            .oneshot(Request::get("/ui").body(Body::empty()).unwrap())
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::PERMANENT_REDIRECT);
        assert_eq!(
            resp.headers().get(header::LOCATION).unwrap(),
            "/ui/",
            "GET /ui must redirect to /ui/"
        );
    }

    #[tokio::test]
    async fn non_ui_path_still_hits_ocsp() {
        // A non-/ui path must still reach the OCSP catch-all unchanged.
        let resp = test_router()
            .oneshot(Request::get("/MFQwUj...").body(Body::empty()).unwrap())
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        let body = axum::body::to_bytes(resp.into_body(), 64).await.unwrap();
        assert_eq!(body.len(), 5, "OCSP-over-GET path must still be served");
    }

    fn header<'a>(resp: &'a axum::response::Response, name: &str) -> &'a str {
        resp.headers()
            .get(name)
            .and_then(|v| v.to_str().ok())
            .unwrap_or("")
    }

    async fn get_ui(path: &str) -> axum::response::Response {
        test_router()
            .oneshot(Request::get(path).body(Body::empty()).unwrap())
            .await
            .unwrap()
    }

    #[tokio::test]
    async fn shell_carries_the_security_headers_and_is_revalidated() {
        // The shell is what a deep link returns too (`/ui/gossip`).
        for path in ["/ui/", "/ui/gossip"] {
            let resp = get_ui(path).await;
            assert_eq!(resp.status(), StatusCode::OK, "{path}");
            let csp = header(&resp, "content-security-policy");
            assert!(csp.contains("default-src 'self'"), "{path}: {csp}");
            assert!(csp.contains("script-src 'self';"), "{path}: {csp}");
            assert!(csp.contains("frame-ancestors 'none'"), "{path}: {csp}");
            assert!(
                !csp.split(';')
                    .any(|d| d.trim_start().starts_with("script-src") && d.contains("unsafe")),
                "{path}: scripts must not be allowed inline or through eval: {csp}"
            );
            assert_eq!(header(&resp, "x-content-type-options"), "nosniff", "{path}");
            assert_eq!(header(&resp, "x-frame-options"), "DENY", "{path}");
            assert_eq!(header(&resp, "referrer-policy"), "no-referrer", "{path}");
            assert_eq!(header(&resp, "cache-control"), "no-cache", "{path}");
        }
    }

    #[tokio::test]
    async fn hashed_assets_are_cached_and_typed() {
        let index = super::embedded_ui::index_html();
        let asset = index
            .split('"')
            .find(|s| s.starts_with("/ui/assets/") && s.ends_with(".js"))
            .expect("the built shell references a script under /ui/assets/");
        let resp = get_ui(asset).await;
        assert_eq!(resp.status(), StatusCode::OK);
        assert!(header(&resp, "content-type").starts_with("application/javascript"));
        assert_eq!(
            header(&resp, "cache-control"),
            "public, max-age=31536000, immutable"
        );
        assert_eq!(header(&resp, "x-content-type-options"), "nosniff");
    }

    #[tokio::test]
    async fn a_missing_asset_is_not_answered_with_the_shell() {
        let resp = get_ui("/ui/assets/index-00000000.js").await;
        assert_eq!(resp.status(), StatusCode::NOT_FOUND);
    }
}
