// SPDX-License-Identifier: GPL-3.0-or-later
//! Response headers on the management surface: the web UI (served from a
//! `static_dir` here; the embedded build is covered by unit tests in `lib.rs`)
//! and the admin API. The OCSP data plane must not pick any of them up.

use axum::Router;
use axum::body::Body;
use axum::http::{Request, Response, StatusCode};
use tower::ServiceExt;

struct Fixture {
    _dir: tempfile::TempDir,
    state: hoike_server::AppState,
}

/// One loadable bundle, so the edge under test starts.
fn write_demo_bundle(path: &std::path::Path, issuer_name: &[u8], issuer_key: &[u8]) {
    use ahu::{
        BundleBuilder, BundleType, CaScope, Completeness, Continuity, Integrity, Manifest,
        ResponderId, ResponderIdType, Window,
    };
    use sha2::{Digest, Sha256};
    use uuid::Uuid;

    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs();
    let manifest = Manifest {
        format_version: 1,
        bundle_id: Uuid::nil(),
        producer_id: "admin-headers-test".into(),
        created_at: now - 1,
        bundle_type: BundleType::Full,
        ca_scopes: vec![CaScope {
            hash_algorithm: vec![0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x01],
            issuer_name_hash: Sha256::digest(issuer_name).to_vec(),
            issuer_key_hash: Sha256::digest(issuer_key).to_vec(),
            epoch: 1,
            responder_id: ResponderId {
                id_type: ResponderIdType::ByKey,
                value: vec![0xCC; 20],
            },
            responder_chain: None,
            signature_algorithm: vec![0x02],
            completeness: Completeness::AuthoritativeComplete,
        }],
        window: Window {
            produced_at: now - 1,
            this_update_min: now - 1,
            next_update_min: now + 86400,
            next_update_max: now + 93600,
        },
        integrity: Integrity {
            index_digest: [0; 32],
            data_digest: [0; 32],
        },
        entry_count: 0,
        continuity: Continuity {
            prev_manifest_digest: None,
            base_manifest_digest: None,
            chain_length: 0,
        },
        shard: None,
        compression: None,
        extensions: None,
    };
    let bytes = BundleBuilder::new(manifest)
        .build(|m| Ok(Sha256::digest(m).to_vec()))
        .expect("demo bundle build");
    std::fs::write(path, bytes).unwrap();
}

fn fixture() -> Fixture {
    let dir = tempfile::tempdir().unwrap();
    let ui = dir.path().join("ui");
    std::fs::create_dir_all(ui.join("assets")).unwrap();
    std::fs::write(ui.join("index.html"), "<!doctype html><div id=root></div>").unwrap();
    std::fs::write(ui.join("assets/app-1a2b3c.js"), "console.log(1)").unwrap();
    std::fs::create_dir_all(dir.path().join("bundles")).unwrap();
    write_demo_bundle(&dir.path().join("bundles/test.ahu"), b"test", b"test-key");

    // Synthetic test-only bcrypt credential shared with the other admin tests:
    // "test-password", cost 4.
    let config_text = format!(
        r#"
[server]
mode = 'edge'
[server.webui]
static_dir = '{dir}/ui'
[server.admin]
[[server.admin.operators]]
name = 'viewer'
password_hash = '$2y$04$DM3Fnh2MyUkSAP1Q5Rk4/eyX2w.VlF4vWTGcTvhex.StxDFv7HzWq'
role = 'viewer'
[storage]
bundle_dir = '{dir}/bundles'
state_db = '{dir}/state'
allow_unauthenticated_bundles = true
[[ca]]
label = 'test'
"#,
        dir = dir.path().display()
    );
    let config_path = dir.path().join("hoike.toml");
    std::fs::write(&config_path, config_text).unwrap();
    let config = hoike_core::Config::from_file(&config_path).unwrap();
    hoike_core::StateStore::initialize(&config.storage.state_db.join("state.json")).unwrap();
    let guard = std::sync::Arc::new(
        hoike_core::StateDirectoryLock::acquire(&config.storage.state_db).unwrap(),
    );
    let responder = hoike_core::ResponderState::load(config.clone(), guard).unwrap();
    let state = hoike_server::AppState::new(responder, config).unwrap();
    Fixture { _dir: dir, state }
}

async fn get(app: &Router, path: &str) -> Response<Body> {
    app.clone()
        .oneshot(Request::get(path).body(Body::empty()).unwrap())
        .await
        .unwrap()
}

async fn login(app: &Router, password: &str) -> Response<Body> {
    app.clone()
        .oneshot(
            Request::post("/api/admin/session")
                .header("content-type", "application/json")
                .body(Body::from(format!(
                    r#"{{"name":"viewer","password":"{password}"}}"#
                )))
                .unwrap(),
        )
        .await
        .unwrap()
}

fn header<'a>(resp: &'a Response<Body>, name: &str) -> &'a str {
    resp.headers()
        .get(name)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("")
}

/// Both layouts that expose the management surface: the legacy single port
/// and the dedicated admin listener.
fn routers(f: &Fixture) -> [(&'static str, Router); 2] {
    [
        ("single port", hoike_server::build_router(f.state.clone())),
        (
            "admin listener",
            hoike_server::build_admin_router_standalone(f.state.clone()),
        ),
    ]
}

#[tokio::test]
async fn ui_documents_carry_the_content_security_policy() {
    let f = fixture();
    for (layout, app) in routers(&f) {
        // The shell, and a client-side route that falls back to it.
        for path in ["/ui/", "/ui/gossip"] {
            let resp = get(&app, path).await;
            assert_eq!(resp.status(), StatusCode::OK, "{layout} {path}");
            let csp = header(&resp, "content-security-policy");
            assert!(csp.contains("script-src 'self';"), "{layout} {path}: {csp}");
            assert!(
                csp.contains("frame-ancestors 'none'"),
                "{layout} {path}: {csp}"
            );
            assert_eq!(
                header(&resp, "x-content-type-options"),
                "nosniff",
                "{layout} {path}"
            );
            assert_eq!(header(&resp, "x-frame-options"), "DENY", "{layout} {path}");
            assert_eq!(
                header(&resp, "cache-control"),
                "no-cache",
                "{layout} {path}"
            );
        }
    }
}

#[tokio::test]
async fn hashed_ui_assets_are_immutable() {
    let f = fixture();
    for (layout, app) in routers(&f) {
        let resp = get(&app, "/ui/assets/app-1a2b3c.js").await;
        assert_eq!(resp.status(), StatusCode::OK, "{layout}");
        assert_eq!(
            header(&resp, "cache-control"),
            "public, max-age=31536000, immutable",
            "{layout}"
        );
        assert_eq!(
            header(&resp, "x-content-type-options"),
            "nosniff",
            "{layout}"
        );
    }
}

#[tokio::test]
async fn admin_api_responses_are_never_stored_or_sniffed() {
    let f = fixture();
    for (layout, app) in routers(&f) {
        // A response that carries a session token, a refusal, and a
        // route that needs a session it was not given.
        let granted = login(&app, "test-password").await;
        assert_eq!(granted.status(), StatusCode::OK, "{layout}");
        let refused = login(&app, "wrong").await;
        assert_eq!(refused.status(), StatusCode::UNAUTHORIZED, "{layout}");
        let anonymous = get(&app, "/api/admin/status").await;
        assert_eq!(anonymous.status(), StatusCode::UNAUTHORIZED, "{layout}");

        for (what, resp) in [
            ("login", &granted),
            ("refused login", &refused),
            ("anonymous status", &anonymous),
        ] {
            assert_eq!(header(resp, "cache-control"), "no-store", "{layout} {what}");
            assert_eq!(
                header(resp, "x-content-type-options"),
                "nosniff",
                "{layout} {what}"
            );
        }
    }
}

#[tokio::test]
async fn ocsp_responses_are_untouched() {
    let f = fixture();
    let app = hoike_server::build_router(f.state.clone());
    // Not a valid request: the static malformedRequest answer.
    let resp = get(&app, "/not-an-ocsp-request").await;
    assert!(resp.headers().get("content-security-policy").is_none());
    assert!(resp.headers().get("x-frame-options").is_none());
    assert_ne!(header(&resp, "cache-control"), "no-store");
}
