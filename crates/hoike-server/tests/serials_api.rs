//! Task 8: read-only serial-number query API over the issuance mirror.
//!
//! These tests freeze the external API contract (design §4): route shapes,
//! status codes, and `detail` bodies. Ted's proof-set tooling codes against
//! them — change nothing here without updating the contract.
//!
//! Fixture pattern: build the admin boundary exactly like
//! `tests/bundle_verification.rs` (real login/RBAC path over the standalone
//! admin router), and seed a `hoike_sign::mirror::Store` registered directly
//! in the app's `SignerContext` sources — the same registration
//! `create_persistent_sources` performs for dogtag-sync CAs.

use hoike_sign::PersistentSources;
use hoike_sign::mirror::{MirrorRow, MirrorStatus, Store};
use serde_json::Value;
use std::sync::Arc;
use std::time::Duration;

/// Write a zero-entry demo-seal bundle for one CA. `ResponderState::load`
/// requires a loadable bundle per configured CA; the serials routes never
/// touch it — it exists only so the fixture boots (same pattern as the e2e
/// suite's `build_test_bundle_with_real_certids`, minus entries).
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
        producer_id: "serials-api-test".into(),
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

/// Synthetic test-only bcrypt credential (cost 4) shared with the other
/// admin test suites: password "test-password".
const PASSWORD_HASH: &str = "$2y$04$DM3Fnh2MyUkSAP1Q5Rk4/eyX2w.VlF4vWTGcTvhex.StxDFv7HzWq";

/// Serialize logins across tests: the admin login endpoint admits at most
/// four concurrent bcrypt jobs process-wide (`login_slots` in
/// `admin/auth.rs`), and this suite spins up one server per test in
/// parallel. Server startup stays concurrent — only the login is gated.
static LOGIN_GUARD: std::sync::LazyLock<tokio::sync::Mutex<()>> =
    std::sync::LazyLock::new(|| tokio::sync::Mutex::new(()));

struct TestServer {
    client: reqwest::Client,
    base: String,
    token: String,
    /// The registered mirror store handle (`None` on the edge-node fixture).
    store: Option<Arc<Store>>,
    /// Keeps the state directory (and its writer lock) and the mirror
    /// database alive for the server's lifetime.
    _dir: tempfile::TempDir,
    _task: tokio::task::JoinHandle<()>,
}

impl Drop for TestServer {
    fn drop(&mut self) {
        self._task.abort();
    }
}

impl TestServer {
    async fn login(&self, name: &str) -> String {
        // One bcrypt job at a time — see LOGIN_GUARD.
        let _guard = LOGIN_GUARD.lock().await;
        let response = self
            .client
            .post(format!("{}/session", self.base))
            .header("Content-Type", "application/json")
            .body(format!(r#"{{"name":"{name}","password":"test-password"}}"#))
            .send()
            .await
            .unwrap();
        assert_eq!(response.status(), 200, "login as {name} should succeed");
        let json: Value = serde_json::from_slice(&response.bytes().await.unwrap()).unwrap();
        json["session_token"].as_str().unwrap().to_owned()
    }

    /// GET a serials route. `token = None` sends no Authorization header.
    /// Returns (status, parsed JSON — `Null` for non-JSON bodies).
    async fn get(&self, path: &str, token: Option<&str>) -> (u16, Value) {
        let mut request = self.client.get(format!("{}{path}", self.base));
        if let Some(token) = token {
            request = request.bearer_auth(token);
        }
        let response = request.send().await.unwrap();
        let status = response.status().as_u16();
        let body = response.text().await.unwrap();
        let json = serde_json::from_str(&body).unwrap_or(Value::Null);
        (status, json)
    }
}

/// Spin up the standalone admin router with one dogtag-sync CA (`ca_label`,
/// its mirror registered in `SignerContext` exactly how
/// `create_persistent_sources` wires it) and one CRL-backed CA (`crl-ca`).
/// `with_signer = false` models an edge node: no `SignerContext`, so
/// `state.signer` is `None`.
async fn spawn_server(ca_label: &str, with_signer: bool) -> TestServer {
    let dir = tempfile::tempdir().unwrap();
    // The CRL-backed CA's source file — never read in edge mode; it exists
    // so the configuration is realistic.
    std::fs::write(dir.path().join("test.crl"), b"placeholder").unwrap();
    // One demo bundle per configured CA so `ResponderState::load` boots.
    write_demo_bundle(
        &dir.path().join(format!("{ca_label}.ahu")),
        ca_label.as_bytes(),
        b"mirror-key",
    );
    write_demo_bundle(&dir.path().join("crl-ca.ahu"), b"crl-ca", b"crl-ca-key");

    let config_text = format!(
        r#"
[server]
mode = 'edge'

[server.admin]
[[server.admin.operators]]
name = 'op'
password_hash = '{PASSWORD_HASH}'
role = 'operator'
[[server.admin.operators]]
name = 'viewer'
password_hash = '{PASSWORD_HASH}'
role = 'viewer'

[storage]
bundle_dir = '{dir}'
state_db = '{dir}/state'
allow_unauthenticated_bundles = true

[[ca]]
label = '{ca}'

[ca.source]
type = 'dogtag-sync'
ldap_url = 'ldap://127.0.0.1:9'
base_dn = 'ou=certificateRepository,ou=ca,o=hoike-test'

[[ca]]
label = 'crl-ca'

[ca.source]
type = 'crl'
path = '{dir}/test.crl'
"#,
        dir = dir.path().display(),
        ca = ca_label,
    );
    let config_path = dir.path().join("hoike.toml");
    std::fs::write(&config_path, &config_text).unwrap();
    let config = hoike_core::Config::from_file(&config_path).unwrap();

    hoike_core::StateStore::initialize(&config.storage.state_db.join("state.json")).unwrap();
    let guard =
        Arc::new(hoike_core::StateDirectoryLock::acquire(&config.storage.state_db).unwrap());
    let responder = hoike_core::ResponderState::load(config.clone(), guard).unwrap();

    let mut app_state = hoike_server::AppState::new(responder, config).unwrap();
    let store = if with_signer {
        let store = Arc::new(Store::open_sqlite(&dir.path().join("mirror.sqlite")).unwrap());
        let mut sources = PersistentSources::new();
        sources.insert_mirror(ca_label.to_string(), store.clone());
        app_state = app_state.with_signer_context(hoike_server::SignerContext {
            sources: tokio::sync::Mutex::new(sources),
        });
        Some(store)
    } else {
        None
    };

    let app = hoike_server::build_admin_router_standalone(app_state);
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let base = format!("http://{}/api/admin", listener.local_addr().unwrap());
    let task = tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });

    let client = reqwest::Client::builder()
        .timeout(Duration::from_secs(5))
        .build()
        .unwrap();
    let mut server = TestServer {
        client,
        base,
        token: String::new(),
        store,
        _dir: dir,
        _task: task,
    };
    server.token = server.login("op").await;
    server
}

/// A minimal row: no uuid, no not_after.
fn row(serial: &[u8], status: MirrorStatus, changed_at: u64) -> MirrorRow {
    MirrorRow {
        serial: serial.to_vec(),
        entry_uuid: None,
        status,
        not_after: None,
        changed_at,
    }
}

fn revoked(revoked_on: u64, rev_reason: Option<u32>) -> MirrorStatus {
    MirrorStatus::Revoked {
        revoked_on,
        rev_reason,
    }
}

/// Enumeration: the default page returns the servable population ordered by
/// serial with `excluded` rows filtered; keyset pagination via
/// `cursor`/`limit` walks the rest.
#[tokio::test]
async fn enumerate_paginates_and_filters_excluded() {
    let server = spawn_server("mirror-ca", true).await;
    let store = server.store.as_ref().unwrap();
    store
        .upsert_rows(
            "mirror-ca",
            &[
                MirrorRow {
                    serial: vec![0x01],
                    entry_uuid: Some("uuid-1".into()),
                    status: MirrorStatus::Good,
                    not_after: Some(2_000_000_000),
                    changed_at: 10,
                },
                row(&[0x02], revoked(100, Some(1)), 20),
                row(&[0x03], MirrorStatus::Excluded, 30),
                row(&[0x04], MirrorStatus::Good, 40),
            ],
        )
        .unwrap();

    // Default page: 3 servable rows ordered by serial; the excluded serial
    // (03) must not appear.
    let (status, json) = server
        .get("/serials?ca=mirror-ca", Some(&server.token))
        .await;
    assert_eq!(status, 200, "{json}");
    assert_eq!(json["ca"], "mirror-ca");
    let rows = json["rows"].as_array().expect("rows array");
    assert_eq!(rows.len(), 3, "excluded serial 03 must be filtered: {json}");
    assert_eq!(rows[0]["serial"], "01");
    assert_eq!(rows[0]["status"], "good");
    assert_eq!(rows[0]["not_after"].as_u64(), Some(2_000_000_000));
    assert_eq!(rows[0]["changed_at"].as_u64(), Some(10));
    assert!(rows[0]["revoked_on"].is_null());
    assert!(rows[0]["rev_reason"].is_null());
    assert_eq!(rows[1]["serial"], "02");
    assert_eq!(rows[1]["status"], "revoked");
    assert_eq!(rows[1]["revoked_on"].as_u64(), Some(100));
    assert_eq!(rows[1]["rev_reason"].as_u64(), Some(1));
    assert_eq!(rows[2]["serial"], "04");
    assert!(
        json["next_cursor"].is_null(),
        "all rows fit the default page — no more pages remain: {json}"
    );

    // Keyset pagination: a limit-bounded page carries the last returned
    // serial as the cursor; the next page resumes strictly after it.
    let (status, json) = server
        .get("/serials?ca=mirror-ca&limit=2", Some(&server.token))
        .await;
    assert_eq!(status, 200, "{json}");
    assert_eq!(json["rows"].as_array().unwrap().len(), 2);
    assert_eq!(json["next_cursor"], "02");
    let cursor = json["next_cursor"].as_str().unwrap().to_owned();

    let (status, json) = server
        .get(
            &format!("/serials?ca=mirror-ca&limit=2&cursor={cursor}"),
            Some(&server.token),
        )
        .await;
    assert_eq!(status, 200, "{json}");
    let rows = json["rows"].as_array().unwrap();
    assert_eq!(rows.len(), 1, "only serial 04 remains: {json}");
    assert_eq!(rows[0]["serial"], "04");
    assert!(json["next_cursor"].is_null());
}

/// Point lookup: the excluded serial is returned with `status: "excluded"`
/// — the diagnostic truth about a serial the caller explicitly asked about.
#[tokio::test]
async fn point_lookup_includes_excluded() {
    let server = spawn_server("mirror-ca", true).await;
    let store = server.store.as_ref().unwrap();
    store
        .upsert_rows(
            "mirror-ca",
            &[
                row(&[0x01], MirrorStatus::Good, 10),
                row(&[0x03], MirrorStatus::Excluded, 30),
            ],
        )
        .unwrap();

    let (status, json) = server
        .get("/serials/03?ca=mirror-ca", Some(&server.token))
        .await;
    assert_eq!(status, 200, "{json}");
    assert_eq!(json["serial"], "03");
    assert_eq!(json["status"], "excluded");
    assert!(json["revoked_on"].is_null());
    assert!(json["rev_reason"].is_null());
    assert_eq!(json["changed_at"].as_u64(), Some(30));

    let (status, json) = server
        .get("/serials/01?ca=mirror-ca", Some(&server.token))
        .await;
    assert_eq!(status, 200, "{json}");
    assert_eq!(json["serial"], "01");
    assert_eq!(json["status"], "good");
}

/// Changes: absent `since` pages from the beginning and returns the next
/// cursor (the last row's `<changed_at>:<serial-hex>` — the resume position
/// for incremental consumers); a `since` continues keyset-style; past the
/// end is an empty page with a null cursor.
///
/// Hitting `/serials/changes` at all also pins that the literal route wins
/// over the `/serials/{serial}` parameter route (axum matches literals
/// first): were it captured as a serial, "changes" is not hex and the
/// response would be a 400.
#[tokio::test]
async fn changes_keyset_and_fresh_cursor() {
    let server = spawn_server("mirror-ca", true).await;
    let store = server.store.as_ref().unwrap();
    store
        .upsert_rows(
            "mirror-ca",
            &[
                row(&[0x01], MirrorStatus::Good, 10),
                row(&[0x02], MirrorStatus::Good, 20),
                row(&[0x03], MirrorStatus::Good, 30),
                row(&[0x04], MirrorStatus::Good, 40),
            ],
        )
        .unwrap();

    // No `since`: all rows from the start, ordered by (changed_at, serial),
    // with a fresh cursor to resume from.
    let (status, json) = server
        .get("/serials/changes?ca=mirror-ca", Some(&server.token))
        .await;
    assert_eq!(status, 200, "{json}");
    let serials: Vec<&str> = json["rows"]
        .as_array()
        .expect("rows array")
        .iter()
        .map(|r| r["serial"].as_str().unwrap())
        .collect();
    assert_eq!(serials, ["01", "02", "03", "04"]);
    assert_eq!(
        json["next_cursor"], "40:04",
        "cursor is <changed_at>:<serial-hex> of the last row: {json}"
    );

    // Keyset continuation from the first row's cursor: the rest, and a
    // cursor at the new end.
    let (status, json) = server
        .get(
            "/serials/changes?ca=mirror-ca&since=10:01",
            Some(&server.token),
        )
        .await;
    assert_eq!(status, 200, "{json}");
    let serials: Vec<&str> = json["rows"]
        .as_array()
        .expect("rows array")
        .iter()
        .map(|r| r["serial"].as_str().unwrap())
        .collect();
    assert_eq!(serials, ["02", "03", "04"]);
    assert_eq!(json["next_cursor"], "40:04", "{json}");

    // Following that cursor to the end: nothing at or after it — an empty
    // page and a null cursor (the consumer is current).
    let (status, json) = server
        .get(
            "/serials/changes?ca=mirror-ca&since=40:04",
            Some(&server.token),
        )
        .await;
    assert_eq!(status, 200, "{json}");
    assert_eq!(json["rows"].as_array().map(Vec::len), Some(0));
    assert!(json["next_cursor"].is_null());

    // A `since` past the end behaves the same: empty rows, null cursor.
    let (status, json) = server
        .get(
            "/serials/changes?ca=mirror-ca&since=9999:ff",
            Some(&server.token),
        )
        .await;
    assert_eq!(status, 200, "{json}");
    assert_eq!(json["rows"].as_array().map(Vec::len), Some(0));
    assert!(json["next_cursor"].is_null());
}

/// The label/node/error contract (route table): unknown label, CRL-backed
/// label, edge node, and serial-not-found each return 404 with their pinned
/// `detail` body; bad hex, out-of-range or non-numeric limits, bad cursors,
/// and malformed `since` values return 400 with a detail message.
#[tokio::test]
async fn serials_api_label_and_error_contracts() {
    let server = spawn_server("mirror-ca", true).await;
    let store = server.store.as_ref().unwrap();
    store
        .upsert_rows("mirror-ca", &[row(&[0x01], MirrorStatus::Good, 10)])
        .unwrap();
    let token = &server.token;

    // Unknown CA label → 404 with the pinned body, on every route shape.
    let (status, json) = server.get("/serials?ca=nope", Some(token)).await;
    assert_eq!(status, 404);
    assert_eq!(json["detail"], "unknown CA label", "{json}");
    let (status, json) = server.get("/serials/changes?ca=nope", Some(token)).await;
    assert_eq!(status, 404);
    assert_eq!(json["detail"], "unknown CA label", "{json}");
    let (status, json) = server.get("/serials/01?ca=nope", Some(token)).await;
    assert_eq!(status, 404);
    assert_eq!(json["detail"], "unknown CA label", "{json}");

    // CRL-backed label → 404 with the distinct no-mirror body.
    let (status, json) = server.get("/serials?ca=crl-ca", Some(token)).await;
    assert_eq!(status, 404);
    assert_eq!(json["detail"], "CA scope has no issuance mirror", "{json}");
    let (status, json) = server.get("/serials/changes?ca=crl-ca", Some(token)).await;
    assert_eq!(status, 404);
    assert_eq!(json["detail"], "CA scope has no issuance mirror", "{json}");
    let (status, json) = server.get("/serials/01?ca=crl-ca", Some(token)).await;
    assert_eq!(status, 404);
    assert_eq!(json["detail"], "CA scope has no issuance mirror", "{json}");

    // Point-lookup miss → 404 with the pinned body.
    let (status, json) = server.get("/serials/ff?ca=mirror-ca", Some(token)).await;
    assert_eq!(status, 404);
    assert_eq!(json["detail"], "serial not found", "{json}");

    // Bad serial hex in the path → 400.
    let (status, json) = server.get("/serials/zz?ca=mirror-ca", Some(token)).await;
    assert_eq!(status, 400, "{json}");
    assert!(
        json["detail"].as_str().unwrap_or("").contains("hex"),
        "{json}"
    );

    // Bad cursor hex → 400.
    let (status, json) = server
        .get("/serials?ca=mirror-ca&cursor=zz", Some(token))
        .await;
    assert_eq!(status, 400, "{json}");
    assert!(
        json["detail"].as_str().unwrap_or("").contains("cursor"),
        "{json}"
    );

    // Limits: non-numeric and out-of-range values are 400s; the boundaries
    // (1 and 50000) are valid.
    for bad in ["abc", "0", "-1", "50001"] {
        let (status, json) = server
            .get(&format!("/serials?ca=mirror-ca&limit={bad}"), Some(token))
            .await;
        assert_eq!(status, 400, "limit={bad}: {json}");
        assert!(
            json["detail"].as_str().unwrap_or("").contains("limit"),
            "limit={bad}: {json}"
        );
    }
    for good in ["1", "50000"] {
        let (status, json) = server
            .get(&format!("/serials?ca=mirror-ca&limit={good}"), Some(token))
            .await;
        assert_eq!(status, 200, "limit={good}: {json}");
    }

    // Malformed `since` → 400: wrong shape, bad timestamp, bad serial hex.
    for bad in ["not-a-cursor", "10", "xx:01", "10:zz"] {
        let (status, json) = server
            .get(
                &format!("/serials/changes?ca=mirror-ca&since={bad}"),
                Some(token),
            )
            .await;
        assert_eq!(status, 400, "since={bad}: {json}");
        assert!(
            json["detail"].as_str().unwrap_or("").contains("since"),
            "since={bad}: {json}"
        );
    }

    // Edge node (no SignerContext): every route reports the edge 404 body.
    let edge = spawn_server("mirror-ca", false).await;
    let edge_token = &edge.token;
    let (status, json) = edge.get("/serials?ca=mirror-ca", Some(edge_token)).await;
    assert_eq!(status, 404);
    assert_eq!(json["detail"], "no issuance mirror on this node", "{json}");
    let (status, json) = edge
        .get("/serials/changes?ca=mirror-ca", Some(edge_token))
        .await;
    assert_eq!(status, 404);
    assert_eq!(json["detail"], "no issuance mirror on this node", "{json}");
    let (status, json) = edge.get("/serials/01?ca=mirror-ca", Some(edge_token)).await;
    assert_eq!(status, 404);
    assert_eq!(json["detail"], "no issuance mirror on this node", "{json}");
}

/// RBAC: a Viewer session suffices (the minimum role for every serials
/// read); a request with no Authorization header is rejected with 401.
#[tokio::test]
async fn viewer_role_sufficient_unauthenticated_rejected() {
    let server = spawn_server("mirror-ca", true).await;
    let store = server.store.as_ref().unwrap();
    store
        .upsert_rows("mirror-ca", &[row(&[0x01], MirrorStatus::Good, 10)])
        .unwrap();

    let viewer = server.login("viewer").await;
    for path in [
        "/serials?ca=mirror-ca",
        "/serials/01?ca=mirror-ca",
        "/serials/changes?ca=mirror-ca",
    ] {
        let (status, json) = server.get(path, Some(&viewer)).await;
        assert_eq!(status, 200, "Viewer must suffice for {path}: {json}");
    }

    for path in [
        "/serials?ca=mirror-ca",
        "/serials/01?ca=mirror-ca",
        "/serials/changes?ca=mirror-ca",
    ] {
        let (status, _) = server.get(path, None).await;
        assert_eq!(status, 401, "unauthenticated {path} must be rejected");
    }
}

/// Metrics: every serials request increments
/// `hoike_serials_query_total{ca,kind}` for its kind
/// (`enumerate|point|changes`) — under the RESOLVED CA label when
/// resolution succeeds, and under the fixed `"unknown"` sentinel (never
/// the raw client-controlled label) when it does not.
///
/// The paired audit event (`event = "serials_query"` with `ca` and `kind`
/// fields on the `audit` tracing target) is emitted via
/// `crate::obs::audit!` in each handler — verified by code reading: this
/// workspace has no tracing-capture test harness, and the controller ruling
/// for this task says not to build one.
#[cfg(feature = "metrics")]
#[tokio::test]
async fn audit_and_metrics_emitted() {
    let server = spawn_server("metrics-ca", true).await;
    let store = server.store.as_ref().unwrap();
    store
        .upsert_rows("metrics-ca", &[row(&[0x01], MirrorStatus::Good, 10)])
        .unwrap();

    // The recorder is process-global and idempotent; install it before any
    // request so this test's counters are captured.
    let _ = hoike_server::obs::install();

    for path in [
        "/serials?ca=metrics-ca",
        "/serials/01?ca=metrics-ca",
        "/serials/changes?ca=metrics-ca",
    ] {
        let (status, json) = server.get(path, Some(&server.token)).await;
        assert_eq!(status, 200, "{json}");
    }

    // Unresolved labels still count every request — under the fixed
    // "unknown" sentinel, never the raw client-controlled label: an
    // authenticated viewer must not be able to mint unbounded (or
    // unboundedly long) `hoike_serials_query_total` series.
    for path in [
        "/serials?ca=no-such-metrics-ca",
        "/serials/01?ca=no-such-metrics-ca",
        "/serials/changes?ca=no-such-metrics-ca",
    ] {
        let (status, json) = server.get(path, Some(&server.token)).await;
        assert_eq!(status, 404, "{json}");
    }

    let body = hoike_server::obs::render().expect("recorder installed");
    // The unique CA label isolates this test's series from any concurrently
    // running test in the same process once the recorder is installed.
    for kind in ["enumerate", "point", "changes"] {
        let found = body.lines().any(|line| {
            line.starts_with("hoike_serials_query_total{")
                && line.contains(r#"ca="metrics-ca""#)
                && line.contains(&format!(r#"kind="{kind}""#))
        });
        assert!(
            found,
            "expected a hoike_serials_query_total{{ca=\"metrics-ca\",kind=\"{kind}\"}} series in:\n{body}"
        );

        let unknown = body.lines().any(|line| {
            line.starts_with("hoike_serials_query_total{")
                && line.contains(r#"ca="unknown""#)
                && line.contains(&format!(r#"kind="{kind}""#))
        });
        assert!(
            unknown,
            "expected a hoike_serials_query_total{{ca=\"unknown\",kind=\"{kind}\"}} series in:\n{body}"
        );
    }
    assert!(
        !body.contains("no-such-metrics-ca"),
        "the raw unresolved label must not become a metric series:\n{body}"
    );
}

/// Hyper applies no default URI-length cap, so every query parameter is
/// bounded explicitly: an authenticated Viewer must not be able to spend
/// arbitrary allocation and audit-log volume on one request. Closes LOW-1 of
/// the 2026-12-09 differential review.
#[tokio::test]
async fn over_long_query_parameters_are_rejected() {
    let server = spawn_server("bounds-ca", true).await;
    let store = server.store.as_ref().unwrap();
    store
        .upsert_rows("bounds-ca", &[row(&[0x01], MirrorStatus::Good, 10)])
        .unwrap();
    let token = &server.token;

    let long_ca = "a".repeat(257);
    let long_param = "0".repeat(1025);

    // `ca` is bounded at 256 bytes, on every route shape. The 400 precedes
    // label resolution, so the body is the length error, not "unknown CA
    // label" — the point is that the value never reaches the audit log or a
    // hex decode at full length.
    for path in [
        format!("/serials?ca={long_ca}"),
        format!("/serials/changes?ca={long_ca}"),
        format!("/serials/01?ca={long_ca}"),
    ] {
        let (status, json) = server.get(&path, Some(token)).await;
        assert_eq!(status, 400, "{path}: {json}");
        let detail = json["detail"].as_str().unwrap_or_default();
        assert!(
            detail.contains("invalid ca") && detail.contains("longer than 256 bytes"),
            "{path}: {json}"
        );
    }

    // Serial, cursor and since are bounded at 1 KiB.
    for (path, name) in [
        (
            format!("/serials?ca=bounds-ca&cursor={long_param}"),
            "cursor",
        ),
        (
            format!("/serials/changes?ca=bounds-ca&since=10:{long_param}"),
            "since",
        ),
        (format!("/serials/{long_param}?ca=bounds-ca"), "serial"),
    ] {
        let (status, json) = server.get(&path, Some(token)).await;
        assert_eq!(status, 400, "{path}: {json}");
        let detail = json["detail"].as_str().unwrap_or_default();
        assert!(
            detail.contains(&format!("invalid {name}")) && detail.contains("longer than 1024"),
            "{path}: {json}"
        );
    }

    // Values at the limit still work: the cap bounds cost, it does not
    // narrow the usable API. A 1 KiB hex cursor is well-formed and simply
    // finds nothing beyond it.
    let max_cursor = "0".repeat(1024);
    let (status, json) = server
        .get(
            &format!("/serials?ca=bounds-ca&cursor={max_cursor}"),
            Some(token),
        )
        .await;
    assert_eq!(status, 200, "{json}");

    // Unauthenticated callers are still rejected before any of this.
    let (status, _) = server.get(&format!("/serials?ca={long_ca}"), None).await;
    assert_eq!(status, 401);
}
