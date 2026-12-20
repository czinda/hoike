//! A serial with no stored entry is answered from the generation that was
//! searched (issue 59), and a CertID is the same certificate whether its
//! digest parameters are absent or NULL (issue 60).
//!
//! Every test drives the real router over real signed bundles. A
//! "generation" here is the same signed entry set under an edited manifest —
//! epoch, per-scope completeness, window — which is exactly what changes
//! between a complete generation and one the signer downgraded.

use std::collections::BTreeMap;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

use ahu::{BundleBuilder, Completeness, Manifest};
use axum::http::{HeaderMap, Request, StatusCode};
use der::{Decode, Encode};
use sha2::{Digest, Sha256};
use tower::ServiceExt;
use x509_ocsp::{BasicOcspResponse, CertId, CertStatus, OcspRequest, OcspResponse, TbsRequest};

const ISSUER_NAME: &[u8] = b"CN=Miss Resolution CA,O=Hoike Test";
const ISSUER_KEY: &[u8] = b"miss-resolution-ca-public-key";

const SHA1_OID: &str = "1.3.14.3.2.26";
const SHA256_OID: &str = "2.16.840.1.101.3.4.2.1";
const SHA384_OID: &str = "2.16.840.1.101.3.4.2.2";

/// Serials in the signed entry set.
const GOOD: u8 = 0x2A;
const REVOKED: u8 = 0x64;
/// A serial that was never issued.
const ABSENT: u8 = 0x77;

const NONCE: [u8; 16] = [0x5A; 16];

fn now() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs()
}

fn oid_bytes(oid: &str) -> Vec<u8> {
    const_oid::ObjectIdentifier::new_unwrap(oid)
        .as_bytes()
        .to_vec()
}

/// A signed full bundle with SHA-256 and SHA-1 scopes for one issuer, holding
/// one good and one revoked certificate. Sealed with the manifest digest, the
/// form unauthenticated demo admission accepts.
fn base_bundle() -> Vec<u8> {
    let ca = hoike_sign::CaIdentity {
        label: "ca".into(),
        issuer_name_der: ISSUER_NAME.to_vec(),
        issuer_key_bytes: ISSUER_KEY.to_vec(),
    };
    let mut entries = BTreeMap::new();
    entries.insert(vec![GOOD], hoike_sign::CertificateStatus::Good);
    entries.insert(
        vec![REVOKED],
        hoike_sign::CertificateStatus::Revoked {
            revocation_time: now() - 3600,
            reason: None,
        },
    );
    let snapshot = hoike_sign::StatusSnapshot {
        entries,
        this_update: now() - 5,
        next_update: Some(now() + 86400),
        ..Default::default()
    };
    let config = hoike_sign::GenerationConfig {
        producer_id: "miss-resolution".into(),
        epoch: 1,
        validity_secs: 86400,
        certid_compat: hoike_sign::CertIdCompat::Dual,
        completeness: Completeness::AuthoritativeComplete,
        bucket_size: 1,
        ..Default::default()
    };
    let mut key = hoike_sign::EcdsaP256Signer::new(hoike_sign::demo_ecdsa_p256_key());
    hoike_sign::produce_bundle::<_, hoike_sign::EcdsaSignatureBytes>(
        &ca,
        &snapshot,
        &config,
        &mut key,
        |m| Ok(Sha256::digest(m).to_vec()),
        None,
    )
    .unwrap()
}

/// The same entries under an edited manifest.
fn generation(base: &[u8], edit: impl FnOnce(&mut Manifest)) -> Vec<u8> {
    let bundle = ahu::Bundle::from_bytes(base).unwrap();
    let mut manifest = bundle.manifest.clone();
    edit(&mut manifest);
    let mut builder = BundleBuilder::new(manifest);
    for i in 0..bundle.index.len() {
        builder.add_entry(
            bundle.index[i].entry_key,
            bundle.entry_at(i).unwrap().to_vec(),
        );
    }
    builder.build(|m| Ok(Sha256::digest(m).to_vec())).unwrap()
}

/// Generation `epoch` with every scope claiming `completeness`.
fn generation_at(base: &[u8], epoch: u64, completeness: Completeness) -> Vec<u8> {
    generation(base, |m| {
        for scope in &mut m.ca_scopes {
            scope.epoch = epoch;
            scope.completeness = completeness;
        }
    })
}

#[derive(Clone, Copy, Debug, PartialEq)]
enum Params {
    Absent,
    Null,
    Junk,
}

/// A CertID for `serial` under the scope of `base` built for `digest_oid`,
/// with the chosen digest-parameter encoding. `claimed_oid` is the digest the
/// CertID names, normally the scope's own.
fn cert_id_as(
    base: &[u8],
    digest_oid: &str,
    claimed_oid: &str,
    params: Params,
    serial: u8,
) -> CertId {
    let bundle = ahu::Bundle::from_bytes(base).unwrap();
    let scope = bundle
        .manifest
        .ca_scopes
        .iter()
        .find(|s| s.hash_algorithm == oid_bytes(digest_oid))
        .expect("scope for digest");
    CertId {
        hash_algorithm: spki::AlgorithmIdentifierOwned {
            oid: const_oid::ObjectIdentifier::new_unwrap(claimed_oid),
            parameters: match params {
                Params::Absent => None,
                Params::Null => Some(der::asn1::Null.into()),
                Params::Junk => {
                    Some(der::Any::new(der::Tag::OctetString, vec![1u8, 2, 3]).unwrap())
                }
            },
        },
        issuer_name_hash: der::asn1::OctetString::new(scope.issuer_name_hash.clone()).unwrap(),
        issuer_key_hash: der::asn1::OctetString::new(scope.issuer_key_hash.clone()).unwrap(),
        serial_number: x509_cert::serial_number::SerialNumber::new(&[serial]).unwrap(),
    }
}

fn cert_id(base: &[u8], digest_oid: &str, params: Params, serial: u8) -> CertId {
    cert_id_as(base, digest_oid, digest_oid, params, serial)
}

fn request(cert_id: &CertId, nonce: Option<&[u8]>) -> Vec<u8> {
    let request_extensions = nonce.map(|nonce| {
        let value = der::asn1::OctetString::new(nonce.to_vec()).unwrap();
        vec![x509_cert::ext::Extension {
            extn_id: const_oid::ObjectIdentifier::new_unwrap("1.3.6.1.5.5.7.48.1.2"),
            critical: false,
            extn_value: der::asn1::OctetString::new(value.to_der().unwrap()).unwrap(),
        }]
    });
    OcspRequest {
        tbs_request: TbsRequest {
            version: Default::default(),
            requestor_name: None,
            request_list: vec![x509_ocsp::Request {
                req_cert: cert_id.clone(),
                single_request_extensions: None,
            }],
            request_extensions,
        },
        optional_signature: None,
    }
    .to_der()
    .unwrap()
}

async fn post(app: &axum::Router, der: Vec<u8>) -> (HeaderMap, Vec<u8>) {
    let response = app
        .clone()
        .oneshot(
            Request::post("/")
                .header("content-type", "application/ocsp-request")
                .body(axum::body::Body::from(der))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    let headers = response.headers().clone();
    let body = axum::body::to_bytes(response.into_body(), 1 << 20)
        .await
        .unwrap()
        .to_vec();
    (headers, body)
}

async fn get(app: &axum::Router, der: Vec<u8>) -> (HeaderMap, Vec<u8>) {
    use base64::Engine;
    let b64 = base64::engine::general_purpose::STANDARD.encode(der);
    let path = percent_encoding::utf8_percent_encode(&b64, percent_encoding::NON_ALPHANUMERIC);
    let response = app
        .clone()
        .oneshot(
            Request::get(format!("/{path}"))
                .body(axum::body::Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    let headers = response.headers().clone();
    let body = axum::body::to_bytes(response.into_body(), 1 << 20)
        .await
        .unwrap()
        .to_vec();
    (headers, body)
}

/// The single response of a successful OCSP response.
struct Answer {
    cert_id: CertId,
    status: &'static str,
    next_update: u64,
    nonce: Option<Vec<u8>>,
    single_responses: usize,
}

/// The first single response. Live answers carry exactly one.
fn answer(body: &[u8]) -> Answer {
    answer_where(body, |_| true)
}

/// The single response for `requested`. A stored answer for a bundle signed
/// with `certid_compat = "dual"` carries the SHA-256 and the SHA-1 CertID of
/// the certificate under one signature, always in the NULL encoding.
fn answer_for(body: &[u8], requested: &CertId) -> Answer {
    answer_where(body, |id| {
        hoike_core::certid::cert_ids_equivalent(id, requested)
    })
}

fn answer_where(body: &[u8], pick: impl Fn(&CertId) -> bool) -> Answer {
    let outer = OcspResponse::from_der(body).expect("an OCSPResponse");
    assert_eq!(
        outer.response_status,
        x509_ocsp::OcspResponseStatus::Successful,
        "expected a successful response, got {body:02x?}"
    );
    let basic =
        BasicOcspResponse::from_der(outer.response_bytes.unwrap().response.as_bytes()).unwrap();
    let matching: Vec<_> = basic
        .tbs_response_data
        .responses
        .iter()
        .filter(|r| pick(&r.cert_id))
        .collect();
    assert!(!matching.is_empty(), "no single response for the CertID");
    let single = matching[0];
    Answer {
        cert_id: single.cert_id.clone(),
        status: match single.cert_status {
            CertStatus::Good(_) => "good",
            CertStatus::Revoked(_) => "revoked",
            CertStatus::Unknown(_) => "unknown",
        },
        next_update: single
            .next_update
            .as_ref()
            .expect("nextUpdate")
            .0
            .to_unix_duration()
            .as_secs(),
        nonce: basic.nonce().map(|n| n.0.as_bytes().to_vec()),
        single_responses: basic.tbs_response_data.responses.len(),
    }
}

struct Node {
    app: axum::Router,
    responder: Arc<hoike_core::ResponderState>,
}

/// What a CA block adds to the common configuration.
/// The signer stamps a generation with its latest revocation time, and a
/// node measures from that time to serving it — once per later stamp, and
/// not for the generation it started with.
#[tokio::test]
async fn revocation_lag_is_measured_when_a_later_revocation_arrives() {
    let dir = tempfile::tempdir().unwrap();
    let base = base_bundle();

    // The signer side: the one revoked entry was revoked an hour ago.
    let stamped = ahu::Bundle::from_bytes(&base)
        .unwrap()
        .manifest
        .newest_revocation()
        .expect("the signer stamps a generation that holds a revocation");
    assert!(
        (now() - 3605..=now() - 3600).contains(&stamped),
        "{stamped}"
    );

    write_bundle(dir.path(), &base);
    write_config(dir.path(), &Role::PlainEdge, None);
    let node = start(dir.path(), false);
    let lag = || {
        let scopes = node.responder.bundle_scopes();
        assert!(
            scopes
                .iter()
                .all(|s| s.revocation_lag_secs == scopes[0].revocation_lag_secs)
        );
        (scopes[0].newest_revocation, scopes[0].revocation_lag_secs)
    };
    // What the node started with says nothing about how fast it arrived.
    assert_eq!(lag(), (Some(stamped), None));

    // Epoch 2, same revocations: nothing to measure.
    write_bundle(
        dir.path(),
        &generation_at(&base, 2, Completeness::AuthoritativeComplete),
    );
    node.responder.reload().unwrap();
    assert_eq!(lag(), (Some(stamped), None));

    // Epoch 3 holds a revocation made 30 seconds ago.
    let fresh = now() - 30;
    let third = generation(&base, |m| {
        m.ca_scopes.iter_mut().for_each(|s| s.epoch = 3);
        m.set_newest_revocation(fresh);
    });
    write_bundle(dir.path(), &third);
    node.responder.reload().unwrap();
    let (newest, measured) = lag();
    assert_eq!(newest, Some(fresh));
    assert!((30..=35).contains(&measured.unwrap()), "{measured:?}");

    // Epoch 4 with an earlier stamp, and a generation with none: the
    // measurement stands.
    let fourth = generation(&base, |m| {
        m.ca_scopes.iter_mut().for_each(|s| s.epoch = 4);
        m.set_newest_revocation(fresh - 500);
    });
    write_bundle(dir.path(), &fourth);
    node.responder.reload().unwrap();
    assert_eq!(lag(), (Some(fresh - 500), measured));
    let fifth = generation(&base, |m| {
        m.ca_scopes.iter_mut().for_each(|s| s.epoch = 5);
        m.extensions = None;
    });
    write_bundle(dir.path(), &fifth);
    node.responder.reload().unwrap();
    assert_eq!(lag(), (None, measured));
}

/// The probes: `/healthz` is always 200; `/readyz` follows the loaded
/// bundle's validity window, the rule the serving path applies.
#[tokio::test]
async fn readiness_follows_the_bundle_window() {
    let dir = tempfile::tempdir().unwrap();
    let base = base_bundle();
    std::fs::write(dir.path().join("ca.ahu"), &base).unwrap();
    write_config(dir.path(), &Role::PlainEdge, None);
    let config = hoike_core::Config::from_file(&dir.path().join("hoike.toml")).unwrap();
    hoike_core::StateStore::initialize(&config.storage.state_db.join("state.json")).unwrap();
    let guard =
        Arc::new(hoike_core::StateDirectoryLock::acquire(&config.storage.state_db).unwrap());
    let responder = hoike_core::ResponderState::load(config.clone(), guard).unwrap();
    let state = hoike_server::AppState::new(responder, config).unwrap();
    let window = ahu::Bundle::from_bytes(&base).unwrap().manifest.window;

    // The core rule, at four instants.
    use hoike_core::ReadyState;
    let at = |now: u64| state.responder.readiness(now);
    assert_eq!(at(now()).len(), 1);
    assert_eq!(at(now())[0].label, "ca");
    assert_eq!(at(now())[0].state, ReadyState::Ready);
    assert_eq!(at(now())[0].valid_until, Some(window.next_update_min));
    assert_eq!(
        at(window.this_update_min - 1)[0].state,
        ReadyState::NotYetValid
    );
    assert_eq!(at(window.next_update_min - 1)[0].state, ReadyState::Ready);
    assert_eq!(at(window.next_update_min)[0].state, ReadyState::Expired);

    // The answer a probe gets.
    let (status, body) = hoike_server::health::readiness_at(&state, now());
    assert_eq!(status, StatusCode::OK);
    assert!(body.contains("\"ready\":true"), "{body}");
    let (status, body) = hoike_server::health::readiness_at(&state, window.next_update_min);
    assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE);
    assert!(body.contains("\"state\":\"expired\""), "{body}");
    assert!(body.contains("\"ready\":false"), "{body}");

    // The routes, on the health router and on the metrics router; and not
    // on the OCSP router, where every path is a request.
    let get = |app: axum::Router, path: &'static str| async move {
        app.oneshot(Request::get(path).body(axum::body::Body::empty()).unwrap())
            .await
            .unwrap()
            .status()
    };
    for app in [
        hoike_server::health::build_health_router(state.clone()),
        hoike_server::build_metrics_router(state.clone()),
    ] {
        assert_eq!(get(app.clone(), "/healthz").await, StatusCode::OK);
        assert_eq!(get(app, "/readyz").await, StatusCode::OK);
    }
    let ocsp = hoike_server::build_router(state.clone());
    let response = ocsp
        .oneshot(
            Request::get("/readyz")
                .body(axum::body::Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    let body = axum::body::to_bytes(response.into_body(), 1024)
        .await
        .unwrap();
    assert!(!body.starts_with(b"{"), "the OCSP port answered a probe");
}

enum Role<'a> {
    /// Combined node with `nonce_policy = "live"` and a live signer.
    Live,
    /// Edge node whose nonce misses are forwarded to `url`.
    Edge { forward_to: &'a str },
    /// Edge node with nothing but the bundle.
    PlainEdge,
}

fn write_config(dir: &std::path::Path, role: &Role<'_>, completeness: Option<&str>) {
    let completeness = completeness
        .map(|c| format!("completeness = \"{c}\"\n"))
        .unwrap_or_default();
    let (mode, ca) = match role {
        Role::Live => (
            "combined",
            format!(
                "nonce_policy = \"live\"\n{completeness}\n[ca.source]\ntype = \"crl\"\npath = \"{}/unused.crl\"\n\n[ca.signing_key]\ntype = \"demo\"\n",
                dir.display()
            ),
        ),
        Role::Edge { forward_to } => (
            "edge",
            format!("forward_to = \"{forward_to}\"\nforward_insecure = true\n{completeness}"),
        ),
        Role::PlainEdge => ("edge", completeness),
    };
    std::fs::write(
        dir.join("hoike.toml"),
        format!(
            "[server]\nmode = \"{mode}\"\nlisten = \"127.0.0.1:0\"\n\n[storage]\nbundle_dir = \"{0}\"\nstate_db = \"{0}/state\"\nallow_unauthenticated_bundles = true\n\n[[ca]]\nlabel = \"ca\"\nbundle_file = \"{0}/ca.ahu\"\n{ca}",
            dir.display()
        ),
    )
    .unwrap();
}

/// Start (or restart) a node over the state directory in `dir`.
fn start(dir: &std::path::Path, live: bool) -> Node {
    let config = hoike_core::Config::from_file(&dir.join("hoike.toml")).unwrap();
    let state_file = config.storage.state_db.join("state.json");
    if !state_file.exists() {
        hoike_core::StateStore::initialize(&state_file).unwrap();
    }
    let guard =
        Arc::new(hoike_core::StateDirectoryLock::acquire(&config.storage.state_db).unwrap());
    let responder = hoike_core::ResponderState::load(config.clone(), guard).unwrap();
    let mut app_state = hoike_server::AppState::new(responder, config).unwrap();
    if live {
        app_state = app_state.with_live_signer(hoike_server::LiveSignerState {
            signer: tokio::sync::Mutex::new(hoike_sign::live::LiveSignerKey::Software(
                hoike_sign::demo_ecdsa_p256_key(),
            )),
            responder_key_bytes: ISSUER_KEY.to_vec(),
            validity_secs: 86400,
            responder_cert_der: None,
        });
    }
    let responder = Arc::clone(&app_state.responder);
    Node {
        app: hoike_server::build_router(app_state),
        responder,
    }
}

fn write_bundle(dir: &std::path::Path, bytes: &[u8]) {
    std::fs::write(dir.join("ca.ahu"), bytes).unwrap();
}

/// A nonce-bearing request for the never-issued serial, SHA-256 CertID.
fn nonce_miss(base: &[u8]) -> Vec<u8> {
    request(
        &cert_id(base, SHA256_OID, Params::Null, ABSENT),
        Some(&NONCE),
    )
}

fn assert_signed_unknown(body: &[u8], deadline: u64) {
    let answer = answer(body);
    assert_eq!(answer.status, "unknown");
    assert_eq!(answer.nonce.as_deref(), Some(&NONCE[..]));
    assert!(
        answer.next_update <= deadline,
        "nextUpdate {} passes the generation deadline {deadline}",
        answer.next_update
    );
    assert!(answer.next_update > now());
}

fn deadline(bundle: &[u8]) -> u64 {
    ahu::Bundle::from_bytes(bundle)
        .unwrap()
        .manifest
        .window
        .next_update_min
}

/// Every active scope of the node, as `(completeness, configured, epoch)`.
fn scopes(node: &Node) -> Vec<(String, String, u64)> {
    let mut out: Vec<_> = node
        .responder
        .bundle_scopes()
        .into_iter()
        .map(|s| (s.completeness, s.configured_completeness, s.epoch))
        .collect();
    out.sort();
    out
}

// ── Issue 59 ────────────────────────────────────────────────────────────

/// Complete → downgraded → recovered, by reload, with one configuration
/// throughout. The downgraded generation answers a miss `unauthorized` and
/// reports itself `partial`; the recovered one signs `unknown` again, and
/// still does after a restart.
#[tokio::test]
async fn a_downgraded_generation_answers_unauthorized_until_a_complete_one_returns() {
    let dir = tempfile::tempdir().unwrap();
    let base = base_bundle();
    write_config(dir.path(), &Role::Live, Some("authoritative-complete"));

    let complete = generation_at(&base, 1, Completeness::AuthoritativeComplete);
    write_bundle(dir.path(), &complete);
    let node = start(dir.path(), true);
    let (_, body) = post(&node.app, nonce_miss(&base)).await;
    assert_signed_unknown(&body, deadline(&complete));
    assert!(scopes(&node).iter().all(|s| s
        == &(
            "authoritative-complete".into(),
            "authoritative-complete".into(),
            1
        )));

    // The signer's downgrade: the next generation's manifest says `partial`.
    write_bundle(dir.path(), &generation_at(&base, 2, Completeness::Partial));
    node.responder.reload().unwrap();
    let (headers, body) = post(&node.app, nonce_miss(&base)).await;
    assert_eq!(
        body,
        hoike_core::UNAUTHORIZED,
        "no signed answer for a downgraded miss"
    );
    assert_eq!(headers["cache-control"], "no-cache, no-store");
    assert!(
        scopes(&node)
            .iter()
            .all(|s| s == &("partial".into(), "authoritative-complete".into(), 2)),
        "active scopes must report the generation's completeness: {:?}",
        scopes(&node)
    );
    // Stored entries are unaffected by the downgrade.
    let hit = request(
        &cert_id(&base, SHA256_OID, Params::Null, REVOKED),
        Some(&NONCE),
    );
    assert_eq!(answer(&post(&node.app, hit).await.1).status, "revoked");

    let recovered = generation_at(&base, 3, Completeness::AuthoritativeComplete);
    write_bundle(dir.path(), &recovered);
    node.responder.reload().unwrap();
    let (_, body) = post(&node.app, nonce_miss(&base)).await;
    assert_signed_unknown(&body, deadline(&recovered));

    // Restart over the same state directory: the recovered generation is
    // still the one that decides.
    drop(node);
    let node = start(dir.path(), true);
    let (_, body) = post(&node.app, nonce_miss(&base)).await;
    assert_signed_unknown(&body, deadline(&recovered));
    assert!(scopes(&node).iter().all(|s| s
        == &(
            "authoritative-complete".into(),
            "authoritative-complete".into(),
            3
        )));
}

/// A node that starts on a downgraded generation serves it as partial, and a
/// restart onto a complete one restores the signed `unknown`.
#[tokio::test]
async fn a_restart_into_a_downgraded_generation_answers_unauthorized() {
    let dir = tempfile::tempdir().unwrap();
    let base = base_bundle();
    write_config(dir.path(), &Role::Live, Some("authoritative-complete"));

    write_bundle(dir.path(), &generation_at(&base, 4, Completeness::Partial));
    let node = start(dir.path(), true);
    let (_, body) = post(&node.app, nonce_miss(&base)).await;
    assert_eq!(body, hoike_core::UNAUTHORIZED);
    assert!(scopes(&node).iter().all(|s| s.0 == "partial" && s.2 == 4));
    drop(node);

    let complete = generation_at(&base, 5, Completeness::AuthoritativeComplete);
    write_bundle(dir.path(), &complete);
    let node = start(dir.path(), true);
    let (_, body) = post(&node.app, nonce_miss(&base)).await;
    assert_signed_unknown(&body, deadline(&complete));
}

/// An edge forwards a nonce miss to its signer only while the generation it
/// holds claims completeness. During the downgrade nothing leaves the node.
#[tokio::test]
async fn an_edge_does_not_forward_a_miss_for_a_downgraded_generation() {
    let forwarded = Arc::new(AtomicUsize::new(0));
    let counter = Arc::clone(&forwarded);
    let upstream = axum::Router::new().route(
        "/",
        axum::routing::post(move || {
            counter.fetch_add(1, Ordering::SeqCst);
            async {
                (
                    [(
                        axum::http::header::CONTENT_TYPE,
                        "application/ocsp-response",
                    )],
                    b"UPSTREAM-ANSWER".to_vec(),
                )
            }
        }),
    );
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}/", listener.local_addr().unwrap());
    tokio::spawn(async move { axum::serve(listener, upstream).await.unwrap() });

    let dir = tempfile::tempdir().unwrap();
    let base = base_bundle();
    write_config(
        dir.path(),
        &Role::Edge { forward_to: &url },
        Some("authoritative-complete"),
    );
    write_bundle(
        dir.path(),
        &generation_at(&base, 1, Completeness::AuthoritativeComplete),
    );
    let node = start(dir.path(), false);

    let (_, body) = post(&node.app, nonce_miss(&base)).await;
    assert_eq!(body, b"UPSTREAM-ANSWER");
    assert_eq!(forwarded.load(Ordering::SeqCst), 1);

    write_bundle(dir.path(), &generation_at(&base, 2, Completeness::Partial));
    node.responder.reload().unwrap();
    let (_, body) = post(&node.app, nonce_miss(&base)).await;
    assert_eq!(body, hoike_core::UNAUTHORIZED);
    assert_eq!(
        forwarded.load(Ordering::SeqCst),
        1,
        "a downgraded miss must not be forwarded"
    );

    write_bundle(
        dir.path(),
        &generation_at(&base, 3, Completeness::AuthoritativeComplete),
    );
    node.responder.reload().unwrap();
    let (_, body) = post(&node.app, nonce_miss(&base)).await;
    assert_eq!(body, b"UPSTREAM-ANSWER");
    assert_eq!(forwarded.load(Ordering::SeqCst), 2);
}

/// Before the window opens and from its end, a miss gets `tryLater` — the
/// answer a stored entry gets — and no fresh `unknown`. Inside the window the
/// signed `unknown` expires no later than the generation does.
#[tokio::test]
async fn no_fresh_unknown_outside_the_generation_window() {
    let base = base_bundle();
    let windows: [(&str, u64, u64); 2] = [
        ("not yet open", now() + 3600, now() + 7200),
        ("expired", now() - 7200, now() - 1),
    ];
    for (name, this_update, next_update) in windows {
        let dir = tempfile::tempdir().unwrap();
        write_config(dir.path(), &Role::Live, Some("authoritative-complete"));
        write_bundle(
            dir.path(),
            &generation(&base, |m| {
                m.window.this_update_min = this_update;
                m.window.next_update_min = next_update;
                m.window.next_update_max = next_update;
            }),
        );
        let node = start(dir.path(), true);
        let (_, body) = post(&node.app, nonce_miss(&base)).await;
        assert_eq!(body, hoike_core::TRY_LATER, "{name}: nonce miss");
    }

    // A short generation: the live answer may not outlive it.
    let dir = tempfile::tempdir().unwrap();
    write_config(dir.path(), &Role::Live, Some("authoritative-complete"));
    let short_deadline = now() + 90;
    let short = generation(&base, |m| {
        m.window.next_update_min = short_deadline;
        m.window.next_update_max = short_deadline;
    });
    write_bundle(dir.path(), &short);
    let node = start(dir.path(), true);
    let (_, body) = post(&node.app, nonce_miss(&base)).await;
    assert_signed_unknown(&body, short_deadline);
    assert_eq!(answer(&body).next_update, short_deadline);
}

/// Completeness needs both sides. A `partial` local policy over a manifest
/// that claims completeness is partial.
#[tokio::test]
async fn a_partial_local_policy_over_a_complete_manifest_answers_unauthorized() {
    let dir = tempfile::tempdir().unwrap();
    let base = base_bundle();
    // No `completeness` key: the default is `partial`.
    write_config(dir.path(), &Role::Live, None);
    write_bundle(
        dir.path(),
        &generation_at(&base, 1, Completeness::AuthoritativeComplete),
    );
    let node = start(dir.path(), true);
    let (_, body) = post(&node.app, nonce_miss(&base)).await;
    assert_eq!(body, hoike_core::UNAUTHORIZED);
    assert!(
        scopes(&node)
            .iter()
            .all(|s| s == &("partial".into(), "partial".into(), 1))
    );
}

/// Two scopes of one bundle keep their own completeness and epoch: the
/// SHA-256 scope claims completeness, the SHA-1 scope does not.
#[tokio::test]
async fn each_manifest_scope_keeps_its_own_completeness_and_epoch() {
    let dir = tempfile::tempdir().unwrap();
    let base = base_bundle();
    write_config(dir.path(), &Role::Live, Some("authoritative-complete"));
    let mixed = generation(&base, |m| {
        for scope in &mut m.ca_scopes {
            if scope.hash_algorithm == oid_bytes(SHA1_OID) {
                scope.completeness = Completeness::Partial;
                scope.epoch = 7;
            } else {
                scope.completeness = Completeness::AuthoritativeComplete;
                scope.epoch = 9;
            }
        }
    });
    write_bundle(dir.path(), &mixed);
    let node = start(dir.path(), true);

    let sha256 = request(
        &cert_id(&base, SHA256_OID, Params::Null, ABSENT),
        Some(&NONCE),
    );
    assert_signed_unknown(&post(&node.app, sha256).await.1, deadline(&mixed));
    let sha1 = request(
        &cert_id(&base, SHA1_OID, Params::Null, ABSENT),
        Some(&NONCE),
    );
    assert_eq!(post(&node.app, sha1).await.1, hoike_core::UNAUTHORIZED);

    assert_eq!(
        scopes(&node),
        vec![
            (
                "authoritative-complete".into(),
                "authoritative-complete".into(),
                9
            ),
            ("partial".into(), "authoritative-complete".into(), 7),
        ]
    );
}

// ── Issue 60 ────────────────────────────────────────────────────────────

/// The signer still indexes the NULL encoding: existing bundles and their
/// keys are unchanged.
#[test]
fn stored_entry_keys_are_still_the_null_encoding() {
    let base = base_bundle();
    let bundle = ahu::Bundle::from_bytes(&base).unwrap();
    for digest in [SHA256_OID, SHA1_OID] {
        for serial in [GOOD, REVOKED] {
            let null_key: [u8; 32] = Sha256::digest(
                cert_id(&base, digest, Params::Null, serial)
                    .to_der()
                    .unwrap(),
            )
            .into();
            let absent_key: [u8; 32] = Sha256::digest(
                cert_id(&base, digest, Params::Absent, serial)
                    .to_der()
                    .unwrap(),
            )
            .into();
            assert!(bundle.lookup(&null_key).is_some());
            assert!(bundle.lookup(&absent_key).is_none());
        }
    }
}

/// Pre-signed path: both encodings of a SHA-1 or SHA-256 CertID return the
/// same stored bytes, by POST and by GET, for a good and a revoked
/// certificate.
#[tokio::test]
async fn absent_and_null_parameters_get_the_same_presigned_answer() {
    let dir = tempfile::tempdir().unwrap();
    let base = base_bundle();
    write_config(dir.path(), &Role::PlainEdge, None);
    write_bundle(dir.path(), &base);
    let node = start(dir.path(), false);

    for digest in [SHA256_OID, SHA1_OID] {
        for (serial, expected) in [(GOOD, "good"), (REVOKED, "revoked")] {
            let null_id = cert_id(&base, digest, Params::Null, serial);
            let absent_id = cert_id(&base, digest, Params::Absent, serial);
            let null = request(&null_id, None);
            let absent = request(&absent_id, None);

            let (null_headers, null_body) = post(&node.app, null.clone()).await;
            for id in [&null_id, &absent_id] {
                assert_eq!(
                    answer_for(&null_body, id).status,
                    expected,
                    "{digest} {serial}"
                );
            }
            for (method, (headers, body)) in [
                ("POST absent", post(&node.app, absent.clone()).await),
                ("GET null", get(&node.app, null.clone()).await),
                ("GET absent", get(&node.app, absent.clone()).await),
            ] {
                assert_eq!(body, null_body, "{method} {digest} serial {serial}");
                assert_eq!(headers["etag"], null_headers["etag"], "{method}");
                assert!(
                    headers["cache-control"]
                        .to_str()
                        .unwrap()
                        .contains("max-age="),
                    "{method}: a stored answer is cacheable"
                );
            }
        }
    }
}

/// Live path: both encodings get the same status, signed for the CertID the
/// client sent, with its nonce.
#[tokio::test]
async fn absent_and_null_parameters_get_the_same_live_status() {
    let dir = tempfile::tempdir().unwrap();
    let base = base_bundle();
    write_config(dir.path(), &Role::Live, Some("authoritative-complete"));
    write_bundle(dir.path(), &base);
    let node = start(dir.path(), true);

    for digest in [SHA256_OID, SHA1_OID] {
        for (serial, expected) in [(GOOD, "good"), (REVOKED, "revoked")] {
            for params in [Params::Null, Params::Absent] {
                let id = cert_id(&base, digest, params, serial);
                for (method, (_, body)) in [
                    ("POST", post(&node.app, request(&id, Some(&NONCE))).await),
                    ("GET", get(&node.app, request(&id, Some(&NONCE))).await),
                ] {
                    let answer = answer(&body);
                    assert_eq!(
                        answer.status, expected,
                        "{method} {digest} {params:?} serial {serial}"
                    );
                    assert_eq!(answer.single_responses, 1);
                    assert_eq!(
                        answer.cert_id, id,
                        "the answer names the CertID that was asked"
                    );
                    assert_eq!(answer.nonce.as_deref(), Some(&NONCE[..]));
                }
            }
        }
    }
}

/// A bundle from a producer that indexes the absent encoding is found by a
/// request that sends NULL.
#[tokio::test]
async fn an_entry_stored_under_the_absent_encoding_is_found_by_a_null_request() {
    let dir = tempfile::tempdir().unwrap();
    let base = base_bundle();
    // Re-key every SHA-256 entry under the absent encoding.
    let source = ahu::Bundle::from_bytes(&base).unwrap();
    let mut builder = BundleBuilder::new(source.manifest.clone());
    for serial in [GOOD, REVOKED] {
        let null_key: [u8; 32] = Sha256::digest(
            cert_id(&base, SHA256_OID, Params::Null, serial)
                .to_der()
                .unwrap(),
        )
        .into();
        let absent_key: [u8; 32] = Sha256::digest(
            cert_id(&base, SHA256_OID, Params::Absent, serial)
                .to_der()
                .unwrap(),
        )
        .into();
        builder.add_entry(absent_key, source.lookup(&null_key).unwrap().to_vec());
    }
    write_config(dir.path(), &Role::PlainEdge, None);
    write_bundle(
        dir.path(),
        &builder.build(|m| Ok(Sha256::digest(m).to_vec())).unwrap(),
    );
    let node = start(dir.path(), false);

    for (serial, expected) in [(GOOD, "good"), (REVOKED, "revoked")] {
        for params in [Params::Null, Params::Absent] {
            let id = cert_id(&base, SHA256_OID, params, serial);
            let body = post(&node.app, request(&id, None)).await.1;
            assert_eq!(answer_for(&body, &id).status, expected);
        }
    }
}

/// Nothing else is treated as the same CertID. For a certificate that
/// exists, a different digest name or invalid digest parameters must get
/// neither its status nor — on an authoritative scope — a signed `unknown`.
#[tokio::test]
async fn other_digests_and_invalid_parameters_never_alias() {
    let base = base_bundle();
    let impostors = [
        (
            "invalid parameters",
            cert_id(&base, SHA256_OID, Params::Junk, GOOD),
        ),
        (
            "another digest over the same hashes",
            cert_id_as(&base, SHA256_OID, SHA384_OID, Params::Null, GOOD),
        ),
        (
            "SHA-1 named over the SHA-256 hashes",
            cert_id_as(&base, SHA256_OID, SHA1_OID, Params::Absent, GOOD),
        ),
    ];

    // Pre-signed path on an edge.
    let dir = tempfile::tempdir().unwrap();
    write_config(dir.path(), &Role::PlainEdge, None);
    write_bundle(dir.path(), &base);
    let edge = start(dir.path(), false);
    for (name, id) in &impostors {
        for der in [request(id, None), request(id, Some(&NONCE))] {
            assert_eq!(
                post(&edge.app, der.clone()).await.1,
                hoike_core::UNAUTHORIZED,
                "{name} (POST)"
            );
            assert_eq!(
                get(&edge.app, der).await.1,
                hoike_core::UNAUTHORIZED,
                "{name} (GET)"
            );
        }
    }

    // Live path on an authoritative scope: a CertID the scope does not index
    // proves nothing about issuance.
    let dir = tempfile::tempdir().unwrap();
    write_config(dir.path(), &Role::Live, Some("authoritative-complete"));
    write_bundle(dir.path(), &base);
    let live = start(dir.path(), true);
    for (name, id) in &impostors {
        assert_eq!(
            post(&live.app, request(id, Some(&NONCE))).await.1,
            hoike_core::UNAUTHORIZED,
            "{name}: no signed answer"
        );
    }
    // The control: a well-formed CertID for a serial that was never issued.
    let (_, body) = post(&live.app, nonce_miss(&base)).await;
    assert_signed_unknown(&body, deadline(&base));
    // And a different serial is a different certificate.
    let other = request(&cert_id(&base, SHA256_OID, Params::Absent, ABSENT), None);
    assert_eq!(post(&live.app, other).await.1, hoike_core::UNAUTHORIZED);
}
