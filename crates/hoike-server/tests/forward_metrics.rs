//! Issue 63: a request that is forwarded is counted under the status it was
//! actually answered with. An error this node generates while forwarding is
//! `tryLater` or `internalError` in `hoike_requests_total`, not `forwarded`.
//!
//! The Prometheus recorder is process-global, so this file holds one test
//! and runs in its own process.
#![cfg(feature = "metrics")]

use ahu::{
    BundleBuilder, BundleType, CaScope, Completeness, Continuity, Integrity, Manifest, ResponderId,
    ResponderIdType, Window,
};
use axum::http::{Request, StatusCode, header::CONTENT_TYPE};
use der::Encode;
use sha2::{Digest, Sha256};
use tower::ServiceExt;
use x509_ocsp::{CertId, OcspRequest, TbsRequest};

const HIT: u8 = 42;
const MISS: u8 = 99;
const UPSTREAM_ANSWER: &[u8] = b"UPSTREAM-OCSP-ANSWER";

fn now() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs()
}

fn cert_id(label: &str, serial: u8) -> CertId {
    CertId {
        hash_algorithm: spki::AlgorithmIdentifierOwned {
            oid: const_oid::ObjectIdentifier::new_unwrap("2.16.840.1.101.3.4.2.1"),
            parameters: Some(der::asn1::Null.into()),
        },
        issuer_name_hash: der::asn1::OctetString::new(
            Sha256::digest(format!("name-{label}")).to_vec(),
        )
        .unwrap(),
        issuer_key_hash: der::asn1::OctetString::new(
            Sha256::digest(format!("key-{label}")).to_vec(),
        )
        .unwrap(),
        serial_number: x509_cert::serial_number::SerialNumber::new(&[serial]).unwrap(),
    }
}

/// A nonce-bearing request: only those are forwarded.
fn request(cert_id: &CertId) -> Vec<u8> {
    let value = der::asn1::OctetString::new(vec![0x5A; 16]).unwrap();
    OcspRequest {
        tbs_request: TbsRequest {
            version: Default::default(),
            requestor_name: None,
            request_list: vec![x509_ocsp::Request {
                req_cert: cert_id.clone(),
                single_request_extensions: None,
            }],
            request_extensions: Some(vec![x509_cert::ext::Extension {
                extn_id: const_oid::ObjectIdentifier::new_unwrap("1.3.6.1.5.5.7.48.1.2"),
                critical: false,
                extn_value: der::asn1::OctetString::new(value.to_der().unwrap()).unwrap(),
            }]),
        },
        optional_signature: None,
    }
    .to_der()
    .unwrap()
}

/// A complete generation for `label` holding the `HIT` serial only.
fn bundle(label: &str) -> Vec<u8> {
    let manifest = Manifest {
        format_version: 1,
        bundle_id: uuid::Uuid::nil(),
        producer_id: "forward-metrics".into(),
        created_at: now() - 1,
        bundle_type: BundleType::Full,
        ca_scopes: vec![CaScope {
            hash_algorithm: vec![0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x01],
            issuer_name_hash: Sha256::digest(format!("name-{label}")).to_vec(),
            issuer_key_hash: Sha256::digest(format!("key-{label}")).to_vec(),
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
            produced_at: now() - 1,
            this_update_min: now() - 1,
            next_update_min: now() + 86400,
            next_update_max: now() + 93600,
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
    let mut builder = BundleBuilder::new(manifest);
    builder.add_entry(
        Sha256::digest(cert_id(label, HIT).to_der().unwrap()).into(),
        b"STORED-ANSWER".to_vec(),
    );
    builder.build(|m| Ok(Sha256::digest(m).to_vec())).unwrap()
}

/// The sum of every sample of `name` whose label set contains all of
/// `labels` (each written `key="value"`).
fn sample(exposition: &str, name: &str, labels: &[&str]) -> f64 {
    exposition
        .lines()
        .filter(|line| line.starts_with(&format!("{name}{{")))
        .filter(|line| labels.iter().all(|label| line.contains(label)))
        .map(|line| {
            line.rsplit(' ')
                .next()
                .unwrap()
                .parse::<f64>()
                .unwrap_or_else(|e| panic!("unparseable sample {line:?}: {e}"))
        })
        .sum()
}

async fn send(app: &axum::Router, method: &str, der: Vec<u8>) -> Vec<u8> {
    let http_request = if method == "post" {
        Request::post("/")
            .header("content-type", "application/ocsp-request")
            .body(axum::body::Body::from(der))
            .unwrap()
    } else {
        use base64::Engine;
        let b64 = base64::engine::general_purpose::STANDARD.encode(der);
        let path = percent_encoding::utf8_percent_encode(&b64, percent_encoding::NON_ALPHANUMERIC);
        Request::get(format!("/{path}"))
            .body(axum::body::Body::empty())
            .unwrap()
    };
    let response = app.clone().oneshot(http_request).await.unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    axum::body::to_bytes(response.into_body(), 1 << 20)
        .await
        .unwrap()
        .to_vec()
}

#[tokio::test]
async fn a_forwarded_request_is_counted_under_the_status_it_was_answered_with() {
    assert!(hoike_server::obs::install());

    // One upstream, one path per way a forward can end.
    let ocsp = |body: Vec<u8>| ([(CONTENT_TYPE, "application/ocsp-response")], body);
    let upstream = axum::Router::new()
        .route(
            "/ok",
            axum::routing::post(move || async move { ocsp(UPSTREAM_ANSWER.to_vec()) }),
        )
        .route(
            "/fail",
            axum::routing::post(|| async { StatusCode::INTERNAL_SERVER_ERROR }),
        )
        .route(
            "/type",
            axum::routing::post(|| async { ([(CONTENT_TYPE, "text/plain")], "not OCSP") }),
        )
        .route(
            "/big",
            axum::routing::post(move || async move { ocsp(vec![0x30; 70_000]) }),
        );
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let upstream_addr = listener.local_addr().unwrap();
    tokio::spawn(async move { axum::serve(listener, upstream).await.unwrap() });
    // A port nothing listens on.
    let closed = {
        let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        l.local_addr().unwrap()
    };

    // (CA label, forward target, the body returned, the request status).
    let cases: [(&str, String, &[u8], &str); 5] = [
        (
            "relayed",
            format!("http://{upstream_addr}/ok"),
            UPSTREAM_ANSWER,
            "forwarded",
        ),
        (
            "upstream-error",
            format!("http://{upstream_addr}/fail"),
            hoike_core::TRY_LATER,
            "tryLater",
        ),
        (
            "wrong-media-type",
            format!("http://{upstream_addr}/type"),
            hoike_core::TRY_LATER,
            "tryLater",
        ),
        (
            "oversized-body",
            format!("http://{upstream_addr}/big"),
            hoike_core::INTERNAL_ERROR,
            "internalError",
        ),
        (
            "unreachable",
            format!("http://{closed}/"),
            hoike_core::TRY_LATER,
            "tryLater",
        ),
    ];

    let dir = tempfile::tempdir().unwrap();
    let mut config = format!(
        "[server]\nmode = \"edge\"\nlisten = \"127.0.0.1:0\"\n\n[storage]\nbundle_dir = \"{0}\"\nstate_db = \"{0}/state\"\nallow_unauthenticated_bundles = true\n",
        dir.path().display()
    );
    for (label, url, _, _) in &cases {
        std::fs::write(dir.path().join(format!("{label}.ahu")), bundle(label)).unwrap();
        config.push_str(&format!(
            "\n[[ca]]\nlabel = \"{label}\"\nbundle_file = \"{0}/{label}.ahu\"\nnonce_policy = \"forward\"\nforward_to = \"{url}\"\nforward_insecure = true\ncompleteness = \"authoritative-complete\"\n",
            dir.path().display()
        ));
    }
    std::fs::write(dir.path().join("hoike.toml"), config).unwrap();
    let config = hoike_core::Config::from_file(&dir.path().join("hoike.toml")).unwrap();
    hoike_core::StateStore::initialize(&config.storage.state_db.join("state.json")).unwrap();
    let guard = std::sync::Arc::new(
        hoike_core::StateDirectoryLock::acquire(&config.storage.state_db).unwrap(),
    );
    let responder = hoike_core::ResponderState::load(config.clone(), guard).unwrap();
    let app = hoike_server::build_router(hoike_server::AppState::new(responder, config).unwrap());

    for (label, _, expected_body, status) in &cases {
        // Both lookup branches: a stored serial under `nonce_policy =
        // "forward"`, and a serial the complete scope does not hold, which
        // an edge forwards to its signer. The stored serial also by GET.
        let sent = [
            ("post", HIT, "stored serial"),
            ("post", MISS, "missing serial"),
            ("get", HIT, "stored serial"),
        ];
        for (method, serial, branch) in sent {
            let body = send(&app, method, request(&cert_id(label, serial))).await;
            assert_eq!(
                &body, expected_body,
                "{label}, {branch}, {method}: wire answer"
            );
        }

        let exposition = hoike_server::obs::render().unwrap();
        let ca = format!("ca=\"{label}\"");
        let with_status = format!("status=\"{status}\"");
        assert_eq!(
            sample(
                &exposition,
                "hoike_requests_total",
                &[&ca, &with_status, "method=\"post\""]
            ),
            2.0,
            "{label}: both POST branches count as {status}\n{exposition}"
        );
        assert_eq!(
            sample(
                &exposition,
                "hoike_requests_total",
                &[&ca, &with_status, "method=\"get\""]
            ),
            1.0,
            "{label}: the GET counts as {status}"
        );
        // Exactly one status per request: nothing else was counted for
        // this CA.
        assert_eq!(
            sample(&exposition, "hoike_requests_total", &[&ca]),
            3.0,
            "{label}: three requests, three samples\n{exposition}"
        );
        // The forwarding attempt is its own signal, on both branches.
        assert_eq!(
            sample(
                &exposition,
                "hoike_nonce_requests_total",
                &[&ca, "policy=\"forward\"", "outcome=\"forwarded\""]
            ),
            3.0,
            "{label}: every attempt is a nonce metric"
        );
    }

    // What the shipped HoikeInternalErrors rule selects on.
    let exposition = hoike_server::obs::render().unwrap();
    assert_eq!(
        sample(
            &exposition,
            "hoike_requests_total",
            &["status=\"internalError\""]
        ),
        3.0
    );
    assert_eq!(
        sample(
            &exposition,
            "hoike_requests_total",
            &["status=\"forwarded\""]
        ),
        3.0,
        "only relayed answers are `forwarded`"
    );
}
