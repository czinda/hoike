//! Issue 31: what a request leaves in the series every request touches.
//!
//! - The `status` label of `hoike_requests_total` says what the stored
//!   response states about the certificate that was asked for — on the first
//!   request for it and on every later one, and also when one stored response
//!   covers several certificates.
//! - A request is timed once, under its own CA.
//! - The `alg` label of `hoike_certid_hash_alg_total` is one of a fixed set:
//!   a request cannot make a series of its own.
//!
//! The Prometheus recorder is process-global and these tests run side by
//! side, so each counts under CA labels and label values no other test here
//! uses.
#![cfg(feature = "metrics")]

use std::collections::BTreeMap;

use axum::http::{Request, StatusCode};
use der::Encode;
use sha2::{Digest, Sha256};
use tower::ServiceExt;
use x509_ocsp::{CertId, OcspRequest, TbsRequest};

const GOOD: [u8; 2] = [1, 3];
const REVOKED: [u8; 2] = [2, 4];

fn now() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs()
}

fn issuer(label: &str) -> (Vec<u8>, Vec<u8>) {
    (
        format!("CN={label},O=Hoike Test").into_bytes(),
        format!("{label}-public-key").into_bytes(),
    )
}

/// A generation for `label`: serials 1 and 3 good, 2 and 4 revoked, with
/// `bucket_size` certificates to a signed response.
fn bundle(label: &str, bucket_size: usize) -> Vec<u8> {
    use hoike_sign::{
        CaIdentity, CertIdCompat, CertificateStatus, GenerationConfig, StatusSnapshot,
    };
    let (issuer_name_der, issuer_key_bytes) = issuer(label);
    let mut entries = BTreeMap::new();
    for serial in GOOD {
        entries.insert(vec![serial], CertificateStatus::Good);
    }
    for serial in REVOKED {
        entries.insert(
            vec![serial],
            CertificateStatus::Revoked {
                revocation_time: now() - 3600,
                reason: None,
            },
        );
    }
    hoike_sign::produce_bundle::<_, hoike_sign::EcdsaSignatureBytes>(
        &CaIdentity {
            label: label.into(),
            issuer_name_der,
            issuer_key_bytes,
        },
        &StatusSnapshot {
            entries,
            this_update: now() - 1,
            next_update: Some(now() + 86400),
            ..Default::default()
        },
        &GenerationConfig {
            producer_id: "served-status".into(),
            epoch: 1,
            validity_secs: 86400,
            jitter_secs: 0,
            certid_compat: CertIdCompat::Sha256Only,
            completeness: ahu::Completeness::AuthoritativeComplete,
            archive_cutoff_secs: 0,
            bucket_size,
            prev_manifest_digest: None,
            sign_threads: 1,
        },
        &mut hoike_sign::EcdsaP256Signer::new(
            p256::ecdsa::SigningKey::from_bytes((&[7u8; 32]).into()).unwrap(),
        ),
        |manifest| Ok(Sha256::digest(manifest).to_vec()),
        None,
    )
    .unwrap()
}

const SHA256: &str = "2.16.840.1.101.3.4.2.1";

fn cert_id(label: &str, serial: u8) -> CertId {
    let (name, key) = issuer(label);
    cert_id_with(SHA256, &Sha256::digest(name), &Sha256::digest(key), serial)
}

fn cert_id_with(digest_oid: &str, name_hash: &[u8], key_hash: &[u8], serial: u8) -> CertId {
    CertId {
        hash_algorithm: spki::AlgorithmIdentifierOwned {
            oid: const_oid::ObjectIdentifier::new_unwrap(digest_oid),
            parameters: Some(der::asn1::Null.into()),
        },
        issuer_name_hash: der::asn1::OctetString::new(name_hash).unwrap(),
        issuer_key_hash: der::asn1::OctetString::new(key_hash).unwrap(),
        serial_number: x509_cert::serial_number::SerialNumber::new(&[serial]).unwrap(),
    }
}

fn request(cert_id: &CertId) -> Vec<u8> {
    OcspRequest {
        tbs_request: TbsRequest {
            version: Default::default(),
            requestor_name: None,
            request_list: vec![x509_ocsp::Request {
                req_cert: cert_id.clone(),
                single_request_extensions: None,
            }],
            request_extensions: None,
        },
        optional_signature: None,
    }
    .to_der()
    .unwrap()
}

/// The answer's body and its `ETag` (empty when it has none).
async fn send(app: &axum::Router, method: &str, der: Vec<u8>) -> (Vec<u8>, String) {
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
    let etag = response
        .headers()
        .get("etag")
        .map(|value| value.to_str().unwrap().to_string())
        .unwrap_or_default();
    let body = axum::body::to_bytes(response.into_body(), 1 << 20)
        .await
        .unwrap()
        .to_vec();
    (body, etag)
}

/// What the recorder holds, as a scrape would read it.
fn exposition() -> String {
    hoike_server::obs::render().expect("recorder installed")
}

/// The sum of the samples of `name` that carry every one of `labels`; zero
/// when there is none.
fn sample(name: &str, labels: &[(&str, &str)]) -> f64 {
    exposition()
        .lines()
        .filter(|line| line.starts_with(&format!("{name}{{")))
        .filter(|line| {
            labels
                .iter()
                .all(|(key, value)| line.contains(&format!(r#"{key}="{value}""#)))
        })
        .map(|line| line.rsplit(' ').next().unwrap().parse::<f64>().unwrap())
        .sum()
}

/// The value of `hoike_requests_total` for one CA, method and status.
fn requests(ca: &str, method: &str, status: &str) -> f64 {
    sample(
        "hoike_requests_total",
        &[("ca", ca), ("method", method), ("status", status)],
    )
}

/// An edge serving one generation for each of `cases` (CA label,
/// certificates to a response).
fn serve(cases: &[(&str, usize)]) -> (axum::Router, tempfile::TempDir) {
    let bundles: Vec<(&str, Vec<u8>)> = cases
        .iter()
        .map(|(label, bucket_size)| (*label, bundle(label, *bucket_size)))
        .collect();
    serve_bundles(&bundles)
}

/// An edge serving `bundles` (CA label, bundle).
fn serve_bundles(bundles: &[(&str, Vec<u8>)]) -> (axum::Router, tempfile::TempDir) {
    // Installed once in this process, by whichever test comes first.
    let _ = hoike_server::obs::install();

    let dir = tempfile::tempdir().unwrap();
    let mut config = format!(
        "[server]\nmode = \"edge\"\nlisten = \"127.0.0.1:0\"\n\n[storage]\nbundle_dir = \"{0}\"\nstate_db = \"{0}/state\"\nallow_unauthenticated_bundles = true\n",
        dir.path().display()
    );
    for (label, bundle) in bundles {
        std::fs::write(dir.path().join(format!("{label}.ahu")), bundle).unwrap();
        config.push_str(&format!("\n[[ca]]\nlabel = \"{label}\"\n"));
    }
    std::fs::write(dir.path().join("hoike.toml"), config).unwrap();
    let config = hoike_core::Config::from_file(&dir.path().join("hoike.toml")).unwrap();
    hoike_core::StateStore::initialize(&config.storage.state_db.join("state.json")).unwrap();
    let guard = std::sync::Arc::new(
        hoike_core::StateDirectoryLock::acquire(&config.storage.state_db).unwrap(),
    );
    let responder = hoike_core::ResponderState::load(config.clone(), guard).unwrap();
    let app = hoike_server::build_router(hoike_server::AppState::new(responder, config).unwrap());
    (app, dir)
}

/// A generation for `label` whose one record, for serial 1, is `stored` as
/// it stands: not signed, and not necessarily an OCSP response.
fn unsigned_bundle(label: &str, stored: &[u8]) -> Vec<u8> {
    use ahu::{
        BundleBuilder, BundleType, CaScope, Completeness, Continuity, Integrity, Manifest,
        ResponderId, ResponderIdType, Window,
    };
    let (name, key) = issuer(label);
    let manifest = Manifest {
        format_version: 1,
        bundle_id: uuid::Uuid::nil(),
        producer_id: "request-metrics".into(),
        created_at: now() - 1,
        bundle_type: BundleType::Full,
        ca_scopes: vec![CaScope {
            hash_algorithm: vec![0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x01],
            issuer_name_hash: Sha256::digest(name).to_vec(),
            issuer_key_hash: Sha256::digest(key).to_vec(),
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
        Sha256::digest(cert_id(label, 1).to_der().unwrap()).into(),
        stored.to_vec(),
    );
    builder.build(|m| Ok(Sha256::digest(m).to_vec())).unwrap()
}

/// How many single responses a stored response holds.
fn singles(body: &[u8]) -> usize {
    use der::Decode;
    let response = x509_ocsp::OcspResponse::from_der(body).unwrap();
    x509_ocsp::BasicOcspResponse::from_der(response.response_bytes.unwrap().response.as_bytes())
        .unwrap()
        .tbs_response_data
        .responses
        .len()
}

#[tokio::test]
async fn a_request_is_counted_under_what_its_certificate_was_told() {
    // (CA label, certificates to a response).
    let cases = [("one-each", 1), ("four-together", 4)];
    let (app, _dir) = serve(&cases);

    for (label, bucket_size) in cases {
        // Each certificate three times: the first request for it, a second,
        // and one by the other method. Revoked first, so that a good answer
        // is never the first thing known about a response that also holds a
        // revoked certificate.
        for serial in [2u8, 1, 4, 3, 2, 1, 4, 3] {
            let der = request(&cert_id(label, serial));
            let (body, etag) = send(&app, "post", der.clone()).await;
            assert_eq!(singles(&body), bucket_size, "{label}, serial {serial}");
            assert_eq!(
                etag,
                format!("\"{}\"", hex::encode(Sha256::digest(&body))),
                "{label}, serial {serial}"
            );
        }
        for serial in [1u8, 2, 3, 4] {
            send(&app, "get", request(&cert_id(label, serial))).await;
        }

        // Two certificates of each kind, each asked for twice by POST and
        // once by GET.
        for (method, each) in [("post", 4.0), ("get", 2.0)] {
            assert_eq!(requests(label, method, "good"), each, "{label} {method}");
            assert_eq!(requests(label, method, "revoked"), each, "{label} {method}");
            for other in ["served", "unknown"] {
                assert_eq!(requests(label, method, other), 0.0, "{label} {method}");
            }
        }
    }
}

#[tokio::test]
async fn a_request_is_timed_once_under_its_ca() {
    let (app, _dir) = serve(&[("timed-thrice", 1), ("timed-five-times", 1)]);

    // Taken in turn, so that one CA's requests come between the other's.
    for label in [
        "timed-five-times",
        "timed-thrice",
        "timed-five-times",
        "timed-thrice",
        "timed-five-times",
        "timed-thrice",
        "timed-five-times",
        "timed-five-times",
    ] {
        send(&app, "post", request(&cert_id(label, 1))).await;
    }

    let timed = |ca| sample("hoike_request_duration_seconds_count", &[("ca", ca)]);
    assert_eq!(timed("timed-thrice"), 3.0);
    assert_eq!(timed("timed-five-times"), 5.0);
}

#[tokio::test]
async fn a_digest_without_a_name_is_counted_as_other() {
    const SHA1: &str = "1.3.14.3.2.26";
    const SHA3_256: &str = "2.16.840.1.101.3.4.2.8";
    const NO_DIGEST: &str = "1.3.6.1.4.1.55555.1.2.3";

    let (app, _dir) = serve(&[("digests", 1)]);

    // A stored certificate, under the digest the bundle is keyed by.
    let (stored, _) = send(&app, "post", request(&cert_id("digests", 1))).await;
    assert!(stored.len() > hoike_core::UNAUTHORIZED.len());

    // Issuers nobody here answers for, under three other digests. SHA-1 has
    // a name; the other two do not.
    for (digest_oid, hash_len) in [(SHA1, 20), (SHA3_256, 32), (NO_DIGEST, 7)] {
        let unknown = cert_id_with(digest_oid, &vec![0x5A; hash_len], &vec![0xA5; hash_len], 1);
        let (body, _) = send(&app, "post", request(&unknown)).await;
        assert_eq!(body, hoike_core::UNAUTHORIZED, "{digest_oid}");
    }

    let counted = |ca, alg| sample("hoike_certid_hash_alg_total", &[("ca", ca), ("alg", alg)]);
    assert_eq!(counted("digests", SHA256), 1.0);
    assert_eq!(counted("unknown", SHA1), 1.0);
    assert_eq!(counted("unknown", "other"), 2.0);
    for unnamed in [SHA3_256, NO_DIGEST] {
        assert!(
            !exposition().contains(unnamed),
            "a request named a series: {unnamed}"
        );
    }
}

/// What is stored is served whatever it is; `served` is the status of an
/// answer whose statement could not be read.
#[tokio::test]
async fn a_stored_answer_that_states_nothing_readable_is_counted_as_served() {
    const STORED: &[u8] = b"NOT-AN-OCSP-RESPONSE";
    let (app, _dir) = serve_bundles(&[("unreadable", unsigned_bundle("unreadable", STORED))]);

    for _ in 0..3 {
        let (body, _) = send(&app, "post", request(&cert_id("unreadable", 1))).await;
        assert_eq!(body, STORED);
    }

    assert_eq!(requests("unreadable", "post", "served"), 3.0);
    for other in ["good", "revoked", "unknown"] {
        assert_eq!(requests("unreadable", "post", other), 0.0, "{other}");
    }
}
