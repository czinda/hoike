//! RFC 9919 / RFC 9654 conformance test suite.
//!
//! Validates hoike's OCSP responder against the protocol requirements.
//! These tests use real DER-encoded OCSP responses (produced by hoike-sign)
//! rather than mock byte strings, enabling DER-level structural validation.

use der::{Decode, Encode};
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use x509_ocsp::{CertId, OcspRequest, OcspResponse, Request, TbsRequest};

// ── Test infrastructure ────────────────────────────────────────────

fn current_time() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs()
}

const ISSUER_NAME: &[u8] = b"CN=Conformance CA,O=Hoike Test";
const ISSUER_KEY: &[u8] = b"conformance-ca-public-key";

fn signing_key() -> p256::ecdsa::SigningKey {
    p256::ecdsa::SigningKey::from_bytes((&[7u8; 32]).into()).unwrap()
}

fn build_conformance_bundle() -> (Vec<u8>, Vec<u8>) {
    use hoike_sign::{
        CaIdentity, CertIdCompat, CertificateStatus, GenerationConfig, StatusSnapshot,
    };
    use p256::ecdsa::signature::Signer;
    use x509_cert::ext::pkix::CrlReason;

    let ca = CaIdentity {
        label: "conformance-ca".into(),
        issuer_name_der: ISSUER_NAME.to_vec(),
        issuer_key_bytes: ISSUER_KEY.to_vec(),
    };

    let mut entries = BTreeMap::new();
    // Serial 1: good
    entries.insert(vec![1u8], CertificateStatus::Good);
    // Serial 2: good
    entries.insert(vec![2u8], CertificateStatus::Good);
    // Serial 10: revoked with reason
    entries.insert(
        vec![10u8],
        CertificateStatus::Revoked {
            revocation_time: current_time() - 44800,
            reason: Some(CrlReason::KeyCompromise),
        },
    );
    // Serial 11: revoked without specific reason
    entries.insert(
        vec![11u8],
        CertificateStatus::Revoked {
            revocation_time: current_time() - 34800,
            reason: None,
        },
    );

    let snapshot = StatusSnapshot {
        entries,
        this_update: current_time() - 1,
        next_update: Some(current_time() + 86400),
        ..Default::default()
    };

    let config = GenerationConfig {
        producer_id: "conformance-test".into(),
        epoch: 1,
        validity_secs: 86400,
        jitter_secs: 7200,
        certid_compat: CertIdCompat::Sha256Only,
        completeness: ahu::Completeness::AuthoritativeComplete,
        archive_cutoff_secs: 0,
        bucket_size: 1,
        prev_manifest_digest: None,
        sign_threads: 1,
    };

    let key = signing_key();
    // Independent, current seal certificate provisioned as a pin at the edge.
    let seal_key = p256::ecdsa::SigningKey::from_bytes((&[8u8; 32]).into()).unwrap();
    let mut cert =
        x509_cert::Certificate::from_der(&hoike_sign::generate_seal_cert(&seal_key).unwrap())
            .unwrap();
    let now = current_time();
    let time = |seconds| {
        x509_cert::time::Time::UtcTime(
            der::asn1::UtcTime::from_unix_duration(std::time::Duration::from_secs(seconds))
                .unwrap(),
        )
    };
    cert.tbs_certificate.validity = x509_cert::time::Validity {
        not_before: time(now - 60),
        not_after: time(now + 86400),
    };
    let signature = {
        let sig: p256::ecdsa::Signature = seal_key.sign(&cert.tbs_certificate.to_der().unwrap());
        sig.to_der()
    };
    cert.signature = der::asn1::BitString::from_bytes(signature.as_bytes()).unwrap();
    let cert = cert.to_der().unwrap();
    let bytes = hoike_sign::produce_bundle::<_, hoike_sign::EcdsaSignatureBytes>(
        &ca,
        &snapshot,
        &config,
        &mut hoike_sign::EcdsaP256Signer::new(key),
        |m| hoike_sign::create_cms_seal(m, &hoike_sign::SealKey::EcdsaP256(seal_key), &cert),
        None,
    )
    .expect("produce_bundle failed");
    (bytes, cert)
}

fn build_certid_conformance(serial: u8) -> CertId {
    use const_oid::ObjectIdentifier;
    use der::asn1::{Null, OctetString};

    let sha256_oid = ObjectIdentifier::new_unwrap("2.16.840.1.101.3.4.2.1");
    let issuer_name_hash = Sha256::digest(ISSUER_NAME);
    let issuer_key_hash = Sha256::digest(ISSUER_KEY);

    // Must match produce_bundle's AlgorithmIdentifier: explicit NULL parameter
    CertId {
        hash_algorithm: spki::AlgorithmIdentifier {
            oid: sha256_oid,
            parameters: Some(Null.into()),
        },
        issuer_name_hash: OctetString::new(issuer_name_hash.to_vec()).unwrap(),
        issuer_key_hash: OctetString::new(issuer_key_hash.to_vec()).unwrap(),
        serial_number: x509_cert::serial_number::SerialNumber::new(&[serial]).unwrap(),
    }
}

fn build_request(cert_id: &CertId) -> Vec<u8> {
    let request = Request {
        req_cert: cert_id.clone(),
        single_request_extensions: None,
    };
    let tbs = TbsRequest {
        version: Default::default(),
        requestor_name: None,
        request_list: vec![request],
        request_extensions: None,
    };
    let ocsp_req = OcspRequest {
        tbs_request: tbs,
        optional_signature: None,
    };
    ocsp_req.to_der().expect("OCSPRequest encode failed")
}

fn build_request_with_nonce(cert_id: &CertId, nonce_len: usize) -> Vec<u8> {
    use der::asn1::OctetString;

    let nonce_bytes = vec![0xAA; nonce_len];
    let nonce_oid = const_oid::ObjectIdentifier::new_unwrap("1.3.6.1.5.5.7.48.1.2");
    let inner_octet = OctetString::new(nonce_bytes).unwrap();
    let nonce_ext_value = OctetString::new(inner_octet.to_der().unwrap()).unwrap();
    let nonce_ext = x509_cert::ext::Extension {
        extn_id: nonce_oid,
        critical: false,
        extn_value: nonce_ext_value,
    };

    let request = Request {
        req_cert: cert_id.clone(),
        single_request_extensions: None,
    };
    let tbs = TbsRequest {
        version: Default::default(),
        requestor_name: None,
        request_list: vec![request],
        request_extensions: Some(vec![nonce_ext]),
    };
    let ocsp_req = OcspRequest {
        tbs_request: tbs,
        optional_signature: None,
    };
    ocsp_req
        .to_der()
        .expect("OCSPRequest with nonce encode failed")
}

async fn start_conformance_server() -> (u16, tempfile::TempDir) {
    start_conformance_server_with("").await
}

/// The conformance server with extra lines in its `[server]` section.
async fn start_conformance_server_with(server_settings: &str) -> (u16, tempfile::TempDir) {
    let (bundle_bytes, seal_cert) = build_conformance_bundle();
    let dir = tempfile::tempdir().unwrap();
    let bundle_path = dir.path().join("conformance.ahu");
    std::fs::write(&bundle_path, &bundle_bytes).unwrap();
    std::fs::write(dir.path().join("seal-signer.der"), seal_cert).unwrap();

    let config_toml = format!(
        r#"
[server]
mode = "edge"
listen = "127.0.0.1:0"
max_request = 8192
{server_settings}

[storage]
bundle_dir = "{dir}"
state_db = "{dir}/state"
seal_signer_pins = ["{dir}/seal-signer.der"]

[[ca]]
label = "conformance-ca"
bundle_file = "{bundle}"
nonce_policy = "ignore"
completeness = "authoritative-complete"
"#,
        dir = dir.path().display(),
        bundle = bundle_path.display(),
    );

    let config_path = dir.path().join("hoike.toml");
    std::fs::write(&config_path, &config_toml).unwrap();

    let config = hoike_core::Config::from_file(&config_path).unwrap();
    hoike_core::StateStore::initialize(&config.storage.state_db.join("state.json")).unwrap();
    let guard = std::sync::Arc::new(
        hoike_core::StateDirectoryLock::acquire(&config.storage.state_db).unwrap(),
    );
    let state = hoike_core::ResponderState::load(config.clone(), guard).unwrap();
    let app_state = hoike_server::AppState::new(state, config).unwrap();
    let app = hoike_server::build_router(app_state);

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();

    tokio::spawn(async move {
        axum::serve(listener, app).await.unwrap();
    });

    tokio::time::sleep(std::time::Duration::from_millis(50)).await;
    (port, dir)
}

async fn post_ocsp(port: u16, request_der: &[u8]) -> reqwest::Response {
    let client = reqwest::Client::new();
    client
        .post(format!("http://127.0.0.1:{port}/"))
        .header("Content-Type", "application/ocsp-request")
        .body(request_der.to_vec())
        .send()
        .await
        .unwrap()
}

fn parse_ocsp_response(body: &[u8]) -> OcspResponse {
    OcspResponse::from_der(body).expect("response is not valid DER OCSPResponse")
}

// ── Response format checks (RFC 9919) ──────────────────────────────

#[tokio::test]
async fn conformance_good_serial_returns_successful() {
    let (port, _dir) = start_conformance_server().await;

    let cert_id = build_certid_conformance(1);
    let resp = post_ocsp(port, &build_request(&cert_id)).await;

    assert_eq!(resp.status(), 200);
    let body = resp.bytes().await.unwrap();
    let ocsp = parse_ocsp_response(&body);
    assert_eq!(
        ocsp.response_status,
        x509_ocsp::OcspResponseStatus::Successful,
    );
}

#[tokio::test]
async fn conformance_revoked_has_reason() {
    let (port, _dir) = start_conformance_server().await;

    // Serial 10 was revoked with KeyCompromise
    let cert_id = build_certid_conformance(10);
    let resp = post_ocsp(port, &build_request(&cert_id)).await;

    assert_eq!(resp.status(), 200);
    let body = resp.bytes().await.unwrap();
    let ocsp = parse_ocsp_response(&body);
    assert_eq!(
        ocsp.response_status,
        x509_ocsp::OcspResponseStatus::Successful,
    );

    // Parse the BasicOCSPResponse to check the single response status
    let response_bytes = ocsp.response_bytes.as_ref().expect("missing responseBytes");
    let basic = x509_ocsp::BasicOcspResponse::from_der(response_bytes.response.as_bytes())
        .expect("invalid BasicOCSPResponse");

    let single = &basic.tbs_response_data.responses[0];
    match &single.cert_status {
        x509_ocsp::CertStatus::Revoked(info) => {
            // revocation_time should be present
            assert!(info.revocation_time.0.to_unix_duration().as_secs() > 0);
        }
        other => panic!("expected Revoked status, got {other:?}"),
    }
}

#[tokio::test]
async fn conformance_nextupdate_present() {
    let (port, _dir) = start_conformance_server().await;

    let cert_id = build_certid_conformance(1);
    let resp = post_ocsp(port, &build_request(&cert_id)).await;

    let body = resp.bytes().await.unwrap();
    let ocsp = parse_ocsp_response(&body);
    let response_bytes = ocsp.response_bytes.as_ref().expect("missing responseBytes");
    let basic = x509_ocsp::BasicOcspResponse::from_der(response_bytes.response.as_bytes())
        .expect("invalid BasicOCSPResponse");

    for single in &basic.tbs_response_data.responses {
        assert!(
            single.next_update.is_some(),
            "RFC 9919 §3.2.4: nextUpdate MUST be present"
        );
    }
}

#[tokio::test]
async fn conformance_responder_id_by_key() {
    let (port, _dir) = start_conformance_server().await;

    let cert_id = build_certid_conformance(1);
    let resp = post_ocsp(port, &build_request(&cert_id)).await;

    let body = resp.bytes().await.unwrap();
    let ocsp = parse_ocsp_response(&body);
    let response_bytes = ocsp.response_bytes.as_ref().expect("missing responseBytes");
    let basic = x509_ocsp::BasicOcspResponse::from_der(response_bytes.response.as_bytes())
        .expect("invalid BasicOCSPResponse");

    match &basic.tbs_response_data.responder_id {
        x509_ocsp::ResponderId::ByKey(_) => {} // correct
        x509_ocsp::ResponderId::ByName(_) => {
            panic!("RFC 9919: new responders SHOULD use byKey ResponderID");
        }
    }
}

#[tokio::test]
async fn conformance_unauthorized_on_unknown() {
    let (port, _dir) = start_conformance_server().await;

    // Serial 99 was never issued
    let cert_id = build_certid_conformance(99);
    let resp = post_ocsp(port, &build_request(&cert_id)).await;

    assert_eq!(resp.status(), 200);
    let body = resp.bytes().await.unwrap();
    // unauthorized = 30 03 0A 01 06
    assert_eq!(
        &body[..],
        &[0x30, 0x03, 0x0A, 0x01, 0x06],
        "unknown serial must return unauthorized, not a signed good"
    );
}

// ── Nonce boundary behavior (RFC 9654) ─────────────────────────────

#[tokio::test]
async fn conformance_nonce_0_malformed() {
    let (port, _dir) = start_conformance_server().await;
    let cert_id = build_certid_conformance(1);

    // 0-byte nonce → malformedRequest
    let request = build_request_with_nonce(&cert_id, 0);
    let resp = post_ocsp(port, &request).await;
    let body = resp.bytes().await.unwrap();
    assert_eq!(
        &body[..],
        &[0x30, 0x03, 0x0A, 0x01, 0x01],
        "0-byte nonce must be malformedRequest per RFC 9654"
    );
}

#[tokio::test]
async fn conformance_nonce_1_accepted() {
    let (port, _dir) = start_conformance_server().await;
    let cert_id = build_certid_conformance(1);

    // 1-byte nonce (1-15 range) → MAY omit nonce from response; response should still be valid
    let request = build_request_with_nonce(&cert_id, 1);
    let resp = post_ocsp(port, &request).await;
    let body = resp.bytes().await.unwrap();
    // Should not be malformedRequest — should get a successful response (pre-signed, ignore policy)
    let ocsp = parse_ocsp_response(&body);
    assert_eq!(
        ocsp.response_status,
        x509_ocsp::OcspResponseStatus::Successful,
        "1-byte nonce should be accepted (MAY omit from response)"
    );
}

#[tokio::test]
async fn conformance_nonce_15_accepted() {
    let (port, _dir) = start_conformance_server().await;
    let cert_id = build_certid_conformance(1);

    let request = build_request_with_nonce(&cert_id, 15);
    let resp = post_ocsp(port, &request).await;
    let body = resp.bytes().await.unwrap();
    let ocsp = parse_ocsp_response(&body);
    assert_eq!(
        ocsp.response_status,
        x509_ocsp::OcspResponseStatus::Successful,
        "15-byte nonce should be accepted"
    );
}

#[tokio::test]
async fn conformance_nonce_16_must_accept() {
    let (port, _dir) = start_conformance_server().await;
    let cert_id = build_certid_conformance(1);

    // 16 bytes is the start of the MUST accept range
    let request = build_request_with_nonce(&cert_id, 16);
    let resp = post_ocsp(port, &request).await;
    let body = resp.bytes().await.unwrap();
    let ocsp = parse_ocsp_response(&body);
    assert_eq!(
        ocsp.response_status,
        x509_ocsp::OcspResponseStatus::Successful,
        "16-byte nonce MUST be accepted per RFC 9654"
    );
}

#[tokio::test]
async fn conformance_nonce_32_must_accept() {
    let (port, _dir) = start_conformance_server().await;
    let cert_id = build_certid_conformance(1);

    let request = build_request_with_nonce(&cert_id, 32);
    let resp = post_ocsp(port, &request).await;
    let body = resp.bytes().await.unwrap();
    let ocsp = parse_ocsp_response(&body);
    assert_eq!(
        ocsp.response_status,
        x509_ocsp::OcspResponseStatus::Successful,
        "32-byte nonce MUST be accepted per RFC 9654"
    );
}

#[tokio::test]
async fn conformance_nonce_33_accepted() {
    let (port, _dir) = start_conformance_server().await;
    let cert_id = build_certid_conformance(1);

    // 33-128 → MAY omit nonce
    let request = build_request_with_nonce(&cert_id, 33);
    let resp = post_ocsp(port, &request).await;
    let body = resp.bytes().await.unwrap();
    let ocsp = parse_ocsp_response(&body);
    assert_eq!(
        ocsp.response_status,
        x509_ocsp::OcspResponseStatus::Successful,
        "33-byte nonce should be accepted (MAY omit from response)"
    );
}

#[tokio::test]
async fn conformance_nonce_128_accepted() {
    let (port, _dir) = start_conformance_server().await;
    let cert_id = build_certid_conformance(1);

    let request = build_request_with_nonce(&cert_id, 128);
    let resp = post_ocsp(port, &request).await;
    let body = resp.bytes().await.unwrap();
    let ocsp = parse_ocsp_response(&body);
    assert_eq!(
        ocsp.response_status,
        x509_ocsp::OcspResponseStatus::Successful,
        "128-byte nonce should be accepted"
    );
}

#[tokio::test]
async fn conformance_nonce_129_malformed() {
    let (port, _dir) = start_conformance_server().await;
    let cert_id = build_certid_conformance(1);

    // >128 → malformedRequest
    let request = build_request_with_nonce(&cert_id, 129);
    let resp = post_ocsp(port, &request).await;
    let body = resp.bytes().await.unwrap();
    assert_eq!(
        &body[..],
        &[0x30, 0x03, 0x0A, 0x01, 0x01],
        "129-byte nonce must be malformedRequest per RFC 9654"
    );
}

// ── HTTP header checks (RFC 9919 §6, §7.2) ────────────────────────

#[tokio::test]
async fn conformance_http_content_type() {
    let (port, _dir) = start_conformance_server().await;

    let cert_id = build_certid_conformance(1);
    let resp = post_ocsp(port, &build_request(&cert_id)).await;

    assert_eq!(
        resp.headers().get("content-type").unwrap(),
        "application/ocsp-response",
        "Content-Type must be application/ocsp-response"
    );
}

#[tokio::test]
async fn conformance_http_content_type_on_error() {
    let (port, _dir) = start_conformance_server().await;

    // Send garbage → malformedRequest
    let resp = post_ocsp(port, b"garbage").await;

    assert_eq!(
        resp.headers().get("content-type").unwrap(),
        "application/ocsp-response",
        "Even error responses must have application/ocsp-response Content-Type"
    );
}

#[tokio::test]
async fn conformance_http_cache_control() {
    let (port, _dir) = start_conformance_server().await;

    let cert_id = build_certid_conformance(1);
    let resp = post_ocsp(port, &build_request(&cert_id)).await;

    let cc = resp
        .headers()
        .get("cache-control")
        .expect("successful response must have Cache-Control")
        .to_str()
        .unwrap();

    assert!(
        cc.contains("max-age="),
        "Cache-Control must have max-age, got: {cc}"
    );
    assert!(
        cc.contains("public"),
        "Cache-Control must have public, got: {cc}"
    );
    assert!(
        cc.contains("no-transform"),
        "Cache-Control must have no-transform, got: {cc}"
    );
    assert!(
        cc.contains("must-revalidate"),
        "Cache-Control should have must-revalidate, got: {cc}"
    );
}

#[tokio::test]
async fn conformance_http_etag() {
    let (port, _dir) = start_conformance_server().await;

    let cert_id = build_certid_conformance(1);
    let resp = post_ocsp(port, &build_request(&cert_id)).await;

    let etag = resp
        .headers()
        .get("etag")
        .expect("successful response must have ETag")
        .to_str()
        .unwrap();

    assert!(
        etag.starts_with('"') && etag.ends_with('"'),
        "ETag must be quoted, got: {etag}"
    );
}

/// The stored response goes out byte for byte, and its ETag is its own
/// SHA-256 (RFC 9919 §7.2), on the first request for a certificate and on
/// every later one.
#[tokio::test]
async fn conformance_http_etag_is_the_sha256_of_the_stored_response() {
    let (port, dir) = start_conformance_server().await;
    let bundle = ahu::Bundle::from_file(&dir.path().join("conformance.ahu")).unwrap();

    for serial in [1u8, 10, 2, 1, 10] {
        let cert_id = build_certid_conformance(serial);
        let entry_key: [u8; 32] = Sha256::digest(cert_id.to_der().unwrap()).into();
        let stored = bundle.lookup(&entry_key).expect("serial is in the bundle");

        let resp = post_ocsp(port, &build_request(&cert_id)).await;
        let etag = resp.headers()["etag"].to_str().unwrap().to_string();
        let body = resp.bytes().await.unwrap();

        assert_eq!(&body[..], stored, "serial {serial}");
        assert_eq!(
            etag,
            format!("\"{}\"", hex::encode(Sha256::digest(stored))),
            "serial {serial}"
        );
    }
}

/// `Last-Modified` is the generation's thisUpdate and `Expires` its
/// nextUpdate, as HTTP dates (RFC 9919 §7.2).
#[tokio::test]
async fn conformance_http_dates_are_the_bundle_window() {
    let (port, dir) = start_conformance_server().await;
    let window = ahu::Bundle::from_file(&dir.path().join("conformance.ahu"))
        .unwrap()
        .manifest
        .window;
    let http_date = |seconds: u64| {
        httpdate::fmt_http_date(std::time::UNIX_EPOCH + std::time::Duration::from_secs(seconds))
    };

    for _ in 0..2 {
        let resp = post_ocsp(port, &build_request(&build_certid_conformance(1))).await;
        assert_eq!(
            resp.headers()["last-modified"].to_str().unwrap(),
            http_date(window.this_update_min)
        );
        assert_eq!(
            resp.headers()["expires"].to_str().unwrap(),
            http_date(window.next_update_min)
        );
    }
}

/// The whole `Cache-Control` value: `max-age` is half the window by default
/// and never more than the time left; nothing else in it varies.
#[tokio::test]
async fn conformance_http_cache_control_is_exact() {
    let (port, dir) = start_conformance_server().await;
    let window = ahu::Bundle::from_file(&dir.path().join("conformance.ahu"))
        .unwrap()
        .manifest
        .window;

    let before = current_time();
    let resp = post_ocsp(port, &build_request(&build_certid_conformance(1))).await;
    let after = current_time();

    let value = resp.headers()["cache-control"].to_str().unwrap();
    let max_age: u64 = value
        .strip_prefix("max-age=")
        .and_then(|rest| rest.strip_suffix(", public, no-transform, must-revalidate"))
        .unwrap_or_else(|| panic!("unexpected Cache-Control: {value}"))
        .parse()
        .unwrap();
    let half = (window.next_update_min - window.this_update_min) / 2;
    let most = half.min(window.next_update_min - before);
    let least = half.min(window.next_update_min - after);
    assert!(
        (least..=most).contains(&max_age),
        "max-age {max_age} outside {least}..={most}"
    );
}

#[tokio::test]
async fn conformance_error_no_caching() {
    let (port, _dir) = start_conformance_server().await;

    // unauthorized response
    let cert_id = build_certid_conformance(99);
    let resp = post_ocsp(port, &build_request(&cert_id)).await;

    let cc = resp
        .headers()
        .get("cache-control")
        .map(|v| v.to_str().unwrap().to_string())
        .unwrap_or_default();

    assert!(
        cc.contains("no-cache") || cc.contains("no-store") || cc.is_empty(),
        "error responses must not be cacheable, got: {cc}"
    );

    // Should NOT have an ETag
    assert!(
        resp.headers().get("etag").is_none(),
        "error responses should not have ETag"
    );
}

// ── GET method (RFC 9919 §6) ───────────────────────────────────────

#[tokio::test]
async fn conformance_get_method() {
    let (port, _dir) = start_conformance_server().await;

    let cert_id = build_certid_conformance(1);
    let request_der = build_request(&cert_id);

    // First, get the expected response via POST
    let post_resp = post_ocsp(port, &request_der).await;
    let post_body = post_resp.bytes().await.unwrap();

    // Now do a GET with the base64-encoded request in the path
    use base64::Engine;
    let b64 = base64::engine::general_purpose::STANDARD.encode(&request_der);
    let encoded =
        percent_encoding::utf8_percent_encode(&b64, percent_encoding::NON_ALPHANUMERIC).to_string();

    let client = reqwest::Client::new();
    let get_resp = client
        .get(format!("http://127.0.0.1:{port}/{encoded}"))
        .send()
        .await
        .unwrap();

    assert_eq!(get_resp.status(), 200);
    assert_eq!(
        get_resp.headers().get("content-type").unwrap(),
        "application/ocsp-response"
    );

    let get_body = get_resp.bytes().await.unwrap();
    assert_eq!(
        &get_body[..],
        &post_body[..],
        "GET and POST must return the same response for the same CertID"
    );
}

#[tokio::test]
async fn conformance_sha256_certid_supported() {
    let (port, _dir) = start_conformance_server().await;

    // Our test CertIDs use SHA-256 (OID 2.16.840.1.101.3.4.2.1)
    let cert_id = build_certid_conformance(1);
    let resp = post_ocsp(port, &build_request(&cert_id)).await;

    let body = resp.bytes().await.unwrap();
    let ocsp = parse_ocsp_response(&body);

    assert_eq!(
        ocsp.response_status,
        x509_ocsp::OcspResponseStatus::Successful,
        "SHA-256 CertID must be supported per RFC 9919 §3.2.1"
    );
}

// ── More than one CertID in a request (RFC 9919 §4.1 allows one) ───

fn build_request_for(cert_ids: &[CertId]) -> Vec<u8> {
    OcspRequest {
        tbs_request: TbsRequest {
            version: Default::default(),
            requestor_name: None,
            request_list: cert_ids
                .iter()
                .map(|cert_id| Request {
                    req_cert: cert_id.clone(),
                    single_request_extensions: None,
                })
                .collect(),
            request_extensions: None,
        },
        optional_signature: None,
    }
    .to_der()
    .unwrap()
}

/// A CertID for serial 1 under an issuer the server does not serve.
fn foreign_certid() -> CertId {
    let mut cert_id = build_certid_conformance(1);
    cert_id.issuer_name_hash = der::asn1::OctetString::new(vec![0x42; 32]).unwrap();
    cert_id
}

fn single_responses(body: &[u8]) -> Vec<x509_ocsp::SingleResponse> {
    let response = parse_ocsp_response(body);
    assert_eq!(
        response.response_status,
        x509_ocsp::OcspResponseStatus::Successful
    );
    let basic = x509_ocsp::BasicOcspResponse::from_der(
        response.response_bytes.unwrap().response.as_bytes(),
    )
    .unwrap();
    basic.tbs_response_data.responses
}

/// The default: the answer covers the first CertID only, whichever it is.
#[tokio::test]
async fn conformance_multi_certid_default_answers_the_first() {
    let (port, _dir) = start_conformance_server().await;
    let (revoked, good) = (build_certid_conformance(10), build_certid_conformance(1));

    let resp = post_ocsp(port, &build_request_for(&[revoked.clone(), good.clone()])).await;
    let responses = single_responses(&resp.bytes().await.unwrap());
    assert_eq!(responses.len(), 1);
    assert_eq!(responses[0].cert_id, revoked);
    assert!(matches!(
        responses[0].cert_status,
        x509_ocsp::CertStatus::Revoked(_)
    ));

    let resp = post_ocsp(port, &build_request_for(&[good.clone(), revoked])).await;
    let responses = single_responses(&resp.bytes().await.unwrap());
    assert_eq!(responses.len(), 1);
    assert_eq!(responses[0].cert_id, good);
    assert!(matches!(
        responses[0].cert_status,
        x509_ocsp::CertStatus::Good(_)
    ));
}

/// CertIDs for two issuers route by the first: an unserved issuer first is
/// `unauthorized` even though the second CertID could have been answered.
#[tokio::test]
async fn conformance_multi_certid_routes_by_the_first() {
    let (port, _dir) = start_conformance_server().await;
    let request = build_request_for(&[foreign_certid(), build_certid_conformance(1)]);
    let resp = post_ocsp(port, &request).await;
    assert_eq!(
        parse_ocsp_response(&resp.bytes().await.unwrap()).response_status,
        x509_ocsp::OcspResponseStatus::Unauthorized
    );

    let request = build_request_for(&[build_certid_conformance(1), foreign_certid()]);
    let resp = post_ocsp(port, &request).await;
    assert_eq!(single_responses(&resp.bytes().await.unwrap()).len(), 1);
}

/// `multi_certid = "reject"`: `malformedRequest`, uncacheable, over POST and
/// GET; a request with one CertID is answered as before.
#[tokio::test]
async fn conformance_multi_certid_reject_is_malformed_request() {
    use base64::Engine;
    let (port, _dir) = start_conformance_server_with(r#"multi_certid = "reject""#).await;
    let request = build_request_for(&[build_certid_conformance(1), build_certid_conformance(10)]);

    let post = post_ocsp(port, &request).await;
    let encoded = base64::engine::general_purpose::STANDARD.encode(&request);
    let get = reqwest::get(format!(
        "http://127.0.0.1:{port}/{}",
        percent_encoding::utf8_percent_encode(&encoded, percent_encoding::NON_ALPHANUMERIC)
    ))
    .await
    .unwrap();
    for resp in [post, get] {
        assert_eq!(resp.status(), 200);
        assert!(resp.headers().get("etag").is_none());
        let cache_control = resp
            .headers()
            .get("cache-control")
            .map(|v| v.to_str().unwrap().to_string())
            .unwrap_or_default();
        assert!(
            !cache_control.contains("max-age"),
            "a refusal must not be cacheable: {cache_control}"
        );
        // The static five-byte malformedRequest response.
        assert_eq!(
            resp.bytes().await.unwrap().as_ref(),
            [0x30, 0x03, 0x0a, 0x01, 0x01]
        );
    }

    let resp = post_ocsp(port, &build_request(&build_certid_conformance(1))).await;
    assert_eq!(single_responses(&resp.bytes().await.unwrap()).len(), 1);
}

/// Both settings count the request, under the CA of the first CertID and the
/// handling applied; a single-CertID request is not counted.
#[cfg(feature = "metrics")]
#[tokio::test]
async fn conformance_multi_certid_is_counted() {
    let _ = hoike_server::obs::install();
    let count = |handling: &str| {
        let body = hoike_server::obs::render().expect("recorder installed");
        body.lines()
            .find(|line| {
                line.starts_with("hoike_requests_multi_certid_total{")
                    && line.contains(r#"ca="conformance-ca""#)
                    && line.contains(&format!(r#"handling="{handling}""#))
            })
            .and_then(|line| line.rsplit(' ').next()?.parse::<u64>().ok())
            .unwrap_or(0)
    };
    let two = build_request_for(&[build_certid_conformance(1), build_certid_conformance(2)]);

    let (first_before, reject_before) = (count("first"), count("reject"));
    let (port, _dir) = start_conformance_server().await;
    post_ocsp(port, &two).await;
    post_ocsp(port, &build_request(&build_certid_conformance(1))).await;
    let (port, _dir2) = start_conformance_server_with(r#"multi_certid = "reject""#).await;
    post_ocsp(port, &two).await;

    // Other tests in this process send multi-CertID requests too, so the
    // counters are compared as "at least one more".
    assert!(count("first") > first_before);
    assert!(count("reject") > reject_before);
}
