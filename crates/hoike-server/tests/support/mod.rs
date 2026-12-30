//! One small edge for tests of what the public listener does with
//! requests: two `[[ca]]` blocks, `first` and `second`, each serving a
//! bundle with one stored record, for serial 1 of the issuer `shared`.
#![allow(dead_code)]

use std::sync::Arc;

use axum::http::{Request, StatusCode};
use der::Encode;
use sha2::{Digest, Sha256};
use tower::ServiceExt;
use x509_ocsp::{CertId, OcspRequest, TbsRequest};

pub fn now() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs()
}

/// A generation with one record, for serial 1 of `issuer`.
pub fn bundle(issuer: &str) -> Vec<u8> {
    use ahu::{
        BundleBuilder, BundleType, CaScope, Completeness, Continuity, Integrity, Manifest,
        ResponderId, ResponderIdType, Window,
    };
    let manifest = Manifest {
        format_version: 1,
        bundle_id: uuid::Uuid::nil(),
        producer_id: "audit-volume".into(),
        created_at: now() - 1,
        bundle_type: BundleType::Full,
        ca_scopes: vec![CaScope {
            hash_algorithm: vec![0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x01],
            issuer_name_hash: Sha256::digest(format!("{issuer}-name")).to_vec(),
            issuer_key_hash: Sha256::digest(format!("{issuer}-key")).to_vec(),
            epoch: 1,
            responder_id: ResponderId {
                id_type: ResponderIdType::ByKey,
                value: vec![0xCC; 20],
            },
            responder_chain: None,
            signature_algorithm: vec![0x02],
            completeness: Completeness::Partial,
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
        Sha256::digest(cert_id(issuer, 1).to_der().unwrap()).into(),
        b"stored".to_vec(),
    );
    builder
        .build(|manifest| Ok(Sha256::digest(manifest).to_vec()))
        .unwrap()
}

pub fn cert_id(issuer: &str, serial: u8) -> CertId {
    CertId {
        hash_algorithm: spki::AlgorithmIdentifierOwned {
            oid: const_oid::ObjectIdentifier::new_unwrap("2.16.840.1.101.3.4.2.1"),
            parameters: Some(der::asn1::Null.into()),
        },
        issuer_name_hash: der::asn1::OctetString::new(
            Sha256::digest(format!("{issuer}-name")).to_vec(),
        )
        .unwrap(),
        issuer_key_hash: der::asn1::OctetString::new(
            Sha256::digest(format!("{issuer}-key")).to_vec(),
        )
        .unwrap(),
        serial_number: x509_cert::serial_number::SerialNumber::new(&[serial]).unwrap(),
    }
}

pub fn request(cert_id: &CertId) -> Vec<u8> {
    request_with(cert_id, None)
}

/// A request for one certificate, with a nonce when one is given.
pub fn request_with(cert_id: &CertId, nonce: Option<&[u8]>) -> Vec<u8> {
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

/// An edge whose two `[[ca]]` blocks hold the same issuer: every hit is a
/// routing collision.
pub fn serve() -> (axum::Router, tempfile::TempDir) {
    serve_with("")
}

/// [`serve`], with `ca_settings` (lines of TOML) in each `[[ca]]` block.
pub fn serve_with(ca_settings: &str) -> (axum::Router, tempfile::TempDir) {
    let dir = tempfile::tempdir().unwrap();
    let mut config = format!(
        "[server]\nmode = \"edge\"\nlisten = \"127.0.0.1:0\"\n\n[storage]\nbundle_dir = \"{0}\"\nstate_db = \"{0}/state\"\nallow_unauthenticated_bundles = true\n",
        dir.path().display()
    );
    for label in ["first", "second"] {
        std::fs::write(dir.path().join(format!("{label}.ahu")), bundle("shared")).unwrap();
        config.push_str(&format!(
            "\n[[ca]]\nlabel = \"{label}\"\ncompleteness = \"partial\"\n{ca_settings}\n"
        ));
    }
    std::fs::write(dir.path().join("hoike.toml"), config).unwrap();
    let config = hoike_core::Config::from_file(&dir.path().join("hoike.toml")).unwrap();
    hoike_core::StateStore::initialize(&config.storage.state_db.join("state.json")).unwrap();
    let guard =
        Arc::new(hoike_core::StateDirectoryLock::acquire(&config.storage.state_db).unwrap());
    let responder = hoike_core::ResponderState::load(config.clone(), guard).unwrap();
    let app = hoike_server::build_router(hoike_server::AppState::new(responder, config).unwrap());
    (app, dir)
}

pub async fn post(app: &axum::Router, der: Vec<u8>) -> Vec<u8> {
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
    axum::body::to_bytes(response.into_body(), 1 << 20)
        .await
        .unwrap()
        .to_vec()
}
