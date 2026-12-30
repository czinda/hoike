//! What requests can make a node write on the `audit` target.
//!
//! The OCSP listener takes requests from anyone. An audit record is a line
//! in a file that is kept and a lock every other record waits for, so an
//! event a client causes at will is recorded at a bounded pace, with the
//! number passed over; the request counters count every one.
//!
//! The pace is kept per process: one test.

use std::sync::{Arc, Mutex};

use axum::http::{Request, StatusCode};
use der::Encode;
use sha2::{Digest, Sha256};
use tower::ServiceExt;
use tracing::field::{Field, Visit};
use tracing_subscriber::prelude::*;
use x509_ocsp::{CertId, OcspRequest, TbsRequest};

fn now() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs()
}

/// A generation with one record, for serial 1 of `issuer`.
fn bundle(issuer: &str) -> Vec<u8> {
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

fn cert_id(issuer: &str, serial: u8) -> CertId {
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

/// An edge whose two `[[ca]]` blocks hold the same issuer: every hit is a
/// routing collision.
fn serve() -> (axum::Router, tempfile::TempDir) {
    let dir = tempfile::tempdir().unwrap();
    let mut config = format!(
        "[server]\nmode = \"edge\"\nlisten = \"127.0.0.1:0\"\n\n[storage]\nbundle_dir = \"{0}\"\nstate_db = \"{0}/state\"\nallow_unauthenticated_bundles = true\n",
        dir.path().display()
    );
    for label in ["first", "second"] {
        std::fs::write(dir.path().join(format!("{label}.ahu")), bundle("shared")).unwrap();
        config.push_str(&format!(
            "\n[[ca]]\nlabel = \"{label}\"\ncompleteness = \"partial\"\n"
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

/// Every event on the `audit` target: its `event` and its fields.
#[derive(Clone, Default)]
struct Audited(Arc<Mutex<Vec<(String, String)>>>);

#[derive(Default)]
struct Fields(String, String);

impl Visit for Fields {
    fn record_str(&mut self, field: &Field, value: &str) {
        if field.name() == "event" {
            self.0 = value.to_owned();
        }
        self.1.push_str(&format!("{}={value} ", field.name()));
    }
    fn record_u64(&mut self, field: &Field, value: u64) {
        self.1.push_str(&format!("{}={value} ", field.name()));
    }
    fn record_debug(&mut self, field: &Field, value: &dyn std::fmt::Debug) {
        self.1.push_str(&format!("{}={value:?} ", field.name()));
    }
}

impl<S: tracing::Subscriber> tracing_subscriber::Layer<S> for Audited {
    fn on_event(&self, event: &tracing::Event<'_>, _: tracing_subscriber::layer::Context<'_, S>) {
        if event.metadata().target() == "audit" {
            let mut fields = Fields::default();
            event.record(&mut fields);
            self.0.lock().unwrap().push((fields.0, fields.1));
        }
    }
}

impl Audited {
    fn of(&self, event: &str) -> Vec<String> {
        let all = self.0.lock().unwrap();
        all.iter()
            .filter(|(name, _)| name == event)
            .map(|(_, fields)| fields.clone())
            .collect()
    }
}

async fn post(app: &axum::Router, der: Vec<u8>) -> Vec<u8> {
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

#[tokio::test]
async fn requests_do_not_set_the_pace_of_the_audit_trail() {
    let (app, _dir) = serve();
    let audited = Audited::default();
    let _guard =
        tracing::subscriber::set_default(tracing_subscriber::registry().with(audited.clone()));
    // Whatever loading the node recorded is not what is counted here.
    let before = audited.0.lock().unwrap().len();

    // Serials no bundle holds, of an issuer the node serves and of one it
    // does not: every one is answered `unauthorized`.
    for serial in 2..=200u8 {
        let issuer = if serial % 2 == 0 {
            "shared"
        } else {
            "elsewhere"
        };
        let body = post(&app, request(&cert_id(issuer, serial))).await;
        assert_eq!(body, hoike_core::UNAUTHORIZED);
    }
    // And one both blocks hold, asked for again and again.
    for _ in 0..200 {
        assert_eq!(post(&app, request(&cert_id("shared", 1))).await, b"stored");
    }

    let rejected = audited.of("request_rejected");
    let collisions = audited.of("routing_collision");
    assert!(
        (1..=2).contains(&rejected.len()),
        "199 rejected requests in one burst: {rejected:?}"
    );
    assert!(rejected[0].contains("serial=02"), "{rejected:?}");
    assert!(
        rejected[0].contains("unrecorded_since_last=0"),
        "{rejected:?}"
    );
    assert!(
        (1..=2).contains(&collisions.len()),
        "200 collisions in one burst: {collisions:?}"
    );
    let all = audited.0.lock().unwrap().len() - before;
    assert!(all <= 4, "{all} audit events for 399 requests");
}
