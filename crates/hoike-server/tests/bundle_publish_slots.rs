// SPDX-License-Identifier: GPL-3.0-or-later
//! C5 — the bundle retrieval route's transfer slots.
//!
//! In a file of its own because the slots are one set for the process: a
//! test that fills them must not share a process with tests that fetch.

use der::{Decode, Encode};
use p256::ecdsa::{SigningKey, signature::Signer};
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

const PRODUCER: &str = "pull-test";

fn now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs()
}

fn key(seed: u8) -> SigningKey {
    SigningKey::from_bytes((&[seed; 32]).into()).unwrap()
}

fn certificate(key: &SigningKey, start: u64, end: u64) -> Vec<u8> {
    let mut cert =
        x509_cert::Certificate::from_der(&hoike_sign::generate_seal_cert(key).unwrap()).unwrap();
    let time = |seconds| {
        x509_cert::time::Time::UtcTime(
            der::asn1::UtcTime::from_unix_duration(Duration::from_secs(seconds)).unwrap(),
        )
    };
    cert.tbs_certificate.validity = x509_cert::time::Validity {
        not_before: time(start),
        not_after: time(end),
    };
    let sig: p256::ecdsa::Signature = key.sign(&cert.tbs_certificate.to_der().unwrap());
    cert.signature = der::asn1::BitString::from_bytes(sig.to_der().as_bytes()).unwrap();
    cert.to_der().unwrap()
}

/// The signer of this test fleet: one CA, one pinned seal pair.
struct Maker {
    seal_key: SigningKey,
    seal_cert: Vec<u8>,
}

impl Maker {
    fn new() -> Self {
        let seal_key = key(7);
        let seal_cert = certificate(&seal_key, now() - 60, now() + 3600);
        Maker {
            seal_key,
            seal_cert,
        }
    }

    /// A signed, sealed full bundle at `epoch`. `serial` varies the content,
    /// so two bundles at one epoch have different manifests.
    fn sealed_by(&self, epoch: u64, serial: u8, seal_key: &SigningKey, cert: &[u8]) -> Vec<u8> {
        self.sealed_for_ca(1, epoch, serial, seal_key, cert)
    }

    /// The same for the CA whose key is `key(ca_seed)`: another CA of the
    /// same producer, sealed by the same signer.
    fn sealed_for_ca(
        &self,
        ca_seed: u8,
        epoch: u64,
        serial: u8,
        seal_key: &SigningKey,
        cert: &[u8],
    ) -> Vec<u8> {
        let now = now();
        let ocsp_key = key(ca_seed);
        let ca = hoike_sign::CaIdentity {
            label: "test".into(),
            issuer_name_der: format!("CN=Pull Test CA {ca_seed}")
                .parse::<x509_cert::name::Name>()
                .unwrap()
                .to_der()
                .unwrap(),
            issuer_key_bytes: ocsp_key.verifying_key().to_sec1_bytes().to_vec(),
        };
        let snapshot = hoike_sign::StatusSnapshot {
            entries: [(vec![serial], hoike_sign::CertificateStatus::Good)].into(),
            this_update: now - 1,
            next_update: Some(now + 3600),
            ..Default::default()
        };
        let generation = hoike_sign::GenerationConfig {
            producer_id: PRODUCER.into(),
            epoch,
            certid_compat: hoike_sign::CertIdCompat::Sha256Only,
            validity_secs: 3600,
            jitter_secs: 0,
            ..Default::default()
        };
        let seal_key = hoike_sign::SealKey::EcdsaP256(seal_key.clone());
        hoike_sign::produce_bundle::<_, hoike_sign::EcdsaSignatureBytes>(
            &ca,
            &snapshot,
            &generation,
            &mut hoike_sign::EcdsaP256Signer::new(ocsp_key),
            |m| hoike_sign::create_cms_seal(m, &seal_key, cert),
            None,
        )
        .unwrap()
    }

    fn bundle(&self, epoch: u64) -> Vec<u8> {
        self.sealed_by(epoch, 42, &self.seal_key, &self.seal_cert)
    }
}

/// A node that publishes `bundle`; returns its state and directory.
fn publishing_node(maker: &Maker, bundle: &[u8]) -> (tempfile::TempDir, hoike_server::AppState) {
    let dir = tempfile::tempdir().unwrap();
    std::fs::write(dir.path().join("test.ahu"), bundle).unwrap();
    std::fs::write(dir.path().join("signer.der"), &maker.seal_cert).unwrap();
    let path = dir.path().join("hoike.toml");
    std::fs::write(
        &path,
        format!(
            "[server]\nmode = 'edge'\npublish_bundles = true\n[storage]\nbundle_dir = '{dir}'\n\
             state_db = '{dir}/state'\nseal_signer_pins = ['{dir}/signer.der']\n[[ca]]\nlabel = \
             'test'\n",
            dir = dir.path().display()
        ),
    )
    .unwrap();
    let config = hoike_core::Config::from_file(&path).unwrap();
    hoike_core::StateStore::initialize(&config.storage.state_db.join("state.json")).unwrap();
    let guard =
        Arc::new(hoike_core::StateDirectoryLock::acquire(&config.storage.state_db).unwrap());
    let responder = hoike_core::ResponderState::load(config.clone(), guard).unwrap();
    (dir, hoike_server::AppState::new(responder, config).unwrap())
}

/// Clients that ask for a bundle and do not read it. Each unread body is a
/// bundle in memory, so each must keep its transfer slot: with all slots
/// taken that way the next request is refused, not given a ninth copy.
#[tokio::test]
async fn an_unread_bundle_keeps_its_transfer_slot() {
    use tokio::io::AsyncWriteExt;
    let maker = Maker::new();
    let bundle = maker.bundle(1);
    let (_dir, state) = publishing_node(&maker, &bundle);
    // The route sends the committed snapshot file as it is. Make it far
    // larger than a loopback socket's buffers, so an unread body cannot
    // simply disappear into the kernel.
    let snapshot = state.responder.committed_bundles()[0].path.clone();
    std::fs::write(&snapshot, vec![0u8; 24 << 20]).unwrap();
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let host = listener.local_addr().unwrap().to_string();
    let app = hoike_server::build_router(state.clone());
    tokio::spawn(async move {
        axum::serve(listener, app).await.unwrap();
    });
    let url = format!("http://{host}/.well-known/ahu/test.ahu");

    let mut stalled = Vec::new();
    for _ in 0..8 {
        let mut stream = tokio::net::TcpStream::connect(&host).await.unwrap();
        stream
            .write_all(b"GET /.well-known/ahu/test.ahu HTTP/1.1\r\nHost: x\r\n\r\n")
            .await
            .unwrap();
        stalled.push(stream);
    }
    // Let every handler run and its response fill the socket.
    tokio::time::sleep(Duration::from_millis(1500)).await;
    let client = reqwest::Client::new();
    let ninth = client.get(&url).send().await.unwrap();
    assert_eq!(
        ninth.status(),
        503,
        "eight bundles are in memory, unread; a ninth must not join them"
    );
    assert_eq!(ninth.headers()["retry-after"], "5");

    // The clients go away, and the slots come back.
    drop(stalled);
    let deadline = tokio::time::Instant::now() + Duration::from_secs(10);
    loop {
        let response = client.get(&url).send().await.unwrap();
        if response.status() == 200 {
            assert_eq!(response.bytes().await.unwrap().len(), 24 << 20);
            break;
        }
        assert!(tokio::time::Instant::now() < deadline);
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
}
