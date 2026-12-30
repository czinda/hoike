// SPDX-License-Identifier: GPL-3.0-or-later
//! C5 — pull-on-announce and the bundle retrieval route.
//!
//! The invariants under test: a node acts on gossip only by fetching and
//! admitting a sealed bundle; the epoch rules hold for a pulled bundle as
//! for a file; a URL outside the allow-list is never requested; and with the
//! route off, nothing is served.

use der::{Decode, Encode};
use hoike_gossip::GossipMessage;
use hoike_server::pull::{self, Need, Offer, PullError, PullSettings};
use p256::ecdsa::{SigningKey, signature::Signer};
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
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

    /// A bundle of this fleet's second CA.
    fn other_ca_bundle(&self, epoch: u64) -> Vec<u8> {
        self.sealed_for_ca(2, epoch, 42, &self.seal_key, &self.seal_cert)
    }
}

fn digest_of(bytes: &[u8]) -> [u8; 32] {
    ahu::manifest_digest(&ahu::Bundle::from_bytes(bytes).unwrap().manifest_bytes)
}

/// What a peer would announce for `bytes`, claiming it is at `url`.
fn offer_for(bytes: &[u8], url: String) -> Offer {
    let bundle = ahu::Bundle::from_bytes(bytes).unwrap();
    Offer {
        origin_node: "peer".into(),
        producer_id: bundle.manifest.producer_id.clone(),
        issuer_key_hash: hex::encode(&bundle.manifest.ca_scopes[0].issuer_key_hash),
        epoch: bundle.manifest.ca_scopes[0].epoch,
        manifest_digest: ahu::manifest_digest(&bundle.manifest_bytes),
        url,
    }
}

fn announcement(offer: &Offer) -> GossipMessage {
    GossipMessage::GenerationAnnouncement {
        producer_id: offer.producer_id.clone(),
        issuer_key_hash: hex::decode(&offer.issuer_key_hash).unwrap(),
        epoch: offer.epoch,
        manifest_digest: offer.manifest_digest,
        bundle_url: Some(offer.url.clone()),
        origin_node: offer.origin_node.clone(),
        announced_at: 0,
    }
}

struct Opts<'a> {
    publish: bool,
    allowed: &'a [String],
    max_bytes: u64,
    insecure: bool,
    jitter_secs: u64,
}

impl Default for Opts<'_> {
    fn default() -> Self {
        Opts {
            publish: false,
            allowed: &[],
            max_bytes: 16 << 20,
            insecure: true,
            jitter_secs: 0,
        }
    }
}

/// One serving node holding `initial`.
struct Node {
    _dir: tempfile::TempDir,
    state: hoike_server::AppState,
    config: hoike_core::Config,
}

impl Node {
    fn new(maker: &Maker, initial: &[u8], opts: Opts<'_>) -> Self {
        Self::with_cas(maker, &[("test", initial)], opts)
    }

    /// A node serving one bundle per CA label.
    fn with_cas(maker: &Maker, cas: &[(&str, &[u8])], opts: Opts<'_>) -> Self {
        let dir = tempfile::tempdir().unwrap();
        let mut ca_tables = String::new();
        for (label, initial) in cas {
            std::fs::write(dir.path().join(format!("{label}.ahu")), initial).unwrap();
            ca_tables.push_str(&format!(
                "[[ca]]\nlabel = '{label}'\nbundle_file = '{}/{label}.ahu'\n",
                dir.path().display()
            ));
        }
        std::fs::write(dir.path().join("signer.der"), &maker.seal_cert).unwrap();
        let pull = if opts.allowed.is_empty() {
            String::new()
        } else {
            format!(
                "[gossip]\nenabled = true\nbind = '127.0.0.1:0'\nnode_name = 'edge'\nauth_mode = \
                 'permissive'\n[gossip.pull]\nenabled = true\nallowed_hosts = [{}]\n\
                 max_bundle_bytes = {}\ninsecure = {}\njitter_secs = {}\nanti_entropy_secs = \
                 3600\ntimeout_secs = 10\n",
                opts.allowed
                    .iter()
                    .map(|h| format!("'{h}'"))
                    .collect::<Vec<_>>()
                    .join(", "),
                opts.max_bytes,
                opts.insecure,
                opts.jitter_secs,
            )
        };
        let text = format!(
            "[server]\nmode = 'edge'\npublish_bundles = {}\n[storage]\nbundle_dir = '{dir}'\n\
             state_db = '{dir}/state'\nseal_signer_pins = ['{dir}/signer.der']\n{ca_tables}{pull}",
            opts.publish,
            dir = dir.path().display(),
        );
        let path = dir.path().join("hoike.toml");
        std::fs::write(&path, text).unwrap();
        let config = hoike_core::Config::from_file(&path).unwrap();
        hoike_core::StateStore::initialize(&config.storage.state_db.join("state.json")).unwrap();
        let guard =
            Arc::new(hoike_core::StateDirectoryLock::acquire(&config.storage.state_db).unwrap());
        let responder = hoike_core::ResponderState::load(config.clone(), guard).unwrap();
        let state = hoike_server::AppState::new(responder, config.clone()).unwrap();
        Node {
            _dir: dir,
            state,
            config,
        }
    }

    fn settings(&self) -> PullSettings {
        PullSettings::from_config(&self.config)
            .unwrap()
            .expect("pull is enabled")
    }

    fn epoch(&self) -> u64 {
        let held = self.state.responder.committed_bundles();
        assert_eq!(held.len(), 1, "{held:?}");
        held[0].scopes[0].1
    }

    fn held_bytes(&self) -> Vec<u8> {
        std::fs::read(&self.state.responder.committed_bundles()[0].path).unwrap()
    }

    /// Serve this node's OCSP router; returns `127.0.0.1:port`.
    async fn serve(&self) -> String {
        serve(hoike_server::build_router(self.state.clone())).await
    }
}

async fn serve(app: axum::Router) -> String {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        axum::serve(listener, app).await.unwrap();
    });
    addr.to_string()
}

/// A peer that answers every bundle request with `body`, and counts them.
async fn impostor(body: Vec<u8>) -> (String, Arc<AtomicUsize>) {
    let hits = Arc::new(AtomicUsize::new(0));
    let counter = hits.clone();
    let app = axum::Router::new().fallback(move || {
        let body = body.clone();
        counter.fetch_add(1, Ordering::SeqCst);
        async move { body }
    });
    (serve(app).await, hits)
}

fn by_digest(host: &str, digest: &[u8; 32]) -> String {
    hoike_server::publish::by_digest_url(&format!("http://{host}"), digest)
}

#[tokio::test]
async fn the_route_is_off_by_default_and_serves_the_committed_generation() {
    let maker = Maker::new();
    let bundle = maker.bundle(1);
    let digest = hex::encode(digest_of(&bundle));
    let client = reqwest::Client::new();

    // Off: the path falls through to OCSP-over-GET, which is not a bundle.
    let quiet = Node::new(&maker, &bundle, Opts::default());
    let host = quiet.serve().await;
    for path in ["test.ahu".to_owned(), format!("by-digest/{digest}")] {
        let response = client
            .get(format!("http://{host}/.well-known/ahu/{path}"))
            .send()
            .await
            .unwrap();
        assert_ne!(
            response
                .headers()
                .get("content-type")
                .and_then(|v| v.to_str().ok()),
            Some(hoike_server::publish::MEDIA_TYPE)
        );
        assert_ne!(response.bytes().await.unwrap().as_ref(), &bundle[..]);
    }

    let node = Node::new(
        &maker,
        &bundle,
        Opts {
            publish: true,
            ..Opts::default()
        },
    );
    let host = node.serve().await;
    let etag = format!("\"{digest}\"");
    for path in ["test.ahu".to_owned(), format!("by-digest/{digest}")] {
        let url = format!("http://{host}/.well-known/ahu/{path}");
        let response = client.get(&url).send().await.unwrap();
        assert_eq!(response.status(), 200, "{path}");
        assert_eq!(
            response.headers()["content-type"],
            hoike_server::publish::MEDIA_TYPE
        );
        assert_eq!(response.headers()["etag"], etag.as_str());
        assert_eq!(response.bytes().await.unwrap().as_ref(), &bundle[..]);

        let unchanged = client
            .get(&url)
            .header("if-none-match", &etag)
            .send()
            .await
            .unwrap();
        assert_eq!(unchanged.status(), 304);
        assert!(unchanged.bytes().await.unwrap().is_empty());

        let part = client
            .get(&url)
            .header("range", "bytes=4-19")
            .send()
            .await
            .unwrap();
        assert_eq!(part.status(), 206);
        assert_eq!(
            part.headers()["content-range"],
            format!("bytes 4-19/{}", bundle.len()).as_str()
        );
        assert_eq!(part.bytes().await.unwrap().as_ref(), &bundle[4..20]);

        let beyond = client
            .get(&url)
            .header("range", format!("bytes={}-", bundle.len()))
            .send()
            .await
            .unwrap();
        assert_eq!(beyond.status(), 416);
    }

    // Only what this node holds, and nothing else on disk.
    for path in [
        format!("by-digest/{}", "00".repeat(32)),
        "other.ahu".to_owned(),
        "signer.der".to_owned(),
        "by-digest/..%2f..%2fhoike.toml".to_owned(),
    ] {
        let response = client
            .get(format!("http://{host}/.well-known/ahu/{path}"))
            .send()
            .await
            .unwrap();
        assert_eq!(response.status(), 404, "{path}");
    }
}

#[tokio::test]
async fn an_edge_installs_an_announced_generation_it_fetched() {
    let maker = Maker::new();
    let first = maker.bundle(1);
    let second = maker.bundle(2);
    let source = Node::new(
        &maker,
        &second,
        Opts {
            publish: true,
            ..Opts::default()
        },
    );
    let host = source.serve().await;
    let edge = Node::new(
        &maker,
        &first,
        Opts {
            allowed: std::slice::from_ref(&host),
            ..Opts::default()
        },
    );
    let offer = offer_for(&second, by_digest(&host, &digest_of(&second)));

    assert_eq!(
        pull::need(&edge.state, &offer),
        Need::Fetch {
            label: "test".into(),
            local_epoch: 1
        }
    );
    let bytes = pull::pull_offer(&edge.state, &edge.settings(), "test", &offer)
        .await
        .unwrap();
    assert_eq!(bytes, second.len() as u64);
    assert_eq!(edge.epoch(), 2);
    assert_eq!(edge.held_bytes(), second, "the bundle is installed as sent");
    assert_eq!(
        std::fs::read(edge._dir.path().join("test.ahu")).unwrap(),
        second,
        "and published to the configured bundle path"
    );
    // The same announcement again asks for nothing.
    assert_eq!(pull::need(&edge.state, &offer), Need::Nothing);
    // Nor does one for a scope or producer this node does not serve.
    let mut foreign = offer_for(&maker.bundle(9), offer.url.clone());
    foreign.producer_id = "someone-else".into();
    assert_eq!(pull::need(&edge.state, &foreign), Need::Nothing);
}

#[tokio::test]
async fn bytes_other_than_the_announced_generation_are_rejected() {
    let maker = Maker::new();
    let first = maker.bundle(1);
    let second = maker.bundle(2);
    // A peer announces generation 2 and sends a different, validly sealed
    // generation 3; then rubbish; then a generation 2 sealed by a key this
    // fleet does not pin.
    let stranger = key(9);
    let stranger_cert = certificate(&stranger, now() - 60, now() + 3600);
    let unpinned = maker.sealed_by(2, 42, &stranger, &stranger_cert);
    for (body, announced, why) in [
        (maker.bundle(3), &second, "was announced"),
        (b"not a bundle".to_vec(), &second, "not an ahu bundle"),
        (unpinned.clone(), &unpinned, ""),
    ] {
        let (host, hits) = impostor(body).await;
        let edge = Node::new(
            &maker,
            &first,
            Opts {
                allowed: std::slice::from_ref(&host),
                ..Opts::default()
            },
        );
        let offer = offer_for(announced, by_digest(&host, &digest_of(announced)));
        let error = pull::pull_offer(&edge.state, &edge.settings(), "test", &offer)
            .await
            .unwrap_err();
        assert!(
            matches!(&error, PullError::Rejected(text) if text.contains(why)),
            "{error}"
        );
        assert_eq!(hits.load(Ordering::SeqCst), 1);
        assert_eq!(edge.epoch(), 1, "the node keeps what it had");
        assert_eq!(edge.held_bytes(), first);
    }
}

/// A two-CA edge is offered CA `test`'s next epoch under the digest and URL of
/// the bundle it already serves for CA `other`. The bytes are sealed by the
/// fleet's signer and are exactly what was announced by digest — and they are
/// not a generation of the announced scope, so they must not be installed
/// for it.
#[tokio::test]
async fn a_bundle_of_another_ca_is_not_installed_for_the_announced_scope() {
    let maker = Maker::new();
    let ours = maker.bundle(1);
    let theirs = maker.other_ca_bundle(1);
    let cas: [(&str, &[u8]); 2] = [("test", &ours), ("other", &theirs)];
    let source = Node::with_cas(
        &maker,
        &cas,
        Opts {
            publish: true,
            ..Opts::default()
        },
    );
    let host = source.serve().await;
    let edge = Node::with_cas(
        &maker,
        &cas,
        Opts {
            allowed: std::slice::from_ref(&host),
            ..Opts::default()
        },
    );

    // The scope of `test`, one epoch on; the digest and URL of `other`.
    let mut offer = offer_for(&ours, by_digest(&host, &digest_of(&theirs)));
    offer.epoch = 2;
    offer.manifest_digest = digest_of(&theirs);
    assert_eq!(
        pull::need(&edge.state, &offer),
        Need::Fetch {
            label: "test".into(),
            local_epoch: 1
        }
    );
    let error = pull::pull_offer(&edge.state, &edge.settings(), "test", &offer)
        .await
        .unwrap_err();
    assert!(
        matches!(&error, PullError::Rejected(text) if text.contains("not a generation of")),
        "{error}"
    );

    let held = edge.state.responder.committed_bundles();
    let of = |label: &str| held.iter().find(|b| b.label == label).unwrap();
    assert_eq!(of("test").manifest_digest, digest_of(&ours));
    assert_eq!(of("other").manifest_digest, digest_of(&theirs));
    assert_eq!(
        std::fs::read(edge._dir.path().join("test.ahu")).unwrap(),
        ours,
        "the configured path keeps the CA's own bundle"
    );
    // And the real next generation of `test` is still wanted.
    let next = maker.bundle(2);
    assert!(matches!(
        pull::need(&edge.state, &offer_for(&next, offer.url.clone())),
        Need::Fetch { .. }
    ));
}

#[tokio::test]
async fn a_replayed_older_generation_is_refused_by_admission() {
    let maker = Maker::new();
    let first = maker.bundle(1);
    let second = maker.bundle(2);
    let (host, _) = impostor(first.clone()).await;
    let edge = Node::new(
        &maker,
        &second,
        Opts {
            allowed: std::slice::from_ref(&host),
            ..Opts::default()
        },
    );
    // The announcement lies about the epoch; the digest is the old bundle's
    // own, so the transfer check passes and admission has to refuse it.
    let mut offer = offer_for(&first, by_digest(&host, &digest_of(&first)));
    offer.epoch = 7;
    assert!(matches!(
        pull::need(&edge.state, &offer),
        Need::Fetch { .. }
    ));
    let error = pull::pull_offer(&edge.state, &edge.settings(), "test", &offer)
        .await
        .unwrap_err();
    assert!(matches!(error, PullError::Rejected(_)), "{error}");
    assert_eq!(edge.epoch(), 2);
    assert_eq!(edge.held_bytes(), second);
}

#[tokio::test]
async fn an_oversized_bundle_is_cut_off() {
    let maker = Maker::new();
    let first = maker.bundle(1);
    let second = maker.bundle(2);

    // With a Content-Length: refused before the body is read.
    let (host, _) = impostor(second.clone()).await;
    let edge = Node::new(
        &maker,
        &first,
        Opts {
            allowed: std::slice::from_ref(&host),
            max_bytes: 512,
            ..Opts::default()
        },
    );
    let offer = offer_for(&second, by_digest(&host, &digest_of(&second)));
    let error = pull::pull_offer(&edge.state, &edge.settings(), "test", &offer)
        .await
        .unwrap_err();
    assert!(matches!(error, PullError::TooLarge(512)), "{error}");

    // Without one: a peer that never stops sending is dropped at the limit.
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let host = listener.local_addr().unwrap().to_string();
    let sent = Arc::new(AtomicUsize::new(0));
    let counter = sent.clone();
    tokio::spawn(async move {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let (mut stream, _) = listener.accept().await.unwrap();
        let mut request = [0u8; 1024];
        let _ = stream.read(&mut request).await;
        let _ = stream
            .write_all(b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n")
            .await;
        let chunk = [b"100\r\n".as_slice(), &[0u8; 256], b"\r\n"].concat();
        while stream.write_all(&chunk).await.is_ok() {
            counter.fetch_add(256, Ordering::SeqCst);
        }
    });
    let edge = Node::new(
        &maker,
        &first,
        Opts {
            allowed: std::slice::from_ref(&host),
            max_bytes: 4096,
            ..Opts::default()
        },
    );
    let offer = offer_for(&second, by_digest(&host, &digest_of(&second)));
    let error = pull::pull_offer(&edge.state, &edge.settings(), "test", &offer)
        .await
        .unwrap_err();
    assert!(matches!(error, PullError::TooLarge(4096)), "{error}");
    assert_eq!(edge.epoch(), 1);
    assert!(sent.load(Ordering::SeqCst) >= 4096);
}

#[tokio::test]
async fn a_url_this_node_was_not_told_to_trust_is_never_requested() {
    let maker = Maker::new();
    let first = maker.bundle(1);
    let second = maker.bundle(2);
    let (listed, listed_hits) = impostor(second.clone()).await;
    let (unlisted, unlisted_hits) = impostor(second.clone()).await;
    let digest = digest_of(&second);

    let edge = Node::new(
        &maker,
        &first,
        Opts {
            allowed: std::slice::from_ref(&listed),
            ..Opts::default()
        },
    );
    for url in [
        by_digest(&unlisted, &digest),
        format!("http://{listed}/api/admin/config"),
        format!("http://user:pw@{listed}/.well-known/ahu/test.ahu"),
    ] {
        let error = pull::pull_offer(
            &edge.state,
            &edge.settings(),
            "test",
            &offer_for(&second, url.clone()),
        )
        .await
        .unwrap_err();
        assert!(matches!(error, PullError::RefusedUrl(_)), "{url}: {error}");
    }

    // Without `insecure`, the listed host is not fetched over http either.
    let strict = Node::new(
        &maker,
        &first,
        Opts {
            allowed: std::slice::from_ref(&listed),
            insecure: false,
            ..Opts::default()
        },
    );
    let error = pull::pull_offer(
        &strict.state,
        &strict.settings(),
        "test",
        &offer_for(&second, by_digest(&listed, &digest)),
    )
    .await
    .unwrap_err();
    assert!(matches!(error, PullError::RefusedUrl(_)), "{error}");

    assert_eq!(listed_hits.load(Ordering::SeqCst), 0);
    assert_eq!(unlisted_hits.load(Ordering::SeqCst), 0);
    assert_eq!(edge.epoch(), 1);
}

#[tokio::test]
async fn a_redirect_is_not_followed() {
    let maker = Maker::new();
    let first = maker.bundle(1);
    let second = maker.bundle(2);
    let (elsewhere, elsewhere_hits) = impostor(second.clone()).await;
    let target = by_digest(&elsewhere, &digest_of(&second));
    let app = axum::Router::new()
        .fallback(move || async move { axum::response::Redirect::temporary(&target) });
    let host = serve(app).await;
    let edge = Node::new(
        &maker,
        &first,
        // Even a redirect to a listed host is not followed.
        Opts {
            allowed: &[host.clone(), elsewhere.clone()],
            ..Opts::default()
        },
    );
    let offer = offer_for(&second, by_digest(&host, &digest_of(&second)));
    let error = pull::pull_offer(&edge.state, &edge.settings(), "test", &offer)
        .await
        .unwrap_err();
    assert!(matches!(error, PullError::Transfer(_)), "{error}");
    assert_eq!(elsewhere_hits.load(Ordering::SeqCst), 0);
    assert_eq!(edge.epoch(), 1);
}

#[tokio::test]
async fn the_same_epoch_under_another_manifest_is_a_fork() {
    let maker = Maker::new();
    let ours = maker.bundle(2);
    let theirs = maker.sealed_by(2, 43, &maker.seal_key, &maker.seal_cert);
    assert_ne!(digest_of(&ours), digest_of(&theirs));
    let edge = Node::new(&maker, &ours, Opts::default());
    let offer = offer_for(&theirs, "http://127.0.0.1:1/.well-known/ahu/x".into());
    assert_eq!(
        pull::need(&edge.state, &offer),
        Need::Fork {
            label: "test".into(),
            epoch: 2
        }
    );
    // An older generation is nothing to act on.
    let old = offer_for(&maker.bundle(1), offer.url.clone());
    assert_eq!(pull::need(&edge.state, &old), Need::Nothing);
}

#[tokio::test]
async fn an_active_signer_pulls_nothing_and_a_standby_does() {
    let maker = Maker::new();
    let first = maker.bundle(1);
    let second = maker.bundle(2);
    let (host, hits) = impostor(second.clone()).await;
    let offer = offer_for(&second, by_digest(&host, &digest_of(&second)));

    for (standby, expect_epoch) in [(false, 1), (true, 2)] {
        let mut node = Node::new(
            &maker,
            &first,
            Opts {
                allowed: std::slice::from_ref(&host),
                ..Opts::default()
            },
        );
        let signer = hoike_core::config::SignerConfig {
            standby,
            ..Default::default()
        };
        node.state =
            node.state
                .clone()
                .with_signer_context(hoike_server::SignerContext::from_config(
                    hoike_sign::PersistentSources::new(),
                    &signer,
                ));
        assert_eq!(pull::may_pull(&node.state), standby);
        let before = hits.load(Ordering::SeqCst);
        let result = pull::pull_offer(&node.state, &node.settings(), "test", &offer).await;
        assert_eq!(result.is_ok(), standby, "{result:?}");
        assert_eq!(node.epoch(), expect_epoch);
        if !standby {
            assert!(matches!(result, Err(PullError::NotAPuller)));
        }
        // An active signer does not so much as ask.
        assert_eq!(hits.load(Ordering::SeqCst), before + usize::from(standby));
    }
}

async fn gossip_node(name: &str) -> Arc<hoike_gossip::GossipNode> {
    let (tx, _rx) = tokio::sync::mpsc::channel(16);
    let config = hoike_gossip::GossipConfig {
        enabled: true,
        bind: "127.0.0.1:0".into(),
        seeds: vec![],
        node_name: name.into(),
        auth_mode: hoike_gossip::AuthMode::Permissive,
        identity_key: None,
        peer_keys: vec![],
        peer_identities: Default::default(),
    };
    Arc::new(hoike_gossip::GossipNode::start(config, tx).await.unwrap())
}

async fn wait_for_epoch(node: &Node, epoch: u64) {
    let deadline = tokio::time::Instant::now() + Duration::from_secs(20);
    while node.epoch() != epoch {
        assert!(
            tokio::time::Instant::now() < deadline,
            "the node stayed at epoch {}",
            node.epoch()
        );
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
}

#[tokio::test]
async fn the_puller_acts_on_an_announcement_and_backs_off_a_failing_host() {
    let maker = Maker::new();
    let first = maker.bundle(1);
    let second = maker.bundle(2);
    let third = maker.bundle(3);

    // A peer that answers with rubbish, and an honest one.
    let (bad, bad_hits) = impostor(b"rubbish".to_vec()).await;
    let source = Node::new(
        &maker,
        &third,
        Opts {
            publish: true,
            ..Opts::default()
        },
    );
    let good = source.serve().await;
    let edge = Node::new(
        &maker,
        &first,
        Opts {
            allowed: &[bad.clone(), good.clone()],
            ..Opts::default()
        },
    );
    let handle = pull::spawn(edge.state.clone(), edge.settings());

    let lie = offer_for(&second, by_digest(&bad, &digest_of(&second)));
    handle.notify(&announcement(&lie));
    let deadline = tokio::time::Instant::now() + Duration::from_secs(10);
    while bad_hits.load(Ordering::SeqCst) == 0 {
        assert!(tokio::time::Instant::now() < deadline);
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    // The same host is announced again at once: it is in its back-off.
    handle.notify(&announcement(&lie));
    handle.notify(&announcement(&lie));

    // An announcement with no URL asks for nothing.
    let mut silent = announcement(&offer_for(&third, String::new()));
    if let GossipMessage::GenerationAnnouncement { bundle_url, .. } = &mut silent {
        *bundle_url = None;
    }
    handle.notify(&silent);

    // The honest peer is not held back by the other one's failure.
    let truth = offer_for(&third, by_digest(&good, &digest_of(&third)));
    handle.notify(&announcement(&truth));
    wait_for_epoch(&edge, 3).await;
    assert_eq!(edge.held_bytes(), third);
    assert_eq!(
        bad_hits.load(Ordering::SeqCst),
        1,
        "a host that failed is left alone for its back-off"
    );
}

/// One peer announces a generation that is not at the URL it gives — a URL
/// on the real source's host. That fetch fails, and the failure is the
/// announcing peer's: the source's own announcement of a generation it does
/// hold is still fetched, at once.
#[tokio::test]
async fn a_peer_that_lies_about_a_host_does_not_stop_pulls_from_it() {
    let maker = Maker::new();
    let first = maker.bundle(1);
    let second = maker.bundle(2);
    let source = Node::new(
        &maker,
        &second,
        Opts {
            publish: true,
            ..Opts::default()
        },
    );
    let host = source.serve().await;
    let mut edge = Node::new(
        &maker,
        &first,
        Opts {
            allowed: std::slice::from_ref(&host),
            ..Opts::default()
        },
    );
    let gossip = gossip_node("edge").await;
    edge.state = edge.state.clone().with_gossip(gossip.clone());

    // Far ahead of anything real, so a catch-up pass tries it first; no node
    // holds a bundle with this digest, so the source answers 404.
    let mut lie = offer_for(&second, by_digest(&host, &[0xEE; 32]));
    lie.origin_node = "mallory".into();
    lie.epoch = 1 << 40;
    lie.manifest_digest = [0xEE; 32];
    let mut truth = offer_for(&second, by_digest(&host, &digest_of(&second)));
    truth.origin_node = "source".into();
    gossip.record_generation(&announcement(&lie)).await;
    gossip.record_generation(&announcement(&truth)).await;

    let handle = pull::spawn(edge.state.clone(), edge.settings());
    handle.notify(&announcement(&lie));
    handle.notify(&announcement(&truth));
    wait_for_epoch(&edge, 2).await;

    // The same in one catch-up pass, where the lie sorts first.
    let third = maker.bundle(3);
    source.state.responder.install("test", &third).unwrap();
    let mut truth = offer_for(&third, by_digest(&host, &digest_of(&third)));
    truth.origin_node = "source".into();
    gossip.record_generation(&announcement(&truth)).await;
    handle.notify(&GossipMessage::UrgentRevocation {
        producer_id: truth.producer_id.clone(),
        issuer_key_hash: hex::decode(&truth.issuer_key_hash).unwrap(),
        epoch: 3,
        origin_node: "source".into(),
    });
    wait_for_epoch(&edge, 3).await;
}

/// A publishing node whose transfer slots are taken answers 503 with
/// `Retry-After`. That is a peer to ask again, not a peer that failed.
#[tokio::test]
async fn a_busy_peer_is_asked_again_and_not_backed_off() {
    let maker = Maker::new();
    let first = maker.bundle(1);
    let second = maker.bundle(2);
    let third = maker.bundle(3);

    // 503 to the first request and to the third and fourth; the bundle
    // asked for otherwise.
    let hits = Arc::new(AtomicUsize::new(0));
    let counter = hits.clone();
    let bodies = [second.clone(), third.clone()];
    let app = axum::Router::new().fallback(move |uri: axum::http::Uri| {
        let n = counter.fetch_add(1, Ordering::SeqCst);
        let body = bodies
            .iter()
            .find(|b| uri.path().ends_with(&hex::encode(digest_of(b))))
            .cloned();
        async move {
            use axum::response::IntoResponse;
            match body {
                Some(body) if !matches!(n, 0 | 2 | 3) => body.into_response(),
                _ => (
                    axum::http::StatusCode::SERVICE_UNAVAILABLE,
                    [("retry-after", "1")],
                )
                    .into_response(),
            }
        }
    });
    let host = serve(app).await;
    let edge = Node::new(
        &maker,
        &first,
        Opts {
            allowed: std::slice::from_ref(&host),
            ..Opts::default()
        },
    );
    let handle = pull::spawn(edge.state.clone(), edge.settings());

    // Busy, then served: installed from one announcement.
    handle.notify(&announcement(&offer_for(
        &second,
        by_digest(&host, &digest_of(&second)),
    )));
    wait_for_epoch(&edge, 2).await;
    assert_eq!(hits.load(Ordering::SeqCst), 2);

    // Busy twice: given up for now — and the next announcement is fetched
    // at once, where a failed host would be left alone for 30 seconds.
    let offer = offer_for(&third, by_digest(&host, &digest_of(&third)));
    handle.notify(&announcement(&offer));
    let deadline = tokio::time::Instant::now() + Duration::from_secs(10);
    while hits.load(Ordering::SeqCst) < 4 {
        assert!(tokio::time::Instant::now() < deadline);
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    assert_eq!(edge.epoch(), 2);
    handle.notify(&announcement(&offer));
    wait_for_epoch(&edge, 3).await;
}

/// The jitter wait is for a fetch. Announcements that will not be fetched —
/// here, more from a peer already in its back-off — must not each put the
/// one worker to sleep with a real announcement waiting behind them.
#[tokio::test]
async fn announcements_that_will_not_be_fetched_do_not_wait_out_the_jitter() {
    let maker = Maker::new();
    let first = maker.bundle(1);
    let second = maker.bundle(2);
    let source = Node::new(
        &maker,
        &second,
        Opts {
            publish: true,
            ..Opts::default()
        },
    );
    let host = source.serve().await;
    // A jitter of minutes: any wait at all outlasts the deadline below.
    let mut edge = Node::new(
        &maker,
        &first,
        Opts {
            allowed: std::slice::from_ref(&host),
            jitter_secs: 600,
            ..Opts::default()
        },
    );
    let gossip = gossip_node("edge").await;
    edge.state = edge.state.clone().with_gossip(gossip.clone());
    let handle = pull::spawn(edge.state.clone(), edge.settings());
    let urgent = || GossipMessage::UrgentRevocation {
        producer_id: PRODUCER.into(),
        issuer_key_hash: vec![0; 32],
        epoch: 0,
        origin_node: "source".into(),
    };

    // A peer's lie is tried by an urgent pass (no jitter), fails, and puts
    // that peer in its back-off.
    let mut lie = offer_for(&second, by_digest(&host, &[0xEE; 32]));
    lie.origin_node = "mallory".into();
    lie.epoch = 9;
    lie.manifest_digest = [0xEE; 32];
    gossip.record_generation(&announcement(&lie)).await;
    handle.notify(&urgent());
    tokio::time::sleep(Duration::from_millis(500)).await;
    assert_eq!(edge.epoch(), 1);

    // More of the same from that peer, then the real generation is
    // announced and an urgent notice for it arrives.
    for _ in 0..3 {
        handle.notify(&announcement(&lie));
    }
    let mut truth = offer_for(&second, by_digest(&host, &digest_of(&second)));
    truth.origin_node = "source".into();
    gossip.record_generation(&announcement(&truth)).await;
    handle.notify(&urgent());
    wait_for_epoch(&edge, 2).await;
}

#[tokio::test]
async fn an_urgent_revocation_pulls_what_was_announced_without_waiting() {
    let maker = Maker::new();
    let first = maker.bundle(1);
    let second = maker.bundle(2);
    let source = Node::new(
        &maker,
        &second,
        Opts {
            publish: true,
            ..Opts::default()
        },
    );
    let host = source.serve().await;
    // A jitter of minutes: only the urgent path can install within the
    // deadline below.
    let mut edge = Node::new(
        &maker,
        &first,
        Opts {
            allowed: std::slice::from_ref(&host),
            jitter_secs: 600,
            ..Opts::default()
        },
    );
    let gossip = gossip_node("edge").await;
    edge.state = edge.state.clone().with_gossip(gossip.clone());
    let handle = pull::spawn(edge.state.clone(), edge.settings());

    // The generation was announced (and is in the fleet table); then the
    // urgent notice for it arrives.
    let offer = offer_for(&second, by_digest(&host, &digest_of(&second)));
    gossip.record_generation(&announcement(&offer)).await;
    handle.notify(&GossipMessage::UrgentRevocation {
        producer_id: offer.producer_id.clone(),
        issuer_key_hash: hex::decode(&offer.issuer_key_hash).unwrap(),
        epoch: 2,
        origin_node: "peer".into(),
    });
    wait_for_epoch(&edge, 2).await;
    assert_eq!(edge.held_bytes(), second);
}

#[tokio::test]
async fn a_node_that_publishes_announces_what_it_holds_with_its_url() {
    let maker = Maker::new();
    let bundle = maker.bundle(4);
    let dir = tempfile::tempdir().unwrap();
    std::fs::write(dir.path().join("test.ahu"), &bundle).unwrap();
    std::fs::write(dir.path().join("signer.der"), &maker.seal_cert).unwrap();
    let path = dir.path().join("hoike.toml");
    std::fs::write(
        &path,
        format!(
            "[server]\nmode = 'edge'\npublish_bundles = true\n[storage]\nbundle_dir = '{dir}'\n\
             state_db = '{dir}/state'\nseal_signer_pins = ['{dir}/signer.der']\n[[ca]]\nlabel = \
             'test'\n[gossip]\nenabled = true\nbind = '127.0.0.1:0'\nnode_name = 'edge'\n\
             auth_mode = 'permissive'\nadvertise_bundle_url = 'https://ocsp-1.example/'\n",
            dir = dir.path().display()
        ),
    )
    .unwrap();
    let config = hoike_core::Config::from_file(&path).unwrap();
    hoike_core::StateStore::initialize(&config.storage.state_db.join("state.json")).unwrap();
    let guard =
        Arc::new(hoike_core::StateDirectoryLock::acquire(&config.storage.state_db).unwrap());
    let responder = hoike_core::ResponderState::load(config.clone(), guard).unwrap();

    let (tx, mut rx) = tokio::sync::mpsc::channel(16);
    let gossip = hoike_gossip::GossipNode::start(
        hoike_gossip::GossipConfig {
            enabled: true,
            bind: "127.0.0.1:0".into(),
            seeds: vec![],
            node_name: "edge".into(),
            auth_mode: hoike_gossip::AuthMode::Permissive,
            identity_key: None,
            peer_keys: vec![],
            peer_identities: Default::default(),
        },
        tx,
    )
    .await
    .unwrap();
    let state = hoike_server::AppState::new(responder, config)
        .unwrap()
        .with_gossip(Arc::new(gossip));

    let expected = format!(
        "https://ocsp-1.example/.well-known/ahu/by-digest/{}",
        hex::encode(digest_of(&bundle))
    );
    // Both the announcement after a signing pass and the periodic one.
    hoike_server::announce_bundle(&state, &bundle).await;
    pull::announce_held(&state).await;
    for _ in 0..2 {
        let msg = tokio::time::timeout(Duration::from_secs(5), rx.recv())
            .await
            .expect("announcement delivered")
            .unwrap();
        let GossipMessage::GenerationAnnouncement {
            epoch, bundle_url, ..
        } = msg
        else {
            panic!("{msg:?}");
        };
        assert_eq!((epoch, bundle_url.as_deref()), (4, Some(expected.as_str())));
    }
}
