// SPDX-License-Identifier: GPL-3.0-or-later
//! C5 — pull-on-announce across real `hoike serve` processes.
//!
//! A signer and three serving nodes on loopback, joined by authenticated
//! gossip. No file is copied between them after the first bundle is
//! imported, and the directory poll is turned off, so the only way a new
//! generation reaches a node is: announcement, fetch, admission.
//!
//! - a node that pulls converges on the signer's new generation;
//! - a node that starts late, after the signer is gone, catches up from
//!   another node's repeated announcement and fetches from that node;
//! - a node with gossip on and pull off fetches nothing.

use der::{Decode, Encode};
use ed25519_dalek::pkcs8::{EncodePrivateKey, EncodePublicKey};
use p256::ecdsa::{SigningKey, signature::Signer};
use std::fs;
use std::io::{Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream, UdpSocket};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

const NAMES: [&str; 4] = ["signer", "edge-a", "edge-b", "quiet"];

fn now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs()
}

fn certificate(subject: &SigningKey, start: u64, end: u64) -> Vec<u8> {
    let mut cert =
        x509_cert::Certificate::from_der(&hoike_sign::generate_seal_cert(subject).unwrap())
            .unwrap();
    let time = |seconds: u64| {
        x509_cert::time::Time::UtcTime(
            der::asn1::UtcTime::from_unix_duration(Duration::from_secs(seconds)).unwrap(),
        )
    };
    cert.tbs_certificate.validity = x509_cert::time::Validity {
        not_before: time(start),
        not_after: time(end),
    };
    let sig: p256::ecdsa::Signature = subject.sign(&cert.tbs_certificate.to_der().unwrap());
    cert.signature = der::asn1::BitString::from_bytes(sig.to_der().as_bytes()).unwrap();
    cert.to_der().unwrap()
}

/// A real ECDSA-signed CRL with a fresh window, revoking serial 0x2a.
fn signed_crl(issuer_key: &SigningKey, issuer_der: &[u8], now: u64) -> Vec<u8> {
    use x509_cert::crl::{CertificateList, RevokedCert, TbsCertList};
    let cert = x509_cert::Certificate::from_der(issuer_der).unwrap();
    let time = |seconds: u64| {
        x509_cert::time::Time::GeneralTime(
            der::asn1::GeneralizedTime::from_unix_duration(Duration::from_secs(seconds)).unwrap(),
        )
    };
    let alg = spki::AlgorithmIdentifierOwned {
        oid: const_oid::ObjectIdentifier::new_unwrap("1.2.840.10045.4.3.2"),
        parameters: None,
    };
    let tbs = TbsCertList {
        version: x509_cert::Version::V2,
        signature: alg.clone(),
        issuer: cert.tbs_certificate.subject.clone(),
        this_update: time(now - 1),
        next_update: Some(time(now + 3600)),
        revoked_certificates: Some(vec![RevokedCert {
            serial_number: x509_cert::serial_number::SerialNumber::new(&[42u8]).unwrap(),
            revocation_date: time(now - 60),
            crl_entry_extensions: None,
        }]),
        crl_extensions: None,
    };
    let sig: p256::ecdsa::Signature = issuer_key.sign(&tbs.to_der().unwrap());
    CertificateList {
        tbs_cert_list: tbs,
        signature_algorithm: alg,
        signature: der::asn1::BitString::from_bytes(sig.to_der().as_bytes()).unwrap(),
    }
    .to_der()
    .unwrap()
}

fn free_tcp_port() -> u16 {
    TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
        .port()
}

fn free_udp_port() -> u16 {
    UdpSocket::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
        .port()
}

/// What every node of the fleet shares: the CA, the pinned seal pair, the
/// gossip identities, and where each node listens.
struct Fleet {
    root: tempfile::TempDir,
    issuer_der: Vec<u8>,
    crl: Vec<u8>,
    http: Vec<u16>,
    gossip: Vec<u16>,
}

impl Fleet {
    fn new() -> Self {
        let root = tempfile::tempdir().unwrap();
        let now = now();
        let issuer_key = SigningKey::from_bytes((&[0x31; 32]).into()).unwrap();
        let issuer_der = certificate(&issuer_key, now - 60, now + 86400);
        let crl = signed_crl(&issuer_key, &issuer_der, now);

        let seal_key = SigningKey::from_bytes((&[0x07; 32]).into()).unwrap();
        fs::write(
            root.path().join("seal-key.der"),
            seal_key.to_pkcs8_der().unwrap().as_bytes(),
        )
        .unwrap();
        fs::write(
            root.path().join("seal-signer.der"),
            certificate(&seal_key, now - 60, now + 86400),
        )
        .unwrap();
        for (i, name) in NAMES.iter().enumerate() {
            let signing = ed25519_dalek::SigningKey::from_bytes(&[0x40 + i as u8; 32]);
            fs::write(
                root.path().join(format!("{name}.p8")),
                signing.to_pkcs8_pem(Default::default()).unwrap().as_str(),
            )
            .unwrap();
            fs::write(
                root.path().join(format!("{name}.pub.pem")),
                signing
                    .verifying_key()
                    .to_public_key_pem(Default::default())
                    .unwrap(),
            )
            .unwrap();
        }
        // One audit checkpoint key for the fleet's test nodes.
        let checkpoint = ed25519_dalek::SigningKey::from_bytes(&[0x60; 32]);
        fs::write(
            root.path().join("audit-checkpoint.p8"),
            checkpoint
                .to_pkcs8_pem(Default::default())
                .unwrap()
                .as_str(),
        )
        .unwrap();
        fs::write(
            root.path().join("audit-checkpoint.pub.pem"),
            checkpoint
                .verifying_key()
                .to_public_key_pem(Default::default())
                .unwrap(),
        )
        .unwrap();
        Fleet {
            root,
            issuer_der,
            crl,
            http: NAMES.iter().map(|_| free_tcp_port()).collect(),
            gossip: NAMES.iter().map(|_| free_udp_port()).collect(),
        }
    }

    /// `pull`: fetch what peers announce. Every node but `quiet` publishes
    /// its bundles and announces where they are.
    fn node(&self, index: usize, pull: bool) -> Host {
        let name = NAMES[index];
        let root = self.root.path();
        let dir = root.join(name);
        fs::create_dir_all(dir.join("bundles")).unwrap();
        fs::write(dir.join("issuer.der"), &self.issuer_der).unwrap();
        fs::write(dir.join("test.crl"), &self.crl).unwrap();
        let port = self.http[index];
        let signer = index == 0;
        let publish = name != "quiet";

        let seeds: Vec<String> = (0..NAMES.len())
            .filter(|other| *other != index)
            .map(|other| format!("'127.0.0.1:{}'", self.gossip[other]))
            .collect();
        let identities: String = NAMES
            .iter()
            .map(|n| format!("{n} = '{}/{n}.pub.pem'\n", root.display()))
            .collect();
        let hosts: Vec<String> = self
            .http
            .iter()
            .map(|p| format!("'127.0.0.1:{p}'"))
            .collect();

        let mut text = format!(
            r#"
[server]
mode = "{mode}"
listen = "127.0.0.1:{port}"
publish_bundles = {publish}

[server.admin]
session_ttl_secs = 3600

[[server.admin.operators]]
name = "admin"
password_hash = "$2y$04$DM3Fnh2MyUkSAP1Q5Rk4/eyX2w.VlF4vWTGcTvhex.StxDFv7HzWq"
role = "administrator"

[audit]
path = "{dir}/audit.jsonl"
checkpoint_key = "{root}/audit-checkpoint.p8"
checkpoint_secs = 1

[storage]
bundle_dir = "{dir}/bundles"
state_db = "{dir}/state"
seal_signer_pins = ["{root}/seal-signer.der"]

[gossip]
enabled = true
bind = "127.0.0.1:{gossip}"
seeds = [{seeds}]
node_name = "{name}"
auth_mode = "required"
identity_key = "{root}/{name}.p8"
reannounce_secs = 2
"#,
            mode = if signer { "combined" } else { "edge" },
            dir = dir.display(),
            root = root.display(),
            gossip = self.gossip[index],
            seeds = seeds.join(", "),
        );
        if publish {
            text.push_str(&format!(
                "advertise_bundle_url = \"http://127.0.0.1:{port}\"\n"
            ));
        }
        text.push_str(&format!("\n[gossip.peer_identities]\n{identities}"));
        if pull {
            text.push_str(&format!(
                "\n[gossip.pull]\nenabled = true\nallowed_hosts = [{}]\nmax_bundle_bytes = \
                 16777216\ninsecure = true\njitter_secs = 0\nanti_entropy_secs = 2\n",
                hosts.join(", ")
            ));
        }
        if signer {
            text.push_str(&format!(
                r#"
[[ca]]
label = "test"
seal_key = "{root}/seal-key.der"
seal_cert = "{root}/seal-signer.der"

[ca.source]
type = "crl"
path = "{dir}/test.crl"
issuer_cert = "{dir}/issuer.der"

[ca.signing_key]
type = "demo"
"#,
                dir = dir.display(),
                root = root.display(),
            ));
        } else {
            text.push_str("\n[[ca]]\nlabel = \"test\"\n");
        }
        fs::write(dir.join("hoike.toml"), text).unwrap();

        let host = Host {
            dir,
            port,
            child: None,
        };
        let init = host
            .command()
            .args(["init-state", "--config", "hoike.toml"])
            .output()
            .unwrap();
        assert!(init.status.success(), "{init:?}");
        host
    }
}

struct Host {
    dir: PathBuf,
    port: u16,
    child: Option<Child>,
}

impl Host {
    fn command(&self) -> Command {
        let mut command = Command::new(env!("CARGO_BIN_EXE_hoike"));
        command
            .current_dir(&self.dir)
            .env("RUST_LOG", "warn")
            // The directory poll must not be how a generation arrives.
            .env("HOIKE_RELOAD_INTERVAL_SECS", "86400");
        command
    }

    fn bundle(&self) -> PathBuf {
        self.dir.join("bundles/test.ahu")
    }

    fn import(&self, bundle: &Path) {
        let out = self
            .command()
            .args([
                "import",
                "--bundle",
                bundle.to_str().unwrap(),
                "--ca",
                "test",
                "--config",
                "hoike.toml",
            ])
            .output()
            .unwrap();
        assert!(out.status.success(), "{out:?}");
    }

    fn start(&mut self) {
        let mut child = self
            .command()
            .args(["serve", "--config", "hoike.toml"])
            .stdout(Stdio::null())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        let deadline = Instant::now() + Duration::from_secs(30);
        loop {
            if let Some(status) = child.try_wait().unwrap() {
                let mut err = String::new();
                let _ = child.stderr.take().unwrap().read_to_string(&mut err);
                panic!("node exited before listening: {status}\n{err}");
            }
            if TcpStream::connect_timeout(
                &SocketAddr::from(([127, 0, 0, 1], self.port)),
                Duration::from_millis(200),
            )
            .is_ok()
            {
                break;
            }
            assert!(Instant::now() < deadline, "node did not start listening");
            std::thread::sleep(Duration::from_millis(100));
        }
        self.child = Some(child);
    }

    fn kill(&mut self) {
        let mut child = self.child.take().expect("node is running");
        let _ = child.kill();
        let _ = child.wait();
    }

    fn admin(
        &self,
        method: &str,
        path: &str,
        token: Option<&str>,
        body: &str,
    ) -> (u16, serde_json::Value) {
        let mut stream = TcpStream::connect(("127.0.0.1", self.port)).unwrap();
        stream
            .set_read_timeout(Some(Duration::from_secs(30)))
            .unwrap();
        let auth = token
            .map(|t| format!("Authorization: Bearer {t}\r\n"))
            .unwrap_or_default();
        write!(
            stream,
            "{method} /api/admin{path} HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\
             Content-Type: application/json\r\n{auth}Content-Length: {}\r\n\r\n{body}",
            body.len()
        )
        .unwrap();
        let mut raw = String::new();
        stream.read_to_string(&mut raw).unwrap();
        let status: u16 = raw
            .split_whitespace()
            .nth(1)
            .and_then(|s| s.parse().ok())
            .unwrap_or_else(|| panic!("no status line in {raw:?}"));
        let payload = raw.split_once("\r\n\r\n").map(|(_, b)| b).unwrap_or("");
        let json = payload
            .find('{')
            .zip(payload.rfind('}'))
            .and_then(|(a, b)| serde_json::from_str(&payload[a..=b]).ok())
            .unwrap_or(serde_json::Value::Null);
        (status, json)
    }

    fn login(&self) -> String {
        let (status, body) = self.admin(
            "POST",
            "/session",
            None,
            r#"{"name":"admin","password":"test-password"}"#,
        );
        assert_eq!(status, 200, "{body}");
        body["session_token"].as_str().unwrap().to_string()
    }

    fn serving_epoch(&self, token: &str) -> u64 {
        let (status, body) = self.admin("GET", "/bundles", Some(token), "");
        assert_eq!(status, 200, "{body}");
        body["bundles"]
            .as_array()
            .and_then(|bundles| bundles.first())
            .and_then(|b| b["epoch"].as_u64())
            .unwrap_or_else(|| panic!("no bundle in {body}"))
    }

    fn wait_for_epoch(&self, token: &str, epoch: u64, what: &str) {
        let deadline = Instant::now() + Duration::from_secs(90);
        while self.serving_epoch(token) != epoch {
            assert!(Instant::now() < deadline, "{what}");
            std::thread::sleep(Duration::from_millis(250));
        }
    }
}

impl Drop for Host {
    fn drop(&mut self) {
        if let Some(mut child) = self.child.take() {
            let _ = child.kill();
            let _ = child.wait();
        }
    }
}

#[test]
fn a_fleet_converges_on_a_new_generation_with_no_file_copied() {
    let fleet = Fleet::new();

    // The signer produces generation 1. Every serving node gets its first
    // bundle the way it always has: `hoike import`.
    let mut signer = fleet.node(0, false);
    signer.start();
    let first = fs::read(signer.bundle()).unwrap();
    let mut edge_a = fleet.node(1, true);
    let mut edge_b = fleet.node(2, true);
    let mut quiet = fleet.node(3, false);
    for node in [&edge_a, &edge_b, &quiet] {
        node.import(&signer.bundle());
    }
    edge_a.start();
    quiet.start();
    let token_a = edge_a.login();
    let token_quiet = quiet.login();
    assert_eq!(edge_a.serving_epoch(&token_a), 1);

    // Generation 2. Nothing is copied.
    let signer_token = signer.login();
    let (status, body) = signer.admin("POST", "/sign/all", Some(&signer_token), "");
    assert_eq!(status, 200, "{body}");
    let second = fs::read(signer.bundle()).unwrap();
    assert_ne!(first, second);

    edge_a.wait_for_epoch(
        &token_a,
        2,
        "the edge did not pull the announced generation",
    );
    assert_eq!(
        fs::read(edge_a.bundle()).unwrap(),
        second,
        "the edge holds the signer's bundle, byte for byte"
    );

    // The signer goes away. A node that was down the whole time starts with
    // generation 1 and has to hear of generation 2 from the other edge and
    // fetch it there.
    signer.kill();
    edge_b.start();
    let token_b = edge_b.login();
    edge_b.wait_for_epoch(
        &token_b,
        2,
        "a late node did not catch up from another node's announcement",
    );
    assert_eq!(fs::read(edge_b.bundle()).unwrap(), second);

    // The node with pull off hears the same announcements and fetches
    // nothing. An announcement is relayed once by each node that hears it,
    // so wait for it to arrive before judging what the node did with it.
    let deadline = std::time::Instant::now() + Duration::from_secs(30);
    loop {
        let (status, body) = quiet.admin("GET", "/gossip", Some(&token_quiet), "");
        assert_eq!(status, 200, "{body}");
        if body.to_string().contains("\"epoch\":2") {
            break;
        }
        assert!(
            std::time::Instant::now() < deadline,
            "the quiet node never heard of generation 2: {body}"
        );
        std::thread::sleep(Duration::from_millis(500));
    }
    assert_eq!(quiet.serving_epoch(&token_quiet), 1);
    assert_eq!(fs::read(quiet.bundle()).unwrap(), first);

    // Each node kept its audit records in a file of its own, though the
    // diagnostic stream was at `warn` throughout; each chain holds, and the
    // node has signed for its records.
    let checkpoint_public = signer
        .dir
        .parent()
        .unwrap()
        .join("audit-checkpoint.pub.pem");
    std::thread::sleep(Duration::from_secs(2));
    for (node, event) in [
        (&signer, "signer_generation"),
        (&edge_a, "bundle_install"),
        (&quiet, "operator_login"),
    ] {
        let file = node.dir.join("audit.jsonl");
        let text = fs::read_to_string(&file).unwrap();
        assert!(
            text.contains(&format!("\"event\":\"{event}\"")),
            "{} has no {event} record:\n{text}",
            file.display()
        );
        let out = Command::new(env!("CARGO_BIN_EXE_hoike"))
            .args(["audit", "verify", "--checkpoint-key"])
            .arg(&checkpoint_public)
            .arg(&file)
            .output()
            .unwrap();
        let said = String::from_utf8_lossy(&out.stdout);
        assert!(out.status.success(), "{said}");
        assert!(said.contains("signed:   through sequence"), "{said}");
    }

    // The quiet node publishes nothing, and still says what it holds: from
    // another node it is one epoch behind the fleet, by name.
    let deadline = std::time::Instant::now() + Duration::from_secs(30);
    loop {
        let (status, body) = edge_a.admin("GET", "/gossip", Some(&token_a), "");
        assert_eq!(status, 200, "{body}");
        let behind = body["nodes"].as_array().and_then(|nodes| {
            nodes
                .iter()
                .find(|n| n["node"] == "quiet")
                .map(|n| n["epochs_behind"].as_u64())
        });
        let level = body["nodes"].as_array().and_then(|nodes| {
            nodes
                .iter()
                .find(|n| n["node"] == NAMES[2])
                .map(|n| n["epochs_behind"].as_u64())
        });
        if behind == Some(Some(1)) && level == Some(Some(0)) {
            break;
        }
        assert!(
            std::time::Instant::now() < deadline,
            "the quiet node never appeared one epoch behind, with the other edge level: {body}"
        );
        std::thread::sleep(Duration::from_millis(500));
    }
}
