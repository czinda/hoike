// SPDX-License-Identifier: GPL-3.0-or-later
//! C1 — delta generations across real `hoike serve` processes.
//!
//! A signer with `urgent_revocation = "delta"` and one serving node on
//! loopback, joined by authenticated gossip, plus two nodes that are never
//! started. A certificate is revoked in the CA's CRL and:
//!
//! - the signer signs that one certificate, keeps every other response of
//!   the current generation byte for byte, and writes a small delta beside
//!   the new bundle;
//! - the serving node hears the announcement, fetches the delta instead of
//!   the bundle, rebuilds the signer's bundle exactly and serves it;
//! - an offline node takes the same delta through `hoike import`, and a node
//!   that does not hold the delta's base is refused.

use der::{Decode, Encode};
use ed25519_dalek::pkcs8::{EncodePrivateKey, EncodePublicKey};
use p256::ecdsa::{SigningKey, signature::Signer};
use std::fs;
use std::io::{Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream, UdpSocket};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

const NAMES: [&str; 4] = ["signer", "edge", "carried", "empty"];

/// Certificates the CA has already revoked when the test starts.
const REVOKED_AT_START: u16 = 300;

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

/// A real ECDSA-signed CRL with a fresh window, revoking serials
/// `1000..1000 + count`.
fn signed_crl(issuer_key: &SigningKey, issuer_der: &[u8], now: u64, count: u16) -> Vec<u8> {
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
        revoked_certificates: Some(
            (0..count)
                .map(|i| RevokedCert {
                    serial_number: x509_cert::serial_number::SerialNumber::new(
                        &(1000 + i).to_be_bytes(),
                    )
                    .unwrap(),
                    revocation_date: time(now - 60),
                    crl_entry_extensions: None,
                })
                .collect(),
        ),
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

/// Ports this process has given to a node. A port asked of the kernel and
/// given back is free, not reserved: the next one asked for is the same one
/// about once in ten thousand times, and two nodes told to listen on one
/// port are one node — the second exits at `bind`, and everything the test
/// asks of it is answered by the first.
static PORTS_GIVEN: std::sync::Mutex<std::collections::BTreeSet<(bool, u16)>> =
    std::sync::Mutex::new(std::collections::BTreeSet::new());

/// A loopback port that is free now and that no node of this process has
/// been given.
fn free_port(tcp: bool) -> u16 {
    loop {
        let port = if tcp {
            TcpListener::bind("127.0.0.1:0")
                .unwrap()
                .local_addr()
                .unwrap()
                .port()
        } else {
            UdpSocket::bind("127.0.0.1:0")
                .unwrap()
                .local_addr()
                .unwrap()
                .port()
        };
        if PORTS_GIVEN.lock().unwrap().insert((tcp, port)) {
            return port;
        }
    }
}

fn free_tcp_port() -> u16 {
    free_port(true)
}

fn free_udp_port() -> u16 {
    free_port(false)
}

/// What every node of the fleet shares: the CA, the pinned seal pair, the
/// gossip identities, and where each node listens.
struct Fleet {
    root: tempfile::TempDir,
    issuer_key: SigningKey,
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
        let crl = signed_crl(&issuer_key, &issuer_der, now, REVOKED_AT_START);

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
        Fleet {
            root,
            issuer_key,
            issuer_der,
            crl,
            http: NAMES.iter().map(|_| free_tcp_port()).collect(),
            gossip: NAMES.iter().map(|_| free_udp_port()).collect(),
        }
    }

    /// `pull`: fetch what peers announce. Every node publishes its bundles
    /// and announces where they are.
    fn node(&self, index: usize, pull: bool) -> Host {
        let name = NAMES[index];
        let root = self.root.path();
        let dir = root.join(name);
        fs::create_dir_all(dir.join("bundles")).unwrap();
        fs::write(dir.join("issuer.der"), &self.issuer_der).unwrap();
        fs::write(dir.join("test.crl"), &self.crl).unwrap();
        let port = self.http[index];
        let signer = index == 0;
        let publish = true;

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
urgent_revocation = "delta"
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
            .env("HOIKE_RELOAD_INTERVAL_SECS", "86400")
            // Look for new revocations every second, not every five minutes.
            .env("HOIKE_URGENT_POLL_SECS", "1");
        command
    }

    fn bundle(&self) -> PathBuf {
        self.dir.join("bundles/test.ahu")
    }

    fn delta(&self) -> PathBuf {
        self.dir.join("bundles/test.delta.ahu")
    }

    fn import(&self, bundle: &Path) {
        let out = self.try_import(bundle);
        assert!(out.status.success(), "{out:?}");
    }

    fn try_import(&self, bundle: &Path) -> std::process::Output {
        self.command()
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
            .unwrap()
    }

    fn start(&mut self) {
        if let Err(why) = self.try_start() {
            panic!("{why}");
        }
    }

    /// Start the node and wait until *it* answers on its port.
    ///
    /// That the port accepts a connection does not say who accepted it. A
    /// node whose port is taken exits at `bind`; if what holds the port is
    /// another node of the fleet, every later request "to this node" would
    /// be answered by that one — with its epoch, under its operator — while
    /// this node's files stay as they were. So the node is asked its name.
    fn try_start(&mut self) -> Result<(), String> {
        let name = self.dir.file_name().unwrap().to_str().unwrap().to_string();
        let mut child = self
            .command()
            .args(["serve", "--config", "hoike.toml"])
            .stdout(Stdio::null())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        let exited = |child: &mut Child, status: std::process::ExitStatus| {
            let mut err = String::new();
            let _ = child.stderr.take().unwrap().read_to_string(&mut err);
            format!("node '{name}' exited before listening: {status}\n{err}")
        };
        let deadline = Instant::now() + Duration::from_secs(30);
        loop {
            if let Some(status) = child.try_wait().unwrap() {
                return Err(exited(&mut child, status));
            }
            if TcpStream::connect_timeout(
                &SocketAddr::from(([127, 0, 0, 1], self.port)),
                Duration::from_millis(200),
            )
            .is_ok()
            {
                break;
            }
            if Instant::now() >= deadline {
                let _ = child.kill();
                let _ = child.wait();
                return Err(format!("node '{name}' did not start listening"));
            }
            std::thread::sleep(Duration::from_millis(100));
        }
        let token = self.login();
        let (status, config) = self.admin("GET", "/config", Some(&token), "");
        let answering = config["gossip"]["node_name"].as_str().unwrap_or_default();
        if status != 200 || answering != name {
            // This node, if it lost the port, is exiting or has exited.
            let deadline = Instant::now() + Duration::from_secs(5);
            let ended = loop {
                match child.try_wait().unwrap() {
                    Some(status) => break exited(&mut child, status),
                    None if Instant::now() < deadline => {
                        std::thread::sleep(Duration::from_millis(50))
                    }
                    None => {
                        let _ = child.kill();
                        let _ = child.wait();
                        break format!("node '{name}' was still running");
                    }
                }
            };
            return Err(format!(
                "port {} is answered by node '{answering}' (status {status}), not by \
                 '{name}': {ended}",
                self.port
            ));
        }
        self.child = Some(child);
        Ok(())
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
fn a_revocation_reaches_the_fleet_as_a_delta() {
    let fleet = Fleet::new();

    // Generation 1, and every other node's first bundle by `hoike import`.
    let mut signer = fleet.node(0, false);
    signer.start();
    let first = fs::read(signer.bundle()).unwrap();
    let mut edge = fleet.node(1, true);
    let carried = fleet.node(2, false);
    let empty = fleet.node(3, false);
    edge.import(&signer.bundle());
    carried.import(&signer.bundle());
    edge.start();
    let edge_token = edge.login();
    let signer_token = signer.login();
    assert_eq!(edge.serving_epoch(&edge_token), 1);
    assert!(!signer.delta().exists());

    // The CA revokes one more certificate.
    fs::write(
        signer.dir.join("test.crl"),
        signed_crl(
            &fleet.issuer_key,
            &fleet.issuer_der,
            now() + 1,
            REVOKED_AT_START + 1,
        ),
    )
    .unwrap();
    signer.wait_for_epoch(&signer_token, 2, "the signer did not act on the revocation");
    let second = fs::read(signer.bundle()).unwrap();
    let delta = fs::read(signer.delta()).unwrap();

    // One response was signed; the rest of generation 1 is in generation 2
    // unchanged, and the delta is a small fraction of the bundle.
    let changes = ahu::diff(
        &ahu::Bundle::from_bytes(&first).unwrap(),
        &ahu::Bundle::from_bytes(&second).unwrap(),
    );
    // Each certificate has one index entry per CertID digest it is served
    // under.
    let per_certificate = changes.a_entry_count / usize::from(REVOKED_AT_START);
    assert_eq!(
        (
            changes.added.len(),
            changes.changed.len(),
            changes.removed.len()
        ),
        (per_certificate, 0, 0),
        "only the newly revoked certificate was signed"
    );
    assert_eq!(changes.unchanged, changes.a_entry_count);
    assert!(
        delta.len() * 10 < second.len(),
        "delta {} bytes, bundle {} bytes",
        delta.len(),
        second.len()
    );

    // The serving node converges with no file copied — and by the delta: it
    // keeps the one it applied, which a full fetch never writes.
    edge.wait_for_epoch(
        &edge_token,
        2,
        "the edge did not pick up the delta generation",
    );
    assert_eq!(
        fs::read(edge.bundle()).unwrap(),
        second,
        "the edge rebuilt the signer's bundle, byte for byte"
    );
    // A pulling node installs the generation first and keeps the delta file
    // after, so the epoch can be seen a moment before the file is there.
    let kept = {
        let deadline = Instant::now() + Duration::from_secs(10);
        loop {
            match fs::read(edge.delta()) {
                Ok(bytes) => break bytes,
                Err(_) if Instant::now() < deadline => {
                    std::thread::sleep(Duration::from_millis(50))
                }
                Err(e) => panic!("the edge kept no delta: it fetched the bundle instead ({e})"),
            }
        }
    };
    assert_eq!(kept, delta, "the edge fetched the delta, not the bundle");

    // The same delta, carried by hand to a node that is not running.
    let out = carried.try_import(&signer.delta());
    assert!(out.status.success(), "{out:?}");
    assert_eq!(fs::read(carried.bundle()).unwrap(), second);
    // Importing it again is a no-op, not an error.
    let out = carried.try_import(&signer.delta());
    assert!(out.status.success(), "{out:?}");
    assert!(
        String::from_utf8_lossy(&out.stdout).contains("already holds"),
        "{out:?}"
    );

    // A node with no generation has nothing to apply a delta to.
    let out = empty.try_import(&signer.delta());
    assert!(!out.status.success(), "{out:?}");
    assert!(
        String::from_utf8_lossy(&out.stderr).contains("Import a full bundle first"),
        "{out:?}"
    );
    assert!(!empty.bundle().exists());

    // `ahu apply` with no key gives back the signer's bundle, seal and all.
    let base_file = fleet.root.path().join("generation-1.ahu");
    let rebuilt = fleet.root.path().join("rebuilt.ahu");
    fs::write(&base_file, &first).unwrap();
    let out = Command::new(env!("CARGO_BIN_EXE_ahu"))
        .arg("apply")
        .arg(&base_file)
        .arg(signer.delta())
        .arg("-o")
        .arg(&rebuilt)
        .output()
        .unwrap();
    assert!(out.status.success(), "{out:?}");
    assert_eq!(fs::read(&rebuilt).unwrap(), second);
}

/// The harness, not the product: a node is started only when it is the one
/// answering on its port.
///
/// Two nodes were once given the same port (each port was asked of the
/// kernel and given back, one after the other). The serving node exited at
/// `bind`, the signer answered for it, and `a_revocation_reaches_the_fleet_
/// as_a_delta` found "the edge" at epoch 2 a few milliseconds after the
/// signer, with generation 1 in its bundle file.
#[test]
fn a_node_is_not_taken_for_the_one_that_answers_on_its_port() {
    let mut fleet = Fleet::new();
    let ports: std::collections::BTreeSet<u16> = fleet.http.iter().copied().collect();
    assert_eq!(ports.len(), NAMES.len(), "every node has its own port");

    let mut signer = fleet.node(0, false);
    signer.start();
    fleet.http[1] = fleet.http[0];
    let mut edge = fleet.node(1, true);
    edge.import(&signer.bundle());
    let refused = edge
        .try_start()
        .expect_err("the edge cannot listen where the signer does");
    assert!(
        refused.contains("Address already in use") || refused.contains("answered by node 'signer'"),
        "{refused}"
    );
    assert!(edge.child.is_none());
}
