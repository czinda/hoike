// SPDX-License-Identifier: GPL-3.0-or-later
//! C4 phase A — the manual signer failover in `docs/operations.md`, run
//! against two real `hoike serve` processes.
//!
//! One node is the active signer. The other starts with `signer.standby =
//! true`: it must load, listen and answer OCSP, sign nothing — at startup or
//! on demand — and follow the generations delivered to its bundle directory.
//! When the active signer is killed and an administrator activates the
//! standby, its first generation must follow the last one the active signer
//! delivered: the next epoch, chained to that generation's manifest.

use der::{Decode, Encode};
use p256::ecdsa::{SigningKey, signature::Signer};
use std::fs;
use std::io::{Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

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

/// One signer host: its own state and bundle directories, the same CA.
struct Host {
    dir: PathBuf,
    port: u16,
    child: Option<Child>,
}

impl Host {
    fn new(root: &Path, name: &str, issuer_der: &[u8], crl: &[u8], standby: bool) -> Self {
        let dir = root.join(name);
        fs::create_dir_all(dir.join("bundles")).unwrap();
        fs::write(dir.join("issuer.der"), issuer_der).unwrap();
        fs::write(dir.join("test.crl"), crl).unwrap();
        // Both signer hosts hold the same seal pair, and each pins it: a
        // generation from either is admitted by the other and by the edges.
        // The certificate is the CA certificate's twin in time, so the two
        // hosts get the same bytes whenever they are created.
        use p256::pkcs8::EncodePrivateKey;
        let seal_key = SigningKey::from_bytes((&[0x07; 32]).into()).unwrap();
        let issuer = x509_cert::Certificate::from_der(issuer_der).unwrap();
        let validity = issuer.tbs_certificate.validity;
        fs::write(
            dir.join("seal-key.der"),
            seal_key.to_pkcs8_der().unwrap().as_bytes(),
        )
        .unwrap();
        fs::write(
            dir.join("seal-signer.der"),
            certificate(
                &seal_key,
                validity.not_before.to_unix_duration().as_secs(),
                validity.not_after.to_unix_duration().as_secs(),
            ),
        )
        .unwrap();
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        drop(listener);
        // `password_hash` is a bcrypt hash of "test-password" (cost 4) — a
        // synthetic, test-only credential, never a real secret.
        fs::write(
            dir.join("hoike.toml"),
            format!(
                r#"
[server]
mode = "combined"
listen = "127.0.0.1:{port}"

[server.admin]
session_ttl_secs = 3600

[[server.admin.operators]]
name = "admin"
password_hash = "$2y$04$DM3Fnh2MyUkSAP1Q5Rk4/eyX2w.VlF4vWTGcTvhex.StxDFv7HzWq"
role = "administrator"

[storage]
bundle_dir = "{dir}/bundles"
state_db = "{dir}/state"
seal_signer_pins = ["{dir}/seal-signer.der"]

[signer]
standby = {standby}
chain_generations = true

[[ca]]
label = "test"
seal_key = "{dir}/seal-key.der"
seal_cert = "{dir}/seal-signer.der"

[ca.source]
type = "crl"
path = "{dir}/test.crl"
issuer_cert = "{dir}/issuer.der"

[ca.signing_key]
type = "demo"
"#,
                dir = dir.display(),
            ),
        )
        .unwrap();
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

    fn command(&self) -> Command {
        let mut command = Command::new(env!("CARGO_BIN_EXE_hoike"));
        command
            .current_dir(&self.dir)
            .env("RUST_LOG", "warn")
            .env("HOIKE_RELOAD_INTERVAL_SECS", "1");
        command
    }

    fn bundle(&self) -> PathBuf {
        self.dir.join("bundles/test.ahu")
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

    /// Kill the node, as a host failure would.
    fn kill(&mut self) {
        let mut child = self.child.take().expect("node is running");
        let _ = child.kill();
        let _ = child.wait();
    }

    /// One HTTP/1.1 request to the admin API; returns status and JSON body.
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
        // The body is one JSON document; a chunked reply wraps it in sizes.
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

    /// The epoch this node is serving for the CA.
    fn serving_epoch(&self, token: &str) -> u64 {
        let (status, body) = self.admin("GET", "/bundles", Some(token), "");
        assert_eq!(status, 200, "{body}");
        body["bundles"]
            .as_array()
            .and_then(|bundles| bundles.first())
            .and_then(|b| b["epoch"].as_u64())
            .unwrap_or_else(|| panic!("no bundle in {body}"))
    }

    fn answers_revoked(&self) -> bool {
        let out = self
            .command()
            .args([
                "query",
                "--url",
                &format!("http://127.0.0.1:{}", self.port),
                "--serial",
                "2a",
                "--issuer",
                "issuer.der",
            ])
            .output()
            .unwrap();
        String::from_utf8_lossy(&out.stdout).contains("Status: REVOKED")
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

/// Deliver a bundle the way a transfer job must: complete, under a temporary
/// name, then renamed into place.
fn deliver(from: &Path, to: &Path) {
    let tmp = to.with_extension("ahu.incoming");
    fs::copy(from, &tmp).unwrap();
    fs::rename(&tmp, to).unwrap();
}

fn epoch_and_link(path: &Path) -> (u64, Option<[u8; 32]>, [u8; 32]) {
    let bundle = ahu::Bundle::from_file(path).unwrap();
    (
        bundle.manifest.ca_scopes[0].epoch,
        bundle.manifest.continuity.prev_manifest_digest,
        ahu::manifest_digest(&bundle.manifest_bytes),
    )
}

#[test]
fn a_standby_takes_over_from_a_dead_signer_without_forking_the_chain() {
    let root = tempfile::tempdir().unwrap();
    let now = now();
    let issuer_key = SigningKey::from_bytes((&[0x21; 32]).into()).unwrap();
    let issuer_der = certificate(&issuer_key, now - 60, now + 86400);
    let crl = signed_crl(&issuer_key, &issuer_der, now);

    // The active signer produces its first generation at startup.
    let mut active = Host::new(root.path(), "active", &issuer_der, &crl, false);
    active.start();
    let (epoch, link, first_digest) = epoch_and_link(&active.bundle());
    assert_eq!((epoch, link), (1, None));

    // The standby is given that generation and started.
    let mut standby = Host::new(root.path(), "standby", &issuer_der, &crl, true);
    deliver(&active.bundle(), &standby.bundle());
    let delivered = fs::read(standby.bundle()).unwrap();
    standby.start();
    assert_eq!(
        fs::read(standby.bundle()).unwrap(),
        delivered,
        "a standby must not sign at startup"
    );
    assert!(standby.answers_revoked(), "a standby still answers OCSP");

    let standby_token = standby.login();
    let (status, body) = standby.admin("GET", "/signer", Some(&standby_token), "");
    assert_eq!(
        (status, body["state"].as_str()),
        (200, Some("standby")),
        "{body}"
    );
    let (status, body) = standby.admin("POST", "/sign/all", Some(&standby_token), "");
    assert_eq!(status, 409, "{body}");
    assert_eq!(fs::read(standby.bundle()).unwrap(), delivered);

    // The active signer produces a second generation; it is delivered, and
    // the standby admits it without being told to.
    let active_token = active.login();
    let (status, body) = active.admin("POST", "/sign/all", Some(&active_token), "");
    assert_eq!(status, 200, "{body}");
    let (epoch, link, second_digest) = epoch_and_link(&active.bundle());
    assert_eq!((epoch, link), (2, Some(first_digest)));
    deliver(&active.bundle(), &standby.bundle());
    let deadline = Instant::now() + Duration::from_secs(30);
    while standby.serving_epoch(&standby_token) != 2 {
        assert!(
            Instant::now() < deadline,
            "the standby did not follow the delivered generation"
        );
        std::thread::sleep(Duration::from_millis(200));
    }

    // The active signer's host fails.
    active.kill();

    // Failover: activate, then sign.
    let (status, body) = standby.admin("POST", "/signer/activate", Some(&standby_token), "");
    assert_eq!(status, 200, "{body}");
    assert_eq!(body["was"], "standby");
    let (status, body) = standby.admin("POST", "/sign/all", Some(&standby_token), "");
    assert_eq!(status, 200, "{body}");

    let (epoch, link, _) = epoch_and_link(&standby.bundle());
    assert_eq!(
        epoch, 3,
        "the new signer continues the dead signer's numbering"
    );
    assert_eq!(
        link,
        Some(second_digest),
        "and its first generation follows the last one that signer delivered"
    );
    assert_eq!(standby.serving_epoch(&standby_token), 3);
    assert!(standby.answers_revoked());
}

/// The other way to bring a standby level: it was not running, so the last
/// published bundle is installed with `hoike import` before it starts.
#[test]
fn a_cold_standby_is_brought_level_with_hoike_import() {
    let root = tempfile::tempdir().unwrap();
    let now = now();
    let issuer_key = SigningKey::from_bytes((&[0x22; 32]).into()).unwrap();
    let issuer_der = certificate(&issuer_key, now - 60, now + 86400);
    let crl = signed_crl(&issuer_key, &issuer_der, now);

    let mut active = Host::new(root.path(), "active", &issuer_der, &crl, false);
    active.start();
    let token = active.login();
    let (status, body) = active.admin("POST", "/sign/all", Some(&token), "");
    assert_eq!(status, 200, "{body}");
    let (epoch, _, last_digest) = epoch_and_link(&active.bundle());
    assert_eq!(epoch, 2);
    active.kill();

    let mut standby = Host::new(root.path(), "standby", &issuer_der, &crl, true);
    let check = standby
        .command()
        .args(["check", "--config", "hoike.toml"])
        .output()
        .unwrap();
    let report = String::from_utf8_lossy(&check.stdout).to_string();
    assert!(report.contains("STANDBY"), "{report}");
    assert!(report.contains("Chain:     on"), "{report}");

    // With nothing to serve, a standby does not start: it would have no
    // generation to answer from and none to number the next one after.
    let out = standby
        .command()
        .args(["serve", "--config", "hoike.toml"])
        .output()
        .unwrap();
    assert!(!out.status.success());
    let err = String::from_utf8_lossy(&out.stderr).to_string();
    assert!(!standby.bundle().exists(), "a standby must not sign: {err}");
    assert!(
        err.contains("signer.standby is set") && err.contains("hoike import"),
        "the error must say what a standby needs: {err}"
    );

    let import = standby
        .command()
        .args([
            "import",
            "--bundle",
            active.bundle().to_str().unwrap(),
            "--ca",
            "test",
            "--config",
            "hoike.toml",
        ])
        .output()
        .unwrap();
    assert!(import.status.success(), "{import:?}");

    standby.start();
    let token = standby.login();
    assert_eq!(standby.serving_epoch(&token), 2);
    let (status, body) = standby.admin("POST", "/signer/activate", Some(&token), "");
    assert_eq!(status, 200, "{body}");
    let (status, body) = standby.admin("POST", "/sign/all", Some(&token), "");
    assert_eq!(status, 200, "{body}");
    let (epoch, link, _) = epoch_and_link(&standby.bundle());
    assert_eq!((epoch, link), (3, Some(last_digest)));
}

/// A stall is the node's record that it saw a second signer, and only an
/// operator ends it. A restart — a crash, a supervisor, a reboot — does not:
/// the node comes back stalled, signs nothing at start, and says why.
#[test]
fn a_stalled_signer_is_still_stalled_after_a_restart() {
    let root = tempfile::tempdir().unwrap();
    let now = now();
    let issuer_key = SigningKey::from_bytes((&[0x23; 32]).into()).unwrap();
    let issuer_der = certificate(&issuer_key, now - 60, now + 86400);
    let crl = signed_crl(&issuer_key, &issuer_der, now);

    let mut signer = Host::new(root.path(), "signer", &issuer_der, &crl, false);
    signer.start();
    let first = fs::read(signer.bundle()).unwrap();
    assert_eq!(epoch_and_link(&signer.bundle()).0, 1);
    signer.kill();

    // What the node writes when an announcement stalls it.
    let record = signer.dir.join("state/signer-stalled.json");
    fs::write(
        &record,
        r#"{"ca":"test","origin_node":"signer-b","producer_id":"hoike-combined","epoch":7,
            "manifest_digest":"00","local_epoch":1,"seen_unix":1}"#,
    )
    .unwrap();

    signer.start();
    assert!(
        fs::read(signer.bundle()).unwrap() == first,
        "a stalled signer must not sign at start"
    );
    let token = signer.login();
    let (status, body) = signer.admin("GET", "/signer", Some(&token), "");
    assert_eq!(
        (status, body["state"].as_str()),
        (200, Some("stalled")),
        "{body}"
    );
    assert_eq!(body["stalled_by"]["origin_node"], "signer-b", "{body}");
    let (status, body) = signer.admin("POST", "/sign/all", Some(&token), "");
    assert_eq!(status, 409, "{body}");
    assert!(signer.answers_revoked(), "a stalled signer still answers");

    // The one-pass command is the same signer.
    let pass = signer
        .command()
        .args(["sign", "--config", "hoike.toml"])
        .output()
        .unwrap();
    assert!(!pass.status.success(), "{pass:?}");

    // An operator ends it, and it stays ended.
    let (status, body) = signer.admin("POST", "/signer/activate", Some(&token), "");
    assert_eq!(
        (status, body["was"].as_str()),
        (200, Some("stalled")),
        "{body}"
    );
    assert!(!record.exists(), "activation removes the record");
    signer.kill();
    signer.start();
    assert_eq!(epoch_and_link(&signer.bundle()).0, 2);
}
