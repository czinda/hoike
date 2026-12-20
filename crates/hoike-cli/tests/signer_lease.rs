// SPDX-License-Identifier: GPL-3.0-or-later
//! C4 phase B — the signer lease, with two real `hoike serve` processes and
//! a real database between them.
//!
//! Both nodes are configured as active signers of the same CA and neither
//! is told which one signs. The database decides:
//!
//! - the first one up takes the lease and signs; the second starts on the
//!   first one's generation, signs nothing and refuses to be told to;
//! - the holder is stopped (`SIGSTOP`) — alive, holding its key, unaware.
//!   The other takes the lease when it runs out and signs at once: the next
//!   epoch, following the stopped node's generation;
//! - the stopped node is resumed (`SIGCONT`) and asked to sign. It refuses:
//!   by its own clock its lease is over. It follows the new holder;
//! - an operator releases the lease on the holder, and signing moves back
//!   within one renewal round — the planned handover.
//!
//! Runs against PostgreSQL at `HOIKE_TEST_PG_DSN` and MariaDB at
//! `HOIKE_TEST_MY_DSN`; skipped with a note when a DSN is not set, a failure
//! when `HOIKE_REQUIRE_SQL_LEASE` is. A stop between being given an epoch
//! and publishing cannot be timed from outside a process: that case is in
//! `hoike-sign/tests/signer_lease.rs`.
#![cfg(any(feature = "mirror-postgres", feature = "mirror-mariadb"))]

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

/// One signer host: its own state and bundle directories, the same CA, the
/// same lease database.
struct Host {
    dir: PathBuf,
    port: u16,
    child: Option<Child>,
}

const TTL_SECS: u64 = 15;

impl Host {
    fn new(root: &Path, name: &str, issuer_der: &[u8], crl: &[u8], lease: (&str, &str)) -> Self {
        let dir = root.join(name);
        fs::create_dir_all(dir.join("bundles")).unwrap();
        fs::write(dir.join("issuer.der"), issuer_der).unwrap();
        fs::write(dir.join("test.crl"), crl).unwrap();
        // Both hosts hold the same seal pair, and each pins it.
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
        let (backend, dsn_env) = lease;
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
chain_generations = true

[signer.lease]
backend = "{backend}"
dsn_env = "{dsn_env}"
holder = "{name}"
ttl_secs = {TTL_SECS}
margin_secs = 3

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

    fn signal(&self, signal: &str) {
        let pid = self.child.as_ref().expect("node is running").id();
        let status = Command::new("kill")
            .args([signal, &pid.to_string()])
            .status()
            .unwrap();
        assert!(status.success(), "kill {signal} {pid}");
    }

    fn state(&self, token: &str) -> serde_json::Value {
        let (status, body) = self.admin("GET", "/signer", Some(token), "");
        assert_eq!(status, 200, "{body}");
        body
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

fn wait_for(what: &str, limit: Duration, mut done: impl FnMut() -> bool) {
    let deadline = Instant::now() + limit;
    while !done() {
        assert!(Instant::now() < deadline, "timed out: {what}");
        std::thread::sleep(Duration::from_millis(200));
    }
}

fn epoch_on_disk(host: &Host) -> u64 {
    // A reader can meet the file between two generations only as one or the
    // other: it is replaced by rename.
    epoch_and_link(&host.bundle()).0
}

fn the_database_decides_who_signs(backend: &str, dsn_env: &str) {
    if std::env::var_os(dsn_env).is_none() {
        assert!(
            std::env::var_os("HOIKE_REQUIRE_SQL_LEASE").is_none(),
            "HOIKE_REQUIRE_SQL_LEASE is set but {dsn_env} is not"
        );
        eprintln!("SKIPPED: {dsn_env} is not set; no {backend} lease database to test against");
        return;
    }
    let root = tempfile::tempdir().unwrap();
    let now = now();
    // A CA of its own for every run: the lease row is per CA, and the
    // database outlives the test.
    let mut seed = [0u8; 32];
    seed[..16].copy_from_slice(
        &SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos()
            .to_be_bytes(),
    );
    seed[16..20].copy_from_slice(&std::process::id().to_be_bytes());
    seed[31] = 1;
    let issuer_key = SigningKey::from_bytes((&seed).into()).unwrap();
    let issuer_der = certificate(&issuer_key, now - 60, now + 86400);
    let crl = signed_crl(&issuer_key, &issuer_der, now);
    let lease = (backend, dsn_env);

    // The first node up takes the lease and signs.
    let mut a = Host::new(root.path(), "a", &issuer_der, &crl, lease);
    a.start();
    let (epoch, link, first) = epoch_and_link(&a.bundle());
    assert_eq!((epoch, link), (1, None));
    let a_token = a.login();
    let state = a.state(&a_token);
    assert_eq!(state["state"], "active", "{state}");
    assert_eq!(state["lease"]["held"], true, "{state}");

    // The second is configured exactly like it — nothing says "standby" —
    // and is given the first one's generation to start from.
    let mut b = Host::new(root.path(), "b", &issuer_der, &crl, lease);
    deliver(&a.bundle(), &b.bundle());
    let delivered = fs::read(b.bundle()).unwrap();
    b.start();
    assert_eq!(fs::read(b.bundle()).unwrap(), delivered, "b must not sign");
    assert!(
        b.answers_revoked(),
        "a node without the lease still answers"
    );
    let b_token = b.login();
    let state = b.state(&b_token);
    assert_eq!(state["state"], "no_lease", "{state}");
    assert_eq!(state["lease"]["held"], false, "{state}");
    assert_eq!(state["lease"]["scopes"][0]["row"]["holder"], "a", "{state}");
    let (status, body) = b.admin("POST", "/sign/all", Some(&b_token), "");
    assert_eq!(status, 409, "{body}");
    let (status, body) = b.admin("POST", "/signer/activate", Some(&b_token), "");
    assert_eq!(status, 409, "{body}");
    assert_eq!(fs::read(b.bundle()).unwrap(), delivered);

    // The holder stops: not dead, not told anything.
    a.signal("-STOP");
    let stopped = Instant::now();
    wait_for(
        "b takes the lease and signs",
        Duration::from_secs(TTL_SECS * 3),
        || epoch_on_disk(&b) == 2,
    );
    let took = stopped.elapsed();
    assert!(
        took < Duration::from_secs(TTL_SECS * 2),
        "takeover is bounded by the lease, took {took:?}"
    );
    let (_, link, second) = epoch_and_link(&b.bundle());
    assert_eq!(link, Some(first), "b follows a's generation");
    wait_for("b serves its generation", Duration::from_secs(20), || {
        b.serving_epoch(&b_token) == 2
    });
    assert_eq!(b.state(&b_token)["state"], "active");

    // It resumes, and is asked to sign before it has spoken to the database
    // again. Its own clock says no.
    a.signal("-CONT");
    let (status, body) = a.admin("POST", "/sign/all", Some(&a_token), "");
    assert_eq!(status, 409, "{body}");
    assert_eq!(epoch_on_disk(&a), 1, "the fenced node wrote nothing");
    assert_eq!(a.state(&a_token)["state"], "no_lease");

    // It follows the new holder like any other node.
    deliver(&b.bundle(), &a.bundle());
    wait_for("a follows b's generation", Duration::from_secs(30), || {
        a.serving_epoch(&a_token) == 2
    });

    // Planned handover: the holder releases, and stays out.
    let (status, body) = b.admin("POST", "/signer/release", Some(&b_token), "");
    assert_eq!(
        (status, &body["held"]),
        (200, &serde_json::json!(true)),
        "{body}"
    );
    assert_eq!(b.state(&b_token)["state"], "standby");
    let released = Instant::now();
    wait_for(
        "a takes the released lease and signs",
        Duration::from_secs(TTL_SECS * 2),
        || epoch_on_disk(&a) == 3,
    );
    let took = released.elapsed();
    assert!(
        took < Duration::from_secs(TTL_SECS),
        "a released lease does not wait out its ttl, took {took:?}"
    );
    let (_, link, _) = epoch_and_link(&a.bundle());
    assert_eq!(link, Some(second), "a follows b's generation");
    let (status, body) = b.admin("POST", "/sign/all", Some(&b_token), "");
    assert_eq!(status, 409, "{body}");

    // What an operator sees from the command line.
    let check = a
        .command()
        .args(["check", "--config", "hoike.toml", "--online"])
        .output()
        .unwrap();
    let report = String::from_utf8_lossy(&check.stdout);
    assert!(check.status.success(), "{check:?}");
    assert!(
        report.contains("holder \"a\" (live), term 3, epoch 3 (confirmed 3)"),
        "{report}"
    );
}

#[cfg(feature = "mirror-postgres")]
#[test]
fn sql_lease_two_signers_postgres() {
    the_database_decides_who_signs("postgres", "HOIKE_TEST_PG_DSN");
}

#[cfg(feature = "mirror-mariadb")]
#[test]
fn sql_lease_two_signers_mariadb() {
    the_database_decides_who_signs("mariadb", "HOIKE_TEST_MY_DSN");
}
