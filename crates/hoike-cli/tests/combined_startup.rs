// SPDX-License-Identifier: GPL-3.0-or-later
//! C18 — a combined node does not stop answering OCSP because its first
//! signing pass failed.
//!
//! `hoike serve` runs one signing pass before it loads bundles. On a pure
//! signer a failure there is fatal: it has nothing else to do. A combined
//! node also serves, and after a restart it normally has a valid generation
//! on disk. These tests restart a combined node with its revocation source
//! gone and require it to keep answering from that generation; the same
//! state as a signer must still exit, and a combined node with nothing to
//! serve must still exit.

use der::{Decode, Encode};
use p256::ecdsa::{SigningKey, signature::Signer};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Output, Stdio};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use std::{fs, io::Read};

fn now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs()
}

fn key(seed: u8) -> SigningKey {
    SigningKey::from_bytes((&[seed; 32]).into()).unwrap()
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

struct Fixture {
    dir: tempfile::TempDir,
    port: u16,
}

impl Fixture {
    /// A state directory, an issuer certificate and a fresh CRL. No bundle.
    fn new() -> Self {
        let dir = tempfile::tempdir().unwrap();
        let now = now();
        let issuer_key = key(0x21);
        let issuer_der = certificate(&issuer_key, now - 60, now + 86400);
        fs::write(dir.path().join("issuer.der"), &issuer_der).unwrap();
        fs::write(
            dir.path().join("test.crl"),
            signed_crl(&issuer_key, &issuer_der, now),
        )
        .unwrap();
        fs::create_dir_all(dir.path().join("bundles")).unwrap();
        // Reserve an ephemeral port so failures are attributed correctly.
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        drop(listener);
        let fixture = Self { dir, port };
        let init = fixture.hoike(&["init-state", "--config", &fixture.config("combined")]);
        assert!(init.status.success(), "{init:?}");
        fixture
    }

    /// Write the configuration for `mode` and return its file name. Only the
    /// mode differs between the files, so both name the same state.
    fn config(&self, mode: &str) -> String {
        let name = format!("{mode}.toml");
        let dir = self.dir.path().display();
        fs::write(
            self.dir.path().join(&name),
            format!(
                r#"
[server]
mode = "{mode}"
listen = "127.0.0.1:{port}"

[storage]
bundle_dir = "{dir}/bundles"
state_db = "{dir}/state"
allow_unauthenticated_bundles = true

[[ca]]
label = "test"

[ca.source]
type = "crl"
path = "{dir}/test.crl"
issuer_cert = "{dir}/issuer.der"

[ca.signing_key]
type = "demo"
"#,
                port = self.port,
            ),
        )
        .unwrap();
        name
    }

    fn path(&self, name: &str) -> PathBuf {
        self.dir.path().join(name)
    }

    fn hoike(&self, args: &[&str]) -> Output {
        Command::new(env!("CARGO_BIN_EXE_hoike"))
            .current_dir(self.dir.path())
            .args(args)
            .env("RUST_LOG", "error")
            .output()
            .unwrap()
    }

    fn spawn_serve(&self, mode: &str) -> Child {
        let config = self.config(mode);
        Command::new(env!("CARGO_BIN_EXE_hoike"))
            .current_dir(self.dir.path())
            .args(["serve", "--config", &config])
            .env("RUST_LOG", "error")
            .stdout(Stdio::null())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap()
    }

    fn is_listening(&self) -> bool {
        TcpStream::connect_timeout(
            &SocketAddr::from(([127, 0, 0, 1], self.port)),
            Duration::from_millis(200),
        )
        .is_ok()
    }

    fn wait_listening(&self, child: &mut Child) {
        let deadline = Instant::now() + Duration::from_secs(30);
        loop {
            if let Some(status) = child.try_wait().unwrap() {
                panic!(
                    "server exited before listening: {status}\n{}",
                    drain_stderr(child)
                );
            }
            if self.is_listening() {
                return;
            }
            assert!(Instant::now() < deadline, "server did not start listening");
            std::thread::sleep(Duration::from_millis(100));
        }
    }

    /// Ask the running node about the serial the CRL revokes.
    fn query(&self) -> Output {
        self.hoike(&[
            "query",
            "--url",
            &format!("http://127.0.0.1:{}", self.port),
            "--serial",
            "2a",
            "--issuer",
            "issuer.der",
        ])
    }

    /// Run a combined node once so a generation is on disk, then stop it.
    fn produce_one_generation(&self) {
        let mut child = self.spawn_serve("combined");
        self.wait_listening(&mut child);
        let answer = self.query();
        stop(child);
        assert!(
            text(&answer).contains("Status: REVOKED"),
            "{}",
            text(&answer)
        );
        assert_eq!(bundle_files(&self.path("bundles")).len(), 1);
    }
}

fn text(output: &Output) -> String {
    format!(
        "{}{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    )
}

fn drain_stderr(child: &mut Child) -> String {
    let mut err = String::new();
    if let Some(mut pipe) = child.stderr.take() {
        let _ = pipe.read_to_string(&mut err);
    }
    err
}

/// Stop a node this test started and return what it wrote to stderr.
fn stop(mut child: Child) -> String {
    let _ = child.kill();
    let _ = child.wait();
    drain_stderr(&mut child)
}

/// Wait for a node that is expected to exit on its own.
fn wait_exit(mut child: Child) -> (std::process::ExitStatus, String) {
    let deadline = Instant::now() + Duration::from_secs(30);
    loop {
        if let Some(status) = child.try_wait().unwrap() {
            return (status, drain_stderr(&mut child));
        }
        if Instant::now() >= deadline {
            let err = stop(child);
            panic!("node was expected to exit but kept running:\n{err}");
        }
        std::thread::sleep(Duration::from_millis(100));
    }
}

fn bundle_files(dir: &Path) -> Vec<PathBuf> {
    let mut files: Vec<PathBuf> = fs::read_dir(dir)
        .unwrap()
        .map(|entry| entry.unwrap().path())
        .filter(|path| path.extension().is_some_and(|ext| ext == "ahu"))
        .collect();
    files.sort();
    files
}

/// The revocation source is gone at restart. The generation on disk is still
/// inside its window, so the node must listen and answer from it, and must
/// say on stderr that signing failed.
#[test]
fn combined_node_keeps_serving_when_the_first_pass_fails() {
    let f = Fixture::new();
    f.produce_one_generation();
    let bundle = bundle_files(&f.path("bundles")).remove(0);
    let before = fs::read(&bundle).unwrap();

    fs::remove_file(f.path("test.crl")).unwrap();

    let mut child = f.spawn_serve("combined");
    f.wait_listening(&mut child);
    let answer = f.query();
    let err = stop(child);

    assert!(answer.status.success(), "{}", text(&answer));
    assert!(
        text(&answer).contains("Status: REVOKED"),
        "{}",
        text(&answer)
    );
    assert!(err.contains("Initial signer pass failed"), "{err}");
    assert!(err.contains("Continuing in combined mode"), "{err}");
    assert_eq!(
        fs::read(&bundle).unwrap(),
        before,
        "a failed pass must not touch the generation being served"
    );
}

/// A signer exists to produce bundles. The same failure still stops it.
#[test]
fn signer_still_exits_when_the_first_pass_fails() {
    let f = Fixture::new();
    f.produce_one_generation();
    fs::remove_file(f.path("test.crl")).unwrap();

    let (status, err) = wait_exit(f.spawn_serve("signer"));

    assert!(!status.success(), "{err}");
    assert!(err.contains("Initial signer pass failed"), "{err}");
    assert!(!err.contains("Continuing in combined mode"), "{err}");
    assert!(!f.is_listening(), "a failed signer must not be listening");
}

/// Continuing is only useful with something to serve. A combined node whose
/// first pass fails and which has no generation on disk still exits, and
/// names both problems.
#[test]
fn combined_node_with_nothing_to_serve_still_exits() {
    let f = Fixture::new();
    fs::remove_file(f.path("test.crl")).unwrap();

    let (status, err) = wait_exit(f.spawn_serve("combined"));

    assert!(!status.success(), "{err}");
    assert!(err.contains("Initial signer pass failed"), "{err}");
    assert!(
        !f.is_listening(),
        "a node with no bundle must not be listening"
    );
}
