//! Shared by `crash_points.rs` and `power_loss.rs`: an edge node's working
//! directory, sealed bundles for it, and the checks made after a crash.
//!
//! The directory uses relative paths throughout and every subprocess runs
//! with it as the working directory, so a copy of it — or a reconstruction
//! of what a crash would have left of it — works at any location.
#![allow(dead_code)]

use base64::Engine;
use der::{Decode, Encode};
use p256::ecdsa::{SigningKey, signature::Signer};
use std::fs;
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Output, Stdio};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

pub fn now() -> u64 {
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
    let time = |seconds| {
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

/// What the node answers for the one serial the bundles carry. Generation
/// `n` answers good when `n` is odd and revoked when it is even, so the
/// answer says which generation is being served.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Served {
    Good,
    Revoked,
}

impl Served {
    pub fn of_epoch(epoch: u64) -> Served {
        if epoch % 2 == 1 {
            Served::Good
        } else {
            Served::Revoked
        }
    }
}

/// The material bundles are made from. Fixed keys, so a bundle made here
/// is accepted in any directory written by [`Material::write_static`].
pub struct Material {
    seal_key: SigningKey,
    seal_cert: Vec<u8>,
    issuer_name_der: Vec<u8>,
    issuer_key_bytes: Vec<u8>,
}

impl Material {
    pub fn new() -> Material {
        let now = now();
        let seal_key = key(7);
        let seal_cert = certificate(&seal_key, now - 60, now + 3600);
        let issuer_name_der = "CN=Durability Test CA"
            .parse::<x509_cert::name::Name>()
            .unwrap()
            .to_der()
            .unwrap();
        let issuer_key_bytes = key(1).verifying_key().to_sec1_bytes().to_vec();
        Material {
            seal_key,
            seal_cert,
            issuer_name_der,
            issuer_key_bytes,
        }
    }

    /// The files a node needs that an import never writes.
    pub fn write_static(&self, dir: &Path, port: u16) {
        fs::write(dir.join("signer.der"), &self.seal_cert).unwrap();
        fs::write(
            dir.join("hoike.toml"),
            format!(
                "[server]\nmode = 'edge'\nlisten = '127.0.0.1:{port}'\n[storage]\nbundle_dir = \
                 'bundles'\nstate_db = 'state'\nseal_signer_pins = ['signer.der']\n[[ca]]\nlabel \
                 = 'test'\n"
            ),
        )
        .unwrap();
    }

    /// A signed, sealed bundle at `epoch`; see [`Served::of_epoch`].
    pub fn bundle(&self, epoch: u64) -> Vec<u8> {
        let now = now();
        let ca = hoike_sign::CaIdentity {
            label: "test".into(),
            issuer_name_der: self.issuer_name_der.clone(),
            issuer_key_bytes: self.issuer_key_bytes.clone(),
        };
        let status = match Served::of_epoch(epoch) {
            Served::Revoked => hoike_sign::CertificateStatus::Revoked {
                revocation_time: now - 1,
                reason: None,
            },
            Served::Good => hoike_sign::CertificateStatus::Good,
        };
        let snapshot = hoike_sign::StatusSnapshot {
            entries: [(vec![42], status)].into(),
            this_update: now - 1,
            next_update: Some(now + 3600),
            ..Default::default()
        };
        let generation = hoike_sign::GenerationConfig {
            producer_id: "durability-test".into(),
            epoch,
            certid_compat: hoike_sign::CertIdCompat::Sha256Only,
            validity_secs: 3600,
            jitter_secs: 0,
            ..Default::default()
        };
        let seal_key = hoike_sign::SealKey::EcdsaP256(self.seal_key.clone());
        let seal_cert = self.seal_cert.clone();
        hoike_sign::produce_bundle::<_, hoike_sign::EcdsaSignatureBytes>(
            &ca,
            &snapshot,
            &generation,
            &mut hoike_sign::EcdsaP256Signer::new(key(1)),
            move |m| hoike_sign::create_cms_seal(m, &seal_key, &seal_cert),
            None,
        )
        .unwrap()
    }
}

/// A port for one node's server.
///
/// Asking the system for a free port and releasing it is not enough here:
/// these tests start many servers at once, and a released port is handed
/// straight to the next connection that needs a source port. Ports are
/// taken instead from below the range the system assigns from, each one
/// once per test process, starting at a point that differs by process.
pub fn free_port() -> u16 {
    use std::sync::atomic::{AtomicU16, Ordering};
    static NEXT: AtomicU16 = AtomicU16::new(0);
    loop {
        let offset = NEXT.fetch_add(1, Ordering::SeqCst) % 16_000;
        let start = (std::process::id() % 160) as u16 * 100;
        let port = 12_000 + (start + offset) % 16_000;
        if TcpListener::bind(("127.0.0.1", port)).is_ok() {
            return port;
        }
    }
}

pub fn text(output: &Output) -> String {
    format!(
        "{}{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    )
}

/// One node directory and the `hoike` subprocesses that run in it.
pub struct Node<'a> {
    pub dir: PathBuf,
    pub port: u16,
    material: &'a Material,
}

impl<'a> Node<'a> {
    /// Use `dir` as a node directory, writing the static files into it.
    pub fn at(dir: &Path, material: &'a Material) -> Node<'a> {
        let port = free_port();
        fs::create_dir_all(dir).unwrap();
        material.write_static(dir, port);
        Node {
            dir: dir.to_path_buf(),
            port,
            material,
        }
    }

    pub fn init_state(&self) {
        let out = self.hoike(&["init-state", "--config", "hoike.toml"], &[]);
        assert!(out.status.success(), "init-state: {}", text(&out));
    }

    pub fn hoike(&self, args: &[&str], env: &[(&str, &str)]) -> Output {
        self.command(args, env).output().unwrap()
    }

    pub fn command(&self, args: &[&str], env: &[(&str, &str)]) -> Command {
        let mut command = Command::new(env!("CARGO_BIN_EXE_hoike"));
        command
            .current_dir(&self.dir)
            .args(args)
            .env("RUST_LOG", "error")
            .env_remove("HOIKE_CRASH_AT")
            .env_remove("HOIKE_CRASH_TRACE");
        for (name, value) in env {
            command.env(name, value);
        }
        command
    }

    /// The bundle for `epoch`, written beside the node once: a retry must
    /// present the same bytes, since a different bundle at the same epoch
    /// is a fork and is refused.
    pub fn incoming(&self, epoch: u64) -> String {
        let name = format!("incoming-{epoch}.ahu");
        if !self.dir.join(&name).exists() {
            fs::write(self.dir.join(&name), self.material.bundle(epoch)).unwrap();
        }
        name
    }

    pub fn import_args(bundle: &str) -> [&str; 7] {
        [
            "import",
            "--bundle",
            bundle,
            "--ca",
            "test",
            "--config",
            "hoike.toml",
        ]
    }

    pub fn import(&self, epoch: u64, env: &[(&str, &str)]) -> Output {
        let bundle = self.incoming(epoch);
        self.hoike(&Self::import_args(&bundle), env)
    }

    /// The highest epoch the state file records, if the file is readable.
    pub fn high_water(&self) -> Option<u64> {
        let raw = fs::read_to_string(self.dir.join("state/state.json")).ok()?;
        let value: serde_json::Value = serde_json::from_str(&raw).ok()?;
        value["high_water_marks"]
            .as_object()?
            .values()
            .filter_map(|v| v.as_u64())
            .max()
    }

    /// Start the server and ask it for the serial. `Err` carries the reason
    /// the node did not start or did not answer.
    pub fn served(&self) -> Result<Served, String> {
        let mut child = self
            .command(&["serve", "--config", "hoike.toml"], &[])
            .stdout(Stdio::null())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        let result = self.ask(&mut child);
        let _ = child.kill();
        let output = child.wait_with_output().unwrap();
        result.map_err(|e| format!("{e}: {}", String::from_utf8_lossy(&output.stderr)))
    }

    /// Ask until the server answers, exits, or thirty seconds pass.
    ///
    /// The question itself is the readiness check. A separate "is the port
    /// open" probe was tried first and, about once in a hundred server
    /// starts, reported a server ready whose first request was then
    /// refused. An answer is never asked for twice: only the absence of one
    /// is waited out.
    fn ask(&self, child: &mut Child) -> Result<Served, String> {
        let b64 = base64::engine::general_purpose::STANDARD;
        let url = format!("http://127.0.0.1:{}", self.port);
        let name = b64.encode(&self.material.issuer_name_der);
        let key = b64.encode(&self.material.issuer_key_bytes);
        let deadline = Instant::now() + Duration::from_secs(30);
        loop {
            if let Some(status) = child.try_wait().unwrap() {
                return Err(format!("the server exited before answering ({status})"));
            }
            if TcpStream::connect_timeout(
                &SocketAddr::from(([127, 0, 0, 1], self.port)),
                Duration::from_millis(200),
            )
            .is_ok()
            {
                let out = self.hoike(
                    &[
                        "query",
                        "--url",
                        &url,
                        "--serial",
                        "2a",
                        "--issuer-name-b64",
                        &name,
                        "--issuer-key-b64",
                        &key,
                    ],
                    &[],
                );
                let answer = text(&out);
                if answer.contains("Status: GOOD") {
                    return Ok(Served::Good);
                } else if answer.contains("Status: REVOKED") {
                    return Ok(Served::Revoked);
                } else if !answer.contains("Connection refused") {
                    return Err(format!("no usable answer: {answer}"));
                }
            }
            if Instant::now() > deadline {
                return Err("the server did not answer in thirty seconds".into());
            }
            std::thread::sleep(Duration::from_millis(20));
        }
    }

    /// Temporary files left anywhere under the node.
    pub fn temporaries(&self) -> Vec<PathBuf> {
        let mut found = Vec::new();
        let mut stack = vec![self.dir.clone()];
        while let Some(dir) = stack.pop() {
            for entry in fs::read_dir(&dir).unwrap().flatten() {
                let path = entry.path();
                if path.is_dir() {
                    stack.push(path);
                } else if path.extension().is_some_and(|e| e == "tmp") {
                    found.push(path);
                }
            }
        }
        found
    }

    /// Snapshot files under `state/generations`.
    pub fn snapshots(&self) -> Vec<PathBuf> {
        fs::read_dir(self.dir.join("state/generations"))
            .map(|entries| entries.flatten().map(|e| e.path()).collect())
            .unwrap_or_default()
    }
}

/// The checks every crash state must pass, whatever produced it.
///
/// `old` is the generation installed before the interrupted import and
/// `new` the one being imported. Returns the epoch the node ended up at.
///
/// `new_is_in_place` says the new bundle already sits at the configured
/// path, as when a server is admitting a delivered bundle.
///
/// - the node starts without repair and serves `old` or `new`, whole;
/// - what it serves agrees with the state file's high-water mark;
/// - an import of `old` is refused once `new` is recorded;
/// - importing `new` again succeeds, the node then serves `new`, and no
///   temporary file or unreferenced snapshot is left.
pub fn check_recovery(
    node: &Node,
    old: Option<u64>,
    new: u64,
    new_is_in_place: bool,
    context: &str,
) -> Option<u64> {
    let high_water = node.high_water();
    let recorded = match high_water {
        Some(epoch) if epoch == new => Some(new),
        epoch if epoch == old => old,
        other => panic!("{context}: the state file records {other:?}, not {old:?} or {new}"),
    };
    match recorded {
        Some(epoch) => {
            let served = node
                .served()
                .unwrap_or_else(|e| panic!("{context}: the node did not recover: {e}"));
            // With `new` already at the configured path, a node that had
            // only recorded `old` admits `new` as it starts.
            let expected = if new_is_in_place { new } else { epoch };
            assert_eq!(
                served,
                Served::of_epoch(expected),
                "{context}: the state file records epoch {epoch}"
            );
        }
        // Nothing was ever installed: the node has nothing to serve, and
        // must say so rather than start empty.
        None => assert!(node.served().is_err(), "{context}: served without a bundle"),
    }
    if let (Some(old), Some(epoch)) = (old, recorded) {
        if epoch == new {
            let out = node.import(old, &[]);
            assert!(
                !out.status.success(),
                "{context}: epoch {old} was accepted after epoch {new} was recorded"
            );
            assert_eq!(node.high_water(), Some(new), "{context}");
        }
    }

    let out = node.import(new, &[]);
    assert!(
        out.status.success(),
        "{context}: importing epoch {new} again failed: {}",
        text(&out)
    );
    assert_eq!(node.high_water(), Some(new), "{context}");
    let served = node
        .served()
        .unwrap_or_else(|e| panic!("{context}: the node did not start after the retry: {e}"));
    assert_eq!(served, Served::of_epoch(new), "{context}: after the retry");
    let temporaries = node.temporaries();
    assert!(
        temporaries.is_empty(),
        "{context}: temporary files were left behind: {temporaries:?}"
    );
    let snapshots = node.snapshots();
    assert_eq!(
        snapshots.len(),
        1,
        "{context}: unreferenced snapshots were left behind: {snapshots:?}"
    );
    recorded
}
