//! The CRL-by-URL source against an HTTP server in this process.
//!
//! Every CRL here is signed now, with a validity window around now, by a CA
//! made for the test. The server is a thread on a loopback socket whose
//! behaviour each test sets; it records the requests it saw.

use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use hoike_sign::crl_fetch::{CrlFetchSettings, CrlUrlSource};
use hoike_sign::source::unix_now;
use hoike_sign::{CertificateStatus, RevocationSource};

mod crl_support;
use crl_support::{Ca, ca, crl, impostor_ca, pem};

// ── The server ──────────────────────────────────────────────────────

#[derive(Clone)]
enum Behaviour {
    /// 200 with an ETag, or 304 when the request's If-None-Match matches.
    Serve {
        body: Vec<u8>,
        etag: &'static str,
    },
    /// 200 with no Content-Length; the body ends when the connection closes.
    Stream {
        body: Vec<u8>,
    },
    Status(u16),
    Redirect(String),
    /// The same, this long after the request.
    RedirectAfter(Duration, String),
    /// Read the request and send nothing for this long.
    Stall(Duration),
}

struct Server {
    port: u16,
    behaviour: Arc<Mutex<Behaviour>>,
    /// The request head of every request, lowercased.
    requests: Arc<Mutex<Vec<String>>>,
}

impl Server {
    fn start(behaviour: Behaviour) -> Server {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let behaviour = Arc::new(Mutex::new(behaviour));
        let requests = Arc::new(Mutex::new(Vec::new()));
        let (shared, seen) = (behaviour.clone(), requests.clone());
        std::thread::spawn(move || {
            for stream in listener.incoming().flatten() {
                let behaviour = shared.lock().unwrap().clone();
                let seen = seen.clone();
                std::thread::spawn(move || serve(stream, behaviour, &seen));
            }
        });
        Server {
            port,
            behaviour,
            requests,
        }
    }

    fn set(&self, behaviour: Behaviour) {
        *self.behaviour.lock().unwrap() = behaviour;
    }

    fn url(&self) -> String {
        format!("http://127.0.0.1:{}/ca.crl", self.port)
    }

    fn requests(&self) -> Vec<String> {
        self.requests.lock().unwrap().clone()
    }
}

fn serve(mut stream: TcpStream, behaviour: Behaviour, seen: &Mutex<Vec<String>>) {
    let mut head = Vec::new();
    let mut byte = [0u8; 1];
    while !head.ends_with(b"\r\n\r\n") {
        match stream.read(&mut byte) {
            Ok(1) => head.push(byte[0]),
            _ => return,
        }
    }
    let head = String::from_utf8_lossy(&head).to_lowercase();
    seen.lock().unwrap().push(head.clone());
    let reply = |stream: &mut TcpStream, status: &str, headers: &str, body: &[u8]| {
        let _ = write!(
            stream,
            "HTTP/1.1 {status}\r\n{headers}Content-Length: {}\r\nConnection: close\r\n\r\n",
            body.len()
        );
        let _ = stream.write_all(body);
    };
    match behaviour {
        Behaviour::Serve { body, etag } => {
            if head.contains(&format!("if-none-match: {etag}")) {
                let _ = write!(
                    stream,
                    "HTTP/1.1 304 Not Modified\r\nETag: {etag}\r\nConnection: close\r\n\r\n"
                );
            } else {
                reply(&mut stream, "200 OK", &format!("ETag: {etag}\r\n"), &body);
            }
        }
        Behaviour::Stream { body } => {
            let _ = write!(stream, "HTTP/1.1 200 OK\r\nConnection: close\r\n\r\n");
            let _ = stream.write_all(&body);
        }
        Behaviour::Status(code) => reply(&mut stream, &format!("{code} Test"), "", b""),
        Behaviour::Redirect(location) => reply(
            &mut stream,
            "302 Found",
            &format!("Location: {location}\r\n"),
            b"",
        ),
        Behaviour::RedirectAfter(wait, location) => {
            std::thread::sleep(wait);
            reply(
                &mut stream,
                "302 Found",
                &format!("Location: {location}\r\n"),
                b"",
            );
        }
        Behaviour::Stall(time) => std::thread::sleep(time),
    }
}

/// A loopback port with nothing listening on it.
fn closed_port_url() -> String {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    drop(listener);
    format!("http://127.0.0.1:{port}/ca.crl")
}

// ── Helpers ─────────────────────────────────────────────────────────

fn settings(ca: &Ca, url: String, cache_dir: &Path) -> CrlFetchSettings {
    CrlFetchSettings {
        label: "fetch".into(),
        url,
        issuer_cert: ca.cert_der.clone(),
        cache_dir: Some(cache_dir.to_path_buf()),
        timeout: Duration::from_secs(5),
        // Every snapshot in a test is a fetch attempt.
        min_interval: Duration::ZERO,
        max_bytes: 64 * 1024,
        tls_roots: None,
        ldap: Default::default(),
    }
}

fn revoked(source: &CrlUrlSource, ca: &Ca) -> Vec<u8> {
    source
        .snapshot(&ca.identity)
        .unwrap()
        .entries
        .into_iter()
        .map(|(serial, status)| {
            assert!(matches!(status, CertificateStatus::Revoked { .. }));
            assert_eq!(serial.len(), 1);
            serial[0]
        })
        .collect()
}

fn count(source: &CrlUrlSource, result: &str) -> u64 {
    source.status().counts[result]
}

fn cache_files(dir: &Path) -> Vec<PathBuf> {
    std::fs::read_dir(dir)
        .map(|entries| entries.flatten().map(|e| e.path()).collect())
        .unwrap_or_default()
}

// ── Tests ───────────────────────────────────────────────────────────

/// 200, then 304 for the same CRL, then a newer CRL replaces it.
#[test]
fn fetches_revalidates_and_takes_a_newer_crl() {
    let ca = ca();
    let dir = tempfile::tempdir().unwrap();
    let server = Server::start(Behaviour::Serve {
        body: crl(&ca, 1, &[0x0a], 10, 3600),
        etag: "\"one\"",
    });
    let source = CrlUrlSource::new(settings(&ca, server.url(), dir.path())).unwrap();
    assert_eq!(count(&source, "fetched"), 0);

    assert_eq!(revoked(&source, &ca), [0x0a]);
    assert_eq!(count(&source, "fetched"), 1);
    assert!(!server.requests()[0].contains("if-none-match"));

    assert_eq!(revoked(&source, &ca), [0x0a]);
    assert_eq!(count(&source, "not_modified"), 1);
    assert!(server.requests()[1].contains("if-none-match: \"one\""));

    server.set(Behaviour::Serve {
        body: crl(&ca, 2, &[0x0a, 0x0b], 5, 3600),
        etag: "\"two\"",
    });
    assert_eq!(revoked(&source, &ca), [0x0a, 0x0b]);
    assert_eq!(count(&source, "fetched"), 2);

    let status = source.status();
    assert_eq!(status.last_result, Some("fetched"));
    assert_eq!(status.cached_crl_number.as_deref(), Some("02"));
    assert!(status.cached_next_update.unwrap() > unix_now().unwrap());
    assert!(status.last_error.is_none());
    assert_eq!(cache_files(dir.path()).len(), 2);
}

/// The CRL host is down: a cached CRL that is still valid is used, by this
/// process and by the next one; once it has expired the pass fails.
#[test]
fn a_down_host_costs_nothing_until_the_cached_crl_expires() {
    let ca = ca();
    let dir = tempfile::tempdir().unwrap();
    let server = Server::start(Behaviour::Serve {
        body: crl(&ca, 1, &[0x0a], 10, 3),
        etag: "\"one\"",
    });
    let source = CrlUrlSource::new(settings(&ca, server.url(), dir.path())).unwrap();
    assert_eq!(revoked(&source, &ca), [0x0a]);

    server.set(Behaviour::Status(503));
    assert_eq!(revoked(&source, &ca), [0x0a]);
    assert_eq!(count(&source, "error"), 1);
    assert!(source.status().last_error.unwrap().contains("503"));

    // A restarted signer, with the host unreachable, starts from the cache.
    let restarted = CrlUrlSource::new(settings(&ca, closed_port_url(), dir.path())).unwrap();
    assert_eq!(restarted.status().cached_crl_number.as_deref(), Some("01"));
    assert_eq!(revoked(&restarted, &ca), [0x0a]);
    assert_eq!(count(&restarted, "error"), 1);

    std::thread::sleep(Duration::from_secs(4));
    let err = restarted.snapshot(&ca.identity).unwrap_err().to_string();
    assert!(err.contains("expired"), "{err}");
}

#[test]
fn without_a_cache_a_failed_fetch_fails_the_pass() {
    let ca = ca();
    let dir = tempfile::tempdir().unwrap();
    let source = CrlUrlSource::new(settings(&ca, closed_port_url(), dir.path())).unwrap();
    let err = source.snapshot(&ca.identity).unwrap_err().to_string();
    assert!(err.contains("no cached CRL"), "{err}");
    assert_eq!(count(&source, "error"), 1);
    assert!(cache_files(dir.path()).is_empty());
}

/// A CRL that is validly signed and current, but older than the one already
/// held, is refused: replaying it must not un-revoke serial 0B.
#[test]
fn a_replayed_older_crl_is_refused() {
    let ca = ca();
    let dir = tempfile::tempdir().unwrap();
    let server = Server::start(Behaviour::Serve {
        body: crl(&ca, 5, &[0x0a, 0x0b], 10, 3600),
        etag: "\"five\"",
    });
    let source = CrlUrlSource::new(settings(&ca, server.url(), dir.path())).unwrap();
    assert_eq!(revoked(&source, &ca), [0x0a, 0x0b]);

    server.set(Behaviour::Serve {
        body: crl(&ca, 4, &[0x0a], 600, 3600),
        etag: "\"four\"",
    });
    assert_eq!(revoked(&source, &ca), [0x0a, 0x0b]);
    assert_eq!(count(&source, "replayed"), 1);
    assert_eq!(source.status().cached_crl_number.as_deref(), Some("05"));

    // The same after a restart: the refusal rests on the cache on disk.
    let restarted = CrlUrlSource::new(settings(&ca, server.url(), dir.path())).unwrap();
    assert_eq!(revoked(&restarted, &ca), [0x0a, 0x0b]);
    assert_eq!(count(&restarted, "replayed"), 1);
}

/// A CRL that does not verify is never cached, with or without a cache.
#[test]
fn a_crl_that_does_not_authenticate_is_never_cached() {
    let ca = ca();
    let dir = tempfile::tempdir().unwrap();
    let mut forged = crl(&ca, 9, &[], 10, 3600);
    let last = forged.len() - 1;
    forged[last] ^= 0x01;
    let server = Server::start(Behaviour::Serve {
        body: forged.clone(),
        etag: "\"forged\"",
    });
    let source = CrlUrlSource::new(settings(&ca, server.url(), dir.path())).unwrap();
    let err = source.snapshot(&ca.identity).unwrap_err().to_string();
    assert!(err.contains("refused"), "{err}");
    assert_eq!(count(&source, "rejected"), 1);
    assert!(cache_files(dir.path()).is_empty());

    // An expired CRL and one that is not a CRL are refused the same way.
    for body in [
        crl(&ca, 9, &[], 7200, 0),
        b"<html>not a CRL</html>".to_vec(),
    ] {
        server.set(Behaviour::Serve {
            body,
            etag: "\"bad\"",
        });
        assert!(source.snapshot(&ca.identity).is_err());
        assert!(cache_files(dir.path()).is_empty());
    }

    // With a good CRL cached, the forged one changes nothing.
    server.set(Behaviour::Serve {
        body: crl(&ca, 1, &[0x0a], 10, 3600),
        etag: "\"one\"",
    });
    assert_eq!(revoked(&source, &ca), [0x0a]);
    server.set(Behaviour::Serve {
        body: forged,
        etag: "\"forged\"",
    });
    assert_eq!(revoked(&source, &ca), [0x0a]);
    assert_eq!(source.status().cached_crl_number.as_deref(), Some("01"));
    assert_eq!(source.status().last_result, Some("rejected"));
}

#[test]
fn a_pem_crl_is_accepted() {
    let ca = ca();
    let dir = tempfile::tempdir().unwrap();
    let server = Server::start(Behaviour::Serve {
        body: pem(&crl(&ca, 1, &[0x0c], 10, 3600)),
        etag: "\"pem\"",
    });
    let source = CrlUrlSource::new(settings(&ca, server.url(), dir.path())).unwrap();
    assert_eq!(revoked(&source, &ca), [0x0c]);
}

/// The size cap holds whether or not the server declares a length.
#[test]
fn an_oversized_body_is_refused() {
    let ca = ca();
    let dir = tempfile::tempdir().unwrap();
    let big = vec![0x30; 200 * 1024];
    let server = Server::start(Behaviour::Serve {
        body: big.clone(),
        etag: "\"big\"",
    });
    let source = CrlUrlSource::new(settings(&ca, server.url(), dir.path())).unwrap();
    let err = source.snapshot(&ca.identity).unwrap_err().to_string();
    assert!(err.contains("limit"), "{err}");

    server.set(Behaviour::Stream { body: big });
    let err = source.snapshot(&ca.identity).unwrap_err().to_string();
    assert!(err.contains("limit"), "{err}");
    assert_eq!(count(&source, "error"), 2);
    assert!(cache_files(dir.path()).is_empty());
}

#[test]
fn a_server_that_never_answers_times_out() {
    let ca = ca();
    let dir = tempfile::tempdir().unwrap();
    let server = Server::start(Behaviour::Stall(Duration::from_secs(20)));
    let mut settings = settings(&ca, server.url(), dir.path());
    settings.timeout = Duration::from_secs(1);
    let source = CrlUrlSource::new(settings).unwrap();
    let started = Instant::now();
    assert!(source.snapshot(&ca.identity).is_err());
    assert!(
        started.elapsed() < Duration::from_secs(8),
        "took {:?}",
        started.elapsed()
    );
    assert_eq!(count(&source, "error"), 1);
}

/// A redirect is followed; a redirect loop stops after three.
#[test]
fn redirects_are_followed_a_bounded_number_of_times() {
    let ca = ca();
    let dir = tempfile::tempdir().unwrap();
    let target = Server::start(Behaviour::Serve {
        body: crl(&ca, 1, &[0x0d], 10, 3600),
        etag: "\"one\"",
    });
    let front = Server::start(Behaviour::Redirect(target.url()));
    let source = CrlUrlSource::new(settings(&ca, front.url(), dir.path())).unwrap();
    assert_eq!(revoked(&source, &ca), [0x0d]);

    let dir = tempfile::tempdir().unwrap();
    let looping = Server::start(Behaviour::Redirect("/again".into()));
    let source = CrlUrlSource::new(settings(&ca, looping.url(), dir.path())).unwrap();
    let err = source.snapshot(&ca.identity).unwrap_err().to_string();
    assert!(err.contains("redirects"), "{err}");
    assert_eq!(looping.requests().len(), 4);

    let dir = tempfile::tempdir().unwrap();
    let elsewhere = Server::start(Behaviour::Redirect("file:///etc/passwd".into()));
    let source = CrlUrlSource::new(settings(&ca, elsewhere.url(), dir.path())).unwrap();
    let err = source.snapshot(&ca.identity).unwrap_err().to_string();
    assert!(err.contains("refused a redirect"), "{err}");
}

/// `fetch_timeout_secs` is the time for the fetch, not for each host a
/// redirect leads through.
#[test]
fn the_timeout_covers_the_whole_redirect_chain() {
    let ca = ca();
    let dir = tempfile::tempdir().unwrap();
    let last = Server::start(Behaviour::Serve {
        body: crl(&ca, 1, &[0x0a], 10, 3600),
        etag: "\"one\"",
    });
    let wait = Duration::from_millis(1300);
    let second = Server::start(Behaviour::RedirectAfter(wait, last.url()));
    let first = Server::start(Behaviour::RedirectAfter(wait, second.url()));
    let source = CrlUrlSource::new(CrlFetchSettings {
        timeout: Duration::from_secs(2),
        ..settings(&ca, first.url(), dir.path())
    })
    .unwrap();
    let started = Instant::now();
    let err = source.snapshot(&ca.identity).unwrap_err().to_string();
    assert!(
        err.contains("timed out") || err.contains("timeout"),
        "{err}"
    );
    assert!(started.elapsed() < Duration::from_millis(2600));
    assert!(last.requests().is_empty());
}

/// A cache whose two files disagree (a crash between the two writes) counts
/// as no cache: the next request is unconditional and replaces both.
#[test]
fn a_torn_cache_is_ignored_and_replaced() {
    let ca = ca();
    let dir = tempfile::tempdir().unwrap();
    let server = Server::start(Behaviour::Serve {
        body: crl(&ca, 1, &[0x0a], 10, 3600),
        etag: "\"one\"",
    });
    let source = CrlUrlSource::new(settings(&ca, server.url(), dir.path())).unwrap();
    assert_eq!(revoked(&source, &ca), [0x0a]);
    drop(source);

    // The CRL file was replaced; the sidecar still describes the old one.
    std::fs::write(
        dir.path().join("fetch.crl"),
        crl(&ca, 2, &[0x0a, 0x0b], 5, 3600),
    )
    .unwrap();
    let source = CrlUrlSource::new(settings(&ca, server.url(), dir.path())).unwrap();
    assert!(source.status().cached_crl_number.is_none());
    assert_eq!(revoked(&source, &ca), [0x0a]);
    assert!(!server.requests().last().unwrap().contains("if-none-match"));
    assert_eq!(source.status().cached_crl_number.as_deref(), Some("01"));
}

/// A cached CRL is a floor for what is fetched only if it is this issuer's.
/// After the CA is re-keyed under the same label its CRL numbers start again;
/// the cache left by the old key authenticates nothing and must not make the
/// new CA's CRLs "older".
#[test]
fn a_cache_from_another_issuer_key_is_not_a_replay_floor() {
    let (old, new) = (impostor_ca(), ca());
    let dir = tempfile::tempdir().unwrap();
    let server = Server::start(Behaviour::Serve {
        body: crl(&old, 9, &[0x0a], 10, 3600),
        etag: "\"old-nine\"",
    });
    let source = CrlUrlSource::new(settings(&old, server.url(), dir.path())).unwrap();
    assert_eq!(revoked(&source, &old), [0x0a]);
    drop(source);

    server.set(Behaviour::Serve {
        body: crl(&new, 1, &[0x0b], 10, 3600),
        etag: "\"new-one\"",
    });
    let source = CrlUrlSource::new(settings(&new, server.url(), dir.path())).unwrap();
    assert_eq!(revoked(&source, &new), [0x0b]);
    assert_eq!(count(&source, "replayed"), 0);
    assert_eq!(source.status().cached_crl_number.as_deref(), Some("01"));
    // The discarded cache's validators were not sent either.
    assert!(!server.requests().last().unwrap().contains("if-none-match"));

    // An expired CRL of this issuer is still a floor: expiry is not a
    // reason to take an older one.
    let dir = tempfile::tempdir().unwrap();
    let server = Server::start(Behaviour::Serve {
        body: crl(&new, 5, &[0x0a, 0x0b], 10, 2),
        etag: "\"five\"",
    });
    let source = CrlUrlSource::new(settings(&new, server.url(), dir.path())).unwrap();
    assert_eq!(revoked(&source, &new), [0x0a, 0x0b]);
    drop(source);
    std::thread::sleep(Duration::from_secs(3));
    server.set(Behaviour::Serve {
        body: crl(&new, 4, &[0x0a], 600, 3600),
        etag: "\"four\"",
    });
    let source = CrlUrlSource::new(settings(&new, server.url(), dir.path())).unwrap();
    let refused = source.snapshot(&new.identity).unwrap_err().to_string();
    assert_eq!(count(&source, "replayed"), 1, "{refused}");
    assert!(
        source
            .status()
            .last_error
            .unwrap()
            .contains("cRLNumber 04 < 05")
    );
}

/// The exit criterion: a signer configured with only a CRL URL produces a
/// generation, and keeps doing so while the CRL host is down.
#[test]
fn a_signer_with_only_a_crl_url_produces_generations() {
    use p256::pkcs8::EncodePrivateKey;
    let ca = ca();
    let dir = tempfile::tempdir().unwrap();
    let server = Server::start(Behaviour::Serve {
        body: crl(&ca, 1, &[0x0a, 0x0b], 10, 3600),
        etag: "\"one\"",
    });
    let path = |name: &str| dir.path().join(name);
    std::fs::write(path("ca.der"), &ca.cert_der).unwrap();
    std::fs::write(path("ca.p8"), ca.key.to_pkcs8_der().unwrap().as_bytes()).unwrap();
    let seal_key = p256::ecdsa::SigningKey::from_bytes((&[0x5e; 32]).into()).unwrap();
    std::fs::write(path("seal.p8"), seal_key.to_pkcs8_der().unwrap().as_bytes()).unwrap();
    std::fs::write(
        path("seal.der"),
        hoike_sign::generate_seal_cert(&seal_key).unwrap(),
    )
    .unwrap();
    std::fs::write(
        path("hoike.toml"),
        format!(
            r#"
[server]
mode = "signer"
[storage]
bundle_dir = "{dir}/bundles"
state_db = "{dir}/state"
seal_signer_pins = ["{dir}/seal.der"]
[[ca]]
label = "only-url"
bundle_file = "{dir}/only-url.ahu"
sig_alg = "ecdsa-p256"
seal_key = "{dir}/seal.p8"
seal_cert = "{dir}/seal.der"
[ca.source]
type = "crl"
url = "{url}"
issuer_cert = "{dir}/ca.der"
fetch_timeout_secs = 5
[ca.signing_key]
type = "file"
path = "{dir}/ca.p8"
"#,
            dir = dir.path().display(),
            url = server.url(),
        ),
    )
    .unwrap();
    let config = hoike_core::Config::from_file(&path("hoike.toml")).unwrap();
    hoike_core::StateStore::initialize(&config.storage.state_db.join("state.json")).unwrap();
    let sources = hoike_sign::orchestrate::create_persistent_sources(&config).unwrap();

    let signed = hoike_sign::sign_and_write_scope(&config, &sources, &config.ca[0]).unwrap();
    assert_eq!(signed.entry_count, 2);
    assert!(path("state/crl-cache/only-url.crl").exists());
    assert!(path("state/crl-cache/only-url.json").exists());
    assert_eq!(
        hoike_sign::orchestrate::revoked_serials_for_scope(&config.ca[0], &sources)
            .unwrap()
            .len(),
        2
    );

    server.set(Behaviour::Status(500));
    let again = hoike_sign::sign_and_write_scope(&config, &sources, &config.ca[0]).unwrap();
    assert_eq!(again.entry_count, 2);
    // The registry is per CA label; this test has its own.
    let (label, status) = hoike_sign::crl_fetch::statuses()
        .into_iter()
        .find(|(label, _)| label == "only-url")
        .unwrap();
    assert_eq!(label, "only-url");
    assert_eq!(status.url, server.url());
}
