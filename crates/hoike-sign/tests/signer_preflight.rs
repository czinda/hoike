// SPDX-License-Identifier: GPL-3.0-or-later
//! C18 — the signer preflight.
//!
//! `hoike check` used to exit 0 for a signer whose first signing pass was
//! bound to fail: a file key the `[crypto]` policy forbids, a key that is not
//! the type `sig_alg` names, or SHA-1 CertIDs requested under a policy that
//! refuses them. The node then died at startup with `Initial signer pass
//! failed`.
//!
//! `preflight_signer_material` is the loader a signing pass runs before it
//! touches the revocation source. These tests pin three properties: it
//! refuses each of those configurations, a signing pass refuses them with the
//! same message, and neither touches the source or the state store to do so.

use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

use hoike_sign::orchestrate::preflight_signer_material;
use hoike_sign::source::unix_now;
use hoike_sign::{
    CaIdentity, CertificateStatus, Epoch, RevocationSource, StatusChange, StatusSnapshot,
    sign_ca_scope,
};
use p256::pkcs8::EncodePrivateKey;

fn key(seed: u8) -> p256::ecdsa::SigningKey {
    p256::ecdsa::SigningKey::from_bytes((&[seed; 32]).into()).unwrap()
}

/// A fresh certificate for `key`, as the repository's other fixtures make.
fn certificate(key: &p256::ecdsa::SigningKey) -> Vec<u8> {
    use der::{Decode, Encode};
    use p256::ecdsa::signature::Signer;
    let now = unix_now().unwrap();
    let mut cert =
        x509_cert::Certificate::from_der(&hoike_sign::generate_seal_cert(key).unwrap()).unwrap();
    let time = |secs: u64| {
        x509_cert::time::Time::UtcTime(
            der::asn1::UtcTime::from_unix_duration(std::time::Duration::from_secs(secs)).unwrap(),
        )
    };
    cert.tbs_certificate.validity = x509_cert::time::Validity {
        not_before: time(now - 60),
        not_after: time(now + 86400),
    };
    let sig: p256::ecdsa::Signature = key.sign(&cert.tbs_certificate.to_der().unwrap());
    cert.signature = der::asn1::BitString::from_bytes(sig.to_der().as_bytes()).unwrap();
    cert.to_der().unwrap()
}

/// Counts every call a signing pass could make on the revocation source.
struct SpySource(Arc<AtomicUsize>);

impl RevocationSource for SpySource {
    fn snapshot(&self, _ca: &CaIdentity) -> hoike_sign::Result<StatusSnapshot> {
        self.0.fetch_add(1, Ordering::SeqCst);
        let now = unix_now()?;
        Ok(StatusSnapshot {
            entries: [(vec![0x01], CertificateStatus::Good)]
                .into_iter()
                .collect(),
            this_update: now,
            next_update: Some(now + 86400),
            ..Default::default()
        })
    }
    fn changes_since(
        &self,
        _ca: &CaIdentity,
        _since: Epoch,
    ) -> hoike_sign::Result<Vec<StatusChange>> {
        self.0.fetch_add(1, Ordering::SeqCst);
        Ok(vec![])
    }
    fn supports_streaming(&self) -> bool {
        false
    }
}

struct Files {
    dir: PathBuf,
    ocsp_key: PathBuf,
    seal_key: PathBuf,
    seal_cert: PathBuf,
    responder_cert: PathBuf,
    other_cert: PathBuf,
}

fn files(dir: &Path) -> Files {
    let write_key = |name: &str, seed: u8| {
        let path = dir.join(name);
        std::fs::write(&path, key(seed).to_pkcs8_der().unwrap().as_bytes()).unwrap();
        path
    };
    let write_cert = |name: &str, seed: u8| {
        let path = dir.join(name);
        std::fs::write(&path, certificate(&key(seed))).unwrap();
        path
    };
    Files {
        dir: dir.to_path_buf(),
        ocsp_key: write_key("ocsp.p8", 0x31),
        seal_key: write_key("seal.p8", 0x37),
        seal_cert: write_cert("seal-cert.der", 0x37),
        responder_cert: write_cert("responder.der", 0x31),
        other_cert: write_cert("other.der", 0x55),
    }
}

/// What varies between cases. Everything else is a valid file-key signer.
#[derive(Clone)]
struct Case {
    crypto: &'static str,
    sig_alg: &'static str,
    certid_compat: &'static str,
    nonce_policy: &'static str,
    signing_key: PathBuf,
    seal_key: PathBuf,
    responder_cert: Option<PathBuf>,
}

fn valid(f: &Files) -> Case {
    Case {
        crypto: "",
        sig_alg: "ecdsa-p256",
        certid_compat: "dual",
        nonce_policy: "ignore",
        signing_key: f.ocsp_key.clone(),
        seal_key: f.seal_key.clone(),
        responder_cert: Some(f.responder_cert.clone()),
    }
}

/// The state directory is deliberately never created: a preflight that
/// opened the state store would fail on it.
fn config(f: &Files, name: &str, case: &Case) -> hoike_core::Config {
    let responder = case
        .responder_cert
        .as_ref()
        .map(|p| format!("responder_cert = \"{}\"\n", p.display()))
        .unwrap_or_default();
    let path = f.dir.join(format!("{name}.toml"));
    std::fs::write(
        &path,
        format!(
            r#"
[server]
mode = "signer"
[storage]
bundle_dir = "{dir}/bundles"
state_db = "{dir}/state-never-created"
{crypto}
[[ca]]
label = "test"
issuer_name_der_b64 = "bmFtZQ=="
issuer_key_bytes_b64 = "a2V5"
sig_alg = "{sig_alg}"
certid_compat = "{certid_compat}"
nonce_policy = "{nonce_policy}"
seal_key = "{seal_key}"
seal_cert = "{seal_cert}"
{responder}
[ca.signing_key]
type = "file"
path = "{signing_key}"
"#,
            dir = f.dir.display(),
            crypto = case.crypto,
            sig_alg = case.sig_alg,
            certid_compat = case.certid_compat,
            nonce_policy = case.nonce_policy,
            seal_key = case.seal_key.display(),
            seal_cert = f.seal_cert.display(),
            signing_key = case.signing_key.display(),
        ),
    )
    .unwrap();
    hoike_core::Config::from_file(&path).unwrap()
}

#[test]
fn a_valid_signer_passes_and_the_report_says_what_was_checked() {
    let dir = tempfile::tempdir().unwrap();
    let f = files(dir.path());
    let config = config(&f, "valid", &valid(&f));
    let report = preflight_signer_material(&config.ca[0], &config.crypto).unwrap();
    assert_eq!(report.policy, "compatibility");
    assert_eq!(report.algorithm, "ecdsa-p256");
    assert_eq!(report.certid_compat, "dual");
    assert_eq!(report.key_source, format!("file {}", f.ocsp_key.display()));
    assert!(report.responder_cert);
    assert!(!report.live);
    assert!(
        !f.dir.join("state-never-created").exists() && !f.dir.join("bundles").exists(),
        "a preflight must not create state or write a bundle"
    );

    // Live-nonce material is part of the preflight when the CA uses it.
    let live = Case {
        nonce_policy: "live",
        ..valid(&f)
    };
    let config = self::config(&f, "live", &live);
    assert!(
        preflight_signer_material(&config.ca[0], &config.crypto)
            .unwrap()
            .live
    );
}

/// Each row is a configuration that used to pass `hoike check` and then fail
/// the first signing pass.
#[test]
fn what_would_fail_the_first_pass_fails_the_preflight_with_the_same_message() {
    let dir = tempfile::tempdir().unwrap();
    let f = files(dir.path());
    let base = valid(&f);
    let cases: Vec<(&str, Case, Vec<&str>)> = vec![
        (
            "policy-forbids-algorithm",
            Case {
                crypto: "[crypto]\npolicy = \"cnsa-2.0\"\n",
                certid_compat: "sha256",
                ..base.clone()
            },
            vec!["CA 'test'", "ecdsa-p256", "cnsa-2.0"],
        ),
        (
            "policy-forbids-curve",
            Case {
                crypto: "[crypto]\npolicy = \"compatibility\"\nallowed_curves = [\"p384\"]\n",
                ..base.clone()
            },
            vec!["CA 'test'", "compatibility"],
        ),
        (
            "key-is-not-the-algorithm",
            Case {
                sig_alg: "rsa-pss-sha256",
                ..base.clone()
            },
            vec!["CA 'test': signing key", "mismatch"],
        ),
        (
            "sha1-certid-under-a-policy-that-refuses-it",
            Case {
                crypto: "[crypto]\nallow_sha1_certid = false\n",
                certid_compat: "dual",
                ..base.clone()
            },
            vec![
                "CA 'test': certid_compat = \"dual\"",
                "use certid_compat = \"sha256\"",
            ],
        ),
        (
            "responder-cert-for-another-key",
            Case {
                responder_cert: Some(f.other_cert.clone()),
                ..base.clone()
            },
            vec!["responder_cert does not certify the configured signing key"],
        ),
        (
            "seal-key-is-the-signing-key",
            Case {
                // The signing key under another file name, with the seal
                // certificate that belongs to it.
                signing_key: {
                    let copy = f.dir.join("ocsp-copy-of-seal.p8");
                    std::fs::copy(&f.seal_key, &copy).unwrap();
                    copy
                },
                responder_cert: None,
                ..base.clone()
            },
            vec!["CA 'test'", "seal"],
        ),
        (
            "unreadable-signing-key",
            Case {
                signing_key: f.dir.join("no-such-key.p8"),
                ..base.clone()
            },
            vec!["CA 'test': signing key"],
        ),
        (
            "unusable-live-material",
            Case {
                nonce_policy: "live",
                responder_cert: Some(f.other_cert.clone()),
                ..base.clone()
            },
            vec!["CA 'test': live signing material"],
        ),
    ];

    for (name, case, expected) in cases {
        let config = config(&f, name, &case);
        let preflight = preflight_signer_material(&config.ca[0], &config.crypto)
            .expect_err(&format!("{name}: the preflight accepted it"));
        for needle in &expected {
            assert!(
                preflight.contains(needle),
                "{name}: no '{needle}' in: {preflight}"
            );
        }

        // A signing pass refuses it with the same words, and before it has
        // asked the revocation source for anything.
        let calls = Arc::new(AtomicUsize::new(0));
        let pass = sign_ca_scope(&config, &config.ca[0], &SpySource(calls.clone()))
            .expect_err(&format!("{name}: a signing pass accepted it"));
        assert_eq!(pass, preflight, "{name}");
        assert_eq!(
            calls.load(Ordering::SeqCst),
            0,
            "{name}: the source was consulted before the material was checked"
        );
    }
}

/// The reverse direction: material the preflight accepts is material a pass
/// signs with. Only then is the source consulted.
#[test]
fn what_passes_the_preflight_signs() {
    let dir = tempfile::tempdir().unwrap();
    let f = files(dir.path());
    let config = config(&f, "signs", &valid(&f));
    preflight_signer_material(&config.ca[0], &config.crypto).unwrap();

    // A signing pass derives its epoch from the state store, so it needs one.
    hoike_core::StateStore::initialize(&config.storage.state_db.join("state.json")).unwrap();
    let calls = Arc::new(AtomicUsize::new(0));
    let signed = sign_ca_scope(&config, &config.ca[0], &SpySource(calls.clone())).unwrap();
    assert_eq!(signed.entry_count, 1);
    assert_eq!(calls.load(Ordering::SeqCst), 1);
}
