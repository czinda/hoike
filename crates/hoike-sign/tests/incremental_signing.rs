// SPDX-License-Identifier: GPL-3.0-or-later
//! `[[ca]] incremental_signing`: a scheduled pass that keeps the responses
//! of the generation before it and signs only what it has to.
//!
//! The signing call is `sign_and_write_scope`, what the signer loop and the
//! admin endpoint call. Each generation is installed on the signer and
//! offered to a second state directory standing for an edge, through full
//! admission. The source is a list the test changes; validity runs on the
//! real clock, so the case that needs responses to age uses a validity of a
//! few seconds.

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use hoike_sign::generate::{CertIdCompat, entry_keys, response_validity};
use hoike_sign::source::unix_now;
use hoike_sign::{
    CaIdentity, CertificateStatus, Epoch, PersistentSources, RevocationSource, SignedScope,
    StatusChange, StatusSnapshot, revoked_in_generation, revoked_serials_for_scope,
    revoked_serials_held, sign_and_write_scope, sign_and_write_scope_delta,
};

type Records = BTreeMap<Vec<u8>, CertificateStatus>;

/// What the CA says, changed by the test.
#[derive(Clone, Default)]
struct Directory(Arc<Mutex<Records>>);

impl Directory {
    fn issued(serials: std::ops::Range<u8>) -> Self {
        Directory(Arc::new(Mutex::new(
            serials
                .map(|s| (vec![s], CertificateStatus::Good))
                .collect(),
        )))
    }

    fn issue(&self, serial: u8) {
        self.0
            .lock()
            .unwrap()
            .insert(vec![serial], CertificateStatus::Good);
    }

    fn forget(&self, serial: u8) {
        self.0.lock().unwrap().remove(&vec![serial]);
    }

    fn revoke(&self, serial: u8) {
        self.0.lock().unwrap().insert(
            vec![serial],
            CertificateStatus::Revoked {
                revocation_time: unix_now().unwrap() - 1,
                reason: None,
            },
        );
    }

    fn now(&self) -> Records {
        self.0.lock().unwrap().clone()
    }
}

impl RevocationSource for Directory {
    fn snapshot(&self, _ca: &CaIdentity) -> hoike_sign::Result<StatusSnapshot> {
        let now = unix_now()?;
        Ok(StatusSnapshot {
            entries: self.now(),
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
        Ok(vec![])
    }
    fn supports_streaming(&self) -> bool {
        false
    }
}

fn seal_pair(root: &Path) -> (PathBuf, PathBuf) {
    use der::{Decode, Encode};
    use p256::ecdsa::signature::Signer;
    use p256::pkcs8::EncodePrivateKey;
    let (key_path, cert_path) = (root.join("seal-key.p8"), root.join("seal-signer.der"));
    if cert_path.exists() {
        return (key_path, cert_path);
    }
    let key = p256::ecdsa::SigningKey::from_bytes((&[0x07; 32]).into()).unwrap();
    let now = unix_now().unwrap();
    let mut cert =
        x509_cert::Certificate::from_der(&hoike_sign::generate_seal_cert(&key).unwrap()).unwrap();
    let time = |secs: u64| {
        x509_cert::time::Time::UtcTime(
            der::asn1::UtcTime::from_unix_duration(Duration::from_secs(secs)).unwrap(),
        )
    };
    cert.tbs_certificate.validity = x509_cert::time::Validity {
        not_before: time(now - 60),
        not_after: time(now + 86400),
    };
    let sig: p256::ecdsa::Signature = key.sign(&cert.tbs_certificate.to_der().unwrap());
    cert.signature = der::asn1::BitString::from_bytes(sig.to_der().as_bytes()).unwrap();
    std::fs::write(&key_path, key.to_pkcs8_der().unwrap().as_bytes()).unwrap();
    std::fs::write(&cert_path, cert.to_der().unwrap()).unwrap();
    (key_path, cert_path)
}

/// One state directory: the signer, or an edge that is only offered bundles.
struct Node {
    config: hoike_core::Config,
    sources: PersistentSources,
    guard: hoike_core::StateDirectoryLock,
}

impl Node {
    /// `ca` is extra lines for the `[[ca]]` table.
    fn new(root: &Path, name: &str, directory: &Directory, ca: &str) -> Node {
        Node::with_key(root, name, directory, ca, None)
    }

    /// As `new`, signing with the key in a file rather than the demo key.
    fn with_key(
        root: &Path,
        name: &str,
        directory: &Directory,
        ca: &str,
        signing_key: Option<&Path>,
    ) -> Node {
        let signing_key = match signing_key {
            Some(path) => format!("type = \"file\"\npath = \"{}\"", path.display()),
            None => "type = \"demo\"".to_string(),
        };
        let (seal_key, seal_cert) = seal_pair(root);
        let dir = root.join(name);
        std::fs::create_dir_all(&dir).unwrap();
        let config_path = dir.join("hoike.toml");
        std::fs::write(
            &config_path,
            format!(
                r#"
[server]
[storage]
bundle_dir = "{dir}/bundles"
state_db = "{dir}/state"
seal_signer_pins = ["{cert}"]

[signer]
chain_generations = true

[[ca]]
label = "test"
issuer_name_der_b64 = "bmFtZQ=="
issuer_key_bytes_b64 = "a2V5"
urgent_revocation = "delta"
seal_key = "{key}"
seal_cert = "{cert}"
{ca}

[ca.signing_key]
{signing_key}
"#,
                dir = dir.display(),
                cert = seal_cert.display(),
                key = seal_key.display(),
            ),
        )
        .unwrap();
        let config = hoike_core::Config::from_file(&config_path).unwrap();
        hoike_core::StateStore::initialize(&config.storage.state_db.join("state.json")).unwrap();
        let guard = hoike_core::StateDirectoryLock::acquire(&config.storage.state_db).unwrap();
        let mut sources = PersistentSources::new();
        sources.insert("test".to_string(), Box::new(directory.clone()));
        Node {
            config,
            sources,
            guard,
        }
    }

    /// A scheduled pass; the signer installs what it signed.
    fn sign(&self) -> SignedScope {
        let signed = sign_and_write_scope(&self.config, &self.sources, &self.config.ca[0]).unwrap();
        self.take(&signed.bytes)
            .expect("a signer admits what it signed");
        signed
    }

    /// Offer a bundle to this node through full admission.
    fn take(&self, bytes: &[u8]) -> Result<(), String> {
        hoike_core::install_bundle(&self.config, "test", bytes, &self.guard)
            .map(|_| ())
            .map_err(|e| e.to_string())
    }
}

fn identity() -> CaIdentity {
    CaIdentity {
        label: "test".into(),
        issuer_name_der: b"name".to_vec(),
        issuer_key_bytes: b"key".to_vec(),
    }
}

/// Every certificate in a bundle that `directory` knows, with the bytes of
/// its responses. Panics if the bundle does not say what the directory says:
/// a certificate without a response in every form, a response with another
/// status, or a record for a certificate the directory does not have.
fn responses(bytes: &[u8], directory: &Directory) -> BTreeMap<Vec<u8>, Vec<Vec<u8>>> {
    let bundle = ahu::Bundle::from_bytes(bytes).unwrap();
    ahu::verify_structure(&bundle).unwrap();
    let stored: BTreeMap<[u8; 32], &[u8]> = bundle
        .index
        .iter()
        .map(|record| (record.entry_key, bundle.entry_bytes(record).unwrap()))
        .collect();
    let now = unix_now().unwrap();
    let entries = directory.now();
    let snapshot = StatusSnapshot {
        entries: entries.clone(),
        this_update: now,
        next_update: Some(now + 86400),
        ..Default::default()
    };
    let mut out = BTreeMap::new();
    let mut records = 0;
    for (serial, keys) in entry_keys(&identity(), &snapshot, CertIdCompat::Dual, 0).unwrap() {
        let mut all = Vec::new();
        for key in keys {
            let data = stored
                .get(&key)
                .unwrap_or_else(|| panic!("no response for serial {serial:02x?}"));
            let (this_update, next_update) = response_validity(data, &serial, &entries[&serial])
                .unwrap_or_else(|| panic!("serial {serial:02x?}: not the directory's status"));
            assert!(
                this_update <= now && now < next_update,
                "serial {serial:02x?}"
            );
            all.push(data.to_vec());
            records += 1;
        }
        out.insert(serial, all);
    }
    assert_eq!(
        records,
        bundle.index.len(),
        "a record for no known certificate"
    );
    out
}

/// The certificates whose responses are not the same bytes in `after` as in
/// `before`.
fn signed_again(
    before: &BTreeMap<Vec<u8>, Vec<Vec<u8>>>,
    after: &BTreeMap<Vec<u8>, Vec<Vec<u8>>>,
) -> BTreeSet<u8> {
    after
        .iter()
        .filter(|(serial, bytes)| before.get(*serial) != Some(*bytes))
        .map(|(serial, _)| serial[0])
        .collect()
}

fn window_end(bytes: &[u8]) -> u64 {
    ahu::Bundle::from_bytes(bytes)
        .unwrap()
        .manifest
        .window
        .next_update_min
}

/// A revocation, a new certificate and one that is gone: those are signed or
/// dropped, every other response is the one the generation before held, and
/// an edge admits the result as it admits any bundle.
#[test]
fn a_pass_signs_what_changed_and_keeps_the_rest() {
    let root = tempfile::tempdir().unwrap();
    let directory = Directory::issued(1..21);
    // 20 certificates and a short interval: the share to renew is one.
    let ca = "incremental_signing = true\nbatch_interval = 60";
    let signer = Node::new(root.path(), "signer", &directory, ca);
    let edge = Node::new(root.path(), "edge", &directory, ca);

    let first = signer.sign();
    assert_eq!(first.carried_forward, None, "nothing to build on yet");
    assert_eq!(first.signed_and_kept(), (20, 0));
    edge.take(&first.bytes).unwrap();
    let before = responses(&first.bytes, &directory);

    directory.revoke(5);
    directory.issue(30);
    directory.forget(7);
    let second = signer.sign();
    let carried = second.carried_forward.expect("built on the first");
    assert_eq!((carried.signed, carried.kept), (2, 18));
    assert_eq!(second.epoch, first.epoch + 1);
    // `responses` checks that 5 is revoked, 30 is there and 7 is not.
    let after = responses(&second.bytes, &directory);
    assert_eq!(signed_again(&before, &after), BTreeSet::from([5, 30]));
    assert_eq!(after.len(), 20);
    edge.take(&second.bytes)
        .expect("an edge admits an incremental generation");
    // Half of the validity is always ahead.
    let now = unix_now().unwrap();
    assert!(
        window_end(&second.bytes) >= now + 43_000,
        "{}",
        window_end(&second.bytes) - now
    );

    // An urgent pass builds on an incremental generation like on any other.
    directory.revoke(9);
    let urgent = sign_and_write_scope_delta(
        &signer.config,
        &signer.sources,
        &signer.config.ca[0],
        &BTreeSet::from([vec![9]]),
    )
    .unwrap()
    .expect("a delta");
    signer.take(&urgent.scope.bytes).unwrap();
    edge.take(&urgent.scope.bytes).unwrap();
    let third = responses(&urgent.scope.bytes, &directory);
    assert_eq!(signed_again(&after, &third), BTreeSet::from([9]));
}

/// With nothing changed a pass still signs its share, oldest first, so that
/// a whole generation is renewed over half a validity and no pass has to do
/// it all at once.
#[test]
fn a_quiet_pass_renews_its_share_oldest_first() {
    let root = tempfile::tempdir().unwrap();
    let directory = Directory::issued(0..200);
    // Half of a day's validity is twelve hourly passes: 200 / 12, rounded up.
    let ca = "incremental_signing = true\nbatch_interval = 3600";
    let signer = Node::new(root.path(), "signer", &directory, ca);

    let first = responses(&signer.sign().bytes, &directory);
    // Responses are told apart by their time, which counts seconds.
    std::thread::sleep(Duration::from_millis(1100));
    let pass = signer.sign();
    assert_eq!(pass.signed_and_kept(), (17, 183));
    let second = responses(&pass.bytes, &directory);
    let renewed = signed_again(&first, &second);
    assert_eq!(renewed.len(), 17);

    std::thread::sleep(Duration::from_millis(1100));
    let pass = signer.sign();
    assert_eq!(pass.signed_and_kept(), (17, 183));
    let third = responses(&pass.bytes, &directory);
    let renewed_next = signed_again(&second, &third);
    assert_eq!(renewed_next.len(), 17);
    assert!(
        renewed.is_disjoint(&renewed_next),
        "a pass renewed what the pass before it had just signed"
    );
}

/// A response with less than half of a new one's validity left is signed
/// again, whatever the share.
#[test]
fn a_response_in_its_second_half_is_signed_again() {
    let root = tempfile::tempdir().unwrap();
    let directory = Directory::issued(1..4);
    // No jitter: every response ends exactly `validity_secs` after it was signed.
    let ca = "incremental_signing = true\nbatch_interval = 1\nvalidity_secs = 8\njitter_secs = 0";
    let signer = Node::new(root.path(), "signer", &directory, ca);

    signer.sign();
    let soon = signer.sign();
    assert_eq!(
        soon.signed_and_kept(),
        (1, 2),
        "one is the share, two are kept"
    );

    std::thread::sleep(Duration::from_secs(5));
    let later = signer.sign();
    assert_eq!(later.carried_forward, None, "nothing was worth keeping");
    assert_eq!(later.signed_and_kept(), (3, 0));
    responses(&later.bytes, &directory);
}

/// Responses signed with another key are not kept: the pass after a key
/// change signs everything, and the one after that is incremental again.
#[test]
fn a_new_signing_key_means_a_whole_generation() {
    use p256::pkcs8::EncodePrivateKey;
    let root = tempfile::tempdir().unwrap();
    let directory = Directory::issued(1..11);
    let key_path = root.path().join("ocsp-key.p8");
    let write_key = |seed: u8| {
        let key = p256::ecdsa::SigningKey::from_bytes((&[seed; 32]).into()).unwrap();
        std::fs::write(&key_path, key.to_pkcs8_der().unwrap().as_bytes()).unwrap();
    };
    write_key(0x21);
    let ca = "incremental_signing = true\nbatch_interval = 60";
    let signer = Node::with_key(root.path(), "signer", &directory, ca, Some(&key_path));
    let edge = Node::new(root.path(), "edge", &directory, ca);

    signer.sign();
    assert_eq!(signer.sign().signed_and_kept(), (1, 9));

    write_key(0x22);
    let rotated = signer.sign();
    assert_eq!(rotated.carried_forward, None);
    assert_eq!(rotated.signed_and_kept(), (10, 0));
    responses(&rotated.bytes, &directory);
    edge.take(&rotated.bytes).unwrap();

    assert_eq!(signer.sign().signed_and_kept(), (1, 9));
}

/// Without the setting a scheduled pass signs everything, as before.
#[test]
fn it_is_off_unless_asked_for() {
    let root = tempfile::tempdir().unwrap();
    let directory = Directory::issued(1..6);
    let signer = Node::new(root.path(), "signer", &directory, "");
    signer.sign();
    let second = signer.sign();
    assert_eq!(second.carried_forward, None);
    assert_eq!(second.signed_and_kept(), (5, 0));
}

/// The urgent-revocation detector compares the source with what it takes
/// as dealt with. That is what a generation states — the snapshot it was
/// signed from, or its responses read back — not whatever the source says
/// a moment after the pass.
#[test]
fn a_generation_says_which_revocations_it_holds() {
    let root = tempfile::tempdir().unwrap();
    let directory = Directory::issued(1..6);
    // A serial with its high bit set is written with a leading zero in a
    // response; it is still the source's serial.
    directory.issue(0x90);
    directory.revoke(2);
    directory.revoke(0x90);
    let signer = Node::new(root.path(), "signer", &directory, "");
    let ca = &signer.config.ca[0];

    let first = signer.sign();
    let signed_from = BTreeSet::from([vec![2], vec![0x90]]);
    assert_eq!(first.revoked, Some(signed_from.clone()));

    // Revoked after the pass read the source.
    directory.revoke(4);
    let source_now = revoked_serials_for_scope(ca, &signer.sources).unwrap();
    assert_eq!(source_now.len(), 3);
    let bundle = ahu::Bundle::from_bytes(&first.bytes).unwrap();
    assert_eq!(
        revoked_in_generation(&bundle, source_now.clone()),
        signed_from
    );
    // What a restarted signer starts from: serial 4 is still owed a pass.
    assert_eq!(
        revoked_serials_held(ca, &signer.sources, &bundle).unwrap(),
        signed_from
    );

    // A delta generation was not signed from a whole snapshot and says
    // nothing itself; its responses do.
    let urgent = sign_and_write_scope_delta(
        &signer.config,
        &signer.sources,
        ca,
        &BTreeSet::from([vec![4]]),
    )
    .unwrap()
    .expect("a delta");
    assert_eq!(urgent.scope.revoked, None);
    let bundle = ahu::Bundle::from_bytes(&urgent.scope.bytes).unwrap();
    assert_eq!(
        revoked_in_generation(&bundle, source_now.clone()),
        source_now
    );
}

/// A generation has one signer and one way of signing. A scheduled pass
/// with `incremental_signing` holds to that; so must the urgent pass that
/// signs a few certificates onto the generation before. After a change of
/// `sig_alg` on the same key there is nothing to build a delta on.
#[test]
fn an_urgent_pass_does_not_mix_signature_algorithms() {
    use aws_lc_rs::encoding::AsDer;
    let root = tempfile::tempdir().unwrap();
    let directory = Directory::issued(1..6);
    let key_path = root.path().join("ocsp-rsa.p8");
    let pkcs8 = aws_lc_rs::rsa::KeyPair::generate(aws_lc_rs::rsa::KeySize::Rsa2048)
        .unwrap()
        .as_der()
        .unwrap();
    std::fs::write(&key_path, pkcs8.as_ref()).unwrap();
    let mut signer = Node::with_key(
        root.path(),
        "signer",
        &directory,
        "sig_alg = \"rsa-pkcs1-sha256\"",
        Some(&key_path),
    );
    signer.sign();

    // The same algorithm: a delta.
    directory.revoke(2);
    let urgent = sign_and_write_scope_delta(
        &signer.config,
        &signer.sources,
        &signer.config.ca[0],
        &BTreeSet::from([vec![2]]),
    )
    .unwrap()
    .expect("a delta");
    signer.take(&urgent.scope.bytes).unwrap();

    // The same key under another algorithm.
    signer.config.ca[0].sig_alg = "rsa-pss-sha256".into();
    directory.revoke(3);
    let urgent = sign_and_write_scope_delta(
        &signer.config,
        &signer.sources,
        &signer.config.ca[0],
        &BTreeSet::from([vec![3]]),
    )
    .unwrap();
    assert!(
        urgent.is_none(),
        "the generation before is signed another way: a whole generation is due"
    );
    // Which is what the caller signs next, and every response in it is PSS.
    let whole = signer.sign();
    assert_eq!(whole.carried_forward, None);
    responses(&whole.bytes, &directory);
}
