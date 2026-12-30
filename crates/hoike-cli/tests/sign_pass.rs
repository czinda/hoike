//! `hoike sign --config` and `ahu delta`: an offline signing host and the
//! delta it sends across an air gap.
//!
//! A signer's configuration is run one pass at a time and never left
//! running. With `incremental_signing` the second pass keeps the responses
//! that did not change, so the delta between the two generations holds a
//! fraction of the records. An edge that holds the first generation rebuilds
//! the second from that delta, byte for byte, and admits it as it would the
//! bundle itself. Material is synthetic and generated per run.

use der::{Decode, Encode};
use p256::ecdsa::{SigningKey, signature::Signer};
use p256::pkcs8::EncodePrivateKey;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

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

/// A CRL revoking serials `0x1001 ..= 0x1000 + count`, signed by `issuer_key`.
/// Every certificate was revoked at `revoked_at`, whenever the CRL is issued:
/// a CA does not move a revocation's time from one CRL to the next, and a
/// response whose revocation time changed is not one a pass may keep.
fn signed_crl(
    issuer_key: &SigningKey,
    issuer_der: &[u8],
    now: u64,
    revoked_at: u64,
    count: u16,
) -> Vec<u8> {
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
        // A week: responses can be valid no longer than their source, and
        // a pass keeps one only while half its validity is left.
        next_update: Some(time(now + 7 * 86_400)),
        revoked_certificates: Some(
            (1..=count)
                .map(|i| RevokedCert {
                    serial_number: x509_cert::serial_number::SerialNumber::new(
                        &(0x1000 + i).to_be_bytes(),
                    )
                    .unwrap(),
                    revocation_date: time(revoked_at),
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

fn hoike(dir: &Path, args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_hoike"))
        .current_dir(dir)
        .args(args)
        .env_remove("RUST_LOG")
        .output()
        .expect("failed to run hoike")
}

fn ahu(dir: &Path, args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_ahu"))
        .current_dir(dir)
        .args(args)
        .output()
        .expect("failed to run ahu")
}

fn text(output: &Output) -> String {
    format!(
        "{}{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    )
}

fn ok(output: Output) -> String {
    let text = text(&output);
    assert!(output.status.success(), "{text}");
    text
}

fn refused(output: Output) -> String {
    let text = text(&output);
    assert!(!output.status.success(), "{text}");
    text
}

/// The count after `word` in a line such as "(21 certificates signed, 220 kept)".
fn count_before(text: &str, word: &str) -> usize {
    // The summary line, not the log lines around it.
    let line = text
        .lines()
        .find(|line| line.starts_with("CA '"))
        .unwrap_or_else(|| panic!("no summary line in: {text}"));
    let at = line
        .find(word)
        .unwrap_or_else(|| panic!("no '{word}' in: {line}"));
    line[..at]
        .trim_end()
        .rsplit(|c: char| !c.is_ascii_digit())
        .next()
        .unwrap()
        .parse()
        .unwrap()
}

struct Site {
    dir: tempfile::TempDir,
    issuer_key: SigningKey,
    issuer_der: Vec<u8>,
    revoked_at: u64,
}

impl Site {
    fn new() -> Self {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().to_path_buf();
        let root = root.as_path();
        let now = now();
        let issuer_key = key(0x21);
        let issuer_der = certificate(&issuer_key, now - 60, now + 30 * 86_400);
        fs::write(root.join("issuer.der"), &issuer_der).unwrap();
        fs::write(
            root.join("ocsp.p8"),
            key(0x31).to_pkcs8_der().unwrap().as_bytes(),
        )
        .unwrap();
        fs::write(
            root.join("seal.p8"),
            key(0x37).to_pkcs8_der().unwrap().as_bytes(),
        )
        .unwrap();
        fs::write(
            root.join("seal-cert.der"),
            certificate(&key(0x37), now - 60, now + 86_400),
        )
        .unwrap();
        for sub in ["signer/bundles", "edge/bundles"] {
            fs::create_dir_all(root.join(sub)).unwrap();
        }
        let site = Site {
            dir,
            issuer_key,
            issuer_der,
            revoked_at: now - 60,
        };
        site.write_config("signer.toml", "signer", "");
        fs::write(
            root.join("edge.toml"),
            format!(
                r#"
[server]
mode = "edge"

[storage]
bundle_dir = "{root}/edge/bundles"
state_db = "{root}/edge/state"
seal_signer_pins = ["{root}/seal-cert.der"]

[[ca]]
label = "test"
nonce_policy = "ignore"
"#,
                root = root.display()
            ),
        )
        .unwrap();
        for config in ["signer.toml", "edge.toml"] {
            ok(hoike(root, &["init-state", "--config", config]));
        }
        site
    }

    /// A signer configuration over the shared material; `signer_block` is
    /// the body of `[signer]`.
    fn write_config(&self, name: &str, mode: &str, signer_block: &str) {
        let root = self.root();
        fs::write(
            root.join(name),
            format!(
                r#"
[server]
mode = "{mode}"

[storage]
bundle_dir = "{root}/signer/bundles"
state_db = "{root}/signer/state"
seal_signer_pins = ["{root}/seal-cert.der"]

[signer]
{signer_block}

[[ca]]
label = "test"
seal_key = "{root}/seal.p8"
seal_cert = "{root}/seal-cert.der"
incremental_signing = true

[ca.source]
type = "crl"
path = "{root}/test.crl"
issuer_cert = "{root}/issuer.der"

[ca.signing_key]
type = "file"
path = "{root}/ocsp.p8"
"#,
                root = root.display()
            ),
        )
        .unwrap();
    }

    fn root(&self) -> &Path {
        self.dir.path()
    }

    fn revoke(&self, count: u16) {
        fs::write(
            self.root().join("test.crl"),
            signed_crl(
                &self.issuer_key,
                &self.issuer_der,
                now(),
                self.revoked_at,
                count,
            ),
        )
        .unwrap();
    }

    fn signer_bundle(&self) -> PathBuf {
        self.root().join("signer/bundles/test.ahu")
    }
}

#[test]
fn an_offline_signer_sends_the_next_generation_as_a_delta() {
    let site = Site::new();
    let root = site.root();

    // The pass replaces the file it names, so it starts only if what is
    // there is a delta: nothing else is ever removed.
    site.revoke(120);
    fs::write(root.join("notes.txt"), b"not a delta").unwrap();
    let onto_a_file = refused(hoike(
        root,
        &[
            "sign",
            "--config",
            "signer.toml",
            "--delta-out",
            "notes.txt",
        ],
    ));
    assert!(onto_a_file.contains("is not a delta"), "{onto_a_file}");
    assert_eq!(fs::read(root.join("notes.txt")).unwrap(), b"not a delta");
    assert!(!site.signer_bundle().exists(), "a refused pass signed");

    // The delta is a file of its own: the bundle is not the place for it,
    // before there is a bundle as much as after.
    let onto_the_bundle_to_be = refused(hoike(
        root,
        &[
            "sign",
            "--config",
            "signer.toml",
            "--delta-out",
            "signer/bundles/test.ahu",
        ],
    ));
    assert!(
        onto_the_bundle_to_be.contains("is the bundle of CA 'test'"),
        "{onto_the_bundle_to_be}"
    );
    assert!(!site.signer_bundle().exists(), "a refused pass signed");

    // The first pass has nothing to build a delta on, and says so.
    let first = ok(hoike(
        root,
        &["sign", "--config", "signer.toml", "--delta-out", "none.ahu"],
    ));
    assert!(first.contains("epoch 1, 120 entries"), "{first}");
    assert_eq!(count_before(&first, " kept"), 0, "{first}");
    assert!(first.contains("No delta"), "{first}");
    assert!(!root.join("none.ahu").exists());
    let generation_1 = fs::read(site.signer_bundle()).unwrap();
    fs::write(root.join("generation-1.ahu"), &generation_1).unwrap();

    // Nor once the bundle is there...
    let onto_the_bundle = refused(hoike(
        root,
        &[
            "sign",
            "--config",
            "signer.toml",
            "--delta-out",
            "signer/bundles/test.ahu",
        ],
    ));
    assert!(
        onto_the_bundle.contains("is the bundle of CA 'test'"),
        "{onto_the_bundle}"
    );
    assert_eq!(fs::read(site.signer_bundle()).unwrap(), generation_1);

    // ...nor while this node holds a generation whose file is away: that
    // pass would install the bundle and then write the delta over it.
    fs::remove_file(site.signer_bundle()).unwrap();
    let onto_the_bundle_away = refused(hoike(
        root,
        &[
            "sign",
            "--config",
            "signer.toml",
            "--delta-out",
            "signer/bundles/test.ahu",
        ],
    ));
    assert!(
        onto_the_bundle_away.contains("is the bundle of CA 'test'"),
        "{onto_the_bundle_away}"
    );
    assert!(!site.signer_bundle().exists(), "a refused pass signed");
    fs::write(site.signer_bundle(), &generation_1).unwrap();

    // One more revocation. The second pass signs it and its share of
    // renewals and keeps the rest; the epoch comes from the state the first
    // pass committed.
    site.revoke(121);
    let second = ok(hoike(
        root,
        &[
            "sign",
            "--config",
            "signer.toml",
            "--ca",
            "test",
            "--delta-out",
            "generation-2.delta.ahu",
        ],
    ));
    assert!(second.contains("epoch 2, 121 entries"), "{second}");
    let kept = count_before(&second, " kept");
    let signed = count_before(&second, " certificates signed");
    assert_eq!(kept + signed, 121, "{second}");
    assert!(kept > 60, "the pass signed the CA again: {second}");
    let generation_2 = fs::read(site.signer_bundle()).unwrap();
    assert_ne!(generation_1, generation_2);

    // The delta is a delta on the first generation, a fraction of the
    // bundle, and gives back the second exactly.
    let delta_bytes = fs::read(root.join("generation-2.delta.ahu")).unwrap();
    assert!(
        delta_bytes.len() < generation_2.len() / 2,
        "delta {} bytes, bundle {}",
        delta_bytes.len(),
        generation_2.len()
    );
    let base = ahu::Bundle::from_bytes(&generation_1).unwrap();
    let delta = ahu::Bundle::from_bytes(&delta_bytes).unwrap();
    assert_eq!(delta.manifest.bundle_type, ahu::BundleType::Delta);
    assert!(delta.index.len() < base.index.len() / 2);
    assert!(delta.seal_bytes.is_empty(), "a keyless delta has no seal");
    assert_eq!(ahu::materialize(&base, &delta).unwrap(), generation_2);

    // `ahu delta`, from the two files alone, builds the same delta, and
    // only forwards.
    ok(ahu(
        root,
        &[
            "delta",
            "generation-1.ahu",
            "signer/bundles/test.ahu",
            "-o",
            "station.delta.ahu",
        ],
    ));
    assert_eq!(
        fs::read(root.join("station.delta.ahu")).unwrap(),
        delta_bytes
    );
    let backwards = refused(ahu(
        root,
        &[
            "delta",
            "signer/bundles/test.ahu",
            "generation-1.ahu",
            "-o",
            "backwards.ahu",
        ],
    ));
    assert!(backwards.contains("epoch"), "{backwards}");
    assert!(!root.join("backwards.ahu").exists());
    for input in ["generation-1.ahu", "signer/bundles/test.ahu"] {
        let before = fs::read(root.join(input)).unwrap();
        let over_an_input = refused(ahu(
            root,
            &[
                "delta",
                "generation-1.ahu",
                "signer/bundles/test.ahu",
                "-o",
                input,
            ],
        ));
        assert!(
            over_an_input.contains("output file is the"),
            "{over_an_input}"
        );
        assert_eq!(fs::read(root.join(input)).unwrap(), before);
    }

    // The edge: the bundle once, and after that the delta.
    let edge_bundle = root.join("edge/bundles/test.ahu");
    let import = |file: &str| {
        hoike(
            root,
            &[
                "import",
                "--bundle",
                file,
                "--ca",
                "test",
                "--config",
                "edge.toml",
            ],
        )
    };
    let unheld = refused(import("generation-2.delta.ahu"));
    assert!(unheld.contains("full bundle"), "{unheld}");
    assert!(!edge_bundle.exists());
    ok(import("generation-1.ahu"));
    let applied = ok(import("generation-2.delta.ahu"));
    assert!(applied.contains("Applying the delta"), "{applied}");
    assert_eq!(fs::read(&edge_bundle).unwrap(), generation_2);
    let again = ok(import("generation-2.delta.ahu"));
    assert!(again.contains("Nothing to do"), "{again}");
    assert_eq!(fs::read(&edge_bundle).unwrap(), generation_2);

    // What an earlier pass left at the path is not there to be carried in
    // place of this pass's delta. A pass that never had the state directory
    // touches nothing; one that took it removes the file, whatever happens
    // to the pass after that.
    let stale = root.join("carry.delta.ahu");
    fs::write(&stale, &delta_bytes).unwrap();
    {
        let _running = hoike_core::StateDirectoryLock::acquire(&root.join("signer/state")).unwrap();
        let locked_out = refused(hoike(
            root,
            &[
                "sign",
                "--config",
                "signer.toml",
                "--delta-out",
                "carry.delta.ahu",
            ],
        ));
        assert!(locked_out.contains("Failed to lock"), "{locked_out}");
        assert_eq!(fs::read(&stale).unwrap(), delta_bytes);
    }
    let config = fs::read_to_string(root.join("signer.toml")).unwrap();
    let no_key = config.replace("/ocsp.p8\"", "/no-such-key.p8\"");
    assert_ne!(no_key, config);
    fs::write(root.join("no-key.toml"), no_key).unwrap();
    let failed = refused(hoike(
        root,
        &[
            "sign",
            "--config",
            "no-key.toml",
            "--delta-out",
            "carry.delta.ahu",
        ],
    ));
    assert!(failed.contains("preflight failed"), "{failed}");
    assert!(
        !stale.exists(),
        "a failed pass left an earlier delta in place"
    );
    assert_eq!(fs::read(site.signer_bundle()).unwrap(), generation_2);

    // A third pass numbers on from the second, and replaces the delta an
    // earlier one wrote at the same path.
    site.revoke(122);
    let third = ok(hoike(
        root,
        &[
            "sign",
            "--config",
            "signer.toml",
            "--delta-out",
            "generation-2.delta.ahu",
        ],
    ));
    assert!(third.contains("epoch 3, 122 entries"), "{third}");
    let generation_3 = fs::read(site.signer_bundle()).unwrap();
    let onward =
        ahu::Bundle::from_bytes(&fs::read(root.join("generation-2.delta.ahu")).unwrap()).unwrap();
    assert_eq!(
        ahu::materialize(&ahu::Bundle::from_bytes(&generation_2).unwrap(), &onward).unwrap(),
        generation_3
    );

    // A pass that can keep nothing, here because the signing key is another
    // one, signs the whole CA. Its delta is still the next generation, and
    // the pass says it is not the file to carry.
    fs::write(
        root.join("ocsp-2.p8"),
        key(0x32).to_pkcs8_der().unwrap().as_bytes(),
    )
    .unwrap();
    let rekeyed = config.replace("/ocsp.p8\"", "/ocsp-2.p8\"");
    assert_ne!(rekeyed, config);
    fs::write(root.join("rekeyed.toml"), rekeyed).unwrap();
    let whole = ok(hoike(
        root,
        &[
            "sign",
            "--config",
            "rekeyed.toml",
            "--delta-out",
            "rekeyed.delta.ahu",
        ],
    ));
    assert!(whole.contains("epoch 4, 122 entries"), "{whole}");
    assert_eq!(count_before(&whole, " kept"), 0, "{whole}");
    assert!(whole.contains("no smaller than the bundle"), "{whole}");
    let generation_4 = fs::read(site.signer_bundle()).unwrap();
    let rekeyed_delta = fs::read(root.join("rekeyed.delta.ahu")).unwrap();
    assert!(rekeyed_delta.len() >= generation_4.len());
    assert_eq!(
        ahu::materialize(
            &ahu::Bundle::from_bytes(&generation_3).unwrap(),
            &ahu::Bundle::from_bytes(&rekeyed_delta).unwrap()
        )
        .unwrap(),
        generation_4
    );
}

#[test]
fn a_pass_from_a_configuration_is_refused_where_it_cannot_be_one() {
    let site = Site::new();
    let root = site.root();
    site.revoke(3);

    // An edge does not sign.
    let edge = refused(hoike(root, &["sign", "--config", "edge.toml"]));
    assert!(edge.contains("does not sign"), "{edge}");

    // A standby's turn to sign is given by a running node.
    site.write_config("standby.toml", "signer", "standby = true");
    let standby = refused(hoike(root, &["sign", "--config", "standby.toml"]));
    assert!(standby.contains("hoike serve"), "{standby}");

    // A CA that is not configured.
    let unknown = refused(hoike(
        root,
        &["sign", "--config", "signer.toml", "--ca", "other"],
    ));
    assert!(unknown.contains("No CA 'other'"), "{unknown}");

    // The two forms of the command do not mix, and --delta-out belongs to
    // this one.
    for args in [
        vec!["sign", "--config", "signer.toml", "--demo-key"],
        vec!["sign", "--config", "signer.toml", "--crl", "test.crl"],
        vec!["sign", "--config", "signer.toml", "--epoch", "7"],
        vec!["sign", "--config", "signer.toml", "--sig-alg", "ml-dsa-65"],
        vec![
            "sign",
            "--config",
            "signer.toml",
            "--seal-alg",
            "rsa-pss-sha256",
        ],
        vec![
            "sign",
            "--config",
            "signer.toml",
            "--certid-compat",
            "sha256",
        ],
        vec![
            "sign",
            "--ca",
            "test",
            "--crl",
            "test.crl",
            "--demo-key",
            "--delta-out",
            "d.ahu",
        ],
    ] {
        refused(hoike(root, &args));
    }
    assert!(
        !site.signer_bundle().exists(),
        "a refused pass wrote a bundle"
    );

    // A node that does not admit its own seal has not produced a generation
    // to build on: the pass fails and says why.
    let config = fs::read_to_string(root.join("signer.toml")).unwrap();
    fs::write(root.join("stranger.der"), {
        let now = now();
        certificate(&key(0x55), now - 60, now + 86_400)
    })
    .unwrap();
    fs::write(
        root.join("unpinned.toml"),
        config.replace(
            &format!("seal_signer_pins = [\"{}/seal-cert.der\"]", root.display()),
            &format!("seal_signer_pins = [\"{}/stranger.der\"]", root.display()),
        ),
    )
    .unwrap();
    let unpinned = refused(hoike(root, &["sign", "--config", "unpinned.toml"]));
    assert!(unpinned.contains("did not install it"), "{unpinned}");
    assert!(unpinned.contains("seal_signer_pins"), "{unpinned}");
    assert!(
        !site.signer_bundle().exists(),
        "a generation the node refused is in its bundle directory"
    );
}

/// A server that finds the bundle on disk refused goes back to the
/// generation it committed before, and starts. A pass must not end that
/// way and say it signed: the next pass would give the same epoch to
/// another bundle. So a pass installs what it signed, and a refusal is a
/// failed pass that leaves the bundle directory as it was.
#[test]
fn a_generation_this_node_did_not_commit_is_not_reported_as_signed() {
    let site = Site::new();
    let root = site.root();
    site.revoke(40);
    let first = ok(hoike(root, &["sign", "--config", "signer.toml"]));
    assert!(first.contains("epoch 1, 40 entries"), "{first}");
    let generation_1 = fs::read(site.signer_bundle()).unwrap();

    // The seal pair is replaced and the pin is not: the node still admits
    // generation 1 and refuses what it now seals.
    fs::write(
        root.join("seal-2.p8"),
        key(0x38).to_pkcs8_der().unwrap().as_bytes(),
    )
    .unwrap();
    fs::write(root.join("seal-2-cert.der"), {
        let now = now();
        certificate(&key(0x38), now - 60, now + 86_400)
    })
    .unwrap();
    let config = fs::read_to_string(root.join("signer.toml")).unwrap();
    let resealed = config.replace("/seal.p8\"", "/seal-2.p8\"").replace(
        &format!("seal_cert = \"{}/seal-cert.der\"", root.display()),
        &format!("seal_cert = \"{}/seal-2-cert.der\"", root.display()),
    );
    assert_ne!(resealed, config);
    fs::write(root.join("resealed.toml"), &resealed).unwrap();

    site.revoke(41);
    let uncommitted = refused(hoike(
        root,
        &[
            "sign",
            "--config",
            "resealed.toml",
            "--delta-out",
            "uncommitted.delta.ahu",
        ],
    ));
    assert!(uncommitted.contains("did not install it"), "{uncommitted}");
    assert!(
        !uncommitted.lines().any(|line| line.contains("epoch 2,")),
        "a pass that committed nothing reported a generation: {uncommitted}"
    );
    assert!(!root.join("uncommitted.delta.ahu").exists());
    assert_eq!(
        fs::read(site.signer_bundle()).unwrap(),
        generation_1,
        "the bundle directory holds something this node did not admit"
    );

    // With both certificates pinned the pass goes through. It takes the
    // epoch the refused one did not get, and its delta is from the
    // generation the node holds: generation 1.
    fs::write(
        root.join("repinned.toml"),
        resealed.replace(
            &format!("seal_signer_pins = [\"{}/seal-cert.der\"]", root.display()),
            &format!(
                "seal_signer_pins = [\"{0}/seal-cert.der\", \"{0}/seal-2-cert.der\"]",
                root.display()
            ),
        ),
    )
    .unwrap();
    let second = ok(hoike(
        root,
        &[
            "sign",
            "--config",
            "repinned.toml",
            "--delta-out",
            "generation-2.delta.ahu",
        ],
    ));
    assert!(second.contains("epoch 2, 41 entries"), "{second}");
    let generation_2 = fs::read(site.signer_bundle()).unwrap();
    let base = ahu::Bundle::from_bytes(&generation_1).unwrap();
    let delta =
        ahu::Bundle::from_bytes(&fs::read(root.join("generation-2.delta.ahu")).unwrap()).unwrap();
    assert_eq!(ahu::materialize(&base, &delta).unwrap(), generation_2);
}

/// `--ca` signs one CA and depends on no other: not on the others having a
/// generation, and not on theirs still being current.
#[test]
fn one_ca_of_several_is_signed_alone() {
    let site = Site::new();
    let root = site.root();
    let other_key = key(0x22);
    let other_der = {
        let now = now();
        certificate(&other_key, now - 60, now + 30 * 86_400)
    };
    fs::write(root.join("issuer-2.der"), &other_der).unwrap();
    let revoke_other = |count: u16| {
        fs::write(
            root.join("other.crl"),
            signed_crl(&other_key, &other_der, now(), site.revoked_at, count),
        )
        .unwrap();
    };
    let config = fs::read_to_string(root.join("signer.toml")).unwrap();
    fs::write(
        root.join("two.toml"),
        format!(
            r#"{config}
[[ca]]
label = "other"
seal_key = "{root}/seal.p8"
seal_cert = "{root}/seal-cert.der"
incremental_signing = true

[ca.source]
type = "crl"
path = "{root}/other.crl"
issuer_cert = "{root}/issuer-2.der"

[ca.signing_key]
type = "file"
path = "{root}/ocsp.p8"
"#,
            root = root.display()
        ),
    )
    .unwrap();
    let other_bundle = root.join("signer/bundles/other.ahu");
    let summary = |text: &str| -> Vec<String> {
        text.lines()
            .filter(|line| line.starts_with("CA '"))
            .map(|line| line.split(" entries").next().unwrap().to_string())
            .collect()
    };

    // One CA, while the other has never been signed.
    site.revoke(5);
    revoke_other(7);
    let alone = ok(hoike(
        root,
        &["sign", "--config", "two.toml", "--ca", "test"],
    ));
    assert_eq!(summary(&alone), ["CA 'test': epoch 1, 5"], "{alone}");
    assert!(!other_bundle.exists());

    // Every CA, each from its own epoch.
    let both = ok(hoike(root, &["sign", "--config", "two.toml"]));
    assert_eq!(
        summary(&both),
        ["CA 'test': epoch 2, 5", "CA 'other': epoch 1, 7"],
        "{both}"
    );
    let test_generation_2 = fs::read(site.signer_bundle()).unwrap();
    let other_generation_1 = fs::read(&other_bundle).unwrap();

    // A delta is of one CA.
    let unnamed = refused(hoike(
        root,
        &["sign", "--config", "two.toml", "--delta-out", "d.ahu"],
    ));
    assert!(unnamed.contains("--ca"), "{unnamed}");
    assert!(!root.join("d.ahu").exists());

    revoke_other(8);
    let other = ok(hoike(
        root,
        &[
            "sign",
            "--config",
            "two.toml",
            "--ca",
            "other",
            "--delta-out",
            "other.delta.ahu",
        ],
    ));
    assert_eq!(summary(&other), ["CA 'other': epoch 2, 8"], "{other}");
    assert_eq!(fs::read(site.signer_bundle()).unwrap(), test_generation_2);
    let base = ahu::Bundle::from_bytes(&other_generation_1).unwrap();
    let delta = ahu::Bundle::from_bytes(&fs::read(root.join("other.delta.ahu")).unwrap()).unwrap();
    assert_eq!(
        ahu::materialize(&base, &delta).unwrap(),
        fs::read(&other_bundle).unwrap()
    );

    // A CA the pass was not asked about is not opened: one whose source
    // cannot even be set up does not stand in the way of the others.
    let two = fs::read_to_string(root.join("two.toml")).unwrap();
    fs::write(
        root.join("three.toml"),
        format!(
            r#"{two}
[[ca]]
label = "away"
seal_key = "{root}/seal.p8"
seal_cert = "{root}/seal-cert.der"

[ca.source]
type = "crl"
url = "http://127.0.0.1:9/away.crl"
issuer_cert = "{root}/no-such-issuer.der"

[ca.signing_key]
type = "file"
path = "{root}/ocsp.p8"
"#,
            root = root.display()
        ),
    )
    .unwrap();
    site.revoke(6);
    let beside = ok(hoike(
        root,
        &["sign", "--config", "three.toml", "--ca", "test"],
    ));
    assert_eq!(summary(&beside), ["CA 'test': epoch 3, 6"], "{beside}");
    let all = refused(hoike(root, &["sign", "--config", "three.toml"]));
    assert!(all.contains("away"), "{all}");
    assert!(summary(&all).is_empty(), "{all}");
}

/// The events of an audit file, in order: `(event, the record's line)`.
fn audit_records(path: &Path) -> Vec<(String, String)> {
    fs::read_to_string(path)
        .unwrap()
        .lines()
        .map(|line| {
            let event = line
                .split("\"event\":\"")
                .nth(1)
                .and_then(|rest| rest.split('"').next())
                .unwrap_or_else(|| panic!("no event in: {line}"));
            (event.to_string(), line.to_string())
        })
        .collect()
}

/// A signing host that is never left running has no other record of what it
/// signed: with `[audit]` a pass writes the file a server would, and the
/// chain runs on from one pass to the next.
#[test]
fn a_pass_is_in_the_audit_file() {
    let site = Site::new();
    let root = site.root();
    let audit = root.join("audit.jsonl");
    let config = fs::read_to_string(root.join("signer.toml")).unwrap();
    fs::write(
        root.join("audited.toml"),
        format!("{config}\n[audit]\npath = \"{}\"\n", audit.display()),
    )
    .unwrap();
    let pass = || hoike(root, &["sign", "--config", "audited.toml"]);
    let events = || -> Vec<String> {
        audit_records(&audit)
            .into_iter()
            .map(|(event, _)| event)
            .collect()
    };

    site.revoke(30);
    ok(pass());
    assert_eq!(
        events(),
        [
            "audit_log_opened",
            "bundle_install",
            "bundle_install_committed",
            "signer_generation"
        ]
    );
    site.revoke(31);
    ok(pass());
    let records = audit_records(&audit);
    let generations: Vec<&String> = records
        .iter()
        .filter(|(event, _)| event == "signer_generation")
        .map(|(_, line)| line)
        .collect();
    assert_eq!(generations.len(), 2, "{records:?}");
    for (line, epoch, entries) in [(generations[0], 1, 30), (generations[1], 2, 31)] {
        for field in [
            "\"ca\":\"test\"".to_string(),
            "\"trigger\":\"command\"".to_string(),
            format!("\"epoch\":{epoch}"),
            format!("\"entry_count\":{entries}"),
        ] {
            assert!(line.contains(&field), "no {field} in {line}");
        }
    }
    assert!(generations[1].contains("\"kept\":"), "{}", generations[1]);
    let opened: Vec<&String> = records
        .iter()
        .filter(|(event, _)| event == "audit_log_opened")
        .map(|(_, line)| line)
        .collect();
    assert_eq!(opened.len(), 2);
    assert!(opened[1].contains("\"command\":\"sign\""), "{}", opened[1]);

    // A pass that fails is recorded as one.
    fs::remove_file(root.join("test.crl")).unwrap();
    let failed = refused(pass());
    assert!(failed.contains("Signing pass failed"), "{failed}");
    let last = events();
    assert_eq!(last.last().unwrap(), "signer_generation_failed");
    site.revoke(31);

    // While another process holds the state directory the file is not this
    // one's to write: a refused pass leaves it as it was.
    let before = fs::read(&audit).unwrap();
    {
        let _running = hoike_core::StateDirectoryLock::acquire(&root.join("signer/state")).unwrap();
        let locked = refused(pass());
        assert!(locked.contains("Failed to lock"), "{locked}");
    }
    assert_eq!(fs::read(&audit).unwrap(), before);

    // One chain, from the first pass to the last.
    ok(pass());
    let verified = ok(hoike(root, &["audit", "verify", "audit.jsonl"]));
    assert!(verified.contains("the chain holds"), "{verified}");
    let count = audit_records(&audit).len();
    assert!(
        verified.contains(&format!("sequence 1 to {count}")),
        "{verified}"
    );
}

/// The same rule for a server: one that cannot take the state directory has
/// not started, and writes nothing into the audit file of the one that has.
#[test]
fn a_server_that_cannot_take_the_state_directory_leaves_the_audit_file_alone() {
    let site = Site::new();
    let root = site.root();
    let audit = root.join("audit.jsonl");
    let config = fs::read_to_string(root.join("signer.toml")).unwrap();
    fs::write(
        root.join("audited.toml"),
        format!("{config}\n[audit]\npath = \"{}\"\n", audit.display()),
    )
    .unwrap();
    site.revoke(3);
    ok(hoike(root, &["sign", "--config", "audited.toml"]));
    let before = fs::read(&audit).unwrap();

    let _running = hoike_core::StateDirectoryLock::acquire(&root.join("signer/state")).unwrap();
    let second = refused(hoike(root, &["serve", "--config", "audited.toml"]));
    assert!(second.contains("Failed to lock"), "{second}");
    assert_eq!(
        fs::read(&audit).unwrap(),
        before,
        "a server that did not start wrote to the audit file"
    );
}

/// With a checkpoint key, a pass signs for its own records before it exits:
/// nothing a pass wrote waits for the next one to be signed for.
#[test]
fn a_pass_signs_for_what_it_wrote_in_the_audit_file() {
    use ed25519_dalek::pkcs8::{EncodePrivateKey, EncodePublicKey};
    let site = Site::new();
    let root = site.root();
    let audit = root.join("audit.jsonl");
    let key = ed25519_dalek::SigningKey::from_bytes(&[0x61; 32]);
    fs::write(
        root.join("audit-key.pem"),
        key.to_pkcs8_pem(Default::default()).unwrap().as_bytes(),
    )
    .unwrap();
    fs::write(
        root.join("audit-key.pub.pem"),
        key.verifying_key()
            .to_public_key_pem(Default::default())
            .unwrap(),
    )
    .unwrap();
    let config = fs::read_to_string(root.join("signer.toml")).unwrap();
    fs::write(
        root.join("audited.toml"),
        format!(
            "{config}\n[audit]\npath = \"{}\"\ncheckpoint_key = \"{}/audit-key.pem\"\n",
            audit.display(),
            root.display()
        ),
    )
    .unwrap();
    let verify = || {
        ok(hoike(
            root,
            &[
                "audit",
                "verify",
                "--checkpoint-key",
                "audit-key.pub.pem",
                "audit.jsonl",
            ],
        ))
    };

    // A key everyone can read: the pass signs with it, and says what that
    // key is then worth.
    let key_mode = |mode: u32| {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(root.join("audit-key.pem"), fs::Permissions::from_mode(mode)).unwrap();
    };
    key_mode(0o644);
    site.revoke(4);
    let said = ok(hoike(root, &["sign", "--config", "audited.toml"]));
    assert!(
        said.contains("audit-key.pem is mode 0644") && said.contains("Make it 0400"),
        "{said}"
    );
    key_mode(0o400);
    let records = audit_records(&audit);
    assert_eq!(records.last().unwrap().0, "audit_checkpoint", "{records:?}");
    let verified = verify();
    assert!(
        verified.contains(&format!("through sequence {}", records.len())),
        "{verified}"
    );

    // A failed pass too.
    fs::remove_file(root.join("test.crl")).unwrap();
    let said = refused(hoike(root, &["sign", "--config", "audited.toml"]));
    assert!(
        !said.contains("is mode"),
        "the key is its owner's now: {said}"
    );
    let records = audit_records(&audit);
    let events: Vec<&str> = records.iter().map(|(event, _)| event.as_str()).collect();
    assert_eq!(
        events[events.len() - 2..],
        ["signer_generation_failed", "audit_checkpoint"],
        "{events:?}"
    );
    let verified = verify();
    assert!(
        verified.contains(&format!("through sequence {}", records.len())),
        "{verified}"
    );
}

/// Between two passes the audit file is whatever was left in it, and the
/// second pass writes on from its last line. A last record changed in
/// between passes the chain — nothing follows it to name it — so the pass
/// holds the file to the head it kept in the state directory, and says so
/// in the record of its start.
#[test]
fn a_pass_reports_an_audit_file_changed_since_the_one_before() {
    let site = Site::new();
    let root = site.root();
    let audit = root.join("audit.jsonl");
    let config = fs::read_to_string(root.join("signer.toml")).unwrap();
    fs::write(
        root.join("audited.toml"),
        format!("{config}\n[audit]\npath = \"{}\"\n", audit.display()),
    )
    .unwrap();
    let pass = || hoike(root, &["sign", "--config", "audited.toml"]);
    let opened = || -> Vec<String> {
        audit_records(&audit)
            .into_iter()
            .filter(|(event, _)| event == "audit_log_opened")
            .map(|(_, line)| line)
            .collect()
    };

    site.revoke(30);
    ok(pass());
    site.revoke(31);
    ok(pass());
    let starts = opened();
    assert!(starts[0].contains("\"resume\":\"new\""), "{}", starts[0]);
    assert!(
        starts[1].contains("\"resume\":\"continues\""),
        "{}",
        starts[1]
    );
    ok(hoike(root, &["audit", "verify", "audit.jsonl"]));

    // The last record now says another entry count. It is the last line, so
    // the chain alone has nothing to hold it to.
    let text = fs::read_to_string(&audit).unwrap();
    let changed = text.replace("\"entry_count\":31", "\"entry_count\":13");
    assert_ne!(changed, text);
    fs::write(&audit, changed).unwrap();
    ok(hoike(root, &["audit", "verify", "audit.jsonl"]));

    site.revoke(32);
    let said = ok(pass());
    assert!(
        said.contains("does not end where this node left it"),
        "{said}"
    );
    let starts = opened();
    assert!(
        starts[2].contains("\"resume\":\"mismatch\""),
        "{}",
        starts[2]
    );
    let verified = refused(hoike(root, &["audit", "verify", "audit.jsonl"]));
    assert!(
        verified.contains("while the node was stopped"),
        "{verified}"
    );

    // The pass after that found the file as the one before left it.
    site.revoke(33);
    ok(pass());
    assert!(
        opened()[3].contains("\"resume\":\"continues\""),
        "{:?}",
        opened()
    );
}
