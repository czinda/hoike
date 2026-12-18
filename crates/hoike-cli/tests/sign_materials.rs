//! F07 — explicit production seal pair and loaded-key separation at the real
//! one-shot `hoike sign` boundary.
//!
//! File signing without a complete `--seal-key`/`--seal-cert` pair must fail
//! before anything is written; the same key material configured as both the
//! OCSP signing key and the seal key (through different file names) must be
//! rejected; explicit `--demo-key` generates a distinct ephemeral seal pair;
//! and a failed signing run must not modify a previously written output.
//!
//! The seal key may be ECDSA P-256, ML-DSA or RSA. The second half of this
//! file drives each of those through the binaries an operator runs —
//! `hoike sign --seal-key/--seal-alg`, `ahu apply`, `ahu inspect` and
//! `hoike check` — with key files in the encodings OpenSSL writes.

use der::{Decode, Encode};
use p256::ecdsa::{SigningKey, signature::Signer};
use p256::pkcs8::EncodePrivateKey;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use std::{fs, process::Stdio};

fn now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs()
}

fn key(seed: u8) -> SigningKey {
    SigningKey::from_bytes((&[seed; 32]).into()).unwrap()
}

fn write_pkcs8(path: &Path, key: &SigningKey) {
    fs::write(path, key.to_pkcs8_der().unwrap().as_bytes()).unwrap();
}

/// Re-issue `generate_seal_cert`'s certificate with a fresh validity window,
/// as the repository's other synthetic fixtures do.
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

struct SignFixture {
    dir: tempfile::TempDir,
    crl: PathBuf,
    issuer: PathBuf,
    ocsp_key: PathBuf,
    seal_key: PathBuf,
    seal_cert: PathBuf,
    output: PathBuf,
}

impl SignFixture {
    fn new() -> Self {
        let dir = tempfile::tempdir().unwrap();
        let now = now();
        // The CRL issuer is independent from the OCSP signing and seal keys.
        let issuer_key = key(0x21);
        let issuer_der = certificate(&issuer_key, now - 60, now + 86400);
        let issuer = dir.path().join("issuer.der");
        fs::write(&issuer, &issuer_der).unwrap();

        // A real signed CRL with a fresh window, issued by that certificate.
        let crl = dir.path().join("test.crl");
        let crl_der = signed_crl(&issuer_key, &issuer_der, now);
        fs::write(&crl, &crl_der).unwrap();

        // Distinct OCSP signing and seal material.
        let ocsp_key = dir.path().join("ocsp.p8");
        write_pkcs8(&ocsp_key, &key(0x31));
        let seal_key = dir.path().join("seal.p8");
        write_pkcs8(&seal_key, &key(0x37));
        let seal_cert = dir.path().join("seal-cert.der");
        fs::write(&seal_cert, certificate(&key(0x37), now - 60, now + 86400)).unwrap();

        let output = dir.path().join("out.ahu");
        Self {
            dir,
            crl,
            issuer,
            ocsp_key,
            seal_key,
            seal_cert,
            output,
        }
    }

    fn sign(&self, extra: &[&str]) -> Output {
        Command::new(env!("CARGO_BIN_EXE_hoike"))
            .arg("sign")
            .arg("--ca")
            .arg("test")
            .arg("--crl")
            .arg(&self.crl)
            .arg("--issuer")
            .arg(&self.issuer)
            .arg("--output")
            .arg(&self.output)
            .args(extra)
            .env_remove("RUST_LOG")
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .output()
            .expect("failed to run hoike sign")
    }

    fn dir(&self) -> &Path {
        self.dir.path()
    }
}

/// Build a real ECDSA-signed CRL issued by `issuer_key`, matching the issuer
/// certificate's subject, with a fresh thisUpdate/nextUpdate window.
fn signed_crl(issuer_key: &SigningKey, issuer_der: &[u8], now: u64) -> Vec<u8> {
    use x509_cert::crl::{CertificateList, RevokedCert, TbsCertList};
    let cert = x509_cert::Certificate::from_der(issuer_der).unwrap();
    let time = |seconds: u64| {
        x509_cert::time::Time::GeneralTime(
            der::asn1::GeneralizedTime::from_unix_duration(Duration::from_secs(seconds)).unwrap(),
        )
    };
    let sha256_with_ecdsa = const_oid::ObjectIdentifier::new_unwrap("1.2.840.10045.4.3.2");
    let alg = spki::AlgorithmIdentifierOwned {
        oid: sha256_with_ecdsa,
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
    let crl = CertificateList {
        tbs_cert_list: tbs,
        signature_algorithm: alg,
        signature: der::asn1::BitString::from_bytes(sig.to_der().as_bytes()).unwrap(),
    };
    crl.to_der().unwrap()
}

fn stderr(output: &Output) -> String {
    String::from_utf8_lossy(&output.stderr).into_owned()
}

/// F07: one-shot file signing without a complete seal pair fails before
/// anything is produced.
#[test]
fn one_shot_missing_seal_cert_fails_before_production() {
    let fixture = SignFixture::new();
    let output = fixture.sign(&["--signing-key", fixture.ocsp_key.to_str().unwrap()]);
    let stderr = stderr(&output);
    assert!(
        !output.status.success(),
        "must fail without seal material; stderr:\n{stderr}"
    );
    assert!(stderr.to_lowercase().contains("seal"), "got: {stderr}");
    assert!(
        !fixture.output.exists(),
        "nothing may be written on a failed run"
    );
}

/// F07: a half-configured seal pair is always an error.
#[test]
fn one_shot_half_configured_seal_pair_is_rejected() {
    let fixture = SignFixture::new();
    for extra in [
        vec![
            "--signing-key",
            fixture.ocsp_key.to_str().unwrap(),
            "--seal-key",
            fixture.seal_key.to_str().unwrap(),
        ],
        vec![
            "--signing-key",
            fixture.ocsp_key.to_str().unwrap(),
            "--seal-cert",
            fixture.seal_cert.to_str().unwrap(),
        ],
    ] {
        let refs: Vec<&str> = extra.to_vec();
        let output = fixture.sign(&refs);
        let stderr = stderr(&output);
        assert!(
            !output.status.success(),
            "half-configured pair must fail; stderr:\n{stderr}"
        );
        assert!(stderr.to_lowercase().contains("seal"), "got: {stderr}");
    }
    assert!(!fixture.output.exists());
}

/// F07: one-shot file signing with a complete, independent seal pair
/// succeeds and produces a parseable bundle.
#[test]
fn one_shot_file_signing_with_separate_pair_succeeds() {
    let fixture = SignFixture::new();
    let output = fixture.sign(&[
        "--signing-key",
        fixture.ocsp_key.to_str().unwrap(),
        "--seal-key",
        fixture.seal_key.to_str().unwrap(),
        "--seal-cert",
        fixture.seal_cert.to_str().unwrap(),
    ]);
    assert!(
        output.status.success(),
        "signing with a separate seal pair must succeed; stderr:\n{}",
        stderr(&output)
    );
    let bytes = fs::read(&fixture.output).unwrap();
    let bundle = ahu::Bundle::from_bytes(&bytes).unwrap();
    assert!(bundle.manifest.entry_count >= 1);
}

/// F07: the same key material configured as both the OCSP signing key and
/// the seal key is rejected even through different file names, and a failed
/// run does not modify a previously written output.
#[test]
fn one_shot_same_key_under_different_paths_is_rejected() {
    let fixture = SignFixture::new();
    // Publish a good generation first.
    let good = fixture.sign(&[
        "--signing-key",
        fixture.ocsp_key.to_str().unwrap(),
        "--seal-key",
        fixture.seal_key.to_str().unwrap(),
        "--seal-cert",
        fixture.seal_cert.to_str().unwrap(),
    ]);
    assert!(good.status.success(), "control run must succeed");
    let prior = fs::read(&fixture.output).unwrap();

    // The OCSP signing key copied under a different name as the seal key,
    // with a matching seal certificate, so only key separation can reject it.
    let ocsp_material = fs::read(&fixture.ocsp_key).unwrap();
    let alias = fixture.dir().join("seal-alias.p8");
    fs::write(&alias, &ocsp_material).unwrap();
    let alias_cert = fixture.dir().join("seal-alias-cert.der");
    fs::write(
        &alias_cert,
        certificate(&key(0x31), now() - 60, now() + 86400),
    )
    .unwrap();

    let output = fixture.sign(&[
        "--signing-key",
        fixture.ocsp_key.to_str().unwrap(),
        "--seal-key",
        alias.to_str().unwrap(),
        "--seal-cert",
        alias_cert.to_str().unwrap(),
    ]);
    let stderr = stderr(&output);
    assert!(
        !output.status.success(),
        "same OCSP/seal key must be rejected; stderr:\n{stderr}"
    );
    assert!(stderr.to_lowercase().contains("seal"), "got: {stderr}");
    assert_eq!(
        fs::read(&fixture.output).unwrap(),
        prior,
        "previously written output must be untouched"
    );
}

/// F07: explicit demo signing generates a distinct ephemeral seal pair and
/// succeeds without any seal input.
#[test]
fn one_shot_demo_key_generates_distinct_seal_material() {
    let fixture = SignFixture::new();
    let output = fixture.sign(&["--demo-key"]);
    assert!(
        output.status.success(),
        "explicit demo signing must succeed; stderr:\n{}",
        stderr(&output)
    );
    let bytes = fs::read(&fixture.output).unwrap();
    let bundle = ahu::Bundle::from_bytes(&bytes).unwrap();
    assert!(bundle.manifest.entry_count >= 1);

    // Demo with a half-configured pair still fails.
    let output = fixture.sign(&[
        "--demo-key",
        "--seal-key",
        fixture.seal_key.to_str().unwrap(),
    ]);
    let stderr = stderr(&output);
    assert!(
        !output.status.success(),
        "demo half pair must fail; stderr:\n{stderr}"
    );
}

/// F07: the classical ECDSA signer of dual-algorithm production is covered
/// by the separation preflight — an explicit seal pair equal to the demo
/// classical key is rejected, an independent pair succeeds.
#[test]
fn one_shot_dual_algorithm_classical_signer_is_separation_checked() {
    let fixture = SignFixture::new();

    // Control: demo classical + demo PQ signer with an independent seal pair.
    let output = fixture.sign(&[
        "--demo-key",
        "--dual-alg",
        "ml-dsa-65",
        "--seal-key",
        fixture.seal_key.to_str().unwrap(),
        "--seal-cert",
        fixture.seal_cert.to_str().unwrap(),
    ]);
    assert!(
        output.status.success(),
        "dual-alg with an independent seal pair must succeed; stderr:\n{}",
        stderr(&output)
    );
    let bytes = fs::read(&fixture.output).unwrap();
    assert!(
        ahu::Bundle::from_bytes(&bytes)
            .unwrap()
            .manifest
            .entry_count
            >= 1
    );

    // The fixed demo OCSP key configured as the seal key (with a matching
    // certificate, so the pair itself is valid) must be rejected by the
    // dual-algorithm classical-signer separation check.
    let demo_key = key(42);
    let demo_key_path = fixture.dir().join("demo-as-seal.p8");
    write_pkcs8(&demo_key_path, &demo_key);
    let demo_cert_path = fixture.dir().join("demo-as-seal-cert.der");
    let now = now();
    fs::write(
        &demo_cert_path,
        certificate(&demo_key, now - 60, now + 86400),
    )
    .unwrap();

    let output = fixture.sign(&[
        "--demo-key",
        "--dual-alg",
        "ml-dsa-65",
        "--seal-key",
        demo_key_path.to_str().unwrap(),
        "--seal-cert",
        demo_cert_path.to_str().unwrap(),
    ]);
    let stderr = stderr(&output);
    assert!(
        !output.status.success(),
        "dual-alg classical signer equal to the seal key must fail; stderr:\n{stderr}"
    );
    assert!(
        stderr.to_lowercase().contains("seal"),
        "error must identify the seal material: {stderr}"
    );
}

// ---------------------------------------------------------------------------
// ML-DSA and RSA seal keys at the command line
// ---------------------------------------------------------------------------

/// An ML-DSA private key in the RFC 9881 `seed` encoding: a PKCS#8
/// OneAsymmetricKey whose privateKey is `[0] IMPLICIT OCTET STRING` (32-byte
/// seed). `set` is 44, 65 or 87.
fn ml_dsa_pkcs8(set: u16, seed: u8) -> Vec<u8> {
    let arc = match set {
        44 => 0x11,
        65 => 0x12,
        87 => 0x13,
        other => panic!("no ML-DSA-{other}"),
    };
    let mut der = vec![
        0x30, 0x34, // OneAsymmetricKey
        0x02, 0x01, 0x00, // version 0
        0x30, 0x0B, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x03,
        arc, // id-ml-dsa-*
        0x04, 0x22, 0x80, 0x20, // privateKey { seed [0] }
    ];
    der.extend_from_slice(&[seed; 32]);
    der
}

fn rsa_pkcs8(bits: usize) -> Vec<u8> {
    use aws_lc_rs::encoding::AsDer;
    let size = match bits {
        2048 => aws_lc_rs::rsa::KeySize::Rsa2048,
        3072 => aws_lc_rs::rsa::KeySize::Rsa3072,
        other => panic!("unsupported test RSA size {other}"),
    };
    aws_lc_rs::rsa::KeyPair::generate(size)
        .unwrap()
        .as_der()
        .unwrap()
        .as_ref()
        .to_vec()
}

/// A seal key file and the certificate that goes with it.
struct SealFiles {
    key: PathBuf,
    cert: PathBuf,
    cert_der: Vec<u8>,
}

impl SealFiles {
    /// Write `pkcs8` as `<name>.p8` with a fresh self-signed certificate
    /// beside it (made through the library, as a deployment's CA would).
    fn write(dir: &Path, name: &str, pkcs8: &[u8], seal_alg: Option<&str>) -> Self {
        let key = dir.join(format!("{name}.p8"));
        fs::write(&key, pkcs8).unwrap();
        let loaded = hoike_sign::load_seal_key(
            &key,
            seal_alg,
            &hoike_sign::crypto::CryptoPolicy::compatibility(),
        )
        .unwrap();
        let cert_der = hoike_sign::generate_seal_cert_for_key(&loaded).unwrap();
        let cert = dir.join(format!("{name}.der"));
        fs::write(&cert, &cert_der).unwrap();
        Self {
            key,
            cert,
            cert_der,
        }
    }

    fn key(&self) -> &str {
        self.key.to_str().unwrap()
    }

    fn cert(&self) -> &str {
        self.cert.to_str().unwrap()
    }
}

fn ahu(dir: &Path, args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_ahu"))
        .current_dir(dir)
        .args(args)
        .output()
        .expect("failed to run ahu")
}

fn stdout(output: &Output) -> String {
    String::from_utf8_lossy(&output.stdout).into_owned()
}

/// (case, key file, `--seal-alg`, seal algorithm, manifest digest, signer key)
type SealCase<'a> = (&'a str, Vec<u8>, Option<&'a str>, &'a str, &'a str, &'a str);

/// (case, seal key, seal cert, `--seal-alg`, words the refusal must carry)
type RefusedSeal<'a> = (&'a str, &'a str, &'a str, Option<&'a str>, &'a [&'a str]);

/// `hoike sign` seals with whatever key type the file holds: ML-DSA keys
/// are recognized, an RSA key takes RSASSA-PSS/SHA-256 unless `--seal-alg`
/// names another form, and the bundle says which algorithm sealed it.
#[test]
fn one_shot_seals_with_ml_dsa_and_rsa_keys() {
    let fixture = SignFixture::new();
    let rsa2048 = rsa_pkcs8(2048);
    let rsa3072 = rsa_pkcs8(3072);
    let p256 = key(0x37).to_pkcs8_der().unwrap().as_bytes().to_vec();
    let cases: [SealCase; 8] = [
        (
            "ml-dsa-44",
            ml_dsa_pkcs8(44, 1),
            None,
            "ml-dsa-44",
            "sha512",
            "ml-dsa-44",
        ),
        (
            "ml-dsa-65",
            ml_dsa_pkcs8(65, 2),
            None,
            "ml-dsa-65",
            "sha512",
            "ml-dsa-65",
        ),
        (
            "ml-dsa-87",
            ml_dsa_pkcs8(87, 3),
            None,
            "ml-dsa-87",
            "sha512",
            "ml-dsa-87",
        ),
        (
            "ml-dsa-65-named",
            ml_dsa_pkcs8(65, 4),
            Some("ml-dsa-65"),
            "ml-dsa-65",
            "sha512",
            "ml-dsa-65",
        ),
        (
            "rsa-default",
            rsa2048,
            None,
            "rsa-pss-sha256",
            "sha256",
            "rsa-2048",
        ),
        (
            "rsa-pkcs1",
            rsa3072.clone(),
            Some("rsa-pkcs1-sha384"),
            "rsa-pkcs1-sha384",
            "sha384",
            "rsa-3072",
        ),
        (
            "rsa-pss-512",
            rsa3072,
            Some("rsa-pss-sha512"),
            "rsa-pss-sha512",
            "sha512",
            "rsa-3072",
        ),
        (
            "p256-named",
            p256,
            Some("ecdsa-p256"),
            "ecdsa-p256",
            "sha256",
            "ec-p256",
        ),
    ];
    for (case, pkcs8, seal_alg, algorithm, digest, signer_key) in cases {
        let seal = SealFiles::write(fixture.dir(), case, &pkcs8, seal_alg);
        let mut args = vec![
            "--signing-key",
            fixture.ocsp_key.to_str().unwrap(),
            "--seal-key",
            seal.key(),
            "--seal-cert",
            seal.cert(),
        ];
        if let Some(seal_alg) = seal_alg {
            args.extend(["--seal-alg", seal_alg]);
        }
        let output = fixture.sign(&args);
        assert!(output.status.success(), "{case}: {}", stderr(&output));

        // The seal authenticates under the seal certificate alone.
        let bundle = ahu::Bundle::from_bytes(&fs::read(&fixture.output).unwrap()).unwrap();
        let verified = ahu::verify_seal_with_pins(
            &bundle.manifest_bytes,
            &bundle.seal_bytes,
            std::slice::from_ref(&seal.cert_der),
            now(),
        )
        .unwrap_or_else(|e| panic!("{case}: {e}"));
        assert_eq!(verified.signature_algorithm, algorithm, "{case}");
        assert_eq!(verified.digest_algorithm, digest, "{case}");
        assert_eq!(verified.signer_key, signer_key, "{case}");

        // `ahu inspect` describes the seal without claiming to trust it.
        let inspect = ahu(
            fixture.dir(),
            &["inspect", fixture.output.to_str().unwrap()],
        );
        let text = stdout(&inspect);
        assert!(inspect.status.success(), "{case}: {}", stderr(&inspect));
        for expected in [
            "── Seal ──".to_string(),
            format!("algorithm:      {algorithm}"),
            format!("signer key:     {signer_key}"),
            format!("manifest digest: {digest}"),
            "trust NOT checked".to_string(),
        ] {
            assert!(
                text.contains(&expected),
                "{case}: no '{expected}' in:\n{text}"
            );
        }
    }
}

/// A seal algorithm that does not fit the key, a name that is not a seal
/// algorithm, and a key type the bundle reader cannot verify all stop the
/// run before anything is written, and say what would be accepted.
#[test]
fn one_shot_refuses_a_seal_algorithm_that_does_not_fit_the_key() {
    let fixture = SignFixture::new();
    let rsa = SealFiles::write(fixture.dir(), "rsa", &rsa_pkcs8(2048), None);
    let pq = SealFiles::write(fixture.dir(), "pq", &ml_dsa_pkcs8(65, 9), None);

    // A P-384 key signs OCSP responses, but no reader verifies a P-384 seal.
    let p384 = aws_lc_rs::signature::EcdsaKeyPair::generate(
        &aws_lc_rs::signature::ECDSA_P384_SHA384_ASN1_SIGNING,
    )
    .unwrap()
    .to_pkcs8v1()
    .unwrap();
    let p384_key = fixture.dir().join("p384.p8");
    fs::write(&p384_key, p384.as_ref()).unwrap();

    let cases: [RefusedSeal; 5] = [
        (
            "RSA key, ML-DSA algorithm",
            rsa.key(),
            rsa.cert(),
            Some("ml-dsa-65"),
            &["rsa", "ml-dsa-65"],
        ),
        (
            "ML-DSA key, RSA algorithm",
            pq.key(),
            pq.cert(),
            Some("rsa-pss-sha256"),
            &["ml-dsa-65", "rsa-pss-sha256"],
        ),
        (
            "ML-DSA key, another parameter set",
            pq.key(),
            pq.cert(),
            Some("ml-dsa-87"),
            &["ml-dsa-65", "ml-dsa-87"],
        ),
        (
            "a signing algorithm that is not a seal algorithm",
            fixture.seal_key.to_str().unwrap(),
            fixture.seal_cert.to_str().unwrap(),
            Some("ecdsa-p384"),
            &["not a seal algorithm", "rsa-pss-sha256", "ml-dsa-87"],
        ),
        (
            "P-384 seal key",
            p384_key.to_str().unwrap(),
            fixture.seal_cert.to_str().unwrap(),
            None,
            &["p384", "cannot seal"],
        ),
    ];
    for (case, seal_key, seal_cert, seal_alg, words) in cases {
        let mut args = vec![
            "--signing-key",
            fixture.ocsp_key.to_str().unwrap(),
            "--seal-key",
            seal_key,
            "--seal-cert",
            seal_cert,
        ];
        if let Some(seal_alg) = seal_alg {
            args.extend(["--seal-alg", seal_alg]);
        }
        let output = fixture.sign(&args);
        let stderr = stderr(&output);
        assert!(
            !output.status.success(),
            "{case} must fail; stderr:\n{stderr}"
        );
        for word in words {
            assert!(stderr.contains(word), "{case}: no '{word}' in:\n{stderr}");
        }
        assert!(!fixture.output.exists(), "{case}: nothing may be written");
    }

    // `--seal-alg` selects the algorithm of a seal key; alone it is an error.
    let output = fixture.sign(&["--demo-key", "--seal-alg", "ml-dsa-65"]);
    assert!(!output.status.success());
    assert!(
        stderr(&output).contains("--seal-key"),
        "{}",
        stderr(&output)
    );
    assert!(!fixture.output.exists());
}

/// `ahu apply` re-seals the materialized bundle with any seal key type, and
/// authenticates inputs whatever algorithm sealed them — here an ML-DSA
/// sealed base and delta become an RSA-sealed full bundle.
#[test]
fn ahu_apply_reseals_across_seal_algorithms() {
    let fixture = SignFixture::new();
    let pq_pkcs8 = ml_dsa_pkcs8(87, 5);
    let pq = SealFiles::write(fixture.dir(), "pq", &pq_pkcs8, None);
    let rsa = SealFiles::write(
        fixture.dir(),
        "rsa",
        &rsa_pkcs8(3072),
        Some("rsa-pss-sha384"),
    );

    // Base: a real signed generation sealed with ML-DSA-87.
    let base_path = fixture.dir().join("base.ahu");
    let signed = fixture.sign(&[
        "--signing-key",
        fixture.ocsp_key.to_str().unwrap(),
        "--seal-key",
        pq.key(),
        "--seal-cert",
        pq.cert(),
    ]);
    assert!(signed.status.success(), "{}", stderr(&signed));
    fs::rename(&fixture.output, &base_path).unwrap();
    let base = ahu::Bundle::from_bytes(&fs::read(&base_path).unwrap()).unwrap();

    // Delta: one added entry on top of that base, sealed by the same signer.
    let base_digest = ahu::manifest_digest(&base.manifest_bytes);
    let mut manifest = base.manifest.clone();
    manifest.bundle_type = ahu::BundleType::Delta;
    manifest.continuity = ahu::Continuity {
        prev_manifest_digest: Some(base_digest),
        base_manifest_digest: Some(base_digest),
        chain_length: 1,
    };
    for scope in &mut manifest.ca_scopes {
        scope.epoch += 1;
    }
    let pq_key = hoike_sign::load_seal_key(
        &pq.key,
        None,
        &hoike_sign::crypto::CryptoPolicy::compatibility(),
    )
    .unwrap();
    let mut builder = ahu::BundleBuilder::new(manifest);
    builder.add_entry([0xEE; 32], b"added-response".to_vec());
    let delta = builder
        .build(|m| {
            hoike_sign::create_cms_seal(m, &pq_key, &pq.cert_der)
                .map_err(|e| ahu::AhuError::SealInvalid(e.to_string()))
        })
        .unwrap();
    let delta_path = fixture.dir().join("delta.ahu");
    fs::write(&delta_path, delta).unwrap();

    let out_path = fixture.dir().join("applied.ahu");
    let apply = |seal_alg: &str, pin: &str| {
        ahu(
            fixture.dir(),
            &[
                "apply",
                "base.ahu",
                "delta.ahu",
                "--output",
                "applied.ahu",
                "--seal-key",
                rsa.key(),
                "--seal-cert",
                rsa.cert(),
                "--seal-alg",
                seal_alg,
                "--input-signer-pin",
                pin,
            ],
        )
    };

    // The inputs must authenticate under the pinned signer, whatever its
    // algorithm; the output signer's own certificate is not that pin.
    let wrong_pin = apply("rsa-pss-sha384", rsa.cert());
    assert!(!wrong_pin.status.success(), "{}", stdout(&wrong_pin));
    assert!(!out_path.exists());

    // The algorithm must fit the output seal key.
    let misfit = apply("ml-dsa-87", pq.cert());
    assert!(!misfit.status.success());
    assert!(stderr(&misfit).contains("ml-dsa-87"), "{}", stderr(&misfit));
    assert!(!out_path.exists());

    let applied = apply("rsa-pss-sha384", pq.cert());
    assert!(applied.status.success(), "{}", stderr(&applied));
    assert!(
        stdout(&applied).contains("CMS sealed (rsa-pss-sha384)"),
        "{}",
        stdout(&applied)
    );
    let output = ahu::Bundle::from_bytes(&fs::read(&out_path).unwrap()).unwrap();
    assert_eq!(output.manifest.bundle_type, ahu::BundleType::Full);
    assert_eq!(output.manifest.entry_count, base.manifest.entry_count + 1);
    let verified = ahu::verify_seal_with_pins(
        &output.manifest_bytes,
        &output.seal_bytes,
        std::slice::from_ref(&rsa.cert_der),
        now(),
    )
    .unwrap();
    assert_eq!(verified.signature_algorithm, "rsa-pss-sha384");
    assert_eq!(verified.signer_key, "rsa-3072");
}

/// A signer configuration for `hoike check`: file signing key, CRL source,
/// and the given seal lines and `[crypto]` section.
fn check_config(
    fixture: &SignFixture,
    name: &str,
    sig_alg: &str,
    signing_key: &Path,
    seal: &str,
    crypto: &str,
) -> PathBuf {
    let dir = fixture.dir();
    let path = dir.join(format!("check-{name}.toml"));
    fs::write(
        &path,
        format!(
            r#"
[server]
mode = "signer"

[storage]
bundle_dir = "{dir}/bundles"
state_db = "{dir}/state"
allow_unauthenticated_bundles = true
{crypto}
[[ca]]
label = "test"
sig_alg = "{sig_alg}"
{seal}
[ca.source]
type = "crl"
path = "{crl}"
issuer_cert = "{issuer}"

[ca.signing_key]
type = "file"
path = "{signing_key}"
"#,
            dir = dir.display(),
            crl = fixture.crl.display(),
            issuer = fixture.issuer.display(),
            signing_key = signing_key.display(),
        ),
    )
    .unwrap();
    path
}

fn check(config: &Path) -> Output {
    Command::new(env!("CARGO_BIN_EXE_hoike"))
        .args(["check", "--config", config.to_str().unwrap()])
        .env("RUST_LOG", "error")
        .output()
        .expect("failed to run hoike check")
}

/// `hoike check` loads the seal key exactly as the signer will — key type,
/// `seal_alg`, `[crypto]` policy, a real seal verified against `seal_cert` —
/// reports what it found, and fails where a signing pass would.
#[test]
fn check_reports_and_validates_the_seal_key() {
    let fixture = SignFixture::new();
    let rsa = SealFiles::write(fixture.dir(), "rsa", &rsa_pkcs8(3072), None);
    let pq = SealFiles::write(fixture.dir(), "pq", &ml_dsa_pkcs8(87, 6), None);
    let pq_signing = fixture.dir().join("ocsp-ml-dsa.p8");
    fs::write(&pq_signing, ml_dsa_pkcs8(87, 7)).unwrap();
    let pair = |seal: &SealFiles, seal_alg: Option<&str>| {
        let alg = seal_alg
            .map(|alg| format!("seal_alg = \"{alg}\"\n"))
            .unwrap_or_default();
        format!(
            "seal_key = \"{}\"\nseal_cert = \"{}\"\n{alg}",
            seal.key(),
            seal.cert()
        )
    };
    let seal_section = |text: &str| {
        text.lines()
            .skip_while(|line| !line.contains("── Seal Key (test) ──"))
            .take(7)
            .collect::<Vec<_>>()
            .join("\n")
    };

    // RSA seal key, algorithm chosen in config.
    let config = check_config(
        &fixture,
        "rsa",
        "ecdsa-p256",
        &fixture.ocsp_key,
        &pair(&rsa, Some("rsa-pss-sha384")),
        "",
    );
    let output = check(&config);
    let section = seal_section(&stdout(&output));
    for expected in [
        "seal_alg:  rsa-pss-sha384",
        "Key:       rsa (3072 bits)",
        "Signer SHA-256:",
        "Policy:    compatibility — allowed",
        "Self-test: seal made and verified against seal_cert",
        "Status:    OK",
    ] {
        assert!(
            section.contains(expected),
            "no '{expected}' in:\n{}\n{}",
            stdout(&output),
            stderr(&output)
        );
    }
    assert!(
        !stderr(&output).contains("post-quantum"),
        "{}",
        stderr(&output)
    );

    // Post-quantum responses under a classical seal: allowed, but flagged —
    // the seal is what an edge authenticates the bundle by.
    let config = check_config(
        &fixture,
        "pq-under-rsa",
        "ml-dsa-87",
        &pq_signing,
        &pair(&rsa, None),
        "",
    );
    let output = check(&config);
    assert!(
        seal_section(&stdout(&output)).contains("seal_alg:  rsa-pss-sha256"),
        "{}",
        stdout(&output)
    );
    let warning = stderr(&output);
    assert!(
        warning.contains("WARNING")
            && warning.contains("post-quantum")
            && warning.contains("rsa-pss-sha256"),
        "{warning}"
    );

    // ML-DSA responses and an ML-DSA seal satisfy CNSA 2.0 without a warning.
    let cnsa2 = "\n[crypto]\npolicy = \"cnsa-2.0\"\n";
    let config = check_config(
        &fixture,
        "cnsa2",
        "ml-dsa-87",
        &pq_signing,
        &pair(&pq, None),
        cnsa2,
    );
    let output = check(&config);
    let section = seal_section(&stdout(&output));
    for expected in [
        "seal_alg:  ml-dsa-87",
        "Policy:    cnsa-2.0 — allowed",
        "Status:    OK",
    ] {
        assert!(
            section.contains(expected),
            "no '{expected}' in:\n{}",
            stdout(&output)
        );
    }
    assert!(
        !stderr(&output).contains("post-quantum"),
        "{}",
        stderr(&output)
    );

    // The same policy refuses a classical seal key: the check fails here
    // rather than the first signing pass.
    for (case, seal) in [
        ("RSA seal", pair(&rsa, Some("rsa-pss-sha384"))),
        (
            "P-256 seal",
            format!(
                "seal_key = \"{}\"\nseal_cert = \"{}\"\n",
                fixture.seal_key.display(),
                fixture.seal_cert.display()
            ),
        ),
    ] {
        let config = check_config(&fixture, "refused", "ml-dsa-87", &pq_signing, &seal, cnsa2);
        let output = check(&config);
        let text = stderr(&output);
        assert!(!output.status.success(), "{case} must fail under cnsa-2.0");
        assert!(
            text.contains("FAIL") && text.contains("seal key") && text.contains("cnsa-2.0"),
            "{case}: {text}"
        );
    }

    // A certificate for another key is caught by the self-test.
    let mismatched = format!(
        "seal_key = \"{}\"\nseal_cert = \"{}\"\n",
        pq.key(),
        rsa.cert()
    );
    let config = check_config(
        &fixture,
        "mismatched",
        "ecdsa-p256",
        &fixture.ocsp_key,
        &mismatched,
        "",
    );
    let output = check(&config);
    assert!(!output.status.success());
    assert!(stderr(&output).contains("FAIL"), "{}", stderr(&output));
}

/// C18: `hoike check` loads a file signing key and applies `[crypto]` policy
/// to it, as it already did for PKCS#11 keys. Each refused configuration
/// here used to exit 0 and fail the node's first signing pass.
#[test]
fn check_loads_file_signing_keys_and_applies_policy() {
    let fixture = SignFixture::new();
    let rsa = SealFiles::write(fixture.dir(), "rsa", &rsa_pkcs8(3072), None);
    let seal = format!(
        "seal_key = \"{}\"\nseal_cert = \"{}\"\n",
        rsa.key(),
        rsa.cert()
    );
    let section = |output: &Output| {
        let text = format!("{}{}", stdout(output), stderr(output));
        assert!(
            text.contains("── Signing Material (test) ──"),
            "no signing material section in:\n{text}"
        );
        text
    };

    // A valid signer: the section says what was evaluated.
    let config = check_config(&fixture, "ok", "ecdsa-p256", &fixture.ocsp_key, &seal, "");
    let text = section(&check(&config));
    for expected in [
        "Policy:    compatibility",
        "sig_alg:   ecdsa-p256 — allowed",
        &format!("Key:       file {} — loaded", fixture.ocsp_key.display()),
        "CertID:    dual — allowed",
        "Responder cert: none configured",
        "Live nonce: off",
    ] {
        assert!(text.contains(expected), "no '{expected}' in:\n{text}");
    }
    assert!(!text.contains("Status:    FAIL"), "{text}");

    // A key the policy forbids. The RSA seal satisfies this policy, so the
    // refusal is the signing key's.
    let p384_only = "\n[crypto]\nallowed_curves = [\"p384\"]\n";
    let config = check_config(
        &fixture,
        "curve",
        "ecdsa-p256",
        &fixture.ocsp_key,
        &seal,
        p384_only,
    );
    let output = check(&config);
    let text = section(&output);
    assert_eq!(output.status.code(), Some(1), "{text}");
    assert!(
        text.contains("Status:    FAIL — CA 'test': sig_alg ecdsa-p256: cryptographic policy")
            && text.contains("forbids the p256 curve"),
        "{text}"
    );

    // A key that is not the type sig_alg names.
    let config = check_config(
        &fixture,
        "mismatch",
        "rsa-pss-sha256",
        &fixture.ocsp_key,
        &seal,
        "",
    );
    let output = check(&config);
    let text = section(&output);
    assert_eq!(output.status.code(), Some(1), "{text}");
    assert!(text.contains("key/algorithm mismatch"), "{text}");

    // SHA-1 CertIDs requested under a policy that refuses them.
    let no_sha1 = "\n[crypto]\nallow_sha1_certid = false\n";
    let config = check_config(
        &fixture,
        "sha1",
        "ecdsa-p256",
        &fixture.ocsp_key,
        &seal,
        no_sha1,
    );
    let output = check(&config);
    let text = section(&output);
    assert_eq!(output.status.code(), Some(1), "{text}");
    assert!(
        text.contains("forbids SHA-1 CertIDs (use certid_compat = \"sha256\")"),
        "{text}"
    );

    // A signing key file that is not there.
    let missing = fixture.dir().join("no-such-key.p8");
    let config = check_config(&fixture, "missing", "ecdsa-p256", &missing, &seal, "");
    let output = check(&config);
    let text = section(&output);
    assert_eq!(output.status.code(), Some(1), "{text}");
    assert!(text.contains("CA 'test': signing key:"), "{text}");
}

/// An edge holds no key: `hoike check` neither prints the section nor opens
/// the key file a stray `signing_key` table names.
#[test]
fn check_does_not_touch_signing_material_on_an_edge() {
    let fixture = SignFixture::new();
    let missing = fixture.dir().join("no-such-key.p8");
    let config = check_config(&fixture, "edge", "ecdsa-p256", &missing, "", "");
    let text = fs::read_to_string(&config)
        .unwrap()
        .replace("mode = \"signer\"", "mode = \"edge\"");
    fs::write(&config, text).unwrap();
    let output = check(&config);
    let text = format!("{}{}", stdout(&output), stderr(&output));
    assert!(text.contains("Mode:      edge"), "{text}");
    assert!(!text.contains("Signing Material"), "{text}");
    assert!(!text.contains("no-such-key.p8"), "{text}");
}

/// A loopback HTTP server that answers every request with `body`, or with
/// `404` when there is none. Returns its base URL.
fn serve_crl(body: Option<Vec<u8>>) -> String {
    use std::io::{Read, Write};
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let url = format!("http://127.0.0.1:{}", listener.local_addr().unwrap().port());
    std::thread::spawn(move || {
        for mut stream in listener.incoming().flatten() {
            let mut head = Vec::new();
            let mut byte = [0u8; 1];
            while !head.ends_with(b"\r\n\r\n") && stream.read(&mut byte).unwrap_or(0) == 1 {
                head.push(byte[0]);
            }
            let (status, body) = match &body {
                Some(body) => ("200 OK", body.as_slice()),
                None => ("404 Not Found", &[][..]),
            };
            let _ = write!(
                stream,
                "HTTP/1.1 {status}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                body.len()
            );
            let _ = stream.write_all(body);
        }
    });
    url
}

/// C3: `hoike sign --crl-url` fetches the CRL and then treats it exactly as a
/// file — and `hoike check --online` fetches and verifies the configured URL
/// without writing a cache.
#[test]
fn a_crl_can_be_fetched_from_a_url() {
    let fixture = SignFixture::new();
    let good = serve_crl(Some(fs::read(&fixture.crl).unwrap()));
    let missing = serve_crl(None);
    let sign = |url: &str| {
        Command::new(env!("CARGO_BIN_EXE_hoike"))
            .args(["sign", "--ca", "test", "--crl-url", url, "--issuer"])
            .arg(&fixture.issuer)
            .arg("--output")
            .arg(&fixture.output)
            .arg("--signing-key")
            .arg(&fixture.ocsp_key)
            .arg("--seal-key")
            .arg(&fixture.seal_key)
            .arg("--seal-cert")
            .arg(&fixture.seal_cert)
            .env_remove("RUST_LOG")
            .output()
            .unwrap()
    };

    let failed = sign(&format!("{missing}/ca.crl"));
    assert!(!failed.status.success());
    assert!(stderr(&failed).contains("HTTP 404"), "{}", stderr(&failed));
    assert!(!fixture.output.exists());

    let signed = sign(&format!("{good}/ca.crl"));
    assert!(signed.status.success(), "{}", stderr(&signed));
    assert!(fixture.output.exists());

    // --crl and --crl-url together are refused by the argument parser.
    let both = Command::new(env!("CARGO_BIN_EXE_hoike"))
        .args(["sign", "--ca", "test", "--crl-url", &good, "--crl"])
        .arg(&fixture.crl)
        .output()
        .unwrap();
    assert!(!both.status.success());

    let config = |name: &str, url: &str| {
        let dir = fixture.dir();
        let path = dir.join(format!("{name}.toml"));
        fs::write(
            &path,
            format!(
                r#"
[server]
mode = "signer"
[storage]
bundle_dir = "{dir}/bundles"
state_db = "{dir}/state-{name}"
seal_signer_pins = ["{seal_cert}"]
[[ca]]
label = "test"
seal_key = "{seal_key}"
seal_cert = "{seal_cert}"
[ca.source]
type = "crl"
url = "{url}/ca.crl"
issuer_cert = "{issuer}"
[ca.signing_key]
type = "file"
path = "{signing_key}"
"#,
                dir = dir.display(),
                issuer = fixture.issuer.display(),
                signing_key = fixture.ocsp_key.display(),
                seal_key = fixture.seal_key.display(),
                seal_cert = fixture.seal_cert.display(),
            ),
        )
        .unwrap();
        path
    };
    let online = |config: &Path| {
        Command::new(env!("CARGO_BIN_EXE_hoike"))
            .args(["check", "--online", "--config", config.to_str().unwrap()])
            .env("RUST_LOG", "error")
            .output()
            .unwrap()
    };

    // Offline: the URL and the empty cache are reported, nothing is fetched.
    let reachable = config("reachable", &good);
    let out = check(&reachable);
    let text = stdout(&out);
    assert!(text.contains("CRL by URL (test)"), "{text}");
    assert!(text.contains("none yet"), "{text}");
    assert!(text.contains("not attempted"), "{text}");

    let out = online(&reachable);
    let text = stdout(&out);
    assert!(
        text.contains("Fetch:     OK — verified"),
        "{text}\n{}",
        stderr(&out)
    );
    assert!(
        !fixture.dir().join("state-reachable/crl-cache").exists(),
        "hoike check must not write the signer's CRL cache"
    );

    let out = online(&config("unreachable", &missing));
    assert!(!out.status.success());
    assert!(stderr(&out).contains("Fetch:     FAIL"), "{}", stderr(&out));
}
