//! PKCS#11 provider against a real token (SoftHSM2).
//!
//! Keys are generated on the token and never leave it. The test covers every
//! hardware algorithm SoftHSM2 can serve — ECDSA P-256/P-384/P-521 through the
//! raw `CKM_ECDSA` mechanism, RSA PKCS#1 v1.5 and RSASSA-PSS through both the
//! combined (`CKM_SHA*_RSA_PKCS[_PSS]`) and raw (`CKM_RSA_PKCS[_PSS]`)
//! mechanisms — plus mechanism discovery, key lookup, the fail-closed cases,
//! session recovery, pool concurrency, the configured orchestration path and
//! live nonce signing.
//!
//! Skipped (with a note on stderr; a failure when `HOIKE_REQUIRE_SOFTHSM` is
//! set, as in CI) when `softhsm2-util`, `pkcs11-tool`, the
//! SoftHSM module or `openssl` is not installed. SoftHSM2 has no ML-DSA, so
//! hardware ML-DSA is not covered here.
//!
//! Everything runs in one test function: `SOFTHSM2_CONF` is process-global
//! and must be set before the module is first loaded.
#![cfg(feature = "pkcs11")]

use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::Arc;

use cryptoki::mechanism::MechanismType;
use der::{Decode, Encode};
use hoike_sign::crypto::encoding::signature_algorithm_identifier;
use hoike_sign::crypto::{
    CryptoError, CryptoPolicy, CryptoProvider, Pkcs11Provider, ProviderSigner, PublicKey,
    SoftwareProvider, pkcs11_signer, signing_algorithm,
};
use hoike_sign::source::unix_now;
use hoike_sign::{
    CaIdentity, CertificateStatus, Epoch, PersistentSources, Pkcs11Config, RevocationSource,
    StatusChange, StatusSnapshot, sign_and_write_scope, verify_ocsp_response_signature_with_policy,
};

const PIN: &str = "648219";
const TOKEN: &str = "hoike-test";

fn softhsm_module() -> Option<PathBuf> {
    [
        "/usr/lib/softhsm/libsofthsm2.so",
        "/usr/lib/x86_64-linux-gnu/softhsm/libsofthsm2.so",
        "/usr/lib/aarch64-linux-gnu/softhsm/libsofthsm2.so",
        "/usr/lib64/pkcs11/libsofthsm2.so",
        "/usr/lib64/softhsm/libsofthsm2.so",
        "/usr/local/lib/softhsm/libsofthsm2.so",
        "/opt/homebrew/lib/softhsm/libsofthsm2.so",
    ]
    .iter()
    .map(PathBuf::from)
    .find(|p| p.exists())
}

fn tool_available(tool: &str, arg: &str) -> bool {
    Command::new(tool).arg(arg).output().is_ok()
}

fn run(tool: &str, dir: &Path, args: &[&str]) -> String {
    let out = Command::new(tool)
        .args(args)
        .current_dir(dir)
        .env("SOFTHSM2_CONF", dir.join("softhsm2.conf"))
        .output()
        .unwrap_or_else(|e| panic!("run {tool}: {e}"));
    let text = format!(
        "{}{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(out.status.success(), "{tool} {args:?} failed:\n{text}");
    text
}

struct Token {
    dir: tempfile::TempDir,
    module: String,
}

impl Token {
    fn pkcs11_tool(&self, args: &[&str]) -> String {
        let mut full = vec!["--module", &self.module, "--login", "--pin", PIN];
        full.extend_from_slice(args);
        run("pkcs11-tool", self.dir.path(), &full)
    }

    fn keygen(&self, key_type: &str, label: &str, id: &str) {
        self.pkcs11_tool(&[
            "--keypairgen",
            "--key-type",
            key_type,
            "--label",
            label,
            "--id",
            id,
        ]);
    }

    fn config(&self, label: Option<&str>, id: Option<&[u8]>) -> Pkcs11Config {
        Pkcs11Config {
            module_path: self.module.clone(),
            slot_id: None,
            token_label: Some(TOKEN.to_string()),
            pin: PIN.to_string(),
            key_label: label.map(str::to_owned),
            key_id: id.map(<[u8]>::to_vec),
            session_pool_size: 3,
        }
    }

    fn signer(&self, label: &str, sig_alg: &str) -> Result<ProviderSigner, CryptoError> {
        pkcs11_signer(
            &self.config(Some(label), None),
            sig_alg,
            &CryptoPolicy::compatibility(),
            &[],
        )
    }
}

/// `openssl dgst -verify` over a signature the token produced.
fn openssl_verifies(dir: &Path, sig_alg: &str, public: &PublicKey, msg: &[u8], sig: &[u8]) {
    let name = |ext: &str| format!("{sig_alg}.{ext}");
    std::fs::write(dir.join(name("pub.der")), public.to_spki_der().unwrap()).unwrap();
    std::fs::write(dir.join(name("msg")), msg).unwrap();
    std::fs::write(dir.join(name("sig")), sig).unwrap();
    let digest = match signing_algorithm(sig_alg).unwrap().signature.digest() {
        Some(hoike_sign::crypto::DigestAlgorithm::Sha384) => "-sha384",
        Some(hoike_sign::crypto::DigestAlgorithm::Sha512) => "-sha512",
        _ => "-sha256",
    };
    let (pub_file, sig_file, msg_file) = (name("pub.der"), name("sig"), name("msg"));
    let mut args = vec![
        "dgst",
        digest,
        "-keyform",
        "DER",
        "-verify",
        &pub_file,
        "-signature",
        &sig_file,
    ];
    if sig_alg.starts_with("rsa-pss") {
        args.extend([
            "-sigopt",
            "rsa_padding_mode:pss",
            "-sigopt",
            "rsa_pss_saltlen:digest",
            "-sigopt",
            "rsa_mgf1_md:",
        ]);
        // The MGF1 digest equals the message digest.
        let last = args.len() - 1;
        args[last] = match digest {
            "-sha384" => "rsa_mgf1_md:sha384",
            "-sha512" => "rsa_mgf1_md:sha512",
            _ => "rsa_mgf1_md:sha256",
        };
    }
    args.push(&msg_file);
    let text = run("openssl", dir, &args);
    assert!(text.contains("Verified OK"), "{sig_alg}: {text}");
}

struct MockSource;

impl RevocationSource for MockSource {
    fn snapshot(&self, _ca: &CaIdentity) -> hoike_sign::Result<StatusSnapshot> {
        let now = unix_now()?;
        Ok(StatusSnapshot {
            entries: [
                (vec![0x01], CertificateStatus::Good),
                (vec![0x02], CertificateStatus::Good),
            ]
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
        Ok(vec![])
    }
    fn supports_streaming(&self) -> bool {
        false
    }
}

/// A certificate for the token key, self-signed *by the token*: an OpenSSL
/// certificate for a throwaway key with the subject key replaced and the
/// signature redone on the HSM.
fn token_certificate(dir: &Path, sig_alg: &str, signer: &ProviderSigner) -> (PathBuf, PathBuf) {
    let throwaway = format!("{sig_alg}.throwaway.pem");
    run(
        "openssl",
        dir,
        &[
            "req",
            "-x509",
            "-newkey",
            "ec",
            "-pkeyopt",
            "ec_paramgen_curve:P-256",
            "-nodes",
            "-keyout",
            "throwaway.key",
            "-subj",
            "/CN=hoike hsm responder",
            "-days",
            "2",
            "-addext",
            "keyUsage=critical,digitalSignature",
            "-outform",
            "DER",
            "-out",
            &throwaway,
        ],
    );
    let mut cert =
        x509_cert::Certificate::from_der(&std::fs::read(dir.join(&throwaway)).unwrap()).unwrap();
    let algorithm = signature_algorithm_identifier(signer.algorithm()).unwrap();
    cert.tbs_certificate.subject_public_key_info =
        spki::SubjectPublicKeyInfoOwned::from_der(&signer.public_key().to_spki_der().unwrap())
            .unwrap();
    cert.tbs_certificate.signature = algorithm.clone();
    cert.signature_algorithm = algorithm;
    let signature = signer
        .sign_message(&cert.tbs_certificate.to_der().unwrap())
        .unwrap();
    cert.signature = der::asn1::BitString::from_bytes(&signature).unwrap();
    let der_path = dir.join(format!("{sig_alg}.hsm.cert.der"));
    let pem_path = dir.join(format!("{sig_alg}.hsm.cert.pem"));
    std::fs::write(&der_path, cert.to_der().unwrap()).unwrap();
    run(
        "openssl",
        dir,
        &[
            "x509",
            "-inform",
            "DER",
            "-in",
            der_path.to_str().unwrap(),
            "-out",
            pem_path.to_str().unwrap(),
        ],
    );
    (pem_path, der_path)
}

fn fresh_seal_cert(key: &p256::ecdsa::SigningKey) -> Vec<u8> {
    use p256::ecdsa::signature::Signer;
    let mut cert =
        x509_cert::Certificate::from_der(&hoike_sign::generate_seal_cert(key).unwrap()).unwrap();
    let now = unix_now().unwrap();
    let time = |seconds: u64| {
        x509_cert::time::Time::UtcTime(
            der::asn1::UtcTime::from_unix_duration(std::time::Duration::from_secs(seconds))
                .unwrap(),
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

/// A configured signer scope whose signing key is on the token.
fn hsm_scope(
    token: &Token,
    sig_alg: &str,
    key_label: &str,
    responder_cert: Option<&Path>,
) -> (hoike_core::Config, PersistentSources, PathBuf) {
    use p256::pkcs8::EncodePrivateKey;
    let dir = token.dir.path();
    let seal_key = p256::ecdsa::SigningKey::from_bytes((&[0x5e; 32]).into()).unwrap();
    let seal_key_path = dir.join("seal.p8");
    std::fs::write(&seal_key_path, seal_key.to_pkcs8_der().unwrap().as_bytes()).unwrap();
    let seal_cert_path = dir.join("seal.der");
    std::fs::write(&seal_cert_path, fresh_seal_cert(&seal_key)).unwrap();
    let bundle_path = dir.join(format!("{sig_alg}-{key_label}.ahu"));
    let responder = responder_cert
        .map(|p| format!("responder_cert = \"{}\"\n", p.display()))
        .unwrap_or_default();
    let config_path = dir.join(format!("{sig_alg}-{key_label}.toml"));
    std::fs::write(
        &config_path,
        format!(
            r#"
[server]
[storage]
bundle_dir = "{dir}/bundles-{alg}-{key_label}"
state_db = "{dir}/state-{alg}-{key_label}"
seal_signer_pins = ["{seal_cert}"]
[[ca]]
label = "test"
issuer_name_der_b64 = "bmFtZQ=="
issuer_key_bytes_b64 = "a2V5"
bundle_file = "{bundle}"
sig_alg = "{alg}"
certid_compat = "sha256"
seal_key = "{seal_key}"
seal_cert = "{seal_cert}"
{responder}
[ca.signing_key]
type = "pkcs11"
module = "{module}"
token_label = "{TOKEN}"
pin = "{PIN}"
key_label = "{key_label}"
session_pool_size = 2
"#,
            dir = dir.display(),
            alg = sig_alg,
            seal_cert = seal_cert_path.display(),
            seal_key = seal_key_path.display(),
            bundle = bundle_path.display(),
            module = token.module,
        ),
    )
    .unwrap();
    let config = hoike_core::Config::from_file(&config_path).unwrap();
    let state_file = config.storage.state_db.join("state.json");
    if !state_file.exists() {
        hoike_core::StateStore::initialize(&state_file).unwrap();
    }
    let mut sources = PersistentSources::new();
    sources.insert("test".to_string(), Box::new(MockSource));
    (config, sources, bundle_path)
}

/// Live nonce signing with the scope's configured key: the response carries
/// the nonce and the configured algorithm, and verifies in Hoike and OpenSSL.
fn assert_live_nonce_signing(
    dir: &Path,
    ca: &hoike_core::config::CaConfig,
    cert_pem: &Path,
    policy: &CryptoPolicy,
) {
    use hoike_sign::live::{
        LiveCertStatus, LiveEcdsaSignature, load_live_material_with_policy, sign_live_response,
    };
    let sig_alg = ca.sig_alg.as_str();
    let mut material = load_live_material_with_policy(ca, policy)
        .unwrap_or_else(|e| panic!("{sig_alg}: live material: {e}"));
    let cert_id = x509_ocsp::CertId {
        hash_algorithm: spki::AlgorithmIdentifierOwned {
            oid: der::asn1::ObjectIdentifier::new_unwrap("2.16.840.1.101.3.4.2.1"),
            parameters: None,
        },
        issuer_name_hash: der::asn1::OctetString::new(vec![0xAA; 32]).unwrap(),
        issuer_key_hash: der::asn1::OctetString::new(vec![0xBB; 32]).unwrap(),
        serial_number: x509_cert::serial_number::SerialNumber::new(&[7u8]).unwrap(),
    };
    let nonce = [0x5a_u8; 32];
    let response = sign_live_response::<_, LiveEcdsaSignature>(
        &cert_id.to_der().unwrap(),
        LiveCertStatus::Good,
        &nonce,
        &material.responder_key_bytes,
        &mut material.key,
        unix_now().unwrap(),
        3600,
        material.responder_cert_der.as_deref(),
    )
    .unwrap_or_else(|e| panic!("{sig_alg}: live signing: {e}"));
    assert_eq!(
        verify_ocsp_response_signature_with_policy(&response, policy)
            .unwrap_or_else(|e| panic!("{sig_alg}: live response: {e}")),
        Some(signing_algorithm(sig_alg).unwrap().signature)
    );
    let parsed = x509_ocsp::OcspResponse::from_der(&response).unwrap();
    let basic =
        x509_ocsp::BasicOcspResponse::from_der(parsed.response_bytes.unwrap().response.as_bytes())
            .unwrap();
    assert_eq!(basic.nonce().unwrap().0.as_bytes(), &nonce);
    if !sig_alg.starts_with("ml-dsa") {
        let file = format!("{sig_alg}-live.ocsp.der");
        std::fs::write(dir.join(&file), &response).unwrap();
        let out = Command::new("openssl")
            .args([
                "ocsp",
                "-respin",
                &file,
                "-VAfile",
                cert_pem.to_str().unwrap(),
            ])
            .current_dir(dir)
            .output()
            .unwrap();
        let text = format!(
            "{}{}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );
        assert!(
            text.contains("Response verify OK"),
            "{sig_alg} live: {text}"
        );
    }
}

fn responses(bundle_path: &Path) -> Vec<Vec<u8>> {
    let bundle = ahu::Bundle::from_file(bundle_path).unwrap();
    bundle
        .index
        .iter()
        .filter_map(|record| bundle.entry_bytes(record).map(<[u8]>::to_vec))
        .collect()
}

/// (sig_alg, key label on the token).
const HARDWARE: &[(&str, &str)] = &[
    ("ecdsa-p256", "p256"),
    ("ecdsa-p384", "p384"),
    ("ecdsa-p521", "p521"),
    ("rsa-pkcs1-sha256", "rsa"),
    ("rsa-pkcs1-sha384", "rsa"),
    ("rsa-pkcs1-sha512", "rsa"),
    ("rsa-pss-sha256", "rsa"),
    ("rsa-pss-sha384", "rsa"),
    ("rsa-pss-sha512", "rsa"),
];

#[test]
fn softhsm_token_signs_every_supported_algorithm() {
    // CI sets HOIKE_REQUIRE_SOFTHSM so a missing token is a failure there,
    // not a silent skip.
    let skip = |what: &str| {
        assert!(
            std::env::var_os("HOIKE_REQUIRE_SOFTHSM").is_none(),
            "HOIKE_REQUIRE_SOFTHSM is set but {what} is not available"
        );
        eprintln!("SKIPPED: {what} is not available");
    };
    let Some(module) = softhsm_module() else {
        skip("the SoftHSM2 PKCS#11 module");
        return;
    };
    for (tool, arg) in [
        ("softhsm2-util", "--version"),
        ("pkcs11-tool", "--help"),
        ("openssl", "version"),
    ] {
        if !tool_available(tool, arg) {
            skip(tool);
            return;
        }
    }

    let dir = tempfile::tempdir().unwrap();
    std::fs::create_dir(dir.path().join("tokens")).unwrap();
    std::fs::write(
        dir.path().join("softhsm2.conf"),
        format!(
            "directories.tokendir = {}\nobjectstore.backend = file\nlog.level = ERROR\n",
            dir.path().join("tokens").display()
        ),
    )
    .unwrap();
    // SAFETY: this is the only test in this binary, and nothing else in the
    // process reads the environment before the module is loaded below.
    unsafe {
        std::env::set_var("SOFTHSM2_CONF", dir.path().join("softhsm2.conf"));
    }
    run(
        "softhsm2-util",
        dir.path(),
        &[
            "--init-token",
            "--free",
            "--label",
            TOKEN,
            "--pin",
            PIN,
            "--so-pin",
            "90817263",
        ],
    );
    let token = Token {
        dir,
        module: module.to_str().unwrap().to_string(),
    };
    let dir = token.dir.path();
    token.keygen("EC:prime256v1", "p256", "01");
    token.keygen("EC:secp384r1", "p384", "02");
    token.keygen("EC:secp521r1", "p521", "03");
    token.keygen("rsa:2048", "rsa", "04");
    // Two keys under one label, and a private key with no public object.
    token.keygen("EC:prime256v1", "twin", "05");
    token.keygen("EC:prime256v1", "twin", "06");
    token.keygen("EC:secp384r1", "private-only", "07");
    token.pkcs11_tool(&["--delete-object", "--type", "pubkey", "--id", "07"]);

    let software = SoftwareProvider::new();
    let policy = CryptoPolicy::compatibility();
    let message = b"hoike pkcs11 softhsm test message";

    // --- Mechanism discovery -------------------------------------------
    let provider = Pkcs11Provider::open(&token.config(None, None)).unwrap();
    let capabilities = provider.capabilities();
    assert!(capabilities.hardware_backed);
    assert!(
        capabilities.verification.is_empty(),
        "an HSM provider must not claim verification it would do in software"
    );
    for (sig_alg, _) in HARDWARE {
        let algorithm = signing_algorithm(sig_alg).unwrap();
        assert!(
            capabilities.can_sign(algorithm.signature, algorithm.key),
            "{sig_alg} not discovered"
        );
    }
    // SoftHSM2 has no ML-DSA: it must not be advertised, and asking for it
    // fails instead of falling back to software.
    let ml_dsa = signing_algorithm("ml-dsa-65").unwrap();
    assert!(!capabilities.can_sign(ml_dsa.signature, ml_dsa.key));
    drop(provider);
    let err = token.signer("p256", "ml-dsa-65").unwrap_err();
    assert!(
        matches!(
            err,
            CryptoError::Unsupported { .. } | CryptoError::KeyMismatch(_)
        ),
        "{err}"
    );

    // --- Every hardware algorithm signs; Hoike and OpenSSL verify -------
    for (sig_alg, label) in HARDWARE {
        let algorithm = signing_algorithm(sig_alg).unwrap();
        let signer = token
            .signer(label, sig_alg)
            .unwrap_or_else(|e| panic!("{sig_alg}: {e}"));
        assert_eq!(signer.provider_name(), "pkcs11");
        assert_eq!(signer.public_key().algorithm(), algorithm.key);
        let signature = signer.sign_message(message).unwrap();
        software
            .verify(
                signer.public_key(),
                &algorithm.signature,
                message,
                &signature,
            )
            .unwrap_or_else(|e| panic!("{sig_alg}: hoike verify: {e}"));
        assert!(
            software
                .verify(
                    signer.public_key(),
                    &algorithm.signature,
                    b"other",
                    &signature
                )
                .is_err()
        );
        openssl_verifies(dir, sig_alg, signer.public_key(), message, &signature);
    }

    // --- Raw RSA mechanisms (DigestInfo built in-process; raw PSS) ------
    let p256_alg = signing_algorithm("ecdsa-p256").unwrap();
    for sig_alg in ["rsa-pkcs1-sha256", "rsa-pkcs1-sha512", "rsa-pss-sha384"] {
        let algorithm = signing_algorithm(sig_alg).unwrap();
        let mut provider = Pkcs11Provider::open(&token.config(None, None)).unwrap();
        provider.retain_mechanisms(|m| {
            *m == MechanismType::RSA_PKCS || *m == MechanismType::RSA_PKCS_PSS
        });
        assert!(
            provider
                .capabilities()
                .can_sign(algorithm.signature, algorithm.key)
        );
        assert!(
            !provider
                .capabilities()
                .can_sign(p256_alg.signature, p256_alg.key)
        );
        let key = provider
            .load_key(Some("rsa"), None, algorithm.signature, &[])
            .unwrap();
        let signer =
            ProviderSigner::new(Arc::new(provider), key, algorithm.signature, &policy).unwrap();
        let signature = signer.sign_message(message).unwrap();
        software
            .verify(
                signer.public_key(),
                &algorithm.signature,
                message,
                &signature,
            )
            .unwrap_or_else(|e| panic!("{sig_alg} (raw): {e}"));
        openssl_verifies(dir, sig_alg, signer.public_key(), message, &signature);
    }

    // --- A token with no usable mechanism fails closed ------------------
    let mut provider = Pkcs11Provider::open(&token.config(None, None)).unwrap();
    provider.retain_mechanisms(|m| *m != MechanismType::ECDSA);
    let p384 = signing_algorithm("ecdsa-p384").unwrap();
    let err = provider
        .load_key(Some("p384"), None, p384.signature, &[])
        .unwrap_err();
    assert!(matches!(err, CryptoError::Unsupported { .. }), "{err}");
    drop(provider);

    // --- Key lookup ------------------------------------------------------
    // By CKA_ID alone.
    let by_id = pkcs11_signer(
        &token.config(None, Some(&[0x02])),
        "ecdsa-p384",
        &policy,
        &[],
    )
    .unwrap();
    assert_eq!(
        by_id.public_key(),
        token.signer("p384", "ecdsa-p384").unwrap().public_key()
    );
    // Label and ID together disambiguate keys that share a label.
    let err = token.signer("twin", "ecdsa-p256").unwrap_err();
    assert!(
        err.to_string().contains("2 PKCS#11 signing keys match"),
        "{err}"
    );
    pkcs11_signer(
        &token.config(Some("twin"), Some(&[0x06])),
        "ecdsa-p256",
        &policy,
        &[],
    )
    .unwrap();
    let err = token.signer("absent", "ecdsa-p256").unwrap_err();
    assert!(
        err.to_string().contains("no PKCS#11 signing key matches"),
        "{err}"
    );
    let err = pkcs11_signer(&token.config(None, None), "ecdsa-p256", &policy, &[]).unwrap_err();
    assert!(err.to_string().contains("key_label or key_id"), "{err}");
    // Wrong PIN. (PKCS#11 login state is per application and token, so this
    // is only observable once no logged-in session remains open.)
    drop(by_id);
    let mut bad_pin = token.config(Some("p256"), None);
    bad_pin.pin = "000000".into();
    assert!(pkcs11_signer(&bad_pin, "ecdsa-p256", &policy, &[]).is_err());
    // The PIN never appears in Debug output.
    assert!(!format!("{:?}", token.config(Some("p256"), None)).contains(PIN));

    // --- Key type and policy mismatches ---------------------------------
    let err = token.signer("p256", "ecdsa-p384").unwrap_err();
    assert!(matches!(err, CryptoError::KeyMismatch(_)), "{err}");
    let err = token.signer("rsa", "ecdsa-p256").unwrap_err();
    assert!(matches!(err, CryptoError::KeyMismatch(_)), "{err}");
    let err = token.signer("p384", "rsa-pss-sha256").unwrap_err();
    assert!(matches!(err, CryptoError::KeyMismatch(_)), "{err}");
    // RSA-2048 on the token is refused by a 3072-bit minimum.
    let cnsa = CryptoPolicy::profile("cnsa-1.0").unwrap();
    let err = pkcs11_signer(
        &token.config(Some("rsa"), None),
        "rsa-pss-sha384",
        &cnsa,
        &[],
    )
    .unwrap_err();
    assert!(matches!(err, CryptoError::PolicyViolation { .. }), "{err}");
    let err =
        pkcs11_signer(&token.config(Some("p256"), None), "ecdsa-p256", &cnsa, &[]).unwrap_err();
    assert!(matches!(err, CryptoError::PolicyViolation { .. }), "{err}");

    // --- Public key establishment ---------------------------------------
    // No public object on the token and no candidate: refuse.
    let err = token.signer("private-only", "ecdsa-p384").unwrap_err();
    assert!(
        err.to_string().contains("cannot establish the public key"),
        "{err}"
    );
    // A candidate for some other key does not verify and is not accepted.
    let other = token
        .signer("p384", "ecdsa-p384")
        .unwrap()
        .public_key()
        .clone();
    let err = pkcs11_signer(
        &token.config(Some("private-only"), None),
        "ecdsa-p384",
        &policy,
        std::slice::from_ref(&other),
    )
    .unwrap_err();
    assert!(
        err.to_string().contains("cannot establish the public key"),
        "{err}"
    );

    // --- Session pool: bounded, concurrent, and recovering --------------
    let p256 = signing_algorithm("ecdsa-p256").unwrap();
    let provider = Arc::new(Pkcs11Provider::open(&token.config(None, None)).unwrap());
    let key = provider
        .load_key(Some("p256"), None, p256.signature, &[])
        .unwrap();
    let dyn_provider: Arc<dyn CryptoProvider> = provider.clone();
    let signer = Arc::new(ProviderSigner::new(dyn_provider, key, p256.signature, &policy).unwrap());
    std::thread::scope(|scope| {
        for thread in 0..8 {
            let signer = signer.clone();
            let software = &software;
            scope.spawn(move || {
                for i in 0..10 {
                    let msg = format!("thread {thread} message {i}");
                    let sig = signer.sign_message(msg.as_bytes()).unwrap();
                    software
                        .verify(signer.public_key(), &p256.signature, msg.as_bytes(), &sig)
                        .unwrap();
                }
            });
        }
    });
    let open = provider.open_sessions();
    assert!(
        (1..=3).contains(&open),
        "pool held {open} sessions (limit 3)"
    );
    // Sessions lost (token reset): the next signature opens fresh ones.
    provider.close_idle_sessions();
    assert_eq!(provider.open_sessions(), 0);
    let sig = signer.sign_message(message).unwrap();
    software
        .verify(signer.public_key(), &p256.signature, message, &sig)
        .unwrap();
    assert_eq!(provider.open_sessions(), 1);
    // A handle from the software provider is not accepted by the token.
    let foreign = software
        .load_pkcs8_der(&{
            use p256::pkcs8::EncodePrivateKey;
            p256::ecdsa::SigningKey::from_bytes((&[7u8; 32]).into())
                .unwrap()
                .to_pkcs8_der()
                .unwrap()
                .as_bytes()
                .to_vec()
        })
        .unwrap();
    let err = provider
        .sign(&foreign, &p256.signature, message)
        .unwrap_err();
    assert!(matches!(err, CryptoError::KeyMismatch(_)), "{err}");
    drop(signer);
    drop(provider);

    // --- The configured signer path, verified by Hoike and OpenSSL ------
    for (sig_alg, label) in [
        ("ecdsa-p256", "p256"),
        ("ecdsa-p384", "p384"),
        ("ecdsa-p521", "p521"),
        ("rsa-pkcs1-sha256", "rsa"),
        ("rsa-pss-sha256", "rsa"),
    ] {
        let expected = signing_algorithm(sig_alg).unwrap().signature;
        let cert_signer = token.signer(label, sig_alg).unwrap();
        let (cert_pem, cert_der) = token_certificate(dir, sig_alg, &cert_signer);
        drop(cert_signer);
        let (config, sources, bundle_path) = hsm_scope(&token, sig_alg, label, Some(&cert_der));
        let signed = sign_and_write_scope(&config, &sources, &config.ca[0])
            .unwrap_or_else(|e| panic!("{sig_alg}: {e}"));
        assert_eq!(signed.entry_count, 2);
        // The startup probe (`hoike check`, `hoike serve`) accepts it and
        // names the mechanism.
        let report =
            hoike_sign::orchestrate::probe_pkcs11_signing_key(&config.ca[0], &config.crypto)
                .unwrap_or_else(|e| panic!("{sig_alg}: probe: {e}"))
                .unwrap();
        assert_eq!(
            report.key_algorithm,
            signing_algorithm(sig_alg).unwrap().key
        );
        assert!(report.signing_mechanisms > 0);
        let expected_mechanism = match sig_alg {
            "rsa-pkcs1-sha256" => "SHA256_RSA_PKCS (token hashes",
            "rsa-pss-sha256" => "SHA256_RSA_PKCS_PSS (token hashes",
            _ => "ECDSA (digest computed in-process)",
        };
        assert!(
            report.mechanism.contains(expected_mechanism),
            "{sig_alg}: {}",
            report.mechanism
        );
        assert_eq!(report.rsa_bits.is_some(), sig_alg.starts_with("rsa"));
        // Live nonce signing uses the same token key and mechanism.
        assert_live_nonce_signing(dir, &config.ca[0], &cert_pem, &policy);
        let all = responses(&bundle_path);
        assert_eq!(all.len(), 2);
        for (i, response) in all.iter().enumerate() {
            assert_eq!(
                verify_ocsp_response_signature_with_policy(response, &policy)
                    .unwrap_or_else(|e| panic!("{sig_alg}: hoike verify: {e}")),
                Some(expected)
            );
            let file = format!("{sig_alg}-hsm-{i}.ocsp.der");
            std::fs::write(dir.join(&file), response).unwrap();
            let text = run(
                "openssl",
                dir,
                &[
                    "ocsp",
                    "-respin",
                    &file,
                    "-VAfile",
                    cert_pem.to_str().unwrap(),
                ],
            );
            assert!(text.contains("Response verify OK"), "{sig_alg}: {text}");
        }
    }

    // A responder certificate for a different key than the one on the token
    // fails the pass; nothing is written.
    let p384_signer = token.signer("p384", "ecdsa-p384").unwrap();
    let (_, wrong_cert) = token_certificate(dir, "ecdsa-p384", &p384_signer);
    drop(p384_signer);
    let (config, sources, bundle_path) =
        hsm_scope(&token, "ecdsa-p384", "private-only", Some(&wrong_cert));
    let err = sign_and_write_scope(&config, &sources, &config.ca[0]).unwrap_err();
    assert!(
        err.to_string().contains("cannot establish the public key"),
        "{err}"
    );
    assert!(!bundle_path.exists());
    assert!(hoike_sign::live::load_live_material_with_policy(&config.ca[0], &policy).is_err());
    assert!(
        hoike_sign::orchestrate::probe_pkcs11_signing_key(&config.ca[0], &config.crypto).is_err()
    );

    // Live signing refuses a token key the responder certificate does not
    // certify, and a key the policy forbids.
    let (mut config, _, _) = hsm_scope(&token, "ecdsa-p384", "p384", Some(&wrong_cert));
    hoike_sign::live::load_live_material_with_policy(&config.ca[0], &policy).unwrap();
    let pqc_only = CryptoPolicy::profile("pqc-only").unwrap();
    let err = hoike_sign::live::load_live_material_with_policy(&config.ca[0], &pqc_only)
        .err()
        .unwrap();
    assert!(err.contains("policy"), "{err}");
    let p256_signer = token.signer("p256", "ecdsa-p256").unwrap();
    let (_, p256_cert) = token_certificate(dir, "ecdsa-p256", &p256_signer);
    drop(p256_signer);
    config.ca[0].responder_cert = Some(p256_cert);
    let err = hoike_sign::live::load_live_material_with_policy(&config.ca[0], &policy)
        .err()
        .unwrap();
    assert!(
        err.contains("does not match responder certificate"),
        "{err}"
    );
    // The probe reports the same mismatch, a key type the token key is not,
    // and a policy the key does not meet.
    let err = hoike_sign::orchestrate::probe_pkcs11_signing_key(&config.ca[0], &config.crypto)
        .unwrap_err();
    assert!(err.contains("does not certify"), "{err}");
    config.ca[0].responder_cert = None;
    config.ca[0].sig_alg = "rsa-pss-sha384".into();
    let err = hoike_sign::orchestrate::probe_pkcs11_signing_key(&config.ca[0], &config.crypto)
        .unwrap_err();
    assert!(err.contains("key/algorithm mismatch"), "{err}");
    let (mut config, _, _) = hsm_scope(&token, "rsa-pss-sha256", "rsa", None);
    config.crypto.minimum_rsa_bits = Some(3072);
    let err = hoike_sign::orchestrate::probe_pkcs11_signing_key(&config.ca[0], &config.crypto)
        .unwrap_err();
    assert!(err.contains("policy"), "{err}");
}
