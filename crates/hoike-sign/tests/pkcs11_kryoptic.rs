//! PKCS#11 provider against Kryoptic: a second token implementation, and the
//! one that serves ML-DSA.
//!
//! SoftHSM2 has no ML-DSA, so `pkcs11_softhsm.rs` can only assert that the
//! provider refuses it. Kryoptic implements `CKM_ML_DSA`, which lets this test
//! generate ML-DSA-44/65/87 keys on a token and take them through everything
//! a configured signer does: mechanism discovery, the startup probe, batch
//! signing, live nonce signing, and `[crypto] policy`. A classical key of
//! each family runs the same path, so the provider is exercised against two
//! independent PKCS#11 implementations.
//!
//! Signatures the token makes are verified by Hoike's software verifier and,
//! where the `openssl` binary implements ML-DSA (3.5 or later), by OpenSSL.
//!
//! The module is found through `HOIKE_KRYOPTIC_MODULE` or the usual install
//! paths. Skipped with a note on stderr when it is absent — a failure when
//! `HOIKE_REQUIRE_KRYOPTIC` is set, as in CI. Keys are generated through
//! `cryptoki` rather than `pkcs11-tool`, whose released versions cannot
//! generate ML-DSA keys.
//!
//! Everything runs in one test function: `KRYOPTIC_CONF` is process-global
//! and must be set before the module is first loaded.
#![cfg(feature = "pkcs11")]

use std::path::{Path, PathBuf};

use cryptoki::context::{CInitializeArgs, CInitializeFlags, Pkcs11};
use cryptoki::mechanism::Mechanism;
use cryptoki::object::{Attribute, MlDsaParameterSetType};
use cryptoki::session::UserType;
use cryptoki::types::AuthPin;
use hoike_sign::crypto::{
    CryptoError, CryptoPolicy, CryptoProvider, Pkcs11Provider, SoftwareProvider, pkcs11_signer,
    signing_algorithm,
};
use hoike_sign::{sign_and_write_scope, verify_ocsp_response_signature_with_policy};

mod pkcs11_support;
use pkcs11_support::{
    Token, assert_live_nonce_signing, assert_token_sealed_pass, hsm_scope, hsm_seal_scope,
    openssl_has_ml_dsa, openssl_verifies, preflight_error, responses, run, token_certificate,
    token_seal_certificate, tool_available,
};

// Kryoptic enforces a minimum PIN length of eight.
const PIN: &str = "64821973";
const SO_PIN: &str = "90817263";
const TOKEN: &str = "hoike-kryoptic";

fn kryoptic_module() -> Option<PathBuf> {
    if let Some(path) = std::env::var_os("HOIKE_KRYOPTIC_MODULE") {
        return Some(PathBuf::from(path)).filter(|p| p.exists());
    }
    [
        "/usr/lib64/pkcs11/libkryoptic_pkcs11.so",
        "/usr/lib/x86_64-linux-gnu/pkcs11/libkryoptic_pkcs11.so",
        "/usr/lib/aarch64-linux-gnu/pkcs11/libkryoptic_pkcs11.so",
        "/usr/lib/pkcs11/libkryoptic_pkcs11.so",
        "/usr/local/lib/pkcs11/libkryoptic_pkcs11.so",
        "/usr/local/lib/libkryoptic_pkcs11.so",
    ]
    .iter()
    .map(PathBuf::from)
    .find(|p| p.exists())
}

/// DER of a named-curve OID, the value of `CKA_EC_PARAMS`.
const P256_PARAMS: &[u8] = &[0x06, 0x08, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07];
const P384_PARAMS: &[u8] = &[0x06, 0x05, 0x2b, 0x81, 0x04, 0x00, 0x22];

/// Initialise the token and generate the test keys on it. The context is
/// finalised on return, so the provider under test loads the module afresh.
fn provision(module: &Path) {
    let context = Pkcs11::new(module).expect("load the Kryoptic module");
    context
        .initialize(CInitializeArgs::new(CInitializeFlags::OS_LOCKING_OK))
        .expect("C_Initialize");
    let slot = *context
        .get_all_slots()
        .expect("slot list")
        .first()
        .expect("Kryoptic exposes a slot");
    let so_pin = AuthPin::new(SO_PIN.to_string().into());
    let user_pin = AuthPin::new(PIN.to_string().into());
    context
        .init_token(slot, &so_pin, TOKEN)
        .expect("C_InitToken");
    {
        let session = context.open_rw_session(slot).unwrap();
        session.login(UserType::So, Some(&so_pin)).unwrap();
        session.init_pin(&user_pin).expect("C_InitPIN");
    }
    let session = context.open_rw_session(slot).unwrap();
    session.login(UserType::User, Some(&user_pin)).unwrap();
    let generate = |mechanism: Mechanism, public: Vec<Attribute>, label: &str, id: u8| {
        let mut public_template = vec![
            Attribute::Token(true),
            Attribute::Verify(true),
            Attribute::Label(label.into()),
            Attribute::Id(vec![id]),
        ];
        public_template.extend(public);
        let private_template = [
            Attribute::Token(true),
            Attribute::Private(true),
            Attribute::Sensitive(true),
            Attribute::Extractable(false),
            Attribute::Sign(true),
            Attribute::Label(label.into()),
            Attribute::Id(vec![id]),
        ];
        session
            .generate_key_pair(&mechanism, &public_template, &private_template)
            .unwrap_or_else(|e| panic!("generate {label}: {e}"));
    };
    for (set, label, id) in [
        (MlDsaParameterSetType::ML_DSA_44, "mldsa44", 0x44),
        (MlDsaParameterSetType::ML_DSA_65, "mldsa65", 0x65),
        (MlDsaParameterSetType::ML_DSA_87, "mldsa87", 0x87),
        (MlDsaParameterSetType::ML_DSA_65, "bundle-seal", 0x5e),
    ] {
        generate(
            Mechanism::MlDsaKeyPairGen,
            vec![Attribute::ParameterSet(set.into())],
            label,
            id,
        );
    }
    generate(
        Mechanism::EccKeyPairGen,
        vec![Attribute::EcParams(P256_PARAMS.to_vec())],
        "p256",
        0x01,
    );
    generate(
        Mechanism::EccKeyPairGen,
        vec![Attribute::EcParams(P384_PARAMS.to_vec())],
        "p384",
        0x02,
    );
    generate(
        Mechanism::RsaPkcsKeyPairGen,
        vec![
            Attribute::ModulusBits(3072.into()),
            Attribute::PublicExponent(vec![0x01, 0x00, 0x01]),
        ],
        "rsa",
        0x03,
    );
}

/// (sig_alg, key label on the token).
const ML_DSA: &[(&str, &str)] = &[
    ("ml-dsa-44", "mldsa44"),
    ("ml-dsa-65", "mldsa65"),
    ("ml-dsa-87", "mldsa87"),
];
const CLASSICAL: &[(&str, &str)] = &[
    ("ecdsa-p256", "p256"),
    ("ecdsa-p384", "p384"),
    ("rsa-pkcs1-sha256", "rsa"),
    ("rsa-pss-sha384", "rsa"),
];

#[test]
fn kryoptic_token_signs_ml_dsa_and_classical_algorithms() {
    // CI sets HOIKE_REQUIRE_KRYOPTIC so a missing token is a failure there,
    // not a silent skip.
    let skip = |what: &str| {
        assert!(
            std::env::var_os("HOIKE_REQUIRE_KRYOPTIC").is_none(),
            "HOIKE_REQUIRE_KRYOPTIC is set but {what} is not available"
        );
        eprintln!("SKIPPED: {what} is not available");
    };
    let Some(module) = kryoptic_module() else {
        skip("the Kryoptic PKCS#11 module");
        return;
    };
    if !tool_available("openssl", "version") {
        skip("openssl");
        return;
    }
    let openssl_ml_dsa = openssl_has_ml_dsa();
    if !openssl_ml_dsa {
        assert!(
            std::env::var_os("HOIKE_REQUIRE_OPENSSL_MLDSA").is_none(),
            "HOIKE_REQUIRE_OPENSSL_MLDSA is set but the `openssl` binary has no ML-DSA"
        );
        eprintln!(
            "NOTE: the `openssl` binary has no ML-DSA; token ML-DSA signatures are \
             verified by Hoike only"
        );
    }

    let dir = tempfile::tempdir().unwrap();
    let conf = dir.path().join("kryoptic.conf");
    std::fs::write(
        &conf,
        format!(
            "[[slots]]\nslot = 1\ndbtype = \"sqlite\"\ndbargs = \"{}\"\n",
            dir.path().join("token.sql").display()
        ),
    )
    .unwrap();
    // SAFETY: this is the only test in this binary, and nothing else in the
    // process reads the environment before the module is loaded below.
    unsafe {
        std::env::set_var("KRYOPTIC_CONF", &conf);
    }
    provision(&module);
    let token = Token {
        dir,
        module: module.to_str().unwrap().to_string(),
        label: TOKEN.to_string(),
        pin: PIN.to_string(),
    };
    let dir = token.dir.path();

    let software = SoftwareProvider::new();
    let policy = CryptoPolicy::compatibility();
    let message = b"hoike pkcs11 kryoptic test message";

    // --- Mechanism discovery: ML-DSA is offered, per parameter set --------
    let provider = Pkcs11Provider::open(&token.config(None, None)).unwrap();
    let capabilities = provider.capabilities();
    assert!(capabilities.hardware_backed);
    assert!(
        capabilities.verification.is_empty(),
        "an HSM provider must not claim verification it would do in software"
    );
    for (sig_alg, _) in ML_DSA.iter().chain(CLASSICAL) {
        let algorithm = signing_algorithm(sig_alg).unwrap();
        assert!(
            capabilities.can_sign(algorithm.signature, algorithm.key),
            "{sig_alg} not discovered"
        );
    }
    drop(provider);

    // --- Every algorithm signs on the token; Hoike and OpenSSL verify -----
    for (sig_alg, label) in ML_DSA.iter().chain(CLASSICAL) {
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
                .is_err(),
            "{sig_alg}: signature verified over a different message"
        );
        if !sig_alg.starts_with("ml-dsa") || openssl_ml_dsa {
            openssl_verifies(dir, sig_alg, signer.public_key(), message, &signature);
        }
    }

    // --- Parameter set and key type must match sig_alg --------------------
    for (label, sig_alg) in [
        ("mldsa44", "ml-dsa-65"),
        ("mldsa65", "ml-dsa-87"),
        ("mldsa87", "ml-dsa-44"),
        ("mldsa65", "ecdsa-p256"),
        ("p384", "ml-dsa-65"),
        ("rsa", "ml-dsa-87"),
    ] {
        let err = token.signer(label, sig_alg).unwrap_err();
        assert!(
            matches!(err, CryptoError::KeyMismatch(_)),
            "{label} as {sig_alg}: {err}"
        );
    }
    // By CKA_ID alone.
    let by_id = pkcs11_signer(
        &token.config(None, Some(&[0x65])),
        "ml-dsa-65",
        &policy,
        &[],
    )
    .unwrap();
    assert_eq!(
        by_id.public_key(),
        token.signer("mldsa65", "ml-dsa-65").unwrap().public_key()
    );
    drop(by_id);

    // --- Policy applies to token keys --------------------------------------
    let pqc_only = CryptoPolicy::profile("pqc-only").unwrap();
    for (sig_alg, label) in ML_DSA {
        pkcs11_signer(&token.config(Some(label), None), sig_alg, &pqc_only, &[])
            .unwrap_or_else(|e| panic!("{sig_alg} under pqc-only: {e}"));
    }
    let err = pkcs11_signer(
        &token.config(Some("p384"), None),
        "ecdsa-p384",
        &pqc_only,
        &[],
    )
    .unwrap_err();
    assert!(matches!(err, CryptoError::PolicyViolation { .. }), "{err}");
    let cnsa1 = CryptoPolicy::profile("cnsa-1.0").unwrap();
    let err = pkcs11_signer(
        &token.config(Some("mldsa87"), None),
        "ml-dsa-87",
        &cnsa1,
        &[],
    )
    .unwrap_err();
    assert!(matches!(err, CryptoError::PolicyViolation { .. }), "{err}");

    // --- The configured signer path ----------------------------------------
    for (sig_alg, label) in ML_DSA.iter().chain(CLASSICAL) {
        let expected = signing_algorithm(sig_alg).unwrap().signature;
        let cert_signer = token.signer(label, sig_alg).unwrap();
        let (cert_pem, cert_der) = token_certificate(dir, sig_alg, &cert_signer);
        drop(cert_signer);
        let (config, sources, bundle_path) = hsm_scope(&token, sig_alg, label, Some(&cert_der));
        let signed = sign_and_write_scope(&config, &sources, &config.ca[0])
            .unwrap_or_else(|e| panic!("{sig_alg}: {e}"));
        assert_eq!(signed.entry_count, 2);
        // The sealed bundle is admitted by the pinned loader.
        let bundle = ahu::Bundle::from_file(&bundle_path).unwrap();
        hoike_core::admission::authenticate_bundle(
            &bundle,
            &config.storage,
            hoike_sign::source::unix_now().unwrap(),
        )
        .unwrap_or_else(|e| panic!("{sig_alg}: bundle admission: {e}"));

        // The startup probe (`hoike check`, `hoike serve`) accepts the key
        // and names the mechanism.
        let report =
            hoike_sign::orchestrate::probe_pkcs11_signing_key(&config.ca[0], &config.crypto)
                .unwrap_or_else(|e| panic!("{sig_alg}: probe: {e}"))
                .unwrap();
        assert_eq!(
            report.key_algorithm,
            signing_algorithm(sig_alg).unwrap().key
        );
        assert!(report.signing_mechanisms > 0);
        if sig_alg.starts_with("ml-dsa") {
            assert!(
                report.mechanism.contains("ML_DSA"),
                "{sig_alg}: {}",
                report.mechanism
            );
        }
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
            let mut bad = response.clone();
            bad[60] ^= 0x01;
            assert!(
                verify_ocsp_response_signature_with_policy(&bad, &policy).is_err(),
                "{sig_alg}: tampered response accepted"
            );
            if sig_alg.starts_with("ml-dsa") && !openssl_ml_dsa {
                continue;
            }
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

    // The probe refuses a token key under a policy that forbids it, and a
    // sig_alg for a different parameter set than the key on the token.
    let (mut config, _, _) = hsm_scope(&token, "ml-dsa-65", "mldsa65", None);
    config.crypto.policy = "cnsa-1.0".into();
    let err = hoike_sign::orchestrate::probe_pkcs11_signing_key(&config.ca[0], &config.crypto)
        .unwrap_err();
    assert!(err.contains("policy"), "{err}");
    config.crypto.policy = "compatibility".into();
    config.ca[0].sig_alg = "ml-dsa-87".into();
    let err = hoike_sign::orchestrate::probe_pkcs11_signing_key(&config.ca[0], &config.crypto)
        .unwrap_err();
    assert!(err.contains("key/algorithm mismatch"), "{err}");

    // --- The seal key on the token ---------------------------------------
    // An ML-DSA-65 signing key and an ML-DSA-65 seal key on one token: no
    // private key on disk.
    let seal_cert = token_seal_certificate(&token, "ml-dsa-65", "bundle-seal");
    let (config, sources, bundle_path) =
        hsm_seal_scope(&token, "ml-dsa-65", "mldsa65", "bundle-seal", &seal_cert);
    assert_token_sealed_pass(&config, &sources, &bundle_path);

    // The signing key under the seal role is still one key.
    let signing_as_seal = token_seal_certificate(&token, "ml-dsa-65", "mldsa65");
    let (config, _, _) =
        hsm_seal_scope(&token, "ml-dsa-65", "mldsa65", "mldsa65", &signing_as_seal);
    let err = preflight_error(&config);
    assert!(err.contains("are the same key"), "{err}");

    // seal_cert must certify the key that was found.
    let (config, _, _) = hsm_seal_scope(
        &token,
        "ml-dsa-65",
        "mldsa65",
        "bundle-seal",
        &signing_as_seal,
    );
    let err = preflight_error(&config);
    assert!(err.contains("seal material preflight"), "{err}");
}
