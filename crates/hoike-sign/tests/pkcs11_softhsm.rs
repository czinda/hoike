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
//! SoftHSM module or `openssl` is not installed. SoftHSM2 has no ML-DSA;
//! `pkcs11_kryoptic.rs` covers ML-DSA on a token.
//!
//! Everything runs in one test function: `SOFTHSM2_CONF` is process-global
//! and must be set before the module is first loaded.
#![cfg(feature = "pkcs11")]

use std::path::PathBuf;
use std::sync::Arc;

use cryptoki::mechanism::MechanismType;
use hoike_sign::crypto::{
    CryptoError, CryptoPolicy, CryptoProvider, Pkcs11Provider, ProviderSigner, SoftwareProvider,
    pkcs11_signer, signing_algorithm,
};
use hoike_sign::{sign_and_write_scope, verify_ocsp_response_signature_with_policy};

mod pkcs11_support;
use pkcs11_support::{
    Token, assert_live_nonce_signing, assert_token_sealed_pass, hsm_scope, hsm_seal_scope,
    openssl_verifies, preflight_error, responses, run, token_certificate, token_seal_certificate,
    tool_available,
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
        label: TOKEN.to_string(),
        pin: PIN.to_string(),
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
    // The signer preflight (`hoike check`, startup, and the first step of
    // every pass) refuses the same key for the same reason.
    let err = hoike_sign::orchestrate::preflight_signer_material(&config.ca[0], &config.crypto)
        .unwrap_err();
    assert!(err.contains("policy"), "{err}");

    // C18: the preflight passes a valid token scope, and covers what the
    // token probe does not look at — the CertID digests. SHA-1 CertIDs under
    // a policy that refuses them used to pass `hoike check` for a PKCS#11 key
    // and fail the first signing pass.
    let (mut config, _, _) = hsm_scope(&token, "rsa-pss-sha256", "rsa", None);
    let report =
        hoike_sign::orchestrate::preflight_signer_material(&config.ca[0], &config.crypto).unwrap();
    assert_eq!(report.key_source, "PKCS#11 token");
    assert_eq!(report.provider, "pkcs11");
    assert_eq!(report.algorithm, "rsa-pss-sha256");
    config.ca[0].certid_compat = "dual".into();
    config.crypto.allow_sha1_certid = Some(false);
    hoike_sign::orchestrate::probe_pkcs11_signing_key(&config.ca[0], &config.crypto)
        .expect("the token probe does not evaluate CertID policy");
    let err = hoike_sign::orchestrate::preflight_signer_material(&config.ca[0], &config.crypto)
        .unwrap_err();
    assert!(err.contains("forbids SHA-1 CertIDs"), "{err}");

    // --- The seal key on the token ---------------------------------------
    token.keygen("EC:prime256v1", "seal-p256", "08");
    token.keygen("rsa:2048", "seal-rsa", "09");
    token.keygen("EC:prime256v1", "seal-private", "0a");
    let p256_seal = token_seal_certificate(&token, "ecdsa-p256", "seal-p256");
    let rsa_seal = token_seal_certificate(&token, "rsa-pkcs1-sha384", "seal-rsa");
    // Its certificate is made while the token still holds the public object,
    // which is then deleted: seal_cert alone must establish the public key.
    let private_seal = token_seal_certificate(&token, "ecdsa-p256", "seal-private");
    token.pkcs11_tool(&["--delete-object", "--type", "pubkey", "--id", "0a"]);

    // Signing key and seal key on one token, under one module and login.
    for (seal_label, seal_cert, seal_alg) in [
        ("seal-p256", &p256_seal, None),
        ("seal-private", &private_seal, None),
        ("seal-rsa", &rsa_seal, Some("rsa-pkcs1-sha384")),
    ] {
        let (mut config, sources, bundle_path) =
            hsm_seal_scope(&token, "ecdsa-p256", "p256", seal_label, seal_cert);
        config.ca[0].seal_alg = seal_alg.map(str::to_string);
        assert_token_sealed_pass(&config, &sources, &bundle_path);
    }

    // The signing key under the seal role is still one key.
    let signing_as_seal = token_seal_certificate(&token, "ecdsa-p256", "p256");
    let (config, sources, bundle_path) =
        hsm_seal_scope(&token, "ecdsa-p256", "p256", "p256", &signing_as_seal);
    let err = preflight_error(&config);
    assert!(err.contains("are the same key"), "{err}");
    assert!(sign_and_write_scope(&config, &sources, &config.ca[0]).is_err());
    assert!(!bundle_path.exists());

    // A certificate for another key, with and without a public object on the
    // token; a key that is not there; a policy and a key type that cannot
    // seal.
    let (config, _, _) = hsm_seal_scope(&token, "ecdsa-p256", "p256", "seal-p256", &private_seal);
    let err = preflight_error(&config);
    assert!(err.contains("seal material preflight"), "{err}");
    let (config, _, _) = hsm_seal_scope(&token, "ecdsa-p256", "p256", "seal-private", &p256_seal);
    let err = preflight_error(&config);
    assert!(err.contains("cannot establish the public key"), "{err}");
    let (config, _, _) = hsm_seal_scope(&token, "ecdsa-p256", "p256", "absent", &p256_seal);
    let err = preflight_error(&config);
    assert!(err.contains("seal_signing_key"), "{err}");
    assert!(err.contains("no PKCS#11 signing key matches"), "{err}");
    let (mut config, _, _) = hsm_seal_scope(&token, "ecdsa-p256", "p256", "seal-p256", &p256_seal);
    config.crypto.policy = "pqc-only".into();
    assert!(preflight_error(&config).contains("policy"));
    let p384_seal = token_seal_certificate(&token, "ecdsa-p384", "p384");
    let (config, _, _) = hsm_seal_scope(&token, "ecdsa-p256", "p256", "p384", &p384_seal);
    let err = preflight_error(&config);
    assert!(err.contains("cannot seal bundles"), "{err}");
}
