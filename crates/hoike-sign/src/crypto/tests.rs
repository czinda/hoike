//! Provider-level tests: every advertised capability, cross-implementation
//! interoperability, and negative cases.

use std::sync::Arc;

use aws_lc_rs::encoding::AsDer;
use aws_lc_rs::signature as aws;

use super::*;
use crate::crypto::provider::require_signing_capability;

/// Generate a PKCS#8 key for `algorithm` with an implementation independent
/// of the loading path under test where one exists.
pub(crate) fn generate_pkcs8(algorithm: KeyAlgorithm, rsa_bits: usize) -> Vec<u8> {
    match algorithm {
        KeyAlgorithm::Rsa => {
            let size = match rsa_bits {
                2048 => aws_lc_rs::rsa::KeySize::Rsa2048,
                3072 => aws_lc_rs::rsa::KeySize::Rsa3072,
                4096 => aws_lc_rs::rsa::KeySize::Rsa4096,
                other => panic!("unsupported test RSA size {other}"),
            };
            let key = aws::RsaKeyPair::generate(size).unwrap();
            AsDer::<aws_lc_rs::encoding::Pkcs8V1Der>::as_der(&key)
                .unwrap()
                .as_ref()
                .to_vec()
        }
        KeyAlgorithm::Ec(curve) => {
            let alg = match curve {
                Curve::P256 => &aws::ECDSA_P256_SHA256_ASN1_SIGNING,
                Curve::P384 => &aws::ECDSA_P384_SHA384_ASN1_SIGNING,
                Curve::P521 => &aws::ECDSA_P521_SHA512_ASN1_SIGNING,
            };
            aws::EcdsaKeyPair::generate(alg)
                .unwrap()
                .to_pkcs8v1()
                .unwrap()
                .as_ref()
                .to_vec()
        }
        KeyAlgorithm::MlDsa(set) => {
            use ml_dsa::pkcs8::EncodePrivateKey;
            let seed = [set.signature_len() as u8; 32];
            match set {
                MlDsaParameterSet::MlDsa44 => {
                    ml_dsa::SigningKey::<ml_dsa::MlDsa44>::from_seed((&seed).into())
                        .to_pkcs8_der()
                        .unwrap()
                        .as_bytes()
                        .to_vec()
                }
                MlDsaParameterSet::MlDsa65 => {
                    ml_dsa::SigningKey::<ml_dsa::MlDsa65>::from_seed((&seed).into())
                        .to_pkcs8_der()
                        .unwrap()
                        .as_bytes()
                        .to_vec()
                }
                MlDsaParameterSet::MlDsa87 => {
                    ml_dsa::SigningKey::<ml_dsa::MlDsa87>::from_seed((&seed).into())
                        .to_pkcs8_der()
                        .unwrap()
                        .as_bytes()
                        .to_vec()
                }
            }
        }
    }
}

fn key_for(algorithm: KeyAlgorithm) -> KeyHandle {
    SoftwareProvider::new()
        .load_pkcs8_der(&generate_pkcs8(algorithm, 2048))
        .unwrap()
}

const MESSAGE: &[u8] = b"hoike provider test message";

/// Every signing capability the provider advertises works, verifies through
/// the provider, survives the SPKI round trip, and rejects tampering.
#[test]
fn every_advertised_signing_capability_round_trips() {
    let provider = SoftwareProvider::new();
    let caps = provider.capabilities();
    assert_eq!(caps.signing.len(), 12);
    for (algorithm, key_algorithm) in caps.signing.clone() {
        let key = key_for(key_algorithm);
        assert_eq!(key.algorithm(), key_algorithm);
        require_signing_capability(&provider, &key, algorithm).unwrap();
        assert!(caps.can_verify(algorithm, key_algorithm), "{algorithm}");

        let signature = provider.sign(&key, &algorithm, MESSAGE).unwrap();
        provider
            .verify(key.public_key(), &algorithm, MESSAGE, &signature)
            .unwrap_or_else(|e| panic!("{algorithm} with {key_algorithm}: {e}"));

        // Through the relying-party entry point, from encoded structures.
        let spki_der = key.public_key().to_spki_der().unwrap();
        let spki = {
            use der::Decode;
            spki::SubjectPublicKeyInfoOwned::from_der(&spki_der).unwrap()
        };
        let id = encoding::signature_algorithm_identifier(algorithm).unwrap();
        assert_eq!(
            verify_with_spki(
                &provider,
                &CryptoPolicy::compatibility(),
                &spki,
                &id,
                MESSAGE,
                &signature
            )
            .unwrap(),
            algorithm
        );

        // Negative: wrong message, flipped signature bit, truncated signature.
        assert_eq!(
            provider.verify(key.public_key(), &algorithm, b"other", &signature),
            Err(CryptoError::VerificationFailed)
        );
        let mut bad = signature.clone();
        let last = bad.len() - 1;
        bad[last] ^= 0x01;
        assert!(
            provider
                .verify(key.public_key(), &algorithm, MESSAGE, &bad)
                .is_err()
        );
        assert!(
            provider
                .verify(key.public_key(), &algorithm, MESSAGE, &signature[..last])
                .is_err()
        );

        // Negative: a different key of the same type.
        let other = key_for(key_algorithm);
        if other.public_key() != key.public_key() {
            assert!(
                provider
                    .verify(other.public_key(), &algorithm, MESSAGE, &signature)
                    .is_err()
            );
        }
    }
}

/// Signatures respect the registry's size bounds.
#[test]
fn signature_sizes_stay_within_registry_bounds() {
    let provider = SoftwareProvider::new();
    for alg in SIGNING_ALGORITHMS {
        let key = key_for(alg.key);
        let signature = provider.sign(&key, &alg.signature, MESSAGE).unwrap();
        let bound = alg.max_signature_len(key.public_key().rsa_bits());
        assert!(
            signature.len() <= bound,
            "{}: {}",
            alg.name,
            signature.len()
        );
        if !matches!(alg.key, KeyAlgorithm::Ec(_)) {
            assert_eq!(signature.len(), bound, "{}", alg.name);
        }
    }
}

/// P-256 keeps RFC 6979 determinism (existing deployments rely on
/// reproducible output) and stays verifiable by RustCrypto `p256`.
#[test]
fn p256_is_deterministic_and_interoperates_with_rustcrypto() {
    use p256::ecdsa::signature::Verifier;
    let provider = SoftwareProvider::new();
    let raw = crate::demo_ecdsa_p256_key();
    let key = provider.import_p256(raw.clone()).unwrap();
    let alg = SignatureAlgorithm::Ecdsa(DigestAlgorithm::Sha256);
    let first = provider.sign(&key, &alg, MESSAGE).unwrap();
    assert_eq!(first, provider.sign(&key, &alg, MESSAGE).unwrap());
    raw.verifying_key()
        .verify(
            MESSAGE,
            &p256::ecdsa::DerSignature::from_bytes(&first).unwrap(),
        )
        .unwrap();
    // Identical to the pre-provider bridge.
    use signature::Signer;
    let bridged: crate::EcdsaSignatureBytes = crate::EcdsaP256Signer::new(raw).sign(MESSAGE);
    assert_eq!(bridged.as_ref(), first.as_slice());
}

/// Hoike verifies signatures produced by an independent implementation
/// (AWS-LC signing directly, RustCrypto for ML-DSA).
#[test]
fn verifies_externally_generated_signatures() {
    use aws::KeyPair;
    let provider = SoftwareProvider::new();
    let rng = aws_lc_rs::rand::SystemRandom::new();

    let rsa = aws::RsaKeyPair::generate(aws_lc_rs::rsa::KeySize::Rsa3072).unwrap();
    let rsa_public = PublicKey::new(KeyAlgorithm::Rsa, rsa.public_key().as_ref().to_vec()).unwrap();
    assert_eq!(rsa_public.rsa_bits(), Some(3072));
    for (encoding, algorithm) in [
        (
            &aws::RSA_PKCS1_SHA384 as &dyn aws::RsaEncoding,
            SignatureAlgorithm::RsaPkcs1(DigestAlgorithm::Sha384),
        ),
        (
            &aws::RSA_PSS_SHA512,
            SignatureAlgorithm::RsaPss(DigestAlgorithm::Sha512),
        ),
    ] {
        let mut signature = vec![0u8; rsa.public_modulus_len()];
        rsa.sign(encoding, &rng, MESSAGE, &mut signature).unwrap();
        provider
            .verify(&rsa_public, &algorithm, MESSAGE, &signature)
            .unwrap();
        // PSS and PKCS#1 signatures are not interchangeable.
        let swapped = match algorithm {
            SignatureAlgorithm::RsaPkcs1(d) => SignatureAlgorithm::RsaPss(d),
            SignatureAlgorithm::RsaPss(d) => SignatureAlgorithm::RsaPkcs1(d),
            other => other,
        };
        assert!(
            provider
                .verify(&rsa_public, &swapped, MESSAGE, &signature)
                .is_err()
        );
    }

    // P-521 key signing with a non-default digest: verification handles
    // every curve/digest pairing even though signing uses the default.
    let ec = aws::EcdsaKeyPair::generate(&aws::ECDSA_P521_SHA384_ASN1_SIGNING).unwrap();
    let ec_public = PublicKey::new(
        KeyAlgorithm::Ec(Curve::P521),
        ec.public_key().as_ref().to_vec(),
    )
    .unwrap();
    let signature = ec.sign(&rng, MESSAGE).unwrap();
    provider
        .verify(
            &ec_public,
            &SignatureAlgorithm::Ecdsa(DigestAlgorithm::Sha384),
            MESSAGE,
            signature.as_ref(),
        )
        .unwrap();
    assert!(
        provider
            .verify(
                &ec_public,
                &SignatureAlgorithm::Ecdsa(DigestAlgorithm::Sha512),
                MESSAGE,
                signature.as_ref(),
            )
            .is_err()
    );
}

/// Raw `r || s` signatures (the PKCS#11 `CKM_ECDSA` shape) convert to DER
/// that verifies, for every curve.
#[test]
fn raw_ecdsa_signatures_convert_to_verifiable_der() {
    let provider = SoftwareProvider::new();
    for curve in Curve::ALL {
        let key = key_for(KeyAlgorithm::Ec(curve));
        let alg = SignatureAlgorithm::Ecdsa(curve.default_digest());
        let der_sig = provider.sign(&key, &alg, MESSAGE).unwrap();
        let raw = encoding::ecdsa_der_to_raw(&der_sig, curve).unwrap();
        assert_eq!(raw.len(), 2 * curve.scalar_len());
        let back = encoding::ecdsa_raw_to_der(&raw, curve).unwrap();
        provider
            .verify(key.public_key(), &alg, MESSAGE, &back)
            .unwrap();
    }
}

#[test]
fn mismatched_keys_and_algorithms_are_rejected() {
    let provider = SoftwareProvider::new();
    let rsa = key_for(KeyAlgorithm::Rsa);
    let p384 = key_for(KeyAlgorithm::Ec(Curve::P384));
    let ml44 = key_for(KeyAlgorithm::MlDsa(MlDsaParameterSet::MlDsa44));
    let ecdsa384 = SignatureAlgorithm::Ecdsa(DigestAlgorithm::Sha384);
    let pss = SignatureAlgorithm::RsaPss(DigestAlgorithm::Sha256);

    assert!(matches!(
        provider.sign(&rsa, &ecdsa384, MESSAGE),
        Err(CryptoError::KeyMismatch(_))
    ));
    assert!(matches!(
        provider.sign(&p384, &pss, MESSAGE),
        Err(CryptoError::KeyMismatch(_))
    ));
    assert!(matches!(
        provider.sign(
            &ml44,
            &SignatureAlgorithm::MlDsa(MlDsaParameterSet::MlDsa87),
            MESSAGE
        ),
        Err(CryptoError::KeyMismatch(_))
    ));
    // Supported key, digest the provider does not sign with on that curve:
    // an explicit Unsupported, never a substituted digest.
    assert!(matches!(
        provider.sign(
            &p384,
            &SignatureAlgorithm::Ecdsa(DigestAlgorithm::Sha256),
            MESSAGE
        ),
        Err(CryptoError::Unsupported { .. })
    ));
    assert!(matches!(
        require_signing_capability(
            &provider,
            &p384,
            SignatureAlgorithm::Ecdsa(DigestAlgorithm::Sha256)
        ),
        Err(CryptoError::Unsupported { .. })
    ));
    // SHA-1 signatures are never generated.
    assert!(
        provider
            .sign(
                &rsa,
                &SignatureAlgorithm::RsaPkcs1(DigestAlgorithm::Sha1),
                MESSAGE
            )
            .is_err()
    );
    // Verification with the wrong key type.
    let signature = provider.sign(&p384, &ecdsa384, MESSAGE).unwrap();
    assert!(matches!(
        provider.verify(rsa.public_key(), &ecdsa384, MESSAGE, &signature),
        Err(CryptoError::KeyMismatch(_))
    ));
}

/// A handle issued by one provider is refused by another: no re-routing.
#[test]
fn foreign_key_handles_are_refused() {
    struct Other;
    let provider = SoftwareProvider::new();
    let real = key_for(KeyAlgorithm::Ec(Curve::P256));
    let foreign = KeyHandle::new("hsm", real.public_key().clone(), Arc::new(Other));
    let alg = SignatureAlgorithm::Ecdsa(DigestAlgorithm::Sha256);
    assert!(matches!(
        provider.sign(&foreign, &alg, MESSAGE),
        Err(CryptoError::KeyMismatch(_))
    ));
    assert!(matches!(
        require_signing_capability(&provider, &foreign, alg),
        Err(CryptoError::KeyMismatch(_))
    ));
    assert!(
        ProviderSigner::new(
            SoftwareProvider::shared(),
            foreign,
            alg,
            &CryptoPolicy::compatibility()
        )
        .is_err()
    );
}

#[test]
fn malformed_keys_are_rejected() {
    let provider = SoftwareProvider::new();
    assert!(provider.load_pkcs8_der(b"not a key").is_err());
    assert!(provider.load_pkcs8_der(&[]).is_err());
    let mut truncated = generate_pkcs8(KeyAlgorithm::Ec(Curve::P384), 0);
    truncated.truncate(truncated.len() - 4);
    assert!(provider.load_pkcs8_der(&truncated).is_err());
    // A public key is not a private key.
    let spki = key_for(KeyAlgorithm::Rsa)
        .public_key()
        .to_spki_der()
        .unwrap();
    assert!(provider.load_pkcs8_der(&spki).is_err());

    assert!(PublicKey::new(KeyAlgorithm::Rsa, vec![0x30, 0x00]).is_err());
    assert!(PublicKey::new(KeyAlgorithm::Ec(Curve::P256), vec![0x04; 10]).is_err());
    // Compressed points are not accepted.
    let mut compressed = vec![0x02];
    compressed.extend_from_slice(&[0x11; 32]);
    assert!(PublicKey::new(KeyAlgorithm::Ec(Curve::P256), compressed).is_err());
    assert!(PublicKey::from_spki_der(b"garbage").is_err());
}

#[test]
fn key_handles_do_not_print_key_material() {
    let key = key_for(KeyAlgorithm::Ec(Curve::P256));
    let shown = format!("{key:?}");
    assert!(shown.contains("software"));
    assert!(shown.len() < 200, "{shown}");
}

#[test]
fn digests_match_known_answers() {
    let provider = SoftwareProvider::new();
    let hex_of = |d| hex::encode(provider.digest(d, b"abc").unwrap());
    assert_eq!(
        hex_of(DigestAlgorithm::Sha1),
        "a9993e364706816aba3e25717850c26c9cd0d89d"
    );
    assert_eq!(
        hex_of(DigestAlgorithm::Sha256),
        "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
    );
    assert_eq!(
        hex_of(DigestAlgorithm::Sha384),
        "cb00753f45a35e8bb5a03d699ac65007272c32ab0eded1631a8b605a43ff5bed\
         8086072ba1e7cc2358baeca134c825a7"
    );
    assert_eq!(
        hex_of(DigestAlgorithm::Sha512),
        "ddaf35a193617abacc417349ae20413112e6fa4e89a97ea20a9eeee64b55d39a\
         2192992a274fc1a836ba3c23a3feebbd454d4423643ce80e2a9ac94fa54ca49f"
    );
    for d in provider.capabilities().digests {
        assert_eq!(provider.digest(d, b"").unwrap().len(), d.output_len());
    }
}

mod policy {
    use super::*;

    fn allowed(policy: &CryptoPolicy, name: &str, rsa_bits: usize) -> bool {
        let alg = signing_algorithm(name).unwrap();
        let key = SoftwareProvider::new()
            .load_pkcs8_der(&generate_pkcs8(alg.key, rsa_bits))
            .unwrap();
        policy
            .check_signing(alg.signature, key.public_key())
            .is_ok()
    }

    #[test]
    fn profiles_enforce_their_restrictions() {
        let p = |n| CryptoPolicy::profile(n).unwrap();

        let compat = p("compatibility");
        assert_eq!(compat, CryptoPolicy::default());
        for alg in SIGNING_ALGORITHMS {
            assert!(allowed(&compat, alg.name, 2048), "{}", alg.name);
        }

        let enterprise = p("enterprise");
        assert!(!allowed(&enterprise, "rsa-pss-sha256", 2048));
        assert!(allowed(&enterprise, "rsa-pss-sha256", 3072));
        assert!(allowed(&enterprise, "ecdsa-p256", 0));

        let high = p("high-assurance");
        assert!(!allowed(&high, "rsa-pss-sha384", 3072));
        assert!(allowed(&high, "rsa-pss-sha384", 4096));
        assert!(!allowed(&high, "ecdsa-p256", 0));
        assert!(allowed(&high, "ecdsa-p521", 0));

        let cnsa1 = p("cnsa-1.0");
        assert!(allowed(&cnsa1, "ecdsa-p384", 0));
        assert!(!allowed(&cnsa1, "ecdsa-p521", 0));
        assert!(!allowed(&cnsa1, "rsa-pss-sha256", 3072));
        assert!(allowed(&cnsa1, "rsa-pss-sha384", 3072));
        assert!(!allowed(&cnsa1, "ml-dsa-87", 0));

        let pqc = p("pqc-only");
        assert!(allowed(&pqc, "ml-dsa-44", 0));
        assert!(!allowed(&pqc, "ecdsa-p384", 0));
        assert!(!allowed(&pqc, "rsa-pss-sha512", 4096));

        let cnsa2 = p("cnsa-2.0");
        assert!(allowed(&cnsa2, "ml-dsa-87", 0));
        assert!(!allowed(&cnsa2, "ml-dsa-65", 0));

        assert!(CryptoPolicy::profile("fips").is_err());
        for name in super::super::policy::PROFILE_NAMES {
            assert_eq!(&p(name).name, name);
        }
    }

    #[test]
    fn sha1_certid_is_independent_of_sha1_signatures() {
        let rsa = key_for(KeyAlgorithm::Rsa);
        let sha1_sig = SignatureAlgorithm::RsaPkcs1(DigestAlgorithm::Sha1);
        let mut policy = CryptoPolicy::compatibility();

        // Default: SHA-1 CertIDs allowed, SHA-1 signatures refused both ways.
        policy.check_certid_digest(DigestAlgorithm::Sha1).unwrap();
        assert!(
            policy
                .check_verification(sha1_sig, rsa.public_key())
                .is_err()
        );
        assert!(policy.check_signing(sha1_sig, rsa.public_key()).is_err());

        // Legacy verification can be enabled; generation never can.
        policy.allow_sha1_signature_verification = true;
        policy
            .check_verification(sha1_sig, rsa.public_key())
            .unwrap();
        assert!(policy.check_signing(sha1_sig, rsa.public_key()).is_err());

        // And CertID SHA-1 can be disabled without touching the above.
        policy.allow_sha1_certid = false;
        assert!(policy.check_certid_digest(DigestAlgorithm::Sha1).is_err());
        policy.check_certid_digest(DigestAlgorithm::Sha256).unwrap();
        policy
            .check_verification(sha1_sig, rsa.public_key())
            .unwrap();
    }

    #[test]
    fn policy_is_enforced_when_binding_a_signer_and_when_verifying() {
        let key = key_for(KeyAlgorithm::Ec(Curve::P256));
        let alg = SignatureAlgorithm::Ecdsa(DigestAlgorithm::Sha256);
        let strict = CryptoPolicy::profile("high-assurance").unwrap();
        assert!(matches!(
            ProviderSigner::new(SoftwareProvider::shared(), key.clone(), alg, &strict),
            Err(CryptoError::PolicyViolation { .. })
        ));

        let signer = ProviderSigner::new(
            SoftwareProvider::shared(),
            key.clone(),
            alg,
            &CryptoPolicy::compatibility(),
        )
        .unwrap();
        let signature = signer.sign_message(MESSAGE).unwrap();
        let spki = {
            use der::Decode;
            spki::SubjectPublicKeyInfoOwned::from_der(&key.public_key().to_spki_der().unwrap())
                .unwrap()
        };
        let id = encoding::signature_algorithm_identifier(alg).unwrap();
        // A valid signature is still refused under a policy that bans it.
        assert!(matches!(
            verify_with_spki(
                &SoftwareProvider::new(),
                &strict,
                &spki,
                &id,
                MESSAGE,
                &signature
            ),
            Err(CryptoError::PolicyViolation { .. })
        ));
    }
}
