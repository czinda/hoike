//! Bundle seals in every algorithm the signer can configure — ECDSA P-256,
//! ML-DSA-44/65/87 and RSA with either padding over SHA-256/384/512 — made by
//! `hoike-sign` and judged by the `ahu` reader, by exact pin and by the
//! bounded CA-anchor profile, with every issuer/signer key pairing.
//!
//! Everything here runs in-process: no outside software is needed. The
//! OpenSSL cross-check of the same seals lives in `crypto_agility.rs`.

use std::sync::OnceLock;

use cms::content_info::ContentInfo;
use cms::signed_data::{DigestAlgorithmIdentifiers, SignedData, SignerInfo, SignerInfos};
use der_v08::asn1::{ObjectIdentifier, OctetString, SetOfVec};
use der_v08::{Any, Decode, Encode};
use hoike_sign::crypto::{CryptoPolicy, KeyAlgorithm, MlDsaParameterSet, SoftwareProvider};
use hoike_sign::{
    SealCertRole, SealKey, create_cms_seal, ensure_distinct_from_seal_key,
    generate_seal_cert_for_key, issue_seal_cert, load_or_generate_seal_material_with_policy,
    load_seal_key, seal_algorithm_names,
};
use sha2::Digest;
use x509_cert_v03::attr::{Attribute, Attributes};

const MANIFEST: &[u8] = b"hoike seal algorithm test manifest";

const SHA256: &str = "2.16.840.1.101.3.4.2.1";
const SHA384: &str = "2.16.840.1.101.3.4.2.2";
const SHA512: &str = "2.16.840.1.101.3.4.2.3";
const ID_MESSAGE_DIGEST: &str = "1.2.840.113549.1.9.4";
const RSA_ENCRYPTION: &str = "1.2.840.113549.1.1.1";

fn now() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs()
}

fn compat() -> CryptoPolicy {
    CryptoPolicy::compatibility()
}

/// RSA key generation is the slow part of this file; make each size once.
fn rsa_pkcs8(bits: usize) -> &'static [u8] {
    use aws_lc_rs::encoding::AsDer;
    static RSA_2048: OnceLock<Vec<u8>> = OnceLock::new();
    static RSA_3072: OnceLock<Vec<u8>> = OnceLock::new();
    let (cell, size) = match bits {
        2048 => (&RSA_2048, aws_lc_rs::rsa::KeySize::Rsa2048),
        3072 => (&RSA_3072, aws_lc_rs::rsa::KeySize::Rsa3072),
        other => panic!("no test RSA key of {other} bits"),
    };
    cell.get_or_init(|| {
        aws_lc_rs::rsa::KeyPair::generate(size)
            .unwrap()
            .as_der()
            .unwrap()
            .as_ref()
            .to_vec()
    })
}

/// A second, unrelated RSA-2048 key.
fn other_rsa_pkcs8() -> &'static [u8] {
    use aws_lc_rs::encoding::AsDer;
    static OTHER: OnceLock<Vec<u8>> = OnceLock::new();
    OTHER.get_or_init(|| {
        aws_lc_rs::rsa::KeyPair::generate(aws_lc_rs::rsa::KeySize::Rsa2048)
            .unwrap()
            .as_der()
            .unwrap()
            .as_ref()
            .to_vec()
    })
}

fn p256_pkcs8(seed: u8) -> Vec<u8> {
    use p256::pkcs8::EncodePrivateKey;
    p256::ecdsa::SigningKey::from_bytes((&[seed; 32]).into())
        .unwrap()
        .to_pkcs8_der()
        .unwrap()
        .as_bytes()
        .to_vec()
}

fn ml_dsa_pkcs8(set: MlDsaParameterSet, seed: u8) -> Vec<u8> {
    use ml_dsa::pkcs8::EncodePrivateKey;
    let seed = [seed; 32];
    match set {
        MlDsaParameterSet::MlDsa44 => {
            ml_dsa::SigningKey::<ml_dsa::MlDsa44>::from_seed((&seed).into()).to_pkcs8_der()
        }
        MlDsaParameterSet::MlDsa65 => {
            ml_dsa::SigningKey::<ml_dsa::MlDsa65>::from_seed((&seed).into()).to_pkcs8_der()
        }
        MlDsaParameterSet::MlDsa87 => {
            ml_dsa::SigningKey::<ml_dsa::MlDsa87>::from_seed((&seed).into()).to_pkcs8_der()
        }
    }
    .unwrap()
    .as_bytes()
    .to_vec()
}

/// PKCS#8 key material for a seal algorithm name.
fn pkcs8_for(seal_alg: &str, seed: u8) -> Vec<u8> {
    match seal_alg {
        "ecdsa-p256" => p256_pkcs8(seed),
        "ml-dsa-44" => ml_dsa_pkcs8(MlDsaParameterSet::MlDsa44, seed),
        "ml-dsa-65" => ml_dsa_pkcs8(MlDsaParameterSet::MlDsa65, seed),
        "ml-dsa-87" => ml_dsa_pkcs8(MlDsaParameterSet::MlDsa87, seed),
        rsa if rsa.starts_with("rsa-") => rsa_pkcs8(2048).to_vec(),
        other => panic!("no test key for {other}"),
    }
}

fn seal_key(seal_alg: &str, seed: u8) -> SealKey {
    SealKey::from_pkcs8_der(&pkcs8_for(seal_alg, seed), Some(seal_alg), &compat()).unwrap()
}

fn signed_data(seal: &[u8]) -> SignedData {
    ContentInfo::from_der(seal)
        .unwrap()
        .content
        .decode_as::<SignedData>()
        .unwrap()
}

fn signer_info(seal: &[u8]) -> SignerInfo {
    signed_data(seal).signer_infos.0.as_slice()[0].clone()
}

/// Re-encode a seal after `change` edits its only `SignerInfo`. The
/// `digestAlgorithms` set follows the edited `SignerInfo`.
fn altered(seal: &[u8], change: impl FnOnce(&mut SignerInfo)) -> Vec<u8> {
    let mut data = signed_data(seal);
    let mut info = data.signer_infos.0.as_slice()[0].clone();
    change(&mut info);
    data.digest_algorithms =
        DigestAlgorithmIdentifiers::try_from(vec![info.digest_alg.clone()]).unwrap();
    data.signer_infos = SignerInfos::try_from(vec![info]).unwrap();
    ContentInfo {
        content_type: ObjectIdentifier::new_unwrap("1.2.840.113549.1.7.2"),
        content: Any::from_der(&data.to_der().unwrap()).unwrap(),
    }
    .to_der()
    .unwrap()
}

fn digest_id(oid: &str) -> spki_v08::AlgorithmIdentifierOwned {
    spki_v08::AlgorithmIdentifierOwned {
        oid: ObjectIdentifier::new_unwrap(oid),
        parameters: None,
    }
}

/// Replace the `message-digest` attribute value, keeping every other
/// attribute, and return the DER the signature is computed over.
fn set_message_digest(info: &mut SignerInfo, digest: &[u8]) -> Vec<u8> {
    let message_digest = ObjectIdentifier::new_unwrap(ID_MESSAGE_DIGEST);
    let mut attributes: Vec<Attribute> = info
        .signed_attrs
        .as_ref()
        .unwrap()
        .iter()
        .filter(|a| a.oid != message_digest)
        .cloned()
        .collect();
    let mut values = SetOfVec::new();
    values
        .insert(Any::from_der(&OctetString::new(digest).unwrap().to_der().unwrap()).unwrap())
        .unwrap();
    attributes.push(Attribute {
        oid: message_digest,
        values,
    });
    let attributes = Attributes::try_from(attributes).unwrap();
    let der = attributes.to_der().unwrap();
    info.signed_attrs = Some(attributes);
    der
}

/// Every configurable seal algorithm produces a seal the reader admits by
/// exact pin and reports under the same name the signer configured, with the
/// message digest its algorithm calls for; a changed manifest, another
/// signer's pin and a changed signature are all refused.
#[test]
fn every_seal_algorithm_verifies_by_pin() {
    let names = seal_algorithm_names();
    assert_eq!(
        names,
        [
            "ecdsa-p256",
            "rsa-pkcs1-sha256",
            "rsa-pkcs1-sha384",
            "rsa-pkcs1-sha512",
            "rsa-pss-sha256",
            "rsa-pss-sha384",
            "rsa-pss-sha512",
            "ml-dsa-44",
            "ml-dsa-65",
            "ml-dsa-87",
        ]
    );
    // hoike-core validates `seal_alg` against its own copy of this list.
    assert_eq!(names, hoike_core::config::SEAL_ALGORITHMS);

    let other_cert = generate_seal_cert_for_key(&seal_key("ecdsa-p256", 99)).unwrap();
    for name in names {
        let key = seal_key(name, 11);
        assert_eq!(key.algorithm_name(), name);
        let cert = generate_seal_cert_for_key(&key).unwrap();
        let seal = create_cms_seal(MANIFEST, &key, &cert).unwrap();

        let (digest_name, digest_oid, signer_key) = match name {
            "ecdsa-p256" => ("sha256", SHA256, "ec-p256"),
            "rsa-pkcs1-sha256" | "rsa-pss-sha256" => ("sha256", SHA256, "rsa-2048"),
            "rsa-pkcs1-sha384" | "rsa-pss-sha384" => ("sha384", SHA384, "rsa-2048"),
            "rsa-pkcs1-sha512" | "rsa-pss-sha512" => ("sha512", SHA512, "rsa-2048"),
            // RFC 9882: SHA-512 for every ML-DSA parameter set.
            ml_dsa => ("sha512", SHA512, ml_dsa),
        };
        let info = signer_info(&seal);
        assert_eq!(info.digest_alg.oid.to_string(), digest_oid, "{name}");
        assert!(info.digest_alg.parameters.is_none(), "{name}");

        let pins = [cert.clone()];
        let verified = ahu::verify_seal_with_pins(MANIFEST, &seal, &pins, now())
            .unwrap_or_else(|e| panic!("{name}: {e}"));
        assert!(
            verified.signature_valid && verified.digest_matches,
            "{name}"
        );
        assert_eq!(verified.signature_algorithm, name);
        assert_eq!(verified.digest_algorithm, digest_name, "{name}");
        assert_eq!(verified.signer_key, signer_key, "{name}");
        assert_eq!(
            verified.signer_sha256,
            hex::encode(sha2::Sha256::digest(&cert)),
            "{name}"
        );

        // Not this manifest.
        assert!(
            ahu::verify_seal_with_pins(b"another manifest", &seal, &pins, now()).is_err(),
            "{name}"
        );
        // Not this signer.
        assert!(
            ahu::verify_seal_with_pins(MANIFEST, &seal, std::slice::from_ref(&other_cert), now())
                .is_err(),
            "{name}"
        );
        // Not this signature.
        let forged = altered(&seal, |info| {
            let mut signature = info.signature.as_bytes().to_vec();
            let last = signature.len() - 1;
            signature[last] ^= 0x01;
            info.signature = OctetString::new(signature).unwrap();
        });
        assert!(
            ahu::verify_seal_with_pins(MANIFEST, &forged, &pins, now()).is_err(),
            "{name}"
        );
    }
}

/// The bounded CA-anchor profile authenticates a seal signer directly issued
/// by a configured CA whatever the two key types are — the mixed cases are
/// what a migration looks like (a classical CA certifying an ML-DSA seal
/// key, and the reverse). Another CA of the same kind, and the signer's own
/// certificate offered as an anchor, are refused.
#[test]
fn anchors_authenticate_every_issuer_and_signer_pairing() {
    let issuers = [
        "ecdsa-p256",
        "ml-dsa-65",
        "ml-dsa-87",
        "rsa-pss-sha384",
        "rsa-pkcs1-sha256",
    ];
    let signers = [
        "ecdsa-p256",
        "ml-dsa-44",
        "ml-dsa-87",
        "rsa-pss-sha256",
        "rsa-pkcs1-sha512",
    ];
    for issuer_alg in issuers {
        // The CA uses the 3072-bit key so an RSA signer below it is a
        // different key.
        let issuer = if issuer_alg.starts_with("rsa-") {
            SealKey::from_pkcs8_der(rsa_pkcs8(3072), Some(issuer_alg), &compat()).unwrap()
        } else {
            seal_key(issuer_alg, 21)
        };
        let anchor = issue_seal_cert(
            &issuer,
            "seal test CA",
            &issuer.public_key().unwrap(),
            "seal test CA",
            SealCertRole::Ca,
        )
        .unwrap();
        // A different CA with the same name and key type.
        let impostor = if issuer_alg.starts_with("rsa-") {
            SealKey::from_pkcs8_der(other_rsa_pkcs8(), Some(issuer_alg), &compat()).unwrap()
        } else {
            seal_key(issuer_alg, 22)
        };
        let impostor_anchor = issue_seal_cert(
            &impostor,
            "seal test CA",
            &impostor.public_key().unwrap(),
            "seal test CA",
            SealCertRole::Ca,
        )
        .unwrap();

        for signer_alg in signers {
            let case = format!("{signer_alg} signer issued by {issuer_alg} CA");
            let signer = seal_key(signer_alg, 23);
            let cert = issue_seal_cert(
                &issuer,
                "seal test CA",
                &signer.public_key().unwrap(),
                "seal signer",
                SealCertRole::Signer,
            )
            .unwrap();
            let seal = create_cms_seal(MANIFEST, &signer, &cert).unwrap();

            let verified = ahu::verify_seal_with_anchors(
                MANIFEST,
                &seal,
                std::slice::from_ref(&anchor),
                now(),
            )
            .unwrap_or_else(|e| panic!("{case}: {e}"));
            assert_eq!(verified.signature_algorithm, signer_alg, "{case}");

            assert!(
                ahu::verify_seal_with_anchors(
                    MANIFEST,
                    &seal,
                    std::slice::from_ref(&impostor_anchor),
                    now()
                )
                .is_err(),
                "{case}: a CA with the same name but another key must not authenticate it"
            );
            assert!(
                ahu::verify_seal_with_anchors(MANIFEST, &seal, std::slice::from_ref(&cert), now())
                    .is_err(),
                "{case}: a signer certificate is not a trust anchor"
            );
            // The same certificate is also acceptable as an exact pin.
            ahu::verify_seal_with_pins(MANIFEST, &seal, &[cert], now())
                .unwrap_or_else(|e| panic!("{case} (pin): {e}"));
        }
    }
}

/// The message digest is bound to the signature algorithm: relabelling it —
/// with the manifest digest recomputed to match, so only the binding is at
/// stake — is refused before any signature is checked.
#[test]
fn the_content_digest_is_bound_to_the_signature_algorithm() {
    for (seal_alg, wrong_digest_oid, wrong_digest) in [
        (
            "rsa-pss-sha384",
            SHA256,
            sha2::Sha256::digest(MANIFEST).to_vec(),
        ),
        (
            "rsa-pkcs1-sha256",
            SHA512,
            sha2::Sha512::digest(MANIFEST).to_vec(),
        ),
        (
            "ecdsa-p256",
            SHA384,
            sha2::Sha384::digest(MANIFEST).to_vec(),
        ),
        // RFC 9882 lists SHA-384 as suitable for ML-DSA-65, but the reader
        // takes only the profile's two forms.
        ("ml-dsa-65", SHA384, sha2::Sha384::digest(MANIFEST).to_vec()),
    ] {
        let key = seal_key(seal_alg, 31);
        let cert = generate_seal_cert_for_key(&key).unwrap();
        let seal = create_cms_seal(MANIFEST, &key, &cert).unwrap();
        let relabelled = altered(&seal, |info| {
            info.digest_alg = digest_id(wrong_digest_oid);
            set_message_digest(info, &wrong_digest);
        });
        let err = ahu::verify_seal(MANIFEST, &relabelled)
            .unwrap_err()
            .to_string();
        assert!(
            err.contains("does not match signature algorithm"),
            "{seal_alg}: {err}"
        );
    }

    // A digest the profile does not know at all (SHA-1).
    let key = seal_key("rsa-pkcs1-sha256", 31);
    let cert = generate_seal_cert_for_key(&key).unwrap();
    let seal = create_cms_seal(MANIFEST, &key, &cert).unwrap();
    let sha1 = altered(&seal, |info| info.digest_alg = digest_id("1.3.14.3.2.26"));
    let err = ahu::verify_seal(MANIFEST, &sha1).unwrap_err().to_string();
    assert!(err.contains("unsupported seal digest algorithm"), "{err}");
}

/// ML-DSA seals carry a SHA-512 manifest digest (RFC 9882). The 0.1 profile
/// as first written used SHA-256 for every signer; such a seal is still a
/// valid 0.1 seal and the reader goes on accepting it.
#[test]
fn ml_dsa_seals_with_the_original_sha256_digest_still_verify() {
    use ml_dsa::Signer;
    let secret = ml_dsa::SigningKey::<ml_dsa::MlDsa65>::from_seed((&[41u8; 32]).into());
    let key = SealKey::MlDsa65(secret.clone());
    let cert = generate_seal_cert_for_key(&key).unwrap();
    let seal = create_cms_seal(MANIFEST, &key, &cert).unwrap();
    assert_eq!(signer_info(&seal).digest_alg.oid.to_string(), SHA512);

    let original_form = altered(&seal, |info| {
        info.digest_alg = digest_id(SHA256);
        let attributes = set_message_digest(info, &sha2::Sha256::digest(MANIFEST));
        let signature: ml_dsa::Signature<ml_dsa::MlDsa65> = secret.sign(&attributes);
        info.signature = OctetString::new(signature.encode().to_vec()).unwrap();
    });
    let verified = ahu::verify_seal_with_pins(MANIFEST, &original_form, &[cert], now()).unwrap();
    assert_eq!(verified.signature_algorithm, "ml-dsa-65");
    assert_eq!(verified.digest_algorithm, "sha256");
}

/// RFC 5754 §3.2 lets a CMS signer name PKCS#1 v1.5 by the bare
/// `rsaEncryption` identifier, taking the digest from the `SignerInfo`. The
/// reader accepts that spelling for PKCS#1 v1.5 and nothing else.
#[test]
fn the_bare_rsa_encryption_identifier_means_pkcs1_with_the_signer_digest() {
    let bare = |info: &mut SignerInfo| {
        info.signature_algorithm = spki_v08::AlgorithmIdentifierOwned {
            oid: ObjectIdentifier::new_unwrap(RSA_ENCRYPTION),
            parameters: Some(Any::from_der(&[0x05, 0x00]).unwrap()),
        };
    };

    let key = seal_key("rsa-pkcs1-sha384", 0);
    let cert = generate_seal_cert_for_key(&key).unwrap();
    let seal = altered(&create_cms_seal(MANIFEST, &key, &cert).unwrap(), bare);
    let verified = ahu::verify_seal_with_pins(MANIFEST, &seal, &[cert], now()).unwrap();
    assert_eq!(verified.signature_algorithm, "rsa-pkcs1-sha384");

    // A PSS signature does not become valid by being called PKCS#1 v1.5.
    let key = seal_key("rsa-pss-sha256", 0);
    let cert = generate_seal_cert_for_key(&key).unwrap();
    let seal = altered(&create_cms_seal(MANIFEST, &key, &cert).unwrap(), bare);
    assert!(ahu::verify_seal(MANIFEST, &seal).is_err());
}

/// A signature algorithm that does not fit the certificate's key is an
/// error, in both directions and for the issuing CA as well.
#[test]
fn the_signature_algorithm_must_fit_the_certified_key() {
    let rsa = seal_key("rsa-pss-sha256", 0);
    let rsa_cert = generate_seal_cert_for_key(&rsa).unwrap();
    let p256 = seal_key("ecdsa-p256", 51);
    let p256_cert = generate_seal_cert_for_key(&p256).unwrap();
    let ml_dsa = seal_key("ml-dsa-44", 51);
    let ml_dsa_cert = generate_seal_cert_for_key(&ml_dsa).unwrap();

    // The signer's certificate is the one in the seal; pair each key with a
    // certificate for a key of another type.
    for (key, cert, case) in [
        (&rsa, &p256_cert, "RSA signature, P-256 certificate"),
        (&p256, &rsa_cert, "ECDSA signature, RSA certificate"),
        (&ml_dsa, &rsa_cert, "ML-DSA signature, RSA certificate"),
        (&rsa, &ml_dsa_cert, "RSA signature, ML-DSA certificate"),
    ] {
        let seal = create_cms_seal(MANIFEST, key, cert).unwrap();
        assert!(ahu::verify_seal(MANIFEST, &seal).is_err(), "{case}");
    }

    // ML-DSA parameter sets do not substitute for one another.
    let ml_dsa_65 = seal_key("ml-dsa-65", 51);
    let seal = create_cms_seal(MANIFEST, &ml_dsa_65, &ml_dsa_cert).unwrap();
    assert!(ahu::verify_seal(MANIFEST, &seal).is_err());
}

/// One loader reads every seal key file. The key type comes from the file;
/// `seal_alg` only chooses among the algorithms that type supports, and a
/// setting that does not fit the key is refused with a message naming both.
#[test]
fn seal_key_files_load_by_key_type() {
    let dir = tempfile::tempdir().unwrap();
    let write = |name: &str, pkcs8: &[u8], pem: bool| {
        let path = dir.path().join(name);
        if pem {
            use base64::Engine;
            let body = base64::engine::general_purpose::STANDARD.encode(pkcs8);
            let lines: Vec<&str> = body
                .as_bytes()
                .chunks(64)
                .map(|c| std::str::from_utf8(c).unwrap())
                .collect();
            std::fs::write(
                &path,
                format!(
                    "-----BEGIN PRIVATE KEY-----\n{}\n-----END PRIVATE KEY-----\n",
                    lines.join("\n")
                ),
            )
            .unwrap();
        } else {
            std::fs::write(&path, pkcs8).unwrap();
        }
        path
    };

    // Detected without any setting, from DER and from PEM.
    for (file, pkcs8, expected) in [
        ("p256", p256_pkcs8(61), "ecdsa-p256"),
        (
            "mldsa44",
            ml_dsa_pkcs8(MlDsaParameterSet::MlDsa44, 61),
            "ml-dsa-44",
        ),
        (
            "mldsa65",
            ml_dsa_pkcs8(MlDsaParameterSet::MlDsa65, 61),
            "ml-dsa-65",
        ),
        (
            "mldsa87",
            ml_dsa_pkcs8(MlDsaParameterSet::MlDsa87, 61),
            "ml-dsa-87",
        ),
        // An RSA key does not say how to sign; PSS over SHA-256 is the
        // default.
        ("rsa", rsa_pkcs8(2048).to_vec(), "rsa-pss-sha256"),
    ] {
        for pem in [false, true] {
            let path = write(&format!("{file}.{pem}"), &pkcs8, pem);
            let key = load_seal_key(&path, None, &compat())
                .unwrap_or_else(|e| panic!("{file} pem={pem}: {e}"));
            assert_eq!(key.algorithm_name(), expected, "{file} pem={pem}");
            assert_eq!(hoike_sign::DEFAULT_RSA_SEAL_ALGORITHM, "rsa-pss-sha256");
            // The loaded key seals, and the seal verifies.
            let cert = generate_seal_cert_for_key(&key).unwrap();
            let seal = create_cms_seal(MANIFEST, &key, &cert).unwrap();
            ahu::verify_seal_with_pins(MANIFEST, &seal, &[cert], now()).unwrap();
        }
    }

    // `seal_alg` selects among an RSA key's algorithms…
    let rsa = write("rsa.p8", rsa_pkcs8(2048), false);
    for name in [
        "rsa-pss-sha256",
        "rsa-pss-sha384",
        "rsa-pss-sha512",
        "rsa-pkcs1-sha256",
        "rsa-pkcs1-sha384",
        "rsa-pkcs1-sha512",
    ] {
        let key = load_seal_key(&rsa, Some(name), &compat()).unwrap();
        assert_eq!(key.algorithm_name(), name);
    }
    // …and may restate what an ECDSA or ML-DSA key already implies.
    let p256 = write("p256.p8", &p256_pkcs8(61), false);
    load_seal_key(&p256, Some("ecdsa-p256"), &compat()).unwrap();

    let refused = |path: &std::path::Path, seal_alg: Option<&str>| {
        load_seal_key(path, seal_alg, &compat())
            .err()
            .unwrap_or_else(|| panic!("{} with {seal_alg:?} must be refused", path.display()))
            .to_string()
    };
    // A setting that names another key type.
    let err = refused(&p256, Some("rsa-pss-sha256"));
    assert!(
        err.contains("seal key is ec-p256") && err.contains("rsa-pss-sha256"),
        "{err}"
    );
    let err = refused(&rsa, Some("ml-dsa-65"));
    assert!(
        err.contains("seal key is rsa") && err.contains("ml-dsa-65"),
        "{err}"
    );
    let mldsa65 = write(
        "mldsa65.p8",
        &ml_dsa_pkcs8(MlDsaParameterSet::MlDsa65, 61),
        false,
    );
    let err = refused(&mldsa65, Some("ml-dsa-87"));
    assert!(err.contains("seal key is ml-dsa-65"), "{err}");
    // Names that are not seal algorithms: unknown, and a signing algorithm
    // the reader cannot verify a seal with.
    for name in ["ed25519", "ecdsa-p384", "rsa-pss-sha1"] {
        let err = refused(&rsa, Some(name));
        assert!(
            err.contains("is not a seal algorithm") && err.contains("ml-dsa-87"),
            "{name}: {err}"
        );
    }
    // A key type that cannot seal.
    let p384 = aws_lc_rs::signature::EcdsaKeyPair::generate(
        &aws_lc_rs::signature::ECDSA_P384_SHA384_ASN1_SIGNING,
    )
    .unwrap()
    .to_pkcs8v1()
    .unwrap();
    let p384 = write("p384.p8", p384.as_ref(), false);
    let err = refused(&p384, None);
    assert!(
        err.contains("ec-p384") && err.contains("cannot seal"),
        "{err}"
    );
    // Not a key at all.
    let junk = dir.path().join("junk");
    std::fs::write(&junk, b"not a key").unwrap();
    assert!(refused(&junk, None).contains("load seal key"));
    assert!(refused(&dir.path().join("absent"), None).contains("load seal key"));
}

/// `[crypto] policy` governs the seal key as it does the OCSP signing key:
/// a profile that forbids an algorithm, a digest or a key size refuses the
/// seal key before anything is sealed.
#[test]
fn crypto_policy_applies_to_the_seal_key() {
    let dir = tempfile::tempdir().unwrap();
    let material = |name: &str, pkcs8: &[u8], seal_alg: Option<&str>| {
        let key_path = dir.path().join(format!("{name}.p8"));
        std::fs::write(&key_path, pkcs8).unwrap();
        // The certificate is made under the permissive policy so that only
        // the policy under test decides the outcome.
        let key = SealKey::from_pkcs8_der(pkcs8, seal_alg, &compat()).unwrap();
        let cert_path = dir
            .path()
            .join(format!("{name}.{}.der", key.algorithm_name()));
        std::fs::write(&cert_path, generate_seal_cert_for_key(&key).unwrap()).unwrap();
        (key_path, cert_path)
    };
    let load = |(key, cert): &(std::path::PathBuf, std::path::PathBuf),
                seal_alg: Option<&str>,
                policy: &str| {
        load_or_generate_seal_material_with_policy(
            Some(key),
            Some(cert),
            seal_alg,
            false,
            &CryptoPolicy::profile(policy).unwrap(),
        )
        .map(|(key, _)| key.algorithm_name())
    };

    let p256 = material("p256", &p256_pkcs8(71), None);
    let ml_dsa_65 = material(
        "mldsa65",
        &ml_dsa_pkcs8(MlDsaParameterSet::MlDsa65, 71),
        None,
    );
    let ml_dsa_87 = material(
        "mldsa87",
        &ml_dsa_pkcs8(MlDsaParameterSet::MlDsa87, 71),
        None,
    );
    let rsa_2048 = material("rsa2048", rsa_pkcs8(2048), None);
    let rsa_3072 = material("rsa3072", rsa_pkcs8(3072), None);
    let rsa_3072_sha384 = material("rsa3072", rsa_pkcs8(3072), Some("rsa-pss-sha384"));
    let rsa_3072_pkcs1 = material("rsa3072", rsa_pkcs8(3072), Some("rsa-pkcs1-sha384"));

    // The default admits everything a seal can be.
    for pair in [&p256, &ml_dsa_65, &ml_dsa_87, &rsa_2048, &rsa_3072] {
        load(pair, None, "compatibility").unwrap();
    }

    // CNSA 2.0: ML-DSA-87 only. This is the case the seal existed to fail:
    // a signer under a post-quantum mandate sealing with P-256.
    assert_eq!(load(&ml_dsa_87, None, "cnsa-2.0").unwrap(), "ml-dsa-87");
    for pair in [&p256, &ml_dsa_65, &rsa_3072] {
        let err = load(pair, None, "cnsa-2.0").unwrap_err();
        assert!(
            err.contains("seal key") && err.contains("cnsa-2.0"),
            "{err}"
        );
    }

    // PQC-only: any ML-DSA, nothing classical.
    assert_eq!(load(&ml_dsa_65, None, "pqc-only").unwrap(), "ml-dsa-65");
    assert!(load(&p256, None, "pqc-only").is_err());
    assert!(load(&rsa_3072, None, "pqc-only").is_err());

    // CNSA 1.0: RSA ≥ 3072 with SHA-384; no P-256, no ML-DSA.
    assert_eq!(
        load(&rsa_3072_sha384, Some("rsa-pss-sha384"), "cnsa-1.0").unwrap(),
        "rsa-pss-sha384"
    );
    assert_eq!(
        load(&rsa_3072_pkcs1, Some("rsa-pkcs1-sha384"), "cnsa-1.0").unwrap(),
        "rsa-pkcs1-sha384"
    );
    assert!(load(&p256, None, "cnsa-1.0").is_err());
    assert!(load(&ml_dsa_87, None, "cnsa-1.0").is_err());
    // The RSA default (SHA-256) is refused, and the refusal says the default
    // was applied and how to choose otherwise.
    let err = load(&rsa_3072, None, "cnsa-1.0").unwrap_err();
    assert!(
        err.contains("sha256") && err.contains("set seal_alg"),
        "{err}"
    );

    // Key size.
    let err = load(&rsa_2048, None, "enterprise").unwrap_err();
    assert!(err.contains("2048-bit RSA"), "{err}");
    load(&rsa_3072, None, "enterprise").unwrap();

    // Demo material is generated inside the policy, never outside it.
    let demo = |policy: &str| {
        load_or_generate_seal_material_with_policy(
            None,
            None,
            None,
            true,
            &CryptoPolicy::profile(policy).unwrap(),
        )
        .map(|(key, _)| key.algorithm_name())
    };
    assert_eq!(demo("compatibility").unwrap(), "ecdsa-p256");
    assert_eq!(demo("cnsa-2.0").unwrap(), "ml-dsa-87");
    assert_eq!(demo("pqc-only").unwrap(), "ml-dsa-87");
    let err = demo("cnsa-1.0").unwrap_err();
    assert!(err.contains("cnsa-1.0") && err.contains("demo"), "{err}");

    // `seal_alg` without a seal key selects nothing.
    let err = load_or_generate_seal_material_with_policy(
        None,
        None,
        Some("rsa-pss-sha256"),
        true,
        &compat(),
    )
    .unwrap_err();
    assert!(err.contains("seal_alg is set but no seal_key"), "{err}");
}

/// The certificate must certify the seal key — proven by sealing with the
/// key and verifying against the certificate before anything is published.
#[test]
fn a_certificate_for_another_key_fails_the_preflight() {
    let dir = tempfile::tempdir().unwrap();
    let cases: [(&str, Vec<u8>, Vec<u8>); 3] = [
        ("rsa", rsa_pkcs8(2048).to_vec(), other_rsa_pkcs8().to_vec()),
        (
            "ml-dsa-65",
            ml_dsa_pkcs8(MlDsaParameterSet::MlDsa65, 81),
            ml_dsa_pkcs8(MlDsaParameterSet::MlDsa65, 82),
        ),
        // A certificate for a key of another type altogether.
        (
            "ml-dsa-87 key, rsa certificate",
            ml_dsa_pkcs8(MlDsaParameterSet::MlDsa87, 81),
            rsa_pkcs8(2048).to_vec(),
        ),
    ];
    for (case, key, certified) in cases {
        let key_path = dir.path().join("seal.p8");
        std::fs::write(&key_path, &key).unwrap();
        let cert_path = dir.path().join("seal.der");
        let certified = SealKey::from_pkcs8_der(&certified, None, &compat()).unwrap();
        std::fs::write(&cert_path, generate_seal_cert_for_key(&certified).unwrap()).unwrap();
        let err = load_or_generate_seal_material_with_policy(
            Some(&key_path),
            Some(&cert_path),
            None,
            false,
            &compat(),
        )
        .err()
        .unwrap_or_else(|| panic!("{case}: mismatched pair must be refused"));
        assert!(err.contains("seal material preflight"), "{case}: {err}");
    }
}

/// The seal key must not be the OCSP signing key, whatever kind of key it
/// is: equal public keys are refused, different keys of the same type pass.
#[test]
fn the_seal_key_must_differ_from_the_signing_key_for_every_key_type() {
    let provider = SoftwareProvider::new();
    let cases: [(&str, Vec<u8>, Vec<u8>, KeyAlgorithm); 3] = [
        (
            "rsa-pss-sha256",
            rsa_pkcs8(2048).to_vec(),
            other_rsa_pkcs8().to_vec(),
            KeyAlgorithm::Rsa,
        ),
        (
            "ml-dsa-65",
            ml_dsa_pkcs8(MlDsaParameterSet::MlDsa65, 91),
            ml_dsa_pkcs8(MlDsaParameterSet::MlDsa65, 92),
            KeyAlgorithm::MlDsa(MlDsaParameterSet::MlDsa65),
        ),
        (
            "ecdsa-p256",
            p256_pkcs8(91),
            p256_pkcs8(92),
            KeyAlgorithm::Ec(hoike_sign::crypto::Curve::P256),
        ),
    ];
    for (seal_alg, same, different, key_type) in cases {
        let seal = SealKey::from_pkcs8_der(&same, Some(seal_alg), &compat()).unwrap();
        assert_eq!(seal.key_algorithm(), key_type);
        let reused = provider.load_pkcs8_der(&same).unwrap();
        let err = ensure_distinct_from_seal_key(reused.public_key(), &seal)
            .unwrap_err()
            .to_string();
        assert!(err.contains("are the same key"), "{seal_alg}: {err}");
        let separate = provider.load_pkcs8_der(&different).unwrap();
        ensure_distinct_from_seal_key(separate.public_key(), &seal).unwrap();
    }
}
