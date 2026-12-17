//! In-process software provider.
//!
//! Backends, by algorithm:
//!
//! * ECDSA P-256 signing — RustCrypto `p256` (RFC 6979 deterministic nonces),
//!   the implementation Hoike has always used, so existing deployments keep
//!   byte-for-byte reproducible responses.
//! * ECDSA P-384 / P-521 signing, all RSA signing, and all RSA/ECDSA
//!   verification — AWS-LC via `aws-lc-rs` (built `non-fips`).
//! * ML-DSA — RustCrypto `ml-dsa`.
//!
//! This provider makes no FIPS 140-3 claim and reports
//! [`FipsStatus::NotValidated`].

use std::path::Path;
use std::sync::Arc;

use aws_lc_rs::signature as aws;
use aws_lc_rs::signature::KeyPair as _;
use der::{Decode, Reader};
use spki::AlgorithmIdentifierOwned;

use crate::crypto::algorithm::{
    Curve, DigestAlgorithm, KeyAlgorithm, MlDsaParameterSet, SignatureAlgorithm,
};
use crate::crypto::error::CryptoError;
use crate::crypto::key::{KeyHandle, PublicKey};
use crate::crypto::provider::{CryptoProvider, FipsStatus, ProviderCapabilities};
use crate::crypto::registry::oid;

pub const SOFTWARE_PROVIDER_NAME: &str = "software";

/// Private key state held behind a [`KeyHandle`].
enum SoftwareKey {
    P256(p256::ecdsa::SigningKey),
    AwsEcdsa(aws::EcdsaKeyPair),
    Rsa(aws::RsaKeyPair),
    MlDsa44(ml_dsa::SigningKey<ml_dsa::MlDsa44>),
    MlDsa65(ml_dsa::SigningKey<ml_dsa::MlDsa65>),
    MlDsa87(ml_dsa::SigningKey<ml_dsa::MlDsa87>),
}

const SHA2: [DigestAlgorithm; 3] = [
    DigestAlgorithm::Sha256,
    DigestAlgorithm::Sha384,
    DigestAlgorithm::Sha512,
];

#[derive(Debug, Default, Clone, Copy)]
pub struct SoftwareProvider;

fn invalid(what: &str, e: impl std::fmt::Display) -> CryptoError {
    CryptoError::InvalidKey(format!("{what}: {e}"))
}

/// Read the `privateKeyAlgorithm` of a PKCS#8 `PrivateKeyInfo` without
/// interpreting the key itself.
fn pkcs8_algorithm(der_bytes: &[u8]) -> Result<AlgorithmIdentifierOwned, CryptoError> {
    let mut reader =
        der::SliceReader::new(der_bytes).map_err(|e| invalid("PKCS#8 private key", e))?;
    reader
        .sequence(|r| {
            let _version = u8::decode(r)?;
            let algorithm = AlgorithmIdentifierOwned::decode(r)?;
            while !r.is_finished() {
                der::asn1::Any::decode(r)?;
            }
            Ok(algorithm)
        })
        .map_err(|e| invalid("PKCS#8 private key", e))
}

fn ml_dsa_public<P>(key: &ml_dsa::SigningKey<P>) -> Vec<u8>
where
    P: ml_dsa::MlDsaParams,
    ml_dsa::SigningKey<P>: ml_dsa::Keypair<VerifyingKey = ml_dsa::VerifyingKey<P>>,
{
    use ml_dsa::Keypair;
    key.verifying_key().encode().to_vec()
}

fn ml_dsa_sign<P>(key: &ml_dsa::SigningKey<P>, message: &[u8]) -> Result<Vec<u8>, CryptoError>
where
    P: ml_dsa::MlDsaParams,
    ml_dsa::SigningKey<P>: ml_dsa::Signer<ml_dsa::Signature<P>>,
{
    use ml_dsa::Signer;
    let signature: ml_dsa::Signature<P> = key
        .try_sign(message)
        .map_err(|e| CryptoError::Signing(format!("ML-DSA: {e}")))?;
    Ok(signature.encode().to_vec())
}

fn ml_dsa_verify<P>(key: &[u8], message: &[u8], signature: &[u8]) -> Result<(), CryptoError>
where
    P: ml_dsa::MlDsaParams,
{
    use ml_dsa::Verifier;
    let encoded = ml_dsa::EncodedVerifyingKey::<P>::try_from(key)
        .map_err(|_| CryptoError::InvalidKey("ML-DSA public key has the wrong length".into()))?;
    let key = ml_dsa::VerifyingKey::<P>::decode(&encoded);
    let signature =
        ml_dsa::Signature::<P>::try_from(signature).map_err(|_| CryptoError::VerificationFailed)?;
    key.verify(message, &signature)
        .map_err(|_| CryptoError::VerificationFailed)
}

fn ecdsa_verification(
    curve: Curve,
    digest: DigestAlgorithm,
) -> Option<&'static aws::EcdsaVerificationAlgorithm> {
    use DigestAlgorithm::{Sha256, Sha384, Sha512};
    Some(match (curve, digest) {
        (Curve::P256, Sha256) => &aws::ECDSA_P256_SHA256_ASN1,
        (Curve::P256, Sha384) => &aws::ECDSA_P256_SHA384_ASN1,
        (Curve::P256, Sha512) => &aws::ECDSA_P256_SHA512_ASN1,
        (Curve::P384, Sha256) => &aws::ECDSA_P384_SHA256_ASN1,
        (Curve::P384, Sha384) => &aws::ECDSA_P384_SHA384_ASN1,
        (Curve::P384, Sha512) => &aws::ECDSA_P384_SHA512_ASN1,
        (Curve::P521, Sha256) => &aws::ECDSA_P521_SHA256_ASN1,
        (Curve::P521, Sha384) => &aws::ECDSA_P521_SHA384_ASN1,
        (Curve::P521, Sha512) => &aws::ECDSA_P521_SHA512_ASN1,
        (_, DigestAlgorithm::Sha1) => return None,
    })
}

impl SoftwareProvider {
    pub fn new() -> Self {
        Self
    }

    /// A shareable handle for APIs that take `Arc<dyn CryptoProvider>`.
    pub fn shared() -> Arc<dyn CryptoProvider> {
        Arc::new(Self)
    }

    fn handle(
        algorithm: KeyAlgorithm,
        public: Vec<u8>,
        key: SoftwareKey,
    ) -> Result<KeyHandle, CryptoError> {
        Ok(KeyHandle::new(
            SOFTWARE_PROVIDER_NAME,
            PublicKey::new(algorithm, public)?,
            Arc::new(key),
        ))
    }

    /// Wrap an existing in-memory P-256 key (demo keys, tests).
    pub fn import_p256(&self, key: p256::ecdsa::SigningKey) -> Result<KeyHandle, CryptoError> {
        let public = p256::PublicKey::from(*key.verifying_key())
            .to_sec1_bytes()
            .to_vec();
        Self::handle(
            KeyAlgorithm::Ec(Curve::P256),
            public,
            SoftwareKey::P256(key),
        )
    }

    /// Load a private key from PKCS#8 DER, detecting RSA, EC (P-256/384/521)
    /// or ML-DSA (44/65/87) from the `privateKeyAlgorithm`.
    pub fn load_pkcs8_der(&self, der_bytes: &[u8]) -> Result<KeyHandle, CryptoError> {
        let algorithm = pkcs8_algorithm(der_bytes)?;
        let dotted = algorithm.oid.to_string();
        match dotted.as_str() {
            oid::RSA_ENCRYPTION => {
                let key = aws::RsaKeyPair::from_pkcs8(der_bytes)
                    .map_err(|e| invalid("RSA private key", e))?;
                let public = key.public_key().as_ref().to_vec();
                Self::handle(KeyAlgorithm::Rsa, public, SoftwareKey::Rsa(key))
            }
            oid::EC_PUBLIC_KEY => {
                let curve_oid: der::asn1::ObjectIdentifier = algorithm
                    .parameters
                    .as_ref()
                    .ok_or_else(|| {
                        CryptoError::InvalidKey("EC private key is missing its named curve".into())
                    })?
                    .decode_as()
                    .map_err(|e| invalid("EC private key curve", e))?;
                let curve = Curve::from_oid(&curve_oid.to_string()).ok_or_else(|| {
                    CryptoError::UnknownAlgorithm(format!("elliptic curve {curve_oid}"))
                })?;
                let aws_alg = match curve {
                    Curve::P256 => {
                        use p256::pkcs8::DecodePrivateKey;
                        let key = p256::ecdsa::SigningKey::from_pkcs8_der(der_bytes)
                            .map_err(|e| invalid("P-256 private key", e))?;
                        return self.import_p256(key);
                    }
                    Curve::P384 => &aws::ECDSA_P384_SHA384_ASN1_SIGNING,
                    Curve::P521 => &aws::ECDSA_P521_SHA512_ASN1_SIGNING,
                };
                let key = aws::EcdsaKeyPair::from_pkcs8(aws_alg, der_bytes)
                    .map_err(|e| invalid("EC private key", e))?;
                let public = key.public_key().as_ref().to_vec();
                Self::handle(KeyAlgorithm::Ec(curve), public, SoftwareKey::AwsEcdsa(key))
            }
            other => {
                use ml_dsa::pkcs8::DecodePrivateKey;
                let set = MlDsaParameterSet::from_oid(other).ok_or_else(|| {
                    CryptoError::UnknownAlgorithm(format!("private key type {other}"))
                })?;
                let bad = |e| invalid("ML-DSA private key", e);
                let (public, key) = match set {
                    MlDsaParameterSet::MlDsa44 => {
                        let key = ml_dsa::SigningKey::from_pkcs8_der(der_bytes).map_err(bad)?;
                        (ml_dsa_public(&key), SoftwareKey::MlDsa44(key))
                    }
                    MlDsaParameterSet::MlDsa65 => {
                        let key = ml_dsa::SigningKey::from_pkcs8_der(der_bytes).map_err(bad)?;
                        (ml_dsa_public(&key), SoftwareKey::MlDsa65(key))
                    }
                    MlDsaParameterSet::MlDsa87 => {
                        let key = ml_dsa::SigningKey::from_pkcs8_der(der_bytes).map_err(bad)?;
                        (ml_dsa_public(&key), SoftwareKey::MlDsa87(key))
                    }
                };
                Self::handle(KeyAlgorithm::MlDsa(set), public, key)
            }
        }
    }

    /// Load a PKCS#8 private key from a PEM (`PRIVATE KEY`) or DER file.
    pub fn load_key_file(&self, path: &Path) -> Result<KeyHandle, CryptoError> {
        let data = std::fs::read(path).map_err(|e| {
            CryptoError::InvalidKey(format!("failed to read key file {}: {e}", path.display()))
        })?;
        let der_bytes = if data.starts_with(b"-----BEGIN") {
            crate::keyfile::pem_to_der(&data, "PRIVATE KEY")
                .map_err(|e| CryptoError::InvalidKey(e.to_string()))?
        } else {
            data
        };
        self.load_pkcs8_der(&der_bytes)
    }

    fn unsupported(&self, operation: String) -> CryptoError {
        CryptoError::Unsupported {
            provider: SOFTWARE_PROVIDER_NAME.to_string(),
            operation,
        }
    }
}

impl CryptoProvider for SoftwareProvider {
    fn name(&self) -> &'static str {
        SOFTWARE_PROVIDER_NAME
    }

    fn capabilities(&self) -> ProviderCapabilities {
        let mut signing = Vec::new();
        let mut verification = Vec::new();
        for curve in Curve::ALL {
            let key = KeyAlgorithm::Ec(curve);
            signing.push((SignatureAlgorithm::Ecdsa(curve.default_digest()), key));
            for digest in SHA2 {
                verification.push((SignatureAlgorithm::Ecdsa(digest), key));
            }
        }
        for digest in SHA2 {
            for alg in [
                SignatureAlgorithm::RsaPkcs1(digest),
                SignatureAlgorithm::RsaPss(digest),
            ] {
                signing.push((alg, KeyAlgorithm::Rsa));
                verification.push((alg, KeyAlgorithm::Rsa));
            }
        }
        // Legacy verification only; policy must opt in.
        verification.push((
            SignatureAlgorithm::RsaPkcs1(DigestAlgorithm::Sha1),
            KeyAlgorithm::Rsa,
        ));
        for set in MlDsaParameterSet::ALL {
            let pair = (SignatureAlgorithm::MlDsa(set), KeyAlgorithm::MlDsa(set));
            signing.push(pair);
            verification.push(pair);
        }
        ProviderCapabilities {
            signing,
            verification,
            digests: vec![
                DigestAlgorithm::Sha1,
                DigestAlgorithm::Sha256,
                DigestAlgorithm::Sha384,
                DigestAlgorithm::Sha512,
            ],
            hardware_backed: false,
            fips: FipsStatus::NotValidated,
        }
    }

    fn sign(
        &self,
        key: &KeyHandle,
        algorithm: &SignatureAlgorithm,
        message: &[u8],
    ) -> Result<Vec<u8>, CryptoError> {
        let unsupported = || {
            self.unsupported(format!(
                "{algorithm} signing with a {} key",
                key.algorithm()
            ))
        };
        let software_key = key.downcast::<SoftwareKey>().ok_or_else(|| {
            CryptoError::KeyMismatch(format!(
                "key belongs to provider '{}', not '{SOFTWARE_PROVIDER_NAME}'",
                key.provider()
            ))
        })?;
        if !key.algorithm().is_compatible_with(*algorithm) {
            return Err(CryptoError::KeyMismatch(format!(
                "a {} key cannot produce {algorithm} signatures",
                key.algorithm()
            )));
        }
        let rng = aws_lc_rs::rand::SystemRandom::new();
        match (software_key, *algorithm) {
            (SoftwareKey::P256(k), SignatureAlgorithm::Ecdsa(DigestAlgorithm::Sha256)) => {
                use p256::ecdsa::signature::Signer;
                let signature: p256::ecdsa::Signature = k
                    .try_sign(message)
                    .map_err(|e| CryptoError::Signing(format!("ECDSA P-256: {e}")))?;
                Ok(signature.to_der().as_bytes().to_vec())
            }
            (SoftwareKey::AwsEcdsa(k), SignatureAlgorithm::Ecdsa(digest)) => {
                // The key pair is bound to its curve's default digest.
                let KeyAlgorithm::Ec(curve) = key.algorithm() else {
                    return Err(unsupported());
                };
                if digest != curve.default_digest() {
                    return Err(unsupported());
                }
                k.sign(&rng, message)
                    .map(|s| s.as_ref().to_vec())
                    .map_err(|_| CryptoError::Signing(format!("ECDSA {curve}")))
            }
            (
                SoftwareKey::Rsa(k),
                SignatureAlgorithm::RsaPkcs1(digest) | SignatureAlgorithm::RsaPss(digest),
            ) => {
                let pss = matches!(algorithm, SignatureAlgorithm::RsaPss(_));
                let encoding: &'static dyn aws::RsaEncoding = match (pss, digest) {
                    (false, DigestAlgorithm::Sha256) => &aws::RSA_PKCS1_SHA256,
                    (false, DigestAlgorithm::Sha384) => &aws::RSA_PKCS1_SHA384,
                    (false, DigestAlgorithm::Sha512) => &aws::RSA_PKCS1_SHA512,
                    (true, DigestAlgorithm::Sha256) => &aws::RSA_PSS_SHA256,
                    (true, DigestAlgorithm::Sha384) => &aws::RSA_PSS_SHA384,
                    (true, DigestAlgorithm::Sha512) => &aws::RSA_PSS_SHA512,
                    (_, DigestAlgorithm::Sha1) => return Err(unsupported()),
                };
                let mut signature = vec![0u8; k.public_modulus_len()];
                k.sign(encoding, &rng, message, &mut signature)
                    .map_err(|_| CryptoError::Signing(algorithm.to_string()))?;
                Ok(signature)
            }
            (SoftwareKey::MlDsa44(k), SignatureAlgorithm::MlDsa(_)) => ml_dsa_sign(k, message),
            (SoftwareKey::MlDsa65(k), SignatureAlgorithm::MlDsa(_)) => ml_dsa_sign(k, message),
            (SoftwareKey::MlDsa87(k), SignatureAlgorithm::MlDsa(_)) => ml_dsa_sign(k, message),
            _ => Err(unsupported()),
        }
    }

    fn verify(
        &self,
        key: &PublicKey,
        algorithm: &SignatureAlgorithm,
        message: &[u8],
        signature: &[u8],
    ) -> Result<(), CryptoError> {
        if !key.algorithm().is_compatible_with(*algorithm) {
            return Err(CryptoError::KeyMismatch(format!(
                "a {} key cannot verify {algorithm} signatures",
                key.algorithm()
            )));
        }
        let unsupported = || {
            self.unsupported(format!(
                "{algorithm} verification with a {} key",
                key.algorithm()
            ))
        };
        let aws_verify = |alg: &'static dyn aws::VerificationAlgorithm| {
            aws::UnparsedPublicKey::new(alg, key.as_bytes())
                .verify(message, signature)
                .map_err(|_| CryptoError::VerificationFailed)
        };
        match (key.algorithm(), *algorithm) {
            (KeyAlgorithm::Ec(curve), SignatureAlgorithm::Ecdsa(digest)) => {
                aws_verify(ecdsa_verification(curve, digest).ok_or_else(unsupported)?)
            }
            (KeyAlgorithm::Rsa, SignatureAlgorithm::RsaPkcs1(digest)) => aws_verify(match digest {
                DigestAlgorithm::Sha1 => &aws::RSA_PKCS1_2048_8192_SHA1_FOR_LEGACY_USE_ONLY,
                DigestAlgorithm::Sha256 => &aws::RSA_PKCS1_2048_8192_SHA256,
                DigestAlgorithm::Sha384 => &aws::RSA_PKCS1_2048_8192_SHA384,
                DigestAlgorithm::Sha512 => &aws::RSA_PKCS1_2048_8192_SHA512,
            }),
            (KeyAlgorithm::Rsa, SignatureAlgorithm::RsaPss(digest)) => aws_verify(match digest {
                DigestAlgorithm::Sha256 => &aws::RSA_PSS_2048_8192_SHA256,
                DigestAlgorithm::Sha384 => &aws::RSA_PSS_2048_8192_SHA384,
                DigestAlgorithm::Sha512 => &aws::RSA_PSS_2048_8192_SHA512,
                DigestAlgorithm::Sha1 => return Err(unsupported()),
            }),
            (KeyAlgorithm::MlDsa(set), SignatureAlgorithm::MlDsa(_)) => match set {
                MlDsaParameterSet::MlDsa44 => {
                    ml_dsa_verify::<ml_dsa::MlDsa44>(key.as_bytes(), message, signature)
                }
                MlDsaParameterSet::MlDsa65 => {
                    ml_dsa_verify::<ml_dsa::MlDsa65>(key.as_bytes(), message, signature)
                }
                MlDsaParameterSet::MlDsa87 => {
                    ml_dsa_verify::<ml_dsa::MlDsa87>(key.as_bytes(), message, signature)
                }
            },
            _ => Err(unsupported()),
        }
    }

    fn digest(&self, algorithm: DigestAlgorithm, message: &[u8]) -> Result<Vec<u8>, CryptoError> {
        use sha2::Digest;
        Ok(match algorithm {
            DigestAlgorithm::Sha1 => sha1::Sha1::digest(message).to_vec(),
            DigestAlgorithm::Sha256 => sha2::Sha256::digest(message).to_vec(),
            DigestAlgorithm::Sha384 => sha2::Sha384::digest(message).to_vec(),
            DigestAlgorithm::Sha512 => sha2::Sha512::digest(message).to_vec(),
        })
    }
}
