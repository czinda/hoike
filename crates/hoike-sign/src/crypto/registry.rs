//! The one table of signing algorithms Hoike knows by name.
//!
//! Configuration (`sig_alg`), the CLI (`--sig-alg`), capability reporting and
//! size estimation all resolve names here, so adding an algorithm is one row
//! rather than a hunt through string matches.

use super::algorithm::{
    Curve, DigestAlgorithm, KeyAlgorithm, MlDsaParameterSet, SignatureAlgorithm,
};
use super::error::CryptoError;

/// A configurable signing algorithm: the wire signature algorithm plus the
/// key type it requires.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SigningAlgorithm {
    /// Stable configuration name, e.g. `ecdsa-p384` or `rsa-pss-sha384`.
    pub name: &'static str,
    pub signature: SignatureAlgorithm,
    pub key: KeyAlgorithm,
}

impl SigningAlgorithm {
    /// Upper bound on the signature value in bytes. RSA depends on the
    /// modulus, so the caller supplies it (`None` assumes 4096 bits).
    pub fn max_signature_len(&self, rsa_bits: Option<usize>) -> usize {
        match self.key {
            KeyAlgorithm::Rsa => rsa_bits.unwrap_or(4096).div_ceil(8),
            // DER ECDSA-Sig-Value: two INTEGERs, each with a 2-byte header,
            // inside a SEQUENCE whose length needs the long form once the
            // body passes 127 bytes. P-256/P-384 scalars can need a leading
            // zero byte; a 521-bit scalar never fills its top byte.
            KeyAlgorithm::Ec(curve) => {
                let pad = usize::from(curve != Curve::P521);
                let body = 2 * (curve.scalar_len() + pad + 2);
                body + if body > 127 { 3 } else { 2 }
            }
            KeyAlgorithm::MlDsa(set) => set.signature_len(),
        }
    }
}

const fn ecdsa(name: &'static str, curve: Curve) -> SigningAlgorithm {
    SigningAlgorithm {
        name,
        signature: SignatureAlgorithm::Ecdsa(curve.default_digest()),
        key: KeyAlgorithm::Ec(curve),
    }
}

const fn rsa(name: &'static str, signature: SignatureAlgorithm) -> SigningAlgorithm {
    SigningAlgorithm {
        name,
        signature,
        key: KeyAlgorithm::Rsa,
    }
}

const fn ml_dsa(set: MlDsaParameterSet) -> SigningAlgorithm {
    SigningAlgorithm {
        name: set.name(),
        signature: SignatureAlgorithm::MlDsa(set),
        key: KeyAlgorithm::MlDsa(set),
    }
}

/// Every algorithm a `sig_alg` setting may name, in documentation order.
pub const SIGNING_ALGORITHMS: &[SigningAlgorithm] = &[
    ecdsa("ecdsa-p256", Curve::P256),
    ecdsa("ecdsa-p384", Curve::P384),
    ecdsa("ecdsa-p521", Curve::P521),
    rsa(
        "rsa-pkcs1-sha256",
        SignatureAlgorithm::RsaPkcs1(DigestAlgorithm::Sha256),
    ),
    rsa(
        "rsa-pkcs1-sha384",
        SignatureAlgorithm::RsaPkcs1(DigestAlgorithm::Sha384),
    ),
    rsa(
        "rsa-pkcs1-sha512",
        SignatureAlgorithm::RsaPkcs1(DigestAlgorithm::Sha512),
    ),
    rsa(
        "rsa-pss-sha256",
        SignatureAlgorithm::RsaPss(DigestAlgorithm::Sha256),
    ),
    rsa(
        "rsa-pss-sha384",
        SignatureAlgorithm::RsaPss(DigestAlgorithm::Sha384),
    ),
    rsa(
        "rsa-pss-sha512",
        SignatureAlgorithm::RsaPss(DigestAlgorithm::Sha512),
    ),
    ml_dsa(MlDsaParameterSet::MlDsa44),
    ml_dsa(MlDsaParameterSet::MlDsa65),
    ml_dsa(MlDsaParameterSet::MlDsa87),
];

/// Resolve a configuration name.
pub fn signing_algorithm(name: &str) -> Result<&'static SigningAlgorithm, CryptoError> {
    SIGNING_ALGORITHMS
        .iter()
        .find(|a| a.name == name)
        .ok_or_else(|| CryptoError::UnknownAlgorithm(name.to_string()))
}

/// All configuration names, for error messages and validation.
pub fn signing_algorithm_names() -> Vec<&'static str> {
    SIGNING_ALGORITHMS.iter().map(|a| a.name).collect()
}

/// Signature OIDs (dotted form) for the classical algorithms.
pub mod oid {
    pub const RSA_ENCRYPTION: &str = "1.2.840.113549.1.1.1";
    pub const SHA1_WITH_RSA: &str = "1.2.840.113549.1.1.5";
    pub const SHA256_WITH_RSA: &str = "1.2.840.113549.1.1.11";
    pub const SHA384_WITH_RSA: &str = "1.2.840.113549.1.1.12";
    pub const SHA512_WITH_RSA: &str = "1.2.840.113549.1.1.13";
    pub const RSASSA_PSS: &str = "1.2.840.113549.1.1.10";
    pub const MGF1: &str = "1.2.840.113549.1.1.8";
    pub const EC_PUBLIC_KEY: &str = "1.2.840.10045.2.1";
    pub const ECDSA_WITH_SHA256: &str = "1.2.840.10045.4.3.2";
    pub const ECDSA_WITH_SHA384: &str = "1.2.840.10045.4.3.3";
    pub const ECDSA_WITH_SHA512: &str = "1.2.840.10045.4.3.4";
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn names_are_unique_and_resolve() {
        let names = signing_algorithm_names();
        let mut sorted = names.clone();
        sorted.sort_unstable();
        sorted.dedup();
        assert_eq!(sorted.len(), names.len());
        for name in names {
            let alg = signing_algorithm(name).unwrap();
            assert!(alg.key.is_compatible_with(alg.signature), "{name}");
        }
        assert!(signing_algorithm("ed25519").is_err());
    }

    #[test]
    fn signature_size_bounds_match_the_standards() {
        let size = |n: &str, bits| signing_algorithm(n).unwrap().max_signature_len(bits);
        assert_eq!(size("ecdsa-p256", None), 72);
        assert_eq!(size("ecdsa-p384", None), 104);
        assert_eq!(size("ecdsa-p521", None), 139);
        assert_eq!(size("rsa-pss-sha256", Some(2048)), 256);
        assert_eq!(size("rsa-pkcs1-sha512", Some(8192)), 1024);
        assert_eq!(size("ml-dsa-87", None), 4627);
    }
}
