//! Administrator cryptographic policy, independent of the provider.
//!
//! A policy answers "is this operation allowed here?"; a provider answers
//! "can I perform it?". Both must say yes. Selecting a profile restricts the
//! algorithms Hoike will use — it does not by itself establish CNSA or
//! FIPS 140-3 compliance, which depend on the module actually deployed.

use super::algorithm::{
    Curve, DigestAlgorithm, KeyAlgorithm, MlDsaParameterSet, SignatureAlgorithm,
};
use super::error::CryptoError;
use super::key::PublicKey;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CryptoPolicy {
    /// Profile name, reported in errors and status output.
    pub name: String,
    /// Smallest acceptable RSA modulus; `None` disables RSA entirely. There
    /// is deliberately no maximum — the provider bounds that.
    pub minimum_rsa_bits: Option<usize>,
    /// Curves permitted for ECDSA; empty disables ECDSA.
    pub allowed_curves: Vec<Curve>,
    /// ML-DSA parameter sets permitted; empty disables ML-DSA.
    pub allowed_ml_dsa: Vec<MlDsaParameterSet>,
    /// Digests permitted inside RSA and ECDSA signatures.
    pub allowed_signature_digests: Vec<DigestAlgorithm>,
    /// Permit RSASSA-PKCS1-v1_5 (PSS is always permitted when RSA is).
    pub allow_rsa_pkcs1: bool,
    /// Permit *verifying* SHA-1 signatures from legacy peers. SHA-1
    /// signatures are never generated, whatever this says.
    pub allow_sha1_signature_verification: bool,
    /// Permit SHA-1 in OCSP CertIDs. Separate from signature policy: CertID
    /// hashing is an identifier, not a security-bearing signature digest,
    /// and RFC 5019 clients still require it.
    pub allow_sha1_certid: bool,
}

const SHA2: [DigestAlgorithm; 3] = [
    DigestAlgorithm::Sha256,
    DigestAlgorithm::Sha384,
    DigestAlgorithm::Sha512,
];

/// Names accepted by [`CryptoPolicy::profile`].
pub const PROFILE_NAMES: &[&str] = &[
    "compatibility",
    "enterprise",
    "high-assurance",
    "cnsa-1.0",
    "pqc-only",
    "cnsa-2.0",
];

impl CryptoPolicy {
    /// RSA ≥ 2048, all three curves, all ML-DSA sets. The default: it admits
    /// everything a pre-0.3 configuration could express.
    pub fn compatibility() -> Self {
        Self {
            name: "compatibility".into(),
            minimum_rsa_bits: Some(2048),
            allowed_curves: Curve::ALL.to_vec(),
            allowed_ml_dsa: MlDsaParameterSet::ALL.to_vec(),
            allowed_signature_digests: SHA2.to_vec(),
            allow_rsa_pkcs1: true,
            allow_sha1_signature_verification: false,
            allow_sha1_certid: true,
        }
    }

    /// A built-in profile by name.
    pub fn profile(name: &str) -> Result<Self, CryptoError> {
        let base = Self::compatibility();
        Ok(match name {
            "compatibility" => base,
            "enterprise" => Self {
                name: name.into(),
                minimum_rsa_bits: Some(3072),
                ..base
            },
            "high-assurance" => Self {
                name: name.into(),
                minimum_rsa_bits: Some(4096),
                allowed_curves: vec![Curve::P384, Curve::P521],
                allowed_signature_digests: vec![DigestAlgorithm::Sha384, DigestAlgorithm::Sha512],
                ..base
            },
            // CNSA 1.0: RSA ≥ 3072, P-384, SHA-384; no post-quantum.
            "cnsa-1.0" => Self {
                name: name.into(),
                minimum_rsa_bits: Some(3072),
                allowed_curves: vec![Curve::P384],
                allowed_ml_dsa: vec![],
                allowed_signature_digests: vec![DigestAlgorithm::Sha384],
                allow_sha1_certid: false,
                ..base
            },
            "pqc-only" => Self {
                name: name.into(),
                minimum_rsa_bits: None,
                allowed_curves: vec![],
                allowed_signature_digests: vec![],
                ..base
            },
            // CNSA 2.0 signatures: ML-DSA-87 only.
            "cnsa-2.0" => Self {
                name: name.into(),
                minimum_rsa_bits: None,
                allowed_curves: vec![],
                allowed_ml_dsa: vec![MlDsaParameterSet::MlDsa87],
                allowed_signature_digests: vec![],
                allow_sha1_certid: false,
                ..base
            },
            other => {
                return Err(CryptoError::UnknownAlgorithm(format!(
                    "crypto policy '{other}' (expected one of: {})",
                    PROFILE_NAMES.join(", ")
                )));
            }
        })
    }

    fn deny(&self, reason: String) -> CryptoError {
        CryptoError::PolicyViolation {
            policy: self.name.clone(),
            reason,
        }
    }

    fn check(
        &self,
        algorithm: SignatureAlgorithm,
        key: &PublicKey,
        verifying: bool,
    ) -> Result<(), CryptoError> {
        self.check_kind(algorithm, key.algorithm(), verifying)?;
        if key.algorithm() == KeyAlgorithm::Rsa {
            // check_kind already established that RSA is enabled.
            let min = self.minimum_rsa_bits.unwrap_or(usize::MAX);
            let bits = key.rsa_bits().unwrap_or(0);
            if bits < min {
                return Err(self.deny(format!("{bits}-bit RSA keys (minimum {min})")));
            }
        }
        Ok(())
    }

    /// Everything that can be decided from the algorithm and key *type*
    /// alone (not the RSA modulus size).
    fn check_kind(
        &self,
        algorithm: SignatureAlgorithm,
        key: KeyAlgorithm,
        verifying: bool,
    ) -> Result<(), CryptoError> {
        if !key.is_compatible_with(algorithm) {
            return Err(CryptoError::KeyMismatch(format!(
                "a {key} key cannot be used with {algorithm}"
            )));
        }
        if let Some(digest) = algorithm.digest() {
            let legacy_ok = verifying
                && digest == DigestAlgorithm::Sha1
                && self.allow_sha1_signature_verification;
            if !legacy_ok && !self.allowed_signature_digests.contains(&digest) {
                return Err(self.deny(format!("{digest} in {algorithm} signatures")));
            }
        }
        match key {
            KeyAlgorithm::Rsa => {
                if self.minimum_rsa_bits.is_none() {
                    return Err(self.deny("RSA".into()));
                }
                if matches!(algorithm, SignatureAlgorithm::RsaPkcs1(_)) && !self.allow_rsa_pkcs1 {
                    return Err(self.deny("RSA PKCS#1 v1.5 signatures".into()));
                }
            }
            KeyAlgorithm::Ec(curve) => {
                if !self.allowed_curves.contains(&curve) {
                    return Err(self.deny(format!("the {curve} curve")));
                }
            }
            KeyAlgorithm::MlDsa(set) => {
                if !self.allowed_ml_dsa.contains(&set) {
                    return Err(self.deny(set.to_string()));
                }
            }
        }
        Ok(())
    }

    /// May signatures be generated with this algorithm and key type at all?
    /// For backends that cannot reveal the public key up front (HSM, demo);
    /// it cannot check the RSA modulus size.
    pub fn check_signing_kind(
        &self,
        algorithm: SignatureAlgorithm,
        key: KeyAlgorithm,
    ) -> Result<(), CryptoError> {
        if algorithm.digest() == Some(DigestAlgorithm::Sha1) {
            return Err(self.deny("generating SHA-1 signatures".into()));
        }
        self.check_kind(algorithm, key, false)
    }

    /// May a signature be *generated* with this algorithm and key?
    pub fn check_signing(
        &self,
        algorithm: SignatureAlgorithm,
        key: &PublicKey,
    ) -> Result<(), CryptoError> {
        if algorithm.digest() == Some(DigestAlgorithm::Sha1) {
            return Err(self.deny("generating SHA-1 signatures".into()));
        }
        self.check(algorithm, key, false)
    }

    /// May a signature made with this algorithm and key be *accepted*?
    pub fn check_verification(
        &self,
        algorithm: SignatureAlgorithm,
        key: &PublicKey,
    ) -> Result<(), CryptoError> {
        self.check(algorithm, key, true)
    }

    /// May this digest appear in an OCSP CertID?
    pub fn check_certid_digest(&self, digest: DigestAlgorithm) -> Result<(), CryptoError> {
        if digest == DigestAlgorithm::Sha1 && !self.allow_sha1_certid {
            return Err(self.deny("SHA-1 CertIDs".into()));
        }
        Ok(())
    }
}

impl Default for CryptoPolicy {
    fn default() -> Self {
        Self::compatibility()
    }
}
