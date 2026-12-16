//! Cryptographic provider layer.
//!
//! Application code (OCSP generation, verification, CRL authentication)
//! names algorithms through [`registry`], asks a [`CryptoProvider`] to sign
//! or verify, and lets a [`CryptoPolicy`] decide what is permitted. No caller
//! outside this module needs to know which library performs an operation.
//!
//! Design rules:
//!
//! * A provider never falls back to another provider. Unsupported means
//!   [`CryptoError::Unsupported`].
//! * Private keys are reached only through opaque [`KeyHandle`]s.
//! * Algorithm identifiers and their ASN.1 parameters are produced and parsed
//!   in exactly one place, [`encoding`].

pub mod algorithm;
pub mod encoding;
pub mod error;
pub mod key;
pub mod policy;
pub mod provider;
pub mod providers;
pub mod registry;
pub mod signer;

#[cfg(test)]
mod tests;

pub use algorithm::{Curve, DigestAlgorithm, KeyAlgorithm, MlDsaParameterSet, SignatureAlgorithm};
pub use error::CryptoError;
pub use key::{KeyHandle, PublicKey};
pub use policy::CryptoPolicy;
pub use provider::{CryptoProvider, FipsStatus, ProviderCapabilities};
pub use providers::software::SoftwareProvider;
pub use registry::{SIGNING_ALGORITHMS, SigningAlgorithm, signing_algorithm};
pub use signer::{ProviderSignature, ProviderSigner};

use spki::{AlgorithmIdentifierOwned, SubjectPublicKeyInfoOwned};

/// Verify `signature` over `message` as a relying party would: interpret the
/// `signatureAlgorithm` strictly, parse the signer's SPKI, apply `policy`,
/// confirm the provider implements the combination, then verify.
///
/// Returns the algorithm that verified, for logging and reporting.
pub fn verify_with_spki(
    provider: &dyn CryptoProvider,
    policy: &CryptoPolicy,
    spki: &SubjectPublicKeyInfoOwned,
    signature_algorithm: &AlgorithmIdentifierOwned,
    message: &[u8],
    signature: &[u8],
) -> Result<SignatureAlgorithm, CryptoError> {
    let algorithm = encoding::parse_signature_algorithm(signature_algorithm)?;
    let key = PublicKey::from_spki(spki)?;
    policy.check_verification(algorithm, &key)?;
    if !provider
        .capabilities()
        .can_verify(algorithm, key.algorithm())
    {
        return Err(CryptoError::Unsupported {
            provider: provider.name().to_string(),
            operation: format!("{algorithm} verification with a {} key", key.algorithm()),
        });
    }
    provider.verify(&key, &algorithm, message, signature)?;
    Ok(algorithm)
}

/// Load a PKCS#8 key file into the software provider and bind it to the
/// configured `sig_alg`, failing closed on an unknown algorithm name, a key
/// of the wrong type, or a policy violation.
pub fn software_file_signer(
    path: &std::path::Path,
    sig_alg: &str,
    policy: &CryptoPolicy,
) -> Result<ProviderSigner, CryptoError> {
    let algorithm = signing_algorithm(sig_alg)?;
    let key = SoftwareProvider::new().load_key_file(path)?;
    if key.algorithm() != algorithm.key {
        return Err(CryptoError::KeyMismatch(format!(
            "key is {} but sig_alg is {} (which needs a {} key)",
            key.algorithm(),
            algorithm.name,
            algorithm.key
        )));
    }
    ProviderSigner::new(SoftwareProvider::shared(), key, algorithm.signature, policy)
}

/// Build the effective policy from a `[crypto]` configuration section: the
/// named profile with any explicit overrides applied.
pub fn policy_from_config(
    config: &hoike_core::config::CryptoConfig,
) -> Result<CryptoPolicy, CryptoError> {
    let mut policy = CryptoPolicy::profile(&config.policy)?;
    let customized = config.minimum_rsa_bits.is_some()
        || config.allowed_curves.is_some()
        || config.allow_sha1_certid.is_some();
    if let Some(bits) = config.minimum_rsa_bits {
        if policy.minimum_rsa_bits.is_none() {
            return Err(CryptoError::PolicyViolation {
                policy: policy.name,
                reason: "RSA; minimum_rsa_bits cannot re-enable it".into(),
            });
        }
        policy.minimum_rsa_bits = Some(bits);
    }
    if let Some(curves) = &config.allowed_curves {
        policy.allowed_curves = curves
            .iter()
            .map(|name| {
                Curve::from_name(name)
                    .ok_or_else(|| CryptoError::UnknownAlgorithm(format!("curve '{name}'")))
            })
            .collect::<Result<_, _>>()?;
    }
    if let Some(allow) = config.allow_sha1_certid {
        policy.allow_sha1_certid = allow;
    }
    if customized {
        policy.name = format!("{} (customized)", policy.name);
    }
    Ok(policy)
}
