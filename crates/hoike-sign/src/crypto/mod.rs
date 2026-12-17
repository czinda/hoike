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
pub(crate) mod ml_dsa_key;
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
#[cfg(feature = "pkcs11")]
pub use providers::pkcs11::Pkcs11Provider;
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

/// What a PKCS#11 signing key resolved to on its token.
#[cfg(feature = "pkcs11")]
#[derive(Debug, Clone)]
pub struct Pkcs11KeyReport {
    /// Module path and slot.
    pub token: String,
    /// Signing mechanisms Hoike can use that the token offers.
    pub signing_mechanisms: usize,
    /// The mechanism the configured algorithm will use.
    pub mechanism: String,
    pub key_algorithm: KeyAlgorithm,
    /// RSA modulus size, for RSA keys.
    pub rsa_bits: Option<usize>,
}

/// Open the PKCS#11 token described by `config`, load its signing key and
/// bind it to the configured `sig_alg`. Fails closed when the token offers
/// no mechanism for the algorithm, the key is of the wrong type, its public
/// key cannot be established, or policy forbids the combination.
#[cfg(feature = "pkcs11")]
pub fn pkcs11_signer(
    config: &crate::pkcs11::Pkcs11Config,
    sig_alg: &str,
    policy: &CryptoPolicy,
    public_key_candidates: &[PublicKey],
) -> Result<ProviderSigner, CryptoError> {
    pkcs11_signer_with_report(config, sig_alg, policy, public_key_candidates).map(|(s, _)| s)
}

/// [`pkcs11_signer`], also reporting which token and mechanism were chosen.
/// This is the whole startup validation of a hardware key: mechanism
/// discovery, login, key lookup, an on-token self-test signature and policy.
#[cfg(feature = "pkcs11")]
pub fn pkcs11_signer_with_report(
    config: &crate::pkcs11::Pkcs11Config,
    sig_alg: &str,
    policy: &CryptoPolicy,
    public_key_candidates: &[PublicKey],
) -> Result<(ProviderSigner, Pkcs11KeyReport), CryptoError> {
    use providers::pkcs11::Pkcs11Provider;
    let algorithm = signing_algorithm(sig_alg)?;
    // Policy that needs no key is checked before the token is touched.
    policy.check_signing_kind(algorithm.signature, algorithm.key)?;
    let provider = Pkcs11Provider::open(config)?;
    let mechanism =
        provider
            .mechanism_for(algorithm.signature)
            .ok_or_else(|| CryptoError::Unsupported {
                provider: provider.name().to_string(),
                operation: format!(
                    "{} signing (the token offers no mechanism for it)",
                    algorithm.signature
                ),
            })?;
    let key = provider.load_key(
        config.key_label.as_deref(),
        config.key_id.as_deref(),
        algorithm.signature,
        public_key_candidates,
    )?;
    if key.algorithm() != algorithm.key {
        return Err(CryptoError::KeyMismatch(format!(
            "key is {} but sig_alg is {} (which needs a {} key)",
            key.algorithm(),
            algorithm.name,
            algorithm.key
        )));
    }
    let report = Pkcs11KeyReport {
        token: provider.token().to_string(),
        signing_mechanisms: provider.signing_mechanism_count(),
        mechanism,
        key_algorithm: key.algorithm(),
        rsa_bits: key.public_key().rsa_bits(),
    };
    let signer = ProviderSigner::new(
        std::sync::Arc::new(provider),
        key,
        algorithm.signature,
        policy,
    )?;
    Ok((signer, report))
}
