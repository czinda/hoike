//! The interface application code signs, verifies and hashes through.

use super::algorithm::{DigestAlgorithm, KeyAlgorithm, SignatureAlgorithm};
use super::error::CryptoError;
use super::key::{KeyHandle, PublicKey};

/// Whether a provider is operating as a validated cryptographic module.
///
/// Reported, not assumed: only a provider that can prove approved-mode
/// operation of a validated module may return `Approved`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FipsStatus {
    /// The provider makes no FIPS 140-3 claim.
    NotValidated,
    /// The provider is a validated module running in approved mode.
    Approved,
}

/// One `(signature algorithm, key type)` pair a provider implements.
pub type SignatureCapability = (SignatureAlgorithm, KeyAlgorithm);

/// What a provider can actually do, discovered rather than hardcoded so that
/// startup validation can refuse a configuration the provider cannot honor.
#[derive(Debug, Clone)]
pub struct ProviderCapabilities {
    pub signing: Vec<SignatureCapability>,
    pub verification: Vec<SignatureCapability>,
    pub digests: Vec<DigestAlgorithm>,
    /// Private keys live in hardware and are not exportable.
    pub hardware_backed: bool,
    pub fips: FipsStatus,
}

impl ProviderCapabilities {
    pub fn can_sign(&self, algorithm: SignatureAlgorithm, key: KeyAlgorithm) -> bool {
        self.signing.contains(&(algorithm, key))
    }

    pub fn can_verify(&self, algorithm: SignatureAlgorithm, key: KeyAlgorithm) -> bool {
        self.verification.contains(&(algorithm, key))
    }
}

/// A source of cryptographic operations.
///
/// The provider owns hashing semantics and signature encoding: `sign`
/// receives the whole message and returns the signature exactly as it goes
/// on the wire (DER `ECDSA-Sig-Value` for ECDSA, the big-endian integer for
/// RSA, the FIPS 204 encoding for ML-DSA). Callers never pre-hash and never
/// re-encode.
///
/// Implementations must fail with [`CryptoError::Unsupported`] for anything
/// outside [`capabilities`](Self::capabilities). They must never delegate to
/// a different provider.
pub trait CryptoProvider: Send + Sync {
    fn name(&self) -> &'static str;

    fn capabilities(&self) -> ProviderCapabilities;

    fn sign(
        &self,
        key: &KeyHandle,
        algorithm: &SignatureAlgorithm,
        message: &[u8],
    ) -> Result<Vec<u8>, CryptoError>;

    fn verify(
        &self,
        key: &PublicKey,
        algorithm: &SignatureAlgorithm,
        message: &[u8],
        signature: &[u8],
    ) -> Result<(), CryptoError>;

    fn digest(&self, algorithm: DigestAlgorithm, message: &[u8]) -> Result<Vec<u8>, CryptoError>;
}

/// Startup validation: confirm the provider can sign with `algorithm` using
/// `key`, without performing any private-key operation.
pub fn require_signing_capability(
    provider: &dyn CryptoProvider,
    key: &KeyHandle,
    algorithm: SignatureAlgorithm,
) -> Result<(), CryptoError> {
    if key.provider() != provider.name() {
        return Err(CryptoError::KeyMismatch(format!(
            "key belongs to provider '{}', not '{}'",
            key.provider(),
            provider.name()
        )));
    }
    if !key.algorithm().is_compatible_with(algorithm) {
        return Err(CryptoError::KeyMismatch(format!(
            "a {} key cannot produce {algorithm} signatures",
            key.algorithm()
        )));
    }
    if !provider.capabilities().can_sign(algorithm, key.algorithm()) {
        return Err(CryptoError::Unsupported {
            provider: provider.name().to_string(),
            operation: format!("{algorithm} signing with a {} key", key.algorithm()),
        });
    }
    Ok(())
}
