//! Adapter from a [`CryptoProvider`] key to the `signature` v2 / `spki` v0.7
//! traits the `x509-ocsp` builder requires.
//!
//! One adapter serves every algorithm and every provider, replacing a
//! per-algorithm wrapper type for each new key kind.

use std::sync::Arc;

use spki::AlgorithmIdentifierOwned;

use super::algorithm::SignatureAlgorithm;
use super::encoding::signature_algorithm_identifier;
use super::error::CryptoError;
use super::key::{KeyHandle, PublicKey};
use super::policy::CryptoPolicy;
use super::provider::{CryptoProvider, require_signing_capability};

/// A provider key bound to one signature algorithm.
#[derive(Clone)]
pub struct ProviderSigner {
    provider: Arc<dyn CryptoProvider>,
    key: KeyHandle,
    algorithm: SignatureAlgorithm,
    identifier: AlgorithmIdentifierOwned,
}

impl std::fmt::Debug for ProviderSigner {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ProviderSigner")
            .field("provider", &self.provider.name())
            .field("key", &self.key.algorithm())
            .field("algorithm", &self.algorithm)
            .finish()
    }
}

impl ProviderSigner {
    /// Bind `key` to `algorithm`, failing closed unless the provider can
    /// perform the operation *and* `policy` allows it. Nothing is signed.
    pub fn new(
        provider: Arc<dyn CryptoProvider>,
        key: KeyHandle,
        algorithm: SignatureAlgorithm,
        policy: &CryptoPolicy,
    ) -> Result<Self, CryptoError> {
        require_signing_capability(provider.as_ref(), &key, algorithm)?;
        policy.check_signing(algorithm, key.public_key())?;
        let identifier = signature_algorithm_identifier(algorithm)?;
        Ok(Self {
            provider,
            key,
            algorithm,
            identifier,
        })
    }

    pub fn algorithm(&self) -> SignatureAlgorithm {
        self.algorithm
    }

    pub fn public_key(&self) -> &PublicKey {
        self.key.public_key()
    }

    pub fn provider_name(&self) -> &'static str {
        self.provider.name()
    }

    /// Sign `message`, returning the wire-format signature value.
    pub fn sign_message(&self, message: &[u8]) -> Result<Vec<u8>, CryptoError> {
        self.provider.sign(&self.key, &self.algorithm, message)
    }
}

/// A wire-format signature value produced by a [`ProviderSigner`].
#[derive(Clone)]
pub struct ProviderSignature {
    bytes: Vec<u8>,
}

impl From<ProviderSignature> for Vec<u8> {
    fn from(sig: ProviderSignature) -> Vec<u8> {
        sig.bytes
    }
}

impl TryFrom<&[u8]> for ProviderSignature {
    type Error = signature::Error;

    fn try_from(bytes: &[u8]) -> Result<Self, Self::Error> {
        if bytes.is_empty() {
            return Err(signature::Error::new());
        }
        Ok(Self {
            bytes: bytes.to_vec(),
        })
    }
}

impl AsRef<[u8]> for ProviderSignature {
    fn as_ref(&self) -> &[u8] {
        &self.bytes
    }
}

impl signature::SignatureEncoding for ProviderSignature {
    type Repr = Vec<u8>;
}

impl spki::SignatureBitStringEncoding for ProviderSignature {
    fn to_bitstring(&self) -> der::Result<der::asn1::BitString> {
        der::asn1::BitString::from_bytes(&self.bytes)
    }
}

impl signature::Signer<ProviderSignature> for ProviderSigner {
    fn try_sign(&self, msg: &[u8]) -> Result<ProviderSignature, signature::Error> {
        self.sign_message(msg)
            .map(|bytes| ProviderSignature { bytes })
            .map_err(signature::Error::from_source)
    }
}

impl spki::DynSignatureAlgorithmIdentifier for ProviderSigner {
    fn signature_algorithm_identifier(&self) -> spki::Result<AlgorithmIdentifierOwned> {
        Ok(self.identifier.clone())
    }
}
