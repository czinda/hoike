//! Keys as the application sees them: a parsed public key, and an opaque
//! handle to a private key that only its provider can use.

use std::any::Any as StdAny;
use std::fmt;
use std::sync::Arc;

use der::asn1::UintRef;
use der::{Decode, Encode, Sequence, Tagged};
use spki::SubjectPublicKeyInfoOwned;

use super::algorithm::{Curve, KeyAlgorithm, MlDsaParameterSet};
use super::error::CryptoError;
use super::registry::oid;

/// RSAPublicKey ::= SEQUENCE { modulus INTEGER, publicExponent INTEGER }
#[derive(Sequence)]
struct RsaPublicKey<'a> {
    modulus: UintRef<'a>,
    public_exponent: UintRef<'a>,
}

/// A public key reduced to what verification needs.
///
/// `bytes` is the content of the SPKI `subjectPublicKey` BIT STRING: a DER
/// `RSAPublicKey`, an uncompressed SEC1 point, or an encoded ML-DSA key.
#[derive(Clone, PartialEq, Eq)]
pub struct PublicKey {
    algorithm: KeyAlgorithm,
    bytes: Vec<u8>,
    rsa_bits: Option<usize>,
}

impl PublicKey {
    /// Build from an algorithm and raw `subjectPublicKey` bytes, validating
    /// the shape (RSA structure and modulus size; EC point length).
    pub fn new(algorithm: KeyAlgorithm, bytes: Vec<u8>) -> Result<Self, CryptoError> {
        let rsa_bits = match algorithm {
            KeyAlgorithm::Rsa => {
                let key = RsaPublicKey::from_der(&bytes)
                    .map_err(|e| CryptoError::InvalidKey(format!("RSAPublicKey: {e}")))?;
                let modulus = key.modulus.as_bytes();
                let top = *modulus
                    .first()
                    .ok_or_else(|| CryptoError::InvalidKey("empty RSA modulus".into()))?;
                Some(modulus.len() * 8 - top.leading_zeros() as usize)
            }
            KeyAlgorithm::Ec(curve) => {
                if bytes.len() != 1 + 2 * curve.scalar_len() || bytes[0] != 0x04 {
                    return Err(CryptoError::InvalidKey(format!(
                        "{curve} public key must be an uncompressed SEC1 point"
                    )));
                }
                None
            }
            KeyAlgorithm::MlDsa(_) => None,
        };
        Ok(Self {
            algorithm,
            bytes,
            rsa_bits,
        })
    }

    /// Parse a `SubjectPublicKeyInfo`, rejecting algorithm parameters the
    /// key type does not allow.
    pub fn from_spki(spki: &SubjectPublicKeyInfoOwned) -> Result<Self, CryptoError> {
        let bytes = spki
            .subject_public_key
            .as_bytes()
            .ok_or_else(|| CryptoError::InvalidKey("public key bit string has unused bits".into()))?
            .to_vec();
        let dotted = spki.algorithm.oid.to_string();
        let params = &spki.algorithm.parameters;
        let algorithm = match dotted.as_str() {
            oid::RSA_ENCRYPTION => {
                let ok = match params {
                    None => true,
                    Some(any) => any.tag() == der::Tag::Null && any.value().is_empty(),
                };
                if !ok {
                    return Err(CryptoError::InvalidKey(
                        "rsaEncryption parameters must be NULL".into(),
                    ));
                }
                KeyAlgorithm::Rsa
            }
            oid::EC_PUBLIC_KEY => {
                let curve_oid: der::asn1::ObjectIdentifier = params
                    .as_ref()
                    .ok_or_else(|| {
                        CryptoError::InvalidKey("EC key is missing its named curve".into())
                    })?
                    .decode_as()
                    .map_err(|_| {
                        CryptoError::InvalidKey("EC key parameters must be a named curve".into())
                    })?;
                KeyAlgorithm::Ec(Curve::from_oid(&curve_oid.to_string()).ok_or_else(|| {
                    CryptoError::UnknownAlgorithm(format!("elliptic curve {curve_oid}"))
                })?)
            }
            other => match MlDsaParameterSet::from_oid(other) {
                Some(set) if params.is_none() => KeyAlgorithm::MlDsa(set),
                Some(_) => {
                    return Err(CryptoError::InvalidKey(
                        "ML-DSA key parameters must be absent".into(),
                    ));
                }
                None => {
                    return Err(CryptoError::UnknownAlgorithm(format!(
                        "public key type {other}"
                    )));
                }
            },
        };
        Self::new(algorithm, bytes)
    }

    pub fn from_spki_der(der_bytes: &[u8]) -> Result<Self, CryptoError> {
        let spki = SubjectPublicKeyInfoOwned::from_der(der_bytes)
            .map_err(|e| CryptoError::InvalidKey(format!("SubjectPublicKeyInfo: {e}")))?;
        Self::from_spki(&spki)
    }

    pub fn algorithm(&self) -> KeyAlgorithm {
        self.algorithm
    }

    /// The `subjectPublicKey` contents.
    pub fn as_bytes(&self) -> &[u8] {
        &self.bytes
    }

    /// Modulus size for RSA keys.
    pub fn rsa_bits(&self) -> Option<usize> {
        self.rsa_bits
    }

    /// Encode as a DER `SubjectPublicKeyInfo`.
    pub fn to_spki_der(&self) -> Result<Vec<u8>, CryptoError> {
        use der::asn1::{Any, BitString, ObjectIdentifier};
        let enc = |e: der::Error| CryptoError::Encoding(e.to_string());
        let (alg_oid, parameters) = match self.algorithm {
            KeyAlgorithm::Rsa => (oid::RSA_ENCRYPTION, Some(Any::from(der::asn1::Null))),
            KeyAlgorithm::Ec(curve) => (
                oid::EC_PUBLIC_KEY,
                Some(Any::encode_from(&ObjectIdentifier::new_unwrap(curve.oid())).map_err(enc)?),
            ),
            KeyAlgorithm::MlDsa(set) => (set.oid(), None),
        };
        SubjectPublicKeyInfoOwned {
            algorithm: spki::AlgorithmIdentifierOwned {
                oid: ObjectIdentifier::new_unwrap(alg_oid),
                parameters,
            },
            subject_public_key: BitString::from_bytes(&self.bytes).map_err(enc)?,
        }
        .to_der()
        .map_err(enc)
    }
}

impl fmt::Debug for PublicKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let mut s = f.debug_struct("PublicKey");
        s.field("algorithm", &self.algorithm);
        if let Some(bits) = self.rsa_bits {
            s.field("rsa_bits", &bits);
        }
        s.finish_non_exhaustive()
    }
}

/// An opaque reference to a private key held by one provider.
///
/// The application can learn the key's type and public half, and nothing
/// else. For a software provider the handle owns the key in memory; for a
/// hardware provider it would wrap a session/object reference and the private
/// key never leaves the module. A handle is only usable with the provider
/// that issued it — presenting it to another provider is an error, never a
/// silent re-route.
#[derive(Clone)]
pub struct KeyHandle {
    provider: &'static str,
    public: PublicKey,
    inner: Arc<dyn StdAny + Send + Sync>,
}

impl KeyHandle {
    /// For provider implementations: wrap provider-private key state.
    pub fn new(
        provider: &'static str,
        public: PublicKey,
        inner: Arc<dyn StdAny + Send + Sync>,
    ) -> Self {
        Self {
            provider,
            public,
            inner,
        }
    }

    /// Name of the provider that issued this handle.
    pub fn provider(&self) -> &'static str {
        self.provider
    }

    pub fn algorithm(&self) -> KeyAlgorithm {
        self.public.algorithm
    }

    pub fn public_key(&self) -> &PublicKey {
        &self.public
    }

    /// For provider implementations: recover the provider-private state.
    /// Returns `None` when the handle belongs to a different provider type.
    pub fn downcast<T: 'static>(&self) -> Option<&T> {
        self.inner.downcast_ref::<T>()
    }
}

impl fmt::Debug for KeyHandle {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        // Never print key material.
        f.debug_struct("KeyHandle")
            .field("provider", &self.provider)
            .field("public", &self.public)
            .finish_non_exhaustive()
    }
}
