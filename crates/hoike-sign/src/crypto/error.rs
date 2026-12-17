//! Errors raised by the cryptographic provider layer.

use thiserror::Error;

#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum CryptoError {
    /// The algorithm is not known to the registry at all.
    #[error("unknown algorithm: {0}")]
    UnknownAlgorithm(String),

    /// The provider does not implement this operation. Never recovered by
    /// switching providers: callers must fail closed.
    #[error("provider '{provider}' does not support {operation}")]
    Unsupported { provider: String, operation: String },

    /// Administrator policy forbids the operation.
    #[error("cryptographic policy '{policy}' forbids {reason}")]
    PolicyViolation { policy: String, reason: String },

    /// The key cannot be used with the requested algorithm.
    #[error("key/algorithm mismatch: {0}")]
    KeyMismatch(String),

    /// Key material could not be decoded.
    #[error("invalid key: {0}")]
    InvalidKey(String),

    /// An AlgorithmIdentifier, signature value or other structure is malformed
    /// or carries parameters the standards forbid.
    #[error("invalid encoding: {0}")]
    Encoding(String),

    /// The signing operation itself failed inside the provider.
    #[error("signing failed: {0}")]
    Signing(String),

    /// The signature did not verify. Deliberately carries no detail.
    #[error("signature verification failed")]
    VerificationFailed,
}

impl From<CryptoError> for crate::error::SignError {
    fn from(e: CryptoError) -> Self {
        match e {
            CryptoError::VerificationFailed
            | CryptoError::Encoding(_)
            | CryptoError::UnknownAlgorithm(_) => crate::error::SignError::Verify(e.to_string()),
            CryptoError::InvalidKey(_) | CryptoError::KeyMismatch(_) => {
                crate::error::SignError::KeyLoad(e.to_string())
            }
            CryptoError::PolicyViolation { .. } | CryptoError::Unsupported { .. } => {
                crate::error::SignError::Config(e.to_string())
            }
            CryptoError::Signing(_) => crate::error::SignError::Signing(e.to_string()),
        }
    }
}
