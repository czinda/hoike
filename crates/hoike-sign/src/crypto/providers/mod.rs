//! Provider implementations.
//!
//! * [`software`] — in-process keys (RustCrypto and AWS-LC).
//! * [`pkcs11`] — hardware tokens, behind the `pkcs11` feature.
//!
//! An OpenSSL provider is planned and not yet implemented.

#[cfg(feature = "pkcs11")]
pub mod pkcs11;
pub mod software;
