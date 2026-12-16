//! Provider implementations.
//!
//! Only the software provider exists today. The PKCS#11 signers in
//! `crate::pkcs11` predate this layer and are not yet expressed as a
//! `CryptoProvider`; an OpenSSL provider is planned.

pub mod software;
