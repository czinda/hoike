//! Algorithm vocabulary shared by every provider.
//!
//! A *signature algorithm* is what appears in an X.509/OCSP/CMS
//! `signatureAlgorithm` field. For ECDSA that identifier names only the
//! digest — the curve is a property of the key — so the curve lives in
//! [`KeyAlgorithm`], not here. ML-DSA is a complete signing construction of
//! its own (FIPS 204) and is never modelled as "hash, then sign".

use std::fmt;

/// Message digests. SHA-1 exists for OCSP CertID hashing and policy-gated
/// legacy verification only; no provider generates SHA-1 signatures.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum DigestAlgorithm {
    Sha1,
    Sha256,
    Sha384,
    Sha512,
}

impl DigestAlgorithm {
    pub const fn oid(self) -> &'static str {
        match self {
            Self::Sha1 => "1.3.14.3.2.26",
            Self::Sha256 => "2.16.840.1.101.3.4.2.1",
            Self::Sha384 => "2.16.840.1.101.3.4.2.2",
            Self::Sha512 => "2.16.840.1.101.3.4.2.3",
        }
    }

    pub const fn output_len(self) -> usize {
        match self {
            Self::Sha1 => 20,
            Self::Sha256 => 32,
            Self::Sha384 => 48,
            Self::Sha512 => 64,
        }
    }

    pub const fn name(self) -> &'static str {
        match self {
            Self::Sha1 => "sha1",
            Self::Sha256 => "sha256",
            Self::Sha384 => "sha384",
            Self::Sha512 => "sha512",
        }
    }

    pub fn from_oid(oid: &str) -> Option<Self> {
        [Self::Sha1, Self::Sha256, Self::Sha384, Self::Sha512]
            .into_iter()
            .find(|d| d.oid() == oid)
    }
}

impl fmt::Display for DigestAlgorithm {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.name())
    }
}

/// NIST prime curves (RFC 5480 named curves).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum Curve {
    P256,
    P384,
    P521,
}

impl Curve {
    pub const ALL: [Curve; 3] = [Curve::P256, Curve::P384, Curve::P521];

    pub const fn oid(self) -> &'static str {
        match self {
            Self::P256 => "1.2.840.10045.3.1.7",
            Self::P384 => "1.3.132.0.34",
            Self::P521 => "1.3.132.0.35",
        }
    }

    /// Byte length of one field element / scalar (`r` or `s` in a raw
    /// PKCS#11-style `r || s` signature).
    pub const fn scalar_len(self) -> usize {
        match self {
            Self::P256 => 32,
            Self::P384 => 48,
            Self::P521 => 66,
        }
    }

    /// The digest paired with this curve by default (RFC 5758 / FIPS 186-5
    /// security-strength matching).
    pub const fn default_digest(self) -> DigestAlgorithm {
        match self {
            Self::P256 => DigestAlgorithm::Sha256,
            Self::P384 => DigestAlgorithm::Sha384,
            Self::P521 => DigestAlgorithm::Sha512,
        }
    }

    pub const fn name(self) -> &'static str {
        match self {
            Self::P256 => "p256",
            Self::P384 => "p384",
            Self::P521 => "p521",
        }
    }

    pub fn from_oid(oid: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|c| c.oid() == oid)
    }

    pub fn from_name(name: &str) -> Option<Self> {
        let n = name.to_ascii_lowercase().replace('-', "");
        Self::ALL.into_iter().find(|c| c.name() == n)
    }
}

impl fmt::Display for Curve {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.name())
    }
}

/// FIPS 204 parameter sets.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum MlDsaParameterSet {
    MlDsa44,
    MlDsa65,
    MlDsa87,
}

impl MlDsaParameterSet {
    pub const ALL: [MlDsaParameterSet; 3] = [Self::MlDsa44, Self::MlDsa65, Self::MlDsa87];

    /// The OID identifies both the key type and the signature algorithm
    /// (RFC 9881); parameters are always absent.
    pub const fn oid(self) -> &'static str {
        match self {
            Self::MlDsa44 => "2.16.840.1.101.3.4.3.17",
            Self::MlDsa65 => "2.16.840.1.101.3.4.3.18",
            Self::MlDsa87 => "2.16.840.1.101.3.4.3.19",
        }
    }

    pub const fn signature_len(self) -> usize {
        match self {
            Self::MlDsa44 => 2420,
            Self::MlDsa65 => 3309,
            Self::MlDsa87 => 4627,
        }
    }

    pub const fn name(self) -> &'static str {
        match self {
            Self::MlDsa44 => "ml-dsa-44",
            Self::MlDsa65 => "ml-dsa-65",
            Self::MlDsa87 => "ml-dsa-87",
        }
    }

    pub fn from_oid(oid: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|p| p.oid() == oid)
    }
}

impl fmt::Display for MlDsaParameterSet {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.name())
    }
}

/// What a `signatureAlgorithm` field can say.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum SignatureAlgorithm {
    /// RSASSA-PKCS1-v1_5 (RFC 8017 §8.2).
    RsaPkcs1(DigestAlgorithm),
    /// RSASSA-PSS (RFC 8017 §8.1) with MGF1 over the same digest and a salt
    /// as long as the digest output — the only PSS shape Hoike generates or
    /// accepts.
    RsaPss(DigestAlgorithm),
    /// ECDSA over the given digest; the curve comes from the key.
    Ecdsa(DigestAlgorithm),
    /// Pure ML-DSA with an empty context string.
    MlDsa(MlDsaParameterSet),
}

impl SignatureAlgorithm {
    /// The digest applied to the message, when the scheme has one that is
    /// visible outside the primitive. `None` for ML-DSA.
    pub const fn digest(self) -> Option<DigestAlgorithm> {
        match self {
            Self::RsaPkcs1(d) | Self::RsaPss(d) | Self::Ecdsa(d) => Some(d),
            Self::MlDsa(_) => None,
        }
    }
}

impl fmt::Display for SignatureAlgorithm {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::RsaPkcs1(d) => write!(f, "rsa-pkcs1-{d}"),
            Self::RsaPss(d) => write!(f, "rsa-pss-{d}"),
            Self::Ecdsa(d) => write!(f, "ecdsa-with-{d}"),
            Self::MlDsa(p) => write!(f, "{p}"),
        }
    }
}

/// The kind of key a signature is made or checked with.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum KeyAlgorithm {
    /// rsaEncryption keys of any modulus size; the size is carried by the
    /// key itself and bounded by policy and provider, not by this type.
    Rsa,
    Ec(Curve),
    MlDsa(MlDsaParameterSet),
}

impl KeyAlgorithm {
    /// Whether a key of this kind can produce/verify `algorithm` at all.
    pub fn is_compatible_with(self, algorithm: SignatureAlgorithm) -> bool {
        match (self, algorithm) {
            (Self::Rsa, SignatureAlgorithm::RsaPkcs1(_) | SignatureAlgorithm::RsaPss(_)) => true,
            (Self::Ec(_), SignatureAlgorithm::Ecdsa(_)) => true,
            (Self::MlDsa(k), SignatureAlgorithm::MlDsa(s)) => k == s,
            _ => false,
        }
    }
}

impl fmt::Display for KeyAlgorithm {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Rsa => f.write_str("rsa"),
            Self::Ec(c) => write!(f, "ec-{c}"),
            Self::MlDsa(p) => write!(f, "{p}"),
        }
    }
}
