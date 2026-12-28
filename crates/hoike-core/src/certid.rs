//! CertID digest-parameter equivalence.
//!
//! A CertID's `hashAlgorithm` is an `AlgorithmIdentifier`. For the SHA-1 and
//! SHA-2 digests its parameters may be encoded two ways that mean the same
//! thing: absent, or an explicit ASN.1 NULL (RFC 4055 §2.1). Clients send
//! both. The two encodings give different DER, so a bundle entry key — the
//! SHA-256 of the CertID's DER — differs between them even though issuer,
//! digest and serial are the same.
//!
//! This module is the one place that says which CertIDs are the same
//! certificate identity. Nothing here changes a stored key or a signed byte:
//! it only lets a reader find the entry stored under the other encoding.

use der::{Decode, Encode, Tagged};
use sha2::{Digest, Sha256};
use spki::AlgorithmIdentifierOwned;
use x509_ocsp::CertId;

/// How a CertID encodes the parameters of its digest algorithm.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DigestParameters {
    /// No parameters field.
    Absent,
    /// An explicit ASN.1 NULL.
    Null,
    /// Anything else. Never valid for the digests hoike serves.
    Other,
}

/// Digests whose absent and NULL parameter encodings are the same algorithm:
/// SHA-1 and the SHA-2 family.
const NULL_OR_ABSENT_DIGESTS: [const_oid::ObjectIdentifier; 5] = [
    const_oid::ObjectIdentifier::new_unwrap("1.3.14.3.2.26"),
    const_oid::ObjectIdentifier::new_unwrap("2.16.840.1.101.3.4.2.4"),
    const_oid::ObjectIdentifier::new_unwrap("2.16.840.1.101.3.4.2.1"),
    const_oid::ObjectIdentifier::new_unwrap("2.16.840.1.101.3.4.2.2"),
    const_oid::ObjectIdentifier::new_unwrap("2.16.840.1.101.3.4.2.3"),
];

fn accepts_null_or_absent(oid: &const_oid::ObjectIdentifier) -> bool {
    NULL_OR_ABSENT_DIGESTS.contains(oid)
}

/// [`NULL_OR_ABSENT_DIGESTS`] in dotted-decimal form, in the same order.
const NULL_OR_ABSENT_DIGEST_NAMES: [&str; 5] = [
    "1.3.14.3.2.26",
    "2.16.840.1.101.3.4.2.4",
    "2.16.840.1.101.3.4.2.1",
    "2.16.840.1.101.3.4.2.2",
    "2.16.840.1.101.3.4.2.3",
];

/// A digest OID in dotted-decimal form. The digests a CertID is expected to
/// use are named from a table; writing an OID out takes longer than finding
/// the entry it names, and every request carries one.
pub fn dotted_digest_oid(oid: &const_oid::ObjectIdentifier) -> std::borrow::Cow<'static, str> {
    match NULL_OR_ABSENT_DIGESTS.iter().position(|known| known == oid) {
        Some(at) => NULL_OR_ABSENT_DIGEST_NAMES[at].into(),
        None => oid.to_string().into(),
    }
}

/// The table's name for a digest OID given in dotted-decimal form; `None`
/// for a digest the table does not hold.
///
/// A request can carry any OID. Something that must not grow with what
/// requests say — a metric label — is kept to these names.
pub fn digest_name(dotted: &str) -> Option<&'static str> {
    NULL_OR_ABSENT_DIGEST_NAMES
        .into_iter()
        .find(|name| *name == dotted)
}

/// Classify the parameters of a digest `AlgorithmIdentifier`.
pub fn digest_parameters(algorithm: &AlgorithmIdentifierOwned) -> DigestParameters {
    match &algorithm.parameters {
        None => DigestParameters::Absent,
        Some(any) if any.tag() == der::Tag::Null && any.value().is_empty() => {
            DigestParameters::Null
        }
        Some(_) => DigestParameters::Other,
    }
}

/// Whether two digest identifiers name the same algorithm.
///
/// The OIDs must be equal. Parameters must be byte-identical, except that for
/// SHA-1 and SHA-2 an absent field and a NULL are the same. Any other
/// parameter value matches only itself.
pub fn digest_algorithms_equivalent(
    a: &AlgorithmIdentifierOwned,
    b: &AlgorithmIdentifierOwned,
) -> bool {
    if a.oid != b.oid {
        return false;
    }
    if a.parameters == b.parameters {
        return true;
    }
    accepts_null_or_absent(&a.oid)
        && digest_parameters(a) != DigestParameters::Other
        && digest_parameters(b) != DigestParameters::Other
}

/// Whether two CertIDs identify the same certificate: the same digest
/// algorithm (see [`digest_algorithms_equivalent`]), issuer name hash, issuer
/// key hash and serial number.
pub fn cert_ids_equivalent(a: &CertId, b: &CertId) -> bool {
    digest_algorithms_equivalent(&a.hash_algorithm, &b.hash_algorithm)
        && a.issuer_name_hash == b.issuer_name_hash
        && a.issuer_key_hash == b.issuer_key_hash
        && a.serial_number == b.serial_number
}

/// The same CertID with the other digest-parameter encoding: NULL where the
/// input has none, none where it has NULL.
///
/// `None` when there is no second encoding — the digest is not SHA-1 or
/// SHA-2, or its parameters are neither absent nor NULL.
pub fn alternate_encoding(cert_id: &CertId) -> Option<CertId> {
    if !accepts_null_or_absent(&cert_id.hash_algorithm.oid) {
        return None;
    }
    let parameters = match digest_parameters(&cert_id.hash_algorithm) {
        DigestParameters::Absent => Some(der::asn1::Null.into()),
        DigestParameters::Null => None,
        DigestParameters::Other => return None,
    };
    Some(CertId {
        hash_algorithm: AlgorithmIdentifierOwned {
            oid: cert_id.hash_algorithm.oid,
            parameters,
        },
        issuer_name_hash: cert_id.issuer_name_hash.clone(),
        issuer_key_hash: cert_id.issuer_key_hash.clone(),
        serial_number: cert_id.serial_number.clone(),
    })
}

/// The bundle entry key of [`alternate_encoding`] for a DER CertID.
///
/// `None` when the input is not a CertID or has no second encoding.
pub fn alternate_entry_key(cert_id_der: &[u8]) -> Option<[u8; 32]> {
    let cert_id = CertId::from_der(cert_id_der).ok()?;
    let other = alternate_encoding(&cert_id)?.to_der().ok()?;
    Some(Sha256::digest(&other).into())
}

/// The digest-parameter encoding of a DER CertID, or `None` if it does not
/// parse.
pub fn digest_parameters_of(cert_id_der: &[u8]) -> Option<DigestParameters> {
    let cert_id = CertId::from_der(cert_id_der).ok()?;
    Some(digest_parameters(&cert_id.hash_algorithm))
}

#[cfg(test)]
mod tests {
    use super::*;
    use der::asn1::OctetString;

    const SHA1: &str = "1.3.14.3.2.26";
    const SHA256: &str = "2.16.840.1.101.3.4.2.1";
    const SHA384: &str = "2.16.840.1.101.3.4.2.2";
    const MD5: &str = "1.2.840.113549.2.5";

    /// The table of names is the table of OIDs written out: each name is
    /// what the OID formats to, and an OID outside the table is formatted.
    #[test]
    fn a_digest_oid_is_named_as_it_would_be_written() {
        for dotted in [
            SHA1,
            "2.16.840.1.101.3.4.2.4",
            SHA256,
            SHA384,
            "2.16.840.1.101.3.4.2.3",
            MD5,
            "1.2.3.4.5.6789",
        ] {
            let oid = const_oid::ObjectIdentifier::new_unwrap(dotted);
            assert_eq!(dotted_digest_oid(&oid), dotted);
        }
        // Named without being written out.
        for oid in NULL_OR_ABSENT_DIGESTS {
            assert!(matches!(
                dotted_digest_oid(&oid),
                std::borrow::Cow::Borrowed(_)
            ));
        }
    }

    /// The digests with a name are the five of the table; nothing else has
    /// one, however it is written.
    #[test]
    fn only_the_tables_digests_have_a_name() {
        for dotted in [
            SHA1,
            "2.16.840.1.101.3.4.2.4",
            SHA256,
            SHA384,
            "2.16.840.1.101.3.4.2.3",
        ] {
            assert_eq!(digest_name(dotted), Some(dotted));
        }
        for unnamed in [
            MD5,
            // SHA3-256.
            "2.16.840.1.101.3.4.2.8",
            "1.2.3.4.5.6789",
            "",
            "sha256",
            // A name with something before or after it.
            "2.16.840.1.101.3.4.2.1.1",
            "2.16.840.1.101.3.4.2",
            " 2.16.840.1.101.3.4.2.1",
        ] {
            assert_eq!(digest_name(unnamed), None, "{unnamed:?}");
        }
    }

    fn cert_id(oid: &str, parameters: Option<der::Any>, hash_len: usize, serial: &[u8]) -> CertId {
        CertId {
            hash_algorithm: AlgorithmIdentifierOwned {
                oid: const_oid::ObjectIdentifier::new_unwrap(oid),
                parameters,
            },
            issuer_name_hash: OctetString::new(vec![0xA1; hash_len]).unwrap(),
            issuer_key_hash: OctetString::new(vec![0xB2; hash_len]).unwrap(),
            serial_number: x509_cert::serial_number::SerialNumber::new(serial).unwrap(),
        }
    }

    fn null() -> Option<der::Any> {
        Some(der::asn1::Null.into())
    }

    fn key(id: &CertId) -> [u8; 32] {
        Sha256::digest(id.to_der().unwrap()).into()
    }

    #[test]
    fn absent_and_null_are_the_same_identity_for_sha1_and_sha256() {
        for (oid, len) in [(SHA1, 20), (SHA256, 32), (SHA384, 48)] {
            let absent = cert_id(oid, None, len, &[0x2A]);
            let explicit = cert_id(oid, null(), len, &[0x2A]);
            assert_ne!(key(&absent), key(&explicit), "{oid}: the DER differs");
            assert!(cert_ids_equivalent(&absent, &explicit), "{oid}");
            assert!(cert_ids_equivalent(&explicit, &absent), "{oid}");
            // Each encoding's alternate key is the other encoding's own key.
            assert_eq!(
                alternate_entry_key(&absent.to_der().unwrap()),
                Some(key(&explicit)),
                "{oid}"
            );
            assert_eq!(
                alternate_entry_key(&explicit.to_der().unwrap()),
                Some(key(&absent)),
                "{oid}"
            );
        }
    }

    #[test]
    fn different_digest_issuer_or_serial_never_match() {
        let base = cert_id(SHA256, None, 32, &[0x2A]);
        // Two digests over the same hash bytes are different CertIDs.
        let other_digest = cert_id(SHA384, null(), 32, &[0x2A]);
        assert!(!cert_ids_equivalent(&base, &other_digest));

        let other_serial = cert_id(SHA256, null(), 32, &[0x2B]);
        assert!(!cert_ids_equivalent(&base, &other_serial));

        let mut other_name = cert_id(SHA256, null(), 32, &[0x2A]);
        other_name.issuer_name_hash = OctetString::new(vec![0xEE; 32]).unwrap();
        assert!(!cert_ids_equivalent(&base, &other_name));

        let mut other_key = cert_id(SHA256, null(), 32, &[0x2A]);
        other_key.issuer_key_hash = OctetString::new(vec![0xEE; 32]).unwrap();
        assert!(!cert_ids_equivalent(&base, &other_key));
    }

    #[test]
    fn invalid_parameters_match_only_themselves() {
        let junk = der::Any::new(der::Tag::OctetString, vec![1u8, 2, 3]).unwrap();
        let invalid = cert_id(SHA256, Some(junk.clone()), 32, &[0x2A]);
        assert_eq!(
            digest_parameters(&invalid.hash_algorithm),
            DigestParameters::Other
        );
        assert!(!cert_ids_equivalent(
            &invalid,
            &cert_id(SHA256, None, 32, &[0x2A])
        ));
        assert!(!cert_ids_equivalent(
            &invalid,
            &cert_id(SHA256, null(), 32, &[0x2A])
        ));
        assert!(cert_ids_equivalent(&invalid, &invalid.clone()));
        assert_eq!(alternate_entry_key(&invalid.to_der().unwrap()), None);
    }

    #[test]
    fn an_unrecognised_digest_has_no_second_encoding() {
        let absent = cert_id(MD5, None, 16, &[0x2A]);
        let explicit = cert_id(MD5, null(), 16, &[0x2A]);
        assert!(!cert_ids_equivalent(&absent, &explicit));
        assert_eq!(alternate_entry_key(&absent.to_der().unwrap()), None);
        assert_eq!(alternate_entry_key(&explicit.to_der().unwrap()), None);
    }

    #[test]
    fn bytes_that_are_not_a_cert_id_have_no_alternate() {
        assert_eq!(alternate_entry_key(b"not a CertID"), None);
        assert_eq!(digest_parameters_of(b"not a CertID"), None);
    }
}
