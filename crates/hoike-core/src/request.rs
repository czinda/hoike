use der::{Decode, Encode};
use sha2::{Digest, Sha256};
use x509_ocsp::OcspRequest;

use crate::error::{CoreError, Result};

/// Maximum allowed OCSP request size in bytes.
pub const MAX_REQUEST_SIZE: usize = 8192;

/// Parsed OCSP request reduced to what the edge needs for lookup.
#[derive(Debug)]
pub struct ParsedRequest {
    pub cert_ids: Vec<ParsedCertId>,
    pub nonce: Option<Vec<u8>>,
    /// Algorithm discriminators from the Preferred Signature Algorithms
    /// request extension (RFC 6960 §4.4.7.1), in client preference order.
    pub preferred_sig_algs: Vec<u16>,
}

/// A CertID extracted from a request, with its precomputed entry key
/// and the issuer hash fields needed for multi-CA routing.
#[derive(Debug, Clone)]
pub struct ParsedCertId {
    pub entry_key: [u8; 32],
    pub certid_der: Vec<u8>,
    pub issuer_name_hash: Vec<u8>,
    pub issuer_key_hash: Vec<u8>,
    pub serial_number: Vec<u8>,
    /// The CertID `hashAlgorithm` OID in dotted-decimal form, retained for
    /// observability (the `hoike_certid_hash_alg_total` metric). Clients that
    /// still use SHA-1 CertIDs are visible here. Borrowed for the digests a
    /// CertID is expected to use, so that naming one costs nothing a request.
    pub hash_alg_oid: std::borrow::Cow<'static, str>,
}

/// Parse a DER-encoded OCSPRequest into the fields we need for lookup.
pub fn parse_ocsp_request(der_bytes: &[u8]) -> Result<ParsedRequest> {
    if der_bytes.is_empty() {
        return Err(CoreError::EmptyRequest);
    }
    if der_bytes.len() > MAX_REQUEST_SIZE {
        return Err(CoreError::RequestTooLarge {
            size: der_bytes.len(),
            max: MAX_REQUEST_SIZE,
        });
    }

    let ocsp_req = OcspRequest::from_der(der_bytes).map_err(|e| CoreError::DerParse {
        context: "OCSPRequest",
        detail: e.to_string(),
    })?;

    let tbs = &ocsp_req.tbs_request;

    if tbs.request_list.is_empty() {
        return Err(CoreError::EmptyRequestList);
    }

    let mut cert_ids = Vec::with_capacity(tbs.request_list.len());

    for req in tbs.request_list.iter() {
        let cert_id = &req.req_cert;

        let certid_der = cert_id.to_der().map_err(|e| CoreError::DerParse {
            context: "CertID encode",
            detail: e.to_string(),
        })?;

        let entry_key: [u8; 32] = Sha256::digest(&certid_der).into();

        cert_ids.push(ParsedCertId {
            entry_key,
            certid_der,
            issuer_name_hash: cert_id.issuer_name_hash.as_bytes().to_vec(),
            issuer_key_hash: cert_id.issuer_key_hash.as_bytes().to_vec(),
            serial_number: cert_id.serial_number.as_bytes().to_vec(),
            hash_alg_oid: crate::certid::dotted_digest_oid(&cert_id.hash_algorithm.oid),
        });
    }

    // Extract nonce extension if present.
    // OID: 1.3.6.1.5.5.7.48.1.2 (id-pkix-ocsp-nonce)
    // extn_value contains the DER encoding of the extension value,
    // which for the nonce is an OCTET STRING wrapping the raw nonce.
    // We parse through that inner OCTET STRING to get the actual nonce bytes
    // so RFC 9654 length validation applies to the nonce itself, not
    // its DER wrapper.
    let nonce_ext = tbs.request_extensions.as_ref().and_then(|exts| {
        exts.iter()
            .find(|ext| ext.extn_id == der::oid::db::rfc6960::ID_PKIX_OCSP_NONCE)
    });

    let nonce = match nonce_ext {
        Some(ext) => {
            let raw = ext.extn_value.as_bytes();
            let inner =
                der::asn1::OctetStringRef::from_der(raw).map_err(|e| CoreError::DerParse {
                    context: "nonce extension value",
                    detail: e.to_string(),
                })?;
            Some(inner.as_bytes().to_vec())
        }
        None => None,
    };

    let preferred_sig_algs = parse_preferred_sig_algs(tbs.request_extensions.as_ref());

    Ok(ParsedRequest {
        cert_ids,
        nonce,
        preferred_sig_algs,
    })
}

/// RFC 6960 §4.4.7.1 PreferredSignatureAlgorithm.
#[derive(der::Sequence)]
struct PreferredSignatureAlgorithm<'a> {
    sig_identifier: spki::AlgorithmIdentifierRef<'a>,
    #[asn1(optional = "true")]
    cert_identifier: Option<spki::AlgorithmIdentifierRef<'a>>,
}

/// Map a signature algorithm OID to its bundle discriminator.
/// Compares OID bytes directly to avoid heap-allocating a String on the hot path.
fn sig_oid_to_discriminator(oid: &const_oid::ObjectIdentifier) -> Option<u16> {
    const ECDSA_SHA256: const_oid::ObjectIdentifier =
        const_oid::ObjectIdentifier::new_unwrap("1.2.840.10045.4.3.2");
    const ML_DSA_44: const_oid::ObjectIdentifier =
        const_oid::ObjectIdentifier::new_unwrap("2.16.840.1.101.3.4.3.17");
    const ML_DSA_65: const_oid::ObjectIdentifier =
        const_oid::ObjectIdentifier::new_unwrap("2.16.840.1.101.3.4.3.18");
    const ML_DSA_87: const_oid::ObjectIdentifier =
        const_oid::ObjectIdentifier::new_unwrap("2.16.840.1.101.3.4.3.19");

    if *oid == ECDSA_SHA256 {
        Some(ahu::ALG_DISC_DEFAULT)
    } else if *oid == ML_DSA_44 {
        Some(ahu::ALG_DISC_ML_DSA_44)
    } else if *oid == ML_DSA_65 {
        Some(ahu::ALG_DISC_ML_DSA_65)
    } else if *oid == ML_DSA_87 {
        Some(ahu::ALG_DISC_ML_DSA_87)
    } else {
        None
    }
}

fn parse_preferred_sig_algs(extensions: Option<&x509_cert::ext::Extensions>) -> Vec<u16> {
    use der::Decode;

    /// id-pkix-ocsp-pref-sig-algs. A constant: built where it is used, the
    /// OID was parsed from its text for every request.
    const PREF_SIG_ALGS: const_oid::ObjectIdentifier =
        const_oid::ObjectIdentifier::new_unwrap("1.3.6.1.5.5.7.48.1.8");

    let ext = match extensions {
        Some(exts) => match exts.iter().find(|e| e.extn_id == PREF_SIG_ALGS) {
            Some(e) => e,
            None => return Vec::new(),
        },
        None => return Vec::new(),
    };

    let raw = ext.extn_value.as_bytes();

    let prefs: Vec<PreferredSignatureAlgorithm<'_>> = match Vec::from_der(raw) {
        Ok(v) => v,
        Err(e) => {
            tracing::debug!("failed to parse PreferredSignatureAlgorithms: {e}");
            return Vec::new();
        }
    };

    prefs
        .iter()
        .filter_map(|p| sig_oid_to_discriminator(&p.sig_identifier.oid))
        .collect()
}

/// Decode a GET request path into DER bytes.
///
/// RFC 9919 §6: the path after the AIA URI is the base64 encoding of the
/// DER-encoded OCSPRequest, URL-encoded.
pub fn decode_get_path(path: &str) -> Result<Vec<u8>> {
    use base64::Engine;
    use percent_encoding::percent_decode_str;

    let decoded_path = percent_decode_str(path)
        .decode_utf8()
        .map_err(|e| CoreError::GetDecode(format!("URL decode: {e}")))?;

    let trimmed = decoded_path.trim_start_matches('/');

    base64::engine::general_purpose::STANDARD
        .decode(trimmed)
        .map_err(|e| CoreError::GetDecode(format!("base64: {e}")))
}

/// Validate nonce length per RFC 9654.
pub fn validate_nonce(nonce_bytes: &[u8]) -> NonceAction {
    match nonce_bytes.len() {
        0 => NonceAction::MalformedRequest,
        1..=15 => NonceAction::MayOmit,
        16..=32 => NonceAction::MustAccept,
        33..=128 => NonceAction::MayOmit,
        _ => NonceAction::MalformedRequest,
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NonceAction {
    MustAccept,
    MayOmit,
    MalformedRequest,
}

#[cfg(test)]
mod tests {
    use super::*;

    const ECDSA_SHA256: &str = "1.2.840.10045.4.3.2";
    const ML_DSA_65: &str = "2.16.840.1.101.3.4.3.18";
    const ML_DSA_87: &str = "2.16.840.1.101.3.4.3.19";
    /// sha256WithRSAEncryption: a signature algorithm no bundle is keyed by.
    const RSA_SHA256: &str = "1.2.840.113549.1.1.11";
    /// id-pkix-ocsp-pref-sig-algs.
    const PREFERRED_SIGNATURE_ALGORITHMS: &str = "1.3.6.1.5.5.7.48.1.8";

    /// A DER SEQUENCE of under 128 octets.
    fn sequence(contents: &[u8]) -> Vec<u8> {
        assert!(contents.len() < 128);
        let mut der = vec![0x30, contents.len() as u8];
        der.extend_from_slice(contents);
        der
    }

    /// `PreferredSignatureAlgorithms` (RFC 6960 §4.4.7.1) written out by
    /// hand: a SEQUENCE OF SEQUENCE { sigIdentifier AlgorithmIdentifier },
    /// each AlgorithmIdentifier an OID without parameters.
    fn preferences(signature_oids: &[&str]) -> Vec<u8> {
        let each: Vec<u8> = signature_oids
            .iter()
            .flat_map(|dotted| {
                let oid = const_oid::ObjectIdentifier::new_unwrap(dotted)
                    .to_der()
                    .unwrap();
                sequence(&sequence(&oid))
            })
            .collect();
        sequence(&each)
    }

    /// A request for one certificate, with `extensions` (OID, value).
    fn request(extensions: &[(&str, Vec<u8>)]) -> Vec<u8> {
        let extensions: Vec<x509_cert::ext::Extension> = extensions
            .iter()
            .map(|(dotted, value)| x509_cert::ext::Extension {
                extn_id: const_oid::ObjectIdentifier::new_unwrap(dotted),
                critical: false,
                extn_value: der::asn1::OctetString::new(value.clone()).unwrap(),
            })
            .collect();
        OcspRequest {
            tbs_request: x509_ocsp::TbsRequest {
                version: Default::default(),
                requestor_name: None,
                request_list: vec![x509_ocsp::Request {
                    req_cert: x509_ocsp::CertId {
                        hash_algorithm: spki::AlgorithmIdentifierOwned {
                            oid: const_oid::ObjectIdentifier::new_unwrap("2.16.840.1.101.3.4.2.1"),
                            parameters: Some(der::asn1::Null.into()),
                        },
                        issuer_name_hash: der::asn1::OctetString::new([0xA1; 32]).unwrap(),
                        issuer_key_hash: der::asn1::OctetString::new([0xB2; 32]).unwrap(),
                        serial_number: x509_cert::serial_number::SerialNumber::new(&[7]).unwrap(),
                    },
                    single_request_extensions: None,
                }],
                request_extensions: (!extensions.is_empty()).then_some(extensions),
            },
            optional_signature: None,
        }
        .to_der()
        .unwrap()
    }

    fn preferred(extensions: &[(&str, Vec<u8>)]) -> Vec<u16> {
        parse_ocsp_request(&request(extensions))
            .expect("the request parses")
            .preferred_sig_algs
    }

    #[test]
    fn signature_preferences_are_read_in_the_clients_order() {
        let in_order =
            |oids: &[&str]| preferred(&[(PREFERRED_SIGNATURE_ALGORITHMS, preferences(oids))]);
        assert_eq!(
            in_order(&[ML_DSA_87, ECDSA_SHA256]),
            [ahu::ALG_DISC_ML_DSA_87, ahu::ALG_DISC_DEFAULT]
        );
        assert_eq!(
            in_order(&[ECDSA_SHA256, ML_DSA_65, ML_DSA_87]),
            [
                ahu::ALG_DISC_DEFAULT,
                ahu::ALG_DISC_ML_DSA_65,
                ahu::ALG_DISC_ML_DSA_87
            ]
        );
    }

    #[test]
    fn a_preference_no_bundle_is_keyed_by_is_passed_over() {
        assert_eq!(
            preferred(&[(
                PREFERRED_SIGNATURE_ALGORITHMS,
                preferences(&[RSA_SHA256, ML_DSA_87])
            )]),
            [ahu::ALG_DISC_ML_DSA_87]
        );
    }

    #[test]
    fn a_request_that_states_no_preference_has_none() {
        assert_eq!(preferred(&[]), [] as [u16; 0]);
        // Another extension holding the same octets is not a preference
        // (id-pkix-ocsp-response, one arc away).
        let acceptable_responses = "1.3.6.1.5.5.7.48.1.4";
        assert_eq!(
            preferred(&[(acceptable_responses, preferences(&[ML_DSA_87]))]),
            [] as [u16; 0]
        );
    }

    /// The extension is a wish: one that cannot be read is answered as if
    /// it had not been sent, not refused.
    #[test]
    fn preferences_that_cannot_be_read_are_no_preference() {
        assert_eq!(
            preferred(&[(PREFERRED_SIGNATURE_ALGORITHMS, vec![0x04, 0x02, 0xFF, 0xFF])]),
            [] as [u16; 0]
        );
    }
}
