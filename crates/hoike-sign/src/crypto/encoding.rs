//! ASN.1 encodings owned by the crypto layer: `AlgorithmIdentifier`s for
//! signatures (including RSASSA-PSS parameters, RFC 4055) and the ECDSA
//! signature value conversions PKCS#11 tokens need.
//!
//! Everything here speaks `der` 0.7 / `spki` 0.7, matching `x509-ocsp`.

use der::asn1::{Any, ObjectIdentifier, UintRef};
use der::{Decode, Encode, Sequence, Tagged};
use spki::AlgorithmIdentifierOwned;

use super::algorithm::{Curve, DigestAlgorithm, MlDsaParameterSet, SignatureAlgorithm};
use super::error::CryptoError;
use super::registry::oid;

fn oid_of(dotted: &str) -> ObjectIdentifier {
    // Every caller passes a constant from the registry.
    ObjectIdentifier::new_unwrap(dotted)
}

fn null() -> Any {
    der::asn1::Null.into()
}

fn enc(e: der::Error) -> CryptoError {
    CryptoError::Encoding(e.to_string())
}

/// RSASSA-PSS-params (RFC 4055 §3.1). The DEFAULT-valued fields are modelled
/// as OPTIONAL so a decoder can tell "absent" (SHA-1 defaults, which Hoike
/// rejects) from "present".
#[derive(Sequence)]
struct RsaPssParams {
    #[asn1(context_specific = "0", tag_mode = "EXPLICIT", optional = "true")]
    hash: Option<AlgorithmIdentifierOwned>,
    #[asn1(context_specific = "1", tag_mode = "EXPLICIT", optional = "true")]
    mask_gen: Option<AlgorithmIdentifierOwned>,
    #[asn1(context_specific = "2", tag_mode = "EXPLICIT", optional = "true")]
    salt_length: Option<u32>,
    #[asn1(context_specific = "3", tag_mode = "EXPLICIT", optional = "true")]
    trailer_field: Option<u32>,
}

fn digest_identifier(digest: DigestAlgorithm) -> AlgorithmIdentifierOwned {
    AlgorithmIdentifierOwned {
        oid: oid_of(digest.oid()),
        parameters: Some(null()),
    }
}

/// The `AlgorithmIdentifier` to place in a `signatureAlgorithm` field.
///
/// * RSA PKCS#1 v1.5: parameters are NULL (RFC 4055 §5).
/// * RSASSA-PSS: full parameters — hash, MGF1 over the same hash, salt length
///   equal to the hash length; trailerField left at its default (omitted).
/// * ECDSA and ML-DSA: parameters absent (RFC 5758 §3.2, RFC 9881).
pub fn signature_algorithm_identifier(
    algorithm: SignatureAlgorithm,
) -> Result<AlgorithmIdentifierOwned, CryptoError> {
    Ok(match algorithm {
        SignatureAlgorithm::RsaPkcs1(digest) => AlgorithmIdentifierOwned {
            oid: oid_of(match digest {
                DigestAlgorithm::Sha1 => oid::SHA1_WITH_RSA,
                DigestAlgorithm::Sha256 => oid::SHA256_WITH_RSA,
                DigestAlgorithm::Sha384 => oid::SHA384_WITH_RSA,
                DigestAlgorithm::Sha512 => oid::SHA512_WITH_RSA,
            }),
            parameters: Some(null()),
        },
        SignatureAlgorithm::RsaPss(digest) => {
            let hash = digest_identifier(digest);
            let params = RsaPssParams {
                mask_gen: Some(AlgorithmIdentifierOwned {
                    oid: oid_of(oid::MGF1),
                    parameters: Some(Any::encode_from(&hash).map_err(enc)?),
                }),
                hash: Some(hash),
                salt_length: Some(digest.output_len() as u32),
                trailer_field: None,
            };
            AlgorithmIdentifierOwned {
                oid: oid_of(oid::RSASSA_PSS),
                parameters: Some(Any::encode_from(&params).map_err(enc)?),
            }
        }
        SignatureAlgorithm::Ecdsa(digest) => AlgorithmIdentifierOwned {
            oid: oid_of(match digest {
                DigestAlgorithm::Sha256 => oid::ECDSA_WITH_SHA256,
                DigestAlgorithm::Sha384 => oid::ECDSA_WITH_SHA384,
                DigestAlgorithm::Sha512 => oid::ECDSA_WITH_SHA512,
                DigestAlgorithm::Sha1 => {
                    return Err(CryptoError::UnknownAlgorithm("ecdsa-with-sha1".into()));
                }
            }),
            parameters: None,
        },
        SignatureAlgorithm::MlDsa(set) => AlgorithmIdentifierOwned {
            oid: oid_of(set.oid()),
            parameters: None,
        },
    })
}

fn is_null_or_absent(parameters: &Option<Any>) -> bool {
    match parameters {
        None => true,
        Some(any) => any.tag() == der::Tag::Null && any.value().is_empty(),
    }
}

/// A digest AlgorithmIdentifier whose parameters are NULL or absent — RFC
/// 4055 §2.1 requires accepting both.
fn parse_digest_identifier(id: &AlgorithmIdentifierOwned) -> Result<DigestAlgorithm, CryptoError> {
    let digest = DigestAlgorithm::from_oid(&id.oid.to_string())
        .ok_or_else(|| CryptoError::UnknownAlgorithm(format!("digest {}", id.oid)))?;
    if !is_null_or_absent(&id.parameters) {
        return Err(CryptoError::Encoding(
            "digest AlgorithmIdentifier parameters must be NULL or absent".into(),
        ));
    }
    Ok(digest)
}

fn parse_pss_parameters(parameters: &Option<Any>) -> Result<DigestAlgorithm, CryptoError> {
    let any = parameters
        .as_ref()
        .ok_or_else(|| CryptoError::Encoding("RSASSA-PSS parameters are required".into()))?;
    let params: RsaPssParams = any
        .decode_as()
        .map_err(|e| CryptoError::Encoding(format!("RSASSA-PSS parameters: {e}")))?;
    // Absent hash/MGF fields mean the SHA-1 defaults; those are not accepted.
    let hash = params.hash.ok_or_else(|| {
        CryptoError::Encoding("RSASSA-PSS hashAlgorithm absent (SHA-1 default) is rejected".into())
    })?;
    let digest = parse_digest_identifier(&hash)?;
    if digest == DigestAlgorithm::Sha1 {
        return Err(CryptoError::Encoding(
            "RSASSA-PSS with SHA-1 is rejected".into(),
        ));
    }
    let mgf = params.mask_gen.ok_or_else(|| {
        CryptoError::Encoding(
            "RSASSA-PSS maskGenAlgorithm absent (SHA-1 default) is rejected".into(),
        )
    })?;
    if mgf.oid != oid_of(oid::MGF1) {
        return Err(CryptoError::Encoding(format!(
            "RSASSA-PSS mask generation function {} is not MGF1",
            mgf.oid
        )));
    }
    let mgf_hash: AlgorithmIdentifierOwned = mgf
        .parameters
        .as_ref()
        .ok_or_else(|| CryptoError::Encoding("MGF1 parameters are required".into()))?
        .decode_as()
        .map_err(|e| CryptoError::Encoding(format!("MGF1 parameters: {e}")))?;
    if parse_digest_identifier(&mgf_hash)? != digest {
        return Err(CryptoError::Encoding(
            "RSASSA-PSS MGF1 digest differs from the message digest".into(),
        ));
    }
    // saltLength DEFAULT 20: an absent field can never equal a SHA-2 length.
    if params.salt_length != Some(digest.output_len() as u32) {
        return Err(CryptoError::Encoding(format!(
            "RSASSA-PSS saltLength must equal the digest length ({})",
            digest.output_len()
        )));
    }
    if !matches!(params.trailer_field, None | Some(1)) {
        return Err(CryptoError::Encoding(
            "RSASSA-PSS trailerField must be 1 (0xBC)".into(),
        ));
    }
    Ok(digest)
}

/// Interpret a received `signatureAlgorithm`, rejecting parameters the
/// standards forbid. Unknown OIDs are `UnknownAlgorithm`.
pub fn parse_signature_algorithm(
    id: &AlgorithmIdentifierOwned,
) -> Result<SignatureAlgorithm, CryptoError> {
    let dotted = id.oid.to_string();
    let rsa_pkcs1 = |digest| {
        if is_null_or_absent(&id.parameters) {
            Ok(SignatureAlgorithm::RsaPkcs1(digest))
        } else {
            Err(CryptoError::Encoding(
                "RSA PKCS#1 v1.5 signature parameters must be NULL".into(),
            ))
        }
    };
    let ecdsa = |digest| {
        if id.parameters.is_none() {
            Ok(SignatureAlgorithm::Ecdsa(digest))
        } else {
            Err(CryptoError::Encoding(
                "ECDSA signature parameters must be absent".into(),
            ))
        }
    };
    match dotted.as_str() {
        oid::SHA1_WITH_RSA => rsa_pkcs1(DigestAlgorithm::Sha1),
        oid::SHA256_WITH_RSA => rsa_pkcs1(DigestAlgorithm::Sha256),
        oid::SHA384_WITH_RSA => rsa_pkcs1(DigestAlgorithm::Sha384),
        oid::SHA512_WITH_RSA => rsa_pkcs1(DigestAlgorithm::Sha512),
        oid::RSASSA_PSS => Ok(SignatureAlgorithm::RsaPss(parse_pss_parameters(
            &id.parameters,
        )?)),
        oid::ECDSA_WITH_SHA256 => ecdsa(DigestAlgorithm::Sha256),
        oid::ECDSA_WITH_SHA384 => ecdsa(DigestAlgorithm::Sha384),
        oid::ECDSA_WITH_SHA512 => ecdsa(DigestAlgorithm::Sha512),
        other => match MlDsaParameterSet::from_oid(other) {
            Some(set) if id.parameters.is_none() => Ok(SignatureAlgorithm::MlDsa(set)),
            Some(_) => Err(CryptoError::Encoding(
                "ML-DSA signature parameters must be absent".into(),
            )),
            None => Err(CryptoError::UnknownAlgorithm(other.to_string())),
        },
    }
}

/// ECDSA-Sig-Value ::= SEQUENCE { r INTEGER, s INTEGER }
#[derive(Sequence)]
struct EcdsaSigValue<'a> {
    r: UintRef<'a>,
    s: UintRef<'a>,
}

/// Convert a fixed-width `r || s` signature (what `CKM_ECDSA` returns) into
/// the DER `ECDSA-Sig-Value` that OCSP and CMS carry. The input must be
/// exactly twice the curve's scalar length.
pub fn ecdsa_raw_to_der(raw: &[u8], curve: Curve) -> Result<Vec<u8>, CryptoError> {
    let n = curve.scalar_len();
    if raw.len() != 2 * n {
        return Err(CryptoError::Encoding(format!(
            "raw ECDSA signature for {curve} must be {} bytes, got {}",
            2 * n,
            raw.len()
        )));
    }
    let (r, s) = raw.split_at(n);
    EcdsaSigValue {
        r: UintRef::new(r).map_err(enc)?,
        s: UintRef::new(s).map_err(enc)?,
    }
    .to_der()
    .map_err(enc)
}

/// The inverse of [`ecdsa_raw_to_der`]: left-pad `r` and `s` to the curve's
/// scalar length. Rejects scalars too large for the curve.
pub fn ecdsa_der_to_raw(der_sig: &[u8], curve: Curve) -> Result<Vec<u8>, CryptoError> {
    let n = curve.scalar_len();
    let value = EcdsaSigValue::from_der(der_sig).map_err(enc)?;
    let mut raw = vec![0u8; 2 * n];
    for (scalar, slot) in [value.r, value.s].iter().zip(raw.chunks_mut(n)) {
        let bytes = scalar.as_bytes();
        if bytes.len() > n {
            return Err(CryptoError::Encoding(format!(
                "ECDSA scalar is longer than the {curve} order"
            )));
        }
        slot[n - bytes.len()..].copy_from_slice(bytes);
    }
    Ok(raw)
}

#[cfg(test)]
mod tests {
    use super::*;

    const ALL: [SignatureAlgorithm; 12] = [
        SignatureAlgorithm::RsaPkcs1(DigestAlgorithm::Sha256),
        SignatureAlgorithm::RsaPkcs1(DigestAlgorithm::Sha384),
        SignatureAlgorithm::RsaPkcs1(DigestAlgorithm::Sha512),
        SignatureAlgorithm::RsaPss(DigestAlgorithm::Sha256),
        SignatureAlgorithm::RsaPss(DigestAlgorithm::Sha384),
        SignatureAlgorithm::RsaPss(DigestAlgorithm::Sha512),
        SignatureAlgorithm::Ecdsa(DigestAlgorithm::Sha256),
        SignatureAlgorithm::Ecdsa(DigestAlgorithm::Sha384),
        SignatureAlgorithm::Ecdsa(DigestAlgorithm::Sha512),
        SignatureAlgorithm::MlDsa(MlDsaParameterSet::MlDsa44),
        SignatureAlgorithm::MlDsa(MlDsaParameterSet::MlDsa65),
        SignatureAlgorithm::MlDsa(MlDsaParameterSet::MlDsa87),
    ];

    #[test]
    fn identifiers_round_trip() {
        for alg in ALL {
            let id = signature_algorithm_identifier(alg).unwrap();
            assert_eq!(parse_signature_algorithm(&id).unwrap(), alg, "{alg}");
        }
    }

    /// Byte-exact check against the RSASSA-PSS/SHA-256 identifier OpenSSL
    /// emits (`openssl req -sigopt rsa_padding_mode:pss -sha256`).
    #[test]
    fn pss_sha256_identifier_matches_openssl_bytes() {
        let id =
            signature_algorithm_identifier(SignatureAlgorithm::RsaPss(DigestAlgorithm::Sha256))
                .unwrap();
        let expected = hex::decode(concat!(
            "3041",
            "06092a864886f70d01010a",
            "3034",
            "a00f300d06096086480165030402010500",
            "a11c301a06092a864886f70d010108300d06096086480165030402010500",
            "a203020120",
        ))
        .unwrap();
        assert_eq!(id.to_der().unwrap(), expected);
    }

    #[test]
    fn ecdsa_and_ml_dsa_identifiers_have_no_parameters() {
        for alg in &ALL[6..] {
            assert!(
                signature_algorithm_identifier(*alg)
                    .unwrap()
                    .parameters
                    .is_none()
            );
        }
    }

    #[test]
    fn forbidden_parameters_are_rejected() {
        let mut ecdsa =
            signature_algorithm_identifier(SignatureAlgorithm::Ecdsa(DigestAlgorithm::Sha384))
                .unwrap();
        ecdsa.parameters = Some(null());
        assert!(matches!(
            parse_signature_algorithm(&ecdsa),
            Err(CryptoError::Encoding(_))
        ));

        let mut ml =
            signature_algorithm_identifier(SignatureAlgorithm::MlDsa(MlDsaParameterSet::MlDsa65))
                .unwrap();
        ml.parameters = Some(null());
        assert!(parse_signature_algorithm(&ml).is_err());

        let mut rsa =
            signature_algorithm_identifier(SignatureAlgorithm::RsaPkcs1(DigestAlgorithm::Sha256))
                .unwrap();
        rsa.parameters = Some(Any::encode_from(&1u8).unwrap());
        assert!(parse_signature_algorithm(&rsa).is_err());
        // Absent is tolerated on receive.
        rsa.parameters = None;
        assert!(parse_signature_algorithm(&rsa).is_ok());
    }

    fn pss_with(params: RsaPssParams) -> AlgorithmIdentifierOwned {
        AlgorithmIdentifierOwned {
            oid: oid_of(oid::RSASSA_PSS),
            parameters: Some(Any::encode_from(&params).unwrap()),
        }
    }

    fn mgf1(digest: DigestAlgorithm) -> AlgorithmIdentifierOwned {
        AlgorithmIdentifierOwned {
            oid: oid_of(oid::MGF1),
            parameters: Some(Any::encode_from(&digest_identifier(digest)).unwrap()),
        }
    }

    #[test]
    fn pss_parameter_mismatches_are_rejected() {
        use DigestAlgorithm::{Sha1, Sha256, Sha384};
        let good = || RsaPssParams {
            hash: Some(digest_identifier(Sha256)),
            mask_gen: Some(mgf1(Sha256)),
            salt_length: Some(32),
            trailer_field: None,
        };
        assert!(parse_signature_algorithm(&pss_with(good())).is_ok());
        // Explicit trailerField 1 and absent digest parameters are legal.
        let mut p = good();
        p.trailer_field = Some(1);
        p.hash.as_mut().unwrap().parameters = None;
        assert!(parse_signature_algorithm(&pss_with(p)).is_ok());

        let mut p = good();
        p.mask_gen = Some(mgf1(Sha384));
        assert!(parse_signature_algorithm(&pss_with(p)).is_err());
        let mut p = good();
        p.salt_length = Some(20);
        assert!(parse_signature_algorithm(&pss_with(p)).is_err());
        let mut p = good();
        p.salt_length = None;
        assert!(parse_signature_algorithm(&pss_with(p)).is_err());
        let mut p = good();
        p.trailer_field = Some(2);
        assert!(parse_signature_algorithm(&pss_with(p)).is_err());
        let mut p = good();
        p.hash = None;
        assert!(parse_signature_algorithm(&pss_with(p)).is_err());
        let mut p = good();
        p.hash = Some(digest_identifier(Sha1));
        p.mask_gen = Some(mgf1(Sha1));
        p.salt_length = Some(20);
        assert!(parse_signature_algorithm(&pss_with(p)).is_err());
        // No parameters at all.
        let bare = AlgorithmIdentifierOwned {
            oid: oid_of(oid::RSASSA_PSS),
            parameters: None,
        };
        assert!(parse_signature_algorithm(&bare).is_err());
    }

    #[test]
    fn unknown_oid_is_unknown_algorithm() {
        let id = AlgorithmIdentifierOwned {
            oid: oid_of("1.3.101.112"), // Ed25519: not yet supported
            parameters: None,
        };
        assert!(matches!(
            parse_signature_algorithm(&id),
            Err(CryptoError::UnknownAlgorithm(_))
        ));
    }

    #[test]
    fn raw_ecdsa_round_trips_for_every_curve() {
        for curve in Curve::ALL {
            let n = curve.scalar_len();
            // High bit set in r (needs a DER pad byte), leading zeros in s.
            let mut raw = vec![0u8; 2 * n];
            raw[0] = 0x80;
            raw[n - 1] = 0x01;
            raw[2 * n - 1] = 0x7f;
            let der_sig = ecdsa_raw_to_der(&raw, curve).unwrap();
            assert_eq!(der_sig[0], 0x30);
            assert_eq!(ecdsa_der_to_raw(&der_sig, curve).unwrap(), raw);
            assert!(ecdsa_raw_to_der(&raw[1..], curve).is_err());
        }
        // A P-384 signature does not fit P-256.
        let wide = ecdsa_raw_to_der(&[0x11; 96], Curve::P384).unwrap();
        assert!(ecdsa_der_to_raw(&wide, Curve::P256).is_err());
        assert!(ecdsa_der_to_raw(b"not der", Curve::P256).is_err());
    }
}
