//! On-demand OCSP response signing with a client-supplied nonce.
//!
//! Used by `nonce_policy = "live"` on signer/combined nodes. The signer
//! already has the certificate's status (from the loaded bundle) and the
//! signing key — it re-signs a fresh response with the nonce embedded,
//! without round-tripping to the CA.

use der::asn1::OctetString;
use der::{Decode, Encode};
use sha1::Sha1;
use sha2::Digest;
use signature::Signer;
use spki::{DynSignatureAlgorithmIdentifier, SignatureBitStringEncoding};
use x509_ocsp::builder::OcspResponseBuilder;
use x509_ocsp::{
    BasicOcspResponse, CertId, CertStatus, OcspGeneralizedTime, OcspResponse, ResponderId,
    SingleResponse, ext::Nonce,
};

use crate::error::{Result, SignError};
use crate::generate::ocsp_time;
use x509_cert::Certificate as CertificateForLive;

/// Certificate status for live signing.
#[derive(Debug, Clone)]
pub enum LiveCertStatus {
    Good,
    Unknown,
    Revoked {
        revocation_time: u64,
        reason: Option<x509_cert::ext::pkix::CrlReason>,
    },
}

/// Sign a fresh OCSP response on demand with the client's nonce embedded.
///
/// This is the hot path for `nonce_policy = "live"`. It builds a
/// `BasicOCSPResponse` containing one `SingleResponse` for the requested
/// CertID, adds the nonce as a response extension, and signs it.
#[allow(clippy::too_many_arguments)]
pub fn sign_live_response<S, Sig>(
    cert_id_der: &[u8],
    status: LiveCertStatus,
    nonce_bytes: &[u8],
    responder_key_bytes: &[u8],
    signer: &mut S,
    now: u64,
    validity_secs: u64,
    responder_cert_der: Option<&[u8]>,
) -> Result<Vec<u8>>
where
    S: Signer<Sig> + DynSignatureAlgorithmIdentifier,
    Sig: SignatureBitStringEncoding,
{
    let next = now
        .checked_add(validity_secs)
        .ok_or_else(|| SignError::Config("live validity overflow".into()))?;
    sign_live_response_with_window(
        cert_id_der,
        status,
        nonce_bytes,
        responder_key_bytes,
        signer,
        now,
        now,
        next,
        responder_cert_der,
    )
}

/// Sign only within the authenticated source window; producedAt is signing time,
/// thisUpdate remains the time the source actually established the status.
#[allow(clippy::too_many_arguments)]
pub fn sign_live_response_with_window<S, Sig>(
    cert_id_der: &[u8],
    status: LiveCertStatus,
    nonce_bytes: &[u8],
    responder_key_bytes: &[u8],
    signer: &mut S,
    now: u64,
    source_this_update: u64,
    source_next_update: u64,
    responder_cert_der: Option<&[u8]>,
) -> Result<Vec<u8>>
where
    S: Signer<Sig> + DynSignatureAlgorithmIdentifier,
    Sig: SignatureBitStringEncoding,
{
    if source_this_update > now
        || source_next_update <= now
        || source_next_update <= source_this_update
    {
        return Err(SignError::Config(
            "live source is not currently valid".into(),
        ));
    }
    let mut next_update_epoch = source_next_update;
    if let Some(bytes) = responder_cert_der {
        let cert = CertificateForLive::from_der(bytes).map_err(SignError::Der)?;
        let validity = &cert.tbs_certificate.validity;
        let before = validity.not_before.to_unix_duration().as_secs();
        let after = validity.not_after.to_unix_duration().as_secs();
        if now < before || now >= after {
            return Err(SignError::Config(
                "responder certificate is not currently valid".into(),
            ));
        }
        next_update_epoch = next_update_epoch.min(after);
    }
    let cert_id = CertId::from_der(cert_id_der).map_err(SignError::Der)?;

    let cert_status = match status {
        LiveCertStatus::Good => CertStatus::good(),
        LiveCertStatus::Unknown => CertStatus::unknown(),
        LiveCertStatus::Revoked {
            revocation_time,
            reason,
        } => {
            let revoked_info = x509_ocsp::RevokedInfo {
                revocation_time: ocsp_time(revocation_time)?,
                revocation_reason: reason,
            };
            CertStatus::revoked(revoked_info)
        }
    };

    let this_update = ocsp_time(source_this_update)?;
    let next_update = ocsp_time(next_update_epoch)?;
    let produced_at = ocsp_time(now)?;

    let single =
        SingleResponse::new(cert_id, cert_status, this_update).with_next_update(next_update);

    let responder_key_hash = Sha1::digest(responder_key_bytes);
    let responder_id =
        ResponderId::ByKey(OctetString::new(responder_key_hash.to_vec()).map_err(SignError::Der)?);

    let nonce = Nonce::new(nonce_bytes.to_vec()).map_err(SignError::Der)?;

    let builder = OcspResponseBuilder::new(responder_id)
        .with_single_response(single)
        .with_extension(nonce)
        .map_err(|e| SignError::OcspBuilder(e.to_string()))?;

    let certs = responder_cert_der
        .map(|c| {
            let cert = x509_cert::Certificate::from_der(c).map_err(SignError::Der)?;
            Ok::<_, SignError>(vec![cert])
        })
        .transpose()?;
    let ocsp_response = builder
        .sign(signer, certs, produced_at)
        .map_err(SignError::from)?;

    ocsp_response.to_der().map_err(SignError::Der)
}

/// Signature bytes produced by a live signer backend, exactly as they go into
/// the response's signature BIT STRING (a DER ECDSA-Sig-Value for ECDSA, the
/// raw signature for RSA and ML-DSA).
///
/// The name predates the provider backend; it gives every backend one
/// concrete `Sig` type so `sign_live_response` can be called with any.
#[derive(Clone)]
pub struct LiveEcdsaSignature {
    der_bytes: Vec<u8>,
}

impl From<LiveEcdsaSignature> for Vec<u8> {
    fn from(sig: LiveEcdsaSignature) -> Vec<u8> {
        sig.der_bytes
    }
}

impl signature::SignatureEncoding for LiveEcdsaSignature {
    type Repr = Vec<u8>;
}

impl TryFrom<&[u8]> for LiveEcdsaSignature {
    type Error = signature::Error;
    fn try_from(bytes: &[u8]) -> std::result::Result<Self, Self::Error> {
        Ok(LiveEcdsaSignature {
            der_bytes: bytes.to_vec(),
        })
    }
}

impl AsRef<[u8]> for LiveEcdsaSignature {
    fn as_ref(&self) -> &[u8] {
        &self.der_bytes
    }
}

impl SignatureBitStringEncoding for LiveEcdsaSignature {
    fn to_bitstring(&self) -> der::Result<der::asn1::BitString> {
        der::asn1::BitString::from_bytes(&self.der_bytes)
    }
}

/// On-demand signer backing.
///
/// * `Software` — an in-process P-256 key (file or demo), unchanged.
/// * `Provider` — a key bound to one signature algorithm through the crypto
///   provider layer: every PKCS#11 key, and file keys of every algorithm
///   other than ECDSA P-256. The same keys and algorithms the pre-signed
///   batch path uses; a hardware key never signs in software.
pub enum LiveSignerKey {
    Software(p256::ecdsa::SigningKey),
    Provider(crate::crypto::ProviderSigner),
}

impl LiveSignerKey {
    /// The P-256 verifying key of a `Software` key; `None` for provider
    /// keys (use [`LiveSignerKey::public_key`]).
    pub fn verifying_key(&self) -> Option<p256::ecdsa::VerifyingKey> {
        match self {
            Self::Software(key) => Some(*key.verifying_key()),
            Self::Provider(_) => None,
        }
    }

    /// The public key of a provider-backed key.
    pub fn public_key(&self) -> Option<&crate::crypto::PublicKey> {
        match self {
            Self::Software(_) => None,
            Self::Provider(signer) => Some(signer.public_key()),
        }
    }
}

impl signature::Signer<LiveEcdsaSignature> for LiveSignerKey {
    fn try_sign(&self, msg: &[u8]) -> std::result::Result<LiveEcdsaSignature, signature::Error> {
        match self {
            Self::Software(key) => {
                // ecdsa 0.17 signs via signature v3; bridge to the v2 world.
                use p256::ecdsa::signature::Signer as SignerV3;
                let sig: p256::ecdsa::Signature =
                    SignerV3::try_sign(key, msg).map_err(|_| signature::Error::new())?;
                let der = sig.to_der();
                Ok(LiveEcdsaSignature {
                    der_bytes: der.as_bytes().to_vec(),
                })
            }
            Self::Provider(signer) => {
                // A failure here (token gone, mechanism rejected) is an
                // error to the caller; nothing else signs in its place.
                let der_bytes = signer.sign_message(msg).map_err(|e| {
                    tracing::warn!(error = %e, "live signing failed");
                    signature::Error::new()
                })?;
                Ok(LiveEcdsaSignature { der_bytes })
            }
        }
    }
}

impl DynSignatureAlgorithmIdentifier for LiveSignerKey {
    fn signature_algorithm_identifier(&self) -> spki::Result<spki::AlgorithmIdentifierOwned> {
        match self {
            // Delegate so each backend keeps its exact current encoding.
            Self::Software(_) => Ok(spki::AlgorithmIdentifierOwned {
                oid: const_oid::ObjectIdentifier::new_unwrap(crate::ECDSA_WITH_SHA256_OID),
                parameters: None,
            }),
            Self::Provider(signer) => {
                DynSignatureAlgorithmIdentifier::signature_algorithm_identifier(signer)
            }
        }
    }
}

/// Validated signing material, shared by startup and rotation.
pub struct LiveSigningMaterial {
    pub key: LiveSignerKey,
    pub responder_key_bytes: Vec<u8>,
    pub responder_cert_der: Option<Vec<u8>>,
}

/// [`load_live_material_with_policy`] under the `compatibility` profile.
pub fn load_live_material(
    ca: &hoike_core::config::CaConfig,
) -> std::result::Result<LiveSigningMaterial, String> {
    load_live_material_with_policy(ca, &crate::crypto::CryptoPolicy::compatibility())
}

/// Load and validate the live signing key and responder identity for a CA.
///
/// The key must be of the type `sig_alg` names, `policy` must allow the
/// combination, and the key must be the one the responder certificate (or,
/// for CA-direct signing, the configured issuer key) certifies. A PKCS#11
/// key is used through the token's own mechanisms or not at all.
pub fn load_live_material_with_policy(
    ca: &hoike_core::config::CaConfig,
    policy: &crate::crypto::CryptoPolicy,
) -> std::result::Result<LiveSigningMaterial, String> {
    use crate::crypto::PublicKey;
    use hoike_core::config::SigningKeyConfig;

    let algorithm = crate::crypto::signing_algorithm(&ca.sig_alg).map_err(|e| e.to_string())?;
    policy
        .check_signing_kind(algorithm.signature, algorithm.key)
        .map_err(|e| e.to_string())?;

    let cert_der = crate::orchestrate::load_responder_cert(ca)?;
    let certificate = cert_der
        .as_deref()
        .map(|bytes| CertificateForLive::from_der(bytes).map_err(|e| e.to_string()))
        .transpose()?;
    // The key the responses will be attributed to: the responder
    // certificate's, or the issuer's for CA-direct signing.
    let responder_key_bytes = match &certificate {
        Some(cert) => {
            let now = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map_err(|e| e.to_string())?
                .as_secs();
            let validity = &cert.tbs_certificate.validity;
            if now < validity.not_before.to_unix_duration().as_secs()
                || now >= validity.not_after.to_unix_duration().as_secs()
            {
                return Err("live responder certificate is outside its validity period".into());
            }
            cert.tbs_certificate
                .subject_public_key_info
                .subject_public_key
                .as_bytes()
                .ok_or_else(|| "responder public key has unused bits".to_string())?
                .to_vec()
        }
        None => crate::orchestrate::decode_issuer_key(ca)?,
    };
    let mismatch = || -> String {
        if certificate.is_some() {
            "live signing key does not match responder certificate".into()
        } else {
            "CA-direct signing key does not match issuer key".into()
        }
    };
    let is_demo = matches!(ca.signing_key, Some(SigningKeyConfig::Demo));
    // The expected public key, typed. Demo CA-direct signing has no
    // meaningful issuer key to compare against and is not checked.
    let expected = if is_demo && certificate.is_none() {
        None
    } else {
        Some(match &certificate {
            Some(cert) => PublicKey::from_spki(&cert.tbs_certificate.subject_public_key_info)
                .map_err(|e| format!("responder certificate key: {e}"))?,
            None => PublicKey::new(algorithm.key, responder_key_bytes.clone())
                .map_err(|e| format!("CA-direct issuer key: {e}"))?,
        })
    };

    let software_p256 = |key: p256::ecdsa::SigningKey| -> std::result::Result<_, String> {
        if ca.sig_alg != "ecdsa-p256" {
            return Err(format!(
                "live signing with sig_alg '{}' requires a file-based or PKCS#11 signing key",
                ca.sig_alg
            ));
        }
        if expected.is_some() {
            let certified = p256::ecdsa::VerifyingKey::from_sec1_bytes(&responder_key_bytes)
                .map_err(|e| e.to_string())?;
            if certified != *key.verifying_key() {
                return Err(mismatch());
            }
        }
        Ok(LiveSignerKey::Software(key))
    };
    let provider = |signer: crate::crypto::ProviderSigner| -> std::result::Result<_, String> {
        if expected.as_ref() != Some(signer.public_key()) {
            return Err(mismatch());
        }
        Ok(LiveSignerKey::Provider(signer))
    };

    let key = match &ca.signing_key {
        Some(SigningKeyConfig::File { path }) if ca.sig_alg == "ecdsa-p256" => {
            software_p256(crate::load_ecdsa_p256_key(path).map_err(|e| e.to_string())?)?
        }
        Some(SigningKeyConfig::File { path }) => provider(
            crate::crypto::software_file_signer(path, &ca.sig_alg, policy)
                .map_err(|e| e.to_string())?,
        )?,
        Some(SigningKeyConfig::Demo) => software_p256(crate::demo_ecdsa_p256_key())?,
        #[cfg(feature = "pkcs11")]
        Some(SigningKeyConfig::Pkcs11 { .. }) => {
            let pkcs11_config = crate::orchestrate::resolve_pkcs11_config(ca)?;
            // The token's own public key object is tried first; the expected
            // key is offered for tokens that expose none. Either way the key
            // is accepted only if a signature made on the token verifies
            // under it, and it must then equal the expected key.
            let candidates: Vec<PublicKey> = expected.iter().cloned().collect();
            provider(
                crate::crypto::pkcs11_signer(&pkcs11_config, &ca.sig_alg, policy, &candidates)
                    .map_err(|e| format!("PKCS#11 live signing key: {e}"))?,
            )?
        }
        _ => {
            return Err(
                "live signing requires a file key, PKCS#11 key (pkcs11 feature), \
                 or explicit demo key"
                    .into(),
            );
        }
    };
    Ok(LiveSigningMaterial {
        key,
        responder_key_bytes,
        responder_cert_der: cert_der,
    })
}

/// Status and authenticated freshness from exactly one matching SingleResponse.
pub struct LiveResponseSource {
    pub status: LiveCertStatus,
    pub this_update: u64,
    pub next_update: u64,
}

pub fn extract_status_for_cert(
    response_der: &[u8],
    cert_id_der: &[u8],
) -> Result<LiveResponseSource> {
    let basic = parse_basic(response_der)?;
    let single = single_for_cert(&basic, cert_id_der)?;
    let next = single
        .next_update
        .as_ref()
        .ok_or_else(|| SignError::OcspBuilder("live source requires nextUpdate".into()))?;
    Ok(LiveResponseSource {
        status: status_from_single(single),
        this_update: generalized_time_to_epoch(&single.this_update),
        next_update: generalized_time_to_epoch(next),
    })
}

/// What a stored response states about one certificate, whether the
/// response covers that certificate alone or several. Unlike
/// [`extract_status_for_cert`] it asks nothing of the freshness fields: it
/// is for reporting what was served, not for signing again.
pub fn status_for_cert(response_der: &[u8], cert_id_der: &[u8]) -> Result<LiveCertStatus> {
    let basic = parse_basic(response_der)?;
    Ok(status_from_single(single_for_cert(&basic, cert_id_der)?))
}

/// The one SingleResponse for a CertID.
///
/// The same certificate identity, not the same bytes: a request whose SHA-1
/// or SHA-2 digest parameters are absent names the entry stored with an
/// explicit NULL, and the reverse. Two stored entries that both match are
/// ambiguous and refused.
fn single_for_cert<'a>(
    basic: &'a BasicOcspResponse,
    cert_id_der: &[u8],
) -> Result<&'a SingleResponse> {
    let requested = CertId::from_der(cert_id_der).map_err(SignError::Der)?;
    let mut matches = basic
        .tbs_response_data
        .responses
        .iter()
        .filter(|r| hoike_core::certid::cert_ids_equivalent(&r.cert_id, &requested));
    let single = matches
        .next()
        .ok_or_else(|| SignError::OcspBuilder("requested CertID absent from response".into()))?;
    if matches.next().is_some() {
        return Err(SignError::OcspBuilder(
            "ambiguous duplicate CertID in response".into(),
        ));
    }
    Ok(single)
}

fn parse_basic(response_der: &[u8]) -> Result<BasicOcspResponse> {
    let response = OcspResponse::from_der(response_der).map_err(SignError::Der)?;
    if response.response_status != x509_ocsp::OcspResponseStatus::Successful {
        return Err(SignError::OcspBuilder(
            "source OCSP response was not successful".into(),
        ));
    }
    let bytes = response
        .response_bytes
        .ok_or_else(|| SignError::OcspBuilder("missing responseBytes".into()))?;
    if bytes.response_type.to_string() != "1.3.6.1.5.5.7.48.1.1" {
        return Err(SignError::OcspBuilder("unsupported response type".into()));
    }
    BasicOcspResponse::from_der(bytes.response.as_bytes()).map_err(SignError::Der)
}

fn status_from_single(single: &SingleResponse) -> LiveCertStatus {
    match &single.cert_status {
        CertStatus::Good(_) => LiveCertStatus::Good,
        CertStatus::Unknown(_) => LiveCertStatus::Unknown,
        CertStatus::Revoked(info) => LiveCertStatus::Revoked {
            revocation_time: generalized_time_to_epoch(&info.revocation_time),
            reason: info.revocation_reason,
        },
    }
}

/// Diagnostic compatibility API. Batched sources require explicit CertID selection.
pub fn extract_status_from_response(response_der: &[u8]) -> Result<LiveCertStatus> {
    let basic = parse_basic(response_der)?;
    if basic.tbs_response_data.responses.len() != 1 {
        return Err(SignError::OcspBuilder(
            "CertID required for a batched response".into(),
        ));
    }
    Ok(status_from_single(&basic.tbs_response_data.responses[0]))
}

fn generalized_time_to_epoch(gt: &OcspGeneralizedTime) -> u64 {
    gt.0.to_unix_duration().as_secs()
}

#[cfg(test)]
mod tests {
    use super::*;
    use der::Encode;
    use p256::ecdsa::SigningKey;

    fn test_key() -> SigningKey {
        SigningKey::from_bytes((&[1u8; 32]).into()).unwrap()
    }

    #[test]
    fn live_signer_key_software_signs_verifiable_der() {
        use p256::ecdsa::signature::Verifier as _;
        use signature::Signer as _;

        let software_key = test_key();
        let live_key = LiveSignerKey::Software(software_key.clone());
        let message = b"hoike live signer key test";

        let signature: LiveEcdsaSignature = live_key.try_sign(message).unwrap();
        let der_signature = p256::ecdsa::DerSignature::from_bytes(signature.as_ref()).unwrap();
        software_key
            .verifying_key()
            .verify(message, &der_signature)
            .expect("LiveSignerKey software path must produce a verifiable DER signature");
    }

    #[test]
    fn sign_live_response_with_live_signer_key() {
        let sha256_oid = const_oid::ObjectIdentifier::new_unwrap("2.16.840.1.101.3.4.2.1");
        let cert_id = CertId {
            hash_algorithm: spki::AlgorithmIdentifierOwned {
                oid: sha256_oid,
                parameters: Some(der::asn1::Null.into()),
            },
            issuer_name_hash: OctetString::new(vec![0xAA; 32]).unwrap(),
            issuer_key_hash: OctetString::new(vec![0xBB; 32]).unwrap(),
            serial_number: x509_cert::serial_number::SerialNumber::new(&[7u8]).unwrap(),
        };
        let cert_id_der = cert_id.to_der().unwrap();
        let nonce = vec![0x42; 16];

        let mut live_key = LiveSignerKey::Software(test_key());
        let resp_der = sign_live_response::<LiveSignerKey, LiveEcdsaSignature>(
            &cert_id_der,
            LiveCertStatus::Good,
            &nonce,
            &[0xBB; 32],
            &mut live_key,
            1700000000,
            86400,
            None,
        )
        .unwrap();

        let resp = OcspResponse::from_der(&resp_der).unwrap();
        assert_eq!(
            resp.response_status,
            x509_ocsp::OcspResponseStatus::Successful
        );
        let basic =
            BasicOcspResponse::from_der(resp.response_bytes.unwrap().response.as_bytes()).unwrap();
        let resp_nonce = basic.nonce().expect("response should contain nonce");
        assert_eq!(resp_nonce.0.as_bytes(), &nonce);
    }

    #[test]
    fn sign_live_good_with_nonce() {
        let sha256_oid = const_oid::ObjectIdentifier::new_unwrap("2.16.840.1.101.3.4.2.1");
        let cert_id = CertId {
            hash_algorithm: spki::AlgorithmIdentifierOwned {
                oid: sha256_oid,
                parameters: Some(der::asn1::Null.into()),
            },
            issuer_name_hash: OctetString::new(vec![0xAA; 32]).unwrap(),
            issuer_key_hash: OctetString::new(vec![0xBB; 32]).unwrap(),
            serial_number: x509_cert::serial_number::SerialNumber::new(&[42u8]).unwrap(),
        };
        let cert_id_der = cert_id.to_der().unwrap();

        let nonce = vec![
            0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0A, 0x0B, 0x0C, 0x0D, 0x0E,
            0x0F, 0x10,
        ];

        let mut key = crate::EcdsaP256Signer::new(test_key());
        let resp_der = sign_live_response::<_, crate::EcdsaSignatureBytes>(
            &cert_id_der,
            LiveCertStatus::Good,
            &nonce,
            &[0xBB; 32],
            &mut key,
            1700000000,
            86400,
            None,
        )
        .unwrap();

        let resp = OcspResponse::from_der(&resp_der).unwrap();
        assert_eq!(
            resp.response_status,
            x509_ocsp::OcspResponseStatus::Successful
        );

        let basic =
            BasicOcspResponse::from_der(resp.response_bytes.unwrap().response.as_bytes()).unwrap();

        // Verify nonce is in the response
        let resp_nonce = basic.nonce().expect("response should contain nonce");
        assert_eq!(resp_nonce.0.as_bytes(), &nonce);
    }

    #[test]
    fn sign_live_revoked_with_nonce() {
        let sha256_oid = const_oid::ObjectIdentifier::new_unwrap("2.16.840.1.101.3.4.2.1");
        let cert_id = CertId {
            hash_algorithm: spki::AlgorithmIdentifierOwned {
                oid: sha256_oid,
                parameters: Some(der::asn1::Null.into()),
            },
            issuer_name_hash: OctetString::new(vec![0xAA; 32]).unwrap(),
            issuer_key_hash: OctetString::new(vec![0xBB; 32]).unwrap(),
            serial_number: x509_cert::serial_number::SerialNumber::new(&[100u8]).unwrap(),
        };
        let cert_id_der = cert_id.to_der().unwrap();

        let nonce = vec![0xAA; 16];

        let mut key = crate::EcdsaP256Signer::new(test_key());
        let resp_der = sign_live_response::<_, crate::EcdsaSignatureBytes>(
            &cert_id_der,
            LiveCertStatus::Revoked {
                revocation_time: 1699900000,
                reason: Some(x509_cert::ext::pkix::CrlReason::KeyCompromise),
            },
            &nonce,
            &[0xBB; 32],
            &mut key,
            1700000000,
            86400,
            None,
        )
        .unwrap();

        let resp = OcspResponse::from_der(&resp_der).unwrap();
        assert_eq!(
            resp.response_status,
            x509_ocsp::OcspResponseStatus::Successful
        );
    }

    #[test]
    fn extract_status_round_trip() {
        let sha256_oid = const_oid::ObjectIdentifier::new_unwrap("2.16.840.1.101.3.4.2.1");
        let cert_id = CertId {
            hash_algorithm: spki::AlgorithmIdentifierOwned {
                oid: sha256_oid,
                parameters: Some(der::asn1::Null.into()),
            },
            issuer_name_hash: OctetString::new(vec![0xAA; 32]).unwrap(),
            issuer_key_hash: OctetString::new(vec![0xBB; 32]).unwrap(),
            serial_number: x509_cert::serial_number::SerialNumber::new(&[42u8]).unwrap(),
        };
        let cert_id_der = cert_id.to_der().unwrap();

        let mut key = crate::EcdsaP256Signer::new(test_key());
        let resp_der = sign_live_response::<_, crate::EcdsaSignatureBytes>(
            &cert_id_der,
            LiveCertStatus::Good,
            &[0xFF; 16],
            &[0xBB; 32],
            &mut key,
            1700000000,
            86400,
            None,
        )
        .unwrap();

        let extracted = extract_status_from_response(&resp_der).unwrap();
        assert!(matches!(extracted, LiveCertStatus::Good));
    }

    fn sha256_cert_id(parameters: Option<der::Any>, serial: u8) -> CertId {
        CertId {
            hash_algorithm: spki::AlgorithmIdentifierOwned {
                oid: const_oid::ObjectIdentifier::new_unwrap("2.16.840.1.101.3.4.2.1"),
                parameters,
            },
            issuer_name_hash: OctetString::new(vec![0xAA; 32]).unwrap(),
            issuer_key_hash: OctetString::new(vec![0xBB; 32]).unwrap(),
            serial_number: x509_cert::serial_number::SerialNumber::new(&[serial]).unwrap(),
        }
    }

    /// A signed response holding `singles`, each good except the revoked
    /// serial 2, valid around `now`.
    fn batched_response(singles: &[CertId], now: u64) -> Vec<u8> {
        let mut builder =
            OcspResponseBuilder::new(ResponderId::ByKey(OctetString::new(vec![1; 20]).unwrap()));
        for cert_id in singles {
            let status = if cert_id.serial_number.as_bytes() == [2u8] {
                CertStatus::revoked(x509_ocsp::RevokedInfo {
                    revocation_time: ocsp_time(now - 100).unwrap(),
                    revocation_reason: None,
                })
            } else {
                CertStatus::good()
            };
            builder = builder.with_single_response(
                SingleResponse::new(cert_id.clone(), status, ocsp_time(now - 30).unwrap())
                    .with_next_update(ocsp_time(now + 60).unwrap()),
            );
        }
        let mut key = crate::EcdsaP256Signer::new(test_key());
        builder
            .sign::<_, crate::EcdsaSignatureBytes>(&mut key, None, ocsp_time(now).unwrap())
            .unwrap()
            .to_der()
            .unwrap()
    }

    /// Issue 60: a stored response is found by either digest-parameter
    /// encoding of its CertID, and by nothing else.
    #[test]
    fn extract_matches_absent_and_null_digest_parameters() {
        let now = 1_700_000_000;
        let null = || Some(der::asn1::Null.into());
        for (stored, requested) in [(null(), None), (None, null()), (null(), null())] {
            let response = batched_response(
                &[
                    sha256_cert_id(stored.clone(), 1),
                    sha256_cert_id(stored.clone(), 2),
                ],
                now,
            );
            let good = extract_status_for_cert(
                &response,
                &sha256_cert_id(requested.clone(), 1).to_der().unwrap(),
            )
            .unwrap();
            assert!(matches!(good.status, LiveCertStatus::Good));
            let revoked = extract_status_for_cert(
                &response,
                &sha256_cert_id(requested.clone(), 2).to_der().unwrap(),
            )
            .unwrap();
            assert!(matches!(revoked.status, LiveCertStatus::Revoked { .. }));
            // Another serial is another certificate.
            assert!(
                extract_status_for_cert(
                    &response,
                    &sha256_cert_id(requested.clone(), 3).to_der().unwrap(),
                )
                .is_err()
            );
        }

        // Invalid parameters name no stored entry.
        let junk = der::Any::new(der::Tag::OctetString, vec![1u8, 2, 3]).unwrap();
        let response = batched_response(&[sha256_cert_id(null(), 1)], now);
        assert!(
            extract_status_for_cert(&response, &sha256_cert_id(Some(junk), 1).to_der().unwrap(),)
                .is_err()
        );
    }

    /// What a stored response states about one certificate, when it covers
    /// several: each CertID's own status, and nothing for a serial it does
    /// not hold.
    #[test]
    fn status_for_cert_is_the_named_certificates_own() {
        let now = 1_700_000_000;
        let null = || Some(der::asn1::Null.into());
        let response = batched_response(
            &[
                sha256_cert_id(null(), 1),
                sha256_cert_id(null(), 2),
                sha256_cert_id(null(), 3),
            ],
            now,
        );
        let status = |serial: u8, parameters: Option<der::Any>| {
            status_for_cert(
                &response,
                &sha256_cert_id(parameters, serial).to_der().unwrap(),
            )
        };
        assert!(matches!(status(1, null()), Ok(LiveCertStatus::Good)));
        assert!(matches!(
            status(2, null()),
            Ok(LiveCertStatus::Revoked { .. })
        ));
        assert!(matches!(status(3, null()), Ok(LiveCertStatus::Good)));
        // The other encoding of the digest parameters is the same certificate.
        assert!(matches!(
            status(2, None),
            Ok(LiveCertStatus::Revoked { .. })
        ));
        assert!(status(4, null()).is_err());
    }

    /// A status is read from a response whatever its freshness fields: a
    /// response without nextUpdate cannot be re-signed live, and still
    /// states a status.
    #[test]
    fn status_for_cert_does_not_need_next_update() {
        let now = 1_700_000_000;
        let cert_id = sha256_cert_id(Some(der::asn1::Null.into()), 2);
        let revoked = CertStatus::revoked(x509_ocsp::RevokedInfo {
            revocation_time: ocsp_time(now - 100).unwrap(),
            revocation_reason: None,
        });
        let mut key = crate::EcdsaP256Signer::new(test_key());
        let response =
            OcspResponseBuilder::new(ResponderId::ByKey(OctetString::new(vec![1; 20]).unwrap()))
                .with_single_response(SingleResponse::new(
                    cert_id.clone(),
                    revoked,
                    ocsp_time(now - 30).unwrap(),
                ))
                .sign::<_, crate::EcdsaSignatureBytes>(&mut key, None, ocsp_time(now).unwrap())
                .unwrap()
                .to_der()
                .unwrap();
        let cert_id_der = cert_id.to_der().unwrap();

        assert!(extract_status_for_cert(&response, &cert_id_der).is_err());
        assert!(matches!(
            status_for_cert(&response, &cert_id_der),
            Ok(LiveCertStatus::Revoked { .. })
        ));
    }

    /// Two stored single responses that are the same certificate under the
    /// two encodings are ambiguous, whichever encoding is asked for.
    #[test]
    fn extract_refuses_two_encodings_of_one_cert_id() {
        let now = 1_700_000_000;
        let null = || Some(der::asn1::Null.into());
        let response = batched_response(&[sha256_cert_id(null(), 1), sha256_cert_id(None, 1)], now);
        for requested in [null(), None] {
            let cert_id_der = sha256_cert_id(requested, 1).to_der().unwrap();
            let err = extract_status_for_cert(&response, &cert_id_der)
                .err()
                .expect("an ambiguous match must fail");
            assert!(err.to_string().contains("ambiguous"), "{err}");
            // A status is not read from an ambiguous response either.
            let err =
                status_for_cert(&response, &cert_id_der).expect_err("an ambiguous match must fail");
            assert!(err.to_string().contains("ambiguous"), "{err}");
        }
    }
}
