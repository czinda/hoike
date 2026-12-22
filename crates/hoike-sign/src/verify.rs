//! OCSP response signature verification.
//!
//! Verifies the signature on a DER-encoded `OcspResponse` by parsing the
//! `BasicOcspResponse`, extracting the signer's public key from the embedded
//! certificate chain, and dispatching to the correct verifier based on the
//! `signatureAlgorithm` OID.

use der::{Decode, Encode};
use x509_ocsp::{BasicOcspResponse, OcspResponse, OcspResponseStatus};

use crate::crypto::{CryptoPolicy, SignatureAlgorithm, SoftwareProvider, verify_with_spki};
use crate::error::{Result, SignError};

/// Verify the signature on a DER-encoded `OcspResponse` under the default
/// (`compatibility`) cryptographic policy.
///
/// Extracts the `BasicOcspResponse`, re-encodes the `tbsResponseData` to DER,
/// and verifies the signature using the public key from the first embedded
/// certificate. Returns `Ok(())` if the signature is valid.
pub fn verify_ocsp_response_signature(response_der: &[u8]) -> Result<()> {
    verify_ocsp_response_signature_with_policy(response_der, &CryptoPolicy::compatibility())
        .map(|_| ())
}

/// Verify the signature on a DER-encoded `OcspResponse` under `policy`.
///
/// Supports every algorithm the software provider verifies: ECDSA over
/// P-256/P-384/P-521, RSA PKCS#1 v1.5 and RSASSA-PSS, and ML-DSA-44/65/87.
/// Returns the algorithm that verified, or `None` for an unsigned error
/// response (which carries nothing to verify).
pub fn verify_ocsp_response_signature_with_policy(
    response_der: &[u8],
    policy: &CryptoPolicy,
) -> Result<Option<SignatureAlgorithm>> {
    let ocsp_resp = OcspResponse::from_der(response_der)
        .map_err(|e| SignError::Verify(format!("parse OcspResponse: {e}")))?;

    if ocsp_resp.response_status != OcspResponseStatus::Successful {
        return Ok(None);
    }

    let response_bytes = ocsp_resp
        .response_bytes
        .ok_or_else(|| SignError::Verify("successful response has no responseBytes".into()))?;

    let basic = BasicOcspResponse::from_der(response_bytes.response.as_bytes())
        .map_err(|e| SignError::Verify(format!("parse BasicOcspResponse: {e}")))?;

    let tbs_der = basic
        .tbs_response_data
        .to_der()
        .map_err(|e| SignError::Verify(format!("re-encode tbsResponseData: {e}")))?;

    let signature = basic
        .signature
        .as_bytes()
        .ok_or_else(|| SignError::Verify("signature bit string has unused bits".into()))?;

    let cert = basic
        .certs
        .as_ref()
        .and_then(|c| c.first())
        .ok_or(SignError::NoCert)?;

    let algorithm = verify_with_spki(
        &SoftwareProvider::new(),
        policy,
        &cert.tbs_certificate.subject_public_key_info,
        &basic.signature_algorithm,
        &tbs_der,
        signature,
    )?;
    Ok(Some(algorithm))
}

/// Whether the signature on a DER-encoded `OcspResponse` verifies under
/// `key`, whatever certificate the response carries or does not carry. What a
/// signer asks before it puts a stored response into a generation of its
/// own: a response without a responder certificate does not say which key
/// signed it. `false` for anything that does not parse or verify.
pub fn response_signed_by(response_der: &[u8], key: &crate::crypto::PublicKey) -> bool {
    use crate::crypto::CryptoProvider;
    let check = || -> Option<()> {
        let response = OcspResponse::from_der(response_der).ok()?;
        let basic =
            BasicOcspResponse::from_der(response.response_bytes?.response.as_bytes()).ok()?;
        let algorithm =
            crate::crypto::encoding::parse_signature_algorithm(&basic.signature_algorithm).ok()?;
        let provider = SoftwareProvider::new();
        if !provider
            .capabilities()
            .can_verify(algorithm, key.algorithm())
        {
            return None;
        }
        provider
            .verify(
                key,
                &algorithm,
                &basic.tbs_response_data.to_der().ok()?,
                basic.signature.as_bytes()?,
            )
            .ok()
    };
    check().is_some()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn verify_ecdsa_bundle_entries() {
        use crate::{
            demo_ecdsa_p256_key,
            generate::GenerationConfig,
            produce_bundle,
            source::{CaIdentity, CertificateStatus, StatusSnapshot},
        };
        use std::collections::BTreeMap;

        let signer = demo_ecdsa_p256_key();
        let seal_key = crate::SealKey::EcdsaP256(demo_ecdsa_p256_key());
        let seal_cert = crate::generate_seal_cert_for_key(&seal_key).unwrap();
        let responder_cert = crate::generate_seal_cert(&signer).unwrap();

        let ca = CaIdentity {
            label: "test-ca".into(),
            issuer_name_der: b"CN=Test CA".to_vec(),
            issuer_key_bytes: vec![0x42; 32],
        };

        let mut entries = BTreeMap::new();
        entries.insert(vec![0x01], CertificateStatus::Good);
        entries.insert(vec![0x02], CertificateStatus::Good);
        let snapshot = StatusSnapshot {
            entries,
            this_update: crate::source::unix_now().unwrap(),
            next_update: Some(crate::source::unix_now().unwrap() + 86400),
            ..Default::default()
        };

        let config = GenerationConfig {
            producer_id: "test".into(),
            epoch: 1,
            ..Default::default()
        };

        let bundle_bytes = produce_bundle::<_, crate::EcdsaSignatureBytes>(
            &ca,
            &snapshot,
            &config,
            &mut crate::EcdsaP256Signer::new(signer),
            |m| crate::create_cms_seal(m, &seal_key, &seal_cert),
            Some(&responder_cert),
        )
        .unwrap();

        let bundle = ahu::Bundle::from_bytes(&bundle_bytes).unwrap();
        let mut count = 0;
        for record in &bundle.index {
            if let Some(entry_bytes) = bundle.entry_bytes(record) {
                verify_ocsp_response_signature(entry_bytes).unwrap();
                count += 1;
            }
        }
        assert!(count >= 2);
    }

    #[test]
    fn verify_no_embedded_cert_errors() {
        use crate::{
            demo_ecdsa_p256_key,
            generate::GenerationConfig,
            produce_bundle,
            source::{CaIdentity, CertificateStatus, StatusSnapshot},
        };
        use std::collections::BTreeMap;

        let signer = demo_ecdsa_p256_key();
        let seal_key = crate::SealKey::EcdsaP256(demo_ecdsa_p256_key());
        let seal_cert = crate::generate_seal_cert_for_key(&seal_key).unwrap();

        let ca = CaIdentity {
            label: "test".into(),
            issuer_name_der: b"CN=Test".to_vec(),
            issuer_key_bytes: vec![0x42; 32],
        };

        let mut entries = BTreeMap::new();
        entries.insert(vec![0x01], CertificateStatus::Good);
        let snapshot = StatusSnapshot {
            entries,
            this_update: crate::source::unix_now().unwrap(),
            next_update: Some(crate::source::unix_now().unwrap() + 86400),
            ..Default::default()
        };
        let config = GenerationConfig {
            producer_id: "test".into(),
            epoch: 1,
            ..Default::default()
        };

        let bundle_bytes = produce_bundle::<_, crate::EcdsaSignatureBytes>(
            &ca,
            &snapshot,
            &config,
            &mut crate::EcdsaP256Signer::new(signer),
            |m| crate::create_cms_seal(m, &seal_key, &seal_cert),
            None,
        )
        .unwrap();

        let bundle = ahu::Bundle::from_bytes(&bundle_bytes).unwrap();
        for record in &bundle.index {
            if let Some(entry_bytes) = bundle.entry_bytes(record) {
                let result = verify_ocsp_response_signature(entry_bytes);
                assert!(result.is_err());
                assert!(matches!(
                    result.unwrap_err(),
                    crate::error::SignError::NoCert
                ));
            }
        }
    }
}
