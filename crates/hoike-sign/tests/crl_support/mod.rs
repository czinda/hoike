//! A CA made for a test and the CRLs it signs, shared by the CRL fetch tests.
#![allow(dead_code)]

use std::time::Duration;

use der::{Decode, Encode};
use hoike_sign::CaIdentity;
use hoike_sign::source::unix_now;

// ── A CA and its CRLs ───────────────────────────────────────────────

pub struct Ca {
    pub key: p256::ecdsa::SigningKey,
    pub cert_der: Vec<u8>,
    pub identity: CaIdentity,
}

pub fn ca() -> Ca {
    ca_with_key(hoike_sign::demo_ecdsa_p256_key())
}

/// A CA with the same name as [`ca`] and another key: what it signs names the
/// right issuer and does not verify.
pub fn impostor_ca() -> Ca {
    ca_with_key(p256::ecdsa::SigningKey::from_bytes((&[7u8; 32]).into()).unwrap())
}

fn ca_with_key(key: p256::ecdsa::SigningKey) -> Ca {
    let cert_der = hoike_sign::generate_seal_cert(&key).unwrap();
    let cert = x509_cert::Certificate::from_der(&cert_der).unwrap();
    let identity = CaIdentity {
        label: "fetch".into(),
        issuer_name_der: cert.tbs_certificate.subject.to_der().unwrap(),
        issuer_key_bytes: cert
            .tbs_certificate
            .subject_public_key_info
            .subject_public_key
            .raw_bytes()
            .to_vec(),
    };
    Ca {
        key,
        cert_der,
        identity,
    }
}

/// A CRL revoking `serials`, numbered `number`, issued `age` seconds ago and
/// valid for `lifetime` more seconds.
pub fn crl(ca: &Ca, number: u8, serials: &[u8], age: u64, lifetime: u64) -> Vec<u8> {
    use p256::ecdsa::signature::Signer;
    use x509_cert::crl::{CertificateList, RevokedCert, TbsCertList};
    let now = unix_now().unwrap();
    let time = |seconds: u64| {
        x509_cert::time::Time::GeneralTime(
            der::asn1::GeneralizedTime::from_unix_duration(Duration::from_secs(seconds)).unwrap(),
        )
    };
    let algorithm = spki::AlgorithmIdentifierOwned {
        oid: const_oid::ObjectIdentifier::new_unwrap("1.2.840.10045.4.3.2"),
        parameters: None,
    };
    let issuer = x509_cert::Certificate::from_der(&ca.cert_der)
        .unwrap()
        .tbs_certificate
        .subject;
    let tbs = TbsCertList {
        version: x509_cert::Version::V2,
        signature: algorithm.clone(),
        issuer,
        this_update: time(now - age),
        next_update: Some(time(now + lifetime)),
        revoked_certificates: Some(
            serials
                .iter()
                .map(|serial| RevokedCert {
                    serial_number: x509_cert::serial_number::SerialNumber::new(&[*serial]).unwrap(),
                    revocation_date: time(now - age - 60),
                    crl_entry_extensions: None,
                })
                .collect(),
        ),
        crl_extensions: Some(vec![x509_cert::ext::Extension {
            extn_id: const_oid::ObjectIdentifier::new_unwrap("2.5.29.20"),
            critical: false,
            extn_value: der::asn1::OctetString::new(
                der::asn1::Uint::new(&[number]).unwrap().to_der().unwrap(),
            )
            .unwrap(),
        }]),
    };
    let signature: p256::ecdsa::Signature = ca.key.sign(&tbs.to_der().unwrap());
    CertificateList {
        tbs_cert_list: tbs,
        signature_algorithm: algorithm,
        signature: der::asn1::BitString::from_bytes(signature.to_der().as_bytes()).unwrap(),
    }
    .to_der()
    .unwrap()
}

pub fn pem(der: &[u8]) -> Vec<u8> {
    use base64::Engine;
    let b64 = base64::engine::general_purpose::STANDARD.encode(der);
    let mut out = String::from("-----BEGIN X509 CRL-----\n");
    for line in b64.as_bytes().chunks(64) {
        out.push_str(std::str::from_utf8(line).unwrap());
        out.push('\n');
    }
    out.push_str("-----END X509 CRL-----\n");
    out.into_bytes()
}
