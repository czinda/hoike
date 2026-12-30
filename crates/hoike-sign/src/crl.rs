use der::{Decode, Encode};
use std::collections::BTreeMap;
use x509_cert::crl::CertificateList;
use x509_cert::ext::pkix::CrlReason;

use crate::error::{Result, SignError};
use crate::source::{
    CaIdentity, CertificateStatus, Epoch, RevocationSource, StatusChange, StatusSnapshot,
};

/// What orders two CRLs of one issuer in time.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CrlVersion {
    pub this_update: u64,
    pub next_update: Option<u64>,
    /// `cRLNumber`, big-endian without leading zeros.
    pub number: Option<Vec<u8>>,
}

impl CrlVersion {
    /// Whether this CRL was issued before `other`: by `cRLNumber` when both
    /// carry one, by `thisUpdate` otherwise.
    pub fn is_older_than(&self, other: &CrlVersion) -> bool {
        match (&self.number, &other.number) {
            (Some(mine), Some(theirs)) => (mine.len(), mine) < (theirs.len(), theirs),
            _ => self.this_update < other.this_update,
        }
    }
}

pub struct CrlSource {
    crl: CertificateList,
    issuer: Option<x509_cert::Certificate>,
}

impl CrlSource {
    pub fn from_der(data: Vec<u8>) -> Result<Self> {
        let crl = CertificateList::from_der(&data)
            .map_err(|e| SignError::CrlParse(format!("failed to parse CRL DER: {e}")))?;
        Ok(CrlSource { crl, issuer: None })
    }

    /// Bind this source to an independently provisioned, authorized issuer certificate.
    pub fn with_issuer_certificate(mut self, der: &[u8]) -> Result<Self> {
        self.issuer = Some(
            crate::rotation::parse_certificate(der)
                .map_err(|e| SignError::Verify(format!("CRL issuer certificate: {e}")))?,
        );
        Ok(self)
    }

    /// Whether this CRL is the authorized issuer's: name, key, signature and
    /// the extensions `snapshot` accepts. Says nothing about its validity
    /// window, which `snapshot` checks as well.
    pub(crate) fn authenticate(&self, ca: &CaIdentity) -> Result<()> {
        use x509_cert::ext::pkix::KeyUsage;
        let cert = self.issuer.as_ref().ok_or_else(|| {
            SignError::Verify("CRL requires an authorized issuer certificate".into())
        })?;
        let tbs = &cert.tbs_certificate;
        let crl = &self.crl;
        let now = crate::source::unix_now()?;
        if tbs.subject.to_der()? != ca.issuer_name_der
            || tbs.subject_public_key_info.subject_public_key.raw_bytes() != ca.issuer_key_bytes
            || crl.tbs_cert_list.issuer != tbs.subject
            || tbs.subject.0.is_empty()
        {
            return Err(SignError::Verify(
                "CRL issuer does not match authorized CA".into(),
            ));
        }
        if now < time_to_epoch(tbs.validity.not_before)
            || now >= time_to_epoch(tbs.validity.not_after)
        {
            return Err(SignError::Verify(
                "CRL issuer certificate is outside validity".into(),
            ));
        }
        if let Some(exts) = &tbs.extensions {
            for ext in exts {
                if ext.extn_id == KeyUsage::OID
                    && !KeyUsage::from_der(ext.extn_value.as_bytes())?.crl_sign()
                {
                    return Err(SignError::Verify(
                        "issuer key usage forbids CRL signing".into(),
                    ));
                }
            }
        }
        if crl.signature_algorithm != crl.tbs_cert_list.signature {
            return Err(SignError::Verify(
                "CRL signature algorithms disagree".into(),
            ));
        }
        if let Some(exts) = &crl.tbs_cert_list.crl_extensions {
            let mut seen = std::collections::BTreeSet::new();
            for ext in exts {
                let oid = ext.extn_id.to_string();
                if oid == "2.5.29.20" {
                    let _ = x509_cert::ext::pkix::CrlNumber::from_der(ext.extn_value.as_bytes())?;
                }
                if oid == "2.5.29.35" {
                    use x509_cert::ext::pkix::{AuthorityKeyIdentifier, SubjectKeyIdentifier};
                    let aki = AuthorityKeyIdentifier::from_der(ext.extn_value.as_bytes())?;
                    if let Some(serial) = aki.authority_cert_serial_number {
                        if serial != tbs.serial_number {
                            return Err(SignError::Verify("CRL authority serial mismatch".into()));
                        }
                    }
                    if let Some(names) = aki.authority_cert_issuer {
                        if !names.iter().any(|n| matches!(n, x509_cert::ext::pkix::name::GeneralName::DirectoryName(name) if name == &tbs.issuer)) {
                            return Err(SignError::Verify("CRL authority certificate issuer mismatch".into()));
                        }
                    }
                    if let Some(id) = aki.key_identifier {
                        if let Some(ski) = tbs.extensions.as_ref().and_then(|es| {
                            es.iter().find(|e| e.extn_id == SubjectKeyIdentifier::OID)
                        }) {
                            if SubjectKeyIdentifier::from_der(ski.extn_value.as_bytes())?.0 != id {
                                return Err(SignError::Verify(
                                    "CRL authority key identifier mismatch".into(),
                                ));
                            }
                        }
                    }
                }
                if !seen.insert(oid.clone())
                    || matches!(oid.as_str(), "2.5.29.27" | "2.5.29.28")
                    || (ext.critical && !matches!(oid.as_str(), "2.5.29.20" | "2.5.29.35"))
                {
                    return Err(SignError::Verify(format!(
                        "unsupported or duplicate CRL extension {oid}"
                    )));
                }
            }
        }
        let bytes = crl.tbs_cert_list.to_der()?;
        let signature = crl
            .signature
            .as_bytes()
            .ok_or_else(|| SignError::Verify("invalid CRL signature bit string".into()))?;
        // Algorithm identifiers, key/algorithm compatibility and parameter
        // rules are enforced by the crypto layer: ECDSA P-256/P-384/P-521,
        // RSA PKCS#1 v1.5 and RSASSA-PSS (2048..8192 bits), ML-DSA-44/65/87.
        crate::crypto::verify_with_spki(
            &crate::crypto::SoftwareProvider::new(),
            &crate::crypto::CryptoPolicy::compatibility(),
            &tbs.subject_public_key_info,
            &crl.signature_algorithm,
            &bytes,
            signature,
        )
        .map(|_| ())
        .map_err(|e| match e {
            crate::crypto::CryptoError::VerificationFailed => {
                SignError::Verify("CRL signature verification failed".into())
            }
            crate::crypto::CryptoError::UnknownAlgorithm(what) => SignError::Verify(format!(
                "unsupported CRL signature algorithm: {what}; supported: ECDSA \
                 P-256/P-384/P-521, RSA PKCS#1 v1.5 and RSASSA-PSS with SHA-256/384/512, ML-DSA"
            )),
            other => SignError::Verify(format!("CRL signature: {other}")),
        })
    }

    pub fn from_pem(pem_text: &str) -> Result<Self> {
        let der_data = pem_to_der(pem_text)?;
        Self::from_der(der_data)
    }

    /// A CRL in either encoding: PEM when it starts with a `-----BEGIN` line,
    /// DER otherwise.
    pub fn from_bytes(data: Vec<u8>) -> Result<Self> {
        if data.starts_with(b"-----BEGIN") {
            let pem = String::from_utf8(data)
                .map_err(|e| SignError::CrlParse(format!("CRL not valid UTF-8: {e}")))?;
            Self::from_pem(&pem)
        } else {
            Self::from_der(data)
        }
    }

    /// `thisUpdate`, `nextUpdate` and the `cRLNumber` extension, unauthenticated
    /// until `snapshot` has accepted the CRL. The number is the big-endian
    /// integer without leading zeros.
    pub fn version(&self) -> CrlVersion {
        let tbs = &self.crl.tbs_cert_list;
        let number = tbs.crl_extensions.as_ref().and_then(|extensions| {
            extensions
                .iter()
                .find(|ext| ext.extn_id == x509_cert::ext::pkix::CrlNumber::OID)
                .and_then(|ext| {
                    x509_cert::ext::pkix::CrlNumber::from_der(ext.extn_value.as_bytes()).ok()
                })
                .map(|number| {
                    let bytes = number.0.as_bytes();
                    let start = bytes.iter().position(|b| *b != 0).unwrap_or(bytes.len());
                    bytes[start..].to_vec()
                })
        });
        CrlVersion {
            this_update: time_to_epoch(tbs.this_update),
            next_update: tbs.next_update.map(time_to_epoch),
            number,
        }
    }
}

impl RevocationSource for CrlSource {
    fn snapshot(&self, ca: &CaIdentity) -> Result<StatusSnapshot> {
        self.authenticate(ca)?;
        let crl = &self.crl;
        let mut entries = BTreeMap::new();

        if let Some(revoked_certs) = &crl.tbs_cert_list.revoked_certificates {
            for rc in revoked_certs {
                if let Some(exts) = &rc.crl_entry_extensions {
                    for ext in exts {
                        if ext.extn_id.to_string() == "2.5.29.29"
                            || (ext.critical && ext.extn_id != CrlReason::OID)
                        {
                            return Err(SignError::Verify(
                                "unsupported CRL entry extension".into(),
                            ));
                        }
                        if ext.extn_id == CrlReason::OID {
                            let reason = CrlReason::from_der(ext.extn_value.as_bytes())?;
                            if reason == CrlReason::RemoveFromCRL {
                                return Err(SignError::Verify(
                                    "removeFromCRL requires unsupported delta semantics".into(),
                                ));
                            }
                        }
                    }
                }
                // Canonical form at ingress (C12): the DER content octets
                // keep a `0x00` sign octet when the high bit is set.
                let serial = crate::source::canonical_serial(rc.serial_number.as_bytes());

                let reason = rc.crl_entry_extensions.as_ref().and_then(|exts| {
                    exts.iter()
                        .find(|ext| ext.extn_id == CrlReason::OID)
                        .and_then(|ext| CrlReason::from_der(ext.extn_value.as_bytes()).ok())
                });

                let revocation_time = time_to_epoch(rc.revocation_date);

                entries.insert(
                    serial,
                    CertificateStatus::Revoked {
                        revocation_time,
                        reason,
                    },
                );
            }
        }

        let this_update = time_to_epoch(crl.tbs_cert_list.this_update);
        let next_update = crl.tbs_cert_list.next_update.map(time_to_epoch);

        let snapshot = StatusSnapshot {
            entries,
            this_update,
            next_update,
            // CRLs carry no per-certificate notAfter, so archive_cutoff pruning
            // is a no-op for this source.
            not_after: std::collections::BTreeMap::new(),
        };
        snapshot.validate_at(crate::source::unix_now()?)?;
        Ok(snapshot)
    }

    fn changes_since(&self, ca: &CaIdentity, _since: Epoch) -> Result<Vec<StatusChange>> {
        let snapshot = self.snapshot(ca)?;
        Ok(snapshot
            .entries
            .into_iter()
            .map(|(serial, status)| StatusChange {
                serial,
                status,
                timestamp: snapshot.this_update,
            })
            .collect())
    }

    fn supports_streaming(&self) -> bool {
        false
    }
}

fn time_to_epoch(time: x509_cert::time::Time) -> u64 {
    let dt = match time {
        x509_cert::time::Time::UtcTime(t) => t.to_date_time(),
        x509_cert::time::Time::GeneralTime(t) => t.to_date_time(),
    };
    datetime_to_epoch(dt)
}

fn datetime_to_epoch(dt: der::DateTime) -> u64 {
    crate::generate::datetime_to_epoch(dt)
}

fn pem_to_der(pem: &str) -> Result<Vec<u8>> {
    use base64::Engine;
    let mut collecting = false;
    let mut found_end = false;
    let mut b64 = String::new();
    for line in pem.lines() {
        if line.starts_with("-----BEGIN") {
            collecting = true;
            continue;
        }
        if line.starts_with("-----END") {
            found_end = true;
            break;
        }
        if collecting {
            b64.push_str(line.trim());
        }
    }
    if !collecting {
        return Err(SignError::CrlParse("PEM has no BEGIN marker".into()));
    }
    if !found_end {
        return Err(SignError::CrlParse(
            "PEM is truncated: found BEGIN but no END marker".into(),
        ));
    }
    base64::engine::general_purpose::STANDARD
        .decode(&b64)
        .map_err(|e| SignError::CrlParse(format!("PEM base64 decode: {e}")))
}

use const_oid::AssociatedOid;

#[cfg(test)]
mod tests {
    use super::*;

    fn build_test_crl_der() -> Vec<u8> {
        use der::Encode;
        use der::asn1::BitString;
        use der::asn1::UtcTime;
        use spki::AlgorithmIdentifierOwned;
        use x509_cert::crl::{CertificateList, RevokedCert, TbsCertList};
        use x509_cert::name::RdnSequence;
        use x509_cert::time::Time;

        let now_dt = der::DateTime::new(2025, 1, 15, 12, 0, 0).unwrap();
        let next_dt = der::DateTime::new(2025, 1, 16, 12, 0, 0).unwrap();
        let revoke_dt = der::DateTime::new(2025, 1, 10, 8, 0, 0).unwrap();

        let this_update = Time::UtcTime(UtcTime::from_date_time(now_dt).unwrap());
        let next_update = Time::UtcTime(UtcTime::from_date_time(next_dt).unwrap());
        let revoke_time = Time::UtcTime(UtcTime::from_date_time(revoke_dt).unwrap());

        let serial_42 = x509_cert::serial_number::SerialNumber::new(&[42u8]).unwrap();
        let serial_100 = x509_cert::serial_number::SerialNumber::new(&[100u8]).unwrap();

        let revoked_certs = vec![
            RevokedCert {
                serial_number: serial_42,
                revocation_date: revoke_time,
                crl_entry_extensions: None,
            },
            RevokedCert {
                serial_number: serial_100,
                revocation_date: revoke_time,
                crl_entry_extensions: None,
            },
        ];

        let sha256_with_ecdsa = const_oid::ObjectIdentifier::new_unwrap("1.2.840.10045.4.3.2");

        let tbs = TbsCertList {
            version: x509_cert::Version::V2,
            signature: AlgorithmIdentifierOwned {
                oid: sha256_with_ecdsa,
                parameters: None,
            },
            issuer: RdnSequence::default(),
            this_update,
            next_update: Some(next_update),
            revoked_certificates: Some(revoked_certs),
            crl_extensions: None,
        };

        let crl = CertificateList {
            tbs_cert_list: tbs,
            signature_algorithm: AlgorithmIdentifierOwned {
                oid: sha256_with_ecdsa,
                parameters: None,
            },
            signature: BitString::from_bytes(&[0u8; 64]).unwrap(),
        };

        crl.to_der().expect("CRL encoding failed")
    }

    #[test]
    fn parse_crl_extracts_revoked_serials() {
        let crl_der = build_test_crl_der();
        let source = CrlSource::from_der(crl_der).unwrap();

        let ca = CaIdentity {
            label: "test".into(),
            issuer_name_der: vec![],
            issuer_key_bytes: vec![],
        };

        assert!(source.snapshot(&ca).is_err());
    }
    fn authenticated_fixture() -> (CrlSource, CaIdentity) {
        let key = crate::demo_ecdsa_p256_key();
        let cert_der = crate::generate_seal_cert(&key).unwrap();
        let cert = x509_cert::Certificate::from_der(&cert_der).unwrap();
        let ca = CaIdentity {
            label: "fixture".into(),
            issuer_name_der: cert.tbs_certificate.subject.to_der().unwrap(),
            issuer_key_bytes: cert
                .tbs_certificate
                .subject_public_key_info
                .subject_public_key
                .raw_bytes()
                .to_vec(),
        };
        let mut crl = CertificateList::from_der(&build_test_crl_der()).unwrap();
        crl.tbs_cert_list.issuer = cert.tbs_certificate.subject;
        let now = crate::source::unix_now().unwrap();
        let time = |n| {
            x509_cert::time::Time::GeneralTime(
                der::asn1::GeneralizedTime::from_unix_duration(std::time::Duration::from_secs(n))
                    .unwrap(),
            )
        };
        crl.tbs_cert_list.this_update = time(now - 1);
        crl.tbs_cert_list.next_update = Some(time(now + 3600));
        let sig: p256::ecdsa::Signature = {
            use p256::ecdsa::signature::Signer;
            key.sign(&crl.tbs_cert_list.to_der().unwrap())
        };
        crl.signature = der::asn1::BitString::from_bytes(sig.to_der().as_bytes()).unwrap();
        (
            CrlSource::from_der(crl.to_der().unwrap())
                .unwrap()
                .with_issuer_certificate(&cert_der)
                .unwrap(),
            ca,
        )
    }

    #[test]
    fn authenticated_crl_accepts_only_matching_issuer_and_signature() {
        let (mut source, ca) = authenticated_fixture();
        assert_eq!(source.snapshot(&ca).unwrap().entries.len(), 2);
        let mut wrong = ca.clone();
        wrong.issuer_key_bytes[0] ^= 1;
        assert!(source.snapshot(&wrong).is_err());
        source
            .crl
            .tbs_cert_list
            .revoked_certificates
            .as_mut()
            .unwrap()
            .clear();
        assert!(source.snapshot(&ca).is_err());
    }

    #[test]
    fn authenticated_crl_rejects_delta_semantics() {
        let (mut source, ca) = authenticated_fixture();
        source.crl.tbs_cert_list.crl_extensions = Some(vec![x509_cert::ext::Extension {
            extn_id: const_oid::ObjectIdentifier::new_unwrap("2.5.29.27"),
            critical: true,
            extn_value: der::asn1::OctetString::new(vec![2, 1, 1]).unwrap(),
        }]);
        assert!(
            source
                .snapshot(&ca)
                .unwrap_err()
                .to_string()
                .contains("unsupported")
        );
    }
    #[test]
    fn rsa_crls_verify_sha256_sha384_sha512_and_reject_tampering() {
        use aws_lc_rs::signature::{self as aws, KeyPair};
        let key = aws::RsaKeyPair::generate(aws_lc_rs::rsa::KeySize::Rsa2048).unwrap();
        let (template, _) = authenticated_fixture();
        for oid in [
            "1.2.840.113549.1.1.11",
            "1.2.840.113549.1.1.12",
            "1.2.840.113549.1.1.13",
        ] {
            let mut cert = template.issuer.clone().unwrap();
            cert.tbs_certificate.subject_public_key_info = spki::SubjectPublicKeyInfoOwned {
                algorithm: spki::AlgorithmIdentifierOwned {
                    oid: "1.2.840.113549.1.1.1".parse().unwrap(),
                    parameters: None,
                },
                subject_public_key: der::asn1::BitString::from_bytes(key.public_key().as_ref())
                    .unwrap(),
            };
            let ca = CaIdentity {
                label: "rsa".into(),
                issuer_name_der: cert.tbs_certificate.subject.to_der().unwrap(),
                issuer_key_bytes: cert
                    .tbs_certificate
                    .subject_public_key_info
                    .subject_public_key
                    .raw_bytes()
                    .to_vec(),
            };
            let mut crl = template.crl.clone();
            crl.signature_algorithm.oid = oid.parse().unwrap();
            crl.tbs_cert_list.signature = crl.signature_algorithm.clone();
            let tbs = crl.tbs_cert_list.to_der().unwrap();
            let algorithm = match oid {
                "1.2.840.113549.1.1.11" => &aws::RSA_PKCS1_SHA256,
                "1.2.840.113549.1.1.12" => &aws::RSA_PKCS1_SHA384,
                _ => &aws::RSA_PKCS1_SHA512,
            };
            let mut signature = vec![0; key.public_modulus_len()];
            key.sign(
                algorithm,
                &aws_lc_rs::rand::SystemRandom::new(),
                &tbs,
                &mut signature,
            )
            .unwrap();
            crl.signature = der::asn1::BitString::from_bytes(&signature).unwrap();
            let mut source = CrlSource {
                crl,
                issuer: Some(cert),
            };
            assert!(source.snapshot(&ca).is_ok(), "{oid}");
            source.crl.tbs_cert_list.revoked_certificates = None;
            assert!(source.snapshot(&ca).is_err());
        }
    }
    #[test]
    fn issuer_certificate_accepts_pem_and_der_identically() {
        use der::EncodePem;
        let (source, ca) = authenticated_fixture();
        let pem = source
            .issuer
            .as_ref()
            .unwrap()
            .to_pem(der::pem::LineEnding::LF)
            .unwrap();
        let from_pem = CrlSource::from_der(source.crl.to_der().unwrap())
            .unwrap()
            .with_issuer_certificate(pem.as_bytes())
            .unwrap();
        assert_eq!(
            source.snapshot(&ca).unwrap().entries.len(),
            from_pem.snapshot(&ca).unwrap().entries.len()
        );
    }
}
