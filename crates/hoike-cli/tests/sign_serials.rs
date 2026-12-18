// SPDX-License-Identifier: GPL-3.0-or-later
//! C12 — one certificate serial number is one bundle entry, however it is
//! written.
//!
//! `hoike sign` merges a CRL with a `--good-serials` list. The two used to be
//! keyed by raw bytes, so a revoked serial repeated in the list with different
//! zero-padding (`0A` and `000A`, or `80` against the DER content `00 80`)
//! became two entries with one CertID. The bundle was written without
//! complaint and refused by every reader at load — for an enclave, after the
//! transfer. These tests drive the real binary and read the bundle back.

use der::{Decode, Encode};
use p256::ecdsa::{SigningKey, signature::Signer};
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

fn now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs()
}

fn key(seed: u8) -> SigningKey {
    SigningKey::from_bytes((&[seed; 32]).into()).unwrap()
}

fn certificate(subject: &SigningKey, start: u64, end: u64) -> Vec<u8> {
    let mut cert =
        x509_cert::Certificate::from_der(&hoike_sign::generate_seal_cert(subject).unwrap())
            .unwrap();
    let time = |seconds: u64| {
        x509_cert::time::Time::UtcTime(
            der::asn1::UtcTime::from_unix_duration(Duration::from_secs(seconds)).unwrap(),
        )
    };
    cert.tbs_certificate.validity = x509_cert::time::Validity {
        not_before: time(start),
        not_after: time(end),
    };
    let sig: p256::ecdsa::Signature = subject.sign(&cert.tbs_certificate.to_der().unwrap());
    cert.signature = der::asn1::BitString::from_bytes(sig.to_der().as_bytes()).unwrap();
    cert.to_der().unwrap()
}

/// A real ECDSA-signed CRL with a fresh window that revokes `serials`.
fn signed_crl(issuer_key: &SigningKey, issuer_der: &[u8], now: u64, serials: &[&[u8]]) -> Vec<u8> {
    use x509_cert::crl::{CertificateList, RevokedCert, TbsCertList};
    let cert = x509_cert::Certificate::from_der(issuer_der).unwrap();
    let time = |seconds: u64| {
        x509_cert::time::Time::GeneralTime(
            der::asn1::GeneralizedTime::from_unix_duration(Duration::from_secs(seconds)).unwrap(),
        )
    };
    let alg = spki::AlgorithmIdentifierOwned {
        oid: const_oid::ObjectIdentifier::new_unwrap("1.2.840.10045.4.3.2"),
        parameters: None,
    };
    let tbs = TbsCertList {
        version: x509_cert::Version::V2,
        signature: alg.clone(),
        issuer: cert.tbs_certificate.subject.clone(),
        this_update: time(now - 1),
        next_update: Some(time(now + 3600)),
        revoked_certificates: Some(
            serials
                .iter()
                .map(|serial| RevokedCert {
                    serial_number: x509_cert::serial_number::SerialNumber::new(serial).unwrap(),
                    revocation_date: time(now - 60),
                    crl_entry_extensions: None,
                })
                .collect(),
        ),
        crl_extensions: None,
    };
    let sig: p256::ecdsa::Signature = issuer_key.sign(&tbs.to_der().unwrap());
    CertificateList {
        tbs_cert_list: tbs,
        signature_algorithm: alg,
        signature: der::asn1::BitString::from_bytes(sig.to_der().as_bytes()).unwrap(),
    }
    .to_der()
    .unwrap()
}

struct Fixture {
    dir: tempfile::TempDir,
    crl: PathBuf,
    issuer: PathBuf,
    output: PathBuf,
}

impl Fixture {
    /// A CRL revoking `0A` and `80`. The second has its high bit set, so its
    /// DER encoding is `00 80`.
    fn new() -> Self {
        let dir = tempfile::tempdir().unwrap();
        let now = now();
        let issuer_key = key(0x21);
        let issuer_der = certificate(&issuer_key, now - 60, now + 86400);
        let issuer = dir.path().join("issuer.der");
        std::fs::write(&issuer, &issuer_der).unwrap();
        let crl = dir.path().join("test.crl");
        std::fs::write(
            &crl,
            signed_crl(&issuer_key, &issuer_der, now, &[&[0x0A], &[0x80]]),
        )
        .unwrap();
        let output = dir.path().join("out.ahu");
        Self {
            dir,
            crl,
            issuer,
            output,
        }
    }

    fn good_list(&self, text: &str) -> PathBuf {
        let path = self.dir.path().join("good.txt");
        std::fs::write(&path, text).unwrap();
        path
    }

    fn sign(&self, good: &Path, compat: &str) -> Output {
        Command::new(env!("CARGO_BIN_EXE_hoike"))
            .arg("sign")
            .arg("--ca")
            .arg("test")
            .arg("--crl")
            .arg(&self.crl)
            .arg("--issuer")
            .arg(&self.issuer)
            .arg("--output")
            .arg(&self.output)
            .arg("--demo-key")
            .arg("--certid-compat")
            .arg(compat)
            .arg("--good-serials")
            .arg(good)
            .env_remove("RUST_LOG")
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .output()
            .expect("failed to run hoike sign")
    }
}

fn stderr(output: &Output) -> String {
    String::from_utf8_lossy(&output.stderr).into_owned()
}

/// Every (serial, revoked?) the bundle answers for, read back through the
/// reference reader — which refuses a duplicate entry key.
fn statuses(bundle_path: &Path) -> Vec<(Vec<u8>, bool)> {
    let bundle = ahu::Bundle::from_file(bundle_path).expect("the reader must accept the bundle");
    ahu::index::validate_sort_order(&bundle.index).expect("no duplicate entry key");
    let mut seen = std::collections::BTreeMap::new();
    for record in &bundle.index {
        let response = x509_ocsp::OcspResponse::from_der(bundle.entry_bytes(record).unwrap())
            .expect("entry is an OCSP response");
        let basic = x509_ocsp::BasicOcspResponse::from_der(
            response.response_bytes.unwrap().response.as_bytes(),
        )
        .unwrap();
        for single in basic.tbs_response_data.responses {
            let revoked = matches!(single.cert_status, x509_ocsp::CertStatus::Revoked(_));
            let serial = single.cert_id.serial_number.as_bytes().to_vec();
            let serial = hoike_sign::source::canonical_serial(&serial);
            if let Some(previous) = seen.insert(serial.clone(), revoked) {
                assert_eq!(previous, revoked, "serial {serial:02X?} has two statuses");
            }
        }
    }
    seen.into_iter().collect()
}

#[test]
fn a_revoked_serial_repeated_with_padding_is_one_revoked_entry() {
    for compat in ["sha256", "dual"] {
        let f = Fixture::new();
        // `000A` and `0x80` are the CRL's `0A` and `00 80` written another
        // way; `0B` and `b` are one good serial; `01:02` is a third.
        let good = f.good_list("# issued\n000A\n0x80\n0B\nb\n01:02\n\n");
        let output = f.sign(&good, compat);
        assert!(output.status.success(), "{compat}: {}", stderr(&output));
        assert!(
            stderr(&output).contains("2 serial(s)")
                && stderr(&output).contains("revoked in the CRL"),
            "{compat}: the overlap must be reported: {}",
            stderr(&output)
        );

        assert_eq!(
            statuses(&f.output),
            vec![
                (vec![0x01, 0x02], false),
                (vec![0x0A], true),
                (vec![0x0B], false),
                (vec![0x80], true),
            ],
            "{compat}"
        );
        let bundle = ahu::Bundle::from_file(&f.output).unwrap();
        let per_serial = if compat == "dual" { 2 } else { 1 };
        assert_eq!(bundle.index.len(), 4 * per_serial, "{compat}");
    }
}

#[test]
fn an_unreadable_good_serial_is_an_error_naming_the_line() {
    for (list, line, why) in [
        ("0B\nnot-hex\n", 2, "not a hexadecimal digit"),
        ("0B\n\n# c\n0x\n", 4, "no hexadecimal digits"),
        (
            "0102030405060708090A0B0C0D0E0F101112131415\n",
            1,
            "longer than the 20",
        ),
    ] {
        let f = Fixture::new();
        let good = f.good_list(list);
        let output = f.sign(&good, "sha256");
        let err = stderr(&output);
        assert!(!output.status.success(), "{list:?} was accepted");
        assert!(err.contains(&format!("line {line}")), "{list:?}: {err}");
        assert!(err.contains(why), "{list:?}: {err}");
        assert!(!f.output.exists(), "{list:?}: nothing may be written");
    }
}
