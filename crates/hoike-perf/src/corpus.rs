//! The request corpus: pre-encoded OCSP requests, so the load driver spends
//! its time sending, not encoding.
//!
//! File format: the magic line, then records of `kind` (one octet: 0 = the
//! serial is in the bundle, 1 = it is not), a big-endian `u16` length and
//! the DER `OCSPRequest`.

use std::io::{Read, Write};
use std::path::Path;

use const_oid::ObjectIdentifier;
use der::Encode;
use der::asn1::{Null, OctetString};
use spki::AlgorithmIdentifierOwned;
use x509_cert::serial_number::SerialNumber;
use x509_ocsp::{CertId, OcspRequest, Request, TbsRequest, Version};

const MAGIC: &[u8] = b"hoike-perf corpus 1\n";

/// The digest a CertID is built with.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CertIdDigest {
    Sha256,
    Sha1,
}

impl CertIdDigest {
    fn oid(self) -> ObjectIdentifier {
        match self {
            CertIdDigest::Sha256 => ObjectIdentifier::new_unwrap("2.16.840.1.101.3.4.2.1"),
            CertIdDigest::Sha1 => ObjectIdentifier::new_unwrap("1.3.14.3.2.26"),
        }
    }
}

/// Encode a one-CertID, unsigned, nonce-free OCSP request.
///
/// The digest parameters are an explicit NULL — the encoding bundles store —
/// so a hit is found on the primary lookup, not the alternate-encoding one.
pub fn encode_request(
    digest: CertIdDigest,
    issuer_name_hash: &[u8],
    issuer_key_hash: &[u8],
    serial: &[u8],
) -> Result<Vec<u8>, String> {
    let cert_id = CertId {
        hash_algorithm: AlgorithmIdentifierOwned {
            oid: digest.oid(),
            parameters: Some(Null.into()),
        },
        issuer_name_hash: OctetString::new(issuer_name_hash.to_vec()).map_err(|e| e.to_string())?,
        issuer_key_hash: OctetString::new(issuer_key_hash.to_vec()).map_err(|e| e.to_string())?,
        serial_number: SerialNumber::new(serial).map_err(|e| e.to_string())?,
    };
    let request = OcspRequest {
        tbs_request: TbsRequest {
            version: Version::V1,
            requestor_name: None,
            request_list: vec![Request {
                req_cert: cert_id,
                single_request_extensions: None,
            }],
            request_extensions: None,
        },
        optional_signature: None,
    };
    request.to_der().map_err(|e| e.to_string())
}

/// Requests split by whether the bundle holds an answer.
#[derive(Default)]
pub struct Corpus {
    pub hits: Vec<Vec<u8>>,
    pub misses: Vec<Vec<u8>>,
}

impl Corpus {
    pub fn write(&self, path: &Path) -> Result<(), String> {
        let file = std::fs::File::create(path).map_err(|e| format!("{}: {e}", path.display()))?;
        let mut out = std::io::BufWriter::new(file);
        let io = |e: std::io::Error| format!("{}: {e}", path.display());
        out.write_all(MAGIC).map_err(io)?;
        for (kind, requests) in [(0u8, &self.hits), (1u8, &self.misses)] {
            for request in requests {
                let len = u16::try_from(request.len())
                    .map_err(|_| "request longer than 65535 octets".to_string())?;
                out.write_all(&[kind]).map_err(io)?;
                out.write_all(&len.to_be_bytes()).map_err(io)?;
                out.write_all(request).map_err(io)?;
            }
        }
        out.flush().map_err(io)
    }

    pub fn read(path: &Path) -> Result<Corpus, String> {
        let mut bytes = Vec::new();
        std::fs::File::open(path)
            .and_then(|mut f| f.read_to_end(&mut bytes))
            .map_err(|e| format!("{}: {e}", path.display()))?;
        let mut rest = bytes
            .strip_prefix(MAGIC)
            .ok_or_else(|| format!("{}: not a hoike-perf corpus", path.display()))?;
        let mut corpus = Corpus::default();
        let truncated = || format!("{}: truncated record", path.display());
        while !rest.is_empty() {
            let (header, tail) = rest.split_at_checked(3).ok_or_else(truncated)?;
            let len = usize::from(u16::from_be_bytes([header[1], header[2]]));
            let (request, tail) = tail.split_at_checked(len).ok_or_else(truncated)?;
            match header[0] {
                0 => corpus.hits.push(request.to_vec()),
                1 => corpus.misses.push(request.to_vec()),
                other => return Err(format!("{}: unknown record kind {other}", path.display())),
            }
            rest = tail;
        }
        Ok(corpus)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use der::Decode;

    #[test]
    fn corpus_round_trips_and_requests_decode() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("corpus");
        let request =
            encode_request(CertIdDigest::Sha256, &[1; 32], &[2; 32], &[0x12, 0x34]).unwrap();
        let decoded = OcspRequest::from_der(&request).unwrap();
        assert_eq!(decoded.tbs_request.request_list.len(), 1);
        let corpus = Corpus {
            hits: vec![request.clone(), request.clone()],
            misses: vec![request.clone()],
        };
        corpus.write(&path).unwrap();
        let back = Corpus::read(&path).unwrap();
        assert_eq!(back.hits.len(), 2);
        assert_eq!(back.misses, vec![request]);
    }
}
