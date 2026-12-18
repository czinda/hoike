use std::collections::BTreeMap;
use x509_cert::ext::pkix::CrlReason;

use crate::error::Result;

pub type Epoch = u64;
pub type SerialBytes = Vec<u8>;

/// RFC 5280 §4.1.2.2: a conforming serial number is at most 20 octets.
pub const MAX_SERIAL_OCTETS: usize = 20;

/// The one byte form of a certificate serial number: big-endian magnitude
/// with no leading zero octets, and a single `0x00` for zero.
///
/// Every ingress into a [`StatusSnapshot`] goes through this. Two spellings
/// of one number — `0A` and `000A`, or `80` and the DER content `00 80` with
/// its sign octet — are otherwise two map keys that encode to the same DER
/// `INTEGER`, the same CertID and the same entry key (C12). It is the form
/// the issuance mirror stores.
pub fn canonical_serial(bytes: &[u8]) -> SerialBytes {
    let first_nonzero = bytes.iter().position(|b| *b != 0);
    match first_nonzero {
        Some(start) => bytes[start..].to_vec(),
        None => vec![0],
    }
}

/// Parse one operator-written serial number in hexadecimal, as
/// `openssl x509 -noout -serial` prints it, into its canonical bytes.
///
/// Accepts an optional `0x`/`0X` prefix, either letter case, `:` separators
/// between octets and an odd number of digits (`A` is `0A`). Refuses an
/// empty value, anything that is not hexadecimal and a number longer than
/// 20 octets. A refusal is an error for the caller, never a skipped line:
/// a silently dropped good serial is a certificate that answers
/// `unauthorized`.
pub fn parse_hex_serial(text: &str) -> std::result::Result<SerialBytes, String> {
    let trimmed = text.trim();
    let digits = trimmed
        .strip_prefix("0x")
        .or_else(|| trimmed.strip_prefix("0X"))
        .unwrap_or(trimmed);
    let mut digits: String = digits.chars().filter(|c| *c != ':').collect();
    if digits.is_empty() {
        return Err("no hexadecimal digits".into());
    }
    if let Some(bad) = digits.chars().find(|c| !c.is_ascii_hexdigit()) {
        return Err(format!("'{bad}' is not a hexadecimal digit"));
    }
    if digits.len() % 2 == 1 {
        digits.insert(0, '0');
    }
    let bytes = hex::decode(&digits).map_err(|e| e.to_string())?;
    let serial = canonical_serial(&bytes);
    if serial.len() > MAX_SERIAL_OCTETS {
        return Err(format!(
            "{} octets, longer than the {MAX_SERIAL_OCTETS} RFC 5280 allows",
            serial.len()
        ));
    }
    Ok(serial)
}

#[derive(Debug, Clone)]
pub enum CertificateStatus {
    Good,
    Revoked {
        revocation_time: u64,
        reason: Option<CrlReason>,
    },
}

#[derive(Debug, Clone, Default)]
pub struct StatusSnapshot {
    pub entries: BTreeMap<SerialBytes, CertificateStatus>,
    pub this_update: u64,
    pub next_update: Option<u64>,
    /// Optional per-serial certificate expiry (`notAfter`, seconds since epoch).
    /// Only sources that carry certificate validity — the 389 DS syncrepl
    /// source — populate this; CRL sources leave it empty. Consumed by
    /// `archive_cutoff_secs` pruning, which never drops a serial absent here.
    pub not_after: BTreeMap<SerialBytes, u64>,
}

#[derive(Debug, Clone)]
pub struct StatusChange {
    pub serial: SerialBytes,
    pub status: CertificateStatus,
    pub timestamp: u64,
}

#[derive(Debug, Clone)]
pub struct CaIdentity {
    pub label: String,
    pub issuer_name_der: Vec<u8>,
    pub issuer_key_bytes: Vec<u8>,
}

/// The completeness proof a source can offer for its most recently synced
/// scope. Delete visibility is a property of the feed, so the proof says
/// not just *whether* a full snapshot was established but whether the
/// source can still see deletions.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CompletenessProof {
    /// A full positive snapshot is proven and the feed sees deletions:
    /// the source may back an `authoritative-complete` manifest.
    Authoritative,
    /// No complete snapshot is proven. A CA configured
    /// `authoritative-complete` must refuse to sign.
    Partial,
    /// A complete snapshot was proven, but the feed cannot see deletions
    /// and the delete view is older than the configured reconciliation
    /// bound. Signing downgrades the generation to the existing `partial`
    /// value rather than claiming completeness.
    StaleReconcile {
        /// The configured full-poll reconciliation bound, in seconds.
        bound_secs: u64,
        /// The age of the delete view, in seconds.
        age_secs: u64,
    },
}

pub trait RevocationSource: Send + Sync {
    fn snapshot(&self, ca: &CaIdentity) -> Result<StatusSnapshot>;
    fn changes_since(&self, ca: &CaIdentity, since: Epoch) -> Result<Vec<StatusChange>>;
    fn supports_streaming(&self) -> bool;
    /// Completeness proof for the most recently synced scope. Sources that
    /// cannot prove completeness (CRLs, fresh states, store failures) keep
    /// the `Partial` default — fail closed.
    fn completeness(&self) -> CompletenessProof {
        CompletenessProof::Partial
    }
}

impl StatusSnapshot {
    /// Validate source evidence at a supplied clock instant, returning its hard expiry.
    pub fn validate_at(&self, now: u64) -> Result<u64> {
        let end = self
            .next_update
            .ok_or_else(|| crate::error::SignError::Config("source has no nextUpdate".into()))?;
        if self.this_update > now || end <= now || end <= self.this_update {
            return Err(crate::error::SignError::Config(
                "source validity is expired, future-dated or inconsistent".into(),
            ));
        }
        Ok(end)
    }
}

pub fn unix_now() -> Result<u64> {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|v| v.as_secs())
        .map_err(|_| crate::error::SignError::Config("clock is before Unix epoch".into()))
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn freshness_boundaries() {
        let mut s = StatusSnapshot {
            entries: BTreeMap::new(),
            this_update: 10,
            next_update: Some(20),
            ..Default::default()
        };
        assert_eq!(s.validate_at(10).unwrap(), 20);
        assert!(s.validate_at(9).is_err());
        assert!(s.validate_at(20).is_err());
        s.next_update = None;
        assert!(s.validate_at(11).is_err());
    }
}

#[cfg(test)]
mod serial_tests {
    use super::*;

    #[test]
    fn canonical_serial_strips_leading_zeros_and_keeps_zero() {
        assert_eq!(canonical_serial(&[0x0A]), vec![0x0A]);
        assert_eq!(canonical_serial(&[0x00, 0x0A]), vec![0x0A]);
        assert_eq!(canonical_serial(&[0x00, 0x00, 0x80]), vec![0x80]);
        assert_eq!(canonical_serial(&[0x00, 0x80, 0x00]), vec![0x80, 0x00]);
        assert_eq!(canonical_serial(&[0x00]), vec![0x00]);
        assert_eq!(canonical_serial(&[0x00, 0x00]), vec![0x00]);
        assert_eq!(canonical_serial(&[]), vec![0x00]);
    }

    #[test]
    fn hex_serials_parse_to_the_canonical_form() {
        for (text, expected) in [
            ("0A", vec![0x0A]),
            ("0a", vec![0x0A]),
            ("000A", vec![0x0A]),
            ("A", vec![0x0A]),
            ("0x0A", vec![0x0A]),
            ("0XA", vec![0x0A]),
            (" 80 ", vec![0x80]),
            ("0080", vec![0x80]),
            ("01:02:0A", vec![0x01, 0x02, 0x0A]),
            ("100", vec![0x01, 0x00]),
            ("0", vec![0x00]),
            ("0000", vec![0x00]),
        ] {
            assert_eq!(parse_hex_serial(text).unwrap(), expected, "{text:?}");
        }
    }

    #[test]
    fn hex_serials_refuse_what_is_not_a_serial() {
        for bad in ["", "  ", "0x", "zz", "0A 0B", "-1", "0A,", "0x0x0A"] {
            assert!(parse_hex_serial(bad).is_err(), "{bad:?} was accepted");
        }
        // 20 octets is the RFC 5280 limit; leading zeros do not count.
        let twenty = "FF".repeat(20);
        assert_eq!(parse_hex_serial(&twenty).unwrap().len(), 20);
        assert_eq!(parse_hex_serial(&format!("00{twenty}")).unwrap().len(), 20);
        let err = parse_hex_serial(&format!("01{twenty}")).unwrap_err();
        assert!(err.contains("21 octets"), "{err}");
    }
}
