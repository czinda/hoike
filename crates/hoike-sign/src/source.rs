use std::collections::BTreeMap;
use x509_cert::ext::pkix::CrlReason;

use crate::error::Result;

pub type Epoch = u64;
pub type SerialBytes = Vec<u8>;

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
