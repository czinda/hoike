//! RFC 4533 Content Synchronization (syncrepl) source adapter for 389 DS.
//!
//! Connects to Dogtag PKI's 389 Directory Server backend and synchronizes
//! the certificate repository via LDAP feeds — [`FeedKind`] selects the
//! feed: syncrepl (the original path, cookie-resumed), the retro
//! changelog (`cn=changelog`, changenumber-resumed, the only incremental
//! feed that sees deletes), `modifyTimestamp` searches, or full polls.
//! This module's syncrepl description below is the original; the changelog
//! feed applies the same mirror discipline with gap detection over the
//! directory-global changenumber stream (a trimmed or non-contiguous
//! history forces a full-poll reconciliation, never a silent skip). The
//! first call performs a full **refresh** (one-time enumeration of every
//! `certificateRecord`). Subsequent calls send the stored **sync cookie**
//! so the directory returns only entries that changed — making
//! steady-state cost proportional to issuance and revocation rate, not
//! population size.
//!
//! Issued-serial state and feed position persist in the SQL issuance mirror
//! ([`crate::mirror::Store`]): each exchange stages its effect off the wire
//! and applies it through the store only after the directory exchange
//! succeeds, so a failed exchange leaves the mirror untouched. The apply
//! itself is a short sequence of store transactions, not one atomic write:
//! a rebuild (a cookie-less initial refresh) degrades its feed position
//! *before* clearing the population, so a rebuild interrupted by a local
//! store failure or process kill restarts cookie-less on the next sync
//! instead of resuming a delta onto a wiped population. A legacy JSON
//! checkpoint is imported once, on first open of a binding with no mirror
//! meta. Legacy cookie-only state is ignored; only syncRefreshRequired
//! triggers a full retry.
//!
//! # 389 DS certificate repository schema
//!
//! Each certificate issued by a Dogtag CA is stored as an LDAP entry under
//! `ou=certificateRepository,ou=ca,o=<instance>-CA` with object class
//! `certificateRecord`.  Relevant attributes:
//!
//! | Attribute         | Example                     | Meaning                   |
//! |-------------------|-----------------------------|---------------------------|
//! | `cn`              | `42`                        | Serial (decimal string)   |
//! | `serialno`        | `0242`                      | Length, then the decimal  |
//! | `certStatus`      | `VALID` / `REVOKED`         | Current status            |
//! | `revokedOn`       | `20261030173328Z`           | Revocation date           |
//! | `revInfo`         | `20261030173328Z;CRLReasonExtension=1` | Date and reason |
//! | `notAfter`        | `20271030173328Z`           | Expiry                    |
//!
//! These are the forms Dogtag's record mappers write (`DateMapper`,
//! `RevocationInfoMapper`, `BigIntegerMapper`). The serial is read from
//! `cn` (a decimal, or hex with `0x`); `serialno` is the fallback for a
//! record whose `cn` is not a serial, and is read in Dogtag's
//! length-prefixed form or as `0x` hex, never as a plain decimal.
//!
//! # Sync protocol controls (RFC 4533)
//!
//! | OID                          | Name              | Direction |
//! |------------------------------|-------------------|-----------|
//! | `1.3.6.1.4.1.4203.1.9.1.1`  | Sync Request      | → server  |
//! | `1.3.6.1.4.1.4203.1.9.1.2`  | Sync State         | ← server  |
//! | `1.3.6.1.4.1.4203.1.9.1.3`  | Sync Done          | ← server  |

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use ldap3::{LdapConn, LdapConnSettings, LdapResult, Scope, SearchEntry, SearchOptions};

use x509_cert::ext::pkix::CrlReason;

use crate::error::{Result, SignError};
use crate::mirror::{MirrorMeta, MirrorRow, MirrorStatus, Store};
use crate::source::{
    CaIdentity, CertificateStatus, CompletenessProof, Epoch, RevocationSource, SerialBytes,
    StatusChange, StatusSnapshot,
};

// ── Sync Request Control (RFC 4533 §2.2) ────────────────────────────────

const SYNC_REQUEST_OID: &str = "1.3.6.1.4.1.4203.1.9.1.1";
const _SYNC_STATE_OID: &str = "1.3.6.1.4.1.4203.1.9.1.2";
const SYNC_DONE_OID: &str = "1.3.6.1.4.1.4203.1.9.1.3";

/// Encode through ldap3's RFC 4533 control implementation.
fn encode_sync_request(_mode: u8, cookie: Option<&[u8]>) -> Vec<u8> {
    let control: ldap3::controls::RawControl = ldap3::controls::SyncRequest {
        mode: ldap3::controls::RefreshMode::RefreshOnly,
        cookie: cookie.map(<[u8]>::to_vec),
        reload_hint: false,
    }
    .into();
    control.val.expect("SyncRequest always encodes a value")
}

/// Which change feed populates a source's issuance mirror.
///
/// Defaults to [`FeedKind::Changelog`] when configuration omits `feed`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FeedKind {
    /// 389 DS retro changelog (`cn=changelog`) — incremental, sees deletes.
    /// Gap detection (trimmed history) falls back to a full-poll
    /// reconciliation for that sync, never a silent skip.
    Changelog,
    /// `(modifyTimestamp>=cursor - overlap)` search — incremental, cannot
    /// see deletes, nor a change that arrives more than the overlap after
    /// its stamp; both are bounded by `reconcile_secs` full-poll
    /// reconciliations.
    Timestamp,
    /// RFC 4533 Content Synchronization — the retained primary path for
    /// RFC 4533-capable directories.
    Syncrepl,
    /// Full enumeration every sync — the 389 DS fallback.
    Fullpoll,
}

impl FeedKind {
    /// Resolve the configured feed string; `None` means the default.
    pub fn from_config(feed: Option<&str>) -> Result<Self> {
        match feed {
            None | Some("changelog") => Ok(Self::Changelog),
            Some("timestamp") => Ok(Self::Timestamp),
            Some("syncrepl") => Ok(Self::Syncrepl),
            Some("fullpoll") => Ok(Self::Fullpoll),
            Some(other) => Err(SignError::Config(format!(
                "unknown dogtag-sync feed {other:?} \
                 (expected changelog|timestamp|syncrepl|fullpoll)"
            ))),
        }
    }
}

#[derive(Debug, Clone)]
pub struct DogtagSyncConfig {
    /// LDAP URL, e.g. `ldap://ds-iot.cert-lab.local:3389`
    pub ldap_url: String,
    /// Search base, e.g. `ou=certificateRepository,ou=ca,o=pki-iot-ca-CA`
    pub base_dn: String,
    /// Bind DN, e.g. `cn=Directory Manager`
    pub bind_dn: String,
    /// Bind password (resolved from env or config)
    pub bind_password: String,
    /// Legacy JSON checkpoint path — discovery source for the one-time
    /// migration into the mirror only. Steady-state persistence lives in
    /// the SQL mirror.
    pub cookie_path: PathBuf,
    /// LDAP filter for certificate records
    pub filter: String,
    /// Transport security: `"ldaps"`, `"starttls"`, or `"none"` (FTP_ITC.1).
    pub tls: String,
    /// Optional PEM CA bundle to validate the directory server certificate.
    pub ca_cert: Option<PathBuf>,
    /// Which change feed populates the mirror.
    pub feed: FeedKind,
    /// Full-poll reconciliation interval in seconds — the backstop bounding
    /// how stale the delete view can be for feeds that cannot see deletes.
    pub reconcile_secs: Option<u64>,
    /// Issuance mirror backend: `"sqlite"`, `"postgres"`, or `"mariadb"`.
    pub mirror_backend: String,
    /// Resolved mirror DSN for non-sqlite backends (from `mirror_dsn_env`);
    /// sqlite keeps its database under `storage.state_db`.
    pub mirror_dsn: Option<String>,
}

impl DogtagSyncConfig {
    /// Attributes to request from 389 DS.
    fn attrs() -> Vec<&'static str> {
        vec![
            "cn",
            "serialno",
            "certStatus",
            "revokedOn",
            "revInfo",
            "revReason",
            "notAfter",
        ]
    }
}

/// How long connecting to the directory may take.
const LDAP_CONNECT_TIMEOUT: Duration = Duration::from_secs(30);

/// How long one step of an exchange with the directory may take: the bind,
/// and each wait for the next entry or the result of a search. It bounds
/// silence, not the exchange: a refresh of any size passes as long as the
/// directory keeps sending. Without it a directory that accepts the
/// connection and stops answering held the sync, and with it the signer's
/// passes for that CA, for as long as the process lived.
const LDAP_OP_TIMEOUT: Duration = Duration::from_secs(if cfg!(test) { 2 } else { 300 });

/// Open an `LdapConn` honoring the configured transport security (FTP_ITC.1).
///
/// - `"starttls"` sets `set_starttls(true)` so TLS is negotiated *before* the
///   bind — the bind password never crosses in cleartext.
/// - `"ldaps"` relies on an `ldaps://` URL scheme for implicit TLS.
/// - `"none"` (default) is plaintext, retained for backward compatibility.
///
/// When `ca_cert` is set, the directory server certificate is validated against
/// exactly that PEM anchor (via a rustls `ClientConfig` on the aws-lc-rs
/// provider); otherwise the platform trust store is used.
fn connect(ldap_url: &str, tls: &str, ca_cert: Option<&Path>) -> Result<LdapConn> {
    // Covers the TCP connection, StartTLS and the TLS handshake.
    let mut settings = LdapConnSettings::new().set_conn_timeout(LDAP_CONNECT_TIMEOUT);

    match tls {
        "starttls" => settings = settings.set_starttls(true),
        "ldaps" => {
            if !ldap_url.starts_with("ldaps://") {
                return Err(SignError::Config(format!(
                    "dogtag-sync tls=\"ldaps\" requires an ldaps:// URL, got {ldap_url}"
                )));
            }
        }
        "none" => {}
        other => {
            return Err(SignError::Config(format!(
                "dogtag-sync: invalid tls mode {other:?} (expected ldaps|starttls|none)"
            )));
        }
    }

    if let Some(ca_path) = ca_cert {
        settings = settings.set_config(Arc::new(client_config_with_ca(ca_path)?));
    }

    LdapConn::with_settings(settings, ldap_url)
        .map_err(|e| SignError::Config(format!("LDAP connect {ldap_url}: {e}")))
}

/// Build a rustls `ClientConfig` that trusts only the certificates in `ca_path`.
///
/// Pinned to the aws-lc-rs provider explicitly so it is independent of whatever
/// process-default provider other components installed.
fn client_config_with_ca(ca_path: &Path) -> Result<rustls::ClientConfig> {
    use rustls::pki_types::pem::PemObject;
    let file = std::fs::File::open(ca_path)
        .map_err(|e| SignError::Config(format!("opening LDAP CA {}: {e}", ca_path.display())))?;
    let mut reader = std::io::BufReader::new(file);
    let mut roots = rustls::RootCertStore::empty();
    let mut added = 0usize;
    for cert in rustls::pki_types::CertificateDer::pem_reader_iter(&mut reader) {
        let cert = cert.map_err(|e| {
            SignError::Config(format!("parsing LDAP CA {}: {e}", ca_path.display()))
        })?;
        roots
            .add(cert)
            .map_err(|e| SignError::Config(format!("adding LDAP CA anchor: {e}")))?;
        added += 1;
    }
    if added == 0 {
        return Err(SignError::Config(format!(
            "no certificates found in LDAP CA {}",
            ca_path.display()
        )));
    }

    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let config = rustls::ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .map_err(|e| SignError::Config(format!("LDAP TLS protocol setup: {e}")))?
        .with_root_certificates(roots)
        .with_no_client_auth();
    Ok(config)
}

// ── Source adapter ───────────────────────────────────────────────────────

/// The retired JSON checkpoint format, read for one-time migration into
/// the mirror. Kept verbatim (field-for-field) so files written by earlier
/// releases deserialize; see [`load_legacy_checkpoint`].
#[derive(Clone, serde::Serialize, serde::Deserialize)]
struct Checkpoint {
    version: u32,
    binding: String,
    cookie: Option<Vec<u8>>,
    /// Keyed by directory entryUUID for syncrepl-produced checkpoints, by
    /// serial-hex for full-poll-produced ones — see
    /// [`import_legacy_checkpoint`].
    records: BTreeMap<String, StoredRecord>,
    complete: bool,
}
#[derive(Clone, serde::Serialize, serde::Deserialize, Debug, PartialEq)]
struct StoredRecord {
    serial: Vec<u8>,
    revoked: Option<(u64, Option<u32>)>,
    #[serde(default)]
    excluded: bool,
    /// Certificate `notAfter` as a Unix timestamp, when the directory supplies it.
    /// Feeds `archive_cutoff_secs` pruning; `None` leaves the entry un-prunable.
    #[serde(default)]
    not_after: Option<u64>,
}
impl StoredRecord {
    /// One mirror row for this record. `changed_at` is stamped by the
    /// caller (sync or import time); the store's value-diffing upserts keep
    /// identical rows from adopting it.
    fn to_row(&self, entry_uuid: Option<String>, changed_at: u64) -> MirrorRow {
        let status = match (self.excluded, self.revoked) {
            (true, _) => MirrorStatus::Excluded,
            (false, None) => MirrorStatus::Good,
            (false, Some((revoked_on, rev_reason))) => MirrorStatus::Revoked {
                revoked_on,
                rev_reason,
            },
        };
        MirrorRow {
            serial: self.serial.clone(),
            entry_uuid,
            status,
            not_after: self.not_after,
            changed_at,
        }
    }
}

// ── Mirror cursor encoding ───────────────────────────────────────────────

/// Encode a binary RFC 4533 sync cookie as a [`MirrorMeta`] cursor string.
/// Sync cookies are opaque octet strings, so they are hex-encoded under a
/// self-describing prefix; the changelog feed's cursors are plain
/// changenumbers and must never be confused with one.
fn encode_cursor(cookie: &[u8]) -> String {
    format!("syncrepl:{}", hex::encode(cookie))
}

/// Decode a syncrepl cursor produced by [`encode_cursor`]; any other cursor
/// (or corrupt hex) yields `None`.
fn decode_cursor(cursor: &str) -> Option<Vec<u8>> {
    hex::decode(cursor.strip_prefix("syncrepl:")?).ok()
}

/// The error that makes [`DogtagSyncSource::run_syncrepl`] start again from
/// an initial refresh: the server refused the cookie (result code 4096), or
/// the exchange could not be applied as an increment.
const SYNC_REFRESH_REQUIRED: &str = "syncRefreshRequired";

/// One syncrepl exchange's staged effect on the mirror.
///
/// Entries accumulate in stream order and touch the store only in
/// [`SyncBatch::apply`] — after the LDAP exchange has completed — so a
/// failed or malformed exchange leaves the mirror untouched. The apply is a
/// short sequence of store transactions rather than a single atomic write;
/// see [`SyncBatch::apply`] for how an interrupted rebuild stays
/// recoverable.
struct SyncBatch {
    /// Timestamp stamped on upserted rows this exchange.
    changed_at: u64,
    /// Latest sync cookie seen on the wire.
    cookie: Option<Vec<u8>>,
    /// The exchange started cookie-less: an initial refresh that must
    /// rebuild the population from scratch (the in-memory reducer cleared
    /// its staged records up front; `apply` clears the binding first —
    /// staged, so still only on success).
    rebuild: bool,
    /// State transitions, in stream order.
    ops: Vec<SyncOp>,
    /// UUIDs the server marked Present (the refreshPresent variant).
    present: BTreeSet<String>,
    /// SyncDone's refreshDeletes flag: when true, deletions were explicit
    /// and no present-pruning runs.
    refresh_deletes: bool,
    /// The server named entries that are still present: a Present state, a
    /// present syncIdSet or a refreshPresent message. RFC 4533's present
    /// phase is the only thing that justifies pruning by absence.
    present_phase: bool,
    /// An incremental exchange from a 389 DS that carried changes and
    /// explicit deletions only (see [`DogtagSyncSource::do_sync`]): entries
    /// the server did not mention are unchanged, not deleted.
    changes_only: bool,
    /// Tests only: abort the apply immediately after the rebuild's
    /// population clear — the crash window between the clear and the final
    /// meta write — so the degraded-position ordering can be pinned.
    #[cfg(test)]
    interrupt_after_clear: bool,
}

enum SyncOp {
    Upsert(MirrorRow),
    Delete(String),
}

impl SyncBatch {
    fn new(changed_at: u64) -> Self {
        Self {
            changed_at,
            cookie: None,
            rebuild: false,
            ops: Vec::new(),
            present: BTreeSet::new(),
            refresh_deletes: false,
            present_phase: false,
            changes_only: false,
            #[cfg(test)]
            interrupt_after_clear: false,
        }
    }

    /// Stage one RFC 4533 sync state transition (what the in-memory
    /// `Checkpoint::apply_entry` reducer used to apply directly).
    fn apply_entry(
        &mut self,
        state: ldap3::controls::SyncState,
        record: Option<StoredRecord>,
    ) -> Result<()> {
        use ldap3::controls::EntryState;
        if state.entry_uuid.len() != 16 {
            return Err(SignError::Config("invalid sync UUID".into()));
        }
        let id = hex::encode(state.entry_uuid);
        if state.cookie.is_some() {
            self.cookie = state.cookie;
        }
        match state.state {
            EntryState::Delete => self.ops.push(SyncOp::Delete(id)),
            EntryState::Present => {
                // The in-memory reducer errored on a Present UUID absent
                // from the checkpoint; against the store a Present for an
                // unknown UUID is a no-op (there is no row to retain), so
                // that defensive error is dropped.
                self.present.insert(id);
                self.present_phase = true;
            }
            EntryState::Add | EntryState::Modify => {
                let record = record
                    .ok_or_else(|| SignError::Config("sync update has no parsed record".into()))?;
                self.present.insert(id.clone());
                self.ops
                    .push(SyncOp::Upsert(record.to_row(Some(id), self.changed_at)));
            }
        }
        Ok(())
    }

    /// Record the SyncDone control's cookie and refreshDeletes flag.
    fn finish(&mut self, cookie: Option<Vec<u8>>, refresh_deletes: bool) {
        if cookie.is_some() {
            self.cookie = cookie;
        }
        self.refresh_deletes = refresh_deletes;
    }

    /// Decide what the entries this exchange did not mention mean, once the
    /// SyncDone control is in.
    ///
    /// RFC 4533 reads "refreshDeletes FALSE" as: a present phase ran, so
    /// delete whatever was not named present. 389 DS does not work that
    /// way. On an incremental refresh it sends the changed entries and a
    /// syncIdSet of deleted ones, names nothing as present, and still ends
    /// with refreshDeletes FALSE. Taking that literally deletes every
    /// unchanged certificate, the revoked ones with them.
    ///
    /// So absence prunes only when the server named something present. An
    /// incremental exchange that named nothing is applied as changes only
    /// when the server is a 389 DS. From any other server it is not applied
    /// at all: the RFC reading would be "everything else is gone", and that
    /// is established by reading the population again
    /// ([`SYNC_REFRESH_REQUIRED`]), never by deleting on a server's silence.
    fn settle_absent(&mut self, is_389ds: bool) -> Result<()> {
        if self.rebuild || self.refresh_deletes || self.present_phase {
            return Ok(());
        }
        if is_389ds {
            self.changes_only = true;
            return Ok(());
        }
        Err(SignError::Config(SYNC_REFRESH_REQUIRED.into()))
    }

    /// Apply the staged exchange to the mirror and stamp syncrepl meta.
    ///
    /// Ops run in stream order (an Add followed by a Delete of the same
    /// UUID still ends deleted), with consecutive same-kind ops coalesced
    /// into one store call so a full refresh is one upsert. A rebuild
    /// exchange (started cookie-less) clears the binding first, exactly as
    /// the in-memory reducer cleared its staged records — after degrading
    /// the feed position (see the rebuild arm). In the refreshPresent
    /// variant the population is pruned down to the present set, exactly as
    /// the in-memory `records.retain` did.
    fn apply(&self, store: &Store, binding: &str, resume: Option<&MirrorMeta>) -> Result<()> {
        // Two directory entries sharing one serial is a clone
        // misconfiguration with order-dependent status; the store's
        // (binding, serial) key would silently coalesce them
        // last-write-wins, so reject the whole batch before any write —
        // the check the retired `Checkpoint::finish` ran over its record
        // set. (Cross-exchange duplicates via store comparison are a
        // separate, unbuilt concern.)
        let mut serials = BTreeSet::new();
        for op in &self.ops {
            if let SyncOp::Upsert(row) = op {
                if !serials.insert(row.serial.as_slice()) {
                    return Err(SignError::Config(format!(
                        "duplicate certificate serial {} in source",
                        hex::encode(&row.serial)
                    )));
                }
            }
        }

        if self.rebuild {
            // Initial refresh: rebuild from scratch. The old reducer
            // cleared its staged records before the exchange; against the
            // store the clear is staged with the rest so a failed exchange
            // still leaves the previous population intact. Each store call
            // is its own transaction, so a local failure or process kill
            // mid-apply could otherwise strand the OLD feed position on a
            // wiped population — the next sync would resume a delta onto
            // it and the population would never be re-delivered. The
            // position is therefore degraded BEFORE the clear: cursor
            // dropped, completeness unproven. An interrupted rebuild then
            // restarts cookie-less (rebuild) on the next sync and
            // self-heals.
            store.set_meta(
                binding,
                &MirrorMeta {
                    feed_kind: "syncrepl".to_string(),
                    cursor: None,
                    complete: false,
                    last_sync: crate::source::unix_now()?,
                    last_full_poll: resume.and_then(|meta| meta.last_full_poll),
                    record_count: 0,
                },
            )?;
            store.replace_population(binding, &[])?;
            #[cfg(test)]
            if self.interrupt_after_clear {
                // Simulates a process kill at the worst point of the apply:
                // population cleared, exchange never finished.
                return Err(SignError::Config(
                    "simulated crash after rebuild clear (test fault)".into(),
                ));
            }
        }
        let mut upserts: Vec<MirrorRow> = Vec::new();
        let mut deletes: Vec<String> = Vec::new();
        let flush_deletes = |deletes: &mut Vec<String>| -> Result<()> {
            if deletes.is_empty() {
                return Ok(());
            }
            let ids: Vec<&str> = deletes.iter().map(String::as_str).collect();
            store.delete_by_uuid(binding, &ids)?;
            deletes.clear();
            Ok(())
        };
        let flush_upserts = |upserts: &mut Vec<MirrorRow>| -> Result<()> {
            if upserts.is_empty() {
                return Ok(());
            }
            store.upsert_rows(binding, upserts)?;
            upserts.clear();
            Ok(())
        };
        for op in &self.ops {
            match op {
                SyncOp::Upsert(row) => {
                    flush_deletes(&mut deletes)?;
                    upserts.push(row.clone());
                }
                SyncOp::Delete(id) => {
                    flush_upserts(&mut upserts)?;
                    deletes.push(id.clone());
                }
            }
        }
        flush_upserts(&mut upserts)?;
        flush_deletes(&mut deletes)?;

        let explicit_deletes = self.refresh_deletes || self.changes_only;
        if !explicit_deletes {
            store.retain_uuids(binding, &self.present)?;
        }

        // With present-pruning the present set *is* the population; with
        // explicit deletes the delivered-row count is the cross-check.
        let record_count = if explicit_deletes {
            self.ops
                .iter()
                .filter(|op| matches!(op, SyncOp::Upsert(_)))
                .count() as u64
        } else {
            self.present.len() as u64
        };
        store.set_meta(
            binding,
            &MirrorMeta {
                feed_kind: "syncrepl".to_string(),
                cursor: self.cookie.as_deref().map(encode_cursor),
                complete: true,
                last_sync: crate::source::unix_now()?,
                // A syncrepl sync is not a reconciliation; carry the bound
                // forward from whatever established it.
                last_full_poll: resume.and_then(|meta| meta.last_full_poll),
                record_count,
            },
        )
    }
}

pub struct DogtagSyncSource {
    config: DogtagSyncConfig,
    /// The issuance mirror this source reads and writes — opened once per
    /// binding by the caller (see [`crate::orchestrate`]) and shared with
    /// the read-only serial query surface: one copy of truth.
    store: Arc<Store>,
    /// Serializes refreshes: `snapshot` is the sync trigger, and the batch
    /// loop, on-demand signing, and urgent-revocation wakes all land here.
    sync_lock: Mutex<()>,
    /// Binding of the last successful sync or import — the binding
    /// `completeness` answers for (the trait carries no CA).
    last_binding: Mutex<Option<String>>,
    /// Tests only: skip the directory sync in `refresh` so store-backed
    /// serving can be pinned without a live directory.
    #[cfg(test)]
    offline: bool,
}

impl DogtagSyncSource {
    pub fn new(config: DogtagSyncConfig, store: Arc<Store>) -> Self {
        Self {
            config,
            store,
            sync_lock: Mutex::new(()),
            last_binding: Mutex::new(None),
            #[cfg(test)]
            offline: false,
        }
    }

    fn binding(&self, ca: &CaIdentity) -> String {
        use sha2::{Digest, Sha256};
        let material = serde_json::to_vec(&(
            &self.config.ldap_url,
            &self.config.base_dn,
            &self.config.filter,
            &self.config.bind_dn,
            &self.config.tls,
            &self.config.ca_cert,
            DogtagSyncConfig::attrs(),
            &ca.issuer_name_der,
            &ca.issuer_key_bytes,
        ))
        .expect("serializable source identity");
        hex::encode(Sha256::digest(material))
    }

    /// The retired JSON checkpoint path for `binding`
    /// (`<cookie_path>.<binding>.json`) — the migration discovery path.
    fn checkpoint_path(&self, binding: &str) -> PathBuf {
        let mut path = self.config.cookie_path.as_os_str().to_os_string();
        path.push(format!(".{binding}.json"));
        PathBuf::from(path)
    }

    /// Sync `binding` through the mirror and remember it as current.
    ///
    /// On first open of a binding — no mirror meta — a legacy JSON
    /// checkpoint is imported first; a syncrepl checkpoint's cookie then
    /// resumes the delta stream instead of re-bootstrapping.
    fn refresh(&self, binding: &str) -> Result<()> {
        // Serialize refreshes and publish only after the complete exchange
        // is applied to the store.
        let _guard = self
            .sync_lock
            .lock()
            .map_err(|_| SignError::Config("source state lock poisoned".into()))?;
        if self.store.get_meta(binding)?.is_none() {
            if let Some(legacy) = load_legacy_checkpoint(&self.checkpoint_path(binding), binding) {
                if import_legacy_checkpoint(&self.store, binding, &legacy)? {
                    self.remember_binding(binding);
                }
            }
        }
        #[cfg(test)]
        if self.offline {
            return Ok(());
        }
        self.sync_binding(binding)?;
        self.remember_binding(binding);
        Ok(())
    }

    /// Dispatch one sync for `binding` on a dedicated thread (blocking LDAP
    /// I/O off the caller), joining before returning so the per-source lock
    /// serializes refreshes.
    fn sync_binding(&self, binding: &str) -> Result<()> {
        let resume = self.store.get_meta(binding)?;
        let config = self.config.clone();
        let store = self.store.clone();
        let binding = binding.to_string();
        let feed = self.config.feed;
        std::thread::spawn(move || match feed {
            FeedKind::Syncrepl => Self::run_syncrepl(&config, &binding, &store, resume.as_ref()),
            FeedKind::Timestamp => {
                Self::do_timestamp_sync(&config, &binding, &store, resume.as_ref())
            }
            FeedKind::Fullpoll => Self::do_full_poll(&config, &binding, &store),
            FeedKind::Changelog => Self::run_changelog(&config, &binding, &store, resume.as_ref()),
        })
        .join()
        .map_err(|_| SignError::Config("malformed LDAP synchronization response".into()))?
    }

    fn remember_binding(&self, binding: &str) {
        if let Ok(mut last) = self.last_binding.lock() {
            *last = Some(binding.to_string());
        }
    }

    /// Syncrepl dispatch with the `syncRefreshRequired` retry: the server
    /// rejected the cookie, so restart from an initial refresh (resume
    /// cleared) exactly once, as the checkpoint-based path did.
    fn run_syncrepl(
        config: &DogtagSyncConfig,
        binding: &str,
        store: &Store,
        resume: Option<&MirrorMeta>,
    ) -> Result<()> {
        match Self::do_sync(config, binding, store, resume) {
            Err(SignError::Config(message)) if message == SYNC_REFRESH_REQUIRED => {
                Self::do_sync(config, binding, store, None)
            }
            result => result,
        }
    }

    /// Run one RFC 4533 sync for `binding`, applying through the store.
    ///
    /// `resume` is the binding's current mirror meta: its cursor is the
    /// sync cookie, and its `last_full_poll` carries across (a syncrepl
    /// sync is not a reconciliation). `None` means a fresh binding — or the
    /// `syncRefreshRequired` retry, which restarts from an initial refresh.
    fn do_sync(
        config: &DogtagSyncConfig,
        binding: &str,
        store: &Store,
        resume: Option<&MirrorMeta>,
    ) -> Result<()> {
        use ldap3::controls::{EntryState, SyncDone, SyncInfo, SyncState, parse_syncinfo};
        let mut conn = connect(&config.ldap_url, &config.tls, config.ca_cert.as_deref())?;
        conn.with_timeout(LDAP_OP_TIMEOUT)
            .simple_bind(&config.bind_dn, &config.bind_password)
            .map_err(|e| SignError::Config(format!("LDAP bind: {e}")))?
            .success()
            .map_err(|e| SignError::Config(format!("LDAP bind: {e}")))?;
        // Asked before the exchange, not after it: what the answer decides is
        // whether unmentioned entries survive, and a connection that fails
        // once the refresh is read must not decide that by default.
        let is_389ds = server_is_389ds(&mut conn)?;
        let mut batch = SyncBatch::new(crate::source::unix_now()?);
        let start_cookie = resume
            .and_then(|meta| meta.cursor.as_deref())
            .and_then(decode_cursor);
        // A cookie-less start is an initial refresh: the population is
        // rebuilt from scratch rather than reconciled (the old reducer
        // cleared its staged records here).
        batch.rebuild = start_cookie.is_none();
        batch.cookie = start_cookie;
        let control = ldap3::controls::RawControl {
            ctype: SYNC_REQUEST_OID.into(),
            crit: true,
            val: Some(encode_sync_request(1, batch.cookie.as_deref())),
        };
        let mut search = conn
            .with_timeout(LDAP_OP_TIMEOUT)
            .with_controls(vec![control])
            .streaming_search(
                &config.base_dn,
                Scope::Subtree,
                &config.filter,
                DogtagSyncConfig::attrs(),
            )
            .map_err(|e| SignError::Config(format!("LDAP search: {e}")))?;
        while let Some(raw) = search
            .next()
            .map_err(|e| SignError::Config(format!("LDAP stream: {e}")))?
        {
            if raw.is_intermediate() {
                match parse_syncinfo(raw) {
                    SyncInfo::NewCookie(cookie) => batch.cookie = Some(cookie),
                    SyncInfo::RefreshDelete { cookie, .. } => {
                        if cookie.is_some() {
                            batch.cookie = cookie;
                        }
                    }
                    SyncInfo::RefreshPresent { cookie, .. } => {
                        batch.present_phase = true;
                        if cookie.is_some() {
                            batch.cookie = cookie;
                        }
                    }
                    SyncInfo::SyncIdSet {
                        cookie,
                        refresh_deletes,
                        sync_uuids,
                    } => {
                        if cookie.is_some() {
                            batch.cookie = cookie;
                        }
                        for uuid in sync_uuids {
                            if uuid.len() != 16 {
                                return Err(SignError::Config("invalid sync UUID".into()));
                            }
                            let id = hex::encode(uuid);
                            if refresh_deletes {
                                batch.ops.push(SyncOp::Delete(id));
                            } else {
                                batch.present.insert(id);
                                batch.present_phase = true;
                            }
                        }
                    }
                }
                continue;
            }
            let controls: Vec<_> = raw
                .1
                .iter()
                .filter(|c| c.1.ctype == _SYNC_STATE_OID)
                .collect();
            if controls.len() != 1 {
                return Err(SignError::Config(
                    "missing or duplicate Sync State control".into(),
                ));
            }
            let state = controls[0].1.parse::<SyncState>();
            let record = if matches!(state.state, EntryState::Add | EntryState::Modify) {
                parse_cert_entry(&SearchEntry::construct(raw))?
            } else {
                None
            };
            batch.apply_entry(state, record)?;
        }
        let result = search.result();
        if result.rc == 4096 {
            return Err(SignError::Config(SYNC_REFRESH_REQUIRED.into()));
        }
        if result.rc == 12 {
            // unavailableCriticalExtension: this directory does not implement
            // RFC 4533 (389 DS, the Dogtag backend, uses a private replication
            // protocol and never advertises the Sync Request control). Fall
            // back to rebuilding the mirror from a full plain search.
            let _ = conn.unbind();
            return Self::do_full_poll(config, binding, store);
        }
        if result.rc == 4 {
            // Content synchronisation cannot be combined with paged
            // results, so the whole refresh must fit under the bind's
            // size limit. Nothing staged is applied.
            return Err(SignError::Config(format!(
                "LDAP search completion: the directory's size limit stopped the refresh ({result}); \
                 the syncrepl feed needs a bind without a search size limit \
                 (389 DS: nsSizeLimit: -1 on the sync user's entry), or use another feed"
            )));
        }
        let result = result
            .success()
            .map_err(|e| SignError::Config(format!("LDAP search completion: {e}")))?;
        let done: Vec<_> = result
            .ctrls
            .iter()
            .filter(|c| c.1.ctype == SYNC_DONE_OID)
            .collect();
        if done.len() != 1 {
            return Err(SignError::Config(
                "missing or duplicate Sync Done control".into(),
            ));
        }
        let done = done[0].1.parse::<SyncDone>();
        batch.finish(done.cookie, done.refresh_deletes);
        batch.settle_absent(is_389ds)?;
        let _ = conn.unbind();
        batch.apply(store, binding, resume)
    }

    /// Rebuild the mirror population from a full plain search, for
    /// directories that do not implement RFC 4533 and feeds configured as
    /// `fullpoll`.
    ///
    /// The Sync Request control is the efficient path (server cookies, delta
    /// refreshes). When the directory cannot serve it — 389 DS never
    /// advertises the control — every batch interval instead reads the whole
    /// certificate repository and reconciles the record set against it.
    /// Reading the full population keeps the source authoritative-complete:
    /// `good`, `revoked`, and `unknown` are all answered from this view, and
    /// revocations are reflected within one batch interval as before. The
    /// cost is a full poll per batch, which is negligible at lab scale.
    fn do_full_poll(config: &DogtagSyncConfig, binding: &str, store: &Store) -> Result<()> {
        let mut conn = connect(&config.ldap_url, &config.tls, config.ca_cert.as_deref())?;
        conn.with_timeout(LDAP_OP_TIMEOUT)
            .simple_bind(&config.bind_dn, &config.bind_password)
            .map_err(|e| SignError::Config(format!("LDAP bind: {e}")))?
            .success()
            .map_err(|e| SignError::Config(format!("LDAP bind: {e}")))?;
        let records = read_full_population(&mut conn, config)?;
        let _ = conn.unbind();
        apply_full_poll(store, binding, records)
    }

    /// Run one timestamp-feed sync for `binding`.
    ///
    /// The incremental path searches `modifyTimestamp` from
    /// [`TIMESTAMP_OVERLAP_SECS`] before the cursor ([`timestamp_filter`])
    /// under the configured base and filter — cheap and universally
    /// available, but blind to deletions, so it only ever upserts. Deletions are
    /// instead bounded by reconciliation: when the binding has no usable
    /// timestamp cursor (never bootstrapped, a cursor-less fullpoll or
    /// legacy-import meta, or a foreign syncrepl cursor after a feed
    /// change) or the delete view aged past the configured
    /// `reconcile_secs`, the sync runs a full-poll reconciliation — the
    /// only path that sees deletions — and re-establishes the cursor.
    fn do_timestamp_sync(
        config: &DogtagSyncConfig,
        binding: &str,
        store: &Store,
        resume: Option<&MirrorMeta>,
    ) -> Result<()> {
        let now = crate::source::unix_now()?;
        // A cursor that does not parse as a generalized time is no timestamp
        // cursor at all: bootstrap through a reconciliation rather than
        // erroring (or worse, searching) against foreign feed state.
        let cursor_secs = resume
            .and_then(|meta| meta.cursor.as_deref())
            .and_then(unix_from_generalized_time);
        let reconcile_due = match (config.reconcile_secs, resume.and_then(|m| m.last_full_poll)) {
            // No bound configured: the claim is partial and there is
            // nothing to reconcile against.
            (None, _) => false,
            // A complete binding with no reconciliation on record —
            // including the known deferred retry-wipe shape — reconciles
            // immediately.
            (Some(_), None) => true,
            (Some(bound), Some(last)) => now.saturating_sub(last) >= bound,
        };
        if cursor_secs.is_none() || reconcile_due {
            return Self::reconcile_timestamp(config, binding, store, now);
        }
        let cursor_secs = cursor_secs.expect("checked above");
        let filter = timestamp_filter(&config.filter, cursor_secs);
        let mut attrs = DogtagSyncConfig::attrs();
        attrs.push("modifyTimestamp");
        let mut conn = connect(&config.ldap_url, &config.tls, config.ca_cert.as_deref())?;
        conn.with_timeout(LDAP_OP_TIMEOUT)
            .simple_bind(&config.bind_dn, &config.bind_password)
            .map_err(|e| SignError::Config(format!("LDAP bind: {e}")))?
            .success()
            .map_err(|e| SignError::Config(format!("LDAP bind: {e}")))?;
        let entries = search_certificates(&mut conn, &config.base_dn, &filter, attrs)?;
        let _ = conn.unbind();
        let mut batch = Vec::with_capacity(entries.len());
        for entry in entries {
            let entry = SearchEntry::construct(entry);
            if let Some(record) = parse_cert_entry(&entry)? {
                batch.push((record, entry_modify_timestamp(&entry)?));
            }
        }
        apply_timestamp_batch(store, binding, &batch, resume)
    }

    /// Full-poll reconciliation for the timestamp feed: rebuild the
    /// population through the fullpoll path (which sees deletions) and
    /// re-stamp the meta as the timestamp feed with a cursor at the
    /// poll-start clock.
    fn reconcile_timestamp(
        config: &DogtagSyncConfig,
        binding: &str,
        store: &Store,
        poll_started: u64,
    ) -> Result<()> {
        Self::do_full_poll(config, binding, store)?;
        let meta = store
            .get_meta(binding)?
            .ok_or_else(|| SignError::Config("full poll left no mirror meta".into()))?;
        store.set_meta(
            binding,
            &MirrorMeta {
                feed_kind: "timestamp".to_string(),
                // The cursor starts at the poll-start clock: entries
                // modified during the enumeration may or may not be in its
                // results, so the next incremental search re-delivers them
                // (at-least-once). The directory's clock may be behind the
                // signer's by up to `TIMESTAMP_OVERLAP_SECS`: the search
                // starts that far before the cursor.
                cursor: Some(generalized_time_from_unix(poll_started)),
                complete: meta.complete,
                last_sync: meta.last_sync,
                last_full_poll: meta.last_full_poll,
                record_count: meta.record_count,
            },
        )
    }

    /// Changelog dispatch with the feed-failure fallbacks.
    ///
    /// - An absent retro changelog — rc 32 on the `cn=changelog` searches,
    ///   i.e. the plugin is off, the dominant 389 DS deployment —
    ///   escalates this sync to a plain full poll, the same tier the
    ///   syncrepl feed uses for a directory without RFC 4533: the
    ///   population is re-read and reconciled, `complete` is proven, and
    ///   no cursor is left. Without this tier every changelog sync would
    ///   fail — the reconciliation it falls back to searches the same
    ///   absent backend — and signing would never succeed, breaking the
    ///   spec's non-breaking-fallback case on the default feed.
    /// - Any other failure (a detected gap, an LDAP error) keeps the
    ///   changelog reconciliation, which re-establishes the cursor the
    ///   deltas then resume from — matching Task 3's in-dispatch
    ///   fallback. The original delta error is logged first: recurring
    ///   reconciliations are the top signal of changelog trimming, and
    ///   they are unexplainable if the delta error is swallowed.
    fn run_changelog(
        config: &DogtagSyncConfig,
        binding: &str,
        store: &Store,
        resume: Option<&MirrorMeta>,
    ) -> Result<()> {
        match Self::do_changelog_sync(config, binding, store, resume) {
            Err(err) => match ChangelogFailure::of_error(&err).fallback_tier() {
                ChangelogFallback::FullPoll => {
                    tracing::warn!(
                        binding,
                        "retro changelog unavailable on this directory ({err}); the \
                         changelog feed fell back to a full poll for this sync — configure \
                         feed = \"timestamp\" (with reconcile_secs) or \"fullpoll\" for \
                         steady-state operation"
                    );
                    Self::do_full_poll(config, binding, store)
                }
                ChangelogFallback::Reconcile => {
                    tracing::warn!(
                        binding,
                        error = %err,
                        "changelog sync failed; running the full-poll reconciliation for \
                         this sync"
                    );
                    Self::reconcile_changelog(config, binding, store, resume)
                }
            },
            Ok(()) => Ok(()),
        }
    }

    /// Run one retro changelog sync for `binding`.
    ///
    /// Deltas read `(&(objectclass=changelogentry)(changenumber>=cursor+1))`
    /// under `cn=changelog` in ascending, capped batches (looped until
    /// caught up) and apply through [`apply_changelog_batch`]. The
    /// changenumber stream is directory-global and contiguous, so gap
    /// detection runs over the *unfiltered* stream — entries outside this
    /// binding's base are skipped by [`resolve_changelog_entries`] but
    /// still advance the cursor. A binding without a changelog cursor
    /// (fresh, legacy-imported, or a foreign feed's cursor) establishes
    /// one through [`Self::reconcile_changelog`] first.
    fn do_changelog_sync(
        config: &DogtagSyncConfig,
        binding: &str,
        store: &Store,
        resume: Option<&MirrorMeta>,
    ) -> Result<()> {
        let cursor = resume
            .and_then(|meta| meta.cursor.as_deref())
            .and_then(parse_changenumber);
        let Some(cursor) = cursor else {
            return Self::reconcile_changelog(config, binding, store, resume);
        };
        let mut conn = connect(&config.ldap_url, &config.tls, config.ca_cert.as_deref())?;
        conn.with_timeout(LDAP_OP_TIMEOUT)
            .simple_bind(&config.bind_dn, &config.bind_password)
            .map_err(|e| SignError::Config(format!("LDAP bind: {e}")))?
            .success()
            .map_err(|e| SignError::Config(format!("LDAP bind: {e}")))?;
        let mut cursor = cursor;
        loop {
            let batch = read_changelog(&mut conn, Some(&cursor.to_string()))?;
            let Some(last) = batch.entries.last() else {
                // An empty delta is caught up only if the directory still
                // retains history at our cursor; otherwise the missing
                // entries were trimmed and this is a gap, not a success.
                if changelog_empty_delta_gap(cursor, changelog_retains_history(&mut conn, cursor)?)
                {
                    return Err(SignError::Config(format!(
                        "{CHANGELOG_GAP}: directory retains no history at changenumber {cursor}"
                    )));
                }
                return Ok(());
            };
            changelog_batch_gap(&batch.entries, cursor)?;
            let ops = resolve_changelog_entries(&batch.entries, &config.base_dn, |dn| {
                fetch_target_entry(&mut conn, dn)
            })?;
            // The cursor covers the whole batch — including entries
            // outside this binding's base, which were processed as no-ops.
            apply_changelog_batch(store, binding, &ops, last.changenumber, resume)?;
            cursor = last.changenumber;
            if batch.caught_up() {
                return Ok(());
            }
        }
    }

    /// Full-poll reconciliation for the changelog feed: read the
    /// directory's max changenumber BEFORE the poll, rebuild the
    /// population, and apply with Task 3's rebuild ordering — the feed
    /// position degrades before the clear, and the durable cursor is
    /// written only after the population is reconciled. Serves both the
    /// migration (a cursor-less binding) and the gap/failure fallback.
    fn reconcile_changelog(
        config: &DogtagSyncConfig,
        binding: &str,
        store: &Store,
        resume: Option<&MirrorMeta>,
    ) -> Result<()> {
        let mut conn = connect(&config.ldap_url, &config.tls, config.ca_cert.as_deref())?;
        conn.with_timeout(LDAP_OP_TIMEOUT)
            .simple_bind(&config.bind_dn, &config.bind_password)
            .map_err(|e| SignError::Config(format!("LDAP bind: {e}")))?
            .success()
            .map_err(|e| SignError::Config(format!("LDAP bind: {e}")))?;
        // Max changenumber BEFORE the poll: every change with a
        // changenumber <= this value happened before the enumeration and
        // is therefore in its results, so deltas from cursor+1 re-deliver
        // at most (idempotently) — never skip.
        let max_changenumber = read_max_changenumber(&mut conn)?;
        let records = read_full_population(&mut conn, config)?;
        let _ = conn.unbind();
        apply_changelog_reconciliation(store, binding, records, max_changenumber, resume)
    }
}

/// Apply a full-poll result set to the mirror: the population is replaced
/// (value-diffing upsert plus delete of absent serials) and the binding's
/// meta records the reconciliation. Split from the LDAP exchange so
/// reconciliation behavior is testable without a directory.
/// Refuse a full read that carries one serial twice.
///
/// Two directory entries with one serial is a clone misconfiguration, and
/// the store's (binding, serial) key keeps whichever arrived last: one
/// `VALID` and one `REVOKED` record would be signed `good` or `revoked` by
/// the order of a search. The incremental batches refuse this before any
/// write; a full read does too.
fn reject_duplicate_serials(records: &[StoredRecord]) -> Result<()> {
    let mut serials = BTreeSet::new();
    for record in records {
        if !serials.insert(record.serial.as_slice()) {
            return Err(SignError::Config(format!(
                "duplicate certificate serial {} in source",
                hex::encode(&record.serial)
            )));
        }
    }
    Ok(())
}

fn apply_full_poll(store: &Store, binding: &str, records: Vec<StoredRecord>) -> Result<()> {
    reject_duplicate_serials(&records)?;
    let now = crate::source::unix_now()?;
    let rows: Vec<MirrorRow> = records.iter().map(|r| r.to_row(None, now)).collect();
    let record_count = rows.len() as u64;
    store.replace_population(binding, &rows)?;
    store.set_meta(
        binding,
        &MirrorMeta {
            feed_kind: "fullpoll".to_string(),
            cursor: None,
            complete: true,
            last_sync: now,
            last_full_poll: Some(now),
            record_count,
        },
    )
}

/// The timestamp feed's incremental search: everything under `filter`
/// modified from [`TIMESTAMP_OVERLAP_SECS`] before the cursor onwards.
fn timestamp_filter(filter: &str, cursor_secs: u64) -> String {
    format!(
        "(&{filter}(modifyTimestamp>={}))",
        generalized_time_from_unix(cursor_secs.saturating_sub(TIMESTAMP_OVERLAP_SECS))
    )
}

/// Apply one timestamp-feed exchange to the mirror and stamp timestamp
/// meta.
///
/// Entries are `(record, modifyTimestamp)` pairs parsed off the wire; the
/// apply runs only after the LDAP exchange succeeded, so a failed exchange
/// leaves the mirror untouched. Rows upsert with `changed_at` from the
/// entry's `modifyTimestamp` — the time the values changed at the source,
/// never the sync clock — and the feed never deletes: a serial absent from
/// the batch was merely unchanged, not removed (the timestamp search cannot
/// see deletions; the delete view is bounded by the reconciliations in
/// [`DogtagSyncSource::do_timestamp_sync`]). The cursor advances to the
/// newest `modifyTimestamp` seen, never regressing below the resumed
/// cursor (the search was `>=` cursor).
fn apply_timestamp_batch(
    store: &Store,
    binding: &str,
    entries: &[(StoredRecord, u64)],
    resume: Option<&MirrorMeta>,
) -> Result<()> {
    // Same clone-misconfiguration guard as the syncrepl batch: two
    // directory entries sharing one serial would coalesce
    // last-write-wins in the store, so reject the whole batch before any
    // write.
    let mut serials = BTreeSet::new();
    for (record, _) in entries {
        if !serials.insert(record.serial.as_slice()) {
            return Err(SignError::Config(format!(
                "duplicate certificate serial {} in source",
                hex::encode(&record.serial)
            )));
        }
    }
    let rows: Vec<MirrorRow> = entries
        .iter()
        .map(|(record, modified)| record.to_row(None, *modified))
        .collect();
    store.upsert_rows(binding, &rows)?;
    let now = crate::source::unix_now()?;
    let max_seen = entries.iter().map(|(_, modified)| *modified).max();
    let resume_cursor = resume
        .and_then(|meta| meta.cursor.as_deref())
        .and_then(unix_from_generalized_time);
    let cursor_secs = [max_seen, resume_cursor].into_iter().flatten().max();
    store.set_meta(
        binding,
        &MirrorMeta {
            feed_kind: "timestamp".to_string(),
            cursor: cursor_secs.map(generalized_time_from_unix),
            // The incremental feed proves nothing about completeness by
            // itself; carry whatever the reconciliation established.
            complete: resume.is_some_and(|meta| meta.complete),
            last_sync: now,
            // A timestamp sync is not a reconciliation; carry the bound
            // forward from whatever established it.
            last_full_poll: resume.and_then(|meta| meta.last_full_poll),
            record_count: entries.len() as u64,
        },
    )
}

/// Extract an entry's `modifyTimestamp` (GeneralizedTime) as unix seconds.
///
/// The timestamp feed's row stamping and cursor both derive from this
/// attribute; an entry without it cannot be honestly stamped, so it fails
/// the exchange rather than silently falling back to the sync clock.
fn entry_modify_timestamp(entry: &SearchEntry) -> Result<u64> {
    let value = entry
        .attrs
        .iter()
        .find(|(k, _)| k.eq_ignore_ascii_case("modifyTimestamp"))
        .and_then(|(_, values)| values.first())
        .ok_or_else(|| SignError::Config("entry has no modifyTimestamp".into()))?;
    unix_from_generalized_time(value)
        .ok_or_else(|| SignError::Config(format!("invalid modifyTimestamp {value:?}")))
}

// ── Retro changelog feed (389 DS) ────────────────────────────────────────

/// How far behind its cursor the timestamp feed searches.
///
/// The cursor is the newest `modifyTimestamp` seen, and a change can arrive
/// with an older one: a replica applies a change with the stamp the
/// originating supplier gave it, some time after that supplier made it; and
/// after a reconciliation the cursor is the signer's clock, which the
/// directory's may be behind. A search from the cursor itself never returns
/// such a change. Searching this far back does, as long as the lag or the
/// skew is shorter; what the overlap delivers again is written only if it
/// differs. Beyond it, only a full reconciliation (`reconcile_secs`) finds
/// the change.
const TIMESTAMP_OVERLAP_SECS: u64 = 300;

/// Base of the 389 DS retro changelog (the plugin's default suffix).
const CHANGELOG_BASE_DN: &str = "cn=changelog";

/// Batch cap for changelog reads: at most this many entries per search,
/// looped until caught up so neither memory nor a single directory read is
/// unbounded.
const CHANGELOG_BATCH_CAP: i32 = 5000;

/// Sentinel prefix of gap errors — the condition the changelog dispatcher
/// (and every feed failure) answers with a full-poll reconciliation.
const CHANGELOG_GAP: &str = "changelog gap";

/// Sentinel prefix of absent-backend errors: the `cn=changelog` base is
/// missing (rc 32, noSuchObject), so the retro changelog plugin is not
/// enabled. The changelog dispatcher answers this with a plain full poll
/// (see [`DogtagSyncSource::run_changelog`]) — the reconciliation it
/// would otherwise fall back to searches the same absent backend.
const CHANGELOG_ABSENT: &str = "changelog unavailable";

/// Attributes requested from a changelog entry.
fn changelog_attrs() -> Vec<&'static str> {
    vec![
        "changenumber",
        "changetype",
        "targetdn",
        "targetuniqueid",
        "changetime",
    ]
}

/// The change an entry records against its target.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ChangeType {
    Add,
    Modify,
    Delete,
}

/// One parsed retro changelog entry (`cn=<changenumber>,cn=changelog`).
#[derive(Debug, Clone, PartialEq)]
struct ChangelogEntry {
    changenumber: u64,
    changetype: ChangeType,
    /// DN of the directory entry the change applies to.
    target_dn: String,
    /// The target's entryUUID, when the changelog supplies it.
    targetuniqueid: Option<String>,
    /// `changetime` as unix seconds — the upsert stamp for changelog rows.
    changetime: u64,
}

/// One capped read of retro changelog entries ([`read_changelog`]'s
/// result), ascending by `changenumber`.
struct ChangelogBatch {
    entries: Vec<ChangelogEntry>,
    /// The search ended with sizeLimitExceeded: the directory holds more
    /// than it returned, whichever limit stopped it — the one this reader
    /// asked for or a lower one of the server's.
    truncated: bool,
}

impl ChangelogBatch {
    /// Whether this read reached the end of the changelog. The result code
    /// says so, not the number of entries: a server limit below
    /// [`CHANGELOG_BATCH_CAP`] ends a read early with fewer.
    fn caught_up(&self) -> bool {
        !self.truncated
    }
}

/// A changelog entry's staged effect on the mirror, resolved off the wire.
#[derive(Debug, Clone, PartialEq)]
enum ChangelogOp {
    /// add/modify whose target is live: upsert the re-fetched record,
    /// stamped with the entry's `changetime`. `target_dn` drives the
    /// clone-misconfiguration guard in [`resolve_changelog_entries`].
    Upsert {
        target_dn: String,
        uuid: Option<String>,
        record: StoredRecord,
        changed_at: u64,
    },
    /// delete (or an add/modify whose target is gone) by the target's
    /// entryUUID.
    DeleteUuid(String),
    /// delete without a uuid, by the serial parsed from the target DN's
    /// RDN.
    DeleteSerial(SerialBytes),
}

/// Parse a `cn=changelog` search entry. Malformed entries (missing
/// changenumber/targetdn/changetime, an unsupported changetype) fail the
/// exchange — the feed falls back to a reconciliation — rather than being
/// skipped, which could silently miss a change.
fn parse_changelog_entry(entry: &SearchEntry) -> Result<ChangelogEntry> {
    let attr = |name: &str| {
        entry
            .attrs
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case(name))
            .and_then(|(_, values)| {
                if values.len() == 1 {
                    values.first().map(String::as_str)
                } else {
                    None
                }
            })
    };
    let changenumber = attr("changenumber")
        .and_then(|s| s.parse::<u64>().ok())
        .ok_or_else(|| SignError::Config("changelog entry has no valid changenumber".into()))?;
    let changetype = match attr("changetype").ok_or_else(|| {
        SignError::Config(format!("changelog entry {changenumber} has no changetype"))
    })? {
        "add" => ChangeType::Add,
        "modify" => ChangeType::Modify,
        "delete" => ChangeType::Delete,
        other => {
            return Err(SignError::Config(format!(
                "changelog entry {changenumber} has unsupported changetype {other:?}"
            )));
        }
    };
    let target_dn = attr("targetdn").ok_or_else(|| {
        SignError::Config(format!("changelog entry {changenumber} has no targetdn"))
    })?;
    let targetuniqueid = attr("targetuniqueid").map(str::to_string);
    // The retro changelog's changetime is GeneralizedTime; reuse the
    // strict parser so an unparsable stamp never silently degrades.
    let changetime = attr("changetime")
        .and_then(unix_from_generalized_time)
        .ok_or_else(|| {
            SignError::Config(format!(
                "changelog entry {changenumber} has invalid changetime"
            ))
        })?;
    Ok(ChangelogEntry {
        changenumber,
        changetype,
        target_dn: target_dn.to_string(),
        targetuniqueid,
        changetime,
    })
}

/// Parse a [`MirrorMeta`] cursor as a decimal changenumber; any other
/// cursor (a foreign feed's, or corruption) yields `None`, which routes
/// the binding through the reconciliation instead of resuming garbage.
fn parse_changenumber(cursor: &str) -> Option<u64> {
    cursor.parse::<u64>().ok()
}

/// Gap rule one: a delivered batch must start exactly at `cursor + 1` and
/// run without holes.
///
/// The changenumber stream is contiguous, so a successful read that starts
/// after our cursor means the entries in between were trimmed (or lost) —
/// a gap, never a success. The empty-batch side of gap detection is
/// [`changelog_empty_delta_gap`]; the caller handles it before calling
/// this on the next non-empty batch.
fn changelog_batch_gap(entries: &[ChangelogEntry], cursor: u64) -> Result<()> {
    let Some(first) = entries.first() else {
        return Ok(());
    };
    let expected = cursor
        .checked_add(1)
        .ok_or_else(|| SignError::Config("changelog cursor overflow".into()))?;
    if first.changenumber != expected {
        return Err(SignError::Config(format!(
            "{CHANGELOG_GAP}: first changenumber {} after cursor {cursor} (expected {expected})",
            first.changenumber
        )));
    }
    // The retro changelog numbers changes without holes, so a hole inside
    // the batch is a change this reader was not shown (removed, or hidden
    // by access control). Entries arrive sorted by changenumber.
    for pair in entries.windows(2) {
        if pair[1].changenumber != pair[0].changenumber.saturating_add(1) {
            return Err(SignError::Config(format!(
                "{CHANGELOG_GAP}: changenumber {} follows {}",
                pair[1].changenumber, pair[0].changenumber
            )));
        }
    }
    Ok(())
}

/// Gap rule two (the empty-delta side): an empty delta means "caught up"
/// only if the directory still retains history at our cursor — otherwise
/// the missing entries may have been trimmed away, and an empty read
/// proves nothing. `retains_history_at_cursor` is the result of the
/// `(changenumber<=cursor)` probe. Cursor 0 holds the entire log
/// trivially: there is no history below it to lose.
fn changelog_empty_delta_gap(cursor: u64, retains_history_at_cursor: bool) -> bool {
    cursor > 0 && !retains_history_at_cursor
}

/// Why a `cn=changelog` search failed — the changelog dispatch's fallback
/// classifier.
///
/// The dominant 389 DS deployment runs no retro changelog plugin: the
/// `cn=changelog` base is absent, every changelog search answers
/// rc 32 (noSuchObject), and no changelog-shaped sync can ever succeed.
/// That environment is the spec's explicit non-breaking case — it gets
/// the full-poll escalation tier, never a perpetual sync error.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ChangelogFailure {
    /// The `cn=changelog` base is missing (rc 32): the retro changelog
    /// plugin is off — no changelog search can succeed this sync.
    Absent,
    /// Anything else (connect/bind failures, unexpected result codes):
    /// possibly transient. The changelog reconciliation — the only path
    /// that re-establishes the cursor the deltas resume from — remains
    /// the right fallback.
    Transient,
}

impl ChangelogFailure {
    /// Classify one `cn=changelog` search result code off the wire.
    fn of_result_code(rc: u32) -> Self {
        // 32: noSuchObject — the searched base does not exist.
        if rc == 32 {
            Self::Absent
        } else {
            Self::Transient
        }
    }

    /// Classify an error propagated out of the changelog paths by its
    /// stable marker — the same string-marker convention as
    /// [`CHANGELOG_GAP`].
    fn of_error(err: &SignError) -> Self {
        match err {
            SignError::Config(message) if message.starts_with(CHANGELOG_ABSENT) => Self::Absent,
            _ => Self::Transient,
        }
    }

    /// The dispatch's fallback tier for one sync that failed this way.
    fn fallback_tier(self) -> ChangelogFallback {
        match self {
            Self::Absent => ChangelogFallback::FullPoll,
            Self::Transient => ChangelogFallback::Reconcile,
        }
    }
}

/// How one failed changelog sync continues.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ChangelogFallback {
    /// The directory has no retro changelog: sync through the plain
    /// full-poll tier — population re-read and reconciled, `complete`
    /// proven, no cursor — the same tier the syncrepl feed uses for a
    /// directory without RFC 4533.
    FullPoll,
    /// Run the changelog reconciliation, which rebuilds the population
    /// and re-establishes the cursor the deltas then resume from.
    Reconcile,
}

/// Is `target_dn` strictly under `base_dn` (a proper DN-suffix match)?
/// The retro changelog covers the whole DIT; only entries under the CA's
/// certificate repository concern this binding. The base entry itself is
/// out of scope. Components are compared trimmed and case-insensitively —
/// LDAP permits optional separator whitespace and DN case variance, and a
/// normalization mismatch here would silently skip real changes.
fn dn_under_base(target_dn: &str, base_dn: &str) -> bool {
    let lower = |dn: &str| -> Vec<String> {
        dn.split(',')
            .map(|component| component.trim().to_ascii_lowercase())
            .collect()
    };
    let target = lower(target_dn);
    let base = lower(base_dn);
    target.len() > base.len() && target[target.len() - base.len()..] == base[..]
}

/// Parse the serial from a changelog target DN's first RDN
/// (`cn=<decimal>` or `cn=0x<hex>`), with the parser a record's `cn` goes
/// through ([`parse_cn_serial`]). A delete whose target resolves to neither
/// a uuid nor a serial cannot identify the row to remove and is a hard
/// error (fail-closed), not a skip.
///
/// A delete entry carries nothing of the deleted entry but its DN, so any
/// entry under the base named `cn=<number>` deletes the certificate row
/// with that serial. Under Dogtag's certificate repository only
/// certificate records are; a wider `base_dn` is not supported (README).
fn serial_from_target_dn(target_dn: &str) -> Result<SerialBytes> {
    let rdn = target_dn.split(',').next().unwrap_or(target_dn);
    let value = rdn
        .split_once('=')
        .filter(|(attr, _)| attr.trim().eq_ignore_ascii_case("cn"))
        .map(|(_, value)| value.trim())
        .ok_or_else(|| {
            SignError::Config(format!("changelog target {target_dn:?} has no cn RDN"))
        })?;
    parse_cn_serial(value).ok_or_else(|| {
        SignError::Config(format!(
            "changelog target {target_dn:?} has no parsable serial"
        ))
    })
}

/// Resolve parsed changelog entries to mirror ops by fetching target DNs.
///
/// Entries whose `targetdn` is not under `base_dn` are skipped — their
/// changenumbers still advance the cursor, and gap detection runs over the
/// unfiltered stream, so skipping them never hides a gap. Multiple entries
/// for one target collapse to the last: every fetch returns the target's
/// *current* state, so replaying intermediate states would write the same
/// row with a stale `changed_at`. Two different targets sharing one serial
/// is a clone misconfiguration whose store key would coalesce
/// last-write-wins, and rejects the whole batch before any write — the
/// same guard the syncrepl and timestamp batches run.
fn resolve_changelog_entries(
    entries: &[ChangelogEntry],
    base_dn: &str,
    mut fetch_target: impl FnMut(&str) -> Result<Option<StoredRecord>>,
) -> Result<Vec<ChangelogOp>> {
    // Last entry per in-scope target, by position.
    let mut last_position: BTreeMap<&str, usize> = BTreeMap::new();
    for (position, entry) in entries.iter().enumerate() {
        if dn_under_base(&entry.target_dn, base_dn) {
            last_position.insert(entry.target_dn.as_str(), position);
        }
    }
    let mut ops = Vec::with_capacity(last_position.len());
    // Serial → the target DN that carried it, for the clone guard.
    let mut target_by_serial: BTreeMap<SerialBytes, String> = BTreeMap::new();
    for (position, entry) in entries.iter().enumerate() {
        if last_position.get(entry.target_dn.as_str()) != Some(&position) {
            continue; // superseded by a later entry for the same target
        }
        // The serial in the target DN identifies the row whichever feed
        // stored it. The unique id does not: rows loaded by a full read
        // (the first sync, every reconciliation) carry none, so a delete
        // keyed on it alone removes nothing and the certificate stays
        // served. The unique id is the fallback for a DN with no serial.
        let delete = |entry: &ChangelogEntry| -> Result<ChangelogOp> {
            match (
                serial_from_target_dn(&entry.target_dn),
                &entry.targetuniqueid,
            ) {
                (Ok(serial), _) => Ok(ChangelogOp::DeleteSerial(serial)),
                (Err(_), Some(uuid)) => Ok(ChangelogOp::DeleteUuid(uuid.clone())),
                (Err(e), None) => Err(e),
            }
        };
        let op = match entry.changetype {
            ChangeType::Add | ChangeType::Modify => match fetch_target(&entry.target_dn)? {
                // An absent target is a delete: the certificate is no
                // longer at the directory, whatever the entry said.
                Some(record) => ChangelogOp::Upsert {
                    target_dn: entry.target_dn.clone(),
                    uuid: entry.targetuniqueid.clone(),
                    record,
                    changed_at: entry.changetime,
                },
                None => delete(entry)?,
            },
            ChangeType::Delete => delete(entry)?,
        };
        let carried_by = match &op {
            ChangelogOp::Upsert {
                target_dn,
                uuid: _,
                record,
                changed_at: _,
            } => (record.serial.clone(), target_dn.clone()),
            // A serial-delete participates in the same guard: the same
            // serial reported for two different targets is the same
            // misconfiguration. Deletes by uuid carry no serial and
            // cannot be checked.
            ChangelogOp::DeleteSerial(serial) => (serial.clone(), entry.target_dn.clone()),
            ChangelogOp::DeleteUuid(_) => {
                ops.push(op);
                continue;
            }
        };
        if let Some(other) = target_by_serial.get(&carried_by.0) {
            if *other != carried_by.1 {
                return Err(SignError::Config(format!(
                    "duplicate certificate serial {} in source",
                    hex::encode(&carried_by.0)
                )));
            }
        } else {
            target_by_serial.insert(carried_by.0, carried_by.1);
        }
        ops.push(op);
    }
    Ok(ops)
}

/// Check the completion of one `cn=changelog` search: success and the
/// expected sizeLimitExceeded (rc 4, a capped read) pass, and the answer is
/// whether the read was capped; anything else
/// fails the exchange classified — an absent backend
/// ([`ChangelogFailure::Absent`]) carries its [`CHANGELOG_ABSENT`]
/// marker so the dispatch can escalate to a plain full poll.
fn changelog_search_completion(res: LdapResult) -> Result<bool> {
    if res.rc == 0 || res.rc == 4 {
        return Ok(res.rc == 4);
    }
    match ChangelogFailure::of_result_code(res.rc) {
        ChangelogFailure::Absent => Err(SignError::Config(format!(
            "{CHANGELOG_ABSENT}: the retro changelog is not enabled on this directory ({res})"
        ))),
        ChangelogFailure::Transient => {
            Err(SignError::Config(format!("LDAP search completion: {res}")))
        }
    }
}

/// Read one capped batch of retro changelog entries.
///
/// Searches under `cn=changelog` for `changenumber >= cursor + 1` (all
/// retained entries when `cursor` is `None`), capped at
/// [`CHANGELOG_BATCH_CAP`] entries — the caller loops until caught up.
/// Entries are sorted ascending by changenumber so the gap rules see the
/// stream order even if the server did not deliver it.
fn read_changelog(conn: &mut LdapConn, cursor: Option<&str>) -> Result<ChangelogBatch> {
    let filter = match cursor {
        None => "(objectclass=changelogentry)".to_string(),
        Some(cursor) => {
            let from = parse_changenumber(cursor)
                .and_then(|cn| cn.checked_add(1))
                .ok_or_else(|| SignError::Config(format!("invalid changelog cursor {cursor:?}")))?;
            format!("(&(objectclass=changelogentry)(changenumber>={from}))")
        }
    };
    let result = conn
        .with_timeout(LDAP_OP_TIMEOUT)
        .with_search_options(SearchOptions::new().sizelimit(CHANGELOG_BATCH_CAP))
        .search(
            CHANGELOG_BASE_DN,
            Scope::Subtree,
            &filter,
            changelog_attrs(),
        )
        .map_err(|e| SignError::Config(format!("LDAP search: {e}")))?;
    // sizeLimitExceeded (rc 4) is the expected result on a full batch —
    // the caller continues from the batch's last changenumber; anything
    // else fails the exchange classified (a missing `cn=changelog` base
    // escalates upstream, see `changelog_search_completion`).
    let truncated = changelog_search_completion(result.1)?;
    let mut entries = Vec::with_capacity(result.0.len());
    for entry in result.0 {
        entries.push(parse_changelog_entry(&SearchEntry::construct(entry))?);
    }
    entries.sort_unstable_by_key(|entry| entry.changenumber);
    Ok(ChangelogBatch { entries, truncated })
}

/// Does the changelog still retain any entry with `changenumber <= cursor`?
/// The `(changenumber<=cursor)` probe of gap rule two: an empty delta
/// combined with an empty probe means the directory's retained history no
/// longer reaches our position.
fn changelog_retains_history(conn: &mut LdapConn, cursor: u64) -> Result<bool> {
    let filter = format!("(&(objectclass=changelogentry)(changenumber<={cursor}))");
    let result = conn
        .with_timeout(LDAP_OP_TIMEOUT)
        .with_search_options(SearchOptions::new().sizelimit(1))
        .search(
            CHANGELOG_BASE_DN,
            Scope::Subtree,
            &filter,
            vec!["changenumber"],
        )
        .map_err(|e| SignError::Config(format!("LDAP search: {e}")))?;
    changelog_search_completion(result.1)?;
    Ok(!result.0.is_empty())
}

/// Read the directory's current maximum changenumber, 0 when the changelog
/// is empty.
///
/// Probes `changenumber>=x` with a sizelimit-1 search — the same filter
/// shape the delta read uses, so no server capability beyond it is
/// assumed — first exponentially then by binary search: the largest `x`
/// with a surviving entry is the maximum. Runs only during migration and
/// reconciliation (rare), at ~2·log2(max) round trips.
fn read_max_changenumber(conn: &mut LdapConn) -> Result<u64> {
    let exists = |conn: &mut LdapConn, from: u64| -> Result<bool> {
        let filter = format!("(&(objectclass=changelogentry)(changenumber>={from}))");
        let result = conn
            .with_timeout(LDAP_OP_TIMEOUT)
            .with_search_options(SearchOptions::new().sizelimit(1))
            .search(
                CHANGELOG_BASE_DN,
                Scope::Subtree,
                &filter,
                vec!["changenumber"],
            )
            .map_err(|e| SignError::Config(format!("LDAP search: {e}")))?;
        changelog_search_completion(result.1)?;
        Ok(!result.0.is_empty())
    };
    if !exists(conn, 1)? {
        return Ok(0);
    }
    let mut lo = 1u64;
    let mut hi = 2u64;
    while exists(conn, hi)? {
        lo = hi;
        hi = hi
            .checked_mul(2)
            .ok_or_else(|| SignError::Config("changelog changenumber out of range".into()))?;
    }
    while hi - lo > 1 {
        let mid = lo + (hi - lo) / 2;
        if exists(conn, mid)? {
            lo = mid;
        } else {
            hi = mid;
        }
    }
    Ok(lo)
}

/// Re-fetch one changelog target DN (base scope) and parse it as a
/// certificate record. `Ok(None)` — an absent target, which only
/// `noSuchObject` says ([`changelog_target_is_present`]) — is the delete
/// signal for add/modify entries; a malformed or unreadable live target
/// fails the exchange (fail-closed) rather than silently deleting.
fn fetch_target_entry(conn: &mut LdapConn, target_dn: &str) -> Result<Option<StoredRecord>> {
    let result = conn
        .with_timeout(LDAP_OP_TIMEOUT)
        .search(
            target_dn,
            Scope::Base,
            "(objectclass=*)",
            DogtagSyncConfig::attrs(),
        )
        .map_err(|e| SignError::Config(format!("LDAP target fetch: {e}")))?;
    if !changelog_target_is_present(&result.1, result.0.len())? {
        return Ok(None);
    }
    match result.0.into_iter().next() {
        Some(entry) => parse_cert_entry(&SearchEntry::construct(entry)),
        None => Ok(None),
    }
}

/// Read the result of a base-scope search for a changelog target: is the
/// entry there?
///
/// `noSuchObject` is the only answer that says it is gone. Success with no
/// entry is not: the base exists, or the result would be `noSuchObject`,
/// and `(objectclass=*)` matches every entry, so what is missing is this
/// bind's right to read it. That fails the exchange (the feed falls back to
/// a reconciliation); it is never taken for a deletion.
fn changelog_target_is_present(res: &LdapResult, entries: usize) -> Result<bool> {
    match res.rc {
        0 if entries > 0 => Ok(true),
        0 => Err(SignError::Config(
            "LDAP target fetch: the directory returned no entry and no error for a changelog \
             target; the entry exists and this bind may not read it"
                .into(),
        )),
        32 => Ok(false),
        _ => Err(SignError::Config(format!("LDAP target fetch: {res}"))),
    }
}

/// Entries per page of a certificate search.
const SEARCH_PAGE_SIZE: i32 = 500;

/// Search the certificate repository with simple paged results (RFC 2696).
///
/// A single unpaged search fails with `sizeLimitExceeded` once the
/// repository outgrows the server's size limit — 2,000 entries by default
/// on 389 DS for any bind other than Directory Manager. Paging keeps each
/// response under that limit; the control is not critical, so a server
/// without it answers the plain search. A failed search returns an error,
/// never a partial population.
fn search_certificates(
    conn: &mut LdapConn,
    base: &str,
    filter: &str,
    attrs: Vec<&'static str>,
) -> Result<Vec<ldap3::ResultEntry>> {
    use ldap3::adapters::{Adapter, EntriesOnly, PagedResults};
    let adapters: Vec<Box<dyn Adapter<_, _>>> = vec![
        Box::new(EntriesOnly::new()),
        Box::new(PagedResults::new(SEARCH_PAGE_SIZE)),
    ];
    let mut search = conn
        .with_timeout(LDAP_OP_TIMEOUT)
        .streaming_search_with(adapters, base, Scope::Subtree, filter, attrs)
        .map_err(|e| SignError::Config(format!("LDAP search: {e}")))?;
    let mut entries = Vec::new();
    while let Some(entry) = search
        .next()
        .map_err(|e| SignError::Config(format!("LDAP search: {e}")))?
    {
        entries.push(entry);
    }
    search
        .result()
        .success()
        .map_err(|e| SignError::Config(format!("LDAP search: {e}")))?;
    Ok(entries)
}

/// Read the full certificate repository (the fullpoll LDAP exchange),
/// split from the apply so the changelog feed's reconciliation can reuse
/// the same read.
fn read_full_population(
    conn: &mut LdapConn,
    config: &DogtagSyncConfig,
) -> Result<Vec<StoredRecord>> {
    let entries = search_certificates(
        conn,
        &config.base_dn,
        &config.filter,
        DogtagSyncConfig::attrs(),
    )?;
    let mut records = Vec::with_capacity(entries.len());
    for entry in entries {
        if let Some(record) = parse_cert_entry(&SearchEntry::construct(entry))? {
            records.push(record);
        }
    }
    Ok(records)
}

/// Apply one resolved changelog batch to the mirror and stamp changelog
/// meta.
///
/// After [`resolve_changelog_entries`]' collapse the ops carry distinct
/// serials and commute, so each kind is one store call. Rows upsert with
/// `changed_at` from the delivering entry's `changetime` — the time the
/// values changed at the source, never the sync clock. The cursor
/// advances to the batch's last changenumber; `complete` and
/// `last_full_poll` carry from `resume`, because an incremental feed
/// proves nothing about completeness by itself.
fn apply_changelog_batch(
    store: &Store,
    binding: &str,
    ops: &[ChangelogOp],
    cursor: u64,
    resume: Option<&MirrorMeta>,
) -> Result<()> {
    let upserts: Vec<MirrorRow> = ops
        .iter()
        .filter_map(|op| match op {
            ChangelogOp::Upsert {
                target_dn: _,
                uuid,
                record,
                changed_at,
            } => Some(record.to_row(uuid.clone(), *changed_at)),
            ChangelogOp::DeleteUuid(_) | ChangelogOp::DeleteSerial(_) => None,
        })
        .collect();
    let uuids: Vec<&str> = ops
        .iter()
        .filter_map(|op| match op {
            ChangelogOp::DeleteUuid(uuid) => Some(uuid.as_str()),
            _ => None,
        })
        .collect();
    let serials: Vec<&[u8]> = ops
        .iter()
        .filter_map(|op| match op {
            ChangelogOp::DeleteSerial(serial) => Some(serial.as_slice()),
            _ => None,
        })
        .collect();
    if !upserts.is_empty() {
        store.upsert_rows(binding, &upserts)?;
    }
    if !uuids.is_empty() {
        store.delete_by_uuid(binding, &uuids)?;
    }
    if !serials.is_empty() {
        store.delete_by_serial(binding, &serials)?;
    }
    store.set_meta(
        binding,
        &MirrorMeta {
            feed_kind: "changelog".to_string(),
            cursor: Some(cursor.to_string()),
            complete: resume.is_some_and(|meta| meta.complete),
            last_sync: crate::source::unix_now()?,
            // A changelog sync is not a reconciliation; carry the bound
            // forward from whatever established it.
            last_full_poll: resume.and_then(|meta| meta.last_full_poll),
            // Batch-scoped figure, matching the other incremental feeds;
            // record_count semantics are a deferred minor.
            record_count: ops.len() as u64,
        },
    )
}

/// Degrade a binding's changelog feed position: cursor dropped,
/// completeness unproven — Task 3's rebuild-arm ordering, run BEFORE the
/// population clear so an interrupted reconciliation restarts the whole
/// migration (cursor-less) instead of resuming a delta onto unproven
/// state.
fn degrade_changelog_position(
    store: &Store,
    binding: &str,
    resume: Option<&MirrorMeta>,
) -> Result<()> {
    store.set_meta(
        binding,
        &MirrorMeta {
            feed_kind: "changelog".to_string(),
            cursor: None,
            complete: false,
            last_sync: crate::source::unix_now()?,
            last_full_poll: resume.and_then(|meta| meta.last_full_poll),
            record_count: 0,
        },
    )
}

/// Apply a changelog-feed reconciliation to the mirror: rebuild the
/// population and establish the durable cursor — in that order.
///
/// The position degrades ([`degrade_changelog_position`]) BEFORE the
/// clear, and the cursor — the max changenumber read before the poll — is
/// written only AFTER the population is reconciled. The durable invariant
/// after a completed reconciliation is therefore: cursor M with a
/// population reconciled at/after M was read. Any interruption leaves
/// `cursor: None`, so the next sync re-runs the whole reconciliation
/// (self-healing). Changes with a changenumber > M arrive via deltas
/// afterward; changes during the poll are idempotently re-delivered.
fn apply_changelog_reconciliation(
    store: &Store,
    binding: &str,
    records: Vec<StoredRecord>,
    max_changenumber: u64,
    resume: Option<&MirrorMeta>,
) -> Result<()> {
    reject_duplicate_serials(&records)?;
    degrade_changelog_position(store, binding, resume)?;
    let now = crate::source::unix_now()?;
    let rows: Vec<MirrorRow> = records.iter().map(|r| r.to_row(None, now)).collect();
    let record_count = rows.len() as u64;
    store.replace_population(binding, &rows)?;
    store.set_meta(
        binding,
        &MirrorMeta {
            feed_kind: "changelog".to_string(),
            cursor: Some(max_changenumber.to_string()),
            complete: true,
            last_sync: now,
            last_full_poll: Some(now),
            record_count,
        },
    )
}

impl RevocationSource for DogtagSyncSource {
    fn snapshot(&self, ca: &CaIdentity) -> Result<StatusSnapshot> {
        let binding = self.binding(ca);
        self.refresh(&binding)?;
        let rows = self.store.snapshot_rows(&binding)?;
        let now = crate::source::unix_now()?;
        let mut entries = BTreeMap::new();
        let mut not_after = BTreeMap::new();
        for row in rows {
            let status = match row.status {
                MirrorStatus::Good => CertificateStatus::Good,
                MirrorStatus::Revoked {
                    revoked_on,
                    rev_reason,
                } => CertificateStatus::Revoked {
                    revocation_time: revoked_on,
                    reason: rev_reason.and_then(crl_reason_from_u32),
                },
                // `snapshot_rows` filters excluded rows; a survivor is a
                // store-contract violation, never something to serve.
                MirrorStatus::Excluded => {
                    return Err(SignError::Config("excluded row in mirror snapshot".into()));
                }
            };
            if let Some(ts) = row.not_after {
                not_after.insert(row.serial.clone(), ts);
            }
            entries.insert(row.serial, status);
        }
        Ok(StatusSnapshot {
            entries,
            this_update: now,
            next_update: Some(
                now.checked_add(86400)
                    .ok_or_else(|| SignError::Config("source clock overflow".into()))?,
            ),
            not_after,
        })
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
    fn completeness(&self) -> CompletenessProof {
        let binding = self
            .last_binding
            .lock()
            .ok()
            .and_then(|guard| guard.clone());
        let Some(binding) = binding else {
            return CompletenessProof::Partial;
        };
        let Ok(Some(meta)) = self.store.get_meta(&binding) else {
            return CompletenessProof::Partial;
        };
        if !meta.complete {
            return CompletenessProof::Partial;
        }
        if meta.feed_kind == "timestamp" {
            // The timestamp feed cannot see deletions between full-poll
            // reconciliations, so its proof holds only within the
            // configured reconciliation bound.
            let Some(bound_secs) = self.config.reconcile_secs else {
                // No bound configured: the delete-view age is unbounded.
                // Config validation rejects this combination for
                // authoritative-complete claims; fail closed regardless.
                return CompletenessProof::Partial;
            };
            // A clock that cannot be read proves nothing.
            let Ok(now) = crate::source::unix_now() else {
                return CompletenessProof::Partial;
            };
            // `last_full_poll == None` while complete fails closed: the
            // timestamp feed treats a configured bound with no
            // reconciliation on record as reconcile-immediately, so
            // `None` surviving to proof evaluation means that reconcile
            // did not complete and the delete-view age is unknown. A
            // `u64::MAX` age sentinel would pass any bound (including a
            // configured `reconcile_secs = u64::MAX`) and print absurd
            // ages in the downgrade reason, so the explicit `None` arm
            // returns `Partial`: refuse to sign rather than upgrading an
            // unproven claim.
            match meta.last_full_poll {
                None => return CompletenessProof::Partial,
                Some(last) => {
                    let age_secs = now.saturating_sub(last);
                    if age_secs > bound_secs {
                        return CompletenessProof::StaleReconcile {
                            bound_secs,
                            age_secs,
                        };
                    }
                }
            }
        }
        CompletenessProof::Authoritative
    }
}

/// Whether the root DSE names the server as a 389 Directory Server.
///
/// A server that answers without saying so — no `vendorName`, a root DSE
/// the bind may not read, a result code other than success — is not one. A
/// connection that fails is an error: nothing is known about the server.
fn server_is_389ds(conn: &mut LdapConn) -> Result<bool> {
    let ldap3::SearchResult(entries, _) = conn
        .with_timeout(LDAP_OP_TIMEOUT)
        .search("", Scope::Base, "(objectClass=*)", vec!["vendorName"])
        .map_err(|e| SignError::Config(format!("LDAP root DSE read: {e}")))?;
    Ok(entries.into_iter().any(|entry| {
        SearchEntry::construct(entry)
            .attrs
            .iter()
            .any(|(name, values)| {
                name.eq_ignore_ascii_case("vendorName") && values.iter().any(|v| v.contains("389"))
            })
    }))
}

// ── Entry parsing ────────────────────────────────────────────────────────

/// Parse a `certificateRecord` LDAP entry into a serial and status.
fn parse_cert_entry(entry: &SearchEntry) -> Result<Option<StoredRecord>> {
    let attr = |name: &str| {
        entry
            .attrs
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case(name))
            .and_then(|(_, values)| {
                if values.len() == 1 {
                    values.first().map(String::as_str)
                } else {
                    None
                }
            })
    };
    let serial = attr("cn")
        .and_then(parse_cn_serial)
        .or_else(|| attr("serialno").and_then(parse_serialno))
        .ok_or_else(|| SignError::Config("missing or invalid certificate serial".into()))?;
    let status =
        attr("certStatus").ok_or_else(|| SignError::Config("missing certificate status".into()))?;
    // notAfter is best-effort: an unparsable or absent value leaves the entry
    // un-prunable rather than failing the whole refresh.
    let not_after = attr("notAfter").and_then(parse_generalized_time);
    let revoked = match status {
        "VALID" => None,
        "INVALID" | "EXPIRED" => {
            return Ok(Some(StoredRecord {
                serial,
                revoked: None,
                excluded: true,
                not_after,
            }));
        }
        "REVOKED" | "REVOKED_EXPIRED" => {
            // Dogtag writes `revokedOn` as GeneralizedTime
            // ("20261030173328Z") and the same date again as the first
            // field of `revInfo`. Epoch milliseconds are accepted too.
            let rev_info = attr("revInfo");
            let time = attr("revokedOn")
                .and_then(parse_revocation_time)
                .or_else(|| {
                    rev_info
                        .and_then(|info| info.split(';').next())
                        .and_then(parse_revocation_time)
                })
                .ok_or_else(|| SignError::Config("missing or invalid revocation time".into()))?;
            // The reason is the `CRLReasonExtension=<code>` field of
            // `revInfo`; Dogtag has no separate reason attribute. A
            // `revReason` attribute is read when a directory has one.
            let reason = match rev_info.and_then(rev_info_reason) {
                Some(code) => Some(code),
                None => attr("revReason"),
            }
            .map(|s| {
                s.parse::<u32>()
                    .ok()
                    .filter(|v| crl_reason_from_u32(*v).is_some())
                    .ok_or_else(|| SignError::Config("invalid revocation reason".into()))
            })
            .transpose()?;
            Some((time, reason))
        }
        _ => return Err(SignError::Config("unknown certificate status".into())),
    };
    Ok(Some(StoredRecord {
        serial,
        revoked,
        excluded: false,
        not_after,
    }))
}

/// A revocation date in Unix seconds: GeneralizedTime as Dogtag writes it,
/// or a bare integer taken as epoch milliseconds.
fn parse_revocation_time(s: &str) -> Option<u64> {
    let s = s.trim();
    unix_from_generalized_time(s).or_else(|| {
        if !s.is_empty() && s.bytes().all(|b| b.is_ascii_digit()) {
            s.parse::<u64>().ok().map(|ms| ms / 1000)
        } else {
            None
        }
    })
}

/// The reason code in a Dogtag `revInfo` value
/// (`<date>;CRLReasonExtension=<code>[;InvalidityDateExtension=<date>]`).
fn rev_info_reason(info: &str) -> Option<&str> {
    info.split(';')
        .skip(1)
        .find_map(|field| field.trim().strip_prefix("CRLReasonExtension="))
}

/// Parse a Dogtag `notAfter` LDAP value into a Unix timestamp.
///
/// 389 DS stores the value either as GeneralizedTime (`YYYYMMDDHHMMSS[Z]`) or,
/// in some Dogtag builds, as epoch milliseconds. Both are accepted; anything
/// else yields `None` so the entry stays un-prunable rather than failing sync.
fn parse_generalized_time(s: &str) -> Option<u64> {
    let s = s.trim();
    // Epoch-milliseconds form (all digits, 13+ chars) — same encoding as revokedOn.
    // 13 digits is ~2001 onward; 14 digits is reserved for GeneralizedTime below.
    if s.len() >= 13 && s.len() != 14 && s.bytes().all(|b| b.is_ascii_digit()) {
        return s.parse::<u64>().ok().map(|ms| ms / 1000);
    }
    unix_from_generalized_time(s)
}

/// Parse an LDAP GeneralizedTime (`YYYYMMDDHHMMSS`, optional trailing `Z`)
/// into Unix seconds. Strict: anything else yields `None`.
///
/// The timestamp feed's cursor and `modifyTimestamp` handling both go
/// through here; the epoch-milliseconds tolerance for Dogtag's
/// `revokedOn`/`notAfter` lives in [`parse_generalized_time`] only.
fn unix_from_generalized_time(s: &str) -> Option<u64> {
    let digits = s.strip_suffix('Z').unwrap_or(s);
    if digits.len() != 14 || !digits.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let num = |a: usize, b: usize| digits[a..b].parse::<i64>().ok();
    let year = num(0, 4)?;
    let month = num(4, 6)?;
    let day = num(6, 8)?;
    let hour = num(8, 10)?;
    let min = num(10, 12)?;
    let sec = num(12, 14)?;
    if !(1..=12).contains(&month) || !(1..=31).contains(&day) || hour > 23 || min > 59 || sec > 60 {
        return None;
    }
    // Days from the Unix epoch to the civil date (Howard Hinnant's algorithm).
    let y = if month <= 2 { year - 1 } else { year };
    let era = if y >= 0 { y } else { y - 399 } / 400;
    let yoe = y - era * 400;
    let doy = (153 * (if month > 2 { month - 3 } else { month + 9 }) + 2) / 5 + day - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    let days = era * 146097 + doe - 719468;
    let secs = days * 86400 + hour * 3600 + min * 60 + sec;
    u64::try_from(secs).ok()
}

/// Format Unix seconds as LDAP GeneralizedTime (`YYYYMMDDHHMMSSZ`, UTC).
///
/// Inverse of [`unix_from_generalized_time`]; the cursor format the
/// timestamp feed stores in `mirror_meta` and searches with.
fn generalized_time_from_unix(secs: u64) -> String {
    let days = (secs / 86400) as i64;
    let hour = (secs / 3600) % 24;
    let minute = (secs / 60) % 60;
    let second = secs % 60;
    // Civil date from days since 1970-01-01 (Howard Hinnant's
    // civil_from_days). `secs` is unsigned so `z` is always non-negative
    // and the algorithm's negative-era branch cannot occur.
    let z = days + 719_468;
    let era = z / 146_097;
    let doe = z - era * 146_097; // [0, 146096]
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365; // [0, 399]
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100); // [0, 365]
    let mp = (5 * doy + 2) / 153; // [0, 11]
    let day = doy - (153 * mp + 2) / 5 + 1; // [1, 31]
    let month = if mp < 10 { mp + 3 } else { mp - 9 }; // [1, 12]
    let year = if month <= 2 { y + 1 } else { y };
    format!("{year:04}{month:02}{day:02}{hour:02}{minute:02}{second:02}Z")
}

/// Parse a `cn` that names a certificate: a decimal, or hex with a `0x`
/// prefix. The one reading for a record's `cn` and for the `cn` of a
/// changelog target DN, so a deletion finds the row its record was stored
/// under. Bare hex digits are not a serial: `10` would be two numbers.
fn parse_cn_serial(s: &str) -> Option<SerialBytes> {
    if s.starts_with("0x") || s.starts_with("0X") {
        parse_hex_serial(s)
    } else {
        parse_decimal_serial(s)
    }
}

/// Parse a `serialno` value: `0x` hex, or the form Dogtag's
/// `BigIntegerMapper` writes, the decimal with its own length in two
/// digits in front (`0242` is 42, `101234567890` is 1234567890).
///
/// Nothing else is read. A plain decimal cannot be accepted beside the
/// prefixed form: `101234567890` is a valid value of both and names two
/// different certificates, and the status would go to one of them.
fn parse_serialno(s: &str) -> Option<SerialBytes> {
    if s.starts_with("0x") || s.starts_with("0X") {
        return parse_hex_serial(s);
    }
    if s.len() > 2 && s.is_char_boundary(2) {
        let (prefix, rest) = s.split_at(2);
        if prefix.bytes().all(|b| b.is_ascii_digit())
            && prefix.parse::<usize>().ok() == Some(rest.len())
        {
            return parse_decimal_serial(rest);
        }
    }
    None
}

/// Parse a hex serial like `0x2a` or `2a` into bytes.
fn parse_hex_serial(hex: &str) -> Option<SerialBytes> {
    let hex = hex
        .strip_prefix("0x")
        .or(hex.strip_prefix("0X"))
        .unwrap_or(hex);
    // Pad to even length
    let hex = if hex.len() % 2 != 0 {
        format!("0{hex}")
    } else {
        hex.to_string()
    };
    if hex.len() > 40 || hex.is_empty() {
        return None;
    }
    let bytes = hex::decode(&hex).ok()?;
    let first = bytes
        .iter()
        .position(|b| *b != 0)
        .unwrap_or(bytes.len() - 1);
    Some(bytes[first..].to_vec())
}

/// Parse a decimal serial string into big-endian bytes.
fn parse_decimal_serial(dec: &str) -> Option<SerialBytes> {
    if dec.is_empty() || dec.len() > 49 || !dec.bytes().all(|c| c.is_ascii_digit()) {
        return None;
    }
    let n = num_bigint::BigUint::parse_bytes(dec.as_bytes(), 10)?;
    let bytes = n.to_bytes_be();
    if bytes.len() > 20 {
        None
    } else if bytes.is_empty() {
        Some(vec![0])
    } else {
        Some(bytes)
    }
}

/// Map a Dogtag revocation reason integer to a `CrlReason`.
fn crl_reason_from_u32(code: u32) -> Option<CrlReason> {
    match code {
        0 => Some(CrlReason::Unspecified),
        1 => Some(CrlReason::KeyCompromise),
        2 => Some(CrlReason::CaCompromise),
        3 => Some(CrlReason::AffiliationChanged),
        4 => Some(CrlReason::Superseded),
        5 => Some(CrlReason::CessationOfOperation),
        6 => Some(CrlReason::CertificateHold),
        8 => Some(CrlReason::RemoveFromCRL),
        9 => Some(CrlReason::PrivilegeWithdrawn),
        10 => Some(CrlReason::AaCompromise),
        _ => None,
    }
}

// ── Legacy checkpoint migration ──────────────────────────────────────────

/// Read a legacy JSON checkpoint for `binding`, rejecting foreign bindings,
/// other format versions, incomplete states, and legacy cookie-only files
/// (which carry no population and require reconstruction).
fn load_legacy_checkpoint(path: &Path, binding: &str) -> Option<Checkpoint> {
    let state: Checkpoint = serde_json::from_slice(&std::fs::read(path).ok()?).ok()?;
    (state.version == 1 && state.binding == binding && state.complete).then_some(state)
}

/// Import a legacy JSON checkpoint into the mirror for `binding`: rows via
/// value-diffing upserts, feed position and completeness via `mirror_meta`.
///
/// A no-op when the binding already has meta — an initialized mirror is
/// never clobbered by a stale checkpoint file, and import never deletes.
/// Record keys are directory entryUUIDs only when the checkpoint carries a
/// syncrepl cookie (the full-poll fallback keyed its records by serial
/// hex), so cookie-less imports store no `entry_uuid` rather than a
/// serial-hex impostor that later delete-by-uuid lookups could never match.
/// Returns whether an import happened.
fn import_legacy_checkpoint(store: &Store, binding: &str, legacy: &Checkpoint) -> Result<bool> {
    if store.get_meta(binding)?.is_some() {
        return Ok(false);
    }
    let now = crate::source::unix_now()?;
    let keyed_by_uuid = legacy.cookie.is_some();
    let rows: Vec<MirrorRow> = legacy
        .records
        .iter()
        .map(|(key, record)| record.to_row(keyed_by_uuid.then(|| key.clone()), now))
        .collect();
    let record_count = rows.len() as u64;
    store.upsert_rows(binding, &rows)?;
    store.set_meta(
        binding,
        &MirrorMeta {
            feed_kind: if keyed_by_uuid {
                "syncrepl"
            } else {
                "fullpoll"
            }
            .to_string(),
            cursor: legacy.cookie.as_deref().map(encode_cursor),
            complete: legacy.complete,
            last_sync: now,
            // The legacy format records no reconciliation timestamp.
            last_full_poll: None,
            record_count,
        },
    )?;
    Ok(true)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_hex_serial_with_prefix() {
        assert_eq!(parse_hex_serial("0x2a"), Some(vec![0x2a]));
        assert_eq!(parse_hex_serial("0X2A"), Some(vec![0x2a]));
    }

    #[test]
    fn parse_generalized_time_forms() {
        // GeneralizedTime with and without the trailing Z. 2001-09-09T01:46:40Z.
        assert_eq!(
            parse_generalized_time("20010909014640Z"),
            Some(1_000_000_000)
        );
        assert_eq!(
            parse_generalized_time("20010909014640"),
            Some(1_000_000_000)
        );
        // Epoch-milliseconds form (same encoding Dogtag uses for revokedOn).
        assert_eq!(parse_generalized_time("1000000000000"), Some(1_000_000_000));
        // The Unix epoch itself.
        assert_eq!(parse_generalized_time("19700101000000Z"), Some(0));
        // Malformed values are rejected so the entry stays un-prunable.
        assert_eq!(parse_generalized_time("not-a-time"), None);
        assert_eq!(parse_generalized_time("20011301000000Z"), None); // month 13
        assert_eq!(parse_generalized_time("2001090901"), None); // too short
    }

    #[test]
    fn parse_hex_serial_without_prefix() {
        assert_eq!(parse_hex_serial("ff01"), Some(vec![0xff, 0x01]));
    }

    #[test]
    fn parse_hex_serial_odd_length() {
        assert_eq!(parse_hex_serial("0xabc"), Some(vec![0x0a, 0xbc]));
    }

    #[test]
    fn parse_decimal_serial_basic() {
        assert_eq!(parse_decimal_serial("42"), Some(vec![42]));
        assert_eq!(parse_decimal_serial("256"), Some(vec![1, 0]));
    }

    #[test]
    fn crl_reason_mapping() {
        assert_eq!(crl_reason_from_u32(1), Some(CrlReason::KeyCompromise));
        assert_eq!(crl_reason_from_u32(4), Some(CrlReason::Superseded));
        assert_eq!(crl_reason_from_u32(99), None);
    }

    #[test]
    fn encode_sync_request_no_cookie() {
        let data = encode_sync_request(1, None);
        // SEQUENCE { ENUMERATED(1) }
        assert_eq!(data[0], 0x30); // SEQUENCE
        assert_eq!(data[2], 0x0a); // ENUMERATED tag
        assert_eq!(data[4], 0x01); // refreshOnly
    }

    #[test]
    fn encode_sync_request_with_cookie() {
        let cookie = b"test-cookie";
        let data = encode_sync_request(1, Some(cookie));
        assert_eq!(data[0], 0x30); // SEQUENCE
        assert_eq!(data[2], 0x0a); // ENUMERATED tag
        assert_eq!(data[4], 0x01); // refreshOnly
        assert_eq!(data[5], 0x04); // OCTET STRING tag
    }

    #[test]
    fn connect_rejects_invalid_tls_mode() {
        let err = connect("ldap://ds.example:389", "bogus", None).unwrap_err();
        assert!(
            matches!(err, SignError::Config(m) if m.contains("invalid tls mode")),
            "expected invalid-tls-mode config error"
        );
    }

    #[test]
    fn connect_ldaps_requires_ldaps_scheme() {
        // tls="ldaps" over a plaintext ldap:// URL is a configuration error and
        // must be caught before any bind is attempted.
        let err = connect("ldap://ds.example:389", "ldaps", None).unwrap_err();
        assert!(
            matches!(err, SignError::Config(m) if m.contains("requires an ldaps:// URL")),
            "expected ldaps-scheme config error"
        );
    }

    #[test]
    fn client_config_rejects_empty_ca_pem() {
        let mut f = tempfile::NamedTempFile::new().unwrap();
        std::io::Write::write_all(&mut f, b"not a pem\n").unwrap();
        let err = client_config_with_ca(f.path()).unwrap_err();
        assert!(
            matches!(err, SignError::Config(m) if m.contains("no certificates found")),
            "expected empty-CA config error"
        );
    }
    #[test]
    fn large_serials_are_supported_and_bounded() {
        assert_eq!(
            parse_decimal_serial("340282366920938463463374607431768211456"),
            Some([vec![1], vec![0; 16]].concat())
        );
        assert!(
            parse_decimal_serial("1461501637330902918203684832716283019655932542976").is_none()
        );
        assert!(parse_decimal_serial("-1").is_none());
        assert_eq!(parse_hex_serial("0x0001"), Some(vec![1]));
    }
    #[test]
    fn missing_status_is_never_good_and_invalid_is_explicit() {
        let mut entry = SearchEntry {
            dn: "cn=42".into(),
            attrs: [("cn".into(), vec!["42".into()])].into(),
            bin_attrs: Default::default(),
        };
        assert!(parse_cert_entry(&entry).is_err());
        entry
            .attrs
            .insert("certStatus".into(), vec!["INVALID".into()]);
        assert!(parse_cert_entry(&entry).unwrap().unwrap().excluded);
        entry
            .attrs
            .insert("certStatus".into(), vec!["VALID".into()]);
        assert!(!parse_cert_entry(&entry).unwrap().unwrap().excluded);
    }
    // ── Store-backed migration / sync tests ─────────────────────────────

    fn open_store(dir: &std::path::Path) -> Store {
        Store::open_sqlite(&dir.join("mirror.sqlite3")).unwrap()
    }

    fn sync_state(
        state: ldap3::controls::EntryState,
        uuid: [u8; 16],
    ) -> ldap3::controls::SyncState {
        ldap3::controls::SyncState {
            state,
            entry_uuid: uuid.to_vec(),
            cookie: None,
        }
    }

    fn stored_record(
        serial: &[u8],
        revoked: Option<(u64, Option<u32>)>,
        excluded: bool,
        not_after: Option<u64>,
    ) -> StoredRecord {
        StoredRecord {
            serial: serial.to_vec(),
            revoked,
            excluded,
            not_after,
        }
    }

    fn legacy_checkpoint(
        binding: &str,
        cookie: Option<Vec<u8>>,
        complete: bool,
        records: Vec<(String, StoredRecord)>,
    ) -> Checkpoint {
        Checkpoint {
            version: 1,
            binding: binding.to_string(),
            cookie,
            records: records.into_iter().collect(),
            complete,
        }
    }

    /// Write a legacy checkpoint in the retired `save_checkpoint` format
    /// (serde_json over the same struct — a byte-identical payload).
    fn write_legacy_checkpoint(path: &Path, checkpoint: &Checkpoint) {
        std::fs::write(path, serde_json::to_vec(checkpoint).unwrap()).unwrap();
    }

    fn test_config(cookie_path: &Path) -> DogtagSyncConfig {
        DogtagSyncConfig {
            ldap_url: "ldap://127.0.0.1:1".into(),
            base_dn: "ou=certificateRepository,ou=ca,o=test".into(),
            bind_dn: "cn=Directory Manager".into(),
            bind_password: "secret".into(),
            cookie_path: cookie_path.to_path_buf(),
            filter: "(objectClass=certificateRecord)".into(),
            tls: "none".into(),
            ca_cert: None,
            feed: FeedKind::Syncrepl,
            reconcile_secs: None,
            mirror_backend: "sqlite".into(),
            mirror_dsn: None,
        }
    }

    #[test]
    fn legacy_checkpoint_imports_into_empty_store() {
        let dir = tempfile::tempdir().unwrap();
        let store = open_store(dir.path());

        // A fullpoll-produced legacy checkpoint (no cookie): one good, one
        // revoked, one excluded record.
        let path_a = dir.path().join("checkpoint-a");
        write_legacy_checkpoint(
            &path_a,
            &legacy_checkpoint(
                "source-a",
                None,
                true,
                vec![
                    (
                        "2a".into(),
                        stored_record(&[0x2a], None, false, Some(1_000_000_000)),
                    ),
                    (
                        "2b".into(),
                        stored_record(&[0x2b], Some((1, Some(1))), false, None),
                    ),
                    ("2c".into(), stored_record(&[0x2c], None, true, None)),
                ],
            ),
        );
        let legacy = load_legacy_checkpoint(&path_a, "source-a").unwrap();
        assert!(import_legacy_checkpoint(&store, "source-a", &legacy).unwrap());

        // Servable rows import with status and not_after; the excluded row
        // is stored (point lookups see it) but filtered from enumeration.
        let rows = store.snapshot_rows("source-a").unwrap();
        assert_eq!(
            rows.iter().map(|r| r.serial.clone()).collect::<Vec<_>>(),
            vec![vec![0x2a], vec![0x2b]]
        );
        assert_eq!(rows[0].not_after, Some(1_000_000_000));
        assert_eq!(
            rows[1].status,
            MirrorStatus::Revoked {
                revoked_on: 1,
                rev_reason: Some(1)
            }
        );
        assert_eq!(
            store
                .point_lookup("source-a", &[0x2c])
                .unwrap()
                .unwrap()
                .status,
            MirrorStatus::Excluded
        );
        let meta = store.get_meta("source-a").unwrap().unwrap();
        assert!(meta.complete, "imported completeness flag is preserved");
        assert_eq!(meta.feed_kind, "fullpoll");
        assert_eq!(meta.cursor, None);
        assert_eq!(meta.record_count, 3);

        // A syncrepl-produced legacy checkpoint (cookie present): record
        // keys are directory entryUUIDs and must import as entry_uuid so
        // delta deletes keep resolving; the cookie resumes the feed
        // position.
        let path_b = dir.path().join("checkpoint-b");
        write_legacy_checkpoint(
            &path_b,
            &legacy_checkpoint(
                "source-b",
                Some(vec![9, 9]),
                true,
                vec![("uuid-1".into(), stored_record(&[0x0a], None, false, None))],
            ),
        );
        let legacy = load_legacy_checkpoint(&path_b, "source-b").unwrap();
        assert!(import_legacy_checkpoint(&store, "source-b", &legacy).unwrap());
        let row = store.point_lookup("source-b", &[0x0a]).unwrap().unwrap();
        assert_eq!(row.entry_uuid, Some("uuid-1".to_string()));
        let meta = store.get_meta("source-b").unwrap().unwrap();
        assert_eq!(meta.feed_kind, "syncrepl");
        assert_eq!(meta.cursor, Some("syncrepl:0909".to_string()));

        // An imported binding is never re-imported (the meta guard).
        let legacy = load_legacy_checkpoint(&path_a, "source-a").unwrap();
        assert!(!import_legacy_checkpoint(&store, "source-a", &legacy).unwrap());
    }

    #[test]
    fn migration_is_noop_when_store_nonempty() {
        let dir = tempfile::tempdir().unwrap();
        let store = open_store(dir.path());

        // An initialized binding, as any successful sync leaves it: rows
        // plus meta.
        apply_full_poll(
            &store,
            "source-a",
            vec![
                stored_record(&[0x01], None, false, None),
                stored_record(&[0x02], Some((9, None)), false, None),
            ],
        )
        .unwrap();
        let before_rows = store.snapshot_rows("source-a").unwrap();
        let before_meta = store.get_meta("source-a").unwrap().unwrap();

        // A legacy file for the same binding exists — it must not clobber.
        let path = dir.path().join("checkpoint");
        write_legacy_checkpoint(
            &path,
            &legacy_checkpoint(
                "source-a",
                None,
                true,
                vec![("ff".into(), stored_record(&[0xff], None, false, None))],
            ),
        );
        let legacy = load_legacy_checkpoint(&path, "source-a").unwrap();
        assert!(!import_legacy_checkpoint(&store, "source-a", &legacy).unwrap());

        assert_eq!(store.snapshot_rows("source-a").unwrap(), before_rows);
        assert_eq!(store.get_meta("source-a").unwrap().unwrap(), before_meta);
        assert_eq!(store.point_lookup("source-a", &[0xff]).unwrap(), None);
    }

    #[test]
    fn a_full_read_with_one_serial_twice_is_refused_before_any_write() {
        let dir = tempfile::tempdir().unwrap();
        let store = open_store(dir.path());
        apply_full_poll(
            &store,
            "ca",
            vec![stored_record(&[0x01], Some((55, Some(1))), false, None)],
        )
        .unwrap();
        let before = (
            store.snapshot_rows("ca").unwrap(),
            store.get_meta("ca").unwrap(),
        );

        // Two records, one serial, one revoked and one not: which the
        // mirror kept depended on the order the directory returned them in.
        let twice = || {
            vec![
                stored_record(&[0x01], Some((55, Some(1))), false, None),
                stored_record(&[0x02], None, false, None),
                stored_record(&[0x01], None, false, None),
            ]
        };
        let refused = apply_full_poll(&store, "ca", twice()).unwrap_err();
        assert!(
            refused
                .to_string()
                .contains("duplicate certificate serial 01"),
            "{refused}"
        );
        let refused = apply_changelog_reconciliation(&store, "ca", twice(), 7, before.1.as_ref())
            .unwrap_err();
        assert!(refused.to_string().contains("duplicate"), "{refused}");
        assert_eq!(
            (
                store.snapshot_rows("ca").unwrap(),
                store.get_meta("ca").unwrap()
            ),
            before
        );
    }

    #[test]
    fn full_poll_replaces_population() {
        let dir = tempfile::tempdir().unwrap();
        let store = open_store(dir.path());

        apply_full_poll(
            &store,
            "ca",
            vec![
                stored_record(&[0x01], None, false, None),
                stored_record(&[0x02], None, false, Some(2_000_000_000)),
                stored_record(&[0x03], None, true, None),
            ],
        )
        .unwrap();
        let first = store.snapshot_rows("ca").unwrap();
        assert_eq!(first.len(), 2, "excluded row is not servable");
        let identical_changed_at = first[0].changed_at;

        // Next poll: 0x01 value-identical, 0x02 revoked, 0x03 absent, 0x04
        // new.
        apply_full_poll(
            &store,
            "ca",
            vec![
                stored_record(&[0x01], None, false, None),
                stored_record(&[0x02], Some((55, Some(1))), false, Some(2_000_000_000)),
                stored_record(&[0x04], None, false, None),
            ],
        )
        .unwrap();

        let rows = store.snapshot_rows("ca").unwrap();
        assert_eq!(
            rows.iter().map(|r| r.serial.clone()).collect::<Vec<_>>(),
            vec![vec![0x01], vec![0x02], vec![0x04]],
            "absent serials are deleted, changed rows updated"
        );
        assert_eq!(
            rows[1].status,
            MirrorStatus::Revoked {
                revoked_on: 55,
                rev_reason: Some(1)
            }
        );
        // The value-identical row's changed_at is untouched even though the
        // poll stamped a later time on the input.
        assert_eq!(rows[0].changed_at, identical_changed_at);

        let meta = store.get_meta("ca").unwrap().unwrap();
        assert_eq!(meta.feed_kind, "fullpoll");
        assert!(meta.complete);
        assert!(meta.last_full_poll.is_some());
        assert_eq!(meta.record_count, 3);
    }

    #[test]
    fn syncrepl_present_pruning_via_store() {
        use ldap3::controls::{EntryState, SyncState};
        let dir = tempfile::tempdir().unwrap();
        let store = open_store(dir.path());

        let state = |st: EntryState, uuid: [u8; 16]| SyncState {
            state: st,
            entry_uuid: uuid.to_vec(),
            cookie: None,
        };
        let record = |n: u8| stored_record(&[n], None, false, None);

        // Initial refresh: uuids A and B added.
        let mut batch = SyncBatch::new(1_000);
        batch
            .apply_entry(state(EntryState::Add, [1; 16]), Some(record(1)))
            .unwrap();
        batch
            .apply_entry(state(EntryState::Add, [2; 16]), Some(record(2)))
            .unwrap();
        batch.finish(None, false);
        batch.apply(&store, "ca", None).unwrap();
        assert_eq!(store.snapshot_rows("ca").unwrap().len(), 2);

        // refreshPresent batch: A re-presented, C added then explicitly
        // deleted (stream order), B absent — pruned by the present set.
        let mut batch = SyncBatch::new(2_000);
        batch
            .apply_entry(state(EntryState::Present, [1; 16]), None)
            .unwrap();
        batch
            .apply_entry(state(EntryState::Add, [3; 16]), Some(record(3)))
            .unwrap();
        batch
            .apply_entry(state(EntryState::Delete, [3; 16]), None)
            .unwrap();
        batch.finish(Some(vec![9, 9]), false);
        batch.apply(&store, "ca", None).unwrap();

        let rows = store.snapshot_rows("ca").unwrap();
        assert_eq!(
            rows.iter().map(|r| r.serial.clone()).collect::<Vec<_>>(),
            vec![vec![0x01]],
            "B pruned by retain_uuids; C added then deleted"
        );
        let meta = store.get_meta("ca").unwrap().unwrap();
        assert_eq!(meta.feed_kind, "syncrepl");
        assert_eq!(meta.cursor, Some("syncrepl:0909".to_string()));
        assert!(meta.complete);

        // refreshDeletes variant: deletions were explicit, so nothing is
        // pruned — A survives without being re-presented.
        let mut batch = SyncBatch::new(3_000);
        batch
            .apply_entry(state(EntryState::Add, [4; 16]), Some(record(4)))
            .unwrap();
        batch.finish(None, true);
        batch.apply(&store, "ca", None).unwrap();
        let rows = store.snapshot_rows("ca").unwrap();
        assert_eq!(
            rows.iter().map(|r| r.serial.clone()).collect::<Vec<_>>(),
            vec![vec![0x01], vec![0x04]]
        );

        // A rebuild exchange (started cookie-less — initial refresh or the
        // syncRefreshRequired retry) clears the population before applying,
        // so rows it does not re-deliver are gone even under the
        // refreshDeletes variant.
        let mut batch = SyncBatch::new(4_000);
        batch.rebuild = true;
        batch
            .apply_entry(state(EntryState::Add, [5; 16]), Some(record(5)))
            .unwrap();
        batch.finish(Some(vec![1]), true);
        batch.apply(&store, "ca", None).unwrap();
        let rows = store.snapshot_rows("ca").unwrap();
        assert_eq!(
            rows.iter().map(|r| r.serial.clone()).collect::<Vec<_>>(),
            vec![vec![0x05]]
        );
        let meta = store.get_meta("ca").unwrap().unwrap();
        assert_eq!(meta.cursor, Some("syncrepl:01".to_string()));
    }

    #[test]
    fn an_incremental_exchange_without_a_present_phase_never_prunes_by_absence() {
        use ldap3::controls::EntryState;
        let dir = tempfile::tempdir().unwrap();
        let store = open_store(dir.path());
        let record = |n: u8| stored_record(&[n], None, false, None);
        let revoked = stored_record(&[2], Some((1_700_000_000, Some(1))), false, None);

        // The population: 1 good, 2 revoked, 3 good.
        let mut batch = SyncBatch::new(1_000);
        batch.rebuild = true;
        for (uuid, rec) in [(1, record(1)), (2, revoked), (3, record(3))] {
            batch
                .apply_entry(sync_state(EntryState::Add, [uuid; 16]), Some(rec))
                .unwrap();
        }
        batch.finish(Some(vec![1]), false);
        batch.settle_absent(false).unwrap();
        batch.apply(&store, "ca", None).unwrap();
        assert_eq!(store.snapshot_rows("ca").unwrap().len(), 3);

        // An incremental exchange: one entry changed, nothing named present,
        // refreshDeletes FALSE.
        let incremental = || {
            let mut batch = SyncBatch::new(2_000);
            batch.cookie = Some(vec![1]);
            batch
                .apply_entry(sync_state(EntryState::Modify, [3; 16]), Some(record(3)))
                .unwrap();
            batch.finish(Some(vec![2]), false);
            batch
        };

        // From a server that is not known to be a 389 DS it is not applied:
        // the exchange asks for an initial refresh instead, which rebuilds
        // the population whatever the server meant.
        let mut batch = incremental();
        let refused = batch.settle_absent(false).unwrap_err();
        assert!(
            matches!(&refused, SignError::Config(m) if m == SYNC_REFRESH_REQUIRED),
            "{refused}"
        );
        assert_eq!(store.snapshot_rows("ca").unwrap().len(), 3);
        assert_eq!(
            store.get_meta("ca").unwrap().unwrap().cursor,
            Some("syncrepl:01".to_string())
        );

        // From a 389 DS it is changes only: the revoked certificate the
        // server did not mention is still there.
        let mut batch = incremental();
        batch.settle_absent(true).unwrap();
        batch.apply(&store, "ca", None).unwrap();
        let rows = store.snapshot_rows("ca").unwrap();
        assert_eq!(rows.len(), 3);
        assert!(matches!(rows[1].status, MirrorStatus::Revoked { .. }));

        // A present phase is the one thing that prunes by absence.
        let mut batch = SyncBatch::new(3_000);
        batch.cookie = Some(vec![2]);
        batch
            .apply_entry(sync_state(EntryState::Present, [1; 16]), None)
            .unwrap();
        batch.finish(Some(vec![3]), false);
        batch.settle_absent(false).unwrap();
        batch.apply(&store, "ca", None).unwrap();
        assert_eq!(store.snapshot_rows("ca").unwrap().len(), 1);
    }

    #[test]
    fn duplicate_serials_reject_the_batch_before_any_write() {
        use ldap3::controls::EntryState;
        let dir = tempfile::tempdir().unwrap();
        let store = open_store(dir.path());

        // An initialized binding to observe against.
        let mut seed = SyncBatch::new(1_000);
        seed.apply_entry(
            sync_state(EntryState::Add, [1; 16]),
            Some(stored_record(&[0x01], None, false, None)),
        )
        .unwrap();
        seed.finish(None, false);
        seed.apply(&store, "ca", None).unwrap();
        let before_rows = store.snapshot_rows("ca").unwrap();
        let before_meta = store.get_meta("ca").unwrap().unwrap();

        // Two different uuids carrying the same serial — a clone
        // misconfiguration with conflicting statuses that would otherwise
        // coalesce last-write-wins, order-dependently.
        let mut batch = SyncBatch::new(2_000);
        batch
            .apply_entry(
                sync_state(EntryState::Add, [2; 16]),
                Some(stored_record(&[0x2a], None, false, None)),
            )
            .unwrap();
        batch
            .apply_entry(
                sync_state(EntryState::Add, [3; 16]),
                Some(stored_record(&[0x2a], Some((9, None)), false, None)),
            )
            .unwrap();
        batch.finish(None, false);
        let err = batch.apply(&store, "ca", None).unwrap_err();
        assert!(
            matches!(err, SignError::Config(ref m) if m.contains("duplicate certificate serial")
                && m.contains(hex::encode([0x2a]).as_str())),
            "expected duplicate-serial rejection naming the serial: {err:?}"
        );

        // The batch was rejected before any write: rows and meta unchanged.
        assert_eq!(store.snapshot_rows("ca").unwrap(), before_rows);
        assert_eq!(store.get_meta("ca").unwrap().unwrap(), before_meta);
    }

    #[test]
    fn interrupted_rebuild_self_heals_from_degraded_meta() {
        use ldap3::controls::EntryState;
        let dir = tempfile::tempdir().unwrap();
        let store = open_store(dir.path());

        // A healthy synced binding: population plus a cookie'd, complete
        // meta.
        let mut healthy = SyncBatch::new(1_000);
        healthy
            .apply_entry(
                sync_state(EntryState::Add, [1; 16]),
                Some(stored_record(&[0x01], None, false, None)),
            )
            .unwrap();
        healthy
            .apply_entry(
                sync_state(EntryState::Add, [2; 16]),
                Some(stored_record(&[0x02], None, false, None)),
            )
            .unwrap();
        healthy.finish(Some(vec![7, 7]), false);
        healthy.apply(&store, "ca", None).unwrap();
        let meta = store.get_meta("ca").unwrap().unwrap();
        assert_eq!(meta.cursor, Some("syncrepl:0707".to_string()));
        assert!(meta.complete);

        // A rebuild exchange interrupted right after the population clear —
        // the crash window between the clear and the final meta write. The
        // population is wiped, but the meta written *before* the clear is
        // degraded: cursor gone, completeness unproven. The next sync must
        // not be able to resume the old position onto the wiped population.
        let mut interrupted = SyncBatch::new(2_000);
        interrupted.rebuild = true;
        interrupted.interrupt_after_clear = true;
        interrupted
            .apply_entry(
                sync_state(EntryState::Add, [3; 16]),
                Some(stored_record(&[0x03], None, false, None)),
            )
            .unwrap();
        interrupted.finish(Some(vec![8, 8]), false);
        assert!(interrupted.apply(&store, "ca", None).is_err());

        let meta = store.get_meta("ca").unwrap().unwrap();
        assert_eq!(
            meta.cursor, None,
            "interrupted rebuild must degrade the cursor"
        );
        assert!(
            !meta.complete,
            "interrupted rebuild must not claim completeness"
        );
        assert!(
            store.snapshot_rows("ca").unwrap().is_empty(),
            "population was cleared by the interrupted rebuild"
        );

        // Self-heal: the degraded cursor makes the next exchange cookie-less
        // (rebuild), which re-delivers and restores the full population.
        let mut heal = SyncBatch::new(3_000);
        heal.rebuild = true;
        heal.apply_entry(
            sync_state(EntryState::Add, [3; 16]),
            Some(stored_record(&[0x03], None, false, None)),
        )
        .unwrap();
        heal.apply_entry(
            sync_state(EntryState::Add, [4; 16]),
            Some(stored_record(&[0x04], None, false, None)),
        )
        .unwrap();
        heal.finish(Some(vec![9, 9]), false);
        heal.apply(&store, "ca", None).unwrap();

        let rows = store.snapshot_rows("ca").unwrap();
        assert_eq!(
            rows.iter().map(|r| r.serial.clone()).collect::<Vec<_>>(),
            vec![vec![0x03], vec![0x04]]
        );
        let meta = store.get_meta("ca").unwrap().unwrap();
        assert_eq!(meta.cursor, Some("syncrepl:0909".to_string()));
        assert!(meta.complete);
    }

    #[test]
    fn snapshot_reads_from_store_not_memory() {
        let dir = tempfile::tempdir().unwrap();
        let store = Arc::new(open_store(dir.path()));
        let mut source =
            DogtagSyncSource::new(test_config(&dir.path().join("checkpoint")), store.clone());
        // Skip the directory sync: pin the store-backed serving path
        // without a live directory.
        source.offline = true;
        let ca = CaIdentity {
            label: "test".into(),
            issuer_name_der: b"name".to_vec(),
            issuer_key_bytes: b"key".to_vec(),
        };
        let binding = source.binding(&ca);

        apply_full_poll(
            &store,
            &binding,
            vec![
                stored_record(&[0x01], None, false, Some(1_000_000_000)),
                stored_record(&[0x02], Some((7, Some(1))), false, None),
                stored_record(&[0x03], None, true, None),
            ],
        )
        .unwrap();

        let snap = source.snapshot(&ca).unwrap();
        assert_eq!(snap.entries.len(), 2, "excluded row is not served");
        assert!(matches!(snap.entries[&vec![0x01]], CertificateStatus::Good));
        assert!(matches!(
            snap.entries[&vec![0x02]],
            CertificateStatus::Revoked {
                revocation_time: 7,
                ..
            }
        ));
        assert_eq!(snap.not_after.get(&vec![0x01]), Some(&1_000_000_000));
        assert!(!snap.not_after.contains_key(&vec![0x02]));

        // Mutating the store behind the source's back changes the served
        // snapshot — there is no in-memory copy of the population.
        apply_full_poll(
            &store,
            &binding,
            vec![stored_record(&[0x01], None, false, None)],
        )
        .unwrap();
        let snap = source.snapshot(&ca).unwrap();
        assert_eq!(snap.entries.len(), 1);
    }

    /// The source-backed arms of the completeness proof, driven against
    /// meta written straight to the store (the offline seam above): the
    /// fail-closed conditions prove `Partial`, a delete-seeing feed
    /// proven complete is `Authoritative`, and the timestamp feed's
    /// delete-view bound downgrades only past the boundary.
    #[test]
    fn completeness_offline_arms() {
        let dir = tempfile::tempdir().unwrap();
        let store = Arc::new(open_store(dir.path()));
        let mut source =
            DogtagSyncSource::new(test_config(&dir.path().join("checkpoint")), store.clone());
        source.offline = true;
        let ca = CaIdentity {
            label: "test".into(),
            issuer_name_der: b"name".to_vec(),
            issuer_key_bytes: b"key".to_vec(),
        };

        // No sync landed yet: nothing is proven for any binding.
        assert_eq!(source.completeness(), CompletenessProof::Partial);

        let binding = source.binding(&ca);
        source.remember_binding(&binding);
        let meta = |feed_kind: &str, complete: bool, last_full_poll: Option<u64>| MirrorMeta {
            feed_kind: feed_kind.to_string(),
            cursor: (feed_kind == "timestamp").then(|| generalized_time_from_unix(1_000)),
            complete,
            last_sync: 1_000,
            last_full_poll,
            record_count: 0,
        };

        // No meta at all: unproven.
        assert_eq!(source.completeness(), CompletenessProof::Partial);

        // complete = false: unproven on every feed.
        store
            .set_meta(&binding, &meta("fullpoll", false, Some(1_000)))
            .unwrap();
        assert_eq!(source.completeness(), CompletenessProof::Partial);

        // A feed that sees deletions, proven complete: authoritative.
        store
            .set_meta(&binding, &meta("fullpoll", true, Some(1_000)))
            .unwrap();
        assert_eq!(source.completeness(), CompletenessProof::Authoritative);

        // The timestamp feed with no bound configured: the delete-view
        // age is unbounded, fail closed.
        store
            .set_meta(&binding, &meta("timestamp", true, Some(1_000)))
            .unwrap();
        assert_eq!(source.completeness(), CompletenessProof::Partial);

        source.config.reconcile_secs = Some(3_600);

        // The timestamp feed with no reconciliation on record fails
        // closed — the feed reconciles immediately in that shape, so a
        // surviving `None` means the reconcile did not complete.
        store
            .set_meta(&binding, &meta("timestamp", true, None))
            .unwrap();
        assert_eq!(source.completeness(), CompletenessProof::Partial);

        // A fresh-enough delete view is authoritative.
        let now = crate::source::unix_now().unwrap();
        store
            .set_meta(&binding, &meta("timestamp", true, Some(now)))
            .unwrap();
        assert_eq!(source.completeness(), CompletenessProof::Authoritative);

        // The bound is strict: age == bound is fresh, age just past it
        // downgrades with the exact figures. Both stamps are sampled
        // off the clock and retried when the wall second ticks between
        // the stamp and the evaluation — a tick moves the age, it can
        // never flip correctness.
        let mut fresh_at_bound = false;
        for _ in 0..64 {
            let now = crate::source::unix_now().unwrap();
            store
                .set_meta(&binding, &meta("timestamp", true, Some(now - 3_600)))
                .unwrap();
            match source.completeness() {
                CompletenessProof::Authoritative => {
                    fresh_at_bound = true;
                    break;
                }
                // The clock moved after the stamp: resample and retry.
                CompletenessProof::StaleReconcile { age_secs, .. } if age_secs > 3_600 => {}
                proof => panic!("age == bound must stay fresh, got {proof:?}"),
            }
        }
        assert!(
            fresh_at_bound,
            "age == bound is fresh: the downgrade comparison is strict"
        );

        let mut stale_over_bound = false;
        for _ in 0..64 {
            let now = crate::source::unix_now().unwrap();
            store
                .set_meta(&binding, &meta("timestamp", true, Some(now - 3_601)))
                .unwrap();
            match source.completeness() {
                CompletenessProof::StaleReconcile {
                    bound_secs: 3_600,
                    age_secs: 3_601,
                } => {
                    stale_over_bound = true;
                    break;
                }
                CompletenessProof::StaleReconcile { age_secs, .. } if age_secs > 3_601 => {}
                proof => panic!(
                    "age just past the bound must downgrade with the exact figures, got {proof:?}"
                ),
            }
        }
        assert!(stale_over_bound, "age > bound downgrades to StaleReconcile");
    }

    #[test]
    fn load_legacy_checkpoint_rejects_foreign_incomplete_and_cookie_only() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("checkpoint");
        let state = legacy_checkpoint(
            "source-a",
            Some(vec![1, 2]),
            true,
            vec![(
                "uuid".into(),
                stored_record(&[42], Some((1, Some(1))), false, None),
            )],
        );
        write_legacy_checkpoint(&path, &state);
        let read = load_legacy_checkpoint(&path, "source-a").unwrap();
        assert_eq!(read.cookie, state.cookie);
        assert_eq!(read.records.len(), 1);
        assert_eq!(read.records["uuid"].serial, vec![42]);

        // A foreign binding never migrates into this source's state.
        assert!(load_legacy_checkpoint(&path, "source-b").is_none());

        // Incomplete states were not honestly earned; they do not migrate.
        write_legacy_checkpoint(
            &path,
            &Checkpoint {
                complete: false,
                ..state.clone()
            },
        );
        assert!(load_legacy_checkpoint(&path, "source-a").is_none());

        // Legacy cookie-only files carry no population and require
        // reconstruction.
        std::fs::write(&path, b"legacy-cookie").unwrap();
        assert!(load_legacy_checkpoint(&path, "source-a").is_none());
    }

    // ── Timestamp feed ──────────────────────────────────────────────────

    #[test]
    fn generalized_time_helpers_roundtrip() {
        // Known values pinned against RFC 4517 GeneralizedTime.
        assert_eq!(generalized_time_from_unix(0), "19700101000000Z");
        assert_eq!(generalized_time_from_unix(1_000_000_000), "20010909014640Z");
        // Leap-year day (2000 is a leap year: divisible by 400).
        assert_eq!(generalized_time_from_unix(951_782_400), "20000229000000Z");
        assert_eq!(generalized_time_from_unix(1_709_164_800), "20240229000000Z");
        // 2100 is NOT a leap year (divisible by 100, not 400): March 1 is
        // day 59, not 60, after New Year.
        assert_eq!(generalized_time_from_unix(4_107_542_400), "21000301000000Z");
        // With and without the trailing Z.
        assert_eq!(unix_from_generalized_time("19700101000000Z"), Some(0));
        assert_eq!(
            unix_from_generalized_time("20010909014640"),
            Some(1_000_000_000)
        );
        // Every formatted value parses back to the same instant.
        for secs in [
            0,
            1,
            951_782_400,
            1_000_000_000,
            1_700_000_000,
            2_147_483_647,
            4_107_542_400,
        ] {
            let gt = generalized_time_from_unix(secs);
            assert_eq!(
                unix_from_generalized_time(&gt),
                Some(secs),
                "round trip {secs}"
            );
        }
        // Malformed values are rejected — the cursor is never silently wrong.
        assert_eq!(unix_from_generalized_time("not-a-time"), None);
        assert_eq!(unix_from_generalized_time("20011301000000Z"), None); // month 13
        assert_eq!(unix_from_generalized_time("200109090146"), None); // too short
        assert_eq!(unix_from_generalized_time(""), None);
        // Pre-epoch times are out of range for the u64 cursor domain.
        assert_eq!(unix_from_generalized_time("19691231235959Z"), None);
    }

    #[test]
    fn timestamp_feed_changed_at_from_modifytimestamp() {
        let dir = tempfile::tempdir().unwrap();
        let store = open_store(dir.path());

        // Source-change times pinned to January 1970, far from any wall
        // clock: changed_at must come from the entry's modifyTimestamp,
        // never the sync clock.
        let mtime = 1_234_567;
        let entries = vec![
            (stored_record(&[0x01], None, false, None), mtime),
            (
                stored_record(&[0x02], Some((9, Some(1))), false, Some(2_000_000_000)),
                mtime + 10,
            ),
        ];
        apply_timestamp_batch(&store, "ca", &entries, None).unwrap();

        let row = store.point_lookup("ca", &[0x01]).unwrap().unwrap();
        assert_eq!(row.changed_at, mtime);
        let row = store.point_lookup("ca", &[0x02]).unwrap().unwrap();
        assert_eq!(row.changed_at, mtime + 10);

        // Meta: timestamp feed, cursor at the newest modifyTimestamp seen.
        let meta = store.get_meta("ca").unwrap().unwrap();
        assert_eq!(meta.feed_kind, "timestamp");
        assert_eq!(meta.cursor, Some(generalized_time_from_unix(mtime + 10)));
        assert_eq!(meta.record_count, 2);
    }

    #[test]
    fn a_directory_that_stops_answering_fails_the_sync() {
        // Accepts the connection, reads the bind and never answers.
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        std::thread::spawn(move || {
            let held: Vec<_> = listener.incoming().flatten().collect();
            drop(held);
        });
        let dir = tempfile::tempdir().unwrap();
        let store = Arc::new(open_store(dir.path()));
        let mut config = test_config(&dir.path().join("cookie"));
        config.ldap_url = format!("ldap://127.0.0.1:{port}");
        let (done, outcome) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            let _ = done.send(DogtagSyncSource::do_full_poll(&config, "ca", &store));
        });
        let outcome = outcome
            .recv_timeout(LDAP_OP_TIMEOUT + std::time::Duration::from_secs(10))
            .expect("the sync is still waiting for the directory");
        let refused = outcome.unwrap_err().to_string();
        assert!(refused.contains("LDAP bind"), "{refused}");
    }

    #[test]
    fn timestamp_search_reaches_back_past_the_cursor() {
        // The cursor is the newest modifyTimestamp seen. A revocation made
        // on another supplier ten seconds before it, and replicated after
        // the sync that set it, carries the older stamp: the search must
        // still return it.
        let cursor = unix_from_generalized_time("20261222203000Z").unwrap();
        let late_arrival = "20261222202950Z";
        let filter = timestamp_filter("(objectClass=certificateRecord)", cursor);
        let from = filter
            .split("modifyTimestamp>=")
            .nth(1)
            .and_then(|rest| rest.strip_suffix("))"))
            .unwrap();
        // GeneralizedTime of one length in UTC orders as text.
        assert!(from <= late_arrival, "search starts at {from}");
        assert_eq!(
            unix_from_generalized_time(from).unwrap(),
            cursor - TIMESTAMP_OVERLAP_SECS
        );
        assert!(filter.starts_with("(&(objectClass=certificateRecord)(modifyTimestamp>="));
        // Never before the epoch.
        assert!(timestamp_filter("(a=b)", 5).contains("19700101000000Z"));
    }

    #[test]
    fn timestamp_feed_applies_no_deletes() {
        let dir = tempfile::tempdir().unwrap();
        let store = open_store(dir.path());

        // A reconciled population: 0x01 and 0x02.
        apply_full_poll(
            &store,
            "ca",
            vec![
                stored_record(&[0x01], None, false, None),
                stored_record(&[0x02], None, false, None),
            ],
        )
        .unwrap();
        let resume = store.get_meta("ca").unwrap();
        assert!(resume.as_ref().unwrap().complete);

        // A timestamp batch that only mentions 0x01 (now revoked): 0x02 is
        // absent because it is unchanged, not because it was deleted — the
        // feed cannot see deletions, so it must never remove rows.
        apply_timestamp_batch(
            &store,
            "ca",
            &[(stored_record(&[0x01], Some((9, None)), false, None), 5_000)],
            resume.as_ref(),
        )
        .unwrap();

        assert_eq!(
            store
                .point_lookup("ca", &[0x02])
                .unwrap()
                .map(|r| r.changed_at),
            Some(resume.as_ref().unwrap().last_sync),
            "absent-from-batch serial survives with its changed_at untouched"
        );
        let row = store.point_lookup("ca", &[0x01]).unwrap().unwrap();
        assert_eq!(
            row.status,
            MirrorStatus::Revoked {
                revoked_on: 9,
                rev_reason: None
            }
        );
        assert_eq!(row.changed_at, 5_000);
        // Completeness carries through incremental applies (the batch
        // proves nothing about completeness by itself).
        assert!(store.get_meta("ca").unwrap().unwrap().complete);

        // A later batch with an OLDER modifyTimestamp never regresses the
        // cursor below the resumed position (the search was >= cursor).
        let resume = store.get_meta("ca").unwrap();
        apply_timestamp_batch(
            &store,
            "ca",
            &[(stored_record(&[0x03], None, false, None), 4_000)],
            resume.as_ref(),
        )
        .unwrap();
        let meta = store.get_meta("ca").unwrap().unwrap();
        assert_eq!(meta.cursor, Some(generalized_time_from_unix(5_000)));
    }

    // ── Changelog feed ──────────────────────────────────────────────────

    /// The CA repository base the changelog tests target.
    const TEST_BASE_DN: &str = "ou=certificateRepository,ou=ca,o=test";

    /// Build a `cn=changelog` search entry the way 389 DS's retro changelog
    /// delivers one, so parsing runs against wire-shaped data.
    fn changelog_search_entry(
        changenumber: u64,
        changetype: &str,
        targetdn: &str,
        targetuniqueid: Option<&str>,
        changetime: &str,
    ) -> SearchEntry {
        let mut attrs: Vec<(String, Vec<String>)> = vec![
            ("changenumber".into(), vec![changenumber.to_string()]),
            ("changetype".into(), vec![changetype.to_string()]),
            ("targetdn".into(), vec![targetdn.to_string()]),
            ("changetime".into(), vec![changetime.to_string()]),
        ];
        if let Some(uuid) = targetuniqueid {
            attrs.push(("targetuniqueid".into(), vec![uuid.to_string()]));
        }
        SearchEntry {
            dn: format!("cn={changenumber},{CHANGELOG_BASE_DN}"),
            attrs: attrs.into_iter().collect(),
            bin_attrs: Default::default(),
        }
    }

    fn parsed_changelog_entry(
        changenumber: u64,
        changetype: &str,
        targetdn: &str,
        targetuniqueid: Option<&str>,
        changetime: &str,
    ) -> ChangelogEntry {
        parse_changelog_entry(&changelog_search_entry(
            changenumber,
            changetype,
            targetdn,
            targetuniqueid,
            changetime,
        ))
        .unwrap()
    }

    /// A fetch closure that fails the test if called, for entries whose
    /// resolution must not touch the target.
    fn no_fetch(_dn: &str) -> Result<Option<StoredRecord>> {
        Err(SignError::Config("unexpected target fetch".into()))
    }

    #[test]
    fn changelog_entry_parsing() {
        let entry = parsed_changelog_entry(
            7,
            "add",
            "cn=42,ou=certificateRepository,ou=ca,o=test",
            Some("uuid-42"),
            "20010909014640Z",
        );
        assert_eq!(entry.changenumber, 7);
        assert_eq!(entry.changetype, ChangeType::Add);
        assert_eq!(
            entry.target_dn,
            "cn=42,ou=certificateRepository,ou=ca,o=test"
        );
        assert_eq!(entry.targetuniqueid.as_deref(), Some("uuid-42"));
        assert_eq!(entry.changetime, 1_000_000_000);

        assert_eq!(
            parsed_changelog_entry(8, "modify", "cn=1", None, "20010909014640Z").changetype,
            ChangeType::Modify
        );
        assert_eq!(
            parsed_changelog_entry(9, "delete", "cn=1", None, "20010909014640Z").changetype,
            ChangeType::Delete
        );

        // Malformed entries fail the exchange rather than being skipped:
        // no changenumber, an unsupported changetype, no targetdn, or an
        // unparsable changetime.
        let mut raw = changelog_search_entry(7, "add", "cn=42", None, "20010909014640Z");
        raw.attrs.remove("changenumber");
        assert!(parse_changelog_entry(&raw).is_err());
        assert!(
            parse_changelog_entry(&changelog_search_entry(
                7,
                "modrdn",
                "cn=42",
                None,
                "20010909014640Z"
            ))
            .is_err()
        );
        let mut raw = changelog_search_entry(7, "add", "cn=42", None, "20010909014640Z");
        raw.attrs.remove("targetdn");
        assert!(parse_changelog_entry(&raw).is_err());
        assert!(
            parse_changelog_entry(&changelog_search_entry(
                7,
                "add",
                "cn=42",
                None,
                "not-a-time"
            ))
            .is_err()
        );
    }

    /// One raw LDAP completion as it comes off the wire, so the
    /// changelog search classification runs against result codes rather
    /// than reconstructed strings.
    fn ldap_completion(rc: u32) -> ldap3::LdapResult {
        ldap3::LdapResult {
            rc,
            matched: String::new(),
            text: if rc == 32 {
                "No such object".into()
            } else {
                String::new()
            },
            refs: Vec::new(),
            ctrls: Vec::new(),
        }
    }

    #[test]
    fn absent_changelog_escalates_to_full_poll() {
        // rc 32 (noSuchObject) on a cn=changelog search classifies the
        // backend as absent — the retro changelog plugin is off, the
        // dominant 389 DS deployment — and the dispatch escalates to the
        // plain full-poll tier, never the changelog reconciliation
        // (which searches the same absent backend and would fail every
        // sync).
        assert_eq!(
            ChangelogFailure::of_result_code(32),
            ChangelogFailure::Absent
        );
        let absent = changelog_search_completion(ldap_completion(32)).unwrap_err();
        assert!(
            matches!(&absent, SignError::Config(m) if m.starts_with(CHANGELOG_ABSENT)),
            "an absent backend must carry its marker, got: {absent:?}"
        );
        assert_eq!(
            ChangelogFailure::of_error(&absent).fallback_tier(),
            ChangelogFallback::FullPoll,
            "an absent changelog must take the full-poll tier"
        );

        // Success and the expected sizeLimitExceeded pass the check.
        changelog_search_completion(ldap_completion(0)).unwrap();
        changelog_search_completion(ldap_completion(4)).unwrap();

        // The full-poll tier's settle: the population is present,
        // completeness is proven, and no cursor remains — signing works
        // against a directory with no retro changelog.
        let dir = tempfile::tempdir().unwrap();
        let store = open_store(dir.path());
        apply_full_poll(
            &store,
            "ca",
            vec![stored_record(&[0x01], None, false, None)],
        )
        .unwrap();
        let meta = store.get_meta("ca").unwrap().unwrap();
        assert!(meta.complete, "the full poll proves completeness");
        assert_eq!(meta.cursor, None, "the full poll leaves no cursor");
        assert_eq!(
            store
                .snapshot_rows("ca")
                .unwrap()
                .iter()
                .map(|r| r.serial.clone())
                .collect::<Vec<_>>(),
            vec![vec![0x01]],
            "the full poll reconciles the population"
        );

        // Transient classifications keep the reconcile fallback: an
        // unexpected result code is not base-absence, and neither is a
        // detected gap.
        let transient = changelog_search_completion(ldap_completion(52)).unwrap_err();
        assert_eq!(
            ChangelogFailure::of_error(&transient).fallback_tier(),
            ChangelogFallback::Reconcile
        );
        let gap = SignError::Config(format!(
            "{CHANGELOG_GAP}: first changenumber 502 after cursor 500 (expected 501)"
        ));
        assert_eq!(
            ChangelogFailure::of_error(&gap).fallback_tier(),
            ChangelogFallback::Reconcile,
            "a detected gap is the reconciliation trigger, not base-absence"
        );
    }

    #[test]
    fn a_target_the_bind_cannot_read_is_not_a_deleted_one() {
        // noSuchObject: the entry is gone, which for an add or modify means
        // the certificate was deleted since.
        assert!(!changelog_target_is_present(&ldap_completion(32), 0).unwrap());
        assert!(changelog_target_is_present(&ldap_completion(0), 1).unwrap());
        // Success with no entry: the base exists (or the search would have
        // said noSuchObject) and `(objectclass=*)` matches anything, so the
        // entry is there and this bind may not read it. Deleting the row
        // would take a revoked certificate out of the mirror on an access
        // rule.
        let hidden = changelog_target_is_present(&ldap_completion(0), 0).unwrap_err();
        assert!(hidden.to_string().contains("may not read"), "{hidden}");
        assert!(changelog_target_is_present(&ldap_completion(50), 0).is_err());
    }

    #[test]
    fn a_serial_is_read_one_way_wherever_it_is_written() {
        // `serialno` as Dogtag writes it: two digits of length, then the
        // decimal. Twelve digits that start with "10" are that form and
        // nothing else; read as a plain decimal they would be a different
        // certificate.
        assert_eq!(parse_serialno("0242"), Some(vec![42]));
        assert_eq!(
            parse_serialno("101234567890"),
            parse_decimal_serial("1234567890")
        );
        assert_eq!(parse_serialno("0x2a"), Some(vec![0x2a]));
        // A value that is not in that form is no serial: there is no second
        // reading to fall back on that the first could not also have been.
        for not_prefixed in ["42", "1234", "0342", "02", "", "02 5", "024x"] {
            assert_eq!(parse_serialno(not_prefixed), None, "{not_prefixed:?}");
        }

        // `cn`, in a record and in a changelog target DN: decimal, or hex
        // with `0x`. Bare hex digits are not a serial in either place.
        let entry = |cn: &str| SearchEntry {
            dn: format!("cn={cn},{TEST_BASE_DN}"),
            attrs: [
                ("cn".to_string(), vec![cn.to_string()]),
                ("certStatus".to_string(), vec!["VALID".to_string()]),
            ]
            .into(),
            bin_attrs: Default::default(),
        };
        for (cn, serial) in [
            ("42", vec![42u8]),
            ("0x2a", vec![0x2a]),
            ("0X2A", vec![0x2a]),
        ] {
            assert_eq!(
                parse_cert_entry(&entry(cn)).unwrap().unwrap().serial,
                serial
            );
            assert_eq!(
                serial_from_target_dn(&format!("cn={cn},{TEST_BASE_DN}")).unwrap(),
                serial
            );
        }
        assert!(parse_cert_entry(&entry("2a")).is_err());
        assert!(serial_from_target_dn(&format!("cn=2a,{TEST_BASE_DN}")).is_err());
    }

    #[test]
    fn a_read_cut_short_by_the_server_is_not_caught_up() {
        let entry = |n| {
            parsed_changelog_entry(
                n,
                "modify",
                "cn=1,ou=certificateRepository,ou=ca,o=test",
                None,
                "20010909014650Z",
            )
        };
        // 389 DS stops a non-root search at 2,000 entries, under the 5,000
        // this reader asks for. The rest of the backlog is still there.
        let batch = ChangelogBatch {
            entries: (1..=2000).map(entry).collect(),
            truncated: true,
        };
        assert!(!batch.caught_up());
        // The same entries with a clean result are the whole log, and so is
        // a full batch that happened to end the log.
        let batch = ChangelogBatch {
            entries: (1..=2000).map(entry).collect(),
            truncated: false,
        };
        assert!(batch.caught_up());
        let batch = ChangelogBatch {
            entries: (1..=CHANGELOG_BATCH_CAP as u64).map(entry).collect(),
            truncated: false,
        };
        assert!(batch.caught_up());
    }

    #[test]
    fn a_hole_inside_a_batch_is_a_gap() {
        let entry = |n| {
            parsed_changelog_entry(
                n,
                "modify",
                "cn=1,ou=certificateRepository,ou=ca,o=test",
                None,
                "20010909014650Z",
            )
        };
        changelog_batch_gap(&[entry(501), entry(502), entry(503)], 500).unwrap();
        let err = changelog_batch_gap(&[entry(501), entry(503)], 500).unwrap_err();
        assert!(err.to_string().contains(CHANGELOG_GAP), "{err}");
    }

    #[test]
    fn gap_detection_forces_reconciliation() {
        let dir = tempfile::tempdir().unwrap();
        let store = open_store(dir.path());

        // A healthy changelog binding: cursor 500, complete, population
        // 0x01/0x02, reconciliation on record at a pinned old time.
        store
            .upsert_rows(
                "ca",
                &[
                    stored_record(&[0x01], None, false, None).to_row(None, 100),
                    stored_record(&[0x02], None, false, None).to_row(None, 100),
                ],
            )
            .unwrap();
        let resume = MirrorMeta {
            feed_kind: "changelog".to_string(),
            cursor: Some("500".to_string()),
            complete: true,
            last_sync: 1_000,
            last_full_poll: Some(1_000),
            record_count: 2,
        };
        store.set_meta("ca", &resume).unwrap();

        // The next delta read starts at 502 — cursor+2: entry 501 was
        // trimmed or lost. The read is a gap, not a success.
        let batch = [parsed_changelog_entry(
            502,
            "add",
            "cn=3,ou=certificateRepository,ou=ca,o=test",
            None,
            "20010909014640Z",
        )];
        let err = changelog_batch_gap(&batch, 500).unwrap_err();
        assert!(
            matches!(&err, SignError::Config(m) if m.starts_with(CHANGELOG_GAP)),
            "expected a changelog gap error, got: {err:?}"
        );
        // The contiguous batch at cursor+1 is not a gap.
        let batch = [parsed_changelog_entry(
            501,
            "add",
            "cn=3,ou=certificateRepository,ou=ca,o=test",
            None,
            "20010909014640Z",
        )];
        changelog_batch_gap(&batch, 500).unwrap();

        // The feed dispatcher falls back to the full poll for that sync:
        // the reconciliation advances last_full_poll and re-reconciles the
        // population (0x02 deleted at the directory, 0x03 issued).
        apply_changelog_reconciliation(
            &store,
            "ca",
            vec![
                stored_record(&[0x01], None, false, None),
                stored_record(&[0x03], None, false, None),
            ],
            600,
            store.get_meta("ca").unwrap().as_ref(),
        )
        .unwrap();
        let meta = store.get_meta("ca").unwrap().unwrap();
        assert!(
            meta.last_full_poll.unwrap() > 1_000,
            "reconciliation advances last_full_poll"
        );
        assert_eq!(meta.cursor, Some("600".to_string()));
        assert_eq!(
            store
                .snapshot_rows("ca")
                .unwrap()
                .iter()
                .map(|r| r.serial.clone())
                .collect::<Vec<_>>(),
            vec![vec![0x01], vec![0x03]],
            "population reconciled: 0x02 absent from the poll is deleted"
        );
    }

    #[test]
    fn trimmed_history_detected_on_empty_delta() {
        // Rule two: an empty delta is caught up only if the directory
        // still retains history at our cursor — otherwise the missing
        // entries were trimmed and the sync must reconcile.
        assert!(
            changelog_empty_delta_gap(500, false),
            "empty probe ⇒ trimmed history ⇒ gap"
        );
        assert!(
            !changelog_empty_delta_gap(500, true),
            "history retained at the cursor ⇒ caught up"
        );
        // Cursor 0 holds the entire log trivially: there is no history
        // below it to lose.
        assert!(!changelog_empty_delta_gap(0, false));

        // Gap ⇒ full poll: the reconciliation re-establishes the position
        // the deltas resume from.
        let dir = tempfile::tempdir().unwrap();
        let store = open_store(dir.path());
        store
            .upsert_rows(
                "ca",
                &[stored_record(&[0x01], None, false, None).to_row(None, 100)],
            )
            .unwrap();
        store
            .set_meta(
                "ca",
                &MirrorMeta {
                    feed_kind: "changelog".to_string(),
                    cursor: Some("500".to_string()),
                    complete: true,
                    last_sync: 1_000,
                    last_full_poll: Some(1_000),
                    record_count: 1,
                },
            )
            .unwrap();
        apply_changelog_reconciliation(
            &store,
            "ca",
            vec![stored_record(&[0x01], None, false, None)],
            900,
            store.get_meta("ca").unwrap().as_ref(),
        )
        .unwrap();
        let meta = store.get_meta("ca").unwrap().unwrap();
        assert_eq!(meta.cursor, Some("900".to_string()));
        assert!(meta.complete);
        assert!(meta.last_full_poll.unwrap() > 1_000);
    }

    #[test]
    fn changelog_add_modify_refetches_target() {
        let dir = tempfile::tempdir().unwrap();
        let store = open_store(dir.path());

        // An add entry triggers a base-scope search of the target DN; the
        // parsed record is upserted with changed_at from the entry's
        // changetime — never the sync clock.
        let add = parsed_changelog_entry(
            7,
            "add",
            "cn=42,ou=certificateRepository,ou=ca,o=test",
            Some("uuid-42"),
            "20010909014640Z",
        );
        let ops = resolve_changelog_entries(&[add], TEST_BASE_DN, |dn| {
            assert_eq!(dn, "cn=42,ou=certificateRepository,ou=ca,o=test");
            Ok(Some(stored_record(&[0x2a], None, false, None)))
        })
        .unwrap();
        apply_changelog_batch(&store, "ca", &ops, 7, None).unwrap();
        let row = store.point_lookup("ca", &[0x2a]).unwrap().unwrap();
        assert_eq!(row.entry_uuid.as_deref(), Some("uuid-42"));
        assert_eq!(
            row.changed_at, 1_000_000_000,
            "changed_at is the changetime"
        );

        // A modify of the same target refetches and restamps with the
        // modify's changetime (the values changed at the source).
        let modify = parsed_changelog_entry(
            8,
            "modify",
            "cn=42,ou=certificateRepository,ou=ca,o=test",
            Some("uuid-42"),
            "20010909014650Z",
        );
        let ops = resolve_changelog_entries(&[modify], TEST_BASE_DN, |_| {
            Ok(Some(stored_record(
                &[0x2a],
                Some((9, Some(1))),
                false,
                None,
            )))
        })
        .unwrap();
        apply_changelog_batch(&store, "ca", &ops, 8, None).unwrap();
        let row = store.point_lookup("ca", &[0x2a]).unwrap().unwrap();
        assert_eq!(
            row.status,
            MirrorStatus::Revoked {
                revoked_on: 9,
                rev_reason: Some(1)
            }
        );
        assert_eq!(row.changed_at, 1_000_000_010);

        // Add and modify of the same target in ONE batch: every fetch
        // returns the target's current state, so the entries collapse to
        // the last one — one fetch, changed_at from the later changetime
        // (replaying the superseded add would restamp the earlier time).
        let add = parsed_changelog_entry(
            9,
            "add",
            "cn=42,ou=certificateRepository,ou=ca,o=test",
            Some("uuid-42"),
            "20010909014640Z",
        );
        let modify = parsed_changelog_entry(
            10,
            "modify",
            "cn=42,ou=certificateRepository,ou=ca,o=test",
            Some("uuid-42"),
            "20010909014650Z",
        );
        let mut fetches = 0;
        let ops = resolve_changelog_entries(&[add, modify], TEST_BASE_DN, |dn| {
            fetches += 1;
            assert_eq!(dn, "cn=42,ou=certificateRepository,ou=ca,o=test");
            Ok(Some(stored_record(
                &[0x2a],
                Some((9, Some(1))),
                false,
                None,
            )))
        })
        .unwrap();
        assert_eq!(fetches, 1, "superseded entries are not refetched");
        assert_eq!(ops.len(), 1);
        apply_changelog_batch(&store, "ca", &ops, 10, None).unwrap();
        // Values identical to the stored row: no write, changed_at
        // untouched — the collapse keeps re-delivery idempotent.
        assert_eq!(
            store
                .point_lookup("ca", &[0x2a])
                .unwrap()
                .unwrap()
                .changed_at,
            1_000_000_010
        );

        // An add/modify whose target is ABSENT is treated as a delete: the
        // row is removed, by the serial in its target DN.
        let gone = parsed_changelog_entry(
            11,
            "modify",
            "cn=42,ou=certificateRepository,ou=ca,o=test",
            Some("uuid-42"),
            "20010909014650Z",
        );
        let ops = resolve_changelog_entries(&[gone], TEST_BASE_DN, |_| Ok(None)).unwrap();
        assert!(matches!(&ops[0], ChangelogOp::DeleteSerial(s) if s == &vec![0x2a]));
        apply_changelog_batch(&store, "ca", &ops, 11, None).unwrap();
        assert_eq!(store.point_lookup("ca", &[0x2a]).unwrap(), None);

        // Entries outside the CA's repository base are not this binding's
        // changes: no fetch, no ops (their changenumbers still advance
        // the cursor).
        let foreign = parsed_changelog_entry(
            12,
            "add",
            "cn=req-9,ou=requests,ou=ca,o=test",
            None,
            "20010909014640Z",
        );
        let ops = resolve_changelog_entries(&[foreign], TEST_BASE_DN, no_fetch).unwrap();
        assert!(ops.is_empty());

        // Separator whitespace and case variance in the targetdn are still
        // the same DN: a normalization mismatch must not silently skip a
        // real change.
        let spaced = parsed_changelog_entry(
            13,
            "add",
            "CN=42, OU=certificateRepository, OU=ca, O=test",
            Some("uuid-42"),
            "20010909014650Z",
        );
        let ops = resolve_changelog_entries(&[spaced], TEST_BASE_DN, |_dn| {
            Ok(Some(stored_record(&[0x2a], None, false, None)))
        })
        .unwrap();
        assert_eq!(ops.len(), 1);
    }

    #[test]
    fn changelog_delete_removes_by_targetuniqueid() {
        let dir = tempfile::tempdir().unwrap();
        let store = open_store(dir.path());

        // A population with known uuids: 0x2a (uuid-a), 0x0a (uuid-b),
        // and 0xff with none.
        store
            .upsert_rows(
                "ca",
                &[
                    stored_record(&[0x2a], None, false, None).to_row(Some("uuid-a".into()), 100),
                    stored_record(&[0x0a], None, false, None).to_row(Some("uuid-b".into()), 100),
                    stored_record(&[0xff], None, false, None).to_row(None, 100),
                ],
            )
            .unwrap();

        // A delete removes the row by the serial in its target DN —
        // without fetching the (gone) target — whether or not the
        // changelog recorded a unique id.
        let delete = parsed_changelog_entry(
            20,
            "delete",
            "cn=42,ou=certificateRepository,ou=ca,o=test",
            Some("uuid-a"),
            "20010909014640Z",
        );
        let ops = resolve_changelog_entries(&[delete], TEST_BASE_DN, no_fetch).unwrap();
        assert!(matches!(&ops[0], ChangelogOp::DeleteSerial(s) if s == &vec![0x2a]));
        apply_changelog_batch(&store, "ca", &ops, 20, None).unwrap();
        assert_eq!(store.point_lookup("ca", &[0x2a]).unwrap(), None);
        assert!(store.point_lookup("ca", &[0x0a]).unwrap().is_some());

        // A row a full read stored has no unique id. A delete that names
        // one must still remove it (seen against a live 389 DS: the
        // certificate stayed served).
        store
            .upsert_rows(
                "ca",
                &[stored_record(&[0x63], None, false, None).to_row(None, 100)],
            )
            .unwrap();
        let delete = parsed_changelog_entry(
            24,
            "delete",
            "cn=99,ou=certificateRepository,ou=ca,o=test",
            Some("a-unique-id-the-mirror-never-saw"),
            "20010909014640Z",
        );
        let ops = resolve_changelog_entries(&[delete], TEST_BASE_DN, no_fetch).unwrap();
        apply_changelog_batch(&store, "ca", &ops, 24, None).unwrap();
        assert_eq!(store.point_lookup("ca", &[0x63]).unwrap(), None);

        // A target DN with no serial falls back to the unique id.
        let delete = parsed_changelog_entry(
            25,
            "delete",
            "cn=not-a-serial,ou=certificateRepository,ou=ca,o=test",
            Some("uuid-b"),
            "20010909014640Z",
        );
        let ops = resolve_changelog_entries(&[delete], TEST_BASE_DN, no_fetch).unwrap();
        assert!(matches!(&ops[0], ChangelogOp::DeleteUuid(uuid) if uuid == "uuid-b"));

        // Without targetuniqueid, the serial comes from the target DN's
        // RDN (`cn=<decimal>` or `cn=0x<hex>`) — parse_cert_entry's serial
        // parser.
        let delete = parsed_changelog_entry(
            21,
            "delete",
            "cn=10,ou=certificateRepository,ou=ca,o=test",
            None,
            "20010909014640Z",
        );
        let ops = resolve_changelog_entries(&[delete], TEST_BASE_DN, no_fetch).unwrap();
        assert!(matches!(&ops[0], ChangelogOp::DeleteSerial(s) if s == &vec![0x0a]));
        apply_changelog_batch(&store, "ca", &ops, 21, None).unwrap();
        assert_eq!(store.point_lookup("ca", &[0x0a]).unwrap(), None);

        // Hex RDN form.
        let delete = parsed_changelog_entry(
            22,
            "delete",
            "cn=0xff,ou=certificateRepository,ou=ca,o=test",
            None,
            "20010909014640Z",
        );
        let ops = resolve_changelog_entries(&[delete], TEST_BASE_DN, no_fetch).unwrap();
        assert!(matches!(&ops[0], ChangelogOp::DeleteSerial(s) if s == &vec![0xff]));
        apply_changelog_batch(&store, "ca", &ops, 22, None).unwrap();
        assert_eq!(store.point_lookup("ca", &[0xff]).unwrap(), None);

        // A delete that resolves to neither a uuid nor a serial is a hard
        // error (fail-closed), not a skip.
        let bad = parsed_changelog_entry(
            23,
            "delete",
            "cn=not-a-serial,ou=certificateRepository,ou=ca,o=test",
            None,
            "20010909014640Z",
        );
        let err = resolve_changelog_entries(&[bad], TEST_BASE_DN, no_fetch).unwrap_err();
        assert!(
            matches!(err, SignError::Config(ref m) if m.contains("changelog target")),
            "expected fail-closed delete-target error: {err:?}"
        );
    }

    #[test]
    fn migration_closes_delete_gap_via_reconciliation() {
        let dir = tempfile::tempdir().unwrap();
        let store = open_store(dir.path());

        // Legacy import present, feed changelog: a fullpoll-produced
        // checkpoint (no cookie) imports with cursor None — production
        // checkpoints carry no changenumber.
        let path = dir.path().join("checkpoint");
        write_legacy_checkpoint(
            &path,
            &legacy_checkpoint(
                "ca",
                None,
                true,
                vec![
                    ("2a".into(), stored_record(&[0x2a], None, false, None)),
                    ("0b".into(), stored_record(&[0x0b], None, false, None)),
                ],
            ),
        );
        let legacy = load_legacy_checkpoint(&path, "ca").unwrap();
        import_legacy_checkpoint(&store, "ca", &legacy).unwrap();
        let meta = store.get_meta("ca").unwrap().unwrap();
        assert_eq!(meta.cursor, None);

        // The first sync (cursor None) reads the directory's max
        // changenumber (100) BEFORE the full poll, reconciles, and only
        // then sets the cursor. 0x0b was deleted between the legacy
        // snapshot and this sync — the poll caught it.
        apply_changelog_reconciliation(
            &store,
            "ca",
            vec![stored_record(&[0x2a], None, false, None)],
            100,
            store.get_meta("ca").unwrap().as_ref(),
        )
        .unwrap();
        assert_eq!(
            store.point_lookup("ca", &[0x0b]).unwrap(),
            None,
            "the reconciliation poll caught the delete"
        );
        let meta = store.get_meta("ca").unwrap().unwrap();
        assert_eq!(meta.cursor, Some("100".to_string()));
        assert!(meta.complete);
        assert!(meta.last_full_poll.is_some());

        // A change occurring after the cursor read (changenumber 101) is
        // re-delivered by the next delta — idempotently: applying it
        // twice changes changed_at once.
        let change = parsed_changelog_entry(
            101,
            "modify",
            "cn=42,ou=certificateRepository,ou=ca,o=test",
            Some("uuid-42"),
            "20010909014650Z",
        );
        let ops = resolve_changelog_entries(&[change], TEST_BASE_DN, |dn| {
            assert_eq!(dn, "cn=42,ou=certificateRepository,ou=ca,o=test");
            Ok(Some(stored_record(
                &[0x2a],
                Some((9, Some(1))),
                false,
                None,
            )))
        })
        .unwrap();
        let resume = store.get_meta("ca").unwrap();
        apply_changelog_batch(&store, "ca", &ops, 101, resume.as_ref()).unwrap();
        let row = store.point_lookup("ca", &[0x2a]).unwrap().unwrap();
        assert_eq!(row.changed_at, 1_000_000_010, "the delta's changetime");
        apply_changelog_batch(
            &store,
            "ca",
            &ops,
            101,
            store.get_meta("ca").unwrap().as_ref(),
        )
        .unwrap();
        assert_eq!(
            store
                .point_lookup("ca", &[0x2a])
                .unwrap()
                .unwrap()
                .changed_at,
            1_000_000_010,
            "identical re-delivery does not bump changed_at"
        );
        let meta = store.get_meta("ca").unwrap().unwrap();
        assert_eq!(meta.cursor, Some("101".to_string()));
        assert!(
            meta.complete,
            "completeness carries through incremental applies"
        );
    }

    #[test]
    fn changelog_reconciliation_interruption_self_heals() {
        let dir = tempfile::tempdir().unwrap();
        let store = open_store(dir.path());

        // A healthy cursor'd binding.
        apply_changelog_reconciliation(
            &store,
            "ca",
            vec![stored_record(&[0x01], None, false, None)],
            500,
            None,
        )
        .unwrap();
        assert_eq!(
            store.get_meta("ca").unwrap().unwrap().cursor,
            Some("500".to_string())
        );

        // A reconciliation interrupted after the population clear — the
        // crash window between the clear and the final meta write. The
        // position was degraded BEFORE the clear, so the durable state is
        // cursor-less: the next sync re-runs the whole migration instead
        // of resuming a delta onto the new population.
        degrade_changelog_position(&store, "ca", store.get_meta("ca").unwrap().as_ref()).unwrap();
        store
            .replace_population(
                "ca",
                &[stored_record(&[0x02], None, false, None).to_row(None, 200)],
            )
            .unwrap();
        let meta = store.get_meta("ca").unwrap().unwrap();
        assert_eq!(
            meta.cursor, None,
            "interrupted reconciliation leaves no durable cursor"
        );
        assert!(!meta.complete);

        // Self-heal: cursor None re-runs the migration — the population is
        // re-reconciled and the cursor re-established at the new max.
        apply_changelog_reconciliation(
            &store,
            "ca",
            vec![stored_record(&[0x02], None, false, None)],
            600,
            store.get_meta("ca").unwrap().as_ref(),
        )
        .unwrap();
        let meta = store.get_meta("ca").unwrap().unwrap();
        assert_eq!(meta.cursor, Some("600".to_string()));
        assert!(meta.complete);
        assert_eq!(store.snapshot_rows("ca").unwrap().len(), 1);
    }
}
