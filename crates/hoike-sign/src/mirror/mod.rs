//! SQL-backed issuance mirror: the signer's own copy of the CA directory's
//! issued-serial population.
//!
//! The mirror is the single source of truth between the directory and the
//! outside world: bundle generation reads from it, it replaces the dogtag-sync
//! JSON checkpoint, and the read-only serial query API serves from it. All CA
//! scopes share one database, keyed by the existing source/CA binding string.
//! One writer per state directory — the store serializes its own operations
//! and is not designed for multi-signer shared access.
//!
//! # Data model
//!
//! [`MirrorRow`] deals only in source rows — serials, statuses, and source
//! change times. No OCSP types are encoded or decoded here; mapping to a
//! [`StatusSnapshot`](crate::source::StatusSnapshot) belongs to the source
//! adapter. Serials are big-endian bytes with no leading zeros (the same form
//! as the in-memory checkpoint today), stored as raw bytes (`BLOB` in
//! SQLite, `BYTEA` in PostgreSQL, `VARBINARY` in MariaDB) and compared as
//! bytes, so SQL `ORDER BY serial` matches `BTreeMap<Vec<u8>, _>` order.
//!
//! `changed_at` is the time the row's *values* changed at the source, not
//! when we last saw it. Upserts are value-diffing: an identical row is not
//! written and its stored `changed_at` is not bumped, so full-poll
//! reconciliation does not rewrite the whole population on every poll and
//! change cursors stay meaningful. "Confirmed-at" freshness is carried by
//! [`MirrorMeta::last_sync`] instead.
//!
//! # Backends
//!
//! [`Store`] is a thread-safe locking wrapper over a private [`Backend`]
//! trait. SQLite (bundled) is the default backend; PostgreSQL is available
//! behind the `mirror-postgres` feature and MariaDB behind `mirror-mariadb`,
//! over the same schema.

use std::collections::BTreeSet;
use std::path::Path;
use std::sync::Mutex;

#[cfg(feature = "mirror-mariadb")]
mod mariadb;
#[cfg(feature = "mirror-postgres")]
mod postgres;
mod sqlite;
mod tls;

pub mod lease;

pub use tls::{Channel, MirrorTls};

use crate::error::{Result, SignError};

/// Issuance status of one mirrored serial, as the source directory reports it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum MirrorStatus {
    /// Certificate is valid (directory `certStatus = VALID`).
    Good,
    /// Certificate is revoked; `revoked_on` is unix seconds and `rev_reason`
    /// is the CRL reason code when the source supplies one.
    Revoked {
        revoked_on: u64,
        rev_reason: Option<u32>,
    },
    /// Serial is known to the source but not servable (INVALID, EXPIRED, or
    /// otherwise outside the good/revoked dichotomy). Filtered from
    /// enumeration and change pages; visible to point lookups.
    Excluded,
}

/// One source row of the mirror, keyed by (`ca_binding`, serial).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MirrorRow {
    /// Serial bytes: big-endian, no leading zeros.
    pub serial: Vec<u8>,
    /// Directory entryUUID when the feed supplies one; drives
    /// [`Store::retain_uuids`] pruning and delete-by-uuid.
    pub entry_uuid: Option<String>,
    /// Issuance status as of the source's last report.
    pub status: MirrorStatus,
    /// Certificate `notAfter` in unix seconds; `None` leaves the row
    /// un-prunable.
    pub not_after: Option<u64>,
    /// Unix seconds when the row's values last changed at the source.
    /// Stamped only on real value changes (value-diffing upserts).
    pub changed_at: u64,
}

/// Per-binding feed position and reconciliation bookkeeping.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MirrorMeta {
    /// Which change feed produced this state:
    /// `"changelog"` | `"timestamp"` | `"syncrepl"` | `"fullpoll"`.
    pub feed_kind: String,
    /// Opaque feed cursor (changenumber, modifyTimestamp, sync cookie), or
    /// `None` for cursor-less feeds.
    pub cursor: Option<String>,
    /// A full snapshot has been proven for this binding.
    pub complete: bool,
    /// Unix seconds of the last successful sync.
    pub last_sync: u64,
    /// Unix seconds of the last full-poll reconciliation; drives the
    /// delete-visibility bound for feeds that cannot see deletes.
    pub last_full_poll: Option<u64>,
    /// Row count cross-check used by reconciliation.
    pub record_count: u64,
}

/// Keyset cursor for change-ordered pages: `(changed_at, serial)` of the
/// last returned row.
pub type ChangeCursor = (u64, Vec<u8>);

/// One page of change-ordered rows plus the cursor to continue from; the
/// cursor is `None` when the page is the last.
pub type ChangePage = (Vec<MirrorRow>, Option<ChangeCursor>);

/// The issuance mirror store: a thread-safe handle over one storage backend.
///
/// Open one `Store` per database and share it; every operation takes the
/// internal lock, so callers never hold row state across calls. The SQLite
/// backend ([`Store::open_sqlite`]) uses one connection with WAL journaling.
pub struct Store {
    backend: Mutex<Box<dyn Backend>>,
}

/// Storage backend contract, private to this module.
///
/// Implementations are single-connection and not internally synchronized;
/// [`Store`] provides the locking. Method semantics mirror the [`Store`]
/// method of the same name.
trait Backend: Send {
    fn upsert_rows(&mut self, binding: &str, rows: &[MirrorRow]) -> Result<u64>;
    fn delete_by_uuid(&mut self, binding: &str, uuids: &[&str]) -> Result<u64>;
    fn delete_by_serial(&mut self, binding: &str, serials: &[&[u8]]) -> Result<u64>;
    fn replace_population(&mut self, binding: &str, rows: &[MirrorRow]) -> Result<()>;
    fn retain_uuids(&mut self, binding: &str, present: &BTreeSet<String>) -> Result<()>;
    fn snapshot_rows(&mut self, binding: &str) -> Result<Vec<MirrorRow>>;
    fn page_servable(
        &mut self,
        binding: &str,
        after_serial: Option<&[u8]>,
        limit: u32,
    ) -> Result<(Vec<MirrorRow>, Option<Vec<u8>>)>;
    fn point_lookup(&mut self, binding: &str, serial: &[u8]) -> Result<Option<MirrorRow>>;
    fn page_changes(
        &mut self,
        binding: &str,
        after: Option<(u64, &[u8])>,
        limit: u32,
    ) -> Result<ChangePage>;
    fn get_meta(&mut self, binding: &str) -> Result<Option<MirrorMeta>>;
    fn set_meta(&mut self, binding: &str, meta: &MirrorMeta) -> Result<()>;
}

// ---- Shared row mapping ---------------------------------------------------
//
// The storage backends share one schema and one behavior contract ("the
// schema and behavior must be identical across backends"), so the mapping
// between `MirrorRow` values and the stored columns has exactly one owner
// here. Each backend fills a [`RawRow`] from its driver's row type and
// calls [`RawRow::decode`]; each backend's SQL spells the same columns.

/// Column list shared by every `mirror_records` SELECT; the backends' row
/// readers map these positions in order.
const RECORD_COLUMNS: &str =
    "serial, entry_uuid, status, revoked_on, rev_reason, not_after, changed_at";

/// A `mirror_records` row as stored, before validation. Field order matches
/// [`RECORD_COLUMNS`].
struct RawRow {
    serial: Vec<u8>,
    entry_uuid: Option<String>,
    status: String,
    revoked_on: Option<i64>,
    rev_reason: Option<i64>,
    not_after: Option<i64>,
    changed_at: i64,
}

impl RawRow {
    /// Decode into a [`MirrorRow`], rejecting corrupt values (a status never
    /// written by this store, a revoked row without `revoked_on`, negative
    /// integers) as errors rather than silently mislabeling them.
    fn decode(self) -> Result<MirrorRow> {
        let status = match self.status.as_str() {
            "good" => MirrorStatus::Good,
            "revoked" => MirrorStatus::Revoked {
                revoked_on: stored_int(
                    self.revoked_on.ok_or_else(|| {
                        SignError::Config("mirror store: revoked row is missing revoked_on".into())
                    })?,
                    "revoked_on",
                )?,
                rev_reason: self
                    .rev_reason
                    .map(|v| stored_int(v, "rev_reason"))
                    .transpose()?,
            },
            "excluded" => MirrorStatus::Excluded,
            other => {
                return Err(SignError::Config(format!(
                    "mirror store: unknown status {other:?}"
                )));
            }
        };
        Ok(MirrorRow {
            serial: self.serial,
            entry_uuid: self.entry_uuid,
            status,
            not_after: self
                .not_after
                .map(|v| stored_int(v, "not_after"))
                .transpose()?,
            changed_at: stored_int(self.changed_at, "changed_at")?,
        })
    }
}

/// Convert a stored INTEGER, rejecting negatives instead of wrapping them
/// into huge unsigned values.
fn stored_int<T: TryFrom<i64>>(value: i64, column: &str) -> Result<T> {
    T::try_from(value).map_err(|_| {
        SignError::Config(format!(
            "mirror store: column {column} out of range: {value}"
        ))
    })
}

/// `(status, revoked_on, rev_reason)` columns for a [`MirrorStatus`].
/// `revoked_on`/`rev_reason` are `NULL` unless revoked.
fn status_columns(status: &MirrorStatus) -> (&'static str, Option<i64>, Option<i64>) {
    match status {
        MirrorStatus::Good => ("good", None, None),
        MirrorStatus::Revoked {
            revoked_on,
            rev_reason,
        } => (
            "revoked",
            Some(*revoked_on as i64),
            rev_reason.map(|r| r as i64),
        ),
        MirrorStatus::Excluded => ("excluded", None, None),
    }
}

/// Truncate a `limit + 1` fetch to `limit` rows, deriving the next-page
/// cursor from the last returned row when more rows remain.
fn split_page<T, C>(
    mut rows: Vec<T>,
    limit: u32,
    cursor_of: impl Fn(&T) -> C,
) -> (Vec<T>, Option<C>) {
    let more = rows.len() > limit as usize;
    rows.truncate(limit as usize);
    let cursor = if more {
        rows.last().map(cursor_of)
    } else {
        None
    };
    (rows, cursor)
}

/// Decide what channel a non-sqlite mirror connection would use, from the
/// DSN and the configured trust material, without connecting. This is the
/// same gate the backend applies when it opens, so `hoike check` reports
/// what the signer will do. A backend compiled out of this build is an
/// error, as it is at signer startup.
pub fn channel_posture(backend: &str, dsn: &str, tls: &MirrorTls) -> Result<Channel> {
    match backend {
        #[cfg(feature = "mirror-postgres")]
        "postgres" => postgres::gate_tls(dsn, tls).map(|(channel, _)| channel),
        #[cfg(feature = "mirror-mariadb")]
        "mariadb" => mariadb::gate_tls(dsn, tls).map(|(channel, _)| channel),
        other => {
            let _ = (dsn, tls);
            Err(crate::error::SignError::Config(format!(
                "mirror store: mirror_backend '{other}' is not available in this build"
            )))
        }
    }
}

impl Store {
    /// Open (creating if needed) the SQLite-backed mirror database at `path`.
    ///
    /// The database uses WAL journaling with `synchronous = NORMAL`: the
    /// mirror is rebuildable from the directory, so commit points favor
    /// throughput over maximum durability.
    pub fn open_sqlite(path: &Path) -> Result<Store> {
        Ok(Store {
            backend: Mutex::new(Box::new(sqlite::SqliteBackend::open(path)?)),
        })
    }

    /// Open (creating if needed) the PostgreSQL-backed mirror database at
    /// `dsn` (behind the `mirror-postgres` feature).
    ///
    /// The DSN is resolved from `mirror_dsn_env` — never stored in the
    /// config file. All CA scopes share one database keyed by
    /// `ca_binding`, exactly like the SQLite backend. The client is
    /// synchronous, matching the blocking `Backend` calls on the sync
    /// thread. See the backend module for the connection's TLS posture.
    #[cfg(feature = "mirror-postgres")]
    pub fn open_postgres(dsn: &str, tls: &MirrorTls) -> Result<Store> {
        Ok(Store {
            backend: Mutex::new(Box::new(postgres::PostgresBackend::open(dsn, tls)?)),
        })
    }

    /// Open (creating if needed) the MariaDB-backed mirror database at
    /// `dsn` (behind the `mirror-mariadb` feature).
    ///
    /// The DSN is resolved from `mirror_dsn_env` — never stored in the
    /// config file. All CA scopes share one database keyed by
    /// `ca_binding`, exactly like the SQLite backend. The client is
    /// synchronous, matching the blocking `Backend` calls on the sync
    /// thread. See the backend module for the connection's TLS posture
    /// (an explicit `ssl-mode` is required before any connection).
    #[cfg(feature = "mirror-mariadb")]
    pub fn open_mariadb(dsn: &str, tls: &MirrorTls) -> Result<Store> {
        Ok(Store {
            backend: Mutex::new(Box::new(mariadb::MariadbBackend::open(dsn, tls)?)),
        })
    }

    /// Upsert rows for `binding`, writing only rows whose stored values
    /// actually differ (value-diffing). Returns the number of rows changed.
    ///
    /// A row identical to what is stored — including its `changed_at` input —
    /// is not written and does not bump the stored `changed_at`.
    pub fn upsert_rows(&self, binding: &str, rows: &[MirrorRow]) -> Result<u64> {
        self.locked(|b| b.upsert_rows(binding, rows))
    }

    /// Delete rows for `binding` by directory entryUUID. Returns the number
    /// of rows deleted.
    pub fn delete_by_uuid(&self, binding: &str, uuids: &[&str]) -> Result<u64> {
        self.locked(|b| b.delete_by_uuid(binding, uuids))
    }

    /// Delete rows for `binding` by serial. Returns the number of rows
    /// deleted.
    pub fn delete_by_serial(&self, binding: &str, serials: &[&[u8]]) -> Result<u64> {
        self.locked(|b| b.delete_by_serial(binding, serials))
    }

    /// Replace the entire population for `binding` in one transaction:
    /// value-diffing upsert of `rows`, then deletion of every stored serial
    /// absent from `rows`. An empty `rows` clears the binding.
    pub fn replace_population(&self, binding: &str, rows: &[MirrorRow]) -> Result<()> {
        self.locked(|b| b.replace_population(binding, rows))
    }

    /// Prune `binding` down to exactly the UUIDs in `present` — RFC 4533
    /// refreshPresent semantics. Rows with no `entry_uuid` never match and
    /// are pruned.
    pub fn retain_uuids(&self, binding: &str, present: &BTreeSet<String>) -> Result<()> {
        self.locked(|b| b.retain_uuids(binding, present))
    }

    /// All servable rows for `binding`, ordered by serial. `Excluded` rows
    /// are filtered out.
    pub fn snapshot_rows(&self, binding: &str) -> Result<Vec<MirrorRow>> {
        self.locked(|b| b.snapshot_rows(binding))
    }

    /// One page of servable rows ordered by serial (keyset pagination).
    ///
    /// Pass the returned cursor as `after_serial` to continue. `Excluded`
    /// rows are filtered. The cursor is `None` when no rows remain.
    pub fn page_servable(
        &self,
        binding: &str,
        after_serial: Option<&[u8]>,
        limit: u32,
    ) -> Result<(Vec<MirrorRow>, Option<Vec<u8>>)> {
        self.locked(|b| b.page_servable(binding, after_serial, limit))
    }

    /// Point lookup by serial, including `Excluded` rows — the diagnostic
    /// truth about a serial the caller explicitly asked about.
    pub fn point_lookup(&self, binding: &str, serial: &[u8]) -> Result<Option<MirrorRow>> {
        self.locked(|b| b.point_lookup(binding, serial))
    }

    /// One page of rows whose values changed, ordered by
    /// `(changed_at, serial)` (keyset pagination). `Excluded` rows are
    /// filtered. The cursor is `None` when no rows remain.
    pub fn page_changes(
        &self,
        binding: &str,
        after: Option<(u64, &[u8])>,
        limit: u32,
    ) -> Result<ChangePage> {
        self.locked(|b| b.page_changes(binding, after, limit))
    }

    /// Feed bookkeeping for `binding`, or `None` if it was never synced.
    pub fn get_meta(&self, binding: &str) -> Result<Option<MirrorMeta>> {
        self.locked(|b| b.get_meta(binding))
    }

    /// Store feed bookkeeping for `binding` (plain upsert, no value-diffing).
    pub fn set_meta(&self, binding: &str, meta: &MirrorMeta) -> Result<()> {
        self.locked(|b| b.set_meta(binding, meta))
    }

    fn locked<T>(&self, f: impl FnOnce(&mut dyn Backend) -> Result<T>) -> Result<T> {
        let mut backend = self
            .backend
            .lock()
            .map_err(|_| SignError::Config("mirror store lock poisoned".into()))?;
        f(&mut **backend)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::BTreeSet;

    /// Open a store backed by a fresh temporary database.
    fn open() -> (tempfile::TempDir, Store) {
        let dir = tempfile::tempdir().unwrap();
        let store = Store::open_sqlite(&dir.path().join("mirror.sqlite")).unwrap();
        (dir, store)
    }

    /// A minimal row: no uuid, no not_after.
    fn row(serial: &[u8], status: MirrorStatus, changed_at: u64) -> MirrorRow {
        MirrorRow {
            serial: serial.to_vec(),
            entry_uuid: None,
            status,
            not_after: None,
            changed_at,
        }
    }

    fn serials(rows: &[MirrorRow]) -> Vec<Vec<u8>> {
        rows.iter().map(|r| r.serial.clone()).collect()
    }

    #[test]
    fn roundtrip_upsert_and_point_lookup() {
        let (_dir, store) = open();
        let good = MirrorRow {
            serial: vec![0x01],
            entry_uuid: Some("uuid-1".to_string()),
            status: MirrorStatus::Good,
            not_after: Some(2_000_000_000),
            changed_at: 10,
        };
        let revoked = MirrorRow {
            serial: vec![0x02],
            entry_uuid: None,
            status: MirrorStatus::Revoked {
                revoked_on: 100,
                rev_reason: Some(1),
            },
            not_after: None,
            changed_at: 20,
        };

        assert_eq!(
            store
                .upsert_rows("ca", &[good.clone(), revoked.clone()])
                .unwrap(),
            2
        );

        assert_eq!(store.point_lookup("ca", &[0x01]).unwrap(), Some(good));
        assert_eq!(store.point_lookup("ca", &[0x02]).unwrap(), Some(revoked));
        assert_eq!(store.point_lookup("ca", &[0x03]).unwrap(), None);
    }

    #[test]
    fn value_identical_upsert_bumps_nothing() {
        let (_dir, store) = open();
        let original = MirrorRow {
            serial: vec![0x0a],
            entry_uuid: Some("uuid-a".to_string()),
            status: MirrorStatus::Good,
            not_after: Some(1_000),
            changed_at: 100,
        };
        store
            .upsert_rows("ca", std::slice::from_ref(&original))
            .unwrap();

        // Identical values with a later changed_at input: nothing may be
        // written and the stored changed_at must not move.
        let identical = MirrorRow {
            changed_at: 200,
            ..original
        };
        assert_eq!(store.upsert_rows("ca", &[identical]).unwrap(), 0);

        let stored = store.point_lookup("ca", &[0x0a]).unwrap().unwrap();
        assert_eq!(stored.changed_at, 100);
    }

    #[test]
    fn changed_value_upsert_stamps_changed_at() {
        let (_dir, store) = open();
        store
            .upsert_rows("ca", &[row(&[0x0b], MirrorStatus::Good, 100)])
            .unwrap();

        let revoked = MirrorRow {
            serial: vec![0x0b],
            entry_uuid: None,
            status: MirrorStatus::Revoked {
                revoked_on: 500,
                rev_reason: Some(1),
            },
            not_after: None,
            changed_at: 250,
        };
        assert_eq!(store.upsert_rows("ca", &[revoked]).unwrap(), 1);

        let stored = store.point_lookup("ca", &[0x0b]).unwrap().unwrap();
        assert_eq!(stored.changed_at, 250);
        assert_eq!(
            stored.status,
            MirrorStatus::Revoked {
                revoked_on: 500,
                rev_reason: Some(1)
            }
        );
    }

    #[test]
    fn replace_population_deletes_absent() {
        let (_dir, store) = open();
        let s1 = MirrorRow {
            serial: vec![0x01],
            entry_uuid: Some("uuid-1".to_string()),
            status: MirrorStatus::Good,
            not_after: None,
            changed_at: 10,
        };
        let s2 = MirrorRow {
            serial: vec![0x02],
            entry_uuid: Some("uuid-2".to_string()),
            status: MirrorStatus::Good,
            not_after: None,
            changed_at: 20,
        };
        let s3 = row(&[0x03], MirrorStatus::Good, 30);
        store.upsert_rows("ca", &[s1.clone(), s2, s3]).unwrap();

        // New population: s1 identical, s2 revoked, s3 absent.
        let s2_revoked = MirrorRow {
            serial: vec![0x02],
            entry_uuid: Some("uuid-2".to_string()),
            status: MirrorStatus::Revoked {
                revoked_on: 900,
                rev_reason: None,
            },
            not_after: None,
            changed_at: 40,
        };
        store
            .replace_population("ca", &[s1.clone(), s2_revoked])
            .unwrap();

        // The absent serial is gone, the changed row is updated, and the
        // identical row's changed_at is untouched.
        assert_eq!(store.point_lookup("ca", &[0x03]).unwrap(), None);

        let changed = store.point_lookup("ca", &[0x02]).unwrap().unwrap();
        assert_eq!(
            changed.status,
            MirrorStatus::Revoked {
                revoked_on: 900,
                rev_reason: None
            }
        );
        assert_eq!(changed.changed_at, 40);

        let identical = store.point_lookup("ca", &[0x01]).unwrap().unwrap();
        assert_eq!(identical.changed_at, 10);
        assert_eq!(identical, s1);
    }

    #[test]
    fn retain_uuids_prunes() {
        let (_dir, store) = open();
        let a = MirrorRow {
            serial: vec![0x01],
            entry_uuid: Some("A".to_string()),
            status: MirrorStatus::Good,
            not_after: None,
            changed_at: 1,
        };
        let b = MirrorRow {
            serial: vec![0x02],
            entry_uuid: Some("B".to_string()),
            status: MirrorStatus::Good,
            not_after: None,
            changed_at: 2,
        };
        store.upsert_rows("ca", &[a.clone(), b]).unwrap();

        let present = BTreeSet::from(["A".to_string()]);
        store.retain_uuids("ca", &present).unwrap();

        assert_eq!(store.point_lookup("ca", &[0x01]).unwrap(), Some(a));
        assert_eq!(store.point_lookup("ca", &[0x02]).unwrap(), None);
    }

    #[test]
    fn pagination_keyset() {
        let (_dir, store) = open();
        let rows: Vec<MirrorRow> = (1u8..=5)
            .map(|n| row(&[n], MirrorStatus::Good, u64::from(n)))
            .collect();
        store.upsert_rows("ca", &rows).unwrap();

        let (page, cursor) = store.page_servable("ca", None, 2).unwrap();
        assert_eq!(serials(&page), vec![vec![0x01], vec![0x02]]);
        assert_eq!(cursor, Some(vec![0x02]));

        let (page, cursor) = store.page_servable("ca", cursor.as_deref(), 2).unwrap();
        assert_eq!(serials(&page), vec![vec![0x03], vec![0x04]]);
        assert_eq!(cursor, Some(vec![0x04]));

        let (page, cursor) = store.page_servable("ca", cursor.as_deref(), 2).unwrap();
        assert_eq!(serials(&page), vec![vec![0x05]]);
        assert_eq!(cursor, None);
    }

    #[test]
    fn changes_keyset_and_excluded_filtering() {
        let (_dir, store) = open();
        // Distinct changed_at values plus a tie (0x03/0x05 share 7) to pin
        // the (changed_at, serial) compound ordering. 0x02 is Excluded.
        let rows = vec![
            row(&[0x01], MirrorStatus::Good, 5),
            row(&[0x02], MirrorStatus::Excluded, 9),
            row(&[0x03], MirrorStatus::Good, 7),
            row(&[0x04], MirrorStatus::Good, 3),
            row(&[0x05], MirrorStatus::Good, 7),
            row(&[0x06], MirrorStatus::Good, 8),
        ];
        store.upsert_rows("ca", &rows).unwrap();

        // Ordered by (changed_at, serial), Excluded row filtered out.
        let (page, cursor) = store.page_changes("ca", None, 10).unwrap();
        assert_eq!(
            serials(&page),
            vec![vec![0x04], vec![0x01], vec![0x03], vec![0x05], vec![0x06]]
        );
        assert_eq!(cursor, None);

        // Keyset continuation through limited pages.
        let (page, cursor) = store.page_changes("ca", None, 2).unwrap();
        assert_eq!(serials(&page), vec![vec![0x04], vec![0x01]]);
        assert_eq!(cursor, Some((5, vec![0x01])));

        let after = cursor.as_ref().map(|(t, s)| (*t, s.as_slice()));
        let (page, cursor) = store.page_changes("ca", after, 2).unwrap();
        assert_eq!(serials(&page), vec![vec![0x03], vec![0x05]]);
        assert_eq!(cursor, Some((7, vec![0x05])));

        // Last partial page: only the excluded row is left beyond it.
        let after = cursor.as_ref().map(|(t, s)| (*t, s.as_slice()));
        let (page, cursor) = store.page_changes("ca", after, 2).unwrap();
        assert_eq!(serials(&page), vec![vec![0x06]]);
        assert_eq!(cursor, None);

        // Point lookups do surface excluded rows.
        let excluded = store.point_lookup("ca", &[0x02]).unwrap().unwrap();
        assert_eq!(excluded.status, MirrorStatus::Excluded);
    }

    #[test]
    fn meta_roundtrip() {
        let (_dir, store) = open();
        let meta = MirrorMeta {
            feed_kind: "changelog".to_string(),
            cursor: Some("opaque".to_string()),
            complete: true,
            last_sync: 42,
            last_full_poll: Some(7),
            record_count: 1_234,
        };
        store.set_meta("ca", &meta).unwrap();

        let got = store.get_meta("ca").unwrap().unwrap();
        assert_eq!(got, meta);
        assert_eq!(got.cursor, Some("opaque".to_string()));
        assert_eq!(got.last_full_poll, Some(7));

        // NULL / false paths round-trip too (cursor-less feeds).
        let bare = MirrorMeta {
            feed_kind: "fullpoll".to_string(),
            cursor: None,
            complete: false,
            last_sync: 43,
            last_full_poll: None,
            record_count: 0,
        };
        store.set_meta("ca", &bare).unwrap();
        assert_eq!(store.get_meta("ca").unwrap(), Some(bare));

        // A never-synced binding has no meta.
        assert_eq!(store.get_meta("unknown").unwrap(), None);
    }
}
