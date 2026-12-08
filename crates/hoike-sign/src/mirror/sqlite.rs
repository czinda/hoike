//! SQLite backend for the issuance mirror (bundled SQLite via `rusqlite`).
//!
//! One connection per store, WAL journaling, `synchronous = NORMAL`. All CA
//! scopes live in one database file keyed by `ca_binding`. Serials are
//! `BLOB`s compared as bytes, so `ORDER BY serial` is lexicographic byte
//! order — the same order as the in-memory `BTreeMap<Vec<u8>, _>` checkpoint
//! the mirror replaces.

use std::collections::BTreeSet;
use std::path::Path;

use rusqlite::{Connection, Params, params};

use super::{Backend, MirrorMeta, MirrorRow, MirrorStatus};
use crate::error::{Result, SignError};

/// Column list shared by every `mirror_records` SELECT; [`RawRow::from_db`]
/// reads these positions in order.
const RECORD_COLUMNS: &str =
    "serial, entry_uuid, status, revoked_on, rev_reason, not_after, changed_at";

const SCHEMA_SQL: &str = "\
CREATE TABLE IF NOT EXISTS mirror_records (
    ca_binding   TEXT    NOT NULL,          -- existing source/CA binding string
    serial       BLOB    NOT NULL,          -- big-endian serial bytes (no leading zeros)
    entry_uuid   TEXT,                      -- directory entryUUID when known
    status       TEXT    NOT NULL,          -- 'good' | 'revoked' | 'excluded'
    revoked_on   INTEGER,                   -- unix seconds
    rev_reason   INTEGER,                   -- CRL reason code
    not_after    INTEGER,                   -- unix seconds, NULL = un-prunable
    changed_at   INTEGER NOT NULL,          -- unix seconds, when the row's VALUES last
                                             -- changed at the source (value-diffing upserts;
                                             -- not \"when we last saw it\")
    PRIMARY KEY (ca_binding, serial)
);
CREATE TABLE IF NOT EXISTS mirror_meta (
    ca_binding     TEXT PRIMARY KEY,
    feed_kind      TEXT    NOT NULL,        -- 'changelog' | 'timestamp' | 'syncrepl' | 'fullpoll'
    cursor         TEXT,                    -- changenumber / modifyTimestamp / opaque cookie / NULL
    complete       INTEGER NOT NULL,        -- 0/1: full snapshot proven
    last_sync      INTEGER NOT NULL,
    last_full_poll INTEGER,                 -- unix seconds, NULL = never full-polled
    record_count   INTEGER NOT NULL         -- reconciliation cross-check
);
";

/// Value-diffing upsert: the `DO UPDATE` fires only when a stored column
/// differs from the incoming row, so an identical row is not written and its
/// `changed_at` is not bumped. `IS NOT` is SQLite's NULL-safe inequality.
/// `changed_at` is deliberately absent from the predicate — a later
/// `changed_at` with identical values is not a change.
const UPSERT_SQL: &str = "\
INSERT INTO mirror_records
    (ca_binding, serial, entry_uuid, status, revoked_on, rev_reason, not_after, changed_at)
VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)
ON CONFLICT (ca_binding, serial) DO UPDATE SET
    entry_uuid = excluded.entry_uuid,
    status     = excluded.status,
    revoked_on = excluded.revoked_on,
    rev_reason = excluded.rev_reason,
    not_after  = excluded.not_after,
    changed_at = excluded.changed_at
WHERE mirror_records.entry_uuid IS NOT excluded.entry_uuid
   OR mirror_records.status     IS NOT excluded.status
   OR mirror_records.revoked_on IS NOT excluded.revoked_on
   OR mirror_records.rev_reason IS NOT excluded.rev_reason
   OR mirror_records.not_after  IS NOT excluded.not_after";

/// Map a backend error onto the crate error type, following the dogtag-sync
/// checkpoint layer's precedent of routing durable-state failures through
/// `SignError::Config` with a layer-prefixed message.
fn db_err(e: rusqlite::Error) -> SignError {
    SignError::Config(format!("mirror store: {e}"))
}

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
    fn from_db(row: &rusqlite::Row<'_>) -> rusqlite::Result<RawRow> {
        Ok(RawRow {
            serial: row.get(0)?,
            entry_uuid: row.get(1)?,
            status: row.get(2)?,
            revoked_on: row.get(3)?,
            rev_reason: row.get(4)?,
            not_after: row.get(5)?,
            changed_at: row.get(6)?,
        })
    }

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

/// Run a `mirror_records` SELECT (built over [`RECORD_COLUMNS`]) and decode
/// every row.
fn query_records(conn: &Connection, sql: &str, params: impl Params) -> Result<Vec<MirrorRow>> {
    let mut stmt = conn.prepare(sql).map_err(db_err)?;
    let raw = stmt
        .query_map(params, RawRow::from_db)
        .map_err(db_err)?
        .collect::<rusqlite::Result<Vec<RawRow>>>()
        .map_err(db_err)?;
    raw.into_iter().map(RawRow::decode).collect()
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

/// SQLite-backed [`Backend`].
pub(super) struct SqliteBackend {
    conn: Connection,
}

impl SqliteBackend {
    /// Open (creating if needed) the mirror database at `path`, applying the
    /// pragmas and schema. Missing parent directories are created, matching
    /// the checkpoint layer's behavior for its state directory.
    pub(super) fn open(path: &Path) -> Result<SqliteBackend> {
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent).map_err(|e| {
                SignError::Config(format!(
                    "mirror store: creating directory {}: {e}",
                    parent.display()
                ))
            })?;
        }
        let conn = Connection::open(path).map_err(db_err)?;
        // WAL keeps single-writer checkpoints cheap and readers of the file
        // unblocked; NORMAL durability suffices for a mirror that is
        // rebuildable from the directory by a full poll.
        let _journal_mode: String = conn
            .query_row("PRAGMA journal_mode = WAL", [], |row| row.get(0))
            .map_err(db_err)?;
        conn.execute_batch("PRAGMA synchronous = NORMAL;")
            .map_err(db_err)?;
        conn.execute_batch(SCHEMA_SQL).map_err(db_err)?;
        Ok(SqliteBackend { conn })
    }
}

impl Backend for SqliteBackend {
    fn upsert_rows(&mut self, binding: &str, rows: &[MirrorRow]) -> Result<u64> {
        let tx = self.conn.transaction().map_err(db_err)?;
        let mut changed = 0u64;
        {
            let mut stmt = tx.prepare(UPSERT_SQL).map_err(db_err)?;
            for row in rows {
                let (status, revoked_on, rev_reason) = status_columns(&row.status);
                // sqlite3_changes only counts rows the WHERE actually
                // updated, so value-identical rows contribute 0.
                changed += stmt
                    .execute(params![
                        binding,
                        row.serial,
                        row.entry_uuid,
                        status,
                        revoked_on,
                        rev_reason,
                        row.not_after.map(|v| v as i64),
                        row.changed_at as i64,
                    ])
                    .map_err(db_err)? as u64;
            }
        }
        tx.commit().map_err(db_err)?;
        Ok(changed)
    }

    fn delete_by_uuid(&mut self, binding: &str, uuids: &[&str]) -> Result<u64> {
        let tx = self.conn.transaction().map_err(db_err)?;
        let mut deleted = 0u64;
        {
            let mut stmt = tx
                .prepare("DELETE FROM mirror_records WHERE ca_binding = ?1 AND entry_uuid = ?2")
                .map_err(db_err)?;
            for uuid in uuids {
                deleted += stmt.execute(params![binding, uuid]).map_err(db_err)? as u64;
            }
        }
        tx.commit().map_err(db_err)?;
        Ok(deleted)
    }

    fn delete_by_serial(&mut self, binding: &str, serials: &[&[u8]]) -> Result<u64> {
        let tx = self.conn.transaction().map_err(db_err)?;
        let mut deleted = 0u64;
        {
            let mut stmt = tx
                .prepare("DELETE FROM mirror_records WHERE ca_binding = ?1 AND serial = ?2")
                .map_err(db_err)?;
            for serial in serials {
                deleted += stmt.execute(params![binding, serial]).map_err(db_err)? as u64;
            }
        }
        tx.commit().map_err(db_err)?;
        Ok(deleted)
    }

    fn replace_population(&mut self, binding: &str, rows: &[MirrorRow]) -> Result<()> {
        let tx = self.conn.transaction().map_err(db_err)?;
        {
            let mut stmt = tx.prepare(UPSERT_SQL).map_err(db_err)?;
            for row in rows {
                let (status, revoked_on, rev_reason) = status_columns(&row.status);
                stmt.execute(params![
                    binding,
                    row.serial,
                    row.entry_uuid,
                    status,
                    revoked_on,
                    rev_reason,
                    row.not_after.map(|v| v as i64),
                    row.changed_at as i64,
                ])
                .map_err(db_err)?;
            }
        }
        // Delete every stored serial for this binding that the new
        // population does not carry. The population can be millions of rows,
        // so the membership set goes through a temp table, not an IN-list.
        tx.execute_batch(
            "CREATE TEMP TABLE IF NOT EXISTS mirror_replace_present
                 (serial BLOB PRIMARY KEY) WITHOUT ROWID;
             DELETE FROM mirror_replace_present;",
        )
        .map_err(db_err)?;
        {
            let mut stmt = tx
                .prepare("INSERT OR IGNORE INTO mirror_replace_present (serial) VALUES (?1)")
                .map_err(db_err)?;
            for row in rows {
                stmt.execute(params![row.serial]).map_err(db_err)?;
            }
        }
        tx.execute(
            "DELETE FROM mirror_records
             WHERE ca_binding = ?1
               AND NOT EXISTS (SELECT 1 FROM mirror_replace_present
                               WHERE mirror_replace_present.serial = mirror_records.serial)",
            params![binding],
        )
        .map_err(db_err)?;
        tx.commit().map_err(db_err)?;
        Ok(())
    }

    fn retain_uuids(&mut self, binding: &str, present: &BTreeSet<String>) -> Result<()> {
        let tx = self.conn.transaction().map_err(db_err)?;
        tx.execute_batch(
            "CREATE TEMP TABLE IF NOT EXISTS mirror_retain_present
                 (uuid TEXT PRIMARY KEY) WITHOUT ROWID;
             DELETE FROM mirror_retain_present;",
        )
        .map_err(db_err)?;
        {
            let mut stmt = tx
                .prepare("INSERT INTO mirror_retain_present (uuid) VALUES (?1)")
                .map_err(db_err)?;
            for uuid in present {
                stmt.execute(params![uuid]).map_err(db_err)?;
            }
        }
        // Prune to exactly the present set — RFC 4533 refreshPresent
        // semantics. Rows whose entry_uuid is NULL never match and are
        // pruned: the server listed exactly what exists.
        tx.execute(
            "DELETE FROM mirror_records
             WHERE ca_binding = ?1
               AND NOT EXISTS (SELECT 1 FROM mirror_retain_present
                               WHERE mirror_retain_present.uuid = mirror_records.entry_uuid)",
            params![binding],
        )
        .map_err(db_err)?;
        tx.commit().map_err(db_err)?;
        Ok(())
    }

    fn snapshot_rows(&mut self, binding: &str) -> Result<Vec<MirrorRow>> {
        query_records(
            &self.conn,
            &format!(
                "SELECT {RECORD_COLUMNS} FROM mirror_records
                 WHERE ca_binding = ?1 AND status != 'excluded'
                 ORDER BY serial"
            ),
            params![binding],
        )
    }

    fn page_servable(
        &mut self,
        binding: &str,
        after_serial: Option<&[u8]>,
        limit: u32,
    ) -> Result<(Vec<MirrorRow>, Option<Vec<u8>>)> {
        let fetch = limit as i64 + 1; // one extra row detects a following page
        let rows = match after_serial {
            Some(after) => query_records(
                &self.conn,
                &format!(
                    "SELECT {RECORD_COLUMNS} FROM mirror_records
                     WHERE ca_binding = ?1 AND status != 'excluded' AND serial > ?2
                     ORDER BY serial LIMIT ?3"
                ),
                params![binding, after, fetch],
            )?,
            None => query_records(
                &self.conn,
                &format!(
                    "SELECT {RECORD_COLUMNS} FROM mirror_records
                     WHERE ca_binding = ?1 AND status != 'excluded'
                     ORDER BY serial LIMIT ?2"
                ),
                params![binding, fetch],
            )?,
        };
        Ok(split_page(rows, limit, |row| row.serial.clone()))
    }

    fn point_lookup(&mut self, binding: &str, serial: &[u8]) -> Result<Option<MirrorRow>> {
        let found = query_records(
            &self.conn,
            &format!(
                "SELECT {RECORD_COLUMNS} FROM mirror_records
                 WHERE ca_binding = ?1 AND serial = ?2"
            ),
            params![binding, serial],
        )?;
        // (ca_binding, serial) is the primary key: at most one row.
        Ok(found.into_iter().next())
    }

    fn page_changes(
        &mut self,
        binding: &str,
        after: Option<(u64, &[u8])>,
        limit: u32,
    ) -> Result<(Vec<MirrorRow>, Option<(u64, Vec<u8>)>)> {
        let fetch = limit as i64 + 1;
        let rows = match after {
            Some((changed_at, serial)) => query_records(
                &self.conn,
                &format!(
                    "SELECT {RECORD_COLUMNS} FROM mirror_records
                     WHERE ca_binding = ?1 AND status != 'excluded'
                       AND (changed_at > ?2 OR (changed_at = ?2 AND serial > ?3))
                     ORDER BY changed_at, serial LIMIT ?4"
                ),
                params![binding, changed_at as i64, serial, fetch],
            )?,
            None => query_records(
                &self.conn,
                &format!(
                    "SELECT {RECORD_COLUMNS} FROM mirror_records
                     WHERE ca_binding = ?1 AND status != 'excluded'
                     ORDER BY changed_at, serial LIMIT ?2"
                ),
                params![binding, fetch],
            )?,
        };
        Ok(split_page(rows, limit, |row| {
            (row.changed_at, row.serial.clone())
        }))
    }

    fn get_meta(&mut self, binding: &str) -> Result<Option<MirrorMeta>> {
        let raw = self.conn.query_row(
            "SELECT feed_kind, cursor, complete, last_sync, last_full_poll, record_count
             FROM mirror_meta
             WHERE ca_binding = ?1",
            params![binding],
            |row| {
                Ok((
                    row.get::<_, String>(0)?,
                    row.get::<_, Option<String>>(1)?,
                    row.get::<_, i64>(2)?,
                    row.get::<_, i64>(3)?,
                    row.get::<_, Option<i64>>(4)?,
                    row.get::<_, i64>(5)?,
                ))
            },
        );
        let (feed_kind, cursor, complete, last_sync, last_full_poll, record_count) = match raw {
            Ok(tuple) => tuple,
            Err(rusqlite::Error::QueryReturnedNoRows) => return Ok(None),
            Err(e) => return Err(db_err(e)),
        };
        Ok(Some(MirrorMeta {
            feed_kind,
            cursor,
            complete: complete != 0,
            last_sync: stored_int(last_sync, "last_sync")?,
            last_full_poll: last_full_poll
                .map(|v| stored_int(v, "last_full_poll"))
                .transpose()?,
            record_count: stored_int(record_count, "record_count")?,
        }))
    }

    fn set_meta(&mut self, binding: &str, meta: &MirrorMeta) -> Result<()> {
        self.conn
            .execute(
                "INSERT INTO mirror_meta
                     (ca_binding, feed_kind, cursor, complete, last_sync, last_full_poll, record_count)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)
                 ON CONFLICT (ca_binding) DO UPDATE SET
                     feed_kind      = excluded.feed_kind,
                     cursor         = excluded.cursor,
                     complete       = excluded.complete,
                     last_sync      = excluded.last_sync,
                     last_full_poll = excluded.last_full_poll,
                     record_count   = excluded.record_count",
                params![
                    binding,
                    meta.feed_kind,
                    meta.cursor,
                    meta.complete as i64,
                    meta.last_sync as i64,
                    meta.last_full_poll.map(|v| v as i64),
                    meta.record_count as i64,
                ],
            )
            .map_err(db_err)?;
        Ok(())
    }
}
