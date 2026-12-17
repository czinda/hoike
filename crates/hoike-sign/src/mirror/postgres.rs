//! PostgreSQL backend for the issuance mirror, behind the `mirror-postgres`
//! feature.
//!
//! One synchronous connection per store over the DSN resolved from
//! `mirror_dsn_env` — the `Backend` methods are blocking `&mut self` calls
//! on the spawned sync thread, so the synchronous client fits without an
//! async runtime in hoike. All CA scopes share one database keyed by
//! `ca_binding`, exactly like the SQLite backend; the schema is
//! column-for-column identical modulo PostgreSQL type spelling (`BLOB` →
//! `BYTEA`, `INTEGER` → `BIGINT`, the 0/1 `complete` flag as native
//! `BOOLEAN`, and no `WITHOUT ROWID` — a plain composite primary key).
//! Value-diffing upserts use `ON CONFLICT ... DO UPDATE ... WHERE` with
//! `IS DISTINCT FROM` (PostgreSQL's NULL-safe inequality), the same
//! contract as SQLite's `IS NOT`.
//!
//! Connections use `NoTls`, so the DSN's TLS posture must be an explicit
//! choice, checked before any connection attempt: `sslmode=disable` is
//! allowed and logs a loud warning (issuance data and credentials transit
//! unencrypted, FTP_ITC.1 — lab use only); an omitted sslmode or
//! `sslmode=prefer` is a configuration error, because `prefer` silently
//! degrades to plaintext under `NoTls`; `sslmode=require` is a
//! configuration error naming the missing TLS connector (a tracked
//! follow-up). TLS-terminated tunnels or host-local sockets are the
//! supported encrypted transports until a `MakeTlsConnect` backend is
//! wired in.

use std::collections::BTreeSet;
use std::str::FromStr;

use postgres::config::SslMode;
use postgres::types::ToSql;
use postgres::{Client, Config, NoTls, Row as PgRow};

use super::{
    Backend, MirrorMeta, MirrorRow, RECORD_COLUMNS, RawRow, split_page, status_columns, stored_int,
};
use crate::error::{Result, SignError};

const SCHEMA_SQL: &str = r#"
CREATE TABLE IF NOT EXISTS mirror_records (
    ca_binding   TEXT    NOT NULL,          -- existing source/CA binding string
    serial       BYTEA   NOT NULL,          -- big-endian serial bytes (no leading zeros)
    entry_uuid   TEXT,                      -- directory entryUUID when known
    status       TEXT    NOT NULL,          -- 'good' | 'revoked' | 'excluded'
    revoked_on   BIGINT,                    -- unix seconds
    rev_reason   BIGINT,                    -- CRL reason code
    not_after    BIGINT,                    -- unix seconds, NULL = un-prunable
    changed_at   BIGINT NOT NULL,           -- unix seconds, when the row's VALUES last
                                             -- changed at the source (value-diffing
                                             -- upserts; not "when we last saw it")
    PRIMARY KEY (ca_binding, serial)
);
CREATE TABLE IF NOT EXISTS mirror_meta (
    ca_binding     TEXT PRIMARY KEY,
    feed_kind      TEXT    NOT NULL,        -- 'changelog' | 'timestamp' | 'syncrepl' | 'fullpoll'
    cursor         TEXT,                    -- changenumber / modifyTimestamp / opaque cookie / NULL
    complete       BOOLEAN NOT NULL,        -- full snapshot proven
    last_sync      BIGINT NOT NULL,
    last_full_poll BIGINT,                  -- unix seconds, NULL = never full-polled
    record_count   BIGINT NOT NULL          -- reconciliation cross-check
);
"#;

/// Value-diffing upsert: the `DO UPDATE` fires only when a stored column
/// differs from the incoming row, so an identical row is not written and
/// its `changed_at` is not bumped. `IS DISTINCT FROM` is PostgreSQL's
/// NULL-safe inequality. `changed_at` is deliberately absent from the
/// predicate — a later `changed_at` with identical values is not a change.
const UPSERT_SQL: &str = r#"
INSERT INTO mirror_records
    (ca_binding, serial, entry_uuid, status, revoked_on, rev_reason, not_after, changed_at)
VALUES ($1, $2, $3, $4, $5, $6, $7, $8)
ON CONFLICT (ca_binding, serial) DO UPDATE SET
    entry_uuid = excluded.entry_uuid,
    status     = excluded.status,
    revoked_on = excluded.revoked_on,
    rev_reason = excluded.rev_reason,
    not_after  = excluded.not_after,
    changed_at = excluded.changed_at
WHERE mirror_records.entry_uuid IS DISTINCT FROM excluded.entry_uuid
   OR mirror_records.status     IS DISTINCT FROM excluded.status
   OR mirror_records.revoked_on IS DISTINCT FROM excluded.revoked_on
   OR mirror_records.rev_reason IS DISTINCT FROM excluded.rev_reason
   OR mirror_records.not_after  IS DISTINCT FROM excluded.not_after"#;

/// `replace_population` membership set. `ON COMMIT DROP` scopes the temp
/// table to the surrounding transaction, so a fresh table is created per
/// call and a failed (rolled-back) call leaves nothing behind.
const REPLACE_PRESENT_DDL: &str =
    "CREATE TEMP TABLE mirror_replace_present (serial BYTEA PRIMARY KEY) ON COMMIT DROP";
const REPLACE_PRESENT_INSERT_SQL: &str =
    "INSERT INTO mirror_replace_present (serial) VALUES ($1) ON CONFLICT (serial) DO NOTHING";
const REPLACE_DELETE_SQL: &str = r#"
DELETE FROM mirror_records
 WHERE ca_binding = $1
   AND NOT EXISTS (SELECT 1 FROM mirror_replace_present
                   WHERE mirror_replace_present.serial = mirror_records.serial)"#;

/// `retain_uuids` membership set, same transaction-scoped shape.
const RETAIN_DDL: &str =
    "CREATE TEMP TABLE mirror_retain_present (uuid TEXT PRIMARY KEY) ON COMMIT DROP";
const RETAIN_INSERT_SQL: &str =
    "INSERT INTO mirror_retain_present (uuid) VALUES ($1) ON CONFLICT (uuid) DO NOTHING";
const RETAIN_DELETE_SQL: &str = r#"
DELETE FROM mirror_records
 WHERE ca_binding = $1
   AND NOT EXISTS (SELECT 1 FROM mirror_retain_present
                   WHERE mirror_retain_present.uuid = mirror_records.entry_uuid)"#;

const DELETE_BY_UUID_SQL: &str =
    "DELETE FROM mirror_records WHERE ca_binding = $1 AND entry_uuid = $2";
const DELETE_BY_SERIAL_SQL: &str =
    "DELETE FROM mirror_records WHERE ca_binding = $1 AND serial = $2";

const META_SELECT_SQL: &str = r#"
SELECT feed_kind, cursor, complete, last_sync, last_full_poll, record_count
  FROM mirror_meta
 WHERE ca_binding = $1"#;
const META_UPSERT_SQL: &str = r#"
INSERT INTO mirror_meta
    (ca_binding, feed_kind, cursor, complete, last_sync, last_full_poll, record_count)
VALUES ($1, $2, $3, $4, $5, $6, $7)
ON CONFLICT (ca_binding) DO UPDATE SET
    feed_kind      = excluded.feed_kind,
    cursor         = excluded.cursor,
    complete       = excluded.complete,
    last_sync      = excluded.last_sync,
    last_full_poll = excluded.last_full_poll,
    record_count   = excluded.record_count"#;

/// `mirror_records` SELECT for `snapshot_rows`, built over
/// [`RECORD_COLUMNS`] so the column list has exactly one owner.
fn snapshot_sql() -> String {
    format!(
        "SELECT {RECORD_COLUMNS} FROM mirror_records
          WHERE ca_binding = $1 AND status != 'excluded'
          ORDER BY serial"
    )
}

/// `mirror_records` SELECT for `point_lookup`.
fn point_lookup_sql() -> String {
    format!(
        "SELECT {RECORD_COLUMNS} FROM mirror_records
          WHERE ca_binding = $1 AND serial = $2"
    )
}

/// `mirror_records` SELECT for `page_servable`. `after` selects the
/// continuation shape: the first page filters only by binding, later pages
/// resume strictly after the last serial of the previous page (keyset
/// pagination over the composite primary key).
fn page_servable_sql(after: bool) -> String {
    if after {
        format!(
            "SELECT {RECORD_COLUMNS} FROM mirror_records
              WHERE ca_binding = $1 AND status != 'excluded' AND serial > $2
              ORDER BY serial LIMIT $3"
        )
    } else {
        format!(
            "SELECT {RECORD_COLUMNS} FROM mirror_records
              WHERE ca_binding = $1 AND status != 'excluded'
              ORDER BY serial LIMIT $2"
        )
    }
}

/// `mirror_records` SELECT for `page_changes`, ordered by
/// `(changed_at, serial)` with a compound keyset cursor.
fn page_changes_sql(after: bool) -> String {
    if after {
        format!(
            "SELECT {RECORD_COLUMNS} FROM mirror_records
              WHERE ca_binding = $1 AND status != 'excluded'
                AND (changed_at > $2 OR (changed_at = $2 AND serial > $3))
              ORDER BY changed_at, serial LIMIT $4"
        )
    } else {
        format!(
            "SELECT {RECORD_COLUMNS} FROM mirror_records
              WHERE ca_binding = $1 AND status != 'excluded'
              ORDER BY changed_at, serial LIMIT $2"
        )
    }
}

/// Map a backend error onto the crate error type, following the dogtag-sync
/// checkpoint layer's precedent of routing durable-state failures through
/// `SignError::Config` with a layer-prefixed message.
fn db_err(e: postgres::Error) -> SignError {
    SignError::Config(format!("mirror store: {e}"))
}

impl RawRow {
    /// Read one `mirror_records` row; field order matches
    /// [`RECORD_COLUMNS`].
    fn from_pg(row: &PgRow) -> Result<RawRow> {
        Ok(RawRow {
            serial: row.try_get(0).map_err(db_err)?,
            entry_uuid: row.try_get(1).map_err(db_err)?,
            status: row.try_get(2).map_err(db_err)?,
            revoked_on: row.try_get(3).map_err(db_err)?,
            rev_reason: row.try_get(4).map_err(db_err)?,
            not_after: row.try_get(5).map_err(db_err)?,
            changed_at: row.try_get(6).map_err(db_err)?,
        })
    }
}

/// Run a `mirror_records` SELECT and decode every row.
fn query_records(
    client: &mut Client,
    sql: &str,
    params: &[&(dyn ToSql + Sync)],
) -> Result<Vec<MirrorRow>> {
    let rows = client.query(sql, params).map_err(db_err)?;
    rows.iter()
        .map(|row| RawRow::from_pg(row).and_then(RawRow::decode))
        .collect()
}

/// PostgreSQL-backed [`Backend`].
pub(super) struct PostgresBackend {
    client: Client,
}

impl PostgresBackend {
    /// Connect to the mirror database at `dsn`, applying the schema.
    ///
    /// The DSN's TLS posture is checked before any connection attempt (see
    /// the module doc): only an explicit `sslmode=disable` proceeds.
    pub(super) fn open(dsn: &str) -> Result<PostgresBackend> {
        // Parse first so a malformed DSN is a config error, not a
        // connection error; connecting happens only for a parseable DSN.
        let config = Config::from_str(dsn)
            .map_err(|e| SignError::Config(format!("mirror store: invalid DSN: {e}")))?;
        // `NoTls` cannot negotiate TLS, so the posture must be an explicit
        // choice rather than a silent downgrade: `prefer` (also the value
        // for an omitted sslmode) would hand back a plaintext stream
        // without the operator asking for one.
        match config.get_ssl_mode() {
            SslMode::Disable => {
                tracing::warn!(
                    "mirror store: cleartext PostgreSQL connection (sslmode=disable): \
                     issuance data and credentials transit unencrypted (FTP_ITC.1) — \
                     lab use only"
                );
            }
            SslMode::Prefer => {
                return Err(SignError::Config(
                    "mirror store: sslmode must be explicit in the DSN: use \
                     sslmode=disable (cleartext, lab only) or sslmode=require \
                     (not yet supported — the PostgreSQL TLS connector is a \
                     tracked follow-up)"
                        .into(),
                ));
            }
            // Any TLS-requiring mode (this crate's SslMode has only
            // `Require` today; the arm also covers future
            // `#[non_exhaustive]` additions).
            _ => {
                return Err(SignError::Config(
                    "mirror store: the DSN requires TLS but the PostgreSQL TLS \
                     connector is not yet implemented (tracked follow-up); use \
                     sslmode=disable for lab deployments only"
                        .into(),
                ));
            }
        }
        let mut client = config
            .connect(NoTls)
            .map_err(|e| SignError::Config(format!("mirror store: postgres connect: {e}")))?;
        client.batch_execute(SCHEMA_SQL).map_err(db_err)?;
        Ok(PostgresBackend { client })
    }
}

impl Backend for PostgresBackend {
    fn upsert_rows(&mut self, binding: &str, rows: &[MirrorRow]) -> Result<u64> {
        let mut tx = self.client.transaction().map_err(db_err)?;
        let mut changed = 0u64;
        {
            let stmt = tx.prepare(UPSERT_SQL).map_err(db_err)?;
            for row in rows {
                let (status, revoked_on, rev_reason) = status_columns(&row.status);
                let not_after = row.not_after.map(|v| v as i64);
                let changed_at = row.changed_at as i64;
                let params: [&(dyn ToSql + Sync); 8] = [
                    &binding,
                    &row.serial,
                    &row.entry_uuid,
                    &status,
                    &revoked_on,
                    &rev_reason,
                    &not_after,
                    &changed_at,
                ];
                // The command tag counts only rows actually inserted or
                // updated, so value-identical rows contribute 0.
                changed += tx.execute(&stmt, &params).map_err(db_err)?;
            }
        }
        tx.commit().map_err(db_err)?;
        Ok(changed)
    }

    fn delete_by_uuid(&mut self, binding: &str, uuids: &[&str]) -> Result<u64> {
        let mut tx = self.client.transaction().map_err(db_err)?;
        let mut deleted = 0u64;
        {
            let stmt = tx.prepare(DELETE_BY_UUID_SQL).map_err(db_err)?;
            for uuid in uuids {
                deleted += tx.execute(&stmt, &[&binding, &uuid]).map_err(db_err)?;
            }
        }
        tx.commit().map_err(db_err)?;
        Ok(deleted)
    }

    fn delete_by_serial(&mut self, binding: &str, serials: &[&[u8]]) -> Result<u64> {
        let mut tx = self.client.transaction().map_err(db_err)?;
        let mut deleted = 0u64;
        {
            let stmt = tx.prepare(DELETE_BY_SERIAL_SQL).map_err(db_err)?;
            for serial in serials {
                deleted += tx.execute(&stmt, &[&binding, serial]).map_err(db_err)?;
            }
        }
        tx.commit().map_err(db_err)?;
        Ok(deleted)
    }

    fn replace_population(&mut self, binding: &str, rows: &[MirrorRow]) -> Result<()> {
        let mut tx = self.client.transaction().map_err(db_err)?;
        {
            let stmt = tx.prepare(UPSERT_SQL).map_err(db_err)?;
            for row in rows {
                let (status, revoked_on, rev_reason) = status_columns(&row.status);
                let not_after = row.not_after.map(|v| v as i64);
                let changed_at = row.changed_at as i64;
                let params: [&(dyn ToSql + Sync); 8] = [
                    &binding,
                    &row.serial,
                    &row.entry_uuid,
                    &status,
                    &revoked_on,
                    &rev_reason,
                    &not_after,
                    &changed_at,
                ];
                tx.execute(&stmt, &params).map_err(db_err)?;
            }
        }
        // Delete every stored serial for this binding that the new
        // population does not carry. The population can be millions of
        // rows, so the membership set goes through a temp table, not an
        // IN-list.
        tx.batch_execute(REPLACE_PRESENT_DDL).map_err(db_err)?;
        {
            let stmt = tx.prepare(REPLACE_PRESENT_INSERT_SQL).map_err(db_err)?;
            for row in rows {
                tx.execute(&stmt, &[&row.serial]).map_err(db_err)?;
            }
        }
        tx.execute(REPLACE_DELETE_SQL, &[&binding])
            .map_err(db_err)?;
        tx.commit().map_err(db_err)?;
        Ok(())
    }

    fn retain_uuids(&mut self, binding: &str, present: &BTreeSet<String>) -> Result<()> {
        let mut tx = self.client.transaction().map_err(db_err)?;
        tx.batch_execute(RETAIN_DDL).map_err(db_err)?;
        {
            let stmt = tx.prepare(RETAIN_INSERT_SQL).map_err(db_err)?;
            for uuid in present {
                tx.execute(&stmt, &[uuid]).map_err(db_err)?;
            }
        }
        // Prune to exactly the present set — RFC 4533 refreshPresent
        // semantics. Rows whose entry_uuid is NULL never match and are
        // pruned: the server listed exactly what exists.
        tx.execute(RETAIN_DELETE_SQL, &[&binding]).map_err(db_err)?;
        tx.commit().map_err(db_err)?;
        Ok(())
    }

    fn snapshot_rows(&mut self, binding: &str) -> Result<Vec<MirrorRow>> {
        query_records(&mut self.client, &snapshot_sql(), &[&binding])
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
                &mut self.client,
                &page_servable_sql(true),
                &[&binding, &after, &fetch],
            )?,
            None => query_records(
                &mut self.client,
                &page_servable_sql(false),
                &[&binding, &fetch],
            )?,
        };
        Ok(split_page(rows, limit, |row| row.serial.clone()))
    }

    fn point_lookup(&mut self, binding: &str, serial: &[u8]) -> Result<Option<MirrorRow>> {
        let found = query_records(&mut self.client, &point_lookup_sql(), &[&binding, &serial])?;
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
            Some((changed_at, serial)) => {
                let changed_at = changed_at as i64;
                query_records(
                    &mut self.client,
                    &page_changes_sql(true),
                    &[&binding, &changed_at, &serial, &fetch],
                )?
            }
            None => query_records(
                &mut self.client,
                &page_changes_sql(false),
                &[&binding, &fetch],
            )?,
        };
        Ok(split_page(rows, limit, |row| {
            (row.changed_at, row.serial.clone())
        }))
    }

    fn get_meta(&mut self, binding: &str) -> Result<Option<MirrorMeta>> {
        let rows = self
            .client
            .query(META_SELECT_SQL, &[&binding])
            .map_err(db_err)?;
        let Some(row) = rows.into_iter().next() else {
            return Ok(None);
        };
        Ok(Some(MirrorMeta {
            feed_kind: row.try_get(0).map_err(db_err)?,
            cursor: row.try_get(1).map_err(db_err)?,
            complete: row.try_get(2).map_err(db_err)?,
            last_sync: stored_int(row.try_get(3).map_err(db_err)?, "last_sync")?,
            last_full_poll: row
                .try_get::<_, Option<i64>>(4)
                .map_err(db_err)?
                .map(|v| stored_int(v, "last_full_poll"))
                .transpose()?,
            record_count: stored_int(row.try_get(5).map_err(db_err)?, "record_count")?,
        }))
    }

    fn set_meta(&mut self, binding: &str, meta: &MirrorMeta) -> Result<()> {
        let last_sync = meta.last_sync as i64;
        let last_full_poll = meta.last_full_poll.map(|v| v as i64);
        let record_count = meta.record_count as i64;
        let params: [&(dyn ToSql + Sync); 7] = [
            &binding,
            &meta.feed_kind,
            &meta.cursor,
            &meta.complete,
            &last_sync,
            &last_full_poll,
            &record_count,
        ];
        self.client
            .execute(META_UPSERT_SQL, &params)
            .map_err(db_err)?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::mirror::{MirrorStatus, Store};
    use std::collections::BTreeSet;
    use std::sync::OnceLock;

    /// Collapse a SQL fragment to one line, dropping `--` comments, so
    /// assertions pin the tokens that matter ($N placeholders, column
    /// order, clause order) without depending on line wrapping.
    fn one_line(sql: &str) -> String {
        sql.lines()
            .map(|line| line.split_once("--").map_or(line, |(code, _)| code))
            .collect::<Vec<_>>()
            .join(" ")
            .split_whitespace()
            .collect::<Vec<_>>()
            .join(" ")
    }

    /// The SQL this backend generates is valid PostgreSQL (`$N`
    /// placeholders), the value-diffing upsert contract is encoded in the
    /// statement text, and a malformed DSN fails at parse time — before any
    /// connection attempt — as a crate config error.
    #[test]
    fn dsn_and_sql_builder_unit_tests() {
        // --- DSN handling --------------------------------------------------
        let err = Store::open_postgres("port=notanumber")
            .err()
            .expect("a malformed DSN must fail at parse time")
            .to_string();
        assert!(err.contains("mirror store"), "{err}");
        assert!(err.contains("invalid DSN"), "{err}");
        // --- schema: column-for-column the sqlite schema, PostgreSQL
        // spelling (BYTEA/BIGINT, native BOOLEAN flag, no WITHOUT ROWID) --
        assert_eq!(
            one_line(SCHEMA_SQL),
            "CREATE TABLE IF NOT EXISTS mirror_records ( \
             ca_binding TEXT NOT NULL, \
             serial BYTEA NOT NULL, \
             entry_uuid TEXT, \
             status TEXT NOT NULL, \
             revoked_on BIGINT, \
             rev_reason BIGINT, \
             not_after BIGINT, \
             changed_at BIGINT NOT NULL, \
             PRIMARY KEY (ca_binding, serial) ); \
             CREATE TABLE IF NOT EXISTS mirror_meta ( \
             ca_binding TEXT PRIMARY KEY, \
             feed_kind TEXT NOT NULL, \
             cursor TEXT, \
             complete BOOLEAN NOT NULL, \
             last_sync BIGINT NOT NULL, \
             last_full_poll BIGINT, \
             record_count BIGINT NOT NULL );"
        );

        // --- upsert: $1..$8, ON CONFLICT ... DO UPDATE ... WHERE with
        // NULL-safe IS DISTINCT FROM over every value column ---------------
        assert_eq!(
            one_line(UPSERT_SQL),
            "INSERT INTO mirror_records (ca_binding, serial, entry_uuid, status, revoked_on, \
             rev_reason, not_after, changed_at) VALUES ($1, $2, $3, $4, $5, $6, $7, $8) \
             ON CONFLICT (ca_binding, serial) DO UPDATE SET \
             entry_uuid = excluded.entry_uuid, \
             status = excluded.status, \
             revoked_on = excluded.revoked_on, \
             rev_reason = excluded.rev_reason, \
             not_after = excluded.not_after, \
             changed_at = excluded.changed_at \
             WHERE mirror_records.entry_uuid IS DISTINCT FROM excluded.entry_uuid \
             OR mirror_records.status IS DISTINCT FROM excluded.status \
             OR mirror_records.revoked_on IS DISTINCT FROM excluded.revoked_on \
             OR mirror_records.rev_reason IS DISTINCT FROM excluded.rev_reason \
             OR mirror_records.not_after IS DISTINCT FROM excluded.not_after"
        );
        // Value-diffing: `changed_at` is stamped only on real value
        // changes, so it must stay out of the conflict predicate.
        let predicate = UPSERT_SQL
            .split_once("WHERE")
            .map(|(_, tail)| tail)
            .unwrap_or_default();
        assert!(
            !predicate.contains("changed_at"),
            "changed_at must not be part of the value-diff predicate"
        );

        // --- replace_population: membership via a transaction-scoped temp
        // table, then delete-by-absence ------------------------------------
        assert_eq!(
            one_line(REPLACE_PRESENT_DDL),
            "CREATE TEMP TABLE mirror_replace_present (serial BYTEA PRIMARY KEY) ON COMMIT DROP"
        );
        assert_eq!(
            one_line(REPLACE_PRESENT_INSERT_SQL),
            "INSERT INTO mirror_replace_present (serial) VALUES ($1) \
             ON CONFLICT (serial) DO NOTHING"
        );
        assert_eq!(
            one_line(REPLACE_DELETE_SQL),
            "DELETE FROM mirror_records WHERE ca_binding = $1 AND NOT EXISTS \
             (SELECT 1 FROM mirror_replace_present \
             WHERE mirror_replace_present.serial = mirror_records.serial)"
        );

        // --- retain_uuids: same shape over entryUUID ------------------------
        assert_eq!(
            one_line(RETAIN_DDL),
            "CREATE TEMP TABLE mirror_retain_present (uuid TEXT PRIMARY KEY) ON COMMIT DROP"
        );
        assert_eq!(
            one_line(RETAIN_INSERT_SQL),
            "INSERT INTO mirror_retain_present (uuid) VALUES ($1) \
             ON CONFLICT (uuid) DO NOTHING"
        );
        assert_eq!(
            one_line(RETAIN_DELETE_SQL),
            "DELETE FROM mirror_records WHERE ca_binding = $1 AND NOT EXISTS \
             (SELECT 1 FROM mirror_retain_present \
             WHERE mirror_retain_present.uuid = mirror_records.entry_uuid)"
        );

        // --- deletes --------------------------------------------------------
        assert_eq!(
            one_line(DELETE_BY_UUID_SQL),
            "DELETE FROM mirror_records WHERE ca_binding = $1 AND entry_uuid = $2"
        );
        assert_eq!(
            one_line(DELETE_BY_SERIAL_SQL),
            "DELETE FROM mirror_records WHERE ca_binding = $1 AND serial = $2"
        );

        // --- paginate / lookup / snapshot (keyset, $N) ----------------------
        assert_eq!(
            one_line(&snapshot_sql()),
            "SELECT serial, entry_uuid, status, revoked_on, rev_reason, not_after, changed_at \
             FROM mirror_records WHERE ca_binding = $1 AND status != 'excluded' \
             ORDER BY serial"
        );
        assert_eq!(
            one_line(&point_lookup_sql()),
            "SELECT serial, entry_uuid, status, revoked_on, rev_reason, not_after, changed_at \
             FROM mirror_records WHERE ca_binding = $1 AND serial = $2"
        );
        assert_eq!(
            one_line(&page_servable_sql(false)),
            "SELECT serial, entry_uuid, status, revoked_on, rev_reason, not_after, changed_at \
             FROM mirror_records WHERE ca_binding = $1 AND status != 'excluded' \
             ORDER BY serial LIMIT $2"
        );
        assert_eq!(
            one_line(&page_servable_sql(true)),
            "SELECT serial, entry_uuid, status, revoked_on, rev_reason, not_after, changed_at \
             FROM mirror_records WHERE ca_binding = $1 AND status != 'excluded' AND serial > $2 \
             ORDER BY serial LIMIT $3"
        );
        assert_eq!(
            one_line(&page_changes_sql(false)),
            "SELECT serial, entry_uuid, status, revoked_on, rev_reason, not_after, changed_at \
             FROM mirror_records WHERE ca_binding = $1 AND status != 'excluded' \
             ORDER BY changed_at, serial LIMIT $2"
        );
        assert_eq!(
            one_line(&page_changes_sql(true)),
            "SELECT serial, entry_uuid, status, revoked_on, rev_reason, not_after, changed_at \
             FROM mirror_records WHERE ca_binding = $1 AND status != 'excluded' \
             AND (changed_at > $2 OR (changed_at = $2 AND serial > $3)) \
             ORDER BY changed_at, serial LIMIT $4"
        );

        // --- meta bookkeeping ------------------------------------------------
        assert_eq!(
            one_line(META_SELECT_SQL),
            "SELECT feed_kind, cursor, complete, last_sync, last_full_poll, record_count \
             FROM mirror_meta WHERE ca_binding = $1"
        );
        assert_eq!(
            one_line(META_UPSERT_SQL),
            "INSERT INTO mirror_meta (ca_binding, feed_kind, cursor, complete, last_sync, \
             last_full_poll, record_count) VALUES ($1, $2, $3, $4, $5, $6, $7) \
             ON CONFLICT (ca_binding) DO UPDATE SET \
             feed_kind = excluded.feed_kind, \
             cursor = excluded.cursor, \
             complete = excluded.complete, \
             last_sync = excluded.last_sync, \
             last_full_poll = excluded.last_full_poll, \
             record_count = excluded.record_count"
        );
    }

    /// The DSN's TLS posture must be explicit before any connection
    /// attempt: an omitted or `prefer` sslmode would silently degrade to
    /// plaintext under `NoTls`, so both are rejected; `require` gets an
    /// honest not-yet-implemented error; `disable` is allowed through the
    /// gate (the cleartext warning fires there) and proceeds to the
    /// connect step.
    #[test]
    fn sslmode_posture_must_be_explicit() {
        // Absent sslmode defaults to `prefer`: not an explicit choice.
        let err = Store::open_postgres("postgres://u@127.0.0.1:1/db")
            .err()
            .expect("an omitted sslmode must be rejected before connecting")
            .to_string();
        assert!(err.contains("sslmode must be explicit"), "{err}");
        assert!(err.contains("sslmode=disable"), "{err}");
        assert!(err.contains("sslmode=require"), "{err}");
        assert!(!err.contains("postgres connect"), "{err}");

        // Explicit `prefer` is the same silent-downgrade non-choice.
        let err = Store::open_postgres("postgres://u@127.0.0.1:1/db?sslmode=prefer")
            .err()
            .expect("sslmode=prefer must be rejected before connecting")
            .to_string();
        assert!(err.contains("sslmode must be explicit"), "{err}");
        assert!(!err.contains("postgres connect"), "{err}");

        // `require` names the missing connector honestly.
        let err = Store::open_postgres("postgres://u@127.0.0.1:1/db?sslmode=require")
            .err()
            .expect("sslmode=require must be rejected before connecting")
            .to_string();
        assert!(
            err.contains("TLS connector is not yet implemented"),
            "{err}"
        );
        assert!(err.contains("sslmode=disable"), "{err}");
        assert!(!err.contains("postgres connect"), "{err}");

        // `disable` passes the posture gate and proceeds to the (here
        // unreachable) connect step: the failure is a connect error, not a
        // TLS-posture one.
        let err = Store::open_postgres("postgres://u@127.0.0.1:1/db?sslmode=disable")
            .err()
            .expect("the unreachable server must fail the connect")
            .to_string();
        assert!(err.contains("postgres connect"), "{err}");
    }

    // ---- Live integration tests ------------------------------------------
    //
    // These run against a real PostgreSQL when `HOIKE_TEST_PG_DSN` is set
    // (the DSN's sslmode must be explicit — `disable` for a local
    // lab database):
    //
    //   HOIKE_TEST_PG_DSN='postgres://user:pass@host:5432/db?sslmode=disable' \
    //     cargo test -p hoike-sign --features mirror-postgres mirror::postgres
    //
    // CI runs them against a service container and sets
    // `HOIKE_REQUIRE_SQL_MIRRORS`, which turns a missing DSN into a failure.
    // Without either variable they skip with a note on stderr. Passing here
    // exercises the store against one server version; it does not qualify a
    // production database deployment. All CA scopes share one database, so
    // every test uses its own `ca_binding` and clears it first; the shared
    // store serializes operations through the `Store` lock.

    /// The shared live store when `HOIKE_TEST_PG_DSN` is set, else `None`
    /// (the calling test skips).
    fn live_store() -> Option<&'static Store> {
        static LIVE: OnceLock<Option<Store>> = OnceLock::new();
        LIVE.get_or_init(|| {
            let Ok(dsn) = std::env::var("HOIKE_TEST_PG_DSN") else {
                // CI sets HOIKE_REQUIRE_SQL_MIRRORS so a missing database is
                // a failure there, not a silent skip.
                assert!(
                    std::env::var_os("HOIKE_REQUIRE_SQL_MIRRORS").is_none(),
                    "HOIKE_REQUIRE_SQL_MIRRORS is set but HOIKE_TEST_PG_DSN is not"
                );
                return None;
            };
            match Store::open_postgres(&dsn) {
                Ok(store) => Some(store),
                Err(e) => panic!("HOIKE_TEST_PG_DSN is set but the store failed to open: {e}"),
            }
        })
        .as_ref()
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
    fn live_roundtrip_upsert_lookup_replace() {
        let Some(store) = live_store() else {
            eprintln!("SKIPPED: HOIKE_TEST_PG_DSN not set");
            return;
        };
        let binding = "live-roundtrip";
        store.replace_population(binding, &[]).unwrap();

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
        let excluded = row(&[0x03], MirrorStatus::Excluded, 30);

        assert_eq!(
            store
                .upsert_rows(binding, &[good.clone(), revoked.clone(), excluded])
                .unwrap(),
            3
        );

        assert_eq!(
            store.point_lookup(binding, &[0x01]).unwrap(),
            Some(good.clone())
        );
        assert_eq!(store.point_lookup(binding, &[0x02]).unwrap(), Some(revoked));
        // Excluded rows are the diagnostic truth of a point lookup but are
        // filtered from snapshots.
        let excluded_stored = store.point_lookup(binding, &[0x03]).unwrap().unwrap();
        assert_eq!(excluded_stored.status, MirrorStatus::Excluded);
        assert_eq!(store.snapshot_rows(binding).unwrap().len(), 2);
        assert_eq!(store.point_lookup(binding, &[0x04]).unwrap(), None);

        // All CA scopes share one database: the same serial under another
        // binding is a different row.
        let other = row(&[0x01], MirrorStatus::Good, 99);
        assert_eq!(
            store.upsert_rows("live-roundtrip-other", &[other]).unwrap(),
            1
        );
        assert_eq!(
            store
                .point_lookup("live-roundtrip-other", &[0x01])
                .unwrap()
                .unwrap()
                .changed_at,
            99
        );
        store
            .replace_population("live-roundtrip-other", &[])
            .unwrap();

        // Replace: 0x01 identical, 0x02 revoked later (changed), 0x03 absent.
        let revoked_later = MirrorRow {
            serial: vec![0x02],
            entry_uuid: None,
            status: MirrorStatus::Revoked {
                revoked_on: 900,
                rev_reason: None,
            },
            not_after: None,
            changed_at: 40,
        };
        store
            .replace_population(binding, &[good.clone(), revoked_later])
            .unwrap();

        assert_eq!(store.point_lookup(binding, &[0x03]).unwrap(), None);
        let changed = store.point_lookup(binding, &[0x02]).unwrap().unwrap();
        assert_eq!(
            changed.status,
            MirrorStatus::Revoked {
                revoked_on: 900,
                rev_reason: None
            }
        );
        assert_eq!(changed.changed_at, 40);
        let identical = store.point_lookup(binding, &[0x01]).unwrap().unwrap();
        assert_eq!(identical.changed_at, 10);
        assert_eq!(identical, good);
    }

    #[test]
    fn live_value_diffing_upsert() {
        let Some(store) = live_store() else {
            eprintln!("SKIPPED: HOIKE_TEST_PG_DSN not set");
            return;
        };
        let binding = "live-value-diff";
        store.replace_population(binding, &[]).unwrap();

        let original = MirrorRow {
            serial: vec![0x0a],
            entry_uuid: Some("uuid-a".to_string()),
            status: MirrorStatus::Good,
            not_after: Some(1_000),
            changed_at: 100,
        };
        assert_eq!(
            store
                .upsert_rows(binding, std::slice::from_ref(&original))
                .unwrap(),
            1
        );

        // Identical values with a later changed_at input: nothing may be
        // written and the stored changed_at must not move.
        let identical = MirrorRow {
            changed_at: 200,
            ..original.clone()
        };
        assert_eq!(store.upsert_rows(binding, &[identical]).unwrap(), 0);
        let stored = store.point_lookup(binding, &[0x0a]).unwrap().unwrap();
        assert_eq!(stored.changed_at, 100);

        // A real value change stamps changed_at.
        let revoked = MirrorRow {
            serial: vec![0x0a],
            entry_uuid: Some("uuid-a".to_string()),
            status: MirrorStatus::Revoked {
                revoked_on: 500,
                rev_reason: Some(1),
            },
            not_after: Some(1_000),
            changed_at: 250,
        };
        assert_eq!(store.upsert_rows(binding, &[revoked]).unwrap(), 1);
        let stored = store.point_lookup(binding, &[0x0a]).unwrap().unwrap();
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
    fn live_pagination_and_changes_keyset() {
        let Some(store) = live_store() else {
            eprintln!("SKIPPED: HOIKE_TEST_PG_DSN not set");
            return;
        };
        let binding = "live-pagination";
        store.replace_population(binding, &[]).unwrap();

        let rows: Vec<MirrorRow> = (1u8..=5)
            .map(|n| row(&[n], MirrorStatus::Good, u64::from(n)))
            .collect();
        store.upsert_rows(binding, &rows).unwrap();

        let (page, cursor) = store.page_servable(binding, None, 2).unwrap();
        assert_eq!(serials(&page), vec![vec![0x01], vec![0x02]]);
        assert_eq!(cursor, Some(vec![0x02]));
        let (page, cursor) = store.page_servable(binding, cursor.as_deref(), 2).unwrap();
        assert_eq!(serials(&page), vec![vec![0x03], vec![0x04]]);
        assert_eq!(cursor, Some(vec![0x04]));
        let (page, cursor) = store.page_servable(binding, cursor.as_deref(), 2).unwrap();
        assert_eq!(serials(&page), vec![vec![0x05]]);
        assert_eq!(cursor, None);

        // Change pages: (changed_at, serial) compound ordering, ties broken
        // by serial, Excluded filtered, keyset continuation.
        store.replace_population(binding, &[]).unwrap();
        let rows = vec![
            row(&[0x01], MirrorStatus::Good, 5),
            row(&[0x02], MirrorStatus::Excluded, 9),
            row(&[0x03], MirrorStatus::Good, 7),
            row(&[0x04], MirrorStatus::Good, 3),
            row(&[0x05], MirrorStatus::Good, 7),
            row(&[0x06], MirrorStatus::Good, 8),
        ];
        store.upsert_rows(binding, &rows).unwrap();

        let (page, cursor) = store.page_changes(binding, None, 10).unwrap();
        assert_eq!(
            serials(&page),
            vec![vec![0x04], vec![0x01], vec![0x03], vec![0x05], vec![0x06]]
        );
        assert_eq!(cursor, None);

        let (page, cursor) = store.page_changes(binding, None, 2).unwrap();
        assert_eq!(serials(&page), vec![vec![0x04], vec![0x01]]);
        assert_eq!(cursor, Some((5, vec![0x01])));
        let after = cursor.as_ref().map(|(t, s)| (*t, s.as_slice()));
        let (page, cursor) = store.page_changes(binding, after, 2).unwrap();
        assert_eq!(serials(&page), vec![vec![0x03], vec![0x05]]);
        assert_eq!(cursor, Some((7, vec![0x05])));
        let after = cursor.as_ref().map(|(t, s)| (*t, s.as_slice()));
        let (page, cursor) = store.page_changes(binding, after, 2).unwrap();
        assert_eq!(serials(&page), vec![vec![0x06]]);
        assert_eq!(cursor, None);
    }

    #[test]
    fn live_meta_roundtrip() {
        let Some(store) = live_store() else {
            eprintln!("SKIPPED: HOIKE_TEST_PG_DSN not set");
            return;
        };
        let binding = "live-meta";
        let meta = MirrorMeta {
            feed_kind: "changelog".to_string(),
            cursor: Some("opaque".to_string()),
            complete: true,
            last_sync: 42,
            last_full_poll: Some(7),
            record_count: 1_234,
        };
        store.set_meta(binding, &meta).unwrap();
        assert_eq!(store.get_meta(binding).unwrap(), Some(meta));

        // NULL / false paths round-trip too (cursor-less feeds).
        let bare = MirrorMeta {
            feed_kind: "fullpoll".to_string(),
            cursor: None,
            complete: false,
            last_sync: 43,
            last_full_poll: None,
            record_count: 0,
        };
        store.set_meta(binding, &bare).unwrap();
        assert_eq!(store.get_meta(binding).unwrap(), Some(bare));

        // A never-synced binding has no meta.
        assert_eq!(store.get_meta("live-meta-unknown").unwrap(), None);
    }

    #[test]
    fn live_retain_and_delete_by() {
        let Some(store) = live_store() else {
            eprintln!("SKIPPED: HOIKE_TEST_PG_DSN not set");
            return;
        };
        let binding = "live-retain";
        store.replace_population(binding, &[]).unwrap();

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
        let no_uuid = row(&[0x03], MirrorStatus::Good, 3);
        store
            .upsert_rows(binding, &[a.clone(), b.clone(), no_uuid])
            .unwrap();

        // refreshPresent semantics: prune to exactly the present set; rows
        // without an entry_uuid never match and are pruned.
        let present = BTreeSet::from(["A".to_string()]);
        store.retain_uuids(binding, &present).unwrap();
        assert_eq!(store.point_lookup(binding, &[0x01]).unwrap(), Some(a));
        assert_eq!(store.point_lookup(binding, &[0x02]).unwrap(), None);
        assert_eq!(store.point_lookup(binding, &[0x03]).unwrap(), None);

        // delete_by_uuid / delete_by_serial return the deleted count.
        store
            .upsert_rows(binding, std::slice::from_ref(&b))
            .unwrap();
        assert_eq!(store.delete_by_uuid(binding, &["B"]).unwrap(), 1);
        assert_eq!(store.delete_by_uuid(binding, &["B"]).unwrap(), 0);
        store.upsert_rows(binding, &[b]).unwrap();
        assert_eq!(store.delete_by_serial(binding, &[&[0x02]]).unwrap(), 1);
        assert_eq!(store.delete_by_serial(binding, &[&[0x02]]).unwrap(), 0);
    }
}
