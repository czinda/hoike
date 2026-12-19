//! MariaDB backend for the issuance mirror, behind the `mirror-mariadb`
//! feature.
//!
//! One synchronous connection per store over the DSN resolved from
//! `mirror_dsn_env` — the `Backend` methods are blocking `&mut self` calls
//! on the spawned sync thread, so the synchronous client fits without an
//! async runtime in hoike. All CA scopes share one database keyed by
//! `ca_binding`, exactly like the SQLite backend; the schema is
//! column-for-column identical modulo MariaDB type spelling (`BLOB` →
//! `VARBINARY(256)`, `INTEGER` → `BIGINT`, the 0/1 `complete` flag as
//! `TINYINT(1)`, and no `WITHOUT ROWID` — a plain composite primary key;
//! key columns must be `VARCHAR`/`VARBINARY` because MariaDB cannot index
//! `TEXT`/`BLOB` without a key prefix, and `cursor` is a reserved word, so
//! that one column is backtick-quoted). Value-diffing upserts use
//! `INSERT ... ON DUPLICATE KEY UPDATE` with `IF(NOT (col <=> VALUES(col)),
//! VALUES(col), col)` — `<=>` is MySQL's NULL-safe equality, the same role
//! as SQLite's `IS NOT` and PostgreSQL's `IS DISTINCT FROM`.
//!
//! # TLS posture
//!
//! The DSN's TLS posture must be an explicit choice, checked before any
//! connection attempt. The client has no `ssl-mode` URL parameter of its
//! own (it rejects unknown URL parameters), so this module defines a
//! hoike-level `ssl-mode` query parameter that it strips before the DSN
//! reaches the client:
//!
//! - `ssl-mode=VERIFY_IDENTITY` — TLS; the server certificate must chain to
//!   a trusted CA and name the host. The mode to use.
//! - `ssl-mode=VERIFY_CA` — TLS; chain checked, host name not. Accepted
//!   with a warning.
//! - `ssl-mode=DISABLED` — the explicit cleartext opt-out, with a loud
//!   warning (FTP_ITC.1; lab use only). Refused if `mirror_tls_*` is
//!   configured. Host-local unix sockets also need the explicit opt-out:
//!   the client never wraps a socket connection in TLS.
//! - `ssl-mode=REQUIRED` — refused: it encrypts without authenticating
//!   the server.
//! - omitted, or `ssl-mode=PREFERRED` — refused: the posture must not
//!   depend on what the server offers.
//! - any client TLS parameter in the DSN (`root_cert_path`,
//!   `cert_chain_path`, `priv_key_path`, `pkcs12_path`, `pkcs12_pass`,
//!   `cipher_suites`, `danger_skip_domain_validation`,
//!   `danger_accept_invalid_certs`) — refused: trust material comes from
//!   the configuration file (`mirror_tls_ca`, `mirror_tls_cert`,
//!   `mirror_tls_key`), and the two "danger" switches are never available.
//!
//! TLS runs on rustls with the aws-lc provider (TLS 1.2 and 1.3), built by
//! the client library from the files named in the configuration.
//!
//! **Trust anchors differ from the PostgreSQL backend.** The client
//! library always adds the public web roots (`webpki-roots`) to the store
//! holding `mirror_tls_ca`, and offers no way to leave them out. A server
//! certificate issued by a public CA for the host name in the DSN is
//! therefore accepted as well as one issued by the pinned CA. Use a host
//! name no public CA will issue for (an internal name), or client
//! certificates, where that matters.

use std::collections::BTreeSet;

use mysql::prelude::{FromValue, Queryable};
use mysql::{
    ClientIdentity, Conn, Opts, OptsBuilder, Params, Row as MyRow, SslOpts, TxOpts, Value,
};
use url::Url;

use super::tls::{self, Channel, MirrorTls};
use super::{
    Backend, MirrorMeta, MirrorRow, RECORD_COLUMNS, RawRow, split_page, status_columns, stored_int,
};
use crate::error::{Result, SignError};

const SCHEMA_SQL: &str = r#"
CREATE TABLE IF NOT EXISTS mirror_records (
    ca_binding   VARCHAR(255) NOT NULL,    -- existing source/CA binding string
    serial       VARBINARY(256) NOT NULL,  -- big-endian serial bytes (no leading zeros)
    entry_uuid   TEXT,                     -- directory entryUUID when known
    status       TEXT NOT NULL,            -- 'good' | 'revoked' | 'excluded'
    revoked_on   BIGINT,                   -- unix seconds
    rev_reason   BIGINT,                   -- CRL reason code
    not_after    BIGINT,                   -- unix seconds, NULL = un-prunable
    changed_at   BIGINT NOT NULL,          -- unix seconds, when the row's VALUES last
                                            -- changed at the source (value-diffing
                                            -- upserts; not "when we last saw it")
    PRIMARY KEY (ca_binding, serial)
);
CREATE TABLE IF NOT EXISTS mirror_meta (
    ca_binding     VARCHAR(255) PRIMARY KEY,
    feed_kind      TEXT NOT NULL,          -- 'changelog' | 'timestamp' | 'syncrepl' | 'fullpoll'
    `cursor`       TEXT,                   -- `cursor` is reserved in MariaDB: quoted.
                                            -- changenumber / modifyTimestamp / cookie / NULL
    complete       TINYINT(1) NOT NULL,    -- full snapshot proven
    last_sync      BIGINT NOT NULL,
    last_full_poll BIGINT,                 -- unix seconds, NULL = never full-polled
    record_count   BIGINT NOT NULL         -- reconciliation cross-check
);
"#;

/// Force session strict mode at connect: without `STRICT_TRANS_TABLES`
/// the server silently truncates over-length values (the one
/// silent-mangling window in this backend), so the session flags are
/// extended rather than auditing the server's default. Appending a flag
/// the session already carries is accepted, so this is idempotent on a
/// server that is already strict.
const STRICT_MODE_SQL: &str = "SET SESSION sql_mode = CONCAT(@@sql_mode, ',STRICT_TRANS_TABLES')";

/// Value-diffing upsert: `ON DUPLICATE KEY UPDATE` runs for every
/// conflicting row, so each assignment is wrapped in `IF` — the stored
/// value is replaced only when it differs from the incoming one, and an
/// identical row is left untouched (its `changed_at` is not bumped).
/// `<=>` is MySQL's NULL-safe equality, the same role as SQLite's `IS`
/// and PostgreSQL's `IS DISTINCT FROM`. `changed_at` is stamped only when
/// a value column actually differs — a later `changed_at` with identical
/// values is not a change, so `changed_at` is never compared. Its
/// assignment comes FIRST because MariaDB evaluates the assignments
/// left-to-right and a later assignment sees the already-updated columns:
/// after the value columns are written, they no longer differ from
/// `VALUES(...)` and the change would go undetected.
/// `VALUES(col)` is MariaDB's spelling for the would-be-inserted row
/// (MySQL 8.0.20+ deprecates it in favor of row aliases; MariaDB, this
/// backend's target, supports it).
const UPSERT_SQL: &str = r#"
INSERT INTO mirror_records
    (ca_binding, serial, entry_uuid, status, revoked_on, rev_reason, not_after, changed_at)
VALUES (?, ?, ?, ?, ?, ?, ?, ?)
ON DUPLICATE KEY UPDATE
    changed_at = IF(NOT (entry_uuid <=> VALUES(entry_uuid))
                 OR NOT (status <=> VALUES(status))
                 OR NOT (revoked_on <=> VALUES(revoked_on))
                 OR NOT (rev_reason <=> VALUES(rev_reason))
                 OR NOT (not_after <=> VALUES(not_after)),
                 VALUES(changed_at), changed_at),
    entry_uuid = IF(NOT (entry_uuid <=> VALUES(entry_uuid)), VALUES(entry_uuid), entry_uuid),
    status     = IF(NOT (status <=> VALUES(status)), VALUES(status), status),
    revoked_on = IF(NOT (revoked_on <=> VALUES(revoked_on)), VALUES(revoked_on), revoked_on),
    rev_reason = IF(NOT (rev_reason <=> VALUES(rev_reason)), VALUES(rev_reason), rev_reason),
    not_after  = IF(NOT (not_after <=> VALUES(not_after)), VALUES(not_after), not_after)"#;

/// `replace_population` membership set. MariaDB temporary tables are
/// session-scoped and their DDL is not transactional (a table created
/// before a rolled-back call still exists), so the table is created
/// `IF NOT EXISTS` and cleared up front, exactly like the SQLite
/// backend's temp tables.
const REPLACE_PRESENT_DDL: &str = "CREATE TEMPORARY TABLE IF NOT EXISTS mirror_replace_present (serial VARBINARY(256) PRIMARY KEY)";
const REPLACE_PRESENT_CLEAR_SQL: &str = "DELETE FROM mirror_replace_present";
/// `INSERT IGNORE` is MySQL's `ON CONFLICT DO NOTHING`.
const REPLACE_PRESENT_INSERT_SQL: &str =
    "INSERT IGNORE INTO mirror_replace_present (serial) VALUES (?)";
const REPLACE_DELETE_SQL: &str = r#"
DELETE FROM mirror_records
 WHERE ca_binding = ?
   AND NOT EXISTS (SELECT 1 FROM mirror_replace_present
                   WHERE mirror_replace_present.serial = mirror_records.serial)"#;

/// `retain_uuids` membership set, same session-scoped shape.
const RETAIN_DDL: &str =
    "CREATE TEMPORARY TABLE IF NOT EXISTS mirror_retain_present (uuid VARCHAR(255) PRIMARY KEY)";
const RETAIN_CLEAR_SQL: &str = "DELETE FROM mirror_retain_present";
const RETAIN_INSERT_SQL: &str = "INSERT IGNORE INTO mirror_retain_present (uuid) VALUES (?)";
const RETAIN_DELETE_SQL: &str = r#"
DELETE FROM mirror_records
 WHERE ca_binding = ?
   AND NOT EXISTS (SELECT 1 FROM mirror_retain_present
                   WHERE mirror_retain_present.uuid = mirror_records.entry_uuid)"#;

const DELETE_BY_UUID_SQL: &str =
    "DELETE FROM mirror_records WHERE ca_binding = ? AND entry_uuid = ?";
const DELETE_BY_SERIAL_SQL: &str = "DELETE FROM mirror_records WHERE ca_binding = ? AND serial = ?";

const META_SELECT_SQL: &str = r#"
SELECT feed_kind, `cursor`, complete, last_sync, last_full_poll, record_count
  FROM mirror_meta
 WHERE ca_binding = ?"#;
const META_UPSERT_SQL: &str = r#"
INSERT INTO mirror_meta
    (ca_binding, feed_kind, `cursor`, complete, last_sync, last_full_poll, record_count)
VALUES (?, ?, ?, ?, ?, ?, ?)
ON DUPLICATE KEY UPDATE
    feed_kind      = VALUES(feed_kind),
    `cursor`       = VALUES(`cursor`),
    complete       = VALUES(complete),
    last_sync      = VALUES(last_sync),
    last_full_poll = VALUES(last_full_poll),
    record_count   = VALUES(record_count)"#;

/// `mirror_records` SELECT for `snapshot_rows`, built over
/// [`RECORD_COLUMNS`] so the column list has exactly one owner.
fn snapshot_sql() -> String {
    format!(
        "SELECT {RECORD_COLUMNS} FROM mirror_records
          WHERE ca_binding = ? AND status != 'excluded'
          ORDER BY serial"
    )
}

/// `mirror_records` SELECT for `point_lookup`.
fn point_lookup_sql() -> String {
    format!(
        "SELECT {RECORD_COLUMNS} FROM mirror_records
          WHERE ca_binding = ? AND serial = ?"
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
              WHERE ca_binding = ? AND status != 'excluded' AND serial > ?
              ORDER BY serial LIMIT ?"
        )
    } else {
        format!(
            "SELECT {RECORD_COLUMNS} FROM mirror_records
              WHERE ca_binding = ? AND status != 'excluded'
              ORDER BY serial LIMIT ?"
        )
    }
}

/// `mirror_records` SELECT for `page_changes`, ordered by
/// `(changed_at, serial)` with a compound keyset cursor.
fn page_changes_sql(after: bool) -> String {
    if after {
        format!(
            "SELECT {RECORD_COLUMNS} FROM mirror_records
              WHERE ca_binding = ? AND status != 'excluded'
                AND (changed_at > ? OR (changed_at = ? AND serial > ?))
              ORDER BY changed_at, serial LIMIT ?"
        )
    } else {
        format!(
            "SELECT {RECORD_COLUMNS} FROM mirror_records
              WHERE ca_binding = ? AND status != 'excluded'
              ORDER BY changed_at, serial LIMIT ?"
        )
    }
}

/// Client URL parameters that set TLS options (`Opts::from_url` maps each
/// into `SslOpts`). Trust material comes from the configuration file, and
/// the two "danger" switches would disable verification, so a DSN carrying
/// any of them is refused before connecting.
const TLS_PARAM_KEYS: [&str; 8] = [
    "root_cert_path",
    "cert_chain_path",
    "priv_key_path",
    "pkcs12_path",
    "pkcs12_pass",
    "cipher_suites",
    "danger_skip_domain_validation",
    "danger_accept_invalid_certs",
];

fn tls_param_refused(key: &str) -> SignError {
    SignError::Config(format!(
        "mirror store: the DSN must not carry the TLS parameter {key}: choose the mode with \
         ssl-mode=VERIFY_IDENTITY and name the trust material with mirror_tls_ca (and \
         mirror_tls_cert / mirror_tls_key) in the [ca.source] block"
    ))
}

/// The explicit-posture error for a DSN whose TLS posture is not an
/// explicit choice.
fn ssl_mode_must_be_explicit_error() -> SignError {
    SignError::Config(
        "mirror store: ssl-mode must be explicit in the DSN: use \
         ssl-mode=VERIFY_IDENTITY with mirror_tls_ca, or ssl-mode=DISABLED \
         (cleartext, lab only)"
            .into(),
    )
}

/// Decide the channel from the DSN and the configured trust material,
/// without connecting, and return it with the URL stripped of the
/// hoike-level `ssl-mode` parameter, ready for `Opts::from_url` (see the
/// module doc for the posture contract). The URL is parsed with the same
/// `url` crate the client uses for its URL parameters, so the gate sees
/// exactly what the client would see.
pub(super) fn gate_tls(dsn: &str, tls: &MirrorTls) -> Result<(Channel, Url)> {
    let mut url = Url::parse(dsn)
        .map_err(|e| SignError::Config(format!("mirror store: invalid DSN: {e}")))?;
    let mut ssl_mode: Option<String> = None;
    for (key, value) in url.query_pairs() {
        if key == "ssl-mode" {
            if ssl_mode.is_some() {
                return Err(SignError::Config(
                    "mirror store: the DSN sets ssl-mode more than once".into(),
                ));
            }
            ssl_mode = Some(value.into_owned());
        } else if TLS_PARAM_KEYS.contains(&key.as_ref()) {
            return Err(tls_param_refused(&key));
        }
    }
    let mode = ssl_mode.ok_or_else(ssl_mode_must_be_explicit_error)?;
    let channel = match mode.to_ascii_uppercase().as_str() {
        "VERIFY_IDENTITY" => Channel::VerifyFull,
        "VERIFY_CA" => Channel::VerifyCa,
        "DISABLED" => Channel::Cleartext,
        "REQUIRED" => {
            return Err(tls::encrypt_only_refused(
                "ssl-mode=REQUIRED",
                "ssl-mode=VERIFY_IDENTITY",
            ));
        }
        // PREFERRED lets the server choose cleartext — the same
        // non-choice as an omitted ssl-mode.
        "PREFERRED" => return Err(ssl_mode_must_be_explicit_error()),
        other => {
            return Err(SignError::Config(format!(
                "mirror store: invalid ssl-mode value {other:?} (from ssl-mode={mode}): use \
                 ssl-mode=VERIFY_IDENTITY with mirror_tls_ca, or ssl-mode=DISABLED \
                 (cleartext, lab only)"
            )));
        }
    };
    match channel {
        Channel::Cleartext => tls.refuse_unused("ssl-mode=DISABLED")?,
        Channel::VerifyCa | Channel::VerifyFull => {
            tls.require_ca(&format!("ssl-mode={mode}"))?;
            tls.client_identity()?;
            // The client never wraps a unix-socket connection in TLS; a
            // DSN that asks for both would connect in cleartext while
            // claiming otherwise.
            if url.query_pairs().any(|(key, _)| key == "socket") {
                return Err(SignError::Config(format!(
                    "mirror store: ssl-mode={mode} cannot be combined with a unix socket: \
                     the client does not use TLS on sockets. Use ssl-mode=DISABLED for a \
                     host-local socket"
                )));
            }
        }
    }
    strip_ssl_mode(&mut url);
    Ok((channel, url))
}

/// Remove the hoike-level `ssl-mode` parameter from the URL (the client
/// rejects unknown URL parameters). Remaining parameters are re-encoded
/// through the same form-urlencoded round trip the client's own URL
/// parsing applies.
fn strip_ssl_mode(url: &mut Url) {
    let kept: Vec<(String, String)> = url
        .query_pairs()
        .filter(|(key, _)| key != "ssl-mode")
        .map(|(key, value)| (key.into_owned(), value.into_owned()))
        .collect();
    let mut serializer = url.query_pairs_mut();
    serializer.clear();
    for (key, value) in kept {
        serializer.append_pair(&key, &value);
    }
}

/// Map a backend error onto the crate error type, following the
/// dogtag-sync checkpoint layer's precedent of routing durable-state
/// failures through `SignError::Config` with a layer-prefixed message.
fn db_err(e: mysql::Error) -> SignError {
    SignError::Config(format!("mirror store: {e}"))
}

/// Read column `index` of `row` as `T`, mapping a missing column or a
/// failed conversion (invalid UTF-8, wrong value type) onto the crate
/// error type instead of panicking.
fn cell<T: FromValue>(row: &MyRow, index: usize) -> Result<T> {
    row.get_opt::<T, usize>(index)
        .ok_or_else(|| SignError::Config(format!("mirror store: missing column {index}")))
        .and_then(|value| {
            value.map_err(|e| SignError::Config(format!("mirror store: column {index}: {e}")))
        })
}

/// Positional parameters for one `mirror_records` upsert.
fn record_params(binding: &str, row: &MirrorRow) -> Vec<Value> {
    let (status, revoked_on, rev_reason) = status_columns(&row.status);
    vec![
        Value::from(binding),
        Value::from(row.serial.clone()),
        Value::from(row.entry_uuid.clone()),
        Value::from(status),
        Value::from(revoked_on),
        Value::from(rev_reason),
        Value::from(row.not_after.map(|v| v as i64)),
        Value::from(row.changed_at as i64),
    ]
}

/// Map `INSERT ... ON DUPLICATE KEY UPDATE` affected-rows onto the
/// backend contract's count: MariaDB counts 1 per inserted row, 2 per row
/// the UPDATE actually changed, and 0 per row left at its current values,
/// while the contract counts changed rows (insert or real update), like
/// the sqlite and postgres siblings.
fn changed_from_affected(affected: u64) -> u64 {
    affected.div_ceil(2)
}

impl RawRow {
    /// Read one `mirror_records` row; field order matches
    /// [`RECORD_COLUMNS`].
    fn from_my(row: &MyRow) -> Result<RawRow> {
        Ok(RawRow {
            serial: cell(row, 0)?,
            entry_uuid: cell(row, 1)?,
            status: cell(row, 2)?,
            revoked_on: cell(row, 3)?,
            rev_reason: cell(row, 4)?,
            not_after: cell(row, 5)?,
            changed_at: cell(row, 6)?,
        })
    }
}

/// Run a `mirror_records` SELECT and decode every row.
fn query_records(conn: &mut Conn, sql: &str, params: Params) -> Result<Vec<MirrorRow>> {
    let mut rows = Vec::new();
    for row in conn.exec_iter(sql, params).map_err(db_err)? {
        rows.push(RawRow::from_my(&row.map_err(db_err)?)?.decode()?);
    }
    Ok(rows)
}

/// MariaDB-backed [`Backend`].
pub(super) struct MariadbBackend {
    conn: Conn,
}

impl MariadbBackend {
    /// Connect to the mirror database at `dsn`, forcing session strict
    /// mode and applying the schema.
    ///
    /// The channel is decided from the DSN before any connection attempt
    /// (see the module doc), and the hoike-level parameter is stripped
    /// before the DSN reaches the client, which rejects unknown URL
    /// parameters.
    pub(super) fn open(dsn: &str, tls: &MirrorTls) -> Result<MariadbBackend> {
        let mut conn = connect(dsn, tls, |opts| opts)?;
        // Multi-statement DDL is safe as one text query: the client sets
        // CLIENT_MULTI_STATEMENTS and drains pending result sets when the
        // query result is dropped.
        conn.query_drop(SCHEMA_SQL).map_err(db_err)?;
        Ok(MariadbBackend { conn })
    }
}

/// Connect to the database at `dsn` over the channel its `ssl-mode` asks
/// for, in strict mode. `tune` adjusts the settings (timeouts) before
/// connecting.
pub(super) fn connect(
    dsn: &str,
    tls: &MirrorTls,
    tune: impl FnOnce(OptsBuilder) -> OptsBuilder,
) -> Result<Conn> {
    {
        let (channel, url) = gate_tls(dsn, tls)?;
        // Parse the stripped URL so a malformed DSN is a config error, not
        // a connection error.
        let opts = Opts::from_url(url.as_str())
            .map_err(|e| SignError::Config(format!("mirror store: invalid DSN: {e}")))?;
        let opts = match channel {
            Channel::Cleartext => {
                tls::warn_cleartext("MariaDB", "ssl-mode=DISABLED");
                opts
            }
            Channel::VerifyCa | Channel::VerifyFull => {
                let verify_hostname = channel == Channel::VerifyFull;
                if !verify_hostname {
                    tls::warn_verify_ca(
                        "MariaDB",
                        "ssl-mode=VERIFY_CA",
                        "ssl-mode=VERIFY_IDENTITY",
                    );
                }
                let ca = tls.require_ca("ssl-mode")?.to_path_buf();
                let identity = tls
                    .client_identity()?
                    .map(|(cert, key)| ClientIdentity::new(cert.to_path_buf(), key.to_path_buf()));
                // The client builds its rustls configuration from the
                // process default provider; make that aws-lc. A default
                // installed earlier is left alone.
                let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
                let ssl = SslOpts::default()
                    .with_root_cert_path(Some(ca))
                    .with_client_identity(identity)
                    .with_danger_skip_domain_validation(!verify_hostname);
                // For a loopback address the client would otherwise ask
                // the server for its unix socket and reconnect over it —
                // without TLS. Keep the connection that was authenticated.
                Opts::from(
                    OptsBuilder::from_opts(opts)
                        .ssl_opts(ssl)
                        .prefer_socket(false),
                )
            }
        };
        let opts = Opts::from(tune(OptsBuilder::from_opts(opts)));
        let mut conn = Conn::new(opts)
            .map_err(|e| SignError::Config(format!("mirror store: mariadb connect: {e}")))?;
        if channel.is_tls() {
            // Do not take the client's word for it: the server must report
            // a TLS session before any data statement runs.
            let version: Option<(String, String)> = conn
                .query_first("SHOW SESSION STATUS LIKE 'Ssl_version'")
                .map_err(db_err)?;
            if version.is_none_or(|(_, v)| v.is_empty()) {
                return Err(SignError::Config(
                    "mirror store: mariadb connect: the DSN requests TLS but the server \
                     reports a cleartext session; refusing to use it"
                        .into(),
                ));
            }
        }
        // Strict mode before any data statement: a server provisioned
        // without STRICT_TRANS_TABLES would silently truncate over-length
        // values, so the connection is not usable until the session flag
        // is set. Idempotent on an already-strict server.
        conn.query_drop(STRICT_MODE_SQL).map_err(db_err)?;
        Ok(conn)
    }
}

impl Backend for MariadbBackend {
    fn upsert_rows(&mut self, binding: &str, rows: &[MirrorRow]) -> Result<u64> {
        let mut tx = self
            .conn
            .start_transaction(TxOpts::default())
            .map_err(db_err)?;
        let mut changed = 0u64;
        for row in rows {
            let affected = tx
                .exec_iter(UPSERT_SQL, Params::Positional(record_params(binding, row)))
                .map_err(db_err)?
                .affected_rows();
            changed += changed_from_affected(affected);
        }
        tx.commit().map_err(db_err)?;
        Ok(changed)
    }

    fn delete_by_uuid(&mut self, binding: &str, uuids: &[&str]) -> Result<u64> {
        let mut tx = self
            .conn
            .start_transaction(TxOpts::default())
            .map_err(db_err)?;
        let mut deleted = 0u64;
        for uuid in uuids {
            deleted += tx
                .exec_iter(DELETE_BY_UUID_SQL, (binding, *uuid))
                .map_err(db_err)?
                .affected_rows();
        }
        tx.commit().map_err(db_err)?;
        Ok(deleted)
    }

    fn delete_by_serial(&mut self, binding: &str, serials: &[&[u8]]) -> Result<u64> {
        let mut tx = self
            .conn
            .start_transaction(TxOpts::default())
            .map_err(db_err)?;
        let mut deleted = 0u64;
        for serial in serials {
            deleted += tx
                .exec_iter(DELETE_BY_SERIAL_SQL, (binding, serial.to_vec()))
                .map_err(db_err)?
                .affected_rows();
        }
        tx.commit().map_err(db_err)?;
        Ok(deleted)
    }

    fn replace_population(&mut self, binding: &str, rows: &[MirrorRow]) -> Result<()> {
        let mut tx = self
            .conn
            .start_transaction(TxOpts::default())
            .map_err(db_err)?;
        for row in rows {
            tx.exec_drop(UPSERT_SQL, Params::Positional(record_params(binding, row)))
                .map_err(db_err)?;
        }
        // Delete every stored serial for this binding that the new
        // population does not carry. The population can be millions of
        // rows, so the membership set goes through a temporary table, not
        // an IN-list.
        tx.query_drop(REPLACE_PRESENT_DDL).map_err(db_err)?;
        tx.query_drop(REPLACE_PRESENT_CLEAR_SQL).map_err(db_err)?;
        for row in rows {
            tx.exec_drop(REPLACE_PRESENT_INSERT_SQL, (row.serial.clone(),))
                .map_err(db_err)?;
        }
        tx.exec_drop(REPLACE_DELETE_SQL, (binding,))
            .map_err(db_err)?;
        tx.commit().map_err(db_err)?;
        Ok(())
    }

    fn retain_uuids(&mut self, binding: &str, present: &BTreeSet<String>) -> Result<()> {
        let mut tx = self
            .conn
            .start_transaction(TxOpts::default())
            .map_err(db_err)?;
        tx.query_drop(RETAIN_DDL).map_err(db_err)?;
        tx.query_drop(RETAIN_CLEAR_SQL).map_err(db_err)?;
        for uuid in present {
            tx.exec_drop(RETAIN_INSERT_SQL, (uuid.as_str(),))
                .map_err(db_err)?;
        }
        // Prune to exactly the present set — RFC 4533 refreshPresent
        // semantics. Rows whose entry_uuid is NULL never match and are
        // pruned: the server listed exactly what exists.
        tx.exec_drop(RETAIN_DELETE_SQL, (binding,))
            .map_err(db_err)?;
        tx.commit().map_err(db_err)?;
        Ok(())
    }

    fn snapshot_rows(&mut self, binding: &str) -> Result<Vec<MirrorRow>> {
        query_records(
            &mut self.conn,
            &snapshot_sql(),
            Params::Positional(vec![Value::from(binding)]),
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
                &mut self.conn,
                &page_servable_sql(true),
                Params::Positional(vec![
                    Value::from(binding),
                    Value::from(after.to_vec()),
                    Value::from(fetch),
                ]),
            )?,
            None => query_records(
                &mut self.conn,
                &page_servable_sql(false),
                Params::Positional(vec![Value::from(binding), Value::from(fetch)]),
            )?,
        };
        Ok(split_page(rows, limit, |row| row.serial.clone()))
    }

    fn point_lookup(&mut self, binding: &str, serial: &[u8]) -> Result<Option<MirrorRow>> {
        let found = query_records(
            &mut self.conn,
            &point_lookup_sql(),
            Params::Positional(vec![Value::from(binding), Value::from(serial.to_vec())]),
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
            // The continuation statement spells `changed_at` twice
            // (`> ?` and `= ?`); positional `?` takes one value per
            // occurrence, unlike PostgreSQL's deduplicated `$2`.
            Some((changed_at, serial)) => query_records(
                &mut self.conn,
                &page_changes_sql(true),
                Params::Positional(vec![
                    Value::from(binding),
                    Value::from(changed_at as i64),
                    Value::from(changed_at as i64),
                    Value::from(serial.to_vec()),
                    Value::from(fetch),
                ]),
            )?,
            None => query_records(
                &mut self.conn,
                &page_changes_sql(false),
                Params::Positional(vec![Value::from(binding), Value::from(fetch)]),
            )?,
        };
        Ok(split_page(rows, limit, |row| {
            (row.changed_at, row.serial.clone())
        }))
    }

    fn get_meta(&mut self, binding: &str) -> Result<Option<MirrorMeta>> {
        let mut result = self
            .conn
            .exec_iter(META_SELECT_SQL, (binding,))
            .map_err(db_err)?;
        let Some(row) = result.next() else {
            return Ok(None);
        };
        let row = row.map_err(db_err)?;
        Ok(Some(MirrorMeta {
            feed_kind: cell(&row, 0)?,
            cursor: cell(&row, 1)?,
            complete: cell(&row, 2)?,
            last_sync: stored_int(cell(&row, 3)?, "last_sync")?,
            last_full_poll: cell::<Option<i64>>(&row, 4)?
                .map(|v| stored_int(v, "last_full_poll"))
                .transpose()?,
            record_count: stored_int(cell(&row, 5)?, "record_count")?,
        }))
    }

    fn set_meta(&mut self, binding: &str, meta: &MirrorMeta) -> Result<()> {
        let params: Vec<Value> = vec![
            Value::from(binding),
            Value::from(meta.feed_kind.clone()),
            Value::from(meta.cursor.clone()),
            Value::from(meta.complete),
            Value::from(meta.last_sync as i64),
            Value::from(meta.last_full_poll.map(|v| v as i64)),
            Value::from(meta.record_count as i64),
        ];
        self.conn
            .exec_drop(META_UPSERT_SQL, Params::Positional(params))
            .map_err(db_err)?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::mirror::tls::lab;
    use crate::mirror::{MirrorStatus, Store};
    use std::collections::BTreeSet;
    use std::sync::OnceLock;

    /// Collapse a SQL fragment to one line, dropping `--` comments, so
    /// assertions pin the tokens that matter (`?` placeholders, column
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

    /// The SQL this backend generates is valid MySQL/MariaDB (`?`
    /// placeholders), the value-diffing upsert contract is encoded in the
    /// statement text, and a malformed DSN fails at parse time — before any
    /// connection attempt — as a crate config error.
    #[test]
    fn dsn_and_sql_builder_unit_tests() {
        // --- DSN handling --------------------------------------------------
        let err = Store::open_mariadb("mysql://u@127.0.0.1:notanumber/db", &MirrorTls::default())
            .err()
            .expect("a malformed DSN must fail at parse time")
            .to_string();
        assert!(err.contains("mirror store"), "{err}");
        assert!(err.contains("invalid DSN"), "{err}");

        // --- schema: column-for-column the sqlite schema, MariaDB
        // spelling (VARBINARY/BIGINT, TINYINT(1) flag, VARCHAR key
        // columns, backticked reserved word `cursor`, no WITHOUT ROWID) --
        assert_eq!(
            one_line(SCHEMA_SQL),
            "CREATE TABLE IF NOT EXISTS mirror_records ( \
             ca_binding VARCHAR(255) NOT NULL, \
             serial VARBINARY(256) NOT NULL, \
             entry_uuid TEXT, \
             status TEXT NOT NULL, \
             revoked_on BIGINT, \
             rev_reason BIGINT, \
             not_after BIGINT, \
             changed_at BIGINT NOT NULL, \
             PRIMARY KEY (ca_binding, serial) ); \
             CREATE TABLE IF NOT EXISTS mirror_meta ( \
             ca_binding VARCHAR(255) PRIMARY KEY, \
             feed_kind TEXT NOT NULL, \
             `cursor` TEXT, \
             complete TINYINT(1) NOT NULL, \
             last_sync BIGINT NOT NULL, \
             last_full_poll BIGINT, \
             record_count BIGINT NOT NULL );"
        );

        // --- connect: session strict mode is forced before any data
        // statement, so a server provisioned without STRICT_TRANS_TABLES
        // cannot silently truncate over-length values; appending the
        // flag is idempotent on an already-strict server ---------------
        assert_eq!(
            one_line(STRICT_MODE_SQL),
            "SET SESSION sql_mode = CONCAT(@@sql_mode, ',STRICT_TRANS_TABLES')"
        );

        // --- upsert: ? placeholders, ON DUPLICATE KEY UPDATE with a
        // per-column IF conditional over the NULL-safe <=> so identical
        // rows are not rewritten. `changed_at` is assigned first: MariaDB
        // evaluates assignments left-to-right and a later assignment sees
        // the already-updated columns, so a trailing changed_at condition
        // would never detect the change ------------------------------------
        assert_eq!(
            one_line(UPSERT_SQL),
            "INSERT INTO mirror_records (ca_binding, serial, entry_uuid, status, revoked_on, \
             rev_reason, not_after, changed_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?) \
             ON DUPLICATE KEY UPDATE \
             changed_at = IF(NOT (entry_uuid <=> VALUES(entry_uuid)) \
             OR NOT (status <=> VALUES(status)) \
             OR NOT (revoked_on <=> VALUES(revoked_on)) \
             OR NOT (rev_reason <=> VALUES(rev_reason)) \
             OR NOT (not_after <=> VALUES(not_after)), VALUES(changed_at), changed_at), \
             entry_uuid = IF(NOT (entry_uuid <=> VALUES(entry_uuid)), VALUES(entry_uuid), \
             entry_uuid), \
             status = IF(NOT (status <=> VALUES(status)), VALUES(status), status), \
             revoked_on = IF(NOT (revoked_on <=> VALUES(revoked_on)), VALUES(revoked_on), \
             revoked_on), \
             rev_reason = IF(NOT (rev_reason <=> VALUES(rev_reason)), VALUES(rev_reason), \
             rev_reason), \
             not_after = IF(NOT (not_after <=> VALUES(not_after)), VALUES(not_after), \
             not_after)"
        );
        // Value-diffing: `changed_at` is stamped only on real value
        // changes, so it must never be compared against its own incoming
        // value (a later changed_at with identical values is not a change).
        assert!(
            !UPSERT_SQL.contains("changed_at <=>"),
            "changed_at must not be part of the value-diff predicate"
        );

        // --- replace_population: membership via a session-scoped temp
        // table (created IF NOT EXISTS and cleared, because temp-table
        // DDL is not transactional in MariaDB), then delete-by-absence --
        assert_eq!(
            one_line(REPLACE_PRESENT_DDL),
            "CREATE TEMPORARY TABLE IF NOT EXISTS mirror_replace_present \
             (serial VARBINARY(256) PRIMARY KEY)"
        );
        assert_eq!(
            one_line(REPLACE_PRESENT_CLEAR_SQL),
            "DELETE FROM mirror_replace_present"
        );
        assert_eq!(
            one_line(REPLACE_PRESENT_INSERT_SQL),
            "INSERT IGNORE INTO mirror_replace_present (serial) VALUES (?)"
        );
        assert_eq!(
            one_line(REPLACE_DELETE_SQL),
            "DELETE FROM mirror_records WHERE ca_binding = ? AND NOT EXISTS \
             (SELECT 1 FROM mirror_replace_present \
             WHERE mirror_replace_present.serial = mirror_records.serial)"
        );

        // --- retain_uuids: same shape over entryUUID ------------------------
        assert_eq!(
            one_line(RETAIN_DDL),
            "CREATE TEMPORARY TABLE IF NOT EXISTS mirror_retain_present \
             (uuid VARCHAR(255) PRIMARY KEY)"
        );
        assert_eq!(
            one_line(RETAIN_CLEAR_SQL),
            "DELETE FROM mirror_retain_present"
        );
        assert_eq!(
            one_line(RETAIN_INSERT_SQL),
            "INSERT IGNORE INTO mirror_retain_present (uuid) VALUES (?)"
        );
        assert_eq!(
            one_line(RETAIN_DELETE_SQL),
            "DELETE FROM mirror_records WHERE ca_binding = ? AND NOT EXISTS \
             (SELECT 1 FROM mirror_retain_present \
             WHERE mirror_retain_present.uuid = mirror_records.entry_uuid)"
        );

        // --- deletes --------------------------------------------------------
        assert_eq!(
            one_line(DELETE_BY_UUID_SQL),
            "DELETE FROM mirror_records WHERE ca_binding = ? AND entry_uuid = ?"
        );
        assert_eq!(
            one_line(DELETE_BY_SERIAL_SQL),
            "DELETE FROM mirror_records WHERE ca_binding = ? AND serial = ?"
        );

        // --- paginate / lookup / snapshot (keyset, ? placeholders) ---------
        assert_eq!(
            one_line(&snapshot_sql()),
            "SELECT serial, entry_uuid, status, revoked_on, rev_reason, not_after, changed_at \
             FROM mirror_records WHERE ca_binding = ? AND status != 'excluded' \
             ORDER BY serial"
        );
        assert_eq!(
            one_line(&point_lookup_sql()),
            "SELECT serial, entry_uuid, status, revoked_on, rev_reason, not_after, changed_at \
             FROM mirror_records WHERE ca_binding = ? AND serial = ?"
        );
        assert_eq!(
            one_line(&page_servable_sql(false)),
            "SELECT serial, entry_uuid, status, revoked_on, rev_reason, not_after, changed_at \
             FROM mirror_records WHERE ca_binding = ? AND status != 'excluded' \
             ORDER BY serial LIMIT ?"
        );
        assert_eq!(
            one_line(&page_servable_sql(true)),
            "SELECT serial, entry_uuid, status, revoked_on, rev_reason, not_after, changed_at \
             FROM mirror_records WHERE ca_binding = ? AND status != 'excluded' AND serial > ? \
             ORDER BY serial LIMIT ?"
        );
        assert_eq!(
            one_line(&page_changes_sql(false)),
            "SELECT serial, entry_uuid, status, revoked_on, rev_reason, not_after, changed_at \
             FROM mirror_records WHERE ca_binding = ? AND status != 'excluded' \
             ORDER BY changed_at, serial LIMIT ?"
        );
        assert_eq!(
            one_line(&page_changes_sql(true)),
            "SELECT serial, entry_uuid, status, revoked_on, rev_reason, not_after, changed_at \
             FROM mirror_records WHERE ca_binding = ? AND status != 'excluded' \
             AND (changed_at > ? OR (changed_at = ? AND serial > ?)) \
             ORDER BY changed_at, serial LIMIT ?"
        );

        // --- meta bookkeeping ------------------------------------------------
        assert_eq!(
            one_line(META_SELECT_SQL),
            "SELECT feed_kind, `cursor`, complete, last_sync, last_full_poll, record_count \
             FROM mirror_meta WHERE ca_binding = ?"
        );
        assert_eq!(
            one_line(META_UPSERT_SQL),
            "INSERT INTO mirror_meta (ca_binding, feed_kind, `cursor`, complete, last_sync, \
             last_full_poll, record_count) VALUES (?, ?, ?, ?, ?, ?, ?) \
             ON DUPLICATE KEY UPDATE \
             feed_kind = VALUES(feed_kind), \
             `cursor` = VALUES(`cursor`), \
             complete = VALUES(complete), \
             last_sync = VALUES(last_sync), \
             last_full_poll = VALUES(last_full_poll), \
             record_count = VALUES(record_count)"
        );
    }

    /// Open with no TLS settings and return the error text.
    fn gate_err(dsn: &str, tls: &MirrorTls) -> String {
        Store::open_mariadb(dsn, tls)
            .err()
            .unwrap_or_else(|| panic!("{dsn} must be refused"))
            .to_string()
    }

    fn some_ca() -> MirrorTls {
        MirrorTls {
            ca: Some("/nonexistent/ca.pem".into()),
            ..MirrorTls::default()
        }
    }

    /// The DSN's TLS posture must be explicit before any connection
    /// attempt: an omitted or `PREFERRED` ssl-mode would silently connect
    /// in cleartext, so both are rejected; `REQUIRED` encrypts without
    /// authenticating the server and is refused; the crate's own TLS URL
    /// parameters are refused (trust material comes from the config file);
    /// `DISABLED` passes the gate and proceeds to the connect step.
    #[test]
    fn ssl_mode_posture_must_be_explicit() {
        let none = MirrorTls::default();

        // Absent ssl-mode: not an explicit choice.
        let err = gate_err("mysql://u@127.0.0.1:1/db", &none);
        assert!(err.contains("ssl-mode must be explicit"), "{err}");
        assert!(err.contains("ssl-mode=DISABLED"), "{err}");
        assert!(err.contains("ssl-mode=VERIFY_IDENTITY"), "{err}");
        assert!(!err.contains("mariadb connect"), "{err}");

        // Explicit PREFERRED is the same silent-cleartext non-choice
        // (values are matched case-insensitively).
        for mode in ["PREFERRED", "preferred"] {
            let err = gate_err(&format!("mysql://u@127.0.0.1:1/db?ssl-mode={mode}"), &none);
            assert!(err.contains("ssl-mode must be explicit"), "{err}");
            assert!(!err.contains("mariadb connect"), "{err}");
        }

        // REQUIRED would encrypt to whoever answers: refused with or
        // without a CA configured.
        for tls in [&none, &some_ca()] {
            let err = gate_err("mysql://u@127.0.0.1:1/db?ssl-mode=REQUIRED", tls);
            assert!(
                err.contains("encrypts without authenticating the server"),
                "{err}"
            );
            assert!(err.contains("ssl-mode=VERIFY_IDENTITY"), "{err}");
            assert!(!err.contains("mariadb connect"), "{err}");
        }

        // An invalid value names the valid ones.
        let err = gate_err("mysql://u@127.0.0.1:1/db?ssl-mode=SSL", &none);
        assert!(err.contains("invalid ssl-mode value"), "{err}");
        assert!(err.contains("ssl-mode=DISABLED"), "{err}");

        // The client's own TLS URL parameters would bypass the pinned-CA
        // contract: refused before connecting, whatever the mode.
        for dsn in [
            "mysql://u@127.0.0.1:1/db?root_cert_path=/nope",
            "mysql://u@127.0.0.1:1/db?ssl-mode=DISABLED&root_cert_path=/nope",
            "mysql://u@127.0.0.1:1/db?ssl-mode=VERIFY_IDENTITY&danger_accept_invalid_certs=true",
            "mysql://u@127.0.0.1:1/db?ssl-mode=VERIFY_IDENTITY&danger_skip_domain_validation=true",
        ] {
            let err = gate_err(dsn, &some_ca());
            assert!(
                err.contains("must not carry the TLS parameter"),
                "{dsn}: {err}"
            );
            assert!(!err.contains("mariadb connect"), "{dsn}: {err}");
        }

        // DISABLED passes the posture gate, the hoike-level parameter is
        // stripped, and the (here unreachable) server fails the connect:
        // the failure is a connect error, not a TLS-posture one.
        let err = gate_err("mysql://u@127.0.0.1:1/db?ssl-mode=DISABLED", &none);
        assert!(err.contains("mariadb connect"), "{err}");

        // After the strip the DSN still goes through the crate's own URL
        // validation: an unknown parameter fails as an invalid DSN, not
        // by being ignored.
        let err = gate_err("mysql://u@127.0.0.1:1/db?ssl-mode=DISABLED&bogus=1", &none);
        assert!(err.contains("invalid DSN"), "{err}");
        assert!(!err.contains("mariadb connect"), "{err}");
    }

    /// The TLS modes need the trust material they promise, and trust
    /// material is never silently ignored.
    #[test]
    fn tls_modes_need_matching_settings() {
        let none = MirrorTls::default();
        for mode in ["VERIFY_IDENTITY", "VERIFY_CA", "verify_identity"] {
            // No CA: nothing to authenticate the server against.
            let dsn = format!("mysql://u@127.0.0.1:1/db?ssl-mode={mode}");
            let err = gate_err(&dsn, &none);
            assert!(err.contains("mirror_tls_ca is not set"), "{mode}: {err}");

            // With a CA the gate passes and names the right channel.
            let (channel, url) = gate_tls(&dsn, &some_ca()).expect("the gate passes");
            assert!(channel.is_tls());
            assert_eq!(
                channel == Channel::VerifyFull,
                mode.eq_ignore_ascii_case("VERIFY_IDENTITY")
            );
            assert!(!url.as_str().contains("ssl-mode"), "{url}");

            // The client does not use TLS on a unix socket.
            let err = gate_err(&format!("{dsn}&socket=/run/mysqld.sock"), &some_ca());
            assert!(
                err.contains("cannot be combined with a unix socket"),
                "{err}"
            );
        }

        // A CA that cleartext would ignore is a contradiction.
        let err = gate_err("mysql://u@127.0.0.1:1/db?ssl-mode=DISABLED", &some_ca());
        assert!(err.contains("mirror_tls_* is configured"), "{err}");

        // Half a client identity.
        let half = MirrorTls {
            client_cert: Some("/nonexistent/client.pem".into()),
            ..some_ca()
        };
        let err = gate_err("mysql://u@127.0.0.1:1/db?ssl-mode=VERIFY_IDENTITY", &half);
        assert!(err.contains("must be set together"), "{err}");

        // Two answers to one question.
        let err = gate_err(
            "mysql://u@127.0.0.1:1/db?ssl-mode=DISABLED&ssl-mode=VERIFY_IDENTITY",
            &some_ca(),
        );
        assert!(err.contains("more than once"), "{err}");

        // A CA file that does not exist fails the connect, not silently.
        let err = gate_err(
            "mysql://u@127.0.0.1:1/db?ssl-mode=VERIFY_IDENTITY",
            &some_ca(),
        );
        assert!(err.contains("mariadb connect"), "{err}");
    }

    // ---- Live TLS tests ----------------------------------------------------
    //
    // These run against the servers `scripts/sql-mirror-tls-lab.sh up`
    // starts (source the env file it writes). Without the lab they skip
    // with a note; `HOIKE_REQUIRE_SQL_MIRROR_TLS` makes that a failure.

    fn lab_dsn(host: &str, port_var: &str, user: &str, mode: &str) -> String {
        format!(
            "mysql://{user}:hoike-ci@{host}:{}/hoike_mirror?ssl-mode={mode}",
            lab::port(port_var)
        )
    }

    fn connect_err(dsn: &str, tls: &MirrorTls) -> String {
        match MariadbBackend::open(dsn, tls) {
            Ok(_) => panic!("{dsn} must not connect"),
            Err(e) => {
                let err = e.to_string();
                // A server that is not there refuses nothing on purpose.
                assert!(
                    !err.to_ascii_lowercase().contains("connection refused"),
                    "the lab server was not reachable, so this proves nothing: {err}"
                );
                err
            }
        }
    }

    /// The TLS version the server reports for this session; empty when
    /// the session is cleartext.
    fn session_tls(backend: &mut MariadbBackend) -> String {
        let row: (String, String) = backend
            .conn
            .query_first("SHOW SESSION STATUS LIKE 'Ssl_version'")
            .unwrap()
            .expect("the status variable exists");
        row.1
    }

    #[test]
    fn tls_live_verify_identity_connects_over_tls_and_stores_rows() {
        if lab::dir().is_none() {
            return;
        }
        let dsn = lab_dsn(
            "localhost",
            "HOIKE_TEST_MY_TLS_PORT",
            "hoike",
            "VERIFY_IDENTITY",
        );
        let mut backend = MariadbBackend::open(&dsn, &lab::pinned()).expect("VERIFY_IDENTITY");
        let version = session_tls(&mut backend);
        assert!(
            matches!(version.as_str(), "TLSv1.3" | "TLSv1.2"),
            "the server must see a TLS session, got {version:?}"
        );

        let binding = "tls-live-roundtrip";
        backend.replace_population(binding, &[]).unwrap();
        let rows = [row(&[0x0A], MirrorStatus::Good, 100)];
        assert_eq!(backend.upsert_rows(binding, &rows).unwrap(), 1);
        assert_eq!(
            backend.point_lookup(binding, &[0x0A]).unwrap().unwrap(),
            rows[0]
        );
        backend.replace_population(binding, &[]).unwrap();
    }

    #[test]
    fn tls_live_host_name_is_checked_by_verify_identity_only() {
        if lab::dir().is_none() {
            return;
        }
        // The certificate names `localhost`; this connects to the same
        // server by address.
        let err = connect_err(
            &lab_dsn(
                "127.0.0.1",
                "HOIKE_TEST_MY_TLS_PORT",
                "hoike",
                "VERIFY_IDENTITY",
            ),
            &lab::pinned(),
        );
        assert!(err.contains("mariadb connect"), "{err}");

        let dsn = lab_dsn("127.0.0.1", "HOIKE_TEST_MY_TLS_PORT", "hoike", "VERIFY_CA");
        let mut backend = MariadbBackend::open(&dsn, &lab::pinned()).expect("VERIFY_CA");
        assert!(!session_tls(&mut backend).is_empty());
    }

    #[test]
    fn tls_live_untrusted_and_expired_certificates_are_refused() {
        if lab::dir().is_none() {
            return;
        }
        for mode in ["VERIFY_IDENTITY", "VERIFY_CA"] {
            // The right server, a CA that did not issue its certificate.
            let err = connect_err(
                &lab_dsn("localhost", "HOIKE_TEST_MY_TLS_PORT", "hoike", mode),
                &lab::with_ca("other-ca.crt"),
            );
            assert!(err.contains("mariadb connect"), "{mode}: {err}");
            // The right CA, a certificate that expired yesterday.
            let err = connect_err(
                &lab_dsn("localhost", "HOIKE_TEST_MY_EXPIRED_PORT", "hoike", mode),
                &lab::pinned(),
            );
            assert!(err.contains("mariadb connect"), "{mode}: {err}");
        }
    }

    #[test]
    fn tls_live_a_server_without_tls_is_refused_not_downgraded() {
        if lab::dir().is_none() {
            return;
        }
        let err = connect_err(
            &lab_dsn(
                "localhost",
                "HOIKE_TEST_MY_PLAIN_PORT",
                "hoike",
                "VERIFY_IDENTITY",
            ),
            &lab::pinned(),
        );
        assert!(err.contains("mariadb connect"), "{err}");
        // The same server is reachable when cleartext is asked for.
        let dsn = lab_dsn("localhost", "HOIKE_TEST_MY_PLAIN_PORT", "hoike", "DISABLED");
        let mut backend = MariadbBackend::open(&dsn, &MirrorTls::default()).expect("cleartext");
        assert!(session_tls(&mut backend).is_empty());
    }

    #[test]
    fn tls_live_client_certificate_authenticates() {
        if lab::dir().is_none() {
            return;
        }
        // The server admits `hoike_cert` only over a session that
        // presented a certificate from the lab CA (REQUIRE X509).
        let dsn = lab_dsn(
            "localhost",
            "HOIKE_TEST_MY_TLS_PORT",
            "hoike_cert",
            "VERIFY_IDENTITY",
        );
        let mut backend = MariadbBackend::open(&dsn, &lab::with_client_cert()).expect("cert auth");
        let user: String = backend
            .conn
            .query_first("SELECT SUBSTRING_INDEX(CURRENT_USER(), '@', 1)")
            .unwrap()
            .unwrap();
        assert_eq!(user, "hoike_cert");

        let err = connect_err(&dsn, &lab::pinned());
        assert!(err.contains("mariadb connect"), "{err}");
    }

    // ---- Live integration tests ------------------------------------------
    //
    // These run against a real MariaDB when `HOIKE_TEST_MY_DSN` is set
    // (the DSN's ssl-mode must be explicit — `DISABLED` for a
    // local lab database):
    //
    //   HOIKE_TEST_MY_DSN='mysql://user:pass@127.0.0.1:3306/hoike_mirror?ssl-mode=DISABLED' \
    //     cargo test -p hoike-sign --features mirror-mariadb mirror::mariadb
    //
    // CI runs them against a service container and sets
    // `HOIKE_REQUIRE_SQL_MIRRORS`, which turns a missing DSN into a failure.
    // Without either variable they skip with a note on stderr. Passing here
    // exercises the store against one server version; it does not qualify a
    // production database deployment. All CA scopes share one database, so
    // every test uses its own `ca_binding` and clears it first; the shared
    // store serializes operations through the `Store` lock.

    /// The shared live store when `HOIKE_TEST_MY_DSN` is set, else `None`
    /// (the calling test skips).
    fn live_store() -> Option<&'static Store> {
        static LIVE: OnceLock<Option<Store>> = OnceLock::new();
        LIVE.get_or_init(|| {
            let Ok(dsn) = std::env::var("HOIKE_TEST_MY_DSN") else {
                // CI sets HOIKE_REQUIRE_SQL_MIRRORS so a missing database is
                // a failure there, not a silent skip.
                assert!(
                    std::env::var_os("HOIKE_REQUIRE_SQL_MIRRORS").is_none(),
                    "HOIKE_REQUIRE_SQL_MIRRORS is set but HOIKE_TEST_MY_DSN is not"
                );
                return None;
            };
            // `HOIKE_TEST_MY_TLS_CA` runs the same tests over a TLS DSN.
            let tls = MirrorTls {
                ca: std::env::var_os("HOIKE_TEST_MY_TLS_CA").map(Into::into),
                ..MirrorTls::default()
            };
            match Store::open_mariadb(&dsn, &tls) {
                Ok(store) => Some(store),
                Err(e) => panic!("HOIKE_TEST_MY_DSN is set but the store failed to open: {e}"),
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
            eprintln!("SKIPPED: HOIKE_TEST_MY_DSN not set");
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
            eprintln!("SKIPPED: HOIKE_TEST_MY_DSN not set");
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
            eprintln!("SKIPPED: HOIKE_TEST_MY_DSN not set");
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
            eprintln!("SKIPPED: HOIKE_TEST_MY_DSN not set");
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
            eprintln!("SKIPPED: HOIKE_TEST_MY_DSN not set");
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
