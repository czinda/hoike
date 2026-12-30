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
//! The DSN's `sslmode` must be an explicit choice, checked before any
//! connection attempt:
//!
//! * `sslmode=verify-full` — TLS; the server certificate must chain to
//!   `mirror_tls_ca` and name the host. The mode to use.
//! * `sslmode=verify-ca` — TLS; chain checked, host name not. Accepted with
//!   a warning.
//! * `sslmode=disable` — cleartext, with a loud warning (FTP_ITC.1; lab
//!   use only). Refused if `mirror_tls_*` is configured.
//! * `sslmode=require` — refused: it encrypts without authenticating the
//!   server.
//! * `sslmode=prefer`, `allow`, or no sslmode — refused: the posture must
//!   not depend on what the server offers.
//!
//! Trust is the pinned CA only — no system or public roots. TLS runs on
//! rustls (aws-lc provider, TLS 1.2 and 1.3) through [`connector`]. SCRAM
//! channel binding (`tls-server-end-point`) is offered for the common
//! certificate signature algorithms.

use std::collections::BTreeSet;
use std::str::FromStr;

use postgres::config::SslMode;
use postgres::types::ToSql;
use postgres::{Client, Config, NoTls, Row as PgRow};

use super::tls::{self, Channel, MirrorTls};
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

/// Find the DSN's `sslmode` and return it with a DSN the client library
/// can parse.
///
/// The client's own parser knows only `disable`, `prefer` and `require`,
/// so the libpq spellings `verify-ca` and `verify-full` are read here and
/// handed on as `require`; what "require" then verifies is decided by the
/// connector built for the mode. Both DSN forms are handled: a URL
/// (`postgres://…?sslmode=…`) and space-separated `key=value` pairs, where
/// a quoted value is skipped so that a password cannot smuggle a mode in.
/// More than one `sslmode` is refused rather than guessed at.
fn split_sslmode(dsn: &str) -> Result<(Option<String>, String)> {
    let is_url = dsn.starts_with("postgres://") || dsn.starts_with("postgresql://");
    let bytes = dsn.as_bytes();
    let mut found: Option<(std::ops::Range<usize>, String)> = None;
    let mut quoted = false;
    let mut i = 0;
    while i < bytes.len() {
        if !is_url {
            match bytes[i] {
                b'\\' if quoted => {
                    i += 2;
                    continue;
                }
                b'\'' => {
                    quoted = !quoted;
                    i += 1;
                    continue;
                }
                _ if quoted => {
                    i += 1;
                    continue;
                }
                _ => {}
            }
        }
        let boundary = i == 0
            || if is_url {
                matches!(bytes[i - 1], b'?' | b'&')
            } else {
                bytes[i - 1].is_ascii_whitespace()
            };
        if boundary && dsn[i..].starts_with("sslmode") {
            let mut j = i + "sslmode".len();
            let skip_ws = |j: &mut usize| {
                while !is_url && *j < bytes.len() && bytes[*j].is_ascii_whitespace() {
                    *j += 1;
                }
            };
            skip_ws(&mut j);
            if j < bytes.len() && bytes[j] == b'=' {
                j += 1;
                skip_ws(&mut j);
                let in_quotes = !is_url && j < bytes.len() && bytes[j] == b'\'';
                if in_quotes {
                    j += 1;
                }
                let start = j;
                while j < bytes.len() && (bytes[j].is_ascii_alphanumeric() || bytes[j] == b'-') {
                    j += 1;
                }
                if found.is_some() {
                    return Err(SignError::Config(
                        "mirror store: the DSN sets sslmode more than once".into(),
                    ));
                }
                found = Some((start..j, dsn[start..j].to_ascii_lowercase()));
                if in_quotes && j < bytes.len() && bytes[j] == b'\'' {
                    j += 1;
                }
                i = j;
                continue;
            }
        }
        i += 1;
    }
    let Some((range, mode)) = found else {
        return Ok((None, dsn.to_string()));
    };
    let handed_on = match mode.as_str() {
        "verify-ca" | "verify-full" => "require",
        other => other,
    };
    let mut rewritten = String::with_capacity(dsn.len());
    rewritten.push_str(&dsn[..range.start]);
    rewritten.push_str(handed_on);
    rewritten.push_str(&dsn[range.end..]);
    Ok((Some(mode), rewritten))
}

fn sslmode_must_be_explicit() -> SignError {
    SignError::Config(
        "mirror store: sslmode must be explicit in the DSN: use sslmode=verify-full with \
         mirror_tls_ca, or sslmode=disable (cleartext, lab only)"
            .into(),
    )
}

/// Decide the channel from the DSN and the configured trust material,
/// without connecting. Returns the channel and the parsed client
/// configuration.
fn invalid_sslmode(value: &str) -> SignError {
    SignError::Config(format!(
        "mirror store: invalid sslmode value {value:?}: use sslmode=verify-full with \
         mirror_tls_ca, or sslmode=disable (cleartext, lab only)"
    ))
}

pub(super) fn gate_tls(dsn: &str, tls: &MirrorTls) -> Result<(Channel, Config)> {
    let (mode, rewritten) = split_sslmode(dsn)?;
    // Parse before judging the mode so a malformed DSN is reported as one.
    // An sslmode the library does not know fails its parse with no hint of
    // which part is wrong, so that case is named here.
    let known = matches!(
        mode.as_deref(),
        None | Some("verify-full" | "verify-ca" | "disable" | "require" | "prefer")
    );
    let config = Config::from_str(&rewritten).map_err(|e| match mode.as_deref() {
        Some(other) if !known => invalid_sslmode(other),
        _ => SignError::Config(format!("mirror store: invalid DSN: {e}")),
    })?;
    let channel = match mode.as_deref() {
        Some("verify-full") => Channel::VerifyFull,
        Some("verify-ca") => Channel::VerifyCa,
        Some("disable") => Channel::Cleartext,
        Some("require") => {
            return Err(tls::encrypt_only_refused(
                "sslmode=require",
                "sslmode=verify-full",
            ));
        }
        // `prefer` and `allow` let the server choose cleartext; an absent
        // sslmode means `prefer`.
        Some("prefer") | Some("allow") | None => return Err(sslmode_must_be_explicit()),
        Some(other) => return Err(invalid_sslmode(other)),
    };
    // The client library must have read the same thing this scanner did
    // (it percent-decodes URLs and takes the last of repeated keys). Any
    // disagreement fails closed.
    let agreed = match channel {
        Channel::Cleartext => config.get_ssl_mode() == SslMode::Disable,
        Channel::VerifyCa | Channel::VerifyFull => config.get_ssl_mode() == SslMode::Require,
    };
    if !agreed {
        return Err(SignError::Config(
            "mirror store: the DSN's sslmode is ambiguous (set it once, unencoded)".into(),
        ));
    }
    match channel {
        Channel::Cleartext => tls.refuse_unused("sslmode=disable")?,
        Channel::VerifyCa | Channel::VerifyFull => {
            tls.require_ca(&format!("sslmode={}", mode.as_deref().unwrap_or_default()))?;
            tls.client_identity()?;
        }
    }
    Ok((channel, config))
}

impl PostgresBackend {
    /// Connect to the mirror database at `dsn`, applying the schema.
    ///
    /// The channel is decided from the DSN before any connection attempt
    /// (see the module doc).
    pub(super) fn open(dsn: &str, tls: &MirrorTls) -> Result<PostgresBackend> {
        let mut client = connect(dsn, tls, |_| {})?;
        client.batch_execute(SCHEMA_SQL).map_err(db_err)?;
        Ok(PostgresBackend { client })
    }
}

/// Connect to the database at `dsn` over the channel its `sslmode` asks
/// for. `tune` adjusts the parsed settings (timeouts) before connecting.
pub(super) fn connect(
    dsn: &str,
    tls: &MirrorTls,
    tune: impl FnOnce(&mut Config),
) -> Result<Client> {
    {
        let (channel, mut config) = gate_tls(dsn, tls)?;
        tune(&mut config);
        let connect_err =
            |e: postgres::Error| SignError::Config(format!("mirror store: postgres connect: {e}"));
        let client = match channel {
            Channel::Cleartext => {
                tls::warn_cleartext("PostgreSQL", "sslmode=disable");
                config.connect(NoTls).map_err(connect_err)?
            }
            Channel::VerifyCa | Channel::VerifyFull => {
                let verify_hostname = channel == Channel::VerifyFull;
                if !verify_hostname {
                    tls::warn_verify_ca("PostgreSQL", "sslmode=verify-ca", "sslmode=verify-full");
                }
                let ca = tls.require_ca("sslmode")?;
                let rustls = tls::client_config(tls, ca, verify_hostname)?;
                config
                    .connect(connector::MakeRustls::new(rustls))
                    .map_err(connect_err)?
            }
        };
        Ok(client)
    }
}

/// rustls for the PostgreSQL client: the `MakeTlsConnect` implementation
/// the client asks for a TLS session through.
mod connector {
    use std::future::Future;
    use std::io;
    use std::pin::Pin;
    use std::sync::Arc;
    use std::task::{Context, Poll};

    use der::Decode;
    use postgres::Socket;
    use postgres::tls::{ChannelBinding, MakeTlsConnect, TlsConnect, TlsStream};
    use rustls::ClientConfig;
    use rustls::pki_types::ServerName;
    use sha2::{Digest, Sha256, Sha384, Sha512};
    use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
    use tokio_rustls::TlsConnector;

    #[derive(Clone)]
    pub(super) struct MakeRustls(Arc<ClientConfig>);

    impl MakeRustls {
        pub(super) fn new(config: Arc<ClientConfig>) -> MakeRustls {
            MakeRustls(config)
        }
    }

    impl MakeTlsConnect<Socket> for MakeRustls {
        type Stream = Stream;
        type TlsConnect = Connect;
        type Error = io::Error;

        fn make_tls_connect(&mut self, domain: &str) -> io::Result<Connect> {
            let name = ServerName::try_from(domain.to_owned()).map_err(|_| {
                io::Error::new(
                    io::ErrorKind::InvalidInput,
                    format!("{domain:?} is not a host name or address a certificate can name"),
                )
            })?;
            Ok(Connect {
                config: self.0.clone(),
                name,
            })
        }
    }

    pub(super) struct Connect {
        config: Arc<ClientConfig>,
        name: ServerName<'static>,
    }

    impl TlsConnect<Socket> for Connect {
        type Stream = Stream;
        type Error = io::Error;
        type Future = Pin<Box<dyn Future<Output = io::Result<Stream>> + Send>>;

        fn connect(self, socket: Socket) -> Self::Future {
            Box::pin(async move {
                TlsConnector::from(self.config)
                    .connect(self.name, socket)
                    .await
                    .map(Stream)
            })
        }
    }

    pub(super) struct Stream(tokio_rustls::client::TlsStream<Socket>);

    impl AsyncRead for Stream {
        fn poll_read(
            mut self: Pin<&mut Self>,
            cx: &mut Context<'_>,
            buf: &mut ReadBuf<'_>,
        ) -> Poll<io::Result<()>> {
            Pin::new(&mut self.0).poll_read(cx, buf)
        }
    }

    impl AsyncWrite for Stream {
        fn poll_write(
            mut self: Pin<&mut Self>,
            cx: &mut Context<'_>,
            buf: &[u8],
        ) -> Poll<io::Result<usize>> {
            Pin::new(&mut self.0).poll_write(cx, buf)
        }

        fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            Pin::new(&mut self.0).poll_flush(cx)
        }

        fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            Pin::new(&mut self.0).poll_shutdown(cx)
        }
    }

    impl TlsStream for Stream {
        /// `tls-server-end-point` (RFC 5929 §4.1): a hash of the server
        /// certificate, using the hash of the certificate's own signature
        /// algorithm. Offered for the plain RSA and ECDSA algorithms;
        /// for anything else no binding is offered, and SCRAM then runs
        /// without it rather than failing on a hash the server computed
        /// differently.
        fn channel_binding(&self) -> ChannelBinding {
            let (_, session) = self.0.get_ref();
            session
                .peer_certificates()
                .and_then(|chain| chain.first())
                .and_then(|cert| end_point_hash(cert.as_ref()))
                .map_or_else(ChannelBinding::none, ChannelBinding::tls_server_end_point)
        }
    }

    pub(super) fn end_point_hash(cert_der: &[u8]) -> Option<Vec<u8>> {
        let cert = x509_cert::Certificate::from_der(cert_der).ok()?;
        match cert.signature_algorithm.oid.to_string().as_str() {
            // sha256WithRSAEncryption, ecdsa-with-SHA256
            "1.2.840.113549.1.1.11" | "1.2.840.10045.4.3.2" => {
                Some(Sha256::digest(cert_der).to_vec())
            }
            // sha384WithRSAEncryption, ecdsa-with-SHA384
            "1.2.840.113549.1.1.12" | "1.2.840.10045.4.3.3" => {
                Some(Sha384::digest(cert_der).to_vec())
            }
            // sha512WithRSAEncryption, ecdsa-with-SHA512
            "1.2.840.113549.1.1.13" | "1.2.840.10045.4.3.4" => {
                Some(Sha512::digest(cert_der).to_vec())
            }
            _ => None,
        }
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
    use crate::mirror::tls::lab;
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
        let err = Store::open_postgres("port=notanumber sslmode=disable", &MirrorTls::default())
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

    fn gate_err(dsn: &str, tls: &MirrorTls) -> String {
        gate_tls(dsn, tls)
            .err()
            .unwrap_or_else(|| panic!("{dsn} must be refused"))
            .to_string()
    }

    /// A DSN that does not parse is reported without any of its text: an
    /// unquoted password with a space in it makes the rest of the password
    /// an "option", and the client library names the option it did not
    /// know.
    #[test]
    fn a_malformed_dsn_is_reported_without_its_text() {
        let none = MirrorTls::default();
        for dsn in [
            "host=db user=hoike password=correct horse=battery sslmode=disable",
            "postgres://hoike:secret@db/mirror?hunter2=x&sslmode=disable",
        ] {
            let err = gate_err(dsn, &none);
            assert!(err.contains("invalid DSN"), "{err}");
            for part in ["horse", "battery", "hunter2", "secret", "correct"] {
                assert!(!err.contains(part), "{err}");
            }
        }
    }

    fn some_ca() -> MirrorTls {
        MirrorTls {
            ca: Some("/nonexistent/ca.pem".into()),
            ..MirrorTls::default()
        }
    }

    /// The channel is decided from the DSN before any connection attempt,
    /// and only two postures are accepted: authenticated TLS, or an
    /// explicit cleartext opt-out.
    #[test]
    fn sslmode_posture_must_be_explicit() {
        let none = MirrorTls::default();
        // Absent sslmode means `prefer`; `prefer` and `allow` let the
        // server choose cleartext.
        for dsn in [
            "postgres://u@127.0.0.1:1/db",
            "postgres://u@127.0.0.1:1/db?sslmode=prefer",
            "host=127.0.0.1 user=u",
        ] {
            let err = gate_err(dsn, &some_ca());
            assert!(err.contains("sslmode must be explicit"), "{dsn}: {err}");
            assert!(err.contains("sslmode=verify-full"), "{dsn}: {err}");
        }

        // The client library does not know `allow` at all.
        let err = gate_err("postgres://u@127.0.0.1:1/db?sslmode=allow", &some_ca());
        assert!(err.contains("invalid sslmode"), "{err}");

        // Encryption without authentication is refused, with or without a
        // CA configured, and the error names the mode to use.
        for tls in [&none, &some_ca()] {
            let err = gate_err("postgres://u@h/db?sslmode=require", tls);
            assert!(err.contains("without authenticating"), "{err}");
            assert!(err.contains("sslmode=verify-full"), "{err}");
        }

        let err = gate_err("postgres://u@h/db?sslmode=verify-fully", &some_ca());
        assert!(err.contains("invalid sslmode"), "{err}");

        // The two TLS modes need the pinned CA.
        for mode in ["verify-full", "verify-ca"] {
            let dsn = format!("postgres://u@h/db?sslmode={mode}");
            let err = gate_err(&dsn, &none);
            assert!(err.contains("mirror_tls_ca is not set"), "{err}");
            let (channel, _) = gate_tls(&dsn, &some_ca()).expect("accepted with a CA");
            assert!(channel.is_tls());
        }
        assert_eq!(
            gate_tls("host=h user=u sslmode=verify-full", &some_ca())
                .unwrap()
                .0,
            Channel::VerifyFull
        );
        assert_eq!(
            gate_tls("host=h user=u sslmode = 'verify-ca'", &some_ca())
                .unwrap()
                .0,
            Channel::VerifyCa
        );

        // Cleartext is an explicit opt-out, and trust material that it
        // would ignore is a contradiction, not something to drop silently.
        assert_eq!(
            gate_tls("postgres://u@h/db?sslmode=disable", &none)
                .unwrap()
                .0,
            Channel::Cleartext
        );
        let err = gate_err("postgres://u@h/db?sslmode=disable", &some_ca());
        assert!(err.contains("mirror_tls_* is configured"), "{err}");

        // A client certificate without its key.
        let half = MirrorTls {
            client_cert: Some("/c.pem".into()),
            ..some_ca()
        };
        let err = gate_err("postgres://u@h/db?sslmode=verify-full", &half);
        assert!(err.contains("must be set together"), "{err}");

        // `disable` passes the gate and proceeds to the (here unreachable)
        // connect step: the failure is a connect error, not a posture one.
        let err = Store::open_postgres("postgres://u@127.0.0.1:1/db?sslmode=disable", &none)
            .err()
            .expect("the unreachable server must fail the connect")
            .to_string();
        assert!(err.contains("postgres connect"), "{err}");
    }

    /// The mode cannot be smuggled, doubled or hidden from the scanner:
    /// anything the scanner and the client library could read differently
    /// is refused.
    #[test]
    fn sslmode_cannot_be_ambiguous() {
        let ca = some_ca();
        // Set twice.
        for dsn in [
            "postgres://u@h/db?sslmode=verify-full&sslmode=disable",
            "host=h sslmode=verify-full sslmode=disable",
        ] {
            let err = gate_err(dsn, &ca);
            assert!(err.contains("more than once"), "{dsn}: {err}");
        }
        // Percent-encoded key: the scanner does not see it, the library
        // does. Refused as "not explicit", never connected in cleartext.
        let err = gate_err("postgres://u@h/db?ssl%6Dode=disable", &MirrorTls::default());
        assert!(err.contains("sslmode must be explicit"), "{err}");
        // One visible TLS request plus an encoded downgrade the library
        // would apply last.
        let err = gate_err(
            "postgres://u@h/db?sslmode=verify-full&ssl%6Dode=disable",
            &ca,
        );
        assert!(err.contains("ambiguous"), "{err}");
        // A quoted password that looks like a mode is data.
        let (channel, _) = gate_tls(
            "host=h password='x sslmode=disable' sslmode=verify-full",
            &ca,
        )
        .unwrap();
        assert_eq!(channel, Channel::VerifyFull);
        let err = gate_err("host=h password='x sslmode=disable'", &ca);
        assert!(err.contains("sslmode must be explicit"), "{err}");
        // What the library is handed for the verify modes.
        let (mode, rewritten) = split_sslmode("host=h sslmode=verify-full user=u").unwrap();
        assert_eq!(mode.as_deref(), Some("verify-full"));
        assert_eq!(rewritten, "host=h sslmode=require user=u");
    }

    // ---- Live TLS tests ---------------------------------------------------
    //
    // Against the servers `scripts/sql-mirror-tls-lab.sh` starts:
    //
    //   scripts/sql-mirror-tls-lab.sh up /tmp/lab && . /tmp/lab/env
    //   cargo test -p hoike-sign --features mirror-postgres mirror::postgres::tests::tls_live
    //
    // Skipped with a note when the lab is not running, unless
    // `HOIKE_REQUIRE_SQL_MIRROR_TLS` is set (CI). The lab's server
    // certificate names `localhost` only, so `127.0.0.1` is the
    // wrong-name case.

    fn lab_dsn(host: &str, port_var: &str, user: &str, mode: &str) -> String {
        let auth = if user == "hoike" {
            "hoike:hoike-ci"
        } else {
            user
        };
        format!(
            "postgres://{auth}@{host}:{}/hoike_mirror?sslmode={mode}&connect_timeout=10",
            lab::port(port_var)
        )
    }

    fn connect_err(dsn: &str, tls: &MirrorTls) -> String {
        match PostgresBackend::open(dsn, tls) {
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

    /// What the server says about this session's transport.
    fn session_tls(backend: &mut PostgresBackend) -> (bool, String) {
        let row = backend
            .client
            .query_one(
                "SELECT ssl, COALESCE(version, '') FROM pg_stat_ssl WHERE pid = pg_backend_pid()",
                &[],
            )
            .unwrap();
        (row.get(0), row.get(1))
    }

    #[test]
    fn tls_live_verify_full_connects_over_tls_and_stores_rows() {
        if lab::dir().is_none() {
            return;
        }
        let dsn = lab_dsn(
            "localhost",
            "HOIKE_TEST_PG_TLS_PORT",
            "hoike",
            "verify-full",
        );
        let mut backend = PostgresBackend::open(&dsn, &lab::pinned()).expect("verify-full");
        let (ssl, version) = session_tls(&mut backend);
        assert!(ssl, "the server must see a TLS session");
        assert!(
            matches!(version.as_str(), "TLSv1.3" | "TLSv1.2"),
            "{version}"
        );
        // The password exchange ran SCRAM with channel binding where the
        // server offered it; a wrong end-point hash would have failed it.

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
    fn tls_live_host_name_is_checked_by_verify_full_only() {
        if lab::dir().is_none() {
            return;
        }
        // The certificate names `localhost`; this connects to the same
        // server by address.
        let err = connect_err(
            &lab_dsn(
                "127.0.0.1",
                "HOIKE_TEST_PG_TLS_PORT",
                "hoike",
                "verify-full",
            ),
            &lab::pinned(),
        );
        assert!(err.contains("postgres connect"), "{err}");

        let dsn = lab_dsn("127.0.0.1", "HOIKE_TEST_PG_TLS_PORT", "hoike", "verify-ca");
        let mut backend = PostgresBackend::open(&dsn, &lab::pinned()).expect("verify-ca");
        assert!(session_tls(&mut backend).0);
    }

    #[test]
    fn tls_live_untrusted_and_expired_certificates_are_refused() {
        if lab::dir().is_none() {
            return;
        }
        for mode in ["verify-full", "verify-ca"] {
            // The right server, a CA that did not issue its certificate.
            let err = connect_err(
                &lab_dsn("localhost", "HOIKE_TEST_PG_TLS_PORT", "hoike", mode),
                &lab::with_ca("other-ca.crt"),
            );
            assert!(err.contains("postgres connect"), "{mode}: {err}");
            // The right CA, a certificate that expired yesterday.
            let err = connect_err(
                &lab_dsn("localhost", "HOIKE_TEST_PG_EXPIRED_PORT", "hoike", mode),
                &lab::pinned(),
            );
            assert!(err.contains("postgres connect"), "{mode}: {err}");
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
                "HOIKE_TEST_PG_PLAIN_PORT",
                "hoike",
                "verify-full",
            ),
            &lab::pinned(),
        );
        assert!(err.contains("postgres connect"), "{err}");
        // The same server is reachable when cleartext is asked for.
        let dsn = lab_dsn("localhost", "HOIKE_TEST_PG_PLAIN_PORT", "hoike", "disable");
        let mut backend = PostgresBackend::open(&dsn, &MirrorTls::default()).expect("cleartext");
        assert!(!session_tls(&mut backend).0);
    }

    #[test]
    fn tls_live_client_certificate_authenticates() {
        if lab::dir().is_none() {
            return;
        }
        // `hoike_cert` has no password; the server admits it only with a
        // certificate naming it.
        let dsn = lab_dsn(
            "localhost",
            "HOIKE_TEST_PG_TLS_PORT",
            "hoike_cert",
            "verify-full",
        );
        let mut backend = PostgresBackend::open(&dsn, &lab::with_client_cert()).expect("cert auth");
        let user: String = backend
            .client
            .query_one("SELECT current_user::text", &[])
            .unwrap()
            .get(0);
        assert_eq!(user, "hoike_cert");

        let err = connect_err(&dsn, &lab::pinned());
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
            // `HOIKE_TEST_PG_TLS_CA` runs the same tests over a TLS DSN.
            let tls = MirrorTls {
                ca: std::env::var_os("HOIKE_TEST_PG_TLS_CA").map(Into::into),
                ..MirrorTls::default()
            };
            match Store::open_postgres(&dsn, &tls) {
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
