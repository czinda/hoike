// SPDX-License-Identifier: GPL-3.0-or-later
//! The signer lease in PostgreSQL and MariaDB.
//!
//! One row per CA scope in a `signer_lease` table, in a database every
//! signer of that CA reaches. `hoike_core::lease` says what the row means;
//! this file is only how the five operations are made atomic and judged by
//! the database's clock:
//!
//! * PostgreSQL: each operation is one statement, and expiry is compared
//!   with `clock_timestamp()` — the time the row is looked at, not the time
//!   the statement started waiting for it.
//! * MariaDB: an `UPDATE` cannot return what it wrote, so each operation
//!   locks the row (`SELECT … FOR UPDATE`), decides, writes and commits.
//!   Expiry is kept as microseconds since the epoch from `SYSDATE(6)` in a
//!   session pinned to UTC, so no daylight-saving change moves it.
//!
//! The connection is the SQL mirror's: same DSN rules, same TLS gate
//! (`sslmode=verify-full` / `ssl-mode=VERIFY_IDENTITY`, cleartext only by an
//! explicit opt-out). It lives in this module for that reason; nothing here
//! touches mirror tables, and the lease database need not be the mirror's.
//!
//! A failed call drops the connection and reports
//! [`LeaseUnavailable`]; the next call connects again. Every call is bounded
//! by a timeout, because a signer waiting on the lease store is a signer
//! that is not renewing — twice: by the clients' and the server's own
//! timeouts, and by a deadline the caller keeps itself (`hard_bound`), for
//! the server that keeps none of them.

use std::sync::Arc;
#[cfg(any(test, feature = "mirror-postgres", feature = "mirror-mariadb"))]
use std::sync::Mutex;
use std::time::Duration;

use hoike_core::config::LeaseConfig;
use hoike_core::lease::LeaseStore;
#[cfg(any(test, feature = "mirror-postgres", feature = "mirror-mariadb"))]
use hoike_core::lease::LeaseUnavailable;
#[cfg(any(feature = "mirror-postgres", feature = "mirror-mariadb"))]
use hoike_core::lease::{Issued, LeaseRow};

use super::tls::{Channel, MirrorTls};

#[cfg(any(test, feature = "mirror-postgres", feature = "mirror-mariadb"))]
type Outcome<T> = std::result::Result<T, LeaseUnavailable>;

/// Trust material for the lease connection, from `[signer.lease]`.
pub fn lease_tls(config: &LeaseConfig) -> MirrorTls {
    MirrorTls {
        ca: config.tls_ca.clone(),
        client_cert: config.tls_cert.clone(),
        client_key: config.tls_key.clone(),
    }
}

/// How long one call to the store may take: well inside a renewal interval,
/// so one slow call cannot use up the lease.
pub fn call_timeout(config: &LeaseConfig) -> Duration {
    Duration::from_secs((config.ttl_secs / 6).clamp(1, 5))
}

/// Whether this build can keep a lease in `backend`.
pub fn backend_compiled(backend: &str) -> bool {
    (backend == "postgres" && cfg!(feature = "mirror-postgres"))
        || (backend == "mariadb" && cfg!(feature = "mirror-mariadb"))
}

/// The DSN named by `dsn_env`. The value never appears in an error.
fn dsn_of(config: &LeaseConfig) -> std::result::Result<String, String> {
    match std::env::var(&config.dsn_env) {
        Ok(dsn) if !dsn.trim().is_empty() => Ok(dsn),
        _ => Err(format!(
            "[signer.lease] dsn_env names {}, which is not set in the environment",
            config.dsn_env
        )),
    }
}

/// Mirror connection errors name mirror settings; say the lease's.
fn lease_wording(error: impl std::fmt::Display) -> String {
    error
        .to_string()
        .replace("mirror store", "lease store")
        .replace("mirror_tls_", "tls_")
        .replace("[ca.source]", "[signer.lease]")
}

/// What the lease connection will be, decided from the DSN without
/// connecting. For `hoike check`.
pub fn lease_channel(config: &LeaseConfig) -> std::result::Result<Channel, String> {
    if !backend_compiled(&config.backend) {
        return Err(not_compiled(&config.backend));
    }
    let dsn = dsn_of(config)?;
    super::channel_posture(&config.backend, &dsn, &lease_tls(config)).map_err(lease_wording)
}

fn not_compiled(backend: &str) -> String {
    format!(
        "[signer.lease] backend = \"{backend}\" needs a build with the mirror-{backend} \
         feature; this binary has no lease store and will not sign without one"
    )
}

/// The lease store `[signer.lease]` configures. Everything that can be
/// decided without the database is decided here — the build, the DSN, the
/// channel — and an error is a startup error: a node told to use a lease
/// does not sign without one. The database itself is first reached by the
/// first call, and its table created then; a database that is down is a
/// lease that is not held, not a node that cannot start.
pub fn open_lease_store(config: &LeaseConfig) -> std::result::Result<Arc<dyn LeaseStore>, String> {
    lease_channel(config)?;
    let dsn = dsn_of(config)?;
    let tls = lease_tls(config);
    let timeout = call_timeout(config);
    match config.backend.as_str() {
        #[cfg(feature = "mirror-postgres")]
        "postgres" => Ok(Arc::new(pg::PostgresLease::new(dsn, tls, timeout))),
        #[cfg(feature = "mirror-mariadb")]
        "mariadb" => Ok(Arc::new(my::MariadbLease::new(dsn, tls, timeout))),
        other => {
            let _ = (dsn, tls, timeout);
            Err(not_compiled(other))
        }
    }
}

#[cfg(any(feature = "mirror-postgres", feature = "mirror-mariadb"))]
fn signed(value: u64, what: &str) -> Outcome<i64> {
    i64::try_from(value).map_err(|_| LeaseUnavailable(format!("{what} {value} is out of range")))
}

#[cfg(any(feature = "mirror-postgres", feature = "mirror-mariadb"))]
fn unsigned(value: i64, what: &str) -> Outcome<u64> {
    u64::try_from(value)
        .map_err(|_| LeaseUnavailable(format!("the lease row holds a negative {what}")))
}

#[cfg(any(feature = "mirror-postgres", feature = "mirror-mariadb"))]
fn digest_of(bytes: Option<Vec<u8>>) -> Outcome<Option<[u8; 32]>> {
    match bytes {
        None => Ok(None),
        Some(bytes) => <[u8; 32]>::try_from(bytes.as_slice())
            .map(Some)
            .map_err(|_| {
                LeaseUnavailable("the lease row holds a digest that is not 32 bytes".into())
            }),
    }
}

/// One connection to the lease store, and the bound on a call to it.
#[cfg(any(test, feature = "mirror-postgres", feature = "mirror-mariadb"))]
struct Link<C> {
    conn: Arc<Mutex<Option<C>>>,
    /// See [`hard_bound`].
    bound: Duration,
}

/// How long a caller waits for one call before it stops waiting, whatever
/// the database client is doing. The clients' own timeouts (connect, the
/// server's statement timeout, the socket's) are each `timeout` and are
/// what normally ends a call; a call is at most a connect, the session
/// setup and a statement or three. This is the bound that does not depend
/// on any of them being kept — a server that accepts and acknowledges and
/// never answers keeps none.
#[cfg(any(test, feature = "mirror-postgres", feature = "mirror-mariadb"))]
fn hard_bound(timeout: Duration) -> Duration {
    timeout * 3 + Duration::from_secs(1)
}

#[cfg(any(test, feature = "mirror-postgres", feature = "mirror-mariadb"))]
impl<C: Send + 'static> Link<C> {
    #[cfg(any(feature = "mirror-postgres", feature = "mirror-mariadb"))]
    fn new(timeout: Duration) -> Self {
        Self::bounded(hard_bound(timeout))
    }

    fn bounded(bound: Duration) -> Self {
        Link {
            conn: Arc::new(Mutex::new(None)),
            bound,
        }
    }

    /// Run `call` on the connection, on a thread of its own: the database
    /// clients block, and one of them runs a runtime of its own inside,
    /// which a caller on an async runtime's thread could not enter.
    ///
    /// The caller waits no longer than the bound. Past it the call is
    /// reported as failed and its thread is left behind with the connection
    /// it was using, which is dropped when the client lets go; the next
    /// call connects again. A call abandoned before it reached the
    /// database is not made at all.
    fn with<T: Send + 'static>(
        &self,
        connect: impl FnOnce() -> Outcome<C> + Send + 'static,
        call: impl FnOnce(&mut C) -> Outcome<T> + Send + 'static,
    ) -> Outcome<T> {
        use std::sync::atomic::{AtomicBool, Ordering};
        let slot = self.conn.clone();
        let abandoned = Arc::new(AtomicBool::new(false));
        let (gave_up, answer) = (abandoned.clone(), std::sync::mpsc::channel());
        let (answer, answered) = answer;
        let spawned = std::thread::Builder::new()
            .name("hoike-lease-call".into())
            .spawn(move || {
                // The connection is taken out for the call, not held under
                // the lock: a call that never returns must not be what the
                // next one waits behind.
                let held = slot.lock().unwrap_or_else(|e| e.into_inner()).take();
                let outcome = (|| {
                    let mut conn = match held {
                        Some(conn) => conn,
                        None => connect()?,
                    };
                    if gave_up.load(Ordering::SeqCst) {
                        return Err(LeaseUnavailable("the lease store call timed out".into()));
                    }
                    let outcome = call(&mut conn);
                    if outcome.is_ok() && !gave_up.load(Ordering::SeqCst) {
                        *slot.lock().unwrap_or_else(|e| e.into_inner()) = Some(conn);
                    }
                    outcome
                })();
                let _ = answer.send(outcome);
            });
        if spawned.is_err() {
            return Err(LeaseUnavailable(
                "the lease store call could not be started".into(),
            ));
        }
        match answered.recv_timeout(self.bound) {
            Ok(outcome) => outcome,
            Err(std::sync::mpsc::RecvTimeoutError::Timeout) => {
                abandoned.store(true, Ordering::SeqCst);
                Err(LeaseUnavailable(format!(
                    "the lease store did not answer within {} s",
                    self.bound.as_secs()
                )))
            }
            Err(std::sync::mpsc::RecvTimeoutError::Disconnected) => {
                Err(LeaseUnavailable("the lease store call failed".into()))
            }
        }
    }
}

/// Make sure the lease table is there, on a new connection. `create` is the
/// `CREATE TABLE IF NOT EXISTS`; both servers check the right to create
/// before they look whether the table exists, so for an account that was
/// given that right once, to make the table, and has since only the rights
/// on the table, it fails on every connection. A table that answers `probe`
/// is all the lease needs: only when it does not is the failure to create
/// it the error.
#[cfg(any(test, feature = "mirror-postgres", feature = "mirror-mariadb"))]
fn ensure_table<C, E>(
    conn: &mut C,
    create: impl Fn(&mut C) -> std::result::Result<(), E>,
    probe: impl FnOnce(&mut C) -> std::result::Result<(), E>,
) -> std::result::Result<(), E> {
    match create(conn) {
        Ok(()) => Ok(()),
        Err(refused) => probe(conn).map_err(|_| refused),
    }
}

/// Answers on any table with the lease's columns, whatever it holds.
#[cfg(any(feature = "mirror-postgres", feature = "mirror-mariadb"))]
const PROBE: &str = "SELECT scope, holder, term, epoch, confirmed_epoch, confirmed_digest
    FROM signer_lease WHERE 1 = 0";

#[cfg(feature = "mirror-postgres")]
mod pg {
    use super::*;
    use postgres::Client;

    const SCHEMA: &str = "CREATE TABLE IF NOT EXISTS signer_lease (
        scope TEXT PRIMARY KEY,
        holder TEXT NOT NULL,
        term BIGINT NOT NULL,
        expires_at TIMESTAMPTZ NOT NULL,
        epoch BIGINT NOT NULL DEFAULT 0,
        confirmed_epoch BIGINT NOT NULL DEFAULT 0,
        confirmed_digest BYTEA
    )";

    // The WHERE clause is the whole lease rule: the holder extends, anyone
    // takes an expired lease, nobody takes a live one. No row comes back
    // when it does not hold.
    const ACQUIRE: &str = "INSERT INTO signer_lease (scope, holder, term, expires_at)
        VALUES ($1, $2, 1, clock_timestamp() + ($3::bigint * interval '1 millisecond'))
        ON CONFLICT (scope) DO UPDATE SET
            term = signer_lease.term
                 + CASE WHEN signer_lease.holder = EXCLUDED.holder THEN 0 ELSE 1 END,
            holder = EXCLUDED.holder,
            expires_at = clock_timestamp() + ($3::bigint * interval '1 millisecond')
        WHERE signer_lease.holder = EXCLUDED.holder
           OR signer_lease.expires_at <= clock_timestamp()
        RETURNING term";

    const ISSUE: &str = "UPDATE signer_lease SET epoch = GREATEST(epoch, $4) + 1
        WHERE scope = $1 AND holder = $2 AND term = $3 AND expires_at > clock_timestamp()
        RETURNING epoch, confirmed_digest";

    // The last line: an epoch already cleared is cleared again only for
    // the same bundle.
    const CONFIRM: &str = "UPDATE signer_lease SET confirmed_epoch = $4, confirmed_digest = $5
        WHERE scope = $1 AND holder = $2 AND term = $3 AND epoch = $4
          AND expires_at > clock_timestamp()
          AND (confirmed_epoch < $4 OR confirmed_digest = $5)";

    const RELEASE: &str = "UPDATE signer_lease SET expires_at = clock_timestamp()
        WHERE scope = $1 AND holder = $2 AND term = $3 AND expires_at > clock_timestamp()";

    const PEEK: &str = "SELECT holder, term, expires_at > clock_timestamp(), epoch,
        confirmed_epoch FROM signer_lease WHERE scope = $1";

    pub(super) struct PostgresLease {
        dsn: String,
        tls: MirrorTls,
        timeout: Duration,
        link: Link<Client>,
    }

    fn gone(error: postgres::Error) -> LeaseUnavailable {
        match error.as_db_error() {
            Some(db) => LeaseUnavailable(format!("postgres: {}", db.message())),
            None => LeaseUnavailable(format!("postgres: {error}")),
        }
    }

    impl PostgresLease {
        pub(super) fn new(dsn: String, tls: MirrorTls, timeout: Duration) -> Self {
            PostgresLease {
                dsn,
                tls,
                timeout,
                link: Link::new(timeout),
            }
        }

        fn connect(dsn: &str, tls: &MirrorTls, timeout: Duration) -> Outcome<Client> {
            let mut client = crate::mirror::postgres::connect(dsn, tls, |config| {
                let millis = timeout.as_millis();
                let options = format!(
                    "{} -c statement_timeout={millis} -c lock_timeout={millis}",
                    config.get_options().unwrap_or_default()
                );
                config
                    .connect_timeout(timeout)
                    .tcp_user_timeout(timeout)
                    .options(options.trim());
            })
            .map_err(|e| LeaseUnavailable(lease_wording(e)))?;
            // Two nodes starting together can both find no table and both
            // create it; PostgreSQL fails the second. It is there by then.
            ensure_table(
                &mut client,
                |client| client.batch_execute(SCHEMA),
                |client| client.batch_execute(PROBE),
            )
            .map_err(gone)?;
            Ok(client)
        }

        fn call<T: Send + 'static>(
            &self,
            call: impl FnOnce(&mut Client) -> Outcome<T> + Send + 'static,
        ) -> Outcome<T> {
            let (dsn, tls, timeout) = (self.dsn.clone(), self.tls.clone(), self.timeout);
            self.link
                .with(move || Self::connect(&dsn, &tls, timeout), call)
        }
    }

    impl LeaseStore for PostgresLease {
        fn acquire(&self, scope: &str, holder: &str, ttl: Duration) -> Outcome<Option<u64>> {
            let scope = scope.to_owned();
            let holder = holder.to_owned();
            let ttl_ms = signed(ttl.as_millis() as u64, "ttl")?;
            self.call(move |client| {
                let row = client
                    .query_opt(ACQUIRE, &[&scope, &holder, &ttl_ms])
                    .map_err(gone)?;
                row.map(|row| unsigned(row.get::<_, i64>(0), "term"))
                    .transpose()
            })
        }

        fn issue(
            &self,
            scope: &str,
            holder: &str,
            term: u64,
            floor: u64,
        ) -> Outcome<Option<Issued>> {
            let scope = scope.to_owned();
            let holder = holder.to_owned();
            let (term, floor) = (signed(term, "term")?, signed(floor, "epoch")?);
            self.call(move |client| {
                let Some(row) = client
                    .query_opt(ISSUE, &[&scope, &holder, &term, &floor])
                    .map_err(gone)?
                else {
                    return Ok(None);
                };
                Ok(Some(Issued {
                    epoch: unsigned(row.get::<_, i64>(0), "epoch")?,
                    follows: digest_of(row.get::<_, Option<Vec<u8>>>(1))?,
                }))
            })
        }

        fn confirm(
            &self,
            scope: &str,
            holder: &str,
            term: u64,
            epoch: u64,
            digest: &[u8; 32],
        ) -> Outcome<bool> {
            let scope = scope.to_owned();
            let holder = holder.to_owned();
            let digest = *digest;
            let (term, epoch) = (signed(term, "term")?, signed(epoch, "epoch")?);
            self.call(move |client| {
                let rows = client
                    .execute(
                        CONFIRM,
                        &[&scope, &holder, &term, &epoch, &digest.as_slice()],
                    )
                    .map_err(gone)?;
                Ok(rows == 1)
            })
        }

        fn release(&self, scope: &str, holder: &str, term: u64) -> Outcome<()> {
            let scope = scope.to_owned();
            let holder = holder.to_owned();
            let term = signed(term, "term")?;
            self.call(move |client| {
                client
                    .execute(RELEASE, &[&scope, &holder, &term])
                    .map_err(gone)?;
                Ok(())
            })
        }

        fn peek(&self, scope: &str) -> Outcome<Option<LeaseRow>> {
            let scope = scope.to_owned();
            self.call(move |client| {
                let Some(row) = client.query_opt(PEEK, &[&scope]).map_err(gone)? else {
                    return Ok(None);
                };
                Ok(Some(LeaseRow {
                    holder: row.get(0),
                    term: unsigned(row.get::<_, i64>(1), "term")?,
                    live: row.get(2),
                    epoch: unsigned(row.get::<_, i64>(3), "epoch")?,
                    confirmed_epoch: unsigned(row.get::<_, i64>(4), "epoch")?,
                }))
            })
        }
    }
}

#[cfg(feature = "mirror-mariadb")]
mod my {
    use super::*;
    use mysql::prelude::Queryable;
    use mysql::{Conn, TxOpts};

    // Names compare byte for byte: the default collation would make two
    // holders that differ only in case the same holder.
    const SCHEMA: &str = "CREATE TABLE IF NOT EXISTS signer_lease (
        scope VARCHAR(191) CHARACTER SET utf8mb4 COLLATE utf8mb4_bin NOT NULL PRIMARY KEY,
        holder VARCHAR(191) CHARACTER SET utf8mb4 COLLATE utf8mb4_bin NOT NULL,
        term BIGINT NOT NULL,
        expires_us BIGINT NOT NULL,
        epoch BIGINT NOT NULL DEFAULT 0,
        confirmed_epoch BIGINT NOT NULL DEFAULT 0,
        confirmed_digest VARBINARY(32) NULL
    ) ENGINE=InnoDB";

    /// The database's clock, in microseconds, at the moment the row is
    /// looked at (`SYSDATE`, not the statement's start time).
    const NOW_US: &str = "CAST(UNIX_TIMESTAMP(SYSDATE(6)) * 1000000 AS SIGNED)";

    pub(super) struct MariadbLease {
        dsn: String,
        tls: MirrorTls,
        timeout: Duration,
        link: Link<Conn>,
    }

    fn gone(error: mysql::Error) -> LeaseUnavailable {
        LeaseUnavailable(format!("mariadb: {error}"))
    }

    impl MariadbLease {
        pub(super) fn new(dsn: String, tls: MirrorTls, timeout: Duration) -> Self {
            MariadbLease {
                dsn,
                tls,
                timeout,
                link: Link::new(timeout),
            }
        }

        fn connect(dsn: &str, tls: &MirrorTls, bound: Duration) -> Outcome<Conn> {
            let timeout = Some(bound);
            let mut conn = crate::mirror::mariadb::connect(dsn, tls, |opts| {
                opts.tcp_connect_timeout(timeout)
                    .read_timeout(timeout)
                    .write_timeout(timeout)
            })
            .map_err(|e| LeaseUnavailable(lease_wording(e)))?;
            // Expiry arithmetic is in UTC whatever the server's zone is, and
            // a row lock is not waited for longer than a call may take.
            conn.query_drop(format!(
                "SET time_zone = '+00:00', innodb_lock_wait_timeout = {}",
                bound.as_secs().max(1)
            ))
            .map_err(gone)?;
            ensure_table(
                &mut conn,
                |conn| conn.query_drop(SCHEMA),
                |conn| conn.query_drop(PROBE),
            )
            .map_err(gone)?;
            Ok(conn)
        }

        fn call<T: Send + 'static>(
            &self,
            call: impl FnOnce(&mut Conn) -> Outcome<T> + Send + 'static,
        ) -> Outcome<T> {
            let (dsn, tls, timeout) = (self.dsn.clone(), self.tls.clone(), self.timeout);
            self.link
                .with(move || Self::connect(&dsn, &tls, timeout), call)
        }
    }

    impl LeaseStore for MariadbLease {
        fn acquire(&self, scope: &str, holder: &str, ttl: Duration) -> Outcome<Option<u64>> {
            let scope = scope.to_owned();
            let holder = holder.to_owned();
            let ttl_us = signed(ttl.as_micros() as u64, "ttl")?;
            self.call(move |conn| {
                let scope = scope.as_str();
                let holder = holder.as_str();
                // An expired placeholder nobody holds, so that there is
                // always a row to lock. On its own, before the transaction:
                // inside it, the shared lock a duplicate insert leaves on
                // the row would have two nodes deadlock on the way to the
                // exclusive one.
                conn.exec_drop(
                    "INSERT IGNORE INTO signer_lease (scope, holder, term, expires_us)
                     VALUES (?, '', 0, 0)",
                    (scope,),
                )
                .map_err(gone)?;
                let mut tx = conn.start_transaction(TxOpts::default()).map_err(gone)?;
                let row: Option<(String, i64, bool)> = tx
                    .exec_first(
                        format!(
                            "SELECT holder, term, expires_us > {NOW_US} FROM signer_lease
                             WHERE scope = ? FOR UPDATE"
                        ),
                        (scope,),
                    )
                    .map_err(gone)?;
                let Some((current, term, live)) = row else {
                    return Err(LeaseUnavailable("the lease row disappeared".into()));
                };
                let term = if current == holder {
                    term
                } else if live {
                    tx.rollback().map_err(gone)?;
                    return Ok(None);
                } else {
                    term + 1
                };
                tx.exec_drop(
                    format!(
                        "UPDATE signer_lease SET holder = ?, term = ?, expires_us = {NOW_US} + ?
                         WHERE scope = ?"
                    ),
                    (holder, term, ttl_us, scope),
                )
                .map_err(gone)?;
                tx.commit().map_err(gone)?;
                Ok(Some(unsigned(term, "term")?))
            })
        }

        fn issue(
            &self,
            scope: &str,
            holder: &str,
            term: u64,
            floor: u64,
        ) -> Outcome<Option<Issued>> {
            let scope = scope.to_owned();
            let holder = holder.to_owned();
            let (term, floor) = (signed(term, "term")?, signed(floor, "epoch")?);
            self.call(move |conn| {
                let scope = scope.as_str();
                let holder = holder.as_str();
                let mut tx = conn.start_transaction(TxOpts::default()).map_err(gone)?;
                let row: Option<(i64, Option<Vec<u8>>)> = tx
                    .exec_first(
                        format!(
                            "SELECT epoch, confirmed_digest FROM signer_lease
                             WHERE scope = ? AND holder = ? AND term = ?
                               AND expires_us > {NOW_US} FOR UPDATE"
                        ),
                        (scope, holder, term),
                    )
                    .map_err(gone)?;
                let Some((epoch, digest)) = row else {
                    tx.rollback().map_err(gone)?;
                    return Ok(None);
                };
                let epoch = epoch.max(floor).checked_add(1).ok_or_else(|| {
                    LeaseUnavailable("the lease row's epoch cannot go higher".into())
                })?;
                tx.exec_drop(
                    "UPDATE signer_lease SET epoch = ? WHERE scope = ?",
                    (epoch, scope),
                )
                .map_err(gone)?;
                tx.commit().map_err(gone)?;
                Ok(Some(Issued {
                    epoch: unsigned(epoch, "epoch")?,
                    follows: digest_of(digest)?,
                }))
            })
        }

        fn confirm(
            &self,
            scope: &str,
            holder: &str,
            term: u64,
            epoch: u64,
            digest: &[u8; 32],
        ) -> Outcome<bool> {
            let scope = scope.to_owned();
            let holder = holder.to_owned();
            let digest = *digest;
            let (term, epoch) = (signed(term, "term")?, signed(epoch, "epoch")?);
            self.call(move |conn| {
                let scope = scope.as_str();
                let holder = holder.as_str();
                let mut tx = conn.start_transaction(TxOpts::default()).map_err(gone)?;
                // Locked and read first: the server counts changed rows, not
                // matched ones, so the UPDATE alone cannot say it held.
                let row: Option<(i64, Option<Vec<u8>>)> = tx
                    .exec_first(
                        format!(
                            "SELECT confirmed_epoch, confirmed_digest FROM signer_lease
                             WHERE scope = ? AND holder = ? AND term = ? AND epoch = ?
                               AND expires_us > {NOW_US} FOR UPDATE"
                        ),
                        (scope, holder, term, epoch),
                    )
                    .map_err(gone)?;
                // An epoch already cleared is cleared again only for the
                // same bundle.
                let clear = match &row {
                    None => false,
                    Some((confirmed, cleared)) => {
                        *confirmed < epoch || cleared.as_deref() == Some(digest.as_slice())
                    }
                };
                if !clear {
                    tx.rollback().map_err(gone)?;
                    return Ok(false);
                }
                tx.exec_drop(
                    "UPDATE signer_lease SET confirmed_epoch = ?, confirmed_digest = ?
                     WHERE scope = ?",
                    (epoch, digest.as_slice(), scope),
                )
                .map_err(gone)?;
                tx.commit().map_err(gone)?;
                Ok(true)
            })
        }

        fn release(&self, scope: &str, holder: &str, term: u64) -> Outcome<()> {
            let scope = scope.to_owned();
            let holder = holder.to_owned();
            let term = signed(term, "term")?;
            self.call(move |conn| {
                let scope = scope.as_str();
                let holder = holder.as_str();
                conn.exec_drop(
                    format!(
                        "UPDATE signer_lease SET expires_us = {NOW_US}
                         WHERE scope = ? AND holder = ? AND term = ? AND expires_us > {NOW_US}"
                    ),
                    (scope, holder, term),
                )
                .map_err(gone)
            })
        }

        fn peek(&self, scope: &str) -> Outcome<Option<LeaseRow>> {
            let scope = scope.to_owned();
            self.call(move |conn| {
                let scope = scope.as_str();
                let row: Option<(String, i64, bool, i64, i64)> = conn
                    .exec_first(
                        format!(
                            "SELECT holder, term, expires_us > {NOW_US}, epoch, confirmed_epoch
                             FROM signer_lease WHERE scope = ?"
                        ),
                        (scope,),
                    )
                    .map_err(gone)?;
                let Some((holder, term, live, epoch, confirmed_epoch)) = row else {
                    return Ok(None);
                };
                // The placeholder `acquire` locks is not a lease.
                if holder.is_empty() {
                    return Ok(None);
                }
                Ok(Some(LeaseRow {
                    holder,
                    term: unsigned(term, "term")?,
                    live,
                    epoch: unsigned(epoch, "epoch")?,
                    confirmed_epoch: unsigned(confirmed_epoch, "epoch")?,
                }))
            })
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn config(backend: &str, dsn_env: &str) -> LeaseConfig {
        LeaseConfig {
            backend: backend.into(),
            dsn_env: dsn_env.into(),
            tls_ca: None,
            tls_cert: None,
            tls_key: None,
            ttl_secs: 60,
            margin_secs: 15,
            holder: None,
        }
    }

    #[test]
    fn a_call_is_bounded_well_inside_a_renewal_interval() {
        let mut lease = config("postgres", "X");
        for (ttl, secs) in [(15, 2), (30, 5), (60, 5), (3600, 5)] {
            lease.ttl_secs = ttl;
            let timeout = call_timeout(&lease);
            assert_eq!(timeout, Duration::from_secs(secs), "ttl {ttl}");
            assert!(timeout < Duration::from_secs(ttl) / 3, "ttl {ttl}");
        }
    }

    /// A store that takes the call and never answers costs the caller the
    /// bound and no more, and the next call is not behind it.
    #[test]
    fn a_call_the_store_never_answers_is_given_up() {
        use std::sync::atomic::{AtomicU32, Ordering};
        let link: Link<u32> = Link::bounded(Duration::from_millis(200));
        assert_eq!(hard_bound(Duration::from_secs(5)), Duration::from_secs(16));
        let connections = Arc::new(AtomicU32::new(0));
        let connect = || {
            let connections = connections.clone();
            move || Ok(connections.fetch_add(1, Ordering::SeqCst) + 1)
        };
        // An ordinary call, on the first connection, which is kept.
        assert_eq!(link.with(connect(), |conn| Ok(*conn)).unwrap(), 1);
        assert_eq!(link.with(connect(), |conn| Ok(*conn)).unwrap(), 1);

        // The store hangs: longer than any test waits.
        let (release, hung) = std::sync::mpsc::channel::<()>();
        let began = std::time::Instant::now();
        let error = link
            .with(connect(), move |_| {
                let _ = hung.recv_timeout(Duration::from_secs(30));
                Ok(())
            })
            .unwrap_err();
        assert!(error.0.contains("did not answer"), "{error}");
        assert!(
            began.elapsed() < Duration::from_secs(5),
            "{:?}",
            began.elapsed()
        );

        // The next call does not wait for it, and has a connection of its own.
        let began = std::time::Instant::now();
        assert_eq!(link.with(connect(), |conn| Ok(*conn)).unwrap(), 2);
        assert!(
            began.elapsed() < Duration::from_millis(150),
            "{:?}",
            began.elapsed()
        );

        // The hung call coming back does not put its connection in place of
        // the new one.
        drop(release);
        std::thread::sleep(Duration::from_millis(100));
        assert_eq!(link.with(connect(), |conn| Ok(*conn)).unwrap(), 2);

        // A call given up while it was still connecting is never made.
        let made = Arc::new(AtomicU32::new(0));
        let (seen, slow) = (
            made.clone(),
            Link::<u32> {
                conn: Arc::new(Mutex::new(None)),
                bound: Duration::from_millis(50),
            },
        );
        let late = slow.with(
            || {
                std::thread::sleep(Duration::from_millis(300));
                Ok(9)
            },
            move |_| {
                seen.fetch_add(1, Ordering::SeqCst);
                Ok(())
            },
        );
        assert!(late.is_err());
        std::thread::sleep(Duration::from_millis(500));
        assert_eq!(made.load(Ordering::SeqCst), 0);
    }

    /// An account that may use the table but not create one connects, as
    /// the runbook says it does; with no table, the refusal to create it is
    /// the error.
    #[test]
    fn an_account_that_cannot_create_the_table_uses_the_one_that_is_there() {
        // (may create, table exists) -> the connection's verdict.
        let connect = |may_create: bool, exists: bool| {
            let mut asked = Vec::new();
            let verdict = ensure_table(
                &mut asked,
                |asked| {
                    asked.push("create");
                    may_create.then_some(()).ok_or("permission denied")
                },
                |asked| {
                    asked.push("probe");
                    exists.then_some(()).ok_or("no such table")
                },
            );
            (verdict, asked)
        };
        assert_eq!(connect(true, false), (Ok(()), vec!["create"]));
        assert_eq!(connect(true, true), (Ok(()), vec!["create"]));
        assert_eq!(connect(false, true), (Ok(()), vec!["create", "probe"]));
        assert_eq!(
            connect(false, false),
            (Err("permission denied"), vec!["create", "probe"])
        );
    }

    #[test]
    fn a_missing_dsn_or_backend_is_a_startup_error_that_names_no_secret() {
        let lease = config("postgres", "HOIKE_TEST_LEASE_DSN_THAT_IS_NOT_SET");
        let Err(error) = open_lease_store(&lease) else {
            panic!("no DSN, no store");
        };
        if backend_compiled("postgres") {
            assert!(
                error.contains("HOIKE_TEST_LEASE_DSN_THAT_IS_NOT_SET"),
                "{error}"
            );
            assert!(error.contains("not set"), "{error}");
        } else {
            assert!(error.contains("mirror-postgres"), "{error}");
        }
        assert_eq!(lease_channel(&lease).unwrap_err(), error);
        assert!(!backend_compiled("sqlite"));
    }

    /// The lease stores to test: one per backend whose DSN is set. With
    /// `HOIKE_REQUIRE_SQL_LEASE` a missing one is a failure, not a skip.
    #[cfg(any(feature = "mirror-postgres", feature = "mirror-mariadb"))]
    fn live(backend: &str, var: &str, ttl_secs: u64) -> Option<Arc<dyn LeaseStore>> {
        if std::env::var_os(var).is_none() {
            assert!(
                std::env::var_os("HOIKE_REQUIRE_SQL_LEASE").is_none(),
                "HOIKE_REQUIRE_SQL_LEASE is set but {var} is not"
            );
            eprintln!("SKIPPED: {var} is not set; no {backend} lease store to test against");
            return None;
        }
        let mut lease = config(backend, var);
        lease.ttl_secs = ttl_secs;
        lease.tls_ca = std::env::var_os(match backend {
            "postgres" => "HOIKE_TEST_PG_TLS_CA",
            _ => "HOIKE_TEST_MY_TLS_CA",
        })
        .map(Into::into);
        let store = open_lease_store(&lease).expect("open the lease store");
        store.peek("reachable").expect("reach the lease store");
        Some(store)
    }

    /// A scope no other test or run uses.
    #[cfg(any(feature = "mirror-postgres", feature = "mirror-mariadb"))]
    fn scope(name: &str) -> String {
        format!(
            "test-{name}-{}-{:x}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        )
    }

    #[cfg(any(feature = "mirror-postgres", feature = "mirror-mariadb"))]
    fn one_holder_and_one_epoch_sequence(store: &dyn LeaseStore) {
        let scope = scope("rules");
        let ttl = Duration::from_secs(30);
        assert_eq!(store.peek(&scope).unwrap(), None);
        assert_eq!(store.issue(&scope, "a", 1, 0).unwrap(), None);

        // One holder; the holder extends; nobody else gets in.
        assert_eq!(store.acquire(&scope, "a", ttl).unwrap(), Some(1));
        assert_eq!(store.acquire(&scope, "b", ttl).unwrap(), None);
        assert_eq!(store.acquire(&scope, "a", ttl).unwrap(), Some(1));
        // Names are compared exactly.
        assert_eq!(store.acquire(&scope, "A", ttl).unwrap(), None);

        // Epochs go up by one, and above the caller's floor.
        let first = store.issue(&scope, "a", 1, 0).unwrap().unwrap();
        assert_eq!((first.epoch, first.follows), (1, None));
        assert_eq!(store.issue(&scope, "a", 1, 41).unwrap().unwrap().epoch, 42);
        assert_eq!(store.issue(&scope, "a", 1, 7).unwrap().unwrap().epoch, 43);
        assert_eq!(store.issue(&scope, "b", 1, 0).unwrap(), None);
        assert_eq!(store.issue(&scope, "a", 2, 0).unwrap(), None);

        // Only the last issued epoch can be confirmed, and only by the holder.
        let digest = [7u8; 32];
        assert!(!store.confirm(&scope, "a", 1, 42, &digest).unwrap());
        assert!(!store.confirm(&scope, "b", 1, 43, &digest).unwrap());
        assert!(store.confirm(&scope, "a", 1, 43, &digest).unwrap());
        // Asking twice is the same answer.
        assert!(store.confirm(&scope, "a", 1, 43, &digest).unwrap());
        // For the same bundle: an epoch is cleared for one.
        assert!(!store.confirm(&scope, "a", 1, 43, &[8u8; 32]).unwrap());
        let next = store.issue(&scope, "a", 1, 0).unwrap().unwrap();
        assert_eq!((next.epoch, next.follows), (44, Some(digest)));

        let row = store.peek(&scope).unwrap().unwrap();
        assert_eq!(
            (
                row.holder.as_str(),
                row.term,
                row.live,
                row.epoch,
                row.confirmed_epoch
            ),
            ("a", 1, true, 44, 43)
        );

        // Release: the next holder is a new term, and the old one is fenced
        // although it never noticed. Epochs carry on.
        store.release(&scope, "b", 1).unwrap();
        assert_eq!(store.acquire(&scope, "b", ttl).unwrap(), None);
        store.release(&scope, "a", 1).unwrap();
        assert!(!store.peek(&scope).unwrap().unwrap().live);
        assert_eq!(store.acquire(&scope, "b", ttl).unwrap(), Some(2));
        assert_eq!(store.issue(&scope, "a", 1, 0).unwrap(), None);
        assert!(!store.confirm(&scope, "a", 1, 44, &digest).unwrap());
        let taken = store.issue(&scope, "b", 2, 0).unwrap().unwrap();
        assert_eq!((taken.epoch, taken.follows), (45, Some(digest)));
    }

    #[cfg(any(feature = "mirror-postgres", feature = "mirror-mariadb"))]
    fn expiry_is_the_databases(store: &dyn LeaseStore) {
        let scope = scope("expiry");
        let ttl = Duration::from_millis(600);
        assert_eq!(store.acquire(&scope, "a", ttl).unwrap(), Some(1));
        let issued = store.issue(&scope, "a", 1, 0).unwrap().unwrap();
        assert_eq!(store.acquire(&scope, "b", ttl).unwrap(), None);
        std::thread::sleep(Duration::from_millis(900));

        // Expired and not yet taken: the old holder can do nothing with it.
        assert!(!store.peek(&scope).unwrap().unwrap().live);
        assert_eq!(store.issue(&scope, "a", 1, 0).unwrap(), None);
        assert!(
            !store
                .confirm(&scope, "a", 1, issued.epoch, &[1; 32])
                .unwrap()
        );

        // It may take it again, in the same term; or another node does, in
        // the next.
        assert_eq!(store.acquire(&scope, "a", ttl).unwrap(), Some(1));
        std::thread::sleep(Duration::from_millis(900));
        assert_eq!(store.acquire(&scope, "b", ttl).unwrap(), Some(2));
        assert_eq!(store.acquire(&scope, "a", ttl).unwrap(), None);
    }

    /// Many nodes asking at once: one holder, and no epoch handed out twice.
    #[cfg(any(feature = "mirror-postgres", feature = "mirror-mariadb"))]
    fn contention(open: impl Fn() -> Arc<dyn LeaseStore> + Sync) {
        let scope = scope("race");
        let ttl = Duration::from_secs(30);
        let won: Vec<(usize, u64)> = std::thread::scope(|threads| {
            let handles: Vec<_> = (0..6)
                .map(|n| {
                    let (scope, open) = (&scope, &open);
                    threads.spawn(move || {
                        let store = open();
                        store
                            .acquire(scope, &format!("node-{n}"), ttl)
                            .unwrap()
                            .map(|term| (n, term))
                    })
                })
                .collect();
            handles
                .into_iter()
                .filter_map(|h| h.join().unwrap())
                .collect()
        });
        assert_eq!(won.len(), 1, "one holder, found {won:?}");
        let (winner, term) = won[0];
        assert_eq!(term, 1);
        let holder = format!("node-{winner}");

        let mut epochs: Vec<u64> = std::thread::scope(|threads| {
            let handles: Vec<_> = (0..6)
                .map(|_| {
                    let (scope, open, holder) = (&scope, &open, &holder);
                    threads.spawn(move || {
                        let store = open();
                        (0..10)
                            .map(|_| store.issue(scope, holder, term, 0).unwrap().unwrap().epoch)
                            .collect::<Vec<_>>()
                    })
                })
                .collect();
            handles
                .into_iter()
                .flat_map(|h| h.join().unwrap())
                .collect()
        });
        epochs.sort_unstable();
        assert_eq!(epochs, (1..=60).collect::<Vec<u64>>());
    }

    #[cfg(feature = "mirror-postgres")]
    #[test]
    fn sql_lease_postgres_rules() {
        let Some(store) = live("postgres", "HOIKE_TEST_PG_DSN", 60) else {
            return;
        };
        one_holder_and_one_epoch_sequence(&*store);
        expiry_is_the_databases(&*store);
    }

    #[cfg(feature = "mirror-postgres")]
    #[test]
    fn sql_lease_postgres_contention() {
        if live("postgres", "HOIKE_TEST_PG_DSN", 60).is_none() {
            return;
        }
        contention(|| live("postgres", "HOIKE_TEST_PG_DSN", 60).unwrap());
    }

    #[cfg(feature = "mirror-mariadb")]
    #[test]
    fn sql_lease_mariadb_rules() {
        let Some(store) = live("mariadb", "HOIKE_TEST_MY_DSN", 60) else {
            return;
        };
        one_holder_and_one_epoch_sequence(&*store);
        expiry_is_the_databases(&*store);
    }

    #[cfg(feature = "mirror-mariadb")]
    #[test]
    fn sql_lease_mariadb_contention() {
        if live("mariadb", "HOIKE_TEST_MY_DSN", 60).is_none() {
            return;
        }
        contention(|| live("mariadb", "HOIKE_TEST_MY_DSN", 60).unwrap());
    }
}
