# SQL issuance mirror: PostgreSQL and MariaDB

What has been run against real database servers, and what has not. This
records test evidence. It is not a statement that a production database
deployment is qualified.

Tracking: [czinda/hoike#25](https://github.com/czinda/hoike/issues/25).

## What runs

The CI job `sql-mirrors` runs on every change, once per row:

| PostgreSQL | MariaDB |
|---|---|
| 14 | 10.11 |
| 17 | 11.4 |

Locally on 2026-12-18 the same steps passed against PostgreSQL 14.25 and
17.12 and MariaDB 10.11.20 and 11.4.14 (official container images), on
x86-64 Linux.

Each run has three parts.

1. **Store suite, cleartext.** The five `live_*` tests per backend (round
   trip, value-diffing upsert, pagination and the changes keyset, retain and
   delete, meta) against service containers with `sslmode=disable` /
   `ssl-mode=DISABLED`.
2. **TLS lab.** `scripts/sql-mirror-tls-lab.sh` makes a throwaway CA and
   starts, per backend, a server with a certificate for `localhost`, a
   server without TLS, and a server whose certificate expired the day
   before. Five `tls_live_*` tests per backend check:

   | Case | Expected | PostgreSQL | MariaDB |
   |---|---|---|---|
   | `verify-full` / `VERIFY_IDENTITY`, right CA, right name | connects; the server reports a TLS 1.2 or 1.3 session; rows round-trip | pass | pass |
   | same server reached as `127.0.0.1` (name not in the certificate) | refused | pass | pass |
   | same, with `verify-ca` / `VERIFY_CA` | connects | pass | pass |
   | CA that did not issue the server certificate | refused, both modes | pass | pass |
   | expired server certificate | refused, both modes | pass | pass |
   | TLS requested, server has TLS off | refused, no fallback to cleartext | pass | pass |
   | user that requires a client certificate, with and without one | admitted with, refused without | pass | pass |

   "The server reports" means the test asks the server: `pg_stat_ssl` for
   PostgreSQL, the `Ssl_version` session status for MariaDB.
3. **Store suite, over TLS.** Part 1 again with `sslmode=verify-full` /
   `ssl-mode=VERIFY_IDENTITY` and the lab CA.

The DSN rules (which modes are accepted, refused, or need `mirror_tls_ca`)
are unit tests that need no server and run in every build with the mirror
features.

`HOIKE_REQUIRE_SQL_MIRRORS` and `HOIKE_REQUIRE_SQL_MIRROR_TLS` turn a
missing server or lab into a failure, and the job counts the test result
lines, so it cannot pass by skipping.

## Run it yourself

```bash
scripts/sql-mirror-tls-lab.sh up /tmp/mirror-lab
```

```bash
. /tmp/mirror-lab/env && HOIKE_REQUIRE_SQL_MIRROR_TLS=1 cargo test -p hoike-sign --features mirror-postgres,mirror-mariadb mirror::
```

```bash
scripts/sql-mirror-tls-lab.sh down /tmp/mirror-lab
```

Needs Docker and OpenSSL. `PG_IMAGE` and `MARIADB_IMAGE` choose other
server versions.

## Known limits

- **MariaDB trusts the public web roots as well as `mirror_tls_ca`.** The
  `mysql` client library adds them unconditionally. No test here shows a
  publicly issued certificate being refused, because it would not be.
  PostgreSQL trusts only `mirror_tls_ca`.
- PostgreSQL password authentication over TLS uses SCRAM with
  `tls-server-end-point` channel binding when the server offers it. The lab
  servers offer it, so the binding code ran, but no test presents a wrong
  binding to prove a mismatch is refused.
- The MariaDB client connects to the first address a host name resolves to
  and does not try the others. A name with both IPv6 and IPv4 addresses must
  be reachable on the first one.
- No certificate revocation checking (CRL or OCSP) on either connection.
- The trust anchor is a CA bundle. Pinning one leaf certificate is not
  offered.

## The signer lease

`[signer.lease]` keeps its one table in the same kind of database over the
same connection code, so it is run here too
([czinda/hoike#20](https://github.com/czinda/hoike/issues/20)). In each of the
two passes above (cleartext and verify-full) the store tests in
`mirror::lease` run against both servers: the lease rules statement by
statement, expiry by the database's clock, and six connections racing for one
lease and then for sixty epochs. A last step starts two `hoike serve`
processes on each database, stops the holder with `SIGSTOP`, and checks the
takeover, the refusal when it resumes, and a planned handover
(`hoike-cli/tests/signer_lease.rs`). `HOIKE_REQUIRE_SQL_LEASE` turns a missing
DSN into a failure. Locally on 2026-12-19 these passed against PostgreSQL
16.x and MariaDB 10.11.14 (distribution packages, x86-64 Linux), cleartext
only.

The lease depends on the database more than the mirror does: it must not lose
an acknowledged write, and its clock judges expiry. Neither is tested here —
both are properties of how the database is run (`docs/operations.md` §5).

## Not tested

- Managed database services, connection poolers (PgBouncer, ProxySQL,
  MaxScale) and clustered or replicated servers, including failover while
  the signer is connected.
- MySQL itself (Oracle's server). Only MariaDB was run.
- Servers limited to TLS 1.1 or older; rustls will not connect to them.
- RSA server certificates. The lab issues ECDSA P-256 only.
- Server versions other than the four above, and platforms other than
  x86-64 Linux.
- Throughput, large populations, and behaviour when the connection drops
  mid-sync or the server runs out of space.
- Certificate rotation on a running signer. The CA and client certificate
  are read when the store opens.
