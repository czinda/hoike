# Q2 — the PostgreSQL and MariaDB mirror backends have no TLS connector

- **Tracking:** [czinda/hoike#25](https://github.com/czinda/hoike/issues/25)
- **Class:** not qualified / not built · **Phase:** 3.3 · **Gap:** G2 · **Size:** M (1–1.5 weeks)
- **Decision needed:** none
- **Blocks:** [C4](C4-signer-election.md) Phase B (a lease over cleartext is not acceptable)
- **Verified at:** `d7dd932`

## Progress (2026-12-18)

Built and run in CI: both connectors, the `mirror_tls_*` settings, `hoike check`
reporting, the TLS lab and its ten tests, the docs and
[`docs/qualification/sql-mirrors.md`](../qualification/sql-mirrors.md).

Differences from the plan below:

- PostgreSQL uses a connector written here over `tokio-rustls` (task 1's
  second option), with SCRAM `tls-server-end-point` channel binding.
- MariaDB: the `mysql` crate's rustls path always adds the public web roots to
  the pinned CA and cannot be told not to. The exit criterion's "pinned CA" is
  therefore met for PostgreSQL only. Closing it needs an upstream option or a
  different client.
- The plan's shared `ClientConfig` builder with the LDAP path was not done;
  the mirror has its own in `mirror/tls.rs`.
- Not done: the "TLS 1.1-only server refused" test, the NIAP gap matrix and
  security-target text, the site.

The sections below are the plan as written before the work.

## What exists

Since 2026-12-17 both backends run against live servers on every pull request
(`sql-mirrors` job: PostgreSQL 14/17, MariaDB 10.11/11.4, ten `live_*` tests,
skips are failures) — **cleartext only**.

- PostgreSQL: `PostgresBackend::open` (`mirror/postgres.rs:233-275`) accepts
  `sslmode=disable` with a warning, rejects `prefer` as ambiguous, rejects
  everything else with "the PostgreSQL TLS connector is not yet implemented",
  then `.connect(NoTls)` (`:272`).
- MariaDB: `gate_tls` (`mirror/mariadb.rs:277-313`) — same shape;
  `REQUIRED|VERIFY_CA|VERIFY_IDENTITY` hit `tls_unsupported_error` (`:251`).
- Already in `Cargo.lock`: `rustls` 0.23 (aws-lc provider), `tokio-rustls`,
  `rustls-pemfile`. Absent: any PostgreSQL TLS adapter. `deny.toml` bans
  `openssl`, `openssl-sys` and `native-tls`.

The mirror holds every serial a CA has issued and its revocation state; the
DSN carries a password. On anything but a host-local socket this needs TLS
(FTP_ITC.1), and today the only honest option is a tunnel.

## Design

**Trust model: pinned CA, hostname verified, no system roots** — the same
stance as `forward_ca` and LDAP `ca_cert`. A database for a PKI component is
an internal service with an internal CA.

```toml
[ca.X.source]
mirror_backend  = "postgres"
mirror_dsn_env  = "HOIKE_MIRROR_DSN"      # unchanged: DSNs never appear in config
mirror_tls_ca   = "/etc/hoike/db-ca.pem"  # new; required for any TLS-requesting DSN
# optional client-certificate authentication
mirror_tls_cert = "/etc/hoike/db-client.pem"
mirror_tls_key  = "/etc/hoike/db-client.key"
```

DSN semantics, both backends:

| DSN value | Behaviour |
|---|---|
| `sslmode=disable` / `ssl-mode=DISABLED` | Cleartext, loud warning (unchanged) |
| `sslmode=verify-full` / `ssl-mode=VERIFY_IDENTITY` | TLS, chain to `mirror_tls_ca`, hostname checked |
| `sslmode=verify-ca` / `VERIFY_CA` | TLS, chain checked, hostname not — accepted, warned |
| `sslmode=require` / `REQUIRED` | **Refused**: encryption without authentication is not a trusted channel. The error names `verify-full`. |
| `prefer` / `PREFERRED` / absent | Refused as today (must be explicit) |
| any `danger_accept_invalid_*` parameter | Refused |

TLS 1.2 minimum, TLS 1.3 preferred, aws-lc provider — one `ClientConfig`
builder shared with the LDAP path (`dogtag_sync.rs:209 client_config_with_ca`);
move it to a small shared module.

## Tasks

1. **PostgreSQL connector.** Evaluate `tokio-postgres-rustls` (version
   compatibility with `postgres` 0.19 / `rustls` 0.23, maintenance, licence,
   `cargo deny`). If it does not fit, implement `MakeTlsConnect` over
   `tokio-rustls` directly — about a hundred lines, and no new dependency.
   Channel binding (`tls-server-end-point`) for SCRAM: support if the chosen
   route makes it cheap; otherwise record as not supported.
2. **MariaDB connector.** The `mysql` 28 crate is built with `minimal-rust`;
   enable its rustls feature set and map `ssl-mode` to `SslOpts` with the
   pinned root. Confirm the feature combination keeps OpenSSL/native-tls out
   (`cargo deny check bans`) and that the provider is aws-lc.
3. **Config and validation.** New keys; `hoike check` reports the mirror
   channel posture in its trusted-channels section
   (`hoike-cli/src/main.rs:1599+`): backend, TLS mode, pinned CA, client auth.
4. **CI.** Extend `sql-mirrors`: start each server with TLS enabled and a
   test CA generated in the job (a custom image layer or mounted config);
   run the ten live tests over `verify-full`; add negative tests — wrong CA,
   wrong hostname, expired server certificate, server with TLS off,
   `require` refused, TLS 1.1-only server refused. Keep one cleartext leg so
   the opt-out stays tested. Add a client-certificate leg.
5. **Docs.** Config reference, runbook, README limitation `:803-807`,
   `CLAUDE.md` "SQL mirror TLS connectors" entries, NIAP gap matrix §2, the
   security-target text.
6. **Qualification record.** `docs/qualification/sql-mirrors.md`: versions,
   modes, and the managed-service caveats (cloud providers' CA bundles and
   hostnames) that were *not* tested.

## Exit criterion

A TLS-requesting DSN connects with a pinned CA on both backends in CI, every
negative case fails closed, and the "TLS-requesting DSN values fail" limitation
is deleted from the README, `CLAUDE.md` and the site.
