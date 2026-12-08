# SQL Issuance Mirror — Design

Date: 2026-12-08
Status: Draft for approval
Scope: B1 + B2 from the December 2026 program review extraction
("Ted's thing": a database-backed serial-number query path that does not load
the CA directory). C1 (bundle pull-on-announce) is a separate project and is
explicitly out of scope here.

## Intent and why

Ted's tooling needs to list issued serial numbers to build pre-signed proof
sets. Querying the production CA directories directly is too slow at 20M
certificates and risks impacting directory users. The room was told the design
"could use a secondary database"; today no such thing exists — the signer
full-polls the 389 DS repository every batch interval because 389 DS does not
implement RFC 4533 (`dogtag_sync.rs` falls back to `do_full_poll`).

This design closes both gaps with one replication path: a SQL-backed issuance
mirror that is the signer's own source of truth, plus a read-only,
authenticated query API for external tooling. One copy of truth, one auth
story, and the authoritative-completeness proof survives end-to-end because
the mirror *is* the checkpoint.

## Goals

1. **Bounded directory impact.** After an initial bootstrap, steady-state
   directory reads are incremental (changelog or `modifyTimestamp` search),
   not full enumerations. The directory is never written.
2. **Query service for tooling.** External tools can enumerate issued serials
   (status, timestamps), do point lookups, and fetch deltas since a cursor —
   through an authenticated HTTP API on the signer, never raw SQL
   credentials.
3. **Single copy of truth.** The SQL store replaces the dogtag-sync file
   checkpoint. `DogtagSyncSource` reads and writes it; the signer generates
   bundles from it; the query API reads it. No second replica to drift.
4. **Completeness proof survives.** The mirror carries the source's
   completeness semantics. Delete visibility is a *documented property of the
   configured feed*, not an implicit assumption.
5. **Portable schema.** SQLite is the default backend (zero-ops, embedded);
   PostgreSQL and MariaDB are selectable behind feature flags with the same
   schema and behavior.

## Non-goals

- C1 bundle pull-on-announce (separate project).
- Changing the CRL ingest path. CRL sources keep their existing
  file/checkpoint behavior and stay `partial`.
- General SQL access for tools. No database credentials leave the signer.
- A write path of any kind against the CA directory.
- Multi-signer shared databases. One writer per state directory (existing
  invariant); each signer node owns its mirror.

## Anti-goals

- **A second copy of truth.** If the query API and the signer can disagree
   about issuance state, the design has failed. The mirror is the checkpoint.
- **Silent completeness drift.** If the configured change feed cannot see
   deletions, the bundle must not keep claiming `authoritative-complete`
   without a bound on how stale the delete view can be.
- **Breaking the existing fallback.** Environments where the changelog is
   unavailable must keep working, including the current full-poll behavior.

## Constraints

- Crates: `hoike-sign`, `hoike-server` (GPL-3.0+); Rust floor 1.85, dev
  toolchain 1.97; AWS-LC is the default crypto provider line.
- The signer is a single process with one writer per state directory; the
  mirror lives under `storage.state_db` alongside the existing state store.
- The query API rides the existing admin listener and RBAC
  (`OperatorRole`: Viewer < Operator < Administrator) — no new listener, no
  new auth mechanism.
- The room's stated backend set is "SQLite default, Postgres and MariaDB
  options" — the schema and behavior must be identical across backends.
- Any new network-facing read surface is in scope for CCSS scrutiny (G1);
   read-only + RBAC + audit logging from day one.

## Approaches considered

1. **Mirror inside hoike (chosen).** SQL store as the signer's source of
   truth; query API on the signer's admin surface. One replication path, one
   auth story, completeness proof survives end-to-end. Cost: hoike's
   accreditation surface grows; SQL drivers enter the workspace.
2. **Standalone mirror service.** Separate binary replicating directory →
   SQL, serving queries; signer consumes it as a source. Cleaner isolation
   for CCSS, but two services, two configs, and a cross-service
   consistency/proof problem. Operationally heavier for the field team.
3. **Query the ahu bundle directly.** Zero new infrastructure, but
   snapshot-shaped: no delta queries, poor enumeration ergonomics, does not
   feed RCBS-era tooling, and does not fix B1 (generation still full-polls).

Rejected 2 for operational weight and the drift risk of a second service
between truth and signer; rejected 3 because it solves neither B1 nor the
room's stated "database-backed query" need.

## The design

### 1. Store layout and schema

New module `hoike-sign/src/mirror/` with a small storage trait and one
implementation per backend:

- `mirror::Store` — open/migrate, upsert records, apply deletes, read
  (streaming, ordered by serial), cursor bookkeeping.
- Backends: `rusqlite` (bundled SQLite, default feature) and, behind
  `postgres` / `mariadb` features, the corresponding clients. One schema:

```sql
CREATE TABLE mirror_records (
    ca_binding   TEXT    NOT NULL,          -- existing source/CA binding string
    serial       BLOB    NOT NULL,          -- big-endian serial bytes (no leading zeros)
    entry_uuid   TEXT,                      -- directory entryUUID when known
    status       TEXT    NOT NULL,          -- 'good' | 'revoked' | 'excluded'
    revoked_on   INTEGER,                   -- unix seconds
    rev_reason   INTEGER,                   -- CRL reason code
    not_after    INTEGER,                   -- unix seconds, NULL = un-prunable
    changed_at   INTEGER NOT NULL,          -- unix seconds, when the row's VALUES last
                                            -- changed at the source (value-diffing upserts;
                                            -- not "when we last saw it")
    PRIMARY KEY (ca_binding, serial)
);
CREATE TABLE mirror_meta (
    ca_binding   TEXT PRIMARY KEY,
    feed_kind    TEXT    NOT NULL,          -- 'changelog' | 'timestamp' | 'syncrepl' | 'fullpoll'
    cursor       TEXT,                      -- changenumber / modifyTimestamp / opaque cookie / NULL
    complete     INTEGER NOT NULL,          -- 0/1: full snapshot proven
    last_sync    INTEGER NOT NULL,
    record_count INTEGER NOT NULL           -- reconciliation cross-check
);
```

One database file/connection per signer (all CA scopes keyed by
`ca_binding`), stored under `storage.state_db/mirror/`. The existing
`Checkpoint` struct maps row-for-row onto this; `save_checkpoint` /
`load_checkpoint` are replaced by transactional store writes.

### 2. Change feed (B1)

Refresh strategy per sync, configured per CA:

1. **Retro changelog** (`feed = "changelog"`): read `cn=changelog` entries
   with `changenumber > cursor`, filtered to `targetdn` under the CA's
   `base_dn`. Applies adds/modifies/deletes incrementally. This is the only
   incremental feed that sees deletions. Requires the retro changelog
   plugin on the 389 DS instance.
2. **Timestamp incremental** (`feed = "timestamp"`): search
   `(modifyTimestamp>=<cursor>)` under `base_dn`, also requesting
   `modifyTimestamp` per entry to stamp `changed_at`. Cheap and universally
   available, but **cannot see deletes**.
3. **RFC 4533 syncrepl** (`feed = "syncrepl"`): today's primary code path,
   retained unchanged. The module is directory-generic and works against
   RFC 4533-capable directories; deleting it would be a functional
   regression with no config escape hatch. The cursor for this feed is an
   opaque cookie. Delete visibility follows RFC 4533 present/delete
   semantics, as today.
4. **Full poll** (`feed = "fullpoll"`, and the automatic fallback when the
   configured feed fails): today's `do_full_poll` behavior, reconciled
   against the store (upserts + deletes of rows absent from the result).

**Feed integrity rules (apply to every incremental feed):**

- **Gap detection.** A successful read that starts *after* our cursor is a
  gap, not a success. For the changelog feed, if the oldest returned
  changenumber is greater than `cursor + 1`, or the result is empty but the
  directory's minimum retained changenumber exceeds our cursor, the feed is
  treated as failed and a full-poll reconciliation runs before any
  incremental state is trusted. Changelog trimming after signer downtime
  must never silently skip changes.
- **Fallback.** Any feed failure (protocol error, unavailable control,
  detected gap) falls back to a full-poll reconciliation for that sync.

**Delete visibility and completeness.** The completeness claim becomes
feed-dependent:

- `changelog`, `syncrepl`, or `fullpoll`: deletes are visible;
  `authoritative-complete` retains its current meaning.
- `timestamp`: deletes are invisible between reconciliations. A `timestamp`
  CA may still be configured `authoritative-complete` only if
  `reconcile_secs` is set. **No manifest format change:** a generation
  whose delete view is older than `reconcile_secs` is downgraded to the
  existing `partial` completeness value, loudly (audit event + metric +
  admin status field). The reconciliation bound is visible through config,
  metrics, and the admin API — never by extending the CBOR manifest, so
  mixed fleets need no format-version rollout.

Bootstrap: first sync is always a full poll, exactly as today (cursor-less ⇒
clear + `complete = false` until proven). Migration from the existing JSON
checkpoint: if a checkpoint file exists for a binding and the mirror table
is empty, import its rows and meta in one transaction. The imported
`complete` flag was honestly earned by the last full poll and is preserved.
But production checkpoints were produced by the full-poll fallback and
carry **no changenumber cursor** — so for a CA configured `feed =
"changelog"`, the first post-migration sync performs one full-poll
reconciliation to establish the cursor and close the delete gap between the
imported snapshot and the changelog start. This is not a re-bootstrap (rows
persist, no state loss, and it is still a strict improvement over
polling-every-batch), but it means the upgrade path re-reads the directory
once, and the upgrade test matrix covers it.

### 3. Sync model and snapshot generation from the store

**`snapshot()` remains the sync trigger** — lazy, exactly as today. It is
called from the batch loop, the on-demand admin sign endpoint, and the
urgent-revocation detector's off-cycle wakes; all three remain sync
opportunities so urgent-revocation latency does not regress to
`batch_interval`. Each sync runs: feed refresh (or fallback) →
`reconcile_secs` check → store read. The existing per-source mutex
serializes refreshes; the blocked-thread sync pattern is kept.

`DogtagSyncSource::snapshot()` streams `mirror_records` ordered by serial
(excluded rows filtered in SQL), building `StatusSnapshot` without holding
the full population in memory twice. `is_authoritative_complete()` reads
`mirror_meta.complete` plus the feed/delete-visibility rule above. The
signer loop (`orchestrate.rs::sign_ca_scope`) is otherwise unchanged.

**`changed_at` semantics.** `changed_at` is the time the row's *values*
changed at the source, not the time we last saw the row. Full-poll and
reconciliation upserts are value-diffing: a row is written only when a
stored column actually differs, so reconciliation does not rewrite 20M rows
per poll and `/changes` remains a meaningful contract for fullpoll-backed
deployments. ("Confirmed-at" freshness is carried separately in
`mirror_meta.last_sync`.)

### 4. Query API (B2)

Read-only routes on the existing authenticated admin surface, minimum role
`Viewer`:

- `GET /api/admin/serials?ca=<label>` — paginated enumeration
  (`?cursor=&limit=`, default 10 000, ordered by serial) with status,
  `revoked_on`, `rev_reason`, `not_after`, `changed_at`.
- `GET /api/admin/serials/<serial-hex>?ca=<label>` — point lookup (issued?
  status?). This is the "query for unknown records" primitive.
- `GET /api/admin/serials/changes?ca=<label>&since=<cursor>` — delta since a
  `changed_at` cursor, for tools that rebuild proof sets incrementally.

Serials are hex-encoded. Responses are JSON; every request is audit-logged
on the `audit` target and counted in the existing metrics facade
(`hoike_serials_query_total{ca,kind}`). `since` cursors that predate
available history (after a reconciliation that rewrote rows) return the
full set with a fresh cursor rather than a silently wrong delta.

**CA-label contract (external; Ted's tooling codes against this):**

- Unknown CA label → `404` with `{"detail": "unknown CA label"}`.
- Known CA label whose source has no mirror (CRL-backed scopes — they hold
  no issued-serial population at all) → `404` with
  `{"detail": "CA scope has no issuance mirror"}`. Distinct detail body,
  same status code, so tooling can distinguish the two cases without a
  new status code.
- Enumeration and `/changes` filter `excluded` rows, matching snapshot and
  bundle semantics (proof-set builders get the servable population). Point
  lookups *do* return excluded rows, with `status: "excluded"` — the
  diagnostic truth about an INVALID/EXPIRED serial is useful and the
  point-lookup caller asked about exactly that serial.

### 5. Configuration

Per-CA, extending the dogtag-sync source block:

```toml
[ca.test.source]
type = "dogtag-sync"
feed = "changelog"          # changelog | timestamp | syncrepl | fullpoll
                            # (default: changelog; syncrepl preserves today's
                            # primary path for RFC 4533-capable directories)
reconcile_secs = 86400      # full-poll reconciliation interval (changelog and
                            # syncrepl feeds keep this as a backstop; the
                            # timestamp feed requires it for
                            # authoritative-complete)
mirror_backend = "sqlite"   # sqlite | postgres | mariadb (feature-gated)

# Postgres/MariaDB only. The DSN lives in an environment variable, never in
# the config file — same indirection pattern as bind_password_env. SQLite
# needs no DSN; the database lives under storage.state_db/mirror/.
# mirror_dsn_env = "HOIKE_MIRROR_DSN"
```

`hoike check` validates the combination (feed availability is a runtime
concern, but `timestamp` + `authoritative-complete` + no `reconcile_secs`
is a startup error, matching the existing "configure partial" failure
style), and that non-sqlite backends are only selected in builds compiled
with the matching feature.

## What's left to the builder

- Concrete crate choices for the Postgres/MariaDB clients and their feature
  wiring (keep them out of the default build).
- `rusqlite` bundled-vs-system SQLite decision (default: bundled, for the
  same "works everywhere" reason as AWS-LC).
- Pagination mechanics (keyset on serial is the expected shape).
- Changelog entry parsing specifics against real 389 DS retro changelog
  output (attribute names for adds vs modifies vs deletes).
- Test strategy for a 20M-row mirror (generation of synthetic populations;
  SQLite query-planner sanity at that size; streaming snapshot memory
  ceiling).

## Decisions settled during the builder check

Recorded so reviewers can veto them explicitly rather than discover them
in review:

1. **Migration does one full-poll reconciliation** for `changelog`-feed CAs
   (imported checkpoints carry no changenumber; the gap must be closed).
   Not a re-bootstrap; covered in the upgrade test matrix.
2. **`snapshot()` stays the sync trigger** — urgent-revocation wakes keep
   triggering syncs; no separate scheduler.
3. **Value-diffing upserts** define `changed_at` as source-value change
   time, keeping `/changes` meaningful for fullpoll deployments and
   bounding write amplification.
4. **The RFC 4533 syncrepl path is retained** as a fourth feed rather than
   deleted; its cursor is an opaque cookie.
5. **Changelog trimming is detected as a gap** (first returned changenumber
   > cursor + 1) and forces a full-poll reconciliation — never a silent
   skip.
6. **`mirror_dsn_env`** follows the codebase's `*_env` secret-indirection
   pattern for the non-sqlite backends.
7. **CRL-backed labels 404** with a distinct detail body on the query API;
   enumeration filters `excluded` rows while point lookups expose them.
8. **No CBOR manifest change** for the reconciliation bound — failed bounds
   downgrade to the existing `partial` value and surface via audit,
   metrics, and the admin API.

## Environmental dependency to qualify early

Whether the target 389 DS instances have the retro changelog plugin enabled
determines the default feed in practice. Qualify against the lab directory
before committing to `changelog` as the documented default; if unavailable,
document `timestamp` + mandatory reconciliation as the deployment profile
and the delete-visibility bound that comes with it.
