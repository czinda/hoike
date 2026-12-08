# SQL Issuance Mirror Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Replace the dogtag-sync file checkpoint with a SQL issuance mirror (SQLite default, Postgres/MariaDB feature-gated) that is the signer's source of truth, add incremental change feeds, and expose a read-only authenticated serial-number query API for external proof-set tooling.

**Architecture:** The mirror store lives in `hoike-sign/src/mirror/` behind a `Backend` trait with one implementation per database. `DogtagSyncSource` reads and writes the store instead of a JSON checkpoint; feeds (changelog, timestamp, syncrepl, fullpoll) populate it. `hoike-server` serves `GET /api/admin/serials*` routes from the same store handles held by `SignerContext` — one copy of truth.

**Tech Stack:** Rust (workspace, floor 1.85), `rusqlite` (bundled, non-optional), `postgres` and `mysql` crates behind features, `ldap3` (existing), axum admin surface (existing).

**Spec:** `docs/superpowers/specs/2026-12-08-sql-issuance-mirror-design.md`

## Global Constraints

- License: changes to `hoike-sign`/`hoike-server` are GPL-3.0-or-later.
- OCSP types stay on `der` 0.7; the mirror deals only in source rows and must not encode/decode x509-ocsp types.
- Secrets never appear in config files: DSNs resolve via `mirror_dsn_env` (pattern: `bind_password_env`).
- New config fields are additive with serde defaults; unknown fields must keep failing (`deny_unknown_fields` stays).
- One writer per state directory: the mirror is signer-local, one SQLite file per CA label under `storage.state_db/mirror/`.
- Every new admin read is RBAC-gated (minimum `Viewer`) and audit-logged on the `audit` tracing target.
- Postgres/MariaDB deps must not enter the default or `dogtag-sync` builds; `cargo build --workspace` stays green without them.
- Every commit message ends with the trailer `Assisted-by: Codex (Codex.ai/code)`.
- Full gate before any task is considered done: `cargo test --workspace --features tls,metrics,pkcs11,dogtag-sync` passes.

## Review Focus

Input classes the spec implies but task tests must pin explicitly:

1. **Changelog trimmed past the cursor after signer downtime** — a successful read that starts after our cursor is a gap, not a success; must force a full-poll reconciliation, never silently skip. Test: Task 5 `gap_detection_forces_reconciliation` and `trimmed_history_detected_on_empty_delta`.
2. **Timestamp feed misses its reconcile bound while configured `authoritative-complete`** — the generation downgrades to `partial` loudly (audit + flag), never silently claims completeness. Test: Task 4 `stale_reconcile_downgrades_to_partial`.
3. **Value-identical reconciliation** must not bump `changed_at` (or `/changes` returns the world and rows churn). Test: Task 1 `value_identical_upsert_bumps_nothing`.
4. **Migration with a changelog feed must not skip deletes** in the gap between the imported snapshot and the changelog start — cursor is established *before* the reconciliation poll. Test: Task 5 `migration_closes_delete_gap_via_reconciliation`.
5. **Query API label/node contract** — unknown label, CRL-backed label, edge node (no signer), bad hex, out-of-range limit each return their pinned status/detail. Test: Task 8 `serials_api_label_and_error_contracts`.

---

### Task 1: Mirror store core (SQLite)

**Files:**
- Create: `crates/hoike-sign/src/mirror/mod.rs`
- Create: `crates/hoike-sign/src/mirror/sqlite.rs`
- Modify: `crates/hoike-sign/src/lib.rs` (add `pub mod mirror;`)
- Modify: `crates/hoike-sign/Cargo.toml` (add non-optional `rusqlite = { version = "0.32", features = ["bundled"] }`)

**Interfaces:**
- Consumes: nothing new.
- Produces (all later tasks use these exact names):

```rust
// mirror/mod.rs
pub enum MirrorStatus { Good, Revoked { revoked_on: u64, rev_reason: Option<u32> }, Excluded }
pub struct MirrorRow {
    pub serial: Vec<u8>,           // big-endian, no leading zeros (same form as StoredRecord.serial)
    pub entry_uuid: Option<String>,
    pub status: MirrorStatus,
    pub not_after: Option<u64>,
    pub changed_at: u64,           // unix secs; source-value change time, stamped only on real change
}
pub struct MirrorMeta {
    pub feed_kind: String,         // "changelog"|"timestamp"|"syncrepl"|"fullpoll"
    pub cursor: Option<String>,
    pub complete: bool,
    pub last_sync: u64,            // unix secs
    pub last_full_poll: Option<u64>, // unix secs — drives the reconcile-bound check
    pub record_count: u64,
}
pub struct Store { /* Mutex<Box<dyn Backend>> */ }
impl Store {
    pub fn open_sqlite(path: &Path) -> Result<Store>;
    pub fn upsert_rows(&self, binding: &str, rows: &[MirrorRow]) -> Result<u64>; // returns rows actually changed
    pub fn delete_by_uuid(&self, binding: &str, uuids: &[&str]) -> Result<u64>;
    pub fn delete_by_serial(&self, binding: &str, serials: &[&[u8]]) -> Result<u64>;
    pub fn replace_population(&self, binding: &str, rows: &[MirrorRow]) -> Result<()>; // one transaction: upsert + delete absent
    pub fn retain_uuids(&self, binding: &str, present: &BTreeSet<String>) -> Result<()>; // syncrepl refreshPresent pruning
    pub fn snapshot_rows(&self, binding: &str) -> Result<Vec<MirrorRow>>; // ordered by serial, excluded filtered
    pub fn page_servable(&self, binding: &str, after_serial: Option<&[u8]>, limit: u32)
        -> Result<(Vec<MirrorRow>, Option<Vec<u8>>)>; // keyset on serial; excluded filtered
    pub fn point_lookup(&self, binding: &str, serial: &[u8]) -> Result<Option<MirrorRow>>; // includes excluded
    pub fn page_changes(&self, binding: &str, after: Option<(u64, &[u8])>, limit: u32)
        -> Result<(Vec<MirrorRow>, Option<(u64, Vec<u8>)>)>; // keyset on (changed_at, serial); excluded filtered
    pub fn get_meta(&self, binding: &str) -> Result<Option<MirrorMeta>>;
    pub fn set_meta(&self, binding: &str, meta: &MirrorMeta) -> Result<()>;
}
```

Schema exactly as the spec's §1 plus `last_full_poll INTEGER` in `mirror_meta` (drives the reconcile bound). SQLite connection setup: `PRAGMA journal_mode=WAL; PRAGMA synchronous=NORMAL;`.

- [ ] **Step 1: Write failing tests in `mirror/mod.rs` (`mod tests`, `tempfile`)**

Test names and pinned assertions:

- `roundtrip_upsert_and_point_lookup` — upsert two rows (one `Good`, one `Revoked{revoked_on: 100, rev_reason: Some(1)}`); `point_lookup` returns each with the same status; `point_lookup` on absent serial returns `None`.
- `value_identical_upsert_bumps_nothing` — upsert a row, capture `changed_at`, upsert the identical row with a *later* `changed_at` input; the stored `changed_at` is unchanged and the return count is 0.
- `changed_value_upsert_stamps_changed_at` — upsert with `status: Good`, then `Revoked{..}`; stored `changed_at` equals the second input's value; return count is 1.
- `replace_population_deletes_absent` — seed 3 rows, `replace_population` with 2 (one changed); the absent serial's `point_lookup` is `None`, the changed row is updated, the identical row's `changed_at` is untouched.
- `retain_uuids_prunes` — seed rows with uuids A, B; `retain_uuids({A})`; only A remains.
- `pagination_keyset` — seed 5 serials (0x01..0x05); `page_servable(limit 2)` returns 2 rows + cursor 0x02; second call with that cursor returns rows 0x03, 0x04 + cursor; third call returns 0x05, cursor `None`.
- `changes_keyset_and_excluded_filtering` — seed rows with distinct `changed_at` and one `Excluded`; `page_changes` orders by `(changed_at, serial)`, excludes the `Excluded` row, and `point_lookup` on the excluded serial *does* return it with `MirrorStatus::Excluded`.
- `meta_roundtrip` — `set_meta` then `get_meta` returns identical fields, including `cursor: Some("opaque")` and `last_full_poll: Some(7)`.

- [ ] **Step 2: Run tests to verify they fail**

Run: `cargo test -p hoike-sign mirror`
Expected: compile error (`unresolved module mirror` or missing methods).

- [ ] **Step 3: Implement `mirror/mod.rs` (types, `Store`, `Backend` trait) and `mirror/sqlite.rs`**

`mod.rs` holds the public types, `Store` (locking wrapper), and a private `trait Backend: Send` mirroring the `Store` methods without `&self`-level locking. `sqlite.rs` implements `Backend` on a `rusqlite::Connection`. Value-diffing upsert uses `INSERT ... ON CONFLICT (ca_binding, serial) DO UPDATE ... WHERE` with a column-comparison predicate, so identical rows are not written. Serials are stored as `BLOB` and compared as bytes; ordering in SQL is `ORDER BY serial` (BLOB comparison is lexicographic — same order as the in-memory `BTreeMap<Vec<u8>, _>` today).

- [ ] **Step 4: Run tests to verify they pass**

Run: `cargo test -p hoike-sign mirror`
Expected: PASS (8 tests).

- [ ] **Step 5: Commit**

```bash
git add crates/hoike-sign/src/mirror crates/hoike-sign/src/lib.rs crates/hoike-sign/Cargo.toml Cargo.lock
git commit -m "feat(sign): SQL issuance mirror store with SQLite backend

Assisted-by: Codex (Codex.ai/code)"
```

---

### Task 2: Configuration surface

**Files:**
- Modify: `crates/hoike-core/src/config.rs` (`SourceConfig::DogtagSync` variant + validation)
- Test: `crates/hoike-core/tests/config_validation.rs`

**Interfaces:**
- Consumes: nothing new.
- Produces: `SourceConfig::DogtagSync` gains fields `feed: Option<String>`, `reconcile_secs: Option<u64>`, `mirror_backend: Option<String>`, `mirror_dsn_env: Option<String>` (all `#[serde(default)]`). Defaults resolved by consumers: feed `"changelog"`, backend `"sqlite"`.

- [ ] **Step 1: Write failing tests in `config_validation.rs`**

- `dogtag_feed_rejects_unknown_values` — `feed = "changel0g"` fails validation with an error naming the valid set `changelog|timestamp|syncrepl|fullpoll`.
- `dogtag_mirror_backend_rejects_unknown_values` — `mirror_backend = "oracle"` fails naming `sqlite|postgres|mariadb`.
- `timestamp_feed_requires_reconcile_secs_for_authoritative_complete` — CA with `completeness = "authoritative-complete"`, `feed = "timestamp"`, no `reconcile_secs` fails with an error mentioning both `reconcile_secs` and `partial`.
- `non_sqlite_backend_requires_dsn_env` — `mirror_backend = "postgres"` without `mirror_dsn_env` fails; with `mirror_dsn_env = "HOIKE_MIRROR_DSN"` it passes.
- `feed_and_backend_defaults_accepted` — a minimal valid dogtag-sync source (no new fields) still validates.

- [ ] **Step 2: Run to verify failure**

Run: `cargo test -p hoike-core --test config_validation`
Expected: FAIL (fields don't exist).

- [ ] **Step 3: Implement fields + validation**

Add the four fields to the enum variant; extend the config validation pass (same function that validates existing source constraints) with the four rules above. Validation must not know about build features — feature availability is enforced at store construction (Task 6/7).

- [ ] **Step 4: Run to verify pass**

Run: `cargo test -p hoike-core`
Expected: PASS.

- [ ] **Step 5: Commit**

```bash
git add crates/hoike-core
git commit -m "feat(core): dogtag-sync feed and mirror backend configuration

Assisted-by: Codex (Codex.ai/code)"
```

---

### Task 3: DogtagSyncSource on the store (syncrepl + fullpoll preserved, legacy migration)

**Files:**
- Modify: `crates/hoike-sign/src/dogtag_sync.rs`
- Modify: `crates/hoike-sign/src/orchestrate.rs` (`create_persistent_sources`, `PersistentSources`)
- Modify: `crates/hoike-sign/src/lib.rs` (exports if needed)

**Interfaces:**
- Consumes: `mirror::{Store, MirrorRow, MirrorStatus, MirrorMeta}` (Task 1); new config fields (Task 2).
- Produces:

```rust
// orchestrate.rs
pub struct PersistentSources {
    // existing map unchanged in behavior
    pub fn mirrors(&self) -> &HashMap<String, Arc<mirror::Store>>; // per CA label
}
// dogtag_sync.rs
pub struct DogtagSyncConfig {
    // existing fields unchanged, plus:
    pub feed: FeedKind,                  // Changelog | Timestamp | Syncrepl | Fullpoll
    pub reconcile_secs: Option<u64>,
    pub mirror_backend: String,          // "sqlite"|"postgres"|"mariadb"
    pub mirror_dsn: Option<String>,      // resolved from mirror_dsn_env by orchestrate
    // cookie_path remains: legacy JSON discovery for migration only
}
```

`FeedKind` defaults to `Changelog` when config omits `feed`. This task wires only `Syncrepl` and `Fullpoll` dispatch; `Changelog`/`Timestamp` arms exist but return `SignError::Config("feed not yet implemented")` until Tasks 4–5 (removed there).

- [ ] **Step 1: Write failing tests (extend `mod tests` in `dogtag_sync.rs`)**

- `legacy_checkpoint_imports_into_empty_store` — write a legacy JSON checkpoint via the old `save_checkpoint` format (keep that function as `load_legacy_checkpoint` reader), open a `Store`, run the migration helper; `snapshot_rows` returns the imported servable rows and `get_meta().complete` matches the imported flag.
- `migration_is_noop_when_store_nonempty` — seed the store, run migration with a legacy file present; rows are unchanged (import does not clobber).
- `full_poll_replaces_population` — call the store-backed `do_full_poll` apply path with a fake result set (factor the "apply search results" out of LDAP so it takes `Vec<StoredRecord>`); absent serials are deleted, changed rows updated.
- `syncrepl_present_pruning_via_store` — drive `Checkpoint::apply_entry`-equivalent logic against the store: `retain_uuids` after a refreshPresent batch leaves only present uuids.
- `snapshot_reads_from_store_not_memory` — after seeding the store directly, `DogtagSyncSource::snapshot` reflects store contents (no in-memory `records` field remains).

Adapt the existing tests in `mod tests` (checkpoint save/load tests become migration tests; `excluded` tests keep passing through the store).

- [ ] **Step 2: Run to verify failure**

Run: `cargo test -p hoike-sign --features dogtag-sync`
Expected: FAIL.

- [ ] **Step 3: Implement**

- Delete the `records: BTreeMap` field from the source state; `DogtagSyncSource` holds `store: Arc<Store>` opened once per binding (sqlite at `storage.state_db/mirror/<label>.sqlite3`, derived in `create_persistent_sources`; non-sqlite backends construct per Task 6/7 and error `mirror_backend '{x}' requires --features mirror-{x}` when the feature is off).
- `refresh(ca)`: on first call for a binding — if `get_meta(binding)` is `None` and the legacy JSON (`cookie_path.{binding}.json`) exists, `import_legacy_checkpoint`, then proceed. Sync runs on the spawned thread as today; syncrepl (`do_sync`) and full poll (`do_full_poll`) apply through `Store` (`upsert_rows` / `delete_by_uuid` / `retain_uuids` / `replace_population`) and finish with `set_meta` (`feed_kind`, `cursor`, `complete`, `last_sync`, `record_count`, `last_full_poll` set by the full-poll path).
- `snapshot(ca)` calls `refresh` then `store.snapshot_rows(binding)` → `StatusSnapshot` (excluded filtered; `not_after` map from rows; `next_update` rule unchanged).
- `is_authoritative_complete()` reads `get_meta().complete` (bool, unchanged semantics this task).
- `create_persistent_sources` builds the config (resolving `mirror_dsn_env` via `std::env::var`, erroring on a set-but-missing variable, same message style as `resolve_ldap_password`) and registers each mirror in `PersistentSources` keyed by CA label.

- [ ] **Step 4: Run to verify pass**

Run: `cargo test -p hoike-sign --features dogtag-sync && cargo test --workspace --features tls,metrics,pkcs11,dogtag-sync`
Expected: PASS (existing dogtag-sync integration tests keep passing).

- [ ] **Step 5: Commit**

```bash
git add crates/hoike-sign
git commit -m "feat(sign): dogtag-sync source persists to the SQL mirror

Legacy JSON checkpoints import on first open; syncrepl and fullpoll
apply through the store; snapshot streams from it.

Assisted-by: Codex (Codex.ai/code)"
```

---

### Task 4: Timestamp feed + completeness proof + downgrade path

**Files:**
- Modify: `crates/hoike-sign/src/source.rs` (trait)
- Modify: `crates/hoike-sign/src/dogtag_sync.rs` (feed arm)
- Modify: `crates/hoike-sign/src/orchestrate.rs` (completeness match + `SignedScope`)
- Modify: `crates/hoike-server/src/obs.rs` (`record_completeness_downgrade`)
- Test: `crates/hoike-sign/src/dogtag_sync.rs` (`mod tests`), existing orchestrate tests

**Interfaces:**
- Consumes: Task 1 `Store`, Task 3 dispatch.
- Produces:

```rust
// source.rs — replaces is_authoritative_complete()
pub enum CompletenessProof { Authoritative, Partial, StaleReconcile { bound_secs: u64, age_secs: u64 } }
// RevocationSource:
fn completeness(&self) -> CompletenessProof { CompletenessProof::Partial } // default; CRL keeps it
// orchestrate.rs SignedScope gains:
pub completeness_downgrade: Option<String>, // human-readable reason, surfaced to callers
```

- [ ] **Step 1: Write failing tests**

- `stale_reconcile_downgrades_to_partial` — a source stub returning `StaleReconcile { bound_secs: 60, age_secs: 120 }` with a CA configured `authoritative-complete`: `sign_ca_scope` succeeds (does not error), the produced manifest carries `Completeness::Partial`, and `SignedScope.completeness_downgrade` is `Some(_)` naming the bound and age.
- `partial_proof_still_errors` — stub returning `Partial` with `authoritative-complete` configured keeps today's "configure partial" error.
- `authoritative_proof_unaffected` — stub returning `Authoritative` produces `AuthoritativeComplete`.
- `timestamp_feed_changed_at_from_modifytimestamp` — the timestamp apply path (factored to take parsed entries with `(StoredRecord, modifyTimestamp)`) stamps `changed_at` from the entry's `modifyTimestamp`, not wall clock.
- `timestamp_feed_applies_no_deletes` — applying a timestamp batch never removes rows even when a serial is absent from the batch.

- [ ] **Step 2: Run to verify failure**

Run: `cargo test -p hoike-sign --features dogtag-sync`
Expected: FAIL.

- [ ] **Step 3: Implement**

- Trait change: replace `is_authoritative_complete` with `completeness()`; update the CRL source (default), `DogtagSyncSource` (reads meta: `complete=false` → `Partial`; `feed_kind == "timestamp"` and `now - last_full_poll > reconcile_secs` → `StaleReconcile { bound_secs: reconcile_secs, age_secs }`; else `Authoritative`), and the orchestrate test stub.
- `orchestrate.rs::sign_ca_scope`: match on `completeness()` — `Authoritative` → `AuthoritativeComplete`; `Partial` → existing error; `StaleReconcile` → `Partial` + `tracing::warn!(target: "audit", event = "completeness_downgraded", ca = ..., bound_secs, age_secs)` + `SignedScope.completeness_downgrade = Some(...)`.
- `dogtag_sync.rs`: implement the `Timestamp` feed arm — search `(modifyTimestamp>=<cursor generalized-time>)` combined with the configured filter, attrs + `modifyTimestamp`; upsert rows with `changed_at` from `modifyTimestamp`; advance `meta.cursor` to the max seen; never delete. Format conversion: unix secs ↔ `YYYYMMDDHHMMSSZ` (helpers `generalized_time_from_unix` / `unix_from_generalized_time`).
- `hoike-server/src/obs.rs`: `pub fn record_completeness_downgrade(ca: &str)` — no-op without `metrics`, counter `hoike_completeness_downgrades_total{ca}` with it. Call it from the admin sign path (`hoike-server/src/admin/signing.rs`) when `SignedScope.completeness_downgrade.is_some()`; the CLI loop logs the audit event already emitted by orchestrate.

- [ ] **Step 4: Run to verify pass**

Run: `cargo test -p hoike-sign --features dogtag-sync && cargo test -p hoike-server && cargo test --workspace --features tls,metrics,pkcs11,dogtag-sync`
Expected: PASS.

- [ ] **Step 5: Commit**

```bash
git add crates/hoike-sign crates/hoike-server
git commit -m "feat(sign): timestamp change feed with reconciliation-bounded completeness

Assisted-by: Codex (Codex.ai/code)"
```

---

### Task 5: Retro changelog feed with gap detection

**Files:**
- Modify: `crates/hoike-sign/src/dogtag_sync.rs`
- Test: same file, `mod tests`

**Interfaces:**
- Consumes: Task 3 dispatch and store ops; Task 4 meta fields.
- Produces: `DogtagSyncConfig::FeedKind::Changelog` works end to end.

- [ ] **Step 1: Write failing tests**

Factor changelog parsing to pure functions over `ldap3::SearchEntry` values so tests need no server:

- `gap_detection_forces_reconciliation` — batch whose first `changenumber` is `cursor + 2` returns a gap error; the feed dispatcher falls back to a full poll (assert `meta.last_full_poll` advances and the population is reconciled).
- `trimmed_history_detected_on_empty_delta` — empty delta plus a `(changenumber<=cursor)` probe returning nothing ⇒ gap ⇒ full poll.
- `changelog_add_modify_refetches_target` — an add/modify entry triggers a target-DN search whose parsed record is upserted with `changed_at` from `changetime`.
- `changelog_delete_removes_by_targetuniqueid` — a delete entry with `targetuniqueid` removes the row with that `entry_uuid`; a delete without `targetuniqueid` removes by serial parsed from the target DN RDN (`cn=<decimal-or-hex-serial>` — reuse `parse_cert_entry`'s serial parsing).
- `migration_closes_delete_gap_via_reconciliation` — legacy import present, feed `changelog`, meta cursor `None`: the first sync reads the directory's max changenumber *before* running the full poll, sets the cursor, then reconciles; a record deleted between the legacy snapshot and this sync is absent afterward (the poll caught it), and a change occurring after the cursor read is re-delivered by the next delta (idempotent upsert — assert applying it twice changes `changed_at` once).

- [ ] **Step 2: Run to verify failure**

Run: `cargo test -p hoike-sign --features dogtag-sync`
Expected: FAIL.

- [ ] **Step 3: Implement**

- `read_changelog(conn, cursor: Option<&str>) -> ChangelogBatch`: paged search under `cn=changelog`, filter `(&(objectclass=changelogentry)(changenumber>=<cursor+1>))` (all entries when no cursor), sorted ascending by `changenumber`, batch cap 5000 with loop. Attrs: `changenumber, changetype, targetdn, targetuniqueid, changetime`.
- Gap rules per Step 1 tests. Apply loop: `add|modify` → base-scope search of `targetdn` → `parse_cert_entry` → upsert (absent target ⇒ treat as delete); `delete` → `delete_by_uuid` / `delete_by_serial`. Cursor = last applied changenumber.
- Migration rule: when `meta.cursor` is `None` (fresh or migrated) and feed is `changelog`, read max changenumber first, `set_meta(cursor)`, then run the full-poll reconciliation, then continue with deltas on subsequent syncs.
- Feed failure of any kind (LDAP error, gap) falls back to the full poll for that sync, matching Task 3's dispatch.

- [ ] **Step 4: Run to verify pass**

Run: `cargo test -p hoike-sign --features dogtag-sync && cargo test --workspace --features tls,metrics,pkcs11,dogtag-sync`
Expected: PASS.

- [ ] **Step 5: Commit**

```bash
git add crates/hoike-sign
git commit -m "feat(sign): 389 DS retro changelog feed with gap detection

Assisted-by: Codex (Codex.ai/code)"
```

---

### Task 6: PostgreSQL backend

**Files:**
- Create: `crates/hoike-sign/src/mirror/postgres.rs`
- Modify: `crates/hoike-sign/Cargo.toml` (optional `postgres = "0.19"`, feature `mirror-postgres = ["dep:postgres"]`)
- Modify: `crates/hoike-sign/src/dogtag_sync.rs` / `orchestrate.rs` (backend construction arm)
- Test: `crates/hoike-sign/src/mirror/postgres.rs` (`mod tests`)

**Interfaces:**
- Consumes: `Backend` trait (Task 1).
- Produces: `Store` construction for `mirror_backend = "postgres"`; `cargo build --workspace` untouched (feature off by default).

- [ ] **Step 1: Write failing tests**

- `dsn_and_sql_builder_unit_tests` — the SQL fragments generated for upsert/replace/paginate are valid PostgreSQL (`$1` placeholders, `ON CONFLICT ... DO UPDATE ... WHERE`), pinned as string assertions.
- `feature_gate_error` — constructing the postgres backend in a build without the feature returns the `mirror_backend 'postgres' requires --features mirror-postgres` error (test the shared construction helper, cfg-gated).
- Live integration tests (`#[ignore]`, activated by env `HOIKE_TEST_PG_DSN`): roundtrip upsert/lookup/replace — following the repo rule that feature-enabled tests do not establish live-database qualification.

- [ ] **Step 2: Run to verify failure**

Run: `cargo test -p hoike-sign --features mirror-postgres mirror::postgres`
Expected: FAIL (module missing).

- [ ] **Step 3: Implement `Backend` for the `postgres` client**

Same schema, `$N` placeholders, one transaction per `replace_population`. Register the construction arm in `create_persistent_sources` behind `#[cfg(feature = "mirror-postgres")]` with the feature-gate error otherwise.

- [ ] **Step 4: Run to verify pass**

Run: `cargo test -p hoike-sign --features mirror-postgres && cargo build --workspace`
Expected: PASS; default build unaffected.

- [ ] **Step 5: Commit**

```bash
git add crates/hoike-sign Cargo.lock
git commit -m "feat(sign): PostgreSQL mirror backend behind mirror-postgres

Assisted-by: Codex (Codex.ai/code)"
```

---

### Task 7: MariaDB backend

**Files:**
- Create: `crates/hoike-sign/src/mirror/mariadb.rs`
- Modify: `crates/hoike-sign/Cargo.toml` (optional `mysql = "26"`, feature `mirror-mariadb = ["dep:mysql"]`)
- Modify: construction arm as in Task 6
- Test: `crates/hoike-sign/src/mirror/mariadb.rs` (`mod tests`)

**Interfaces:** identical shape to Task 6.

- [ ] **Step 1: Write failing tests** — mirror Task 6's unit tests for MySQL syntax (`?` placeholders, `ON DUPLICATE KEY UPDATE` with a conditional so identical rows are not rewritten); `#[ignore]` live tests behind `HOIKE_TEST_MY_DSN`.
- [ ] **Step 2: Run to verify failure**

Run: `cargo test -p hoike-sign --features mirror-mariadb mirror::mariadb`
Expected: FAIL.

- [ ] **Step 3: Implement `Backend` for the `mysql` client** — value-diffing may use `INSERT ... ON DUPLICATE KEY UPDATE col = IF(<changed>, VALUES(col), col)` or a select-compare-write inside the transaction; behavior is pinned by the Task 1 contract, mechanism is the implementer's.
- [ ] **Step 4: Run to verify pass**

Run: `cargo test -p hoike-sign --features mirror-mariadb && cargo build --workspace`
Expected: PASS; default build unaffected.

- [ ] **Step 5: Commit**

```bash
git add crates/hoike-sign Cargo.lock
git commit -m "feat(sign): MariaDB mirror backend behind mirror-mariadb

Assisted-by: Codex (Codex.ai/code)"
```

---

### Task 8: Serials query API

**Files:**
- Create: `crates/hoike-server/src/admin/serials.rs`
- Modify: `crates/hoike-server/src/admin/mod.rs` (routes)
- Modify: `crates/hoike-server/src/obs.rs` (`record_serials_query`)
- Test: `crates/hoike-server/tests/serials_api.rs`

**Interfaces:**
- Consumes: `PersistentSources::mirrors()` (Task 3), `Store::{page_servable, point_lookup, page_changes}` (Task 1), `Authenticated`/`OperatorRole` (existing).
- Produces: the external API contract (Ted's tooling codes against this — frozen by this task's tests):

| Route | Contract |
|---|---|
| `GET /api/admin/serials?ca=&cursor=&limit=` | `200 {"ca","rows":[{serial,status,revoked_on,rev_reason,not_after,changed_at}],"next_cursor"}` — serial hex, keyset pagination, default limit 10000, valid range 1..=50000, rows ordered by serial |
| `GET /api/admin/serials/{serial-hex}?ca=` | `200` row (includes `status:"excluded"` rows) or `404 {"detail":"serial not found"}` |
| `GET /api/admin/serials/changes?ca=&since=` | rows ordered by `(changed_at, serial)`, `since` format `<changed_at>:<serial-hex>`; invalid/absent `since` starts from the beginning and returns a fresh cursor |
| any | unknown label → `404 {"detail":"unknown CA label"}`; CRL-backed label → `404 {"detail":"CA scope has no issuance mirror"}`; no signer on node → `404 {"detail":"no issuance mirror on this node"}`; bad hex/limit/cursor → `400` with detail |

`status` JSON: `"good" | "revoked" | "excluded"`; `revoked_on`/`rev_reason` null unless revoked; `not_after`/`changed_at` unix seconds or null/present.

- [ ] **Step 1: Write failing tests in `tests/serials_api.rs`**

Follow the app-construction and admin-login helper pattern used by the existing admin endpoint tests in `crates/hoike-server/tests/e2e.rs`. Seed a mirror store directly through `hoike_sign::mirror::Store` and register it in the app's `SignerContext` sources the same way `create_persistent_sources` does.

- `enumerate_paginates_and_filters_excluded` — 3 servable + 1 excluded row; default page returns 3 servable rows ordered by serial, no excluded row.
- `point_lookup_includes_excluded` — the excluded serial returns `200` with `"status":"excluded"`.
- `changes_keyset_and_fresh_cursor` — rows with distinct `changed_at`; `since` absent returns all from the start with the next cursor; a `since` past the end returns empty rows and `null` cursor.
- `serials_api_label_and_error_contracts` — the five 404/400 cases from the table above, asserting both status code and `detail` string.
- `viewer_role_sufficient_unauthenticated_rejected` — a `Viewer` session succeeds; no `Authorization` header yields `401`.
- `audit_and_metrics_emitted` — with the `metrics` feature, `hoike_serials_query_total{ca,kind}` increments per request (kind ∈ `enumerate|point|changes`); audit target receives `event = "serials_query"` (assert via the tracing subscriber pattern used by existing audit tests, if present; otherwise assert the metrics counter only).

- [ ] **Step 2: Run to verify failure**

Run: `cargo test -p hoike-server --test serials_api`
Expected: FAIL (routes missing).

- [ ] **Step 3: Implement**

- `serials.rs`: three handlers, `Authenticated` + `require_role(OperatorRole::Viewer)`; resolve label → mirror via `state.signer.as_ref()` → lock `ctx.sources` → `mirrors().get(&label)`; a label that exists in `state.admin.config.ca` but whose source is not dogtag-sync → the CRL 404 detail; `state.signer` `None` → the edge 404 detail.
- Register in `admin/mod.rs`: `.route("/serials", get(serials::enumerate))`, `.route("/serials/changes", get(serials::changes))`, `.route("/serials/{serial}", get(serials::point))` — the literal `changes` route must win over the `{serial}` parameter route (axum matches literals first; the contract test pins it).
- `obs.rs::record_serials_query(ca, kind)`: no-op without `metrics`, counter with it. Every handler calls it and emits `crate::obs::audit!(event = "serials_query", ca = ..., kind = ...)`.

- [ ] **Step 4: Run to verify pass**

Run: `cargo test -p hoike-server && cargo test --workspace --features tls,metrics,pkcs11,dogtag-sync`
Expected: PASS.

- [ ] **Step 5: Commit**

```bash
git add crates/hoike-server
git commit -m "feat(server): read-only serial-number query API over the issuance mirror

Assisted-by: Codex (Codex.ai/code)"
```

---

### Task 9: Documentation

**Files:**
- Modify: `AGENTS.md` ("What is implemented" — mirror, feeds, query API; "Key dependency notes" — rusqlite unconditional, postgres/mysql gated)
- Modify: `README.md` (query API section with the route table, feed configuration example)
- Modify: `docs/superpowers/specs/2026-12-08-sql-issuance-mirror-design.md` (Status → Implemented)

**Interfaces:** none.

- [ ] **Step 1: Update the three documents** — mirror the existing entry style (feature notes, config examples, operational warnings: single writer per state directory; timestamp-feed delete visibility bound; changelog gap detection; query API is Viewer+ and audit-logged).
- [ ] **Step 2: Verify docs build claims**

Run: `cargo build --workspace && cargo test --workspace --features tls,metrics,pkcs11,dogtag-sync`
Expected: PASS (proves every command the docs reference).

- [ ] **Step 3: Commit**

```bash
git add AGENTS.md README.md docs/superpowers/specs/2026-12-08-sql-issuance-mirror-design.md
git commit -m "docs: SQL issuance mirror, feeds, and serials query API

Assisted-by: Codex (Codex.ai/code)"
```
