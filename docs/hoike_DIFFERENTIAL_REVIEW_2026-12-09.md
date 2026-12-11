# hoike Differential Security Review — SQL Issuance Mirror

**Date:** 2026-12-09
**Scope:** `00bd0c4..46898d3` (14 commits, the unpushed delta beyond the two docs-only commits `7eaa8c4`/`00bd0c4`) — +9,235/−447 across 22 files
**Review type:** Differential security review (trust boundaries, secret handling, injection, regressions) layered over the completed SDD task/final-review evidence
**Baseline:** `00bd0c4` (pre-mirror: JSON-checkpointed dogtag-sync, no query API, no SQL backends)

## Executive Summary

| Severity | Count |
|----------|-------|
| 🔴 CRITICAL | 0 |
| 🟠 HIGH | 0 |
| 🟡 MEDIUM | 0 |
| 🟢 LOW | 3 (1 new-surface, 2 pre-existing/adjoining) |

**Overall Risk:** LOW
**Recommendation:** APPROVE — no blocking findings; one LOW hardening suggestion before the serials API reaches a wide tooling audience.

**Key metrics:**
- New attack surfaces: 2 (authenticated serials query API; three SQL mirror backends)
- Injection findings: 0 (all SQL parameterized; constant-only interpolation)
- Secret-handling findings: 0 (DSN-by-env-name; error paths never echo values)
- Security regressions: 0 removed validation; removed security behaviors all replaced-stronger
- Panic-safety: checked arithmetic on all adversarial-input time/cursor paths

## What Changed

| File | Risk | Notes |
|------|------|-------|
| `crates/hoike-sign/src/dogtag_sync.rs` (+3,530) | HIGH | New LDAP parsers (retro changelog, timestamp feed), cursor/migration logic, TN-failover |
| `crates/hoike-sign/src/mirror/{mod,sqlite,postgres,mariadb}.rs` (+3,466) | HIGH | New trust boundary: SQL persistence of revocation state |
| `crates/hoike-server/src/admin/serials.rs` (+382) | HIGH | New authenticated external read API |
| `crates/hoike-sign/src/orchestrate.rs` (+645) | MEDIUM | DSN resolution, backend construction, completeness downgrade |
| `crates/hoike-core/src/config.rs` (+85) | MEDIUM | New config surface + validation |
| `crates/hoike-server/src/{obs,admin/{mod,signing}}.rs` (+50) | LOW | Metrics/audit wiring |
| `crates/hoike-cli/src/main.rs` (+8) | LOW | Metric call |
| docs/tests/lock | LOW | — |

## Verified-Closed Attack Vectors

| Vector | Evidence |
|--------|----------|
| **SQL injection** | All queries interpolate only the `RECORD_COLUMNS` constant; every value (binding, serial, cursor, limit) is a bound parameter (`sqlite.rs:271-343`, mirrored in postgres/mariadb; pinned by exact-string SQL tests) |
| **Path traversal via CA label → mirror filename** | Label validation (`config.rs:537,620-623`) rejects empty, `.`, `..`, `/`, `\` — pre-existing validation covers the new `state_db/mirror/{label}.sqlite3` construction (`orchestrate.rs:154`) |
| **Secret disclosure via errors/logs** | `resolve_mirror_dsn` errors name the env-var NAME, never the value (`orchestrate.rs:234`); no DSN/password in any tracing call; third-party connect errors wrap to `SignError::Config` carrying host-level diagnostics only |
| **Prometheus cardinality attack** (authenticated label spray) | Fixed pre-merge: resolution-before-count, `unknown` sentinel for unresolved labels (`serials.rs:278,294-307`); test pins that raw input never becomes a series |
| **Auth bypass on new routes** | All three handlers: `require_role(Viewer)` first; unauthenticated → 401 (test-pinned across all routes) |
| **Completeness fail-open** | `last_full_poll: None` → explicit `Partial` arm (the `u64::MAX` corner was fixed in the final wave); boundary arithmetic pinned by the offline-seam test |
| **Panic-safety on adversarial input** | Parsers return errors, not panics: unknown status strings, out-of-range ints, malformed DN/changelog entries, truncated generalized times, cursor overflow (`checked_add`, `dogtag_sync.rs:1288,1831`) all fail closed. One `expect` in production code (`dogtag_sync.rs:82`) is pre-existing and infallible (encoding a locally-constructed control) |
| **Silent completeness drift** | Two-sided changelog gap detection + retention probe; absent-plugin escalation to full poll; missed timestamp reconcile → loud downgrade to `partial` (audit + metric + admin field); no manifest format change |
| **Unbounded SQL writes** | Value-diffing upserts pinned both directions (identical row → 0 writes, `changed_at` unmoved); MariaDB strict-mode session hardening pinned |

## Findings

### 🟢 LOW-1: Unbounded query-parameter lengths on the serials routes

**File:** `crates/hoike-server/src/admin/serials.rs:46-67,179,314-357`
**Attacker:** Authenticated Viewer (any tooling credential holder)
**Vector:** Hyper imposes no default URI-length cap; `?ca=`, `?cursor=`, `?since=`, and the `/{serial}` path segment accept arbitrarily long strings → `hex::decode`/`String` allocations (≈½ input size) and an audit line carrying the raw `ca` value at full length. The metric surface is already defended (sentinel); the audit log and per-request allocations are not.
**Impact:** Log flooding and allocation amplification by a trusted-ish principal; no integrity impact; queries against the mirror itself remain bounded (PK lookups, `LIMIT`-capped pages).
**Recommendation:** Cap parameter lengths at validation (e.g., serial/cursor ≤ 1 KiB, `ca` ≤ 256 bytes) — the same philosophy as the cardinality sentinel. Do this before the API reaches a wide tooling audience; not blocking for the current single-consumer (Ted) rollout.

### 🟢 LOW-2 (pre-existing, adjacent): plaintext LDAP default `tls = "none"`

**File:** `crates/hoike-sign/src/dogtag_sync.rs` (connect settings; unchanged by this diff)
**Issue:** The directory bind password transits cleartext when `tls` is unset. The new SQL backends got strict explicit-opt-in TLS gates in this same branch, so the branch *raises* the posture bar everywhere except the pre-existing LDAP path, which keeps a permissive default for backward compatibility.
**Recommendation:** Follow-up — make `none` an explicit opt-in (mirroring `forward_insecure`), or document the inconsistency in the TLS follow-up already tracked for the SQL connectors.

### 🟢 LOW-3 (pre-existing): `--features pkcs11` alone fails to build

**File:** `crates/hoike-sign` (`signature::Error::from_source` E0599; verified at merge base `00bd0c4`)
**Impact:** Availability, not security; the combined-feature CI gate is green. Already surfaced; fix separately.

## Security-Relevant Removals (Regression Scan)

`git diff 00bd0c4..46898d3` grep for removed validation in config/admin surfaces: **zero removed validation lines**. Security-relevant behaviors removed in the refactor were all intentional and replaced-stronger, each with regression tests:

| Removed | Replacement |
|---------|-------------|
| JSON-checkpoint population persistence | SQL mirror with degrade-before-clear crash ordering (interrupted rebuilds self-heal cookie-less — test-pinned fault injection) |
| `Checkpoint::finish` duplicate-serial check | Pre-write duplicate scan across staged upserts (catches the initial-refresh firing point; error names the serial hex) |
| `is_authoritative_complete() -> bool` | `completeness() -> CompletenessProof` — strictly more fail-closed (None → `Partial`; stale reconcile → loud downgrade instead of a bare `false`) |
| Module doc "failed refresh leaves the mirror untouched" | Corrected to the honest durability claim during the review loop |

## Blast Radius

| Component | Consumers | Assessment |
|-----------|-----------|------------|
| Mirror store | Signer snapshot generation → every served OCSP response; serials API | HIGH blast, mitigated: fail-closed defaults (`Partial` when unproven), value-diffing contract frozen across 3 backends by shared helpers + string-pinned SQL |
| Serials API | New external surface (Ted's tooling) | LOW blast: read-only, Viewer+, bounded pages, sentinel-cardinality |
| Feed dispatch | Serving correctness for authoritative-complete scopes | Gap detection + escalation tiers test-pinned; wire-level behavior pending lab qualification (unchanged posture) |

## Test Coverage

356 → 372+ tests across the branch. Every new attack-surface behavior named above is test-pinned: RBAC (all routes), 404/400 contracts with exact bodies, limit bounds (1 and 50,000), hex/since/cursor 400s, sentinel cardinality (raw label never a series), absent-changelog fallback, completeness arms incl. the None fail-closed case and the bound/age boundary, TLS gate arms ×3 backends, MariaDB strict-mode pin, value-diffing both directions, interrupted-rebuild self-heal, duplicate-serial pre-write rejection with untouched-store assertion.

## Analysis Methodology

**Strategy:** FOCUSED/surgical (MEDIUM codebase, large diff) — deep personal reads of the three HIGH-risk surfaces at HEAD (`serials.rs` complete; `sqlite.rs` SQL construction; `resolve_mirror_dsn`; path construction; parser overflow handling), pattern sweeps for injection/unchecked-results/secret-logging/removed-validation across the whole diff, regression scan over removed security code, and adversarial modeling against the two new trust boundaries. Findings from the ten task reviews and the final whole-branch review (which included adversarially-framed checks) were treated as evidence and spot-verified, not re-derived.

**Limitations:** Wire-level behavior against real 389 DS (changelog/delta shapes) and live SQL servers remains lab qualification per the review wave — offline ness pins cover the classification logic, not the wire. Postgres/MariaDB driver internals relied on pin tests + the dependency-source check performed during task review (NoTls fail-closed verified in tokio-postgres source). Confidence: HIGH for the analyzed scope; MEDIUM for surfaces accepted on prior-review evidence.
