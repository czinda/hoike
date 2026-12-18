# Q4 — power-loss durability of the state store is asserted, not tested

- **Tracking:** [czinda/hoike#27](https://github.com/czinda/hoike/issues/27)
- **Class:** not qualified · **Phase:** 3 · **Gap:** G2 · **Size:** M (1–1.5 weeks)
- **Decision needed:** none
- **Verified at:** `d7dd932`

## Progress (2026-12-18)

Done: Task 1 (crash points at every step, `crash_points.rs`), the portable
half of Task 2 (recorded replay under a strict POSIX model, `power_loss.rs`),
the CI job `durability`, the evidence in
[`docs/qualification/durability.md`](../qualification/durability.md), and
fixes for the three defects found. P1–P4 hold for `hoike import`,
`init-state` and a server admitting a delivered bundle.

Open:

- Task 2, real block layer: `dm-log-writes` / `dm-flakey` on ext4 and XFS.
- Task 3: NFS, overlay, tmpfs statements.
- Task 4 and P5: the SQLite mirror's `synchronous = NORMAL`, on evidence.
- Task 5: `ENOSPC` / `EIO` at each write point.
- Task 6: a backup taken during an installation.
- The signer's sign → publish → reload path, traced end to end.

## What exists

- `storage::write_atomic` (`hoike-core/src/storage.rs:113-176`): temp file →
  `write_all` → `sync_all` → `rename` → fsync of the parent directory; a
  failed directory fsync surfaces as `CoreError::DurabilityUncertain`.
- `StateStore` (`state.rs`): one JSON descriptor (high-water marks, manifest
  digests, active bundles) plus content-addressed snapshots under
  `generations/`. Install order (`install.rs:1-28`): snapshot fsync →
  descriptor commit (the commit point) → publish to the bundle path.
- In-process fault injection (`storage.rs:177+`) with two points —
  `BeforeRename`, `DirFsyncAfterRename` — used by seven tests.
- The mirror's SQLite runs WAL with `synchronous = NORMAL`
  (`mirror/sqlite.rs:121`).

What is missing is any test in which the process actually dies, or in which
the storage actually loses un-synced writes. Injected errors exercise the
error paths; they do not show that the on-disk state after a crash is one the
next start accepts — or, worse, one that lets an **older** bundle be admitted.
That last property is the one that matters: the state store *is* the
anti-rollback memory.

## Properties to establish

After a crash at any point, on restart:

- **P1 (no rollback):** the high-water mark is never lower than any epoch whose
  install reported success.
- **P2 (atomicity):** the node serves either the old generation or the new one
  in full, never a mix and never a truncated bundle.
- **P3 (liveness):** `hoike serve` starts without manual repair, or fails with
  a message naming the file and the recovery step.
- **P4 (no orphan growth):** leftover temp files and unreferenced snapshots are
  cleaned up.
- **P5 (mirror):** the mirror is either at the previous sync or the new one;
  an interrupted sync self-heals (already unit-tested; confirm for real).

## Plan

**Task 1 — crash-point enumeration (process death).** Extend the
fault-injection hook from two points to every syscall boundary in the install
and commit paths, and add an `Abort` mode (`std::process::abort()`). A test
harness in `crates/hoike-cli/tests/crash_recovery.rs` runs a child `hoike`
through an install, kills it at point *k* for every *k*, restarts, and asserts
P1–P4. Cheap, deterministic, runs in normal CI. This covers process crashes
but not lost writes — the page cache survives a `kill -9`.

**Task 2 — lost-write simulation (power loss).** Two layers:

- *Recorded replay (portable):* run an install under a write-recording shim
  (an `LD_PRELOAD` layer or a FUSE passthrough) and replay every prefix of the
  operation log in which **un-fsynced data is dropped**, including the
  metadata-only reorderings a journalling filesystem permits. This is the
  CrashMonkey/ALICE technique; it finds missing fsyncs deterministically.
- *Real block layer (Linux, privileged CI job or a VM):* `dm-log-writes` or
  `dm-flakey` under ext4 and XFS (the RHEL defaults); mount, run, cut, replay,
  remount, check. Optionally LazyFS. Run nightly, not per pull request.

**Task 3 — filesystems and mounts.** ext4 (`data=ordered`), XFS, and — because
operators will do it — NFSv4 for the bundle directory: record what holds and
what does not (`flock` and directory fsync semantics differ). tmpfs and overlay
(the container default) get an explicit statement in the runbook.

**Task 4 — the mirror.** Decide `synchronous = NORMAL` vs `FULL` for the
SQLite mirror on evidence: with WAL+NORMAL a power cut can lose the last
transactions but not corrupt; is a lost sync harmless (the feed cursor is in
the same database, so it re-reads) or can cursor and rows diverge? Prove it
with Task 2's harness; switch to `FULL` if not. PostgreSQL/MariaDB durability
is the server's; say so.

**Task 5 — degraded-disk behaviour.** `ENOSPC` and `EIO` at each write point
(the same injection hook): the node keeps serving the previous generation and
reports; no partial file is left where a reader will pick it up.

**Task 6 — backup/restore under the same lens.** The runbook requires state
and snapshots to be backed up together (§8). Test restoring a backup taken
*during* an install: it must be either consistent or detected.

**Task 7 — record it.** `docs/qualification/durability.md`: method, the
enumerated crash points, filesystems, findings, and the residual statement
(what is *not* claimed: battery-less RAID caches that lie about flushes,
consumer SSDs without power-loss protection).

## Exit criterion

P1–P5 hold at every enumerated crash point under process death and under the
lost-write replay on ext4 and XFS; the tests run in CI (per-PR for Task 1,
nightly for Task 2); the "power-loss durability" bullet is replaced with a
link to the method and its limits.
