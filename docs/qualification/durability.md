# State store: process death and power loss

What has been tested about the state directory surviving a crash, how, what
it found, and what it does not show. This records test evidence. It is not a
statement that a deployment's storage is safe.

Tracking: [czinda/hoike#27](https://github.com/czinda/hoike/issues/27).

The state directory is the node's anti-rollback memory: the highest epoch
admitted per CA, and the snapshot being served. The property that matters is
that a crash can never make a node accept an older generation.

## Properties checked

After a crash at any point, on restart:

- **No rollback.** Once an installation has returned success, the node holds
  that generation, and refuses an older one.
- **All or nothing.** The node serves the previous generation or the new one,
  complete — never a mixture, never a truncated file.
- **Starts unaided.** `hoike serve` starts without repair.
- **Nothing left behind.** After the next successful installation there are
  no temporary files and no unreferenced snapshots.

Each check starts a real `hoike serve` on the directory, asks it for a
certificate's status, tries to import the older generation, imports the newer
one again, and looks at what is on disk
(`crates/hoike-cli/tests/durability_support/mod.rs`, `check_recovery`).

## Process death

`crates/hoike-cli/tests/crash_points.rs`, CI job `durability`.

A build with the `crash-points` feature numbers every step of the write,
commit and install paths (`storage::crash_point`). `hoike import` is run once
per step with `HOIKE_CRASH_AT=<n>`, which aborts the process there with no
unwinding and no cleanup. A release build contains none of this.

An import passes through up to 25 points: for each of the three files it writes
(snapshot, state file, published bundle) — temporary created, written,
synced, renamed, directory synced — plus directory creation, the commit
point, and removal of the superseded snapshot. Three scenarios, each killed
at every point: a first installation, a replacement, and a third generation.

This covers a crash, an OOM kill and `kill -9`. It does not cover power loss:
what a dead process wrote is still in the page cache.

## Power loss

`crates/hoike-cli/tests/power_loss.rs`, CI job `durability`.

There is no power switch in CI, so the directories a power cut could leave
are reconstructed:

1. `hoike` runs under `strace`, recording every system call that changes the
   node's files.
2. The calls are replayed into a model of what is durable at each moment.
   The model is the strict reading of POSIX:
   - a file's contents are durable up to its last `fsync`;
   - a name — a new file, a rename, a removal, a new directory — is durable
     only once its **directory** has been `fsync`ed. Syncing a file does not
     make its name durable.
3. For a cut after each call, every state the model allows is produced. Each
   directory keeps any prefix of its unsynced name changes. Each file with
   unsynced contents is tried four ways: cut back to what was synced, cut
   halfway, complete, and full length with the unsynced part zeroed.
4. Every distinct state is written out and checked as above.

ext4 and XFS are more forgiving than this model: on both, syncing a file
generally carries earlier metadata with it. Passing the strict model means
hoike does not depend on that.

Scenarios:

| Scenario | Distinct states checked |
|---|---|
| First installation | 18 |
| Replacing a generation | 22 |
| A third generation (a snapshot is collected) | 22 |
| `init-state`, then a first import, on a directory with no state | 25 |
| An import killed at each of its six `fsync` calls, then retried | 22–45 each |
| An import killed twice, then retried | 22–30 each |
| A running server admitting a newer bundle found at its configured path | 12 |

Three small tests check the model itself: it reports a rename that was never
made durable, it cuts back unsynced contents, and it drops a directory whose
parent was not synced.

## What the tests found

Three defects, fixed in the change that added this document.

1. **A retried import could leave a node that does not start.** If an import
   died after renaming the snapshot into place but before syncing its
   directory, the retry found the right bytes under the right name and went
   on. The state file then became durable pointing at a snapshot whose name
   never was. After a power cut the node refused to start and needed a
   restore from backup. Fixed: an existing snapshot is synced, with its
   directory, before anything refers to it.
2. **A newly created state directory was never made durable.** `init-state`
   and the first import created `state/` and wrote into it, but never synced
   the directory that contains it. Under the strict model a power cut after a
   successful first import could take the whole state directory. The node
   would then refuse to start (a missing state file is an error, never a
   fresh timeline), but the rollback marks would be gone. Fixed: every
   directory hoike creates is synced into its parent, and the state
   directory's parent is synced again at each start.
3. **Temporary files were never removed.** A process killed between creating
   a temporary file and renaming it left `.hoike-<pid>-<n>.tmp` behind for
   good. No reader opens these, so this cost disk space, not correctness.
   Fixed: the writer removes them when it takes the state-directory lock; in
   the bundle directories, which other tools may write to, only those of
   processes that no longer exist.

Defects 1 and 2 are found by the strict model only. Whether either could
happen on ext4 or XFS with their default options was not established; the
block-layer tests that would say are not done (below).

## Not tested

- **Storage that lies.** A drive or RAID controller that acknowledges a flush
  it has not performed defeats every `fsync`. Nothing here can detect that.
  Use storage with power-loss protection.
- **A real block layer.** No `dm-log-writes`, `dm-flakey` or LazyFS run, so
  nothing is shown about a particular filesystem's behaviour — only that the
  system calls hoike makes are sufficient under the strict model.
- **Filesystems.** NFS, overlay and tmpfs were not examined. tmpfs keeps
  nothing across a restart by design.
- **The signer's own write path** (sign, publish, reload) end to end. The
  "server admitting a newer bundle" scenario covers the reload and commit it
  ends in; the signing pass before it was not traced.
- **The SQL issuance mirror.** SQLite runs in WAL mode with
  `synchronous = NORMAL`, which can lose the most recent transactions on
  power loss without corrupting the database. The feed position is stored in
  the same database as the rows, so a lost tail should be re-read on the next
  sync. That is an argument, not a test. PostgreSQL and MariaDB durability is
  the database server's.
- **`ENOSPC` and `EIO`** at each write. The existing injected-failure tests
  cover a failure before the rename and at the directory sync only.
- **A backup taken during an installation.**
- **`strace` completeness.** The replay trusts `strace` to show every call
  that changes a file. A write through `mmap` or `io_uring` would be
  invisible; hoike's state code uses neither.
- **A killed `fsync`.** When the retry scenarios kill the process at an
  `fsync`, that call is treated as not having happened.

## Running it

```bash
cargo test -p hoike-cli --features crash-points --test crash_points
```

```bash
HOIKE_REQUIRE_STRACE=1 cargo test -p hoike-cli --test power_loss
```

`HOIKE_POWER_LOSS_SHOW_CALLS=1` with `--nocapture` prints the recorded calls.
Without `strace`, or where the container forbids tracing, the power-loss
tests skip with a note; `HOIKE_REQUIRE_STRACE` turns that into a failure.

### The CRL cache

A CRL source configured by URL writes `crl-cache/<label>.crl` and
`<label>.json` in the state directory, each through `storage::write_atomic`,
the CRL first. Neither suite above covers these writes: both drive
`hoike import`, not the signer. A cache whose two files disagree — the state a
crash between the two writes leaves — is read as no cache and replaced by the
next fetch (`a_torn_cache_is_ignored_and_replaced` in
`crates/hoike-sign/tests/crl_fetch.rs`). Losing the cache loses the memory of
the newest CRL seen, which is what refuses a replayed older one.
