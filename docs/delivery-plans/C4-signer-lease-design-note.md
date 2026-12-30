# C4 phase B — design note: the signer lease and what fences a stale signer

- **Tracking:** [czinda/hoike#20](https://github.com/czinda/hoike/issues/20)
- **Plan:** [C4-signer-election.md](C4-signer-election.md), item B4 — "settle
  this in a short design note before coding"
- **Status:** accepted and built, 2026-12-19, with decisions 1 to 3 as
  recommended. Decision 4 (the advisory manifest extension) was not built.
  One correction found while building is recorded under "A restored store"
  at the end.
- **Verified at:** `dc5dec4`

## The question

A lease that only signers check does not stop a signer that was paused past its
lease and then resumes. Something the *edge* checks has to tell its output from
the new holder's. The plan offered two ways to carry a fencing token to the
edge: fold it into the epoch (`epoch = token << 32 | sequence`), or add a
manifest field and a new state-store mark.

**Recommendation: neither. Let the lease store issue the epoch.** The epoch
then *is* the fencing token, the edge already checks it, and nothing changes in
the format, in admission, in gossip or on any edge.

## What the edge checks today

For each `(producer_id, issuer_key_hash)` an edge records a high-water epoch
and the manifest digest at it (`hoike-core/src/state.rs`):

- an epoch below the mark is refused (`check_rollback`);
- the same epoch under another manifest is refused;
- an epoch more than `MAX_EPOCH_JUMP = 10_000` above the mark is refused;
- a chained bundle at `mark + 1` whose `prev_manifest_digest` is not the
  recorded digest is refused; a full bundle further ahead is admitted without
  the link (`check_continuity`).

That is a complete fencing check for any number that is **unique and
increasing across signers**. Today it is not: every signer computes
`local high-water + 1` (`orchestrate.rs`, `sign_ca_scope`) under the one
producer id `hoike-combined`, so two signers mint the same epoch with different
content, and which one an edge keeps is a race.

So the missing piece is not a second number for the edge to compare. It is one
place that hands out the first.

## Proposal

### One row per CA in a shared database

```
signer_lease(
  scope            -- producer_id ':' hex(issuer_key_hash), primary key
  holder           -- node name
  term             -- +1 on every change of holder
  expires_at       -- database clock
  epoch            -- last epoch issued
  confirmed_epoch  -- last epoch a holder was cleared to publish
  confirmed_digest -- its manifest digest
)
```

Every statement is a single-row compare-and-swap that uses the database's
clock (`now()`), never a signer's:

| Operation | Succeeds when | Effect |
|---|---|---|
| `acquire` | no holder, or `expires_at` has passed, or the caller is the holder | `holder`, `term + 1` on a change of holder, new `expires_at` |
| `renew` | caller holds `term` and it has not expired | new `expires_at` |
| `issue` | caller holds `term`, not expired | `epoch = max(epoch, caller's local high-water) + 1`, returned |
| `confirm` | caller holds `term`, not expired, and `epoch` is the one it was issued | `confirmed_epoch`, `confirmed_digest` |
| `release` | caller holds `term` | `expires_at = now()` |

### A signing pass

1. `issue` — get the epoch. No lease, no pass.
2. Read the source, sign, build and seal the bundle. `prev_manifest_digest`
   (when `chain_generations` is on) is the row's `confirmed_digest`, not the
   local one.
3. `confirm(epoch, manifest digest)`. **If it fails, discard the bundle.** It
   is never written, installed or announced.
4. Write, install, announce — as today.

Every path that signs goes through this: the scheduled loop, the urgent pass
(full or delta), `POST /api/admin/sign/*`. It sits beside the existing
`ctx.sources` + `control.hold()` rule: a node without the lease is held.

### Why this fences

- Two signers can never hold the same epoch: `issue` is serialised by the row.
- A signer paused in step 2 past its lease fails step 3 and publishes nothing.
- A signer paused *after* step 3 publishes late a generation it was cleared to
  publish while it held the lease. That generation is legitimate. The new
  holder's first generation has a higher epoch and chains to it by
  `confirmed_digest`, so an edge that takes them in either order ends on the
  new holder's: late-then-new follows the chain; new-then-late refuses the
  late one as a rollback.
- A new holder does not need to know what the old one last published. Its
  epoch comes from the row, so it is above everything issued — the case where
  a standby that is a few generations behind takes over and has its output
  refused as a rollback cannot happen, and the `behind_the_fleet` guard on
  manual activation has nothing to guard.
- One epoch ↔ at most one confirmed manifest. That is the plan's exit
  criterion ("never two accepted generations for one scope") stated as a
  database invariant.

An issued epoch that is never confirmed (crash, discarded pass) leaves a gap.
Edges already accept gaps in full bundles.

### Compared with the plan's two proposals

| | Epoch issued by the lease store (proposed) | `epoch = token << 32 \| seq` | Manifest field + state mark |
|---|---|---|---|
| Format / spec change | None | None, but epochs become 2³²-scale | New admission-relevant field; manifest extensions are "advisory only" (spec §2.2), so a new key and a format note |
| Edge change | None — 0.3.x edges are fenced too | `MAX_EPOCH_JUMP` must become token-aware; every edge upgraded before the lease is turned on | New mark, new rule, `(term, epoch)` ordering; un-upgraded edges are not fenced |
| Gossip, pull `need()`, foreign-signer check, `epochs_behind`, UI, `hoike_bundle_epoch` | Unchanged | Arithmetic on epochs stops meaning "generations" | All compare epochs alone and would need the term as well |
| Turning the lease off again | Keep counting from the last epoch | Stuck with 2³²-scale epochs for good | A scope that recorded a term must refuse a bundle without one, for good |
| New holder behind the old one | Cannot be: one counter | Ordered by token | Needs epochs to go backwards across terms, against "epoch is monotonic" (spec §2.2) |
| Cost | One more round-trip per pass | — | — |

Both alternatives exist to order two independent counters. One counter needs
no ordering.

`term` and `holder` can still go in the manifest's producer extensions
(`hoike.signer.term`, `hoike.signer.holder`) for the audit trail. Advisory,
never checked — which is what that map is for.

### Timing

- The holder renews at `ttl / 3`. It tracks its own deadline on a monotonic
  clock, started *before* the request that granted it, and treats the lease as
  lost `margin` before that deadline. Expiry is decided by the database's clock
  alone, so signer wall clocks are never compared with each other.
  Renewal must not depend on the pass: the pass at start renews from a thread
  of its own (`hoike_server::lease::renew_while`), and a pass started from a
  runtime task leaves its worker first (`off_the_worker`). As first built
  neither did, and a pass longer than `ttl - margin` could not publish
  (review of 0.4.0).
- Proposed defaults: `ttl = 60 s`, `margin = 15 s`, renew every 20 s. Takeover
  is then within about a minute plus one pass. Pre-signed responses make this
  unhurried: edges answer from the last generation for `validity −
  batch_interval` regardless.
- A database that cannot be reached means no `issue` and no `confirm`: **every
  signer stalls, none signs.** That is the design's "prefer a stall over a
  fork", and it makes the database a dependency of signing (not of serving).
  `HoikeSignerLeaseUnavailable` should fire well inside the outage budget.
  "Cannot be reached" has to include the database that accepts the
  connection and never answers. Each call is bounded by the clients' and the
  server's timeouts (connect, statement, lock, socket: `ttl / 6`, 1 to 5 s
  each) and, since the review of 0.4.0, by a deadline the caller keeps
  itself (three of those plus a second), after which the call is reported
  failed and its connection left behind. Without it a renewal waiting on
  such a server held the keeper, and with it the signing lock, for as long
  as the server liked. Proven against a stand-in connection only: the SQL
  lab has no test that freezes a real server mid-statement.

### Where the database comes from

PostgreSQL and MariaDB, through the connection and TLS code the issuance mirror
already has (`hoike-sign/src/mirror/`, `gate_tls`: `verify-full` or the
MariaDB equivalent, cleartext refused unless explicitly disabled). SQLite
cannot be shared and is refused.

A CRL-fed signer has no mirror, so the lease takes its own settings rather
than borrowing a CA's:

```toml
[signer.lease]
backend  = "postgres"            # or "mariadb"
dsn_env  = "HOIKE_LEASE_DSN"     # an environment variable name, as for the mirror
tls_ca   = "/etc/hoike/lease-ca.pem"
ttl_secs = 60
```

It builds only with `mirror-postgres` / `mirror-mariadb`. Configuring it in a
build without them is a startup error, not a silent no-lease.

### What happens to phase A

- `signer.standby` stays, meaning "do not compete for the lease".
  A node with `[signer.lease]` and no `standby` competes; while it does not
  hold the lease it behaves as a standby does today (follows bundles, may
  pull).
- `POST /api/admin/signer/activate` on a lease node is refused with a pointer
  to the lease; a planned handover is `POST /api/admin/signer/release`
  (Administrator, audited) on the holder.
- Foreign-signer detection stays on, as the check that does not depend on
  the database: it catches two signers pointed at different databases, or one
  with no lease configured at all. Not unchanged, as first written here: once
  every node announces what it holds, a holder that is behind hears of epochs
  the lease itself numbered, and with `stall` the new holder stopped in its
  first pass (review of 0.4.0). The holder now leaves out what its lease
  accounts for (`LeaseKeeper::accounts_for`): everything until one of its own
  generations is cleared, then anything older than its own. A stalled holder
  still renews and keeps the lease; whether it should hand it on is open.
- A new holder's first pass is a full generation. Delta passes resume after it.

## What this does not cover

1. **A database that loses committed writes** — an asynchronous replica
   promoted after a failover, or a restore from backup. `epoch` can go back,
   and a new holder can be issued an epoch that was already published. `issue`
   takes the caller's local high-water into account, and a node that followed
   the fleet has the published epochs, so this needs the database *and* the
   new holder to be behind. If it happens, edges refuse the duplicate as a
   fork (today's behaviour, alert `HoikeBundleForkRejected`) and the next pass
   clears it. The runbook has to say: synchronous replication for the lease
   table, and after a restore, `issue` once by hand above the fleet's epoch.
2. **An edge cut off from distribution** keeps serving what it has. No token
   changes that; the validity window bounds it.
3. **The window after `confirm`.** A holder cleared to publish and then paused
   publishes late. Its content was read before the pause, so it can lack a
   revocation the new holder's generation has. It is superseded as soon as the
   new generation arrives, and the new generation already exists by then.
4. **A hostile signer.** The lease orders honest signers that pause, crash and
   partition. A node with the seal key that ignores the lease is the seal
   key's problem, as now.
5. **etcd / Consul.** Not in the first cut. The trait is five operations; a
   second backend is a later, separate piece of work.

## Tests (replaces B5's list)

Deterministic, in-memory lease and fake clock, in `hoike-server`:

- holder paused in step 2 past the TTL, standby takes over, holder resumes —
  its `confirm` fails and nothing is published;
- holder paused after `confirm` — both generations exist, and an edge fed them
  in either order ends on the newer;
- store unreachable — neither node signs; reachable again — exactly one does;
- lease lost between `issue` and `confirm` on an urgent delta pass;
- crash after `issue` — the gap is admitted;
- store rolled back one epoch — the duplicate is refused as a fork and the
  next pass is admitted.

Then real processes: two `hoike serve` signers and an edge against a real
PostgreSQL and MariaDB (`HOIKE_REQUIRE_SQL_LEASE`, started by a lab script
like `scripts/sql-mirror-tls-lab.sh`), with `SIGSTOP` / `SIGCONT` as the
pause. Skips with a note when the database is absent, fails when the variable
is set.

## Decisions wanted before coding

1. **Accept "the lease store issues the epoch"** in place of the plan's B4
   proposals. Everything else follows from this.
2. **`[signer.lease]` as its own block** with its own DSN, rather than reusing
   a CA's mirror settings.
3. **Defaults:** `ttl = 60 s`, `margin = 15 s`.
4. **Advisory `hoike.signer.term` / `.holder` in the manifest** — yes or no.
   It changes bundle bytes for lease users only, and nothing reads it.

## Order of work, if accepted

1. `SignerLease` trait in `hoike-core` (the five operations above) and the
   in-memory implementation; `next_epoch` in `orchestrate` behind it, so a
   node without a lease keeps today's local counter. Simulation tests.
2. PostgreSQL and MariaDB backends on the mirror's connector; config,
   `hoike check` output, startup refusal without the feature.
3. Signer loop, urgent pass and admin sign paths; `release` endpoint; standby
   behaviour for a non-holder.
4. Metrics (`hoike_signer_lease_held`, `_term`, `_renew_failures_total`),
   alerts with promtool tests, `/api/admin/status`, runbook §5.
5. Two-process tests against real databases; CI job.

## A restored store (found while building)

The note says a store restored to an older state produces a repeated epoch
that "every edge refuses" and that the next pass clears. With
`chain_generations = true` it takes one pass more: the generation after the
repeat names the repeat as its predecessor, the edge never took the repeat,
and a chained generation exactly one epoch ahead with the wrong predecessor is
refused as a fork. The pass after that is more than one epoch ahead, needs no
link, and is admitted. `a_store_restored_to_an_older_state` in
`hoike-sign/tests/signer_lease.rs` runs it. It only arises when the new holder
was not level with the fleet, because the holder's own high-water mark is the
floor of every epoch it is issued; the runbook makes "bring every signer level"
the step after a restore.
