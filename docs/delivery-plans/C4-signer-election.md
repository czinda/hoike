# C4 — there is no signer election or fencing

- **Tracking:** [czinda/hoike#20](https://github.com/czinda/hoike/issues/20)
- **Class:** design promise not built · **Phase:** 4.3 · **Size:** L (3 weeks) for the lease; S (2–3 days) for the manual runbook
- **Decision needed:** **yes — open decision 2** (implement the lease, or ship documented manual failover)
- **Verified at:** `d7dd932`

## Progress (2026-12-18)

Decision 2 is "both, in order". **Phase A is built. Phase B is built** (see
the end of this section).

- Runbook: `docs/operations.md` §5, "A standby signer", "Signer failover",
  "Chained generations". Both ways of bringing a standby level (following
  delivered bundles; `hoike import` into a stopped one) are run against two
  real `hoike serve` processes in `crates/hoike-cli/tests/signer_failover.rs`.
- `signer.standby` and `POST /api/admin/signer/activate`
  (`hoike-server/src/signer_control.rs`, `admin/signer.rs`). Beyond the plan:
  the standby follows its bundle directory like an edge, so its epoch is right
  at activation, and activation refuses while another node's announced
  generation is ahead of the standby's (`force` overrides).
- Foreign-signer detection: `weigh_generation_announcement`, audit
  `foreign_signer_seen` / `signer_stalled`, `hoike_signer_foreign_generation_total`,
  `hoike_signer_state`, three alert rules with promtool tests,
  `on_foreign_signer = "stall"`. The rule is "ahead of this node, or level
  with a different manifest" rather than the plan's "epoch ≥ its own", so the
  fleet re-announcing this node's own generation is not a sighting.
- Chaining: `signer.chain_generations`, **off by default**. The first chained
  generation after an upgrade was the open question in item 4: the 0.3.2
  reader refuses a chained full bundle after any missed generation, for good.
  The reader now admits a full bundle more than one epoch ahead without the
  link, and the setting waits until every edge is upgraded.

**Phase B (2026-12-19).** Built as
[C4-signer-lease-design-note.md](C4-signer-lease-design-note.md) proposes: the
lease store issues the epoch, in place of both B4 proposals below, so no edge,
format or gossip change was needed.

- `[signer.lease]` on PostgreSQL and MariaDB (`hoike-sign/src/mirror/lease.rs`),
  over the SQL mirror's connector and TLS gate; `hoike_core::lease` holds the
  rules and the node-side keeper.
- A pass is issue → sign → confirm → publish; a refused confirm discards the
  bundle. `SignerHold::NoLease`; a node without the lease follows like a
  standby and signs at once when it gains it.
- `POST /api/admin/signer/release`, the `lease` object in
  `GET /api/admin/signer`, `hoike check [--online]`, two metrics, five audit
  events, three alerts with promtool tests, runbook §5 "Signer lease".
- Tests: the cases in the design note's test plan on a simulated clock through
  the real signing path (`hoike-sign/tests/signer_lease.rs`); both SQL stores
  against real servers, including six connections racing for one lease; two
  `hoike serve` processes on one database with the holder stopped by SIGSTOP
  (`hoike-cli/tests/signer_lease.rs`); all of it in CI job `sql-mirrors`.

Not built: etcd and Consul (B1 named them as alternatives); the optional
manifest term/holder extension (design note decision 4); any test against a
clustered or managed database, a database failover, or a real partition.

Not done in phase A: detection between two signer *processes* over real gossip
is not in a test (the unit under test is fed the announcement); no web UI
page; `signer_activated` does not trigger a pass by itself.

## What exists (before phase A)

- Design §6.2 (`hoike-design.md:405-414`): one active signer per CA, "a lease
  in shared state (etcd, Consul, or a database row with a fencing token)",
  "prefer a stall over a fork".
- Code: a single-host `flock` on `state_db/.writer.lock`
  (`hoike-core/src/storage.rs:22-107`), taken by `serve`, `import` and
  `init-state`. No lease, election or fencing anywhere.
- The epoch is `high_water + 1` from the **local** state store
  (`orchestrate.rs:351-362`), and the producer id is the constant
  `"hoike-combined"` on every host (`:31`). Two signers therefore mint the same
  `(producer_id, epoch)` with different content.
- Signer bundles carry `prev_manifest_digest: None` (`generate.rs:183`), so
  `check_continuity` never fires; the only thing standing between two signers
  and a split fleet is the edge's same-epoch/different-digest rule
  (`state.rs:251`). That rule works — the edge rejects one of them
  (`reason="fork"`, alert `HoikeBundleForkRejected`) — but which one wins is a
  race, per edge.
- `docs/operations.md` has triage for the fork (`:391-406`) and no failover
  procedure. README `:819` says failover is manual.

## The decision

| | Manual failover (documented) | Lease with fencing |
|---|---|---|
| Effort | 2–3 days | ~3 weeks |
| New dependency | None | A shared store (PostgreSQL/MariaDB row first) |
| RTO | Human reaction time; bounded by the outage budget (`validity − batch_interval`) | Lease TTL |
| Split-brain protection | Procedure only | Mechanical, if the token is checked at the edge |

Pre-signed OCSP makes this less urgent than it looks: a dead signer does not
stop the fleet answering for `validity − batch_interval`, typically days. Most
sites can meet that with a human.

**Recommendation: do both, in this order.** Phase A (below) is needed whichever
way the decision goes, and is the complete answer to "retire". Phase B is the
"build", and should start only after A is in use.

## Phase A — manual active/standby, done properly (retire path, and prerequisite)

1. **Runbook §: Signer failover.** Preconditions (standby has the config, the
   keys or HSM access, and *no* running signer); how to prove the old signer is
   stopped (unit disabled, host fenced, HSM partition access revoked); state
   handover — restore the paired state-and-snapshot backup, or bootstrap the
   standby's state from the last published bundle with `hoike import`, so its
   next epoch is above the fleet's high-water mark; start; verify with
   `hoike check`, the first generation's epoch, and `/api/admin/gossip`
   (`epochs_behind`); fail-back. Every command exercised against real binaries,
   like the rest of the runbook.
2. **`hoike-signer-standby` guard.** A config flag `signer.standby = true`
   that makes a signer or combined node load everything, run the preflight
   ([C18](C18-check-validates-file-signing-keys.md)) and *not sign* until an
   operator runs `POST /api/admin/signer/activate` (Admin role, audit-logged)
   or restarts without the flag. That makes "warm standby" a real state rather
   than a stopped unit.
3. **Detect a second signer early.** The gossip generation table already shows
   per-node epochs. Add a signer-side check: on receiving a
   `GenerationAnnouncement` for a scope this node signs, from another origin,
   with an epoch ≥ its own → log at error, audit event `foreign_signer_seen`,
   metric `hoike_signer_foreign_generation_total`, alert rule. Optional
   `signer.on_foreign_signer = "stall"` stops signing — the design's "prefer a
   stall over a fork".
4. **Chain the signer's own generations.** Set `prev_manifest_digest` on every
   full generation. Edges then detect a fork by continuity as well as by epoch,
   and the audit trail gains a hash chain. (Also a prerequisite for
   [C1](C1-delta-generations.md).) Check `check_continuity` behaviour on the
   first chained generation after upgrade.
5. Design §6.2 and README: describe what is built.

## Phase B — lease with a fencing token (build path)

**B1. Lease trait** in `hoike-core`:

```rust
pub trait SignerLease: Send + Sync {
    fn acquire(&self, scope: &str, holder: &str, ttl: Duration) -> Result<Option<Lease>>;
    fn renew(&self, lease: &Lease) -> Result<bool>;
    fn release(&self, lease: Lease) -> Result<()>;
}
pub struct Lease { pub scope: String, pub holder: String, pub token: u64, pub expires_at: u64 }
```

`token` increases by one on every change of holder.

**B2. First backend: a SQL row.** PostgreSQL and MariaDB behind the existing
`mirror-*` features (a single-row compare-and-swap with the server's clock).
No etcd or Consul client in the first cut — the SQL backends already exist,
and a site running an HA signer pair is already running a shared database for
the mirror. **Blocked on the [SQL TLS connector](Q-sql-mirror-tls.md)**: a
lease over a cleartext connection is not acceptable. SQLite cannot be shared
and is refused.

**B3. Signer loop.** Acquire before a pass; renew at TTL/3; if a renewal fails
or the lease is within a safety margin of expiry, **do not publish** — discard
the pass. All timing on a monotonic clock, with the margin sized for clock
skew. A pass that outlives its lease is discarded after the fact.

**B4. The fencing token must reach the edge.** A lease that only the signers
check does not fence a paused-then-resumed signer. Put the token in the
manifest and have admission refuse a token lower than the highest seen for the
scope. Proposal: encode it in the epoch — `epoch = token << 32 | sequence` —
which needs no format change and gives total ordering for free; check it
against `MAX_EPOCH_JUMP = 10_000` (`state.rs:15`), which would have to become
token-aware. Alternative: a manifest extension key plus a new state-store
field. Settle this in a short design note before coding; it is the part that
is easy to get subtly wrong.

**B5. Tests.** A deterministic simulation with an in-memory lease and a fake
clock: holder pauses past TTL and resumes (its output must be rejected);
database partition (both stall — never both sign); clock skew at the margin;
crash between sign and publish. Then a two-signer integration test on the
compose example with a real PostgreSQL.

**B6. Operability.** `hoike_signer_lease_held{ca}`,
`hoike_signer_lease_token{ca}`, lease state in `/api/admin/status`, alerts for
"no holder for N minutes" and "holder flapping", a runbook section.

## Exit criterion

Retire (Phase A): a documented, rehearsed failover; a second signer is detected
and alerted within one gossip round. Build (Phase B): killing or pausing the
active signer in the two-signer test never produces two accepted generations
for one scope, and the standby takes over within the TTL.
