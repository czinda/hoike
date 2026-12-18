# Q1 — the change feeds have never run against a real 389 DS

- **Tracking:** [czinda/hoike#24](https://github.com/czinda/hoike/issues/24)
- **Class:** not qualified · **Phase:** 3.2 · **Gap:** G2 · **Size:** L (2 weeks)
- **Decision needed:** none
- **Verified at:** `d7dd932`

## Progress (2026-12-18)

Done: a lab (`scripts/389ds-lab.sh`), the live suite
(`crates/hoike-sign/tests/dogtag_live.rs`, thirteen tests), the CI job
`dogtag-live` on 389 DS 2.5 and 3.1, the evidence in
[`docs/qualification/389ds.md`](../qualification/389ds.md), and fixes for the
seven defects the runs found. Matrix rows 1–9, 12, 13 and 14 are covered; row
7 covers a server restart only.

Open:

- **A Dogtag CA in the lab** (Task 1). The records are written by the tests.
  The CA image could not be pulled where this was done.
- Rows 10 (connection cut mid-refresh), 11 (directory restored from backup),
  15 (legacy checkpoint migration, live), and the cookie-invalidated and
  re-initialised halves of row 7.
- Task 3, scale and timing at 10⁵ and 10⁶ records.
- Task 7: the `reconcile_secs` backstop for changelog and syncrepl, and the
  `tls = "none"` default.
- The syncrepl feed cannot tell that a 389 DS retro changelog is not recording
  `nsuniqueid:targetUniqueId`; it then sees no changes. Documented, not
  detected.

## What exists

All four feeds (`changelog`, `timestamp`, `syncrepl`, `fullpoll`) live in
`crates/hoike-sign/src/dogtag_sync.rs` (3,815 lines) and are tested only by
unit tests that feed synthetic `ldap3::SearchEntry` values into a real SQLite
mirror (from `:2162`). There is no mock LDAP server, no LDIF fixture, and no
test, script or CI job that starts a directory server. A `#[cfg(test)]
offline` switch (`:543`) skips the directory entirely. The tests establish the
*classification logic*; they say nothing about what a directory actually sends.

Things only a real server can answer:

- retro changelog `changenumber` contiguity, trimming behaviour, and what a
  trimmed-past-the-cursor read really looks like;
- whether `cn=changelog` absent is always `rc 32`;
- `modifyTimestamp` resolution and equality at second boundaries (missed or
  duplicated rows at the cursor);
- RFC 4533 cookie format, cookie invalidation (`e-syncRefreshRequired`), and
  refresh-present vs refresh-delete phases as 389 DS implements them;
- paging limits (`nsslapd-sizelimit`, `nsslapd-lookthroughlimit`, simple paged
  results) on a 10⁵–10⁶ entry `ou=certificateRepository`;
- Dogtag's real attribute shapes: `certStatus` values, `revokedOn`,
  `revInfo`, serial encoding (decimal vs hex across PKI versions, and
  random serial numbers v3), `notAfter`;
- StartTLS and LDAPS against a real server certificate; minimum-privilege
  bind ACIs.

## Plan

**Task 1 — a reproducible lab** in `tests/lab/389ds/` (compose file +
scripts), runnable locally and in CI:

- `quay.io/389ds/dirsrv` (pin by digest) with the retro changelog plugin
  enabled, and a second instance with it disabled;
- a Dogtag CA on top of it (`quay.io/dogtagpki/pki-ca`, pinned) so the
  directory holds *real* certificate records — issue and revoke through the
  CA, not by hand-written LDIF;
- a seeding script: issue N certificates, revoke M, with a `--scale` option;
- versions: the 389 DS in RHEL 9 and RHEL 10 streams (2.x and 3.x), and the
  matching PKI 11.x; older PKI 10.x if an image exists.

Confirm image names and tags on first use; both registries' hosts are on this
project's allowlist.

**Task 2 — live test suite** `crates/hoike-sign/tests/dogtag_live.rs`, gated
by `HOIKE_TEST_LDAP_URL` and friends: skip with a note when unset, fail when
`HOIKE_REQUIRE_389DS` is set (the repository's pattern — never `#[ignore]`).
Remove nothing from the unit tests.

Scenario matrix — each row runs for every feed it applies to and asserts the
mirror contents **and** the generation's completeness claim:

| # | Scenario | Feeds |
|---|---|---|
| 1 | Initial load of N records | all |
| 2 | Issue, revoke, un-hold (`certificateHold` released) → next sync | all |
| 3 | Delete an entry in the directory | changelog, syncrepl, fullpoll (timestamp must *not* see it, and must say `partial` without `reconcile_secs`) |
| 4 | Signer down while the changelog is trimmed past its cursor (`nsslapd-changelogmaxage` short) | changelog → forced reconciliation |
| 5 | Changenumber gap (trim in the middle) | changelog |
| 6 | Retro changelog plugin absent | changelog → full-poll escalation with the warning |
| 7 | Cookie invalidated / server restarted / database re-initialised | syncrepl |
| 8 | Two modifications in the same second at the cursor boundary | timestamp |
| 9 | `reconcile_secs` elapsed and missed | timestamp → `partial`, audit event, metric |
| 10 | Connection dropped mid-refresh (kill the container, `tc`/proxy cut) | all → self-heal on next run |
| 11 | Directory restored from an older backup (rollback of the source) | all — record what happens; decide if it needs a guard |
| 12 | Size/lookthrough limit hit | fullpoll, timestamp |
| 13 | `tls = "ldaps"` and `"starttls"` with a pinned CA; wrong CA refused | all |
| 14 | Least-privilege bind DN (read-only ACI on the repository and changelog) | all |
| 15 | Migration from a legacy JSON checkpoint with a changelog feed | changelog |

**Task 3 — scale and timing.** At 10⁵ and 10⁶ records: wall time and peak RSS
for the initial load and for a 1 % incremental, per feed; load on the directory
(`cn=monitor` operation counts). Feeds the capacity section and the
[performance](Q-performance-at-scale.md) work.

**Task 4 — record the evidence.** `docs/qualification/389ds.md`: versions,
the matrix with pass/fail, captured LDAP exchanges for the interesting cases
(a trimmed changelog, a cookie refresh), and every behaviour that differed
from what the code assumed.

**Task 5 — fix what it finds.** Budget for it explicitly: this work exists to
find defects. Each one gets its own issue and a regression test in the live
suite *and*, where possible, a unit test built from the captured exchange.

**Task 6 — CI.** A `dogtag-live` job on the GitHub pipeline (service
containers), on pull requests that touch `dogtag_sync.rs`/`mirror/` and
nightly otherwise; it gates image publication once stable. Bring-up of a CA is
slow — cache the seeded directory as an LDIF/volume artifact.

**Task 7 — close the carried-over items** that this lab finally makes
testable: the `reconcile_secs` backstop for changelog and syncrepl (currently
accepted and ignored), and the LDAP cleartext default (F3) — with real TLS
tests in place, decide whether `tls = "none"` should require an explicit
opt-in like the SQL backends.

## Exit criterion

Every row of the matrix has recorded evidence on at least two 389 DS versions,
the job runs in CI with skips turned into failures, and the README/site "Live
389 DS" bullet is replaced by a link to the evidence.
