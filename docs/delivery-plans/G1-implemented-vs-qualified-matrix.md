# G1 — "Done" conflates implemented with qualified

- **Tracking:** [czinda/hoike#34](https://github.com/czinda/hoike/issues/34)
- **Class:** documentation / qualification · **Phase:** 3.1 · **Size:** S (1–2 days), then maintained
- **Decision needed:** none
- **Verified at:** `d7dd932`
- **Progress (2026-12-17):** tasks 1, 2, 4 and 5 are done — `docs/status.toml`,
  `scripts/status-table.py`, the generated README table, the CI check and the
  contributing rule. Task 3 (the site renders the same file) is open.

## What exists

The README milestone table (`README.md:757-773`) marks M0–M5, Post, Ops and
Mirror as "Done" behind one caveat sentence (`:759`). Phase 1 qualified the M2
and M5 rows' wording. The Delivery Status page on the site is the honest
version, but it is a second document maintained by hand in another repository,
pinned to a different commit (`HOIKE_REF`), and has already drifted once
(PatternFly — see [B4](B4-prerelease-dependencies.md)).

## Plan

**Task 1 — one machine-readable source of truth.** `docs/status.toml` in this
repository: one record per capability —

```toml
[[capability]]
id          = "feed.changelog"
title       = "389 DS retro changelog feed"
implemented = "0.3.0"
tests       = ["crates/hoike-sign/src/dogtag_sync.rs#gap_detection_forces_reconciliation"]
qualified   = "no"            # no | partial | yes
evidence    = []              # links to docs/qualification/*.md, CI job names
tracking    = "czinda/hoike#NN"
notes       = "Unit-tested with synthetic entries; never run against a directory."
```

Capabilities at the granularity an operator chooses by: each revocation
source and feed, each key backend × algorithm, each mirror backend, seal
algorithms, serving profile, gossip functions, admin API groups, each
packaging format, each client in the interop matrix.

**Task 2 — generate the tables.** A small script (`scripts/status-table.sh`
or an `xtask`) renders the README's milestone section as a two-axis table —
*implemented* × *qualified*, with evidence links — and a `--check` mode that
fails CI when the README is stale (the same pattern as
`scripts/third-party-licenses.sh --check`).

**Task 3 — the site consumes the same file.** `hoike-dev` renders Delivery
Status from `status.toml` at `HOIKE_REF` instead of hand-written tables, so
the two cannot disagree. Open the corresponding issue in `czinda/hoike-dev`.

**Task 4 — the rule.** `CONTRIBUTING.md`: a pull request that adds a
capability adds its record with `qualified = "no"`; only a pull request that
adds evidence (a `docs/qualification/` record or a gating CI job) may change
it. "Done" is not a permitted value.

**Task 5 — seed it** from the plans in this directory: every `Q-*` plan's exit
criterion is the evidence that flips a `qualified` value.

## Exit criterion

No row in the README or on the site reads "Done" without naming its evidence;
both are generated from one file; CI fails when they drift.
