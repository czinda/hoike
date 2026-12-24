# C1 — Delta generations are not produced

- **Tracking:** [czinda/hoike#17](https://github.com/czinda/hoike/issues/17)
- **Class:** design promise not built · **Phase:** 4.1 · **Size:** L (3–4 weeks to build) / S (2 days to retire)
- **Decision needed:** **yes — open decision 1** (build the producer side, or declare deltas reader-only)
- **Decide together with:** [C5](C5-gossip-pull-on-announce.md) — both serve distribution
- **Verified at:** `d7dd932`

## Progress

**Built 2026-12-19, for urgent revocation, in a different shape from the build
plan below.** The plan had the signer run a full pass and diff it against the
previous generation, and the edge apply the delta and serve the result under a
new "the delta is sealed, so its output is trusted" rule. Two things were wrong
with that:

- a full pass re-signs every response, so every record differs and the delta is
  as large as the bundle;
- an edge-materialised bundle would have a manifest no signer sealed, which
  needs a second admission rule and gives every node a different manifest
  digest — breaking by-digest URLs, fork detection and generation chaining.

What was built instead:

- **Signer** — the urgent pass signs only the newly revoked certificates
  (`orchestrate::sign_ca_scope_delta`), lays them over the committed generation
  (`ahu::overlay`) to make the next full bundle, seals it, and writes the delta
  between the two (`ahu::build_delta`).
- **Format** — the delta carries the target bundle's manifest and seal
  (`ahu-format-spec.md` §4.1). `ahu::materialize` rebuilds the target byte for
  byte or fails.
- **Edge** — rebuilds the target and admits it through the unchanged
  `install_into`. No new trust rule; the same digest on every node.
- **Transport** — `/.well-known/ahu/delta/<digest>`, fetched by
  pull-on-announce when the announced URL names the node's held generation as
  the delta's base (a URL fragment; the gossip message is unchanged); a file in the bundle directory; `hoike import`.
- No chains: each delta is from the generation before it, so `max_chain` and
  chain policy are not needed. A node that missed a generation takes the full
  bundle.

Not built in that cut: deltas for scheduled passes, `changes_since` in the
sources (the source is still read in full), spec test vectors for a delta
(§8), any measurement on a large bundle or a real network.

Evidence: `crates/hoike-cli/tests/delta_generations.rs`,
`crates/hoike-core/tests/installation.rs`
(`a_running_responder_follows_a_delta_file`), `crates/hoike-core/src/install.rs`
and `crates/ahu/src/ops.rs` unit tests.

**Added 2026-12-23.** What that cut left open, and where it stands:

- **Scheduled passes** — `incremental_signing` makes a scheduled or on-demand
  pass sign only what changed and its share of renewals, and carry the rest
  of the committed generation forward. The bundle it publishes is whole; a
  running signer still writes a delta file for urgent passes only.
- **A delta by hand** — `ahu delta BASE TARGET -o OUT` builds the delta
  between two full bundles without a key, and `hoike sign --config PATH
  --delta-out FILE` runs one signing pass from a signer's configuration and
  writes the delta from the generation the node held. This is the
  air-gapped path. The enclave job signs a second generation with one more
  revocation and carries only the delta; the edge rebuilds the signer's
  bundle byte for byte and serves the revocation from it, and an edge
  holding another generation refuses the delta and is unchanged.
- **Spec vectors** — `testdata/wire-profile-0.1/delta-base.ahu`,
  `delta-target.ahu` and `delta.ahu` (spec §8, vectors 6 to 8), assembled
  independently of the writer. They found the writer encoding manifest
  extensions out of canonical order.

With that the exit criterion below is met. The enclave job's delta comes from
a pass run by hand, not from a running signer's urgent pass: nothing connects
an enclave's signer to its edge.

Still not built: delta chains (each delta is from the generation before it);
`changes_since` in the sources; a delta published or announced for a
scheduled pass; any measurement on a large bundle or a real network
([#31](https://github.com/czinda/hoike/issues/31)).

Evidence added: `crates/hoike-cli/tests/sign_pass.rs`,
`crates/hoike-sign/tests/incremental_signing.rs`,
`crates/ahu/tests/wire_profile.rs`, `scripts/enclave-smoke.sh` (CI job
`enclave`).

## What exists

| Piece | State |
|---|---|
| Format: `BundleType::Delta`, `Continuity`, `TOMBSTONE` flag, `BundleBuilder::add_tombstone` | Built (`ahu/src/manifest.rs:7`, `:66`; `index.rs:14`; `bundle.rs:240`) |
| Reader: `ahu::apply` / `apply_sealed` — base + deltas → a full bundle | Built (`ahu/src/ops.rs:119-312`) |
| `ahu::diff` | Reports only; does not build a delta (`ops.rs:43`) |
| Producer | **None.** `generate.rs:168`, `:354` hard-code `Full` with `prev_manifest_digest: None` |
| `RevocationSource::changes_since` | Zero production callers; both implementors ignore `since` and return the whole snapshot (`crl.rs:211`, `dogtag_sync.rs:1838`) |
| Serving | Admission rejects deltas, tombstones, a named base and non-zero `chain_length` before any state change (`hoike-core/src/admission.rs:130-160`) |
| `max_chain` | Removed from config, test-pinned (`hoike-core/tests/config_validation.rs:589`); `ops.rs:111 MAX_CHAIN_LENGTH = 24` only warns |
| Urgent revocation | An off-cycle **full** pass (`hoike-cli/src/main.rs:828-921`); the receiver logs "would pull delta" (`:457`) |
| Spec test vectors for deltas | "still to be supplied" (`ahu-format-spec.md:618`) |

Design text promising it: `hoike-design.md:215`, `:332`, `:432`, `:508`, `:655`.

## The decision

A delta only pays for itself when bundles are large and distribution is the
bottleneck. With per-certificate entries a 1 M-certificate P-256 bundle is in
the hundreds of megabytes and an ML-DSA-87 one is far larger (design §4.5), so
the case is real at scale — and absent for the small deployments hoike has
today. Without [C5](C5-gossip-pull-on-announce.md) there is also no transport
that would carry a delta automatically.

| | Build | Retire |
|---|---|---|
| Cost | 3–4 weeks; a new consistency surface on the edge | 2 days of documentation |
| Gains | Urgent revocations ship in kilobytes; §4.5 lever 3 becomes real | The design stops promising it |
| Risk | Chain handling is where forks and replays hide | Large-fleet distribution stays full-bundle |

**Recommendation:** build it in the minimal form below — *signer-side delta,
edge-side materialise* — which keeps the serving profile unchanged, and only
after C5's decision. If C5 is retired, retire this too and keep `ahu apply` as
an offline tool.

## Build plan — "materialise before serving" (superseded by Progress above)

The key simplification: **the edge never serves from a delta.** It applies the
delta to its committed full snapshot with the existing `apply_sealed`, and
admits the resulting full bundle through the unchanged admission path. No
overlay lookup, no chain tracking on the hot path, `validate_serving_profile`
untouched.

The catch is authentication: `apply_sealed` output is unsealed unless the
caller seals it, and an edge has no seal key. So the delta must commit to the
result:

**Task 1 — expected working-set digest (format).** The signer computes the
manifest digest of the full bundle that `apply(base, delta)` must produce and
places it in the delta manifest's extensions (the spec already reserves this,
`ahu-format-spec.md:460`). The edge applies, recomputes, compares, and installs
the materialised bundle as *authenticated by the delta's seal*. This needs
`apply` to be fully deterministic — pin that with golden vectors — and a spec
change. `hoike-core` gains `install_materialised(base_digest, delta_bytes)`.

**Task 2 — `ahu::ops::build_delta(base, target) -> Bundle`.** From two full
bundles: added and changed entries carried, removed entries as tombstones,
`base_manifest_digest = digest(base)`, `prev_manifest_digest` = previous delta
or base, `chain_length + 1`. Property test:
`apply(base, build_delta(base, target))` equals `target` entry-for-entry.

**Task 3 — signer production.** `GenerationConfig` gains
`base: Option<BaseRef>`. First cut: generate the full target as today, then
`build_delta` against the last committed snapshot
(`state_db/generations/<sha256>.ahu`, `state.rs:233`) — correct by
construction, no source changes, costs one full signing pass. Second cut
(optimisation, separately reviewable): implement `changes_since` for real on
the dogtag mirror via `Store::page_changes` (`mirror/mod.rs:362`) and sign only
changed entries. CRL sources keep the first cut.

**Task 4 — chain policy.** Restore `max_chain` (per CA, default 24) *on the
signer only*: when the chain would exceed it, emit a full. Every scheduled
`batch_interval` pass stays full; deltas are for urgent revocation only in the
first release. That bounds chains to the urgent passes between two scheduled
generations.

**Task 5 — CLI.** `hoike sign --delta --base BASE.ahu`; `--full` as the
explicit default. `ahu diff --emit-delta`. `hoike import` accepts a delta when
the base is the committed generation.

**Task 6 — urgent revocation emits a delta.** `urgent_revocation_pass`
(`main.rs:828`) produces a delta and a new config
`urgent_revocation = "delta" | "full" | false` (boolean `true` keeps meaning
`full`, so no deployment changes behaviour on upgrade).

**Task 7 — edge.** File-drop: `bundle_dir/<label>.delta.ahu` picked up by the
reload poll. With C5: fetched on announce. Either way → Task 1's install path.
Failure to apply (wrong base) is not an error state: the edge keeps serving and
waits for the next full.

**Task 8 — vectors, docs, metrics.** Spec vectors for add/replace/tombstone;
`hoike_bundle_delta_applied_total`, `hoike_bundle_delta_rejected_total{reason}`;
runbook section; README M2 row.

### Review focus

- A delta naming a base the edge does not hold is ignored, never an error loop.
- A replayed older delta must fail the epoch rule exactly as a full does.
- A materialised bundle must be byte-identical across platforms (determinism).
- An enclave can carry a delta across the gap and the import refuses it if the
  base differs.

## Retire plan

1. `hoike-design.md`: move delta production out of the present tense at
   `:215`, `:332`, `:432`, `:508`, `:655` into a "Not built" section.
2. `ahu-format-spec.md` §4: mark delta *production* as optional for
   implementers and state that the reference implementation does not produce
   them; keep the reader rules.
3. Delete `RevocationSource::changes_since` and `StatusChange` (dead API), or
   mark them `#[doc(hidden)]` with a note.
4. Change the log at `main.rs:457` — it promises behaviour that will not come.
5. README M2 and the site's Delivery Status row: "reader-side only, by decision".

## Exit criterion

Build: an urgent revocation on a signer reaches an edge as a delta, the edge
serves the revoked status from a materialised full bundle, and the enclave job
exercises the same over the air gap. Retire: no document describes delta
production in the present tense.
