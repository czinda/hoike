# C6 — response batching has no operator control and no published size curve

- **Tracking:** [czinda/hoike#22](https://github.com/czinda/hoike/issues/22)
- **Class:** design promise not built · **Phase:** 3.6 · **Size:** M (1–1.5 weeks)
- **Decision needed:** none to measure; one to ship (see "Decision gate")
- **Verified at:** `d7dd932`

## What exists

- `GenerationConfig::bucket_size` (`hoike-sign/src/generate.rs:31`, default 1)
  and `sign_and_add_entries` (`:617-660`): one signed response per bucket of N
  consecutive serials, stored once and aliased from every member's index
  record (`ALIAS|MULTI`).
- `CaConfig` exposes no such setting (`hoike-core/src/config.rs:232-322`), and
  orchestration builds `GenerationConfig { .., ..Default::default() }`
  (`orchestrate.rs:419`), so **every bundle hoike has produced uses bucket
  size 1.** `hoike sign` has no flag either.
- `crates/hoike-sign/examples/bench_batching.rs` measures bundle size and
  signing time for buckets 1–100 — with P-256, SHA-256 CertIDs only, no
  delegated responder certificate, and a fake seal. It is not in CI and no
  result is published. README M5 (`:770`) says so.
- Design §4.5 lever 2 (`hoike-design.md:326`) and open question 3 (`:673`):
  "make bucket size a tunable and publish the curve".

## Two things found while tracing it

1. **Batched responses lose their status label in metrics.**
   `presigned_status_label` calls `extract_status_from_response`, which errors
   when a response holds more than one `SingleResponse` (`live.rs:478`), so
   every batched answer is counted as `served` instead of good/revoked.
   **Fixed with [Q8](Q-performance-at-scale.md) part B:** the label is read
   with `hoike_sign::status_for_cert`, for the certificate the request names
   (`crates/hoike-server/tests/request_metrics.rs`).
2. **Buckets are consecutive serials** (snapshot order), not the CertID-prefix
   buckets the design describes. With sequential serials that means a response
   discloses the status of the requested certificate's issuance neighbours.

## Why this is not just a config key

Batching trades signer time and bundle size against **bytes per answer** — the
client receives N `SingleResponse`s to read one. For ML-DSA the signature and
the certificate dominate (an ML-DSA-87 signature is ~4.6 kB), so batching is
where the 160 GB estimate in the design comes down to something deployable.
But:

- RFC 5019 / RFC 9919 clients are specified against single-response answers.
  RFC 6960 permits extra `SingleResponse`s and a client must find its own;
  whether every client does is exactly what the
  [interop matrix](Q-client-interop-matrix.md) measures.
- Extra responses disclose other certificates' status (privacy, and for some
  PKIs an enumeration aid).
- The response must stay small enough for a GET-cacheable answer and CDN
  limits.

## Plan

**Task 1 — measure and publish the curve.** Extend `bench_batching` to a
matrix: algorithm (P-256, P-384, RSA-3072, ML-DSA-44/65/87) × CertID mode
(SHA-256, dual) × delegated certificate (none, typical) × bucket (1, 2, 4, 8,
16, 32, 64, 128) × population (10⁴, 10⁵, 10⁶). Output per cell: bundle bytes,
bytes per certificate, **bytes per answer on the wire**, signatures per second,
total signing time, peak RSS. Write `docs/batching-curve.md` with the tables,
two charts and the commands that reproduce them; record the machine. Use a real
seal. ML-DSA-87 at 10⁶ may need the result extrapolated from 10⁵ — say so if
done.

**Task 2 — client behaviour.** Add a "bucket = 8" column to the interop matrix
for every client: does it accept a multi-response answer for a single-CertID
request? Record per client.

**Decision gate.** With Tasks 1–2 in hand: ship the knob (Tasks 3–6), or
retire the lever — remove `bucket_size` from the public API and say "single
response per entry, by decision". The curve is published either way; that is
the part of the promise that is cheap and unambiguous.

**Task 3 — config.** `bucket_size` per CA (default 1, max 128 to start);
`hoike sign --bucket-size N`. Validation: refuse `> 1` together with
`nonce_policy = "live"` only if live extraction cannot handle it (it can —
`extract_status_for_cert`, `live.rs:420` — so add a test rather than a
restriction). Manifest already records what a reader needs (`MULTI`).

**Task 4 — bucket selection.** Decide and document: consecutive serials (best
compression locality, discloses neighbours) or CertID-hash-prefix buckets (the
design's intent: neighbours are pseudo-random). Recommendation: hash-prefix,
so a response never reveals issuance adjacency. Either is deterministic.

**Task 5 — fix the metrics label** for multi-response answers: carry the
status in the index entry or resolve it by CertID. Shared with
[performance](Q-performance-at-scale.md), which removes the per-request decode
altogether.

**Task 6 — conformance.** New tests in `hoike-server/tests/conformance.rs` for
a batched bundle: the answer contains the requested CertID exactly once;
`nextUpdate`/caching headers are still right; an `openssl ocsp` verification
of a batched answer; `bundle_verification` over batched bundles. Run the
dual-algorithm path too.

**Task 7 — docs.** Runbook §12 capacity guidance on choosing a bucket size,
config reference, design §4.5 and open question 3, README M5.

## Exit criterion

`docs/batching-curve.md` exists with reproducible figures, and either an
operator can set `bucket_size` with documented client-compatibility results,
or the design states that batching is not offered and why.
