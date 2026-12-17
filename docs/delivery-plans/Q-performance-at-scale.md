# Q8 — no performance evidence at scale, and a hot path that does avoidable work

- **Tracking:** [czinda/hoike#31](https://github.com/czinda/hoike/issues/31)
- **Class:** not qualified · **Phase:** 3.5, 3.7 · **Gaps:** E1, E2 · **Size:** L (2–3 weeks)
- **Decision needed:** one, after measurement — whether to deploy the mmap reader on the serving path
- **Verified at:** `d7dd932`

## What exists

**Evidence:** `docs/operations.md` §12 (`:748-775`) gives single-host sizing
anchors (≈7,100 requests/s on 4 vCPU with 8 keep-alive connections, p99
3.24 ms, ≈62 MB RSS) and says outright that they are not a benchmark. There is
no `benches/` directory, no criterion, no load-test script, no memory-per-
million-entries figure. The design's 160 GB ML-DSA-87 estimate has never been
measured.

**Hot path (E1), per request, still present:**

| # | Work | Where |
|---|---|---|
| 1 | Copy the response out of the bundle (`to_vec`) | `hoike-core/src/router.rs:228` |
| 2 | Copy it again into the HTTP body (`clone`) | `hoike-server/src/handlers.rs:520` |
| 3 | SHA-256 of the response for the `ETag` | `handlers.rs:473` |
| 4 | Format `Cache-Control`, `Last-Modified`, `Expires` | `handlers.rs:459-521` |
| 5 | With metrics: full DER decode to label good/revoked | `handlers.rs:345` |

The design says "never allocate per request on the hot path"
(`hoike-design.md` §5). `MmapBundle` (`ahu/src/mmap_bundle.rs`) exists and is
used by nothing in the server.

## Plan

### Part A — a harness first (nothing is optimised before it is measured)

**A1. Load generator.** `tests/perf/`: a bundle generator for N = 10⁵, 10⁶,
10⁷ entries per algorithm (extend `ahu/examples/generate_test_bundle.rs`; real
signatures for a sample, repeated payloads are *not* acceptable because they
defeat cache behaviour — generate honestly at 10⁶ and state any extrapolation
at 10⁷); a request corpus of pre-encoded OCSP requests with a hit/miss mix and
a Zipf option; a driver (`oha` or `wrk2`-style constant-rate, open-loop, so
coordinated omission does not flatter the tail) for GET and POST, HTTP/1.1
keep-alive and HTTP/2, with and without TLS.

**A2. Micro-benchmarks.** `criterion` benches for `lookup`, request parsing,
response construction, and bundle load/admission (seal verification of a
multi-GB bundle is a startup-time number operators need).

**A3. Metrics captured per run:** throughput at saturation; p50/p99/p99.9 at
50 % and 80 % of saturation; RSS and page-cache footprint; allocations per
request (`dhat` or a counting allocator in a bench build); CPU per request;
bundle load and reload time; reload pause (does a hot swap stall requests?).

### Part B — the cheap wins (E1)

**B1. `ETag` and headers at admission.** Compute the response digest once when
the bundle is admitted, and store the header values per bundle (they depend on
the bundle's window, not the request). Option: put the digest in the index
record at *generation* time — a format question; start with an in-memory side
table to avoid one.

**B2. Status label without a decode.** The status is known at generation time.
Carry it in the index flags (two spare bits; check `index.rs:11-14` and the
spec's flag table) or in the same side table. Also fixes the mislabelled
batched responses ([C6](C6-response-batching.md)).

**B3. One copy fewer, then none.** Return `bytes::Bytes` (a refcounted slice
of the loaded bundle) from `lookup` instead of `Vec<u8>`; the body then
borrows the bundle's memory. With `ArcSwap` already holding the scope map,
lifetime is straightforward: the `Bytes` keeps its bundle alive across a
reload.

Each of B1–B3 lands with before/after numbers from Part A.

### Part C — the mmap question (decision)

**C1.** Wire `MmapBundle` behind a config switch (`storage.bundle_backing =
"heap" | "mmap"`), run Part A on both at 10⁶ and 10⁷ entries, cold and warm
page cache, and under memory pressure (cgroup limit below bundle size).
**C2.** Decide on the numbers. Expected: mmap wins on RSS, startup and reload
for large bundles; costs tail latency on a cold cache. Known hazards to rule
on: a bundle file replaced or truncated under a live mapping (`SIGBUS`) —
serving must map the immutable snapshot under `state_db/generations/`, never
the published path; and `MAP_PRIVATE` semantics on network filesystems.
**C3.** Ship the default the evidence supports, or retire the reader from the
serving story and say "heap-backed, by decision".

### Part D — scale figures to publish

**D1. Edge capacity table:** requests/s, p99, RSS per million entries, for
ECDSA P-256, RSA-3072, ML-DSA-65 and ML-DSA-87; single response per entry and
(if C6 ships) batched.
**D2. The 160 GB estimate:** confirm or correct, with the arithmetic shown.
**D3. Signer throughput:** signatures/s and full-generation wall time at 10⁶,
software keys per algorithm; PKCS#11 on SoftHSM2 and Kryoptic as lower bounds,
a hardware figure when [Q3](Q-hardware-hsm.md) allows. This yields the real
minimum `batch_interval` per population — a number the runbook needs.
**D4. Live nonce signing:** requests/s per signer core and per HSM session.
**D5. Multi-host:** 3 edges behind a load balancer, and a soak (24 h at 50 %
saturation with reloads every 15 minutes: no RSS growth, no fd leak, no tail
drift).

### Part E — keep it from regressing

A reduced benchmark in CI (10⁵ entries, 60 s) on a dedicated or at least
consistent runner, failing on a >15 % throughput or p99 regression against a
stored baseline; the full suite on release tags, results attached to the
release. Shared CI runners are noisy — if no stable runner exists, record
results per release instead of gating, and say so.

### Part F — publish

`docs/performance.md`: method, hardware, kernel and tuning, commands, raw
result files, and the limits of the claim. Replace runbook §12's anchors with
measured tables; update the design's sizing section.

## Exit criterion

No per-request SHA-256 or DER decode on the serving path; published,
reproducible figures for requests/s, p99 and memory per million entries for
ECDSA and ML-DSA-87; the 160 GB estimate confirmed or corrected; a decision on
mmap recorded with the data behind it.
