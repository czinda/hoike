# Q8 — no performance evidence at scale, and a hot path that does avoidable work

- **Tracking:** [czinda/hoike#31](https://github.com/czinda/hoike/issues/31)
- **Class:** not qualified · **Phase:** 3.5, 3.7 · **Gaps:** E1, E2 · **Size:** L (2–3 weeks)
- **Decision needed:** one, after measurement — whether to deploy the mmap reader on the serving path
- **Verified at:** `d7dd932`

## Progress (2026-12-27)

**Part A is partly built and Part B is done.** Figures, method and limits
are in [`docs/performance.md`](../performance.md); what the plan asked for
and what exists differ as follows.

- **A1 (load generator):** `hoike-perf signer-pass` (population, bundle,
  edge configuration, request corpus) and `hoike-perf load` (open loop,
  GET and POST, hit/miss mix, Zipf). **Not built:** HTTP/2, TLS, 10⁷
  entries.
- **A2 (micro-benchmarks):** `hoike-perf request-path` in place of
  `criterion` benches for lookup, parsing and response construction: the
  responder's own router driven in process, against the same loop with
  empty handlers. **Not built:** a bundle load and admission benchmark.
- **A3 (metrics per run):** throughput, latency percentiles, allocations and
  allocated octets per request (a counting allocator in the benchmark
  binary), resident set. **Not captured:** CPU per request, reload pause,
  page-cache footprint.
- **B1 (`ETag` and headers):** done with a side table in memory, no format
  change (`hoike_core::served::ServedBundle`). The two dates are rendered
  when a bundle goes into service. The digest is kept per record only for
  bundles whose responses average 1,024 octets or more, so **a P-256
  response is still hashed for every request** — measured, keeping it
  there would save 165 ns a request for 9 % more memory. The exit
  criterion's "no per-request SHA-256" is met for ML-DSA and not, by this
  decision, for small responses; `KEPT_DIGEST_MIN_MEAN_RESPONSE = 0` is
  the one-line change that meets it literally.
- **B2 (status label):** done in the side table, found on first use and
  kept for the generation, not carried in the index flags (no format
  change). Batched responses are labelled for the certificate asked for
  ([C6](C6-response-batching.md), finding 1).
- **B3 (copies):** one copy fewer, **not none, by decision.** The OCSP
  listener is plain HTTP with no write timeout; a body that borrows the
  bundle lets one client that stops reading hold a replaced generation in
  memory. `Bytes` from `lookup` waits for a bound on how long a response
  may take to send, and is now part of the Part C decision.
- **Beyond the plan:** the three per-request metric series are counted
  through per-thread handles; the CA's label and settings are borrowed
  from the configuration; a scope is found without building a key.
- **Found on the way:** the `alg` label of `hoike_certid_hash_alg_total`
  took its value from unauthenticated requests (unbounded series; fixed);
  the signature-preference parser had no test (four added); a miss now
  costs more than a hit; the macOS allocator, not hoike, sets the shape of
  the multi-thread figures.

Result, one thread, in process, the responder's own time: 4.6 → 2.0 µs and
62 → 18 allocations a request (P-256, 10⁶ entries); 6.6 → 2.0 µs (ML-DSA-87,
10⁵ entries). Over a loopback socket: 182,600 → 227,700 requests a second on
16 connections.

Open: Parts C, D, E and F as written, on Linux and on server hardware; the
candidates listed under "What is left" in `docs/performance.md` (a borrowed
request parser, the index search, the miss path).

## What exists

**Evidence:** `docs/operations.md` §12 (`:748-775`) gives single-host sizing
anchors (≈7,100 requests/s on 4 vCPU with 8 keep-alive connections, p99
3.24 ms, ≈62 MB RSS) and says outright that they are not a benchmark. There is
no `benches/` directory, no criterion, no load-test script, no memory-per-
million-entries figure. The design's 160 GB ML-DSA-87 estimate has never been
measured.

**Hot path (E1), per request, as it was before Part B** (see Progress):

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
