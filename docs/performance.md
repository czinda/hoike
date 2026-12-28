# Performance

First measurements from the `hoike-perf` harness (tracking:
[czinda/hoike#31](https://github.com/czinda/hoike/issues/31), plan:
[Q8](delivery-plans/Q-performance-at-scale.md)). This page states what was
measured, how, and what the figures do not show. It replaces nothing yet:
the sizing anchors in `operations.md` §12 stand until the limits below are
closed.

## Limits of these figures

- **One laptop, loopback.** Driver and responder share a 12-core Apple M3 Pro
  (36 GB, macOS 26.7); they compete for cores, and no network is involved.
  These are not capacity figures for a server.
- **macOS only.** Nothing here was run on Linux, where the allocator, the
  scheduler and the network stack are different ones. "Threads" under
  "Request path" names one place where that is known to matter.
- **One run each**, except under "Request path", where every figure is the
  median of three runs taken in turn with the build it is compared against.
- **HTTP/1.1, plain TCP.** No TLS, no HTTP/2, no load balancer.
- **Software keys.** No PKCS#11, no HSM, no RSA.
- **A synthetic population.** Random 16-octet serials, 2 % revoked, filled
  into a SQLite mirror; no directory and no CA.
- **Not measured yet:** reload pause, cold page cache, 10⁷ entries, ML-DSA-87
  anywhere but the in-process request path, live nonce signing, a soak.

## Method

```bash
cargo build --release -p hoike-perf -p hoike-cli

# One signing pass, timed by phase; --out keeps what an edge needs.
target/release/hoike-perf signer-pass --entries 1000000 --out /var/tmp/perf

target/release/hoike init-state --config /var/tmp/perf/hoike.toml
target/release/hoike serve --config /var/tmp/perf/hoike.toml &

# Saturation (closed loop), then fixed rates (open loop).
target/release/hoike-perf load --corpus /var/tmp/perf/requests.corpus --rate 0
target/release/hoike-perf load --corpus /var/tmp/perf/requests.corpus --rate 100000
```

`signer-pass` runs the signer's own code: rows come out of the issuance
mirror through `mirror::Store`, become a `StatusSnapshot`, are signed by
`produce_bundle_timed` and published with the atomic, fsynced write. Filling
the mirror is setup and is reported apart from the pass.

`load` is open-loop: request *i* is due at `start + i / rate` and latency is
counted from that instant, so a stall delays the requests behind it in the
figures as it would in production. The schedule is kept by a dedicated
thread. An earlier version used the async runtime's timer, which has
millisecond resolution and rounds up; it reported 1.5 ms per request against
a responder that answers in 29 µs. Any driver that paces with a millisecond
timer has this error.

`request-path` drives the responder in process, with no socket; it is
described with its figures under "Request path" below.

## Signer pass (commit `201abeb` plus this branch)

One thread; ECDSA P-256 unless stated; SHA-256 CertIDs; one signature per
certificate unless stated.

| Entries | Algorithm | Pass | Signing | Mirror read | Signatures/s | Bundle | Peak RSS |
|---|---|---|---|---|---|---|---|
| 100,000 | ECDSA P-256 | 4.6 s | 94.9 % | 1.4 % | 22,900 | 34 MiB | 177 MiB |
| 1,000,000 | ECDSA P-256 | 44.2 s | 93.0 % | 2.5 % | 24,300 | 343 MiB | 1.65 GiB |
| 2,000,000 | ECDSA P-256 | 88.2 s | 93.2 % | 2.4 % | 24,300 | 686 MiB | 3.08 GiB |
| 100,000 | ML-DSA-65 | 27.0 s | 98.0 % | 0.2 % | 3,800 | 343 MiB | 1.16 GiB |
| 1,000,000 | ECDSA P-256, 10 per response | 7.8 s | 59.4 % | 12.8 % | 21,500 | 200 MiB | 2.82 GiB |

What this shows:

1. **Signing is the pass.** 93 % of a two-million-entry pass is signatures,
   on one thread. (These rows are the single-thread baseline; see
   "Parallel signing" below.)
2. **The mirror read is 2–3 %** (2.1 s for two million rows from SQLite). A
   faster store in front of the signer cannot shorten the pass noticeably.
3. **A full pass of two million certificates takes 88 s**, so a five-minute
   full-regeneration interval fits on one core with room to spare, and a
   one-minute interval does not.
4. **The signer holds about 4.5 times the bundle in memory** (3.08 GiB for a
   686 MiB bundle).
5. **Batching ten per response cuts the pass 5.7-fold** and the bundle by
   42 %, at the price of larger responses and of the batching caveats in
   [C6](delivery-plans/C6-response-batching.md).

## Parallel signing (`[signer] sign_threads`)

Signing ran on one thread. Each response is signed on its own, so
`sign_and_add_entries` now splits the work across `sign_threads` threads
(default 1) and adds the records in the order one thread would have: with a
deterministic signature (ECDSA, RFC 6979) the index and data sections are
byte-identical at any thread count, which a test asserts.

Same machine (6 performance and 6 efficiency cores, other processes
running, load average 4–7 during the runs); ECDSA P-256, one million
entries unless stated:

| Threads | Signing | Pass | Signatures/s | Speed-up of signing |
|---|---|---|---|---|
| 1 | 44.0 s | 47.2 s | 22,700 | 1.0 |
| 2 | 23.3 s | 26.5 s | 43,000 | 1.9 |
| 4 | 11.7 s | 14.9 s | 85,500 | 3.8 |
| 6 | 8.1 s | 11.1 s | 122,800 | 5.4 |
| 8 | 7.0 s | 10.0 s | 143,100 | 6.3 |
| 12 | 5.8 s | 8.6 s | 171,100 | 7.5 |

- **Two million entries, 8 threads: 20.3 s** (88.2 s on one thread). Signing
  is 69 % of that pass; the mirror read, at 2.3 s, is now 11 %.
- **ML-DSA-65, 100,000 entries, 8 threads: 5.0 s** (27.0 s on one thread),
  23,000 signatures a second.
- Peak memory is unchanged within noise (1.57 → 1.79 GiB at one million).
- Scaling is near-linear over the six performance cores and flattens once
  the efficiency cores are in use.
- With a PKCS#11 key the token's session pool bounds the useful thread
  count (`session_pool_size`); not measured here.

What is left of a parallel pass is serial: the mirror read, building
`SingleResponse`s, and assembling the bundle — about 3 s per million
entries together.

## Edge, one million entries (343 MiB bundle)

Start to listening, with seal verification: 0.8 s.

| Load | Rate (req/s) | p50 | p99 | p99.9 | max |
|---|---|---|---|---|---|
| POST, closed loop, 1 connection (100,000 entries) | 34,000 achieved | 29 µs | 42 µs | 51 µs | 0.2 ms |
| POST, closed loop, 16 connections | 168,000 achieved | 88 µs | 244 µs | 506 µs | 14.9 ms |
| POST, open loop, 32 connections, 5 % misses | 100,000 | 50 µs | 629 µs | 7.6 ms | 9.5 ms |
| POST, open loop, 32 connections, 5 % misses | 160,000 | 79 µs | 11.6 ms | 20.5 ms | 21.8 ms |
| GET, open loop, 32 connections | 100,000 | 41 µs | 103 µs | 164 µs | 0.9 ms |

Saturation on this machine is near 170,000 requests a second with the driver
taking cores from the responder. At 160,000 the tail has gone; at 100,000 it
holds.

## Finding: the reload poll, not the request path, drives edge memory

An edge re-reads its bundle directory every 15 s
(`HOIKE_RELOAD_INTERVAL_SECS`). Each poll runs a full reload whether or not
the file changed (`ResponderState::reload` → `load_scope_map`):

1. read the whole file into memory;
2. copy its sections into a new `Bundle`;
3. hash the sections and verify the seal;
4. re-serialize the bundle (`StateStore::snapshot` → `to_bytes`), hash it,
   read the committed snapshot back from disk and compare the two;
5. swap the new bundle in and drop the old one.

That is four or five bundle-sized buffers alive at once, about 0.6 s of one
core per poll at one million entries, every 15 s, on an idle node.

Measured on the 343 MiB bundle, **with no requests at all**, sampling the
resident set every 5 s for 90 s: it moved between 348 MiB and 1,607 MiB, and
the log shows seven loads. With the poll pushed out
(`HOIKE_RELOAD_INTERVAL_SECS=3600`) and the same load as above:

| | Default poll (15 s) | Poll pushed out |
|---|---|---|
| Resident set under load | 1.2–1.9 GiB, stepping | 351 MiB, flat over four rounds |
| Closed-loop throughput, 16 connections | 168,000 req/s | 193,000 req/s |
| POST 100,000 req/s, p99 (third round) | 629 µs | 132 µs |

So the steady-state cost of serving is about one bundle of memory (351 MiB
for 343 MiB), and the earlier guess here — allocator retention from the two
per-request response copies — was wrong. Both costs of the poll grow with
the bundle: at ten million entries a poll would hold on the order of
15 GiB transiently and take several seconds, four times a minute.

### Fixed on this branch

The interval polls (edge, standby signer) now call
`ResponderState::reload_if_changed`, which compares each bundle file's size,
modification time, device and inode with what startup or the last poll
loaded and returns early when they match. `write_atomic` publishes by
rename, so a new generation is always a new inode. A reload that fails is
not remembered and is retried on every poll, as before; `reload` itself
(admin reload, signing paths) stays unconditional. A file rewritten in place
with the same size inside one timestamp tick would go unnoticed.

Measured after the change, default 15 s poll, same bundle:

- **Loads:** one at startup and none in the following minutes, where the
  old build logged seven in 90 s; a bundle republished by rename was loaded
  at the next poll.
- **Resident set:** 353–399 MiB after load, flat across rounds. Straight
  after startup it reads about 1.17 GiB until the allocator hands back the
  startup load's buffers (file read, bundle, snapshot serialization) — the
  startup peak of roughly three bundle sizes is unchanged.
- **Latency:** not compared. The machine was busy with other processes
  during these runs (load average 8–10) and the rounds disagreed with each
  other by more than the effect being measured.

## Request path (`hoike-perf request-path`)

`load` measures what a client sees, and over a socket most of that is the
kernel and the HTTP stack: about 30 µs a request on one connection, of which
the responder's own code is a few. A change to the responder shows there as
one number, with nothing to say which piece of work it came from.
`request-path` drives the router `hoike serve` binds, in process, and
reports time and allocations per request. The same loop also runs against a
router whose handlers answer with nothing; the difference is the
responder's own work, "own" below.

```bash
cargo build --release -p hoike-perf --features hoike-perf/metrics
cargo build --release -p hoike-cli --features metrics

target/release/hoike-perf signer-pass --entries 1000000 --out /var/tmp/p256
target/release/hoike-perf signer-pass --entries 100000 --alg ml-dsa-87 \
    --out /var/tmp/mldsa87
target/release/hoike init-state --config /var/tmp/p256/hoike.toml

target/release/hoike-perf request-path --config /var/tmp/p256/hoike.toml \
    --corpus /var/tmp/p256/requests.corpus --metrics
```

Time is the median of 20 batch means over a million requests a thread.
Allocations are counted by the benchmark's own global allocator, on the
thread that served the request; they do not depend on the machine.
`--metrics` installs the Prometheus recorder as `hoike serve` does in a
released build. The harness alone costs about 0.6 µs and 19 allocations for
a POST.

Two bundles: ECDSA P-256 with 10⁶ entries (343 MiB, 311-octet responses) and
ML-DSA-87 with 10⁵ entries (469 MiB, 4,870-octet responses). Machine as
above, other processes running (load average 3–7).

### Before and after the hot-path changes

Issue 31, part B. One thread, POST unless stated. Each cell: the responder's
own nanoseconds per request · allocations · octets requested from the
allocator.

| Bundle | Metrics | Before | After |
|---|---|---|---|
| P-256 | on | 4,599 · 62.0 · 6,569 | 1,965 · 18.5 · 2,948 |
| P-256 | off | 2,994 · 41.0 · 4,609 | 1,764 · 18.0 · 2,873 |
| ML-DSA-87 | on | 6,610 · 62.0 · 24,803 | 1,963 · 18.5 · 7,844 |
| ML-DSA-87 | off | 4,805 · 41.0 · 13,728 | 1,707 · 18.0 · 7,433 |
| P-256, GET | on | 4,798 · 63.0 · 6,680 | 2,288 · 19.5 · 3,059 |
| P-256, 10 % misses | on | 4,528 · 60.5 · 6,302 | 2,064 · 19.5 · 2,931 |
| P-256, 90 % misses | on | 3,167 · 48.5 · 4,176 | 2,301 · 26.9 · 2,775 |

With the harness included, one thread answers 382,000 requests a second in
process where it answered 192,000 (P-256), and 375,000 where it answered
138,000 (ML-DSA-87). The size of the signature no longer shows in the time.

About half an allocation a request in the "After" column is the first
request for a record (see B2 below). With every record served once before
measuring (`--warmup 1000000`) it is 18.0 allocations, and 4 % less time
than the same session's default run: 2,038 ns against 2,124 for P-256,
1,932 against 2,031 for ML-DSA-87.

**Over a socket** the same two builds, as `hoike serve` with metrics, on the
P-256 bundle: POST, closed loop, 15 s, median of three. (Not comparable with
the table under "Edge" above, which is an older build without metrics.)

| Connections | | Requests/s | p50 | p99 | p99.9 |
|---|---|---|---|---|---|
| 1 | before | 29,500 | 33 µs | 47 µs | 57 µs |
| 1 | after | 34,600 | 28 µs | 42 µs | 51 µs |
| 16 | before | 182,600 | 83 µs | 171 µs | 205 µs |
| 16 | after | 227,700 | 66 µs | 141 µs | 172 µs |

The three runs of each row agree within 2 %. The gain per request is larger
here than in process: about 5 µs on one connection against 2.6 µs. Why was
not investigated; allocations and cache misses plausibly cost more with a
socket read between two requests than in a tight loop.

### What each change is worth

Each change was put back on its own in an otherwise final build and run in
turn with that build (one thread, metrics on; the final build measured
2,124 ns for P-256 and 2,031 ns for ML-DSA-87 in that session).

| Put back | P-256 | ML-DSA-87 |
|---|---|---|
| B2: the stored response decoded for every request, to label the request counter | +1,432 ns, +14.5 allocations | +1,715 ns, +14.5 |
| B1: the response hashed for every request, for the `ETag` | still done, see below | +1,513 ns |
| B1: `ETag`, `Cache-Control` and the two dates formatted for every request | +650 ns, +11 | +662 ns, +11 |
| B3: the response copied a second time into the body | within noise (−38 ns), +1 | +66 ns, +1 (4,870 octets) |
| The three metric series looked up by label for every request | +139 ns, +9 | not run |
| The signature-preference extension's OID parsed from text for every request | +58 ns | not run |

The rest of the difference (some 350 ns for P-256) is the per-request copies
of the CA's label and settings, a scope key built by joining the two issuer
hashes, the digest OID written out as text and a second clock read; these
were not measured apart.

- **B2.** A record's status is found the first time the record is served and
  kept with it for the generation: one octet a record. It is read by
  `hoike_sign::status_for_cert`, for the certificate the request names, so a
  response that covers several certificates is counted as what it says about
  that one; such responses were all counted as `served` before. Only a
  build with metrics asks.
- **B1, headers.** The two dates are a property of the bundle's window and
  are rendered when the bundle goes into service. `ETag` and `Cache-Control`
  are written into buffers on the stack. The values are unchanged, octet for
  octet (`conformance_http_*` in `crates/hoike-server/tests/conformance.rs`).
- **B1, digest.** The digest is kept with the record — 32 octets — only for
  bundles whose responses average 1,024 octets or more. That is 0.7 % more
  memory for ML-DSA-87 and saves 1.5 µs a request. For P-256 it would be
  9 % more memory (32 MB a million entries): measured, keeping it saves
  165 ns a request, 8 % of the responder's own time and under 1 % of a
  request over a socket. So **a P-256 response is still hashed for every
  request**, by decision; the threshold is
  `hoike_core::served::KEPT_DIGEST_MIN_MEAN_RESPONSE`.
- **B3.** One copy, not none. The body could borrow the bundle's memory, but
  the OCSP listener is plain HTTP with no write timeout, and a client that
  stops reading would then hold a whole replaced generation in memory for
  as long as it likes. Going by the second copy put back, a copy costs one
  allocation and, at 4,870 octets, 66 ns. Borrowing waits for a bound on
  how long a response may take to send; it belongs with the memory-map
  decision (plan Q8, part C).
- **Metric handles.** `hoike_requests_total`,
  `hoike_request_duration_seconds` and `hoike_certid_hash_alg_total` are
  counted through handles each thread keeps (`obs.rs::kept`), in place of a
  registry lookup with freshly built label strings for every request. With
  six threads leaving them out costs 164 ns a request and 8 % of the
  throughput. This was not in the plan; the profile put it there.

Measuring found one defect. The `alg` label of
`hoike_certid_hash_alg_total` was the digest OID as the request carried it,
also for requests answered `unauthorized`, which anyone can send: every
distinct OID became a time series the node kept until it was restarted. The
label is now the OID for SHA-1 and SHA-224/256/384/512 and `other` for
anything else.

### Threads

P-256, metrics on unless stated. Requests a second are all threads together,
in process, harness included.

| Threads | Own, before | Own, after | Requests/s, before | Requests/s, after |
|---|---|---|---|---|
| 1 | 4,599 ns | 1,965 ns | 192,000 | 382,000 |
| 2 | 6,802 ns | 2,950 ns | 239,000 | 443,000 |
| 4 | 8,997 ns | 3,642 ns | 370,000 | 770,000 |
| 6 | 7,620 ns | 3,763 ns | 660,000 | 1,203,000 |
| 6, metrics off | 5,019 ns | 3,389 ns | 915,000 | 1,276,000 |
| 6, ML-DSA-87 | 10,423 ns | 3,604 ns | 494,000 | 1,266,000 |

Nothing here waits on I/O, so a second thread should double the throughput
and does not: the harness alone goes from 0.6 µs a request on one thread to
1.6 µs on two. A program that does nothing but allocate and free 19 blocks
in a loop shows the same shape on this machine (412 ns on one thread, 1,082
on two, 1,662 on four, 715 on six), so most of this is the macOS allocator
and says little about Linux. Until this is run there, read the multi-thread
rows as a lower bound and the allocation counts as the figure that carries
over: 44 fewer for every request.

### What is left

A profile of the final build (P-256, one thread, metrics on) puts the
responder's time in:

| Share | Work |
|---|---|
| 27 % | Parsing the request: the owned `x509-ocsp` decode, re-encoding the CertID, hashing it for the entry key — about 10 allocations |
| 22 % | The index search: 20 probes of a binary search across a million records |
| 21 % | Hashing the response, which is also the first touch of the record's memory; the hash alone is 8 % |
| 10 % | Building the response: 7 allocations (body, header map, four header values) |
| 5 % | The three metric series |
| 4 % | Two clock reads for the latency histogram and one for the validity window |

Candidates, none of them taken here:

- **A borrowed request parser.** The largest share and about 10 of the 18
  allocations. It is the code that reads untrusted input; replacing it is a
  change to review on its own.
- **The index search.** Entry keys are SHA-256 outputs and so uniformly
  distributed; a prefix table over the sorted index would replace most of
  the probes. The layout matters to the memory-map decision, so it belongs
  there.
- **The miss path.** A request for a serial the bundle does not hold now
  costs more than a hit — about 2.3 µs and 28 allocations against 2.0 µs
  and 18.5 — because the CertID is decoded twice more, for the key under
  the other NULL-parameter encoding and for the scope's parameter check. A
  bundle built from a CRL alone holds the revoked certificates, so there
  most requests are misses. Every such answer also writes a
  `request_rejected` audit event, which this benchmark does not see
  (nothing subscribes).
- **Shared counters.** Each request clones the server's state, which is
  four to six `Arc`s, and on POST takes the request's header map by value
  (the harness figure carries that one too). Whether the shared counters
  limit scaling is a question for a Linux run.
