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
- **One run each.** No repetition, no variance.
- **HTTP/1.1, plain TCP.** No TLS, no HTTP/2, no load balancer.
- **Software keys.** No PKCS#11, no HSM, no RSA.
- **A synthetic population.** Random 16-octet serials, 2 % revoked, filled
  into a SQLite mirror; no directory and no CA.
- **Not measured yet:** allocations per request, reload pause, cold page
  cache, 10⁷ entries, ML-DSA-87, live nonce signing, a soak.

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
