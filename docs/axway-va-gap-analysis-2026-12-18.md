# hoike vs. Axway Validation Authority — gap analysis and roadmap

- **Written:** 2026-12-18. **Re-baselined:** 2026-12-19 against `main` at
  `201abeb` (0.3.2 plus unreleased work). The first draft was checked against
  `9329706`; 36 commits landed after it and closed part of the list. Section 9
  records what changed.
- **Scope:** what hoike must build, qualify or decide to replace Axway
  Validation Authority (VA) in a large Dogtag/RHCS deployment, in what order.
- **Relationship to existing plans:** this is a competitive overlay on
  [`delivery-gap-analysis-2026-12-15.md`](delivery-gap-analysis-2026-12-15.md)
  and [`delivery-plans/`](delivery-plans/README.md). It does not replace them.
  Where an issue already exists, this document points at it and adds nothing.

## How to read the evidence

| Mark | Meaning |
|---|---|
| **V** | Verified in this repository (code, docs, `docs/status.toml` or issue tracker) on 2026-12-19. |
| **S** | Second-hand. Taken from an AI-assisted comparison dated 2026-12-18 that cited Axway documentation, the Common Criteria portal, Entrust nShield integration guides and Axway support articles. Not re-read here. |
| **U** | Unverified. The source comparison could not establish it either. Absence of evidence, not evidence of absence. |

Every Axway statement in this document is **S** or **U**. Nothing here should
be quoted externally about Axway until the **S** items are re-read at source
(section 8).

## 1. Bottom line

1. **The architectures match.** Axway's Responder/Repeater split is hoike's
   signer/edge split. Keyless serving, pre-signed responses and disconnected
   operation are parity, not differentiation (S).
2. **hoike's real gap is evidence, not features.** Of the capabilities Axway
   has and hoike lacks for OCSP, all but two now have an issue (the two are
   alerting integrations and Windows Server as a platform, both only if
   required). `docs/status.toml` has 37 capability records: 2 qualified
   "yes" (both packaging), 22 "partial", 13 "no". There is no hardware HSM
   run, no load test and no Windows client run (V).
3. **One technical problem dominates:** how fast a revocation reaches every
   edge at multi-million-certificate scale. The mechanisms now exist on
   `main`: pull-on-announce and delta generations for urgent revocation.
   Neither is in a release, neither is qualified beyond loopback, nothing
   measures the propagation time, scheduled passes still sign everything,
   and each edge still re-reads and re-verifies the whole bundle on every
   poll (V).
4. **The validation ecosystem is a separate product decision.** SCVP, path
   building and client-side validators are Axway's moat. hoike's README lists
   SCVP as not planned (V). Reversing that is roughly a second product.

## 2. Corrections to the source comparison

Checked against the repository. These change the roadmap.

| Claim in the comparison | Finding | Mark |
|---|---|---|
| Issues #17, #20, #21, #24, #26, #31, #53 cover the Phase 1 items | Correct. Titles and scope match. | V |
| "Automated HTTP CRL retrieval" is a gap with no home | Built on `main` (`714c4a9`, [#19]): conditional GET, cache, replay refusal. | V |
| "HSM-backed bundle sealing" is a gap with no home | Already [#30]. File-key seals (P-256, ML-DSA, RSA) shipped in 0.3.2. | V |
| Four-eyes, per-CA authorization, OIDC | Already [#43] and [#44]. | V |
| RHEL RPM, SELinux, OpenShift | Already [#15] and [#48]. RHEL support starts at RHEL 10 by owner decision. | V |
| Windows CryptoAPI interoperability | Already inside [#28]. | V |
| Responder certificate enrolment and renewal | Already inside [#54] and [#50]. | V |
| "Memory-mapped serving" must be built | The reader exists (`ahu/src/mmap_bundle.rs`) and nothing in the server uses it. The open question is deployment, gated on measurement in [#31]. | V |
| Edge re-reads and re-verifies the whole bundle every 15 s | Correct (`docs/operations.md` §12: ≈100 ms at 50,000 entries). | V |
| Urgent revocation runs a full pass | Was correct. `urgent_revocation = "delta"` now signs only the newly revoked certificates (`729f30d`, unreleased, off by default). | V |
| P-384, P-521, RSA-PSS response signing | Correct for software keys and SoftHSM2/Kryoptic tokens. Vendor HSMs untested. | V |
| Edge RAM ≈ 3 × bundle size; linear sizing table to 10 M | Extrapolation. No memory-per-million figure exists ([#31]). Do not plan hardware from it. | V |
| Incremental signing cuts signing work by 99.97 % | Overstated. See section 4. | — |
| Signed audit logs: hoike "partial" | No hash chain or signature on audit records, and no syslog/journald sink in the crates. Closer to "absent". Now [#75]. | V |

## 3. Gap matrix

Ordered by what blocks an Axway replacement soonest. "New" means no issue
exists.

### 3.1 Revocation freshness and distribution

| Axway capability | Mark | hoike today (V) | Tracked |
|---|---|---|---|
| Automatic Responder → Repeater replication | S | Built on `main`, off by default: bundles served at `/.well-known/ahu/`, pull-on-announce with a host allow-list. Missing: a node's first bundle, a catalog, a TLS fetch test, a compose example. Qualified "no". | [#21] |
| Incremental OCSP database generation on new serials | S | Scheduled and on-demand passes still sign every response. | [#17] (widening) |
| Incremental handling of revocations | U | Built on `main`, off by default: the urgent pass signs only new revocations and publishes a delta beside the full bundle. Tested between processes on loopback only. | [#17] |
| Fleet view of repeater currency | U | Per-node epoch and `epochs_behind` over gossip. No source-to-edge latency metric. No `/healthz` or `/readyz`. | [#53] |
| Published availability record (99.999 % cited for one deployment) | S | No stated recovery objectives. | [#53] |

### 3.2 Signer availability and key protection

| Axway capability | Mark | hoike today (V) | Tracked |
|---|---|---|---|
| Redundant production responders | S | Manual standby built on `main`: `standby = true`, activation route, second-signer detection with an optional stall, chained generations. No automatic failover; the lease is a design note awaiting a decision. | [#20] phase B |
| Vendor-tested HSMs (nShield Connect XC, nShield 5C with VA 5.2) | S | SoftHSM2 and Kryoptic only. Luna and nShield untested. | [#26] |
| HSM-held keys for all trust-bearing signatures | U | Response keys: yes. Seal keys: file only. | [#30] |
| Database transport security | U | Built on `main`: verified TLS for both backends, tested in CI against a lab. Qualified "partial". | [#25] |

### 3.3 Revocation and issuance sources

| Axway capability | Mark | hoike today (V) | Tracked |
|---|---|---|---|
| CRL import over HTTP and LDAP on a schedule | S | HTTP and HTTPS fetch built on `main`. No LDAP fetch. | [#19] (HTTP, built); [#76] (LDAP) |
| Serial-number file for positive issuance, random serials supported | S | SQL issuance mirror with four change feeds. Change tracking is by changelog number, timestamp or sync cookie, never by serial order, so random (RSNv3) serials need no design change. Run against live 389 DS 2.5 and 3.1 in CI, which found and fixed seven defects. No Dogtag CA in the lab; records are written in Dogtag's form. | [#24] |
| LDAP integration | S | Built, qualified "partial" (see above). | [#24], [#54] |
| Delta, partitioned and indirect CRLs | U | Partitioned CRLs listed as untested conformance. | [#51] |

### 3.4 Administration and operations

| Axway capability | Mark | hoike today (V) | Tracked |
|---|---|---|---|
| Web console and API | S | Seven-page PatternFly console over an admin REST API. | — |
| Enterprise admin authentication | U | Local accounts with bcrypt hashes in the config file. No LDAP, OIDC or certificate login. | [#44] |
| Separation of duties, per-CA rights | U | Global roles. No approval workflow. | [#43] |
| Signed audit logs | S | Structured audit events on a tracing target. No integrity protection, no remote sink. | [#75] (takes over item 6 of [#44]) |
| SNMP, syslog, mail alerting | U | Prometheus metrics, alert rules and a Grafana dashboard. | **new** if required |
| Upgrade and restore procedures | U | Documented; not tested across releases. | [#49] |

### 3.5 Platform and assurance

| Axway capability | Mark | hoike today (V) | Tracked |
|---|---|---|---|
| Common Criteria certificate (VA Server 5.2, 2024-07-15; HSM use excluded from the evaluated configuration) | S | Three self-assessed Security Target drafts. No evaluation. | [#33] |
| FIPS posture | S (configuration-specific) | AWS-LC built `non-fips`. `FipsStatus` always reports `NotValidated`. No approved-mode switch. | [#33] |
| RHEL and Windows Server | S | Distroless Debian image, untested RPM spec, hardened systemd units. No Windows build. | [#15], [#48]; Windows **new** if required |
| Client interoperability in production | S | OpenSSL, NSS, Go, Java and Python clients query a running server in CI. Windows, macOS, .NET, GnuTLS, browsers and stapling servers untested. | [#28] |
| Vendor support and lifecycle | S | Not established. | [#48] (lifecycle statement) |

### 3.6 Validation ecosystem

| Axway capability | Mark | hoike today (V) | Tracked |
|---|---|---|---|
| SCVP responder | S | Declared out of scope in the README. | [#77], decision first |
| Certificate path construction and validation | S | Seal admission does pins or one direct-issued CA only. No general path builder. | [#77] |
| Desktop Validator (Windows) | S | None. | [#77] |
| Server Validator (Apache and others) | S | None. | [#77] |
| Validator Toolkit / Java SDK | S | None. | [#77] |

## 4. The dominant problem: signing cost versus freshness

The source comparison treats incremental generation as one feature. It is
three, and they pay off differently.

| Lever | What it saves | Limit |
|---|---|---|
| **Incremental signing** — carry forward unchanged signed responses | Signatures per pass | Every response must still be re-signed before its `nextUpdate`. The floor is *certificates ÷ validity window*, whatever the batch interval. |
| **Delta distribution** — ship only changed entries | Bytes on the wire and edge install time | Built for urgent passes; the pull transport fetches the delta when it holds the base. |
| **Cheaper edge reload** — verify the seal once, map the bundle | Edge CPU per poll | Needs the mmap reader on the serving path ([#31]). |

Worked example, 2 million certificates (arithmetic, not measurement):

- Full passes every 5 minutes: 2 M signatures per pass, about 6,700 per second
  sustained. That is the cost of today's design if revocation latency is
  bought with a short batch interval.
- Incremental signing with 24-hour validity: every response is refreshed once
  a day, about 23 signatures per second, plus changes. Latency is then set by
  change detection and distribution, not by signing throughput.

So the saving is real but it comes from decoupling revocation latency from the
refresh cycle, not from signing 530 responses instead of 2 million. Response
batching ([#22]) is the other lever on signature count and should be measured
on the same harness.

Deltas as built cover urgent revocation only: that pass keeps every other
response of the committed generation, and scheduled passes still sign
everything. At multi-million scale on an HSM that leaves the scheduled pass
as the bottleneck. The carry-forward machinery now exists, so the remaining
step is smaller than when this was first written. **Recommendation:** widen
[#17] so scheduled passes reuse unexpired signed responses too, after the
Stage 0 numbers show what a full pass costs.

### 4.1 Would a Redis or Valkey tier help?

The source material proposes benchmarking three configurations: PostgreSQL
alone, PostgreSQL plus Redis, and PostgreSQL plus Valkey, with the cache fed
by change data capture and consulted by the signers.

What the code does today (V, `origin/main` at `9329706`):

- **No request path reads a database.** Edges answer from the loaded bundle.
  Live nonce signing also takes the certificate's status from the loaded
  bundle (`hoike-sign/src/live.rs:4`), not from the mirror.
- **The mirror has two readers:** the signer's batch pass and the admin
  serials API. Both are scans and pages, not high-rate point lookups.
- **There is no Redis or Valkey backend.** Configurations B and C cannot be
  run without writing one.

A cache tier speeds up point lookups. hoike has no hot point-lookup path for
it to speed up, so the expected gain is small and the cost is certain: a
second store on the trust path whose staleness must be bounded. The proposed
"PostgreSQL lookup under 2 ms" and "live signer-assisted lookup under 50 ms"
targets do not correspond to any current hoike request path.

The useful measurement is narrower and needs no new backend. On the Stage 0
harness, split a signer pass at 2 million entries into mirror read, signing
and bundle write. A cache is only worth prototyping if mirror read is a
material share of the pass on PostgreSQL. With HSM signing it is unlikely to
be, since each signature costs far more than each row read.

If a cache is ever built, the source material's safety rules are the right
ones and match hoike's completeness model: never infer `good` from a missing
cache entry, never sign `good` from cache data whose freshness is unproven,
and fall back to the SQL mirror.

## 5. Where hoike is ahead

| Area | State | Mark |
|---|---|---|
| Post-quantum responses: ML-DSA-44/65/87, dual-algorithm bundles, client negotiation | Built. Axway equivalent not established. | V / U |
| Sealed, portable bundles with anti-rollback | Built. Axway equivalent not established. | V / U |
| Native Dogtag/389 DS change feeds into a SQL mirror | Built, unqualified. | V |
| Open source, inspectable trust path | Yes. | V |
| Prometheus-native observability with shipped alert rules | Built. | V |

The first three are only advantages once qualified. An unqualified PQC path
does not beat a certified classical one in a federal procurement.

## 6. Roadmap

Three stages, each ending in something a relying party can depend on. Sizes
are from the delivery plans where they exist (S under a week, M one to two
weeks, L more, one engineer). Sizes on new items are rough estimates.

### Stage 0 — Evidence base (no decisions needed, start now)

Nothing after this stage can be claimed without it.

| Item | Issue | Size |
|---|---|---|
| Load harness, hot-path cleanup, memory per million entries, RSA-3072 and ML-DSA bundle sizes | [#31] | L |
| Signer-pass breakdown at 2 million entries: mirror read, signing, bundle write, on SQLite and PostgreSQL | [#31] | part of L |
| Source-to-edge propagation latency as an exported metric; health and readiness endpoints | [#53] | M |
| Live-directory remainder: a real Dogtag CA in the lab, random (RSNv3) serials in the matrix | [#24] | M |
| Client matrix remainder: Windows CryptoAPI, .NET, stapling servers | [#28] | M |
| Pull and delta across real hosts: TLS fetch test, first-bundle bootstrap, compose example | [#21], [#17] | M |
| Token-agnostic PKCS#11 suite (needs no hardware) | [#26] | part of M |

**Exit:** published capacity figures at 2 million entries, a measured
propagation number, and a client matrix with no unexplained failure.

### Stage 1 — Stand beside Axway (parallel responder for selected CAs)

hoike signer plus edges answer for a subset of CAs while Axway stays primary.

| Item | Issue | Size |
|---|---|---|
| Release pull-on-announce and urgent deltas (both on `main`, unreleased) | [#21], [#17] | release |
| Incremental signing on scheduled passes (scope widened per section 4) | [#17] | M |
| mmap reader on the serving path, if Stage 0 data supports it | [#31] | decision |
| CRL fetch from an LDAP directory ([#19] is built) | [#76] | S–M |
| Delegated responder certificate enrolment against RHCS | [#54] | part of L |
| RPM built and installed in CI; UBI image; SELinux enforcing | [#15], [#48] | M, M–L |
| Fleet freshness view | [#53], [#57] | M |

**Exit:** revocation visible on every edge within a stated bound at 2 million
entries, demonstrated on the Stage 0 harness. Proposed bound to validate:
60 seconds at P99. That number is a target, not a result.

### Stage 2 — Replace the Responder

hoike becomes the system of record for OCSP signing.

| Item | Issue | Size |
|---|---|---|
| Hardware HSM qualification (device and provider to be named) | [#26] | M + access |
| Seal keys on a PKCS#11 token | [#30] | M |
| Signer fencing lease (mirror TLS is built; design note awaits a decision) | [#20] phase B | L |
| Separation of duties and per-CA permissions | [#43] | L |
| Federated and certificate login, lockout, session controls | [#44] | M–L |
| Tamper-evident audit records and a remote sink | [#75] | M |
| Upgrade, back-out and restore tests (power-loss model is built; no real block layer yet) | [#49], [#27] | M, S |
| Responder certificate lifetime and clock-error behaviour | [#50] | M |
| Release signatures, SBOM, provenance | [#47] | M |
| FIPS-module deployment and certification decision | [#33] | programme |

**Exit:** a signer failover drill and an HSM-backed run, both written up under
`docs/qualification/`, and an admin plane that passes a separation-of-duties
review.

### Stage 3 — Validation authority (decision required before any work)

The decision is [#77]. No component has its own issue until it is made.

| Item | Issue | Size |
|---|---|---|
| RFC 5280 path building and validation library | [#77] | L+ |
| SCVP responder (RFC 5055, DPV and DPD) | [#77] | L+ |
| Windows revocation provider | [#77] | L+ |
| Web-server validation module | [#77] | L |
| Client SDK | [#77] | L |

This stage is larger than Stages 0–2 together and needs its own design. The
source comparison's proposed crate split (`hoike-pkix`, `hoike-trust`,
`hoike-policy`, `hoike-discovery`, `hoike-scvp`) is a reasonable starting
shape, nothing more. Path validation is trust-anchor code and warrants a
dedicated security review.

## 7. Decisions for the owner

| # | Decision | Recommendation |
|---|---|---|
| 1 | Is SCVP in scope? The README says no; the replacement goal implies yes. | Keep it out until Stage 2 exits. Record it as a deliberate later stage, not "not planned". Tracked in [#77]. |
| 2 | Widen [#17] from urgent-only deltas to incremental signing on every pass? | Yes. Section 4. |
| 3 | Operational store at scale: SQLite per CA, or PostgreSQL? Add a Redis/Valkey tier? | PostgreSQL for multi-CA fleets, now that mirror TLS is built. Do not build a cache backend for a three-way benchmark. Measure the signer-pass breakdown first (section 4.1) and prototype a cache only if mirror read dominates. |
| 4 | Which HSM, and who provides it? | Whichever the target deployment runs. nShield is the one Axway is documented against (S). |
| 5 | Is Windows Server a target platform for the responder? | No. Qualify Windows as a client ([#28]) only. |
| 6 | Which certification, and who sponsors it? | Open in [#33]. Axway's certificate is the procurement bar. |
| 7 | Do target relying parties use a directly trusted responder certificate rather than a CA-delegated one? | Find out before Stage 1. It changes the certificate work in [#54]. |
| 8 | Should the signer lease issue the epoch, as the design note in `5bd44dc` proposes? | Open in [#20]. Decide before Stage 2. |

## 8. Before quoting any of this externally

Re-read at source, then upgrade **S** to **V** or strike the row:

- The Common Criteria certificate for VA Server 5.2: date, evaluated
  configuration and the HSM exclusion.
- The Entrust nShield integration guide: VA version, HSM models, operating
  systems.
- Axway's serial-number-file and incremental-generation documentation.
- The availability figure and the deployment it describes.

Not covered by the source comparison at all, so no claim is made either way:
Axway's current release and support dates, licensing, CRL serving or
mirroring, alerting integrations, post-quantum plans, and whether it supports
a directly trusted responder model.

The source comparison's 82-to-62 scorecard is one reviewer's judgement and is
not reproduced here.

## 9. What changed between the draft and the re-baseline

Landed on `main` between `9329706` and `201abeb`, all unreleased:

| Item | Issue | State now |
|---|---|---|
| Mirror TLS for PostgreSQL and MariaDB | [#25] | Built, CI lab |
| Change feeds against live 389 DS | [#24] | Built, seven defects fixed, no Dogtag CA yet |
| Power-loss and process-death tests | [#27] | Built against a POSIX model |
| CRL source by URL | [#19] | Built |
| Signer standby, second-signer detection, chained generations | [#20] phase A | Built |
| Bundle retrieval route and pull-on-announce | [#21] | Built, off by default |
| Delta generations for urgent revocation | [#17] | Built, off by default |
| ML-DSA verified by Bouncy Castle, Go and Python | [#29] | Built |

Untouched since the draft, and so the front of the queue: performance at
scale ([#31]), the propagation-latency metric and health probes ([#53]),
hardware HSM ([#26]), PKCS#11 seal keys ([#30]), the admin plane ([#43],
[#44], [#75]) and platform delivery ([#15], [#48]).

[#15]: https://github.com/czinda/hoike/issues/15
[#17]: https://github.com/czinda/hoike/issues/17
[#19]: https://github.com/czinda/hoike/issues/19
[#20]: https://github.com/czinda/hoike/issues/20
[#21]: https://github.com/czinda/hoike/issues/21
[#22]: https://github.com/czinda/hoike/issues/22
[#24]: https://github.com/czinda/hoike/issues/24
[#25]: https://github.com/czinda/hoike/issues/25
[#26]: https://github.com/czinda/hoike/issues/26
[#27]: https://github.com/czinda/hoike/issues/27
[#28]: https://github.com/czinda/hoike/issues/28
[#29]: https://github.com/czinda/hoike/issues/29
[#30]: https://github.com/czinda/hoike/issues/30
[#31]: https://github.com/czinda/hoike/issues/31
[#33]: https://github.com/czinda/hoike/issues/33
[#43]: https://github.com/czinda/hoike/issues/43
[#44]: https://github.com/czinda/hoike/issues/44
[#47]: https://github.com/czinda/hoike/issues/47
[#48]: https://github.com/czinda/hoike/issues/48
[#49]: https://github.com/czinda/hoike/issues/49
[#50]: https://github.com/czinda/hoike/issues/50
[#51]: https://github.com/czinda/hoike/issues/51
[#53]: https://github.com/czinda/hoike/issues/53
[#54]: https://github.com/czinda/hoike/issues/54
[#57]: https://github.com/czinda/hoike/issues/57
[#75]: https://github.com/czinda/hoike/issues/75
[#76]: https://github.com/czinda/hoike/issues/76
[#77]: https://github.com/czinda/hoike/issues/77
