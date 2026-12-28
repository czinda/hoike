# Delivery plans

One plan and one issue for every item the
[Delivery Status](https://hoike.dev/doc/releases/delivery-status) page lists as
open, unbuilt or unqualified. Source register:
[`docs/delivery-gap-analysis-2026-12-15.md`](../delivery-gap-analysis-2026-12-15.md).

- **Written:** 2026-12-17, against `main` at `d7dd932`, five commits past the `v0.3.1` tag.
- Every plan was checked against the code at that commit; file and line
  references are from it and will drift.
- Sizes: **S** under a week, **M** one to two weeks, **L** more. They are
  estimates for one engineer and include tests and documentation.
- Items the page lists as closed or decided are not here: C14 (glibc floor
  stays at 2.38), C15 (musl cannot `dlopen`; inherent), C16 (licence texts,
  fixed in 0.3.1).

## Open defects

C11, C12, C17 and C18 are fixed on `main` after 0.3.2 (see the changelog's
Unreleased section); their plans stay here as the record of what was built.

| ID | Item | Plan | Issue | Size | Decision needed |
|---|---|---|---|---|---|
| C11 | `check_interval_hours` is a dead setting — **fixed** | [C11-key-rotation-check-interval.md](C11-key-rotation-check-interval.md) | [czinda/hoike#11](https://github.com/czinda/hoike/issues/11) | S | — |
| C12 | Duplicate entry key from a padded serial repeat — **fixed** | [C12-serial-padding-duplicate-entry.md](C12-serial-padding-duplicate-entry.md) | [czinda/hoike#12](https://github.com/czinda/hoike/issues/12) | S | — |
| C17 | Unrecognised `server.mode` accepted — **fixed** | [C17-server-mode-validation.md](C17-server-mode-validation.md) | [czinda/hoike#13](https://github.com/czinda/hoike/issues/13) | S | — |
| C18 | `hoike check` ignores file signing keys and `[crypto]` policy — **fixed**, with the combined-mode start (plan step 3) | [C18-check-validates-file-signing-keys.md](C18-check-validates-file-signing-keys.md) | [czinda/hoike#14](https://github.com/czinda/hoike/issues/14) | M | — |
| D2 | RPM spec never built or installed | [D2-rpm-build-and-install.md](D2-rpm-build-and-install.md) | [czinda/hoike#15](https://github.com/czinda/hoike/issues/15) | M | Vendored offline build (recommended) or network-only |
| B4 | Pre-release `cms`; PatternFly range | [B4-prerelease-dependencies.md](B4-prerelease-dependencies.md) | [czinda/hoike#16](https://github.com/czinda/hoike/issues/16) | S | **Decision 5** |

## Design promises that are not built

Each plan has a build path and a retire path. "L / S" is build / retire.

| ID | Item | Plan | Issue | Size | Decision needed |
|---|---|---|---|---|---|
| C1 | Delta generations — **built** (an urgent revocation travels as a delta; scheduled passes sign only what changed; a delta between any two generations by hand, carried across the air gap in the enclave job; edges rebuild the full bundle); a running signer publishes none for scheduled passes, no chains, no `changes_since`, nothing at scale | [C1-delta-generations.md](C1-delta-generations.md) | [czinda/hoike#17](https://github.com/czinda/hoike/issues/17) | L / S | Decided: build |
| C2 | Dogtag/RHCS REST source | [C2-dogtag-rest-source.md](C2-dogtag-rest-source.md) | [czinda/hoike#18](https://github.com/czinda/hoike/issues/18) | L / S | **Decision 3** |
| C3 | CRL source by URL — **built** (decision 4: build) | [C3-crl-http-fetch.md](C3-crl-http-fetch.md) | [czinda/hoike#19](https://github.com/czinda/hoike/issues/19) | M | **Decision 4** |
| C4 | Signer election and fencing — **built** (phase A: standby, detection, chaining; phase B: SQL lease that issues the epoch); unqualified on clustered databases | [C4-signer-election.md](C4-signer-election.md) | [czinda/hoike#20](https://github.com/czinda/hoike/issues/20) | S then L | **Decision 2** |
| C5 | Gossip pull-on-announce — **first cut built** (route, puller, repeated announcements); no catalog, loopback tests only | [C5-gossip-pull-on-announce.md](C5-gossip-pull-on-announce.md) | [czinda/hoike#21](https://github.com/czinda/hoike/issues/21) | L | With decision 1 |
| C6 | Batching control and size curve | [C6-response-batching.md](C6-response-batching.md) | [czinda/hoike#22](https://github.com/czinda/hoike/issues/22) | M | After measurement |
| C10 | Multi-CertID requests — **done**, profile-only (`server.multi_certid`) | [C10-multi-certid-requests.md](C10-multi-certid-requests.md) | [czinda/hoike#23](https://github.com/czinda/hoike/issues/23) | S | Confirm profile-only exit |

## Not qualified

| ID | Item | Plan | Issue | Size | Decision needed |
|---|---|---|---|---|---|
| Q1 | Live 389 DS | [Q-389ds-live-qualification.md](Q-389ds-live-qualification.md) | [czinda/hoike#24](https://github.com/czinda/hoike/issues/24) | L | — |
| Q2 | PostgreSQL/MariaDB TLS connector | [Q-sql-mirror-tls.md](Q-sql-mirror-tls.md) | [czinda/hoike#25](https://github.com/czinda/hoike/issues/25) | M | — |
| Q3 | Hardware HSM | [Q-hardware-hsm.md](Q-hardware-hsm.md) | [czinda/hoike#26](https://github.com/czinda/hoike/issues/26) | M + access | Which device, who provides it |
| Q4 | Power-loss durability | [Q-power-loss-durability.md](Q-power-loss-durability.md) | [czinda/hoike#27](https://github.com/czinda/hoike/issues/27) | M | — |
| Q5 | Client interoperability matrix | [Q-client-interop-matrix.md](Q-client-interop-matrix.md) | [czinda/hoike#28](https://github.com/czinda/hoike/issues/28) | L | — |
| Q6 | PQC interop beyond OpenSSL and Kryoptic | [Q-pqc-interop.md](Q-pqc-interop.md) | [czinda/hoike#29](https://github.com/czinda/hoike/issues/29) | M + lab | RHCS 11 access |
| Q7 | ML-DSA and RSA bundle seals | [Q-ml-dsa-seal-configuration.md](Q-ml-dsa-seal-configuration.md) | [czinda/hoike#30](https://github.com/czinda/hoike/issues/30) | file keys done; +M for HSM-held seal keys | PKCS#11 seal keys: when |
| Q8 | Performance at scale — **harness and hot-path cleanup built** (parts A and B); no figures at scale, on Linux or on server hardware | [Q-performance-at-scale.md](Q-performance-at-scale.md) | [czinda/hoike#31](https://github.com/czinda/hoike/issues/31) | L | mmap on the serving path, after data; whether small responses keep their digest |
| Q9 | Web UI tests | [Q-webui-tests.md](Q-webui-tests.md) | [czinda/hoike#32](https://github.com/czinda/hoike/issues/32) | M | — |
| Q10 | Certification | [Q-certification-roadmap.md](Q-certification-roadmap.md) | [czinda/hoike#33](https://github.com/czinda/hoike/issues/33) | programme | Which to pursue, who sponsors |
| G1 | Implemented × qualified matrix | [G1-implemented-vs-qualified-matrix.md](G1-implemented-vs-qualified-matrix.md) | [czinda/hoike#34](https://github.com/czinda/hoike/issues/34) | S | — |

## Release

| ID | Item | Plan | Issue | Size | Decision needed |
|---|---|---|---|---|---|
| R1 | 0.3.2: the ML-DSA key-loading fix and ML-DSA/RSA seals; version prepared, tag and post-publish checks outstanding | [R-next-release.md](R-next-release.md) | [czinda/hoike#35](https://github.com/czinda/hoike/issues/35) | S | Scope and number; the tag is the owner's |

## The five decisions

Decided 2026-12-18: 1 — build pull-on-announce, then deltas; 2 — build both
phases of signer high availability; 3 — spike before deciding; 4 — build.
Decision 5 is open. The table records the recommendations made beforehand.

The Delivery Status page lists these as blocking phase 4. Each plan sets out
the options; the recommendations are:

| # | Decision | Recommendation | Plan |
|---|---|---|---|
| 1 | Delta scope | Decide with pull-on-announce. If C5 is built, build deltas in the "signer produces, edge materialises" form, for urgent revocation only. If C5 is retired, retire deltas too. | [C1](C1-delta-generations.md), [C5](C5-gossip-pull-on-announce.md) |
| 2 | Signer high availability | Both, in order: ship documented manual standby with foreign-signer detection now; build the lease after, on the SQL backends, once they have TLS. | [C4](C4-signer-election.md) |
| 3 | Dogtag REST | Stop calling it the primary target. Decide build-as-secondary or retire after the live 389 DS results; the REST API has no change feed. | [C2](C2-dogtag-rest-source.md) |
| 4 | CRL over HTTP | Build. Small, and the verification it feeds already exists. | [C3](C3-crl-http-fetch.md) |
| 5 | `cms` pre-release | Accept the release candidate, pinned exactly, with golden seal vectors and a tripwire for the stable release. | [B4](B4-prerelease-dependencies.md) |

## Suggested order

**Now — small, no decisions, and they belong in the next patch release**

1. C18, C17, C12, C11 — done, after 0.3.2 rather than in it.
2. B4 work items 1–2 and 5–6 (PatternFly range, exact pin, stale references).
3. G1 — the status file — so everything after it updates one place.

**Next — evidence that needs no hardware and no decision**

4. Q5 client interop and Q1 live 389 DS. These two are the most likely to find
   real defects, and Q1 is the input to decision 3.
5. Q2 SQL TLS (unblocks C4's lease), Q7 ML-DSA seals, Q9 web UI tests, D2 RPM.
6. Q8 performance, with C6's curve measured on the same harness.
7. Q4 durability.

**Then — phase 4, once decisions 1–4 are made**

8. C3 (if "build"), C4 phase A (needed either way), C10.
9. C5, then C1 on top of it; C4 phase B; C2 if kept.

**Dependent on access or sponsorship**

10. Q3 hardware HSM, Q6 RHCS 11, Q10 certification. Q3's token-agnostic test
    suite and Q10's wording audit need neither and can start any time.

## Dependencies between plans

- **C4 phase B → Q2.** A lease over a cleartext database connection is not
  acceptable.
- **C1 ↔ C5.** Deltas have no automatic transport without pull; pull is
  useful without deltas.
- **C1 and C4 both** want the signer to set `prev_manifest_digest` on its own
  generations (it is always `None` today). Do it once, in C4 phase A.
- **C6 ↔ Q5 ↔ Q8.** The batching decision needs the interop matrix's
  multi-response column and the performance harness; C6 and Q8 share the
  status-label fix.
- **C2, Q6 → Q1.** All three use the same 389 DS/Dogtag lab.
- **Q7 → C18.** Seal-key policy is checked in the signer preflight C18 adds.
- **Q7 ↔ B4.** Both add golden seal vectors.
- **Q9 ↔ B4.** PatternFly range and dependency-update automation.
- **D2 ↔ Q10.** The hardening baseline targets the RPM install.

## Conventions

- A test that needs outside software skips with a note and fails when its
  `HOIKE_REQUIRE_*` variable is set. Never `#[ignore]`.
- Qualification evidence goes in `docs/qualification/<topic>.md`: versions,
  method, results, and what was not tested.
- A plan is closed by its exit criterion, not by its task list.
