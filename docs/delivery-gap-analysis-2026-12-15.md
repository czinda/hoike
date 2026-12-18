# hoike — Delivery Gap Analysis and Plan

- **Date:** 2026-12-15
- **Baseline:** `ef453a4` (branch `claude/busy-allen-3roqu4`), workspace v0.2.0

> **Plans (2026-12-17):** every item still open below has a plan and a tracking
> issue in [`docs/delivery-plans/`](delivery-plans/README.md).
>
> **Phase 1 status (same day):** the release-readiness phase in §4 is
> implemented except for cutting the tag itself. Closed: **A2, A3, A4, A5,
> A6, B1, B2, B3, B5, F1, F2, D6**, and **F3** by the documentation exit.
> Partially closed: **B4** (`cms` moved pre.2 → rc.2; PatternFly is still
> prerelease), **G1** (the M2 and M5 rows are qualified; the full
> implemented × qualified matrix is phase 3). `cargo audit` now reports zero
> vulnerabilities and zero yanked crates.
>
> **Phase 2 status (2026-12-16):** the operability phase in §4 is implemented
> in full. Closed: **C7** (UUIDv7 bundle identity, with a derived identity for
> `ahu apply` and the id surfaced in `inspect`, the audit log, the admin
> status route and the UI), **C8** (`hoike query --cert/--issuer`; the Python
> helper is deleted), **C9** (`hoike_routing_collisions_total` and
> `hoike_routing_collision_scopes`), **D1** (`docs/operations.md`), **D2**
> (`deploy/`: three hardened systemd units, sysusers/tmpfiles, an RPM spec, a
> two-tier compose example), **D3** (17 Prometheus alerts with promtool unit
> tests, plus a reference Grafana dashboard), **D4**
> (`scripts/enclave-smoke.sh` and an `enclave` job on both pipelines), and
> **D6** fully (the path is named *and* the empty NIAP heading is populated).
> Writing the runbook surfaced three defects that are also fixed or recorded:
> the shipped RPM config template could never be initialised (`state_db`
> nested the bundle directory), `key_rotation.check_interval_hours` is parsed
> but never consumed, and a revoked serial repeated in `--good-serials` under a
> different byte encoding produces a duplicate entry key that only fails at
> load.
>
> **A1 is closed:** `v0.3.0` was tagged on `97d6b50` on 2026-12-16 and its
> pipeline published the release, the four archives and
> `ghcr.io/czinda/hoike:0.3.0` / `:latest`. Running those artifacts afterwards
> raised **C14–C16** below.
>
> Still open and unchanged: **C1–C6**, **C10**,
> **D5**, **E**, **G2**, **G3**. Three findings are newly raised: **C11**
> (`check_interval_hours` dead knob, fixed 2026-12-18), **C12** (duplicate entry key from
> a revoked serial repeated in the good-serial list under a different
> encoding, fixed 2026-12-18) and **C13** (the published
> container image cannot start — fixed 2026-12-16, with a smoke-test gate).
>
> **On A1:** a `v0.2.0` tag already exists, on a commit from 2026-08-27 that is
> now 72 commits behind `main`, and it published a GitHub release and a
> container image. Releasing this work therefore needs a *new* version — the
> release candidate now uses `0.3.0`. See `CHANGELOG.md` for the changes. The
> findings below are kept as written, as the evidence they were raised on.
- **Question asked:** what stands between the current tree and something that can
  actually be *delivered* to an operator?
- **Scope:** the whole workspace (41,185 lines of Rust across six crates), the
  `webui`, both CI pipelines, the container and release paths, the published
  documents, and the dependency graph.

This document is deliberately **not** another security review. Four of those
already exist ([promise audit](promise-audit-2026-10-23.md),
[closure ledger](audit-remediation-2026-10-23.md),
[remediation ledger](review-remediation.md),
[differential review](hoike_DIFFERENTIAL_REVIEW_2026-12-09.md)) and their
findings are closed or tracked. The gap addressed here is different and, for a
first delivery, more consequential: **the software is largely built, and almost
nothing about shipping it is.**

---

## 1. Executive summary

The functional core is in good shape. A clean-tree default `cargo test
--workspace --all-targets` passes **333 tests**; the feature run
(`tls,metrics,pkcs11,dogtag-sync`) passes **382**; a live
sign → inspect → check → serve → query → OpenSSL loop works end to end with
byte-identical GET/POST responses and the full RFC 9919 §7.2 header set. The
protocol work is real.

What is missing clusters almost entirely outside the protocol:

| Class | Severity | One-line statement |
|---|---|---|
| **A. Release engineering** | 🔴 Blocking | No tag has ever been cut; the release and container jobs are unreachable by their own triggers; the artifacts those jobs would build are default-feature binaries with no TLS, no metrics, no directory source and no web UI. |
| **B. Supply chain** | 🔴 Blocking | 7 open RUSTSEC advisories and 5 yanked crates in `Cargo.lock`, with network reachability unconfirmed. The CI audit gate has never run. |
| **C. Design promises not built** | 🟠 High | Delta generation, Dogtag REST, CRL-over-HTTP, signer election, and gossip pull-on-announce are absent; four are disclosed, two are not. |
| **D. Operability** | 🟠 High | No runbook, no packaging, no alert rules, no changelog — for a product whose target market is RHEL-based enterprise and federal PKI. |
| **E. Hot path** | 🟡 Medium | The serving path copies each response twice, re-hashes it, and (with metrics on) re-parses it — against a design that says "never allocate per request". |
| **F. Residual findings** | 🟡 Medium | Three items from the 2026-12-09 review are still open, including one verified build break. |
| **G. Qualification** | 🟡 Medium | No live 389 DS, SQL, HSM, interop or load evidence; the self-reported "Done" milestone table does not distinguish *implemented* from *qualified*. |

**Recommendation:** treat A and B as a single two-week release-readiness push,
land D in parallel, and make an explicit scope decision about C before
promising v0.3. Nothing in A, B, D, E or F requires new architecture.

---

## 2. What is verified as delivered

Recorded so the gap register below is read against a fair picture. Each line was
checked in this review, not taken from a document.

| Claim | Verification |
|---|---|
| Default workspace builds and tests clean | `cargo test --workspace --all-targets` → 333 passed, 0 failed, exit 0 |
| Feature-enabled suite passes | `--features tls,metrics,pkcs11,dogtag-sync` → 382 passed, 0 failed, exit 0 |
| `ahu` stays runtime-free | CI gates `cargo check -p ahu --no-default-features` |
| Sign → serve → query works | Live loop against `demo/fixtures`: `good` for issued serials, `unauthorized` (5-byte DER) for an absent serial |
| RFC 9919 §7.2 headers | `Content-Type`, `ETag`, `Cache-Control: max-age=43200, public, no-transform, must-revalidate`, `Last-Modified`, `Expires` all present and correct |
| GET and POST agree | URL-encoded base64 GET returned bytes identical to the POST response (`cmp` clean) |
| Dual CertID | OpenSSL `-resp_text` shows two `SingleResponse` elements, SHA-256 and SHA-1, one signature, `byKey` ResponderID |
| OpenSSL interop at the parse layer | `openssl ocsp` parses and reports status correctly (signature verification fails only because the demo key is not the CA key — expected) |
| Admission is fail-closed | `admission.rs` rejects deltas, compression, tombstones, base-naming full bundles and nonzero chain length before any durable state change; no-trust config is an error, not a silent pass |
| Admin login hardening | Global 60/min rate limit, bcrypt timing equalisation against a decoy hash, bounded session store, blocking-job semaphore |
| SQL mirror injection posture | All values bound; only the `RECORD_COLUMNS` constant is interpolated; pinned by exact-string SQL tests |
| Design §9 metric set | All ten series registered in `obs.rs`, plus three not in the design |

---

## 3. Gap register

Each gap carries the evidence that established it. IDs are stable for tracking.

### A. Release engineering — blocking

**A1 — No release has ever been cut.**
`git tag` is empty. Both pipelines gate release on `v*` tags
(`.github/workflows/ci.yml` `on.push.tags`, `.gitlab-ci.yml` release stage), so
the `release` and `upload-release-assets` jobs have never executed. Everything
calling itself "v0.2.0" is a hand-maintained string in six `Cargo.toml` files.
There is no `CHANGELOG`.

**A2 — The GitHub triggers cannot reach two of their own jobs.**
`on:` lists `push: tags: ['v*']`, `pull_request: branches: [main]`,
`workflow_dispatch` and a monthly `schedule`. But:

- `container:` is gated `if: github.ref == 'refs/heads/main' || startsWith(…'v')`
  — a push to `main` is not a trigger, so the image only ever builds on a tag.
- `audit:` is gated `if: github.ref == 'refs/heads/main' || schedule` — with no
  push-to-main trigger it runs on the monthly cron alone. Its own comment says
  "weekly"; the cron is `0 7 1 * *`, monthly.
- No branch push runs anything. Day-to-day work on `claude/*` or any feature
  branch gets no GitHub CI at all. (GitLab's `if: $CI_COMMIT_BRANCH` does cover
  branches, but that pipeline omits the web UI build, the container, and
  `cargo audit`.)

**A3 — The shipped artifacts are feature-less.**
Both the release build and the container build with default features only:

```
# .github/workflows/ci.yml, build job
cargo build --release --locked --target ${{ matrix.target }}
# Containerfile
RUN cargo build --release --locked
```

`hoike-server`'s and `hoike-cli`'s `default = []`. So the binaries that a tag
would publish, and the image that GHCR would serve, contain **no `tls`** (no
admin or metrics TLS — the FTP_TRP.1 trusted path), **no `metrics`** (no
`/metrics`), **no `dogtag-sync`** (the directory source, the issuance mirror's
reason to exist), **no `pkcs11`** (no HSM) and **no `embed-webui`** (no admin
UI). Every one of those is advertised in the README and three of them are
credited as "Met" in the [NIAP matrix](niap-ppca-gap-matrix.md).

**A4 — The README teaches the wrong build.**
"Building from source" gives `cargo build --release` and a `--features pkcs11`
variant, and never mentions `tls`, `metrics`, `dogtag-sync` or `embed-webui`. A
reader who follows it gets a binary silently missing the management plane.

**A5 — A missing feature degrades silently where it should refuse.**
`validate_transport` correctly hard-errors when `admin_tls`/`metrics_tls` are
configured without the `tls` feature. `metrics_listen` has no equivalent.
Verified live on a default-feature binary:

```
hoike check  → warns only about missing metrics_tls, nothing about the feature
serve        → INFO "listener starting … listener=metrics"
curl :12561/metrics → HTTP 503, 51 bytes
```

An operator wires a Prometheus job that never works and neither `check` nor
startup says why.

**A6 — Binary sizes in the README are wrong by ~2×.**
README: "`hoike` ~8 MB, `ahu` ~1 MB". Measured after `strip`: **14.5 MB** and
**3.5 MB**. `Cargo.toml` has no `[profile.release]` at all — no LTO, no
`codegen-units`, no `strip`, no `panic` policy.

### B. Supply chain — blocking

**B1 — Seven open advisories and five yanked crates in the lockfile.**
`cargo audit` at `ef453a4`:

| Crate | Locked | ID | Note |
|---|---|---|---|
| `serde_json` | 1.0.151 | RUSTSEC-2026-0650 | **Stack overflow parsing `Value` from untrusted input** |
| `serde_json` | 1.0.151 | RUSTSEC-2026-0649 | `RawValue` from map skips validation |
| `serde_json` | 1.0.151 | RUSTSEC-2026-0659 | non-UTF-8 error message on bool map key |
| `url` | 2.5.8 | RUSTSEC-2026-0592 | Stack overflow in `Url::origin()` |
| `curve25519-dalek` | 4.1.3 | RUSTSEC-2026-0620 | **Scalar multiplication bug, AVX-512 backend** |
| `libsqlite3-sys` | — | RUSTSEC-2026-0459 | CVE-2026-119375, CVSS 6.8 |
| `quinn-udp` | 0.5.15 | RUSTSEC-2026-0538 | Receive loop spin |
| `ecdsa` | **0.17.0** | — | **yanked** — this is the OCSP signing path |
| `serde`, `serde_core`, `serde_derive` | 1.0.229 | — | yanked |
| `pin-project-lite` | 0.2.17 | — | yanked |
| `rustls-pemfile` | — | RUSTSEC-2025-0134 | unmaintained, no fix available |
| `rustix` | 1.1.4 | RUSTSEC-2026-0486 | unsound `xattr` |

**B2 — Network exposure depends on the decoding path and build.**
The gossip handler decodes a typed `GossipMessage`. Its use of
`serde_json::from_slice` alone does not demonstrate the `Value` path in
RUSTSEC-2026-0650. The affected curve25519-dalek 4.1.3 backend requires
nightly and AVX-512 hardware. No direct use of the affected `Url::origin`
method was found in the forwarding code. The release candidate updates all
three dependencies.

**B3 — The fix is mostly one command.** Verified by `cargo update --dry-run`:

```
ecdsa 0.17.0 → 0.17.1   quinn-udp 0.5.15 → 0.5.16   rustix 1.1.4 → 1.1.6
serde_json 1.0.151 → 1.0.157              url 2.5.8 → 2.5.9
```

That closes five of seven advisories and the yanked `ecdsa`. The remaining two
need dependency bumps: `curve25519-dalek` ≥ 5.1.0 (via `ed25519-dalek`) and
`libsqlite3-sys` ≥ 0.39 (via `rusqlite` 0.32 → newer).

**B4 — Two pre-release dependencies sit on trust-bearing paths.**
`cms 0.3.0-pre.2` is the CMS `SignedData` seal — the thing that authenticates
every bundle, in the crate the design explicitly wants other implementers to
build against. `webui` pins `@patternfly/react-core` and `react-table` at
`^6.3.0-prerelease.17`. Neither has a stability commitment.

**B5 — `cargo audit` is not a gate.** See A2. It is also absent from the GitLab
pipeline entirely, and there is no `cargo-deny` (no licence or duplicate-version
policy) despite a deliberate dual-licence split.

### C. Design promises not built

**C1 — Delta generations are not produced at all.** 🟠
Design §8 promises `hoike sign --ca LABEL [--full|--delta]` and M2 promises
"full and delta generations". In the tree:

- `BundleType::Delta` is only ever *read* (`ahu_commands.rs:23` display,
  `manifest.rs:459` parse). No production path constructs one.
- `RevocationSource::changes_since` has **zero callers** — dead trait method.
- `hoike sign` has no `--delta`.
- Design §4.1's `urgent_revocation = true  # revocations trigger an off-cycle
  delta` is implemented as an off-cycle **full** pass plus a gossip notice;
  `main.rs:416` logs `"received urgent revocation notice — would pull delta"`.

So the delta half of the format — `ahu apply`, tombstones, chain continuity,
`max_chain`, the §4.5 "delta-only distribution" lever — is reader-side only.
Nothing hoike produces can exercise it. README M2 quietly drops the word
"delta"; design §8 and §12 still promise it.

**C2 — The "primary target" revocation adapter does not exist.** 🟠
`SourceConfig` has exactly two variants: `crl` and `dogtag-sync` (LDAP).
Design §3.3 lists **Dogtag/RHCS REST** as "Planned — *the primary target*. Also
the source of issued-but-not-revoked enumeration", plus `akamu` and a generic
`SQL` source. None is built. Positive issuance comes only through LDAP
syncrepl/changelog against 389 DS internals, which is why the change-feed work
needed four fallback tiers.

**C3 — The CRL source cannot fetch a CRL.** 🟠 *(undisclosed)*
Design §7's config sketch is `source = { type = "crl", url =
"http://crl.pki.example/iot.crl" }`. The implemented variant is
`Crl { path: PathBuf, issuer_cert }` and `orchestrate.rs:268` does
`std::fs::read(path)`. There is no HTTP(S) CRL retrieval anywhere. Every
CRL-sourced deployment needs an out-of-band fetcher the operator writes. This is
in no limitations list.

**C4 — There is no signer election.** 🟠
Design §6.2 specifies one active signer per CA with "a lease in shared state
(etcd, Consul, or a database row with a fencing token)". Grepping the workspace
for `lease`, `election`, `fencing`, `etcd`, `consul` returns nothing outside
unrelated string matches. What exists is a single-host `flock` writer lock. The
README discloses that the lock "is not distributed signer fencing" but not that
signer failover is unimplemented end to end — a reader of §6.2 plus the "M4 …
Done" row will reasonably infer otherwise.

**C5 — Gossip announces but never pulls.** 🟠 *(disclosed)*
A `GenerationAnnouncement` updates the fleet view; no fetch, verify or swap
follows. Design §6.3's second use of gossip — "what turns bundle distribution
from a hub-and-spoke fetch into a fleet that converges on its own" — is the
single largest unbuilt piece of the architecture, and the one the design leans on
hardest.

**C6 — Response batching has no operator control and no published curve.** 🟡
`GenerationConfig::bucket_size` and `examples/bench_batching.rs` exist, but
`CaConfig` exposes no bucket-size setting, so every orchestrated generation
inherits the single-entry default. Design §4.5 lever 2 and open question 3 both
turn on "publish the curve"; no curve is published in any document. The README
nonetheless lists "batching benchmarks" under M5 "Done".

**C7 — `bundle_id` is always the nil UUID.** 🟡 *(undisclosed)*
`generate.rs:161` and `:343` both set `bundle_id: uuid::Uuid::nil()`. The format
spec RECOMMENDS UUIDv7 (§ manifest key 2) and §510 says "a corrected generation
gets a new `bundle_id` and a new epoch". The workspace even enables `uuid`'s
`v7` feature and never calls it. Every bundle hoike has ever produced is
indistinguishable by this field, so the audit trail falls back entirely to the
manifest digest.

**C8 — `hoike query` cannot take a certificate.** 🟡 *(undisclosed)*
Design §8: `hoike query URL --cert FILE --issuer FILE`. Implemented: required
`--issuer-name-b64` and `--issuer-key-b64`, i.e. base64 DER of the issuer
`Name` and the raw SPKI bit string, which the operator must extract themselves.
Verified live — `--issuer` is rejected with "unexpected argument". The repo
ships `demo/scripts/extract-certid-params.py` (a Python dependency on
`cryptography`) purely to work around this in the diagnostic tool whose purpose
is diagnosis.

**C9 — No routing-collision metric.** 🟢
Design §3.2 on the issuerKeyHash multimap: "log loudly, answer from the first by
configuration order, **and expose a metric**". `router.rs` logs loudly and
answers from the first; no metric is recorded. The one operational signal for a
re-keyed or cross-signed CA misconfiguration is a log line.

**C10 — Multi-CertID requests answer only the first.** 🟢 *(disclosed)*
`handlers.rs` takes `parsed.cert_ids.first()` and ignores the rest, with no
signal to the client. Defensible under RFC 9919's single-Request profile, and
documented.

**C11 — `key_rotation.check_interval_hours` is parsed and never used.** 🟢
*(found 2026-12-16 while writing the runbook; fixed 2026-12-18, after 0.3.2 —
the signer loop now checks on that interval between passes)* `KeyRotationConfigToml` accepts
the key with a 1-hour default, and nothing in the workspace reads it — `grep -r
check_interval_hours crates/ --include=*.rs` returns only the declaration and
its default. The responder certificate is in fact checked once before startup
and again before every generation pass, so the effective cadence is
`batch_interval`. An operator who sets `check_interval_hours = 1` against a
`batch_interval` of 86400 gets a daily check and no warning that their setting
did nothing. Documented as a known wart in `docs/operations.md` §11; the fix is
either to consume it or to reject it.

**C12 — A revoked serial repeated in `--good-serials` under a different
encoding fails only at load.** 🟡 *(found 2026-12-16, cause refined
2026-12-17; fixed 2026-12-18, after 0.3.2 — serials are canonicalised and a
repeated entry key is refused at signing)* The two inputs are merged in a map keyed by the serial's **raw
bytes** (`main.rs`, `entry(serial).or_insert(Good)`). A byte-identical serial
in both inputs is therefore handled correctly — the revocation wins and one
entry is produced. The defect is narrower: the same integer written with
different padding (`0A` in the CRL, `000A` in the good list — a leading `00`
is the common case) is two map keys, both normalise to one DER `INTEGER`, and
the bundle carries two entries with the same CertID. `hoike sign` writes it and
exits 0; the server rejects it at admission with
`bundle error: duplicate entry key at index N: <hex>`. The failure is safe —
the bundle never serves — but it is detected on the wrong side of the transfer,
which for an enclave means the error surfaces after the air gap. The merge
should key on the normalised serial, so revocation wins there too.

**C13 — The published container image cannot start, and never could.** 🔴
*(found 2026-12-16 while preparing a release)* The build stage is
`rust:1.97-slim`, which floats to the current Debian — trixie today, **glibc
2.41**. The runtime stage is `gcr.io/distroless/cc-debian12`, which provides
**GLIBC_2.36** at most (measured: `strings libc.so.6 | grep GLIBC_2`). A binary
built in the first cannot run in the second:

```
hoike: /lib/x86_64-linux-gnu/libc.so.6: version `GLIBC_2.38' not found (required by hoike)
```

The `Container Image` job reported success anyway, because it pushed straight
from the builder and nothing ever executed the result. The image published from
`v0.2.0` on 2026-08-29 is therefore both unrunnable *and* built from
`cargo build --release --locked` with no features — no `/metrics`, no admin
TLS, no directory source, no HSM, no web UI — which is A3/A4 shipped to a
registry. Fixed by pinning both bases to the same Debian release
(`rust:1.97-slim-trixie` + `distroless/cc-debian13`, glibc 2.41 on both) and by
`scripts/container-smoke.sh`, which the job now runs between build and push.

**C14 — The `-gnu` release archives need glibc 2.38.** 🟡 *(found 2026-12-16 by
running the v0.3.0 archives)* `hoike` holds strong references to
`__isoc23_sscanf` and `__isoc23_strtol` (`GLIBC_2.38`), from AWS-LC's C sources
compiled against the runner's glibc 2.39 headers (`nm` on
`libaws_lc_*_crypto.a`). Measured in containers: the x86_64 archive starts on
AlmaLinux 10, Ubuntu 24.04 and Debian 13, and fails with ``version `GLIBC_2.38'
not found`` on AlmaLinux 9 (2.34), Debian 12 (2.36) and Ubuntu 22.04 (2.35).
Nobody chose that floor; it followed the runner image. *Partly addressed:*
`scripts/check-glibc-floor.sh` now gates the GitHub release build at 2.38, and
README "Which release artifact" documents it. *Decided 2026-12-16: the floor
stays at 2.38.* The `-gnu` archives target RHEL 10, Debian 13, Ubuntu 24.04 and
newer; on RHEL 9, Debian 12 and Ubuntu 22.04 the supported routes are the
container image or a source build. Lowering it later would mean building the
`-gnu` targets against older headers (an EL9 build container, or
`cargo zigbuild` with a `.2.34` target suffix) and editing the gate.
*Decided 2026-12-17: Red Hat Enterprise Linux is supported from RHEL 10.*
RHEL 9 is not a supported platform, so the floor needs no lowering for it and
the RPM work (D2) targets RHEL 10 only.

**C15 — The musl archive cannot sign through PKCS#11.** 🟡 *(found 2026-12-16)*
It is built with the full feature set, but a static musl binary cannot
`dlopen`. Measured against SoftHSM2 with the same signer config: the glibc
archive initialised the token and wrote a bundle; the musl archive stopped at
its first pass with `load module '…/libsofthsm2.so': libloading error (Dynamic
loading not supported)`. Together with C14, **no v0.3.0 archive can sign
through an HSM on RHEL 9**; the container image can (glibc 2.41 inside), and so
can a source build. Documented in the README; not otherwise changed.

**C16 — Release artifacts carried no licence text.** 🟡 *(found 2026-12-16,
fixed 2026-12-17)* The v0.3.0 archives held `hoike` and `ahu` only, and the
image no licence file at all, though GPL-3.0 §4/§6 convey the licence with the
object code. Archives now carry `LICENSE`, `LICENSE-APACHE`, `LICENSE-MIT`,
`README.md` and `CHANGELOG.md` (the packaging step fails without them), and the
image carries the licence files in `/usr/share/doc/hoike/` (checked by
`scripts/container-smoke.sh`). `THIRD-PARTY-LICENSES.md` now carries the notices
for the 307 statically linked Rust crates (`cargo about`, shipped feature set,
all four targets; cross-checked against `cargo tree` with no difference either
way) and the 24 npm packages behind the embedded web UI, whose minified bundle
keeps only React's banner. It ships in every archive and the image, and the
Security Audit job fails a lockfile change that does not regenerate it.

**C17 — An unrecognised `server.mode` is accepted.** 🟡 *(found 2026-12-17;
fixed 2026-12-18, after 0.3.2 — the mode is a closed set and anything else is
a configuration error)* `server.mode` is a free string: only the exact values `signer` and
`combined` enable signing, and nothing rejects any other value. Measured on the
0.3.0 binary with a complete signer configuration and `mode = "signr"`:
`hoike check` prints `Config: OK` and `Mode: signr`, and `hoike serve` runs as
a serving-only node — no signer loop, no generation. A signer misconfigured
this way keeps answering from its last bundle until that ages out. Config
validation should reject anything but `edge`, `signer` and `combined`; until
then the `Mode:` line of `hoike check` and the bundle-age alerts are the
detection.

**C18 — `hoike check` does not load file signing keys or evaluate `[crypto]` policy for them.** 🟡
*(found 2026-12-17 on 0.3.1; fixed 2026-12-18, after 0.3.2 — `hoike check`
and startup run the first pass's material loading, and a combined node keeps
serving when its first pass fails)* The PKCS#11 probe applies the policy, so a
violating HSM key fails `hoike check`. A file key is not checked: with an
ECDSA P-384 file key and `policy = "cnsa-2.0"`, `hoike check` exits 0 and
prints nothing about the policy, and `hoike serve` then exits 1 with `Initial
signer pass failed: … cryptographic policy 'cnsa-2.0' forbids …`. The same
applies to `allow_sha1_certid = false` with `certid_compat = "dual"`, and to a
file key whose type does not match `sig_alg` (`hoike check` exits 0; `hoike
serve` exits with `key/algorithm mismatch`) — the check never loads a file
signing key. Because a failed initial pass ends the process, a combined node
with a perfectly valid bundle on disk stops serving. `hoike check` should run the same
key/algorithm/CertID policy checks the signing pass does; until then
`docs/operations.md` §11 tells operators the restart is the test.

### D. Operability — high

**D1 — There is no operations documentation.** `docs/` contains five audit and
remediation documents, a security-target set, and two design specs. There is no
runbook, no deployment guide, no upgrade or rollback procedure, no backup/restore
procedure for the paired state-and-snapshot requirement that `AGENTS.md` calls
out as mandatory, and no capacity guidance. Design §6.1 names the one number an
operator needs — "signer outage budget equals `validity` minus `batch_interval`
… should be stated in the operations documentation" — and it appears nowhere
outside the design doc itself.

**D2 — No packaging.** No systemd units, no RPM spec, no Debian packaging, no
Helm chart, no Ansible. The stated market is "enterprise, federal and DoD" on
RHEL-family systems; the only delivery vehicles are a tarball of two binaries
and a distroless image, both from jobs reachable only on a `v*` tag.

> *Correction (2026-12-16):* this originally said the image came from "a job
> its own trigger cannot reach". That overstated A2, which has it right: the
> tag path did work. `Container Image` ran successfully once, on `v0.2.0` on
> 2026-08-29, and published an image. What that image contains is the real
> problem — see **C13**.

**D3 — No alerting rules.** Design §9 names the two alerts that matter —
`hoike_bundle_next_update_seconds` trending to zero, and any nonzero
`hoike_bundle_load_failures_total{reason="rollback"|"fork"}` — and no
`*.rules.yml` exists to ship them. Every operator re-derives them.

**D4 — No enclave CI job.** Design §6.3: air-gapped operation "should be a
first-class tested configuration with its own CI job, not a documented
possibility". There is no such job in either pipeline.

**D5 — The web UI is untested and unreleased.** Thirty TSX/TS sources under `webui/src`, zero
test files, and no vitest, jest or Playwright in `devDependencies`. The GitHub pipeline builds
it (`tsc --noEmit` plus `vite build`) only to satisfy the `embed-webui` clippy
gate; GitLab does not build it at all; and no shipped artifact contains it.

**D6 — Diagnostics lose the path.** `hoike check` on a missing bundle prints
`Bundle: FAIL — bundle error: I/O error: No such file or directory (os error 2)`
with no path, while the convention it is failing on (`bundle_dir/<label>.ahu`)
is documented only in `config.rs`. Separately, a plain edge config prints an
empty "── Transport / Trusted Channels (NIAP PPCA) ──" heading with nothing
under it.

### E. Hot path — medium

**E1 — Each response is copied twice, re-hashed, and sometimes re-parsed.**
Design §5 is unambiguous: "Never allocate per request on the hot path. The
response is already bytes in an `mmap`ed region. `writev` the headers and the
slice. No parse, no copy, no re-encode." Actual per request:

1. `router.rs::lookup` → `response_bytes.to_vec()` (copy 1)
2. `handlers.rs::ocsp_success_response` → `result.response_bytes.clone()` (copy 2)
3. `Sha256::digest(&result.response_bytes)` for the `ETag`, recomputed every time
   for bytes that never change
4. with `--features metrics`, `presigned_status_label` → full DER decode of the
   response to label the counter `good`/`revoked`/`unknown`

The README discloses that the mmap path is not deployed. It does not disclose
that the in-memory path re-hashes and re-parses. (3) is a straightforward win:
hash once at admission and store it beside the entry. (4) likewise: the status is
known at generation time.

**E2 — No performance evidence of any kind.** No load test, no benchmark result,
no latency or throughput figure, no memory-per-million-entries measurement — for
a design whose whole premise is horizontal scale, and which publishes a 160 GB
ML-DSA-87 sizing estimate it has never measured.

### F. Residual review findings — medium

**F1 — `cargo check -p hoike-sign --features pkcs11` still fails.** Open since
the 2026-12-09 review (LOW-3) and reproduced here:

```
error[E0599]: no associated function named `from_source` found for struct `signature::Error`
  --> crates/hoike-sign/src/pkcs11.rs:437:40 (also :511, :516)
```

Root cause: `signature 2.2.0` puts `Error::from_source` behind its `std`
feature, and `crates/hoike-sign/Cargo.toml:23` declares a bare
`signature = "2"`. Nothing in the single-crate graph enables `std`; the
workspace build only works because another member turns it on. **Verified fix:**
`signature = { version = "2", features = ["std"] }` — applied, `cargo check -p
hoike-sign --features pkcs11` succeeded, reverted. The CI gate misses it because
it checks `-p hoike-sign -p hoike-cli` together, which unifies the feature.
Anyone depending on `hoike-sign` alone hits it.

**F2 — Serials API query parameters are still unbounded.** LOW-1 from the same
review. `serials.rs` caps only `limit` (`MAX_LIMIT = 50_000`). `?ca=`,
`?cursor=`, `?since=` and the `/{serial}` path segment take arbitrary lengths
into `hex::decode`, `String` allocations and an audit line that logs the raw `ca`
value at full length. The recommendation was to cap before the API "reaches a
wide tooling audience".

**F3 — LDAP still defaults to cleartext.** LOW-2. `default_ldap_tls()` returns
`"none"`, so an unset `tls` sends the directory bind password in the clear. The
same branch gave the SQL backends a strict explicit-opt-out gate; LDAP kept the
permissive default. The inconsistency is noted in the review and not yet resolved
either way.

### G. Qualification — medium

**G1 — "Done" conflates implemented with qualified.** The README milestone table
marks M0–M5 plus Post, Ops and Mirror as "Done" behind a one-line caveat.
Several rows are library-complete but not operator-complete (C1 delta, C6
batching) and several are unqualified against the systems they target (G2).

**G2 — No live-system evidence.** The feature suite establishes classification
logic, not wire behaviour. Unqualified: 389 DS (changelog changenumber
contiguity, `modifyTimestamp` shapes, RFC 4533 cookies), PostgreSQL and MariaDB
backends, a real HSM (SoftHSM only), power-loss durability, and the design §11
interoperability matrix — NSS, Go, Java `PKIXRevocationChecker`, Windows
CryptoAPI, `certmonger`, .NET. Only OpenSSL was exercised here, and only at the
parse layer.

*Update 2026-12-17.* Two of these are now exercised on every pull request. The
PostgreSQL and MariaDB mirror tests were `#[ignore]`d and no job enabled their
features; they now run against live servers (PostgreSQL 14 and 17, MariaDB
10.11 and 11.4) in the `sql-mirrors` job, which fails if any of the ten is
skipped. PKCS#11 signing has a second token implementation: the `pqc` job
runs the provider against Kryoptic as well as SoftHSM2. Still unqualified: a
live 389 DS, a vendor HSM (Luna, nShield), power-loss durability, the SQL
backends over TLS (no connector exists), and every client in the §11 matrix
other than OpenSSL.

**G3 — PQC interop is unattempted.** Design §4.5 closes with "a PQC
interoperability demonstration between [RHCS 11.0] and hoike is within reach and
would be the most compelling thing you could show." ML-DSA signing works
locally; nothing has been tested against another implementation.

*Update 2026-12-17.* Tested against OpenSSL 3.5 and Kryoptic, in the `pqc` CI
job. OpenSSL generates ML-DSA-44/65/87 keys and certificates and verifies
every response Hoike signs with them, batch and live nonce; Hoike
authenticates ML-DSA CRLs OpenSSL signed and rejects an altered one. Kryoptic
holds ML-DSA keys on a PKCS#11 token and Hoike signs through `CKM_ML_DSA` on
the same provider path an HSM uses. The first run found a defect: Hoike could
not load the ML-DSA key file OpenSSL writes by default (RFC 9881 `both`
form), fixed in 0.3.2. It also showed that no command or configuration can
produce an ML-DSA CMS seal — seal-key loading is P-256 only — so a `pqc-only`
deployment still seals with ECDSA. The RHCS 11.0 demonstration itself remains
unattempted: it needs an RHCS instance.

*Update 2026-12-17 (later).* Seal keys may now be ML-DSA-44/65/87 or RSA as
well as P-256, from `seal_key`, `hoike sign --seal-key` and
`ahu apply --seal-key`, and `[crypto] policy` governs the seal key — a
`pqc-only` or `cnsa-2.0` signer refuses a classical seal. Verified both ways
against `openssl cms` (ML-DSA with OpenSSL 3.5). Not built: PKCS#11 seal
keys. See `docs/delivery-plans/Q-ml-dsa-seal-configuration.md`.

---

## 4. Delivery plan

Four phases. Phase 1 and 2 are release-readiness and should run together; they
are the only ones that block a tag. Phase 3 is the credibility work. Phase 4
needs a scope decision first.

### Phase 1 — Make a release possible *(≈1 week, blocking)*

| # | Work | Gaps | Exit criterion |
|---|---|---|---|
| 1.1 | `cargo update`; bump `ed25519-dalek` for `curve25519-dalek` ≥ 5.1.0 and `rusqlite` for `libsqlite3-sys` ≥ 0.39; replace or vendor `rustls-pemfile` | B1–B3 | `cargo audit` exits 0 with no yanked crates; full suite still green on both feature sets |
| 1.2 | Add `cargo audit` and `cargo deny` as PR-blocking jobs on **both** pipelines; fix the GitHub `on:` block so branch pushes and pushes to `main` run CI | A2, B5 | A branch push runs check + test + audit; the container job is reachable |
| 1.3 | Define a release feature set (proposal: `tls,metrics,dogtag-sync,embed-webui`, with `pkcs11` as a second variant) and apply it to the release build, the Containerfile and the README | A3, A4 | Published binary serves `/metrics`, terminates admin TLS, loads a directory source, and serves the UI |
| 1.4 | Add `[profile.release]` (LTO, `codegen-units = 1`, `strip`), correct the README sizes | A6 | Documented sizes match `ls -l` after the release build |
| 1.5 | Make `metrics_listen` without the `metrics` feature a `hoike check` failure and a startup refusal, matching `admin_tls` | A5 | `hoike check` fails the config; no 503-serving listener |
| 1.6 | `signature = { version = "2", features = ["std"] }`; add `cargo check -p hoike-sign --features pkcs11` (single-crate) to CI | F1 | The single-crate check passes in CI |
| 1.7 | Cap serials query parameter lengths (`ca` ≤ 256 B, serial/cursor ≤ 1 KiB) and truncate the audited `ca` value | F2 | Over-length parameters return 400; test-pinned |
| 1.8 | Decide `tls = "none"`: either make it an explicit opt-in mirroring `forward_insecure`, or document the asymmetry in the TLS follow-up | F3 | One of the two, written down |
| 1.9 | Write `CHANGELOG.md`, tag `v0.3.0`, confirm the release and container jobs run | A1 | Signed tag; artifacts and image published; checksums verified — **changelog written, tag not cut: publishing a release is the owner's call** |

### Phase 2 — Make it operable *(≈1–2 weeks, parallel)* — implemented 2026-12-16

| # | Work | Gaps | Exit criterion |
|---|---|---|---|
| 2.1 | `docs/operations.md`: deployment topologies, the outage-budget formula, backup/restore of paired state and snapshots, upgrade and rollback, the bundle naming convention, failure triage keyed to `bundle_load_failures_total` reasons | D1 | An operator can deploy, back up and recover without reading Rust — **done**: 15 sections, every command exercised against the binaries in this tree |
| 2.2 | Ship `deploy/`: systemd units for signer/edge/combined (hardened — `ProtectSystem`, `NoNewPrivileges`, `DynamicUser` where possible), an RPM spec, and a container-compose example | D2 | `rpm -i` yields a running edge on RHEL 9 — **partially met**: units verify clean at exposure 1.1/1.5 and are CI-gated, the compose example was run, and the RPM's installed layout was exercised by hand (init-state → sign → check → serve → query), but the spec itself has not been built or installed on a RHEL 9 host |
| 2.3 | Ship `deploy/prometheus/hoike.rules.yml` with the design §9 alerts plus staleness and load-failure rules, and a reference Grafana dashboard | D3 | Alerts fire against the demo deployment — **done by unit test rather than by deployment**: 17 rules, promtool `test rules` drives a series per alert (including a healthy-responder case) and is CI-gated; no Prometheus was pointed at the demo |
| 2.4 | Add an enclave-mode CI job: build, import over a simulated air gap, serve, verify, with gossip disabled | D4 | Green job on both pipelines — **done**: `scripts/enclave-smoke.sh`, wired into GitHub (`enclave`) and GitLab (`enclave-deployment`); asserts authenticated installation, a rejected replay, GOOD/REVOKED/unauthorized answers, and that no private key crossed the gap |
| 2.5 | Fix diagnostics: name the path in bundle-load errors; suppress or populate the empty NIAP heading | D6 | Error names the file it looked for — **done**: the path landed in phase 1, the NIAP heading in phase 2, asserted by the enclave job |
| 2.6 | Populate `bundle_id` with UUIDv7 at generation; surface it in `inspect`, the audit log and the admin status route | C7 | Two generations differ by `bundle_id`; the `v7` feature is used — **done**, and `ahu apply` derives a UUIDv8 from the chain digest instead of inheriting the base's identity |
| 2.7 | Add the routing-collision metric | C9 | Counter increments under a two-scope collision test — **done**: `hoike_routing_collisions_total` plus a `hoike_routing_collision_scopes` gauge, with a two-bundle integration test and a `routing_collision` audit event naming the label answered from |
| 2.8 | Give `hoike query` `--cert`/`--issuer` file inputs; retire the Python helper | C8 | `hoike query --url … --cert cert.pem --issuer ca.pem` works; demo drops the `cryptography` dependency — **done**: verified to produce issuer hashes byte-identical to the pre-extracted base64 form, and to refuse an `--issuer` that did not issue the `--cert`; `demo/scripts/extract-certid-params.py` deleted |

### Phase 3 — Earn the claims *(≈3–4 weeks)*

| # | Work | Gaps | Exit criterion |
|---|---|---|---|
| 3.1 | Rewrite the milestone table as a two-axis matrix: *implemented* × *qualified*, with per-row evidence links | G1 | No row reads "Done" without naming its evidence |
| 3.2 | Lab-qualify the change feeds against real 389 DS (all four feeds, changenumber gap, trim, cookie loss) | G2 | Recorded wire evidence per feed |
| 3.3 | Lab-qualify PostgreSQL and MariaDB backends against live servers; land the rustls connector with CA pinning | G2 | TLS-requesting DSNs connect instead of erroring |
| 3.4 | Run the design §11 interop matrix — NSS, Go, Java, Windows CryptoAPI, `certmonger`, .NET — with a real delegated responder certificate, and publish the results table | G2 | Published matrix with per-client notes |
| 3.5 | Cheap hot-path wins: store the `ETag` hash and the status label at admission instead of recomputing per request | E1 | No per-request SHA-256 or DER decode; benchmark before/after |
| 3.6 | Publish the batching curve and expose `bucket_size` in `CaConfig` | C6, E2 | Curve in `docs/`; an operator can set bucket size |
| 3.7 | Load-test an edge: requests/sec, p99 latency, RSS per million entries, for ECDSA and ML-DSA-87 | E2 | Published figures; the 160 GB estimate confirmed or corrected |
| 3.8 | Add web UI tests (vitest + a Playwright smoke run) and move PatternFly off prerelease | B4, D5 | UI tests in CI; no prerelease UI dependency |

### Phase 4 — Close or retire the architecture gaps *(scope decision required)*

These need a decision before they need engineering. Each has two honest exits:
build it, or move it out of the design's present tense and into an explicit
"not built" section.

| # | Gap | Build | Retire |
|---|---|---|---|
| 4.1 | **Delta generation (C1)** | `hoike sign --delta`, wire up `changes_since`, make urgent revocation emit a delta, and re-enable chain admission with `max_chain` | Mark deltas reader-side-only in the design and §12; keep `ahu apply` as an offline tool |
| 4.2 | **Gossip pull-on-announce (C5)** | Fetch, verify against admission policy, and swap — the keyless-edge invariant holds because admission does not need a key | State plainly that bundle distribution is an operator concern and drop the convergence narrative from §6.3 |
| 4.3 | **Signer election (C4)** | A lease with a fencing token over the existing state store, per design §6.2 | Say that signer HA is manual active/standby today, and give the failover runbook in 2.1 |
| 4.4 | **Dogtag REST adapter (C2)** | The "primary target" source; also removes the 389 DS-internals dependency behind the four-tier feed fallback | Reposition the LDAP path as *the* Dogtag integration and strike REST from §3.3 |
| 4.5 | **CRL over HTTP (C3)** | A fetcher with conditional GET, signature and freshness checks — small, and the most common deployment shape | Document that `type = "crl"` takes a local path and the operator supplies the fetch |

My recommendation: build 4.5 (small, high value), build 4.3 (the HA story is
load-bearing in the pitch), decide 4.1 and 4.2 together since both serve
distribution, and retire 4.4 in favour of the LDAP path that already works.

---

## 5. Decisions needed

1. **Release feature set** — is `tls,metrics,dogtag-sync,embed-webui` the right
   default for published artifacts, with `pkcs11` as a second variant? (Blocks
   1.3.)
2. **Delta scope** — build the producer side, or declare the format's delta half
   reader-only? (Blocks 4.1 and the M2 wording.)
3. **Signer HA** — implement the lease, or ship documented manual failover for
   v0.3? (Blocks 4.3 and the §6.2 wording.)
4. **Dogtag REST** — still the intended primary adapter, or has 389 DS syncrepl
   replaced it? (Blocks 4.4 and the §3.3 table.)
5. **CMS pre-release** — accept `cms 0.3.0-rc.2` on the seal path for v0.3, or
   gate the release on an upstream stable? (Affects B4 and the format's
   implementability story.)

---

## 6. Evidence appendix

Commands run at `ef453a4`, Linux x86_64, rustc 1.97.1:

```bash
cargo test --workspace --all-targets                                 # 333 passed, exit 0
cargo test --workspace --features tls,metrics,pkcs11,dogtag-sync     # 382 passed, exit 0
cargo check -p hoike-sign --features pkcs11                          # E0599 ×3 (F1)
cargo check --release --features pkcs11                              # passes (feature unification)
cargo audit                                                          # 7 vulns, 5 yanked, 2 warnings
cargo update --dry-run                                               # closes 5 of 7
git tag                                                              # empty (A1)
```

Live loop, against `demo/fixtures` and a locally generated CRL:

```bash
hoike sign --ca demo-ca --crl revoked.crl --issuer issuer.der --demo-key \
           --good-serials good-serials.txt -o demo.ahu     # 10 entries, 3423 bytes
ahu inspect demo.ahu                                       # bundle_id all-zero (C7)
hoike init-state --config hoike.toml && hoike check --config hoike.toml
hoike serve --config hoike.toml
hoike query --serial 01 …                                  # GOOD ×2 (dual CertID)
hoike query --serial FF …                                  # Unauthorized, 5 bytes
curl -D - -X POST --data-binary @req.der http://…          # full RFC 9919 §7.2 headers
curl -D - "http://…/$(urlencode b64)"                      # byte-identical to POST
openssl ocsp -respin resp.der -resp_text -noverify         # dual CertID, byKey ResponderID
curl http://127.0.0.1:12561/metrics                        # 503 on a default build (A5)
strip hoike ahu && ls -l                                   # 14.5 MB / 3.5 MB (A6)
```

Static checks: `BundleType::Delta` has no producer; `changes_since` has no
caller; `SourceConfig` has two variants; `lease|election|fencing|etcd|consul`
has no implementation; `Uuid::nil()` at `generate.rs:161,343`; `serde_json::
from_slice` on untrusted payloads at `broadcast.rs:192` and `crypto.rs:193`;
no `*.service`, `*.spec`, `Chart.yaml`, `*.rules.yml` or `CHANGELOG*` in tree.
