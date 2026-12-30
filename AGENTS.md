# hoike — Agent Context

## What this project is

hoike is a Rust OCSP responder serving pre-signed responses from `ahu` bundles.
The design separates signing (signer tier) from serving (edge tier, keyless,
horizontally scalable). See `hoike-design.md` for the full architecture roadmap
and `ahu-format-spec.md` for the bundle format specification.

## Build and test

```bash
cargo build                          # build all crates
cargo build --features pkcs11        # with PKCS#11 HSM support
cargo test --workspace               # default unit/integration/e2e/conformance
cargo test --workspace --features tls,metrics,pkcs11,dogtag-sync
cargo run --bin ahu -- inspect test.ahu
cargo run --bin hoike -- serve --config testdata/hoike-test.toml
cargo run --bin hoike -- sign --ca test --crl test.crl --issuer issuer.der --demo-key -o test.ahu
cargo run --bin hoike -- query --url http://localhost:2560 --serial 0A --issuer-name-b64 ... --issuer-key-b64 ...
```

## Workspace structure

| Crate | Purpose | License |
|-------|---------|---------|
| `ahu` | Bundle format, CMS seal verification (no runtime deps) | Apache-2.0 OR MIT |
| `hoike-core` | Request parsing, CertID routing, config, anti-rollback state store | GPL-3.0+ |
| `hoike-server` | HTTP handlers (axum), nonce policy dispatch, live signing | GPL-3.0+ |
| `hoike-sign` | CRL + syncrepl adapters, OCSP response generation, CMS seal creation, live nonce, PKCS#11, ML-DSA bridge, key rotation | GPL-3.0+ |
| `hoike-gossip` | SWIM membership via foca, generation gossip | GPL-3.0+ |
| `hoike-cli` | `hoike` and `ahu` binaries | GPL-3.0+ |
| `hoike-perf` | Performance harness: signer-pass breakdown, open-loop load driver, in-process request path (`docs/performance.md`); never shipped | GPL-3.0+ |

## Key dependency notes

- Default signer builds use AWS-LC for RSA CRL verification; install a C compiler,
  CMake and pkg-config. This is not a FIPS-validation claim.
- The declared Rust floor is `1.85` at the source level for first-party code.
  Building `hoike-gossip` needs rustc >= 1.88 in practice: the locked `foca`
  2.0.0 dependency declares `rust-version = "1.88"` and cargo enforces that
  against the invoking toolchain. The pinned development toolchain is 1.97.

- `x509-ocsp` 0.2.1 depends on `der` 0.7, while `ahu` uses `der` 0.8. Any crate
  that parses or constructs OCSP types must use `der` 0.7 (matching x509-ocsp).
  The `ahu` crate uses `der` 0.8 and must not directly encode/decode x509-ocsp types.
- `ml-dsa` 0.1.1 and the `p256` 0.14 / `ecdsa` 0.17 line use `signature` v3, while
  the `x509-ocsp` builder uses `signature` v2. `hoike-sign/src/ml_dsa_bridge.rs` and
  `hoike-sign/src/ecdsa_bridge.rs` bridge them with wrapper types: the software
  P-256 batch path signs through `EcdsaP256Signer` / `EcdsaSignatureBytes`
  (DER ECDSA-Sig-Value + spki 0.7 `SignatureBitStringEncoding`, algorithm
  identifier ecdsa-with-SHA256 with no parameters — byte-identical to the
  PKCS#11 bridge encoding).
- `cms` 0.3.0-pre.2 uses `der` 0.8. CMS seal creation in `hoike-sign/src/seal.rs`
  bridges: signs with the `der` 0.7 key, embeds raw bytes into `der` 0.8 CMS structures.
- `ahu`'s `seal-verify` feature verifies RSA seals with the pure-Rust `rsa` 0.10
  crate (public-key operations only, `default-features = false`). `ahu` must stay
  free of C dependencies — RSA *signing* lives in `hoike-sign` (AWS-LC), never in `ahu`.
- `cryptoki` 0.12 is behind the `pkcs11` feature flag (links against C library).
- The issuance mirror's SQLite backend (`rusqlite` 0.32, bundled SQLite) is an
  unconditional `hoike-sign` dependency — it builds in every feature combination,
  including the default. The PostgreSQL (`postgres` 0.19) and MariaDB (`mysql` 28)
  mirror backends are optional (`mirror-postgres` / `mirror-mariadb` features) and
  never enter default or `dogtag-sync` builds. `mirror-postgres` adds `tokio-rustls`;
  `mirror-mariadb` builds `mysql` with `rustls-tls`, which brings `webpki-roots` and,
  through the old `webpki` 0.22 crate, `ring` — in that feature only.
- Compression in the ahu format is metadata-only: the manifest carries a
  `Compression` profile but nothing links a compression library, and admission
  rejects compressed bundles before activation (decompression is unimplemented).
  The workspace is on a single `p256` 0.14 / `ecdsa` 0.17 line (the old 0.13/0.16
  line carried RUSTSEC-2026-0387 via `crypto-bigint` 0.5).

## Conventions

- Entry key = SHA-256(DER of CertID) — used throughout for index lookups.
  Bundles store the explicit-NULL digest encoding; a request with the parameter
  absent (or the reverse) is matched through `hoike_core::certid`
  (`alternate_entry_key`, `cert_ids_equivalent`) — compare CertIDs with those,
  never by raw bytes, and never change what is stored or signed
- CBOR manifest uses integer keys in ascending order (deterministic encoding)
- Error OCSP responses are static 5-byte DER constants (no signing needed)
- Seal key must be distinct from OCSP signing key (different lifetimes)
- When `responder_cert` is configured, ResponderID uses the cert's SPKI key hash

## What is implemented

- **CMS seal**: Real CMS `SignedData` seal. Produced by `hoike-sign/src/seal.rs`,
  verified by `ahu/src/seal.rs` (behind `seal-verify` default feature). Seal keys are
  PKCS#8 files — ECDSA P-256, ML-DSA-44/65/87 or RSA 2048–8192 — detected from the
  file by `seal::load_seal_key`, the one loader behind `seal_key`, `hoike sign
  --seal-key` and `ahu apply --seal-key`. `seal_alg` / `--seal-alg` picks the RSA
  form (`rsa-pss-sha256` default; `rsa-pss-*`, `rsa-pkcs1-*` with SHA-256/384/512);
  the list is `seal::seal_algorithm_names()` = `hoike_core::config::SEAL_ALGORITHMS`.
  File keys seal through the provider layer (`SealKey::Provider`), and `[crypto]
  policy` applies to the seal key (refuses, does not warn). The manifest digest is
  bound to the algorithm: SHA-256 for P-256, the named digest for RSA, SHA-512 for
  ML-DSA (the reader also accepts ML-DSA with SHA-256, the pre-0.3.2 form). Readers
  from 0.3.1 and earlier verify P-256 seals only — edges upgrade before a seal
  changes algorithm (`ahu-format-spec.md` §2.3, runbook §11). Verified
  on bundle load with `seal_signer_pins` (exact signer certificate matches) or
  `seal_trust_anchors` (bounded direct-issued CA profile). Use `seal_authorizations`
  for producer/CA scope restrictions. No configured trust means no authenticated
  seal admission; do not treat embedded certificates as trust anchors.
- **Seal keys on a token**: `[ca.X.seal_signing_key]` (`type = "pkcs11"` only,
  exclusive with `seal_key`, needs `seal_cert`, whose public key picks the
  algorithm) is loaded by `orchestrate::load_seal_materials_with_policy` through
  `seal::load_pkcs11_seal_material_with_policy`; it never falls back to a file or
  demo seal. Token tests share `pkcs11_support::hsm_seal_scope`.
- **Signing keys**: PKCS#8 file (`--signing-key`), PKCS#11/HSM (`signing_key.type = "pkcs11"`,
  behind `--features pkcs11`), or ephemeral demo (`--demo-key`). CLI refuses to
  sign without explicit key source. PKCS#11 PIN resolved via: interactive prompt → env var → config.
- **Live nonce signing**: `nonce_policy = "live"` on signer/combined nodes. Signs fresh
  responses on demand with the client's nonce embedded.
- **Delegated signing**: Responder cert embedded in `BasicOCSPResponse.certs` per
  RFC 9919 §3.2.2. ResponderID computed from the cert's SPKI key hash.
- **Revocation sources**: CRL ingest adapter + 389 DS syncrepl adapter (`dogtag-sync`
  feature). CRL sources require independently provisioned `issuer_cert` (PEM/DER),
  valid signatures and fresh nextUpdate. A CRL source is a file (`path`) or a URL
  (`url`): `crl_fetch.rs::CrlUrlSource` is a persistent source that does a conditional
  GET, caches the last accepted CRL in `state_db/crl-cache/`, falls back to the cache
  when the fetch fails, and refuses an unauthenticated or older CRL — everything after
  the bytes arrive is still `CrlSource`. An `ldap://` / `ldaps://` url reads the CRL
  from a directory (`crl_ldap.rs`, RFC 4516 URL, feature `dogtag-sync`): only the
  transport differs — `modifyTimestamp` stands in for the conditional GET (not kept
  when younger than `SETTLE_SECS`), every value of the attribute is a candidate and
  the newest that authenticates is taken, StartTLS is the default on `ldap://`, a
  bind never goes over cleartext, and the exchange runs on a thread of its own (the
  blocking `ldap3` client panics on a runtime thread). `tests/crl_ldap_live.rs` and
  `scripts/crl-ldap-lab.sh` run it against 389 DS (`HOIKE_REQUIRE_389DS`, CI job
  `dogtag-live`). Partial completeness is the default; only
  proven full directory snapshots may generate `authoritative-complete` bundles.
  Tests producing responses must use fresh source windows, not historic constants.
- **Key rotation**: Monitors responder cert expiry, logs warnings, executes
  `rotation_command` when configured. Checked at each signing pass and, for a CA
  with a `[ca.X.key_rotation]` block, every `check_interval_hours` between passes
  (`SignerSchedule` in `hoike-cli/src/main.rs`).
- **Signer preflight**: `orchestrate::preflight_signer_material` loads everything a
  pass needs that does not depend on the revocation source (policy, CertID digests,
  signing key, responder cert, seal pair, live signer) through `load_scope_material`,
  the loader `sign_ca_scope` itself uses. `hoike check` and `hoike serve` startup both
  call it — a new material check goes in `load_scope_material`, never in one caller.
  After the preflight, a failed first pass stops a `signer` but not a `combined` node,
  which serves the generation on disk (`hoike_signer_generation_failures_total`).
- **Parallel signing**: `[signer] sign_threads` → `GenerationConfig::sign_threads`
  (default 1). `generate::sign_and_add_entries` signs contiguous shares on scoped
  threads and adds records in single-thread order, so the bundle does not depend on
  the thread count; signer types passed to `produce_bundle*` must be `Sync`.
- **Serials**: `source::canonical_serial` / `parse_hex_serial` give one byte form per
  serial number (no leading zeros); the CRL adapter and `--good-serials` use it.
  `generate::prepare_entries` and `ahu::BundleBuilder::build` refuse a repeated entry key.
- **Miss resolution**: `ResponderState::resolve` returns `Hit`, `Miss(MissScope)` or
  `OutOfScope` from one snapshot of the working set. A scope's completeness is
  `authoritative-complete` only when the config **and** the admitted manifest scope both
  claim it (`router::effective_completeness`); `MissScope::is_authoritative()` and
  `window_is_active()` gate a live or forwarded `unknown` (outside the window: `tryLater`).
  A new miss rule goes in `resolve` / `MissScope`, not in the handler. `forward_request`
  returns a `ForwardOutcome` — the request status label is what the client was sent.
  `[[ca]] issuer_name_hash` / `issuer_key_hash` are retired and refused
  (`config::RetiredIssuerHash`); routing comes from manifest scopes only.
- **Serving path**: a bundle in service is a `hoike_core::served::ServedBundle`
  (`Deref<Target = Bundle>`): the window as two pre-rendered HTTP dates (`HttpDate`), one
  `AtomicU8` of state per index record and — only when the mean stored response is at
  least `KEPT_DIGEST_MIN_MEAN_RESPONSE` (1024 octets) — the record's SHA-256. All of it is
  filled on first use and goes with the generation; no `unsafe`, no locks; a record's
  state is changed by read-modify-write operations only, which is what lets a reader that
  sees the digest flag trust the digest words. `LookupResult` carries the response (one
  copy), its digest (the `ETag`), the two dates and, from
  `ResponderState::resolve_classified`, what the response states (`ServedStatus`), asked
  of the caller's classifier once per record: the classifier must depend on nothing but
  the response and the certificate. `hoike-core` still parses no OCSP response — the
  server's classifier is `hoike_sign::status_for_cert`, and only a `metrics` build asks.
  `LookupResult` / `MissScope` borrow the CA's label and settings from
  `ResponderState::config` (`ScopeEntry::ca_index`), and `ScopeTable` finds a scope by
  comparing the two issuer hashes as a pair, never joined. The body is one copy of the
  record **by decision**: the OCSP listener is plaintext with no write timeout, so a
  body that borrowed the bundle would let one stalled client keep a replaced generation
  in memory — do not hand out a slice of the bundle before that is bounded (plan Q8,
  Part C). `handlers::ocsp_success_response` checks the window itself as well as its
  caller. A change to this path is measured with `hoike-perf request-path` (time and
  allocations per request, in process; `docs/performance.md`).
- **`server.mode`** is the closed enum `hoike_core::config::ServerMode`; compare with
  `signs()` / `is_combined()`, never with strings.
- **ML-DSA post-quantum signing**: ML-DSA-44/65/87 via PKCS#8 key loading with
  auto-detection (`MlDsaSignerVariant`). Dual-algorithm bundles with RFC 6960
  §4.4.7.1 PreferredSignatureAlgorithms negotiation. PKCS#11 ML-DSA via
  CKM_ML_DSA. ML-DSA CMS seals from a configured `seal_key` file. Private keys load in the
  RFC 9881 `seed` and `both` encodings via `crypto/ml_dsa_key.rs` (OpenSSL writes
  `both`); `expandedKey`-only files are refused. Bridged via
  `hoike-sign/src/ml_dsa_bridge.rs`.
- **Crypto provider layer**: `crates/hoike-sign/src/crypto/` — algorithm/OID
  registry (`registry.rs`, the only place `sig_alg` names resolve), strict
  `AlgorithmIdentifier` encode/parse incl. RSASSA-PSS params (`encoding.rs`),
  `CryptoProvider` trait + opaque `KeyHandle`, `CryptoPolicy` profiles, and the
  software provider (`p256` for P-256 signing, AWS-LC for RSA / P-384 / P-521 and
  all classical verification, `ml-dsa`). File-key OCSP signing for every algorithm
  (`ecdsa-p256|p384|p521`, `rsa-pkcs1-sha*`, `rsa-pss-sha*`, `ml-dsa-*`), OCSP
  response verification and CRL authentication go through it. `[crypto] policy` is
  enforced in `sign_ca_scope` for every key backend. PKCS#11 batch signing for
  every algorithm goes through `crypto/providers/pkcs11.rs` (`Pkcs11Provider`:
  mechanism discovery, combined-then-raw mechanism choice, session pool with
  one-shot recovery, public key bound by an on-token self-test signature, no
  software fallback). `orchestrate::probe_pkcs11_signing_key` runs that validation
  for `hoike check` and `hoike serve` startup. Live nonce signing (`live.rs::load_live_material_with_policy`)
  uses `LiveSignerKey::Provider` for every PKCS#11 key and every non-P-256 file
  key, with the same algorithm and policy as batch signing; `tests/pkcs11_softhsm.rs` runs it against SoftHSM2 and
  skips when SoftHSM2 is absent unless `HOIKE_REQUIRE_SOFTHSM` is set (CI). `tests/pkcs11_kryoptic.rs`
  does the same against Kryoptic, with ML-DSA keys on the token (`HOIKE_REQUIRE_KRYOPTIC`); the two
  share `tests/pkcs11_support/`. Tests that need outside software follow this pattern — skip with a
  note, fail when the matching `HOIKE_REQUIRE_*` variable is set — never `#[ignore]`. New signature algorithms get a
  registry row and provider support — do not add per-algorithm wrapper types or
  OID string matches elsewhere.
- **MmapBundle**: Zero-copy `MAP_PRIVATE` bundle reader in `ahu/src/mmap_bundle.rs`
  for large-scale serving. Binary search directly on mmap'd index region.
- **Bundle signature verification**: `hoike-sign/src/verify.rs` verifies OCSP
  response signatures (ECDSA and ML-DSA).
- **OCSP query client**: `hoike query` CLI diagnostic tool with `--prefer` for
  algorithm negotiation.
- **389 DS syncrepl adapter**: RFC 4533 Content Synchronization source for Dogtag
  certificate databases in `hoike-sign/src/dogtag_sync.rs`. Sync exchanges stage into a
  `SyncBatch` that applies to the SQL mirror only after the LDAP exchange completes (an
  interrupted initial refresh self-heals from degraded meta), with UUID deletion/present
  handling and positive issuance after successful complete refresh. Legacy cookie-only
  checkpoint files require reconstruction.
- **Signer standby and foreign-signer detection (C4 phase A)**: `[signer]` block
  (`hoike_core::config::SignerConfig`; `on_foreign_signer` is the closed enum
  `OnForeignSigner`). Runtime state is `hoike_server::signer_control::SignerControl` on
  `SignerContext.control`: every signing path (signer loop, urgent pass, admin
  `sign/*`) takes `ctx.sources` and then checks `control.hold()` — a new signing path
  must do the same. A hold that lands mid-pass is caught by the `PublishGate` the
  context puts on its `PersistentSources` (`SignerControl::publish_gate`): `sign_scope`
  and `sign_and_write_scope_delta` ask it before signing a CA and before confirming and
  writing — a new publishing path in `orchestrate` must ask it too. A pass over every CA is
  `sign_and_write_each` (`PassOutcome`: what was signed, and which CAs failed): the loop
  and `sign/all` reload and announce what was signed even when a CA failed —
  `sign_and_write_all` stops at the first failure and is for the start-up pass and tests. A standby skips the startup pass and runs
  `follow_bundles_in_standby` (edge-style reload poll) until
  `POST /api/admin/signer/activate` (Administrator; refuses while
  `behind_the_fleet`, `force` overrides). `hoike_server::weigh_generation_announcement`
  turns a gossip `GenerationAnnouncement` from another node for a signed CA — ahead of
  or forked from `ResponderState::generation_mark` — into `foreign_signer_seen` and,
  under `stall`, a hold, recorded in `state_db/signer-stalled.json`
  (`signer_control::stall_record`) so a restart starts stalled: the start-up pass and
  `hoike sign --config` check it, `activate` removes it. `signer.chain_generations` sets `prev_manifest_digest` from
  the state store in `sign_ca_scope`; `StateStore::check_continuity` lets a *full*
  bundle more than one epoch ahead skip the link (deltas never). Construct contexts
  with `SignerContext::new` / `from_config`, not a struct literal.
- **Signer lease (C4 phase B)**: off by default; `[signer.lease]`
  (`hoike_core::config::LeaseConfig`: `backend` postgres|mariadb, `dsn_env`, `tls_*`,
  `ttl_secs` 60, `margin_secs` 15, `holder` defaulting to `gossip.node_name`). The lease
  store issues the epoch — that is the fencing token, so edges, format and gossip are
  unchanged. `hoike_core::lease`: `LeaseStore` (one CAS per call, store clock judges
  expiry), `MemoryLease` (tests), `LeaseKeeper` (what a node runs: `tick` every ttl/3,
  own monotonic deadline minus margin, all scopes or none, `is_fresh` until its first
  confirmed generation). A pass is `next_epoch` → `keeper.issue` → sign and seal →
  `confirm_with_lease` → write; **a refused confirm discards the bundle** — never add a
  write, install or announce before it. Deltas are skipped while a scope is fresh.
  `SignerHold::NoLease`, `SignerControl::follows()` (standby or lease not held: follow
  the bundle directory, may pull, ignore the holder's announcements), `stand_down()`
  behind `POST /api/admin/signer/release`. SQL stores in
  `hoike-sign/src/mirror/lease.rs` reuse the mirror's connector and TLS gate; each
  call runs on its own thread with a timeout; a database that is down is a lease not
  held, never a failed start. `hoike-server/src/lease.rs::spawn_keeper` renews and
  notifies `run_signer_loop` on gain. A blocking pass started from a
  runtime task goes through `lease::off_the_worker`, and one run before the keeper task
  is up through `lease::renew_while` — a new signing path must use one of them. Tests: `hoike-sign/tests/signer_lease.rs`
  (simulated clock: stop between epoch and publication, store lost, store restored),
  `mirror::lease` and `hoike-cli/tests/signer_lease.rs` against real servers
  (`HOIKE_REQUIRE_SQL_LEASE`, CI job `sql-mirrors`). `hoike-cli` has
  `mirror-postgres` / `mirror-mariadb` features.
- **On-demand signing endpoint**: `POST /api/admin/sign/{label}` and `/api/admin/sign/all`
  produce a bundle and hot-reload it, sharing the background loop's `SignerContext`
  mutex so epoch derivation and `.ahu` writes never race. Orchestration lives in
  `hoike-sign/src/orchestrate.rs`.
- **ahu bundle tooling over admin API**: `diff`, `extract`, and `apply` exposed as
  admin routes (`hoike-server/src/admin/bundles.rs`) and UI pages, backed by the pure
  computation in `ahu/src/ops.rs`.
- **Observability**: Prometheus `/metrics` on a dedicated listener (`server.metrics_listen`,
  `--features metrics`) covering requests, latency, CertID algs, nonce outcomes, bundle
  freshness/epoch/load-failures, signer-generation latency, and gossip membership. Facade
  in `hoike-server/src/obs.rs` compiles to no-ops without the feature. Structured audit
  log on the `audit` tracing target (always on). The three series every request touches
  (`hoike_requests_total`, `hoike_request_duration_seconds`,
  `hoike_certid_hash_alg_total`) are counted through handles each thread keeps
  (`obs.rs::kept`); that is sound only while the recorder never drops a series, so
  `install` must not gain an idle timeout. A label of a per-request series comes from
  the configuration or a literal, never from the request: `alg` is the OID for the
  digests `hoike_core::certid::digest_name` knows and `other` for the rest.
- **Revocation propagation**: `generate.rs` writes the latest revocation time of a
  generation into the manifest extension `ahu::EXT_NEWEST_REVOCATION` (advisory; no
  admission rule may read it). `ResponderState::serve` is the one place a working set
  goes into service; it records, per CA, the lag from that time when a later one
  arrives (`ScopeDetail::revocation_lag_secs`), exported as
  `hoike_revocation_propagation_seconds`. A new swap site must call `serve`.
- **Health probes**: `server.health_listen` serves `GET /healthz` and `GET /readyz`
  (`hoike-server/src/health.rs`; also merged into the metrics router, never the OCSP
  router). Readiness is `ResponderState::readiness` — every configured CA has a bundle
  loaded and inside its window, the serving path's own rule; a new readiness condition
  goes there, not in the handler.
- **Audit file**: `[audit] path` (`hoike_core::config::AuditConfig`) adds a chained copy
  of every `audit`-target event: `hoike_core::audit_log` (`ChainWriter`, `verify`; each
  record names the SHA-256 of the previous line, `seq` continues across restarts and
  rotation) written by the layer in `hoike-server/src/audit_log.rs`, which `main`
  installs beside the diagnostic layer and which ignores `RUST_LOG`. `hoike audit
  verify [--expect-head SEQ:DIGEST] [--checkpoint-key PUB]` checks it. The chain does
  not protect the end of the file. `[audit] checkpoint_key` (Ed25519 PKCS#8 file, a key
  of its own — `main.rs::audit_options` refuses the gossip identity key) makes the node
  write `audit_checkpoint` records (`ChainWriter::append_checkpoint`: a signature over
  the record's own `seq` and `prev`) at start and every `checkpoint_secs` when there is
  something unsigned; a file key, so it does not hold against the `hoike` user or root.
  `[audit] journal = true` also hands each line to journald as `hoike-audit`
  (`audit_log.rs::Sink::finish`); forwarding is systemd-journal-upload, not hoike code,
  and `scripts/audit-journal-lab.sh` (CI job `audit-journal`) runs it with the collector
  away for part of it. A new audit event needs nothing but the `audit` target; anything
  that writes a line to the file must go through `Sink::finish`. The file is opened
  by `main.rs::open_audit_file` only, and only by a process that already holds the
  state directory's writer lock (`hoike serve`, `hoike sign --config`) — the lock is
  what makes it the file's one writer; `hoike import` does not open it.
- **Fleet freshness**: every gossip node re-announces what it holds every
  `gossip.reannounce_secs` (`pull::announce_held`, with a URL only when it publishes).
  `hoike_server::fleet::node_freshness` is the one reduction of the generation table to
  a line per node, used by the scrape (`hoike_fleet_node_epochs_behind`,
  `hoike_fleet_node_last_heard_seconds`) and by `/api/admin/gossip` (`nodes`).
  A `GenerationAnnouncement` carries `announced_at` (`#[serde(default)]`, omitted
  when 0, so older nodes interoperate). `broadcast.rs::receive_item` admits a dated
  statement once per (origin, scope) — an echo, an earlier one or one outside
  −1 h/+5 min is dropped and not relayed — and `BroadcastKey::invalidates` lets a
  node's statement replace only its own earlier one. Do not make one node's
  announcement invalidate another's: the stale node is the one that must be heard.
- **Gossip fleet view (M4)**: SWIM membership (`GossipNode::members`) plus generation
  propagation. Signer passes and on-demand signing broadcast `GenerationAnnouncement`s
  (stamped with the announcing node via a `#[serde(default)]` `origin_node` field —
  backward-compatible across a mixed fleet); receivers fold them into a per-(node, scope)
  generation table. Admin `/api/admin/gossip` returns members + per-node epoch and
  staleness (`epochs_behind`, last-heard age); the Gossip UI page renders both with
  color-coding.
- **Pull-on-announce (C5)**: off by default. `server.publish_bundles` registers
  `GET /.well-known/ahu/{name}` and `/by-digest/{digest}` ahead of the OCSP catch-all
  (`hoike-server/src/publish.rs`; serves the committed snapshot, never the configured
  path). `gossip.advertise_bundle_url` makes `announce_bundle` / `pull::announce_held`
  carry the by-digest URL; signing paths call `hoike_server::announce_bundle(state, bytes)`.
  `[gossip.pull]` (`hoike-server/src/pull.rs`): `need` decides (newer epoch → fetch;
  same epoch, other manifest → fork, never fetched), `PullSettings::check_url` is the
  URL policy (mandatory `allowed_hosts`, bundle route only, no redirects/proxy),
  `pull_offer` downloads up to `max_bundle_bytes`, checks the announced manifest digest
  and calls `ResponderState::install` — the same `install_into` `hoike import` uses, so
  there is no admission path of its own and none may be added. Active signers never
  pull (`may_pull`); a standby installs under `ctx.sources`. The gossip consumer in
  `hoike-cli/src/main.rs` hands every message to `PullHandle::notify`.
- **Delta generations (C1)**: off by default; `[[ca]] urgent_revocation = "delta"`
  (`hoike_core::config::UrgentRevocation`, closed enum — `enabled()`, never a bool).
  A delta is a *transport encoding of a full bundle*, never served: it carries the
  changed records plus the target bundle's manifest and seal in manifest extensions
  (`ahu::ops::EXT_TARGET_MANIFEST` / `EXT_TARGET_SEAL`, spec §4.1), and
  `ahu::materialize(base, delta)` rebuilds the target byte for byte or fails.
  `hoike_core::install_delta` / `ResponderState::install_delta` materialize against the
  committed generation and then call `install_into` — admission is unchanged and no
  delta-specific trust rule may be added. `DeltaOutcome::NotApplicable` (other base, no
  base, already held) is not an error. The signer side is
  `orchestrate::sign_ca_scope_delta`: sign only the newly revoked serials into a patch,
  `ahu::overlay` it on the committed generation (same responder, base still valid,
  window clamped to the base's), `ahu::build_delta`; `Ok(None)` or an error means the
  urgent pass signs a whole generation. Files: `<label>.ahu` and
  `Config::delta_destination` (`<label>.delta.ahu`, bundle directory, not state path).
  Edges pick deltas up in `hoike_server::follow_delta_files` (reload poll),
  `pull::pull_delta` (`/.well-known/ahu/delta/{digest}`, tried before the full bundle
  only when the announced URL carries `#delta-from=<the held digest>` —
  `publish::offer_url` / `delta_url_for`; the gossip message format is unchanged)
  and `hoike import`. `tests/delta_generations.rs` runs it across processes.
  A delta is also built by hand: `ahu delta BASE TARGET -o OUT`
  (`ahu_commands::delta`) from two full bundles, keyless — the delta's own seal
  is empty, nothing relies on it — and refused unless `materialize` gives the
  target back byte for byte. `testdata/wire-profile-0.1/delta*.ahu` are
  independent vectors of base, target and delta; `ahu/tests/wire_profile.rs`
  holds reader and writer to them. Manifest extensions are written in
  canonical CBOR key order (`Manifest::to_cbor` sorts them): never rely on
  insertion order.
- **One signing pass without a running signer**: `hoike sign --config PATH
  [--ca LABEL] [--delta-out FILE]` (`main.rs::run_sign_pass`): writer lock,
  `open_audit_file`, state validation, `preflight_signer_material`,
  `create_persistent_sources_for` (the CAs being signed, no others), then
  per CA `orchestrate::sign_scope` (the pass of `sign_and_write_scope`,
  minus the write) and `hoike_core::install_bundle` (the installation
  `hoike import` runs). It
  adds no signing or admission rule and must not grow one; it refuses
  standby and lease configurations and an edge. **Never commit a pass with
  `ResponderState::load`**: a server's loader goes back to the committed
  generation when the file on disk is refused and returns `Ok`, which here
  would report a generation the node never took and give its epoch away
  twice. Installing also keeps unadmitted bytes out of the bundle directory
  and, with the sources built for the selected CAs only, makes `--ca`
  independent of the other CAs. The delta's base is the
  committed snapshot (`StateStore::active_bundle_path`), not the bundle
  file; a `--delta-out` file must be absent or a delta, is removed once the
  lock is held, and exists afterwards only as that pass's delta. The pass
  emits `signer_generation` / `signer_generation_failed` with
  `trigger = "command"`. `incremental_signing` applies, which is what makes
  the delta small.
  `scripts/enclave-smoke.sh` (CI job `enclave`) carries such a delta across
  the air gap; `hoike-cli/tests/sign_pass.rs` covers both commands. The flag
  form of `hoike sign` is a separate, older path that signs whole
  generations.
- **Incremental signing**: off by default; `[[ca]] incremental_signing = true`
  (needs `batch_interval` under half of `validity_secs`). In `sign_ca_scope_under`,
  so scheduled and on-demand passes both use it. `orchestrate::plan_carry_forward`
  decides per certificate: kept when the committed generation has a response for every
  form, each states the snapshot's status (`generate::response_validity`) and has at
  least half of a new response's validity left; the oldest kept are signed too, up to
  the pass's share (`ceil(N × batch_interval / half)`). The rest is signed into a
  patch and `ahu::carry_forward(base, patch, keep, kept validity, seal)` builds the
  full bundle — `ahu` does not parse OCSP, so the caller states the kept records'
  validity. A generation has one signer: `base_is_this_signers` verifies one response
  of the base under the current key (delta passes call it too) and
  `carry_forward_onto` compares `generate::signer_profile`; either failing, a fresh
  lease, or nothing kept means a whole generation — a new reason to refuse goes in
  the plan and falls back, it never fails the pass. `SignedScope::carried_forward`,
  `hoike_signer_certificates_total{ca,how}`. `tests/incremental_signing.rs`.
- **Gossip message authentication (FPT_ITT.1)**: Generation/urgent-revocation broadcasts
  are Ed25519-signed at the JSON payload boundary and verified on receive
  (`hoike-gossip/src/crypto.rs`, `broadcast.rs::receive_item`); forged/unsigned messages
  are dropped before re-propagation. Authentication is an explicit policy —
  `gossip.auth_mode = "required"` (default) or `"permissive"` — loaded by one helper
  (`crypto.rs::load_authentication`) used by both `GossipNode::start` and `hoike check`;
  the broadcast handler always has a verifier (no bypass). Required mode needs a local
  `gossip.identity_key`, verifies every origin against `gossip.peer_identities`
  (node name → authorized public-key file; a single node may trust only its own key), and
  rejects a local-name mapping that conflicts with the local key. Permissive mode accepts
  unsigned legacy broadcasts but still rejects unknown/forged signed frames (including with
  an empty trusted set). Invalid enabled config or unreadable key material aborts startup;
  disabled gossip loads no key material. Legacy nonempty `peer_keys` is rejected.
  One-byte frame tag (`0x01`, unambiguous vs. legacy `{` JSON) keeps a frame-aware mixed
  fleet interoperable; the documented rollout is provision → permissive → sign → required.
  `hoike check` reports the effective mode and unsigned-acceptance posture.
- **SQL issuance mirror**: `crates/hoike-sign/src/mirror/` — the signer's single copy of
  truth, replacing the dogtag-sync JSON checkpoint. SQLite is the default backend (one
  database per CA label under `storage.state_db/mirror/<label>.sqlite3`, bundled, no
  DSN); PostgreSQL and MariaDB sit behind the `mirror-postgres` / `mirror-mariadb`
  features with the DSN supplied by `mirror_dsn_env` (an environment-variable *name* —
  DSNs never appear in config). Both non-sqlite backends take the channel
  from the DSN and trust material from `mirror_tls_ca` / `mirror_tls_cert` /
  `mirror_tls_key` (`mirror/tls.rs`): `sslmode=verify-full` / `ssl-mode=VERIFY_IDENTITY`
  is TLS with a pinned CA and host name check (rustls + AWS-LC); `verify-ca` /
  `VERIFY_CA` is accepted with a warning; `require` / `REQUIRED` and an absent or
  `prefer` mode are refused; `sslmode=disable` / `ssl-mode=DISABLED` is cleartext with a
  loud warning (FTP_ITC.1). Each backend's `gate_tls` decides this before connecting and
  `mirror::channel_posture` exposes it to `hoike check`. PostgreSQL uses a connector in
  `mirror/postgres.rs` (the library's `SslMode` has no verify modes, so hoike scans them
  out of the DSN); MariaDB uses the `mysql` crate's rustls path, which also trusts the
  public web roots. `scripts/sql-mirror-tls-lab.sh` starts the servers the `tls_live_*`
  tests need (`HOIKE_REQUIRE_SQL_MIRROR_TLS`). Upserts
  are value-diffing (`changed_at` is the source-value change time, never wall clock);
  legacy JSON checkpoints import on first open of a binding (an interrupted import
  re-runs on the next open).
- **Dogtag change feeds**: `feed = "changelog" | "timestamp" | "syncrepl" | "fullpoll"`
  on the `[ca.X.source]` block, default `changelog`. Changelog reads the 389 DS retro
  changelog with two-sided gap detection — a trimmed log or a changenumber gap forces a
  full-poll reconciliation before incremental state is trusted, and migration
  establishes the cursor with one reconciliation (not a re-bootstrap). A
  directory without the retro changelog plugin (`cn=changelog` absent, rc 32 — the
  dominant 389 DS deployment) escalates each sync to a plain full poll, the same tier
  syncrepl uses for a directory without RFC 4533, with a loud warning that
  steady-state should run `feed = "timestamp"` (with `reconcile_secs`) or
  `"fullpoll"`; transient failures keep the reconcile-only fallback. Timestamp
  searches `modifyTimestamp` incrementals and never deletes: an
  `authoritative-complete` claim requires `reconcile_secs`, and a missed bound
  downgrades that generation to `partial` loudly (audit event, metric, admin
  `completeness_downgrade` field; no manifest format change). Syncrepl is the retained
  RFC 4533 path; fullpoll is the fallback and the reconciliation vehicle.
  `reconcile_secs` is consumed by the timestamp feed only — changelog/syncrepl accept
  it but do not act on it (tracked follow-up).
  Records are read in Dogtag's form: `cn` is the decimal serial, `revokedOn` is
  `yyyyMMddHHmmssZ`, the reason is `CRLReasonExtension=<n>` inside `revInfo` (there is
  no `revReason`). Searches are paged; syncrepl cannot page and needs a bind without a
  size limit. On 389 DS an incremental syncrepl exchange carries changes and deletes
  only and is applied without present-phase pruning (`SyncBatch::changes_only`).
  `tests/dogtag_live.rs` runs every feed against 389 DS from `scripts/389ds-lab.sh`
  (`HOIKE_REQUIRE_389DS`, CI job `dogtag-live`); the lab has no Dogtag CA
  (`docs/qualification/389ds.md`). `DogtagSyncConfig::attrs()` is part of the mirror
  binding — changing it makes every signer re-read its directory.
- **Serials query API**: read-only `GET /api/admin/serials*` routes (enumerate, point
  lookup, changes) over the mirror — minimum role Viewer, every request audit-logged
  (`serials_query`) and counted in `hoike_serials_query_total{ca,kind}` (fixed
  `unknown` sentinel for unresolved labels). Enumeration filters `excluded` rows;
  point lookups include them (`status: "excluded"`). `next_cursor` means
  more-rows-remain on `/serials` but resume-position on `/serials/changes` — a null
  changes cursor is an empty page, not "walk complete, stop polling" (see the README
  route table).

## What is NOT implemented

- **Gossip payload confidentiality / SWIM auth**: Broadcasts are now *signed* but not
  *encrypted*, and foca's SWIM liveness traffic (pings/acks) is not authenticated. Signing
  covers the trust-bearing broadcasts (design §6.3); channel encryption is the remaining
  surface.
- **Signer lease remainder**: PostgreSQL and MariaDB only (no etcd/Consul); the
  manifest carries no term or holder (the design note's optional audit extension was
  not built); the lease database must not lose acknowledged writes and nothing checks
  that it cannot — restored to an older state it repeats epochs, which edges refuse.
  Two processes on one host with SIGSTOP as the outage;
  no clustered or managed database, no database failover, no network partition.
- **Incremental signing remainder**: saves signatures only — the source is read in
  full and the whole bundle written each pass; a running signer writes no delta
  file for a scheduled pass (`hoike sign --config --delta-out` and `ahu delta` do);
  the flag form of `hoike sign` has no incremental mode; never with the ML-DSA demo
  keys (no public key at hand); kept responses are not verified one by one; edges get
  half the validity as outage tolerance; not measured on a large CA or an HSM.
- **Delta remainder**: a running signer publishes and announces a delta for urgent
  passes only — scheduled and on-demand passes publish whole bundles, and a delta
  built by hand is carried by hand; one delta per generation, no chains,
  no `max_chain`; `RevocationSource::changes_since` still has no caller (the source is
  read in full each poll); a delta generation expires with its base and does not drop
  released holds; nothing measured at scale or across hosts.
- **Serving-path remainder**: the body is still one copy of the record, and a response
  in a bundle under the digest threshold (P-256) is still hashed for every request — both
  by decision, with the measurements in `docs/performance.md`; the request parser is the
  owned `x509-ocsp` decode (about 10 of the 18 allocations a request); a miss costs more
  than a hit (the CertID is decoded twice more); `MmapBundle` is used by nothing in the
  server. Request-path figures exist for one macOS laptop — nothing on Linux, on server
  hardware or at 10⁷ entries.
- **Pull-on-announce remainder**: a node's first bundle is never pulled (no bundle, no
  start); no `catalog.json` — anti-entropy is the repeated
  announcement; the download is in memory; no per-client rate limit on the route; the
  TLS fetch (`ca_cert`), a real network and `deploy/compose` are untested.
- **SQL mirror TLS remainder**: the MariaDB client cannot be limited to the pinned CA
  (it always adds the public web roots); no revocation checking, no leaf pinning, no
  reload of TLS material on a running signer. Managed and clustered databases are
  untested (`docs/qualification/sql-mirrors.md`).
- **Changelog/syncrepl reconcile backstop**: `reconcile_secs` bounds the delete view on
  the timestamp feed only. The changelog and syncrepl feeds accept the setting but have
  no periodic full-poll backstop — their reconciliation triggers are gap detection,
  feed failure, and migration.
- **Crypto agility remainder**: demo keys and the dual-algorithm CLI path are
  still P-256/ML-DSA only via the original bridges (`ecdsa_bridge.rs`,
  `ml_dsa_bridge.rs`); the demo live key is P-256 only; config validation
  refuses other algorithms there. The legacy `Pkcs11Signer` bridges in
  `pkcs11.rs` are no longer used by the signer or live paths. Vendor HSMs are not
  exercised by tests; token ML-DSA is exercised on Kryoptic only
  (`tests/pkcs11_kryoptic.rs`, CI job `pqc`). ML-DSA responses are also verified by Bouncy Castle, Go and Python `cryptography` (`tests/pqc/`, `crypto_agility.rs`, `HOIKE_REQUIRE_BC_MLDSA` / `_GO_MLDSA` / `_PYCA_MLDSA`; `docs/qualification/pqc-verifiers.md`) — from files, not over HTTP, and not by NSS or a Dogtag ML-DSA CA. No
  P-384/P-521/EdDSA seals (the `ahu` verifier knows P-256, RSA and ML-DSA). No OpenSSL provider, no FIPS mode (`FipsStatus` is always
  `NotValidated`), no Ed25519/Ed448/SLH-DSA. See `docs/crypto-inventory-2026-12-16.md`.
- **General PKIX path building**: Seal admission supports exact certificate pins or
  a bounded direct-issued CA profile, not arbitrary intermediate chains/policies.
- **SCVP**: Server-based Certificate Validation Protocol — separate protocol, not planned.

## Current state

All five milestones (M0–M5) plus post-milestone features (CMS seal, PKCS#11,
delegated cert, live nonce, key rotation, syncrepl, on-demand signing, Prometheus
metrics + audit log, ahu admin tooling, the M4 gossip fleet view, and the SQL
issuance mirror with dogtag change feeds and the serials query API) are
implemented. The design doc (`hoike-design.md`) is the roadmap — it describes the
target architecture. The README describes what runs today.

See `docs/review-remediation.md` for all 29 review findings, migrations and evidence,
`docs/audit-remediation-2026-10-23.md` for the October 2026 twelve-finding audit
closure (per-finding fixes, regression tests, migration contract, integrated
release evidence, and remaining qualification), and
`docs/superpowers/specs/2026-12-08-sql-issuance-mirror-design.md` for the SQL
issuance mirror design.
Keep one writer per state directory; immutable committed bundle snapshots and rollback
marks must be backed up/restored together. Default delta apply is an unsigned
intermediate: authenticate inputs and use a real authorized seal before installation.
Feature-enabled tests do not establish HSM qualification, and the live 389 DS runs use
test-written records, not a Dogtag CA.
Durable writes go through `storage::write_atomic`; a file found in place is made durable
with `storage::sync_existing` before anything refers to it, and directories are created
with `storage::create_dir_all_synced`. `hoike-cli/tests/crash_points.rs` (feature
`crash-points`, `storage::crash_point`) kills an import at every step, and
`tests/power_loss.rs` replays an `strace` recording into a strict POSIX durability model
(`HOIKE_REQUIRE_STRACE`, CI job `durability`). A new write or a new directory in the
state path needs a crash point and must pass both (`docs/qualification/durability.md`).
No test uses a real block layer.
