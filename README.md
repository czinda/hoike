# hoike

**A Rust OCSP responder for pre-signed, replayable, multi-CA, highly available certificate status.**

*Hoike* (Hawaiian: to show, to exhibit, to testify) is an OCSP responder built
around a single architectural bet: **the machine that signs status and the
machine that serves it should not be the same machine.**

## Why this exists

The CA/Browser Forum made OCSP optional for the public Web PKI (SC-063), and
Let's Encrypt shut its responders down in August 2025. But OCSP is alive and
contractually required in enterprise, federal, DoD, device/IoT PKI, and
802.1X/EAP-TLS environments where CRL size makes CRLs impractical.

Dogtag PKI's built-in OCSP subsystem signs every response live at request time,
requiring HSM access on every serving node. hoike separates signing from serving:

- **Signer tier** — holds keys (PKCS#11 HSM or software), reads revocation
  state, batch-produces CMS-sealed bundles of pre-signed responses. Handles
  live nonce-bearing requests on demand.
- **Edge tier** — holds no keys, loads bundles, serves stored bytes verbatim.
  Horizontally scalable, anycast-friendly, air-gap-capable.

## Architecture

```
   revocation source              ┌───────────────────┐
   (CRL, 389 DS syncrepl,        │  SIGNER TIER      │
    akamu planned)          ────▶│  • reads status   │
                                  │  • batch signs    │
                                  │  • CMS seals .ahu │
                                  └────────┬──────────┘
                                           │ ahu bundles
                         ┌─────────────────┼─────────────────┐
                   ┌─────▼──────┐    ┌─────▼──────┐    ┌─────▼──────┐
                   │ EDGE NODE  │    │ EDGE NODE  │    │ EDGE NODE  │
                   │  (keyless) │    │  (keyless) │    │  (keyless) │
                   └─────┬──────┘    └─────┬──────┘    └─────┬──────┘
                         └────── clients ──┴──────────────────┘
```

## Standards

| RFC | Role |
|-----|------|
| RFC 6960 | Base OCSP protocol |
| RFC 9919 | Primary operating profile (pre-production, caching, SHA-256 CertID) |
| RFC 9654 | Nonce length rules |
| RFC 5280 | AIA, responder certificate profile |
| RFC 5652 | CMS SignedData (bundle seal) |

Validated by a 27-test conformance suite in `crates/hoike-server/tests/conformance.rs`.
What OpenSSL, NSS, Go, Java and Python clients make of a running server is in
[`docs/interop-matrix.md`](docs/interop-matrix.md).

For the Common Criteria view — how hoike maps to the **NIAP Protection Profile
for Certification Authorities v2.1 (PP 420)** and the TLS Functional Package
v1.1, including the transport-hardening trusted-path/trusted-channel SFRs — see
[`docs/niap-ppca-gap-matrix.md`](docs/niap-ppca-gap-matrix.md).

## The ahu bundle format

The **ahu** (Hawaiian: a cairn, a trail marker) format is a portable container of
pre-signed OCSP responses. Bundles are sealed with CMS `SignedData` and verified
against configured signer certificate pins or CA anchors on load. The format is
designed for zero-copy `mmap` serving, and the `ahu` crate ships a
library-level `MmapBundle` reader for it; the current serving path loads
bundles into memory and binary-searches the index there — `mmap` is not yet
deployed in the serving hot path.

Each generation carries a `bundle_id`: a UUIDv7 assigned by the signer, so
identities sort by production time. It appears in `ahu inspect`, in the
`signer_generation` and `bundle_install` audit events, in
`GET /api/admin/bundles` and in the web UI's bundle table — enough to tie a
served response back to the production run that made it. A bundle materialized
by `ahu apply` gets its own identity derived from the delta chain it replayed,
so it is never confused with its base.

See [`ahu-format-spec.md`](ahu-format-spec.md) for the full specification.

## Building from source

Install a C compiler, CMake and pkg-config as well as the repository Rust
toolchain. To build the embedded web UI, use Node.js 24 LTS (24.12 or later)
and npm. The signing crate uses AWS-LC for RSA CRL verification, including
builds without TLS. On Debian-based builders these packages are
`build-essential cmake pkg-config`.

**Every crate defaults to `features = []`.** A plain `cargo build --release`
produces a responder with no management plane at all: no admin or metrics TLS,
no `/metrics`, no directory source, no HSM support and no web UI. That is the
right default for a library build and the wrong one for a deployment, so build
with the feature set you intend to run.

```bash
# Build the web UI first — the embed-webui feature compiles webui/dist into
# the binary, and a missing or stale dist silently ships an empty UI.
(cd webui && npm ci --no-audit --no-fund && npm run build)

# The shipped feature set (matches RELEASE_FEATURES in CI and the container
# image). PKCS#11 links against the host's PKCS#11 library at load time, not
# build time, so this builds without an HSM present.
cargo build --release --features tls,metrics,pkcs11,dogtag-sync,embed-webui

# Minimal responder: serves pre-signed bundles over plain OCSP and nothing
# else. `hoike check` refuses a config whose features this build lacks.
cargo build --release
```

| Feature | Without it |
|---------|------------|
| `tls` | `admin_tls` / `metrics_tls` are refused at startup — management traffic has no trusted path (FTP_TRP.1) |
| `metrics` | `metrics_listen` is refused at startup; no `/metrics` endpoint |
| `dogtag-sync` | No 389 DS source, no issuance mirror, no `authoritative-complete` scopes |
| `pkcs11` | No HSM key custody; file or demo keys only |
| `embed-webui` | No built-in admin UI (`server.webui.static_dir` can still serve one) |

Binaries (release profile, stripped, x86-64 Linux):

| | Default features | Shipped feature set |
|---|---|---|
| `target/release/hoike` | ~13 MB | ~19 MB |
| `target/release/ahu` | ~3 MB | ~3 MB |

Running tests:

```bash
cargo test --workspace
cargo test --workspace --features tls,metrics,pkcs11,dogtag-sync
```

These are overlapping configurations, not two independent suites. Some tests
need software that is not always present, and skip with a note when it is
missing. Each has a variable that turns the skip into a failure, which CI
sets:

| Tests | Need | Must-run variable |
|---|---|---|
| PKCS#11 against SoftHSM2 (`pkcs11_softhsm`) | `softhsm2`, `opensc`, `openssl` | `HOIKE_REQUIRE_SOFTHSM` |
| PKCS#11 with ML-DSA against Kryoptic (`pkcs11_kryoptic`) | the Kryoptic module (`HOIKE_KRYOPTIC_MODULE` or a standard path) | `HOIKE_REQUIRE_KRYOPTIC` |
| ML-DSA against OpenSSL — responses, CRLs and bundle seals (`crypto_agility`) | `openssl` 3.5 or later | `HOIKE_REQUIRE_OPENSSL_MLDSA` |
| PostgreSQL and MariaDB mirrors (`mirror::`, features `mirror-postgres,mirror-mariadb`) | servers reachable at `HOIKE_TEST_PG_DSN` and `HOIKE_TEST_MY_DSN` | `HOIKE_REQUIRE_SQL_MIRRORS` |
| Signer lease (`mirror::lease` in `hoike-sign`; `--test signer_lease` in `hoike-cli`, both with the same features) | the same two DSNs | `HOIKE_REQUIRE_SQL_LEASE` |
| Mirror TLS (`mirror::…::tls_live_*`, same features) | the lab `scripts/sql-mirror-tls-lab.sh up DIR` starts (Docker, OpenSSL); source `DIR/env` | `HOIKE_REQUIRE_SQL_MIRROR_TLS` |

Supply-chain checks run the same way CI runs them:

```bash
cargo audit --deny unsound --deny yanked
cargo deny check licenses bans sources
```

The air-gapped deployment path has its own end-to-end test, run by both
pipelines and by hand. It generates a CA, signs a sealed bundle, carries one
file across a simulated gap, installs it with `hoike import`, serves from it
and queries it — with no admin plane, no metrics listener, no revocation
source and no gossip. A second signing host, run one pass at a time, then
sends a later generation of a larger CA across as a delta, and a second edge
rebuilds the signer's bundle from it:

```bash
cargo build --release --bin hoike --bin ahu
./scripts/enclave-smoke.sh
```

The October 2026 audit remediation is closed out in
[`docs/audit-remediation-2026-10-23.md`](docs/audit-remediation-2026-10-23.md),
which records each finding, its fix and regression tests, the migration
contract, and the integrated release-evidence commands with results.

## Quick start

```bash
# Produce a bundle from a CRL (requires explicit key source and seal pair)
hoike sign --ca my-ca --crl revoked.crl --issuer issuer.der \
  --signing-key responder.p8 --seal-key seal.p8 --seal-cert seal-cert.pem -o bundle.ahu

# Or with ML-DSA post-quantum signing (demo key for testing)
hoike sign --ca my-ca --crl revoked.crl --issuer issuer.der --sig-alg ml-dsa-65 --demo-key -o bundle.ahu

# Inspect the bundle
ahu inspect bundle.ahu

# Check structural integrity only (does not authenticate the bundle)
ahu verify bundle.ahu --structure-only

# Authenticate after provisioning seal trust in hoike.toml
ahu verify bundle.ahu --config hoike.toml

# Start the responder (initialize the state directory once, first)
hoike init-state --config hoike.toml
hoike serve --config hoike.toml

# Validate configuration before deploying
hoike check --config hoike.toml

# Query a running responder (the certificate supplies the serial, the issuer
# certificate both issuer hashes)
hoike query --url http://localhost:2560 --cert leaf.pem --issuer ca.pem

# Query with post-quantum algorithm preference
hoike query --url http://localhost:2560 --cert leaf.pem --issuer ca.pem --prefer ml-dsa-87
```

## Deployment

Reference packaging lives in [`deploy/`](deploy/): hardened systemd units for
the edge, signer and combined profiles (exposure 1.1 / 1.5 under
`systemd-analyze security`, gated in CI), an RPM spec, a two-tier compose
example, Prometheus alerting rules with promtool unit tests, and a Grafana
dashboard. [`deploy/README.md`](deploy/README.md) explains what each file is
and what has not been qualified.

A container image is published to `ghcr.io/czinda/hoike` on a push to `main` or
a `v*` tag, built from `Containerfile` with the shipped feature set,
`linux/amd64` only. It runs as `nonroot` (uid 65532), so volumes it writes must
be owned by that uid. `scripts/container-smoke.sh` runs the built image — signs
a bundle with it, serves it, reads back REVOKED and GOOD, scrapes `/metrics` —
between build and push, so an image that cannot start is caught on the build.

### Which release artifact

Each release attaches four archives with a `.sha256` beside each. After 0.3.0
every archive also carries the licence texts, `THIRD-PARTY-LICENSES.md` (the
notices of every statically linked crate and embedded npm package), this README
and the changelog; 0.3.0's held the two binaries only. The table records
what was run against the v0.3.0 artifacts; where a cell was not run, it says
so:

| Artifact | Runs on | PKCS#11 (HSM) signing |
|---|---|---|
| `x86_64-unknown-linux-gnu`, `aarch64-unknown-linux-gnu` | glibc **2.38 or later**: RHEL 10, Debian 13, Ubuntu 24.04 and newer. **Not** RHEL 9 (2.34), Debian 12 (2.36) or Ubuntu 22.04 (2.35), where it exits with `GLIBC_2.38' not found`. Run on x86_64; the aarch64 floor is read from the binary. | Yes: x86_64 signed through SoftHSM. aarch64 is the same build, not run. |
| `x86_64-unknown-linux-musl` | Any x86_64 Linux; statically linked. | **No.** A static musl binary cannot load a shared library, so a PKCS#11 signer stops at its first pass with `Dynamic loading not supported`. Use it for edge nodes, which hold no key, or for file-key signers. |
| `aarch64-apple-darwin` | macOS on Apple silicon. | Built and feature-checked in CI; not exercised against an HSM. |
| Container image | Any `linux/amd64` container host (glibc 2.41 inside the image). | The vendor module must be present inside the container; not exercised in CI. |

The 2.38 floor is deliberate, and it is the platform floor: **Red Hat
Enterprise Linux is supported from RHEL 10** (glibc 2.39). RHEL 9 is not a
supported platform — the `-gnu` archives do not start there, and nothing in
this project is built, packaged or tested for it.
[`deploy/rpm/hoike.spec`](deploy/rpm/hoike.spec) targets RHEL 10 and has not
yet been built there (see [`deploy/README.md`](deploy/README.md)). On Debian 12
or Ubuntu 22.04, an HSM-backed signer needs the container image with the
vendor module mounted in, or a build from source on that host; neither is
tested.
The floor is set by the build host's headers, not the code: AWS-LC's C sources
bind `sscanf`/`strtol` to glibc 2.38's C23 variants. CI holds it at 2.38 with
`scripts/check-glibc-floor.sh`, so it cannot move without someone choosing to.

Operational procedure — first start, publishing a generation, key rotation,
backup and restore, and what to do when an alert fires — is
[`docs/operations.md`](docs/operations.md).

## CLI reference

### hoike

| Command | Description |
|---------|-------------|
| `hoike serve --config PATH` | Start the OCSP responder (requires an initialized state directory; holds the exclusive writer lock) |
| `hoike init-state --config PATH` | Explicitly initialize a fresh state directory (refuses existing state) |
| `hoike check --config PATH` | Read-only config and bundle trust checks; report cert expiry |
| `hoike sign --ca LABEL --crl FILE [OPTIONS]` | Produce a signed ahu bundle from a CRL |
| `hoike sign --config PATH [--ca LABEL] [--delta-out FILE]` | Run one signing pass from a signer's configuration and exit: the pass a running signer runs, for a signing host that is not left running. `--delta-out` also writes the delta from the generation held before |
| `hoike import --bundle PATH --ca LABEL --config PATH` | Offline authenticated installation into the selected CA destination (fails while a server holds the writer lock) |
| `hoike query --url URL [--cert FILE] --issuer FILE` | Query a running OCSP responder |

**`hoike sign --config`** takes its sources, keys and settings from the
configuration and numbers the generation from the state directory, as a
running signer does; `incremental_signing` applies as it does there. It then
installs the generation the way `hoike import` installs a bundle,
authenticated against the node's own trust policy — so the signer must pin
its own seal certificate, and a generation the node refuses is a failed pass
that leaves the bundle directory and the state as they were. With `--ca` it
signs that CA and depends on no other. With `[audit]` the pass is recorded in
the audit file (`signer_generation`, `trigger = "command"`). The pass
replaces the file `--delta-out` names: it does not start if something other
than a delta is there, and it removes the file as soon as it holds the state
directory, so afterwards the file is that pass's delta or it is not there.
The command holds the state directory's writer lock, so it fails while `hoike
serve` is running there, and it refuses a configuration with `signer.standby`
or `[signer.lease]`. The options below belong to the other form and cannot be
combined with it.

**`hoike sign` options:**
- `--signing-key PATH`: PKCS#8 PEM or DER signing key file (mutually exclusive with `--demo-key`)
- `--demo-key`: use an ephemeral key for testing (NOT FOR PRODUCTION)
- `--sig-alg`: `ecdsa-p256` (default), `ecdsa-p384`, `ecdsa-p521`, `rsa-pkcs1-sha256|384|512`, `rsa-pss-sha256|384|512`, `ml-dsa-44`, `ml-dsa-65`, `ml-dsa-87`. The key file's type must match; RSA and the larger curves require `--signing-key` (not `--demo-key`)
- `--certid-compat`: `dual` (default, SHA-1 + SHA-256), `sha256`, `sha1`
- `--epoch N`: epoch number for this generation
- `--good-serials FILE`: hex serial numbers to mark as good, one per line. `0A`, `000A`, `0x0a` and `00:0a` are one serial; a line that is not a serial of at most 20 octets is an error; a serial the CRL revokes is signed as revoked
- `--issuer-name-b64`: base64-encoded DER issuer name (for correct CertID hashes)
- `--issuer-key-b64`: base64-encoded issuer public key bytes
- `--issuer PATH`: issuer certificate (DER) for CertID computation
- `--seal-key PATH`: PKCS#8 PEM or DER seal key file — ECDSA P-256, ML-DSA-44/65/87 or RSA, detected from the file. Required together with `--seal-cert` for file-key signing (any algorithm); must hold a key distinct from the OCSP signing key
- `--seal-cert PATH`: PEM or DER seal certificate matching the seal key
- `--seal-alg ALG`: seal algorithm for an RSA `--seal-key` — `rsa-pss-sha256` (default), `rsa-pss-sha384`, `rsa-pss-sha512`, `rsa-pkcs1-sha256`, `rsa-pkcs1-sha384`, `rsa-pkcs1-sha512`. P-256 and ML-DSA keys have one seal algorithm each and need no setting; a value that does not fit the key is an error
- `--dual-alg ALG`: produce a dual-algorithm bundle (e.g. `ml-dsa-87`) alongside the classical `--sig-alg`
- `--pq-signing-key PATH`: PKCS#8 PEM or DER PQ signing key file (for `--dual-alg`)

**`hoike query` options:**
- `--cert PATH`: subject certificate (PEM or DER) — supplies the serial number
- `--issuer PATH`: issuing CA certificate (PEM or DER) — supplies both issuer
  hashes, derived exactly as the signer derives them (subject DER, raw SPKI bits)
- `--serial HEX`: serial number, if no `--cert` is given (or as a cross-check
  against one: a disagreement is an error)
- `--issuer-name-b64` / `--issuer-key-b64`: pre-extracted CertID parameters, for
  cases where no issuer certificate is at hand; mutually exclusive with
  `--issuer`
- `--prefer`: comma-separated signature-algorithm preference (RFC 6960 §4.4.7.1)

Given both `--cert` and `--issuer`, the query is refused if the issuer did not
issue the certificate — the responder would answer `unauthorized` for that pair
with nothing to say why. The derived issuer name and key hashes are printed, so
a failing query can be compared against `ahu inspect`'s CA scopes directly.

File-key signing requires a complete persistent seal pair: provide both
`--seal-key` and `--seal-cert` or neither. A half-configured pair is always an
error, the signing key is never implicitly reused for sealing, and a seal key
whose public key equals the OCSP signing key is rejected even when configured
under a different file name. `--demo-key` (with no seal inputs) generates a
distinct ephemeral seal pair for testing only. See
[Seal keys and algorithms](#seal-keys-and-algorithms) for the key types.

### ahu

| Command | Description |
|---------|-------------|
| `ahu inspect FILE` | Display manifest, scopes, epochs, counts, and the seal's algorithm and signer (described, not trusted) |
| `ahu verify FILE --config PATH [--entries]` | Authenticate the CMS seal and scope authorization; check structure and optionally OCSP signatures |
| `ahu verify FILE --structure-only` | Check structure and digests without authenticating the bundle |
| `ahu extract FILE --certid HEX` | Extract a single response by entry key |
| `ahu diff A B` | Show differences between two generations |
| `ahu delta BASE TARGET -o OUT` | Build the delta that carries the full bundle `TARGET` to a holder of the earlier `BASE`. Needs no key: the delta names the target's manifest and seal, and applying it gives back `TARGET` itself |
| `ahu apply BASE DELTAS... -o OUT` | Apply delta bundles to a base, producing a materialized full bundle. A single delta that names its target gives back the producer's sealed bundle; otherwise `--seal-key`/`--seal-cert`/`--seal-alg` with `--input-signer-pin` seal the output |

Verification requires an explicit mode. Bare `ahu verify FILE` fails; it does not
discover configuration. `--structure-only` conflicts with `--config` and
`--entries`, and prints `Structure valid; authenticity not checked.` on success.

Authenticated verification requires `storage.seal_signer_pins` or
`storage.seal_trust_anchors`. It checks the seal certificate's current validity
and supported profile, plus any configured `seal_authorizations`. The demo
admission flag never bypasses these checks for `ahu verify --config`.
Successful output states `Installation eligibility not checked.`: verification
does not establish freshness or rollback eligibility and does not install a bundle.
It also prints the seal algorithm, signer key type and manifest digest of the
authenticated seal.

`--entries` checks signatures using embedded responder keys, not general
responder-chain PKIX validation. Successful OCSP responses without embedded
certificates make the command fail as incomplete. Protocol-defined unsigned OCSP
error responses are counted separately from verified signatures.

`hoike check` checks the configured bundle candidates with the same admission
trust policy, without creating state, changing rollback marks, or installing
snapshots. Explicit demo mode reports `Unauthenticated demo admission; authenticity
not checked.` It does not substitute a committed snapshot for a failing candidate.

The admin `POST /api/admin/bundles/verify` route uses the running server's trust
policy. A structurally valid but untrusted upload returns HTTP 200 with
`overall_ok: false`, `trust_status: "failed"`, a `trust_error`, and a null
`signer_sha256`. Authenticated results report `trust_status: "authenticated"`,
a null `trust_error`, the signer's DER certificate SHA-256 fingerprint, and
the `seal_algorithm` (for example `ml-dsa-87`).
`overall_ok` also requires all structural checks to pass. Malformed input returns
HTTP 400. The admin inspection route only reports seal presence; like
`ahu inspect`, it does not authenticate a seal.

## Configuration

A keyless edge needs bundle storage and explicit seal trust. Paths below are
operator-provisioned examples; see the [remediation migration guide](docs/review-remediation.md)
before upgrading existing state or configuration. The state directory must be
initialized once with `hoike init-state --config hoike.toml` before the first
`serve`; `serve` never creates it implicitly, and exactly one writer process
per state directory is enforced with an OS lock.

```toml
[server]
mode = "edge"
listen = "0.0.0.0:2560"
max_request = 8192
# multi_certid = "first"   # or "reject": malformedRequest for more than one CertID
# publish_bundles = false  # true: serve this node's bundles at /.well-known/ahu/ for peers to pull
# health_listen = "0.0.0.0:2563"  # GET /healthz and /readyz for a load balancer (docs/operations.md §6)

# [audit]
# path = "/var/log/hoike/audit.jsonl"   # chained copy of every audit event; `hoike audit verify` checks it
# checkpoint_key = "/etc/hoike/audit-checkpoint.key"   # Ed25519; the node signs for its records (docs/operations.md §6)
# journal = true                         # also to journald as `hoike-audit`, to forward off the host

# [signer]                      # signer and combined nodes only
# standby = false               # true: sign nothing until POST /api/admin/signer/activate
# on_foreign_signer = "alert"   # or "stall": stop signing when another signer is seen (needs gossip)
# other_signers = ["signer-2"]  # with "stall": only these gossip nodes stall this one; unset, any node does
# chain_generations = false     # true: each generation names its predecessor; upgrade every edge first
# sign_threads = 1              # threads that sign in a pass; the bundle is the same, the pass is shorter
#
# [signer.lease]                # several active signers, one signs: docs/operations.md §5
# backend = "postgres"          # or "mariadb"; needs --features mirror-postgres / mirror-mariadb
# dsn_env = "HOIKE_LEASE_DSN"   # name of the environment variable holding the DSN
# tls_ca = "/etc/hoike/lease-ca.pem"
# holder = "signer-1"           # unique per signer host; default: gossip.node_name
# ttl_secs = 60                 # takeover bound; margin_secs = 15

[storage]
bundle_dir = "/var/lib/hoike/bundles"
state_db = "/var/lib/hoike/state"
allow_unauthenticated_bundles = false
# Exact signer certificate pins (PEM or DER), not SPKI hashes:
seal_signer_pins = ["/etc/hoike/seal-signer.pem"]
# Alternative: dedicated CA anchors for the supported direct-issuer profile.
# seal_trust_anchors = ["/etc/hoike/seal-ca.pem"]
# Restrict trusted signers to producer/CA scopes with [[storage.seal_authorizations]].
# See migration guide for DER certificate fingerprint and dual-scope rules.

[[ca]]
label = "enterprise-issuing-01"
bundle_file = "/var/lib/hoike/bundles/enterprise-issuing-01.ahu"
nonce_policy = "ignore"
completeness = "partial"

[gossip]
enabled = false
bind = "0.0.0.0:7946"
seeds = []
node_name = "edge-01"
# Explicit inbound authentication policy (FPT_ITT.1): "required" (default)
# or "permissive". Required mode needs the local signing key below and drops
# unsigned, forged, and unknown-origin broadcasts.
auth_mode = "required"
# identity_key = "/etc/hoike/gossip/edge-01.ed25519.p8"
# [gossip.peer_identities]
# edge-01 = "/etc/hoike/gossip/edge-01.pub.pem"
# edge-02 = "/etc/hoike/gossip/edge-02.pub.pem"

# Bundle distribution over gossip. Both halves are off by default.
# advertise_bundle_url = "https://edge-01.example"   # needs server.publish_bundles = true
# reannounce_secs = 300
# [gossip.pull]
# enabled = true
# allowed_hosts = ["signer-01.example", "edge-02.example"]   # required: host or host:port
# max_bundle_bytes = 268435456                               # required: no default
# ca_cert = "/etc/hoike/fleet-ca.pem"   # trust only this CA for the fetch (default: public web roots)
# insecure = false                      # true allows http:// URLs
# timeout_secs = 120
# anti_entropy_secs = 300
# jitter_secs = 5
```

Gossip authentication is enabled through an explicit rollout sequence, not
implicit key presence:

1. **Provision** — generate an Ed25519 identity per node and distribute every
   node's `peer_identities` mapping (including each node's own name/key pair)
   while gossip is disabled or unsigned.
2. **Permissive** — set `auth_mode = "permissive"` fleet-wide. Unsigned legacy
   broadcasts are still accepted; signed frames are verified against the
   provisioned identities, and unknown/forged signatures are already rejected.
3. **Sign** — configure `identity_key` on every node so all outbound
   broadcasts carry signatures.
4. **Required** — set `auth_mode = "required"` fleet-wide. Unsigned traffic is
   now rejected; a required node without a local identity key fails startup.

This sequence assumes a *frame-aware* fleet: every node runs a binary that
understands the signed frame wire tag. The one-byte tag keeps such a mixed
fleet interoperable, but it does not make every historical binary compatible.
`required` mode with missing or unreadable key material, a legacy nonempty
`peer_keys` list, or a `peer_identities` entry for the local node name that
disagrees with the local `identity_key` is a fatal startup error. `hoike check`
reports the effective mode and its unsigned-acceptance posture using the same
policy loading. Unreachable gossip peers (a partition) only degrade gossip;
OCSP serving continues independently.

#### Delta generations

With `urgent_revocation = "delta"` on a `[[ca]]`, a signer that sees a new
revocation between scheduled passes signs **only the newly revoked
certificates**, keeps every other response of the generation it holds, and
publishes the result twice: as an ordinary sealed full bundle at the next
epoch (`<label>.ahu`), and as a delta from the previous generation
(`<label>.delta.ahu` beside it). `urgent_revocation = true` (or `"full"`, the
default) still signs a whole generation; `false` turns the check off.

The delta is a way to *carry* the new bundle, not something a node serves. It
holds the changed records plus the new bundle's manifest and seal. A node that
holds the previous generation rebuilds the new bundle from the two — byte for
byte the file the signer wrote, or the attempt fails — and admits it like any
other bundle: same seal check, same anti-rollback, same manifest digest
everywhere. There is no second trust rule and nothing new to configure on an
edge. A delta reaches a node three ways:

- **pull-on-announce** — a node that holds a delta for the bundle it
  announces says so, with the delta's base, in the announced URL
  (`…/by-digest/<digest>#delta-from=<base digest>`). A pulling node that holds
  exactly that base fetches
  `GET /.well-known/ahu/delta/<manifest SHA-256 hex>` instead, and falls back
  to the full bundle if that fails. A node that installed a generation from a
  delta keeps the delta and offers it on;
- **a file** — `<label>.delta.ahu` copied into the bundle directory is picked
  up by the reload poll;
- **`hoike import --bundle <label>.delta.ahu`** on a stopped node.
  `ahu apply BASE DELTA -o OUT` rebuilds the bundle without installing it.

A delta does not have to come from an urgent pass. `ahu delta BASE TARGET -o
OUT` builds one from any two generations of a CA, wherever both files are; it
needs no key, because what the delta produces is `TARGET` under the seal
`TARGET` already has. `hoike sign --config PATH --delta-out FILE` signs a
pass and writes that delta in one step. This is how a later generation is
carried to an air-gapped edge (see `docs/operations.md` §13). The delta is
small only if most responses are the same in both bundles, which takes
`incremental_signing` or an urgent delta pass: two whole generations signed
at different times share no response, and their delta is larger than the
bundle.

A delta applies only to the generation immediately before it. A node that
holds anything else ignores it and needs the full bundle, which is always
published alongside.

What a delta generation is not: its kept responses are not re-signed, so it
**expires when the generation it was built on does**, and it does not drop a
certificate the CRL has since released from hold — the next scheduled pass
does both. It is `partial` if the generation before it was. The signer falls
back to a whole generation when it holds no generation of its own to build
on, when that one has under five minutes left, or when the responder
certificate or algorithm changed. Scheduled and on-demand passes sign whole
generations unless `incremental_signing` is set (below).

`hoike_bundle_delta_total{ca,result}` counts what a node did with each delta
it saw (`applied`, `already_held`, `other_base`, `no_base`, `rejected`); audit
events `bundle_delta_materialized`, `bundle_delta_applied` and
`bundle_delta_rejected`; the signer's `signer_generation` event carries
`form` (`full` or `delta`), `bundle_bytes` and `delta_bytes`. The signer looks
for new revocations every 300 seconds (`HOIKE_URGENT_POLL_SECS`).

#### Incremental signing

By default every scheduled and on-demand pass signs a response for every
certificate. With `incremental_signing = true` on a `[[ca]]`, a pass keeps the
responses of the generation the signer holds and signs only the rest:

```toml
[[ca]]
label = "issuing-ca"
incremental_signing = true     # default false
batch_interval = 3600
validity_secs = 86400
```

A certificate's responses are **kept** when the current generation has one for
every form the certificate is served in, each says exactly what the source
says now (good, or revoked at the same time for the same reason), and each has
at least half of a new response's validity left. Everything else is **signed**:
a status that changed, a certificate the generation does not have, a response
in the second half of its validity. A certificate the source no longer lists
is dropped. The result is an ordinary full bundle under a new epoch — edges
admit and serve it like any other, and nothing on an edge changes.

So that the work does not arrive all at once half a validity after a whole
pass, each pass also signs the oldest responses it would otherwise keep, up to
the share that renews everything once per half validity: with the settings
above, one twelfth of the CA per hourly pass.

What it costs and what it does not do:

- **Outage tolerance is about half the validity, not all of it.** A generation
  always has at least half of `validity_secs` ahead of it, and no more is
  promised: with the defaults edges go on answering for at least about 12
  hours after the signer stops, where whole passes give about 24. Raise
  `validity_secs` if that matters more than the signing saved.
- Each response is signed about twice as often as its validity strictly
  requires. Against a whole pass every `batch_interval` that is still
  `2 × batch_interval / validity_secs` of the signatures — a twelfth with the
  defaults.
- `batch_interval` must be under half of `validity_secs`; the configuration is
  refused otherwise.
- The signer signs a **whole** generation when it holds none of its own to
  build on, when that one was signed by another key, responder certificate or
  algorithm (one of its responses is verified against the signing key before
  anything is kept), when a signer has just taken the lease, and when nothing
  would be kept.
- The source is still read in full and the whole bundle is still written and
  written: this saves signatures, which is HSM time, not I/O. A running
  signer writes no delta file for a scheduled pass; `hoike sign --config
  --delta-out`, or `ahu delta` on the two bundles, does.
- Kept responses were checked against the source's current statuses, not
  re-verified one by one against the signing key.

`hoike_signer_certificates_total{ca,how}` counts certificates `signed` and
`kept` by scheduled and on-demand passes, and the `signer_generation` audit
event carries `signed` and `kept`. Tested in one process with a list standing
for the CA (`crates/hoike-sign/tests/incremental_signing.rs`); not measured on
a large CA or an HSM.

#### Bundle distribution over gossip (pull-on-announce)

A node with `server.publish_bundles = true` serves the bundles it holds on the
OCSP listener — `GET /.well-known/ahu/<label>.ahu` and
`GET /.well-known/ahu/by-digest/<manifest SHA-256 hex>` (`ETag`,
`If-None-Match`, single byte ranges, `application/vnd.hoike.ahu`, at most 8
transfers at once, then `503` with `Retry-After`). The route is unauthenticated:
a bundle is public, sealed data. With `gossip.advertise_bundle_url` the node's
generation announcements carry the by-digest URL, and the node repeats them
every `reannounce_secs`.

A node with `[gossip.pull] enabled = true` fetches a generation a peer
announces when it is newer than the one it holds for that CA, checks that the
bytes are the announced manifest, and installs them with the same admission
`hoike import` performs: seal trust, scope authorization, rollback and
continuity. It fetches only `http(s)` URLs under `/.well-known/ahu/` on a host
in `allowed_hosts`, follows no redirect, uses no proxy, and stops reading at
`max_bundle_bytes`. A failed fetch leaves the node serving what it had, and
what that peer announces at that host is left alone for 30 seconds, doubling
to 10 minutes; what another peer announces at the same host is still fetched. An announcement of
the node's own epoch under a different manifest is reported as a fork
(`bundle_pull_fork`) and not fetched. An active signer pulls nothing; a
standby signer pulls like an edge. Gossip still carries no status: with
`gossip.pull` off or gossip disabled, nothing is fetched.

Metrics: `hoike_bundle_pull_total{ca,result}` (`installed`, `rejected`,
`error`, `refused_url`, `too_large`, `fork`), `hoike_bundle_pull_bytes_total`,
`hoike_bundle_pull_duration_seconds`, `hoike_bundle_publish_total{result}`.
Audit events: `bundle_pull_started`, `bundle_pull_installed`,
`bundle_pull_rejected`, `bundle_pull_fork`. `hoike check` prints the publish
and pull posture. Limits are listed under Known limitations.

Bundle admission requires configured seal trust by default, including startup,
hot reload, and recovery from committed snapshots. Existing deployments with no
trust policy must provision `seal_signer_pins` or `seal_trust_anchors` before
upgrading. Embedded signer certificates do not establish trust by themselves.
An empty `seal_authorizations` list leaves trusted signers unrestricted by scope;
when configured, it must authorize every scope, including both SHA-1 and SHA-256
scopes in dual-CertID bundles.

For local demos only, set `storage.allow_unauthenticated_bundles = true` with no
pins, anchors, or authorizations. This mode checks structure and digests but does
not authenticate the seal. Each demo admission emits an `audit` warning with
`trust = "unauthenticated_demo"`. Any configured trust still applies, even with
the flag enabled: invalid seals, unreadable trust files, and unauthorized scopes
are rejected. Authorizations without pins or anchors are also rejected.

Admission accepts only the supported serving profile: full, uncompressed
bundles. The ahu format can *represent* deltas, tombstones, Zstd compression,
and delta chains, but the responder implements no runtime delta overlays or
decompression, so admission rejects those profiles before any durable state
changes — including startup, hot reload and `hoike check`. A delta is never
served. One that names the bundle it produces (see
[Delta generations](#delta-generations)) is turned back into that full bundle
first, and the full bundle is what admission sees. Any other delta, and any
compressed bundle, is still inspectable with `ahu verify --config`; to serve
one, materialize it into a full, uncompressed bundle with `ahu apply` (an
authenticated, resealed output must still satisfy predecessor continuity
against the actual destination). The obsolete
`storage.max_chain` setting was removed: accepting a chain-limit promise that
was never implemented is misleading. Configurations that still set it fail to
parse with an unknown-field error; remove the line when upgrading.

`hoike import --bundle PATH --ca LABEL --config PATH` is an offline,
recoverable authenticated installation, not a staging copy. The label is
required: it selects the configured destination (the CA's `bundle_file`, or
`bundle_dir/<label>.ahu`); unknown labels, legacy unscoped configuration, and
destinations shared by another configured label are rejected. The input is
always authenticated under the configured seal trust and serving profile —
the `allow_unauthenticated_bundles` demo flag never relaxes import — and
rollback/predecessor checks run against the committed state, which must have
been initialized with `hoike init-state`. The commit order is: immutable
snapshot write+fsync, then the atomic state-descriptor commit (the
installation commit point), then publication of the configured bundle path.
A failure before the descriptor commit leaves the previous generation
untouched; if the descriptor's directory fsync fails after its rename, the
error is `DurabilityUncertain` and the operator must stop and reopen state;
if the post-commit path publication fails, the import still reports success
with a warning, startup recovers from the committed snapshot, and retrying
the identical import repairs the path. Import is offline by design — a
running server holds the exclusive writer lock and makes it fail promptly —
and completion tells the operator to start the server (there is no SIGHUP
path and no `--force` override). The authenticated admin reload endpoint is
unaffected.

For a signer or combined process, configure the CA's signing key,
`responder_cert`, separate `seal_key`/`seal_cert` (or
[`seal_signing_key`](#seal-key-on-a-pkcs11-token) for a key on a token),
source, and refresh cadence.
`seal_key` and `seal_cert` must be configured together — a half-configured pair
fails validation, and persistent signing keys (file or PKCS#11) require the
complete pair. Only `type = "demo"` signing may omit both, which generates a
distinct ephemeral seal pair for testing. `seal_cert` may be PEM or DER; it is
normalized to DER and the seal
key/certificate pair is proven with a real CMS preflight seal before anything
is published — and re-proven on every signing pass (background loop, on-demand
signing, post-rotation material reload), so a mismatched or expired
replacement certificate fails closed and leaves the previous generation in
place. The OCSP signing key and the seal key must be distinct: an ECDSA
signer whose signature over the domain-separated separation message verifies
under the seal public key is rejected before production, even when the same
key material is configured under different file names; for every key type
the two public keys are also compared directly. CRL sources
require an independently authorized issuer certificate;
its identity is used when explicit issuer-name/key bytes are not configured:

```toml
# Add to the relevant [[ca]] table, before its nested source/signing tables:
responder_cert = "/etc/hoike/responder-01.pem"
seal_key = "/etc/hoike/seal-key.p8"
seal_cert = "/etc/hoike/seal-signer.pem"
# seal_alg = "rsa-pss-sha384"   # RSA seal keys only; see "Seal keys and algorithms"

[ca.source]
type = "crl"
path = "/var/lib/hoike/crls/enterprise.crl"   # a file, read on every pass — or:
# url = "http://crl.pki.example/enterprise.crl"  # fetched by the signer (see below)
issuer_cert = "/etc/hoike/issuer.der"

[ca.signing_key]
type = "pkcs11"
module = "/usr/lib64/pkcs11/libkryoptic_pkcs11.so"
token_label = "hoike-ocsp"
key_label = "ocsp-signing"
pin_env = "HOIKE_HSM_PIN"
```

#### CRL by URL

With `url` instead of `path` the signer fetches the CRL itself, on every
signing pass and every urgent-revocation poll (at most once in ten seconds):

```toml
[ca.source]
type = "crl"
url = "http://crl.pki.example/enterprise.crl"   # exactly one of url | path
issuer_cert = "/etc/hoike/issuer.der"
# fetch_timeout_secs = 30         # total time for one fetch
# max_bytes = 268435456           # largest CRL accepted (256 MiB)
# ca_cert = "/etc/hoike/crl-host-ca.pem"   # https only: the only CA trusted for the CRL host
```

A CRL published in an LDAP directory is read the same way, from the RFC 4516
URL a certificate's distribution point carries (build with `dogtag-sync`):

```toml
[ca.source]
type = "crl"
url = "ldaps://ldap.pki.example/cn=Example%20CA,o=pki?certificateRevocationList;binary"
issuer_cert = "/etc/hoike/issuer.der"
# ca_cert = "/etc/hoike/ldap-host-ca.pem"        # the only CA trusted for the directory
# ldap_bind_dn = "uid=hoike,ou=services,o=pki"   # anonymous without it
# ldap_bind_password_env = "HOIKE_CRL_LDAP_PASSWORD"   # a variable name, never the password
# ldap_tls = "none"   # ldap:// only: stay in cleartext (default "starttls"); refused with a bind
```

- `ldaps://` is TLS from the start; `ldap://` upgrades with StartTLS before
  anything is sent. The attribute is `certificateRevocationList` or
  `authorityRevocationList`, with or without `;binary` (the default when the
  URL names none); `deltaRevocationList` is refused. Scope and filter are taken
  from the URL, base scope by default; at most 16 entries; referrals are not
  followed.
- The entry's `modifyTimestamp` is read first and the CRL only when it has
  changed. Where the attribute holds several CRLs, the newest one that
  verifies under `issuer_cert` is used.
- The cache, the fallback while the directory is down, the refusal of an older
  CRL, the metrics and the audit events below are the same as for HTTP.
  `max_bytes` bounds what is kept: the LDAP client reads a whole answer first.

- The fetched bytes go through the same checks as a file: issuer, signature,
  extensions and validity. Plain `http://` is acceptable for a CRL — it is
  signed. The URL is operator configuration, never taken from a request or a
  certificate.
- The last accepted CRL is cached in `state_db/crl-cache/<label>.crl`. Requests
  are conditional (`If-None-Match` / `If-Modified-Since`), so an unchanged CRL
  costs a `304`.
- **If the CRL host is down, signing continues from the cached CRL until its
  `nextUpdate`.** After that a pass fails exactly as it does with a stale
  file.
- A fetched CRL is cached only if it verifies and is valid now, and is refused
  if it is older than the cached one (by `cRLNumber`, else `thisUpdate`), so a
  replayed CRL cannot un-revoke a certificate.
- `hoike check` shows the URL and the cached CRL's remaining validity;
  `hoike check --online` also fetches and verifies it, writing nothing.
  `hoike sign --crl-url URL` fetches once for a one-shot bundle.
- Metrics: `hoike_crl_fetch_total{ca,result}` (`fetched`, `not_modified`,
  `error`, `rejected`, `replayed`), `hoike_crl_fetch_age_seconds{ca}`,
  `hoike_crl_next_update_seconds{ca}`; alerts `HoikeCrlFetchFailing` and
  `HoikeCrlExpiringSoon`. Audit events: `crl_fetched`, `crl_fetch_rejected`,
  `crl_fetch_replayed`, and `crl_cache_discarded` when the cache on disk does
  not authenticate under `issuer_cert` (a re-keyed CA) and is ignored. The admin config view carries `crl_fetch` per CA.

Build with `pkcs11` for that signing key, `dogtag-sync` for directory sources,
and `tls` when configuring TLS/mTLS. A configured security feature that is not
available must fail rather than fall back. `nonce_policy = "forward"` requires
an HTTPS `forward_to`; `live` belongs on signer/combined nodes. Each forwarding
CA gets its own startup-validated outbound client: an optional `forward_ca`
PEM bundle pins that CA's private roots (built-in roots disabled, hostname and
validity checking kept on), while a CA without `forward_ca` validates the
upstream against the bundled WebPKI roots — not the system trust store. An
unreadable, empty, or malformed `forward_ca`, a root pinned to a non-HTTPS
target, or a duplicate CA label fails startup and `hoike check`. CRL enumeration
cannot establish authoritative completeness. Dogtag's `authoritative-complete`
mode additionally requires a successful complete source refresh; see the migration
guide for source-bound snapshot/cookie checkpoints and full-refresh requirements.

Bundle seals are software keys in a PKCS#8 file — ECDSA P-256, ML-DSA or RSA,
see [Seal keys and algorithms](#seal-keys-and-algorithms). Batch OCSP signing
covers the algorithms in the table below, and live nonce signing
(`nonce_policy = "live"`) uses the same key and `sig_alg` as batch signing for
file and PKCS#11 keys — the demo key signs live responses with ECDSA P-256
only. The live key must be the one `responder_cert` (or, for CA-direct
signing, the configured issuer key) certifies, and `[crypto] policy` applies
to it. Live requests for one CA are signed one at a time, so an HSM's signing
latency bounds that CA's nonce throughput.

### Seal keys and algorithms

The seal is what an edge authenticates a bundle by, so its key is a
deployment decision of its own, separate from the OCSP signing key. `seal_key`
(and `hoike sign --seal-key`, `ahu apply --seal-key`) takes a PKCS#8 PEM or
DER file of any of these types; the type is read from the file:

| Seal key | `seal_alg` | Manifest digest | Notes |
|---|---|---|---|
| ECDSA P-256 | `ecdsa-p256` | SHA-256 | The only seal 0.3.1 and earlier edges verify besides the original ML-DSA form |
| ML-DSA-44 / 65 / 87 | `ml-dsa-44` / `ml-dsa-65` / `ml-dsa-87` | SHA-512 | RFC 9881 `seed` or `both` key encodings (OpenSSL 3.5 writes `both`); `expandedKey`-only files are refused |
| RSA, 2048–8192 bits | `rsa-pss-sha256` (default), `rsa-pss-sha384`, `rsa-pss-sha512`, `rsa-pkcs1-sha256`, `rsa-pkcs1-sha384`, `rsa-pkcs1-sha512` | the digest named | Public exponent at least 65537; `rsaEncryption` keys (an `id-RSASSA-PSS` key file is not accepted) |

`seal_alg` is optional. A P-256 or ML-DSA key has exactly one seal algorithm;
an RSA key seals with RSASSA-PSS and SHA-256 unless `seal_alg` names another
padding or digest. A value that does not fit the key, or that is not a seal
algorithm (P-384, P-521 and Ed25519 keys cannot seal — no reader verifies
such a seal), fails configuration validation or the first key load.

```toml
[[ca]]
label = "enterprise"
sig_alg = "ml-dsa-87"
seal_key = "/etc/hoike/seal-ml-dsa-87.p8"      # openssl genpkey -algorithm ML-DSA-87
seal_cert = "/etc/hoike/seal-ml-dsa-87.pem"
```

```toml
seal_key = "/etc/hoike/seal-rsa-3072.p8"       # openssl genpkey -algorithm RSA -pkeyopt rsa_keygen_bits:3072
seal_cert = "/etc/hoike/seal-rsa-3072.pem"
seal_alg = "rsa-pss-sha384"
```

`[crypto] policy` applies to the seal key exactly as it does to the signing
key, and refuses rather than warns: `cnsa-2.0` needs an ML-DSA-87 seal,
`pqc-only` any ML-DSA seal, `cnsa-1.0` an RSA seal of at least 3072 bits with
SHA-384 (`seal_alg = "rsa-pss-sha384"`), and `high-assurance` an RSA-4096
seal with SHA-384 or SHA-512, or an ML-DSA seal. Demo signing without a seal pair generates an ephemeral seal
inside the policy (P-256 where allowed, otherwise ML-DSA-87). One-shot
`hoike sign` and `ahu apply` read no `[crypto]` section and hold the seal key
to the `compatibility` profile.

`hoike check` loads each configured seal key the way a signing pass will,
makes a real seal, verifies it against `seal_cert`, and reports the
algorithm, key size, signer fingerprint and policy verdict; a failure exits
non-zero. It warns when `sig_alg` is ML-DSA but the seal is classical — the
responses would be post-quantum while the bundle that carries them is
authenticated classically. `ahu inspect` and `hoike check` show the seal
algorithm of an existing bundle.

Edges verify every algorithm above with no configuration: trust is still
`seal_signer_pins` or `seal_trust_anchors`, and a seal CA of one algorithm may
certify a signer of another (a classical CA can issue an ML-DSA seal
certificate). **Edges from 0.3.1 and earlier verify only P-256 seals** (and
the ML-DSA form the library API produced then), so upgrade every edge before
changing the seal algorithm, then follow the pin-both, switch, drop-old
sequence in [`docs/operations.md`](docs/operations.md#changing-the-seal-key-or-algorithm).

#### Seal key on a PKCS#11 token

The seal key can live on a token too, so that a signer needs no private key on
disk. Use `seal_signing_key` in place of `seal_key` (setting both is an
error); it takes the fields of a `type = "pkcs11"` signing key, and needs a
build with the `pkcs11` feature:

```toml
[[ca]]
label = "enterprise"
sig_alg = "ml-dsa-65"
seal_cert = "/etc/hoike/seal.pem"     # required: certifies the token key

[ca.signing_key]
type = "pkcs11"
module = "/usr/lib64/pkcs11/libkryoptic_pkcs11.so"
token_label = "hoike-ocsp"
key_label = "ocsp-signing"
pin_env = "HOIKE_HSM_PIN"

[ca.seal_signing_key]
type = "pkcs11"
module = "/usr/lib64/pkcs11/libkryoptic_pkcs11.so"
token_label = "hoike-ocsp"            # the same token is fine
key_label = "bundle-seal"             # a different key is required
pin_env = "HOIKE_HSM_PIN"
```

The key in `seal_cert` selects the seal algorithm (`seal_alg` still chooses
the RSA form), and the key on the token must be that key. The algorithms are
those of the table above, as far as the token offers a mechanism for them.
Every rule for a file seal key applies: the pair is proven with a real seal on
each pass, `[crypto] policy` refuses rather than warns, and the seal key must
differ from the signing key. A token that cannot be used fails the pass; there
is no fallback to a file or ephemeral key. As for any seal certificate, only
the subject key identifier, authority key identifier, key usage and basic
constraints extensions are accepted. The one-shot flag form of `hoike sign`
and `ahu apply` take seal key files only; `hoike sign --config` uses the
token.

### Signature algorithms and cryptographic policy

`sig_alg` on a `[[ca]]` selects the OCSP response signature. The signing key's
type must match it exactly — a mismatch fails before anything is written, and
a configured `responder_cert` must certify the loaded key.

| `sig_alg` | Key | File key | PKCS#11 | Demo |
|---|---|---|---|---|
| `ecdsa-p256` (default) | EC P-256 | yes | yes | yes |
| `ecdsa-p384` | EC P-384 | yes | yes | no |
| `ecdsa-p521` | EC P-521 | yes | yes | no |
| `rsa-pkcs1-sha256`, `-sha384`, `-sha512` | RSA 2048–8192 | yes | yes | no |
| `rsa-pss-sha256`, `-sha384`, `-sha512` | RSA 2048–8192 | yes | yes | no |
| `ml-dsa-44`, `ml-dsa-65`, `ml-dsa-87` | ML-DSA | yes | yes | yes |

A "no" is refused at configuration validation; Hoike never substitutes a
different algorithm or a software key for a hardware one.

**PKCS#11 keys.** "yes" in the PKCS#11 column means Hoike can drive the
mechanism; whether a given token offers it is discovered when the key is
opened. For each algorithm Hoike prefers the token's combined mechanism
(`CKM_ECDSA_SHA*`, `CKM_SHA*_RSA_PKCS`, `CKM_SHA*_RSA_PKCS_PSS`, `CKM_ML_DSA`)
and otherwise uses the raw one (`CKM_ECDSA`, `CKM_RSA_PKCS`,
`CKM_RSA_PKCS_PSS`), hashing the public message in-process and, for RSA
PKCS#1, building the DigestInfo. A token with neither fails the signing pass —
the private-key operation never moves to software. The key is located by
`key_label`, `key_id` (hex `CKA_ID`) or both; zero or several matches is an
error. At load Hoike signs a fixed self-test message on the token and binds
the first public key that verifies it, taken from the token's public-key
object, the RSA private object's public attributes, `responder_cert`, or the
CA key for CA-direct signing. If none verifies, signing is refused: store the
public key on the token or configure `responder_cert`. Sessions are pooled
(`session_pool_size`, default 4); a lost session or stale key handle is
reopened and retried once, and the event is written to the audit log
(`pkcs11_session_recovered`, alongside `pkcs11_provider_opened` and
`pkcs11_key_loaded`). `hoike check` runs all of this for each signing CA —
printing the token, key type and chosen mechanism — and exits 1 if the token
cannot serve the configuration; `hoike serve` does the same at startup. The
check logs in and makes one signature per key. The CI suite runs this against SoftHSM2 for ECDSA and
RSA; hardware ML-DSA and vendor HSMs are not qualified by that test. RSASSA-PSS uses MGF1
over the same digest with a salt as long as the digest. Verification — of OCSP
responses (`ahu verify`) and of CRL sources — accepts ECDSA on all three
curves with SHA-256/384/512, RSA PKCS#1 v1.5 and RSASSA-PSS, and ML-DSA.

An optional `[crypto]` section restricts what the signer will use:

```toml
[crypto]
policy = "enterprise"           # default: "compatibility"
# Optional overrides on top of the profile:
# minimum_rsa_bits = 4096
# allowed_curves = ["p384", "p521"]
# allow_sha1_certid = false     # then use certid_compat = "sha256"
```

| Profile | RSA minimum | Curves | ML-DSA | Signature digests |
|---|---|---|---|---|
| `compatibility` | 2048 | P-256, P-384, P-521 | 44, 65, 87 | SHA-256/384/512 |
| `enterprise` | 3072 | P-256, P-384, P-521 | 44, 65, 87 | SHA-256/384/512 |
| `high-assurance` | 4096 | P-384, P-521 | 44, 65, 87 | SHA-384/512 |
| `cnsa-1.0` | 3072 | P-384 | — | SHA-384 |
| `pqc-only` | disabled | — | 44, 65, 87 | — |
| `cnsa-2.0` | disabled | — | 87 | — |

The policy is checked on every signing pass, for every key backend, before a
key is used. SHA-1 signatures are never generated under any profile; SHA-1
CertIDs are a separate switch (`cnsa-1.0` and `cnsa-2.0` turn them off). A
profile restricts algorithms — it does not make a deployment CNSA or FIPS 140-3
compliant, and no provider in this build is a validated module. The policy
governs the seal key as well (see above); it does not yet govern CRL
verification.
See [`docs/crypto-inventory-2026-12-16.md`](docs/crypto-inventory-2026-12-16.md)
for the full inventory and what is not yet built.

### Directory sources and the issuance mirror

`type = "dogtag-sync"` sources (build with `dogtag-sync`) replicate the CA
directory into the signer's **SQL issuance mirror** — the single copy of truth
that replaced the JSON checkpoint. The signer generates bundles from the
mirror and the [serials query API](#serials-query-api) reads the same store;
there is no second replica to drift. Legacy JSON checkpoints import on first
open of a binding — an interrupted import re-runs on the next open — so an
upgrade keeps its population.

```toml
# Add to the relevant [[ca]] table (signer or combined mode):
[ca.source]
type = "dogtag-sync"
ldap_url = "ldaps://directory.example.com"
base_dn = "ou=certificateRepository,ou=ca,o=example-ca"
bind_dn = "cn=hoike-sync,ou=services,dc=example,dc=com"
bind_password_env = "HOIKE_LDAP_PASSWORD"
tls = "ldaps"                 # "ldaps" | "starttls" | "none" (default)
                              # Set it explicitly — see the note below; the
                              # permissive default is a compatibility wart,
                              # not a recommendation.

feed = "changelog"            # changelog (default) | timestamp | syncrepl | fullpoll
reconcile_secs = 86400        # timestamp feed: delete-visibility bound, required
                              # for authoritative-complete; accepted but not yet
                              # acted on by changelog/syncrepl
mirror_backend = "sqlite"     # sqlite (default) | postgres | mariadb
# mirror_dsn_env = "HOIKE_MIRROR_DSN"   # postgres/mariadb only: NAME of the env
                                        # var holding the DSN — never the DSN itself
# mirror_tls_ca   = "/etc/hoike/db-ca.pem"      # postgres/mariadb: PEM CA that issued the
                                        # database server's certificate (required for TLS)
# mirror_tls_cert = "/etc/hoike/db-client.pem"  # optional client certificate, with
# mirror_tls_key  = "/etc/hoike/db-client.key"  # its private key
```

> **`tls` defaults to `"none"`, and that default is inconsistent with the rest
> of the tree.** With `tls` unset, the directory bind password crosses the
> network in cleartext, and so do the certificate records, which unlike a CRL
> are not signed: whoever can alter the search on the wire can make a revoked
> certificate read `VALID`, and the signer signs `good`. `hoike check` warns
> about both, with or without a bind. Every other transport added since requires an explicit
> decision — cleartext forwarding needs `forward_insecure`, and the SQL mirror
> backends take either verified TLS or `sslmode=disable` / `ssl-mode=DISABLED`
> spelled out, which warns loudly at open. The LDAP path kept a permissive default for backward
> compatibility with configurations written before those gates existed.
> Set `tls = "ldaps"` or `tls = "starttls"` on anything but a loopback
> directory; with `starttls` the upgrade completes *before* the bind, so the
> password is never sent in the clear. Making `"none"` an explicit opt-in is a
> breaking configuration change and is tracked as a decision for the next
> release, not applied silently here.

Feed semantics and delete visibility:

- **`changelog`** (default) — reads the 389 DS retro changelog (`cn=changelog`)
  incrementally; the only incremental feed that sees deletions. Two-sided gap
  detection: a trimmed log or a changenumber gap is treated as a failure and
  forces a full-poll reconciliation before any incremental state is trusted —
  never a silent skip. Upgrading from a JSON checkpoint (which carries no
  changenumber cursor) runs one such reconciliation to establish the cursor;
  the population is reconciled in place, not cleared and re-bootstrapped.
  A deletion is applied by the serial in the deleted entry's `cn`, and the
  changelog does not say what kind of entry it was: `base_dn` must be the
  certificate repository itself (`ou=certificateRepository,ou=ca,...`), not
  a suffix that also holds other entries named `cn=<number>`.
  Needs the retro changelog plugin on the 389 DS instance; a directory
  without it (`cn=changelog` absent) escalates every sync to a warned full
  poll — run `feed = "timestamp"` (with `reconcile_secs`) or `"fullpoll"`
  there instead.
- **`timestamp`** — searches `modifyTimestamp` from five minutes before its
  cursor; cheap and universally available, but **cannot see deletions**
  between reconciliations, **nor a change that reaches the directory more
  than five minutes after the stamp it carries** (a replica that lags its
  supplier, a directory clock far behind the signer's). Such a revocation is
  read only by the next reconciliation, so set `reconcile_secs` whatever the
  completeness claim; `hoike check` warns when it is absent. A timestamp
  CA may claim `authoritative-complete` only with `reconcile_secs` set; a
  generation whose delete view is older than that bound is downgraded to
  `partial` loudly — an audit event, the
  `hoike_completeness_downgrades_total` metric, and a
  `completeness_downgrade` field on the admin sign response. No manifest
  format change: downgraded generations carry the existing `partial` value.
- **`syncrepl`** — the RFC 4533 Content Synchronization path; sees deletions.
  On 389 DS it needs the Content Synchronization plugin **and** a retro
  changelog that records each entry's unique id
  (`dsconf <instance> plugin retro-changelog set --attribute nsuniqueid:targetUniqueId`).
  Without that attribute the server answers every incremental sync with no
  changes and no error, and hoike cannot tell. Content synchronisation cannot
  be paged, so above the server's size limit (2,000 entries by default) the
  sync user needs `nsSizeLimit: -1`; hoike stops with an error naming the
  limit otherwise. A directory without the plugin falls back to a full poll.
- **`fullpoll`** — full enumeration each sync, reconciled against the mirror
  (value-diffing upserts plus deletes of rows absent from the result). Also
  the automatic fallback whenever the configured feed fails.

What the directory must provide:

- **Record form.** hoike reads Dogtag certificate records: `cn` (the decimal
  serial), `certStatus`, `revokedOn` (`yyyyMMddHHmmssZ`), `revInfo` (the
  revocation reason, `CRLReasonExtension=<n>`) and `notAfter`.
- **A read-only sync user.** `read`, `search` and `compare` on the certificate
  repository, and on `cn=changelog` for the changelog feed. The lab's ACIs
  are in `scripts/389ds-lab.sh`.
- **Size limits.** The changelog, timestamp and full-poll feeds page their
  searches (500 entries a page), so the default 2,000-entry size limit does
  not stop them. A paged-search or look-through limit set lower than the
  repository still does.

`docs/qualification/389ds.md` records what has been run against 389 DS.

`authoritative-complete` keeps its meaning on `changelog`, `syncrepl`, and
`fullpoll` (deletes visible); the `timestamp` feed bounds it by
`reconcile_secs`. A mirror row's `changed_at` is the time its values changed
at the source (stamped from the directory's `changetime`/`modifyTimestamp`,
never the signer's clock), so reconciliation does not rewrite unchanged rows.

Operational warnings:

- **One writer per state directory** — the mirror lives under
  `storage.state_db` (`mirror/<label>.sqlite3` for the default backend) and
  follows the same single-writer invariant as the rest of the signer state.
  Multi-signer shared databases are not supported.
- **SQL backend TLS posture** — the PostgreSQL and MariaDB backends take the
  channel from the DSN and the trust material from the config file, and there
  is no silent cleartext default:

  | PostgreSQL `sslmode` | MariaDB `ssl-mode` | Result |
  |---|---|---|
  | `verify-full` | `VERIFY_IDENTITY` | TLS; the server certificate must chain to `mirror_tls_ca` and name the host in the DSN. Use this. |
  | `verify-ca` | `VERIFY_CA` | TLS; chain checked, host name not. Accepted with a warning. |
  | `require` | `REQUIRED` | Refused: encrypts without authenticating the server. |
  | `prefer`, absent | `PREFERRED`, absent | Refused: the server could choose cleartext. |
  | `disable` | `DISABLED` | Cleartext, with a loud warning at open (FTP_ITC.1) — lab use only. Refused if `mirror_tls_*` is set. |

  TLS is rustls with AWS-LC, TLS 1.2 or 1.3. `mirror_tls_cert` /
  `mirror_tls_key` present a client certificate to a server that asks for
  one. The DSN must not carry certificate paths or the MariaDB client's own
  TLS parameters. After a MariaDB TLS connect the signer asks the server
  whether the session is encrypted and refuses to use it otherwise; with a
  TLS mode it never switches to a unix socket, and a DSN naming both is
  refused. `hoike check` reports the channel each mirror would use when run
  with the signer's environment.

  **MariaDB trusts more than the pinned CA.** The `mysql` client library
  always adds the public web roots (the Mozilla set) to `mirror_tls_ca`, so a
  server certificate from a public CA for the DSN's host name would also be
  accepted. PostgreSQL trusts `mirror_tls_ca` and nothing else. Give the
  MariaDB server a name no public CA would certify, or use PostgreSQL where
  that matters.

  Selecting `postgres`/`mariadb` in a build without the matching
  `mirror-postgres`/`mirror-mariadb` feature fails at signer startup with a
  feature-gate error.
- **Qualification** — the four feeds run against 389 DS 2.5 and 3.1 in CI
  (`docs/qualification/389ds.md`), on records the tests write in Dogtag's
  form. They have not run against a directory populated by a Dogtag CA, or
  at more than 2,500 records. Check the chosen feed against the target
  directory before relying on it.

## Serials query API

The signer's issuance mirror is exposed to external tooling (proof-set
builders) through read-only routes on the authenticated admin surface —
minimum role `Viewer`; no `Authorization` header yields `401`. Every request
is audit-logged (`event = "serials_query"`, with the requested label and
operator) and counted in `hoike_serials_query_total{ca,kind}` (`kind` is
`enumerate`, `point`, or `changes`; queries whose label does not resolve count
under the fixed `ca="unknown"` sentinel). These routes never mutate the
mirror.

| Route | Contract |
|---|---|
| `GET /api/admin/serials?ca=&cursor=&limit=` | `200 {"ca","rows":[…],"next_cursor"}` — servable rows ordered by serial (hex); keyset pagination, default limit 10000, valid range 1..=50000 |
| `GET /api/admin/serials/{serial-hex}?ca=` | `200` row — including `status:"excluded"` rows — or `404 {"detail":"serial not found"}` |
| `GET /api/admin/serials/changes?ca=&since=` | rows ordered by `(changed_at, serial)`; `since` is `<changed_at>:<serial-hex>`, absent starts from the beginning. Accepts no `limit` — pages are bounded by the default 10000 |
| any | unknown label → `404 {"detail":"unknown CA label"}`; CRL-backed label → `404 {"detail":"CA scope has no issuance mirror"}`; edge node (no signer) → `404 {"detail":"no issuance mirror on this node"}`; bad serial hex, limit, or cursor → `400` with detail |

Row shape (all row-returning routes): `serial` is hex; `status` is
`"good" | "revoked" | "excluded"`; `revoked_on`/`rev_reason` are null unless
revoked; `not_after` is unix seconds or null; `changed_at` is unix seconds.

Enumeration and `/changes` filter `excluded` rows, matching snapshot and
bundle semantics — proof-set builders get the servable population. Point
lookups *do* return excluded rows with `status: "excluded"`: the diagnostic
truth about exactly the serial the caller asked for.

**Cursor semantics differ between the two paginated routes — read this
before writing a poller:**

- `GET /serials`: `next_cursor` is the last returned serial (hex); pass it
  back as `cursor`. **Null means no more pages remain** — the enumeration
  walk is complete.
- `GET /serials/changes`: `next_cursor` is the **resume position** (the last
  returned row's `<changed_at>:<serial-hex>`; null only for an empty page).
  **A null changes cursor does not mean the walk is complete** — it means no
  rows existed past your position at poll time. Incremental consumers
  persist the cursor and keep polling; new changes can arrive at any time.

A well-formed `since` cursor that predates available history (for example
after a reconciliation) pages from its position — never a silently wrong
delta.

## Workspace layout

```
hoike/
├── crates/
│   ├── ahu/            # Bundle format: read, write, verify, CMS seal, mmap zero-copy (Apache-2.0 OR MIT)
│   ├── hoike-core/     # CertID routing, request parsing, config, anti-rollback state store
│   ├── hoike-sign/     # CRL + syncrepl adapters, OCSP response generation, CMS seal creation,
│   │                   # live nonce signing, PKCS#11 bridge, ML-DSA bridge, key rotation
│   ├── hoike-server/   # HTTP request path (axum), nonce policy dispatch
│   ├── hoike-gossip/   # SWIM membership + generation announcements (foca)
│   └── hoike-cli/      # hoike + ahu binaries
├── ahu-format-spec.md  # Bundle format specification
├── hoike-design.md     # Architecture and design document (roadmap)
└── testdata/           # Test configs
```

## Status

"Implemented" means the code exists and its tests pass. "Qualified" means it
has been run against the system it targets, with evidence a reader can follow.
The two are tracked separately because they are not the same thing, and no row
here says "done". The table is generated from
[`docs/status.toml`](docs/status.toml); the plans behind each tracking issue
are in [`docs/delivery-plans/`](docs/delivery-plans/README.md).

<!-- status:begin — generated by scripts/status-table.py from docs/status.toml; do not edit -->

| Area | Capability | Implemented | Qualified | Evidence and limits | Tracking |
|---|---|---|---|---|---|
| Serving | Pre-signed OCSP over GET and POST with RFC 9919 caching headers | 0.2.0 | **Partly** | OpenSSL, NSS, Go, Java and Python clients query a running server on Linux in CI. Windows, macOS, .NET, GnuTLS, browsers and stapling servers are untested. Evidence: `crates/hoike-server/tests/conformance.rs`; `docs/interop-matrix.md`; CI: test; CI: enclave; CI: interop. | [#28](https://github.com/czinda/hoike/issues/28) |
| Serving | Multi-CA routing, dual CertID (SHA-256 and SHA-1) | 0.2.0 | **No** | In-process tests only. Evidence: `crates/hoike-server/tests/e2e.rs`. | [#28](https://github.com/czinda/hoike/issues/28) |
| Serving | Live nonce signing (`nonce_policy = "live"`) | 0.2.0 | **Partly** | Over HTTP, two clients (OpenSSL and Java) send a nonce in CI and verify a `revoked` answer signed on demand with an ECDSA P-256 delegated responder. No other client, key type or status is measured against a running server. Every other algorithm is signed live and verified by OpenSSL from a file, which shows valid bytes, not client behaviour. Evidence: `docs/interop-matrix.md`; `crates/hoike-server/tests/miss_resolution.rs`; `crates/hoike-sign/tests/crypto_agility.rs`; CI: interop; CI: test; CI: pqc. | [#28](https://github.com/czinda/hoike/issues/28) |
| Serving | Forwarding to an upstream responder (`nonce_policy = "forward"`) | 0.2.0 | **No** | Tested against an in-process upstream only. Evidence: `crates/hoike-server/tests/forward_tls.rs`. |  |
| Serving | Capacity at scale | 0.2.0 | **No** | First figures from one laptop: a signer pass, an edge over loopback, and the request path in process (time and allocations per request). No server hardware, no network, no memory-per-entry table, no soak; whether to serve from a memory map is undecided. Evidence: `docs/performance.md`; docs/operations.md §12 (single-host sizing anchors). | [#31](https://github.com/czinda/hoike/issues/31) |
| Bundles | `ahu` bundle format: read, write, verify, inspect | 0.2.0 | **Partly** | Golden vectors pin the wire form. No second implementation of the format exists. Evidence: `testdata/wire-profile-0.1/`; `crates/ahu/tests/`. |  |
| Bundles | CMS seal, ECDSA P-256 | 0.2.0 | **Partly** | Verified across the 0.3.0 release and 0.3.2 in both directions. Evidence: `testdata/wire-profile-0.1/`; CI: enclave. |  |
| Bundles | CMS seal, ML-DSA-44/65/87 and RSA | 0.3.2 | **Partly** | File keys; for token keys see the next row. Evidence: testdata/wire-profile-0.1/ (seals made by OpenSSL); CI: pqc. | [#30](https://github.com/czinda/hoike/issues/30) |
| Bundles | CMS seal with the key on a PKCS#11 token (`seal_signing_key`) | main | **No** | Software tokens only: ECDSA P-256 and RSA on SoftHSM2, ML-DSA-65 on Kryoptic. No vendor HSM. Evidence: `crates/hoike-sign/tests/pkcs11_softhsm.rs`; `crates/hoike-sign/tests/pkcs11_kryoptic.rs`; CI: test; CI: pqc. | [#30](https://github.com/czinda/hoike/issues/30) |
| Bundles | Delta bundles: `ahu apply`, `ahu diff`, `ahu delta` | 0.2.0 | **No** | Offline tooling; `ahu delta` arrives in 0.4.0. The server never serves a delta; see Delta generations for the ones it produces and applies. A delta that names its target is held to independent wire vectors; a delta chain is not. Evidence: crates/ahu/src/ops.rs (unit tests); `crates/ahu/tests/wire_profile.rs`; `crates/hoike-cli/tests/sign_pass.rs`. | [#55](https://github.com/czinda/hoike/issues/55) |
| Bundles | Delta generations on urgent revocation (`urgent_revocation = "delta"`) | 0.4.0 | **No** | Off by default. A running signer writes a delta on an urgent pass only; `hoike sign --config --delta-out` and `ahu delta` build one between any two generations. One delta per generation, no chains; an edge rebuilds and admits the full bundle. Held to independent wire vectors, and carried across the air gap in the enclave job. Processes on loopback with bundles of a few hundred certificates. Evidence: `crates/hoike-cli/tests/delta_generations.rs`; `crates/hoike-cli/tests/sign_pass.rs`; `crates/hoike-core/tests/installation.rs`; `crates/ahu/tests/wire_profile.rs`; `testdata/wire-profile-0.1/`; CI: enclave. | [#31](https://github.com/czinda/hoike/issues/31) |
| Bundles | Incremental signing on scheduled passes (`incremental_signing`) | 0.4.0 | **No** | Off by default. A pass keeps responses that still match the source and have half their validity left, and signs the rest; the bundle published is whole. Edges get at least half the validity, not all of it. Also in a single pass run by `hoike sign --config`. A few hundred certificates; not measured on a large CA or an HSM. Evidence: `crates/hoike-sign/tests/incremental_signing.rs`; `crates/hoike-sign/tests/signer_lease.rs`; `crates/hoike-cli/tests/sign_pass.rs`; crates/ahu/src/ops.rs (unit tests); CI: enclave. | [#31](https://github.com/czinda/hoike/issues/31) |
| Bundles | Fail-closed admission, anti-rollback state, enclave import | 0.2.0 | **Partly** | The process is killed at every step of an installation, and every state a power cut could leave under a strict POSIX model is checked. No run on a real block layer; the signer's write path and the SQL mirror are not covered. Evidence: `crates/hoike-core/tests/anti_rollback.rs`; `crates/hoike-core/tests/installation.rs`; `crates/hoike-cli/tests/crash_points.rs`; `crates/hoike-cli/tests/power_loss.rs`; `docs/qualification/durability.md`; CI: enclave; CI: platform; CI: durability. | [#27](https://github.com/czinda/hoike/issues/27) |
| Signing | File keys: ECDSA P-256/P-384/P-521, RSA PKCS#1 and PSS | 0.3.1 | **Partly** | OpenSSL verifies every algorithm. P-256 alone since 0.2.0. Evidence: `crates/hoike-sign/tests/crypto_agility.rs`; CI: test. |  |
| Signing | File keys: ML-DSA-44/65/87 | 0.2.0 | **Partly** | Responses verified by OpenSSL 3.5, Bouncy Castle 1.87, Go 1.27 and Python cryptography 51, from response files. Not NSS, GnuTLS, a Dogtag ML-DSA CA or any client over HTTP. Key files in OpenSSL's default encoding load from 0.3.2, not in 0.3.1 or earlier. Evidence: `crates/hoike-sign/tests/crypto_agility.rs`; `docs/qualification/pqc-verifiers.md`; CI: pqc. | [#29](https://github.com/czinda/hoike/issues/29) |
| Signing | PKCS#11 keys: ECDSA and RSA | 0.3.1 | **Partly** | SoftHSM2 and Kryoptic — software tokens. No hardware HSM. Evidence: `crates/hoike-sign/tests/pkcs11_softhsm.rs`; `crates/hoike-sign/tests/pkcs11_kryoptic.rs`; CI: test; CI: pqc. | [#26](https://github.com/czinda/hoike/issues/26) |
| Signing | PKCS#11 keys: ML-DSA | 0.3.1 | **Partly** | Kryoptic only, in CI since 0.3.2. No vendor HSM with ML-DSA. Evidence: `crates/hoike-sign/tests/pkcs11_kryoptic.rs`; CI: pqc. | [#26](https://github.com/czinda/hoike/issues/26) |
| Signing | Delegated responder certificate, key-rotation monitoring | 0.2.0 | **Partly** | Five Linux client families validate EC and RSA delegated chains on pre-signed answers in CI; on live-signed answers, OpenSSL and Java with an EC chain only. Windows CryptoAPI, the client most sensitive to this, is untested. Rotation is not exercised against a real CA. Evidence: `crates/hoike-server/tests/e2e.rs`; `docs/interop-matrix.md`; CI: interop. | [#28](https://github.com/czinda/hoike/issues/28) |
| Signing | `[crypto]` policy profiles | 0.3.1 | **No** | Enforced for signing and seal keys at `hoike check`, at startup and at each pass. Exercised by this project's tests only. Evidence: `crates/hoike-sign/tests/crypto_agility.rs`; `crates/hoike-sign/tests/signer_preflight.rs`; `crates/hoike-cli/tests/sign_materials.rs`. |  |
| Signing | Response batching (`bucket_size`) | 0.2.0 | **No** | Library support only: no configuration key, and no published size curve. Evidence: `crates/hoike-sign/examples/bench_batching.rs`. | [#22](https://github.com/czinda/hoike/issues/22) |
| Sources | CRL source: file or URL | 0.2.0 | **Partly** | Authenticates CRLs issued by OpenSSL and Bouncy Castle. Fetching by URL arrives in 0.4.0. HTTP is tested against a test HTTP server only: no real CA's CRL host, not over TLS. LDAP is tested against 389 DS over LDAPS and StartTLS with CRLs the tests publish: no CA's own publisher, no directory other than 389 DS. Evidence: `crates/hoike-sign/tests/crypto_agility.rs`; `crates/hoike-sign/tests/crl_fetch.rs`; `crates/hoike-sign/tests/crl_ldap_live.rs`; `scripts/crl-ldap-lab.sh`; CI: test; CI: pqc; CI: dogtag-live (389 DS 2.5, 3.1). | [#19](https://github.com/czinda/hoike/issues/19) |
| Sources | 389 DS retro changelog feed | 0.3.0 | **Partly** | Runs against 389 DS 2.5 and 3.1 in CI: incremental changes, deletions, a trimmed or broken changelog, a directory without the plugin, restart, TLS. The records are written by the tests in Dogtag's form; no Dogtag CA has been used. Scale beyond 2,500 records untested. Evidence: CI: dogtag-live (389 DS 2.5, 3.1); `crates/hoike-sign/tests/dogtag_live.rs`; `docs/qualification/389ds.md`. | [#24](https://github.com/czinda/hoike/issues/24) |
| Sources | 389 DS `modifyTimestamp` feed | 0.3.0 | **Partly** | Runs against 389 DS 2.5 and 3.1 in CI: incremental changes, the same-second boundary, reconciliation of deletions, restart, TLS. Test-written Dogtag-form records; no Dogtag CA. Scale beyond 2,500 records untested. Evidence: CI: dogtag-live (389 DS 2.5, 3.1); `crates/hoike-sign/tests/dogtag_live.rs`; `docs/qualification/389ds.md`. | [#24](https://github.com/czinda/hoike/issues/24) |
| Sources | 389 DS syncrepl (RFC 4533) feed | 0.2.0 | **Partly** | Runs against 389 DS 2.5 and 3.1 content synchronisation in CI. Needs the retro changelog to record `nsuniqueid:targetUniqueId`, and a bind without a size limit above 2,000 records. Test-written Dogtag-form records; no Dogtag CA. Evidence: CI: dogtag-live (389 DS 2.5, 3.1); `crates/hoike-sign/tests/dogtag_live.rs`; `docs/qualification/389ds.md`. | [#24](https://github.com/czinda/hoike/issues/24) |
| Sources | 389 DS full-poll feed | 0.3.0 | **Partly** | Runs against 389 DS 2.5 and 3.1 in CI, paged past the server size limit. Test-written Dogtag-form records; no Dogtag CA. Scale beyond 2,500 records untested. Evidence: CI: dogtag-live (389 DS 2.5, 3.1); `crates/hoike-sign/tests/dogtag_live.rs`; `docs/qualification/389ds.md`. | [#24](https://github.com/czinda/hoike/issues/24) |
| Sources | SQL issuance mirror: SQLite | 0.3.0 | **Partly** | A real, bundled SQLite. Power-loss behaviour is untested. Evidence: crates/hoike-sign/src/mirror/sqlite.rs (tests); CI: test. | [#27](https://github.com/czinda/hoike/issues/27) |
| Sources | SQL issuance mirror: PostgreSQL | 0.3.0 | **Partly** | Live servers in CI, cleartext and TLS with a pinned CA. Managed and clustered databases untested. Evidence: CI: sql-mirrors (PostgreSQL 14, 17); `docs/qualification/sql-mirrors.md`. | [#25](https://github.com/czinda/hoike/issues/25) |
| Sources | SQL issuance mirror: MariaDB | 0.3.0 | **Partly** | Live servers in CI, cleartext and TLS. The client also trusts public web roots, not only the pinned CA. Evidence: CI: sql-mirrors (MariaDB 10.11, 11.4); `docs/qualification/sql-mirrors.md`. | [#25](https://github.com/czinda/hoike/issues/25) |
| Fleet | Gossip membership, signed generation announcements, fleet view | 0.2.0 | **No** | Loopback tests. Channel not encrypted. Evidence: `crates/hoike-server/tests/gossip_announcements.rs`; `crates/hoike-cli/tests/gossip_startup.rs`. | [#21](https://github.com/czinda/hoike/issues/21) |
| Fleet | Bundle pull-on-announce and the bundle retrieval route | 0.4.0 | **No** | Off by default. Full bundles; the first bundle is not pulled; in-memory download; no catalog. Four processes on loopback over http: no TLS fetch, no real network. Evidence: `crates/hoike-server/tests/bundle_pull.rs`; `crates/hoike-cli/tests/bundle_pull.rs`. | [#21](https://github.com/czinda/hoike/issues/21) |
| Fleet | Signer exclusion and failover | 0.4.0 | **No** | Off by default: without [signer.lease], manual active/standby with a written procedure, a second signer reported (and optionally stalled) when seen over gossip, optional chained generations. With it (builds with mirror-postgres / mirror-mariadb only), a PostgreSQL or MariaDB row per CA picks the signer, issues every epoch and clears every bundle before publication; takeover within the TTL, planned handover by release. The database is a signing dependency and must not lose acknowledged writes. Two signer processes on one host against single servers, with SIGSTOP as the outage; no clustered or managed database, no database failover, no network partition. Evidence: `crates/hoike-core/tests/state_lock.rs`; `crates/hoike-cli/tests/signer_failover.rs`; `crates/hoike-cli/tests/signer_lease.rs`; `crates/hoike-sign/tests/signer_lease.rs`; `crates/hoike-server/tests/e2e.rs`. | [#20](https://github.com/czinda/hoike/issues/20) |
| Management | Admin API: status, on-demand signing, bundle tooling, serials queries | 0.3.0 | **No** | In-process tests only. No external tool has driven it in any gate. Evidence: `crates/hoike-server/tests/serials_api.rs`; `crates/hoike-server/tests/e2e.rs`. |  |
| Management | Web UI | 0.3.0 | **Partly** | Unit tests for the API client, session and role gating and three pages; a Chromium smoke of login, every page, a signing pass and viewer refusal. No accessibility audit, no upload-page tests, one browser. Evidence: `webui/src/App.test.tsx`; `webui/e2e/smoke.mjs`; `crates/hoike-server/tests/admin_headers.rs`; CI: check; CI: webui. | [#32](https://github.com/czinda/hoike/issues/32) |
| Management | Prometheus metrics, alert rules, audit log | 0.3.0 | **Partly** | Alert rules are unit-tested with promtool. No Prometheus has scraped a deployment in any gate. Evidence: `deploy/prometheus/tests/hoike.rules.test.yml`; CI: deploy-assets. |  |
| Delivery | Release archives (glibc x86_64/aarch64, musl, macOS) | 0.3.0 | **Yes** | glibc 2.38 floor. The musl archive cannot load a PKCS#11 module. Evidence: CI: build; `scripts/check-glibc-floor.sh`; docs/delivery-gap-analysis-2026-12-15.md (C14–C16: the published archives were run). |  |
| Delivery | Container image | 0.3.0 | **Yes** | Started, queried and vulnerability-scanned on every push. Evidence: `scripts/container-smoke.sh`; CI: container. |  |
| Delivery | systemd units | 0.3.0 | **Partly** | Verified statically. Not started from an installed package. Evidence: CI: deploy-assets (systemd-analyze verify and security). | [#15](https://github.com/czinda/hoike/issues/15) |
| Delivery | RPM spec | 0.3.0 | **No** | Targets RHEL 10 and later; RHEL 9 is not supported. Never built or installed. | [#15](https://github.com/czinda/hoike/issues/15) |
| Delivery | NIAP, FIPS 140-3, STIG | — | **No** | Engineering self-assessments. hoike holds no certification or validation. Evidence: docs/security-target/ (self-assessment); `docs/niap-ppca-gap-matrix.md`. | [#33](https://github.com/czinda/hoike/issues/33) |

39 capabilities: 2 qualified, 22 partly, 15 not.

<!-- status:end -->

### Milestones

The design's milestones, for reference. Every one is implemented in the sense
above; the table above says what is qualified. The
[29-finding remediation ledger](docs/review-remediation.md) records corrective
changes, regression evidence, migration requirements, and remaining release gates.

| | Scope | Implemented |
|--|-------|--------|
| **M0** | `ahu` crate: read, write, verify, CLI | Yes |
| **M1** | Single-CA edge server: GET/POST, RFC 9919 headers | Yes |
| **M2** | Signer tier: CRL adapter, ECDSA/ML-DSA signing, batch production | Yes — full generations; a delta only for an urgent revocation (`urgent_revocation = "delta"`) |
| **M3** | Multi-CA routing, nonce policies (ignore/forward/live), combined mode | Yes |
| **M4** | Gossip (SWIM/foca), enclave import, anti-rollback persistence | Yes |
| **M5** | ML-DSA-44/65/87, batching benchmarks, RFC 9919/9654 conformance suite | Yes — the batching benchmark exists as an example; no bucket-size config and no published curve |
| **Post** | CMS seal, PKCS#11 HSM, delegated cert, key rotation, 389 DS syncrepl | Yes |
| **Ops** | On-demand signing API, Prometheus `/metrics` + audit log, gossip fleet view (members + generation propagation), ahu diff/extract/apply over admin API + web UI | Yes |
| **Mirror** | SQL issuance mirror (SQLite default; PostgreSQL/MariaDB feature-gated), dogtag change feeds (changelog/timestamp/syncrepl/fullpoll), serials query API | Yes |

## Known limitations

- **Gossip: broadcasts signed, channel not encrypted** — generation/urgent-revocation
  broadcasts are Ed25519-signed and verified by named-origin mappings
  (`gossip.auth_mode` + `gossip.identity_key` + `gossip.peer_identities`, design
  §6.3). The explicit `auth_mode = "required"` default rejects unsigned, forged,
  or misattributed broadcasts; `permissive` is the documented rollout mode and
  still rejects unknown/forged signed frames. Invalid enabled configurations or
  unreadable key material abort startup. Not yet
  covered: payload *confidentiality* and authentication of foca's SWIM liveness traffic
  (pings/acks).
- **Pull-on-announce is new and narrow** — off by default
  (`server.publish_bundles`, `gossip.advertise_bundle_url`, `[gossip.pull]`).
  A node's *first* bundle still arrives by file or `hoike import`: a node
  with nothing to serve does not start, and pull only replaces a generation
  it already holds. Full bundles only. The download is held in memory up to
  `max_bundle_bytes`, one at a time, with no resume. A late node catches up
  from repeated announcements (kept for an hour), not from a catalog. The
  retrieval route has a concurrency cap and no per-client rate limit; put
  the OCSP listener's usual front end in front of it. SWIM membership is
  unauthenticated, which is why `allowed_hosts` is mandatory and never
  derived from membership. An urgent revocation notice makes a node fetch
  what has been announced at once; it carries no bundle of its own. Tested
  with processes on loopback over `http://`; the TLS fetch path
  (`ca_cert`), a real network and the compose example are not exercised.
- **Writer exclusion is single-host** — the exclusive `.writer.lock` (flock)
  bounds writers on one machine and one local filesystem. It is not
  distributed signer fencing, and it is not qualified on network filesystems.
- **Batching/mmap are library support, not deployed hot path** — `ahu`
  provides `MmapBundle` (zero-copy reads) and the format supports response
  batching, but the serving path loads full bundles into memory and serves
  stored single-response entries; no runtime delta overlay, decompression, or
  mmap hot path is deployed.
- **Bounded CMS trust profile** — explicit certificate pins or direct-issued
  seal certificates under configured CA anchors. General intermediate-chain PKIX
  validation is unsupported. Configure producer/CA authorizations where needed.
- **Seal algorithms** — ECDSA P-256, ML-DSA or RSA, from a PKCS#8 file or a
  PKCS#11 token. P-384/P-521/EdDSA seals are not implemented.
- **CRL profile** — authenticated direct complete CRLs only; unsupported algorithms,
  delta/indirect CRLs and unsupported critical extensions reject explicitly.
- **SQL mirror TLS** — tested against PostgreSQL 14 and 17 and MariaDB 10.11 and
  11.4 containers in CI, not against a managed or clustered database, and not
  with servers limited to TLS 1.1 or older. The MariaDB client also trusts the
  public web roots (see the mirror section); there is no certificate revocation
  checking on either connection, and no certificate-only pinning (the trust
  anchor is a CA, not a leaf).
- **Change feeds: no Dogtag CA, no scale run** — the feeds run against live
  389 DS 2.5 and 3.1 in CI on test-written Dogtag-form records
  (`docs/qualification/389ds.md`). A directory populated by a real Dogtag CA,
  repositories of 10⁵–10⁶ records, a connection cut mid-refresh and a
  directory restored from backup are untested.
- **Delta generations are for urgent revocation only** — a signer with
  `urgent_revocation = "delta"` produces a delta beside the full bundle when a
  revocation appears between passes; scheduled and on-demand passes do not
  (with `incremental_signing` they sign less, but still publish a whole
  bundle). `hoike sign --config --delta-out` and `ahu delta` build a delta
  between any two generations by hand; nothing publishes or announces those.
  `hoike sign` without `--config` signs whole generations only. Each delta applies to the one generation
  before it: there are no chains, and a node that missed a generation needs
  the full bundle. A delta generation expires with the generation it was built
  on. The source is still read in full on every poll
  (`RevocationSource::changes_since` has no caller), so a delta saves signing
  and transfer, not the directory or CRL read. Tested between processes on one
  host; no large bundle and no real network.
- **Signer lease: limits** — off by default, and without it one active signer
  per CA is an operational convention (manual active/standby:
  `signer.standby`, `POST /api/admin/signer/activate`, foreign-signer
  detection over gossip, `signer.chain_generations`; the `.writer.lock` below
  bounds writers on one host only). With `[signer.lease]` several signer
  hosts are all active and a PostgreSQL or MariaDB database decides which one
  signs: it hands out every epoch and clears every bundle for publication,
  and a signer that lost the lease while signing discards what it signed.
  Takeover is automatic within `ttl_secs` plus a renewal interval;
  `POST /api/admin/signer/release` is the planned handover. Needs a build
  with `--features mirror-postgres` or `mirror-mariadb`. The database becomes
  a signing dependency: unreachable, no signer signs. It must not lose
  acknowledged writes (synchronous replication) and its clock must not jump;
  restored from an older backup it can repeat epochs, which edges refuse
  until the signers are brought level. No etcd or Consul backend. Run against
  single PostgreSQL and MariaDB servers and two signer processes on one host:
  no clustered or managed database, no database failover, no real network
  partition. The procedure is in [`docs/operations.md`](docs/operations.md) §5.
- **CRL by URL: limits** — `[ca.source] type = "crl"` takes `path` or `url`.
  The fetcher ignores proxy environment variables and has no proxy setting,
  trusts the public web roots for `https://` unless `ca_cert` is set, follows
  at most three redirects and does not follow CRL distribution points or fetch
  delta CRLs. It has been tested against a test HTTP server only — no real CA's
  CRL host, and not over TLS.
- **Revocation source adapters** — CRL file and 389 DS (syncrepl/changelog/
  timestamp/fullpoll) only. The Dogtag/RHCS REST, akamu and generic SQL
  adapters named in the design are not implemented.
- **Serving profile** — only full, uncompressed bundles are admitted and
  served. A delta that names its target is rebuilt into that full bundle
  before admission; tombstones in a served bundle, Zstd compression and delta
  chains are ahu *format* features with no serving support, and decompression
  is not implemented.
- **Delta apply output** — `ahu apply` on a delta that names its target gives
  back the producer's sealed bundle. On any other delta the output is an
  unsigned intermediate by default; authenticate inputs and
  use an authorized real CMS sealing callback before trusted installation.
- **Multi-CertID requests** — by design, one `CertID` per request (RFC 9919
  single-Request profile; a pre-signed answer cannot cover several).
  `server.multi_certid = "first"` (default) answers for the first `CertID` and
  ignores the rest; `"reject"` answers `malformedRequest`, including for
  requests that `nonce_policy = "forward"` would otherwise send upstream.
  Either way the request is counted in
  `hoike_requests_multi_certid_total{ca,handling}` and logged at most once
  every ten seconds.
- **SCVP** — Server-based Certificate Validation Protocol (RFC 5055) is not
  implemented. Separate protocol, niche use case.
- **No production deployments** — lab-tested only.

## License

- **`ahu` crate**: Apache-2.0 OR MIT (matching the RustCrypto ecosystem)
- **`hoike` server crates**: GPL-3.0-or-later

## Attribution

Assisted-by: Claude Code (claude.ai/code)

See [REDHAT.md](REDHAT.md) for AI attribution policy.
