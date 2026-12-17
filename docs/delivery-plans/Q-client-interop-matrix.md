# Q5 — no client interoperability matrix

- **Tracking:** [czinda/hoike#28](https://github.com/czinda/hoike/issues/28)
- **Class:** not qualified · **Phase:** 3.4 · **Gap:** G2 · **Size:** L (2–3 weeks; Windows is a third of it)
- **Decision needed:** none
- **Verified at:** `d7dd932`

## Progress

Landed (2026-12-17): the harness in `tests/interop/` (fresh PKI per scenario,
launcher, tab-separated results, `known-differences.tsv` as the expectations
file — tasks 1 and 4), five Linux client families (OpenSSL, NSS, Go, Java,
Python — part of task 2), the `interop` CI job that requires all five and
gates image publication, and the published
[`docs/interop-matrix.md`](../interop-matrix.md) with its findings (task 5).

Still open: GnuTLS, .NET, Firefox, stapling servers and curl (rest of task
2); Windows and macOS jobs (task 3); P-384/P-521 and ML-DSA columns, clock
skew, near-expiry, batched bundles and a caching proxy; a `good` answer under
a delegated certificate (needs a source that reports issuance); RHCS and
`certmonger` (task 7). The "What exists" section below describes the state
before this work.

## What exists

No test or script runs an external OCSP **client** against a running hoike.
Every live query uses `hoike query` — hoike testing itself. OpenSSL appears
only offline (`openssl ocsp -respin file -VAfile cert`) to verify response
bytes. The 20 conformance tests (`hoike-server/tests/conformance.rs`) run
in-process. Design §11 (`hoike-design.md:616-645`) names the matrix: OpenSSL,
NSS, Go, Java `PKIXRevocationChecker`, Windows CryptoAPI, `certmonger`, RHCS's
own client, .NET. M1 claims "interop against OpenSSL and Go"; Go has never
been run.

## Why this is the qualification that matters most

An OCSP responder exists to be believed by relying parties. A response that
hoike's own verifier accepts and a Java client rejects — because of the
ResponderID form, a delegated certificate's EKU or `id-pkix-ocsp-nocheck`,
`nextUpdate` slack, the nonce policy, an HTTP header, or GET encoding — is a
production outage that no existing test can see.

## The matrix

**Clients** (rows):

| Client | How it is driven | Runs in CI |
|---|---|---|
| OpenSSL 3.x `ocsp` (online, `-url`, with full chain verification) | CLI | yes |
| OpenSSL `s_client -status` against a stapling server | nginx/httpd fetching from hoike | yes |
| GnuTLS `ocsptool` | CLI | yes |
| NSS (`ocspclnt`, `vfychain -o`, `certutil -V`) | CLI | yes |
| Go `golang.org/x/crypto/ocsp` | small program | yes |
| Java `PKIXRevocationChecker` (17 and 21; `ocsp.enable`, `SOFT_FAIL` off) | small program | yes |
| .NET `X509Chain` on Linux | small program | yes |
| Python `cryptography` | small program | yes |
| Firefox (enterprise root, `security.OCSP.require = true`) | Playwright | yes |
| curl `--cert-status`, nginx and Apache stapling, HAProxy | server config | yes |
| `certmonger` / Dogtag `OCSPClient` / RHCS | lab | manual or nightly |
| Windows CryptoAPI (`certutil -verify -urlfetch`, .NET on Windows, Schannel) | `windows-latest` runner, hoike reached over localhost (cross-built binary or WSL) | yes, separate job |
| macOS Security framework (`security verify-cert`) | `macos-latest` runner | yes, separate job |

**Server variations** (columns) — each client runs against each:

1. Signer identity: CA-signed directly · delegated responder certificate (RFC
   9919 §3.2.2) with `id-kp-OCSPSigning` and `nocheck`.
2. Algorithm: ECDSA P-256 · P-384 · RSA-PKCS1 · RSA-PSS · ML-DSA (expected
   failures recorded, feeding [PQC](Q-pqc-interop.md)).
3. CertID: SHA-1 requested · SHA-256 requested (dual bundle and
   SHA-256-only bundle — which clients still send SHA-1?).
4. Method: GET · POST.
5. Status: good · revoked (with reason) · unknown serial → `unauthorized`.
6. Nonce: client sends one against a pre-signed edge (no nonce echoed —
   which clients reject?) · against `nonce_policy = "live"`.
7. Freshness edges: a response near `nextUpdate`; client clock skewed ±5 min.
8. Batched bundle (`bucket_size = 8`) — input to [C6](C6-response-batching.md).
9. Transport: plain HTTP · behind a caching proxy (does the client cope with
   `Cache-Control`/`ETag` revalidation?).

## Plan

**Task 1 — fixture PKI and harness.** `tests/interop/`: a script building a
fresh CA, delegated responder certificates per algorithm, end-entity
certificates (good, revoked, never-issued) with AIA pointing at the harness;
a launcher that starts hoike per server variation; a result collector writing
one JSON record per (client, variation). Fresh validity windows every run —
never committed constants (repository rule).

**Task 2 — Linux clients** in one container image built in CI (Debian or
Fedora: openssl, gnutls-bin, libnss3-tools, golang, openjdk-17/21, dotnet-sdk,
python3-cryptography, nginx, httpd, haproxy, firefox). Each client is a small,
separately runnable script returning accept/reject plus its diagnostic.

**Task 3 — Windows and macOS jobs.** Windows: install the test root into the
machine store, run `certutil -verify -urlfetch` and a .NET program; capture
CAPI2 event-log diagnostics on failure. This is the client the federal market
actually uses, and the one most sensitive to ResponderID and delegated-cert
details.

**Task 4 — expectations file.** `tests/interop/expected.toml`: per cell,
`accept` / `reject` / `known-fail(reason, issue)`. CI fails on any *change* —
a regression, or an unexpectedly fixed cell. Known failures are published,
not hidden.

**Task 5 — publish.** `docs/interop-matrix.md`, generated from the result
JSON, with client versions and per-client notes; linked from the README and
the site. Re-generated on every release.

**Task 6 — fix what it finds**, each as its own issue. Likely candidates,
from the design of the current code: clients that require SHA-1 CertIDs
against a SHA-256-only bundle; clients that reject a nonce-less answer to a
nonce-bearing request; `unauthorized` vs `unknown` handling for absent
serials; delegated-certificate chain presentation.

**Task 7 — RHCS / certmonger** in the [389 DS lab](Q-389ds-live-qualification.md)
(the Dogtag container): Dogtag configured to check its own subsystem
certificates against hoike. Manual first, nightly if it can be automated.

## Exit criterion

A published, generated matrix covering every client above with a real
delegated responder certificate; the Linux, Windows and macOS jobs gate
releases; M1's "interop against OpenSSL and Go" is true as written.
