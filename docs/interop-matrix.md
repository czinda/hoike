# Client interoperability matrix

What third-party OCSP clients report when they query a running hoike and
verify the answer themselves. `tests/interop/run.sh` produces it; the `interop`
CI job runs it on every push with every client required, and fails on any
result that differs from this page.

Recorded 2026-12-17 on Ubuntu 24.04 (x86-64). Tracking:
[czinda/hoike#28](https://github.com/czinda/hoike/issues/28).

## What is covered, and what is not

Covered: five client families on Linux, against seven server configurations —
CA-signed and delegated-responder answers, ECDSA P-256, RSA PKCS#1 v1.5 and
RSASSA-PSS signatures, SHA-1 and SHA-256 CertIDs, GET and POST, a client nonce
against a pre-signed edge and against `nonce_policy = "live"`.

**Not covered**, and so not qualified: Windows CryptoAPI and Schannel, macOS
Security framework, .NET, GnuTLS, Firefox, OCSP stapling through nginx, Apache
or HAProxy, `certmonger` and RHCS, P-384/P-521 and ML-DSA signatures, clock
skew and near-expiry answers, batched bundles, and a caching proxy in the
path. A `good` answer under a delegated responder certificate is also not
exercised: the delegated scenarios read a CRL, which lists revocations only,
so the delegated chain is proven by the `revoked` column.

## Findings

1. **Delegated responder certificates verify everywhere tested.** OpenSSL,
   NSS, Go, Java and Python accept a response signed by a responder
   certificate carrying `id-kp-OCSPSigning` and `id-pkix-ocsp-nocheck`, with
   EC and RSA keys, on the pre-signed and the live-nonce paths.
2. **`certid_compat = "sha256"` cuts off most clients.** OpenSSL, NSS, Go and
   Java build SHA-1 CertIDs unless told otherwise (NSS and Java cannot be
   told). Against a SHA-256-only bundle they are answered `unauthorized` for
   every certificate. Keep the default `dual` unless every relying party is
   known to send SHA-256.
3. **The `dual` default trips one Python API.** A dual answer carries two
   `SingleResponse`s, one per CertID hash. RFC 6960 permits this and OpenSSL,
   NSS, Go and Java pick the matching one. Python `cryptography`'s
   single-response properties (`certificate_status`, `serial_number`, …) raise
   `ValueError` instead; code that iterates `responses` works.
4. **RSASSA-PSS responses are not portable.** OpenSSL, NSS and Java verify
   them. `golang.org/x/crypto/ocsp` and Python `cryptography` do not implement
   PSS for OCSP signatures. Prefer `rsa-pkcs1-sha256` or ECDSA for an RSA or
   mixed client population.
5. **A missing nonce is tolerated.** OpenSSL (`-nonce`) and Java
   (`jdk.security.certpath.ocspNonce=true`) accept a pre-signed answer that
   does not echo their nonce.
6. **`unauthorized` for an unknown serial is understood by all five** as "no
   answer", never as `good`.

## Reading the tables

Each cell is the status the client reported for a certificate that is
**good**, **revoked**, or **absent** (never told to the responder).
✓ is the expected status. △ is a difference listed with its cause in
[`tests/interop/known-differences.tsv`](../tests/interop/known-differences.tsv)
and explained under Findings. In the delegated scenarios `unauthorized` is the
expected answer for the good certificate (see above).

Client rows: `openssl-sha1` / `-sha256` are POST with that CertID hash,
`-nonce` adds a nonce, `-get` uses GET. `go-sha1` / `-sha256` / `-get`
likewise. `java-nonce` sets `jdk.security.certpath.ocspNonce`. `python` uses
the single-response properties, `python-iterate` walks `responses`.

Scenarios: `direct` answers are signed by the CA key and served by a keyless
edge; `delegated` answers are signed by a combined node with a responder
certificate. `ec-direct-sha256-certid` is a `certid_compat = "sha256"` bundle;
all others are `dual`.

| Client | Version |
|---|---|
| OpenSSL | 3.0.13 |
| NSS (`ocspclnt`) | 2:3.98-1ubuntu0.3 |
| Go | 1.26.0, golang.org/x/crypto v0.62.0 |
| Java (`PKIXRevocationChecker`) | 21.0.13.1 |
| Python `cryptography` | 50.0.1 |

### `ec-direct`

| Client | good | revoked | absent |
|---|---|---|---|
| `openssl-sha1` | ✓ good | ✓ revoked | ✓ unauthorized |
| `openssl-sha256` | ✓ good | ✓ revoked | ✓ unauthorized |
| `openssl-nonce` | ✓ good | ✓ revoked | ✓ unauthorized |
| `openssl-get` | ✓ good | ✓ revoked | ✓ unauthorized |
| `nss` | ✓ good | ✓ revoked | ✓ unauthorized |
| `go-sha1` | ✓ good | ✓ revoked | ✓ unauthorized |
| `go-sha256` | ✓ good | ✓ revoked | ✓ unauthorized |
| `go-get` | ✓ good | ✓ revoked | ✓ unauthorized |
| `java` | ✓ good | ✓ revoked | ✓ unauthorized |
| `java-nonce` | ✓ good | ✓ revoked | ✓ unauthorized |
| `python` | △ error | △ error | ✓ unauthorized |
| `python-iterate` | ✓ good | ✓ revoked | ✓ unauthorized |

### `ec-direct-sha256-certid`

| Client | good | revoked | absent |
|---|---|---|---|
| `openssl-sha1` | △ unauthorized | △ unauthorized | ✓ unauthorized |
| `openssl-sha256` | ✓ good | ✓ revoked | ✓ unauthorized |
| `openssl-nonce` | △ unauthorized | △ unauthorized | ✓ unauthorized |
| `openssl-get` | △ unauthorized | △ unauthorized | ✓ unauthorized |
| `nss` | △ unauthorized | △ unauthorized | ✓ unauthorized |
| `go-sha1` | △ unauthorized | △ unauthorized | ✓ unauthorized |
| `go-sha256` | ✓ good | ✓ revoked | ✓ unauthorized |
| `go-get` | △ unauthorized | △ unauthorized | ✓ unauthorized |
| `java` | △ unauthorized | △ unauthorized | ✓ unauthorized |
| `java-nonce` | △ unauthorized | △ unauthorized | ✓ unauthorized |
| `python` | ✓ good | ✓ revoked | ✓ unauthorized |
| `python-iterate` | ✓ good | ✓ revoked | ✓ unauthorized |

### `rsa-direct`

| Client | good | revoked | absent |
|---|---|---|---|
| `openssl-sha1` | ✓ good | ✓ revoked | ✓ unauthorized |
| `openssl-sha256` | ✓ good | ✓ revoked | ✓ unauthorized |
| `openssl-nonce` | ✓ good | ✓ revoked | ✓ unauthorized |
| `openssl-get` | ✓ good | ✓ revoked | ✓ unauthorized |
| `nss` | ✓ good | ✓ revoked | ✓ unauthorized |
| `go-sha1` | ✓ good | ✓ revoked | ✓ unauthorized |
| `go-sha256` | ✓ good | ✓ revoked | ✓ unauthorized |
| `go-get` | ✓ good | ✓ revoked | ✓ unauthorized |
| `java` | ✓ good | ✓ revoked | ✓ unauthorized |
| `java-nonce` | ✓ good | ✓ revoked | ✓ unauthorized |
| `python` | △ error | △ error | ✓ unauthorized |
| `python-iterate` | ✓ good | ✓ revoked | ✓ unauthorized |

### `rsa-pss-direct`

| Client | good | revoked | absent |
|---|---|---|---|
| `openssl-sha1` | ✓ good | ✓ revoked | ✓ unauthorized |
| `openssl-sha256` | ✓ good | ✓ revoked | ✓ unauthorized |
| `openssl-nonce` | ✓ good | ✓ revoked | ✓ unauthorized |
| `openssl-get` | ✓ good | ✓ revoked | ✓ unauthorized |
| `nss` | ✓ good | ✓ revoked | ✓ unauthorized |
| `go-sha1` | △ error | △ error | ✓ unauthorized |
| `go-sha256` | △ error | △ error | ✓ unauthorized |
| `go-get` | △ error | △ error | ✓ unauthorized |
| `java` | ✓ good | ✓ revoked | ✓ unauthorized |
| `java-nonce` | ✓ good | ✓ revoked | ✓ unauthorized |
| `python` | △ error | △ error | ✓ unauthorized |
| `python-iterate` | △ error | △ error | ✓ unauthorized |

### `ec-delegated`

| Client | good | revoked | absent |
|---|---|---|---|
| `openssl-sha1` | ✓ unauthorized | ✓ revoked | ✓ unauthorized |
| `openssl-sha256` | ✓ unauthorized | ✓ revoked | ✓ unauthorized |
| `openssl-nonce` | ✓ unauthorized | ✓ revoked | ✓ unauthorized |
| `openssl-get` | ✓ unauthorized | ✓ revoked | ✓ unauthorized |
| `nss` | ✓ unauthorized | ✓ revoked | ✓ unauthorized |
| `go-sha1` | ✓ unauthorized | ✓ revoked | ✓ unauthorized |
| `go-sha256` | ✓ unauthorized | ✓ revoked | ✓ unauthorized |
| `go-get` | ✓ unauthorized | ✓ revoked | ✓ unauthorized |
| `java` | ✓ unauthorized | ✓ revoked | ✓ unauthorized |
| `java-nonce` | ✓ unauthorized | ✓ revoked | ✓ unauthorized |
| `python` | ✓ unauthorized | △ error | ✓ unauthorized |
| `python-iterate` | ✓ unauthorized | ✓ revoked | ✓ unauthorized |

### `rsa-delegated`

| Client | good | revoked | absent |
|---|---|---|---|
| `openssl-sha1` | ✓ unauthorized | ✓ revoked | ✓ unauthorized |
| `openssl-sha256` | ✓ unauthorized | ✓ revoked | ✓ unauthorized |
| `openssl-nonce` | ✓ unauthorized | ✓ revoked | ✓ unauthorized |
| `openssl-get` | ✓ unauthorized | ✓ revoked | ✓ unauthorized |
| `nss` | ✓ unauthorized | ✓ revoked | ✓ unauthorized |
| `go-sha1` | ✓ unauthorized | ✓ revoked | ✓ unauthorized |
| `go-sha256` | ✓ unauthorized | ✓ revoked | ✓ unauthorized |
| `go-get` | ✓ unauthorized | ✓ revoked | ✓ unauthorized |
| `java` | ✓ unauthorized | ✓ revoked | ✓ unauthorized |
| `java-nonce` | ✓ unauthorized | ✓ revoked | ✓ unauthorized |
| `python` | ✓ unauthorized | △ error | ✓ unauthorized |
| `python-iterate` | ✓ unauthorized | ✓ revoked | ✓ unauthorized |

### `ec-delegated-live-nonce`

| Client | good | revoked | absent |
|---|---|---|---|
| `openssl-sha1` | ✓ unauthorized | ✓ revoked | ✓ unauthorized |
| `openssl-sha256` | ✓ unauthorized | ✓ revoked | ✓ unauthorized |
| `openssl-nonce` | ✓ unauthorized | ✓ revoked | ✓ unauthorized |
| `openssl-get` | ✓ unauthorized | ✓ revoked | ✓ unauthorized |
| `nss` | ✓ unauthorized | ✓ revoked | ✓ unauthorized |
| `go-sha1` | ✓ unauthorized | ✓ revoked | ✓ unauthorized |
| `go-sha256` | ✓ unauthorized | ✓ revoked | ✓ unauthorized |
| `go-get` | ✓ unauthorized | ✓ revoked | ✓ unauthorized |
| `java` | ✓ unauthorized | ✓ revoked | ✓ unauthorized |
| `java-nonce` | ✓ unauthorized | ✓ revoked | ✓ unauthorized |
| `python` | ✓ unauthorized | △ error | ✓ unauthorized |
| `python-iterate` | ✓ unauthorized | ✓ revoked | ✓ unauthorized |

## Running it

```bash
cargo build --release --bin hoike
tests/interop/run.sh
```

A client that is not installed is skipped with a note;
`HOIKE_REQUIRE_INTEROP=1` turns a skip into a failure. `HOIKE_INTEROP_CLIENTS`
selects families (`openssl nss go java python`), and
`HOIKE_INTEROP_REPORT=path.md` writes the tables above. Every run builds a
fresh PKI, so nothing in it expires.
