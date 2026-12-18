# Client interoperability matrix

What third-party OCSP clients report when they query a running hoike and
verify the answer themselves. `tests/interop/run.sh` produces it; the `interop`
CI job runs it on every push with every client required, and fails on any
result that differs from this page.

Recorded 2026-12-17 on Ubuntu 24.04 (x86-64); the live-signing count was
added and the run repeated on 2026-12-18 with the same results. Tracking:
[czinda/hoike#28](https://github.com/czinda/hoike/issues/28).

## What is covered, and what is not

Covered: five client families on Linux, against seven server configurations —
CA-signed and delegated-responder answers, ECDSA P-256, RSA PKCS#1 v1.5 and
RSASSA-PSS signatures, SHA-1 and SHA-256 CertIDs, GET and POST, and a client
nonce sent to a pre-signed node. All of that is the **pre-signed** path.

**Live signing** (`nonce_policy = "live"`) is covered far more narrowly: one
scenario, an ECDSA P-256 delegated responder, two clients that send a nonce
(OpenSSL and Java), one status (`revoked`). See
[What the live-nonce scenario measures](#what-the-live-nonce-scenario-measures).

**Not covered**, and so not qualified: Windows CryptoAPI and Schannel, macOS
Security framework, .NET, GnuTLS, Firefox, OCSP stapling through nginx, Apache
or HAProxy, `certmonger` and RHCS, P-384/P-521 and ML-DSA signatures, clock
skew and near-expiry answers, batched bundles, and a caching proxy in the
path. A `good` answer under a delegated responder certificate is also not
exercised: the delegated scenarios read a CRL, which lists revocations only,
so the delegated chain is proven by the `revoked` column.

Not covered on the live path in particular: live signing with RSA (PKCS#1 or
PSS) or any key other than ECDSA P-256, live signing with the CA key rather
than a delegated certificate, a live `good` or a live `unknown` answer, and a
nonce from NSS, Go or Python (this harness sends none from them).
`nonce_policy = "forward"` is not in this matrix at all.

## Findings

1. **Delegated responder certificates verify everywhere tested.** OpenSSL,
   NSS, Go, Java and Python accept a pre-signed response signed by a responder
   certificate carrying `id-kp-OCSPSigning` and `id-pkix-ocsp-nocheck`, with
   an EC key and with an RSA key. On the live path, OpenSSL and Java accept
   one signed on demand with the EC key; no other client and no RSA key was
   measured there.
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
5. **A missing nonce is tolerated.** OpenSSL (its default; `openssl-nonce`
   omits `-no_nonce`) and Java (`jdk.security.certpath.ocspNonce=true`) accept
   a pre-signed answer that does not echo their nonce.
6. **`unauthorized` for an unknown serial is understood by all five** as "no
   answer", never as `good`.

## What the live-nonce scenario measures

The `ec-delegated-live-nonce` table has the same twelve client rows as every
other scenario, and most of them say nothing about live signing. A node with
`nonce_policy = "live"` signs on demand only when a request **carries a
nonce** and names a certificate **its bundle holds**. Every other request is
answered as it would be without a live signer.

| Requests in the scenario | Count | How they were answered |
|---|---|---|
| Revoked certificate, client sends a nonce (`openssl-nonce`, `java-nonce`) | 2 | **Signed on demand**, nonce echoed, verified by the client |
| Revoked certificate, client sends no nonce (the other ten rows) | 10 | The pre-signed answer — the same path as `ec-delegated` |
| Good or absent certificate (all twelve rows) | 24 | Unsigned `unauthorized`: the CRL-fed bundle holds neither |

So the live evidence in this matrix is two answers: OpenSSL 3.0 and Java 21
each verified a `revoked` response that hoike signed on demand with an ECDSA
P-256 key under a delegated responder certificate, over HTTP POST. The run
counts the on-demand signatures in the server log and fails unless there is
exactly one per nonce-sending client, so this number is checked, not assumed.

Two other things are easy to confuse with it:

- **Offline verification.** `crates/hoike-sign/tests/crypto_agility.rs` (and
  the SoftHSM2 and Kryoptic suites) sign live-nonce responses with every
  supported algorithm and have OpenSSL verify the signature from a file. That
  shows the bytes are valid. It is not a client talking to a server, and it is
  not counted here.
- **A live-capable server.** Choosing the live scenario selects the server
  configuration, not the branch each query takes. Ten of the twelve `revoked`
  cells in that table are pre-signed answers.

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
all others are `dual`. Only `ec-delegated-live-nonce` runs with
`nonce_policy = "live"`; `rsa-delegated` and every other scenario use
`ignore`.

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
