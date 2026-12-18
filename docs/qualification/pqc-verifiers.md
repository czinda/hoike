# ML-DSA: which implementations agree with hoike

What has been tested about ML-DSA interoperability, with which versions, and
what has not. This records test evidence. It is not a conformance or
validation claim.

Tracking: [czinda/hoike#29](https://github.com/czinda/hoike/issues/29).

## Result (2026-12-18)

Every cell is ML-DSA-44, ML-DSA-65 and ML-DSA-87. "Verifies" means the peer
accepted hoike's batch and live nonce responses and refused the same response
with one bit changed in the signed data, with one bit changed in the
signature, and when presented under a different CA.

| Peer | Version tested | Issues keys, certificates, CRLs hoike consumes | Verifies hoike's responses | Verifies hoike's seals |
|------|----------------|:---:|:---:|:---:|
| OpenSSL | 3.5 (CI), 3.6.5 (locally) | yes | yes | yes (`openssl cms`) |
| Bouncy Castle (Java) | 1.87 on JDK 21 | yes | yes | not tested |
| Go standard library (`crypto/mldsa`) | 1.27.0 | not tested | yes | not tested |
| Python `cryptography` | 51.0.1 | not tested | yes | not tested |
| Kryoptic (PKCS#11 token) | 1.5.5 | signs for hoike on the token | — | — |
| NSS | — | not tested | not tested | not tested |
| GnuTLS | — | not tested | not tested | not tested |
| wolfSSL | — | not tested | not tested | not tested |
| Dogtag / RHCS with an ML-DSA CA | — | not tested | not tested | not tested |
| A hardware HSM with ML-DSA | — | not tested | — | — |

No defect was found in this round. The earlier OpenSSL round found one: hoike
could not load the private key file OpenSSL writes by default (the RFC 9881
`both` encoding), fixed in 0.3.2. Bouncy Castle 1.87 writes the same `both`
encoding, and hoike loads it.

## What the tests do

`crates/hoike-sign/tests/crypto_agility.rs`, CI job `pqc`. The peer programs
are in `tests/pqc/`.

**Bouncy Castle issues** (`tests/pqc/bc/PqcPeer.java issue`): an ML-DSA CA, a
delegated OCSP responder certificate with `id-kp-OCSPSigning`, a subscriber
certificate, and a CRL revoking one serial. Hoike then:

- verifies the three certificates' signatures under the CA key;
- authenticates the CRL against the CA certificate, and refuses it with one
  signature bit changed;
- signs with the responder key file exactly as Bouncy Castle wrote it — a
  bundle through the configured signer path, and a live nonce response.

**Each verifier checks** every response the way a relying party would: the
responder certificate's signature under the CA, its `id-kp-OCSPSigning` usage
and validity, the response signature under the responder certificate, the
SHA-256 CertID against the CA's name and key, the status, the validity window
and the nonce. The three programs print the same line, and the test compares
it exactly:

```
verified alg=2.16.840.1.101.3.4.3.18 signer=delegated nonce=none a=revoked
```

When the `openssl` binary has ML-DSA it verifies the same responses with
`openssl ocsp -CAfile`, so the Bouncy Castle certificates are also checked by
a second implementation.

All four verify pure ML-DSA with an empty context string, and the Go verifier
additionally refuses an `AlgorithmIdentifier` that carries parameters
(RFC 9881 requires them absent).

## How independent the peers are

- **Bouncy Castle** and **Go** are separate ML-DSA implementations, each with
  its own ASN.1 and OCSP code. Go has no ML-DSA in `crypto/x509` or
  `golang.org/x/crypto/ocsp`, so `tests/pqc/go/main.go` parses the response
  with `encoding/asn1` and calls `crypto/mldsa`; that parsing code is this
  repository's, not Go's.
- **Python `cryptography`** parses certificates and OCSP in its own Rust code
  but performs ML-DSA with the OpenSSL it bundles (4.1.1 in the 51.0.1
  wheel). It is a second parser and a newer OpenSSL, not a third ML-DSA
  implementation.
- Hoike signs with the RustCrypto `ml-dsa` crate.

## Running it

```bash
export HOIKE_BC_CLASSPATH="$(tests/pqc/bc/fetch.sh /tmp/hoike-bc)"
```

```bash
cargo test -p hoike-sign --test crypto_agility ml_dsa_ -- --nocapture
```

`fetch.sh` downloads three Bouncy Castle jars from Maven Central and checks
each against a pinned SHA-256. The Go verifier needs Go 1.27; the Python one
needs a `cryptography` with ML-DSA (`HOIKE_PQC_PYTHON` names the interpreter,
default `python3`). A missing peer is skipped with a note. CI sets
`HOIKE_REQUIRE_BC_MLDSA`, `HOIKE_REQUIRE_GO_MLDSA`, `HOIKE_REQUIRE_PYCA_MLDSA`
and `HOIKE_REQUIRE_OPENSSL_MLDSA`, which turn a skip into a failure. The Go
and Python tests use the material Bouncy Castle issues, so they also skip
without it.

## Not covered

- **NSS and GnuTLS.** Not run. A first attempt to run conda-forge builds
  (NSS 3.118, GnuTLS 3.8.13) in the development container failed on their
  library dependencies before reaching ML-DSA, so nothing is known either way.
- **wolfSSL**, and any Windows or Apple verifier.
- **Dogtag or RHCS issuing with an ML-DSA CA key.** The CA hoike is built to
  sit beside has not been tried with ML-DSA at all.
- **A hardware HSM with ML-DSA.** Kryoptic is a software token.
- **Clients over HTTP.** The verifiers read response files; no ML-DSA client
  has queried a running hoike, and `PreferredSignatureAlgorithms` negotiation
  is exercised only by hoike's own client. The client matrix
  (`docs/interop-matrix.md`) is classical algorithms only.
- **Seals** beyond OpenSSL: no other CMS implementation has verified an
  ML-DSA seal.
- **Issuance by Go or Python**, hybrid and composite signatures, SLH-DSA, and
  HashML-DSA (pre-hash) — hoike implements none of the last three.
- The size of ML-DSA responses (about 9 kB with a delegated ML-DSA-65
  certificate embedded) against GET length limits in clients and proxies.
