# Cryptographic inventory and gap analysis — 2026-12-16

Phase 0 (CRYPTO-001) of the cryptographic agility plan: every cryptographic
operation Hoike performs, where it lives, what was hardcoded, and what the
first implementation tranche (CRYPTO-002 … 008, parts of 011/012/016/017)
changed. Status words describe *implementation*, never qualification or
certification.

## 1. Libraries

| Library | Version (locked) | Used for | Crates |
|---|---|---|---|
| `p256` / `ecdsa` | 0.14 / 0.17 | ECDSA P-256 sign + verify (RFC 6979) | `ahu`, `hoike-sign`, `hoike-server`, `hoike-cli` |
| `ml-dsa` | 0.1 | ML-DSA-44/65/87 sign + verify, PKCS#8 | `ahu`, `hoike-sign` |
| `aws-lc-rs` (`non-fips`) | 1.20 | RSA and ECDSA P-384/P-521 sign; RSA/ECDSA verify | `hoike-sign` |
| `rustls` (aws-lc-rs provider) | 0.23 | TLS for admin/metrics listeners, LDAPS | `hoike-server`, `hoike-sign` |
| `sha2` 0.10 / 0.11, `sha1` 0.10 | — | CertID hashing, entry keys, digests | all |
| `cms` | 0.3.0-pre.2 | CMS `SignedData` seal structures | `ahu`, `hoike-sign` |
| `cryptoki` | 0.12 | PKCS#11 (`pkcs11` feature) | `hoike-sign`, `hoike-cli` |
| `ed25519-dalek` | 3 | Gossip broadcast authentication | `hoike-gossip` |
| `bcrypt` | 0.17 | Admin operator password verification | `hoike-server` |
| `rand` 0.9/0.10, `rand_core` 0.6 | — | Demo keys, session tokens, gossip | several |

No OpenSSL library is linked. The `openssl` *binary* is used only by tests.

## 2. Operations, before this change

| Operation | Location | Algorithms | How the algorithm was chosen |
|---|---|---|---|
| OCSP batch signing, file key | `hoike-sign/src/orchestrate.rs`, `ecdsa_bridge.rs`, `ml_dsa_bridge.rs` | P-256, ML-DSA | string match on `sig_alg`; one wrapper type per algorithm |
| OCSP batch signing, PKCS#11 | `hoike-sign/src/pkcs11.rs` | P-256 (`CKM_ECDSA`), ML-DSA (`CKM_ML_DSA`) | same |
| OCSP live nonce signing | `hoike-sign/src/live.rs` | P-256 only (software, PKCS#11) | `LiveSignerKey` enum |
| OCSP response verification | `hoike-sign/src/verify.rs` | P-256, ML-DSA | OID string match; key assumed to fit |
| CRL signature verification | `hoike-sign/src/crl.rs` | P-256, RSA PKCS#1 v1.5, ML-DSA | inline OID match, three code paths |
| CMS seal creation | `hoike-sign/src/seal.rs` | P-256, ML-DSA; SHA-256 digest | `SealKey` enum |
| CMS seal verification | `ahu/src/seal.rs` | P-256, ML-DSA; SHA-256 only | OID comparison |
| Key loading | `hoike-sign/src/keyfile.rs` | P-256, ML-DSA PKCS#8 | one loader per type |
| CertID hashing | `hoike-sign/src/generate.rs`, `hoike-core/src/request.rs` | SHA-256, SHA-1 | `certid_compat` |
| Preferred-signature negotiation | `hoike-core/src/request.rs`, `ahu/src/index.rs` | ECDSA-SHA256, ML-DSA | OID → bundle discriminator |
| Gossip authentication | `hoike-gossip/src/crypto.rs` | Ed25519 | fixed |
| Admin passwords | `hoike-server/src/admin/auth.rs` | bcrypt | fixed |
| TLS | `hoike-server/src/tls.rs`, `hoike-sign/src/dogtag_sync.rs` | rustls defaults (aws-lc-rs) | fixed |

### Hardcoded assumptions found

- The ECDSA signature OID `1.2.840.10045.4.3.2` was defined in six places
  (`ecdsa_bridge.rs`, `verify.rs`, `crl.rs`, `seal.rs`, `ahu/src/seal.rs`,
  `hoike-core/src/request.rs`); the ML-DSA OIDs in four.
- Raw `r || s` → DER conversion existed twice (`pkcs11.rs`, `seal.rs`), both
  fixed at 64 bytes (P-256).
- `verify.rs` passed the certificate's key bits straight to the P-256 parser
  without checking the SPKI algorithm or curve.
- `config.rs` accepted exactly four `sig_alg` strings; `orchestrate.rs` and the
  CLI each carried their own file/demo/PKCS#11 × ECDSA/ML-DSA dispatch.
- No policy existed: any supported algorithm was always permitted.
- `CaScope.signature_algorithm` in the ahu manifest is written empty
  (`generate.rs`); the bundle does not record what signed its responses.

### ahu format and signature size

The index stores `data_length` as `u32`, so no signature size up to and beyond
RSA-8192 or ML-DSA-87 approaches a format limit. The format needed no change:
classical single-algorithm bundles use discriminator `0` whatever the
algorithm. Consequence: a client's RFC 6960 §4.4.7.1 preference can select
between a classical and an ML-DSA response in a dual bundle, but cannot
distinguish RSA from ECDSA — there is one classical slot (see CRYPTO-015).

## 3. What this tranche implemented

New module `crates/hoike-sign/src/crypto/`:

| File | Content |
|---|---|
| `algorithm.rs` | `DigestAlgorithm`, `Curve`, `MlDsaParameterSet`, `SignatureAlgorithm`, `KeyAlgorithm` |
| `registry.rs` | The single table of `sig_alg` names, OIDs, signature size bounds |
| `encoding.rs` | `AlgorithmIdentifier` production and strict parsing (RSASSA-PSS parameters per RFC 4055); raw ↔ DER ECDSA for all three curves |
| `key.rs` | `PublicKey` (SPKI parsing, RSA modulus size), opaque `KeyHandle` |
| `provider.rs` | `CryptoProvider` trait, `ProviderCapabilities`, `FipsStatus`, startup capability check |
| `policy.rs` | `CryptoPolicy` and the six built-in profiles |
| `providers/software.rs` | Software provider: `p256` (P-256 signing), AWS-LC (RSA, P-384, P-521, all classical verification), `ml-dsa` |
| `signer.rs` | `ProviderSigner`: one adapter from any provider key to the `x509-ocsp` builder traits |
| `tests.rs` | Capability, known-answer, interoperability and negative tests |

Deviations from the proposed layout, and why:

- The module lives in `hoike-sign` rather than a new crate: every signing and
  CRL path is already there, and `ahu` must stay free of it (permissive
  licence, minimal dependencies).
- `SignatureAlgorithm::Ecdsa` carries a digest, not a curve. An ECDSA
  `signatureAlgorithm` names only the digest; the curve belongs to the key.
  The `sig_alg` names (`ecdsa-p384`) bind both through the registry.
- `providers/pkcs11.rs` implements the trait for hardware tokens (section on
  CRYPTO-009 below). There is no `providers/openssl.rs` yet.

Algorithm support through the provider layer:

| Algorithm | Sign | Verify | Notes |
|---|---|---|---|
| ECDSA P-256 / SHA-256 | yes | yes | Signing unchanged: RustCrypto, deterministic, byte-identical to before |
| ECDSA P-384 / SHA-384 | yes | yes | AWS-LC |
| ECDSA P-521 / SHA-512 | yes | yes | AWS-LC |
| ECDSA, other curve/digest pairings | no | yes | Verification accepts SHA-256/384/512 on any of the three curves |
| RSA PKCS#1 v1.5, SHA-256/384/512 | yes | yes | 2048–8192 bits (AWS-LC bound; no artificial 4096 cap) |
| RSASSA-PSS, SHA-256/384/512 | yes | yes | MGF1 with the same digest, salt = digest length; other shapes rejected |
| RSA PKCS#1 v1.5, SHA-1 | never | policy-gated | Off in every built-in profile |
| ML-DSA-44/65/87 | yes | yes | RustCrypto, unchanged |

Call sites migrated:

- **File-key OCSP signing** (`orchestrate.rs::produce_scope_bundle`, `hoike
  sign --signing-key`): every algorithm goes through
  `crypto::software_file_signer` → `ProviderSigner`. The key type must match
  `sig_alg` exactly; a delegated `responder_cert` must certify the loaded key.
- **OCSP response verification** (`verify.rs`): `crypto::verify_with_spki`.
- **CRL authentication** (`crl.rs`): same entry point; gains P-384, P-521 and
  RSASSA-PSS issuers.
- **Seal/OCSP key separation**: file keys compare public keys
  (`ensure_distinct_from_seal_key`), which also covers ML-DSA pairs.
- **Policy**: `[crypto] policy` (+ `minimum_rsa_bits`, `allowed_curves`,
  `allow_sha1_certid`) is enforced in `sign_ca_scope` for every key backend
  before any key is used.

Evidence: `crates/hoike-sign/src/crypto/tests.rs` (provider level),
`crates/hoike-sign/tests/crypto_agility.rs` (configured signer path; OpenSSL
3.0 verifies Hoike responses for all nine classical algorithms; Hoike verifies
OpenSSL-signed certificates and CRLs), `crates/hoike-core/tests/config_validation.rs`.

## 4. Gaps remaining

| Item | State | Where the work is |
|---|---|---|
| CRYPTO-009 PKCS#11 for RSA, P-384, P-521 | Done for batch signing: `Pkcs11Provider` discovers signing mechanisms, prefers combined mechanisms and falls back to raw ones (in-process hash, DigestInfo, raw `r‖s` → DER), pools and recovers sessions, binds the public key by an on-token self-test, and audit-logs open/load/recovery. Verified against SoftHSM2 (ECDSA P-256/384/521, RSA PKCS#1 and PSS; Hoike and OpenSSL verify). Live nonce signing on PKCS#11 uses the same provider. ML-DSA-44/65/87 on a token verified against Kryoptic 1.5.5 through `CKM_ML_DSA`, with the classical algorithms repeated there as a second PKCS#11 implementation (Hoike and OpenSSL 3.5 verify). Open: vendor HSMs (Luna, nShield) are untested. `hoike check` and `hoike serve` startup probe the token (`orchestrate::probe_pkcs11_signing_key`). | `crypto/providers/pkcs11.rs`, `tests/pkcs11_softhsm.rs`, `tests/pkcs11_kryoptic.rs`, `live.rs` |
| CRYPTO-004 remainder | Demo keys and the dual-algorithm CLI path still use the original bridges. | `orchestrate.rs`, `hoike-cli/src/main.rs` |
| Live nonce signing | Done for file and PKCS#11 keys with every `sig_alg` (`LiveSignerKey::Provider`); the demo key is P-256 only. Requests for one CA are serialized behind a mutex, so the PKCS#11 session pool is not exercised concurrently on this path. | `live.rs::LiveSignerKey`, `hoike-server/src/state.rs` |
| CRYPTO-010 seal algorithms | Done for file keys (0.3.2). A seal key is ECDSA P-256, ML-DSA-44/65/87 or RSA 2048–8192, detected from the PKCS#8 file; `seal_alg` / `--seal-alg` chooses RSASSA-PSS or PKCS#1 v1.5 with SHA-256/384/512 for an RSA key (default `rsa-pss-sha256`). Seals are signed through the provider layer (`SealKey::Provider`) and `[crypto] policy` applies to the seal key. `ahu/src/seal.rs` verifies all of them in pure Rust — the `rsa` crate (public-key operations only) is the one dependency the permissively licensed crate gained — binds the manifest digest to the signature algorithm, and accepts mixed-algorithm issuer/signer pairs under `seal_trust_anchors`. ML-DSA seals carry SHA-512 (RFC 9882); the reader still accepts the earlier SHA-256 form. Verified both ways against `openssl cms` (ML-DSA with OpenSSL 3.5) and by OpenSSL-made golden vectors. PKCS#11 seal keys (`seal_signing_key`) are on `main` after 0.3.2. Open: P-384/P-521 and EdDSA seals (the reader does not verify them). | `seal.rs`, `ahu/src/seal.rs`, `tests/seal_algorithms.rs`, `hoike-core/tests/seal_migration.rs` |
| CRYPTO-013 OpenSSL provider | Not started. | new `providers/openssl.rs` |
| CRYPTO-014 FIPS-aware operation | Only the reporting hook exists (`FipsStatus`, always `NotValidated`). No approved-mode detection, no fail-closed switch. | provider + config |
| CRYPTO-015 negotiation | Unchanged. One classical discriminator; `CaScope.signature_algorithm` unpopulated. | `request.rs`, `ahu/src/index.rs`, `generate.rs` |
| CRYPTO-011 remainder | Policy governs signing, including the seal key. Verification call sites (`verify.rs`, `crl.rs`) apply the `compatibility` profile, not the configured one; `hoike sign` has no policy flag. | thread `CryptoPolicy` into `CrlSource` and the CLI |
| CRYPTO-017 remainder | OpenSSL covered, including ML-DSA against OpenSSL 3.5 (keys, certificates, CRLs, responses). ML-DSA also against Bouncy Castle 1.87 (issues and verifies), Go 1.27 and Python `cryptography` 51 (verify) — `docs/qualification/pqc-verifiers.md`. RHCS/Dogtag with ML-DSA, NSS, GnuTLS and Windows not exercised. | test matrix |
| CRYPTO-018 benchmarks | Not started; `examples/bench_batching.rs` is P-256 only. | Criterion benches |
| SHA-224, Ed25519/Ed448, SLH-DSA | Not implemented (optional / P1 / P2 in the plan). | registry rows + provider |

### FIPS 140-3 review inventory (no changes made)

| Component | Implementation today | Observation |
|---|---|---|
| OCSP/CRL signatures | `p256`, `ml-dsa` (RustCrypto), AWS-LC `non-fips` build | None is a validated module as built |
| CMS seal | Signing: `p256`, `ml-dsa`, AWS-LC `non-fips` (RSA). Verification in `ahu`: `p256`, `ml-dsa`, `rsa` (RustCrypto) | Same |
| TLS | rustls + aws-lc-rs | FIPS build of aws-lc-rs is a separate feature, not enabled |
| Gossip | `ed25519-dalek` | Outside any validated boundary |
| Admin passwords | `bcrypt` | Not an approved algorithm; PBKDF2 would be the approved alternative |
| Randomness | `rand` / OS RNG; AWS-LC `SystemRandom` for RSA/ECDSA nonces | No validated DRBG claim |
| Key generation | Demo keys only; production keys are generated outside Hoike | — |
| Hashing | `sha2`, `sha1` (RustCrypto) | Provider `digest()` exists but call sites still hash directly |
