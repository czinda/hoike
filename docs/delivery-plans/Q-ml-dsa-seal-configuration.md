# Q7 — ML-DSA bundle seals cannot be configured

- **Tracking:** [czinda/hoike#30](https://github.com/czinda/hoike/issues/30)
- **Class:** not built (listed under "not qualified") · **Size:** M (1 week); +M for HSM-held seal keys
- **Decision needed:** scope only — whether PKCS#11 seal keys are in this piece of work
- **Verified at:** `d7dd932`

## What exists

- `SealKey` already has four variants: `EcdsaP256`, `MlDsa44`, `MlDsa65`,
  `MlDsa87` (`hoike-sign/src/seal.rs:35-40`), and the `ahu` verifier accepts
  all four (`ahu/src/seal.rs:358-424`).
- Every *loader* builds only `EcdsaP256`:
  `load_or_generate_seal_material` (`seal.rs:448-490`, called for config by
  `orchestrate::load_seal_materials`, `:907`, and by `hoike sign --seal-key`,
  `hoike-cli/src/main.rs:2008`), and `ahu apply --seal-key`
  (`ahu_commands.rs:443`).
- Config has `seal_key` and `seal_cert` paths only
  (`hoike-core/src/config.rs:312-321`) — no algorithm, **no PKCS#11 option**.
- An ML-DSA key loader exists and handles the RFC 9881 `seed` and `both`
  forms (`crypto/ml_dsa_key.rs`, `MlDsaSignerVariant` auto-detection).

So the gap is plumbing, not cryptography. Its consequence is real, though: a
deployment under `policy = "cnsa-2.0"` or a PQC-only mandate signs OCSP with
ML-DSA and still authenticates every bundle to every edge with ECDSA P-256.
The seal is the trust root of the edge tier; it is the *more* important of the
two signatures to migrate.

## Plan

**Task 1 — one seal-key loader with auto-detection.**
`seal::load_seal_key(path) -> Result<SealKey>`: detect by PKCS#8
`AlgorithmIdentifier` OID through the registry (the only place algorithm names
resolve) — P-256, ML-DSA-44/65/87; anything else is an error naming what is
supported. Use it in all three call sites. No new config key is needed for
file keys: the key file determines the algorithm, and `validate_seal_materials`
already checks that the certificate matches the key.

**Task 2 — policy.** Apply `[crypto] policy` to the seal key as it is applied
to the signing key (`check_signing`), in the signer preflight
([C18](C18-check-validates-file-signing-keys.md)). Under `cnsa-2.0` a P-256
seal key must be refused — today nothing checks it. This is a behaviour change
for anyone running a strict policy with a P-256 seal: release-note it, and
consider one release of warn-then-refuse.

**Task 3 — edge-side trust for ML-DSA seals.** Verify that both admission
paths work with ML-DSA seal certificates: exact pins (`seal_signer_pins`) and
the bounded direct-issued CA profile (`seal_trust_anchors`) — including an
ML-DSA seal certificate issued by an ML-DSA CA, and by a classical CA (the
mixed case during migration). `seal_authorizations` with ML-DSA signers. Add
tests for each; fix what the anchor path does not handle.

**Task 4 — migration path, tested.** An edge fleet moves from a P-256 seal to
an ML-DSA seal without an outage: pin both signer certificates → switch the
signer → remove the old pin. Write it in the runbook and exercise it in an
integration test (bundle N sealed P-256, N+1 sealed ML-DSA, both admitted in
order; old pin removed, a replay of N refused by epoch).

**Task 5 — `hoike check` and `ahu inspect`.** Show the seal algorithm and
signer certificate digest; warn when the OCSP signing algorithm is
post-quantum and the seal is not.

**Task 6 — CLI tests and interop.** `hoike sign --seal-key mldsa65.pem`,
`ahu apply --seal-key …`, and an OpenSSL 3.5 `cms -verify` of the detached
`SignedData` in the `pqc` job (confirm OpenSSL 3.5's CMS supports ML-DSA
signers per RFC 9882; if not, record it and verify with Bouncy Castle).
Golden vectors per level into the spec's vector set
(`ahu-format-spec.md` §8) — also needed by [B4](B4-prerelease-dependencies.md).

**Task 7 — seal keys on a token (scope decision).** There is no PKCS#11 seal
key of any algorithm today: the seal key is always a file on the signer. For
an HSM-backed deployment that is the weakest key in the system. Adding
`seal_key = { type = "pkcs11", … }` means routing CMS signing through the
`CryptoProvider`/`KeyHandle` layer instead of concrete key types — the same
refactor the OCSP path already had. Recommendation: **separate issue, next
after this one**; do not hold file-key ML-DSA seals for it. Testable on
SoftHSM2 (P-256) and Kryoptic (ML-DSA).

**Task 8 — docs.** README `:509-512`, `CLAUDE.md` ("every configured and CLI
seal-key loader reads P-256"), crypto inventory CRYPTO-010, the site's PQC and
Delivery Status pages, config reference.

## Out of scope

Seal algorithms beyond P-256 and ML-DSA (P-384, RSA): the `ahu` verifier knows
only those two families, and widening it adds dependencies to the permissively
licensed format crate. Record as a separate, undecided item.

## Exit criterion

A signer configured with an ML-DSA seal key produces bundles that an edge
admits by pin and by anchor; a `cnsa-2.0` policy refuses a P-256 seal; the
migration is documented and tested.
