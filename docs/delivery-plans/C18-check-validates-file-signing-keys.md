# C18 — `hoike check` does not load file signing keys or apply `[crypto]` policy to them

- **Tracking:** [czinda/hoike#14](https://github.com/czinda/hoike/issues/14)
- **Class:** open defect (introduced with `[crypto]` policy in 0.3.1) · **Severity:** medium-high (a combined node stops serving) · **Size:** M (2–3 days)
- **Decision needed:** none
- **Verified at:** `d7dd932`

## Problem

`run_check` (`crates/hoike-cli/src/main.rs:1394-1479`) validates transport,
shows the responder certificate, probes PKCS#11 keys (`check_pkcs11_keys`,
`:1486`, via `orchestrate::probe_pkcs11_signing_key`) and checks bundles. It
never touches `SigningKeyConfig::File`, `policy_from_config`, `certid_compat`,
the seal key, or live-signing material. Three failures therefore pass the check
and kill the process at its first pass (`main.rs:313`, `Initial signer pass
failed`):

1. a file key the `[crypto]` policy forbids (P-384 under `cnsa-2.0`);
2. a file key whose type does not match `sig_alg` (`key/algorithm mismatch`,
   `crypto/mod.rs:82`);
3. `allow_sha1_certid = false` with `certid_compat = "dual"`
   (`orchestrate.rs:419-429`) — this one is not caught for PKCS#11 keys either,
   because the probe does not check CertID policy.

Because the initial pass failing is `exit(1)`, a combined node with a valid
bundle on disk stops answering OCSP.

## Approach

**1. One preflight function, used by everything.** Add to
`crates/hoike-sign/src/orchestrate.rs`:

```rust
pub struct SignerPreflightReport { pub algorithm: String, pub key_source: String,
    pub policy: String, pub certid: String, pub live: bool, pub notes: Vec<String> }

pub fn preflight_signer_material(ca: &CaConfig, crypto: &CryptoConfig, now: u64)
    -> Result<SignerPreflightReport, String>
```

It performs, with no source snapshot, no state-store access and no bundle
write (which is why `sign_ca_scope` itself cannot be reused — it snapshots the
source and opens the state store first, `:347-363`):

- `policy_from_config` → `signing_algorithm(sig_alg)` → `check_signing_kind`;
- `CertIdCompat::parse` and `check_certid_digest(Sha1)` unless `Sha256Only`;
- key load: file → `crypto::software_file_signer(path, sig_alg, &policy)`
  (loads, checks mismatch, applies curve/size policy via `ProviderSigner::new`,
  signs nothing); PKCS#11 → the existing probe; demo → no-op note;
- responder certificate: loads, is inside its validity window, and certifies
  the loaded public key (the comparison done at `orchestrate.rs:651`);
- seal: `load_seal_materials` and `ensure_distinct_from_seal_key`;
- when `nonce_policy = "live"`: `live::load_live_material_with_policy`.

**2. Call it from three places.**

- `sign_ca_scope`: replace the inline checks at `:412-447` with the call, moved
  *before* the snapshot, so the signing pass and the check cannot drift.
- `run_check`: a new "Signing material" section per CA, one line per check,
  `FAIL` exits 1. Print the policy name even on success, so the output says
  what was evaluated.
- `run_server` startup preflight (`main.rs:270-294`): run it before the first
  pass, so the failure is reported as a preflight error for the named CA.

**3. Do not take serving down with signing (combined mode).** Separate concern,
same finding. After the preflight passes, a failure of the *initial pass* on a
combined node should log at error level, set a metric
(`hoike_signer_generation_failures_total` or the existing signer-latency
family's failure label) and keep serving the bundle on disk; the loop retries
at `batch_interval`. A pure signer still exits — it has nothing else to do.
This is a behaviour change: put it behind review, and state it in the
changelog. If rejected, the preflight alone still closes the finding as written.

**4. Make the existing preflight use the configured policy.**
`prepare_signer_material` → `load_live_signer` (`main.rs:645`, `:940`) checks
live-signing material with `LiveSignerState::from_config`, which substitutes
the compatibility policy (`hoike-server/src/state.rs:186`). The signer that
actually serves is loaded with the configured policy (`main.rs:368`), so this
is not a bypass — but the preflight is weaker than what it guards, and passes
material the real load then refuses. Route it through
`from_config_with_crypto(ca, &config.crypto)`, or replace it with the new
preflight.

## Tests

Table-driven, in `crates/hoike-sign/tests/` and a CLI test:

| Case | Expect |
|---|---|
| P-384 file key, `policy = "cnsa-2.0"` | preflight error naming the policy and the algorithm; `hoike check` exit 1 |
| P-256 key, `sig_alg = "rsa-pss-sha256"` | `key/algorithm mismatch`; exit 1 |
| `allow_sha1_certid = false`, `certid_compat = "dual"`, file key | exit 1 |
| same, PKCS#11 key (SoftHSM2 test) | exit 1 |
| responder cert that does not certify the key | exit 1 |
| seal key equal to the signing key | exit 1 |
| valid configuration | exit 0, prints policy and algorithm |
| edge mode | section absent; no key file opened |
| combined node, source unavailable at start, valid bundle on disk | keeps serving (if step 3 is accepted) |

Assert with a spy source that the preflight never calls `snapshot()`.

## Documentation

Rewrite the table at `docs/operations.md:702-716` (the "File | Exits 0 and says
nothing" row) and delete "the restart is the test" (`:713`, `:834`). Site:
runbook §11 and the Delivery Status row.

## Exit criterion

Every configuration error that makes the first signing pass fail for reasons
knowable without the revocation source makes `hoike check` exit non-zero with
the same message.
