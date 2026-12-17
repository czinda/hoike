# Q3 — no hardware HSM has ever been used

- **Tracking:** [czinda/hoike#26](https://github.com/czinda/hoike/issues/26)
- **Class:** not qualified · **Phase:** 3 · **Gap:** G2 · **Size:** M of engineering + calendar time for access
- **Decision needed:** **yes, a resourcing one** — which device(s), and who provides access
- **Verified at:** `d7dd932`

## What exists

PKCS#11 signing goes through one provider (`crypto/providers/pkcs11.rs`:
mechanism discovery `:279-323`, combined-then-raw mechanism choice `:424`,
session pool, one retry on a lost session `:499-539`, public key bound by an
on-token self-test). It is exercised against two **software** tokens:
SoftHSM2 (`tests/pkcs11_softhsm.rs`, nine classical algorithms, in the `test`
job) and Kryoptic (`tests/pkcs11_kryoptic.rs`, ML-DSA-44/65/87 plus classical,
in the `pqc` job). The config doc comment names Thales Luna, Entrust nShield,
Utimaco and FutureX (`hoike-core/src/config.rs:434-453`) — none has been
touched. GitLab's pipeline runs neither token (no SoftHSM install, no
`HOIKE_REQUIRE_*`).

What software tokens cannot show: real mechanism lists and their quirks
(`CKM_ECDSA` only, no combined-hash mechanisms; PSS parameter handling),
login and session limits, `CKA_ALWAYS_AUTHENTICATE` / per-operation
authentication, HA groups and failover, behaviour on network loss to a network
HSM, FIPS-mode restrictions (key sizes, mechanisms refused), real signing
throughput and latency, and vendor ML-DSA mechanism identifiers.

## Plan

**Task 1 — make the suite token-agnostic (no hardware needed; do first).**
Add `crates/hoike-sign/tests/pkcs11_generic.rs`, driven entirely by
environment: `HOIKE_TEST_PKCS11_MODULE`, `_TOKEN_LABEL` or `_SLOT`,
`_PIN_ENV`, `_KEYS` (a list of `label:id:sig_alg` for **pre-provisioned**
keys, because vendor HSMs often forbid `pkcs11-tool` keygen and need their own
tooling), `HOIKE_REQUIRE_PKCS11_GENERIC`. It reuses `tests/pkcs11_support/`
(`Token.module` is already a string) and runs, per key: discovery, the startup
probe, batch signing verified by hoike and OpenSSL, live nonce signing, policy
enforcement, wrong-PIN handling, session-pool exhaustion and recovery
(`close_idle_sessions`), and a concurrency soak. Prove the harness by pointing
it at SoftHSM2 and Kryoptic in CI. Also give `softhsm_module()` an env
override (it is a hardcoded path list today, `pkcs11_softhsm.rs:39`).

**Task 2 — a qualification tool for operators.** `hoike hsm-qualify --config
…` (or a documented `cargo test` invocation packaged in the release): runs the
same checks against the operator's own HSM and prints a report they can send
back. This is how a small project gets vendor coverage it cannot buy — design
the report so it contains no secrets and no key material identifiers beyond
labels.

**Task 3 — get access to hardware.** In rough order of cost:

| Option | Notes |
|---|---|
| YubiHSM 2 or Nitrokey HSM 2 (~€100–700) | Real hardware, real PKCS#11 quirks (limited mechanisms, session limits). Cheapest way to stop saying "software only". Not a network HSM. |
| Vendor cloud HSM / simulator | AWS CloudHSM (hourly; `*.amazonaws.com` is reachable), Thales Luna Cloud HSM (DPoD) trial, Entrust nShield as-a-service, Utimaco simulator. Network HSM behaviour, HA, FIPS mode. |
| A partner's lab | A Luna or nShield in an RHCS environment — also what the [PQC](Q-pqc-interop.md) work needs. |

**Task 4 — run and record.** Per device, `docs/qualification/hsm-<vendor>.md`:
model, firmware, FIPS mode on/off, client library version, mechanisms
advertised, the generic suite's results, signatures per second at pool sizes
1/4/16, behaviour on cable pull or service restart mid-pass (does the one-shot
recovery suffice?), login-expiry behaviour over a 24-hour soak, and HA-group
failover.

**Task 5 — fix what it finds.** Expected classes: mechanism fallbacks,
`CKR_*` codes that should trigger session recovery and do not, per-operation
login. Each gets an issue and a SoftHSM/Kryoptic-reproducible test where
possible.

**Task 6 — keep it honest afterwards.** A supported-devices table in the
README with three states — *tested by the project (date, firmware)*,
*reported working by an operator*, *untested* — instead of the current vendor
list in a doc comment. No CI gate can include hardware; say that, and re-run
on each release that touches the provider.

**Task 7 — GitLab parity.** Install SoftHSM2 and set `HOIKE_REQUIRE_SOFTHSM`
in `.gitlab-ci.yml` `cargo-test`, so the secondary pipeline stops silently
skipping every PKCS#11 test.

## Exit criterion

At least one hardware device has a recorded run of the generic suite, the
suite ships so an operator can run it on theirs, and the README lists devices
by evidence rather than by name.
