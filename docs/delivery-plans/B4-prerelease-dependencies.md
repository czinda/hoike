# B4 — pre-release dependencies on trust paths

- **Tracking:** [czinda/hoike#16](https://github.com/czinda/hoike/issues/16)
- **Class:** open defect / supply chain · **Severity:** low today, structural · **Size:** S now, S again when upstream ships
- **Decision needed:** **yes — open decision 5** (accept a release-candidate `cms` on the seal path, or wait)
- **Verified at:** `d7dd932`

## State

**`cms`.** Every manifest asks for `"0.3.0-pre.2"` (`Cargo.toml:44`,
`crates/ahu/Cargo.toml:21`, `crates/hoike-sign/Cargo.toml:54`); `Cargo.lock`
resolves `0.3.0-rc.2`. It is the only pre-release crate in the lockfile. It
builds and verifies the CMS `SignedData` seal that authenticates every bundle,
in the crate (`ahu`) other implementers are meant to depend on.

**PatternFly.** `webui/package.json:13-14` declares
`^6.3.0-prerelease.17` for `react-core` and `react-table`;
`package-lock.json` resolves the stable `6.6.1`. So the *shipped* UI is already
on stable code and only the declared range is pre-release. The Delivery Status
page's "PatternFly is a prerelease" is out of date in substance.

## The decision

| Option | Consequence |
|---|---|
| **A. Accept `cms` rc.2, pinned exactly** *(recommended)* | Ship now. `=0.3.0-rc.2` in the manifests so a `cargo update` cannot move the seal path to a different pre-release; a tripwire test fails when a stable `0.3.0` exists. |
| B. Wait for upstream stable | No release with a seal until RustCrypto ships; the date is not ours. |
| C. Replace `cms` with a hand-rolled `SignedData` encoder/decoder on `der` 0.8 | Removes the dependency; adds a few hundred lines of security-critical ASN.1 to own and review. Only worth it if B drags on for more than a release or two. |
| D. Downgrade to `cms` 0.2 (stable, `der` 0.7) | Would put `der` 0.7 into `ahu`, which the format crate deliberately avoids. Rejected. |

The pre-release is not a known-defect risk: the seal profile hoike uses is
narrow (one signer, detached content, P-256 or ML-DSA), and `ahu`'s verifier
re-encodes nothing — it checks the signature over bytes it received. The real
exposure is API churn and wire-encoding changes between rc and stable.

## Work

1. **PatternFly (do now, no decision):** change both ranges to `^6.6.1`,
   `npm install`, confirm the lockfile is unchanged apart from the root block,
   `npm run build`.
2. **Pin `cms`:** `=0.3.0-rc.2` in all three manifests (or via
   `workspace = true` so there is one line to change — today no crate uses the
   workspace entry).
3. **Wire-stability guard:** add golden-vector tests in `crates/ahu/tests/`:
   seals produced by 0.3.0 and 0.3.1 release binaries (P-256, and ML-DSA from
   the library API) must verify, and a seal produced at HEAD must be
   byte-stable for fixed inputs where the algorithm is deterministic. Any
   future `cms` bump must pass these before merging.
4. **Tripwire:** a scheduled (weekly) CI job running `cargo update -p cms
   --dry-run` / a crates.io index query that opens an issue or fails loudly
   when a non-pre-release `cms >= 0.3.0` is published. (`index.crates.io` would
   need adding to the CI allowlist if the runner is restricted.)
5. **Policy:** document in `deny.toml` comments and `CONTRIBUTING.md` that
   pre-release crates need an exact pin and a named reason; add a small script
   to the Security Audit job that fails on any `-pre|-rc|-alpha|-beta` version
   in `Cargo.lock` not on an allowlist (allowlist: `cms`).
6. **Stale references:** `CLAUDE.md`/`AGENTS.md:53`,
   `docs/crypto-inventory-2026-12-16.md:18` and
   `docs/security-target/hoike-st-app-pp-v1.4.md:154` say `pre.2`; the lock
   says `rc.2`.
7. **When stable ships:** bump, run the golden vectors, drop the allowlist
   entry and the tripwire, close.

## Exit criterion

Now: no pre-release *range* anywhere; `cms` pinned exactly; golden vectors and
the allowlist gate in CI; the decision recorded in the gap analysis. Later: no
pre-release crate in `Cargo.lock`.
