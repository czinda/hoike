# R1 — 0.3.1 is merged and not tagged

- **Tracking:** [czinda/hoike#35](https://github.com/czinda/hoike/issues/35)
- **Class:** release · **Size:** S (the mechanics) — **the tag itself is the owner's call**
- **Decision needed:** **yes — what goes into 0.3.1 beyond what is merged**
- **Verified at:** `d7dd932`

## State

`main` carries 0.3.1: the crypto provider layer (RSA, P-384, P-521 on file
keys and PKCS#11), `[crypto]` policy, the PKCS#11 probe in `hoike check`, the
ML-DSA key-encoding fix, licence texts in the archives and image (C16), and
the glibc-floor gate (C14). None of it is in a published artifact: the latest
release is `v0.3.0`.

Two things are worth deciding before tagging, because 0.3.1 *introduces* them:

- **[C18](C18-check-validates-file-signing-keys.md)** — `hoike check` passes a
  file key that the new `[crypto]` policy forbids, and the node then exits at
  its first pass. The policy is a 0.3.1 feature; shipping it with a check that
  cannot see violations means the first release of the feature carries a known
  sharp edge. It is 2–3 days of work.
- **[C17](C17-server-mode-validation.md)** — not new, but a small fix with a
  compatibility note; a patch release is a fine place for it.

**Recommendation:** land C18 and C17 (and the equally small
[C11](C11-key-rotation-check-interval.md) and
[C12](C12-serial-padding-duplicate-entry.md)), then tag. If the release should
not wait, tag now with C18 in the release notes' known issues — it is already
written up in the runbook.

## Checklist

1. Decide scope (above); merge the chosen fixes.
2. `CHANGELOG.md`: the `0.3.1` section is dated 2026-12-17 already — correct
   the date to the tag date, add the fixes chosen in step 1, and confirm the
   known-issues list matches what is actually still open.
3. Versions: workspace `Cargo.toml`, `deploy/rpm/hoike.spec`
   (`crate_version`), compose image tags, README install snippets. The `check`
   job already fails a tag that does not match the crate versions.
4. Pre-tag verification on the release commit: full default and feature test
   suites; `cargo audit`, `cargo deny`; `THIRD-PARTY-LICENSES.md --check`;
   glibc-floor check; container smoke; enclave smoke; `sql-mirrors`; `pqc`.
5. Tag `v0.3.1` (signed) — **owner action**.
6. Post-publish verification, as was done for 0.3.0 (that is how C14–C16 were
   found): download each of the four archives and the image; checksums; run
   `hoike --version`, `hoike check`, a sign → serve → query loop from each;
   confirm licence files are present; confirm the `-gnu` archives start on the
   documented floor and fail cleanly below it; PKCS#11 signing from the glibc
   archive and the image.
7. Site (`czinda/hoike-dev`): bump `HOIKE_REF`; change "merged, not yet
   tagged" to released on Delivery Status and Release Notes; move C14 and C16
   from "fixed for the next release" to delivered.
8. Announce; close this issue.

## Exit criterion

`v0.3.1` is published with verified artifacts, and no page says "not yet
tagged".
