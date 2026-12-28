# R1 — the next release: fixes on `main` that are in no published artifact

- **Tracking:** [czinda/hoike#35](https://github.com/czinda/hoike/issues/35)
- **Class:** release · **Size:** S (the mechanics) — **the tag itself is the owner's call**
- **Decision needed:** **yes — what the next release carries, and its number**
- **Verified at:** `d7dd932`

> *Corrected 2026-12-17.* This plan was first written as "0.3.1 is merged and
> not tagged", from a stale copy of the Delivery Status page. `v0.3.1` was
> tagged on `70ce45b` on 2026-12-17. What follows is about the release after
> it.

> *Updated 2026-12-17 (later).* The owner chose **0.3.2 now**, with what is
> on `main`: the ML-DSA key-loading fix and, merged since this plan was
> written, ML-DSA and RSA seal keys with `[crypto]` policy applied to the seal
> key. C11, C12, C17 and C18 are **not** in 0.3.2; they are listed in its
> changelog as known issues carried forward and wait for the next release.
> Checklist steps 2 to 4 are done in the release pull request. Steps 5 to 8 —
> the tag, post-publish verification, the site and closing the issue — remain.

> *Updated 2026-12-28.* `v0.3.2` was tagged on 2026-12-17 and published. The
> next release is **0.4.0**, with what is on `main` at `619d91a`: the four
> carried-forward defects (C11, C12, C17, C18), the serving-path fixes, and
> the signer standby and lease, delta generations, pull-on-announce, CRL
> sources by URL and from a directory, health probes and the chained audit
> file. The owner chose a minor number over 0.3.3 because several of those
> are features and four changes can stop a configuration that ran on 0.3.2;
> the changelog and runbook §9 name each one. Checklist steps 2 to 4 are done
> in the release pull request. Steps 5 to 8 remain, and the text below is
> the plan as written for 0.3.2.

> *Updated 2026-12-28 (later).* The owner took the request-path work
> ([czinda/hoike#89](https://github.com/czinda/hoike/pull/89)) into 0.4.0 as
> well: less work for each request answered from a bundle, and a metric
> label that no longer takes its value from requests. 0.4.0 is therefore
> `main` with that pull request merged, not `619d91a` alone; its changelog
> entries are in the 0.4.0 section and the test counts there are for the
> merged tree. Step 4 has to hold for that merge commit, which is the
> release commit; the CI run on `main` after the merge covers it.

## State

`v0.3.1` is published. `main` is five commits past the tag (`70ce45b..d7dd932`)
and the workspace version is still `0.3.1`. One of those commits is a fix
users of the release need:

- **ML-DSA key files in OpenSSL's default encoding do not load in 0.3.0 or
  0.3.1.** `openssl genpkey -algorithm ML-DSA-65` writes the RFC 9881 `both`
  form; the released binaries read only the bare `seed` form. Fixed on `main`
  (`ba67bd2`). The Delivery Status page lists it as an open defect for exactly
  this reason: fixed, not released.

The rest are tests and CI (the live PostgreSQL/MariaDB mirror tests, the
OpenSSL and Kryoptic ML-DSA interop job) — no change to shipped behaviour, but
they are the evidence behind claims the site already makes about `main`.

Four small defects are open against the released 0.3.1 and are natural
passengers:

| Defect | Why it belongs in the next patch release |
|---|---|
| [C18](C18-check-validates-file-signing-keys.md) | 0.3.1 introduced `[crypto]` policy; `hoike check` cannot see a file key that violates it, and the node exits at its first pass. |
| [C17](C17-server-mode-validation.md) | A mistyped `server.mode` silently disables signing. Small fix; needs a compatibility note. |
| [C12](C12-serial-padding-duplicate-entry.md) | An invalid bundle is detected after the air gap instead of before. |
| [C11](C11-key-rotation-check-interval.md) | A setting that does nothing. |

**Recommendation:** land those four (about a week together), then cut
**0.3.2**. If the ML-DSA fix should not wait a week, cut 0.3.2 now with it
alone and take the four in 0.3.3. C17 changes what a previously accepted
config does (a typo becomes a startup error), which is acceptable in a patch
release only with a clear changelog entry — if that is uncomfortable, it is
the one to hold for 0.4.0.

## Checklist

1. Decide scope and number (above); merge the chosen fixes.
2. Bump the workspace version, `deploy/rpm/hoike.spec` (`crate_version`),
   compose image tags and README install snippets. The `check` job fails a tag
   that does not match the crate versions.
3. `CHANGELOG.md`: a new section. The ML-DSA key-loading fix must be listed
   under the new version, not under 0.3.1 — check where it is recorded today
   and move it if it sits in the 0.3.1 section, since the 0.3.1 binaries do
   not contain it.
4. Pre-tag verification on the release commit: default and feature test
   suites; `cargo audit`, `cargo deny`; `THIRD-PARTY-LICENSES.md --check`;
   glibc-floor check; container smoke; enclave smoke; `sql-mirrors`; `pqc`.
5. Tag (signed) — **owner action**.
6. Post-publish verification, as for 0.3.0 and 0.3.1 (that is how C14–C16 and
   the ML-DSA key defect were found): download each of the four archives and
   the image; checksums; `hoike --version`; `hoike check`; a sign → serve →
   query loop from each; licence files present; the `-gnu` archives start on
   the documented glibc floor and fail cleanly below it; PKCS#11 signing from
   the glibc archive and the image; **and load an OpenSSL-generated ML-DSA key
   with the released binary**.
7. Site (`czinda/hoike-dev`): bump `HOIKE_REF`; move the ML-DSA key row and
   whichever of C11/C12/C17/C18 shipped out of "Open defects"; update Release
   Notes and the "On `main` since 0.3.1" wording on Delivery Status.
8. Close this issue.

## Exit criterion

A published release contains the ML-DSA key-loading fix, verified by loading
an OpenSSL-written key with the released binary, and no page describes a fix
as "on `main`, not yet in a release".
