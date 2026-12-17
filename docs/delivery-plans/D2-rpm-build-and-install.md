# D2 (remainder) — the RPM spec has never been built or installed

- **Tracking:** [czinda/hoike#15](https://github.com/czinda/hoike/issues/15)
- **Class:** open defect / operability · **Severity:** medium · **Size:** M (3–4 days)
- **Decision needed:** one small one — see "Offline builds"
- **Verified at:** `d7dd932`

> *Decided 2026-12-17 (owner).* **Support starts at RHEL 10.** RHEL 9 is not
> a supported platform. Every EL9 step below is dropped: build, install and
> test on EL10 only. That removes the two hardest unknowns — RHEL 9's
> AppStream Rust against the 1.88 floor, and AWS-LC on EL9 — and it means the
> RPM is no longer needed as "the one artifact that gives RHEL 9 PKCS#11": the
> released `-gnu` archive starts on EL10 (measured on AlmaLinux 10) and, being
> dynamically linked, can load a PKCS#11 module. Signing through a token is
> measured for that archive against SoftHSM2, not yet on an EL10 host — add
> that to the install test below.

## Problem

`deploy/rpm/hoike.spec` is reviewed text. No pipeline runs `rpmbuild`, `mock`
or `rpmlint` (`.github/workflows/ci.yml:487-565` checks the units and the
Prometheus rules only; `.gitlab-ci.yml:204` checks the rules only). The phase 2
exit criterion — "`rpm -i` yields a running edge on RHEL 9", now RHEL 10 — is unmet. Reading
the spec shows why it probably cannot be met as written:

| # | Issue | Where |
|---|---|---|
| 1 | `%pre` runs `%sysusers_create_compat %{SOURCE0}`, and `SOURCE0` is the source tarball, not the sysusers file | `hoike.spec:92` |
| 2 | `%build` is `cargo build --locked` with network access; mock and Koji build offline | `:61-65` |
| 3 | `BuildRequires: rust >= 1.89`; the repo pins 1.97 and `foca` needs 1.88. RHEL 10's AppStream Rust must be checked against that | `:23-30` |
| 4 | Features omit `embed-webui`, so the RPM has no web UI while every other artifact does | header |
| 5 | AWS-LC needs `cmake`, a C compiler and, on some targets, `clang`/`perl`; untested on EL10 | `:23-30` |

## Approach

1. **Build it once by hand** in a `quay.io/almalinux/almalinux:10` container
   (the host is on this project's network allowlist); record every failure.
   Fix the spec until `rpmbuild -ba` succeeds.
2. **Sysusers:** add the sysusers and tmpfiles files as `Source1`/`Source2` and
   reference those in `%pre`/`%post`.
3. **Offline builds** *(decision)*: either
   (a) ship a `hoike-%{version}-vendor.tar.xz` as `Source3` produced by
   `cargo vendor --locked` in the release job, with `%prep` writing
   `.cargo/config.toml` and `%build` using `--offline` — works in mock, Koji
   and COPR; or
   (b) declare the spec a network-build convenience and say so.
   Recommendation: (a). It is what a RHEL-family consumer expects and it is the
   only form that can go through COPR.
4. **Web UI:** either `BuildRequires: nodejs npm` and build it (needs the npm
   cache vendored too), or ship the prebuilt `webui/dist` in the vendor
   tarball. Recommendation: prebuilt dist in the vendor tarball, built by the
   same CI job that already runs `vite build`.
5. **Toolchain floor:** set `BuildRequires: rust >= 1.88` to the true floor and
   record which RHEL minor first satisfies it.
6. **CI job `rpm`** on both pipelines, in an AlmaLinux 10 container:
   `rpmlint` → `rpmbuild -ba` (or `mock`) → `dnf install` of the result in a
   fresh systemd-enabled container → `hoike init-state` → `systemctl start
   hoike-edge` with a test bundle → `hoike query` returns GOOD →
   `systemd-analyze security` on the *installed* unit → `dnf remove` leaves no
   files outside `/var/lib/hoike` and `/etc/hoike`.
7. **Upgrade path:** build 0.3.1 and a bumped version, `dnf upgrade`, assert the
   service is restarted per the `%postun` policy the spec chooses and that
   `/etc/hoike/hoike.toml` is preserved (`%config(noreplace)`).
8. **Publish:** attach `.rpm` and `.src.rpm` to the GitHub release from the tag
   job. A COPR project is optional and is the owner's call (it needs an
   account).
9. **SELinux:** verify the units run under the default targeted policy on
   enforcing (`ausearch -m avc` empty after the smoke test). Writing a policy
   module is out of scope; record the result.

## Interaction with C14/C15

Before the RHEL 10 decision the RPM was the one artifact that could give
RHEL 9 a native binary with PKCS#11. With RHEL 9 out of scope that reason is
gone: the `-gnu` archive starts on EL10 and can load a PKCS#11 module. The RPM
is now the packaged, managed form of the same binary — units, users, paths and
upgrades — and README "Which release artifact" should say so once it is real.

## Exit criterion

A CI job builds the RPM on EL10, installs it in a clean container,
starts `hoike-edge.service` and gets a GOOD answer; the spec's `%changelog` no
longer says "Not yet built or installed".
