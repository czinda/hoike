# Q10 — hoike holds no certification or validation

- **Tracking:** [czinda/hoike#33](https://github.com/czinda/hoike/issues/33)
- **Class:** not qualified · **Size:** engineering M–L; the certifications themselves are funded programmes
- **Decision needed:** **yes — which, if any, the project intends to pursue, and who sponsors it**
- **Verified at:** `d7dd932`

## What exists

Engineering self-assessments: three security-target drafts in
`docs/security-target/` (App PP v1.4, PP for CAs v2.1, TLS functional package
v1.1), `docs/niap-ppca-gap-matrix.md`, and `docs/crypto-inventory-2026-12-16.md`.
`FipsStatus` is always `NotValidated` (`crypto/provider.rs:12`,
`providers/software.rs:291`, `providers/pkcs11.rs:884`). No STIG document
exists in the repository; the site has a STIG page.

This item is different from the others: no amount of engineering closes it.
A certification is issued by a lab and a scheme, to a named sponsor, against a
specific version, for money and time (months to more than a year). What
engineering can do is make hoike **certifiable** and make the documentation
say exactly what is and is not claimed.

## Part 1 — wording (do now, S)

Audit every page of the site and every document in the repository for
language a reader could take as a compliance claim ("NIAP", "FIPS",
"validated", "compliant", "certified", "STIG"). Each must read as one of:
*self-assessed against X, not evaluated*; *designed to operate with a
validated module, not itself validated*; or be removed. Add a single canonical
"Compliance status" statement and link to it everywhere. Add a CI grep that
fails on unqualified uses of those words outside that page.

## Part 2 — FIPS 140-3: make a validated-module deployment possible (M–L)

hoike will not be validated itself; the realistic claim is "*uses* a validated
module for all cryptography in the approved mode". Two routes, not exclusive:

**2a. HSM-only signing.** With PKCS#11 keys every private-key operation is on
the token. What remains in software: verification (CRLs, seals, OCSP
responses), hashing (CertIDs, entry keys, ETags), TLS, gossip Ed25519, and
bcrypt for admin passwords. Inventory each against the approved list; the
crypto inventory document is the start.

**2b. AWS-LC FIPS.** `aws-lc-rs` has a `fips` feature that links the
FIPS-validated AWS-LC module. Tasks: a `fips` cargo feature for the workspace;
route **all** software cryptography through it — today P-256 signing uses the
RustCrypto `p256` crate and ML-DSA uses `ml-dsa`, neither of which is
validated; the `CryptoProvider` layer exists to make this swap possible — and
`rustls` with its FIPS provider. Then:

- a `[crypto] fips = "required"` mode that refuses, at startup and in
  `hoike check`, any algorithm, key source or code path outside the module
  (ML-DSA in software, Ed25519 gossip signing unless covered, bcrypt, the demo
  keys), and makes `FipsStatus` report from the module's own indicator rather
  than a constant;
- a build recipe pinned to the *certificate's* module version and operating
  environment, since a validation is only meaningful on a tested
  configuration;
- an honest table: which algorithms are approved in that module today
  (ML-DSA availability in a validated AWS-LC must be checked, not assumed).

**Decision inside this part:** RHEL customers will ask for the *RHEL* module
(OpenSSL in FIPS mode), not AWS-LC. `deny.toml` bans OpenSSL by policy and the
design has no OpenSSL provider. Either accept AWS-LC-FIPS as the answer, or
plan an OpenSSL-backed `CryptoProvider` as a separate, larger item.

## Part 3 — NIAP / Common Criteria (programme, not a task)

1. Choose the claim. The PP for Certification Authorities is the wrong shape
   for a keyless OCSP edge; the App PP plus the TLS package is the plausible
   one. Record the reasoning — the drafts already exist for all three.
2. Turn the gap matrix's "Partial / Gap" rows into issues. Several are items
   already tracked here: SQL TLS ([Q2](Q-sql-mirror-tls.md)), gossip channel
   encryption and SWIM authentication, LDAP cleartext default.
3. Get a lab's informal read of the security target before spending more on
   it. This needs a sponsor.
4. Evidence the evaluation would need and the project does not yet produce:
   a functional specification mapped to SFRs, test evidence per SFR, a
   vulnerability analysis, and a flaw-remediation procedure (`SECURITY.md`
   exists; check it against ALC_FLR).

## Part 4 — STIG-style hardening guide (M)

There is no STIG for hoike and there will not be one without DISA. What can be
shipped is a hardening guide and a checkable baseline:

- a guide mapping relevant SRG controls (Application Security and Development,
  Web Server) to hoike settings and to the shipped systemd units' sandboxing;
- an automated check — extend `hoike check --profile hardened` to fail on
  cleartext LDAP, permissive gossip auth, unauthenticated bundles, missing
  admin TLS, a `compatibility` crypto policy, world-readable key files;
- optionally an OpenSCAP/Ansible content stub for the RPM install
  ([D2](D2-rpm-build-and-install.md)).

Publish it under that name — "hardening guide" — not "STIG".

## Part 5 — supply-chain evidence that evaluations and procurement ask for (M)

SBOM (CycloneDX) per release artifact; signed releases and image (cosign /
Sigstore) with provenance attestations (SLSA); reproducible-build check for
the release binaries; the third-party licence file already exists. None is a
certification, all are asked for alongside one.

## Exit criterion

Wording: no document implies a certification hoike does not hold, enforced in
CI. Engineering: a documented, tested configuration in which every
cryptographic operation runs in a validated module, with the algorithm
exceptions listed. Programme: a recorded decision on NIAP and FIPS sponsorship
— including "not pursuing" — so the site can say which.
