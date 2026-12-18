# Q6 — PQC interoperability beyond OpenSSL and Kryoptic

- **Tracking:** [czinda/hoike#29](https://github.com/czinda/hoike/issues/29)
- **Class:** not qualified · **Phase:** 3 · **Gap:** G3 · **Size:** M, mostly lab time
- **Decision needed:** none to start; access to an RHCS 11 instance is the constraint
- **Verified at:** `d7dd932`

## Progress (2026-12-18)

Done: the Bouncy Castle, Go and Python part of Task 1, the pure-ML-DSA /
empty-context / absent-parameters checks of Task 7, and Task 8's table
([`docs/qualification/pqc-verifiers.md`](../qualification/pqc-verifiers.md)).
No defect found. Open: GnuTLS (Task 1), NSS (Task 2), a Dogtag ML-DSA CA
(Task 3), RHCS 11 (Task 4), the cert-revocation-lab evidence (Task 5), a
vendor HSM (Task 6), an ML-DSA client over HTTP, and GET size limits.

## What exists

The `pqc` CI job (Debian 13, OpenSSL 3.5, Kryoptic 1.5.5 built from a
checksum-pinned crate) proves: OpenSSL verifies every ML-DSA-44/65/87 response
hoike signs (batch and live nonce); hoike authenticates ML-DSA CRLs OpenSSL
issued and rejects an altered one; hoike signs through `CKM_ML_DSA` on a
PKCS#11 token (`tests/crypto_agility.rs:538`, `:817`;
`tests/pkcs11_kryoptic.rs:164`). The first run found a real defect (RFC 9881
`both` key encoding), fixed in 0.3.2
([R1](R-next-release.md)).

Not established:

1. **Dogtag / RHCS 11** — ML-DSA CA certificates and CRLs produced by the CA
   hoike is built to sit beside. The design calls this "the most compelling
   thing you could show" (`hoike-design.md:335`).
2. **NSS clients** verifying an ML-DSA OCSP response.
3. **Any other verifier**: Bouncy Castle (Java), Go, GnuTLS, wolfSSL.
4. **A vendor HSM with ML-DSA** (mechanism identifiers and parameter handling
   beyond Kryoptic's).
5. Hybrid/composite signatures and SLH-DSA — out of scope, but say so.

Part of this lives in the separate cert-revocation-lab repository and is in
none of this repository's gates.

## Plan

**Task 1 — more verifiers in the `pqc` job (cheap, no lab).** Add to
`tests/crypto_agility.rs` or the interop harness
([Q5](Q-client-interop-matrix.md)): Bouncy Castle (current release, ML-DSA via
its PQC provider) verifying responses and producing certificates and CRLs for
hoike to consume; Go, if and when the standard library or `x/crypto` exposes
ML-DSA verification for X.509; GnuTLS/`ocsptool` with liboqs or native ML-DSA
when the distribution build has it. Each as skip-with-note /
`HOIKE_REQUIRE_*`-fails, per the repository pattern. Record the version at
which each verifier first works.

**Task 2 — NSS.** Determine the first NSS release with ML-DSA signature
verification in certificate and OCSP paths, build or install it in the job,
and run `vfychain`/`ocspclnt` against an ML-DSA-signed response. If NSS cannot
do it yet, record the version checked and re-test on a schedule (the monthly
cron already exists in the workflow).

**Task 3 — Dogtag with ML-DSA.** In the 389 DS/Dogtag lab
([Q1](Q-389ds-live-qualification.md)): stand up a CA with an ML-DSA signing
key using the upstream `dogtagpki` build that supports it (determine the first
PKI version; Kryoptic or the NSS softoken as its token), then:

- hoike consumes that CA's ML-DSA-signed CRL (`type = "crl"`);
- hoike reads its issuance records over LDAP and signs with a delegated
  ML-DSA responder certificate **issued by that CA**;
- the CA's own tools and NSS clients verify hoike's responses;
- a dual-algorithm bundle with `PreferredSignatureAlgorithms` negotiation
  (RFC 6960 §4.4.7.1) is exercised by a client that sends the extension.

Upstream Dogtag is the stand-in for RHCS 11; say so plainly in the record.

**Task 4 — RHCS 11 proper.** Needs a Red Hat subscription and an instance.
Repeat Task 3 on the product. This is a partner/vendor-lab task; track it,
do not block the rest on it.

**Task 5 — bring the cert-revocation-lab evidence into view.** Either move
the relevant checks into this repository's `pqc` job, or have the lab publish
a dated, versioned result that this repository's documentation links to. Today
the site cites a lab that no gate here can see.

**Task 6 — vendor HSM ML-DSA.** Folded into [Q3](Q-hardware-hsm.md): when
hardware access exists, run the generic PKCS#11 suite with ML-DSA keys and
record the mechanism identifiers and firmware.

**Task 7 — encoding corner cases found so far.** Add regression vectors for
what interop has already taught: RFC 9881 `seed`/`both`/`expandedKey` private
key forms, ML-DSA `AlgorithmIdentifier` with absent parameters, context-string
handling (pure vs pre-hash ML-DSA — confirm every peer uses pure ML-DSA with
an empty context for X.509), and signature sizes at each level in a
size-limited GET.

**Task 8 — record.** Extend `docs/crypto-inventory-2026-12-16.md` and the
site's PQC page with a verifier × algorithm table, each cell dated and
versioned.

Related, tracked separately: [ML-DSA bundle seals](Q-ml-dsa-seal-configuration.md).

## Exit criterion

A published table showing, per ML-DSA level, which independent implementations
verify hoike's responses and which CA's artefacts hoike consumes — including
an ML-DSA Dogtag CA — with versions and dates; the RHCS 11 run either done or
tracked with a named owner.
