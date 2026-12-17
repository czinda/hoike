# C12 — a revoked serial repeated in `--good-serials` with different padding yields a duplicate entry key

- **Tracking:** [czinda/hoike#12](https://github.com/czinda/hoike/issues/12)
- **Class:** open defect · **Severity:** medium (safe failure, wrong side of the air gap) · **Size:** S
- **Decision needed:** none
- **Verified at:** `d7dd932`

## Problem

`hoike sign` merges the CRL and the `--good-serials` list in a map keyed by the
serial's raw bytes (`crates/hoike-cli/src/main.rs:1960-1985`,
`snapshot.entries.entry(serial).or_insert(Good)`; the map is
`BTreeMap<Vec<u8>, CertificateStatus>` in `crates/hoike-sign/src/source.rs:7,20`).

- The good list is `hex::decode`d verbatim — no stripping of leading zeros.
- The CRL side stores `rc.serial_number.as_bytes()` (`crates/hoike-sign/src/crl.rs:176`),
  i.e. DER content bytes, which keep the `0x00` sign pad when the high bit is set.

So `00 80` (CRL) and `80` (good list), or `0A` and `000A`, are two map keys that
both become the same DER `INTEGER` in `prepare_entries`
(`crates/hoike-sign/src/generate.rs:533`). The bundle gets two entries with one
CertID. Nothing on the producer side notices: `ahu::bundle::build`
(`crates/ahu/src/bundle.rs:257`) sorts and never validates. The reader rejects
it (`ahu/src/index.rs:96`, `duplicate entry key at index N`), which for an
enclave means after the transfer.

The orchestrated signer path is not exposed to this merge: it takes one
snapshot from one source, and mirror serials are stored canonical
(`mirror/mod.rs:16`).

## Approach — two layers

**Layer 1: canonical serial at every ingress.**

1. Add `pub fn canonical_serial(bytes: &[u8]) -> SerialBytes` in
   `hoike-sign/src/source.rs`: strip leading `0x00` bytes, keep one byte for
   zero. This is the form the mirror already uses.
2. Apply it in `crl.rs:176` and in the `--good-serials` loop, so the revocation
   wins on a repeat (the existing `or_insert` then does the right thing).
3. In the good-serials parser also: accept an optional `0x` prefix and
   odd-length hex (left-pad one nibble); turn invalid hex from a warning
   (`main.rs:1981`) into an error — a silently skipped serial is a certificate
   that answers `unauthorized`. Reject a serial longer than 20 octets
   (RFC 5280 §4.1.2.2).
4. Report on stderr how many good-list serials were already revoked in the CRL.

**Layer 2: the producer refuses to write an invalid bundle.**

5. In `prepare_entries`, keep a `HashSet<[u8; 32]>` of entry keys and return a
   new `SignError::DuplicateCertId { serial_a, serial_b }` naming both source
   serials.
6. In `ahu::bundle::BundleBuilder::build`, call the same `validate_sort_order`
   the reader uses after sorting and return `AhuError::DuplicateEntryKey`. This
   protects every other producer of the format, not just hoike.

Layer 2 is the real fix; layer 1 makes the common case succeed instead of fail.

## Tests

- `hoike sign` with CRL serial `0A` and good list `000A`: one entry, status
  revoked, exit 0.
- CRL serial `0080` vs good list `80`: same.
- Builder unit test: two records with equal `(entry_key, discriminator)` make
  `build()` return `DuplicateEntryKey`.
- Good list with invalid hex: non-zero exit naming the line number.
- Regression: dual-CertID mode (SHA-256 + SHA-1 aliases) still builds — the
  duplicate check must compare `(entry_key, discriminator)`, not `entry_key`
  alone.

## Documentation

Remove the known-issue text at `docs/operations.md:822`; changelog; site table.

## Exit criterion

No input to `hoike sign` produces a bundle that `hoike check` rejects for a
duplicate entry key; the padded-repeat case produces a correct bundle.
