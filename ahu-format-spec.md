# The ahu Pre-Signed OCSP Response Bundle Format

**Version:** 0.1 (draft — not yet stable)
**Status:** Working draft for review. §2–§3 and §7–§8 document the
**as-implemented 0.1 wire profile** — the emitted bytes and reader
enforcement are frozen as described; future incompatible changes require a
new explicit profile version. The set of seal signature algorithms is the
one part of the profile that grows additively (§2.3.2).
**Editor:** Chris Zinda
**Companion implementation:** `hoike` (see `hoike-design.md`)

---

## 1. Introduction

An **ahu** bundle is a portable, self-describing container of pre-signed OCSP
responses. It exists so that the entity that *signs* certificate status and the
entity that *serves* it can be different machines, in different networks, under
different administrative control, possibly separated by an air gap.

The name is from the Hawaiian *ahu*: a cairn, a stack of stones left along a
trail as a marker for whoever comes next.

### 1.1 Design principles

1. **Responses are already self-authenticating.** Every entry in an ahu bundle
   is a complete, DER-encoded `OCSPResponse` signed by an authority the relying
   party already trusts. The container adds no trust to the response and is not
   required to validate one.

2. **The container defends against the mirror, not the client.** A mirror that
   holds no signing key cannot forge a status. It *can* omit entries, serve an
   old set, or replay a superseded generation. The manifest and its seal exist
   solely to detect those three attacks.

3. **Byte-for-byte replay.** A serving node returns the stored octets verbatim.
   It never parses, re-encodes, or re-signs a response. This eliminates an
   entire class of DER canonicalization bugs at the edge and makes the serving
   path trivially auditable.

4. **Mirrors hold no key material.** A node that only serves ahu bundles needs
   no HSM, no PKCS#11, and no secret. This is the property that makes wide
   geographic distribution and third-party mirroring safe.

5. **Readable by anyone.** The format is specified so that responders other than
   `hoike` can consume and serve ahu bundles. It is deliberately not coupled to
   the reference implementation.

### 1.2 Scope

In scope: container layout, manifest schema, integrity and anti-rollback rules,
delta encoding, distribution conventions.

Out of scope: how responses are produced, what revocation data source is
authoritative, the wire protocol between responder and client (that is
RFC 6960 and RFC 9919), and cluster membership (that is the responder's
concern).

### 1.3 Conventions

The key words MUST, MUST NOT, REQUIRED, SHOULD, SHOULD NOT, and MAY are to be
interpreted as described in BCP 14 (RFC 2119, RFC 8174) when in all capitals.

All multi-byte integers in the fixed binary structures are **big-endian**.
All hashes are SHA-256 unless a field explicitly carries an algorithm identifier.

### 1.4 Terminology

| Term | Meaning |
|---|---|
| **Producer** | The entity that generates and seals a bundle. Holds the seal key. |
| **Signer** | The entity that signs the OCSP responses. Often but not necessarily the same host as the producer. |
| **Mirror** | Any node that loads a bundle and serves responses from it. Holds no keys. |
| **CA scope** | The set of issuing CAs whose certificates a bundle covers. |
| **Entry** | One stored `OCSPResponse`. |
| **Entry key** | SHA-256 over the DER encoding of the `CertID` that addresses an entry. |
| **Epoch** | Monotonic counter, per (producer, CA), identifying a generation. |
| **Generation** | One full or delta bundle at a given epoch. |

---

## 2. Container layout

An ahu bundle is a single file, or an equivalent byte range in object storage.

```
+--------------------------------------------------+  offset 0
|  FILE HEADER            (64 bytes, fixed)         |
+--------------------------------------------------+
|  MANIFEST               (deterministic CBOR)      |
+--------------------------------------------------+
|  SEAL                   (CMS SignedData, detached)|
+--------------------------------------------------+
|  INDEX                  (sorted fixed-width recs) |
+--------------------------------------------------+
|  DATA                   (entry payloads)          |
+--------------------------------------------------+
```

Sections are contiguous and in this order. The header carries the offset and
length of each subsequent section, so a reader performs exactly one small read
before it knows the whole layout.

### 2.1 File header

```
Offset  Size  Field
------  ----  ---------------------------------------------------
  0      4    magic            = 0x41 0x48 0x55 0x31  ("AHU1")
  4      2    format_major     = 0x0000  (0 while draft)
  6      2    format_minor     = 0x0001
  8      8    manifest_offset
 16      4    manifest_length
 20      8    seal_offset
 28      4    seal_length
 32      8    index_offset
 40      8    index_length
 48      8    data_offset
 56      8    data_length
------  ----  ---------------------------------------------------
                                                    total 64 bytes
```

A reader MUST reject a file whose magic does not match, and MUST reject a
`format_major` it does not implement. A reader MUST tolerate an unknown
`format_minor` by ignoring manifest fields it does not recognize — minor
versions are additive only.

Header fields are **not** directly covered by the seal. They are validated
indirectly: the manifest carries digests of the index and data sections, so a
tampered offset either fails a digest check or points outside the file.

#### 2.1.1 Version layers

Three independent version identifiers are in play, and none may be inferred
from another:

| Layer | Where | Value in this profile | Advances when |
|---|---|---|---|
| File format | header `format_major`.`format_minor` | 0.1 | Container layout changes |
| Manifest schema | manifest `format_version` | 1 | CBOR manifest schema changes |
| Implementation | companion software package | 0.2 | Software releases |

A bundle emitted by implementation 0.2 carries header 0.1 and manifest
`format_version` 1. These vectors freeze that profile as implemented; any
incompatible change requires a new explicit version, never a silent
reinterpretation of existing bytes.

### 2.2 Manifest

Deterministic CBOR per RFC 8949 §4.2 (definite lengths, canonical map ordering,
shortest-form integers). Determinism is REQUIRED so that the manifest bytes can
be re-derived and digested reproducibly.

```
manifest = {
  1: uint,            ; format_version (1 in this profile — see §2.1.1)
  2: bstr .size 16,   ; bundle_id  (UUIDv7 RECOMMENDED — time-ordered)
  3: tstr,            ; producer_id (stable, e.g. "signer-a.pki.example")
  4: uint,            ; created_at (epoch seconds, UTC)
  5: uint,            ; bundle_type: 0 = full, 1 = delta
  6: [+ ca_scope],    ; one entry per issuing CA covered
  7: window,
  8: integrity,
  9: uint,            ; entry_count
 10: continuity,
 11: ? shard,
 12: ? compression,
 13: ? { * tstr => any }   ; producer extensions (advisory only)
}

ca_scope = {
  1: ~oid,            ; CertID hashAlgorithm this scope's keys were built with
  2: bstr,            ; issuerNameHash
  3: bstr,            ; issuerKeyHash
  4: uint,            ; epoch — monotonic for (producer_id, this CA)
  5: responder_id,
  6: ? [+ bstr],      ; responder cert chain, DER, leaf first
  7: ~oid,            ; signature algorithm used on responses in this scope
  8: uint             ; completeness: 0 = partial, 1 = authoritative-complete
}

responder_id = {
  1: uint,            ; 0 = byName, 1 = byKey  (byKey REQUIRED for new scopes)
  2: bstr             ; DER of the ResponderID CHOICE value
}

window = {
  1: uint,            ; produced_at        — earliest producedAt in the bundle
  2: uint,            ; this_update_min
  3: uint,            ; next_update_min    — bundle is useless after this
  4: uint             ; next_update_max
}

integrity = {
  1: bstr .size 32,   ; index_digest — SHA-256 over the INDEX section
  2: bstr .size 32    ; data_digest  — SHA-256 over the DATA section
}

continuity = {
  1: ? bstr .size 32, ; prev_manifest_digest — SHA-256 of the prior manifest
  2: ? bstr .size 32, ; base_manifest_digest — REQUIRED when bundle_type = 1
  3: uint             ; chain_length — generations since the last full bundle
}

shard = {
  1: uint,            ; shard_index
  2: uint,            ; shard_count
  3: uint             ; shard_fn: 0 = leading bits of entry key
}

compression = {
  1: uint,            ; 0 = none, 1 = zstd
  2: ? bstr .size 32  ; dictionary digest, if a shared dictionary is in use
}
```

#### Notes on specific fields

**`ca_scope.completeness`** is the field that determines mirror behavior on a
miss, and it is the most important semantic in the format:

- `authoritative-complete` — the producer asserts that every unexpired,
  non-revoked-and-not-yet-purged certificate issued by this CA is represented.
  A mirror that misses a lookup in this scope MUST answer `unauthorized`
  (RFC 9919 §3.2.3) and MUST NOT forward.
- `partial` — the bundle covers a subset (a shard, a hot set). The field
  describes *coverage*, never *servability*: it does not widen the serving
  profile of §3.2, and in particular it does not make a delta — or any other
  optional representation the format can carry — installable on a responder
  that does not serve it. What a mirror does on a miss is a serving-profile
  decision: forward upstream where it is configured to do so, and answer
  `unauthorized` otherwise.

**`ca_scope.epoch`** is per-CA, not per-bundle, because one bundle can carry
several CAs whose generations advance at different rates.

**`ahu.source.newest-revocation`** (producer extension, key 13; unsigned
integer, unix seconds) is the latest revocation time among the bundle's
entries. A producer MAY write it and omits it for a bundle with no revoked
entry. It is advisory, as every extension is: a reader MAY use it to measure
how long a revocation took to arrive and MUST NOT accept, refuse or order a
bundle by it. The time is the CA's, as the source reported it.

**`window.next_update_min`** lets a mirror decide at load time whether a bundle
is already worthless, without walking every entry.

### 2.3 Seal

The seal is a **detached CMS `SignedData`** (RFC 5652) over the manifest
octets exactly as they appear in the file. The 0.1 profile:

- `encapContentInfo.eContentType` MUST be `id-data`
  (1.2.840.113549.1.7.1), and `eContent` MUST be absent — the content is
  detached, and the reader supplies the manifest octets out of band.
- There MUST be exactly one `SignerInfo`, and the `digestAlgorithms` set
  MUST contain exactly that signer's `digestAlgorithm`.
- The `SignerInfo` MUST include exactly one `content-type` signed attribute
  whose value is `id-data` (matching `eContentType`), and exactly one
  `message-digest` signed attribute whose value is the signer's digest over
  the manifest octets. The signature is computed over the DER encoding of the
  signed attributes with the SET OF tag, per RFC 5652 §5.4. Other signed
  attributes (for example `signing-time`) MAY be present and are covered by
  the signature; the reader gives them no meaning.
- The seal certificate SHOULD be carried in `certificates`, matched by
  issuer-and-serialNumber or subjectKeyIdentifier.
- The seal key MUST be distinct from any OCSP response signing key. They have
  different lifetimes, different threat exposure, and different rotation cadence.

#### 2.3.1 Seal algorithms

A seal is signed with one of the algorithms below. The names are the ones
`hoike` uses in configuration (`seal_alg`) and reports (`ahu inspect`,
`hoike check`).

| Seal algorithm | Signer key | `SignerInfo.signatureAlgorithm` | `digestAlgorithm` |
|---|---|---|---|
| `ecdsa-p256` | EC P-256 | `ecdsa-with-SHA256`, parameters absent | SHA-256 |
| `rsa-pkcs1-sha256` / `-sha384` / `-sha512` | RSA | `sha256WithRSAEncryption` / `sha384…` / `sha512…` with NULL parameters, or `rsaEncryption` (RFC 5754 §3.2) | the SHA-2 digest named |
| `rsa-pss-sha256` / `-sha384` / `-sha512` | RSA | `id-RSASSA-PSS` with explicit parameters (below) | the SHA-2 digest named |
| `ml-dsa-44` / `-65` / `-87` | ML-DSA, same parameter set | `id-ml-dsa-44` / `-65` / `-87`, parameters absent (RFC 9882) | SHA-512 |

Rules a reader MUST enforce, before any public-key operation:

- **The digest is bound to the algorithm.** ECDSA and RSA seals use the one
  digest their algorithm names for both the manifest (`message-digest`) and
  the signed attributes. An `rsaEncryption` signature identifier means
  RSASSA-PKCS1-v1_5 with the `SignerInfo`'s `digestAlgorithm`. Any other
  pairing — SHA-384 content under `ecdsa-with-SHA256`, SHA-256 content under
  `sha512WithRSAEncryption` — is invalid.
- **ML-DSA** signs the DER signed attributes directly (pure ML-DSA, empty
  context string). Writers MUST use SHA-512 as the `digestAlgorithm`, the
  digest RFC 9882 requires every implementation to support. Readers MUST also
  accept SHA-256, which the first 0.1 writers (`hoike` 0.3.1 and earlier)
  emitted, and MUST reject every other digest.
- **RSASSA-PSS parameters** MUST be present and MUST state: `hashAlgorithm`
  = the seal's SHA-2 digest, `maskGenAlgorithm` = MGF1 with that same digest,
  `saltLength` = that digest's output length in octets, and `trailerField`
  absent or 1. Absent fields (the SHA-1 defaults) are invalid.
- **RSA keys** MUST be 2048 to 8192 bits with a public exponent of at least
  65537, carried in a `rsaEncryption` SubjectPublicKeyInfo. An
  `id-RSASSA-PSS` SubjectPublicKeyInfo is not accepted.
- **The signature algorithm MUST fit the certified key**: an ML-DSA-65
  signature under an ML-DSA-87 certificate, or an RSA signature under an EC
  certificate, is invalid.
- SHA-1, SHA-224, SHA-3 digests, ECDSA on other curves, EdDSA, SLH-DSA, and
  every algorithm not in the table are invalid. A reader never guesses.

Certificates in the trust-anchor profile (§3) may themselves be signed with
any algorithm in the table, independently of the signer's own: a classical
CA can certify an ML-DSA seal signer and the reverse.

#### 2.3.2 Compatibility of the seal algorithm set

The first 0.1 readers (`hoike` 0.3.1 and earlier) verify `ecdsa-p256` seals,
and `ml-dsa-*` seals carrying a SHA-256 digest; they reject everything else,
including the RSA algorithms and ML-DSA seals with the SHA-512 digest that
this revision makes the writer's form. The extension is deliberately
**additive under the same `format_minor`**: a seal is either one a reader
can verify or one it refuses, no reader misreads one as another, and a
bundle's seal algorithm is a property of the deployment's seal key rather
than of the container layout. The operational consequence is an ordering:
**readers are upgraded before the seal algorithm is changed** (and a
deployment that must keep older readers working keeps an `ecdsa-p256`
seal). Any further addition to the table follows the same rule; a change to
the meaning of an existing row would be a new profile.

No content OID is allocated for the ahu manifest in this profile: the
manifest is authenticated as ordinary CMS data. An ahu-specific content OID,
a COSE seal encoding, or any other incompatible change constitutes a *new*
profile and requires a new explicit `format_minor` (or major) plus reader
support — never a reinterpretation of 0.1 bytes.

The reference reader (`ahu`, `seal-verify` feature) enforces every rule
above in pure Rust.

CMS is chosen over COSE because the deploying audience already operates X.509
chain validation, PKCS#11 signing, and CMS tooling, and because ML-DSA in CMS
is standardized on the same track as ML-DSA in certificates. A COSE
profile MAY be defined later as an alternative seal encoding; if so it gets a
distinct `format_minor` and a distinct media type parameter.

### 2.4 Index

A packed array of fixed-width records, sorted ascending by the pair
(`entry_key`, `discriminator`) — byte comparison on the key, numeric on the
discriminator. Fixed width plus sort order means a mirror binary-searches an
`mmap`ed region — no deserialization, no database, no allocation on the hot path.

```
Offset  Size  Field
------  ----  ---------------------------------------------------
  0     32    entry_key      = SHA-256(DER of CertID)
 32      8    data_offset    (relative to data_offset in header)
 40      4    data_length
 44      2    flags
 46      2    discriminator  (algorithm variant)
------  ----  ---------------------------------------------------
                                                    total 48 bytes
```

`flags` bit assignments:

| Bit | Name | Meaning |
|---|---|---|
| 0 | `MULTI` | The payload contains more than one `SingleResponse`. |
| 1 | `ALIAS` | Another index record points at the same payload. |
| 2 | `TOMBSTONE` | Delta only: remove this key from the working set. |
| 3–15 | — | Reserved, MUST be zero, readers MUST ignore if set. |

#### 2.4.1 Algorithm discriminators

The discriminator distinguishes signature-algorithm variants of the same
certificate. Single-algorithm bundles use 0 for every record.

| Value | Meaning |
|---|---|
| 0 | Default / classical variant |
| 2 | ML-DSA-44 variant |
| 3 | ML-DSA-65 variant |
| 4 | ML-DSA-87 variant |
| 1 | Unassigned in this profile |

A duplicate (`entry_key`, `discriminator`) pair MUST NOT appear: a reader
that encounters one MUST reject the bundle, as it must for any non-ascending
pair order. Equal `entry_key` with *ascending* discriminators is the
dual-algorithm encoding: the same certificate addressed by two signature
algorithms, one payload each.

Dual-CertID responses and dual-algorithm records are independent dimensions.
A dual-CertID pair (below) shares one payload under two entry keys and
carries the *same* discriminator on both records; a dual-algorithm pair
shares one entry key with *different* discriminators and different payloads.

The index decoder preserves any other `u16` discriminator value and includes
it in ordering exactly as its numeric value dictates. Preservation is not
endorsement: an unknown value implies neither that a reader supports the
producer's intended signature algorithm nor that the payload will be served —
serving a nonzero discriminator requires an explicit request for it (RFC 6960
§4.4.7.1 PreferredSignatureAlgorithms). Future assignments of unassigned
values are additive and require no layout change.

Two index records MAY point at the same payload. This is how RFC 9919 §3.2.1
dual-CertID responses work: one `BasicOCSPResponse` carrying a SHA-1 `CertID`
`SingleResponse` and a SHA-256 one is indexed under both entry keys, stored
once, and served to either generation of client. Both records set `ALIAS`.

*Note (informative).* The entry key is taken over the `CertID` bytes exactly
as the producer signed them, so it depends on how the digest
`AlgorithmIdentifier` is encoded: with a NULL parameter (what hoike producers
write) or with the parameter absent. Both encodings name the same certificate,
and clients send either. When the key of a request's own bytes is not found,
hoike readers after 0.3.2 look up the key of the other encoding before
reporting a miss — for SHA-1 and the SHA-2 family only, and never for a
parameter that is neither absent nor NULL. Readers up to 0.3.2 match the exact
bytes only. This is a lookup behaviour, not a format change: a producer writes
one key per `CertID`, and the stored response is served unmodified.

### 2.5 Data

Each entry payload is a complete DER-encoded `OCSPResponse` — that is, the
outer `SEQUENCE` with `responseStatus` and `responseBytes`, not a bare
`BasicOCSPResponse`. A mirror can therefore write the bytes straight to the
socket after the HTTP headers.

If `compression.algorithm` is `zstd`, each payload is independently compressed
so that a single entry can be decompressed without touching its neighbors.
`data_length` in the index is the **stored** length. Producers SHOULD measure
before enabling compression: DER OCSP responses over classical signatures
compress poorly, and post-quantum signatures are effectively incompressible.
Compression is most useful for the embedded responder certificate chain, which
is highly repetitive across entries — a shared zstd dictionary trained on the
chain is the case where it pays.

---

## 3. Loading and serving rules

A mirror loading a bundle MUST, in this order:

1. Validate the header magic and `format_major`.
2. Parse the manifest and verify the seal, including chain validation of the
   seal certificate to a locally configured trust anchor. A mirror MUST NOT
   accept a seal chain solely because it was carried in the bundle.
3. Verify `integrity.index_digest` and `integrity.data_digest`.
4. For each `ca_scope`: compare `epoch` against the locally recorded high-water
   mark for `(producer_id, issuerKeyHash)`. **A mirror MUST reject a scope whose
   epoch is less than its high-water mark.** This is the anti-rollback rule and
   it is not optional. An epoch *equal* to the high-water mark has exactly one
   legitimate meaning: reloading the identical generation after a restart. It
   is accepted if and only if the manifest digest matches the digest recorded
   for that generation; an equal epoch presenting a different manifest digest
   is a fork or rollback attack and MUST be rejected.
5. If `continuity.prev_manifest_digest` is present, verify it matches the
   manifest digest the mirror recorded for the previous generation. A mismatch
   indicates a fork — the mirror MUST refuse the bundle and raise an alarm
   rather than choosing a branch. One case is not a mismatch: a **full**
   bundle whose epoch is more than one above the mirror's high-water mark
   names a predecessor the mirror never held (it skipped a generation), so
   the link cannot be checked and the bundle is admitted on steps 1–4. A full
   bundle at exactly high-water + 1, and every delta, is held to the link.
   (hoike readers through 0.3.2 refuse the skipped case too; a producer that
   chains its full generations requires newer readers.)
6. For a delta, verify `base_manifest_digest` matches a bundle already loaded.
7. Verify the index is sorted and free of duplicates.
8. Atomically swap the working set and advance the high-water marks.

While serving, a mirror:

- MUST return stored octets unmodified.
- MUST NOT serve an entry after its `nextUpdate` has passed. Enforcement MAY be
  done at bundle granularity using `window.next_update_min`, which is simpler
  and fails safe.
- MUST answer `unauthorized` for a miss in an `authoritative-complete` scope.
- MUST NOT add, remove, or rewrite a nonce, and MUST NOT re-sign.
- SHOULD emit HTTP headers per RFC 9919 §6 and §7.2, deriving `Expires` from the
  response's `nextUpdate` and `ETag` from the SHA-256 of the response octets.

### 3.1 Verification depth

A mirror is NOT REQUIRED to validate the signature on each stored response. The
seal already establishes that the producer vouched for the set, and the client
performs the authoritative check. Validating every response at load time is
expensive at scale and is prohibitively so with post-quantum signatures.

However, a mirror SHOULD offer a `--verify-entries` mode that does exactly that,
for acceptance testing, for the first load after a producer key rotation, and
for import across a trust boundary such as an air gap. Operators moving bundles
into a classified or otherwise isolated enclave SHOULD run full verification on
import, since that is the one moment where the cost is acceptable and the
provenance is least certain.

### 3.2 Supported serving profile

The format sections above describe what an ahu file can *represent*. What a
given responder will *serve* is a narrower profile, and the two must not be
conflated: a bundle can be well-formed, correctly sealed, and still not
installable as a working set.

The reference responder (`hoike`) admits only **full, uncompressed bundles**:
`bundle_type = 0`, either no compression map or algorithm `none` with no
dictionary, no `TOMBSTONE` index records, no `base_manifest_digest`, and
`chain_length = 0`. Admission rejects every other profile — delta bundles,
Zstd payloads, dictionary requirements, full-bundle tombstones, a full
bundle's nonempty base reference, and nonzero full-bundle chain length —
before changing durable state. A valid CMS seal does not widen the profile:
an authenticated delta is inspectable (`ahu verify --config`) but not
servable. Nor does any format-level assertion: the optional representations
the format can carry — delta bundles, tombstones, Zstd compression,
sharding, and a `partial` completeness value (§2.2) — are optional to
*represent*, never sufficient to *serve*. Nothing in the format overrides
these admission rules.

Delta bundles are never served. A delta that names its target (§4.1) is
turned back into the full bundle it stands for, and that bundle is admitted
under these rules. Any other delta is consumed offline: materialize it into a
full, uncompressed bundle (`ahu apply`) and install that. Materialization is not a
history reset: the materialized output carries
`continuity.prev_manifest_digest` naming its last input, so an
authenticated, resealed full output must still satisfy predecessor
continuity against the actual destination, and a bundle naming a predecessor
the destination has not recorded is not an installable checkpoint.

---

## 4. Delta bundles

A delta carries only entries that were added, replaced, or removed since its
base. `bundle_type = 1`, `continuity.base_manifest_digest` is REQUIRED.

- **Add / replace** — an ordinary index record and payload. Applying it
  overwrites any entry with the same key in the working set.
- **Remove** — an index record with `TOMBSTONE` set and `data_length = 0`.
  Applying it deletes the key. Removals occur when a certificate passes its
  archive cutoff and the producer stops asserting status for it.

`continuity.chain_length` counts generations since the last full bundle. A
mirror serving deltas directly SHOULD refuse to extend a chain beyond a
configured maximum and demand a full bundle, so that it can never drift
arbitrarily far from a known-good snapshot. The reference responder does not
serve deltas at all — it admits only materialized full, uncompressed bundles
(see §3.2) — so it exposes no chain-limit configuration; advertising a limit
that is not enforced would be misleading.

Applying deltas is deterministic: for a given base and an ordered set of deltas
every mirror reaches an identical working set. Producers SHOULD publish the
expected working-set digest in `producer extensions` so mirrors can self-check.

### 4.1 Deltas that name their target

A producer that holds both the base and the full bundle a delta leads to — the
*target* — MAY put the target's identity in the delta, in two manifest
extensions (key 13):

| Extension | Value (byte string) |
|---|---|
| `ahu.delta.target-manifest` | The target's manifest, exactly as it appears in the target bundle. |
| `ahu.delta.target-seal` | The target's seal, exactly as it appears in the target bundle. |

Such a delta has `chain_length = 1`, and `base_manifest_digest` and
`prev_manifest_digest` both name the base. Its `ca_scopes`, epoch and window
are the target's. The two extension keys are map keys like any other
(§2.2): `ahu.delta.target-seal`, the shorter, is encoded first.

A reader holding the base **materializes** the target:

1. Refuse unless the SHA-256 of the base's manifest equals
   `base_manifest_digest`.
2. Apply the delta's records to the base's (add, replace, remove), keeping
   each record's flags.
3. Build a full bundle from the result under the carried manifest, by the
   layout rules of §2: records in index order, payloads in that order, a
   payload shared by `ALIAS` records written once.
4. Refuse unless the manifest so built is byte-identical to the carried one.
   This compares the index and data digests, the entry count and every other
   field at once.
5. Attach the carried seal. The output is the target bundle, byte for byte.

The output is then admitted exactly as if it had arrived whole (§3). The
extensions are not trusted: a delta that names a manifest its records do not
produce fails step 4, and one that names a manifest the reader's trust policy
does not accept fails admission. The delta's own seal is not what the reader
relies on, and a reader MAY ignore it. A producer that holds no seal key —
one building the delta from two bundles it was handed — MAY leave it empty
(`seal_length = 0`); such a delta is of use only to a reader that
materializes the target.

A delta is unauthenticated input until step 4 has passed, and a reader bounds
what it does with one. The carried manifest and seal are enough to apply every
admission rule of §3 that does not read the records — the seal, the epoch, the
predecessor link — and a reader SHOULD apply them before step 2. A reader
SHOULD also refuse, before step 2, a delta whose index records together claim
more payload than its data section holds, counting a payload shared by `ALIAS`
records once: a delta laid out by §2 claims exactly its data section, and
without the rule an index of many records over one range has the reader write
that range out once for each. (hoike readers through 0.4.0 did neither.)

Because the target is one bundle with one manifest digest whichever way it
reached a node, a fleet fed partly by deltas and partly by full bundles holds
identical generations, and predecessor continuity works unchanged.

A reader that does not hold the base does nothing with the delta and obtains a
full bundle. The reference responder produces only deltas of this kind, each
from the generation immediately before it; it has no chains.

---

## 5. Distribution

Transport is out of scope, but these conventions make independent
implementations interoperate.

**Media type:** `application/vnd.hoike.ahu` (vendor tree; see §7).
**File extension:** `.ahu`

**Discovery.** A producer SHOULD publish a JSON document describing available
generations:

```
GET /.well-known/ahu/catalog.json

{
  "producer_id": "signer-a.pki.example",
  "generations": [
    {
      "bundle_id":       "0192f3c8-...",
      "type":            "full",
      "epochs":          { "a1b2c3...": 4417 },
      "manifest_digest": "sha256:9f86d0...",
      "next_update_min": 1755561600,
      "size":            734003200,
      "url":             "/ahu/full/0192f3c8.ahu"
    },
    {
      "bundle_id":       "0192f3d1-...",
      "type":            "delta",
      "base":            "sha256:9f86d0...",
      "manifest_digest": "sha256:2c26b4...",
      "url":             "/ahu/delta/0192f3d1.ahu"
    }
  ]
}
```

The catalog is a convenience and carries no authority. Every claim in it is
re-verified from the sealed manifest after download. A mirror MUST NOT act on
catalog contents alone — in particular, it MUST NOT treat a catalog entry as
evidence that an epoch advanced.

**HTTP.** Producers SHOULD support conditional requests and `Range`, so a mirror
resuming a large full bundle does not restart. Bundles are immutable once
published; a corrected generation gets a new `bundle_id` and a new epoch, never
a rewrite in place.

**Offline transfer.** Because the bundle is a single sealed file, moving a
generation across an air gap is a file copy. Nothing in the format assumes
network availability, and no step of §3 requires reaching the producer.

---

## 6. Security considerations

### 6.1 What the seal does and does not do

The seal proves that a specific producer assembled a specific set of entries at
a specific epoch. It does **not** make the responses more trustworthy — their
own signatures do that — and a relying party never sees the seal.

Consequences worth stating plainly:

- A compromised mirror cannot forge a `good` for a revoked certificate. It has
  no key that any client trusts for that purpose.
- A compromised mirror *can* deny service, and can serve a stale-but-still-valid
  generation until `nextUpdate` expires. Short `nextUpdate` windows are the only
  real mitigation, and they trade directly against bundle regeneration cost.
- A compromised **producer** is a full compromise of status for its CA scopes.
  Producer key protection is therefore equivalent in importance to responder key
  protection, and both should be HSM-resident.

### 6.2 Selective omission

A mirror can drop entries and answer `unauthorized`. Clients typically treat
`unauthorized` as a soft failure, so this is a downgrade path. The
`authoritative-complete` flag plus `entry_count` in the sealed manifest lets an
auditing mirror or monitor detect a systematically short working set, but
nothing prevents omission at serve time. Deployments that care should monitor
the ratio of `unauthorized` responses per CA scope and alert on deviation.

### 6.3 Rollback

The epoch high-water rule in §3 step 4 and the `prev_manifest_digest` chain in
step 5 are what make replaying an old generation detectable. High-water marks
MUST be persisted across restarts — a mirror that forgets its high-water mark on
reboot has no rollback protection at all, and an attacker who can restart the
process can therefore strip it. Store them in the same durable state as the
loaded bundle, and treat a missing high-water record as a condition requiring
operator acknowledgment rather than silent acceptance.

### 6.4 Nonces

An ahu entry cannot satisfy an RFC 9654 nonce. Serving from a bundle means
serving without a nonce, which RFC 9919 §3.2.1 explicitly permits and which
conformant clients fall back from by validating on time. Deployments that
require nonce binding need a live-signing path, which by definition is not a
mirror. See the responder design document.

### 6.5 Privacy

Bundles are, collectively, the full serial-number space of the covered CAs.
Publishing one publicly discloses issuance volume and revocation patterns that
a per-query responder discloses only piecemeal. For a private or federal PKI
this may be a meaningful disclosure. Producers SHOULD consider whether bundles
should be distributed only to authenticated mirrors, and shard/partial bundles
exist partly so that a given mirror need not hold the whole space.

### 6.6 Time

Every rule in this document that involves `nextUpdate` assumes reasonable clock
synchronization on the mirror. A mirror with a badly slow clock will serve
expired generations. Mirrors SHOULD refuse to serve if they cannot establish a
trustworthy time source, and MUST log the condition.

---

## 7. Registrations and identifiers

This profile allocates **no object identifier**. The seal is standard CMS
`SignedData` over `id-data` (1.2.840.113549.1.7.1) using the standard CMS
signed attributes — `content-type` (1.2.840.113549.1.9.3) and
`message-digest` (1.2.840.113549.1.9.4) — so no ahu-specific registration is
required to produce or verify a bundle. Should a future profile assign an
ahu content OID or change the seal encoding, it does so under a new
`format_minor`, never by reinterpreting 0.1 bytes; obtain a Private
Enterprise Number from IANA before publishing any such registration.

Media type registration target: `application/vnd.hoike.ahu`, with an optional
`seal` parameter (`cms` | `cose`) if a second seal encoding is defined.

---

## 8. Test vectors

Golden wire vectors for the frozen 0.1 profile are committed under
`testdata/wire-profile-0.1/`:

1. `minimal-full.ahu` — one CA, one entry, classical (discriminator 0)
   payload, full bundle, no compression.
2. `dual-algorithm.ahu` — one `entry_key` carrying discriminator 0 and
   discriminator 4 records in the documented `(entry_key, discriminator)`
   order.

3. `rsa-pss-sealed.ahu` — one entry, sealed `rsa-pss-sha384` with an
   RSA-3072 key.
4. `rsa-pkcs1-sealed.ahu` — the same shape, sealed `rsa-pkcs1-sha256` with
   the `rsaEncryption` signature identifier.
5. `ml-dsa-sealed.ahu` — the same shape, sealed `ml-dsa-87` with the SHA-512
   digest.

6. `delta-base.ahu`, 7. `delta-target.ahu`, 8. `delta.ahu` — a generation
   at epoch 1, the generation after it at epoch 2, and the delta that names
   its target (§4.1) between them. Of the base's three records one is kept,
   one replaced and one removed, and the target adds one; the delta holds the
   replacement, the addition and a `TOMBSTONE`, and in its extensions the
   target's manifest and seal. Applying vector 8 to vector 6 gives vector 7,
   byte for byte.

Vectors 1, 2 and 6 to 8 are hand-assembled independently of the reference
writer and sealed with a recorded synthetic P-256 seal certificate. Vectors 3
to 5 use the same hand-assembled container around a seal made by OpenSSL
(`openssl cms -sign`), so the reader's RSA and ML-DSA verification is held
to a second implementation's bytes. The fixture README publishes SHA-256
checksums, decoded field values, and generation instructions. Because they
are immutable vectors, verification against them uses a fixed test time
inside the recorded seal-certificate window; production clocks stay real.
The consuming tests live in `crates/ahu/tests/wire_profile.rs`.

The delta vectors hold the reference implementation both ways: its reader
must rebuild vector 7 from 6 and 8, and its writer, given 6 and 7, must
produce vector 8's manifest (bundle id apart, which the format leaves to the
producer), index and data.

Vectors still to be supplied: multi-CA with divergent epochs; a delta chain
(§4, without a named target); rollback attempt (epoch below high-water);
fork attempt (mismatched `prev_manifest_digest`, or equal epoch with a
different manifest digest); truncated data section.

---

## 9. Open questions

1. **Seal encoding** — resolved for the 0.1 profile: detached CMS
   `SignedData` over `id-data` with the `content-type` and `message-digest`
   signed attributes, as implemented (§2.3). A COSE_Sign1 profile for
   lighter consumers would be a new minor version, not a reinterpretation of
   0.1 bytes.
2. **Whether `TOMBSTONE` belongs in the index at all**, or whether removals
   should be a separate manifest list. Index tombstones keep one code path;
   a separate list keeps the index purely a lookup structure.
3. **Shared compression dictionaries** — real gains on repeated responder
   certificate chains, but a dictionary is now a distribution dependency.
4. **Whether to carry the responder certificate chain in the manifest rather
   than in every response.** It would cut post-quantum bundle size dramatically,
   but RFC 9919 §3.2.2 requires a delegated responder certificate to be
   referenced in `BasicOCSPResponse.certs`, so it can only be an optimization
   for CA-direct signing, not for delegated signing.
5. **Sharding function** — leading bits of the entry key distributes evenly but
   destroys serial-number locality. If operators want "shard by CA and serial
   range," that is a different function and should be enumerated now.
