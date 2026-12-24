# ahu 0.1 golden wire-profile vectors

Immutable golden vectors pinning the **as-implemented ahu 0.1 wire profile**
(F12). The specification is `ahu-format-spec.md` at the repository root; the
tests that consume these files are `crates/ahu/tests/wire_profile.rs`.

## Profile summary

| Layer | Value |
|---|---|
| File header `format_major`.`format_minor` | **0.1** |
| CBOR manifest `format_version` | **1** |
| Companion implementation package | 0.2 (independent of both) |

- 64-byte big-endian file header, magic `AHU1`; sections contiguous in the
  order manifest, seal, index, data.
- Manifest is deterministic CBOR (RFC 8949 §4.2).
- Seal is a detached CMS `SignedData` (RFC 5652) over `id-data`
  (1.2.840.113549.1.7.1), `eContent` absent, one SignerInfo, exactly one
  `content-type` signed attribute (value `id-data`) and one `message-digest`
  signed attribute (the signer's digest of the manifest octets). The seal
  algorithm fixes the digest: SHA-256 for ECDSA P-256, the named SHA-2 digest
  for RSA, SHA-512 for ML-DSA (spec §2.3.1).
- Index records are 48 bytes: `entry_key[32] data_offset u64 data_length u32
  flags u16 discriminator u16`, all big-endian, sorted ascending by
  `(entry_key, discriminator)`; duplicate pairs are invalid. The
  discriminator sits at record bytes **46–47**.

## Files

| File | SHA-256 |
|---|---|
| `minimal-full.ahu` | `3233a3e72fe2b2fe340c4d0b6a6c795e77bb6fb09f2e67ff3b7a339c3f57b93c` |
| `dual-algorithm.ahu` | `9803d3feffa6bdbaef12cdd1d0f5e41402bad7866f669e519242158e2a58ea23` |
| `seal-cert.der` | `64ed217c144a554dd25c7ba0ee86c8968aee3426ba72c90c7b76df5b73d4ea32` |
| `rsa-pss-sealed.ahu` | `d6aabc2c206859421e8fb036e0ab92c32a23670642d83844c5fbc71d83128ea1` |
| `rsa-pkcs1-sealed.ahu` | `1df8229ff3a2e15f82d47115af1b74de22ba8a0cee4369885094ceae3b169873` |
| `rsa-seal-cert.der` | `e92a6b65e53c54be650465a9bce7c804f3242558363edbe81cb2b1d5a1a84091` |
| `ml-dsa-sealed.ahu` | `2462fbd62a1e893d8fca6b13d87a3c7e1179b064f2a5ea636f196ef8162b33db` |
| `ml-dsa-seal-cert.der` | `03fa6a77a6b7f3604cbfeab0b7f072678782986963db4de33676d408d7d885dc` |
| `delta-base.ahu` | `0bf879ef6286981a34c2b4a638fc038e27311ba7cafcc140b6c59d3a928def1b` |
| `delta-target.ahu` | `6e5daa43a9149b2fb0f0bae415442fe68e21048c48ed7e9585ea6f7686dde681` |
| `delta.ahu` | `ecb05074b271481e7850de865251344c17fabb86acc515e50eb89df125e7a13a` |

`gen/` is the standalone generator (see below). Payloads in the `.ahu` files
are documented opaque placeholder octets — the container serves bytes
verbatim and never parses them. Entry keys are SHA-256 over documented
preimages standing in for SHA-256(DER of CertID).

## Fixed test verification time

`1_800_000_000` (2027-01-15T08:00:00Z), inside the recorded
seal-certificate validity window below. These are immutable vectors, so a
fixed time is acceptable **only** here; production clocks stay real.

## Seal certificate (recorded)

| Field | Value |
|---|---|
| Subject / issuer | `CN=hoike-wire-profile-0.1` (self-signed) |
| Serial | 1 |
| Public key | ECDSA P-256 (SEC1 uncompressed, see below) |
| notBefore | 1700000000 — 2023-11-14T22:13:20Z (`231114221320Z`) |
| notAfter | 2200000000 — 2039-09-18T23:06:40Z (`390918230640Z`) |
| Extensions | none |

Seal public key (SEC1, hex):
`04e45054eb5b1abd976650f7f395bf51d0d8dd193e0174e7a14a1c8c127fbdf2dbaefe3293b0445f3f92bf8e108202e009415c899499620c71b7f6df9021132c9c`

The seal key is the P-256 key with secret scalar `0x77` repeated 32 times —
a synthetic test key, not a secret. Signatures use deterministic RFC 6979
nonces, so generation is byte-reproducible.

## minimal-full.ahu — decoded field values

One CA scope, one entry, classical (discriminator 0) payload, full bundle,
no compression, shard, or extensions.

| Field | Value |
|---|---|
| Size | 1007 bytes |
| bundle_id | `01939f6e-b000-7000-8000-000000000001` |
| producer_id | `wire-profile-0.1` |
| created_at | 1800000000 |
| bundle_type | 0 (full) |
| format_version | 1 (header 0.1) |
| Manifest section | offset 64, length 275 |
| Manifest SHA-256 | `24117fd43fd011f0c11372999782e38a552bfa2b7bd7f10267d75711045c1450` |
| Seal section | offset 339, length 587 |
| Seal SHA-256 | `a1c9171e8db65a7a0b870097f9cdd6c62b5bb92c3e37899497bb2962c53054f9` |
| Index section | offset 926, length 48 (1 record) |
| Data section | offset 974, length 33 |
| entry_count | 1 |

CA scope:

| Field | Value |
|---|---|
| hash_algorithm | `60 86 48 01 65 03 04 02 01` (SHA-256 OID content octets) |
| issuer_name_hash | `0f855f353e3f5f659b80ed460bcb790be3b8292cd80a294d9daedcf6d6a12a5f` |
| issuer_key_hash | `659822b1182b16b4c74928593eecba48b45561f64638380dc05db5c48a2f3dc2` |
| epoch | 1 |
| responder_id | byKey, `aca810ed940d82d6abcd6e9102eb0f287c887ebe` (first 20 bytes of the responder-key hash below) |
| signature_algorithm | `2A 86 48 CE 3D 04 03 02` (ECDSA-with-SHA256 OID content octets) |
| completeness | 1 (authoritative-complete) |

Hash preimages (SHA-256):

- `issuer_name_hash` = SHA-256(`wire-profile-0.1/issuer-name`)
- `issuer_key_hash` = SHA-256(`wire-profile-0.1/issuer-key`)
- responder_id value = SHA-256(`wire-profile-0.1/responder-key`)[0..20]

Window: produced_at 1800000000, this_update_min 1800000000,
next_update_min 1800086400, next_update_max 1800093600.
Continuity: no prev/base digest, chain_length 0.

Index record 0:

| Field | Value |
|---|---|
| entry_key | `2fe209d00a9083c1d1970e9342b45da16a54dd1a311192d0b17d909a07a78597` = SHA-256(`wire-profile-0.1/minimal/certid`) |
| data_offset / length | 0 / 33 |
| flags | 0x0000 |
| discriminator | 0x0000 |

Payload: ASCII `wire-profile-0.1/minimal/response`.

## dual-algorithm.ahu — decoded field values

Same shape and CA scope as `minimal-full.ahu`, except:

| Field | Value |
|---|---|
| Size | 1096 bytes |
| bundle_id | `01939f6e-b000-7000-8000-000000000002` |
| Manifest SHA-256 | `d3bc5967d7e5c19b0bd853bf94cc7afd4d2772f2a3c7ef14d468a2e80a4e9088` |
| Seal SHA-256 | `1912f7ec3f559a36c4d74a82342af82314a514d3e3161b65eefdd16fc34f0969` |
| Index section | offset 926, length 96 (2 records) |
| Data section | offset 1022, length 74 |
| entry_count | 2 |

One entry key with two records, demonstrating the documented
`(entry_key, discriminator)` order — discriminator 0 (default) first, then 4
(ML-DSA-87):

| # | entry_key | data_offset / length | flags | discriminator | payload |
|---|---|---|---|---|---|
| 0 | `86034854a403b858b5c11d2b16d2680b93bd40fddb5cc710eacb950b51c88296` | 0 / 36 | 0x0000 | 0x0000 | `wire-profile-0.1/dual/response/ecdsa` |
| 1 | (same) | 36 / 38 | 0x0000 | 0x0004 | `wire-profile-0.1/dual/response/mldsa87` |

entry_key = SHA-256(`wire-profile-0.1/dual/certid`). The discriminator-4
payload is a placeholder — the container does not inspect or verify payload
signatures, and the presence of a defined discriminator value does not imply
the serving profile advertises that algorithm.

## Externally sealed vectors — RSA and ML-DSA

Three more bundles pin the seal algorithms beyond ECDSA P-256. Each has the
shape of `minimal-full.ahu` — the same CA scope, window and continuity, one
entry — with its own bundle id, and a seal **made by OpenSSL 3.5.10**
(`openssl cms -sign`) rather than by this generator or the workspace: the
reader's RSA and ML-DSA verification is checked against another
implementation's bytes.

| File | bundle_id (last octet) | Seal algorithm | Digest | Seal certificate | Size | Seal length |
|---|---|---|---|---|---|---|
| `rsa-pss-sealed.ahu` | `…03` | `rsa-pss-sha384` (`id-RSASSA-PSS`; SHA-384, MGF1-SHA-384, salt 48) | SHA-384 | `rsa-seal-cert.der` | 2141 | 1722 |
| `rsa-pkcs1-sealed.ahu` | `…04` | `rsa-pkcs1-sha256` (signature identifier `rsaEncryption`, RFC 5754 §3.2) | SHA-256 | `rsa-seal-cert.der` | 2073 | 1654 |
| `ml-dsa-sealed.ahu` | `…05` | `ml-dsa-87` (`id-ml-dsa-87`, pure, empty context) | SHA-512 | `ml-dsa-seal-cert.der` | 12784 | 12365 |

Manifest (275 octets each) SHA-256, in file order:
`dd18bffe507437f426dc83ad5121a2751d756274ee7d0e33f47458afbb6b7498`,
`01d6e0b49405f78eca4d9863821ce2cf46b8e9a90df69b750b3f88ecb5ab96a5`,
`b540c6668465453ef1e9cf1bbeb831fd7461f67be9b6656ca99c9d1687b1d81f`.

Entry: entry_key = SHA-256(`wire-profile-0.1/sealed/certid`), discriminator
0, payload ASCII `wire-profile-0.1/sealed/response`.

Seal certificates (self-signed, serial 1, the same validity window as
`seal-cert.der`, critical `keyUsage = digitalSignature`, plus the
`subjectKeyIdentifier` OpenSSL adds):

| File | Subject / issuer | Public key | Certificate signature |
|---|---|---|---|
| `rsa-seal-cert.der` | `CN=hoike-wire-profile-0.1-rsa` | RSA 3072 bits, `rsaEncryption` | `sha256WithRSAEncryption` |
| `ml-dsa-seal-cert.der` | `CN=hoike-wire-profile-0.1-mldsa` | ML-DSA-87 | ML-DSA-87 |

The seals carry a `signing-time` signed attribute (OpenSSL adds it); the
reader gives it no meaning. Unlike the P-256 vectors these are **not
byte-reproducible**: RSASSA-PSS and OpenSSL's ML-DSA signatures are
randomized, and the private keys were discarded after signing — they exist
nowhere. The checksums above are what pins them. To make a *new* set (new
keys, new checksums), with an OpenSSL that has ML-DSA (3.5 or later):

```sh
GEN="cargo run -q --manifest-path testdata/wire-profile-0.1/gen/Cargo.toml --"
cat > req.cnf <<'CNF'
[req]
distinguished_name = dn
x509_extensions = seal
prompt = no
[dn]
CN = placeholder
[seal]
keyUsage = critical, digitalSignature
CNF
openssl genpkey -algorithm RSA -pkeyopt rsa_keygen_bits:3072 -out rsa.key
openssl genpkey -algorithm ML-DSA-87 -out mldsa.key
for k in rsa mldsa; do
  openssl req -x509 -new -config req.cnf -key $k.key \
    -subj "/CN=hoike-wire-profile-0.1-$k" -set_serial 1 \
    -not_before 20231114221320Z -not_after 20390918230640Z \
    -outform DER -out $k-cert.der
  openssl x509 -inform DER -in $k-cert.der -out $k-cert.pem
done
$GEN manifest 3 m3.bin; $GEN manifest 4 m4.bin; $GEN manifest 5 m5.bin
openssl cms -sign -binary -in m3.bin -signer rsa-cert.pem -inkey rsa.key \
  -md sha384 -nosmimecap -keyopt rsa_padding_mode:pss \
  -keyopt rsa_pss_saltlen:digest -outform DER -out s3.der
openssl cms -sign -binary -in m4.bin -signer rsa-cert.pem -inkey rsa.key \
  -md sha256 -nosmimecap -outform DER -out s4.der
openssl cms -sign -binary -in m5.bin -signer mldsa-cert.pem -inkey mldsa.key \
  -md sha512 -nosmimecap -outform DER -out s5.der
$GEN assemble 3 s3.der testdata/wire-profile-0.1/rsa-pss-sealed.ahu
$GEN assemble 4 s4.der testdata/wire-profile-0.1/rsa-pkcs1-sealed.ahu
$GEN assemble 5 s5.der testdata/wire-profile-0.1/ml-dsa-sealed.ahu
```

`gen manifest <id> <out>` writes the hand-assembled manifest octets for
bundle id `…<id>`; `gen assemble <id> <seal.der> <out.ahu>` wraps a seal made
over them into the hand-assembled container. Then update the checksums here
and in `crates/ahu/tests/wire_profile.rs`.

## Delta vectors — a generation, the next, and the delta between them

`delta-base.ahu`, `delta-target.ahu` and `delta.ahu` exercise a delta that
names its target (format spec §4.1). All three are hand-assembled by the
generator and sealed with the P-256 seal certificate above; scope, window,
producer and `created_at` are those of `minimal-full.ahu`. Applying
`delta.ahu` to `delta-base.ahu` gives `delta-target.ahu`, byte for byte.

| Field | `delta-base.ahu` | `delta-target.ahu` | `delta.ahu` |
|---|---|---|---|
| Size | 1173 bytes | 1174 bytes | 2132 bytes |
| bundle_id | `…000000000006` | `…000000000007` | `…000000000008` |
| bundle_type | 0 (full) | 0 (full) | 1 (delta) |
| epoch | 1 | 2 | 2 |
| Manifest section | offset 64, length 275 | offset 64, length 275 | offset 64, length 1264 |
| Manifest SHA-256 | `e2005a2df989c0eb95edb4dd79e7e77d0b5245064305961e6197b2f7368926bc` | `5a1c68035e4f9432ee9e05cc8ecc74400d23789c58a1905d5da1047a10c8f2c3` | `085dcfcd29fa206cb7f71935e3803490d66bccec20f65d846a41ffdf1100a04c` |
| Seal section | offset 339, length 587 | offset 339, length 587 | offset 1328, length 588 |
| Index section | offset 926, 3 records | offset 926, 3 records | offset 1916, 3 records |
| Data section | offset 1070, length 103 | offset 1070, length 104 | offset 2060, length 72 |
| continuity | `{3: 0}` | `{3: 0}` | `{1: base, 2: base, 3: 1}`, base = the SHA-256 of `delta-base.ahu`'s manifest |

Entry keys are SHA-256 of the preimage; all discriminators are 0.

| Preimage | Entry key | In the base | In the target | In the delta |
|---|---|---|---|---|
| `wire-profile-0.1/delta/kept` | `02dc05ea…8407698e` | `…/kept/good` | the same | not carried |
| `wire-profile-0.1/delta/removed` | `1b827f15…9b36d7a1` | `…/removed/good` | absent | record 0: flags `0x0004` (`TOMBSTONE`), offset 0, length 0 |
| `wire-profile-0.1/delta/replaced` | `8d4c5bc5…7631934f` | `…/replaced/good` | `…/replaced/revoked` | record 1: `…/replaced/revoked`, offset 0, length 39 |
| `wire-profile-0.1/delta/added` | `dd6236f9…d1ee83e0` | absent | `…/added/good` | record 2: `…/added/good`, offset 39, length 33 |

Payloads are the octets `wire-profile-0.1/delta/` followed by the suffix
shown. The delta's manifest has key 13 (extensions), a map of two byte
strings in deterministic CBOR key order — the shorter key first:

| Extension | Value |
|---|---|
| `ahu.delta.target-seal` | the 587-octet seal section of `delta-target.ahu` |
| `ahu.delta.target-manifest` | the 275-octet manifest section of `delta-target.ahu` |

The delta's own bundle id is a fixed value. The format leaves a delta's
identity to its producer, and the reference writer derives its own, so the
writer is compared with this vector on everything but that field.

## Generation instructions

The vectors are produced by `gen/`, a standalone Cargo package that is
deliberately **not** a member of the hoike workspace and shares no code with
the `ahu` crate (no `BundleBuilder`, no `Manifest::to_cbor`): every byte —
header, CBOR manifest, index, data, X.509 seal certificate, and the CMS
`SignedData` seal — is hand-assembled from the layout documented in
`ahu-format-spec.md` and RFC 5652. Its only dependencies are SHA-256, P-256
signing, and hex. (The RSA and ML-DSA seals of the externally sealed vectors
above are the one part it does not make.)

Regenerate from the repository root:

```sh
cargo run --manifest-path testdata/wire-profile-0.1/gen/Cargo.toml
```

All inputs are fixed constants in `gen/src/main.rs` (seal key seed, cert
validity window, UUIDs, hash preimages, payloads), and ECDSA signing is
deterministic (RFC 6979), so regeneration reproduces the committed bytes
exactly. If any constant changes, regenerate and update this README, the
checksums in `crates/ahu/tests/wire_profile.rs`, and the tests' expected
decoded values together.
