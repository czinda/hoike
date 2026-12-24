//! Golden wire-profile vectors for the frozen ahu 0.1 profile (F12).
//!
//! The fixtures under `testdata/wire-profile-0.1/` were hand-assembled
//! independently of `BundleBuilder` — see the fixture README for the layout,
//! decoded field values, checksums, and generation instructions. These tests
//! pin the profile the way the reference reader actually enforces it:
//!
//! * file header `FORMAT_MAJOR = 0`, `FORMAT_MINOR = 1` — distinct from the
//!   CBOR manifest `format_version = 1` and the package version 0.2;
//! * index records sorted lexicographically by `(entry_key, discriminator)`
//!   with duplicate-pair rejection, discriminator at bytes 46–47;
//! * detached CMS `SignedData` over `id-data` with the `content-type` and
//!   `message-digest` signed attributes required;
//! * the seal algorithms beyond ECDSA P-256 — RSASSA-PSS, RSASSA-PKCS1-v1_5
//!   and ML-DSA — on seals made by OpenSSL, so the reader is held to another
//!   implementation's bytes and not only to the workspace's own writer.
//!
//! Verification of these immutable vectors uses a fixed test time inside the
//! recorded seal-certificate window; production clocks stay real.

/// Fixed verification time (2027-01-15T08:00:00Z) inside the recorded
/// seal-certificate validity window 2023-11-14 .. 2039-09-18. Immutable
/// vectors only.
const FIXED_TEST_TIME: u64 = 1_800_000_000;

/// README-recorded SHA-256 checksums (`testdata/wire-profile-0.1/README.md`).
const MINIMAL_FULL_SHA256: &str =
    "3233a3e72fe2b2fe340c4d0b6a6c795e77bb6fb09f2e67ff3b7a339c3f57b93c";
const DUAL_ALGORITHM_SHA256: &str =
    "9803d3feffa6bdbaef12cdd1d0f5e41402bad7866f669e519242158e2a58ea23";
const SEAL_CERT_SHA256: &str = "64ed217c144a554dd25c7ba0ee86c8968aee3426ba72c90c7b76df5b73d4ea32";

/// Vectors 6 to 8: a generation, the one after it, and the delta between
/// them (§4.1).
const DELTA_BASE_SHA256: &str = "0bf879ef6286981a34c2b4a638fc038e27311ba7cafcc140b6c59d3a928def1b";
const DELTA_TARGET_SHA256: &str =
    "6e5daa43a9149b2fb0f0bae415442fe68e21048c48ed7e9585ea6f7686dde681";
const DELTA_SHA256: &str = "ecb05074b271481e7850de865251344c17fabb86acc515e50eb89df125e7a13a";
const DELTA_BASE_MANIFEST_SHA256: &str =
    "e2005a2df989c0eb95edb4dd79e7e77d0b5245064305961e6197b2f7368926bc";
const DELTA_TARGET_MANIFEST_SHA256: &str =
    "5a1c68035e4f9432ee9e05cc8ecc74400d23789c58a1905d5da1047a10c8f2c3";

/// Externally sealed vectors: (file, SHA-256, bundle id octet, seal
/// certificate, seal algorithm, manifest digest, signer key).
const SEALED_VECTORS: [(&str, &str, u8, &str, &str, &str, &str); 3] = [
    (
        "rsa-pss-sealed.ahu",
        "d6aabc2c206859421e8fb036e0ab92c32a23670642d83844c5fbc71d83128ea1",
        3,
        "rsa-seal-cert.der",
        "rsa-pss-sha384",
        "sha384",
        "rsa-3072",
    ),
    (
        "rsa-pkcs1-sealed.ahu",
        "1df8229ff3a2e15f82d47115af1b74de22ba8a0cee4369885094ceae3b169873",
        4,
        "rsa-seal-cert.der",
        "rsa-pkcs1-sha256",
        "sha256",
        "rsa-3072",
    ),
    (
        "ml-dsa-sealed.ahu",
        "2462fbd62a1e893d8fca6b13d87a3c7e1179b064f2a5ea636f196ef8162b33db",
        5,
        "ml-dsa-seal-cert.der",
        "ml-dsa-87",
        "sha512",
        "ml-dsa-87",
    ),
];
const RSA_SEAL_CERT_SHA256: &str =
    "e92a6b65e53c54be650465a9bce7c804f3242558363edbe81cb2b1d5a1a84091";
const ML_DSA_SEAL_CERT_SHA256: &str =
    "03fa6a77a6b7f3604cbfeab0b7f072678782986963db4de33676d408d7d885dc";

fn fixture(name: &str) -> Vec<u8> {
    let path = format!(
        "{}/../../testdata/wire-profile-0.1/{name}",
        env!("CARGO_MANIFEST_DIR")
    );
    std::fs::read(path).unwrap_or_else(|e| panic!("read fixture {name}: {e}"))
}

fn hex_sha256(bytes: &[u8]) -> String {
    use sha2::{Digest, Sha256};
    hex::encode(Sha256::digest(bytes))
}

fn sha256_of(bytes: &[u8]) -> [u8; 32] {
    use sha2::{Digest, Sha256};
    Sha256::digest(bytes).into()
}

/// SHA-256 over the documented preimage standing in for SHA-256(DER of
/// CertID); the container treats the key as opaque.
fn minimal_entry_key() -> [u8; 32] {
    sha256_of(b"wire-profile-0.1/minimal/certid")
}

fn dual_entry_key() -> [u8; 32] {
    sha256_of(b"wire-profile-0.1/dual/certid")
}

#[test]
fn dual_algorithm_pairs_follow_documented_order() {
    use ahu::{ALG_DISC_DEFAULT, ALG_DISC_ML_DSA_87};

    let bytes = fixture("dual-algorithm.ahu");
    assert_eq!(hex_sha256(&bytes), DUAL_ALGORITHM_SHA256);

    let bundle = ahu::Bundle::from_bytes(&bytes).unwrap();
    assert_eq!(
        (bundle.header.format_major, bundle.header.format_minor),
        (0, 1)
    );
    assert_eq!(bundle.manifest.format_version, 1);
    assert_eq!(bundle.index.len(), 2);
    assert_eq!(bundle.manifest.entry_count, 2);

    // Same entry key, one record per algorithm variant, in the documented
    // ascending (entry_key, discriminator) order: 0 (default) then 4
    // (ML-DSA-87).
    let key = dual_entry_key();
    assert_eq!(bundle.index[0].entry_key, key);
    assert_eq!(bundle.index[1].entry_key, key);
    assert_eq!(bundle.index[0].discriminator, ALG_DISC_DEFAULT);
    assert_eq!(bundle.index[1].discriminator, ALG_DISC_ML_DSA_87);
    ahu::index::validate_sort_order(&bundle.index).unwrap();

    // Each discriminator serves its own payload.
    assert_eq!(
        bundle.lookup(&key).unwrap(),
        b"wire-profile-0.1/dual/response/ecdsa".as_slice()
    );
    assert_eq!(
        bundle
            .lookup_preferred(&key, &[ALG_DISC_ML_DSA_87])
            .unwrap(),
        b"wire-profile-0.1/dual/response/mldsa87".as_slice()
    );

    // Independent byte inspection of the index section: the header carries
    // index_offset at bytes 32..40 (big-endian); within each 48-byte record
    // the entry key is at +0..32, data_offset +32..40, data_length +40..44,
    // flags +44..46, discriminator +46..48.
    let index_offset = u64::from_be_bytes(bytes[32..40].try_into().unwrap()) as usize;
    assert_eq!(index_offset, bundle.header.index_offset as usize);
    let data_offset = u64::from_be_bytes(bytes[48..56].try_into().unwrap()) as usize;
    let payloads = [
        (0u16, "wire-profile-0.1/dual/response/ecdsa".as_bytes()),
        (4u16, "wire-profile-0.1/dual/response/mldsa87".as_bytes()),
    ];
    for (i, (disc, payload)) in payloads.iter().enumerate() {
        let record = &bytes[index_offset + i * 48..index_offset + (i + 1) * 48];
        assert_eq!(&record[0..32], &key[..], "record {i} entry key");
        assert_eq!(
            u16::from_be_bytes(record[44..46].try_into().unwrap()),
            0,
            "record {i} flags"
        );
        assert_eq!(
            u16::from_be_bytes(record[46..48].try_into().unwrap()),
            *disc,
            "record {i} discriminator at index offset +46"
        );
        let entry_offset = u64::from_be_bytes(record[32..40].try_into().unwrap()) as usize;
        let entry_length = u32::from_be_bytes(record[40..44].try_into().unwrap()) as usize;
        assert_eq!(
            &bytes[data_offset + entry_offset..data_offset + entry_offset + entry_length],
            *payload,
            "record {i} payload"
        );
    }
}

/// The three delta vectors, checked against their recorded checksums.
fn delta_vectors() -> (Vec<u8>, Vec<u8>, Vec<u8>) {
    let (base, target, delta) = (
        fixture("delta-base.ahu"),
        fixture("delta-target.ahu"),
        fixture("delta.ahu"),
    );
    assert_eq!(hex_sha256(&base), DELTA_BASE_SHA256);
    assert_eq!(hex_sha256(&target), DELTA_TARGET_SHA256);
    assert_eq!(hex_sha256(&delta), DELTA_SHA256);
    (base, target, delta)
}

#[test]
fn delta_vector_decodes_as_documented() {
    use ahu::{BundleType, IndexFlags};

    let (base_bytes, target_bytes, delta_bytes) = delta_vectors();
    let base = ahu::Bundle::from_bytes(&base_bytes).unwrap();
    let target = ahu::Bundle::from_bytes(&target_bytes).unwrap();
    let delta = ahu::Bundle::from_bytes(&delta_bytes).unwrap();
    for bundle in [&base, &target, &delta] {
        ahu::verify_structure(bundle).unwrap();
    }
    assert_eq!(hex_sha256(&base.manifest_bytes), DELTA_BASE_MANIFEST_SHA256);
    assert_eq!(
        hex_sha256(&target.manifest_bytes),
        DELTA_TARGET_MANIFEST_SHA256
    );
    assert_eq!(base.manifest.ca_scopes[0].epoch, 1);
    assert_eq!(target.manifest.ca_scopes[0].epoch, 2);

    // The delta is the target's generation, marked as a delta on the base.
    assert_eq!(delta.manifest.bundle_type, BundleType::Delta);
    assert_eq!(delta.manifest.ca_scopes[0].epoch, 2);
    let base_digest = ahu::manifest_digest(&base.manifest_bytes);
    assert_eq!(delta.manifest.continuity.chain_length, 1);
    assert_eq!(
        delta.manifest.continuity.base_manifest_digest,
        Some(base_digest)
    );
    assert_eq!(
        delta.manifest.continuity.prev_manifest_digest,
        Some(base_digest)
    );
    let link = ahu::delta_link(&delta).unwrap().expect("names its target");
    assert_eq!(link.base, base_digest);
    assert_eq!(link.target, ahu::manifest_digest(&target.manifest_bytes));

    // Three records in index order: the removal, the replacement, the
    // addition. The record that did not change is not carried.
    let removed = sha256_of(b"wire-profile-0.1/delta/removed");
    let replaced = sha256_of(b"wire-profile-0.1/delta/replaced");
    let added = sha256_of(b"wire-profile-0.1/delta/added");
    let kept = sha256_of(b"wire-profile-0.1/delta/kept");
    assert_eq!(delta.manifest.entry_count, 3);
    assert_eq!(
        delta.index.iter().map(|r| r.entry_key).collect::<Vec<_>>(),
        vec![removed, replaced, added]
    );
    assert!(delta.index.iter().all(|r| r.entry_key != kept));
    assert_eq!(delta.index[0].flags, IndexFlags::TOMBSTONE);
    assert_eq!(
        (delta.index[0].data_offset, delta.index[0].data_length),
        (0, 0)
    );
    assert_eq!(
        delta.entry_bytes(&delta.index[1]).unwrap(),
        b"wire-profile-0.1/delta/replaced/revoked".as_slice()
    );
    assert_eq!(
        delta.entry_bytes(&delta.index[2]).unwrap(),
        b"wire-profile-0.1/delta/added/good".as_slice()
    );

    // The same from the bytes: flags of the first record at index +44..46.
    let index_offset = u64::from_be_bytes(delta_bytes[32..40].try_into().unwrap()) as usize;
    assert_eq!(
        u16::from_be_bytes(
            delta_bytes[index_offset + 44..index_offset + 46]
                .try_into()
                .unwrap()
        ),
        0x0004
    );

    // Extensions (manifest key 13) in deterministic CBOR key order: the
    // shorter key first. Each carries the target's section verbatim.
    let find = |needle: &[u8]| {
        delta
            .manifest_bytes
            .windows(needle.len())
            .position(|w| w == needle)
            .unwrap()
    };
    assert!(find(b"ahu.delta.target-seal") < find(b"ahu.delta.target-manifest"));
    let carried_manifest = find(&target.manifest_bytes);
    let carried_seal = find(&target.seal_bytes);
    assert!(carried_seal < carried_manifest);
}

#[test]
fn delta_vector_materializes_the_target_byte_for_byte() {
    let (base_bytes, target_bytes, delta_bytes) = delta_vectors();
    let base = ahu::Bundle::from_bytes(&base_bytes).unwrap();
    let delta = ahu::Bundle::from_bytes(&delta_bytes).unwrap();

    // The reader, given another implementation's base and delta, rebuilds
    // that implementation's target exactly — layout, manifest and seal.
    assert_eq!(ahu::materialize(&base, &delta).unwrap(), target_bytes);

    // Not on any other bundle: the target itself, or an unrelated one.
    let target = ahu::Bundle::from_bytes(&target_bytes).unwrap();
    assert!(ahu::materialize(&target, &delta).is_err());
    let unrelated = ahu::Bundle::from_bytes(&fixture("minimal-full.ahu")).unwrap();
    assert!(ahu::materialize(&unrelated, &delta).is_err());
}

#[test]
fn the_writer_builds_the_delta_vector() {
    let (base_bytes, target_bytes, delta_bytes) = delta_vectors();
    let base = ahu::Bundle::from_bytes(&base_bytes).unwrap();
    let target = ahu::Bundle::from_bytes(&target_bytes).unwrap();
    let vector = ahu::Bundle::from_bytes(&delta_bytes).unwrap();

    let built = ahu::build_delta(&base, &target, |_| Ok(vector.seal_bytes.clone())).unwrap();
    let built = ahu::Bundle::from_bytes(&built).unwrap();

    // Everything but the bundle id, which the format leaves to the producer:
    // the same manifest octets, the same index and the same data.
    assert_ne!(built.manifest.bundle_id, vector.manifest.bundle_id);
    let mut manifest = built.manifest.clone();
    manifest.bundle_id = vector.manifest.bundle_id;
    assert_eq!(manifest.to_cbor(), vector.manifest_bytes);
    assert_eq!(built.index, vector.index);
    let payloads = |bundle: &ahu::Bundle| -> Vec<Vec<u8>> {
        bundle
            .index
            .iter()
            .filter(|r| !r.is_tombstone())
            .map(|r| bundle.entry_bytes(r).unwrap().to_vec())
            .collect()
    };
    assert_eq!(payloads(&built), payloads(&vector));
    assert_eq!(ahu::materialize(&base, &built).unwrap(), target_bytes);
}

#[test]
fn a_delta_that_does_not_produce_its_manifest_is_refused() {
    let (base_bytes, _, delta_bytes) = delta_vectors();
    let base = ahu::Bundle::from_bytes(&base_bytes).unwrap();
    let vector = ahu::Bundle::from_bytes(&delta_bytes).unwrap();

    // The vector's manifest and extensions around records that differ by
    // one payload octet: well formed, and naming a target it does not make.
    let mut builder = ahu::BundleBuilder::new(vector.manifest.clone());
    for record in &vector.index {
        if record.is_tombstone() {
            builder.add_tombstone(record.entry_key, record.discriminator);
        } else {
            let mut payload = vector.entry_bytes(record).unwrap().to_vec();
            if record.entry_key == sha256_of(b"wire-profile-0.1/delta/added") {
                payload[0] ^= 1;
            }
            builder.add_record(
                record.entry_key,
                record.discriminator,
                record.flags,
                payload,
            );
        }
    }
    let forged = builder.build(|_| Ok(vector.seal_bytes.clone())).unwrap();
    let forged = ahu::Bundle::from_bytes(&forged).unwrap();
    ahu::verify_structure(&forged).unwrap();
    assert!(ahu::materialize(&base, &forged).is_err());
}

#[cfg(feature = "seal-verify")]
mod seal_verified {
    use super::*;

    #[test]
    fn the_materialized_target_carries_the_pinned_seal() {
        let (base_bytes, _, delta_bytes) = delta_vectors();
        let seal_cert = fixture("seal-cert.der");
        let base = ahu::Bundle::from_bytes(&base_bytes).unwrap();
        let delta = ahu::Bundle::from_bytes(&delta_bytes).unwrap();
        let target = ahu::materialize(&base, &delta).unwrap();
        let target = ahu::Bundle::from_bytes(&target).unwrap();
        // What a reader admits is the target, under the target's own seal.
        // The delta's seal verifies too, and nothing relies on it.
        for bundle in [&base, &target, &delta] {
            ahu::verify_seal_with_pins(
                &bundle.manifest_bytes,
                &bundle.seal_bytes,
                std::slice::from_ref(&seal_cert),
                FIXED_TEST_TIME,
            )
            .unwrap();
        }
    }

    #[test]
    fn independent_0_1_vectors_decode() {
        use ahu::{BundleType, Completeness, ResponderIdType};
        use uuid::Uuid;

        let seal_cert = fixture("seal-cert.der");
        assert_eq!(hex_sha256(&seal_cert), SEAL_CERT_SHA256);

        // ── minimal-full.ahu ────────────────────────────────────────────
        let bytes = fixture("minimal-full.ahu");
        assert_eq!(hex_sha256(&bytes), MINIMAL_FULL_SHA256);

        let bundle = ahu::Bundle::from_bytes(&bytes).unwrap();
        assert_eq!(
            (bundle.header.format_major, bundle.header.format_minor),
            (0, 1)
        );
        assert_eq!(bundle.manifest.format_version, 1);

        // Decoded fields per the fixture README.
        assert_eq!(
            bundle.manifest.bundle_id,
            Uuid::parse_str("01939f6e-b000-7000-8000-000000000001").unwrap()
        );
        assert_eq!(bundle.manifest.producer_id, "wire-profile-0.1");
        assert_eq!(bundle.manifest.created_at, 1_800_000_000);
        assert_eq!(bundle.manifest.bundle_type, BundleType::Full);
        assert_eq!(bundle.manifest.entry_count, 1);
        assert_eq!(bundle.manifest.window.produced_at, 1_800_000_000);
        assert_eq!(bundle.manifest.window.this_update_min, 1_800_000_000);
        assert_eq!(bundle.manifest.window.next_update_min, 1_800_086_400);
        assert_eq!(bundle.manifest.window.next_update_max, 1_800_093_600);
        assert!(bundle.manifest.continuity.prev_manifest_digest.is_none());
        assert!(bundle.manifest.continuity.base_manifest_digest.is_none());
        assert_eq!(bundle.manifest.continuity.chain_length, 0);
        assert!(bundle.manifest.shard.is_none());
        assert!(bundle.manifest.compression.is_none());
        assert!(bundle.manifest.extensions.is_none());

        let scope = &bundle.manifest.ca_scopes[0];
        assert_eq!(
            scope.hash_algorithm,
            vec![0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x01] // SHA-256 OID
        );
        assert_eq!(
            scope.issuer_name_hash,
            sha256_of(b"wire-profile-0.1/issuer-name").to_vec()
        );
        assert_eq!(
            scope.issuer_key_hash,
            sha256_of(b"wire-profile-0.1/issuer-key").to_vec()
        );
        assert_eq!(scope.epoch, 1);
        assert_eq!(scope.responder_id.id_type, ResponderIdType::ByKey);
        assert_eq!(
            scope.responder_id.value,
            sha256_of(b"wire-profile-0.1/responder-key")[..20].to_vec()
        );
        assert_eq!(
            scope.signature_algorithm,
            vec![0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x04, 0x03, 0x02] // ECDSA-with-SHA256 OID
        );
        assert_eq!(scope.completeness, Completeness::AuthoritativeComplete);

        let result = ahu::verify_structure(&bundle).unwrap();
        assert!(result.index_digest_ok);
        assert!(result.data_digest_ok);
        assert!(result.sort_order_ok);
        assert!(result.entry_bounds_ok);
        assert!(result.entry_count_matches);
        assert!(result.seal_present);

        let key = minimal_entry_key();
        assert_eq!(
            bundle.lookup(&key).unwrap(),
            b"wire-profile-0.1/minimal/response".as_slice()
        );

        // The hand encoding is the canonical deterministic CBOR encoding.
        assert_eq!(bundle.manifest_bytes, bundle.manifest.to_cbor());

        // The seal authenticates the manifest under the recorded certificate
        // at the fixed test time inside its window.
        ahu::verify_seal(&bundle.manifest_bytes, &bundle.seal_bytes).unwrap();
        ahu::verify_seal_with_pins(
            &bundle.manifest_bytes,
            &bundle.seal_bytes,
            std::slice::from_ref(&seal_cert),
            FIXED_TEST_TIME,
        )
        .unwrap();

        // ── dual-algorithm.ahu ──────────────────────────────────────────
        let bytes = fixture("dual-algorithm.ahu");
        assert_eq!(hex_sha256(&bytes), DUAL_ALGORITHM_SHA256);

        let bundle = ahu::Bundle::from_bytes(&bytes).unwrap();
        assert_eq!(
            (bundle.header.format_major, bundle.header.format_minor),
            (0, 1)
        );
        assert_eq!(bundle.manifest.format_version, 1);
        assert_eq!(
            bundle.manifest.bundle_id,
            Uuid::parse_str("01939f6e-b000-7000-8000-000000000002").unwrap()
        );
        assert_eq!(bundle.manifest.entry_count, 2);
        assert_eq!(bundle.index.len(), 2);
        ahu::verify_structure(&bundle).unwrap();
        ahu::verify_seal_with_pins(
            &bundle.manifest_bytes,
            &bundle.seal_bytes,
            &[seal_cert],
            FIXED_TEST_TIME,
        )
        .unwrap();
    }

    /// RSA- and ML-DSA-sealed bundles whose seals OpenSSL made: the reader
    /// names the algorithm, binds the manifest digest to it, and trusts the
    /// seal under its own certificate only.
    #[test]
    fn rsa_and_ml_dsa_sealed_vectors_verify() {
        use uuid::Uuid;

        assert_eq!(
            hex_sha256(&fixture("rsa-seal-cert.der")),
            RSA_SEAL_CERT_SHA256
        );
        assert_eq!(
            hex_sha256(&fixture("ml-dsa-seal-cert.der")),
            ML_DSA_SEAL_CERT_SHA256
        );
        let p256_cert = fixture("seal-cert.der");

        for (file, sha256, id, cert, algorithm, digest, signer_key) in SEALED_VECTORS {
            let bytes = fixture(file);
            assert_eq!(hex_sha256(&bytes), sha256, "{file}");
            let bundle = ahu::Bundle::from_bytes(&bytes).unwrap();
            assert_eq!(
                (bundle.header.format_major, bundle.header.format_minor),
                (0, 1),
                "{file}: a new seal algorithm is not a new format version"
            );
            assert_eq!(
                bundle.manifest.bundle_id,
                Uuid::parse_str(&format!("01939f6e-b000-7000-8000-00000000000{id}")).unwrap()
            );
            assert_eq!(bundle.manifest.entry_count, 1);
            ahu::verify_structure(&bundle).unwrap();
            assert_eq!(
                bundle
                    .lookup(&sha256_of(b"wire-profile-0.1/sealed/certid"))
                    .unwrap_or_else(|| panic!("{file}: entry not found")),
                b"wire-profile-0.1/sealed/response".as_slice()
            );

            let cert = fixture(cert);
            let seal = ahu::verify_seal_with_pins(
                &bundle.manifest_bytes,
                &bundle.seal_bytes,
                std::slice::from_ref(&cert),
                FIXED_TEST_TIME,
            )
            .unwrap_or_else(|e| panic!("{file}: {e}"));
            assert_eq!(seal.signature_algorithm, algorithm, "{file}");
            assert_eq!(seal.digest_algorithm, digest, "{file}");
            assert_eq!(seal.signer_key, signer_key, "{file}");
            assert_eq!(seal.signer_sha256, hex_sha256(&cert), "{file}");

            // Another pinned signer does not authenticate it …
            assert!(
                ahu::verify_seal_with_pins(
                    &bundle.manifest_bytes,
                    &bundle.seal_bytes,
                    std::slice::from_ref(&p256_cert),
                    FIXED_TEST_TIME,
                )
                .is_err(),
                "{file}: verified under the P-256 vector's certificate"
            );
            // … the seal covers every manifest octet …
            let mut manifest = bundle.manifest_bytes.clone();
            *manifest.last_mut().unwrap() ^= 1;
            assert!(
                ahu::verify_seal(&manifest, &bundle.seal_bytes).is_err(),
                "{file}: verified over a changed manifest"
            );
            // … and every signature octet.
            let mut seal_bytes = bundle.seal_bytes.clone();
            *seal_bytes.last_mut().unwrap() ^= 1;
            assert!(
                ahu::verify_seal(&bundle.manifest_bytes, &seal_bytes).is_err(),
                "{file}: verified with a changed signature"
            );
            // The certificate window is enforced for every key type.
            assert!(
                ahu::verify_seal_with_pins(
                    &bundle.manifest_bytes,
                    &bundle.seal_bytes,
                    std::slice::from_ref(&cert),
                    2_200_000_001,
                )
                .is_err(),
                "{file}: verified after the seal certificate expired"
            );
        }
    }

    #[test]
    fn cms_profile_attributes_are_required() {
        use ahu::IndexRecord;
        use der::{Decode, Encode};

        fn rec(key_byte: u8, discriminator: u16) -> IndexRecord {
            let mut entry_key = [0u8; 32];
            entry_key[0] = key_byte;
            IndexRecord {
                entry_key,
                data_offset: 0,
                data_length: 1,
                flags: ahu::IndexFlags::empty(),
                discriminator,
            }
        }

        // A duplicate (entry_key, discriminator) pair is rejected.
        let duplicate_pair = [rec(0x01, 0), rec(0x01, 0)];
        assert!(ahu::index::validate_sort_order(&duplicate_pair).is_err());

        // Equal keys with descending discriminators are not in sorted order.
        let reversed_pair = [rec(0x01, 4), rec(0x01, 0)];
        assert!(ahu::index::validate_sort_order(&reversed_pair).is_err());

        // Distinct discriminators for one key decode in the documented
        // order, including a value this profile does not assign: preserved
        // and included in ordering, without implying algorithm support.
        let distinct = [rec(0x01, 0), rec(0x01, 4), rec(0x02, 0x7bc4)];
        assert!(ahu::index::validate_sort_order(&distinct).is_ok());
        assert_eq!(distinct[2].discriminator, 0x7bc4);

        // Independently inspect the fixture's CMS content type, then prove
        // the reader requires id-data: rebuild the same seal with a
        // different eContentType and the verifier must reject it.
        let bytes = fixture("minimal-full.ahu");
        let bundle = ahu::Bundle::from_bytes(&bytes).unwrap();

        let content_info = cms::content_info::ContentInfo::from_der(&bundle.seal_bytes).unwrap();
        assert_eq!(
            content_info.content_type.to_string(),
            "1.2.840.113549.1.7.2"
        );
        let mut signed_data = content_info
            .content
            .decode_as::<cms::signed_data::SignedData>()
            .unwrap();
        assert_eq!(
            signed_data.encap_content_info.econtent_type.to_string(),
            "1.2.840.113549.1.7.1" // id-data
        );
        assert!(signed_data.encap_content_info.econtent.is_none()); // detached
        assert_eq!(signed_data.signer_infos.0.len(), 1);
        assert_eq!(signed_data.digest_algorithms.len(), 1);

        // Everything else unchanged, a non-id-data eContentType must fail
        // verification.
        signed_data.encap_content_info.econtent_type =
            der::asn1::ObjectIdentifier::new_unwrap("1.2.840.113549.1.7.2");
        let signed_data_der = der::Encode::to_der(&signed_data).unwrap();
        let mismatched_content_type_seal = cms::content_info::ContentInfo {
            content_type: der::asn1::ObjectIdentifier::new_unwrap("1.2.840.113549.1.7.2"),
            content: der::Any::from_der(&signed_data_der).unwrap(),
        }
        .to_der()
        .unwrap();
        // Only the eContentType differs; the signed attributes (including
        // the content-type attribute value id-data) are untouched.
        assert_ne!(&mismatched_content_type_seal[..], &bundle.seal_bytes[..]);
        assert!(ahu::verify_seal(&bundle.manifest_bytes, &mismatched_content_type_seal).is_err());
    }
}
