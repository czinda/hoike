//! What a lookup hands the serving path beside the stored response: its
//! SHA-256 (the HTTP `ETag`), the generation's window as HTTP dates, and what
//! the response states about the certificate.
//!
//! The digest and the statement are kept once found, so these tests ask for
//! each record more than once and in more than one order: a remembered value
//! must be the record's own, and must not outlive the generation.

use std::cell::{Cell, RefCell};

use ahu::{
    BundleBuilder, BundleType, CaScope, Completeness, Continuity, Integrity, Manifest, ResponderId,
    ResponderIdType, Window,
};
use hoike_core::{LookupResult, ParsedCertId, Resolution, ResponderState, ServedStatus};
use sha2::{Digest, Sha256};

const NAME_HASH: [u8; 32] = [0xAA; 32];
const KEY_HASH: [u8; 32] = [0xBB; 32];

/// FIPS 180 test vectors.
const ABC: &[u8] = b"abc";
const ABC_SHA256: &str = "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad";
const TWO_BLOCKS: &[u8] = b"abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq";
const TWO_BLOCKS_SHA256: &str = "248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1";
const MILLION_A_SHA256: &str = "cdc76e5c9914fb9281a1c7e284d73e67f1809a48a497200e046d39ccc7112cd0";

fn bundle(epoch: u64, entries: &[([u8; 32], &[u8])]) -> Vec<u8> {
    let manifest = Manifest {
        format_version: 1,
        bundle_id: uuid::Uuid::nil(),
        producer_id: "test".into(),
        created_at: 4102444800,
        bundle_type: BundleType::Full,
        ca_scopes: vec![CaScope {
            hash_algorithm: vec![0x01],
            issuer_name_hash: NAME_HASH.to_vec(),
            issuer_key_hash: KEY_HASH.to_vec(),
            epoch,
            responder_id: ResponderId {
                id_type: ResponderIdType::ByKey,
                value: vec![0xCC; 20],
            },
            responder_chain: None,
            signature_algorithm: vec![0x02],
            completeness: Completeness::AuthoritativeComplete,
        }],
        // 2100-01-01 and the day after.
        window: Window {
            produced_at: 4102444800,
            this_update_min: 4102444800,
            next_update_min: 4102531200,
            next_update_max: 4102538400,
        },
        integrity: Integrity {
            index_digest: [0; 32],
            data_digest: [0; 32],
        },
        entry_count: 0,
        continuity: Continuity {
            prev_manifest_digest: None,
            base_manifest_digest: None,
            chain_length: 0,
        },
        shard: None,
        compression: None,
        extensions: None,
    };
    let mut builder = BundleBuilder::new(manifest);
    for (key, data) in entries {
        builder.add_entry(*key, data.to_vec());
    }
    builder.build(|m| Ok(Sha256::digest(m).to_vec())).unwrap()
}

/// A responder serving the newest bundle in a fresh directory.
fn serve(first: &[u8]) -> (ResponderState, tempfile::TempDir) {
    let dir = tempfile::tempdir().unwrap();
    std::fs::write(dir.path().join("epoch-1.ahu"), first).unwrap();
    let config_path = dir.path().join("hoike.toml");
    std::fs::write(
        &config_path,
        format!(
            r#"
[server]
mode = "edge"
listen = "127.0.0.1:0"

[storage]
bundle_dir = "{dir}"
state_db = "{dir}/state"
# Mocked seals: these tests are about lookups, not admission.
allow_unauthenticated_bundles = true
"#,
            dir = dir.path().display(),
        ),
    )
    .unwrap();
    let config = hoike_core::Config::from_file(&config_path).unwrap();
    hoike_core::StateStore::initialize(&config.storage.state_db.join("state.json")).unwrap();
    let guard = std::sync::Arc::new(
        hoike_core::StateDirectoryLock::acquire(&config.storage.state_db).unwrap(),
    );
    (ResponderState::load(config, guard).unwrap(), dir)
}

fn cert_id(entry_key: [u8; 32]) -> ParsedCertId {
    ParsedCertId {
        entry_key,
        certid_der: vec![],
        issuer_name_hash: NAME_HASH.to_vec(),
        issuer_key_hash: KEY_HASH.to_vec(),
        serial_number: vec![entry_key[0]],
        hash_alg_oid: "2.16.840.1.101.3.4.2.1".into(),
    }
}

fn hit(resolution: Resolution<'_>) -> LookupResult<'_> {
    match resolution {
        Resolution::Hit(result) => result,
        Resolution::Miss(_) => panic!("expected a hit, got a miss"),
        Resolution::OutOfScope => panic!("expected a hit, got out of scope"),
    }
}

/// Each record's own bytes and digest, asked for repeatedly and in turn.
fn assert_records(state: &ResponderState, records: &[([u8; 32], &[u8], &str)]) {
    let forward = records.iter();
    let backward = records.iter().rev();
    for (key, stored, sha256) in forward.clone().chain(backward).chain(forward) {
        let result = hit(state.resolve(&cert_id(*key), &[]));
        assert_eq!(
            result.response_bytes.len(),
            stored.len(),
            "record {:02x}",
            key[0]
        );
        assert!(
            &result.response_bytes[..] == *stored,
            "record {:02x}",
            key[0]
        );
        assert_eq!(
            hex::encode(result.response_digest),
            *sha256,
            "record {:02x}",
            key[0]
        );
    }
}

#[test]
fn a_hit_is_the_stored_response_with_its_sha256() {
    let (state, _dir) = serve(&bundle(1, &[([0x11; 32], ABC), ([0x22; 32], TWO_BLOCKS)]));
    assert_records(
        &state,
        &[
            ([0x11; 32], ABC, ABC_SHA256),
            ([0x22; 32], TWO_BLOCKS, TWO_BLOCKS_SHA256),
        ],
    );
}

/// Large responses (post-quantum signatures) are where hashing costs most;
/// a bundle of them is served the same way.
#[test]
fn a_hit_in_a_bundle_of_large_responses_is_the_stored_response_with_its_sha256() {
    let million_a = vec![b'a'; 1_000_000];
    let (state, _dir) = serve(&bundle(
        1,
        &[
            ([0x11; 32], ABC),
            ([0x22; 32], &million_a),
            ([0x33; 32], TWO_BLOCKS),
        ],
    ));
    assert_records(
        &state,
        &[
            ([0x11; 32], ABC, ABC_SHA256),
            ([0x22; 32], &million_a, MILLION_A_SHA256),
            ([0x33; 32], TWO_BLOCKS, TWO_BLOCKS_SHA256),
        ],
    );
}

#[test]
fn a_hit_carries_the_window_as_http_dates() {
    let (state, _dir) = serve(&bundle(1, &[([0x11; 32], ABC)]));
    let result = hit(state.resolve(&cert_id([0x11; 32]), &[]));
    assert_eq!(
        result.last_modified.map(|date| date.to_string()),
        Some("Fri, 01 Jan 2100 00:00:00 GMT".to_string())
    );
    assert_eq!(
        result.expires.map(|date| date.to_string()),
        Some("Sat, 02 Jan 2100 00:00:00 GMT".to_string())
    );
}

#[test]
fn what_a_response_states_is_asked_once_for_each_record() {
    let (state, _dir) = serve(&bundle(1, &[([0x11; 32], ABC), ([0x22; 32], TWO_BLOCKS)]));
    let asked: RefCell<Vec<Vec<u8>>> = RefCell::new(Vec::new());
    let classify = |response: &[u8]| {
        asked.borrow_mut().push(response.to_vec());
        if response == ABC {
            ServedStatus::Revoked
        } else {
            ServedStatus::Good
        }
    };

    for _ in 0..3 {
        let first = hit(state.resolve_classified(&cert_id([0x11; 32]), &[], classify));
        assert_eq!(first.status, Some(ServedStatus::Revoked));
        let second = hit(state.resolve_classified(&cert_id([0x22; 32]), &[], classify));
        assert_eq!(second.status, Some(ServedStatus::Good));
    }
    // Each record was read once, and it was the record asked for.
    assert_eq!(*asked.borrow(), vec![ABC.to_vec(), TWO_BLOCKS.to_vec()]);
}

/// A response that cannot be read is not read again on every request.
#[test]
fn an_undetermined_answer_is_not_asked_for_again() {
    let (state, _dir) = serve(&bundle(1, &[([0x11; 32], ABC)]));
    let asked = Cell::new(0);
    let classify = |_: &[u8]| {
        asked.set(asked.get() + 1);
        ServedStatus::Undetermined
    };
    for _ in 0..3 {
        let result = hit(state.resolve_classified(&cert_id([0x11; 32]), &[], classify));
        assert_eq!(result.status, Some(ServedStatus::Undetermined));
    }
    assert_eq!(asked.get(), 1);
}

/// A certificate that was good in one generation may be revoked in the
/// next: nothing remembered about a record survives its generation.
#[test]
fn a_new_generation_is_asked_again() {
    let (state, dir) = serve(&bundle(1, &[([0x11; 32], ABC)]));
    let good = |_: &[u8]| ServedStatus::Good;
    let result = hit(state.resolve_classified(&cert_id([0x11; 32]), &[], good));
    assert_eq!(result.status, Some(ServedStatus::Good));

    std::fs::write(
        dir.path().join("epoch-2.ahu"),
        bundle(2, &[([0x11; 32], TWO_BLOCKS)]),
    )
    .unwrap();
    state.reload().unwrap();

    let asked = Cell::new(0);
    let revoked = |_: &[u8]| {
        asked.set(asked.get() + 1);
        ServedStatus::Revoked
    };
    let result = hit(state.resolve_classified(&cert_id([0x11; 32]), &[], revoked));
    assert_eq!(result.status, Some(ServedStatus::Revoked));
    assert_eq!(asked.get(), 1);
    assert_eq!(hex::encode(result.response_digest), TWO_BLOCKS_SHA256);
}

/// Only a caller that counts statuses pays for finding them.
#[test]
fn a_plain_lookup_states_nothing() {
    let (state, _dir) = serve(&bundle(1, &[([0x11; 32], ABC)]));
    assert_eq!(hit(state.resolve(&cert_id([0x11; 32]), &[])).status, None);
    assert_eq!(
        state.lookup(&cert_id([0x11; 32]), &[]).unwrap().status,
        None
    );
    // ...and a plain lookup after a classified one still does not.
    let revoked = |_: &[u8]| ServedStatus::Revoked;
    hit(state.resolve_classified(&cert_id([0x11; 32]), &[], revoked));
    assert_eq!(hit(state.resolve(&cert_id([0x11; 32]), &[])).status, None);
}
