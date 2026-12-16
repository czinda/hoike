//! Two configured CA scopes that answer for the same serial under the same
//! (issuerNameHash, issuerKeyHash) is a misconfiguration — a re-keyed CA kept
//! alongside its predecessor, a cross-signed pair, a hierarchy migration left
//! half-done. Design §3.2 requires the responder answer from the first scope by
//! configuration order, log loudly, *and* expose the collision as a metric.
//! The count reaches the metric by riding out on `LookupResult`, so this test
//! pins the count and the answering scope together.

use ahu::{
    BundleBuilder, BundleType, CaScope, Completeness, Continuity, Integrity, Manifest, ResponderId,
    ResponderIdType, Window,
};
use sha2::{Digest, Sha256};
use uuid::Uuid;

const NAME_HASH: [u8; 32] = [0xAA; 32];
const KEY_HASH: [u8; 32] = [0xBB; 32];
const SHARED_ENTRY: [u8; 32] = [0x11; 32];

fn build_bundle(producer: &str, entries: &[([u8; 32], &[u8])]) -> Vec<u8> {
    let manifest = Manifest {
        format_version: 1,
        bundle_id: Uuid::nil(),
        producer_id: producer.into(),
        created_at: 4102444800,
        bundle_type: BundleType::Full,
        ca_scopes: vec![CaScope {
            hash_algorithm: vec![0x01],
            issuer_name_hash: NAME_HASH.to_vec(),
            issuer_key_hash: KEY_HASH.to_vec(),
            epoch: 1,
            responder_id: ResponderId {
                id_type: ResponderIdType::ByKey,
                value: vec![0xCC; 20],
            },
            responder_chain: None,
            signature_algorithm: vec![0x02],
            completeness: Completeness::AuthoritativeComplete,
        }],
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

fn cert_id(entry_key: [u8; 32], serial: u8) -> hoike_core::ParsedCertId {
    hoike_core::ParsedCertId {
        entry_key,
        certid_der: vec![],
        issuer_name_hash: NAME_HASH.to_vec(),
        issuer_key_hash: KEY_HASH.to_vec(),
        serial_number: vec![serial],
        hash_alg_oid: "2.16.840.1.101.3.4.2.1".to_string(),
    }
}

#[test]
fn colliding_scopes_answer_from_the_first_and_report_the_count() {
    let dir = tempfile::tempdir().unwrap();

    // `alpha` and `beta` both hold the shared serial; only `beta` holds 0x22,
    // so the single-scope case is checked against the same loaded state.
    std::fs::write(
        dir.path().join("alpha.ahu"),
        build_bundle("alpha", &[(SHARED_ENTRY, b"from-alpha")]),
    )
    .unwrap();
    std::fs::write(
        dir.path().join("beta.ahu"),
        build_bundle(
            "beta",
            &[(SHARED_ENTRY, b"from-beta"), ([0x22; 32], b"beta-only")],
        ),
    )
    .unwrap();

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
# Mocked seals exercise routing, not authenticated admission.
allow_unauthenticated_bundles = true

[[ca]]
label = "alpha"
bundle_file = "{dir}/alpha.ahu"

[[ca]]
label = "beta"
bundle_file = "{dir}/beta.ahu"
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
    let state = hoike_core::ResponderState::load(config, guard).unwrap();

    let collided = state.lookup(&cert_id(SHARED_ENTRY, 0x11), &[]).unwrap();
    assert_eq!(
        collided.scopes_matched, 2,
        "both configured scopes hold this serial"
    );
    assert_eq!(
        collided.ca_label, "alpha",
        "the first scope by configuration order answers"
    );
    assert_eq!(collided.response_bytes, b"from-alpha");

    // An ordinary single-scope hit must not look like a collision, or the
    // metric fires on every request in a multi-CA deployment.
    let single = state.lookup(&cert_id([0x22; 32], 0x22), &[]).unwrap();
    assert_eq!(single.scopes_matched, 1);
    assert_eq!(single.ca_label, "beta");
}
