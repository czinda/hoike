//! A CertID names its issuer with two hashes, and a scope is found by both.
//! They are two values: the octets of one never count towards the other,
//! whatever lengths a request gives them.

use ahu::{
    BundleBuilder, BundleType, CaScope, Completeness, Continuity, Integrity, Manifest, ResponderId,
    ResponderIdType, Window,
};
use hoike_core::{ParsedCertId, Resolution, ResponderState};
use sha2::{Digest, Sha256};

const ENTRY: [u8; 32] = [0x11; 32];

fn bundle(issuer_name_hash: &[u8], issuer_key_hash: &[u8]) -> Vec<u8> {
    let manifest = Manifest {
        format_version: 1,
        bundle_id: uuid::Uuid::nil(),
        producer_id: "test".into(),
        created_at: 4102444800,
        bundle_type: BundleType::Full,
        ca_scopes: vec![CaScope {
            hash_algorithm: vec![0x01],
            issuer_name_hash: issuer_name_hash.to_vec(),
            issuer_key_hash: issuer_key_hash.to_vec(),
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
    builder.add_entry(ENTRY, b"stored-response".to_vec());
    builder.build(|m| Ok(Sha256::digest(m).to_vec())).unwrap()
}

fn serve(bundle: &[u8]) -> (ResponderState, tempfile::TempDir) {
    let dir = tempfile::tempdir().unwrap();
    std::fs::write(dir.path().join("scope.ahu"), bundle).unwrap();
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
# Mocked seals: this test is about routing, not admission.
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

fn cert_id(issuer_name_hash: Vec<u8>, issuer_key_hash: Vec<u8>) -> ParsedCertId {
    ParsedCertId {
        entry_key: ENTRY,
        certid_der: vec![],
        issuer_name_hash,
        issuer_key_hash,
        serial_number: vec![0x11],
        hash_alg_oid: "2.16.840.1.101.3.4.2.1".into(),
    }
}

/// The scope: a name hash of 32 x AA and a key hash of AA then 31 x BB, so
/// that the boundary between them can move without changing the octets.
fn scope_hashes() -> (Vec<u8>, Vec<u8>) {
    let mut key_hash = vec![0xAA];
    key_hash.extend([0xBB; 31]);
    (vec![0xAA; 32], key_hash)
}

#[test]
fn the_scope_is_found_by_its_own_two_hashes() {
    let (name_hash, key_hash) = scope_hashes();
    let (state, _dir) = serve(&bundle(&name_hash, &key_hash));
    assert!(matches!(
        state.resolve(&cert_id(name_hash, key_hash), &[]),
        Resolution::Hit(_)
    ));
}

/// 33 x AA and 31 x BB are the same 64 octets as the scope's two hashes,
/// split one byte later. That CertID names no issuer this node serves.
#[test]
fn the_same_octets_split_elsewhere_name_no_scope() {
    let (name_hash, key_hash) = scope_hashes();
    let (state, _dir) = serve(&bundle(&name_hash, &key_hash));
    for (name, key) in [
        (vec![0xAA; 33], vec![0xBB; 31]),
        (vec![0xAA; 31], [vec![0xAA; 2], vec![0xBB; 31]].concat()),
        (Vec::new(), [name_hash.clone(), key_hash.clone()].concat()),
        ([name_hash.clone(), key_hash.clone()].concat(), Vec::new()),
    ] {
        assert!(
            matches!(
                state.resolve(&cert_id(name.clone(), key.clone()), &[]),
                Resolution::OutOfScope
            ),
            "name hash of {} octets, key hash of {}",
            name.len(),
            key.len()
        );
    }
}

/// Both hashes have to be the scope's: one of them names nothing.
#[test]
fn one_matching_hash_is_not_enough() {
    let (name_hash, key_hash) = scope_hashes();
    let (state, _dir) = serve(&bundle(&name_hash, &key_hash));
    for (name, key) in [
        (name_hash.clone(), vec![0xCC; 32]),
        (vec![0xCC; 32], key_hash.clone()),
        (key_hash.clone(), name_hash.clone()),
    ] {
        assert!(matches!(
            state.resolve(&cert_id(name, key), &[]),
            Resolution::OutOfScope
        ));
    }
}

/// Hashes longer than any digest a CertID can carry match nothing, and are
/// not a reason to fail.
#[test]
fn oversized_hashes_name_no_scope() {
    let (name_hash, key_hash) = scope_hashes();
    let (state, _dir) = serve(&bundle(&name_hash, &key_hash));
    for (name, key) in [
        (vec![0xAA; 300], key_hash.clone()),
        (name_hash.clone(), vec![0xBB; 300]),
        (vec![0xAA; 4000], vec![0xBB; 4000]),
    ] {
        assert!(matches!(
            state.resolve(&cert_id(name, key), &[]),
            Resolution::OutOfScope
        ));
    }
}
