//! Issue 62: the per-CA `issuer_name_hash` / `issuer_key_hash` settings were
//! documented as explicit routing and were never read. They are retired: a
//! configuration that sets either is refused, whatever the value, and
//! routing is what it always was — the scopes of each admitted manifest.

use ahu::{
    BundleBuilder, BundleType, CaScope, Completeness, Continuity, Integrity, Manifest, ResponderId,
    ResponderIdType, Window,
};
use hoike_core::Resolution;
use sha2::{Digest, Sha256};
use uuid::Uuid;

const SHA256_OID: [u8; 9] = [0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x01];
const SHA1_OID: [u8; 5] = [0x2B, 0x0E, 0x03, 0x02, 0x1A];

/// The two scopes a `certid_compat = "dual"` bundle carries for one issuer:
/// its SHA-256 and SHA-1 hash pairs.
fn scopes(issuer: u8) -> [(Vec<u8>, Vec<u8>, Vec<u8>); 2] {
    [
        (SHA256_OID.to_vec(), vec![issuer; 32], vec![issuer + 1; 32]),
        (SHA1_OID.to_vec(), vec![issuer; 20], vec![issuer + 1; 20]),
    ]
}

/// The entry key this fixture stores `serial` under in a scope.
fn entry_key(name_hash: &[u8], serial: u8) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(name_hash);
    hasher.update([serial]);
    hasher.finalize().into()
}

fn bundle(producer: &str, issuer: u8, serial: u8) -> Vec<u8> {
    let manifest = Manifest {
        format_version: 1,
        bundle_id: Uuid::nil(),
        producer_id: producer.into(),
        created_at: 4102444800,
        bundle_type: BundleType::Full,
        ca_scopes: scopes(issuer)
            .into_iter()
            .map(
                |(hash_algorithm, issuer_name_hash, issuer_key_hash)| CaScope {
                    hash_algorithm,
                    issuer_name_hash,
                    issuer_key_hash,
                    epoch: 1,
                    responder_id: ResponderId {
                        id_type: ResponderIdType::ByKey,
                        value: vec![0xCC; 20],
                    },
                    responder_chain: None,
                    signature_algorithm: vec![0x02],
                    completeness: Completeness::Partial,
                },
            )
            .collect(),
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
    for (_, name_hash, _) in scopes(issuer) {
        builder.add_entry(
            entry_key(&name_hash, serial),
            format!("{producer}-answer").into_bytes(),
        );
    }
    builder.build(|m| Ok(Sha256::digest(m).to_vec())).unwrap()
}

fn cert_id(name_hash: &[u8], key_hash: &[u8], serial: u8) -> hoike_core::ParsedCertId {
    hoike_core::ParsedCertId {
        entry_key: entry_key(name_hash, serial),
        certid_der: vec![],
        issuer_name_hash: name_hash.to_vec(),
        issuer_key_hash: key_hash.to_vec(),
        serial_number: vec![serial],
        hash_alg_oid: "2.16.840.1.101.3.4.2.1".into(),
    }
}

fn config_text(dir: &std::path::Path, alpha_extra: &str) -> String {
    format!(
        r#"
[server]
mode = "edge"
listen = "127.0.0.1:0"

[storage]
bundle_dir = "{dir}"
state_db = "{dir}/state"
allow_unauthenticated_bundles = true

[[ca]]
label = "alpha"
bundle_file = "{dir}/alpha.ahu"
{alpha_extra}

[[ca]]
label = "beta"
bundle_file = "{dir}/beta.ahu"
"#,
        dir = dir.display(),
    )
}

#[test]
fn a_configuration_that_sets_an_issuer_hash_is_refused_whatever_the_value() {
    let dir = tempfile::tempdir().unwrap();
    let matching_name = hex::encode([0x10u8; 32]);
    let matching_key = hex::encode([0x11u8; 32]);
    let cases: Vec<(&str, String)> = vec![
        (
            "a pair that matches the bundle",
            format!("issuer_name_hash = \"{matching_name}\"\nissuer_key_hash = \"{matching_key}\""),
        ),
        (
            "a pair that matches nothing",
            format!(
                "issuer_name_hash = \"{0}\"\nissuer_key_hash = \"{0}\"",
                hex::encode([0xEEu8; 32])
            ),
        ),
        (
            "the name hash alone",
            format!("issuer_name_hash = \"{matching_name}\""),
        ),
        (
            "the key hash alone",
            format!("issuer_key_hash = \"{matching_key}\""),
        ),
        (
            "a value that is not hex",
            "issuer_key_hash = \"not hex\"".into(),
        ),
        ("an empty value", "issuer_name_hash = \"\"".into()),
        (
            "a value that is not a string",
            "issuer_key_hash = 17".into(),
        ),
    ];
    for (name, extra) in cases {
        let path = dir.path().join("hoike.toml");
        let text = config_text(dir.path(), &extra);
        std::fs::write(&path, &text).unwrap();
        // `hoike check`, `hoike serve` and every reload read the file
        // through this one parser.
        let from_file = hoike_core::Config::from_file(&path)
            .err()
            .unwrap_or_else(|| panic!("{name}: must be refused"))
            .to_string();
        let from_text = toml::from_str::<hoike_core::Config>(&text)
            .err()
            .unwrap_or_else(|| panic!("{name}: must be refused"))
            .to_string();
        for message in [&from_file, &from_text] {
            assert!(
                message.contains("are not CA settings: remove them"),
                "{name}: {message}"
            );
            assert!(
                message.contains("[[storage.seal_authorizations]]"),
                "{name}: the error must name the setting that does restrict scopes: {message}"
            );
        }
    }
}

/// Without the retired settings, routing is the manifest's: each label owns
/// exactly the scopes of its own bundle — both CertID hashes of its issuer
/// and nothing of the other label's.
#[test]
fn each_label_owns_the_scopes_of_its_own_manifest() {
    let dir = tempfile::tempdir().unwrap();
    std::fs::write(dir.path().join("alpha.ahu"), bundle("alpha", 0x10, 0x2A)).unwrap();
    std::fs::write(dir.path().join("beta.ahu"), bundle("beta", 0x20, 0x2B)).unwrap();
    let path = dir.path().join("hoike.toml");
    std::fs::write(&path, config_text(dir.path(), "")).unwrap();

    let config = hoike_core::Config::from_file(&path).unwrap();
    hoike_core::StateStore::initialize(&config.storage.state_db.join("state.json")).unwrap();
    let guard = std::sync::Arc::new(
        hoike_core::StateDirectoryLock::acquire(&config.storage.state_db).unwrap(),
    );
    let state = hoike_core::ResponderState::load(config, guard).unwrap();

    // Four routing keys, two per label, no key registered twice.
    assert_eq!(state.scope_count(), 4);
    let mut owners: Vec<String> = state
        .bundle_scopes()
        .into_iter()
        .map(|s| s.ca_label)
        .collect();
    owners.sort();
    assert_eq!(owners, ["alpha", "alpha", "beta", "beta"]);

    for (label, issuer, serial, other_serial) in [
        ("alpha", 0x10u8, 0x2Au8, 0x2Bu8),
        ("beta", 0x20, 0x2B, 0x2A),
    ] {
        for (_, name_hash, key_hash) in scopes(issuer) {
            let hit = state
                .lookup(&cert_id(&name_hash, &key_hash, serial), &[])
                .unwrap_or_else(|| panic!("{label}: its own serial"));
            assert_eq!(hit.ca_label, label);
            assert_eq!(hit.scopes_matched, 1, "{label}: no second owner");
            assert_eq!(hit.response_bytes, format!("{label}-answer").into_bytes());

            // The other label's serial under this issuer is a miss in this
            // label's scope, not an answer from the other bundle.
            match state.resolve(&cert_id(&name_hash, &key_hash, other_serial), &[]) {
                Resolution::Miss(scope) => assert_eq!(scope.ca_label, label),
                Resolution::Hit(hit) => panic!("{label}: answered from {}", hit.ca_label),
                Resolution::OutOfScope => panic!("{label}: its own issuer must route"),
            }
        }
    }

    // An issuer no manifest names is out of scope.
    assert!(matches!(
        state.resolve(&cert_id(&[0x30; 32], &[0x31; 32], 0x2A), &[]),
        Resolution::OutOfScope
    ));
}
