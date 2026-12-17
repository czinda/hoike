//! Seal-algorithm migration on the edge.
//!
//! A deployment that seals with P-256 moves to an ML-DSA or RSA seal without
//! a gap in service: the edge trusts both signers while the signer tier
//! switches, then drops the old one. These tests drive that sequence through
//! the same `install_bundle` path an operator uses, for every family of seal
//! key, and check that the anti-rollback state does not care which algorithm
//! sealed a generation.

use ahu::{
    Bundle, BundleBuilder, BundleType, CaScope, Completeness, Continuity, Integrity, Manifest,
    ResponderId, ResponderIdType, Window,
};
use hoike_core::config::Config;
use hoike_core::{ResponderState, StateDirectoryLock, StateStore, install_bundle};
use hoike_sign::{SealCertRole, SealKey};
use std::path::Path;
use std::sync::Arc;
use uuid::Uuid;

const PRODUCER: &str = "migration-test";
const IKH_A: [u8; 32] = [0xBB; 32];
const IKH_B: [u8; 32] = [0xDD; 32];

fn now() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs()
}

/// A seal signer: key plus the certificate the edge is told to trust.
struct Signer {
    key: SealKey,
    cert: Vec<u8>,
}

impl Signer {
    /// A fresh key of the given seal algorithm with a self-signed certificate.
    fn self_signed(seal_alg: &str) -> Self {
        let key = hoike_sign::ephemeral_seal_key(seal_alg).unwrap();
        let cert = hoike_sign::generate_seal_cert_for_key(&key).unwrap();
        Self { key, cert }
    }

    /// A fresh key of the given seal algorithm, certified by `ca`.
    fn issued_by(ca: &SealKey, ca_name: &str, seal_alg: &str) -> Self {
        let key = hoike_sign::ephemeral_seal_key(seal_alg).unwrap();
        let cert = hoike_sign::issue_seal_cert(
            ca,
            ca_name,
            &key.public_key().unwrap(),
            "seal signer",
            SealCertRole::Signer,
        )
        .unwrap();
        Self { key, cert }
    }

    fn sha256(&self) -> String {
        use sha2::{Digest, Sha256};
        hex::encode(Sha256::digest(&self.cert))
    }

    fn write_cert(&self, dir: &Path, name: &str) -> String {
        let path = dir.join(name);
        std::fs::write(&path, &self.cert).unwrap();
        path.display().to_string()
    }

    fn bundle(&self, epoch: u64, prev: Option<[u8; 32]>, ikh: [u8; 32]) -> Vec<u8> {
        let now = now();
        let mut builder = BundleBuilder::new(manifest(epoch, prev, ikh, now));
        builder.add_entry([epoch as u8; 32], format!("response-{epoch}").into_bytes());
        builder
            .build(|m| {
                hoike_sign::create_cms_seal(m, &self.key, &self.cert)
                    .map_err(|e| ahu::AhuError::SealInvalid(e.to_string()))
            })
            .unwrap()
    }
}

fn manifest(epoch: u64, prev: Option<[u8; 32]>, ikh: [u8; 32], now: u64) -> Manifest {
    Manifest {
        format_version: 1,
        bundle_id: Uuid::nil(),
        producer_id: PRODUCER.into(),
        created_at: now - 1,
        bundle_type: BundleType::Full,
        ca_scopes: vec![CaScope {
            hash_algorithm: vec![0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x01],
            issuer_name_hash: vec![0xAA; 32],
            issuer_key_hash: ikh.to_vec(),
            epoch,
            responder_id: ResponderId {
                id_type: ResponderIdType::ByKey,
                value: vec![0xCC; 20],
            },
            responder_chain: None,
            signature_algorithm: vec![0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x04, 0x03, 0x02],
            completeness: Completeness::Partial,
        }],
        window: Window {
            produced_at: now - 1,
            this_update_min: now - 1,
            next_update_min: now + 3600,
            next_update_max: now + 3600,
        },
        integrity: Integrity {
            index_digest: [0; 32],
            data_digest: [0; 32],
        },
        entry_count: 0,
        continuity: Continuity {
            prev_manifest_digest: prev,
            base_manifest_digest: None,
            chain_length: 0,
        },
        shard: None,
        compression: None,
        extensions: None,
    }
}

fn digest(bundle: &[u8]) -> [u8; 32] {
    ahu::manifest_digest(&Bundle::from_bytes(bundle).unwrap().manifest_bytes)
}

/// An edge node's state and configuration directory.
struct Edge {
    dir: tempfile::TempDir,
}

impl Edge {
    fn new() -> Self {
        Self {
            dir: tempfile::tempdir().unwrap(),
        }
    }

    fn path(&self) -> &Path {
        self.dir.path()
    }

    /// Write the edge configuration with the given `[storage]` trust lines
    /// (the operator's edit at each migration step) and load it. CA `a` is
    /// always configured; `b` only where a test installs into it, because a
    /// restart expects a committed generation for every configured CA.
    fn config_for(&self, trust: &str, labels: &[&str]) -> Config {
        let path = self.path().join("hoike.toml");
        let cas: String = labels
            .iter()
            .map(|label| format!("[[ca]]\nlabel = '{label}'\n"))
            .collect();
        std::fs::write(
            &path,
            format!(
                "[server]\nmode = 'edge'\n[storage]\nbundle_dir = '{0}/bundles'\nstate_db = \
                 '{0}/state'\n{trust}\n{cas}",
                self.path().display(),
            ),
        )
        .unwrap();
        Config::from_file(&path).unwrap()
    }

    fn config(&self, trust: &str) -> Config {
        self.config_for(trust, &["a"])
    }

    fn pins(&self, certs: &[&str]) -> Config {
        let list: Vec<String> = certs.iter().map(|c| format!("'{c}'")).collect();
        self.config(&format!("seal_signer_pins = [{}]", list.join(", ")))
    }

    fn install(&self, config: &Config, label: &str, bytes: &[u8]) -> hoike_core::error::Result<()> {
        let guard = StateDirectoryLock::acquire(&config.storage.state_db).unwrap();
        install_bundle(config, label, bytes, &guard).map(|_| ())
    }

    /// What a restart serves: (label, epoch) per scope, loaded under the
    /// given configuration's trust policy.
    fn served(&self, config: &Config) -> hoike_core::error::Result<Vec<(String, u64)>> {
        let guard = Arc::new(StateDirectoryLock::acquire(&config.storage.state_db).unwrap());
        let responder = ResponderState::load(config.clone(), guard)?;
        Ok(responder
            .bundle_scopes()
            .into_iter()
            .map(|s| (s.ca_label, s.epoch))
            .collect())
    }

    fn high_water(&self, config: &Config, ikh: &[u8]) -> Option<u64> {
        StateStore::open(&config.storage.state_db.join("state.json"))
            .unwrap()
            .get_high_water(PRODUCER, &hex::encode(ikh))
    }
}

fn refused(result: hoike_core::error::Result<()>, needle: &str) {
    let err = result.expect_err("the bundle must be refused");
    assert!(err.to_string().contains(needle), "{err}");
}

/// The documented sequence — pin both signers, switch the seal, drop the old
/// pin — for one algorithm from each family the reader verifies.
#[test]
fn an_edge_migrates_from_a_p256_seal_to_each_other_family() {
    for new_alg in [
        "ml-dsa-65",
        "ml-dsa-87",
        "rsa-pss-sha256",
        "rsa-pkcs1-sha384",
    ] {
        let edge = Edge::new();
        let old = Signer::self_signed("ecdsa-p256");
        let new = Signer::self_signed(new_alg);
        let old_pin = old.write_cert(edge.path(), "old.der");
        let new_pin = new.write_cert(edge.path(), "new.der");

        // Before the migration: the edge trusts the P-256 signer only.
        let before = edge.pins(&[&old_pin]);
        StateStore::initialize(&before.storage.state_db.join("state.json")).unwrap();
        let first = old.bundle(1, None, IKH_A);
        edge.install(&before, "a", &first).unwrap();

        // The signer tier must not switch first: an unpinned seal is refused
        // whatever its algorithm, and nothing changes.
        let second = new.bundle(2, Some(digest(&first)), IKH_A);
        refused(
            edge.install(&before, "a", &second),
            "seal verification failed",
        );
        assert_eq!(edge.high_water(&before, &IKH_A), Some(1), "{new_alg}");

        // Nor may the edge drop the old pin early: a restart that trusts
        // only the new signer cannot serve the committed P-256 generation.
        let premature = edge.pins(&[&new_pin]);
        let err = edge.served(&premature).unwrap_err();
        assert!(
            err.to_string().contains("seal verification failed"),
            "{new_alg}: {err}"
        );

        // Step 1: the edge trusts both. The old seal keeps serving and the
        // new one installs on top of it, chained to the P-256 generation.
        let both = edge.pins(&[&old_pin, &new_pin]);
        assert_eq!(edge.served(&both).unwrap(), vec![("a".to_string(), 1)]);
        edge.install(&both, "a", &second).unwrap();
        assert_eq!(edge.high_water(&both, &IKH_A), Some(2), "{new_alg}");
        assert_eq!(edge.served(&both).unwrap(), vec![("a".to_string(), 2)]);

        // Step 2: the old pin goes. The committed generation still loads on a
        // restart, the old signer can no longer install anything, and the new
        // signer carries on.
        let after = edge.pins(&[&new_pin]);
        assert_eq!(edge.served(&after).unwrap(), vec![("a".to_string(), 2)]);
        let stale_signer = old.bundle(3, Some(digest(&second)), IKH_A);
        refused(
            edge.install(&after, "a", &stale_signer),
            "seal verification failed",
        );
        let third = new.bundle(3, Some(digest(&second)), IKH_A);
        edge.install(&after, "a", &third).unwrap();
        assert_eq!(edge.high_water(&after, &IKH_A), Some(3), "{new_alg}");

        // The P-256 generation is history: replaying it is a rollback even
        // on an edge that still trusts its signer.
        refused(edge.install(&both, "a", &first), "rollback");
        assert_eq!(edge.served(&after).unwrap(), vec![("a".to_string(), 3)]);
    }
}

/// Moving back is the same sequence in the other direction — nothing about
/// the state store records the algorithm of an earlier generation.
#[test]
fn a_seal_can_move_between_post_quantum_and_classical_in_either_direction() {
    let edge = Edge::new();
    let pq = Signer::self_signed("ml-dsa-44");
    let rsa = Signer::self_signed("rsa-pss-sha512");
    let ec = Signer::self_signed("ecdsa-p256");
    let pins = [
        pq.write_cert(edge.path(), "pq.der"),
        rsa.write_cert(edge.path(), "rsa.der"),
        ec.write_cert(edge.path(), "ec.der"),
    ];
    let config = edge.pins(&[&pins[0], &pins[1], &pins[2]]);
    StateStore::initialize(&config.storage.state_db.join("state.json")).unwrap();

    let mut prev = None;
    for (epoch, signer) in [&pq, &rsa, &ec, &rsa, &pq].into_iter().enumerate() {
        let epoch = epoch as u64 + 1;
        let bundle = signer.bundle(epoch, prev, IKH_A);
        edge.install(&config, "a", &bundle).unwrap();
        assert_eq!(edge.high_water(&config, &IKH_A), Some(epoch));
        prev = Some(digest(&bundle));
    }
    assert_eq!(edge.served(&config).unwrap(), vec![("a".to_string(), 5)]);
}

/// `seal_authorizations` name a signer certificate, not an algorithm: an
/// ML-DSA or RSA signer is held to its producer and CA scope exactly as a
/// P-256 signer is.
#[test]
fn authorizations_scope_post_quantum_and_rsa_signers() {
    for seal_alg in ["ml-dsa-65", "rsa-pss-sha384"] {
        let edge = Edge::new();
        let signer = Signer::self_signed(seal_alg);
        let pin = signer.write_cert(edge.path(), "signer.der");
        let authorization = |producer: &str, ikh: &[u8; 32]| {
            format!(
                "seal_signer_pins = ['{pin}']\n[[storage.seal_authorizations]]\nproducer_id = \
                 '{producer}'\nissuer_key_hash = '{}'\nsigner_sha256 = '{}'\n",
                hex::encode(ikh),
                signer.sha256(),
            )
        };

        let config = edge.config_for(&authorization(PRODUCER, &IKH_A), &["a", "b"]);
        StateStore::initialize(&config.storage.state_db.join("state.json")).unwrap();

        // Authorized for CA scope A …
        edge.install(&config, "a", &signer.bundle(1, None, IKH_A))
            .unwrap();
        // … and therefore not for scope B, although the seal itself verifies.
        refused(
            edge.install(&config, "b", &signer.bundle(1, None, IKH_B)),
            "not authorized",
        );
        assert_eq!(edge.high_water(&config, &IKH_B), None, "{seal_alg}");

        // The same signer under another producer's authorization is refused
        // for scope A too.
        let other = edge.config(&authorization("another-producer", &IKH_A));
        refused(
            edge.install(&other, "a", &signer.bundle(2, None, IKH_A)),
            "not authorized",
        );
    }
}

/// The anchor profile is not tied to one algorithm either: the deployment's
/// existing classical CA can certify a post-quantum seal signer during a
/// migration, and a post-quantum CA can certify a classical one.
#[test]
fn trust_anchors_admit_signers_of_another_algorithm_than_the_ca() {
    for (ca_alg, signer_alg) in [
        ("rsa-pkcs1-sha256", "ml-dsa-65"),
        ("ecdsa-p256", "ml-dsa-87"),
        ("ecdsa-p256", "rsa-pss-sha256"),
        ("ml-dsa-65", "ecdsa-p256"),
        ("ml-dsa-87", "rsa-pkcs1-sha512"),
    ] {
        let case = format!("{ca_alg} CA, {signer_alg} signer");
        let edge = Edge::new();
        let ca_key = hoike_sign::ephemeral_seal_key(ca_alg).unwrap();
        let ca_cert = hoike_sign::issue_seal_cert(
            &ca_key,
            "seal CA",
            &ca_key.public_key().unwrap(),
            "seal CA",
            SealCertRole::Ca,
        )
        .unwrap();
        let anchor = edge.path().join("seal-ca.der");
        std::fs::write(&anchor, &ca_cert).unwrap();
        let config = edge.config(&format!("seal_trust_anchors = ['{}']", anchor.display()));
        StateStore::initialize(&config.storage.state_db.join("state.json")).unwrap();

        let signer = Signer::issued_by(&ca_key, "seal CA", signer_alg);
        let first = signer.bundle(1, None, IKH_A);
        edge.install(&config, "a", &first).expect(&case);

        // A replacement signer from the same CA needs no edge change at all.
        let replacement = Signer::issued_by(&ca_key, "seal CA", signer_alg);
        edge.install(
            &config,
            "a",
            &replacement.bundle(2, Some(digest(&first)), IKH_A),
        )
        .expect(&case);

        // A signer certified by some other CA of the same name is not one of
        // ours, and neither is a self-signed key.
        let impostor_ca = hoike_sign::ephemeral_seal_key(ca_alg).unwrap();
        let impostor = Signer::issued_by(&impostor_ca, "seal CA", signer_alg);
        for outsider in [impostor, Signer::self_signed(signer_alg)] {
            refused(
                edge.install(&config, "a", &outsider.bundle(3, None, IKH_A)),
                "seal verification failed",
            );
        }
        assert_eq!(edge.high_water(&config, &IKH_A), Some(2), "{case}");
    }
}
