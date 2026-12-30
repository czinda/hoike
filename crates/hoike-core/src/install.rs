//! Offline, recoverable authenticated installation (design §S5, audit
//! remediation F05).
//!
//! `install_bundle` turns an offline import into a real installation:
//!
//! 1. The input is authenticated under the configured trust policy — always,
//!    even when the config permits unauthenticated demo *serving* — and
//!    validated against the supported serving profile. The destination is
//!    resolved from the selected CA label, never from a filename.
//! 2. Existing state is opened strictly; rollback and predecessor continuity
//!    are checked; changes are staged while retaining other labels'
//!    committed snapshots.
//! 3. The new immutable snapshot is written and fsynced, then the descriptor
//!    (marks + snapshot references) is committed atomically. **That
//!    descriptor commit is the installation commit point.**
//! 4. The configured bundle path is published atomically *after* the commit.
//!    If this convenience-path update fails, the result is still committed
//!    and carries a `publication_warning` — never an error falsely claiming
//!    no installation happened. Startup recovers from the committed
//!    snapshot; retrying the identical import repairs the path.
//!
//! A failure before the descriptor commit leaves the old marks and the
//! configured files intact. If the descriptor rename succeeds but its
//! directory fsync fails, the outcome is indeterminate and is reported as
//! [`CoreError::DurabilityUncertain`] instructing the operator to stop and
//! reopen state — never as a claimed rollback. There is no two-file
//! pseudo-transaction and no deletion of old recovery material before
//! commitment.

use std::path::PathBuf;

use ahu::Bundle;
use tracing::info;

use crate::admission::{authenticate_bundle, authenticate_seal, validate_serving_profile};
use crate::config::Config;
use crate::error::{CoreError, Result};
use crate::state::StateStore;
use crate::storage::{StateDirectoryLock, write_atomic};

/// The outcome of a successful [`install_bundle`].
#[derive(Debug, Clone)]
pub struct InstallResult {
    /// The configured destination the bundle was installed for.
    pub destination: PathBuf,
    /// Set when the installation is committed but publishing the configured
    /// bundle path failed afterwards. Startup still recovers the committed
    /// snapshot; retrying the identical import repairs the path.
    pub publication_warning: Option<String>,
}

/// Install an authenticated bundle for `label` into its configured
/// destination, following the §S5 commit order.
///
/// `bytes` is the complete checked input: read the source once before
/// calling this — everything published (snapshot and configured path) comes
/// from these bytes, never from a re-read of the source path. `guard` must
/// be the exclusive writer lock for `config.storage.state_db`; a running
/// server holding that lock makes the caller fail before reaching this
/// function.
pub fn install_bundle(
    config: &Config,
    label: &str,
    bytes: &[u8],
    guard: &StateDirectoryLock,
) -> Result<InstallResult> {
    // The guard must protect the directory this configuration names, so a
    // mismatched guard can never authorize writes elsewhere.
    let state_dir = std::fs::canonicalize(&config.storage.state_db).map_err(|e| {
        CoreError::Config(format!(
            "cannot resolve state directory {}: {e}",
            config.storage.state_db.display()
        ))
    })?;
    if guard.state_dir() != state_dir {
        return Err(CoreError::Config(format!(
            "writer guard protects state directory {} but the configuration uses {}",
            guard.state_dir().display(),
            state_dir.display()
        )));
    }

    // Strict state open: a missing or incomplete state directory is an
    // operator error (init-state / restore), never a fresh timeline.
    let state_path = config.storage.state_db.join("state.json");
    let mut store = StateStore::open(&state_path)?;
    install_into(config, label, bytes, &mut store)
}

/// What became of a delta offered to this node.
#[derive(Debug, Clone)]
pub enum DeltaOutcome {
    /// The delta applied to the generation this node holds; the full bundle
    /// it stands for was rebuilt and installed.
    Installed(InstallResult),
    /// The delta is not for the generation this node holds. Nothing was
    /// attempted and nothing is wrong: the node needs a full bundle, or
    /// already has what the delta produces.
    NotApplicable(DeltaMismatch),
}

/// Why a delta did not apply to this node.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DeltaMismatch {
    /// This node already holds the bundle the delta produces.
    AlreadyHeld,
    /// This node holds a different generation from the delta's base.
    OtherBase,
    /// This node holds no generation for the CA.
    NoBase,
}

impl DeltaMismatch {
    pub fn as_str(self) -> &'static str {
        match self {
            DeltaMismatch::AlreadyHeld => "already_held",
            DeltaMismatch::OtherBase => "other_base",
            DeltaMismatch::NoBase => "no_base",
        }
    }
}

/// Install the full bundle a delta stands for: `hoike import` given a delta.
///
/// The delta is applied to the generation committed for `label`, which must
/// be its base. What is then installed is an ordinary sealed full bundle —
/// the one the producer holds — through [`install_bundle`]'s checks; a delta
/// is a way of carrying that bundle, never a way around admitting it.
pub fn install_delta(
    config: &Config,
    label: &str,
    delta_bytes: &[u8],
    guard: &StateDirectoryLock,
) -> Result<DeltaOutcome> {
    let state_dir = std::fs::canonicalize(&config.storage.state_db).map_err(|e| {
        CoreError::Config(format!(
            "cannot resolve state directory {}: {e}",
            config.storage.state_db.display()
        ))
    })?;
    if guard.state_dir() != state_dir {
        return Err(CoreError::Config(format!(
            "writer guard protects state directory {} but the configuration uses {}",
            guard.state_dir().display(),
            state_dir.display()
        )));
    }
    let mut store = StateStore::open(&config.storage.state_db.join("state.json"))?;
    install_delta_into(config, label, delta_bytes, &mut store)
}

/// [`install_delta`] against a state store the caller already holds.
pub(crate) fn install_delta_into(
    config: &Config,
    label: &str,
    delta_bytes: &[u8],
    store: &mut StateStore,
) -> Result<DeltaOutcome> {
    let delta = Bundle::from_bytes(delta_bytes)?;
    let link = ahu::delta_link(&delta)?.ok_or_else(|| {
        CoreError::Bundle(ahu::AhuError::InvalidOperation(
            "the delta does not carry the manifest it produces; materialize it with `ahu apply` \
             and a seal key instead"
                .into(),
        ))
    })?;
    let Some(base_path) = store.active_bundles().get(label).cloned() else {
        return Ok(DeltaOutcome::NotApplicable(DeltaMismatch::NoBase));
    };
    let base = Bundle::from_bytes(&std::fs::read(&base_path)?)?;
    let held = ahu::manifest_digest(&base.manifest_bytes);
    if held == link.target {
        return Ok(DeltaOutcome::NotApplicable(DeltaMismatch::AlreadyHeld));
    }
    if held != link.base {
        return Ok(DeltaOutcome::NotApplicable(DeltaMismatch::OtherBase));
    }
    // The target's manifest and seal are in the delta whole, so what
    // admission decides by them is decided now. Rebuilding the target reads
    // and writes the whole bundle, and a delta is not authenticated: one
    // that names a target this node would refuse costs nothing more than
    // this. The rebuilt bundle goes through `install_into` all the same.
    if let Some((manifest_bytes, seal_bytes)) = ahu::delta_target(&delta) {
        let named = Bundle {
            header: delta.header.clone(),
            manifest: ahu::Manifest::from_cbor(manifest_bytes)?,
            manifest_bytes: manifest_bytes.to_vec(),
            seal_bytes: seal_bytes.to_vec(),
            index: Vec::new(),
            data: Vec::new(),
        };
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_err(|e| CoreError::Config(e.to_string()))?
            .as_secs();
        authenticate_seal(&named, &config.storage, now)?;
        validate_serving_profile(&named)?;
        store.check_rollback(&named)?;
        store.check_continuity(&named)?;
    }
    let target = ahu::materialize(&base, &delta)?;
    tracing::info!(
        target: "audit",
        event = "bundle_delta_materialized",
        ca = label,
        base = %hex::encode(link.base),
        manifest_digest = %hex::encode(link.target),
        delta_bytes = delta_bytes.len(),
        bundle_bytes = target.len(),
        records = delta.index.len(),
        "rebuilt a full bundle from a delta"
    );
    install_into(config, label, &target, store).map(DeltaOutcome::Installed)
}

/// The body of an installation, against a state store the caller already
/// holds: the one [`install_bundle`] has just opened under the writer lock,
/// or the one a running responder keeps
/// ([`crate::ResponderState::install`]). Same checks, same commit order.
pub(crate) fn install_into(
    config: &Config,
    label: &str,
    bytes: &[u8],
    store: &mut StateStore,
) -> Result<InstallResult> {
    // Target resolution (S5): the selected CA destination, nothing else.
    let destination = config.bundle_destination(label)?;

    if let Some(parent) = destination.parent() {
        crate::storage::remove_stale_temporaries(parent, crate::storage::Ownership::Shared);
    }

    // Authentication always runs — the demo serving flag never relaxes it.
    let bundle = Bundle::from_bytes(bytes)?;
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_err(|e| CoreError::Config(e.to_string()))?
        .as_secs();
    let verification = authenticate_bundle(&bundle, &config.storage, now)?;
    validate_serving_profile(&bundle)?;

    store.check_rollback(&bundle)?;
    store.check_continuity(&bundle)?;

    info!(
        target: "audit",
        event = "bundle_install",
        ca = label,
        producer = %bundle.manifest.producer_id,
        bundle_id = %bundle.manifest.bundle_id,
        epoch = bundle.manifest.ca_scopes.first().map(|s| s.epoch).unwrap_or(0),
        signer = %verification.signer_sha256,
        destination = %destination.display(),
        "authenticated bundle installation starting"
    );

    // Stage: single-label installation preserves other labels' committed
    // snapshots; only this label's reference is replaced.
    let mut candidate = store.transaction();
    candidate.advance_from_bundle(&bundle)?;
    candidate.snapshot(label, &bundle)?;

    // The descriptor commit is the installation commit point. A
    // DurabilityUncertain error here is indeterminate by contract: the
    // operator must stop and reopen state.
    store.commit(candidate)?;
    crate::storage::crash_point("install: committed");

    // Post-commit publication of the configured convenience path. Failure
    // here must not be reported as an uncommitted rejection.
    let publication_warning = match write_atomic(&destination, bytes) {
        Ok(()) => None,
        Err(error) => {
            let warning = format!(
                "installation for CA '{label}' is committed, but publishing the configured \
                 bundle path {} failed: {error}. Startup recovers the committed snapshot; \
                 retry this import to repair the path.",
                destination.display()
            );
            info!(
                target: "audit",
                event = "bundle_install_publication_warning",
                ca = label,
                "committed installation with unpublished convenience path"
            );
            Some(warning)
        }
    };

    crate::storage::crash_point("install: published");
    info!(
        target: "audit",
        event = "bundle_install_committed",
        ca = label,
        epoch = bundle.manifest.ca_scopes.first().map(|s| s.epoch).unwrap_or(0),
        bundle_id = %bundle.manifest.bundle_id,
        "authenticated bundle installation committed"
    );

    Ok(InstallResult {
        destination,
        publication_warning,
    })
}

#[cfg(test)]
mod fault_tests {
    //! State-owned fault injection at the four §S5 commit-order points.
    //!
    //! These unit tests run in-crate so the thread-local injection in
    //! `storage::fault_injection` is compiled in; the integration suite in
    //! `tests/installation.rs` covers the same order with natural
    //! filesystem faults. Call indices within one `install_bundle` of a
    //! fresh bundle: 0 = snapshot write, 1 = descriptor commit,
    //! 2 = alias publication.

    use super::*;
    use crate::storage::fault_injection::{self, FaultMode};
    use ahu::{
        BundleBuilder, BundleType, CaScope, Completeness, Continuity, Integrity, Manifest,
        ResponderId, ResponderIdType, Window,
    };
    use der::{Decode, Encode};
    use p256::ecdsa::SigningKey;
    use uuid::Uuid;

    fn now() -> u64 {
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs()
    }

    fn manifest(producer: &str, epoch: u64, ikh: [u8; 32]) -> Manifest {
        Manifest {
            format_version: 1,
            bundle_id: Uuid::nil(),
            producer_id: producer.into(),
            created_at: now() - 1,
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
                produced_at: now() - 1,
                this_update_min: now() - 1,
                next_update_min: now() + 3600,
                next_update_max: now() + 3600,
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
        }
    }

    struct Fixture {
        /// Kept alive for the fixture's lifetime; never read directly.
        _dir: tempfile::TempDir,
        seal_key: SigningKey,
        seal_cert: Vec<u8>,
        config: Config,
    }

    impl Fixture {
        fn new() -> Self {
            let dir = tempfile::tempdir().unwrap();
            let now = now();
            let seal_key = SigningKey::from_bytes((&[7u8; 32]).into()).unwrap();
            let mut cert = x509_cert::Certificate::from_der(
                &hoike_sign::generate_seal_cert(&seal_key).unwrap(),
            )
            .unwrap();
            let time = |seconds| {
                x509_cert::time::Time::UtcTime(
                    der::asn1::UtcTime::from_unix_duration(std::time::Duration::from_secs(seconds))
                        .unwrap(),
                )
            };
            cert.tbs_certificate.validity = x509_cert::time::Validity {
                not_before: time(now - 60),
                not_after: time(now + 3600),
            };
            use p256::ecdsa::signature::Signer;
            let sig: p256::ecdsa::DerSignature =
                seal_key.sign(&cert.tbs_certificate.to_der().unwrap());
            cert.signature = der::asn1::BitString::from_bytes(sig.as_bytes()).unwrap();
            let seal_cert = cert.to_der().unwrap();
            std::fs::write(dir.path().join("signer.der"), &seal_cert).unwrap();

            let config_path = dir.path().join("hoike.toml");
            std::fs::write(
                &config_path,
                format!(
                    "[server]\nmode = 'edge'\n[storage]\nbundle_dir = '{0}/bundles'\nstate_db = \
                     '{0}/state'\nseal_signer_pins = ['{0}/signer.der']\n[[ca]]\nlabel = 'a'\n",
                    dir.path().display()
                ),
            )
            .unwrap();
            let config = Config::from_file(&config_path).unwrap();
            StateStore::initialize(&config.storage.state_db.join("state.json")).unwrap();
            Self {
                _dir: dir,
                seal_key,
                seal_cert,
                config,
            }
        }

        fn bundle(&self, epoch: u64) -> Vec<u8> {
            let seal_key = hoike_sign::SealKey::EcdsaP256(self.seal_key.clone());
            let seal_cert = self.seal_cert.clone();
            let mut builder = BundleBuilder::new(manifest("fault-test", epoch, [0xBB; 32]));
            builder.add_entry([epoch as u8; 32], format!("response-{epoch}").into_bytes());
            builder
                .build(move |m| {
                    hoike_sign::create_cms_seal(m, &seal_key, &seal_cert)
                        .map_err(|e| ahu::AhuError::SealInvalid(e.to_string()))
                })
                .unwrap()
        }

        fn seal(&self) -> impl FnOnce(&[u8]) -> ahu::Result<Vec<u8>> {
            let seal_key = hoike_sign::SealKey::EcdsaP256(self.seal_key.clone());
            let seal_cert = self.seal_cert.clone();
            move |m| {
                hoike_sign::create_cms_seal(m, &seal_key, &seal_cert)
                    .map_err(|e| ahu::AhuError::SealInvalid(e.to_string()))
            }
        }

        /// The delta that turns `from` into `to`.
        fn delta(&self, from: &[u8], to: &[u8]) -> Vec<u8> {
            ahu::build_delta(
                &Bundle::from_bytes(from).unwrap(),
                &Bundle::from_bytes(to).unwrap(),
                self.seal(),
            )
            .unwrap()
        }

        fn install_delta(&self, bytes: &[u8]) -> Result<DeltaOutcome> {
            let guard = StateDirectoryLock::acquire(&self.config.storage.state_db).unwrap();
            install_delta(&self.config, "a", bytes, &guard)
        }

        fn install(&self, bytes: &[u8]) -> Result<InstallResult> {
            let guard = StateDirectoryLock::acquire(&self.config.storage.state_db).unwrap();
            install_bundle(&self.config, "a", bytes, &guard)
        }

        fn state_bytes(&self) -> Vec<u8> {
            std::fs::read(self.config.storage.state_db.join("state.json")).unwrap()
        }

        fn destination_bytes(&self) -> Vec<u8> {
            std::fs::read(self.config.storage.bundle_dir.join("a.ahu")).unwrap()
        }

        fn high_water(&self) -> Option<u64> {
            StateStore::open(&self.config.storage.state_db.join("state.json"))
                .unwrap()
                .get_high_water("fault-test", &hex::encode([0xBB; 32]))
        }
    }

    #[test]
    fn snapshot_write_failure_preserves_committed_generation() {
        let f = Fixture::new();
        let first = f.bundle(1);
        f.install(&first).unwrap();
        let (old_state, old_destination) = (f.state_bytes(), f.destination_bytes());

        fault_injection::set(0, FaultMode::BeforeRename);
        let err = f.install(&f.bundle(2)).unwrap_err();
        fault_injection::clear();
        assert!(!err.to_string().contains("durability uncertain"), "{err}");
        assert_eq!(f.state_bytes(), old_state);
        assert_eq!(f.destination_bytes(), old_destination);
        assert_eq!(f.high_water(), Some(1));
    }

    #[test]
    fn descriptor_pre_rename_failure_preserves_committed_generation() {
        let f = Fixture::new();
        let first = f.bundle(1);
        f.install(&first).unwrap();
        let (old_state, old_destination) = (f.state_bytes(), f.destination_bytes());

        // Call 1 is the descriptor commit; fail it after the temporary
        // descriptor is written but before the rename.
        fault_injection::set(1, FaultMode::BeforeRename);
        let err = f.install(&f.bundle(2)).unwrap_err();
        fault_injection::clear();
        assert!(
            !matches!(err, CoreError::DurabilityUncertain { .. }),
            "a pre-rename failure is a plain failure: {err}"
        );
        assert_eq!(f.state_bytes(), old_state, "old marks must survive");
        assert_eq!(f.destination_bytes(), old_destination);
        assert_eq!(f.high_water(), Some(1));
    }

    #[test]
    fn descriptor_post_rename_fsync_failure_is_indeterminate_not_rollback() {
        let f = Fixture::new();
        let first = f.bundle(1);
        f.install(&first).unwrap();
        let old_destination = f.destination_bytes();
        let second = f.bundle(2);

        fault_injection::set(1, FaultMode::DirFsyncAfterRename);
        let err = f.install(&second).unwrap_err();
        fault_injection::clear();

        // The typed error, instructing the operator to stop and reopen —
        // never a claim that nothing changed.
        assert!(
            matches!(err, CoreError::DurabilityUncertain { .. }),
            "post-rename directory-fsync failure must be DurabilityUncertain: {err}"
        );
        assert!(err.to_string().contains("reopen"), "{err}");

        // After reopen, state and snapshots are coherent: the rename did
        // happen, so the new generation is committed, and nothing claimed a
        // rollback or undid marks.
        assert_eq!(f.high_water(), Some(2));
        let reopened = StateStore::open(&f.config.storage.state_db.join("state.json")).unwrap();
        assert!(
            reopened
                .active_bundles()
                .get("a")
                .is_some_and(|p| p.exists()),
            "the committed snapshot must be present and referenced"
        );
        // The convenience path was never reached: it still holds the old
        // generation, which startup recovers from (see the integration
        // suite for the full recovery reload).
        assert_eq!(f.destination_bytes(), old_destination);
    }

    #[test]
    fn alias_publication_failure_returns_committed_warning() {
        let f = Fixture::new();
        let first = f.bundle(1);
        f.install(&first).unwrap();

        // Call 2 is the post-commit alias publication.
        fault_injection::set(2, FaultMode::BeforeRename);
        let committed = f.install(&f.bundle(2)).unwrap();
        fault_injection::clear();

        assert!(
            committed.publication_warning.is_some(),
            "a post-commit publication failure is a committed warning"
        );
        assert_eq!(f.high_water(), Some(2), "the installation is committed");
        assert_eq!(
            f.destination_bytes(),
            first,
            "the unpublished path keeps the previous generation"
        );
    }

    /// The bundle route asks a running node what it holds from request
    /// handlers. An installation holds the state store for seconds; the
    /// question must not wait for it.
    #[test]
    fn what_a_node_holds_is_answered_while_an_installation_holds_the_store() {
        let f = Fixture::new();
        let (one, two) = (f.bundle(1), f.bundle(2));
        f.install(&one).unwrap();
        let guard = StateDirectoryLock::acquire(&f.config.storage.state_db).unwrap();
        let node = std::sync::Arc::new(
            crate::ResponderState::load(f.config.clone(), std::sync::Arc::new(guard)).unwrap(),
        );
        let digest =
            |bytes: &[u8]| ahu::manifest_digest(&Bundle::from_bytes(bytes).unwrap().manifest_bytes);
        let ask = |node: &std::sync::Arc<crate::ResponderState>| {
            let (tx, rx) = std::sync::mpsc::channel();
            let node = node.clone();
            std::thread::spawn(move || tx.send(node.committed_bundles()));
            rx.recv_timeout(std::time::Duration::from_secs(5))
        };

        let held = node.hold_state_store();
        let answer = ask(&node).expect("answered without the state store");
        drop(held);
        assert_eq!(answer.len(), 1);
        assert_eq!(answer[0].manifest_digest, digest(&one));

        // And the answer follows what is served.
        node.install("a", &two).unwrap();
        let answer = ask(&node).unwrap();
        assert_eq!(answer[0].manifest_digest, digest(&two));
        assert_eq!(answer[0].scopes[0].1, 2);
        assert!(answer[0].path.exists());
    }

    /// The installation commit point is the descriptor, and publishing the
    /// configured path comes after it and may fail. A running node must then
    /// serve what it committed — not go on serving the generation before
    /// because the configured path still holds it.
    #[test]
    fn a_running_node_serves_what_it_committed_when_publication_fails() {
        let f = Fixture::new();
        let (one, two, three) = (f.bundle(1), f.bundle(2), f.bundle(3));
        f.install(&one).unwrap();
        let guard = StateDirectoryLock::acquire(&f.config.storage.state_db).unwrap();
        let node =
            crate::ResponderState::load(f.config.clone(), std::sync::Arc::new(guard)).unwrap();
        let digest =
            |bytes: &[u8]| ahu::manifest_digest(&Bundle::from_bytes(bytes).unwrap().manifest_bytes);
        let served = |node: &crate::ResponderState| {
            let scopes = node.bundle_scopes();
            assert_eq!(scopes.len(), 1);
            (scopes[0].epoch, node.committed_bundles()[0].manifest_digest)
        };

        // A bundle: call 2 is the publication of the configured path.
        fault_injection::set(2, FaultMode::BeforeRename);
        let result = node.install("a", &two);
        fault_injection::clear();
        let result = result.expect("the installation is committed");
        assert!(result.publication_warning.is_some());
        assert_eq!(f.destination_bytes(), one, "the configured path is stale");
        assert_eq!(served(&node), (2, digest(&two)));

        // A poll finds the stale path and says so; it does not take the
        // node back, and it does not go quiet about it either.
        assert!(node.reload_if_changed().is_err());
        assert_eq!(served(&node), (2, digest(&two)));

        // The same for a delta.
        fault_injection::set(2, FaultMode::BeforeRename);
        let outcome = node.install_delta("a", &f.delta(&two, &three));
        fault_injection::clear();
        assert!(
            matches!(outcome, Ok(DeltaOutcome::Installed(_))),
            "{outcome:?}"
        );
        assert_eq!(served(&node), (3, digest(&three)));
    }

    /// A delta file whose installation failed for a reason that is not the
    /// file's — here the snapshot could not be written — is tried again at
    /// the next poll.
    #[test]
    fn a_delta_file_is_tried_again_after_a_failure_that_was_not_its_own() {
        let f = Fixture::new();
        let (one, two) = (f.bundle(1), f.bundle(2));
        f.install(&one).unwrap();
        let guard = StateDirectoryLock::acquire(&f.config.storage.state_db).unwrap();
        let node =
            crate::ResponderState::load(f.config.clone(), std::sync::Arc::new(guard)).unwrap();
        std::fs::write(
            f.config.delta_destination("a").unwrap(),
            f.delta(&one, &two),
        )
        .unwrap();

        fault_injection::set(0, FaultMode::BeforeRename);
        let results = node.follow_delta_files();
        fault_injection::clear();
        assert!(results[0].outcome.is_err(), "{:?}", results[0].outcome);
        assert_eq!(node.bundle_scopes()[0].epoch, 1);

        let results = node.follow_delta_files();
        assert_eq!(results.len(), 1, "the file is tried again");
        assert!(
            matches!(results[0].outcome, Ok(DeltaOutcome::Installed(_))),
            "{:?}",
            results[0].outcome
        );
        assert_eq!(node.bundle_scopes()[0].epoch, 2);
    }

    #[test]
    fn a_delta_installs_the_bundle_it_stands_for() {
        let fixture = Fixture::new();
        let (one, two) = (fixture.bundle(1), fixture.bundle(2));
        fixture.install(&one).unwrap();

        let outcome = fixture.install_delta(&fixture.delta(&one, &two)).unwrap();
        assert!(matches!(outcome, DeltaOutcome::Installed(_)), "{outcome:?}");
        // What is on disk is the producer's bundle, byte for byte.
        assert_eq!(fixture.destination_bytes(), two);
        assert_eq!(fixture.high_water(), Some(2));
    }

    #[test]
    fn a_delta_for_another_generation_changes_nothing() {
        let fixture = Fixture::new();
        let (one, two, three) = (fixture.bundle(1), fixture.bundle(2), fixture.bundle(3));
        let delta = fixture.delta(&two, &three);

        // No generation at all.
        assert!(matches!(
            fixture.install_delta(&delta).unwrap(),
            DeltaOutcome::NotApplicable(DeltaMismatch::NoBase)
        ));

        // A generation that is not the delta's base.
        fixture.install(&one).unwrap();
        let state = fixture.state_bytes();
        assert!(matches!(
            fixture.install_delta(&delta).unwrap(),
            DeltaOutcome::NotApplicable(DeltaMismatch::OtherBase)
        ));
        assert_eq!(fixture.state_bytes(), state);
        assert_eq!(fixture.destination_bytes(), one);

        // The generation the delta produces.
        fixture.install(&two).unwrap();
        fixture.install_delta(&delta).unwrap();
        assert!(matches!(
            fixture.install_delta(&delta).unwrap(),
            DeltaOutcome::NotApplicable(DeltaMismatch::AlreadyHeld)
        ));
        assert_eq!(fixture.destination_bytes(), three);
    }

    #[test]
    fn a_delta_cannot_carry_a_bundle_admission_would_refuse() {
        let fixture = Fixture::new();
        let (one, two) = (fixture.bundle(1), fixture.bundle(2));
        fixture.install(&one).unwrap();

        // A delta whose target is sealed by a key this node does not trust.
        let stranger = SigningKey::from_bytes((&[9u8; 32]).into()).unwrap();
        let stranger_cert = hoike_sign::generate_seal_cert(&stranger).unwrap();
        let mut builder = BundleBuilder::new(manifest("fault-test", 2, [0xBB; 32]));
        builder.add_entry([2; 32], b"forged".to_vec());
        let forged = builder
            .build(move |m| {
                hoike_sign::create_cms_seal(
                    m,
                    &hoike_sign::SealKey::EcdsaP256(stranger),
                    &stranger_cert,
                )
                .map_err(|e| ahu::AhuError::SealInvalid(e.to_string()))
            })
            .unwrap();
        let state = fixture.state_bytes();
        assert!(
            fixture
                .install_delta(&fixture.delta(&one, &forged))
                .is_err()
        );
        assert_eq!(fixture.state_bytes(), state);
        assert_eq!(fixture.destination_bytes(), one);

        // That seal is refused before the records are looked at: the same
        // delta with its data damaged fails on the seal, not on the data.
        let mut both = fixture.delta(&one, &forged);
        let last = both.len() - 1;
        both[last] ^= 0x01;
        let err = fixture.install_delta(&both).unwrap_err();
        assert!(
            err.to_string().contains("seal verification failed"),
            "{err}"
        );

        // A delta with a record changed after it was built no longer
        // reproduces the bundle it names.
        let mut tampered = fixture.delta(&one, &two);
        let last = tampered.len() - 1;
        tampered[last] ^= 0x01;
        assert!(fixture.install_delta(&tampered).is_err());
        assert_eq!(fixture.state_bytes(), state);

        // And a full bundle is not a delta.
        assert!(fixture.install_delta(&two).is_err());
    }
}
