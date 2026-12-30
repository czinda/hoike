// SPDX-License-Identifier: GPL-3.0-or-later
//! C4 phase B — the signer lease, through the signing path itself.
//!
//! Two signer hosts for one CA, each with its own state and bundle
//! directory, share one lease store. The store here is the in-memory one,
//! on a clock the test moves, so the cases that cannot be timed with real
//! processes can be placed exactly: a holder that stops between being given
//! an epoch and publishing, a database that goes away, a database restored
//! to an older state. An edge is a third state directory that is offered
//! whatever the signers published, in whatever order.
//!
//! The signing calls are `sign_and_write_scope` and
//! `sign_and_write_scope_delta` — what the signer loop, the urgent pass and
//! the admin endpoint call. The SQL stores are tested against real servers
//! in `mirror::lease`; two real processes on one database are in
//! `hoike-cli/tests/signer_lease.rs`.

use std::collections::BTreeSet;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use hoike_core::lease::{
    Clock, Issued, LeaseKeeper, LeaseRow, LeaseStore, LeaseUnavailable, MemoryLease, Tick,
};
use hoike_sign::orchestrate::lease_scope_of;
use hoike_sign::source::unix_now;
use hoike_sign::{
    CaIdentity, CertificateStatus, Epoch, PersistentSources, RevocationSource, StatusChange,
    StatusSnapshot, sign_and_write_scope, sign_and_write_scope_delta,
};

const TTL: Duration = Duration::from_secs(60);
const MARGIN: Duration = Duration::from_secs(15);

/// A clock the test moves.
#[derive(Clone, Default)]
struct Hands(Arc<AtomicU64>);

impl Hands {
    fn clock(&self) -> Clock {
        let hands = self.0.clone();
        Arc::new(move || Duration::from_millis(hands.load(Ordering::SeqCst)))
    }

    fn advance(&self, by: Duration) {
        self.0.fetch_add(by.as_millis() as u64, Ordering::SeqCst);
    }
}

type Hook = Box<dyn FnOnce() + Send>;

/// The shared store, with a place to make something happen at the moment a
/// signer asks to publish — after it was given its epoch and has signed.
#[derive(Clone)]
struct Store {
    rows: MemoryLease,
    before_confirm: Arc<Mutex<Option<Hook>>>,
}

impl Store {
    fn new(hands: &Hands) -> Self {
        Store {
            rows: MemoryLease::new(hands.clock()),
            before_confirm: Arc::default(),
        }
    }

    fn before_next_confirm(&self, hook: impl FnOnce() + Send + 'static) {
        *self.before_confirm.lock().unwrap() = Some(Box::new(hook));
    }
}

impl LeaseStore for Store {
    fn acquire(
        &self,
        scope: &str,
        holder: &str,
        ttl: Duration,
    ) -> Result<Option<u64>, LeaseUnavailable> {
        self.rows.acquire(scope, holder, ttl)
    }

    fn issue(
        &self,
        scope: &str,
        holder: &str,
        term: u64,
        floor: u64,
    ) -> Result<Option<Issued>, LeaseUnavailable> {
        self.rows.issue(scope, holder, term, floor)
    }

    fn confirm(
        &self,
        scope: &str,
        holder: &str,
        term: u64,
        epoch: u64,
        digest: &[u8; 32],
    ) -> Result<bool, LeaseUnavailable> {
        let hook = self.before_confirm.lock().unwrap().take();
        if let Some(hook) = hook {
            hook();
        }
        self.rows.confirm(scope, holder, term, epoch, digest)
    }

    fn release(&self, scope: &str, holder: &str, term: u64) -> Result<(), LeaseUnavailable> {
        self.rows.release(scope, holder, term)
    }

    fn peek(&self, scope: &str) -> Result<Option<LeaseRow>, LeaseUnavailable> {
        self.rows.peek(scope)
    }
}

type Records = Vec<(Vec<u8>, CertificateStatus)>;

/// What the CA says, shared by both signers and changed by the test.
#[derive(Clone, Default)]
struct Directory(Arc<Mutex<Records>>);

impl Directory {
    fn issued(serials: std::ops::Range<u8>) -> Self {
        Directory(Arc::new(Mutex::new(
            serials
                .map(|s| (vec![s], CertificateStatus::Good))
                .collect(),
        )))
    }

    fn revoke(&self, serial: u8) -> BTreeSet<Vec<u8>> {
        let now = unix_now().unwrap();
        for (bytes, status) in self.0.lock().unwrap().iter_mut() {
            if bytes == &[serial] {
                *status = CertificateStatus::Revoked {
                    revocation_time: now - 1,
                    reason: None,
                };
            }
        }
        BTreeSet::from([vec![serial]])
    }
}

impl RevocationSource for Directory {
    fn snapshot(&self, _ca: &CaIdentity) -> hoike_sign::Result<StatusSnapshot> {
        let now = unix_now()?;
        Ok(StatusSnapshot {
            entries: self.0.lock().unwrap().iter().cloned().collect(),
            this_update: now,
            next_update: Some(now + 86400),
            ..Default::default()
        })
    }
    fn changes_since(
        &self,
        _ca: &CaIdentity,
        _since: Epoch,
    ) -> hoike_sign::Result<Vec<StatusChange>> {
        Ok(vec![])
    }
    fn supports_streaming(&self) -> bool {
        false
    }
}

fn seal_pair(root: &Path) -> (PathBuf, PathBuf) {
    use der::{Decode, Encode};
    use p256::ecdsa::signature::Signer;
    use p256::pkcs8::EncodePrivateKey;
    let key = p256::ecdsa::SigningKey::from_bytes((&[0x07; 32]).into()).unwrap();
    let now = unix_now().unwrap();
    let mut cert =
        x509_cert::Certificate::from_der(&hoike_sign::generate_seal_cert(&key).unwrap()).unwrap();
    let time = |secs: u64| {
        x509_cert::time::Time::UtcTime(
            der::asn1::UtcTime::from_unix_duration(Duration::from_secs(secs)).unwrap(),
        )
    };
    cert.tbs_certificate.validity = x509_cert::time::Validity {
        not_before: time(now - 60),
        not_after: time(now + 86400),
    };
    let sig: p256::ecdsa::Signature = key.sign(&cert.tbs_certificate.to_der().unwrap());
    cert.signature = der::asn1::BitString::from_bytes(sig.to_der().as_bytes()).unwrap();
    let key_path = root.join("seal-key.p8");
    let cert_path = root.join("seal-signer.der");
    // One pair for the whole fleet: every node pins the same certificate.
    if cert_path.exists() {
        return (key_path, cert_path);
    }
    std::fs::write(&key_path, key.to_pkcs8_der().unwrap().as_bytes()).unwrap();
    std::fs::write(&cert_path, cert.to_der().unwrap()).unwrap();
    (key_path, cert_path)
}

/// One host: a signer when it has a keeper, an edge when it does not.
struct Node {
    config: hoike_core::Config,
    sources: PersistentSources,
    keeper: Option<Arc<LeaseKeeper>>,
    guard: hoike_core::StateDirectoryLock,
}

impl Node {
    fn new(
        root: &Path,
        name: &str,
        directory: &Directory,
        lease: Option<(&Store, &Hands)>,
    ) -> Node {
        let (seal_key, seal_cert) = seal_pair(root);
        let dir = root.join(name);
        std::fs::create_dir_all(&dir).unwrap();
        let config_path = dir.join("hoike.toml");
        std::fs::write(
            &config_path,
            format!(
                r#"
[server]
[storage]
bundle_dir = "{dir}/bundles"
state_db = "{dir}/state"
seal_signer_pins = ["{cert}"]

[signer]
chain_generations = true

[[ca]]
label = "test"
issuer_name_der_b64 = "bmFtZQ=="
issuer_key_bytes_b64 = "a2V5"
urgent_revocation = "delta"
incremental_signing = true
seal_key = "{key}"
seal_cert = "{cert}"

[ca.signing_key]
type = "demo"
"#,
                dir = dir.display(),
                cert = seal_cert.display(),
                key = seal_key.display(),
            ),
        )
        .unwrap();
        let config = hoike_core::Config::from_file(&config_path).unwrap();
        hoike_core::StateStore::initialize(&config.storage.state_db.join("state.json")).unwrap();
        let guard = hoike_core::StateDirectoryLock::acquire(&config.storage.state_db).unwrap();

        let mut sources = PersistentSources::new();
        sources.insert("test".to_string(), Box::new(directory.clone()));
        let keeper = lease.map(|(store, hands)| {
            Arc::new(LeaseKeeper::new(
                Arc::new(store.clone()),
                name.to_string(),
                vec![lease_scope_of(&config.ca[0]).unwrap()],
                TTL,
                MARGIN,
                hands.clock(),
            ))
        });
        if let Some(keeper) = keeper.as_ref() {
            sources.set_lease(keeper.clone());
        }
        Node {
            config,
            sources,
            keeper,
            guard,
        }
    }

    fn keeper(&self) -> &LeaseKeeper {
        self.keeper.as_ref().unwrap()
    }

    fn bundle_path(&self) -> PathBuf {
        self.config.bundle_destination("test").unwrap()
    }

    fn delta_path(&self) -> PathBuf {
        self.config.delta_destination("test").unwrap()
    }

    fn on_disk(&self) -> Option<Vec<u8>> {
        std::fs::read(self.bundle_path()).ok()
    }

    /// A scheduled pass, and what a running node does with its result: it
    /// installs its own generation.
    fn sign(&self) -> Result<Generation, String> {
        let signed = sign_and_write_scope(&self.config, &self.sources, &self.config.ca[0])?;
        let generation = Generation::of(&signed.bytes);
        assert_eq!(generation.epoch, signed.epoch);
        self.take(&generation)
            .expect("a signer admits what it signed");
        Ok(generation)
    }

    /// An urgent pass for `changed`. `None`: the pass asks for a whole
    /// generation instead.
    fn sign_delta(&self, changed: &BTreeSet<Vec<u8>>) -> Result<Option<Generation>, String> {
        let signed =
            sign_and_write_scope_delta(&self.config, &self.sources, &self.config.ca[0], changed)?;
        Ok(signed.map(|signed| {
            let generation = Generation::of(&signed.scope.bytes);
            self.take(&generation)
                .expect("a signer admits what it signed");
            generation
        }))
    }

    /// Offer a published generation to this node, as delivery to its bundle
    /// directory, a pull or `hoike import` would: full admission.
    fn take(&self, generation: &Generation) -> Result<(), String> {
        hoike_core::install_bundle(&self.config, "test", &generation.bytes, &self.guard)
            .map(|_| ())
            .map_err(|e| e.to_string())
    }

    fn holds_epoch(&self) -> u64 {
        let store =
            hoike_core::StateStore::open(&self.config.storage.state_db.join("state.json")).unwrap();
        let ikh = hex::encode(<sha2::Sha256 as sha2::Digest>::digest(b"key"));
        store.get_high_water("hoike-combined", &ikh).unwrap_or(0)
    }
}

#[derive(Clone)]
struct Generation {
    bytes: Vec<u8>,
    epoch: u64,
    digest: [u8; 32],
    follows: Option<[u8; 32]>,
}

impl std::fmt::Debug for Generation {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "generation {}", self.epoch)
    }
}

impl Generation {
    fn of(bytes: &[u8]) -> Self {
        let bundle = ahu::Bundle::from_bytes(bytes).unwrap();
        Generation {
            bytes: bytes.to_vec(),
            epoch: bundle.manifest.ca_scopes[0].epoch,
            digest: ahu::manifest_digest(&bundle.manifest_bytes),
            follows: bundle.manifest.continuity.prev_manifest_digest,
        }
    }
}

struct World {
    _root: tempfile::TempDir,
    hands: Hands,
    store: Store,
    directory: Directory,
    a: Node,
    b: Node,
    edge: Node,
    scope: String,
}

fn world() -> World {
    let root = tempfile::tempdir().unwrap();
    let hands = Hands::default();
    let store = Store::new(&hands);
    let directory = Directory::issued(1..40);
    let a = Node::new(root.path(), "a", &directory, Some((&store, &hands)));
    let b = Node::new(root.path(), "b", &directory, Some((&store, &hands)));
    let edge = Node::new(root.path(), "edge", &directory, None);
    let scope = lease_scope_of(&a.config.ca[0]).unwrap();
    World {
        _root: root,
        hands,
        store,
        directory,
        a,
        b,
        edge,
        scope,
    }
}

/// Without the lease a signer signs nothing; the node that takes over
/// numbers on from the last holder and names its generation as the one it
/// follows, having never held it.
#[test]
fn two_signers_number_one_sequence() {
    let w = world();
    // Nobody has asked for the lease yet: nobody signs.
    let refused = w.a.sign().unwrap_err();
    assert!(
        refused.contains("does not hold the signer lease"),
        "{refused}"
    );
    assert_eq!(w.a.on_disk(), None);

    assert_eq!(w.a.keeper().tick(), Tick::Held { gained: true });
    assert_eq!(w.b.keeper().tick(), Tick::NotHeld { lost: false });
    let first = w.a.sign().unwrap();
    assert_eq!((first.epoch, first.follows), (1, None));
    let second = w.a.sign().unwrap();
    assert_eq!((second.epoch, second.follows), (2, Some(first.digest)));

    // The other host is asked to sign, by its schedule or an operator.
    let refused = w.b.sign().unwrap_err();
    assert!(
        refused.contains("does not hold the signer lease"),
        "{refused}"
    );
    assert_eq!(w.b.on_disk(), None, "nothing was written");

    // The holder stops renewing — its host is gone, or stopped.
    w.hands.advance(TTL + Duration::from_secs(1));
    assert_eq!(w.b.keeper().tick(), Tick::Held { gained: true });
    // The new holder was never given the old one's generations: its own
    // state says epoch 0. The store says otherwise.
    assert_eq!(w.b.holds_epoch(), 0);
    let third = w.b.sign().unwrap();
    assert_eq!((third.epoch, third.follows), (3, Some(second.digest)));

    // The old holder comes back and is asked to sign before it has renewed.
    let before = w.a.on_disk();
    let refused = w.a.sign().unwrap_err();
    assert!(
        refused.contains("does not hold the signer lease"),
        "{refused}"
    );
    assert_eq!(w.a.on_disk(), before);
    assert_eq!(w.a.keeper().tick(), Tick::NotHeld { lost: false });

    // An edge takes the three generations in order, and the old holder
    // takes the new one's like any other node.
    for generation in [&first, &second, &third] {
        w.edge.take(generation).unwrap();
    }
    w.a.take(&third).unwrap();
    assert_eq!((w.edge.holds_epoch(), w.a.holds_epoch()), (3, 3));

    let row = w.store.peek(&w.scope).unwrap().unwrap();
    assert_eq!(
        (
            row.holder.as_str(),
            row.term,
            row.epoch,
            row.confirmed_epoch
        ),
        ("b", 2, 3, 3)
    );
}

/// The case a lease alone does not cover: the holder is given an epoch,
/// signs, and stops — for longer than its lease — before publishing. When it
/// resumes, its own clock has not moved and it believes it holds the lease.
#[test]
fn a_holder_that_stops_after_signing_publishes_nothing() {
    let w = world();
    w.a.keeper().tick();
    let first = w.a.sign().unwrap();
    w.edge.take(&first).unwrap();

    // While A is stopped — epoch 2 in hand, bundle signed and sealed — its
    // lease runs out and B takes it.
    let (hands, b) = (w.hands.clone(), w.b.keeper.clone().unwrap());
    w.store.before_next_confirm(move || {
        hands.advance(TTL + Duration::from_secs(5));
        assert_eq!(b.tick(), Tick::Held { gained: true });
    });
    let discarded = w.a.sign().unwrap_err();
    assert!(
        discarded.contains("signed but not published"),
        "{discarded}"
    );
    assert!(discarded.contains("lost to another node"), "{discarded}");
    assert_eq!(
        w.a.on_disk().as_deref(),
        Some(first.bytes.as_slice()),
        "the signed bundle was never written"
    );
    assert_eq!(w.a.holds_epoch(), 1);
    assert!(
        !w.a.keeper().holds(),
        "and A knows it is no longer the holder"
    );

    // B signs. Epoch 2 was handed out and never published; B's is 3, and it
    // follows the last generation that was.
    let third = w.b.sign().unwrap();
    assert_eq!((third.epoch, third.follows), (3, Some(first.digest)));
    // An edge on generation 1 admits it: a whole generation may skip an
    // epoch that nobody published.
    w.edge.take(&third).unwrap();
    assert_eq!(w.edge.holds_epoch(), 3);
}

/// The other side of that moment: the holder is cleared to publish, and
/// *then* stops. What it publishes late is still the only generation of its
/// epoch, so an edge ends on the newer one whichever arrives first.
#[test]
fn a_holder_that_stops_after_being_cleared_cannot_fork() {
    let w = world();
    w.a.keeper().tick();
    let first = w.a.sign().unwrap();
    let late = w.a.sign().unwrap();
    assert_eq!(late.epoch, 2);

    w.hands.advance(TTL + Duration::from_secs(1));
    w.b.keeper().tick();
    let third = w.b.sign().unwrap();
    assert_eq!((third.epoch, third.follows), (3, Some(late.digest)));

    // In order.
    w.edge.take(&first).unwrap();
    w.edge.take(&late).unwrap();
    w.edge.take(&third).unwrap();
    assert_eq!(w.edge.holds_epoch(), 3);

    // The late one arrives after the new holder's: refused, nothing lost.
    let other = Node::new(w._root.path(), "other-edge", &w.directory, None);
    other.take(&first).unwrap();
    other.take(&third).unwrap();
    let refused = other.take(&late).unwrap_err();
    assert!(refused.to_lowercase().contains("rollback"), "{refused}");
    assert_eq!(other.holds_epoch(), 3);
}

/// The lease store is a signing dependency: while it cannot be reached no
/// signer signs, and the holder stops relying on its lease before the store
/// would give it to another node.
#[test]
fn no_signer_signs_while_the_store_is_unreachable() {
    let w = world();
    w.a.keeper().tick();
    let first = w.a.sign().unwrap();

    w.store.rows.set_unreachable(true);
    assert_eq!(w.a.keeper().tick(), Tick::Unavailable { holding: true });
    assert!(w.a.keeper().last_error().is_some());
    let refused = w.a.sign().unwrap_err();
    assert!(refused.contains("lease store is unavailable"), "{refused}");
    assert_eq!(w.a.on_disk().as_deref(), Some(first.bytes.as_slice()));
    assert_eq!(w.b.keeper().tick(), Tick::Unavailable { holding: false });

    // Inside the margin of its own deadline the holder no longer counts on
    // the lease, though the store has not expired it yet.
    w.hands.advance(TTL - MARGIN);
    assert!(!w.a.keeper().holds());
    assert_eq!(w.a.keeper().tick(), Tick::Unavailable { holding: false });

    // The store is back: one of them takes the lease and the numbering
    // carries on. Nothing was handed out while it was away.
    w.store.rows.set_unreachable(false);
    assert_eq!(w.a.keeper().tick(), Tick::Held { gained: true });
    assert_eq!(w.a.keeper().last_error(), None);
    let second = w.a.sign().unwrap();
    assert_eq!((second.epoch, second.follows), (2, Some(first.digest)));
}

/// The store going away between the epoch and the publication is the same
/// as losing the lease there: the bundle is dropped.
#[test]
fn a_bundle_the_store_could_not_clear_is_dropped() {
    let w = world();
    w.a.keeper().tick();
    let first = w.a.sign().unwrap();

    let rows = w.store.rows.clone();
    w.store
        .before_next_confirm(move || rows.set_unreachable(true));
    let discarded = w.a.sign().unwrap_err();
    assert!(
        discarded.contains("signed but not published"),
        "{discarded}"
    );
    assert_eq!(w.a.on_disk().as_deref(), Some(first.bytes.as_slice()));

    w.store.rows.set_unreachable(false);
    let third = w.a.sign().unwrap();
    assert_eq!((third.epoch, third.follows), (3, Some(first.digest)));
}

/// An urgent pass signs a delta only on top of a generation the holder
/// itself was cleared for. A new holder's first generation is whole, and a
/// delta that loses the lease on the way writes neither file.
#[test]
fn an_urgent_pass_under_the_lease() {
    let w = world();
    w.a.keeper().tick();
    let first = w.a.sign().unwrap();
    w.b.take(&first).unwrap();

    // The holder: one certificate signed, the next epoch, both files.
    let changed = w.directory.revoke(5);
    let second = w.a.sign_delta(&changed).unwrap().expect("a delta");
    assert_eq!((second.epoch, second.follows), (2, Some(first.digest)));
    assert!(w.a.delta_path().exists());
    w.b.take(&second).unwrap();

    // B takes over. It holds generation 2 and could build on it, but its
    // first generation as holder is a whole one.
    w.hands.advance(TTL + Duration::from_secs(1));
    w.b.keeper().tick();
    let changed = w.directory.revoke(6);
    assert!(w.b.keeper().is_fresh(&w.scope));
    assert!(w.b.sign_delta(&changed).unwrap().is_none());
    assert!(!w.b.delta_path().exists());
    let row = w.store.peek(&w.scope).unwrap().unwrap();
    assert_eq!(row.epoch, 2, "declining to sign a delta used up no epoch");
    let third = w.b.sign().unwrap();
    assert_eq!((third.epoch, third.follows), (3, Some(second.digest)));
    assert!(!w.b.keeper().is_fresh(&w.scope));

    // From then on it signs deltas — unless the lease goes while it does.
    let changed = w.directory.revoke(7);
    let (hands, a) = (w.hands.clone(), w.a.keeper.clone().unwrap());
    w.store.before_next_confirm(move || {
        hands.advance(TTL + Duration::from_secs(5));
        assert_eq!(a.tick(), Tick::Held { gained: true });
    });
    let discarded = w.b.sign_delta(&changed).unwrap_err();
    assert!(
        discarded.contains("signed but not published"),
        "{discarded}"
    );
    assert_eq!(w.b.on_disk().as_deref(), Some(third.bytes.as_slice()));
    assert!(!w.b.delta_path().exists(), "no delta without its bundle");
}

/// What the lease cannot promise: a store restored to an older state hands
/// out an epoch again. The holder's own record keeps it above anything it
/// published itself; a holder that never saw those generations repeats an
/// epoch, and every edge refuses the repeat — and, with chained generations,
/// the generation after it — until the numbering is clear of what the fleet
/// holds. Bringing the new holder level first (runbook) avoids all of it.
#[test]
fn a_store_restored_to_an_older_state() {
    let w = world();
    w.a.keeper().tick();
    let first = w.a.sign().unwrap();
    let second = w.a.sign().unwrap();
    let third = w.a.sign().unwrap();
    for generation in [&first, &second, &third] {
        w.edge.take(generation).unwrap();
    }

    w.store.rows.rewind_epoch(&w.scope, 1);
    // The same holder: its own high-water mark is the floor.
    let fourth = w.a.sign().unwrap();
    assert_eq!(fourth.epoch, 4);
    w.edge.take(&fourth).unwrap();

    // Rewound again, and now a holder that was given nothing takes over.
    w.store.rows.rewind_epoch(&w.scope, 3);
    w.hands.advance(TTL + Duration::from_secs(1));
    w.b.keeper().tick();
    let repeat = w.b.sign().unwrap();
    assert_eq!(repeat.epoch, 4);
    assert_ne!(repeat.digest, fourth.digest);
    let refused = w.edge.take(&repeat).unwrap_err();
    assert!(refused.contains("epoch 4 <= high-water 4"), "{refused}");
    assert_eq!(w.edge.holds_epoch(), 4);

    // The next pass is above what the edge holds, but it follows the
    // repeat, which the edge never took: with chained generations that is
    // a broken chain, and it is refused as one.
    let fifth = w.b.sign().unwrap();
    assert_eq!((fifth.epoch, fifth.follows), (5, Some(repeat.digest)));
    let refused = w.edge.take(&fifth).unwrap_err();
    assert!(refused.contains("fork detected"), "{refused}");

    // The pass after that is a whole generation more than one epoch ahead,
    // which needs no link: the fleet moves on.
    let sixth = w.b.sign().unwrap();
    assert_eq!(sixth.epoch, 6);
    w.edge.take(&sixth).unwrap();
    assert_eq!(w.edge.holds_epoch(), 6);
}

/// The directory, saying it was read: a pass is in the middle of its work.
struct Watched {
    directory: Directory,
    read: Arc<std::sync::atomic::AtomicBool>,
}

impl RevocationSource for Watched {
    fn snapshot(&self, ca: &CaIdentity) -> hoike_sign::Result<StatusSnapshot> {
        self.read.store(true, std::sync::atomic::Ordering::SeqCst);
        self.directory.snapshot(ca)
    }
    fn changes_since(
        &self,
        ca: &CaIdentity,
        since: Epoch,
    ) -> hoike_sign::Result<Vec<StatusChange>> {
        self.directory.changes_since(ca, since)
    }
    fn supports_streaming(&self) -> bool {
        false
    }
}

/// A hold that lands while a pass is signing — a second signer is seen —
/// stops that pass too: what it signed is not cleared, written or returned.
#[test]
fn a_node_held_in_the_middle_of_a_pass_publishes_nothing() {
    use std::sync::atomic::{AtomicBool, Ordering};
    let mut w = world();
    w.a.keeper().tick();
    let first = w.a.sign().unwrap();
    w.edge.take(&first).unwrap();

    // The node is held from the moment the pass has read its source.
    let (read, armed) = (
        Arc::new(AtomicBool::new(false)),
        Arc::new(AtomicBool::new(true)),
    );
    w.a.sources.insert(
        "test".to_string(),
        Box::new(Watched {
            directory: w.directory.clone(),
            read: read.clone(),
        }),
    );
    let (seen, on) = (read.clone(), armed.clone());
    w.a.sources.set_publish_gate(Arc::new(move || {
        if on.load(Ordering::SeqCst) && seen.load(Ordering::SeqCst) {
            Err("this signer is stalled".to_string())
        } else {
            Ok(())
        }
    }));

    let held = w.a.sign().unwrap_err();
    assert!(held.contains("this signer is stalled"), "{held}");
    assert!(held.contains("not published"), "{held}");
    assert_eq!(w.a.on_disk().as_deref(), Some(first.bytes.as_slice()));
    // Nor was the lease asked to clear it: the row still names the first.
    assert_eq!(w.store.peek(&w.scope).unwrap().unwrap().confirmed_epoch, 1);

    // An urgent pass is a pass.
    read.store(false, Ordering::SeqCst);
    let changed = w.directory.revoke(5);
    let held = w.a.sign_delta(&changed).unwrap_err();
    assert!(held.contains("this signer is stalled"), "{held}");
    assert!(!w.a.delta_path().exists());
    assert_eq!(w.a.on_disk().as_deref(), Some(first.bytes.as_slice()));

    // A node held before the pass does not start on the CA at all.
    read.store(true, Ordering::SeqCst);
    let before = w.store.peek(&w.scope).unwrap().unwrap().epoch;
    assert!(w.a.sign().is_err());
    assert_eq!(w.store.peek(&w.scope).unwrap().unwrap().epoch, before);

    // The hold ends: the next pass publishes, on from the first.
    armed.store(false, Ordering::SeqCst);
    let next = w.a.sign().unwrap();
    assert_eq!(next.follows, Some(first.digest));
    w.edge.take(&next).unwrap();
}
