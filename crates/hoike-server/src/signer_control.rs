//! Whether this node may sign, and what it has seen of other signers.
//!
//! hoike has no signer election. One signer per CA is active because an
//! operator made it so; this module holds the two things that make the other
//! signer safe to keep running:
//!
//! - **standby** — a signer that loaded everything and signs nothing until an
//!   operator activates it;
//! - **stalled** — a signer that stopped because another node announced a
//!   generation for one of its CAs and `signer.on_foreign_signer = "stall"`.
//!
//! Both are cleared by the same operator action
//! (`POST /api/admin/signer/activate`); neither is ever cleared by the node
//! itself. "Prefer a stall over a fork" (design §6.2). A stall is kept in the
//! state directory ([`stall_record`]) so that a restart does not clear it
//! either; standby is configuration, and a restart reads it again.

use std::collections::HashMap;
use std::sync::Mutex;

use hoike_core::config::{OnForeignSigner, SignerConfig};

/// Why a signer is not signing.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SignerHold {
    /// `signer.standby = true` and nobody has activated the node.
    Standby,
    /// Another node's generation was seen and the policy is `stall`.
    Stalled(ForeignGeneration),
    /// `[signer.lease]` is configured and this node does not hold the lease:
    /// another signer does, or the lease store cannot be reached.
    NoLease,
}

impl SignerHold {
    /// The state name used in logs, the admin API and metrics.
    pub fn as_str(&self) -> &'static str {
        match self {
            SignerHold::Standby => "standby",
            SignerHold::Stalled(_) => "stalled",
            SignerHold::NoLease => "no_lease",
        }
    }
}

impl std::fmt::Display for SignerHold {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            SignerHold::Standby => f.write_str(
                "this signer is in standby; activate it with POST /api/admin/signer/activate",
            ),
            SignerHold::Stalled(seen) => write!(
                f,
                "this signer is stalled: node '{}' announced epoch {} for CA '{}'; \
                 confirm which signer should be active, then POST /api/admin/signer/activate",
                seen.origin_node, seen.epoch, seen.ca
            ),
            SignerHold::NoLease => f.write_str(
                "this signer does not hold the signer lease: another signer holds it, or the \
                 lease store cannot be reached (GET /api/admin/signer shows which)",
            ),
        }
    }
}

/// One generation announced by another node for a CA this node signs.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct ForeignGeneration {
    pub ca: String,
    pub origin_node: String,
    pub producer_id: String,
    pub epoch: u64,
    pub manifest_digest: String,
    /// The local high-water epoch for the scope when the announcement
    /// arrived. `None`: this node holds no generation from that producer.
    pub local_epoch: Option<u64>,
    pub seen_unix: u64,
}

/// Where a node keeps the record of its stall, in its state directory.
///
/// A stall is ended by an operator and by nothing else, so it has to outlive
/// the process: a node that restarts — after a crash, by its supervisor, with
/// its host — would otherwise come back signing, at its start-up pass, before
/// gossip could tell it again what it had seen.
pub fn stall_record(state_dir: &std::path::Path) -> std::path::PathBuf {
    state_dir.join("signer-stalled.json")
}

/// The stall recorded at `path`, if there is one. A record that cannot be
/// read is still a stall: the node wrote it for a reason it can no longer
/// give.
pub fn recorded_stall(path: &std::path::Path) -> Option<ForeignGeneration> {
    let bytes = match std::fs::read(path) {
        Ok(bytes) => bytes,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return None,
        Err(e) => {
            tracing::error!(path = %path.display(), error = %e, "the stall record cannot be read");
            Vec::new()
        }
    };
    Some(
        serde_json::from_slice(&bytes).unwrap_or_else(|_| ForeignGeneration {
            ca: "unknown".into(),
            origin_node: "unknown (the stall record could not be read)".into(),
            producer_id: String::new(),
            epoch: 0,
            manifest_digest: String::new(),
            local_epoch: None,
            seen_unix: 0,
        }),
    )
}

#[derive(Debug, Default)]
struct Inner {
    standby: bool,
    stalled: Option<ForeignGeneration>,
    /// Latest foreign generation per (CA, origin node).
    foreign: HashMap<(String, String), ForeignGeneration>,
    foreign_total: u64,
}

/// What an announcement turned out to be.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ForeignVerdict {
    /// Not evidence of a second signer, or already reported.
    Ignored,
    /// A second signer, reported; this node keeps signing.
    Reported(ForeignGeneration),
    /// A second signer, reported; this node has stopped signing.
    Stalled(ForeignGeneration),
}

/// A generation announcement, as far as this module cares.
#[derive(Debug, Clone, Copy)]
pub struct Announced<'a> {
    pub ca: &'a str,
    pub origin_node: &'a str,
    pub producer_id: &'a str,
    pub issuer_key_hash: &'a [u8],
    pub epoch: u64,
    pub manifest_digest: &'a [u8; 32],
}

pub struct SignerControl {
    policy: OnForeignSigner,
    /// `signer.other_signers`: when not empty, the only nodes whose
    /// announcements stall this one.
    other_signers: Vec<String>,
    inner: std::sync::Arc<Mutex<Inner>>,
    /// The signer lease, when `[signer.lease]` is configured. Whether it is
    /// held is asked of the keeper each time, never remembered here: a lease
    /// runs out on its own.
    lease: Option<std::sync::Arc<hoike_core::lease::LeaseKeeper>>,
    /// [`stall_record`]: written when this node stalls, removed when it is
    /// activated. `None` keeps the stall in memory only (tests).
    stall_file: Option<std::path::PathBuf>,
}

impl SignerControl {
    pub fn new(config: &SignerConfig) -> Self {
        SignerControl {
            policy: config.on_foreign_signer,
            other_signers: config.other_signers.clone(),
            inner: std::sync::Arc::new(Mutex::new(Inner {
                standby: config.standby,
                ..Inner::default()
            })),
            lease: None,
            stall_file: None,
        }
    }

    /// Keep the stall at `path` ([`stall_record`]), and start stalled if one
    /// is recorded there.
    pub fn with_stall_record(mut self, path: std::path::PathBuf) -> Self {
        if let Some(seen) = recorded_stall(&path) {
            self.lock().stalled = Some(seen);
        }
        self.stall_file = Some(path);
        self
    }

    /// Sign only while `lease` is held.
    pub fn with_lease(mut self, lease: std::sync::Arc<hoike_core::lease::LeaseKeeper>) -> Self {
        self.lease = Some(lease);
        self
    }

    /// What a pass asks before each CA and before it publishes
    /// (`hoike_sign::PublishGate`): whether this node has been stalled or
    /// stood down since the pass began. The lease is not asked here — its
    /// own confirmation is the answer for that.
    pub fn publish_gate(&self) -> hoike_sign::PublishGate {
        let inner = self.inner.clone();
        std::sync::Arc::new(move || {
            let inner = inner.lock().unwrap_or_else(|e| e.into_inner());
            match (&inner.stalled, inner.standby) {
                (Some(seen), _) => Err(SignerHold::Stalled(seen.clone()).to_string()),
                (None, true) => Err(SignerHold::Standby.to_string()),
                (None, false) => Ok(()),
            }
        })
    }

    pub fn lease(&self) -> Option<&std::sync::Arc<hoike_core::lease::LeaseKeeper>> {
        self.lease.as_ref()
    }

    /// Whether this node takes its generations from another signer for now:
    /// a standby, or a lease node that does not hold the lease. Such a node
    /// follows its bundle directory, may pull, and does not treat the active
    /// signer's announcements as a second signer.
    pub fn follows(&self) -> bool {
        self.lock().standby || self.lease.as_ref().is_some_and(|lease| !lease.holds())
    }

    /// Stop competing for the lease and give it up: a planned handover.
    /// Returns whether the lease was held. The node is a standby afterwards.
    pub fn stand_down(&self) -> bool {
        self.lock().standby = true;
        self.lease.as_ref().is_some_and(|lease| lease.release())
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, Inner> {
        // The state is plain data; a panic elsewhere cannot leave it torn.
        self.inner.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// `None` when this node may sign.
    pub fn hold(&self) -> Option<SignerHold> {
        let inner = self.lock();
        if let Some(seen) = &inner.stalled {
            return Some(SignerHold::Stalled(seen.clone()));
        }
        if inner.standby {
            return Some(SignerHold::Standby);
        }
        self.lease
            .as_ref()
            .is_some_and(|lease| !lease.holds())
            .then_some(SignerHold::NoLease)
    }

    pub fn is_standby(&self) -> bool {
        self.lock().standby
    }

    pub fn policy(&self) -> OnForeignSigner {
        self.policy
    }

    /// Clear standby and any stall. Returns what was cleared, `None` when the
    /// node was already active.
    pub fn activate(&self) -> Option<SignerHold> {
        let mut inner = self.lock();
        let was = if let Some(seen) = inner.stalled.take() {
            Some(SignerHold::Stalled(seen))
        } else {
            inner.standby.then_some(SignerHold::Standby)
        };
        inner.standby = false;
        // Under the lock, so a stall that lands now writes its record after
        // this one is gone.
        if let Some(path) = &self.stall_file {
            match std::fs::remove_file(path) {
                Ok(()) => {}
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
                Err(e) => tracing::error!(
                    path = %path.display(),
                    error = %e,
                    "the stall record could not be removed: this node will start stalled \
                     again until it is"
                ),
            }
        }
        was
    }

    /// Weigh a generation announced by another node for a CA this node
    /// signs. `local` is this node's recorded generation for the same
    /// producer and scope.
    ///
    /// An announcement is evidence of a second signer when it is *ahead* of
    /// this node, or level with it under a different manifest. One that is
    /// behind, or that names the very generation this node holds, is the
    /// fleet catching up — or, on a node that has just taken over, the last
    /// word of the signer it replaced.
    ///
    /// A standby does not sign, so the active signer's announcements are
    /// what it expects to see: nothing is reported while in standby.
    ///
    /// A lease holder does not report what its lease accounts for
    /// (`LeaseKeeper::accounts_for`): the last holder's generations until
    /// one of its own is cleared, and after that anything older than its
    /// own. An epoch past the one it last had cleared, or that epoch under
    /// another manifest, was numbered by something else and is reported.
    pub fn observe(
        &self,
        announced: Announced<'_>,
        local: Option<(u64, [u8; 32])>,
        now_unix: u64,
    ) -> ForeignVerdict {
        let Announced {
            ca,
            origin_node,
            producer_id,
            issuer_key_hash,
            epoch,
            manifest_digest,
        } = announced;
        let ahead = match local {
            None => true,
            Some((local_epoch, local_digest)) => {
                epoch > local_epoch || (epoch == local_epoch && *manifest_digest != local_digest)
            }
        };
        if !ahead {
            return ForeignVerdict::Ignored;
        }
        if self.follows() {
            return ForeignVerdict::Ignored;
        }
        // Under a lease every epoch of a scope comes from one counter, and
        // every node announces what it holds. A holder that is behind —
        // it took over without the last holder's last generation, or that
        // one is published late — hears of epochs its lease numbered. They
        // are not a second signer, and stalling on them would stop the one
        // node that may sign.
        if let Some(lease) = &self.lease {
            let scope = format!("{producer_id}:{}", hex::encode(issuer_key_hash));
            if lease.accounts_for(&scope, epoch, manifest_digest) {
                return ForeignVerdict::Ignored;
            }
        }
        let mut inner = self.lock();
        let digest_hex = hex::encode(manifest_digest);
        let key = (ca.to_owned(), origin_node.to_owned());
        if inner
            .foreign
            .get(&key)
            .is_some_and(|prior| prior.epoch == epoch && prior.manifest_digest == digest_hex)
        {
            // Gossip delivers a broadcast more than once.
            return ForeignVerdict::Ignored;
        }
        let seen = ForeignGeneration {
            ca: ca.to_owned(),
            origin_node: origin_node.to_owned(),
            producer_id: producer_id.to_owned(),
            epoch,
            manifest_digest: digest_hex,
            local_epoch: local.map(|(e, _)| e),
            seen_unix: now_unix,
        };
        if inner.foreign.len() >= 1024 && !inner.foreign.contains_key(&key) {
            inner.foreign.clear();
        }
        inner.foreign.insert(key, seen.clone());
        inner.foreign_total += 1;
        // Every node announces what it holds, so an announcement is only as
        // good as the node it comes from. With `signer.other_signers` set,
        // a node that is not one of them cannot stop this signer; what it
        // said is still reported.
        let may_stall = self.other_signers.is_empty()
            || self.other_signers.iter().any(|name| name == origin_node);
        if self.policy == OnForeignSigner::Stall && may_stall {
            if inner.stalled.is_none() {
                inner.stalled = Some(seen.clone());
                if let Some(path) = &self.stall_file {
                    let written = serde_json::to_vec_pretty(&seen)
                        .map_err(|e| e.to_string())
                        .and_then(|bytes| {
                            hoike_core::storage::write_atomic(path, &bytes)
                                .map_err(|e| e.to_string())
                        });
                    if let Err(e) = written {
                        tracing::error!(
                            path = %path.display(),
                            error = %e,
                            "the stall could not be recorded: it holds until this node restarts"
                        );
                    }
                }
            }
            return ForeignVerdict::Stalled(seen);
        }
        ForeignVerdict::Reported(seen)
    }

    /// Every foreign generation seen since start, latest per (CA, node).
    pub fn foreign_seen(&self) -> Vec<ForeignGeneration> {
        let mut out: Vec<_> = self.lock().foreign.values().cloned().collect();
        out.sort_by(|a, b| (&a.ca, &a.origin_node).cmp(&(&b.ca, &b.origin_node)));
        out
    }

    pub fn foreign_total(&self) -> u64 {
        self.lock().foreign_total
    }

    /// The state name: `active`, `standby`, `stalled` or `no_lease`.
    pub fn state_name(&self) -> &'static str {
        self.hold().map_or("active", |h| h.as_str())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use hoike_core::lease::LeaseStore as _;

    fn control(standby: bool, policy: OnForeignSigner) -> SignerControl {
        SignerControl::new(&SignerConfig {
            standby,
            on_foreign_signer: policy,
            chain_generations: false,
            sign_threads: 1,
            lease: None,
            ..Default::default()
        })
    }

    fn ann<'a>(
        origin_node: &'a str,
        producer_id: &'a str,
        epoch: u64,
        manifest_digest: &'a [u8; 32],
    ) -> Announced<'a> {
        Announced {
            ca: "ca",
            origin_node,
            producer_id,
            issuer_key_hash: &[0xaa],
            epoch,
            manifest_digest,
        }
    }

    const OURS: [u8; 32] = [1; 32];
    const THEIRS: [u8; 32] = [2; 32];

    #[test]
    fn an_announcement_behind_or_equal_to_this_node_is_not_a_second_signer() {
        let c = control(false, OnForeignSigner::Stall);
        // The fleet catching up.
        assert_eq!(
            c.observe(ann("edge-1", "p", 4, &THEIRS), Some((5, OURS)), 0),
            ForeignVerdict::Ignored
        );
        // The generation this node itself holds, re-announced by someone.
        assert_eq!(
            c.observe(ann("edge-1", "p", 5, &OURS), Some((5, OURS)), 0),
            ForeignVerdict::Ignored
        );
        assert_eq!(c.hold(), None);
        assert_eq!(c.foreign_total(), 0);
    }

    #[test]
    fn a_generation_ahead_or_forked_is_reported_once() {
        let c = control(false, OnForeignSigner::Alert);
        let v = c.observe(ann("signer-b", "p", 6, &THEIRS), Some((5, OURS)), 9);
        let ForeignVerdict::Reported(seen) = v else {
            panic!("expected a report, got {v:?}");
        };
        assert_eq!(
            (seen.epoch, seen.local_epoch, seen.seen_unix),
            (6, Some(5), 9)
        );
        // The same broadcast again.
        assert_eq!(
            c.observe(ann("signer-b", "p", 6, &THEIRS), Some((5, OURS)), 10),
            ForeignVerdict::Ignored
        );
        // Same epoch as ours, different manifest: a fork.
        assert!(matches!(
            c.observe(ann("signer-c", "p", 5, &THEIRS), Some((5, OURS)), 11),
            ForeignVerdict::Reported(_)
        ));
        // A producer this node has no generation from.
        assert!(matches!(
            c.observe(ann("signer-d", "other", 1, &THEIRS), None, 12),
            ForeignVerdict::Reported(_)
        ));
        assert_eq!(c.foreign_total(), 3);
        assert_eq!(c.hold(), None, "alert keeps signing");
        assert_eq!(c.foreign_seen().len(), 3);
    }

    #[test]
    fn stall_holds_until_an_operator_activates() {
        let c = control(false, OnForeignSigner::Stall);
        let v = c.observe(ann("signer-b", "p", 6, &THEIRS), Some((5, OURS)), 0);
        assert!(matches!(v, ForeignVerdict::Stalled(_)));
        let Some(SignerHold::Stalled(seen)) = c.hold() else {
            panic!("expected a stall");
        };
        assert_eq!(seen.origin_node, "signer-b");
        assert_eq!(c.state_name(), "stalled");
        // A later sighting does not replace the reason for the stall.
        c.observe(ann("signer-b", "p", 7, &THEIRS), Some((5, OURS)), 1);
        assert!(matches!(c.hold(), Some(SignerHold::Stalled(s)) if s.epoch == 6));
        assert!(matches!(c.activate(), Some(SignerHold::Stalled(_))));
        assert_eq!(c.hold(), None);
        assert_eq!(c.activate(), None, "already active");
    }

    /// With `signer.other_signers`, a node that is not a signer cannot stop
    /// this one: what it announces is reported, and signing goes on.
    #[test]
    fn only_a_listed_signer_stalls_when_the_other_signers_are_listed() {
        let c = SignerControl::new(&SignerConfig {
            on_foreign_signer: OnForeignSigner::Stall,
            other_signers: vec!["signer-b".into()],
            ..Default::default()
        });
        // An edge, ahead; and an edge naming a producer this node never saw.
        assert!(matches!(
            c.observe(ann("edge-1", "p", 6, &THEIRS), Some((5, OURS)), 0),
            ForeignVerdict::Reported(_)
        ));
        assert!(matches!(
            c.observe(ann("edge-1", "invented", 1, &THEIRS), None, 0),
            ForeignVerdict::Reported(_)
        ));
        assert_eq!(c.hold(), None, "an edge does not stop the signer");
        assert_eq!(c.foreign_total(), 2, "and is still counted");
        // The other signer does.
        assert!(matches!(
            c.observe(ann("signer-b", "p", 6, &THEIRS), Some((5, OURS)), 0),
            ForeignVerdict::Stalled(_)
        ));
        assert!(matches!(c.hold(), Some(SignerHold::Stalled(s)) if s.origin_node == "signer-b"));
    }

    /// A stall is on disk before `observe` returns, a node that starts
    /// with the record is stalled, and activation takes the record away.
    #[test]
    fn a_stall_outlives_the_process_and_ends_with_activation() {
        let dir = tempfile::tempdir().unwrap();
        let path = stall_record(dir.path());
        let node = || control(false, OnForeignSigner::Stall).with_stall_record(path.clone());

        let first = node();
        assert_eq!(first.hold(), None);
        first.observe(ann("signer-b", "p", 6, &THEIRS), Some((5, OURS)), 9);
        drop(first);

        let restarted = node();
        let Some(SignerHold::Stalled(seen)) = restarted.hold() else {
            panic!("a restart ended the stall");
        };
        assert_eq!((seen.origin_node.as_str(), seen.epoch), ("signer-b", 6));
        assert!(matches!(restarted.activate(), Some(SignerHold::Stalled(_))));
        assert_eq!(node().hold(), None, "activation is kept too");

        // A record the node cannot read is a stall it cannot explain.
        std::fs::write(&path, b"{").unwrap();
        assert!(matches!(node().hold(), Some(SignerHold::Stalled(_))));
    }

    /// The gate a pass asks follows the stall as it happens.
    #[test]
    fn a_pass_under_way_is_told_of_a_stall() {
        let c = control(false, OnForeignSigner::Stall);
        let gate = c.publish_gate();
        assert_eq!(gate(), Ok(()));
        c.observe(ann("signer-b", "p", 6, &THEIRS), Some((5, OURS)), 0);
        assert!(gate().unwrap_err().contains("stalled"));
        c.activate();
        assert_eq!(gate(), Ok(()));
        assert!(control(true, OnForeignSigner::Alert).publish_gate()().is_err());
    }

    #[test]
    fn a_standby_expects_the_active_signers_announcements() {
        let c = control(true, OnForeignSigner::Stall);
        assert_eq!(c.hold(), Some(SignerHold::Standby));
        assert_eq!(
            c.observe(ann("signer-a", "p", 6, &THEIRS), Some((5, OURS)), 0),
            ForeignVerdict::Ignored
        );
        assert_eq!(c.foreign_total(), 0);
        assert_eq!(c.activate(), Some(SignerHold::Standby));
        assert_eq!(c.state_name(), "active");
        // Once active, the same announcement is a second signer.
        assert!(matches!(
            c.observe(ann("signer-a", "p", 6, &THEIRS), Some((5, OURS)), 0),
            ForeignVerdict::Stalled(_)
        ));
    }

    /// The lease scope of what `ann` announces under producer "p".
    const SCOPE: &str = "p:aa";

    /// A control with a lease on a clock the test moves, and the store.
    fn leased(
        standby: bool,
        holder: &str,
        store: &hoike_core::lease::MemoryLease,
        hands: &std::sync::Arc<std::sync::atomic::AtomicU64>,
    ) -> SignerControl {
        let clock = clock_of(hands);
        let keeper = hoike_core::lease::LeaseKeeper::new(
            std::sync::Arc::new(store.clone()),
            holder.to_string(),
            vec![SCOPE.to_string()],
            std::time::Duration::from_secs(60),
            std::time::Duration::from_secs(15),
            clock,
        );
        control(standby, OnForeignSigner::Stall).with_lease(std::sync::Arc::new(keeper))
    }

    fn clock_of(hands: &std::sync::Arc<std::sync::atomic::AtomicU64>) -> hoike_core::lease::Clock {
        let hands = hands.clone();
        std::sync::Arc::new(move || {
            std::time::Duration::from_secs(hands.load(std::sync::atomic::Ordering::SeqCst))
        })
    }

    #[test]
    fn a_node_without_the_lease_does_not_sign_and_follows_the_holder() {
        let hands = std::sync::Arc::new(std::sync::atomic::AtomicU64::new(0));
        let store = hoike_core::lease::MemoryLease::new(clock_of(&hands));
        let a = leased(false, "a", &store, &hands);
        let b = leased(false, "b", &store, &hands);

        // Configured, never asked for: no lease, no signing.
        assert_eq!(a.hold(), Some(SignerHold::NoLease));
        assert_eq!(a.state_name(), "no_lease");
        assert!(a.follows());

        a.lease().unwrap().tick();
        b.lease().unwrap().tick();
        // The generation a holds: epoch 5, cleared by the lease.
        let lease = a.lease().unwrap();
        while lease.issue(SCOPE, 0).unwrap().epoch < 5 {}
        lease.confirm(SCOPE, 5, &OURS).unwrap();
        assert_eq!(a.hold(), None);
        assert!(!a.follows());
        assert_eq!(b.hold(), Some(SignerHold::NoLease));
        assert!(b.follows());

        // The holder's announcements are what b expects to hear, not a
        // second signer; b's would be one to a.
        assert_eq!(
            b.observe(ann("a", "p", 6, &THEIRS), Some((5, OURS)), 0),
            ForeignVerdict::Ignored
        );
        assert_eq!(b.foreign_total(), 0);
        assert!(matches!(
            a.observe(ann("b", "p", 6, &THEIRS), Some((5, OURS)), 0),
            ForeignVerdict::Stalled(_)
        ));
        // Stalled outranks the lease: holding it does not lift a stall.
        assert!(matches!(a.hold(), Some(SignerHold::Stalled(_))));
        a.activate();
        assert_eq!(a.hold(), None);

        // Fifteen seconds before its own deadline a stops relying on it,
        // without hearing from anyone.
        hands.store(46, std::sync::atomic::Ordering::SeqCst);
        assert_eq!(a.hold(), Some(SignerHold::NoLease));
    }

    /// A node that takes the lease over need not hold the last holder's
    /// generations, and every node announces what it holds. Those
    /// announcements are the lease's own numbering, not a second signer:
    /// the new holder goes on to sign.
    #[test]
    fn a_new_holder_behind_the_fleet_is_not_stalled_by_what_the_lease_numbered() {
        let hands = std::sync::Arc::new(std::sync::atomic::AtomicU64::new(0));
        let store = hoike_core::lease::MemoryLease::new(clock_of(&hands));
        let a = leased(false, "a", &store, &hands);
        let b = leased(false, "b", &store, &hands);

        // a signs epochs 1 to 6; b was given none past 5, and takes over.
        let (lease_a, lease_b) = (a.lease().unwrap(), b.lease().unwrap());
        lease_a.tick();
        for _ in 0..6 {
            let issued = lease_a.issue(SCOPE, 0).unwrap();
            lease_a.confirm(SCOPE, issued.epoch, &THEIRS).unwrap();
        }
        lease_a.release();
        lease_b.tick();
        assert_eq!(b.hold(), None);

        // An edge says what it holds, and a publishes late, while b's first
        // pass is still signing.
        for node in ["edge-1", "a"] {
            assert_eq!(
                b.observe(ann(node, "p", 6, &THEIRS), Some((5, OURS)), 0),
                ForeignVerdict::Ignored
            );
        }
        assert_eq!(b.hold(), None, "the new holder goes on signing");

        // b's own generation is cleared, and not yet loaded when the same
        // announcements come again, and its own comes back from an edge.
        let issued = lease_b.issue(SCOPE, 5).unwrap();
        assert_eq!(issued.epoch, 7);
        lease_b.confirm(SCOPE, 7, &OURS).unwrap();
        for seen in [ann("a", "p", 6, &THEIRS), ann("edge-1", "p", 7, &OURS)] {
            assert_eq!(b.observe(seen, Some((5, OURS)), 0), ForeignVerdict::Ignored);
        }
        assert_eq!(b.foreign_total(), 0);

        // What the lease did not number is a second signer, as before: its
        // epoch under another manifest, an epoch past it, another producer.
        assert!(matches!(
            b.observe(ann("x", "p", 7, &THEIRS), Some((7, OURS)), 0),
            ForeignVerdict::Stalled(_)
        ));
        b.activate();
        assert!(matches!(
            b.observe(ann("y", "p", 8, &THEIRS), Some((7, OURS)), 0),
            ForeignVerdict::Stalled(_)
        ));
        b.activate();
        assert!(matches!(
            b.observe(ann("z", "other", 1, &THEIRS), None, 0),
            ForeignVerdict::Stalled(_)
        ));
    }

    #[test]
    fn standing_down_releases_the_lease_and_stays_out() {
        let hands = std::sync::Arc::new(std::sync::atomic::AtomicU64::new(0));
        let store = hoike_core::lease::MemoryLease::new(clock_of(&hands));
        let a = leased(false, "a", &store, &hands);
        let b = leased(true, "b", &store, &hands);
        a.lease().unwrap().tick();

        // A standby is a standby first: it is activated, not handed a lease.
        assert_eq!(b.hold(), Some(SignerHold::Standby));
        assert_eq!(b.activate(), Some(SignerHold::Standby));
        assert_eq!(b.hold(), Some(SignerHold::NoLease));
        assert_eq!(b.activate(), None, "activation does not grant a lease");

        assert!(a.stand_down(), "a held it");
        assert_eq!(a.hold(), Some(SignerHold::Standby));
        assert!(!a.stand_down(), "and holds nothing now");
        // No waiting for the TTL: the next round is b's.
        b.lease().unwrap().tick();
        assert_eq!(b.hold(), None);
        assert_eq!(store.peek(SCOPE).unwrap().unwrap().term, 2);
    }
}
