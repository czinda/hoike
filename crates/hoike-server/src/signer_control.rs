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
//! itself. "Prefer a stall over a fork" (design §6.2).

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
}

impl SignerHold {
    /// The state name used in logs, the admin API and metrics.
    pub fn as_str(&self) -> &'static str {
        match self {
            SignerHold::Standby => "standby",
            SignerHold::Stalled(_) => "stalled",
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
        }
    }
}

/// One generation announced by another node for a CA this node signs.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize)]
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
    pub epoch: u64,
    pub manifest_digest: &'a [u8; 32],
}

pub struct SignerControl {
    policy: OnForeignSigner,
    inner: Mutex<Inner>,
}

impl SignerControl {
    pub fn new(config: &SignerConfig) -> Self {
        SignerControl {
            policy: config.on_foreign_signer,
            inner: Mutex::new(Inner {
                standby: config.standby,
                ..Inner::default()
            }),
        }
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
        inner.standby.then_some(SignerHold::Standby)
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
        let mut inner = self.lock();
        if inner.standby {
            return ForeignVerdict::Ignored;
        }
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
        if self.policy == OnForeignSigner::Stall {
            if inner.stalled.is_none() {
                inner.stalled = Some(seen.clone());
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

    /// The state name: `active`, `standby` or `stalled`.
    pub fn state_name(&self) -> &'static str {
        self.hold().map_or("active", |h| h.as_str())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn control(standby: bool, policy: OnForeignSigner) -> SignerControl {
        SignerControl::new(&SignerConfig {
            standby,
            on_foreign_signer: policy,
            chain_generations: false,
            sign_threads: 1,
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
}
