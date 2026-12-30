use serde::{Deserialize, Serialize};
use std::fmt;

/// Gossip message payload carried as a foca custom broadcast.
///
/// These messages announce the *existence* of signed artifacts — they never
/// carry certificate status themselves. A node acts on a gossip message only
/// by fetching and validating a sealed bundle.
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub enum GossipMessage {
    GenerationAnnouncement {
        producer_id: String,
        issuer_key_hash: Vec<u8>,
        epoch: u64,
        manifest_digest: [u8; 32],
        bundle_url: Option<String>,
        /// Name of the node that produced this announcement, so receivers can
        /// attribute the epoch to a specific fleet member and compute
        /// per-node staleness. Added after the initial wire format; `#[serde(default)]`
        /// keeps it backward-compatible — messages from older nodes decode with an
        /// empty origin (the JSON payload simply omits the field).
        #[serde(default)]
        origin_node: String,
        /// When the origin said this (unix seconds), strictly increasing for
        /// one origin and scope. A receiver keeps the latest statement of
        /// each origin and scope and drops anything not later than it: an
        /// echo, a replay, a statement that arrives out of order. `0`, and
        /// absent from the JSON, from a sender older than this field; such a
        /// message is handled as it always was.
        #[serde(default, skip_serializing_if = "is_zero")]
        announced_at: u64,
    },
    UrgentRevocation {
        producer_id: String,
        issuer_key_hash: Vec<u8>,
        epoch: u64,
        /// See `GenerationAnnouncement::origin_node`.
        #[serde(default)]
        origin_node: String,
    },
}

/// Scopes one node may hold a place for in a table of what nodes have said.
///
/// The tables are bounded as a whole (4096), and a scope is whatever the
/// sender writes. With only the whole bounded, one node — one compromised
/// identity is enough in `required` mode — could fill a table with invented
/// scopes and keep them fresh, and a receiver that had not yet heard a real
/// node or scope (after a restart, or a node new to the fleet) never would.
/// A node that announces more scopes than this is not a hoike node. Senders
/// that name no node (older than `origin_node`) share the whole.
pub(crate) const SCOPES_PER_NODE: usize = 256;

/// Whether `origin` already has [`SCOPES_PER_NODE`] places among `origins`.
pub(crate) fn over_node_quota<'a>(origins: impl Iterator<Item = &'a str>, origin: &str) -> bool {
    !origin.is_empty() && origins.filter(|o| *o == origin).count() >= SCOPES_PER_NODE
}

fn is_zero(n: &u64) -> bool {
    *n == 0
}

/// A statement dated further back than this is dropped: nothing still wants
/// it, and it bounds how long a recorded one can be replayed.
pub(crate) const STATEMENT_MAX_AGE_SECS: u64 = 3600;
/// A statement dated further ahead than this is dropped, so that a sender
/// with a wrong clock cannot shut out its own later statements for long.
pub(crate) const STATEMENT_MAX_AHEAD_SECS: u64 = 300;

fn now_unix() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

impl GossipMessage {
    /// See `GenerationAnnouncement::announced_at`. 0 for a message that
    /// carries none.
    pub fn announced_at(&self) -> u64 {
        match self {
            GossipMessage::GenerationAnnouncement { announced_at, .. } => *announced_at,
            GossipMessage::UrgentRevocation { .. } => 0,
        }
    }

    pub(crate) fn valid_bounds(&self) -> bool {
        let (producer, hash) = self.scope_key();
        !producer.is_empty()
            && producer.len() <= 256
            && self.origin_node().len() <= 256
            && matches!(hash.len(), 20 | 32)
            && match self {
                Self::GenerationAnnouncement {
                    bundle_url: Some(url),
                    ..
                } => url.len() <= 1024,
                _ => true,
            }
    }

    pub fn scope_key(&self) -> (&str, &[u8]) {
        match self {
            GossipMessage::GenerationAnnouncement {
                producer_id,
                issuer_key_hash,
                ..
            } => (producer_id, issuer_key_hash),
            GossipMessage::UrgentRevocation {
                producer_id,
                issuer_key_hash,
                ..
            } => (producer_id, issuer_key_hash),
        }
    }

    pub fn epoch(&self) -> u64 {
        match self {
            GossipMessage::GenerationAnnouncement { epoch, .. } => *epoch,
            GossipMessage::UrgentRevocation { epoch, .. } => *epoch,
        }
    }

    /// The announcing node's name, or `""` if the message came from an older
    /// node that predates the `origin_node` field.
    pub fn origin_node(&self) -> &str {
        match self {
            GossipMessage::GenerationAnnouncement { origin_node, .. } => origin_node,
            GossipMessage::UrgentRevocation { origin_node, .. } => origin_node,
        }
    }
}

impl fmt::Display for GossipMessage {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            GossipMessage::GenerationAnnouncement {
                producer_id,
                issuer_key_hash,
                epoch,
                ..
            } => write!(
                f,
                "GenerationAnnouncement(producer={}, ikh={}, epoch={})",
                producer_id,
                hex::encode(&issuer_key_hash[..8.min(issuer_key_hash.len())]),
                epoch
            ),
            GossipMessage::UrgentRevocation {
                producer_id,
                issuer_key_hash,
                epoch,
                ..
            } => write!(
                f,
                "UrgentRevocation(producer={}, ikh={}, epoch={})",
                producer_id,
                hex::encode(&issuer_key_hash[..8.min(issuer_key_hash.len())]),
                epoch
            ),
        }
    }
}

/// Broadcast key for foca's deduplication. A broadcast says what one node
/// holds for one scope, so a node's newer statement replaces its own older
/// one and nobody else's: a node still on an old epoch has to be heard
/// saying so, and that is the statement a fleet view exists to show. A
/// broadcast that names no node (a sender older than `origin_node`) is
/// replaced by any newer one for the scope, as it always was.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BroadcastKey {
    pub origin_node: String,
    pub producer_id: String,
    pub issuer_key_hash: Vec<u8>,
    pub epoch: u64,
    /// `GenerationAnnouncement::announced_at`; 0 when the message has none.
    pub announced_at: u64,
}

impl foca::Invalidates for BroadcastKey {
    fn invalidates(&self, other: &Self) -> bool {
        if self.producer_id != other.producer_id || self.issuer_key_hash != other.issuer_key_hash {
            return false;
        }
        let same_node = self.origin_node == other.origin_node;
        if same_node && self.announced_at > 0 && other.announced_at > 0 {
            // A node's later statement replaces its earlier one, whatever
            // the epochs: there is one current statement per node and scope.
            return self.announced_at > other.announced_at;
        }
        self.epoch > other.epoch && (other.origin_node.is_empty() || same_node)
    }
}

/// BroadcastHandler that processes GossipMessage broadcasts.
pub struct HoikeBroadcastHandler {
    tx: tokio::sync::mpsc::Sender<GossipMessage>,
    /// Inbound message authentication (FPT_ITT.1). Always present: the
    /// authentication policy is explicit (`gossip.auth_mode`), so there is no
    /// verifier-less bypass. A permissive verifier is the documented rollout
    /// stance — it still rejects signed frames from unprovisioned keys.
    verifier: crate::crypto::GossipVerifier,
    /// When a message was last admitted from each node for each scope:
    /// (origin, producer, issuer key hash). Bounded as a whole and for each
    /// node ([`SCOPES_PER_NODE`]).
    admitted: std::collections::HashMap<(String, String, Vec<u8>), std::time::Instant>,
    /// The latest dated statement admitted from each node for each scope:
    /// (origin, producer, issuer key hash) → `announced_at`.
    said: std::collections::HashMap<(String, String, Vec<u8>), u64>,
    /// Nodes a signed statement has been admitted from since this node
    /// started. Bounded by `gossip.peer_identities`: a name gets here only
    /// with a signature by the key provisioned for it.
    signs: std::collections::HashSet<String>,
}

impl HoikeBroadcastHandler {
    pub fn new(
        tx: tokio::sync::mpsc::Sender<GossipMessage>,
        verifier: crate::crypto::GossipVerifier,
    ) -> Self {
        Self {
            tx,
            verifier,
            admitted: Default::default(),
            said: Default::default(),
            signs: Default::default(),
        }
    }
}

#[derive(Debug)]
pub struct BroadcastError(String);

impl fmt::Display for BroadcastError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "broadcast error: {}", self.0)
    }
}

impl std::error::Error for BroadcastError {}

impl<T> foca::BroadcastHandler<T> for HoikeBroadcastHandler {
    type Key = BroadcastKey;
    type Error = BroadcastError;

    fn receive_item(
        &mut self,
        data: &[u8],
        _sender: Option<&T>,
    ) -> Result<Option<Self::Key>, Self::Error> {
        if data.len() > 2048 {
            return Ok(None);
        }
        // Authenticate before decoding. A dropped message returns `Ok(None)` so
        // foca neither stores nor re-broadcasts it — the forgery dies at this
        // hop. The verifier is always present; even permissive mode verifies
        // signed frames against the provisioned named identities.
        let payload: &[u8] = match self.verifier.check(data) {
            crate::crypto::VerifyOutcome::Accept(p) => p,
            crate::crypto::VerifyOutcome::Reject(reason) => {
                tracing::warn!(reason, "gossip message rejected (authentication)");
                return Ok(None);
            }
        };

        let msg: GossipMessage =
            serde_json::from_slice(payload).map_err(|e| BroadcastError(format!("decode: {e}")))?;

        if !msg.valid_bounds() {
            return Ok(None);
        }
        // Permissive mode takes unsigned statements, under any name. A node
        // that signs does not go back to not signing, so once a signed
        // statement from a node has been admitted, an unsigned one under
        // its name is somebody else's: without this, anything that reaches
        // the gossip port could speak as the signer — date a statement
        // ahead to shut out the signer's own, or say what a stale node
        // holds — for as long as any node of the fleet is still permissive.
        // (`Accept` returns the payload inside a signed frame, or the whole
        // of an unsigned one.)
        let signed = payload.len() != data.len();
        if signed {
            if self.verifier.binds_origins() && !self.signs.contains(msg.origin_node()) {
                self.signs.insert(msg.origin_node().to_string());
            }
        } else if self.signs.contains(msg.origin_node()) {
            tracing::warn!(
                origin = %msg.origin_node(),
                "unsigned gossip message under the name of a node that signs; dropped"
            );
            return Ok(None);
        }
        self.admitted
            .retain(|_, seen| seen.elapsed() < std::time::Duration::from_secs(3600));
        let who = (
            msg.origin_node().to_string(),
            msg.scope_key().0.to_string(),
            msg.scope_key().1.to_vec(),
        );
        if !self.admitted.contains_key(&who)
            && (self.admitted.len() >= 4096
                || over_node_quota(self.admitted.keys().map(|k| k.0.as_str()), &who.0))
        {
            return Ok(None);
        }
        self.admitted.insert(who.clone(), std::time::Instant::now());

        // A dated statement is admitted once. Without this every copy heard
        // would be queued for relay again, and the copies crowd out what a
        // quiet node has to say.
        let announced_at = msg.announced_at();
        if announced_at > 0 {
            let now = now_unix();
            if announced_at.saturating_add(STATEMENT_MAX_AGE_SECS) < now
                || announced_at > now.saturating_add(STATEMENT_MAX_AHEAD_SECS)
            {
                return Ok(None);
            }
            // Anything this old is refused above, so it need not be kept.
            self.said
                .retain(|_, at| at.saturating_add(STATEMENT_MAX_AGE_SECS) >= now);
            match self.said.get(&who) {
                Some(latest) if announced_at <= *latest => return Ok(None),
                None if self.said.len() >= 4096 => return Ok(None),
                _ => {}
            }
            self.said.insert(who, announced_at);
        }
        let key = BroadcastKey {
            origin_node: msg.origin_node().to_string(),
            producer_id: msg.scope_key().0.to_string(),
            issuer_key_hash: msg.scope_key().1.to_vec(),
            epoch: msg.epoch(),
            announced_at,
        };

        if let Err(e) = self.tx.try_send(msg) {
            tracing::warn!(error = %e, "gossip message channel full — announcement may be lost");
        }

        Ok(Some(key))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn handler_bounds_new_scopes_and_payloads() {
        use crate::config::AuthMode;
        use crate::crypto::GossipVerifier;
        use foca::BroadcastHandler;
        let (tx, _rx) = tokio::sync::mpsc::channel(8192);
        // Explicit permissive verifier: unsigned payloads admitted, so the
        // bounds/deduplication logic below is what is under test.
        let mut handler = HoikeBroadcastHandler::new(
            tx,
            GossipVerifier::for_identities(vec![], AuthMode::Permissive),
        );
        let mut hear = |node: &str, producer: String| {
            let msg = GossipMessage::UrgentRevocation {
                producer_id: producer,
                issuer_key_hash: vec![1; 32],
                epoch: 1,
                origin_node: node.into(),
            };
            handler
                .receive_item(&serde_json::to_vec(&msg).unwrap(), None::<&()>)
                .unwrap()
                .is_some()
        };
        // One node, however many scopes it invents, gets its share and no
        // more — and what it already has a place for is still heard.
        for n in 0..SCOPES_PER_NODE + 100 {
            assert_eq!(hear("peer", format!("p{n}")), n < SCOPES_PER_NODE, "{n}");
        }
        assert!(hear("peer", "p0".into()));
        // So another node's scope is heard after it.
        assert!(hear("signer", "real".into()));
        // The whole is bounded too (many names: permissive mode, or senders
        // that name no node).
        let mut accepted = SCOPES_PER_NODE + 1;
        for n in 0..4100 {
            accepted += usize::from(hear(&format!("node-{n}"), "p".into()));
        }
        assert_eq!(accepted, 4096);
        assert!(!hear("", "legacy".into()));
        assert!(
            handler
                .receive_item(&vec![0; 2049], None::<&()>)
                .unwrap()
                .is_none()
        );
        assert_eq!(handler.admitted.len(), 4096);
    }

    #[test]
    fn gossip_message_serialization_round_trip() {
        let msg = GossipMessage::GenerationAnnouncement {
            producer_id: "signer-a".into(),
            issuer_key_hash: vec![0xAA; 32],
            epoch: 42,
            manifest_digest: [0xBB; 32],
            bundle_url: Some("https://signer-a.example/ahu/latest.ahu".into()),
            origin_node: "edge-1".into(),
            announced_at: 0,
        };

        let json = serde_json::to_vec(&msg).unwrap();
        let decoded: GossipMessage = serde_json::from_slice(&json).unwrap();
        assert_eq!(msg, decoded);
        assert_eq!(decoded.origin_node(), "edge-1");

        let msg2 = GossipMessage::UrgentRevocation {
            producer_id: "signer-b".into(),
            issuer_key_hash: vec![0xCC; 32],
            epoch: 100,
            origin_node: "signer-b".into(),
        };
        let json2 = serde_json::to_vec(&msg2).unwrap();
        let decoded2: GossipMessage = serde_json::from_slice(&json2).unwrap();
        assert_eq!(msg2, decoded2);
    }

    // A node running the pre-`origin_node` wire format emits JSON without that
    // field. `#[serde(default)]` must let a new node decode it (empty origin)
    // rather than rejecting the message — otherwise a mixed fleet partitions
    // during a rolling upgrade.
    #[test]
    fn legacy_announcement_without_origin_node_decodes() {
        let legacy = serde_json::json!({
            "GenerationAnnouncement": {
                "producer_id": "signer-a",
                "issuer_key_hash": [1, 2, 3],
                "epoch": 7,
                "manifest_digest": vec![0u8; 32],
                "bundle_url": null
            }
        });
        let decoded: GossipMessage = serde_json::from_value(legacy).unwrap();
        assert_eq!(decoded.epoch(), 7);
        assert_eq!(decoded.origin_node(), "", "missing origin decodes to empty");
    }

    // The authentication integration point: a verifier-equipped handler must
    // admit a validly signed broadcast (onto the channel + re-broadcast) and
    // silently drop a forged one — foca sees `Ok(None)` so nothing propagates.
    #[test]
    fn handler_drops_forged_and_admits_signed() {
        use crate::config::AuthMode;
        use crate::crypto::{GossipSigner, GossipVerifier};
        use ed25519_dalek::SigningKey;
        use foca::BroadcastHandler;

        let trusted_key = SigningKey::from_bytes(&[1u8; 32]);
        let signer = GossipSigner::new(trusted_key.clone());
        let verifier = GossipVerifier::new(vec![trusted_key.verifying_key()], AuthMode::Required);

        let (tx, mut rx) = tokio::sync::mpsc::channel::<GossipMessage>(4);
        let mut handler = HoikeBroadcastHandler::new(tx, verifier);

        let msg = GossipMessage::GenerationAnnouncement {
            producer_id: "signer-a".into(),
            issuer_key_hash: vec![0xAA; 32],
            epoch: 9,
            manifest_digest: [0u8; 32],
            bundle_url: None,
            origin_node: "node-a".into(),
            announced_at: 0,
        };
        let payload = serde_json::to_vec(&msg).unwrap();

        // Valid signature → accepted (returns a broadcast key, lands on channel).
        let good = signer.frame(&payload);
        let key = handler
            .receive_item(&good, None::<&()>)
            .expect("no decode error");
        assert!(key.is_some(), "valid signed message must be accepted");
        assert_eq!(rx.try_recv().unwrap().epoch(), 9);

        // Forged by an untrusted key → dropped (Ok(None), nothing on channel).
        let attacker = GossipSigner::new(SigningKey::from_bytes(&[9u8; 32]));
        let forged = attacker.frame(&payload);
        let key = handler
            .receive_item(&forged, None::<&()>)
            .expect("drop is not a decode error");
        assert!(key.is_none(), "forged message must be dropped");
        assert!(
            rx.try_recv().is_err(),
            "nothing forwarded for forged message"
        );

        // Unsigned legacy under Required policy → dropped too.
        let key = handler
            .receive_item(&payload, None::<&()>)
            .expect("drop is not a decode error");
        assert!(
            key.is_none(),
            "unsigned message dropped under Required policy"
        );
        assert!(rx.try_recv().is_err());
    }

    // The mixed-fleet property that survives F09: a permissive node that has
    // provisioned a signing peer's key decodes that peer's signed frames and
    // the same peer's legacy unsigned frames — that is the provision →
    // permissive → sign rollout window. There is no keyless bypass anymore:
    // permissive nodes that did NOT provision the signer reject its frames.
    #[test]
    fn permissive_handler_decodes_signed_and_unsigned_from_provisioned_peer() {
        use crate::config::AuthMode;
        use crate::crypto::{GossipSigner, GossipVerifier};
        use ed25519_dalek::SigningKey;
        use foca::BroadcastHandler;

        let peer_key = SigningKey::from_bytes(&[7u8; 32]);
        let signer = GossipSigner::new(peer_key.clone());
        let verifier = GossipVerifier::for_identities(
            vec![("node-a".into(), peer_key.verifying_key())],
            AuthMode::Permissive,
        );

        let (tx, mut rx) = tokio::sync::mpsc::channel::<GossipMessage>(4);
        let mut handler = HoikeBroadcastHandler::new(tx, verifier);

        let msg = GossipMessage::GenerationAnnouncement {
            producer_id: "signer-a".into(),
            issuer_key_hash: vec![0xAA; 32],
            epoch: 11,
            manifest_digest: [0u8; 32],
            bundle_url: None,
            origin_node: "node-a".into(),
            announced_at: 0,
        };
        let payload = serde_json::to_vec(&msg).unwrap();

        // Plain unsigned payload from the peer, which has not started
        // signing yet → admitted: the rollout window.
        let key = handler
            .receive_item(&payload, None::<&()>)
            .expect("permissive node decodes unsigned too");
        assert!(key.is_some());
        assert_eq!(rx.try_recv().unwrap().epoch(), 11);

        // Signed frame from the provisioned peer → verified and admitted.
        let framed = signer.frame(&payload);
        let key = handler
            .receive_item(&framed, None::<&()>)
            .expect("permissive node must decode a provisioned peer's frame");
        assert!(key.is_some());
        assert_eq!(rx.try_recv().unwrap().epoch(), 11);

        // The peer signs now. An unsigned payload under its name is not
        // the peer: dropped, whatever it says — here, dated ahead, which
        // would otherwise shut out the peer's own later statements.
        let mut spoofed = msg.clone();
        if let GossipMessage::GenerationAnnouncement { announced_at, .. } = &mut spoofed {
            *announced_at = now_unix() + STATEMENT_MAX_AHEAD_SECS;
        }
        for unsigned in [payload.clone(), serde_json::to_vec(&spoofed).unwrap()] {
            let key = handler
                .receive_item(&unsigned, None::<&()>)
                .expect("drop is not a decode error");
            assert!(key.is_none(), "unsigned under a signing node's name");
            assert!(rx.try_recv().is_err());
        }
        // Its own dated, signed statement is still heard.
        let mut dated = msg.clone();
        if let GossipMessage::GenerationAnnouncement { announced_at, .. } = &mut dated {
            *announced_at = now_unix();
        }
        let key = handler
            .receive_item(
                &signer.frame(&serde_json::to_vec(&dated).unwrap()),
                None::<&()>,
            )
            .unwrap();
        assert!(key.is_some());
        assert_eq!(rx.try_recv().unwrap().epoch(), 11);
        // A node that has not signed is still taken unsigned.
        let mut other = msg.clone();
        if let GossipMessage::GenerationAnnouncement { origin_node, .. } = &mut other {
            *origin_node = "node-b".into();
        }
        let key = handler
            .receive_item(&serde_json::to_vec(&other).unwrap(), None::<&()>)
            .unwrap();
        assert!(key.is_some());
        assert_eq!(rx.try_recv().unwrap().epoch(), 11);

        // A signed frame from a key this node never provisioned is dropped:
        // permissive is not a no-auth bypass for signed input.
        let unprovisioned = GossipSigner::new(SigningKey::from_bytes(&[9u8; 32]));
        let forged = unprovisioned.frame(&payload);
        let key = handler
            .receive_item(&forged, None::<&()>)
            .expect("drop is not a decode error");
        assert!(key.is_none());
        assert!(rx.try_recv().is_err());
    }

    #[test]
    fn broadcast_key_invalidation() {
        let old = BroadcastKey {
            announced_at: 0,
            origin_node: "signer".into(),
            producer_id: "prod-1".into(),
            issuer_key_hash: vec![0x01; 32],
            epoch: 5,
        };
        let new = BroadcastKey {
            announced_at: 0,
            origin_node: "signer".into(),
            producer_id: "prod-1".into(),
            issuer_key_hash: vec![0x01; 32],
            epoch: 10,
        };
        let other_producer = BroadcastKey {
            announced_at: 0,
            origin_node: "signer".into(),
            producer_id: "prod-2".into(),
            issuer_key_hash: vec![0x01; 32],
            epoch: 10,
        };

        use foca::Invalidates;
        assert!(new.invalidates(&old));
        assert!(!old.invalidates(&new));
        assert!(!new.invalidates(&other_producer));
        assert!(!old.invalidates(&old)); // same epoch doesn't invalidate

        // What an edge still on epoch 5 says is not cancelled by what the
        // signer says about epoch 10; a sender that names no node is.
        let stale_edge = BroadcastKey {
            origin_node: "edge-2".into(),
            ..old.clone()
        };
        let unnamed = BroadcastKey {
            origin_node: String::new(),
            ..old.clone()
        };
        assert!(!new.invalidates(&stale_edge));
        assert!(new.invalidates(&unnamed));

        // Dated statements: a node's later one replaces its earlier one at
        // the same epoch, and never another node's.
        let said = |node: &str, at: u64| BroadcastKey {
            origin_node: node.into(),
            announced_at: at,
            ..old.clone()
        };
        assert!(said("edge-2", 200).invalidates(&said("edge-2", 100)));
        assert!(!said("edge-2", 100).invalidates(&said("edge-2", 200)));
        assert!(!said("edge-2", 200).invalidates(&said("edge-1", 100)));
    }

    #[test]
    fn a_dated_statement_is_admitted_once() {
        use crate::config::AuthMode;
        use crate::crypto::GossipVerifier;
        use foca::BroadcastHandler;
        let (tx, mut rx) = tokio::sync::mpsc::channel(64);
        let mut handler = HoikeBroadcastHandler::new(
            tx,
            GossipVerifier::for_identities(vec![], AuthMode::Permissive),
        );
        let now = now_unix();
        let mut hear = |node: &str, epoch: u64, at: u64| {
            let msg = GossipMessage::GenerationAnnouncement {
                producer_id: "signer".into(),
                issuer_key_hash: vec![7; 32],
                epoch,
                manifest_digest: [0; 32],
                bundle_url: None,
                origin_node: node.into(),
                announced_at: at,
            };
            handler
                .receive_item(&serde_json::to_vec(&msg).unwrap(), None::<&()>)
                .unwrap()
                .is_some()
        };
        assert!(hear("edge-2", 5, now - 10));
        assert!(!hear("edge-2", 5, now - 10), "an echo is not relayed again");
        assert!(!hear("edge-2", 5, now - 20), "nor is an earlier statement");
        assert!(hear("edge-2", 5, now - 5), "the next one is");
        assert!(
            hear("edge-1", 5, now - 10),
            "another node is its own matter"
        );
        assert!(
            !hear("edge-3", 5, now - STATEMENT_MAX_AGE_SECS - 5),
            "too old"
        );
        assert!(
            !hear("edge-3", 5, now + STATEMENT_MAX_AHEAD_SECS + 60),
            "too far ahead"
        );
        // Undated, from an older sender: every copy is admitted, as before.
        assert!(hear("old-node", 5, 0));
        assert!(hear("old-node", 5, 0));
        let mut delivered = 0;
        while rx.try_recv().is_ok() {
            delivered += 1;
        }
        assert_eq!(delivered, 5, "only what was admitted reaches the node");

        // An older sender's JSON has no such field, and ours omits a zero.
        let undated = GossipMessage::GenerationAnnouncement {
            producer_id: "signer".into(),
            issuer_key_hash: vec![7; 32],
            epoch: 1,
            manifest_digest: [0; 32],
            bundle_url: None,
            origin_node: "old-node".into(),
            announced_at: 0,
        };
        let json = serde_json::to_string(&undated).unwrap();
        assert!(!json.contains("announced_at"), "{json}");
        assert_eq!(
            serde_json::from_str::<GossipMessage>(&json).unwrap(),
            undated
        );
    }
}
