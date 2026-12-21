//! The fleet as one node sees it: how far behind each other node is, and
//! when it was last heard.
//!
//! Every node with gossip on announces the generations it holds, on an
//! interval (`gossip.reannounce_secs`). A node that receives those keeps the
//! latest per (node, scope). This module turns that table into one line per
//! node, for the metrics scrape and for `/api/admin/gossip`, so that one
//! node — a signer, usually — can say which edges are behind or silent.

use std::collections::HashMap;

use hoike_gossip::node::GenRecord;

/// One other node, from the announcements this node has received.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize)]
pub struct NodeFreshness {
    pub node: String,
    /// The most epochs this node is behind the newest announced by anyone,
    /// over the scopes it announces. 0: it holds the newest of each.
    pub epochs_behind: u64,
    /// When an announcement from this node was last received (unix seconds).
    pub last_seen_unix: u64,
}

/// One line per announcing node, ordered by name. Announcements that name no
/// node (senders older than the `origin_node` field) are left out.
pub fn node_freshness(generations: &[GenRecord]) -> Vec<NodeFreshness> {
    let mut newest: HashMap<(&str, &str), u64> = HashMap::new();
    for g in generations {
        let epoch = newest
            .entry((g.producer_id.as_str(), g.issuer_key_hash.as_str()))
            .or_insert(0);
        *epoch = (*epoch).max(g.epoch);
    }
    let mut nodes: HashMap<&str, NodeFreshness> = HashMap::new();
    for g in generations.iter().filter(|g| !g.origin_node.is_empty()) {
        let behind =
            newest[&(g.producer_id.as_str(), g.issuer_key_hash.as_str())].saturating_sub(g.epoch);
        let node = nodes
            .entry(g.origin_node.as_str())
            .or_insert_with(|| NodeFreshness {
                node: g.origin_node.clone(),
                epochs_behind: 0,
                last_seen_unix: 0,
            });
        node.epochs_behind = node.epochs_behind.max(behind);
        node.last_seen_unix = node.last_seen_unix.max(g.last_seen_unix);
    }
    let mut out: Vec<NodeFreshness> = nodes.into_values().collect();
    out.sort_by(|a, b| a.node.cmp(&b.node));
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn heard(node: &str, scope: &str, epoch: u64, at: u64) -> GenRecord {
        GenRecord {
            origin_node: node.into(),
            producer_id: "signer".into(),
            issuer_key_hash: scope.into(),
            epoch,
            manifest_digest: String::new(),
            bundle_url: None,
            last_seen_unix: at,
        }
    }

    #[test]
    fn a_node_is_as_far_behind_as_its_worst_scope() {
        let table = [
            heard("signer", "aa", 9, 100),
            heard("signer", "bb", 4, 100),
            heard("edge-1", "aa", 9, 90),
            heard("edge-1", "bb", 4, 95),
            heard("edge-2", "aa", 7, 50),
            heard("edge-2", "bb", 4, 40),
            // Predates `origin_node`: counts toward the newest, names no node.
            heard("", "aa", 9, 100),
        ];
        assert_eq!(
            node_freshness(&table),
            [
                NodeFreshness {
                    node: "edge-1".into(),
                    epochs_behind: 0,
                    last_seen_unix: 95
                },
                NodeFreshness {
                    node: "edge-2".into(),
                    epochs_behind: 2,
                    last_seen_unix: 50
                },
                NodeFreshness {
                    node: "signer".into(),
                    epochs_behind: 0,
                    last_seen_unix: 100
                },
            ]
        );
        assert!(node_freshness(&[]).is_empty());
    }
}
