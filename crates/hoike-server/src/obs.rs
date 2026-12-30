//! Observability facade: Prometheus metrics + structured audit log.
//!
//! Every recording function here is a thin wrapper that compiles to a no-op
//! unless the `metrics` feature is enabled. This keeps instrumentation call
//! sites in the OCSP hot path free of `#[cfg]` noise and imposes zero cost on
//! the default build. The audit log (`audit!`) is always active — it is a
//! `tracing` event on the dedicated `audit` target, which existing subscribers
//! can route to their own sink.
//!
//! Design reference: `hoike-design.md` §9 (metric surface).

use hoike_core::router::ScopeDetail;

/// Emit a structured audit event on the `audit` tracing target.
///
/// Audit events are operational-security records — bundle loads, epoch
/// transitions, request rejections, and signer generations — kept distinct
/// from ordinary diagnostic logging so operators can route them to a separate,
/// longer-retention sink.
#[macro_export]
macro_rules! audit {
    ($($arg:tt)*) => {
        ::tracing::info!(target: "audit", $($arg)*);
    };
}
// Re-export so `crate::obs::audit!` (internal) and `hoike_server::obs::audit!`
// (from the CLI crate) both resolve to the crate-root macro that `#[macro_export]`
// creates.
pub use crate::audit;

/// Classify a bundle load/reload error into a stable `reason` label for the
/// `hoike_bundle_load_failures_total` counter. Anti-rollback and continuity
/// violations are the operationally interesting cases; everything else collapses
/// to coarse buckets. Always available (no metrics dep) so call sites can
/// classify even in the default build.
pub fn load_failure_reason(err: &hoike_core::CoreError) -> &'static str {
    use hoike_core::CoreError::*;
    match err {
        EpochRollback { .. } | EpochJumpTooLarge { .. } => "rollback",
        ForkDetected { .. } => "fork",
        Bundle(_) => "bundle",
        StateStore(_) | StateLock(_) => "state",
        Io(_) => "io",
        _ => "other",
    }
}

// ---------------------------------------------------------------------------
// Feature-on implementation
// ---------------------------------------------------------------------------
#[cfg(feature = "metrics")]
mod imp {
    use super::ScopeDetail;
    use metrics_exporter_prometheus::{PrometheusBuilder, PrometheusHandle};
    use std::sync::OnceLock;

    static HANDLE: OnceLock<PrometheusHandle> = OnceLock::new();

    /// Install the global Prometheus recorder. Idempotent: a second call while a
    /// recorder is already installed returns `false` and changes nothing.
    ///
    /// The recorder is built without an idle timeout: a series, once
    /// registered, is never dropped. The per-thread handles in `kept`
    /// depend on that.
    pub fn install() -> bool {
        if HANDLE.get().is_some() {
            return false;
        }
        match PrometheusBuilder::new().install_recorder() {
            Ok(handle) => {
                describe();
                HANDLE.set(handle).is_ok()
            }
            Err(e) => {
                tracing::warn!(error = %e, "failed to install Prometheus recorder");
                false
            }
        }
    }

    /// Render the current metric registry in Prometheus text exposition format.
    /// Returns `None` if the recorder was never installed.
    pub fn render() -> Option<String> {
        HANDLE.get().map(|h| h.render())
    }

    fn describe() {
        use metrics::{describe_counter, describe_gauge, describe_histogram};
        describe_counter!(
            "hoike_requests_total",
            "OCSP requests processed, by CA, HTTP method, and response status"
        );
        describe_counter!(
            "hoike_requests_multi_certid_total",
            "OCSP requests carrying more than one CertID, by CA (of the first \
             CertID) and handling (first|reject)"
        );
        describe_histogram!(
            "hoike_request_duration_seconds",
            "OCSP request processing latency in seconds, by CA"
        );
        describe_counter!(
            "hoike_certid_hash_alg_total",
            "CertID hashAlgorithm OIDs seen in requests, by CA"
        );
        describe_counter!(
            "hoike_nonce_requests_total",
            "Nonce handling outcomes, by CA, policy, and outcome \
             (ignored|live|forwarded|rejected|shed)"
        );
        describe_counter!(
            "hoike_serials_query_total",
            "Serials query API requests, by CA and kind (enumerate|point|changes)"
        );
        describe_counter!(
            "hoike_completeness_downgrades_total",
            "Generations downgraded from authoritative-complete to partial by \
             the reconciliation bound, by CA"
        );
        describe_gauge!("hoike_bundle_epoch", "Current epoch per CA scope");
        describe_gauge!("hoike_bundle_entries", "Entry count per CA scope");
        describe_gauge!(
            "hoike_fleet_node_epochs_behind",
            "Epochs another node is behind the newest generation announced, from its own announcements"
        );
        describe_gauge!(
            "hoike_fleet_node_last_heard_seconds",
            "Seconds since another node last announced what it holds"
        );
        describe_gauge!(
            "hoike_bundle_newest_revocation_timestamp_seconds",
            "Latest revocation time in the generation being served (unix seconds)"
        );
        describe_gauge!(
            "hoike_revocation_propagation_seconds",
            "Seconds from the latest revocation time in a generation to this node starting to serve it, for the last generation that brought a later revocation"
        );
        describe_gauge!(
            "hoike_bundle_age_seconds",
            "Seconds since the serving bundle was produced, per CA scope"
        );
        describe_gauge!(
            "hoike_bundle_next_update_seconds",
            "Seconds until the serving bundle's nextUpdate, per CA scope"
        );
        describe_counter!(
            "hoike_bundle_load_failures_total",
            "Bundle load/reload failures, by CA and reason"
        );
        describe_counter!(
            "hoike_bundle_chain_skipped_total",
            "Chained generations admitted without a check of their predecessor, \
             being more than one epoch ahead of the generation held, by producer"
        );
        describe_counter!(
            "hoike_bundle_pull_total",
            "Attempts to fetch and install a generation another node announced, by CA \
             and result (installed|rejected|error|refused_url|too_large|fork)"
        );
        describe_counter!(
            "hoike_bundle_pull_bytes_total",
            "Bytes of bundle downloaded from peers, by CA"
        );
        describe_histogram!(
            "hoike_bundle_pull_duration_seconds",
            "Time from starting a bundle fetch to its installation or refusal, by CA"
        );
        describe_counter!(
            "hoike_bundle_publish_total",
            "Requests to the bundle retrieval route, by result \
             (ok|partial|not_modified|not_found|busy|bad_range)"
        );
        describe_histogram!(
            "hoike_signer_generation_duration_seconds",
            "Signer bundle-generation latency in seconds, by CA"
        );
        describe_counter!(
            "hoike_signer_generation_failures_total",
            "Signing passes that failed, by trigger \
             (startup|scheduled|urgent|on_demand|on_demand_all)"
        );
        // Export every trigger at zero from the start. A counter that first
        // appears at 1 is not an increase to Prometheus, so without this the
        // first failure of each kind would raise no alert.
        for trigger in SIGNER_FAILURE_TRIGGERS {
            metrics::counter!(
                "hoike_signer_generation_failures_total",
                "trigger" => trigger,
            )
            .increment(0);
        }
        describe_counter!(
            "hoike_signer_foreign_generation_total",
            "Generations announced by another node for a CA this node signs, \
             ahead of or forked from this node's own, by CA"
        );
        describe_gauge!(
            "hoike_signer_lease_held",
            "1 while this node holds the signer lease and can rely on it, else 0 \
             (nodes with [signer.lease] only)"
        );
        describe_counter!(
            "hoike_signer_lease_renew_failures_total",
            "Rounds in which the lease store could not be reached"
        );
        describe_counter!(
            "hoike_signer_lease_unpublished_epochs_total",
            "Epochs this node was issued under the lease and did not publish \
             (a pass that failed or was discarded); each is a gap in the numbering"
        );
        describe_gauge!(
            "hoike_signer_state",
            "1 for the state this signer is in (active|standby|stalled|no_lease), 0 for the others"
        );
        describe_counter!(
            "hoike_crl_fetch_total",
            "Fetch attempts for a CRL source configured by URL, by CA and result \
             (fetched|not_modified|error|rejected|replayed)"
        );
        describe_gauge!(
            "hoike_crl_fetch_age_seconds",
            "Seconds since the CRL host last answered with the CRL or 304, by CA"
        );
        describe_gauge!(
            "hoike_crl_next_update_seconds",
            "Seconds until the cached CRL's nextUpdate (negative once past), by CA"
        );
        describe_gauge!(
            "hoike_gossip_members",
            "Known gossip fleet members by SWIM state (alive/suspect/down)"
        );
    }

    /// The handles of the series every request touches, as each thread has
    /// resolved them.
    ///
    /// `counter!` with a label that is not a literal builds the series' key
    /// and looks it up in the recorder on every call: several allocations
    /// and a shared lock, three times a request. A handle resolved once is
    /// an atomic add. Each thread keeps its own, so finding one shares
    /// nothing between cores.
    ///
    /// A handle is kept for the life of its thread. That is sound only while
    /// the recorder never drops a series ([`install`] sets no idle timeout):
    /// a handle to a dropped series would go on counting where no scrape
    /// reads. Nothing is kept before the recorder is installed, when a
    /// handle would lead nowhere.
    mod kept {
        use std::cell::RefCell;
        use std::collections::HashMap;

        /// The most CA labels a thread keeps handles for. Labels come from
        /// the configuration, plus `unknown`; past this many a series is
        /// still counted, through the recorder.
        const CA_LABELS: usize = 1024;

        /// One CA's series. The keys of the lists are literals of this
        /// program, so a list is as long as the program has literals for it.
        #[derive(Default)]
        pub(super) struct CaSeries {
            pub(super) duration: Option<metrics::Histogram>,
            /// By method and status.
            pub(super) requests: Vec<((&'static str, &'static str), metrics::Counter)>,
            /// By digest name.
            pub(super) certid_algs: Vec<(&'static str, metrics::Counter)>,
        }

        thread_local! {
            static BY_CA: RefCell<HashMap<Box<str>, CaSeries>> = RefCell::new(HashMap::new());
        }

        /// Run `with` on what this thread keeps for `ca`. `None`, with
        /// `with` not run, when nothing can be kept for it: the caller
        /// counts through the recorder.
        pub(super) fn for_ca<R>(ca: &str, with: impl FnOnce(&mut CaSeries) -> R) -> Option<R> {
            // Not before the recorder is installed.
            super::HANDLE.get()?;
            BY_CA
                .try_with(|by_ca| {
                    let mut by_ca = by_ca.try_borrow_mut().ok()?;
                    if !by_ca.contains_key(ca) {
                        if by_ca.len() >= CA_LABELS {
                            return None;
                        }
                        by_ca.insert(ca.into(), CaSeries::default());
                    }
                    by_ca.get_mut(ca).map(with)
                })
                .ok()
                .flatten()
        }

        /// The handle a list holds for `key`, resolved and added if new.
        pub(super) fn handle<K: PartialEq, H>(
            list: &mut Vec<(K, H)>,
            key: K,
            resolve: impl FnOnce() -> H,
        ) -> &H {
            let at = match list.iter().position(|(held, _)| *held == key) {
                Some(at) => at,
                None => {
                    list.push((key, resolve()));
                    list.len() - 1
                }
            };
            &list[at].1
        }
    }

    pub fn record_request(ca: &str, method: &'static str, status: &'static str) {
        let resolve = || {
            metrics::counter!(
                "hoike_requests_total",
                "ca" => ca.to_string(),
                "method" => method,
                "status" => status,
            )
        };
        let counted = kept::for_ca(ca, |series| {
            kept::handle(&mut series.requests, (method, status), resolve).increment(1)
        });
        if counted.is_none() {
            resolve().increment(1);
        }
    }

    pub fn record_lease_renew_failure() {
        metrics::counter!("hoike_signer_lease_renew_failures_total").increment(1);
    }

    /// Export whether this node holds the signer lease. Called on each
    /// scrape, for a node with `[signer.lease]`.
    pub fn update_signer_lease(held: bool, unpublished_epochs: u64) {
        metrics::gauge!("hoike_signer_lease_held").set(if held { 1.0 } else { 0.0 });
        metrics::counter!("hoike_signer_lease_renew_failures_total").increment(0);
        metrics::counter!("hoike_signer_lease_unpublished_epochs_total")
            .absolute(unpublished_epochs);
    }

    pub fn record_foreign_signer(ca: &str) {
        metrics::counter!("hoike_signer_foreign_generation_total", "ca" => ca.to_string())
            .increment(1);
    }

    /// Export the signer's state, and the foreign-signer counter at zero for
    /// every CA this node signs so a first sighting is an increase. Called on
    /// each scrape.
    pub fn update_signer_state(state: &'static str, signed_cas: &[String]) {
        for name in ["active", "standby", "stalled", "no_lease"] {
            metrics::gauge!("hoike_signer_state", "state" => name).set(if name == state {
                1.0
            } else {
                0.0
            });
        }
        for ca in signed_cas {
            metrics::counter!("hoike_signer_foreign_generation_total", "ca" => ca.clone())
                .increment(0);
        }
    }

    pub fn record_multi_certid(ca: &str, handling: &'static str) {
        metrics::counter!(
            "hoike_requests_multi_certid_total",
            "ca" => ca.to_string(),
            "handling" => handling,
        )
        .increment(1);
    }

    pub fn record_request_duration(ca: &str, seconds: f64) {
        let resolve =
            || metrics::histogram!("hoike_request_duration_seconds", "ca" => ca.to_string());
        let timed = kept::for_ca(ca, |series| {
            series.duration.get_or_insert_with(resolve).record(seconds)
        });
        if timed.is_none() {
            resolve().record(seconds);
        }
    }

    /// The `alg` label of a CertID digest that has no name here.
    const UNNAMED_DIGEST: &str = "other";

    /// Count a request's CertID digest, given as a dotted-decimal OID.
    ///
    /// The OID is whatever the request said, and requests that are answered
    /// `unauthorized` are counted too. So the label is the OID for the
    /// digests a CertID is expected to use and `other` for the rest: what a
    /// client sends cannot add a series.
    pub fn record_certid_alg(ca: &str, alg: &str) {
        let alg = hoike_core::certid::digest_name(alg).unwrap_or(UNNAMED_DIGEST);
        let resolve = || {
            metrics::counter!(
                "hoike_certid_hash_alg_total",
                "ca" => ca.to_string(),
                "alg" => alg,
            )
        };
        let counted = kept::for_ca(ca, |series| {
            kept::handle(&mut series.certid_algs, alg, resolve).increment(1)
        });
        if counted.is_none() {
            resolve().increment(1);
        }
    }

    pub fn record_nonce(ca: &str, policy: &str, outcome: &'static str) {
        metrics::counter!(
            "hoike_nonce_requests_total",
            "ca" => ca.to_string(),
            "policy" => policy.to_string(),
            "outcome" => outcome,
        )
        .increment(1);
    }

    pub fn record_routing_collision(ca: &str, scopes: usize) {
        metrics::counter!(
            "hoike_routing_collisions_total",
            "ca" => ca.to_string(),
        )
        .increment(1);
        // The widest collision seen, so an operator can tell a two-scope
        // re-key overlap from something badly wrong.
        metrics::gauge!(
            "hoike_routing_collision_scopes",
            "ca" => ca.to_string(),
        )
        .set(scopes as f64);
    }

    pub fn record_serials_query(ca: &str, kind: &'static str) {
        metrics::counter!(
            "hoike_serials_query_total",
            "ca" => ca.to_string(),
            "kind" => kind,
        )
        .increment(1);
    }

    pub fn record_completeness_downgrade(ca: &str) {
        metrics::counter!(
            "hoike_completeness_downgrades_total",
            "ca" => ca.to_string(),
        )
        .increment(1);
    }

    pub fn record_bundle_pull(ca: &str, result: &'static str, bytes: u64, seconds: f64) {
        metrics::counter!("hoike_bundle_pull_total", "ca" => ca.to_string(), "result" => result)
            .increment(1);
        if bytes > 0 {
            metrics::counter!("hoike_bundle_pull_bytes_total", "ca" => ca.to_string())
                .increment(bytes);
        }
        if seconds > 0.0 {
            metrics::histogram!("hoike_bundle_pull_duration_seconds", "ca" => ca.to_string())
                .record(seconds);
        }
    }

    pub fn record_bundle_publish(result: &'static str) {
        metrics::counter!("hoike_bundle_publish_total", "result" => result).increment(1);
    }

    /// A delta this node was offered, by file or over the network.
    /// `result`: `applied`, `already_held`, `other_base`, `no_base` or
    /// `rejected`.
    pub fn record_bundle_delta(ca: &str, result: &'static str) {
        metrics::counter!("hoike_bundle_delta_total", "ca" => ca.to_string(), "result" => result)
            .increment(1);
    }

    pub fn record_bundle_load_failure(ca: &str, reason: &'static str) {
        metrics::counter!(
            "hoike_bundle_load_failures_total",
            "ca" => ca.to_string(),
            "reason" => reason,
        )
        .increment(1);
    }

    pub fn record_signer_generation(ca: &str, seconds: f64) {
        metrics::histogram!("hoike_signer_generation_duration_seconds", "ca" => ca.to_string())
            .record(seconds);
    }

    /// What a scheduled or on-demand pass did per certificate: `signed` it,
    /// or `kept` the response of the generation before (`incremental_signing`).
    pub fn record_signer_certificates(ca: &str, signed: usize, kept: usize) {
        for (how, count) in [("signed", signed), ("kept", kept)] {
            metrics::counter!(
                "hoike_signer_certificates_total",
                "ca" => ca.to_string(),
                "how" => how,
            )
            .increment(count as u64);
        }
    }

    /// Every value `record_signer_generation_failure` is called with.
    const SIGNER_FAILURE_TRIGGERS: [&str; 5] = [
        "startup",
        "scheduled",
        "urgent",
        "on_demand",
        "on_demand_all",
    ];

    /// A signing pass failed. `trigger` is the same fixed value the
    /// `signer_generation_failed` audit event carries. A combined node keeps
    /// serving its last generation through such a failure, so this counter —
    /// not a dead process — is how the failure is seen.
    pub fn record_signer_generation_failure(trigger: &'static str) {
        metrics::counter!(
            "hoike_signer_generation_failures_total",
            "trigger" => trigger,
        )
        .increment(1);
    }

    /// Set the fleet-membership gauge from a scrape-time census of SWIM states.
    /// Values are absolute counts per state; a state with zero members is still
    /// emitted so the series never silently disappears from a scrape.
    pub fn record_gossip_members(alive: u64, suspect: u64, down: u64) {
        metrics::gauge!("hoike_gossip_members", "state" => "alive").set(alive as f64);
        metrics::gauge!("hoike_gossip_members", "state" => "suspect").set(suspect as f64);
        metrics::gauge!("hoike_gossip_members", "state" => "down").set(down as f64);
    }

    /// Per other node: how many epochs behind it is and how long since it
    /// was heard. Called on each scrape. A node that drops out of the table
    /// (silent for an hour) keeps its series: the last-heard age goes on
    /// growing from when it was last seen, which is the point.
    /// The audit file's counters, when `[audit]` names one. Called on each
    /// scrape; both series exist from the first scrape, at zero.
    pub fn update_audit_log() {
        if !crate::audit_log::is_open() {
            return;
        }
        let counts = crate::audit_log::counts();
        metrics::counter!("hoike_audit_log_records_total").absolute(counts.records);
        metrics::counter!("hoike_audit_log_write_failures_total").absolute(counts.failures);
        metrics::counter!("hoike_audit_log_checkpoints_total").absolute(counts.checkpoints);
        metrics::counter!("hoike_audit_log_journal_failures_total")
            .absolute(counts.journal_failures);
    }

    pub fn update_fleet(nodes: &[crate::fleet::NodeFreshness], now: u64) {
        static LAST_SEEN: std::sync::Mutex<Option<std::collections::HashMap<String, u64>>> =
            std::sync::Mutex::new(None);
        let Ok(mut guard) = LAST_SEEN.lock() else {
            return;
        };
        let last_seen = guard.get_or_insert_with(Default::default);
        for n in nodes {
            // A node name is a label value, and a series is never taken
            // back. In `required` mode a name needs a signature by its
            // provisioned key; in `permissive` mode anything that reaches
            // the gossip port can invent names, and the table they come
            // from forgets a name after an hour and takes another. So both
            // series are limited to the first 4096 names this process sees.
            if last_seen.len() >= 4096 && !last_seen.contains_key(&n.node) {
                continue;
            }
            metrics::gauge!("hoike_fleet_node_epochs_behind", "node" => n.node.clone())
                .set(n.epochs_behind as f64);
            last_seen.insert(n.node.clone(), n.last_seen_unix);
        }
        for (node, at) in last_seen.iter() {
            metrics::gauge!("hoike_fleet_node_last_heard_seconds", "node" => node.clone())
                .set(now.saturating_sub(*at) as f64);
        }
    }

    /// Refresh the CRL-by-URL series from the fetchers' own status. Called on
    /// each scrape. Every result is exported, at zero until it happens, so a
    /// first failure is an increase Prometheus can see.
    pub fn update_crl_fetch(
        statuses: &[(String, hoike_sign::crl_fetch::CrlFetchStatus)],
        now: u64,
    ) {
        for (ca, status) in statuses {
            for (result, count) in &status.counts {
                metrics::counter!(
                    "hoike_crl_fetch_total",
                    "ca" => ca.clone(),
                    "result" => *result,
                )
                .absolute(*count);
            }
            if let Some(at) = status.last_success {
                metrics::gauge!("hoike_crl_fetch_age_seconds", "ca" => ca.clone())
                    .set(now.saturating_sub(at) as f64);
            }
            if let Some(next_update) = status.cached_next_update {
                metrics::gauge!("hoike_crl_next_update_seconds", "ca" => ca.clone())
                    .set(next_update as f64 - now as f64);
            }
        }
    }

    /// Refresh the bundle freshness gauges from the currently loaded scopes.
    /// Called on each `/metrics` scrape (collect-on-scrape), so the age and
    /// next-update figures are computed against the scrape-time clock.
    pub fn update_bundle_gauges(scopes: &[ScopeDetail], now: u64) {
        // Counted where the generation is admitted (hoike-core, on every
        // path: import, pull, push, poll, startup) and carried over here; at
        // zero for every producer served, so a first skip is an increase.
        let skips = hoike_core::chain_skips();
        for producer in scopes
            .iter()
            .map(|s| &s.producer_id)
            .chain(skips.keys())
            .collect::<std::collections::BTreeSet<_>>()
        {
            metrics::counter!("hoike_bundle_chain_skipped_total", "producer" => producer.clone())
                .absolute(skips.get(producer).copied().unwrap_or(0));
        }
        for s in scopes {
            let labels = [
                ("ca", s.ca_label.clone()),
                ("producer", s.producer_id.clone()),
            ];
            metrics::gauge!("hoike_bundle_epoch", &labels).set(s.epoch as f64);
            metrics::gauge!("hoike_bundle_entries", &labels).set(s.entry_count as f64);
            let age = now.saturating_sub(s.window.produced_at);
            metrics::gauge!("hoike_bundle_age_seconds", &labels).set(age as f64);
            let ttl = s.window.next_update_min.saturating_sub(now);
            metrics::gauge!("hoike_bundle_next_update_seconds", &labels).set(ttl as f64);
            if let Some(newest) = s.newest_revocation {
                metrics::gauge!("hoike_bundle_newest_revocation_timestamp_seconds", &labels)
                    .set(newest as f64);
            }
            if let Some(lag) = s.revocation_lag_secs {
                metrics::gauge!("hoike_revocation_propagation_seconds", &labels).set(lag as f64);
            }
        }
    }
}

// ---------------------------------------------------------------------------
// Feature-off implementation (all no-ops)
// ---------------------------------------------------------------------------
#[cfg(not(feature = "metrics"))]
mod imp {
    use super::ScopeDetail;

    pub fn install() -> bool {
        false
    }
    pub fn render() -> Option<String> {
        None
    }
    #[inline]
    pub fn record_request(_ca: &str, _method: &'static str, _status: &'static str) {}
    #[inline]
    pub fn record_multi_certid(_ca: &str, _handling: &'static str) {}
    #[inline]
    pub fn record_lease_renew_failure() {}
    #[inline]
    pub fn update_signer_lease(_held: bool, _unpublished_epochs: u64) {}
    #[inline]
    pub fn record_foreign_signer(_ca: &str) {}
    #[inline]
    pub fn update_signer_state(_state: &'static str, _signed_cas: &[String]) {}

    pub fn record_request_duration(_ca: &str, _seconds: f64) {}
    #[inline]
    pub fn record_certid_alg(_ca: &str, _alg: &str) {}
    #[inline]
    pub fn record_nonce(_ca: &str, _policy: &str, _outcome: &'static str) {}
    #[inline]
    pub fn record_routing_collision(_ca: &str, _scopes: usize) {}
    #[inline]
    pub fn record_serials_query(_ca: &str, _kind: &'static str) {}
    #[inline]
    pub fn record_completeness_downgrade(_ca: &str) {}
    #[inline]
    pub fn record_bundle_load_failure(_ca: &str, _reason: &'static str) {}
    #[inline]
    pub fn record_bundle_pull(_ca: &str, _result: &'static str, _bytes: u64, _seconds: f64) {}
    #[inline]
    pub fn record_bundle_publish(_result: &'static str) {}
    #[inline]
    pub fn record_bundle_delta(_ca: &str, _result: &'static str) {}
    #[inline]
    pub fn record_signer_generation(_ca: &str, _seconds: f64) {}

    pub fn record_signer_certificates(_ca: &str, _signed: usize, _kept: usize) {}

    pub fn record_signer_generation_failure(_trigger: &'static str) {}
    #[inline]
    pub fn record_gossip_members(_alive: u64, _suspect: u64, _down: u64) {}
    #[inline]
    pub fn update_bundle_gauges(_scopes: &[ScopeDetail], _now: u64) {}
    #[inline]
    pub fn update_fleet(_nodes: &[crate::fleet::NodeFreshness], _now: u64) {}
    #[inline]
    pub fn update_audit_log() {}

    pub fn update_crl_fetch(
        _statuses: &[(String, hoike_sign::crl_fetch::CrlFetchStatus)],
        _now: u64,
    ) {
    }
}

pub use imp::*;

#[cfg(test)]
mod tests {
    use super::*;
    use hoike_core::CoreError;

    #[test]
    fn load_failure_reason_classifies_each_variant() {
        // Anti-rollback / continuity — the operationally interesting cases.
        assert_eq!(
            load_failure_reason(&CoreError::EpochRollback {
                scope: "test".into(),
                epoch: 1,
                high_water: 2,
            }),
            "rollback"
        );
        assert_eq!(
            load_failure_reason(&CoreError::EpochJumpTooLarge {
                scope: "test".into(),
                epoch: 100,
                high_water: 1,
                jump: 99,
                max_jump: 24,
            }),
            "rollback"
        );
        assert_eq!(
            load_failure_reason(&CoreError::ForkDetected {
                scope: "test".into(),
            }),
            "fork"
        );
        // Coarse buckets.
        assert_eq!(
            load_failure_reason(&CoreError::Bundle(ahu::AhuError::BadMagic {
                found: *b"XXXX",
            })),
            "bundle"
        );
        assert_eq!(
            load_failure_reason(&CoreError::StateStore("sled boom".into())),
            "state"
        );
        assert_eq!(
            load_failure_reason(&CoreError::Io(std::io::Error::other("disk gone"))),
            "io"
        );
        // Everything else collapses to "other".
        assert_eq!(load_failure_reason(&CoreError::NoMatchingScope), "other");
        assert_eq!(
            load_failure_reason(&CoreError::Config("bad toml".into())),
            "other"
        );
    }

    // The recorder is a process-global singleton (`install_recorder`), so this
    // single test drives the whole feature-on surface: install once, record one
    // sample of every series, then assert the rendered exposition names them.
    #[cfg(feature = "metrics")]
    #[test]
    fn metrics_registry_snapshot_contains_all_series() {
        assert!(install(), "recorder should install on first call");
        assert!(!install(), "second install is a no-op");

        record_request("ca-a", "get", "good");
        record_request_duration("ca-a", 0.001);
        record_certid_alg("ca-a", "2.16.840.1.101.3.4.2.1");
        record_nonce("ca-a", "ignore", "ignored");
        record_serials_query("ca-a", "enumerate");
        record_bundle_load_failure("ca-a", "rollback");
        record_signer_generation("ca-a", 0.05);
        record_signer_generation_failure("startup");
        record_completeness_downgrade("ca-a");

        let scopes = [ScopeDetail {
            ca_label: "ca-a".into(),
            producer_id: "hoike-combined".into(),
            bundle_id: "01939f6e-b000-7000-8000-00000000000a".into(),
            epoch: 3,
            completeness: "authoritative-complete".into(),
            configured_completeness: "authoritative-complete".into(),
            entry_count: 7,
            window: ahu::Window {
                produced_at: 1000,
                this_update_min: 1000,
                next_update_min: 5000,
                next_update_max: 5000,
            },
            newest_revocation: Some(900),
            revocation_lag_secs: Some(42),
        }];
        update_bundle_gauges(&scopes, 2000);
        update_fleet(
            &[crate::fleet::NodeFreshness {
                node: "edge-2".into(),
                epochs_behind: 2,
                last_seen_unix: 1900,
            }],
            2000,
        );
        let rendered = render().expect("recorder installed");
        assert!(rendered.contains("hoike_fleet_node_epochs_behind{node=\"edge-2\"} 2"));
        assert!(rendered.contains("hoike_fleet_node_last_heard_seconds{node=\"edge-2\"} 100"));
        assert!(rendered.contains("hoike_revocation_propagation_seconds"));
        assert!(rendered.contains("hoike_bundle_newest_revocation_timestamp_seconds"));

        let body = render().expect("recorder installed, render must succeed");
        for series in [
            "hoike_requests_total",
            "hoike_request_duration_seconds",
            "hoike_certid_hash_alg_total",
            "hoike_nonce_requests_total",
            "hoike_serials_query_total",
            "hoike_completeness_downgrades_total",
            "hoike_bundle_load_failures_total",
            "hoike_signer_generation_duration_seconds",
            "hoike_signer_generation_failures_total",
            "hoike_bundle_epoch",
            "hoike_bundle_entries",
            "hoike_bundle_age_seconds",
            "hoike_bundle_next_update_seconds",
        ] {
            assert!(
                body.contains(series),
                "exposition must contain {series}; got:\n{body}"
            );
        }
        // Each failure trigger is exported from the start, at zero until it
        // happens, so the first failure is an increase a rule can see.
        assert!(
            body.contains(r#"hoike_signer_generation_failures_total{trigger="startup"} 1"#),
            "{body}"
        );
        for trigger in ["scheduled", "urgent", "on_demand", "on_demand_all"] {
            let line =
                format!(r#"hoike_signer_generation_failures_total{{trigger="{trigger}"}} 0"#);
            assert!(body.contains(&line), "missing {line}:\n{body}");
        }
        // Spot-check a computed gauge value: age = now(2000) - produced_at(1000).
        assert!(
            body.contains("hoike_bundle_age_seconds") && body.contains("1000"),
            "age gauge should be now - produced_at = 1000"
        );
    }
}
