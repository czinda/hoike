use std::collections::HashMap;
use std::path::Path;
use std::sync::{Arc, Mutex};

use arc_swap::ArcSwap;
use tracing::{info, warn};

use crate::admission::admit_bundle;
use crate::config::Config;
use crate::error::{CoreError, Result};
use crate::request::ParsedCertId;
use crate::state::StateStore;
use crate::storage::StateDirectoryLock;
use ahu::Bundle;

/// Routing key: (issuerNameHash, issuerKeyHash).
/// Both SHA-1 and SHA-256 hash algorithms produce different CertIDs for the
/// same CA, so both the SHA-1 and SHA-256 hashes from the bundle manifest
/// are registered as separate scope keys pointing to the same bundle.
type ScopeKey = (Vec<u8>, Vec<u8>);

/// Metadata about a CA scope within a loaded bundle.
#[derive(Debug, Clone)]
pub struct ScopeEntry {
    pub bundle_idx: usize,
    pub ca_label: String,
    pub nonce_policy: String,
    pub completeness: String,
    pub forward_to: Option<String>,
    /// Fraction of the validity window advertised as HTTP `max-age` for this
    /// scope's responses (from `CaConfig.max_age_fraction`).
    pub max_age_fraction: f64,
}

/// The loaded working set: bundles indexed by CA scope for routing.
pub struct ScopeMap {
    entries: HashMap<ScopeKey, Vec<ScopeEntry>>,
    bundles: Vec<Arc<Bundle>>,
}

/// Result of a successful lookup — the response bytes plus the window
/// from the serving bundle for HTTP header generation.
pub struct LookupResult {
    pub response_bytes: Vec<u8>,
    pub window: ahu::Window,
    pub ca_label: String,
    pub nonce_policy: String,
    pub forward_to: Option<String>,
    pub max_age_fraction: f64,
    /// How many configured scopes held an entry for this serial. Normally 1.
    ///
    /// Greater than 1 means several scopes answer for the same serial under
    /// the same `(issuerNameHash, issuerKeyHash)` — a misconfiguration that
    /// design §3.2 requires be both logged loudly *and* exposed as a metric,
    /// because otherwise the only trace of a wrong-status cause is a log line.
    /// `hoike-core` carries no metrics dependency, so the count rides out on
    /// the result and the server records it (same shape as the CertID
    /// algorithm label).
    pub scopes_matched: usize,
}

/// Per-bundle scope detail for diagnostic/admin views. Unlike `scope_info`,
/// this carries each bundle's own window and entry count, so multi-CA
/// deployments report accurate per-bundle data instead of the first bundle's.
pub struct ScopeDetail {
    pub ca_label: String,
    pub producer_id: String,
    /// The serving bundle's `bundle_id`, rendered, so an admin view can name
    /// the exact artifact in service rather than only its (label, epoch)
    /// coordinates. A string because this is a display surface and `hoike-core`
    /// carries no `uuid` dependency of its own.
    pub bundle_id: String,
    pub epoch: u64,
    pub completeness: String,
    pub entry_count: u64,
    pub window: ahu::Window,
}

/// The responder's loaded state: bundles indexed by CA scope,
/// with persistent anti-rollback state.
pub struct ResponderState {
    scope_map: ArcSwap<ScopeMap>,
    pub config: Config,
    state_store: Mutex<StateStore>,
    /// Retained writer lock (F04). Every clone of this responder — the
    /// listener owner, the background signer loop, admin on-demand writers —
    /// keeps the state-directory lock held; it is released only when the last
    /// writer referencing this responder goes away. Retention is the field's
    /// entire purpose.
    #[allow(dead_code)]
    writer_guard: Arc<StateDirectoryLock>,
}

impl ResponderState {
    pub fn load(config: Config, guard: Arc<StateDirectoryLock>) -> Result<Self> {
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
                "writer lock guards state directory {} but the configuration uses {}",
                guard.state_dir().display(),
                state_dir.display()
            )));
        }
        // Temporary files left in the bundle directories by a writer that
        // died. The state directory's own were removed when `guard` was taken.
        let mut bundle_dirs = vec![config.storage.bundle_dir.clone()];
        bundle_dirs.extend(
            config
                .ca
                .iter()
                .filter_map(|ca| ca.bundle_file.as_deref()?.parent().map(Path::to_path_buf)),
        );
        bundle_dirs.sort();
        bundle_dirs.dedup();
        for dir in &bundle_dirs {
            crate::storage::remove_stale_temporaries(dir, crate::storage::Ownership::Shared);
        }
        let state_db_path = config.storage.state_db.join("state.json");
        let mut state_store = StateStore::open(&state_db_path)?;
        let scope_map = match load_scope_map(&config, &mut state_store) {
            Ok(map) => map,
            Err(original) if !state_store.active_bundles().is_empty() => {
                warn!(error = %original, "configured bundle load failed; recovering committed generation");
                let mut recovery = config.clone();
                if recovery.ca.is_empty() {
                    let path = state_store
                        .active_bundles()
                        .get("default")
                        .ok_or(original)?;
                    let path = path.clone();
                    let mut candidate = state_store.transaction();
                    candidate.clear_active_bundles();
                    let bundle = load_and_verify_bundle(&path, &config)?;
                    candidate.check_rollback(&bundle)?;
                    candidate.check_continuity(&bundle)?;
                    candidate.advance_from_bundle(&bundle)?;
                    candidate.snapshot("default", &bundle)?;
                    let mut entries = HashMap::new();
                    register_bundle_scopes(
                        &bundle,
                        0,
                        "default",
                        "ignore",
                        "authoritative-complete",
                        None,
                        0.5,
                        &mut entries,
                    );
                    state_store.commit(candidate)?;
                    return Ok(Self {
                        scope_map: ArcSwap::from_pointee(ScopeMap {
                            entries,
                            bundles: vec![Arc::new(bundle)],
                        }),
                        config,
                        state_store: Mutex::new(state_store),
                        writer_guard: guard,
                    });
                }
                for ca in &mut recovery.ca {
                    ca.bundle_file = Some(
                        state_store
                            .active_bundles()
                            .get(&ca.label)
                            .ok_or_else(|| {
                                CoreError::Config(format!("no committed snapshot for {}", ca.label))
                            })?
                            .clone(),
                    );
                }
                load_scope_map(&recovery, &mut state_store)?
            }
            Err(err) => return Err(err),
        };
        Ok(ResponderState {
            scope_map: ArcSwap::from_pointee(scope_map),
            config,
            state_store: Mutex::new(state_store),
            writer_guard: guard,
        })
    }

    /// Resolve the CA scope a CertID routes to, without requiring an entry.
    ///
    /// Returns `(ca_label, is_authoritative_complete, forward_to)` for the
    /// first scope matching the CertID's issuer hashes. Used by the serving
    /// path to decide whether a serial with no stored entry is provably
    /// never-issued (`unknown`) rather than out-of-scope (`unauthorized`),
    /// and where to forward a nonce-bearing request for it.
    pub fn scope_for_certid(
        &self,
        cert_id: &ParsedCertId,
    ) -> Option<(String, bool, Option<String>)> {
        let map = self.scope_map.load();
        let key = (
            cert_id.issuer_name_hash.clone(),
            cert_id.issuer_key_hash.clone(),
        );
        let entries = map.entries.get(&key)?;
        entries.first().map(|entry| {
            let authoritative = entry.completeness == "authoritative-complete";
            (
                entry.ca_label.clone(),
                authoritative,
                entry.forward_to.clone(),
            )
        })
    }

    /// Look up a CertID across all loaded CA scopes.
    ///
    /// Routes by (issuerNameHash, issuerKeyHash) to find candidate bundles,
    /// then searches each by entry_key. On collision (multiple bundles hold
    /// an entry for the same serial), logs a warning and returns the first
    /// by configuration order.
    pub fn lookup(&self, cert_id: &ParsedCertId, preferred_algs: &[u16]) -> Option<LookupResult> {
        let map = self.scope_map.load();
        let key = (
            cert_id.issuer_name_hash.clone(),
            cert_id.issuer_key_hash.clone(),
        );

        let scope_entries = map.entries.get(&key)?;

        let mut hits: Vec<(&ScopeEntry, Vec<u8>, ahu::Window)> = Vec::new();

        for entry in scope_entries {
            let bundle = &map.bundles[entry.bundle_idx];
            let found = if preferred_algs.is_empty() {
                bundle.lookup(&cert_id.entry_key)
            } else {
                bundle.lookup_preferred(&cert_id.entry_key, preferred_algs)
            };
            if let Some(response_bytes) = found {
                hits.push((
                    entry,
                    response_bytes.to_vec(),
                    bundle.manifest.window.clone(),
                ));
            }
        }

        let matched = hits.len();
        let make_result =
            |entry: &ScopeEntry, response_bytes: Vec<u8>, window: ahu::Window| LookupResult {
                response_bytes,
                window,
                ca_label: entry.ca_label.clone(),
                nonce_policy: entry.nonce_policy.clone(),
                forward_to: entry.forward_to.clone(),
                max_age_fraction: entry.max_age_fraction,
                scopes_matched: matched,
            };

        match matched {
            0 => None,
            1 => {
                let (entry, response_bytes, window) = hits.into_iter().next().unwrap();
                Some(make_result(entry, response_bytes, window))
            }
            n => {
                let (entry, response_bytes, window) = hits.into_iter().next().unwrap();
                warn!(
                    count = n,
                    serial = hex::encode(&cert_id.serial_number),
                    issuer_key_hash = hex::encode(&cert_id.issuer_key_hash),
                    answered_from = entry.ca_label,
                    "multiple scopes hold entry for same serial — answering from first by config order"
                );
                // Audited as well as logged: a wrong-status investigation
                // starts from the audit trail, and the warn! line above can be
                // filtered out by level.
                warn!(
                    target: "audit",
                    event = "routing_collision",
                    scopes = n,
                    serial = %hex::encode(&cert_id.serial_number),
                    ca = entry.ca_label,
                    "several CA scopes answer for one serial"
                );
                Some(make_result(entry, response_bytes, window))
            }
        }
    }

    /// Get the first loaded bundle's window (for backward compatibility
    /// with single-CA deployments). Prefer `LookupResult.window` when
    /// a specific lookup succeeded.
    pub fn default_window(&self) -> Option<ahu::Window> {
        let map = self.scope_map.load();
        map.bundles.first().map(|b| b.manifest.window.clone())
    }

    /// Total entry count across all loaded bundles.
    pub fn total_entries(&self) -> u64 {
        let map = self.scope_map.load();
        map.bundles.iter().map(|b| b.manifest.entry_count).sum()
    }

    /// Number of loaded bundles.
    pub fn bundle_count(&self) -> usize {
        let map = self.scope_map.load();
        map.bundles.len()
    }

    /// Scope count (number of distinct routing keys).
    pub fn scope_count(&self) -> usize {
        let map = self.scope_map.load();
        map.entries.len()
    }

    /// Get info about all loaded scopes for diagnostics.
    pub fn scope_info(&self) -> Vec<(String, u64, String)> {
        let map = self.scope_map.load();
        let mut info = Vec::new();
        for entries in map.entries.values() {
            for entry in entries {
                let bundle = &map.bundles[entry.bundle_idx];
                info.push((
                    entry.ca_label.clone(),
                    bundle
                        .manifest
                        .ca_scopes
                        .first()
                        .map(|s| s.epoch)
                        .unwrap_or(0),
                    entry.completeness.clone(),
                ));
            }
        }
        info
    }

    /// Per-bundle scope details (label, epoch, completeness, entry count, and
    /// the bundle's own validity window). Prefer this over `scope_info` +
    /// `default_window` when reporting per-bundle data for multi-CA setups.
    pub fn bundle_scopes(&self) -> Vec<ScopeDetail> {
        let map = self.scope_map.load();
        let mut out = Vec::new();
        for entries in map.entries.values() {
            for entry in entries {
                let bundle = &map.bundles[entry.bundle_idx];
                out.push(ScopeDetail {
                    ca_label: entry.ca_label.clone(),
                    producer_id: bundle.manifest.producer_id.clone(),
                    bundle_id: bundle.manifest.bundle_id.to_string(),
                    epoch: bundle
                        .manifest
                        .ca_scopes
                        .first()
                        .map(|s| s.epoch)
                        .unwrap_or(0),
                    completeness: entry.completeness.clone(),
                    entry_count: bundle.manifest.entry_count,
                    window: bundle.manifest.window.clone(),
                });
            }
        }
        out
    }

    /// The generation recorded for one scope: its epoch and manifest digest.
    /// `None` when this node has never admitted a bundle for the scope.
    pub fn generation_mark(
        &self,
        producer_id: &str,
        issuer_key_hash_hex: &str,
    ) -> Option<(u64, [u8; 32])> {
        let store = self.state_store.lock().ok()?;
        Some((
            store.get_high_water(producer_id, issuer_key_hash_hex)?,
            store.get_manifest_digest(producer_id, issuer_key_hash_hex)?,
        ))
    }

    /// Hot-reload all bundles from disk with anti-rollback checks.
    pub fn reload(&self) -> Result<()> {
        let mut store = self
            .state_store
            .lock()
            .map_err(|e| CoreError::StateStore(format!("state store lock poisoned: {e}")))?;
        let scope_map = load_scope_map(&self.config, &mut store)?;
        let total: u64 = scope_map
            .bundles
            .iter()
            .map(|b| b.manifest.entry_count)
            .sum();
        self.scope_map.store(Arc::new(scope_map));
        info!(total_entries = total, "all bundles reloaded");
        Ok(())
    }
}

fn validate_nonce_config(config: &Config) -> Result<()> {
    let mut labels = std::collections::HashSet::new();
    for ca in &config.ca {
        if !labels.insert(&ca.label) {
            return Err(CoreError::Config(format!(
                "duplicate CA label '{}'",
                ca.label
            )));
        }
        match ca.nonce_policy.as_str() {
            "ignore" => {}
            "live" => {
                if !config.server.mode.signs() {
                    return Err(CoreError::Config(format!(
                        "CA '{}': nonce_policy \"live\" requires signer or combined mode \
                         (edge nodes have no signing key)",
                        ca.label
                    )));
                }
                if ca.signing_key.is_none() {
                    return Err(CoreError::Config(format!(
                        "CA '{}': nonce_policy \"live\" requires a signing_key",
                        ca.label
                    )));
                }
            }
            "forward" => {
                if ca.forward_to.is_none() {
                    return Err(CoreError::Config(format!(
                        "CA '{}': nonce_policy \"forward\" requires a forward_to URL",
                        ca.label
                    )));
                }
            }
            other => {
                return Err(CoreError::Config(format!(
                    "CA '{}': unknown nonce_policy \"{other}\" (expected: ignore, live, forward)",
                    ca.label
                )));
            }
        }
    }
    Ok(())
}

fn load_scope_map(config: &Config, state_store: &mut StateStore) -> Result<ScopeMap> {
    // A full reload explicitly builds a replacement working set: the
    // candidate starts from the committed snapshots of every configured
    // label, not a merge with whatever was committed before.
    let mut candidate = state_store.transaction();
    candidate.clear_active_bundles();
    let map = load_scope_map_candidate(config, &mut candidate)?;
    state_store.commit(candidate)?;
    Ok(map)
}

fn load_scope_map_candidate(config: &Config, state_store: &mut StateStore) -> Result<ScopeMap> {
    let bundle_paths = configured_bundle_paths(config)?;

    let mut bundles: Vec<Arc<Bundle>> = Vec::new();
    let mut entries: HashMap<ScopeKey, Vec<ScopeEntry>> = HashMap::new();
    let mut loaded_paths: HashMap<std::path::PathBuf, usize> = HashMap::new();

    if config.ca.is_empty() {
        let bundle = load_and_verify_bundle(&bundle_paths[0], config)?;
        state_store.check_rollback(&bundle)?;
        state_store.check_continuity(&bundle)?;
        state_store.advance_from_bundle(&bundle)?;
        let bundle_idx = 0;
        register_bundle_scopes(
            &bundle,
            bundle_idx,
            "default",
            "ignore",
            "authoritative-complete",
            None,
            0.5,
            &mut entries,
        );
        bundles.push(Arc::new(bundle));
    } else {
        for (ca_config, bundle_path) in config.ca.iter().zip(bundle_paths) {
            let canonical = bundle_path.canonicalize().unwrap_or(bundle_path.clone());

            let bundle_idx = if let Some(&idx) = loaded_paths.get(&canonical) {
                idx
            } else {
                let bundle = load_and_verify_bundle(&bundle_path, config)?;
                state_store.check_rollback(&bundle)?;
                state_store.check_continuity(&bundle)?;
                state_store.advance_from_bundle(&bundle)?;
                let idx = bundles.len();
                bundles.push(Arc::new(bundle));
                loaded_paths.insert(canonical, idx);
                idx
            };

            register_bundle_scopes(
                &bundles[bundle_idx],
                bundle_idx,
                &ca_config.label,
                &ca_config.nonce_policy,
                &ca_config.completeness,
                ca_config.forward_to.as_deref(),
                ca_config.max_age_fraction,
                &mut entries,
            );
        }
    }

    // All inputs passed validation before writing any new immutable snapshots.
    let mut labels = std::collections::HashSet::new();
    for entries_for_scope in entries.values() {
        for entry in entries_for_scope {
            if labels.insert(entry.ca_label.clone()) {
                state_store.snapshot(&entry.ca_label, &bundles[entry.bundle_idx])?;
            }
        }
    }

    let scope_count = entries.len();
    let bundle_count = bundles.len();
    info!(
        bundles = bundle_count,
        scopes = scope_count,
        "scope map loaded"
    );

    Ok(ScopeMap { entries, bundles })
}

#[allow(clippy::too_many_arguments)]
fn register_bundle_scopes(
    bundle: &Bundle,
    bundle_idx: usize,
    ca_label: &str,
    nonce_policy: &str,
    completeness: &str,
    forward_to: Option<&str>,
    max_age_fraction: f64,
    entries: &mut HashMap<ScopeKey, Vec<ScopeEntry>>,
) {
    for scope in &bundle.manifest.ca_scopes {
        let key = (
            scope.issuer_name_hash.clone(),
            scope.issuer_key_hash.clone(),
        );

        let entry = ScopeEntry {
            bundle_idx,
            ca_label: ca_label.to_string(),
            nonce_policy: nonce_policy.to_string(),
            completeness: completeness.to_string(),
            forward_to: forward_to.map(|s| s.to_string()),
            max_age_fraction,
        };

        entries.entry(key).or_default().push(entry);

        info!(
            ca = ca_label,
            epoch = scope.epoch,
            issuer_key_hash =
                hex::encode(&scope.issuer_key_hash[..8.min(scope.issuer_key_hash.len())]),
            "registered CA scope"
        );
    }
}

/// Select configured bundle paths without opening or modifying rollback state.
///
/// Paths follow CA configuration order (and may repeat). With no explicit CAs,
/// preserve legacy highest-epoch discovery. Both serving and read-only checks
/// use the same selection and nonce-policy validation.
pub fn configured_bundle_paths(config: &Config) -> Result<Vec<std::path::PathBuf>> {
    validate_nonce_config(config)?;
    if config.ca.is_empty() {
        Ok(vec![find_newest_bundle(&config.storage.bundle_dir)?])
    } else {
        Ok(config
            .ca
            .iter()
            .map(|ca| {
                ca.bundle_file
                    .clone()
                    .unwrap_or_else(|| config.storage.bundle_dir.join(format!("{}.ahu", ca.label)))
            })
            .collect())
    }
}

fn load_and_verify_bundle(path: &Path, config: &Config) -> Result<Bundle> {
    info!(path = %path.display(), "loading bundle");
    let bundle = Bundle::from_file(path)?;
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_err(|e| CoreError::Config(e.to_string()))?
        .as_secs();
    let trust = admit_bundle(&bundle, &config.storage, now)?;

    info!(
        entry_count = bundle.manifest.entry_count,
        producer = %bundle.manifest.producer_id,
        scopes = bundle.manifest.ca_scopes.len(),
        ?trust,
        "bundle admitted"
    );

    Ok(bundle)
}

fn find_newest_bundle(dir: &Path) -> Result<std::path::PathBuf> {
    let ahu_files: Vec<_> = std::fs::read_dir(dir)?
        .filter_map(|e| e.ok())
        .filter(|e| e.path().extension().is_some_and(|ext| ext == "ahu"))
        .map(|e| e.path())
        .collect();

    if ahu_files.is_empty() {
        return Err(CoreError::Config(format!(
            "no .ahu files in {}",
            dir.display()
        )));
    }

    // Select the bundle with the highest max epoch across its CA scopes.
    // Bundles that fail to parse are skipped with a warning.
    let mut best: Option<(std::path::PathBuf, u64)> = None;
    for path in &ahu_files {
        let max_epoch = match ahu::Bundle::from_file(path) {
            Ok(bundle) => bundle
                .manifest
                .ca_scopes
                .iter()
                .map(|s| s.epoch)
                .max()
                .unwrap_or(0),
            Err(e) => {
                warn!(
                    path = %path.display(),
                    error = %e,
                    "failed to parse bundle for epoch selection, skipping"
                );
                continue;
            }
        };
        if best.as_ref().is_none_or(|(_, e)| max_epoch > *e) {
            best = Some((path.clone(), max_epoch));
        }
    }

    best.map(|(p, _)| p)
        .ok_or_else(|| CoreError::Config(format!("no valid .ahu files in {}", dir.display())))
}
