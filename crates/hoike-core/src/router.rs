use std::collections::HashMap;
use std::path::Path;
use std::sync::{Arc, Mutex};

use arc_swap::ArcSwap;
use tracing::{info, warn};

use crate::admission::admit_bundle;
use crate::config::Config;
use crate::error::{CoreError, Result};
use crate::request::ParsedCertId;
use crate::served::{HttpDate, ServedBundle, ServedRecord, ServedStatus};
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
    /// The `[[ca]]` block this scope was registered for, by its position in
    /// the configuration; `None` without `[[ca]]` blocks. What a request is
    /// answered under — nonce policy, forwarding target, `max-age` — is read
    /// from that block, so there is one copy of it and a result can borrow
    /// it (`ResponderState::ca_settings`).
    pub ca_index: Option<usize>,
    /// The completeness in force for this scope: `authoritative-complete`
    /// only when the local configuration asks for it *and* the admitted
    /// manifest scope claims it. Either side saying `partial` makes it
    /// `partial`. The signer downgrades a generation whose proof lapsed by
    /// writing `partial` into the manifest, so this value follows each
    /// generation without a configuration change.
    pub completeness: &'static str,
    /// What the local configuration asks for (`CaConfig.completeness`).
    pub configured_completeness: String,
    /// This manifest scope's own epoch.
    pub epoch: u64,
    /// The CertID digest this scope was built for, dotted-decimal, or `None`
    /// when the manifest's value is not an OID.
    pub hash_alg_oid: Option<String>,
}

/// Scope keys in order, each with the scopes registered under it in
/// configuration order.
///
/// A node serves from a handful of scopes to a few hundred, so searching the
/// sorted keys is a few comparisons, and a request's two hashes are compared
/// where they lie: nothing is copied or hashed to route it.
struct ScopeTable(Vec<(ScopeKey, Vec<ScopeEntry>)>);

impl ScopeTable {
    fn new(entries: HashMap<ScopeKey, Vec<ScopeEntry>>) -> Self {
        let mut table: Vec<_> = entries.into_iter().collect();
        table.sort_by(|a, b| a.0.cmp(&b.0));
        ScopeTable(table)
    }

    /// The scopes registered for a CertID's issuer hashes. They are matched
    /// as two values, each against its counterpart.
    fn get(&self, issuer_name_hash: &[u8], issuer_key_hash: &[u8]) -> Option<&[ScopeEntry]> {
        let wanted = (issuer_name_hash, issuer_key_hash);
        let at = self
            .0
            .binary_search_by(|((name, key), _)| (name.as_slice(), key.as_slice()).cmp(&wanted))
            .ok()?;
        Some(&self.0[at].1)
    }

    /// Every registered scope, by routing key and then configuration order.
    fn scopes(&self) -> impl Iterator<Item = &ScopeEntry> {
        self.0.iter().flat_map(|(_, scopes)| scopes)
    }

    /// Number of distinct routing keys.
    fn len(&self) -> usize {
        self.0.len()
    }
}

/// The loaded working set: bundles indexed by CA scope for routing.
pub struct ScopeMap {
    entries: ScopeTable,
    bundles: Vec<ServedBundle>,
}

impl ScopeMap {
    fn new(entries: HashMap<ScopeKey, Vec<ScopeEntry>>, bundles: Vec<Bundle>) -> Self {
        ScopeMap {
            entries: ScopeTable::new(entries),
            bundles: bundles.into_iter().map(ServedBundle::new).collect(),
        }
    }
}

/// What a request is answered under, from the `[[ca]]` block of its scope.
struct CaSettings<'a> {
    label: &'a str,
    nonce_policy: &'a str,
    forward_to: Option<&'a str>,
    max_age_fraction: f64,
}

/// How the one bundle of a configuration without `[[ca]]` blocks is served.
const UNCONFIGURED_CA: CaSettings<'static> = CaSettings {
    label: "default",
    nonce_policy: "ignore",
    forward_to: None,
    max_age_fraction: 0.5,
};

/// Result of a successful lookup: the stored response, and what the HTTP
/// answer is made from beside it.
///
/// The per-CA settings are borrowed from the configuration the responder
/// was started with, which outlives every generation; nothing here borrows
/// the working set, so a result may be held across a reload.
pub struct LookupResult<'a> {
    /// One copy of the stored response, the caller's to send.
    pub response_bytes: Vec<u8>,
    /// SHA-256 of `response_bytes`: the HTTP `ETag`.
    pub response_digest: [u8; 32],
    /// What the response states about the certificate, for a caller that
    /// asked ([`ResponderState::resolve_classified`]).
    pub status: Option<ServedStatus>,
    pub window: ahu::Window,
    /// The window's thisUpdate as an HTTP date (`Last-Modified`).
    pub last_modified: Option<HttpDate>,
    /// The window's nextUpdate as an HTTP date (`Expires`).
    pub expires: Option<HttpDate>,
    pub ca_label: &'a str,
    pub nonce_policy: &'a str,
    pub forward_to: Option<&'a str>,
    /// Fraction of the validity window advertised as HTTP `max-age`
    /// (`CaConfig.max_age_fraction`).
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

/// The scope a CertID routes to when no bundle holds an entry for its serial.
///
/// Taken from the same loaded working set the entry search ran against, so
/// the decision about a miss can never be made against a different generation
/// than the one that was searched.
#[derive(Debug, Clone)]
pub struct MissScope<'a> {
    pub ca_label: &'a str,
    pub nonce_policy: &'a str,
    pub forward_to: Option<&'a str>,
    /// The effective completeness of the scope (see [`ScopeEntry::completeness`]).
    pub completeness: &'static str,
    /// The validity window of the generation that was searched.
    pub window: ahu::Window,
    /// Whether the request's CertID is one this scope could hold an entry
    /// for: its digest is the scope's digest and its digest parameters are
    /// absent or NULL. A CertID that fails this is not evidence that a
    /// certificate was never issued — nothing is stored under such a key.
    pub certid_matches_scope: bool,
}

impl MissScope<'_> {
    /// Whether this node may state that the serial was never issued: the
    /// scope is effectively `authoritative-complete` and the CertID is one
    /// the scope indexes. The caller still has to check the window.
    pub fn is_authoritative(&self) -> bool {
        self.completeness == COMPLETE && self.certid_matches_scope
    }

    /// Whether `now` is inside the generation's validity window.
    pub fn window_is_active(&self, now: u64) -> bool {
        now >= self.window.this_update_min && now < self.window.next_update_min
    }
}

/// Where a CertID resolves against one loaded working set.
pub enum Resolution<'a> {
    /// A bundle holds an entry for the serial.
    Hit(LookupResult<'a>),
    /// The issuer is one this node serves, but no bundle holds the serial.
    Miss(MissScope<'a>),
    /// No loaded scope matches the CertID's issuer hashes.
    OutOfScope,
}

const COMPLETE: &str = "authoritative-complete";
const PARTIAL: &str = "partial";

/// The completeness in force for a scope: both the local policy and the
/// admitted manifest must claim `authoritative-complete`.
fn effective_completeness(configured: &str, manifest: ahu::Completeness) -> &'static str {
    if configured == COMPLETE && manifest == ahu::Completeness::AuthoritativeComplete {
        COMPLETE
    } else {
        PARTIAL
    }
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
    /// The epoch of this manifest scope.
    pub epoch: u64,
    /// The completeness in force (see [`ScopeEntry::completeness`]).
    pub completeness: String,
    /// What the local configuration asks for.
    pub configured_completeness: String,
    pub entry_count: u64,
    pub window: ahu::Window,
    /// The latest revocation time in the generation, when the signer wrote
    /// one (`ahu::EXT_NEWEST_REVOCATION`).
    pub newest_revocation: Option<u64>,
    /// Seconds from that revocation time to this node starting to serve a
    /// generation that holds it. Set when a generation with a later
    /// revocation time replaces the one in service, and kept until the next;
    /// `None` until that has happened once in this process.
    pub revocation_lag_secs: Option<u64>,
}

/// What a node has seen of one CA's revocations (see
/// [`ScopeDetail::revocation_lag_secs`]).
#[derive(Debug, Clone, Copy)]
struct Propagation {
    newest_revocation: u64,
    lag_secs: Option<u64>,
}

/// Fold the working set about to be served into `seen`. The first
/// generation seen for a CA sets the mark and measures nothing: the node may
/// have been off for a week. After that, a later revocation time is one
/// measurement.
fn note_propagation(seen: &mut HashMap<String, Propagation>, map: &ScopeMap, now: u64) {
    for entry in map.entries.scopes() {
        let Some(stamp) = map.bundles[entry.bundle_idx].manifest.newest_revocation() else {
            continue;
        };
        match seen.get_mut(&entry.ca_label) {
            Some(mark) if stamp > mark.newest_revocation => {
                mark.newest_revocation = stamp;
                mark.lag_secs = Some(now.saturating_sub(stamp));
            }
            Some(_) => {}
            None => {
                seen.insert(
                    entry.ca_label.clone(),
                    Propagation {
                        newest_revocation: stamp,
                        lag_secs: None,
                    },
                );
            }
        }
    }
}

fn unix_now() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}

/// One bundle being served, with the immutable file that holds its bytes.
#[derive(Debug, Clone)]
pub struct CommittedBundle {
    pub label: String,
    /// `state_db/generations/<sha256>.ahu`.
    pub path: std::path::PathBuf,
    pub producer_id: String,
    pub manifest_digest: [u8; 32],
    /// `(issuer_key_hash, epoch)` for each CA scope in the manifest.
    pub scopes: Vec<(Vec<u8>, u64)>,
}

/// The responder's loaded state: bundles indexed by CA scope,
/// with persistent anti-rollback state.
pub struct ResponderState {
    scope_map: ArcSwap<ScopeMap>,
    /// What [`Self::committed_bundles`] answers: the working set's bundles
    /// with their snapshot files, swapped whenever the working set is.
    committed: ArcSwap<Vec<CommittedBundle>>,
    pub config: Config,
    state_store: Mutex<StateStore>,
    /// Retained writer lock (F04). Every clone of this responder — the
    /// listener owner, the background signer loop, admin on-demand writers —
    /// keeps the state-directory lock held; it is released only when the last
    /// writer referencing this responder goes away. Retention is the field's
    /// entire purpose.
    #[allow(dead_code)]
    writer_guard: Arc<StateDirectoryLock>,
    /// Per CA label, the newest revocation served and the last measured lag.
    propagation: Mutex<HashMap<String, Propagation>>,
    /// The delta file last examined for each CA — its size and modification
    /// time — and the generation this node held for the CA once that was
    /// done, so that a poll does not parse the same file again for the same
    /// generation.
    delta_files_seen: Mutex<HashMap<String, DeltaFileSeen>>,
    /// The bundle files as they were when startup or a poll last loaded
    /// them. `None` after a start that recovered from committed snapshots
    /// and after any reload that failed.
    polled_files: Mutex<Option<Vec<FileStamp>>>,
}

/// A delta file as it was examined: size, modification time, and the
/// manifest digest of the generation held afterwards (`None`: none held).
type DeltaFileSeen = (u64, std::time::SystemTime, Option<[u8; 32]>);

/// What identifies one bundle file on disk without reading it.
///
/// A bundle is published by rename (`storage::write_atomic`), so a new
/// generation is a new inode even when its size and timestamp match the old
/// one. A file rewritten in place changes its modification time.
#[derive(Debug, Clone, PartialEq, Eq)]
struct FileStamp {
    path: std::path::PathBuf,
    /// `None` when the file cannot be examined (absent, unreadable).
    identity: Option<(u64, std::time::SystemTime, u64, u64)>,
}

impl FileStamp {
    fn of(path: std::path::PathBuf) -> Self {
        let identity = std::fs::metadata(&path).ok().and_then(|meta| {
            #[cfg(unix)]
            let (device, inode) = {
                use std::os::unix::fs::MetadataExt;
                (meta.dev(), meta.ino())
            };
            #[cfg(not(unix))]
            let (device, inode) = (0, 0);
            Some((meta.len(), meta.modified().ok()?, device, inode))
        });
        FileStamp { path, identity }
    }
}

/// Stamps of every file a reload would read: each CA's bundle file, or,
/// without `[[ca]]` blocks, every `.ahu` file in the bundle directory (the
/// newest is chosen by reading them all, so any of them changing matters).
fn bundle_file_stamps(config: &Config) -> Vec<FileStamp> {
    let mut paths: Vec<std::path::PathBuf> = if config.ca.is_empty() {
        std::fs::read_dir(&config.storage.bundle_dir)
            .map(|dir| {
                dir.filter_map(|e| e.ok())
                    .map(|e| e.path())
                    .filter(|p| p.extension().is_some_and(|ext| ext == "ahu"))
                    .collect()
            })
            .unwrap_or_default()
    } else {
        config
            .ca
            .iter()
            .map(|ca| {
                ca.bundle_file
                    .clone()
                    .unwrap_or_else(|| config.storage.bundle_dir.join(format!("{}.ahu", ca.label)))
            })
            .collect()
    };
    paths.sort();
    paths.dedup();
    paths.into_iter().map(FileStamp::of).collect()
}

/// Whether one configured CA can be answered for (see
/// [`ResponderState::readiness`]).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CaReadiness {
    pub label: String,
    pub state: ReadyState,
    /// When the loaded bundle's validity window ends (`next_update_min`,
    /// unix seconds). `None` without a bundle.
    pub valid_until: Option<u64>,
}

/// A closed set: why a CA is, or is not, ready.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ReadyState {
    /// A bundle is loaded and the clock is inside its validity window.
    Ready,
    /// No bundle is loaded for the CA.
    NoBundle,
    /// The loaded bundle's window has not started (clock skew, or a
    /// post-dated generation).
    NotYetValid,
    /// The loaded bundle's window has ended.
    Expired,
}

impl ReadyState {
    pub fn is_ready(self) -> bool {
        self == ReadyState::Ready
    }

    pub fn as_str(self) -> &'static str {
        match self {
            ReadyState::Ready => "ready",
            ReadyState::NoBundle => "no_bundle",
            ReadyState::NotYetValid => "not_yet_valid",
            ReadyState::Expired => "expired",
        }
    }
}

/// A delta file found beside a CA's bundle, and what was done with it.
#[derive(Debug)]
pub struct DeltaFileResult {
    pub label: String,
    pub path: std::path::PathBuf,
    pub outcome: Result<crate::install::DeltaOutcome>,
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
        // Stamped before the load, so the first poll does not repeat it. A
        // start that had to recover from committed snapshots did not load
        // the configured files and remembers nothing.
        let mut polled_files = Some(bundle_file_stamps(&config))
            .filter(|stamps| stamps.iter().all(|stamp| stamp.identity.is_some()));
        let scope_map = match load_scope_map(&config, &mut state_store) {
            Ok(map) => map,
            Err(original) if !state_store.active_bundles().is_empty() => {
                polled_files = None;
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
                        None,
                        UNCONFIGURED_CA.label,
                        COMPLETE,
                        &mut entries,
                    );
                    state_store.commit(candidate)?;
                    let scope_map = ScopeMap::new(entries, vec![bundle]);
                    return Ok(Self {
                        committed: ArcSwap::from_pointee(committed_in(&scope_map, &state_store)),
                        scope_map: ArcSwap::from_pointee(scope_map),
                        config,
                        state_store: Mutex::new(state_store),
                        writer_guard: guard,
                        propagation: Mutex::new(HashMap::new()),
                        delta_files_seen: Mutex::new(HashMap::new()),
                        polled_files: Mutex::new(None),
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
        let mut propagation = HashMap::new();
        note_propagation(&mut propagation, &scope_map, unix_now());
        Ok(ResponderState {
            committed: ArcSwap::from_pointee(committed_in(&scope_map, &state_store)),
            scope_map: ArcSwap::from_pointee(scope_map),
            config,
            state_store: Mutex::new(state_store),
            writer_guard: guard,
            propagation: Mutex::new(propagation),
            delta_files_seen: Mutex::new(HashMap::new()),
            polled_files: Mutex::new(polled_files),
        })
    }

    /// Resolve a CertID against the loaded working set: an entry, a miss in
    /// a scope this node serves, or an issuer it does not serve.
    ///
    /// The entry search and the scope a miss is judged by come from one
    /// snapshot of the working set. A reload that lands between two separate
    /// calls could otherwise pair a miss in one generation with the
    /// completeness of another.
    pub fn resolve(&self, cert_id: &ParsedCertId, preferred_algs: &[u16]) -> Resolution<'_> {
        self.resolve_with(cert_id, preferred_algs, None::<fn(&[u8]) -> ServedStatus>)
    }

    /// [`resolve`](Self::resolve), and for a hit also what the stored
    /// response states about the certificate ([`LookupResult::status`]).
    ///
    /// `classify` reads a stored response for this CertID. It is asked the
    /// first time a record is served and its answer is kept with the record
    /// until the generation is replaced, so it must depend on nothing but
    /// the response and the certificate the record was stored for.
    pub fn resolve_classified(
        &self,
        cert_id: &ParsedCertId,
        preferred_algs: &[u16],
        classify: impl FnOnce(&[u8]) -> ServedStatus,
    ) -> Resolution<'_> {
        self.resolve_with(cert_id, preferred_algs, Some(classify))
    }

    fn resolve_with<F>(
        &self,
        cert_id: &ParsedCertId,
        preferred_algs: &[u16],
        classify: Option<F>,
    ) -> Resolution<'_>
    where
        F: FnOnce(&[u8]) -> ServedStatus,
    {
        let map = self.scope_map.load();
        let Some(scope_entries) = map
            .entries
            .get(&cert_id.issuer_name_hash, &cert_id.issuer_key_hash)
        else {
            return Resolution::OutOfScope;
        };
        if let Some(found) = find_entry(&map, scope_entries, cert_id, preferred_algs) {
            let ca = self.ca_settings(found.entry);
            return Resolution::Hit(LookupResult {
                response_digest: found.record.digest(),
                status: classify.map(|classify| found.record.status(classify)),
                response_bytes: found.record.response.to_vec(),
                window: found.bundle.manifest.window.clone(),
                last_modified: found.bundle.last_modified(),
                expires: found.bundle.expires(),
                ca_label: ca.label,
                nonce_policy: ca.nonce_policy,
                forward_to: ca.forward_to,
                max_age_fraction: ca.max_age_fraction,
                scopes_matched: found.matched,
            });
        }
        // First scope by configuration order, the rule collisions use too.
        let Some(entry) = scope_entries.first() else {
            return Resolution::OutOfScope;
        };
        let digest_ok = entry.hash_alg_oid.as_deref() == Some(&*cert_id.hash_alg_oid);
        let parameters_ok = matches!(
            crate::certid::digest_parameters_of(&cert_id.certid_der),
            Some(crate::certid::DigestParameters::Absent | crate::certid::DigestParameters::Null)
        );
        let ca = self.ca_settings(entry);
        Resolution::Miss(MissScope {
            ca_label: ca.label,
            nonce_policy: ca.nonce_policy,
            forward_to: ca.forward_to,
            completeness: entry.completeness,
            window: map.bundles[entry.bundle_idx].manifest.window.clone(),
            certid_matches_scope: digest_ok && parameters_ok,
        })
    }

    /// The settings of the `[[ca]]` block a scope was registered for,
    /// borrowed from the configuration: it does not change while the process
    /// runs, so a result can carry them without a copy and without holding
    /// the working set.
    fn ca_settings(&self, entry: &ScopeEntry) -> CaSettings<'_> {
        match entry.ca_index.and_then(|at| self.config.ca.get(at)) {
            Some(ca) => {
                debug_assert_eq!(ca.label, entry.ca_label);
                CaSettings {
                    label: &ca.label,
                    nonce_policy: &ca.nonce_policy,
                    forward_to: ca.forward_to.as_deref(),
                    max_age_fraction: ca.max_age_fraction,
                }
            }
            None => UNCONFIGURED_CA,
        }
    }

    /// Look up a CertID across all loaded CA scopes.
    ///
    /// Routes by (issuerNameHash, issuerKeyHash) to find candidate bundles,
    /// then searches each by entry_key. On collision (multiple bundles hold
    /// an entry for the same serial), logs a warning and returns the first
    /// by configuration order.
    ///
    /// A CertID whose SHA-1 or SHA-2 digest parameters are absent finds the
    /// entry stored under the NULL encoding, and the reverse
    /// ([`crate::certid`]). The exact encoding is tried first.
    pub fn lookup(
        &self,
        cert_id: &ParsedCertId,
        preferred_algs: &[u16],
    ) -> Option<LookupResult<'_>> {
        match self.resolve(cert_id, preferred_algs) {
            Resolution::Hit(result) => Some(result),
            Resolution::Miss(_) | Resolution::OutOfScope => None,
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
        map.entries
            .scopes()
            .map(|entry| {
                (
                    entry.ca_label.clone(),
                    entry.epoch,
                    entry.completeness.to_string(),
                )
            })
            .collect()
    }

    /// Put a working set into service, noting what it says about how long
    /// revocations take to arrive. Every swap goes through here.
    fn serve(&self, map: ScopeMap, store: &StateStore) {
        if let Ok(mut seen) = self.propagation.lock() {
            note_propagation(&mut seen, &map, unix_now());
        }
        self.committed.store(Arc::new(committed_in(&map, store)));
        self.scope_map.store(Arc::new(map));
    }

    /// Hold the state store as an installation or a reload does.
    #[cfg(test)]
    pub(crate) fn hold_state_store(&self) -> std::sync::MutexGuard<'_, StateStore> {
        self.state_store.lock().unwrap()
    }

    /// Per-bundle scope details (label, epoch, completeness, entry count, and
    /// the bundle's own validity window). Prefer this over `scope_info` +
    /// `default_window` when reporting per-bundle data for multi-CA setups.
    pub fn bundle_scopes(&self) -> Vec<ScopeDetail> {
        let map = self.scope_map.load();
        let seen = self
            .propagation
            .lock()
            .map(|seen| seen.clone())
            .unwrap_or_default();
        let mut out = Vec::new();
        for entry in map.entries.scopes() {
            let bundle = &map.bundles[entry.bundle_idx];
            out.push(ScopeDetail {
                ca_label: entry.ca_label.clone(),
                producer_id: bundle.manifest.producer_id.clone(),
                bundle_id: bundle.manifest.bundle_id.to_string(),
                epoch: entry.epoch,
                completeness: entry.completeness.to_string(),
                configured_completeness: entry.configured_completeness.clone(),
                entry_count: bundle.manifest.entry_count,
                window: bundle.manifest.window.clone(),
                newest_revocation: bundle.manifest.newest_revocation(),
                revocation_lag_secs: seen.get(&entry.ca_label).and_then(|p| p.lag_secs),
            });
        }
        out
    }

    /// Whether this node can answer for each CA it is configured to serve,
    /// at `now`: one entry per `[[ca]]` label (or `default` without any), in
    /// configuration order.
    ///
    /// The rule is the serving path's own ([`MissScope::window_is_active`]):
    /// a CA is ready when a bundle is loaded for it and `now` is inside that
    /// bundle's validity window. Outside the window the node still answers,
    /// with responses a client will reject as stale — which is the case a
    /// load balancer needs to route around.
    pub fn readiness(&self, now: u64) -> Vec<CaReadiness> {
        let scopes = self.bundle_scopes();
        let labels: Vec<String> = if self.config.ca.is_empty() {
            vec!["default".into()]
        } else {
            self.config.ca.iter().map(|ca| ca.label.clone()).collect()
        };
        labels
            .into_iter()
            .map(|label| {
                let mine: Vec<&ScopeDetail> =
                    scopes.iter().filter(|s| s.ca_label == label).collect();
                // The earliest end and the latest start among the label's
                // scopes: ready means every one of them is inside its window.
                let valid_from = mine.iter().map(|s| s.window.this_update_min).max();
                let valid_until = mine.iter().map(|s| s.window.next_update_min).min();
                let state = match (valid_from, valid_until) {
                    (Some(from), Some(_)) if now < from => ReadyState::NotYetValid,
                    (Some(_), Some(until)) if now >= until => ReadyState::Expired,
                    (Some(_), Some(_)) => ReadyState::Ready,
                    _ => ReadyState::NoBundle,
                };
                CaReadiness {
                    label,
                    state,
                    valid_until,
                }
            })
            .collect()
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

    /// Install bundle bytes for `label` on this running node and serve them.
    ///
    /// The same installation `hoike import` performs — authentication under
    /// the configured trust, serving profile, rollback and continuity checks,
    /// snapshot, descriptor commit, publication of the configured path — run
    /// against the state store this responder holds, under the writer lock it
    /// already retains. The working set is then rebuilt from disk, so the
    /// bundle is served as soon as this returns. A refusal changes nothing.
    pub fn install(&self, label: &str, bytes: &[u8]) -> Result<crate::install::InstallResult> {
        let mut store = self
            .state_store
            .lock()
            .map_err(|e| CoreError::StateStore(format!("state store lock poisoned: {e}")))?;
        let result = crate::install::install_into(&self.config, label, bytes, &mut store)?;
        let from_snapshots = self.serve_installed(label, &mut store)?;
        drop(store);
        if from_snapshots {
            self.forget_polled_files();
        }
        info!(ca = label, "bundle installed on the running node");
        Ok(result)
    }

    /// Put into service what an installation for `label` has just committed.
    ///
    /// The working set is rebuilt from the configured bundle files, as a
    /// reload does. That can fail after the commit: the configured path was
    /// not published (`InstallResult::publication_warning`) and still holds
    /// the generation before, which the marks just written refuse; or
    /// another CA's file does not load. The installation stands either way —
    /// the descriptor is the commit point — so the working set is then built
    /// from the committed snapshots, as a start that finds its bundle files
    /// refused does. Returns whether it was.
    fn serve_installed(&self, label: &str, store: &mut StateStore) -> Result<bool> {
        let configured = match load_scope_map(&self.config, store) {
            Ok(scope_map) => {
                self.serve(scope_map, store);
                return Ok(false);
            }
            Err(error) => error,
        };
        let mut committed = self.config.clone();
        for ca in &mut committed.ca {
            match store.active_bundles().get(&ca.label) {
                Some(snapshot) => ca.bundle_file = Some(snapshot.clone()),
                None => return Err(configured),
            }
        }
        let scope_map = load_scope_map(&committed, store)?;
        self.serve(scope_map, store);
        warn!(
            target: "audit",
            event = "bundle_served_from_snapshot",
            ca = label,
            error = %configured,
            "the installation is committed, but the configured bundle files do not load; \
             serving the committed snapshots"
        );
        Ok(true)
    }

    /// Make the next poll reload: the configured files are not what is
    /// served, and a poll that found them unchanged would say nothing.
    fn forget_polled_files(&self) {
        if let Ok(mut polled) = self.polled_files.lock() {
            *polled = None;
        }
    }

    /// Install the full bundle a delta stands for on this running node.
    /// See [`crate::install::install_delta`]: the delta must apply to the
    /// generation this node holds, and what is installed is the rebuilt full
    /// bundle, through [`Self::install`]'s checks.
    pub fn install_delta(
        &self,
        label: &str,
        delta_bytes: &[u8],
    ) -> Result<crate::install::DeltaOutcome> {
        let mut store = self
            .state_store
            .lock()
            .map_err(|e| CoreError::StateStore(format!("state store lock poisoned: {e}")))?;
        let outcome =
            crate::install::install_delta_into(&self.config, label, delta_bytes, &mut store)?;
        if matches!(outcome, crate::install::DeltaOutcome::Installed(_)) {
            let from_snapshots = self.serve_installed(label, &mut store)?;
            drop(store);
            if from_snapshots {
                self.forget_polled_files();
            }
            info!(
                ca = label,
                "delta applied and installed on the running node"
            );
        }
        Ok(outcome)
    }

    /// Look beside each CA's bundle for a delta file (`<label>.delta.ahu`)
    /// that has not been examined yet, and install what it stands for when
    /// it applies to the generation this node holds. A delta for another
    /// generation is left alone: it is not an error, and the node goes on
    /// serving what it has. Returns one result per file examined.
    pub fn follow_delta_files(&self) -> Vec<DeltaFileResult> {
        let mut results = Vec::new();
        for ca in &self.config.ca {
            let Ok(path) = self.config.delta_destination(&ca.label) else {
                continue;
            };
            let Ok(meta) = std::fs::metadata(&path) else {
                continue;
            };
            let held = || {
                self.committed
                    .load()
                    .iter()
                    .find(|bundle| bundle.label == ca.label)
                    .map(|bundle| bundle.manifest_digest)
            };
            let (len, modified) = (meta.len(), meta.modified().unwrap_or(std::time::UNIX_EPOCH));
            // What a delta is to this node depends on the generation the
            // node holds: one that came before its base is for this node
            // once the base has. So the same file is looked at again when
            // the generation held has changed since.
            let examined = self
                .delta_files_seen
                .lock()
                .is_ok_and(|seen| seen.get(&ca.label) == Some(&(len, modified, held())));
            if examined {
                continue;
            }
            let outcome = std::fs::read(&path)
                .map_err(CoreError::from)
                .and_then(|bytes| self.install_delta(&ca.label, &bytes));
            // Remembered once it is decided: installed, not for this
            // generation, or refused for what the file holds. A failure to
            // read the file or to write state says nothing about the file,
            // and the next poll tries again.
            let undecided = matches!(
                outcome,
                Err(CoreError::Io(_)
                    | CoreError::StateStore(_)
                    | CoreError::StateLock(_)
                    | CoreError::DurabilityUncertain { .. })
            );
            if let Ok(mut seen) = self.delta_files_seen.lock() {
                if undecided {
                    seen.remove(&ca.label);
                } else {
                    seen.insert(ca.label.clone(), (len, modified, held()));
                }
            }
            results.push(DeltaFileResult {
                label: ca.label.clone(),
                path,
                outcome,
            });
        }
        results
    }

    /// The committed snapshot of every bundle being served, by CA label:
    /// the immutable file under `state_db/generations/`, never a configured
    /// path that a writer may be replacing.
    ///
    /// Answered from a copy made when the working set was last put into
    /// service, without the state store: an installation or a reload holds
    /// that for as long as it verifies, snapshots and syncs a bundle, and
    /// this is called from request handlers on the OCSP listener.
    pub fn committed_bundles(&self) -> Vec<CommittedBundle> {
        Vec::clone(&self.committed.load())
    }

    /// [`reload`](Self::reload), unless the bundle files are the ones the last
    /// poll loaded. Returns whether a reload ran.
    ///
    /// For the interval polls of a node that does not sign. A reload reads,
    /// copies, digests and re-snapshots every bundle, which on an unchanged
    /// file is several bundle-sizes of memory and seconds of processor time
    /// spent to arrive where the node already was (`docs/performance.md`).
    ///
    /// A reload that fails is not remembered,
    /// so a bad file is reported on every poll as before. A file rewritten
    /// in place with the same size inside one timestamp tick would go
    /// unnoticed; publication by rename never does, and `reload` itself
    /// (admin reload, signing paths) is unconditional.
    pub fn reload_if_changed(&self) -> Result<bool> {
        // Stamp before loading: a file replaced during the reload differs
        // from this stamp at the next poll and is loaded then.
        let stamps = bundle_file_stamps(&self.config);
        let mut polled = self
            .polled_files
            .lock()
            .map_err(|e| CoreError::StateStore(format!("poll stamp lock poisoned: {e}")))?;
        let examined = stamps.iter().all(|stamp| stamp.identity.is_some());
        if examined && !stamps.is_empty() && polled.as_ref() == Some(&stamps) {
            return Ok(false);
        }
        *polled = None;
        self.reload()?;
        *polled = Some(stamps);
        Ok(true)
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
        self.serve(scope_map, &store);
        info!(total_entries = total, "all bundles reloaded");
        Ok(())
    }
}

/// The bundles of a working set with the snapshot files `store` records for
/// their labels, ordered by label.
fn committed_in(map: &ScopeMap, store: &StateStore) -> Vec<CommittedBundle> {
    let mut out: Vec<CommittedBundle> = Vec::new();
    for entry in map.entries.scopes() {
        if out.iter().any(|b| b.label == entry.ca_label) {
            continue;
        }
        let Some(path) = store.active_bundles().get(&entry.ca_label) else {
            continue;
        };
        let bundle = &map.bundles[entry.bundle_idx];
        out.push(CommittedBundle {
            label: entry.ca_label.clone(),
            path: path.clone(),
            producer_id: bundle.manifest.producer_id.clone(),
            manifest_digest: ahu::manifest_digest(&bundle.manifest_bytes),
            scopes: bundle
                .manifest
                .ca_scopes
                .iter()
                .map(|s| (s.issuer_key_hash.clone(), s.epoch))
                .collect(),
        });
    }
    out.sort_by(|a, b| a.label.cmp(&b.label));
    out
}

/// The entry a request is answered from.
struct Found<'m> {
    entry: &'m ScopeEntry,
    bundle: &'m ServedBundle,
    record: ServedRecord<'m>,
    /// How many scopes hold an entry for the serial (see
    /// [`LookupResult::scopes_matched`]).
    matched: usize,
}

/// Search every scope registered for a CertID's issuer for an entry.
///
/// The CertID's own encoding is searched first. If nothing holds it, the
/// other digest-parameter encoding of the same CertID is searched
/// ([`crate::certid::alternate_entry_key`]). The second key is only computed
/// on a miss, so a hit costs what it did before.
fn find_entry<'m>(
    map: &'m ScopeMap,
    scope_entries: &'m [ScopeEntry],
    cert_id: &ParsedCertId,
    preferred_algs: &[u16],
) -> Option<Found<'m>> {
    // The first scope by configuration order that holds the entry, and how
    // many hold it.
    let search = |entry_key: &[u8; 32]| {
        let mut first: Option<Found<'m>> = None;
        let mut matched = 0;
        for entry in scope_entries {
            let bundle = &map.bundles[entry.bundle_idx];
            if let Some(record) = bundle.find(entry_key, preferred_algs) {
                matched += 1;
                first.get_or_insert(Found {
                    entry,
                    bundle,
                    record,
                    matched: 0,
                });
            }
        }
        first.map(|found| Found { matched, ..found })
    };

    let found = search(&cert_id.entry_key).or_else(|| {
        crate::certid::alternate_entry_key(&cert_id.certid_der).and_then(|other| search(&other))
    })?;

    // Any client can ask for a serial two scopes hold, as often as it
    // likes: the collision is said at a bounded pace, with how many were
    // passed over. The server counts every one
    // (`hoike_routing_collisions_total`, from `LookupResult::scopes_matched`).
    static SAID: crate::audit_log::Paced = crate::audit_log::Paced::new();
    if found.matched > 1 {
        if let Some(unrecorded_since_last) =
            SAID.due_now(crate::audit_log::CLIENT_EVENT_INTERVAL_SECS)
        {
            warn!(
                count = found.matched,
                serial = hex::encode(&cert_id.serial_number),
                issuer_key_hash = hex::encode(&cert_id.issuer_key_hash),
                answered_from = found.entry.ca_label,
                unrecorded_since_last,
                "multiple scopes hold entry for same serial — answering from first by config order"
            );
            // Audited as well as logged: a wrong-status investigation starts
            // from the audit trail, and the warn! line above can be filtered
            // out by level.
            warn!(
                target: "audit",
                event = "routing_collision",
                scopes = found.matched,
                serial = %hex::encode(&cert_id.serial_number),
                ca = found.entry.ca_label,
                unrecorded_since_last,
                "several CA scopes answer for one serial"
            );
        }
    }
    Some(found)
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

    let mut bundles: Vec<Bundle> = Vec::new();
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
            None,
            UNCONFIGURED_CA.label,
            COMPLETE,
            &mut entries,
        );
        bundles.push(bundle);
    } else {
        for (ca_index, (ca_config, bundle_path)) in config.ca.iter().zip(bundle_paths).enumerate() {
            let canonical = bundle_path.canonicalize().unwrap_or(bundle_path.clone());

            let bundle_idx = if let Some(&idx) = loaded_paths.get(&canonical) {
                idx
            } else {
                let bundle = load_and_verify_bundle(&bundle_path, config)?;
                state_store.check_rollback(&bundle)?;
                state_store.check_continuity(&bundle)?;
                state_store.advance_from_bundle(&bundle)?;
                let idx = bundles.len();
                bundles.push(bundle);
                loaded_paths.insert(canonical, idx);
                idx
            };

            register_bundle_scopes(
                &bundles[bundle_idx],
                bundle_idx,
                Some(ca_index),
                &ca_config.label,
                &ca_config.completeness,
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

    Ok(ScopeMap::new(entries, bundles))
}

fn register_bundle_scopes(
    bundle: &Bundle,
    bundle_idx: usize,
    ca_index: Option<usize>,
    ca_label: &str,
    completeness: &str,
    entries: &mut HashMap<ScopeKey, Vec<ScopeEntry>>,
) {
    for scope in &bundle.manifest.ca_scopes {
        let key = (
            scope.issuer_name_hash.clone(),
            scope.issuer_key_hash.clone(),
        );

        let effective = effective_completeness(completeness, scope.completeness);
        if effective != completeness {
            // The local policy asks for more than this generation proves.
            // Misses are answered `unauthorized` until a generation that
            // claims completeness is admitted.
            warn!(
                ca = ca_label,
                epoch = scope.epoch,
                configured = completeness,
                effective,
                "the admitted generation does not claim authoritative completeness; \
                 serving this scope as partial"
            );
        }
        let entry = ScopeEntry {
            bundle_idx,
            ca_label: ca_label.to_string(),
            ca_index,
            completeness: effective,
            configured_completeness: completeness.to_string(),
            epoch: scope.epoch,
            hash_alg_oid: const_oid::ObjectIdentifier::from_bytes(&scope.hash_algorithm)
                .ok()
                .map(|oid| oid.to_string()),
        };

        entries.entry(key).or_default().push(entry);

        info!(
            ca = ca_label,
            epoch = scope.epoch,
            completeness = effective,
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
            // A delta has the extension and its target's epoch, and is
            // never what is served. Chosen, it is refused at admission and
            // the bundle beside it is not loaded. (It is not applied here
            // either: that needs a `[[ca]]` block to name the bundle it
            // belongs to.)
            Ok(bundle) if bundle.manifest.bundle_type == ahu::BundleType::Delta => {
                tracing::debug!(
                    path = %path.display(),
                    "a delta is not a bundle to serve; not considered"
                );
                continue;
            }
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
