//! Bundle-production orchestration shared by the CLI signer loop and the admin
//! signing API.
//!
//! This module turns a `(Config, CaConfig, RevocationSource)` into signed,
//! CMS-sealed bundle bytes — handling revocation snapshotting, anti-rollback
//! epoch derivation, signing-key source dispatch (ECDSA / ML-DSA × file / demo /
//! PKCS#11), seal materials, and responder-cert loading.
//!
//! It deliberately contains no interactive I/O: PKCS#11 PINs are resolved only
//! from config or the environment, never a terminal prompt. The CLI keeps its
//! own interactive PIN path for the one-shot `hoike sign` subcommand.

use std::collections::HashMap;
use std::path::PathBuf;
use std::sync::Arc;

use hoike_core::config::{CaConfig, Config};
use sha2::Digest as _;
use tracing::{info, warn};

use crate::mirror;
use crate::{
    CaIdentity, CompletenessProof, CrlSource, GenerationConfig, RevocationSource, SealKey,
};

/// Producer ID stamped into combined-mode bundles.
///
/// This string is part of the anti-rollback high-water-mark key, so the
/// background signer loop and the on-demand admin handler MUST use the same
/// value or they will derive divergent epochs for the same scope.
pub const COMBINED_PRODUCER_ID: &str = "hoike-combined";

/// Persistent revocation sources and their issuance mirrors, keyed by CA
/// label. Stateful sources (DogtagSync) persist their population and feed
/// position in the SQL mirror and must be shared, not rebuilt, between the
/// background loop and on-demand signing; [`PersistentSources::mirrors`]
/// exposes the same store handles to the read-only serial query surface —
/// one copy of truth.
#[derive(Default)]
pub struct PersistentSources {
    sources: HashMap<String, Box<dyn RevocationSource>>,
    mirrors: HashMap<String, Arc<mirror::Store>>,
    /// The signer lease this node keeps, when `[signer.lease]` is
    /// configured. With one, every pass takes its epoch from the lease and
    /// is published only once the lease has cleared it.
    lease: Option<Arc<hoike_core::lease::LeaseKeeper>>,
    /// Whether this node may still publish: see [`PublishGate`].
    gate: Option<PublishGate>,
}

/// Asked by a pass for each CA, before it starts on it and again before the
/// generation it signed is cleared and written: `Err` says why this node
/// must not publish now. A node's hold on signing is checked before a pass,
/// but a pass is long and a hold can land in the middle of one — a second
/// signer is seen while this one signs. What the pass has in hand is then
/// dropped, and the CAs it has not reached are not signed.
pub type PublishGate = Arc<dyn Fn() -> std::result::Result<(), String> + Send + Sync>;

impl PersistentSources {
    /// An empty set (the `HashMap::new` this type used to be).
    pub fn new() -> Self {
        Self::default()
    }

    /// Insert a persistent source for `label` (map semantics: replaces any
    /// previous source for the label).
    pub fn insert(
        &mut self,
        label: String,
        source: Box<dyn RevocationSource>,
    ) -> Option<Box<dyn RevocationSource>> {
        self.sources.insert(label, source)
    }

    /// The persistent source for `label`, if any.
    pub fn get(&self, label: &str) -> Option<&dyn RevocationSource> {
        self.sources.get(label).map(Box::as_ref)
    }

    /// The issuance mirror store per CA label — the same handles the source
    /// adapters write through, for read-only consumers.
    pub fn mirrors(&self) -> &HashMap<String, Arc<mirror::Store>> {
        &self.mirrors
    }

    /// Sign under `lease` from now on.
    pub fn set_lease(&mut self, lease: Arc<hoike_core::lease::LeaseKeeper>) {
        self.lease = Some(lease);
    }

    /// Ask `gate` before each CA of a pass is signed and before it is
    /// published.
    pub fn set_publish_gate(&mut self, gate: PublishGate) {
        self.gate = Some(gate);
    }

    /// The gate's answer for a generation of `label`. `signed`: the epoch of
    /// one that is signed and would now be published.
    fn may_publish(&self, label: &str, signed: Option<u64>) -> std::result::Result<(), String> {
        let Some(Err(why)) = self.gate.as_ref().map(|gate| gate()) else {
            return Ok(());
        };
        Err(match signed {
            None => format!("CA '{label}': not signed: {why}"),
            Some(epoch) => {
                tracing::warn!(
                    target: "audit",
                    event = "signer_generation_discarded",
                    ca = %label,
                    epoch,
                    reason = %why,
                    "a signed generation was discarded: this node was held while it was signing"
                );
                format!("CA '{label}': epoch {epoch} was signed but not published: {why}")
            }
        })
    }

    /// The signer lease this node keeps, if it is configured with one.
    pub fn lease(&self) -> Option<&Arc<hoike_core::lease::LeaseKeeper>> {
        self.lease.as_ref()
    }

    /// Register the issuance mirror for `label` (map semantics).
    pub fn insert_mirror(&mut self, label: String, store: Arc<mirror::Store>) {
        self.mirrors.insert(label, store);
    }
}

/// The lease scope of a CA: the key an edge's anti-rollback mark uses.
pub fn lease_scope(issuer_key_hash: &[u8]) -> String {
    format!("{COMBINED_PRODUCER_ID}:{}", hex::encode(issuer_key_hash))
}

/// The lease scope of a configured CA.
pub fn lease_scope_of(ca_config: &CaConfig) -> std::result::Result<String, String> {
    Ok(lease_scope(&sha2::Sha256::digest(decode_issuer_key(
        ca_config,
    )?)))
}

/// The lease this node keeps for the CAs it signs, over `store`: one scope
/// per CA with a source. `clock` is the node's own monotonic clock.
pub fn lease_keeper(
    config: &hoike_core::Config,
    store: Arc<dyn hoike_core::lease::LeaseStore>,
    clock: hoike_core::lease::Clock,
) -> std::result::Result<Option<Arc<hoike_core::lease::LeaseKeeper>>, String> {
    let Some(lease) = config.signer.lease.as_ref() else {
        return Ok(None);
    };
    let holder = lease
        .holder_name(config.gossip.as_ref())
        .ok_or("[signer.lease] needs holder, or gossip.node_name, to name this node")?;
    let mut scopes = Vec::new();
    for ca in config.ca.iter().filter(|ca| ca.source.is_some()) {
        scopes.push(lease_scope_of(ca).map_err(|e| format!("CA {}: {e}", ca.label))?);
    }
    Ok(Some(Arc::new(hoike_core::lease::LeaseKeeper::new(
        store,
        holder,
        scopes,
        std::time::Duration::from_secs(lease.ttl_secs),
        std::time::Duration::from_secs(lease.margin_secs),
        clock,
    ))))
}

/// Clear a sealed bundle for publication under the lease, if there is one.
/// An error means the bundle must be discarded: nothing has been written.
fn confirm_with_lease(
    lease: Option<&hoike_core::lease::LeaseKeeper>,
    ca_config: &CaConfig,
    signed: &SignedScope,
) -> std::result::Result<(), String> {
    let Some(lease) = lease else {
        return Ok(());
    };
    let bundle = ahu::Bundle::from_bytes(&signed.bytes)
        .map_err(|e| format!("CA '{}': produced bundle: {e}", signed.label))?;
    let digest = ahu::manifest_digest(&bundle.manifest_bytes);
    let scope = lease_scope_of(ca_config)?;
    lease
        .confirm(&scope, signed.epoch, &digest)
        .map_err(|refusal| {
            tracing::warn!(
                target: "audit",
                event = "signer_lease_discarded",
                ca = %signed.label,
                epoch = signed.epoch,
                reason = %refusal,
                "a signed generation was discarded: the lease did not clear it for publication"
            );
            format!(
                "CA '{}': epoch {} was signed but not published: {refusal}",
                signed.label, signed.epoch
            )
        })
}

/// Outcome of signing one CA scope.
#[derive(Debug, Clone)]
pub struct SignedScope {
    pub label: String,
    /// Serialized, CMS-sealed bundle bytes.
    pub bytes: Vec<u8>,
    pub entry_count: usize,
    /// Epoch assigned to this generation (persisted high-water + 1).
    pub epoch: u64,
    /// Why this generation was downgraded from the CA's configured
    /// completeness claim to `partial` (the reconciliation-bound failure);
    /// `None` when the configured claim held. Surfaced to callers for
    /// metrics and admin status; the audit event is emitted by
    /// [`sign_ca_scope`] itself. Not serialized — consumers project it
    /// into their own surfaces.
    pub completeness_downgrade: Option<String>,
    /// The generation's `bundle_id` (UUIDv7), read back from the manifest it
    /// was written into. Carried so the audit event and the admin response can
    /// name the artifact an operator will later find on disk, rather than only
    /// its (label, epoch) coordinates.
    pub bundle_id: uuid::Uuid,
    /// Set when the pass kept responses of the generation before it
    /// (`incremental_signing`): how many certificates it kept and signed.
    pub carried_forward: Option<CarryForward>,
    /// The serials the snapshot this generation was signed from reported
    /// revoked: what the generation states, whatever the source says by the
    /// time the pass has ended. `None` for a generation that was not signed
    /// from one whole snapshot (a delta pass keeps the responses of the
    /// generation before); [`revoked_in_generation`] reads those.
    pub revoked: Option<std::collections::BTreeSet<crate::source::SerialBytes>>,
}

impl SignedScope {
    /// Certificates this pass signed and certificates whose responses it kept
    /// from the generation before: all and none for a whole pass.
    pub fn signed_and_kept(&self) -> (usize, usize) {
        match self.carried_forward {
            Some(carried) => (carried.signed, carried.kept),
            None => (self.entry_count, 0),
        }
    }
}

/// How a generation made with `incremental_signing` was put together.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CarryForward {
    /// Certificates whose responses were kept from the generation before.
    pub kept: usize,
    /// Certificates signed in this pass.
    pub signed: usize,
}

/// Read a produced bundle's `bundle_id` without parsing index or data.
///
/// The signer has the serialized bytes, not the `Manifest` value (the manifest
/// is built inside `produce_bundle`), and parsing a whole multi-megabyte bundle
/// back just to learn 16 bytes would be wasteful — so this walks the header to
/// the manifest region and decodes only that.
fn bundle_id_of(bytes: &[u8]) -> std::result::Result<uuid::Uuid, String> {
    let mut cursor = bytes;
    let header = ahu::FileHeader::read_from(&mut cursor)
        .map_err(|e| format!("reading bundle header: {e}"))?;
    let start = usize::try_from(header.manifest_offset)
        .map_err(|_| "manifest offset out of range".to_string())?;
    let end = start
        .checked_add(header.manifest_length as usize)
        .filter(|end| *end <= bytes.len())
        .ok_or_else(|| "manifest region out of bounds".to_string())?;
    Ok(ahu::Manifest::from_cbor(&bytes[start..end])
        .map_err(|e| format!("decoding manifest: {e}"))?
        .bundle_id)
}

/// How a CA's CRL is fetched, when its source is a CRL configured by `url`.
/// Reads the issuer certificate and the optional TLS roots; contacts nothing.
pub fn crl_fetch_settings(
    config: &Config,
    ca_config: &CaConfig,
) -> std::result::Result<Option<crate::crl_fetch::CrlFetchSettings>, String> {
    let Some(hoike_core::config::SourceConfig::Crl {
        url: Some(url),
        issuer_cert,
        fetch_timeout_secs,
        max_bytes,
        ca_cert,
        ldap_bind_dn,
        ldap_bind_password_env,
        ldap_tls,
        ..
    }) = &ca_config.source
    else {
        return Ok(None);
    };
    let label = &ca_config.label;
    let issuer_path = issuer_cert.as_ref().ok_or_else(|| {
        format!("CA '{label}': CRL source requires issuer_cert for authentication")
    })?;
    let issuer_cert = std::fs::read(issuer_path).map_err(|e| {
        format!(
            "CA '{label}': read issuer certificate {}: {e}",
            issuer_path.display()
        )
    })?;
    let tls_roots = ca_cert
        .as_ref()
        .map(|path| {
            std::fs::read(path)
                .map_err(|e| format!("CA '{label}': read ca_cert {}: {e}", path.display()))
        })
        .transpose()?;
    Ok(Some(crate::crl_fetch::CrlFetchSettings {
        label: label.clone(),
        url: url.clone(),
        issuer_cert,
        cache_dir: Some(crate::crl_fetch::cache_dir(&config.storage.state_db)),
        timeout: std::time::Duration::from_secs(
            fetch_timeout_secs.unwrap_or(crate::crl_fetch::DEFAULT_FETCH_TIMEOUT_SECS),
        ),
        min_interval: std::time::Duration::from_secs(crate::crl_fetch::MIN_FETCH_INTERVAL),
        max_bytes: max_bytes.unwrap_or(crate::crl_fetch::DEFAULT_MAX_BYTES),
        tls_roots,
        ldap: crate::crl_fetch::LdapOptions {
            bind_dn: ldap_bind_dn.clone(),
            bind_password_env: ldap_bind_password_env.clone(),
            cleartext: ldap_tls.as_deref() == Some("none"),
        },
    }))
}

/// Build the persistent revocation sources for a config. Only stateful sources
/// (DogtagSync) are created here; stateless sources (CRL) are resolved fresh at
/// signing time. Each DogtagSync CA also gets its issuance mirror store opened
/// once and registered alongside the source.
pub fn create_persistent_sources(
    config: &Config,
) -> std::result::Result<PersistentSources, String> {
    create_persistent_sources_for(config, |_| true)
}

/// [`create_persistent_sources`] for the CAs `wanted` picks, for a caller
/// that signs some of them (`hoike sign --config --ca`). A CA left out has
/// no directory connection, mirror or cache opened for it, and a source of
/// its that cannot be set up is not this caller's failure.
#[allow(unused_mut)]
#[allow(unused_variables)]
// Without `dogtag-sync`, the match reduces to `_ => continue` (all arms diverge),
// making the trailing inserts unreachable. They ARE reached when the feature is on.
#[cfg_attr(not(feature = "dogtag-sync"), allow(unreachable_code))]
pub fn create_persistent_sources_for(
    config: &Config,
    wanted: impl Fn(&CaConfig) -> bool,
) -> std::result::Result<PersistentSources, String> {
    let mut sources = PersistentSources::new();
    for ca_config in &config.ca {
        if !wanted(ca_config) {
            continue;
        }
        let source_config = match &ca_config.source {
            Some(s) => s,
            None => continue,
        };
        let (source, mirror): (Box<dyn RevocationSource>, Option<Arc<mirror::Store>>) =
            match source_config {
                hoike_core::config::SourceConfig::Crl { url: Some(_), .. } => {
                    let settings = crl_fetch_settings(config, ca_config)?
                        .expect("a crl source with url has fetch settings");
                    let source = crate::crl_fetch::CrlUrlSource::new(settings)
                        .map_err(|e| format!("CA '{}': {e}", ca_config.label))?;
                    (Box::new(source), None)
                }
                #[cfg(feature = "dogtag-sync")]
                hoike_core::config::SourceConfig::DogtagSync {
                    ldap_url,
                    base_dn,
                    bind_dn,
                    bind_password,
                    bind_password_env,
                    cookie_path,
                    filter,
                    tls,
                    ca_cert,
                    feed,
                    reconcile_secs,
                    mirror_backend,
                    mirror_dsn_env,
                    mirror_tls_ca,
                    mirror_tls_cert,
                    mirror_tls_key,
                } => {
                    let password = resolve_ldap_password(
                        bind_password.as_deref(),
                        bind_password_env.as_deref(),
                    )?;
                    let cookie = cookie_path.clone().unwrap_or_else(|| {
                        config
                            .storage
                            .state_db
                            .join(format!("sync-{}.json", ca_config.label))
                    });
                    let backend = mirror_backend.as_deref().unwrap_or("sqlite");
                    let mirror_dsn =
                        resolve_mirror_dsn(mirror_dsn_env.as_deref(), &ca_config.label)?;
                    #[cfg_attr(
                        not(any(feature = "mirror-postgres", feature = "mirror-mariadb")),
                        allow(unused_variables)
                    )]
                    let mirror_tls = mirror::MirrorTls {
                        ca: mirror_tls_ca.clone(),
                        client_cert: mirror_tls_cert.clone(),
                        client_key: mirror_tls_key.clone(),
                    };
                    let store = match backend {
                        // One SQLite database per CA label under the state
                        // directory (one writer per state directory); the
                        // backend creates parent directories.
                        "sqlite" => {
                            let path = config
                                .storage
                                .state_db
                                .join("mirror")
                                .join(format!("{}.sqlite3", ca_config.label));
                            mirror::Store::open_sqlite(&path)
                                .map_err(|e| format!("CA '{}': {e}", ca_config.label))?
                        }
                        // PostgreSQL connects to the DSN resolved from
                        // mirror_dsn_env above (config validation requires
                        // it for non-sqlite backends; the defensive error
                        // covers programmatically built configs).
                        #[cfg(feature = "mirror-postgres")]
                        "postgres" => {
                            let dsn = mirror_dsn.as_deref().ok_or_else(|| {
                                format!(
                                    "CA '{}': mirror_backend 'postgres' requires mirror_dsn_env",
                                    ca_config.label
                                )
                            })?;
                            mirror::Store::open_postgres(dsn, &mirror_tls)
                                .map_err(|e| format!("CA '{}': {e}", ca_config.label))?
                        }
                        // MariaDB connects to the same kind of resolved
                        // DSN, behind its own feature.
                        #[cfg(feature = "mirror-mariadb")]
                        "mariadb" => {
                            let dsn = mirror_dsn.as_deref().ok_or_else(|| {
                                format!(
                                    "CA '{}': mirror_backend 'mariadb' requires mirror_dsn_env",
                                    ca_config.label
                                )
                            })?;
                            mirror::Store::open_mariadb(dsn, &mirror_tls)
                                .map_err(|e| format!("CA '{}': {e}", ca_config.label))?
                        }
                        // Any other backend — or a known backend compiled
                        // without its feature — is a configuration error,
                        // never a silent fallback to sqlite.
                        other => {
                            return Err(format!(
                                "CA '{}': mirror_backend '{other}' requires --features mirror-{other}",
                                ca_config.label
                            ));
                        }
                    };
                    let store = Arc::new(store);
                    let sync_config = crate::DogtagSyncConfig {
                        ldap_url: ldap_url.clone(),
                        base_dn: base_dn.clone(),
                        bind_dn: bind_dn.clone(),
                        bind_password: password,
                        cookie_path: cookie,
                        filter: filter
                            .clone()
                            .unwrap_or_else(|| "(objectClass=certificateRecord)".into()),
                        tls: tls.clone(),
                        ca_cert: ca_cert.clone(),
                        feed: crate::dogtag_sync::FeedKind::from_config(feed.as_deref())
                            .map_err(|e| format!("CA '{}': {e}", ca_config.label))?,
                        reconcile_secs: *reconcile_secs,
                        mirror_backend: backend.to_string(),
                        mirror_dsn,
                    };
                    (
                        Box::new(crate::DogtagSyncSource::new(sync_config, store.clone())),
                        Some(store),
                    )
                }
                // CRL and other stateless sources are created fresh each pass.
                _ => continue,
            };
        sources.insert(ca_config.label.clone(), source);
        if let Some(store) = mirror {
            sources.insert_mirror(ca_config.label.clone(), store);
        }
    }
    Ok(sources)
}

/// Resolve the mirror DSN from its environment variable (never the config
/// file — the same secret-indirection pattern as the LDAP bind password).
/// Errors when the config names a variable that is not set.
#[cfg(feature = "dogtag-sync")]
fn resolve_mirror_dsn(
    dsn_env: Option<&str>,
    ca_label: &str,
) -> std::result::Result<Option<String>, String> {
    match dsn_env {
        None => Ok(None),
        Some(var) => std::env::var(var).map(Some).map_err(|_| {
            format!(
                "CA '{ca_label}': mirror DSN env var '{var}' not set. \
                 Set it or use the sqlite backend."
            )
        }),
    }
}

/// Resolve the revocation source for a CA: prefer the shared persistent source,
/// otherwise build a fresh stateless one (CRL). Returns an owned box for the
/// fresh case so the caller can hold it alongside the borrowed persistent case.
fn resolve_source<'a>(
    ca_config: &CaConfig,
    persistent_sources: &'a PersistentSources,
    fresh_holder: &'a mut Option<Box<dyn RevocationSource>>,
) -> std::result::Result<&'a dyn RevocationSource, String> {
    if let Some(source) = persistent_sources.get(&ca_config.label) {
        return Ok(source);
    }

    let source_config = ca_config
        .source
        .as_ref()
        .ok_or_else(|| format!("CA '{}': no revocation source configured", ca_config.label))?;

    let fresh: Box<dyn RevocationSource> = match source_config {
        hoike_core::config::SourceConfig::Crl {
            path, issuer_cert, ..
        } => {
            // A crl source with `url` is persistent (`create_persistent_sources`)
            // and was returned above.
            let path = path.as_ref().ok_or_else(|| {
                format!(
                    "CA '{}': a crl source with url must be created with the persistent \
                     sources",
                    ca_config.label
                )
            })?;
            let crl_data = std::fs::read(path)
                .map_err(|e| format!("failed to read CRL {}: {e}", path.display()))?;
            let source = CrlSource::from_bytes(crl_data).map_err(|e| format!("CRL parse: {e}"))?;
            let issuer_path = issuer_cert.as_ref().ok_or_else(|| {
                format!(
                    "CA '{}': CRL source requires issuer_cert for authentication",
                    ca_config.label
                )
            })?;
            let issuer =
                std::fs::read(issuer_path).map_err(|e| format!("read issuer certificate: {e}"))?;
            Box::new(
                source
                    .with_issuer_certificate(&issuer)
                    .map_err(|e| format!("issuer certificate: {e}"))?,
            )
        }
        #[cfg(feature = "dogtag-sync")]
        hoike_core::config::SourceConfig::DogtagSync { .. } => {
            return Err(format!(
                "CA '{}': DogtagSync source must be persistent but was not found",
                ca_config.label
            ));
        }
        #[cfg(not(feature = "dogtag-sync"))]
        hoike_core::config::SourceConfig::DogtagSync { .. } => {
            return Err("dogtag-sync requires the 'dogtag-sync' feature flag".into());
        }
    };
    *fresh_holder = Some(fresh);
    Ok(fresh_holder.as_ref().unwrap().as_ref())
}

/// The completeness claim is proven per generation. An
/// authoritative-complete claim needs the source's proof; a source whose
/// delete view aged past its reconciliation bound downgrades this generation
/// to the existing partial value — loudly, via the audit target and the
/// returned reason — rather than refusing to sign or silently keeping the
/// claim (no manifest format change: mixed fleets need no rollout).
fn prove_completeness(
    ca_config: &CaConfig,
    source: &dyn RevocationSource,
) -> std::result::Result<(ahu::Completeness, Option<String>), String> {
    Ok(match ca_config.completeness.as_str() {
        "authoritative-complete" => match source.completeness() {
            CompletenessProof::Authoritative => (ahu::Completeness::AuthoritativeComplete, None),
            CompletenessProof::StaleReconcile {
                bound_secs,
                age_secs,
            } => {
                // hoike-sign cannot use hoike-server's `audit!` macro; the
                // audit event is emitted on the `audit` tracing target
                // directly.
                tracing::warn!(
                    target: "audit",
                    event = "completeness_downgraded",
                    ca = %ca_config.label,
                    bound_secs,
                    age_secs,
                    "delete view older than the reconciliation bound; \
                     generation downgraded to partial"
                );
                (
                    ahu::Completeness::Partial,
                    Some(format!(
                        "delete view age {age_secs}s exceeds the reconciliation \
                         bound {bound_secs}s; downgraded to partial"
                    )),
                )
            }
            CompletenessProof::Partial => {
                return Err(format!(
                    "CA '{}': source cannot prove authoritative completeness; configure partial",
                    ca_config.label
                ));
            }
        },
        "partial" => (ahu::Completeness::Partial, None),
        other => return Err(format!("unknown completeness: {other}")),
    })
}

/// Produce a signed bundle for one CA scope from an already-resolved revocation
/// source. Pure with respect to the filesystem for the *bundle* (does not write
/// the `.ahu`); it does read the state store to derive the epoch.
pub fn sign_ca_scope(
    config: &Config,
    ca_config: &CaConfig,
    source: &dyn RevocationSource,
) -> std::result::Result<SignedScope, String> {
    sign_ca_scope_under(config, ca_config, source, None)
}

/// The epoch of the next generation and the digest it follows: from the
/// lease when there is one, else from this node's own high-water mark.
fn next_epoch(
    config: &Config,
    issuer_key_bytes: &[u8],
    lease: Option<&hoike_core::lease::LeaseKeeper>,
) -> std::result::Result<(u64, Option<[u8; 32]>), String> {
    let state_db_path = config.storage.state_db.join("state.json");
    let store =
        hoike_core::StateStore::open(&state_db_path).map_err(|e| format!("state store: {e}"))?;
    let issuer_key_hash = sha2::Sha256::digest(issuer_key_bytes);
    let issuer_key_hash_hex = hex::encode(issuer_key_hash);
    let high_water = store
        .get_high_water(COMBINED_PRODUCER_ID, &issuer_key_hash_hex)
        .unwrap_or(0);
    // The generation this one follows is the one recorded at the high-water
    // mark the epoch was derived from — the two are written as a pair.
    // Chained, an edge holding that generation sees a second signer as a
    // break in the chain, not only as a same-epoch clash.
    let local = store.get_manifest_digest(COMBINED_PRODUCER_ID, &issuer_key_hash_hex);
    let (epoch, follows) = match lease {
        None => (high_water.saturating_add(1), local),
        Some(lease) => {
            // Under a lease the store's counter is the epoch, and what it
            // last cleared is what this generation follows — which this node
            // may never have held. Until the store has cleared anything, the
            // local record stands in.
            let issued = lease
                .issue(&lease_scope(&issuer_key_hash), high_water)
                .map_err(|refusal| format!("no epoch was issued: {refusal}"))?;
            if issued.follows.is_none() {
                // The store has cleared nothing for this CA: it is new, or
                // was emptied. Only this node's own mark stood between the
                // epoch just issued and one the fleet already holds, so say
                // what that mark was.
                tracing::warn!(
                    target: "audit",
                    event = "signer_lease_first_generation",
                    scope = %lease_scope(&issuer_key_hash),
                    epoch = issued.epoch,
                    own_mark = high_water,
                    "the lease store has cleared no generation of this CA yet: this epoch \
                     follows this node's own mark, which must be level with the fleet"
                );
            }
            (issued.epoch, issued.follows.or(local))
        }
    };
    Ok((epoch, follows))
}

/// [`sign_ca_scope`] with the epoch taken from `lease`.
fn sign_ca_scope_under(
    config: &Config,
    ca_config: &CaConfig,
    source: &dyn RevocationSource,
    lease: Option<&hoike_core::lease::LeaseKeeper>,
) -> std::result::Result<SignedScope, String> {
    // Everything that does not depend on the revocation source is loaded and
    // checked first, through the same function `hoike check` and the startup
    // preflight call (C18): cryptographic policy, the CertID digests, the
    // signing key, the responder certificate, the seal pair and live-nonce
    // material. A configuration error is therefore reported the same way by
    // all three, and before the source is touched.
    let material = load_scope_material(&config.crypto, ca_config)?;
    let ca = material.ca.clone();

    let mut snapshot = source
        .snapshot(&ca)
        .map_err(|e| format!("snapshot failed for {}: {e}", ca_config.label))?;
    let entry_count = snapshot.entries.len();

    // Which responses of the generation this node holds can stay. Decided
    // before the epoch is taken, so a pass that ends here uses none up.
    let plan = if ca_config.incremental_signing {
        plan_carry_forward(config, ca_config, &material, &snapshot, lease)?
    } else {
        None
    };

    // Derive epoch from the persisted high-water mark or the lease — never
    // from wall-clock time, which can step backward (NTP correction, VM
    // restore) and permanently lock out mirrors.
    let (epoch, follows) = next_epoch(config, &ca.issuer_key_bytes, lease)?;
    let prev_manifest_digest = config.signer.chain_generations.then_some(follows).flatten();
    // The lease last cleared a generation this node does not hold: nothing
    // here is the generation to build on.
    let plan = plan.filter(|plan| {
        lease.is_none() || follows == Some(ahu::manifest_digest(&plan.base.manifest_bytes))
    });

    let (completeness, completeness_downgrade) = prove_completeness(ca_config, source)?;

    let gen_config = GenerationConfig {
        producer_id: COMBINED_PRODUCER_ID.into(),
        epoch,
        validity_secs: ca_config.validity_secs,
        jitter_secs: ca_config.jitter_secs,
        certid_compat: material.certid_compat,
        completeness,
        archive_cutoff_secs: ca_config.archive_cutoff_secs,
        prev_manifest_digest,
        sign_threads: config.signer.sign_threads,
        ..Default::default()
    };

    let label = &ca_config.label;
    let mut carried = None;
    let mut bundle_bytes = None;
    let mut material = Some(material);
    if let (Some(plan), Some(patch_material)) = (plan, material.take()) {
        let seal = (
            patch_material.seal_key.clone(),
            patch_material.seal_cert_der.clone(),
        );
        // Sign what is not kept, as a bundle of its own, and put the two
        // together under one manifest and one seal. Every kept response was
        // checked against this snapshot, so the result says what a whole
        // pass would have said.
        let all = std::mem::take(&mut snapshot.entries);
        snapshot.entries = all
            .iter()
            .filter(|(serial, _)| plan.sign.contains(*serial))
            .map(|(serial, status)| (serial.clone(), status.clone()))
            .collect();
        let signed = snapshot.entries.len();
        let patch_bytes = produce_scope_bundle(ca_config, patch_material, &snapshot, &gen_config)?;
        snapshot.entries = all;
        match carry_forward_onto(&plan, &patch_bytes, &seal.0, &seal.1) {
            Ok(bytes) => {
                carried = Some(CarryForward {
                    kept: plan.kept_certificates,
                    signed,
                });
                bundle_bytes = Some(bytes);
            }
            // Signed by another certificate or algorithm than what would be
            // kept, for one: this generation is signed whole.
            Err(reason) => warn!(
                ca = label,
                reason, "incremental pass not possible, signing a whole generation"
            ),
        }
    }
    let bundle_bytes = match bundle_bytes {
        Some(bytes) => bytes,
        None => {
            let material = match material {
                Some(material) => material,
                None => load_scope_material(&config.crypto, ca_config)?,
            };
            produce_scope_bundle(ca_config, material, &snapshot, &gen_config)?
        }
    };
    let bundle_id = bundle_id_of(&bundle_bytes)?;
    if let Some(carried) = carried {
        info!(
            ca = label,
            epoch,
            kept = carried.kept,
            signed = carried.signed,
            "incremental pass: kept responses of the current generation"
        );
    }
    Ok(SignedScope {
        label: label.clone(),
        entry_count,
        epoch,
        bytes: bundle_bytes,
        completeness_downgrade,
        bundle_id,
        carried_forward: carried,
        revoked: Some(
            snapshot
                .entries
                .iter()
                .filter(|(_, status)| matches!(status, crate::CertificateStatus::Revoked { .. }))
                .map(|(serial, _)| serial.clone())
                .collect(),
        ),
    })
}

/// Put the records a plan keeps and the records just signed into one sealed
/// bundle. Refuses when the two were not signed the same way — another
/// responder certificate, another algorithm, other response forms — since a
/// generation has one signer.
fn carry_forward_onto(
    plan: &CarryPlan,
    patch_bytes: &[u8],
    seal_key: &crate::SealKey,
    seal_cert_der: &[u8],
) -> std::result::Result<Vec<u8>, String> {
    let patch =
        ahu::Bundle::from_bytes(patch_bytes).map_err(|e| format!("produced records: {e}"))?;
    let mut discriminators = std::collections::BTreeSet::new();
    let mut profiles = std::collections::BTreeSet::new();
    for record in &patch.index {
        discriminators.insert(record.discriminator);
        if profiles.len() < 2 {
            let data = patch
                .entry_bytes(record)
                .ok_or("a produced record has no response")?;
            profiles.insert(
                crate::generate::signer_profile(data)
                    .ok_or("a produced response does not parse")?,
            );
        }
    }
    if discriminators != plan.discriminators || profiles != plan.profiles {
        return Err(
            "the current generation was signed with another certificate or algorithm".into(),
        );
    }
    ahu::carry_forward(&plan.base, &patch, &plan.keep, plan.kept, |manifest| {
        crate::create_cms_seal(manifest, seal_key, seal_cert_der)
            .map_err(|e| ahu::AhuError::Write(e.to_string()))
    })
    .map_err(|e| e.to_string())
}

/// What an incremental pass keeps of the generation before it.
struct CarryPlan {
    base: ahu::Bundle,
    /// The records kept.
    keep: std::collections::BTreeSet<ahu::RecordKey>,
    kept: ahu::KeptValidity,
    kept_certificates: usize,
    /// The certificates to sign.
    sign: std::collections::BTreeSet<crate::source::SerialBytes>,
    /// The response forms the base holds for each entry key.
    discriminators: std::collections::BTreeSet<u16>,
    /// Who signed the kept responses ([`crate::generate::signer_profile`]).
    profiles: std::collections::BTreeSet<[u8; 32]>,
}

/// The generation this node last committed for a CA, when it is one this
/// signer can build the next on: its own, and a full bundle.
fn committed_base(
    config: &Config,
    label: &str,
    ca: &CaIdentity,
) -> std::result::Result<Option<ahu::Bundle>, String> {
    let base_path = {
        let store = hoike_core::StateStore::open(&config.storage.state_db.join("state.json"))
            .map_err(|e| format!("state store: {e}"))?;
        let issuer_key_hash_hex = hex::encode(sha2::Sha256::digest(&ca.issuer_key_bytes));
        if store
            .get_high_water(COMBINED_PRODUCER_ID, &issuer_key_hash_hex)
            .is_none()
        {
            return Ok(None);
        }
        store.active_bundle_path(label).map(PathBuf::from)
    };
    let Some(base_path) = base_path else {
        return Ok(None);
    };
    let base = ahu::Bundle::from_file(&base_path).map_err(|e| {
        format!(
            "CA '{label}': committed generation {}: {e}",
            base_path.display()
        )
    })?;
    Ok((base.manifest.producer_id == COMBINED_PRODUCER_ID
        && base.manifest.bundle_type == ahu::BundleType::Full)
        .then_some(base))
}

/// Decide what a pass with `incremental_signing` keeps.
///
/// A certificate's responses are kept when the committed generation has one
/// for every form the certificate is served in, each says exactly what
/// `snapshot` says now, and each has at least half of the validity a response
/// signed now would get. Everything else is signed: a status that changed, a
/// certificate the generation does not know, a response in its second half.
/// A certificate no longer in the snapshot is neither kept nor signed.
///
/// The half is the trade: a response is signed about twice as often as its
/// validity strictly requires, and a generation always has at least half of
/// its validity ahead of it, which is how long edges go on answering if this
/// signer stops.
///
/// After a whole pass every response reaches its half at the same moment. So
/// each pass also signs the oldest of what it would keep, up to the number
/// that renews everything once per half validity at this `batch_interval`;
/// over one period that spreads the work evenly across passes.
///
/// `None`: sign a whole generation — there is nothing to build on, or
/// nothing would be kept.
fn plan_carry_forward(
    config: &Config,
    ca_config: &CaConfig,
    material: &ScopeMaterial,
    snapshot: &crate::StatusSnapshot,
    lease: Option<&hoike_core::lease::LeaseKeeper>,
) -> std::result::Result<Option<CarryPlan>, String> {
    let label = &ca_config.label;
    let ca = &material.ca;
    // A new holder's first generation is a whole one: it reads the source
    // afresh rather than building on what the last holder left.
    if let Some(lease) = lease {
        if lease.is_fresh(&lease_scope(&sha2::Sha256::digest(&ca.issuer_key_bytes))) {
            return Ok(None);
        }
    }
    let Some(base) = committed_base(config, label, ca)? else {
        return Ok(None);
    };
    if !base_is_this_signers(&base, material) {
        return Ok(None);
    }
    let now = crate::source::unix_now().map_err(|e| e.to_string())?;
    let fresh_end = crate::generate::fresh_validity_end(snapshot, ca_config.validity_secs)
        .map_err(|e| format!("CA '{label}': {e}"))?;
    let Some(horizon) = fresh_end.checked_sub(now).filter(|left| *left > 1) else {
        return Ok(None);
    };
    let half = horizon / 2;
    let keep_until = now + half;

    let mut stored: std::collections::HashMap<ahu::RecordKey, &[u8]> =
        std::collections::HashMap::with_capacity(base.index.len());
    let mut discriminators = std::collections::BTreeSet::new();
    for record in &base.index {
        let Some(data) = base.entry_bytes(record) else {
            return Ok(None);
        };
        stored.insert((record.entry_key, record.discriminator), data);
        discriminators.insert(record.discriminator);
    }

    let wanted = crate::generate::entry_keys(
        ca,
        snapshot,
        material.certid_compat,
        ca_config.archive_cutoff_secs,
    )
    .map_err(|e| format!("CA '{label}': {e}"))?;
    let total = wanted.len();
    // (earliest nextUpdate, earliest thisUpdate, serial, its records)
    let mut keepable: Vec<(u64, u64, crate::source::SerialBytes, Vec<ahu::RecordKey>)> = Vec::new();
    let mut sign = std::collections::BTreeSet::new();
    for (serial, keys) in wanted {
        let status = &snapshot.entries[&serial];
        let mut records = Vec::with_capacity(keys.len() * discriminators.len());
        let (mut this_update, mut next_update) = (u64::MAX, u64::MAX);
        let mut held = !discriminators.is_empty();
        'records: for key in &keys {
            for discriminator in &discriminators {
                let record = (*key, *discriminator);
                let validity = stored
                    .get(&record)
                    .and_then(|data| crate::generate::response_validity(data, &serial, status));
                let Some((this, next)) = validity else {
                    held = false;
                    break 'records;
                };
                this_update = this_update.min(this);
                next_update = next_update.min(next);
                records.push(record);
            }
        }
        if held && next_update >= keep_until && this_update <= now {
            keepable.push((next_update, this_update, serial, records));
        } else {
            sign.insert(serial);
        }
    }

    // Spread renewal: the oldest first, up to this pass's share.
    let share = (total as u128 * ca_config.batch_interval as u128).div_ceil(half.max(1) as u128);
    let extra = usize::try_from(share)
        .unwrap_or(usize::MAX)
        .saturating_sub(sign.len())
        .min(keepable.len());
    keepable.sort();
    for (_, _, serial, _) in keepable.drain(..extra) {
        sign.insert(serial);
    }
    if keepable.is_empty() {
        return Ok(None);
    }

    let kept = ahu::KeptValidity {
        this_update_min: keepable.iter().map(|k| k.1).min().unwrap_or(now),
        next_update_min: keepable.iter().map(|k| k.0).min().unwrap_or(fresh_end),
        next_update_max: keepable.iter().map(|k| k.0).max().unwrap_or(fresh_end),
    };
    let kept_certificates = keepable.len();
    let keep: std::collections::BTreeSet<ahu::RecordKey> = keepable
        .into_iter()
        .flat_map(|(_, _, _, records)| records)
        .collect();
    let mut profiles = std::collections::BTreeSet::new();
    for record in &keep {
        match crate::generate::signer_profile(stored[record]) {
            Some(profile) => profiles.insert(profile),
            None => return Ok(None),
        };
    }
    drop(stored);
    Ok(Some(CarryPlan {
        base,
        keep,
        kept,
        kept_certificates,
        sign,
        discriminators,
        profiles,
    }))
}

/// A generation produced by re-signing only some certificates, in both the
/// forms it is published in.
#[derive(Debug, Clone)]
pub struct SignedDelta {
    /// The full bundle of the new generation.
    pub scope: SignedScope,
    /// The delta from the generation before it to that bundle.
    pub delta: Vec<u8>,
    /// How many certificates were signed for it.
    pub signed_serials: usize,
}

/// The least validity a kept response must still have for a generation to be
/// built on it.
const MIN_BASE_VALIDITY_SECS: u64 = 300;

/// Produce the next generation for one CA scope by signing only `changed`
/// and keeping every other response of the generation this node holds.
///
/// The result is an ordinary sealed full bundle — the next epoch, chained
/// like any other when `signer.chain_generations` is on — together with the
/// delta that turns the previous generation into it. The kept responses are
/// not re-signed, so the new generation is valid no longer than the previous
/// one was, and it knows of no certificate the previous one did not: the
/// next scheduled pass renews both.
///
/// `Ok(None)` when there is nothing to build on — no committed generation,
/// one this signer did not produce, one signed under another algorithm, or
/// one about to expire — and the caller should sign a whole generation
/// instead.
pub fn sign_ca_scope_delta(
    config: &Config,
    ca_config: &CaConfig,
    source: &dyn RevocationSource,
    changed: &std::collections::BTreeSet<crate::source::SerialBytes>,
) -> std::result::Result<Option<SignedDelta>, String> {
    sign_ca_scope_delta_under(config, ca_config, source, changed, None)
}

/// [`sign_ca_scope_delta`] with the epoch taken from `lease`.
fn sign_ca_scope_delta_under(
    config: &Config,
    ca_config: &CaConfig,
    source: &dyn RevocationSource,
    changed: &std::collections::BTreeSet<crate::source::SerialBytes>,
    lease: Option<&hoike_core::lease::LeaseKeeper>,
) -> std::result::Result<Option<SignedDelta>, String> {
    let label = &ca_config.label;
    let material = load_scope_material(&config.crypto, ca_config)?;
    let ca = material.ca.clone();
    let (seal_key, seal_cert) = (material.seal_key.clone(), material.seal_cert_der.clone());

    // A new holder's first generation is a whole one: it reads the source
    // afresh rather than building on what the last holder left.
    if let Some(lease) = lease {
        if lease.is_fresh(&lease_scope(&sha2::Sha256::digest(&ca.issuer_key_bytes))) {
            return Ok(None);
        }
    }
    let Some(base) = committed_base(config, label, &ca)? else {
        return Ok(None);
    };
    let now = crate::source::unix_now().map_err(|e| e.to_string())?;
    if base.manifest.window.next_update_min <= now.saturating_add(MIN_BASE_VALIDITY_SECS)
        || !base_is_this_signers(&base, &material)
    {
        return Ok(None);
    }

    let mut snapshot = source
        .snapshot(&ca)
        .map_err(|e| format!("snapshot failed for {label}: {e}"))?;
    snapshot
        .entries
        .retain(|serial, _| changed.contains(serial));
    if snapshot.entries.is_empty() {
        return Ok(None);
    }
    // The new responses expire with the kept ones, so the generation has one
    // end of validity and the next scheduled pass replaces all of it.
    let base_end = base.manifest.window.next_update_min;
    snapshot.next_update = Some(
        snapshot
            .next_update
            .map_or(base_end, |end| end.min(base_end)),
    );

    // A generation built on a partial one is partial: the kept responses
    // are the earlier generation's view of the CA.
    let (mut completeness, completeness_downgrade) = prove_completeness(ca_config, source)?;
    if base
        .manifest
        .ca_scopes
        .iter()
        .any(|scope| scope.completeness == ahu::Completeness::Partial)
    {
        completeness = ahu::Completeness::Partial;
    }

    // Last of all, so that none of the ways out above uses up an epoch.
    let (epoch, follows) = next_epoch(config, &ca.issuer_key_bytes, lease)?;
    if lease.is_some() && follows != Some(ahu::manifest_digest(&base.manifest_bytes)) {
        // The lease last cleared a generation this node does not hold.
        return Ok(None);
    }
    let prev_manifest_digest = config.signer.chain_generations.then_some(follows).flatten();

    let gen_config = GenerationConfig {
        producer_id: COMBINED_PRODUCER_ID.into(),
        epoch,
        validity_secs: ca_config.validity_secs,
        jitter_secs: 0,
        certid_compat: material.certid_compat,
        completeness,
        archive_cutoff_secs: 0,
        prev_manifest_digest,
        sign_threads: config.signer.sign_threads,
        ..Default::default()
    };
    let signed_serials = snapshot.entries.len();
    let patch_bytes = produce_scope_bundle(ca_config, material, &snapshot, &gen_config)?;
    let patch = ahu::Bundle::from_bytes(&patch_bytes)
        .map_err(|e| format!("CA '{label}': produced records: {e}"))?;
    // A generation has one signer and one way of signing, and the manifest
    // does not say which (`signature_algorithm` is not filled in), so
    // `overlay` cannot tell. `base_is_this_signers` has held one response of
    // the base to the key and certificate; the same key under another
    // `sig_alg` passes that. Every generation this signer makes is of one
    // profile throughout, so one response of the base stands for all of it.
    let profile_of = |bundle: &ahu::Bundle| {
        let mut profiles = std::collections::BTreeSet::new();
        for record in &bundle.index {
            profiles.insert(
                bundle
                    .entry_bytes(record)
                    .and_then(crate::generate::signer_profile),
            );
        }
        profiles
    };
    let base_profile = base
        .index
        .iter()
        .find_map(|record| base.entry_bytes(record))
        .and_then(crate::generate::signer_profile);
    let discriminators = |bundle: &ahu::Bundle| {
        bundle
            .index
            .iter()
            .map(|record| record.discriminator)
            .collect::<std::collections::BTreeSet<_>>()
    };
    if base_profile.is_none()
        || profile_of(&patch) != std::collections::BTreeSet::from([base_profile])
        || discriminators(&patch) != discriminators(&base)
    {
        warn!(
            ca = label,
            "the current generation was signed with another algorithm or in other response \
             forms; no delta is built on it"
        );
        return Ok(None);
    }

    let seal = |manifest: &[u8]| {
        crate::create_cms_seal(manifest, &seal_key, &seal_cert)
            .map_err(|e| ahu::AhuError::Write(e.to_string()))
    };
    let target_bytes = ahu::overlay(&base, &patch, seal)
        .map_err(|e| format!("CA '{label}': building on the current generation: {e}"))?;
    let target = ahu::Bundle::from_bytes(&target_bytes)
        .map_err(|e| format!("CA '{label}': produced bundle: {e}"))?;
    let delta = ahu::build_delta(&base, &target, seal)
        .map_err(|e| format!("CA '{label}': building the delta: {e}"))?;

    Ok(Some(SignedDelta {
        scope: SignedScope {
            label: label.clone(),
            entry_count: target.index.len(),
            epoch,
            bundle_id: target.manifest.bundle_id,
            bytes: target_bytes,
            completeness_downgrade,
            carried_forward: None,
            revoked: None,
        },
        delta,
        signed_serials,
    }))
}

/// [`sign_ca_scope_delta`], resolving the source and publishing both files:
/// the full bundle at the CA's bundle path and the delta beside it.
pub fn sign_and_write_scope_delta(
    config: &Config,
    persistent_sources: &PersistentSources,
    ca_config: &CaConfig,
    changed: &std::collections::BTreeSet<crate::source::SerialBytes>,
) -> std::result::Result<Option<SignedDelta>, String> {
    let mut fresh_holder: Option<Box<dyn RevocationSource>> = None;
    let source = resolve_source(ca_config, persistent_sources, &mut fresh_holder)?;
    let lease = persistent_sources.lease().map(Arc::as_ref);
    persistent_sources.may_publish(&ca_config.label, None)?;
    let Some(signed) = sign_ca_scope_delta_under(config, ca_config, source, changed, lease)? else {
        return Ok(None);
    };
    persistent_sources.may_publish(&signed.scope.label, Some(signed.scope.epoch))?;
    confirm_with_lease(lease, ca_config, &signed.scope)?;
    let path = write_bundle(config, &signed.scope.label, &signed.scope.bytes)?;
    let delta_path = config
        .delta_destination(&signed.scope.label)
        .map_err(|e| e.to_string())?;
    write_bundle_atomic(&delta_path, &signed.delta)?;
    info!(
        ca = signed.scope.label,
        epoch = signed.scope.epoch,
        bundle_id = %signed.scope.bundle_id,
        entries = signed.scope.entry_count,
        signed = signed.signed_serials,
        size = signed.scope.bytes.len(),
        delta_size = signed.delta.len(),
        path = %path.display(),
        delta_path = %delta_path.display(),
        "bundle and delta produced (CMS sealed)"
    );
    Ok(Some(signed))
}

/// Snapshot a CA scope and return the set of currently-revoked serials, without
/// signing or writing anything. Used by the signer loop's urgent-revocation
/// detector to diff against the previously-known revoked set between scheduled
/// passes. Reuses the shared persistent source so a syncrepl cookie is not reset.
pub fn revoked_serials_for_scope(
    ca_config: &CaConfig,
    persistent_sources: &PersistentSources,
) -> std::result::Result<std::collections::BTreeSet<crate::source::SerialBytes>, String> {
    let ca = CaIdentity {
        label: ca_config.label.clone(),
        issuer_name_der: decode_issuer_name(ca_config)?,
        issuer_key_bytes: decode_issuer_key(ca_config)?,
    };
    let mut fresh_holder: Option<Box<dyn RevocationSource>> = None;
    let source = resolve_source(ca_config, persistent_sources, &mut fresh_holder)?;
    let snapshot = source
        .snapshot(&ca)
        .map_err(|e| format!("snapshot failed for {}: {e}", ca_config.label))?;
    Ok(snapshot
        .entries
        .into_iter()
        .filter_map(|(serial, status)| {
            matches!(status, crate::CertificateStatus::Revoked { .. }).then_some(serial)
        })
        .collect())
}

/// The serials the source reports revoked that need no off-cycle pass on a
/// node holding `bundle`: the bundle states them revoked
/// ([`revoked_in_generation`]), or a pass would leave them out
/// (`archive_cutoff_secs`). Where the urgent-revocation detector starts
/// after a restart.
pub fn revoked_serials_held(
    ca_config: &CaConfig,
    persistent_sources: &PersistentSources,
    bundle: &ahu::Bundle,
) -> std::result::Result<std::collections::BTreeSet<crate::source::SerialBytes>, String> {
    let ca = CaIdentity {
        label: ca_config.label.clone(),
        issuer_name_der: decode_issuer_name(ca_config)?,
        issuer_key_bytes: decode_issuer_key(ca_config)?,
    };
    let mut fresh_holder: Option<Box<dyn RevocationSource>> = None;
    let source = resolve_source(ca_config, persistent_sources, &mut fresh_holder)?;
    let snapshot = source
        .snapshot(&ca)
        .map_err(|e| format!("snapshot failed for {}: {e}", ca_config.label))?;
    let reported: std::collections::BTreeSet<crate::source::SerialBytes> = snapshot
        .entries
        .iter()
        .filter(|(_, status)| matches!(status, crate::CertificateStatus::Revoked { .. }))
        .map(|(serial, _)| serial.clone())
        .collect();
    let mut held = revoked_in_generation(bundle, reported.clone());
    held.extend(reported.into_iter().filter(|serial| {
        crate::generate::archived(&snapshot, ca_config.archive_cutoff_secs, serial)
    }));
    Ok(held)
}

/// Those of `candidates` that `bundle` holds a response for stating
/// `revoked`. What the urgent-revocation detector starts from on a node that
/// already holds a generation: a certificate the source reports revoked and
/// the generation does not is one it still has to sign for, whenever the
/// revocation happened.
///
/// A serial is compared as a certificate serial number, not as bytes: a
/// response writes one with its high bit set under a leading zero.
pub fn revoked_in_generation(
    bundle: &ahu::Bundle,
    candidates: std::collections::BTreeSet<crate::source::SerialBytes>,
) -> std::collections::BTreeSet<crate::source::SerialBytes> {
    use der::Decode;
    let mut read = std::collections::HashSet::new();
    let mut stated = std::collections::HashSet::new();
    for record in &bundle.index {
        // Records that share a payload share a response.
        if !read.insert((record.data_offset, record.data_length)) {
            continue;
        }
        let singles = bundle
            .entry_bytes(record)
            .and_then(|data| x509_ocsp::OcspResponse::from_der(data).ok())
            .and_then(|response| response.response_bytes)
            .and_then(|bytes| {
                x509_ocsp::BasicOcspResponse::from_der(bytes.response.as_bytes()).ok()
            })
            .map(|basic| basic.tbs_response_data.responses)
            .unwrap_or_default();
        for single in singles {
            if matches!(single.cert_status, x509_ocsp::CertStatus::Revoked(_)) {
                stated.insert(single.cert_id.serial_number.as_bytes().to_vec());
            }
        }
    }
    candidates
        .into_iter()
        .filter(|serial| {
            <x509_cert::serial_number::SerialNumber>::new(serial)
                .is_ok_and(|number| stated.contains(number.as_bytes()))
        })
        .collect()
}

/// One CA scope, signed and sealed from the shared sources, and not written
/// anywhere: [`sign_and_write_scope`] up to the bundle file. For a caller
/// that installs the generation itself, so that nothing it has not admitted
/// reaches the bundle directory (`hoike sign --config`). Under a lease the
/// generation is confirmed before it is returned, as it is before a write.
pub fn sign_scope(
    config: &Config,
    persistent_sources: &PersistentSources,
    ca_config: &CaConfig,
) -> std::result::Result<SignedScope, String> {
    let mut fresh_holder: Option<Box<dyn RevocationSource>> = None;
    let source = resolve_source(ca_config, persistent_sources, &mut fresh_holder)?;
    let lease = persistent_sources.lease().map(Arc::as_ref);
    persistent_sources.may_publish(&ca_config.label, None)?;
    let signed = sign_ca_scope_under(config, ca_config, source, lease)?;
    // Before the lease is asked: a generation this node will not publish is
    // not recorded as the one the next follows.
    persistent_sources.may_publish(&signed.label, Some(signed.epoch))?;
    confirm_with_lease(lease, ca_config, &signed)?;
    Ok(signed)
}

/// Sign one CA scope by label, resolving its source, and write the resulting
/// `.ahu` to the configured bundle directory. Used by the on-demand admin API.
pub fn sign_and_write_scope(
    config: &Config,
    persistent_sources: &PersistentSources,
    ca_config: &CaConfig,
) -> std::result::Result<SignedScope, String> {
    let signed = sign_scope(config, persistent_sources, ca_config)?;
    let path = write_bundle(config, &signed.label, &signed.bytes)?;
    info!(
        ca = signed.label,
        epoch = signed.epoch,
        bundle_id = %signed.bundle_id,
        entries = signed.entry_count,
        size = signed.bytes.len(),
        path = %path.display(),
        "bundle produced (CMS sealed)"
    );
    Ok(signed)
}

/// What a pass over every CA came to: the generations it wrote, and the CAs
/// it could not sign, each with why.
#[derive(Debug, Default)]
pub struct PassOutcome {
    pub signed: Vec<SignedScope>,
    /// `(label, error)`, in configuration order.
    pub failed: Vec<(String, String)>,
}

impl PassOutcome {
    /// The pass as one result: every CA signed, or the first failure.
    pub fn all(self) -> std::result::Result<Vec<SignedScope>, String> {
        match self.failed.into_iter().next() {
            None => Ok(self.signed),
            Some((_, error)) => Err(error),
        }
    }

    /// The failures in one line, each under its CA's label.
    pub fn failure(&self) -> Option<String> {
        (!self.failed.is_empty()).then(|| {
            self.failed
                .iter()
                .map(|(label, error)| format!("CA '{label}': {error}"))
                .collect::<Vec<_>>()
                .join("; ")
        })
    }
}

/// Sign every configured CA that has a revocation source, writing each
/// `.ahu`, and go on past a CA that fails. A generation that was written is
/// in the bundle directory whatever became of the CAs after it, so the
/// caller has to be told of it: it is what the node must load and announce,
/// and — without a lease — what the next pass numbers on from. One CA's
/// source being down is no reason for the others to go unsigned either.
pub fn sign_and_write_each(config: &Config, persistent_sources: &PersistentSources) -> PassOutcome {
    let mut out = PassOutcome::default();
    for ca_config in config.ca.iter().filter(|ca| ca.source.is_some()) {
        match sign_and_write_scope(config, persistent_sources, ca_config) {
            Ok(signed) => out.signed.push(signed),
            Err(error) => out.failed.push((ca_config.label.clone(), error)),
        }
    }
    out
}

/// Sign every configured CA that has a revocation source, writing each `.ahu`.
/// CAs without a source are skipped. Returns the list of signed scopes, or
/// the first failure — after which nothing further is signed, and what was
/// written before it is not reported: use [`sign_and_write_each`] where the
/// result is then loaded or announced.
pub fn sign_and_write_all(
    config: &Config,
    persistent_sources: &PersistentSources,
) -> std::result::Result<Vec<SignedScope>, String> {
    let mut out = Vec::new();
    for ca_config in &config.ca {
        if ca_config.source.is_none() {
            continue;
        }
        out.push(sign_and_write_scope(config, persistent_sources, ca_config)?);
    }
    Ok(out)
}

/// Write bundle bytes to the configured destination for `label`, creating
/// the directory if needed. Returns the written path. Signer and importer
/// share the same `Config::bundle_destination` resolution and the same
/// durable `write_atomic` publication primitive (design §S5).
pub fn write_bundle(
    config: &Config,
    label: &str,
    bytes: &[u8],
) -> std::result::Result<PathBuf, String> {
    let path = config
        .bundle_destination(label)
        .map_err(|e| e.to_string())?;
    write_bundle_atomic(&path, bytes)?;
    Ok(path)
}

/// Durable replacement: readers see either complete old or complete new
/// bytes. Delegates to the consolidated `hoike-core` implementation; a
/// directory-fsync failure after the rename surfaces as the typed
/// `DurabilityUncertain` error text.
pub fn write_bundle_atomic(
    path: &std::path::Path,
    bytes: &[u8],
) -> std::result::Result<(), String> {
    hoike_core::storage::write_atomic(path, bytes)
        .map_err(|e| format!("publish {}: {e}", path.display()))
}

/// Dispatch bundle production over the CA's configured signing-key source and
/// algorithm. This is the single place the ECDSA/ML-DSA × file/demo/PKCS#11
/// matrix lives.
/// The loaded OCSP signer for one scope.
enum ScopeSigner {
    /// A file or PKCS#11 key of any registered algorithm, behind the crypto
    /// provider layer.
    Provider(Box<crate::crypto::ProviderSigner>),
    /// The built-in ECDSA P-256 demo key.
    DemoEcdsaP256,
    /// A built-in ML-DSA demo key for the configured parameter set.
    DemoMlDsa,
}

impl ScopeSigner {
    /// The public half of the key this signer signs with, where it is at
    /// hand: not for the ML-DSA demo keys.
    fn public_key(&self) -> Option<crate::crypto::PublicKey> {
        match self {
            ScopeSigner::Provider(signer) => Some(signer.public_key().clone()),
            ScopeSigner::DemoEcdsaP256 => {
                let key = crate::demo_ecdsa_p256_key();
                crate::crypto::PublicKey::new(
                    crate::crypto::KeyAlgorithm::Ec(crate::crypto::Curve::P256),
                    key.verifying_key().to_sec1_point(false).as_bytes().to_vec(),
                )
                .ok()
            }
            ScopeSigner::DemoMlDsa => None,
        }
    }
}

/// Whether `base` is a generation of the key and responder certificate a pass
/// signs with now, judged by one of its responses: the signature verifies
/// under the signing key, and the certificate carried is the configured one.
/// A signer only ever builds on a generation this is true of, so that every
/// generation has one signer throughout — a response that carries no
/// certificate does not itself say which key signed it.
fn base_is_this_signers(base: &ahu::Bundle, material: &ScopeMaterial) -> bool {
    use der::Decode;
    let (Some(key), Some(data)) = (
        material.signer.public_key(),
        base.index
            .iter()
            .find_map(|record| base.entry_bytes(record)),
    ) else {
        return false;
    };
    let carried = || -> Option<Option<Vec<u8>>> {
        use der::Encode;
        let response = x509_ocsp::OcspResponse::from_der(data).ok()?;
        let basic =
            x509_ocsp::BasicOcspResponse::from_der(response.response_bytes?.response.as_bytes())
                .ok()?;
        match basic.certs.as_deref() {
            None | Some([]) => Some(None),
            Some([cert]) => Some(Some(cert.to_der().ok()?)),
            Some(_) => None,
        }
    };
    carried() == Some(material.responder_cert_der.clone())
        && crate::verify::response_signed_by(data, &key)
}

/// Everything a signing pass needs that does not depend on the revocation
/// source or the state store, loaded and checked.
struct ScopeMaterial {
    ca: CaIdentity,
    policy_name: String,
    certid_compat: crate::CertIdCompat,
    responder_cert_der: Option<Vec<u8>>,
    seal_key: SealKey,
    seal_cert_der: Vec<u8>,
    signer: ScopeSigner,
    key_source: String,
    provider: &'static str,
}

/// What [`preflight_signer_material`] established for one CA. Every field is
/// something that was loaded and checked, not read back from configuration.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SignerPreflightReport {
    /// The `[crypto]` policy profile the material was checked against.
    pub policy: String,
    /// The OCSP signature algorithm (`sig_alg`).
    pub algorithm: String,
    /// Where the signing key came from: a file path, a token, or the demo key.
    pub key_source: String,
    /// The crypto provider that will sign.
    pub provider: String,
    /// The CertID digests the bundle will answer for (`certid_compat`).
    pub certid_compat: String,
    /// Whether a delegated responder certificate is configured; when it is,
    /// it certifies the loaded signing key.
    pub responder_cert: bool,
    /// Whether live-nonce signing material was loaded (`nonce_policy = "live"`).
    pub live: bool,
}

/// Load and check one CA's signing material without signing anything: no
/// revocation-source snapshot, no state-store access, no bundle write.
///
/// This is the same loader a signing pass runs first, so every configuration
/// error that would fail the first pass for reasons knowable without the
/// revocation source is reported here, with the same message (C18):
///
/// - the `[crypto]` policy forbids the algorithm, the key's curve or size,
///   or SHA-1 CertIDs while `certid_compat` asks for them;
/// - the signing key is unreadable, is not the type `sig_alg` names, or is a
///   PKCS#11 key whose token cannot serve the algorithm;
/// - the responder certificate is unreadable or does not certify the key;
/// - the seal pair is incomplete, unusable under the policy, or is the
///   signing key under another name;
/// - with `nonce_policy = "live"`, the live signing material is unusable.
pub fn preflight_signer_material(
    ca_config: &CaConfig,
    crypto: &hoike_core::config::CryptoConfig,
) -> std::result::Result<SignerPreflightReport, String> {
    let material = load_scope_material(crypto, ca_config)?;
    Ok(SignerPreflightReport {
        policy: material.policy_name,
        algorithm: ca_config.sig_alg.clone(),
        key_source: material.key_source,
        provider: material.provider.to_string(),
        certid_compat: ca_config.certid_compat.clone(),
        responder_cert: material.responder_cert_der.is_some(),
        live: ca_config.nonce_policy == "live",
    })
}

fn load_scope_material(
    crypto: &hoike_core::config::CryptoConfig,
    ca_config: &CaConfig,
) -> std::result::Result<ScopeMaterial, String> {
    let ca = CaIdentity {
        label: ca_config.label.clone(),
        issuer_name_der: decode_issuer_name(ca_config)?,
        issuer_key_bytes: decode_issuer_key(ca_config)?,
    };

    // Cryptographic policy applies to every key backend, before any key is
    // touched: an algorithm the administrator has ruled out is never used.
    let policy = crate::crypto::policy_from_config(crypto).map_err(|e| format!("[crypto]: {e}"))?;
    let algorithm = crate::crypto::signing_algorithm(&ca_config.sig_alg)
        .map_err(|e| format!("CA '{}': {e}", ca_config.label))?;
    policy
        .check_signing_kind(algorithm.signature, algorithm.key)
        .map_err(|e| format!("CA '{}': sig_alg {}: {e}", ca_config.label, algorithm.name))?;
    let certid_compat = crate::CertIdCompat::parse(&ca_config.certid_compat)?;
    if !matches!(certid_compat, crate::CertIdCompat::Sha256Only) {
        policy
            .check_certid_digest(crate::crypto::DigestAlgorithm::Sha1)
            .map_err(|e| {
                format!(
                    "CA '{}': certid_compat = \"{}\": {e} (use certid_compat = \"sha256\")",
                    ca_config.label, ca_config.certid_compat
                )
            })?;
    }

    // Also protect on-demand generation against invalid live key/cert replacements.
    if ca_config.nonce_policy == "live" {
        crate::live::load_live_material_with_policy(ca_config, &policy)
            .map_err(|e| format!("CA '{}': live signing material: {e}", ca_config.label))?;
    }
    let responder_cert_der = load_responder_cert(ca_config)?;
    let (seal_key, seal_cert_der) = load_seal_materials_with_policy(ca_config, &policy)?;

    // File-based and PKCS#11 keys of every algorithm sign through the crypto
    // provider layer: one path for ECDSA P-256/P-384/P-521, RSA PKCS#1 v1.5,
    // RSASSA-PSS and ML-DSA. A provider never substitutes for another: a
    // token without a mechanism for the algorithm fails here.
    let responder_public = responder_cert_der
        .as_deref()
        .map(|cert_der| {
            use der::Decode;
            let cert = x509_cert::Certificate::from_der(cert_der)
                .map_err(|e| format!("CA '{}': responder cert: {e}", ca_config.label))?;
            crate::crypto::PublicKey::from_spki(&cert.tbs_certificate.subject_public_key_info)
                .map_err(|e| format!("CA '{}': responder cert: {e}", ca_config.label))
        })
        .transpose()?;
    let (provider_signer, key_source) = match &ca_config.signing_key {
        Some(hoike_core::config::SigningKeyConfig::File { path }) => {
            let signer = crate::crypto::software_file_signer(path, &ca_config.sig_alg, &policy)
                .map_err(|e| format!("CA '{}': signing key: {e}", ca_config.label))?;
            (Some(signer), format!("file {}", path.display()))
        }
        #[cfg(feature = "pkcs11")]
        Some(hoike_core::config::SigningKeyConfig::Pkcs11 { .. }) => {
            let pkcs11_config = resolve_pkcs11_config(ca_config)?;
            // Public-key candidates beyond what the token exposes: the
            // delegated responder certificate, or the CA's own key when the
            // CA signs responses directly. Each is accepted only if a
            // signature made by the token verifies under it.
            let mut candidates: Vec<crate::crypto::PublicKey> =
                responder_public.iter().cloned().collect();
            if let Ok(ca_key) =
                crate::crypto::PublicKey::new(algorithm.key, ca.issuer_key_bytes.clone())
            {
                candidates.push(ca_key);
            }
            let signer = crate::crypto::pkcs11_signer(
                &pkcs11_config,
                &ca_config.sig_alg,
                &policy,
                &candidates,
            )
            .map_err(|e| format!("CA '{}': PKCS#11 signing key: {e}", ca_config.label))?;
            (Some(signer), "PKCS#11 token".to_string())
        }
        #[cfg(not(feature = "pkcs11"))]
        Some(hoike_core::config::SigningKeyConfig::Pkcs11 { .. }) => {
            return Err(format!(
                "CA '{}' requires PKCS#11 but hoike was built without 'pkcs11' feature",
                ca_config.label
            ));
        }
        Some(hoike_core::config::SigningKeyConfig::Demo) => {
            (None, "demo key (not for production)".to_string())
        }
        None => {
            return Err(format!(
                "CA '{}': no signing_key configured",
                ca_config.label
            ));
        }
    };

    let (signer, provider) = match provider_signer {
        Some(signer) => {
            // A delegated responder certificate must certify this very key;
            // otherwise every response would be unverifiable by relying parties.
            if responder_public
                .as_ref()
                .is_some_and(|certified| certified != signer.public_key())
            {
                return Err(format!(
                    "CA '{}': responder_cert does not certify the configured signing key",
                    ca_config.label
                ));
            }
            // F07: prove the OCSP signing key is not the seal key before
            // producing anything — the same key under different file names is
            // still rejected.
            crate::ensure_distinct_from_seal_key(signer.public_key(), &seal_key)
                .map_err(|e| format!("CA '{}': {e}", ca_config.label))?;
            let provider = signer.provider_name();
            (ScopeSigner::Provider(Box::new(signer)), provider)
        }
        None if !ca_config.is_legacy_sig_alg() => {
            // No silent substitution: demo keys only implement ECDSA P-256 and
            // ML-DSA.
            return Err(format!(
                "CA '{}': sig_alg '{}' requires a file-based or PKCS#11 signing key",
                ca_config.label, ca_config.sig_alg
            ));
        }
        None if ca_config.is_ml_dsa() => {
            crate::MlDsaSignerVariant::demo(&ca_config.sig_alg)
                .map_err(|e| format!("CA '{}': {e}", ca_config.label))?;
            (ScopeSigner::DemoMlDsa, "demo")
        }
        None => {
            // F07: even the demo OCSP key must stay distinct from an
            // explicitly configured seal key.
            let signing_key = crate::EcdsaP256Signer::new(crate::demo_ecdsa_p256_key());
            crate::ensure_distinct_ecdsa_seal_key::<_, crate::EcdsaSignatureBytes>(
                &signing_key,
                &seal_key,
            )
            .map_err(|e| format!("CA '{}': {e}", ca_config.label))?;
            (ScopeSigner::DemoEcdsaP256, "demo")
        }
    };

    Ok(ScopeMaterial {
        ca,
        policy_name: policy.name.clone(),
        certid_compat,
        responder_cert_der,
        seal_key,
        seal_cert_der,
        signer,
        key_source,
        provider,
    })
}

/// Sign and seal one scope's bundle with material [`load_scope_material`]
/// has already checked.
fn produce_scope_bundle(
    ca_config: &CaConfig,
    material: ScopeMaterial,
    snapshot: &crate::StatusSnapshot,
    gen_config: &GenerationConfig,
) -> std::result::Result<Vec<u8>, String> {
    let ScopeMaterial {
        ca,
        policy_name,
        responder_cert_der,
        seal_key,
        seal_cert_der,
        signer,
        key_source,
        provider,
        ..
    } = material;
    let responder_cert_der = responder_cert_der.as_deref();
    let seal = move |m: &[u8]| crate::create_cms_seal(m, &seal_key, &seal_cert_der);

    match signer {
        ScopeSigner::Provider(mut signer) => {
            if matches!(
                ca_config.signing_key,
                Some(hoike_core::config::SigningKeyConfig::File { .. })
            ) {
                info!(
                    ca = ca_config.label,
                    key = %key_source,
                    alg = %ca_config.sig_alg,
                    provider,
                    policy = %policy_name,
                    "using file-based signing key"
                );
            } else {
                info!(
                    ca = ca_config.label,
                    alg = %ca_config.sig_alg,
                    provider,
                    policy = %policy_name,
                    "using PKCS#11 signing key"
                );
            }
            crate::produce_bundle::<_, crate::crypto::ProviderSignature>(
                &ca,
                snapshot,
                gen_config,
                &mut *signer,
                seal,
                responder_cert_der,
            )
        }
        ScopeSigner::DemoMlDsa => {
            warn!(
                ca = ca_config.label,
                "using demo ML-DSA key — NOT FOR PRODUCTION"
            );
            let mut v = crate::MlDsaSignerVariant::demo(&ca_config.sig_alg)
                .map_err(|e| format!("CA '{}': {e}", ca_config.label))?;
            v.sign_bundle(&ca, snapshot, gen_config, seal, responder_cert_der)
        }
        ScopeSigner::DemoEcdsaP256 => {
            warn!(
                ca = ca_config.label,
                "using demo signing key — NOT FOR PRODUCTION"
            );
            let mut signing_key = crate::EcdsaP256Signer::new(crate::demo_ecdsa_p256_key());
            crate::produce_bundle::<_, crate::EcdsaSignatureBytes>(
                &ca,
                snapshot,
                gen_config,
                &mut signing_key,
                seal,
                responder_cert_der,
            )
        }
    }
    .map_err(|e| format!("bundle production failed for {}: {e}", ca_config.label))
}

// ---------------------------------------------------------------------------
// Config-derived material loading (moved from the CLI so both surfaces share it)
// ---------------------------------------------------------------------------

fn decode_b64_field(
    b64: &Option<String>,
    field_name: &str,
    ca_label: &str,
    fallback: &str,
) -> std::result::Result<Vec<u8>, String> {
    match b64 {
        Some(val) => {
            use base64::Engine;
            base64::engine::general_purpose::STANDARD
                .decode(val)
                .map_err(|e| format!("CA '{}': invalid base64 in {}: {e}", ca_label, field_name))
        }
        None => Ok(fallback.as_bytes().to_vec()),
    }
}

fn configured_issuer(ca: &CaConfig) -> std::result::Result<Option<x509_cert::Certificate>, String> {
    if let Some(hoike_core::config::SourceConfig::Crl {
        issuer_cert: Some(path),
        ..
    }) = &ca.source
    {
        let bytes = std::fs::read(path).map_err(|e| format!("read issuer certificate: {e}"))?;
        return crate::rotation::parse_certificate(&bytes)
            .map(Some)
            .map_err(|e| e.to_string());
    }
    Ok(None)
}

/// Decode the issuer DN (DER) for a CA, falling back to a synthetic `CN=<label>`.
pub fn decode_issuer_name(ca: &CaConfig) -> std::result::Result<Vec<u8>, String> {
    if ca.issuer_name_der_b64.is_none() {
        if let Some(cert) = configured_issuer(ca)? {
            use der::Encode;
            return cert
                .tbs_certificate
                .subject
                .to_der()
                .map_err(|e| e.to_string());
        }
    }
    decode_b64_field(
        &ca.issuer_name_der_b64,
        "issuer_name_der_b64",
        &ca.label,
        &format!("CN={}", ca.label),
    )
}

/// Decode the issuer public-key bytes for a CA, falling back to a synthetic key.
pub fn decode_issuer_key(ca: &CaConfig) -> std::result::Result<Vec<u8>, String> {
    if ca.issuer_key_bytes_b64.is_none() {
        if let Some(cert) = configured_issuer(ca)? {
            return cert
                .tbs_certificate
                .subject_public_key_info
                .subject_public_key
                .as_bytes()
                .map(|b| b.to_vec())
                .ok_or_else(|| "issuer public key has unused bits".into());
        }
    }
    decode_b64_field(
        &ca.issuer_key_bytes_b64,
        "issuer_key_bytes_b64",
        &ca.label,
        &format!("{}-key", ca.label),
    )
}

/// Resolve the LDAP bind password from config or environment (no interactive I/O).
#[cfg(feature = "dogtag-sync")]
pub fn resolve_ldap_password(
    password: Option<&str>,
    env_var: Option<&str>,
) -> std::result::Result<String, String> {
    if let Some(pw) = password {
        return Ok(pw.to_string());
    }
    if let Some(var) = env_var {
        return std::env::var(var).map_err(|_| {
            format!(
                "LDAP bind password env var '{var}' not set. \
                 Set it or use bind_password in config."
            )
        });
    }
    Err("no LDAP bind password: set bind_password or bind_password_env in config".into())
}

/// Load and normalize a responder certificate to DER, if configured.
pub fn load_responder_cert(ca: &CaConfig) -> std::result::Result<Option<Vec<u8>>, String> {
    match &ca.responder_cert {
        Some(path) => {
            let data = std::fs::read(path)
                .map_err(|e| format!("failed to read responder cert '{}': {e}", path.display()))?;
            if data.starts_with(b"-----BEGIN") {
                let pem_str = String::from_utf8(data)
                    .map_err(|e| format!("responder cert PEM is not valid UTF-8: {e}"))?;
                // Validate the PEM label — reject non-certificate files.
                let first_line = pem_str.lines().next().unwrap_or("");
                if !first_line.contains("CERTIFICATE") {
                    return Err(format!(
                        "responder cert '{}' has unexpected PEM label: {} — expected CERTIFICATE",
                        path.display(),
                        first_line.trim()
                    ));
                }
                use base64::Engine;
                let mut b64 = String::new();
                for line in pem_str.lines() {
                    if line.starts_with("-----") {
                        continue;
                    }
                    b64.push_str(line.trim());
                }
                let der = base64::engine::general_purpose::STANDARD
                    .decode(&b64)
                    .map_err(|e| format!("responder cert PEM base64 decode: {e}"))?;
                Ok(Some(der))
            } else {
                Ok(Some(data))
            }
        }
        None => Ok(None),
    }
}

/// Load the seal key and certificate for CMS bundle sealing.
///
/// F07: delegates the seal-material policy — complete persistent pair,
/// half-pair error, demo-only distinct ephemeral fallback, and the F08 CMS
/// pair preflight — to the shared `load_or_generate_seal_material` helper
/// (the same decision the one-shot CLI sign path uses), prefixing this CA's
/// label. Implicit OCSP-signing-key reuse and non-demo ephemeral fallback are
/// removed. The OCSP/seal key-separation proof runs in the loaded-signer
/// branches that consume this material.
///
/// This form applies the default `compatibility` policy; the signer uses
/// [`load_seal_materials_with_policy`] with the configured `[crypto]` policy.
pub fn load_seal_materials(
    ca_config: &CaConfig,
) -> std::result::Result<(SealKey, Vec<u8>), String> {
    load_seal_materials_with_policy(ca_config, &crate::crypto::CryptoPolicy::compatibility())
}

/// [`load_seal_materials`] under an explicit cryptographic policy: the seal
/// key (ECDSA P-256, ML-DSA or RSA, bound to `seal_alg` when one is set) must
/// satisfy `policy` exactly as the OCSP signing key must. With
/// `seal_signing_key` the key is on a PKCS#11 token.
pub fn load_seal_materials_with_policy(
    ca_config: &CaConfig,
    policy: &crate::crypto::CryptoPolicy,
) -> std::result::Result<(SealKey, Vec<u8>), String> {
    // Decided before anything else: a CA that names a token seal key must
    // never reach the file or demo paths below.
    if let Some(key_config) = &ca_config.seal_signing_key {
        return load_token_seal_materials(ca_config, key_config, policy)
            .map_err(|e| format!("CA '{}': {e}", ca_config.label));
    }
    let demo = matches!(
        &ca_config.signing_key,
        Some(hoike_core::config::SigningKeyConfig::Demo)
    );
    crate::load_or_generate_seal_material_with_policy(
        ca_config.seal_key.as_deref(),
        ca_config.seal_cert.as_deref(),
        ca_config.seal_alg.as_deref(),
        demo,
        policy,
    )
    .map_err(|e| format!("CA '{}': {e}", ca_config.label))
}

/// The `seal_signing_key` form of [`load_seal_materials_with_policy`]. The
/// structural rules repeat `hoike-core`'s config validation for callers that
/// build a [`CaConfig`] without it.
fn load_token_seal_materials(
    ca_config: &CaConfig,
    key_config: &hoike_core::config::SigningKeyConfig,
    policy: &crate::crypto::CryptoPolicy,
) -> std::result::Result<(SealKey, Vec<u8>), String> {
    if ca_config.seal_key.is_some() {
        return Err("seal_key and seal_signing_key are mutually exclusive".into());
    }
    if !matches!(
        key_config,
        hoike_core::config::SigningKeyConfig::Pkcs11 { .. }
    ) {
        return Err("seal_signing_key must be type = \"pkcs11\"".into());
    }
    let Some(seal_cert) = ca_config.seal_cert.as_deref() else {
        return Err("seal_signing_key requires seal_cert".into());
    };
    #[cfg(feature = "pkcs11")]
    {
        pkcs11_key_config(&ca_config.label, key_config)
            .and_then(|config| {
                crate::load_pkcs11_seal_material_with_policy(
                    &config,
                    seal_cert,
                    ca_config.seal_alg.as_deref(),
                    policy,
                )
            })
            .map_err(|e| format!("seal_signing_key: {e}"))
    }
    #[cfg(not(feature = "pkcs11"))]
    {
        let _ = (seal_cert, policy);
        Err("seal_signing_key requires PKCS#11 but hoike was built without 'pkcs11' feature".into())
    }
}

/// Validate a CA's PKCS#11 signing key against its token without producing
/// anything: the token must offer a mechanism for `sig_alg`, the key must be
/// found, be of the right type, pass an on-token self-test signature, satisfy
/// `[crypto] policy`, and be the key `responder_cert` certifies when one is
/// configured. Used by `hoike check` and at `hoike serve` startup so a token
/// that cannot serve the configuration is reported before the first pass.
///
/// `Ok(None)` when the CA's key is not a PKCS#11 key.
#[cfg(feature = "pkcs11")]
pub fn probe_pkcs11_signing_key(
    ca: &CaConfig,
    crypto: &hoike_core::config::CryptoConfig,
) -> std::result::Result<Option<crate::crypto::Pkcs11KeyReport>, String> {
    use der::Decode;
    if !matches!(
        ca.signing_key,
        Some(hoike_core::config::SigningKeyConfig::Pkcs11 { .. })
    ) {
        return Ok(None);
    }
    let policy = crate::crypto::policy_from_config(crypto).map_err(|e| format!("[crypto]: {e}"))?;
    let algorithm = crate::crypto::signing_algorithm(&ca.sig_alg).map_err(|e| e.to_string())?;
    let responder_public = load_responder_cert(ca)?
        .map(|cert_der| {
            let cert = x509_cert::Certificate::from_der(&cert_der)
                .map_err(|e| format!("responder cert: {e}"))?;
            crate::crypto::PublicKey::from_spki(&cert.tbs_certificate.subject_public_key_info)
                .map_err(|e| format!("responder cert: {e}"))
        })
        .transpose()?;
    let mut candidates: Vec<crate::crypto::PublicKey> = responder_public.iter().cloned().collect();
    if let Ok(issuer) = decode_issuer_key(ca)
        .and_then(|k| crate::crypto::PublicKey::new(algorithm.key, k).map_err(|e| e.to_string()))
    {
        candidates.push(issuer);
    }
    let pkcs11_config = resolve_pkcs11_config(ca)?;
    let (signer, report) =
        crate::crypto::pkcs11_signer_with_report(&pkcs11_config, &ca.sig_alg, &policy, &candidates)
            .map_err(|e| e.to_string())?;
    if responder_public
        .as_ref()
        .is_some_and(|certified| certified != signer.public_key())
    {
        return Err("responder_cert does not certify the PKCS#11 signing key".into());
    }
    Ok(Some(report))
}

/// Resolve a PKCS#11 config from a CA's signing-key config. PIN resolution is
/// non-interactive: `pin` → `pin_env` → error. (The CLI's one-shot `sign`
/// command has its own interactive-prompt variant.)
#[cfg(feature = "pkcs11")]
pub fn resolve_pkcs11_config(
    ca_config: &CaConfig,
) -> std::result::Result<crate::Pkcs11Config, String> {
    match &ca_config.signing_key {
        Some(key_config @ hoike_core::config::SigningKeyConfig::Pkcs11 { .. }) => {
            pkcs11_key_config(&ca_config.label, key_config)
        }
        _ => Err(format!(
            "CA '{}': not a PKCS#11 signing key config",
            ca_config.label
        )),
    }
}

/// The token settings of a `type = "pkcs11"` key block — `signing_key` or
/// `seal_signing_key` — with its PIN resolved.
#[cfg(feature = "pkcs11")]
fn pkcs11_key_config(
    ca_label: &str,
    key_config: &hoike_core::config::SigningKeyConfig,
) -> std::result::Result<crate::Pkcs11Config, String> {
    let hoike_core::config::SigningKeyConfig::Pkcs11 {
        module,
        token_label,
        slot_id,
        pin,
        pin_env,
        key_label,
        key_id,
        session_pool_size,
    } = key_config
    else {
        return Err(format!("CA '{ca_label}': not a PKCS#11 key config"));
    };
    let resolved_pin = resolve_pkcs11_pin_noninteractive(ca_label, pin, pin_env)?;
    Ok(crate::Pkcs11Config {
        module_path: module.clone(),
        slot_id: *slot_id,
        token_label: token_label.clone(),
        pin: resolved_pin,
        key_label: key_label.clone(),
        key_id: key_id
            .as_ref()
            .map(|h| {
                hex::decode(h)
                    .map_err(|e| format!("CA '{ca_label}': invalid hex in key_id '{h}': {e}"))
            })
            .transpose()?,
        session_pool_size: session_pool_size.unwrap_or(4),
    })
}

/// Non-interactive PKCS#11 PIN resolution: config value, then environment.
#[cfg(feature = "pkcs11")]
fn resolve_pkcs11_pin_noninteractive(
    ca_label: &str,
    pin: &Option<String>,
    pin_env: &Option<String>,
) -> std::result::Result<String, String> {
    if let Some(p) = pin {
        warn!(
            ca = ca_label,
            "PKCS#11 PIN is in config file — use pin_env for production"
        );
        return Ok(p.clone());
    }
    if let Some(env_var) = pin_env {
        return std::env::var(env_var).map_err(|_| {
            format!(
                "CA '{}': PKCS#11 pin_env '{}' is not set in environment",
                ca_label, env_var
            )
        });
    }
    Err(format!(
        "CA '{}': PKCS#11 PIN required — set pin_env (on-demand signing cannot prompt interactively)",
        ca_label
    ))
}

/// Map an ML-DSA sig-alg string to its PKCS#11 parameter set and OID.
#[cfg(feature = "pkcs11")]
pub fn ml_dsa_pkcs11_params(
    sig_alg: &str,
) -> std::result::Result<(cryptoki::object::MlDsaParameterSetType, &'static str), String> {
    match sig_alg {
        "ml-dsa-44" => Ok((
            cryptoki::object::MlDsaParameterSetType::ML_DSA_44,
            crate::ML_DSA_44_OID,
        )),
        "ml-dsa-65" => Ok((
            cryptoki::object::MlDsaParameterSetType::ML_DSA_65,
            crate::ML_DSA_65_OID,
        )),
        "ml-dsa-87" => Ok((
            cryptoki::object::MlDsaParameterSetType::ML_DSA_87,
            crate::ML_DSA_87_OID,
        )),
        other => Err(format!("unknown ML-DSA variant for PKCS#11: {other}")),
    }
}

#[cfg(test)]
mod publication_tests {
    use super::*;

    #[test]
    fn configured_bundle_destination_is_respected_and_failure_preserves_old_file() {
        let dir = tempfile::tempdir().unwrap();
        let destination = dir.path().join("custom/active.ahu");
        let config_path = dir.path().join("hoike.toml");
        std::fs::write(
            &config_path,
            format!(
                r#"
[server]
[storage]
bundle_dir = "{}/default"
[[ca]]
label = "test"
bundle_file = "{}"
"#,
                dir.path().display(),
                destination.display()
            ),
        )
        .unwrap();
        let config = Config::from_file(&config_path).unwrap();
        assert_eq!(write_bundle(&config, "test", b"old").unwrap(), destination);
        write_bundle(&config, "test", b"complete replacement").unwrap();
        assert_eq!(
            std::fs::read(&destination).unwrap(),
            b"complete replacement"
        );
        assert!(!config.storage.bundle_dir.join("test.ahu").exists());
        // A rename onto a directory fails after the temporary file is written.
        let blocked = dir.path().join("blocked");
        std::fs::create_dir(&blocked).unwrap();
        std::fs::write(blocked.join("previous"), b"old").unwrap();
        assert!(write_bundle_atomic(&blocked, b"new").is_err());
        assert_eq!(std::fs::read(blocked.join("previous")).unwrap(), b"old");
        assert!(
            !std::fs::read_dir(dir.path()).unwrap().any(|e| e
                .unwrap()
                .file_name()
                .to_string_lossy()
                .ends_with(".tmp"))
        );
    }
}

// The tests in this module exercise `create_persistent_sources`'
// dogtag-sync arm, so the module (and its `use super::*`) compiles only
// with that feature; the feature-gate tests additionally require the
// absence of their backend's feature.
#[cfg(all(test, feature = "dogtag-sync"))]
mod persistent_sources_tests {
    use super::*;

    /// A dogtag-sync CA gets exactly one mirror store, derived under the
    /// state directory (one SQLite file per CA label), registered in
    /// `PersistentSources` alongside its source; and without a reachable
    /// directory the source fails closed instead of serving stale state.
    #[cfg(feature = "dogtag-sync")]
    #[test]
    fn dogtag_sync_registers_a_mirror_and_fails_closed() {
        let dir = tempfile::tempdir().unwrap();
        let config_path = dir.path().join("hoike.toml");
        std::fs::write(
            &config_path,
            format!(
                r#"
[server]
[storage]
bundle_dir = "{dir}/bundles"
state_db = "{dir}/state"

[[ca]]
label = "lab"
issuer_name_der_b64 = "bmFtZQ=="
issuer_key_bytes_b64 = "a2V5"

[ca.source]
type = "dogtag-sync"
ldap_url = "ldap://127.0.0.1:1"
base_dn = "ou=certificateRepository,ou=ca,o=lab"
bind_password = "secret"
feed = "syncrepl"

[ca.signing_key]
type = "demo"
"#,
                dir = dir.path().display()
            ),
        )
        .unwrap();
        let config = Config::from_file(&config_path).unwrap();

        let sources = create_persistent_sources(&config).unwrap();
        assert!(
            sources.mirrors().get("lab").is_some(),
            "mirror registered per CA label"
        );
        assert!(
            config
                .storage
                .state_db
                .join("mirror")
                .join("lab.sqlite3")
                .exists(),
            "sqlite database derived under the state directory"
        );

        // The unreachable directory fails the snapshot — the fail-closed
        // behavior the JSON checkpoint path had.
        let ca_config = &config.ca[0];
        let identity = CaIdentity {
            label: ca_config.label.clone(),
            issuer_name_der: decode_issuer_name(ca_config).unwrap(),
            issuer_key_bytes: decode_issuer_key(ca_config).unwrap(),
        };
        let source = sources.get("lab").expect("source registered");
        let err = source.snapshot(&identity).unwrap_err().to_string();
        assert!(
            err.contains("LDAP connect"),
            "expected the unreachable directory to fail the snapshot: {err}"
        );
    }

    /// A postgres mirror in a build without `mirror-postgres` is a loud
    /// configuration error naming the missing feature — never a silent
    /// fallback to sqlite. (This test therefore belongs to the
    /// no-`mirror-postgres` build and cannot live in the feature-gated
    /// `mirror::postgres` module.)
    #[cfg(all(feature = "dogtag-sync", not(feature = "mirror-postgres")))]
    #[test]
    fn feature_gate_error() {
        let dir = tempfile::tempdir().unwrap();
        let config_path = dir.path().join("hoike.toml");
        std::fs::write(
            &config_path,
            format!(
                r#"
[server]
[storage]
bundle_dir = "{dir}/bundles"
state_db = "{dir}/state"

[[ca]]
label = "lab"
issuer_name_der_b64 = "bmFtZQ=="
issuer_key_bytes_b64 = "a2V5"

[ca.source]
type = "dogtag-sync"
ldap_url = "ldap://127.0.0.1:1"
base_dn = "ou=certificateRepository,ou=ca,o=lab"
bind_password = "secret"
feed = "syncrepl"
mirror_backend = "postgres"
mirror_dsn_env = "HOIKE_TEST_PG_GATE_DSN"

[ca.signing_key]
type = "demo"
"#,
                dir = dir.path().display()
            ),
        )
        .unwrap();
        // Config validation requires mirror_dsn_env for non-sqlite backends
        // and the DSN resolves before the backend match, so the variable
        // must exist for the gate error to be reached; its value is never
        // used (construction is rejected first).
        //
        // SAFETY: this variable is unique to this test; no other thread
        // reads or writes it, so there is no concurrent-access hazard.
        unsafe { std::env::set_var("HOIKE_TEST_PG_GATE_DSN", "postgres://gate-unused") };
        let config = Config::from_file(&config_path).unwrap();
        let err = create_persistent_sources(&config)
            .err()
            .expect("postgres backend without the feature must be a config error");
        assert!(
            err.contains("mirror_backend 'postgres' requires --features mirror-postgres"),
            "unexpected error: {err}"
        );
    }

    /// A mariadb mirror in a build without `mirror-mariadb` is a loud
    /// configuration error naming the missing feature — never a silent
    /// fallback to sqlite. (Same placement rule as the postgres gate test
    /// above: it belongs to the no-`mirror-mariadb` build and cannot live
    /// in the feature-gated `mirror::mariadb` module.)
    #[cfg(all(feature = "dogtag-sync", not(feature = "mirror-mariadb")))]
    #[test]
    fn mariadb_feature_gate_error() {
        let dir = tempfile::tempdir().unwrap();
        let config_path = dir.path().join("hoike.toml");
        std::fs::write(
            &config_path,
            format!(
                r#"
[server]
[storage]
bundle_dir = "{dir}/bundles"
state_db = "{dir}/state"

[[ca]]
label = "lab"
issuer_name_der_b64 = "bmFtZQ=="
issuer_key_bytes_b64 = "a2V5"

[ca.source]
type = "dogtag-sync"
ldap_url = "ldap://127.0.0.1:1"
base_dn = "ou=certificateRepository,ou=ca,o=lab"
bind_password = "secret"
feed = "syncrepl"
mirror_backend = "mariadb"
mirror_dsn_env = "HOIKE_TEST_MY_GATE_DSN"

[ca.signing_key]
type = "demo"
"#,
                dir = dir.path().display()
            ),
        )
        .unwrap();
        // Config validation requires mirror_dsn_env for non-sqlite backends
        // and the DSN resolves before the backend match, so the variable
        // must exist for the gate error to be reached; its value is never
        // used (construction is rejected first).
        //
        // SAFETY: this variable is unique to this test; no other thread
        // reads or writes it, so there is no concurrent-access hazard.
        unsafe { std::env::set_var("HOIKE_TEST_MY_GATE_DSN", "mysql://gate-unused") };
        let config = Config::from_file(&config_path).unwrap();
        let err = create_persistent_sources(&config)
            .err()
            .expect("mariadb backend without the feature must be a config error");
        assert!(
            err.contains("mirror_backend 'mariadb' requires --features mirror-mariadb"),
            "unexpected error: {err}"
        );
    }
}

#[cfg(test)]
mod urgent_tests {
    use super::*;
    use crate::source::{
        CaIdentity, CertificateStatus, Epoch, RevocationSource, StatusChange, StatusSnapshot,
    };

    /// A revocation source with a fixed set of entries, for exercising the
    /// urgent-revocation detector without a live directory or CRL.
    struct MockSource(Vec<(Vec<u8>, CertificateStatus)>);
    impl RevocationSource for MockSource {
        fn snapshot(&self, _ca: &CaIdentity) -> crate::Result<StatusSnapshot> {
            let now = crate::source::unix_now()?;
            Ok(StatusSnapshot {
                entries: self.0.iter().cloned().collect(),
                this_update: now,
                next_update: Some(now + 86400),
                ..Default::default()
            })
        }
        fn changes_since(
            &self,
            _ca: &CaIdentity,
            _since: Epoch,
        ) -> crate::Result<Vec<StatusChange>> {
            Ok(vec![])
        }
        fn supports_streaming(&self) -> bool {
            false
        }
        // No `completeness` override: these tests sign partial-claim scopes,
        // and the trait's fail-closed `Partial` default is the old `false`.
    }

    fn scope_config(dir: &std::path::Path) -> Config {
        let config_path = dir.join("hoike.toml");
        std::fs::write(
            &config_path,
            format!(
                r#"
[server]
[storage]
bundle_dir = "{}/bundles"
state_db = "{}/state"
[[ca]]
label = "test"
issuer_name_der_b64 = "bmFtZQ=="
issuer_key_bytes_b64 = "a2V5"

[ca.signing_key]
type = "demo"
"#,
                dir.display(),
                dir.display()
            ),
        )
        .unwrap();
        Config::from_file(&config_path).unwrap()
    }

    #[test]
    fn sign_ca_scope_requires_existing_state() {
        // Epoch derivation reads persisted state; a missing state file must be
        // an explicit error, never a silently fresh timeline at epoch 1.
        let dir = tempfile::tempdir().unwrap();
        let config = scope_config(dir.path());
        let source = MockSource(vec![(vec![0x01], CertificateStatus::Good)]);
        let err = sign_ca_scope(&config, &config.ca[0], &source).unwrap_err();
        assert!(
            err.contains("state"),
            "error must identify the state store: {err}"
        );
        assert!(
            !config.storage.state_db.join("state.json").exists(),
            "signing must not create state implicitly"
        );
    }

    #[test]
    fn revoked_serials_for_scope_returns_only_revoked() {
        // issuer_name_der_b64 = base64("name"), issuer_key_bytes_b64 = base64("key")
        let dir = tempfile::tempdir().unwrap();
        let toml = format!(
            r#"
[server]
[storage]
bundle_dir = "{}/bundles"
[[ca]]
label = "test"
issuer_name_der_b64 = "bmFtZQ=="
issuer_key_bytes_b64 = "a2V5"
"#,
            dir.path().display()
        );
        let config_path = dir.path().join("hoike.toml");
        std::fs::write(&config_path, toml).unwrap();
        let config = Config::from_file(&config_path).unwrap();

        let source = MockSource(vec![
            (vec![0x01], CertificateStatus::Good),
            (
                vec![0x02],
                CertificateStatus::Revoked {
                    revocation_time: 1_700_000_000,
                    reason: None,
                },
            ),
            (
                vec![0x03],
                CertificateStatus::Revoked {
                    revocation_time: 1_700_000_100,
                    reason: None,
                },
            ),
        ]);
        let mut sources = PersistentSources::new();
        sources.insert("test".to_string(), Box::new(source));

        let revoked = revoked_serials_for_scope(&config.ca[0], &sources).unwrap();
        assert_eq!(revoked.len(), 2);
        assert!(revoked.contains(&vec![0x02]));
        assert!(revoked.contains(&vec![0x03]));
        assert!(!revoked.contains(&vec![0x01]));
    }
}

#[cfg(test)]
mod completeness_tests {
    use super::*;
    use crate::source::{
        CaIdentity, CertificateStatus, CompletenessProof, Epoch, RevocationSource, StatusChange,
        StatusSnapshot,
    };

    /// A revocation source with a fixed entry set and completeness proof,
    /// for exercising the generation-time downgrade path without a live
    /// directory or CRL.
    struct MockSource {
        entries: Vec<(Vec<u8>, CertificateStatus)>,
        completeness: CompletenessProof,
    }

    impl MockSource {
        fn new(entries: Vec<(Vec<u8>, CertificateStatus)>) -> Self {
            Self {
                entries,
                completeness: CompletenessProof::Partial,
            }
        }

        fn with_completeness(mut self, completeness: CompletenessProof) -> Self {
            self.completeness = completeness;
            self
        }
    }

    impl RevocationSource for MockSource {
        fn snapshot(&self, _ca: &CaIdentity) -> crate::Result<StatusSnapshot> {
            let now = crate::source::unix_now()?;
            Ok(StatusSnapshot {
                entries: self.entries.iter().cloned().collect(),
                this_update: now,
                next_update: Some(now + 86400),
                ..Default::default()
            })
        }
        fn changes_since(
            &self,
            _ca: &CaIdentity,
            _since: Epoch,
        ) -> crate::Result<Vec<StatusChange>> {
            Ok(vec![])
        }
        fn supports_streaming(&self) -> bool {
            false
        }
        fn completeness(&self) -> CompletenessProof {
            self.completeness.clone()
        }
    }

    /// A CA scope claiming `authoritative-complete`, with state initialized
    /// so epoch derivation succeeds and a demo signing key so no key or
    /// seal material files are needed.
    fn authoritative_config(dir: &std::path::Path) -> Config {
        let config_path = dir.join("hoike.toml");
        std::fs::write(
            &config_path,
            format!(
                r#"
[server]
[storage]
bundle_dir = "{}/bundles"
state_db = "{}/state"
[[ca]]
label = "test"
issuer_name_der_b64 = "bmFtZQ=="
issuer_key_bytes_b64 = "a2V5"
completeness = "authoritative-complete"

[ca.signing_key]
type = "demo"
"#,
                dir.display(),
                dir.display()
            ),
        )
        .unwrap();
        let config = Config::from_file(&config_path).unwrap();
        hoike_core::StateStore::initialize(&config.storage.state_db.join("state.json")).unwrap();
        config
    }

    #[test]
    fn stale_reconcile_downgrades_to_partial() {
        let dir = tempfile::tempdir().unwrap();
        let config = authoritative_config(dir.path());
        let source = MockSource::new(vec![(vec![0x01], CertificateStatus::Good)])
            .with_completeness(CompletenessProof::StaleReconcile {
                bound_secs: 60,
                age_secs: 120,
            });

        // The generation succeeds — a missed reconciliation bound
        // downgrades the manifest, it does not refuse to sign.
        let signed = sign_ca_scope(&config, &config.ca[0], &source)
            .unwrap_or_else(|e| panic!("stale reconcile must downgrade, not error: {e}"));

        let reason = signed
            .completeness_downgrade
            .as_deref()
            .expect("downgrade reason surfaces to callers");
        assert!(reason.contains("60"), "reason names the bound: {reason}");
        assert!(reason.contains("120"), "reason names the age: {reason}");

        // The manifest carries the existing partial value — no format
        // change, so mixed fleets need no rollout.
        let bundle = ahu::Bundle::from_bytes(&signed.bytes).unwrap();
        assert_eq!(
            bundle.manifest.ca_scopes[0].completeness,
            ahu::Completeness::Partial
        );
    }

    #[test]
    fn partial_proof_still_errors() {
        let dir = tempfile::tempdir().unwrap();
        let config = authoritative_config(dir.path());
        let source = MockSource::new(vec![(vec![0x01], CertificateStatus::Good)]);
        let err = sign_ca_scope(&config, &config.ca[0], &source).unwrap_err();
        assert!(
            err.contains("configure partial"),
            "unprovable completeness keeps today's error: {err}"
        );
    }

    #[test]
    fn authoritative_proof_unaffected() {
        let dir = tempfile::tempdir().unwrap();
        let config = authoritative_config(dir.path());
        let source = MockSource::new(vec![(vec![0x01], CertificateStatus::Good)])
            .with_completeness(CompletenessProof::Authoritative);
        let signed = sign_ca_scope(&config, &config.ca[0], &source).unwrap();
        assert_eq!(
            signed.completeness_downgrade, None,
            "a proven claim needs no downgrade reason"
        );
        let bundle = ahu::Bundle::from_bytes(&signed.bytes).unwrap();
        assert_eq!(
            bundle.manifest.ca_scopes[0].completeness,
            ahu::Completeness::AuthoritativeComplete
        );
    }
}
