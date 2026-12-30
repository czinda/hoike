//! A CRL source that fetches its CRL from a URL.
//!
//! The fetched bytes are untrusted input to the verifier `CrlSource` already
//! is: nothing here decides whether a CRL is authentic. What this module adds
//! is the transport and its failure handling —
//!
//! * a conditional GET (`If-None-Match` / `If-Modified-Since`) on every
//!   snapshot, at most once per [`MIN_FETCH_INTERVAL`];
//! * a cache in the state directory, so a CRL host that is down costs nothing
//!   while the cached CRL is still within its `nextUpdate`;
//! * a fetched CRL is cached only after it authenticates against the
//!   configured issuer certificate and is within its validity;
//! * a fetched CRL older than the cached one (by `cRLNumber`, else
//!   `thisUpdate`) is refused, so a replayed CRL cannot un-revoke anything;
//!   a cache read from disk counts only once it has authenticated against
//!   the issuer certificate too (expired or not);
//! * a size cap, a connect timeout and one total timeout for the fetch
//!   (redirects included), at most [`MAX_REDIRECTS`] redirects and never
//!   from `https` to `http`, and no proxy taken from the environment.
//!
//! Plain `http://` is acceptable for a CRL: it is signed, and RFC 5280
//! distribution points are normally HTTP. The URL is operator configuration,
//! not request input.
//!
//! An `ldap://` or `ldaps://` URL reads the CRL from a directory instead
//! (`crl_ldap`, feature `dogtag-sync`). Only the transport differs: the
//! entry's `modifyTimestamp` stands in for the conditional GET, and an
//! attribute holding several values offers several candidates, of which the
//! newest that authenticates is taken.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::time::Duration;

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::crl::{CrlSource, CrlVersion};
use crate::error::{Result, SignError};
use crate::source::{CaIdentity, Epoch, RevocationSource, StatusChange, StatusSnapshot, unix_now};

/// Default total time allowed for one fetch.
pub const DEFAULT_FETCH_TIMEOUT_SECS: u64 = 30;
/// Default cap on a fetched CRL: 256 MiB.
pub const DEFAULT_MAX_BYTES: u64 = 256 * 1024 * 1024;
/// A snapshot within this many seconds of the last attempt reuses its result.
pub const MIN_FETCH_INTERVAL: u64 = 10;
/// Redirects followed before giving up.
pub const MAX_REDIRECTS: usize = 3;

/// Every value `CrlFetchStatus::last_result` and the per-result counts take.
pub const FETCH_RESULTS: [&str; 5] = ["fetched", "not_modified", "error", "rejected", "replayed"];

/// How one CA's CRL is fetched.
#[derive(Debug, Clone)]
pub struct CrlFetchSettings {
    pub label: String,
    pub url: String,
    /// The CA certificate the CRL must verify under, PEM or DER.
    pub issuer_cert: Vec<u8>,
    /// Directory holding `<label>.crl` and `<label>.json`.
    pub cache_dir: Option<PathBuf>,
    pub timeout: Duration,
    /// A snapshot this soon after the last attempt reuses its result
    /// ([`MIN_FETCH_INTERVAL`] in production).
    pub min_interval: Duration,
    pub max_bytes: u64,
    /// For `https` URLs: the only roots trusted, PEM (one or more) or DER.
    /// Without it the public web roots are trusted.
    pub tls_roots: Option<Vec<u8>>,
    /// For `ldap://` and `ldaps://` URLs.
    pub ldap: LdapOptions,
}

/// What an LDAP URL does not say: who to bind as and whether `ldap://` may
/// stay in cleartext.
#[derive(Debug, Clone, Default)]
pub struct LdapOptions {
    /// Simple bind as this DN; anonymous without it.
    pub bind_dn: Option<String>,
    /// The environment variable holding the bind password.
    pub bind_password_env: Option<String>,
    /// `ldap://` without StartTLS. Never with a bind.
    pub cleartext: bool,
}

/// What the admin API, `hoike check` and the metrics report about a fetcher.
#[derive(Debug, Clone, Default, Serialize)]
pub struct CrlFetchStatus {
    pub url: String,
    /// Unix time of the last fetch attempt, whatever its outcome.
    pub last_attempt: Option<u64>,
    /// Unix time the CRL host last answered with the CRL or `304`.
    pub last_success: Option<u64>,
    /// One of [`FETCH_RESULTS`].
    pub last_result: Option<&'static str>,
    pub last_error: Option<String>,
    pub cached_this_update: Option<u64>,
    pub cached_next_update: Option<u64>,
    /// Hex, big-endian.
    pub cached_crl_number: Option<String>,
    pub cached_sha256: Option<String>,
    /// Attempts since the process started, by result.
    pub counts: BTreeMap<&'static str, u64>,
}

/// The sidecar written next to the cached CRL.
#[derive(Debug, Clone, Serialize, Deserialize)]
struct CacheMeta {
    url: String,
    etag: Option<String>,
    last_modified: Option<String>,
    fetched_at: u64,
    /// Of the cached file. A sidecar that does not match its CRL (a crash
    /// between the two writes) makes the cache count as absent.
    sha256: String,
}

struct Cached {
    bytes: Vec<u8>,
    meta: CacheMeta,
    version: CrlVersion,
}

pub(crate) enum Fetched {
    NotModified,
    Body {
        /// What the source offered: one CRL over HTTP, every value of the
        /// attribute from a directory. Never empty.
        candidates: Vec<Vec<u8>>,
        etag: Option<String>,
        last_modified: Option<String>,
    },
}

#[derive(Default)]
struct State {
    cached: Option<Cached>,
    loaded: bool,
    /// The cache read from disk has been held against the issuer.
    cache_checked: bool,
    status: CrlFetchStatus,
}

pub struct CrlUrlSource {
    settings: CrlFetchSettings,
    state: Mutex<State>,
}

/// Fetch status of every URL-backed CRL source in this process, by CA label.
pub fn statuses() -> Vec<(String, CrlFetchStatus)> {
    registry()
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .iter()
        .map(|(label, status)| (label.clone(), status.clone()))
        .collect()
}

fn registry() -> &'static Mutex<BTreeMap<String, CrlFetchStatus>> {
    static REGISTRY: std::sync::OnceLock<Mutex<BTreeMap<String, CrlFetchStatus>>> =
        std::sync::OnceLock::new();
    REGISTRY.get_or_init(Default::default)
}

impl CrlUrlSource {
    pub fn new(settings: CrlFetchSettings) -> Result<Self> {
        check_settings(&settings)?;
        let status = CrlFetchStatus {
            url: settings.url.clone(),
            counts: FETCH_RESULTS.iter().map(|result| (*result, 0)).collect(),
            ..Default::default()
        };
        let source = CrlUrlSource {
            settings,
            state: Mutex::new(State {
                status,
                ..Default::default()
            }),
        };
        // Publish the status before the first fetch, so the counters exist at
        // zero and a first failure is an increase.
        let mut state = source.state.lock().unwrap_or_else(|e| e.into_inner());
        source.load_cache(&mut state);
        source.publish(&state);
        drop(state);
        Ok(source)
    }

    pub fn status(&self) -> CrlFetchStatus {
        self.state
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .status
            .clone()
    }

    fn publish(&self, state: &State) {
        registry()
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .insert(self.settings.label.clone(), state.status.clone());
    }

    fn cache_paths(&self) -> Option<(PathBuf, PathBuf)> {
        let dir = self.settings.cache_dir.as_ref()?;
        Some((
            dir.join(format!("{}.crl", self.settings.label)),
            dir.join(format!("{}.json", self.settings.label)),
        ))
    }

    /// Read the cache once. Anything unreadable or inconsistent is treated as
    /// no cache: the next fetch replaces it.
    fn load_cache(&self, state: &mut State) {
        if state.loaded {
            return;
        }
        state.loaded = true;
        let Some((crl_path, meta_path)) = self.cache_paths() else {
            return;
        };
        let (Ok(bytes), Ok(meta)) = (std::fs::read(&crl_path), std::fs::read(&meta_path)) else {
            return;
        };
        let Ok(meta) = serde_json::from_slice::<CacheMeta>(&meta) else {
            tracing::warn!(ca = %self.settings.label, path = %meta_path.display(),
                "CRL cache sidecar is unreadable; ignoring the cache");
            return;
        };
        if hex::encode(Sha256::digest(&bytes)) != meta.sha256 {
            tracing::warn!(ca = %self.settings.label, path = %crl_path.display(),
                "cached CRL does not match its sidecar; ignoring the cache");
            return;
        }
        let Ok(parsed) = CrlSource::from_bytes(bytes.clone()) else {
            return;
        };
        let version = parsed.version();
        Self::note_cached(&mut state.status, &version, &meta.sha256);
        state.cached = Some(Cached {
            bytes,
            meta,
            version,
        });
    }

    /// Hold the cache read from disk against the issuer, once. `load_cache`
    /// has no CA to check it with, and what it read is a file: a cache left
    /// by another key under this label (a re-keyed or replaced CA), or one
    /// written by something else, must not be the CRL every fetched one is
    /// compared with. Its `cRLNumber` would make the issuer's own CRLs
    /// "older" for as long as the file stayed. An authentic CRL that has
    /// expired is kept: expiry is no reason to accept an older one.
    fn check_cache(&self, state: &mut State, ca: &CaIdentity) {
        if std::mem::replace(&mut state.cache_checked, true) {
            return;
        }
        let Some(cached) = &state.cached else {
            return;
        };
        let authentic = CrlSource::from_bytes(cached.bytes.clone())
            .and_then(|crl| crl.with_issuer_certificate(&self.settings.issuer_cert))
            .and_then(|crl| crl.authenticate(ca));
        if let Err(e) = authentic {
            tracing::warn!(target: "audit", event = "crl_cache_discarded",
                ca = %self.settings.label, sha256 = %cached.meta.sha256, reason = %e,
                "the cached CRL does not authenticate under issuer_cert; ignoring the cache");
            state.cached = None;
            state.status.cached_this_update = None;
            state.status.cached_next_update = None;
            state.status.cached_crl_number = None;
            state.status.cached_sha256 = None;
            self.publish(state);
        }
    }

    fn note_cached(status: &mut CrlFetchStatus, version: &CrlVersion, sha256: &str) {
        status.cached_this_update = Some(version.this_update);
        status.cached_next_update = version.next_update;
        status.cached_crl_number = version.number.as_ref().map(hex::encode);
        status.cached_sha256 = Some(sha256.to_string());
    }

    fn store_cache(&self, bytes: &[u8], meta: &CacheMeta) -> std::result::Result<(), String> {
        let Some((crl_path, meta_path)) = self.cache_paths() else {
            return Ok(());
        };
        let dir = crl_path.parent().expect("cache path has a parent");
        hoike_core::storage::create_dir_all_synced(dir).map_err(|e| e.to_string())?;
        // The CRL first: a crash before the sidecar leaves a mismatch, which
        // reads as no cache, never as a CRL under the wrong validators.
        hoike_core::storage::write_atomic(&crl_path, bytes).map_err(|e| e.to_string())?;
        let json = serde_json::to_vec_pretty(meta).map_err(|e| e.to_string())?;
        hoike_core::storage::write_atomic(&meta_path, &json).map_err(|e| e.to_string())
    }

    fn record(&self, state: &mut State, now: u64, result: &'static str, error: Option<String>) {
        state.status.last_attempt = Some(now);
        state.status.last_result = Some(result);
        *state.status.counts.entry(result).or_insert(0) += 1;
        if matches!(result, "fetched" | "not_modified") {
            state.status.last_success = Some(now);
            state.status.last_error = None;
        } else {
            state.status.last_error = error;
        }
        self.publish(state);
    }

    /// The CRL to use now: fetch if it is time to, fall back to the cache when
    /// the fetch fails or returns something unacceptable. Whether the result
    /// is still fresh is `CrlSource::snapshot`'s decision, as for a file.
    fn current(&self, ca: &CaIdentity) -> Result<Vec<u8>> {
        let now = unix_now()?;
        let mut state = self.state.lock().unwrap_or_else(|e| e.into_inner());
        self.load_cache(&mut state);
        self.check_cache(&mut state, ca);

        let recently = state
            .status
            .last_attempt
            .is_some_and(|at| now.saturating_sub(at) < self.settings.min_interval.as_secs());
        if !(recently && state.cached.is_some()) {
            let problem = self.refresh(&mut state, ca, now);
            if let (Some(problem), None) = (&problem, &state.cached) {
                return Err(SignError::Config(format!(
                    "CA '{}': CRL from {}: {problem} (and no cached CRL)",
                    self.settings.label, self.settings.url
                )));
            }
        }
        Ok(state
            .cached
            .as_ref()
            .expect("a failed refresh without a cache returned above")
            .bytes
            .clone())
    }

    /// One fetch attempt. Returns what went wrong, if anything did; the cache
    /// is replaced only by a CRL that authenticates, is valid now and is not
    /// older than the cached one.
    fn refresh(&self, state: &mut State, ca: &CaIdentity, now: u64) -> Option<String> {
        let label = &self.settings.label;
        let validators = state
            .cached
            .as_ref()
            .filter(|cached| cached.meta.url == self.settings.url)
            .map(|cached| (cached.meta.etag.clone(), cached.meta.last_modified.clone()));
        let fetched = match fetch(&self.settings, validators) {
            Ok(fetched) => fetched,
            Err(e) => {
                tracing::warn!(ca = %label, url = %self.settings.url, error = %e,
                    cached = state.cached.is_some(), "CRL fetch failed");
                self.record(state, now, "error", Some(e.clone()));
                return Some(e);
            }
        };
        let (candidates, etag, last_modified) = match fetched {
            Fetched::NotModified => {
                self.record(state, now, "not_modified", None);
                return None;
            }
            Fetched::Body {
                candidates,
                etag,
                last_modified,
            } => (candidates, etag, last_modified),
        };

        // The newest candidate that authenticates and is valid now. A
        // directory attribute may hold the CRLs of several issuers, or an old
        // CRL beside the current one; what does not verify is passed over.
        let offered = candidates.len();
        let mut best: Option<(Vec<u8>, CrlVersion)> = None;
        let mut refusal: Option<(String, String)> = None;
        for bytes in candidates {
            let accepted = CrlSource::from_bytes(bytes.clone())
                .and_then(|crl| crl.with_issuer_certificate(&self.settings.issuer_cert))
                .and_then(|crl| crl.snapshot(ca).map(|_| crl.version()));
            match accepted {
                Ok(version) => {
                    if best
                        .as_ref()
                        .is_none_or(|(_, held)| held.is_older_than(&version))
                    {
                        best = Some((bytes, version));
                    }
                }
                Err(e) => {
                    refusal.get_or_insert((hex::encode(Sha256::digest(&bytes)), e.to_string()));
                }
            }
        }
        let Some((bytes, version)) = best else {
            let (sha256, reason) = refusal.expect("a fetch returns at least one candidate");
            let problem = if offered == 1 {
                format!("fetched CRL refused: {reason}")
            } else {
                format!("none of the {offered} CRLs offered was accepted; the first: {reason}")
            };
            tracing::warn!(target: "audit", event = "crl_fetch_rejected", ca = %label,
                url = %self.settings.url, sha256 = %sha256, reason = %reason, offered,
                "fetched CRL did not authenticate or is not valid now; not cached");
            self.record(state, now, "rejected", Some(problem.clone()));
            return Some(problem);
        };
        let sha256 = hex::encode(Sha256::digest(&bytes));
        if let Some(cached) = state.cached.as_mut() {
            if cached.meta.sha256 == sha256 {
                // The source sent the CRL already held (no validator matched,
                // or it offers none). Nothing new was accepted; remember the
                // validators this answer came with.
                if cached.meta.etag != etag || cached.meta.last_modified != last_modified {
                    cached.meta.etag = etag;
                    cached.meta.last_modified = last_modified;
                    cached.meta.url = self.settings.url.clone();
                    let (bytes, meta) = (cached.bytes.clone(), cached.meta.clone());
                    if let Err(e) = self.store_cache(&bytes, &meta) {
                        tracing::warn!(ca = %label, error = %e, "could not write the CRL cache");
                    }
                }
                self.record(state, now, "not_modified", None);
                return None;
            }
        }
        if let Some(cached) = &state.cached {
            if version.is_older_than(&cached.version) {
                // Say what decided it (see `CrlVersion::is_older_than`).
                let problem = match (&version.number, &cached.version.number) {
                    (Some(fetched), Some(held)) => format!(
                        "fetched CRL is older than the cached one (cRLNumber {} < {})",
                        hex::encode(fetched),
                        hex::encode(held)
                    ),
                    _ => format!(
                        "fetched CRL is older than the cached one (thisUpdate {} < {})",
                        version.this_update, cached.version.this_update
                    ),
                };
                tracing::warn!(target: "audit", event = "crl_fetch_replayed", ca = %label,
                    url = %self.settings.url, sha256 = %sha256,
                    fetched_this_update = version.this_update,
                    cached_this_update = cached.version.this_update,
                    "fetched CRL is older than the cached one; kept the cached CRL");
                self.record(state, now, "replayed", Some(problem.clone()));
                return Some(problem);
            }
        }

        let meta = CacheMeta {
            url: self.settings.url.clone(),
            etag,
            last_modified,
            fetched_at: now,
            sha256: sha256.clone(),
        };
        if let Err(e) = self.store_cache(&bytes, &meta) {
            // The CRL is good and is used for this pass; only the next
            // process start loses it.
            tracing::warn!(ca = %label, error = %e, "could not write the CRL cache");
        }
        tracing::info!(target: "audit", event = "crl_fetched", ca = %label,
            url = %self.settings.url, sha256 = %sha256, this_update = version.this_update,
            next_update = version.next_update,
            crl_number = version.number.as_ref().map(hex::encode).as_deref().unwrap_or(""),
            bytes = bytes.len(), "accepted a fetched CRL");
        Self::note_cached(&mut state.status, &version, &sha256);
        state.cached = Some(Cached {
            bytes,
            meta,
            version,
        });
        self.record(state, now, "fetched", None);
        None
    }

    fn source(&self, ca: &CaIdentity) -> Result<CrlSource> {
        CrlSource::from_bytes(self.current(ca)?)?
            .with_issuer_certificate(&self.settings.issuer_cert)
    }
}

impl RevocationSource for CrlUrlSource {
    fn snapshot(&self, ca: &CaIdentity) -> Result<StatusSnapshot> {
        self.source(ca)?.snapshot(ca)
    }

    fn changes_since(&self, ca: &CaIdentity, since: Epoch) -> Result<Vec<StatusChange>> {
        self.source(ca)?.changes_since(ca, since)
    }

    fn supports_streaming(&self) -> bool {
        false
    }
}

/// Fetch a CRL once with no cache: `hoike sign --crl-url`.
pub fn fetch_once(settings: &CrlFetchSettings) -> std::result::Result<Vec<u8>, String> {
    check_settings(settings).map_err(|e| e.to_string())?;
    match fetch(settings, None)? {
        Fetched::Body { mut candidates, .. } if candidates.len() == 1 => Ok(candidates.remove(0)),
        Fetched::Body { candidates, .. } => Err(format!(
            "the directory holds {} CRLs there; a source configured with issuer_cert picks \
             the one that verifies, a single fetch cannot",
            candidates.len()
        )),
        Fetched::NotModified => Err("the server answered 304 to an unconditional request".into()),
    }
}

/// Whether `url` names a directory (`ldap://`, `ldaps://`).
pub fn is_ldap_url(url: &str) -> bool {
    let scheme = url.split("://").next().unwrap_or("").to_ascii_lowercase();
    matches!(scheme.as_str(), "ldap" | "ldaps")
}

fn check_settings(settings: &CrlFetchSettings) -> Result<()> {
    let ldap = &settings.ldap;
    if !is_ldap_url(&settings.url) {
        if ldap.bind_dn.is_some() || ldap.bind_password_env.is_some() || ldap.cleartext {
            return Err(SignError::Config(
                "the ldap_* settings apply to an ldap:// or ldaps:// CRL url".into(),
            ));
        }
        return check_url(&settings.url);
    }
    let url = crate::crl_ldap::LdapCrlUrl::parse(&settings.url).map_err(SignError::Config)?;
    if ldap.bind_dn.is_some() != ldap.bind_password_env.is_some() {
        return Err(SignError::Config(
            "ldap_bind_dn and ldap_bind_password_env go together".into(),
        ));
    }
    if ldap.cleartext && url.implicit_tls {
        return Err(SignError::Config(
            "ldap_tls = \"none\" applies to an ldap:// url; ldaps:// is always TLS".into(),
        ));
    }
    if ldap.cleartext && ldap.bind_dn.is_some() {
        return Err(SignError::Config(
            "a bind password is never sent in cleartext: use ldaps://, leave ldap_tls at \
             starttls, or bind anonymously"
                .into(),
        ));
    }
    if ldap.cleartext && settings.tls_roots.is_some() {
        return Err(SignError::Config(
            "ca_cert pins TLS trust; this ldap:// url is set to ldap_tls = \"none\"".into(),
        ));
    }
    if cfg!(not(feature = "dogtag-sync")) {
        return Err(SignError::Config(format!(
            "CRL url \"{}\": this build cannot read a directory (build with the dogtag-sync \
             feature)",
            settings.url
        )));
    }
    Ok(())
}

fn check_url(url: &str) -> Result<()> {
    let parsed = url::Url::parse(url)
        .map_err(|e| SignError::Config(format!("CRL url \"{url}\" is not a URL: {e}")))?;
    if !matches!(parsed.scheme(), "http" | "https") || parsed.host_str().is_none() {
        return Err(SignError::Config(format!(
            "CRL url \"{url}\" must be an http://, https://, ldap:// or ldaps:// URL"
        )));
    }
    if !parsed.username().is_empty() || parsed.password().is_some() {
        return Err(SignError::Config(
            "CRL url must not carry credentials".into(),
        ));
    }
    Ok(())
}

/// Where a redirect from `current` to `location` leads, or why it is refused.
fn redirect_target(current: &url::Url, location: &str) -> std::result::Result<url::Url, String> {
    let next = current
        .join(location)
        .map_err(|e| format!("redirect to an invalid location \"{location}\": {e}"))?;
    match (current.scheme(), next.scheme()) {
        ("https", "https") | ("http", "http" | "https") => Ok(next),
        ("https", "http") => Err(format!("refused a redirect from https to http ({next})")),
        (_, other) => Err(format!("refused a redirect to a {other}: URL")),
    }
}

fn agent(settings: &CrlFetchSettings) -> std::result::Result<ureq::Agent, String> {
    use ureq::tls::{Certificate, PemItem, RootCerts, TlsConfig, parse_pem};
    let mut tls = TlsConfig::builder();
    if let Some(roots) = &settings.tls_roots {
        let certs: Vec<Certificate<'static>> = if roots.starts_with(b"-----BEGIN") {
            parse_pem(roots)
                .filter_map(|item| match item {
                    Ok(PemItem::Certificate(cert)) => Some(Ok(cert)),
                    Ok(_) => None,
                    Err(e) => Some(Err(format!("CRL host ca_cert: {e}"))),
                })
                .collect::<std::result::Result<_, _>>()?
        } else {
            vec![Certificate::from_der(roots).to_owned()]
        };
        if certs.is_empty() {
            return Err("CRL host ca_cert holds no certificate".into());
        }
        tls = tls.root_certs(RootCerts::new_with_certs(&certs));
    }
    let connect = settings.timeout.min(Duration::from_secs(10));
    Ok(ureq::Agent::config_builder()
        .timeout_global(Some(settings.timeout))
        .timeout_connect(Some(connect))
        // Redirects are followed here, so each hop can be checked.
        .max_redirects(0)
        .http_status_as_error(false)
        // Never a proxy from HTTP_PROXY / ALL_PROXY.
        .proxy(None)
        .user_agent(concat!("hoike/", env!("CARGO_PKG_VERSION")))
        .tls_config(tls.build())
        .build()
        .new_agent())
}

fn header(response: &ureq::http::Response<ureq::Body>, name: &str) -> Option<String> {
    response
        .headers()
        .get(name)
        .and_then(|value| value.to_str().ok())
        .map(str::to_string)
}

fn fetch(
    settings: &CrlFetchSettings,
    validators: Option<(Option<String>, Option<String>)>,
) -> std::result::Result<Fetched, String> {
    if is_ldap_url(&settings.url) {
        #[cfg(feature = "dogtag-sync")]
        return crate::crl_ldap::fetch(settings, validators.and_then(|(_, modified)| modified));
        #[cfg(not(feature = "dogtag-sync"))]
        return Err("this build cannot read a directory (feature dogtag-sync)".into());
    }
    let agent = agent(settings)?;
    let mut url = url::Url::parse(&settings.url).map_err(|e| e.to_string())?;
    let conditional = validators
        .as_ref()
        .is_some_and(|(etag, modified)| etag.is_some() || modified.is_some());
    // One deadline for the fetch, redirects included: the agent's own
    // timeout starts again with every request.
    let deadline = std::time::Instant::now() + settings.timeout;
    for _ in 0..=MAX_REDIRECTS {
        let left = deadline
            .checked_duration_since(std::time::Instant::now())
            .filter(|left| !left.is_zero())
            .ok_or_else(|| {
                format!(
                    "timed out after {} s (following redirects)",
                    settings.timeout.as_secs()
                )
            })?;
        let mut request = agent
            .get(url.as_str())
            .config()
            .timeout_global(Some(left))
            .build();
        if let Some((etag, modified)) = &validators {
            if let Some(etag) = etag {
                request = request.header("If-None-Match", etag);
            }
            if let Some(modified) = modified {
                request = request.header("If-Modified-Since", modified);
            }
        }
        let mut response = request.call().map_err(|e| e.to_string())?;
        let status = response.status().as_u16();
        match status {
            200 => {
                if let Some(length) = response.body().content_length() {
                    if length > settings.max_bytes {
                        return Err(format!(
                            "CRL is {length} bytes, over the {} byte limit (max_bytes)",
                            settings.max_bytes
                        ));
                    }
                }
                let etag = header(&response, "etag");
                let last_modified = header(&response, "last-modified");
                let bytes = response
                    .body_mut()
                    .with_config()
                    .limit(settings.max_bytes)
                    .read_to_vec()
                    .map_err(|e| {
                        format!("reading the CRL (limit {} bytes): {e}", settings.max_bytes)
                    })?;
                if bytes.is_empty() {
                    return Err("the server sent an empty CRL".into());
                }
                return Ok(Fetched::Body {
                    candidates: vec![bytes],
                    etag,
                    last_modified,
                });
            }
            304 if conditional => return Ok(Fetched::NotModified),
            301 | 302 | 303 | 307 | 308 => {
                let location = header(&response, "location")
                    .ok_or_else(|| format!("HTTP {status} without a Location header"))?;
                url = redirect_target(&url, &location)?;
            }
            other => return Err(format!("HTTP {other} from {url}")),
        }
    }
    Err(format!("more than {MAX_REDIRECTS} redirects"))
}

/// The cache directory for URL-backed CRL sources under a state directory.
pub fn cache_dir(state_db: &Path) -> PathBuf {
    state_db.join("crl-cache")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn urls_must_be_http_or_https_without_credentials() {
        for good in [
            "http://crl.example/ca.crl",
            "https://crl.example:8443/a/b.crl",
        ] {
            check_url(good).unwrap();
        }
        for bad in [
            "file:///etc/passwd",
            "ldap://crl.example/cn=ca",
            "crl.example/ca.crl",
            "http://user:secret@crl.example/ca.crl",
            "",
        ] {
            assert!(check_url(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn redirects_never_downgrade_or_leave_http() {
        let https = url::Url::parse("https://crl.example/a/ca.crl").unwrap();
        let http = url::Url::parse("http://crl.example/a/ca.crl").unwrap();
        assert_eq!(
            redirect_target(&https, "/b/ca.crl").unwrap().as_str(),
            "https://crl.example/b/ca.crl"
        );
        assert_eq!(
            redirect_target(&http, "https://other.example/ca.crl")
                .unwrap()
                .as_str(),
            "https://other.example/ca.crl"
        );
        assert_eq!(
            redirect_target(&http, "next.crl").unwrap().as_str(),
            "http://crl.example/a/next.crl"
        );
        let err = redirect_target(&https, "http://crl.example/ca.crl").unwrap_err();
        assert!(err.contains("https to http"), "{err}");
        assert!(redirect_target(&http, "file:///etc/passwd").is_err());
        assert!(redirect_target(&https, "ftp://crl.example/ca.crl").is_err());
    }

    #[test]
    fn crl_number_orders_before_this_update() {
        let version = |this_update, number: Option<&[u8]>| CrlVersion {
            this_update,
            next_update: None,
            number: number.map(<[u8]>::to_vec),
        };
        // Numbers decide when both have one, whatever the dates say.
        assert!(version(200, Some(&[5])).is_older_than(&version(100, Some(&[6]))));
        assert!(!version(100, Some(&[6])).is_older_than(&version(200, Some(&[5]))));
        assert!(version(1, Some(&[0xff])).is_older_than(&version(1, Some(&[1, 0]))));
        // Otherwise thisUpdate.
        assert!(version(100, None).is_older_than(&version(200, Some(&[1]))));
        assert!(!version(200, None).is_older_than(&version(200, None)));
    }
}
