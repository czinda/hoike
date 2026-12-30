//! Pull-on-announce (design §6.3).
//!
//! A node that hears another node announce a generation newer than the one
//! it holds fetches that bundle and installs it. The invariants are the
//! review checklist for everything in this file:
//!
//! 1. A node acts on gossip only by fetching and **admitting** a sealed
//!    bundle. Gossip carries no status; there is no path around admission:
//!    the bytes go to [`hoike_core::ResponderState::install`], the
//!    installation `hoike import` performs.
//! 2. Epoch rules apply to a pulled bundle exactly as to a file.
//! 3. The node stays keyless: nothing here signs.
//! 4. With gossip or `gossip.pull` off, nothing is fetched.
//!
//! An announcement is signed by a peer, but a compromised peer must not be
//! able to make the fleet request an arbitrary URL, so a URL is fetched only
//! if its host is in `gossip.pull.allowed_hosts`, its scheme is `https`
//! (unless `insecure`), it names the bundle route, and it is followed nowhere
//! (no redirects, no proxy).

use std::collections::HashMap;
use std::sync::Arc;
use std::time::{Duration, Instant};

use hoike_gossip::GossipMessage;
use tokio::sync::{Notify, mpsc};

use crate::publish::WELL_KNOWN_PREFIX;
use crate::state::AppState;

/// First back-off after a failed fetch of what a peer announced at a host;
/// doubles per failure.
const BACKOFF_BASE: Duration = Duration::from_secs(30);
const BACKOFF_MAX: Duration = Duration::from_secs(600);
const CONNECT_TIMEOUT: Duration = Duration::from_secs(10);
/// How long to wait before the one retry of a fetch a peer answered 503,
/// when it names no `Retry-After`, and the longest it may ask for.
const BUSY_RETRY_DEFAULT: Duration = Duration::from_secs(5);
const BUSY_RETRY_MAX: Duration = Duration::from_secs(10);

/// One entry of `gossip.pull.allowed_hosts`, as the URL parser would write
/// it: the host in lower case (an internationalised name in its ASCII form,
/// an IPv6 address in brackets and canonical), and the port if one was given.
#[derive(Debug, Clone, PartialEq, Eq)]
struct AllowedHost {
    host: String,
    port: Option<u16>,
}

impl AllowedHost {
    /// `None` for an entry that is not a host or host:port. Such an entry
    /// matches nothing, as it always did.
    ///
    /// An announced URL is compared after parsing, and an entry used to be
    /// compared as typed. So `ocsp.example:443` (the parser drops a default
    /// port), `ocsp.example.`, `bücher.example` (the parser writes
    /// `xn--bcher-kva.example`) and `::1` (the parser writes `[::1]`) all
    /// passed `hoike check` and never matched: pull was configured and did
    /// nothing.
    fn parse(entry: &str) -> Option<Self> {
        let entry = entry.trim();
        // A bare IPv6 address has several colons and no port.
        let (host, port) = if !entry.starts_with('[') && entry.matches(':').count() > 1 {
            (format!("[{entry}]"), None)
        } else {
            match entry.rsplit_once(':') {
                Some((host, port)) if !port.is_empty() && !host.ends_with(':') => {
                    (host.to_owned(), Some(port.parse::<u16>().ok()?))
                }
                Some(_) => return None,
                None => (entry.to_owned(), None),
            }
        };
        let url = reqwest::Url::parse(&format!("https://{host}/")).ok()?;
        if url.port().is_some() || !url.username().is_empty() || url.path() != "/" {
            return None;
        }
        Some(AllowedHost {
            host: Self::rooted(url.host_str()?).to_owned(),
            port,
        })
    }

    /// `example.` and `example` are one name.
    fn rooted(host: &str) -> &str {
        host.strip_suffix('.').unwrap_or(host)
    }

    /// Whether a parsed URL is at this entry. An entry without a port is the
    /// scheme's own port and no other; an entry with one is that port,
    /// written in the URL or implied by its scheme.
    fn admits(&self, url: &reqwest::Url) -> bool {
        let Some(host) = url.host_str() else {
            return false;
        };
        Self::rooted(host).eq_ignore_ascii_case(&self.host)
            && match self.port {
                None => url.port().is_none(),
                Some(port) => url.port_or_known_default() == Some(port),
            }
    }
}

/// `[gossip.pull]`, checked and with its HTTP client built.
pub struct PullSettings {
    allowed_hosts: Vec<AllowedHost>,
    /// Entries of `allowed_hosts` that are not a host or host:port.
    unusable_hosts: Vec<String>,
    max_bytes: u64,
    insecure: bool,
    anti_entropy: Duration,
    jitter: Duration,
    client: reqwest::Client,
}

impl PullSettings {
    /// `Ok(None)` when pull is not configured or not enabled.
    pub fn from_config(config: &hoike_core::Config) -> Result<Option<Self>, String> {
        let Some(gossip) = config.gossip.as_ref().filter(|g| g.enabled) else {
            return Ok(None);
        };
        let Some(pull) = gossip.pull.as_ref().filter(|p| p.enabled) else {
            return Ok(None);
        };
        let max_bytes = pull
            .max_bundle_bytes
            .filter(|n| *n > 0)
            .ok_or("gossip.pull.max_bundle_bytes is required")?;
        if pull.allowed_hosts.is_empty() {
            return Err("gossip.pull.allowed_hosts is empty".into());
        }
        // No redirects: the allow-list is checked against the URL that was
        // announced, and a redirect would leave it. No proxy: the peer is
        // named, not looked up through the environment.
        let mut builder = reqwest::Client::builder()
            .redirect(reqwest::redirect::Policy::none())
            .no_proxy()
            .connect_timeout(CONNECT_TIMEOUT)
            .timeout(Duration::from_secs(pull.timeout_secs.max(1)));
        if let Some(path) = &pull.ca_cert {
            let pem = std::fs::read(path)
                .map_err(|e| format!("gossip.pull.ca_cert {}: {e}", path.display()))?;
            let roots = reqwest::Certificate::from_pem_bundle(&pem)
                .map_err(|e| format!("gossip.pull.ca_cert {}: {e}", path.display()))?;
            if roots.is_empty() {
                return Err(format!(
                    "gossip.pull.ca_cert {} contains no certificates",
                    path.display()
                ));
            }
            builder = builder.tls_built_in_root_certs(false);
            for root in roots {
                builder = builder.add_root_certificate(root);
            }
        }
        let client = builder
            .build()
            .map_err(|e| format!("gossip.pull: building the HTTP client: {e}"))?;
        let (allowed_hosts, unusable_hosts) = Self::read_hosts(&pull.allowed_hosts);
        for entry in &unusable_hosts {
            tracing::warn!(
                entry = %entry,
                "gossip.pull.allowed_hosts: not a host or host:port; it matches no URL"
            );
        }
        Ok(Some(PullSettings {
            allowed_hosts,
            unusable_hosts,
            max_bytes,
            insecure: pull.insecure,
            anti_entropy: Duration::from_secs(pull.anti_entropy_secs.max(1)),
            jitter: Duration::from_secs(pull.jitter_secs),
            client,
        }))
    }

    fn read_hosts(entries: &[String]) -> (Vec<AllowedHost>, Vec<String>) {
        let mut usable = Vec::new();
        let mut unusable = Vec::new();
        for entry in entries {
            match AllowedHost::parse(entry) {
                Some(host) => usable.push(host),
                None => unusable.push(entry.clone()),
            }
        }
        (usable, unusable)
    }

    /// Entries of `gossip.pull.allowed_hosts` that are not a host or
    /// host:port and so match no URL, for `hoike check` to name.
    pub fn unusable_hosts(&self) -> &[String] {
        &self.unusable_hosts
    }

    /// Whether an announced URL may be fetched at all. Returns the parsed
    /// URL and its `host[:port]`.
    pub fn check_url(&self, url: &str) -> Result<(reqwest::Url, String), String> {
        let parsed = reqwest::Url::parse(url).map_err(|e| format!("not a URL: {e}"))?;
        match parsed.scheme() {
            "https" => {}
            "http" if self.insecure => {}
            "http" => return Err("http:// is refused unless gossip.pull.insecure is set".into()),
            other => return Err(format!("scheme '{other}' is not http or https")),
        }
        if !parsed.username().is_empty() || parsed.password().is_some() {
            return Err("a URL with credentials is refused".into());
        }
        let host = parsed.host_str().ok_or("the URL has no host")?;
        let authority = match parsed.port() {
            Some(port) => format!("{host}:{port}"),
            None => host.to_owned(),
        };
        if !self
            .allowed_hosts
            .iter()
            .any(|allowed| allowed.admits(&parsed))
        {
            return Err(format!(
                "host '{authority}' is not in gossip.pull.allowed_hosts"
            ));
        }
        // What follows the prefix is a label or a hex digest, and is made
        // of these characters only. In particular no `%`: `%2e%2e%2f` is
        // one harmless segment to this node's URL parser, and `../` to a
        // reverse proxy that decodes it in front of an allowed host.
        let path = parsed.path();
        let rest = path.strip_prefix(WELL_KNOWN_PREFIX);
        if !rest.is_some_and(|rest| {
            rest.len() > 1
                && rest.starts_with('/')
                && rest
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'/' | b'.' | b'-' | b'_'))
        }) || path.contains("..")
            || parsed.query().is_some()
        {
            return Err(format!(
                "the path is not under {WELL_KNOWN_PREFIX}/ — only the bundle route is fetched"
            ));
        }
        Ok((parsed, authority))
    }

    /// Download at most `max_bundle_bytes`.
    async fn download(&self, url: reqwest::Url) -> Result<Vec<u8>, PullError> {
        let mut response = self
            .client
            .get(url)
            .send()
            .await
            .map_err(|e| PullError::Transfer(e.to_string()))?;
        if response.status() == reqwest::StatusCode::SERVICE_UNAVAILABLE {
            // What the bundle route answers when its transfer slots are
            // taken. The peer is there and has the bundle.
            let wait = response
                .headers()
                .get(reqwest::header::RETRY_AFTER)
                .and_then(|v| v.to_str().ok())
                .and_then(|v| v.trim().parse::<u64>().ok())
                .map_or(BUSY_RETRY_DEFAULT, Duration::from_secs);
            return Err(PullError::Busy(wait.min(BUSY_RETRY_MAX)));
        }
        if response.status() != reqwest::StatusCode::OK {
            return Err(PullError::Transfer(format!(
                "the peer answered {}",
                response.status()
            )));
        }
        if response
            .content_length()
            .is_some_and(|n| n > self.max_bytes)
        {
            return Err(PullError::TooLarge(self.max_bytes));
        }
        let mut bytes = Vec::new();
        while let Some(chunk) = response
            .chunk()
            .await
            .map_err(|e| PullError::Transfer(e.to_string()))?
        {
            if (bytes.len() + chunk.len()) as u64 > self.max_bytes {
                return Err(PullError::TooLarge(self.max_bytes));
            }
            bytes.extend_from_slice(&chunk);
        }
        Ok(bytes)
    }
}

/// Why a pull did not end in an installation.
#[derive(Debug)]
pub enum PullError {
    /// The URL is outside what this node will fetch. Nothing was requested.
    RefusedUrl(String),
    /// The transfer failed or the peer did not answer 200.
    Transfer(String),
    /// The body passed `max_bundle_bytes`; the transfer was cut off.
    TooLarge(u64),
    /// The bytes are not the generation that was announced, or admission
    /// refused them.
    Rejected(String),
    /// The peer answered 503: its transfer slots are taken. Worth one more
    /// try after this long, and not a failure of the peer.
    Busy(Duration),
    /// This node is an active signer, or stopped being a standby meanwhile.
    NotAPuller,
}

impl PullError {
    /// The `result` label of `hoike_bundle_pull_total`.
    pub fn result(&self) -> &'static str {
        match self {
            PullError::RefusedUrl(_) => "refused_url",
            PullError::Transfer(_) => "error",
            PullError::TooLarge(_) => "too_large",
            PullError::Rejected(_) => "rejected",
            PullError::NotAPuller => "error",
            PullError::Busy(_) => "error",
        }
    }
}

impl std::fmt::Display for PullError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            PullError::RefusedUrl(why) => write!(f, "URL refused: {why}"),
            PullError::Transfer(why) => write!(f, "transfer failed: {why}"),
            PullError::TooLarge(max) => {
                write!(
                    f,
                    "the bundle is larger than gossip.pull.max_bundle_bytes ({max})"
                )
            }
            PullError::Rejected(why) => write!(f, "rejected: {why}"),
            PullError::NotAPuller => f.write_str("this node signs its own generations"),
            PullError::Busy(_) => f.write_str("transfer failed: the peer answered 503, twice"),
        }
    }
}

/// One generation a peer says it holds.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Offer {
    pub origin_node: String,
    pub producer_id: String,
    /// Hex.
    pub issuer_key_hash: String,
    pub epoch: u64,
    pub manifest_digest: [u8; 32],
    pub url: String,
}

impl Offer {
    fn from_message(msg: &GossipMessage) -> Option<Self> {
        let GossipMessage::GenerationAnnouncement {
            producer_id,
            issuer_key_hash,
            epoch,
            manifest_digest,
            bundle_url: Some(url),
            origin_node,
            ..
        } = msg
        else {
            return None;
        };
        Some(Offer {
            origin_node: origin_node.clone(),
            producer_id: producer_id.clone(),
            issuer_key_hash: hex::encode(issuer_key_hash),
            epoch: *epoch,
            manifest_digest: *manifest_digest,
            url: url.clone(),
        })
    }

    /// Whether a manifest is a generation of the producer and CA scope this
    /// offer names (and, for a full bundle, at the epoch it names). The
    /// manifest digest an announcement carries only says which bytes the
    /// peer means; it is the peer's word, and any sealed bundle of the fleet
    /// has one. Without this a peer could name one CA's scope and another
    /// CA's bundle, and the bundle would be installed under the first CA's
    /// label.
    fn check_manifest(&self, manifest: &ahu::Manifest, epoch_too: bool) -> Result<(), String> {
        if manifest.producer_id != self.producer_id {
            return Err(format!(
                "the bundle is not a generation of the announced scope: its producer is '{}', \
                 not '{}'",
                manifest.producer_id, self.producer_id
            ));
        }
        let Some(scope) = manifest
            .ca_scopes
            .iter()
            .find(|scope| hex::encode(&scope.issuer_key_hash) == self.issuer_key_hash)
        else {
            return Err(format!(
                "the bundle is not a generation of the announced scope: it carries no scope for \
                 issuer key {}",
                self.issuer_key_hash
            ));
        };
        if epoch_too && scope.epoch != self.epoch {
            return Err(format!(
                "the bundle is not a generation of the announced scope at epoch {}: it is at \
                 epoch {}",
                self.epoch, scope.epoch
            ));
        }
        Ok(())
    }

    fn from_record(record: &hoike_gossip::node::GenRecord) -> Option<Self> {
        let digest = hex::decode(&record.manifest_digest).ok()?;
        Some(Offer {
            origin_node: record.origin_node.clone(),
            producer_id: record.producer_id.clone(),
            issuer_key_hash: record.issuer_key_hash.clone(),
            epoch: record.epoch,
            manifest_digest: <[u8; 32]>::try_from(digest.as_slice()).ok()?,
            url: record.bundle_url.clone()?,
        })
    }
}

/// What an offer means to this node.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Need {
    /// Not a scope this node serves, or not newer than what it holds.
    Nothing,
    /// Newer than the generation this node holds for the CA `label`.
    Fetch { label: String, local_epoch: u64 },
    /// The epoch this node holds, under a different manifest. Never fetched.
    Fork { label: String, epoch: u64 },
}

/// Whether this node pulls at all right now: a node that does not sign, or a
/// signer in standby. An active signer produces its own generations and
/// installs nobody else's.
pub fn may_pull(state: &AppState) -> bool {
    match state.signer.as_ref() {
        None => true,
        Some(ctx) => ctx.control.follows(),
    }
}

/// Weigh an offer against the generation this node holds for the same
/// producer and CA scope.
pub fn need(state: &AppState, offer: &Offer) -> Need {
    let Some(held) = state.responder.committed_bundles().into_iter().find(|b| {
        b.producer_id == offer.producer_id
            && b.scopes
                .iter()
                .any(|(ikh, _)| hex::encode(ikh) == offer.issuer_key_hash)
    }) else {
        return Need::Nothing;
    };
    let Some((local_epoch, local_digest)) = state
        .responder
        .generation_mark(&offer.producer_id, &offer.issuer_key_hash)
    else {
        return Need::Nothing;
    };
    if offer.epoch > local_epoch {
        Need::Fetch {
            label: held.label,
            local_epoch,
        }
    } else if offer.epoch == local_epoch && offer.manifest_digest != local_digest {
        Need::Fork {
            label: held.label,
            epoch: local_epoch,
        }
    } else {
        Need::Nothing
    }
}

/// Fetch one offered generation and install it for `label`.
///
/// The order is the point: URL policy before any request; the size bound
/// while reading; the announced manifest digest before any state is opened;
/// then the full installation, which authenticates the seal and applies the
/// rollback and continuity rules. Returns the number of bytes installed.
pub async fn pull_offer(
    state: &AppState,
    settings: &PullSettings,
    label: &str,
    offer: &Offer,
) -> Result<u64, PullError> {
    if !may_pull(state) {
        return Err(PullError::NotAPuller);
    }
    let (url, _) = settings
        .check_url(&offer.url)
        .map_err(PullError::RefusedUrl)?;
    crate::obs::audit!(
        event = "bundle_pull_started",
        ca = label,
        peer = %offer.origin_node,
        url = %offer.url,
        epoch = offer.epoch,
        manifest_digest = %hex::encode(offer.manifest_digest),
        "fetching an announced generation"
    );
    // The peer says it also has a delta from the generation this node
    // holds: fetch that instead. Whatever goes wrong with it, the full
    // bundle is fetched as before.
    let held = state
        .responder
        .committed_bundles()
        .into_iter()
        .find(|bundle| bundle.label == label)
        .map(|bundle| bundle.manifest_digest);
    if let Some(delta_url) = held
        .and_then(|held| crate::publish::delta_url_for(&offer.url, &held))
        .and_then(|delta| settings.check_url(&delta).ok())
        .map(|(delta, _)| delta)
    {
        if let Some(size) = pull_delta(state, settings, label, offer, delta_url).await {
            return Ok(size);
        }
    }
    let bytes = settings.download(url).await?;
    let size = bytes.len() as u64;

    let label_owned = label.to_owned();
    let expected = offer.manifest_digest;
    let expected_offer = offer.clone();
    let install_state = state.clone();
    // A standby signer installs under the signing lock, so an activation
    // never lands in the middle of an installation — and one that landed
    // during the download stops it here.
    let _signing = match state.signer.as_ref() {
        Some(ctx) => Some(ctx.sources.lock().await),
        None => None,
    };
    if !may_pull(state) {
        return Err(PullError::NotAPuller);
    }
    tokio::task::spawn_blocking(move || {
        let bundle = ahu::Bundle::from_bytes(&bytes)
            .map_err(|e| PullError::Rejected(format!("not an ahu bundle: {e}")))?;
        let digest = ahu::manifest_digest(&bundle.manifest_bytes);
        if digest != expected {
            return Err(PullError::Rejected(format!(
                "the peer sent manifest {} where {} was announced",
                hex::encode(digest),
                hex::encode(expected)
            )));
        }
        // The digest is whatever the announcement said. That the bytes are a
        // generation of the scope it named — the scope `label` was chosen
        // for — is a separate matter, and installation does not look at it.
        expected_offer
            .check_manifest(&bundle.manifest, true)
            .map_err(PullError::Rejected)?;
        drop(bundle);
        let result = install_state
            .responder
            .install(&label_owned, &bytes)
            .map_err(|e| {
                crate::obs::record_bundle_load_failure(
                    &label_owned,
                    crate::obs::load_failure_reason(&e),
                );
                PullError::Rejected(e.to_string())
            })?;
        if let Some(warning) = result.publication_warning {
            tracing::warn!(ca = %label_owned, "{warning}");
        }
        Ok(())
    })
    .await
    .map_err(|e| PullError::Rejected(format!("installation task failed: {e}")))??;
    Ok(size)
}

/// Fetch the delta for an offered generation and install the bundle it
/// stands for. `None` whenever that does not end in an installation — the
/// peer has no delta, it is for another base, it is not the announced
/// generation, admission refuses the result — and the caller goes on to the
/// full bundle. What is installed is the announced bundle itself, rebuilt
/// and admitted like one fetched whole.
async fn pull_delta(
    state: &AppState,
    settings: &PullSettings,
    label: &str,
    offer: &Offer,
    url: reqwest::Url,
) -> Option<u64> {
    let from = url.to_string();
    let bytes = settings.download(url).await.ok()?;
    let size = bytes.len() as u64;
    let _signing = match state.signer.as_ref() {
        Some(ctx) => Some(ctx.sources.lock().await),
        None => None,
    };
    if !may_pull(state) {
        return None;
    }
    let (state, label, offer) = (state.clone(), label.to_owned(), offer.clone());
    tokio::task::spawn_blocking(move || {
        let delta = ahu::Bundle::from_bytes(&bytes).ok()?;
        let link = ahu::delta_link(&delta).ok()??;
        if link.target != offer.manifest_digest {
            return None;
        }
        // A delta for another producer or CA is not a way to the announced
        // generation; the full bundle is checked the same way.
        offer.check_manifest(&delta.manifest, false).ok()?;
        drop(delta);
        let outcome = state.responder.install_delta(&label, &bytes);
        if !crate::record_delta_outcome(&label, "pull", &from, &outcome) {
            return None;
        }
        // Keep the delta beside the bundle, so this node can hand it on.
        if let Ok(path) = state.admin.config.delta_destination(&label) {
            if let Err(error) = hoike_core::storage::write_atomic(&path, &bytes) {
                tracing::debug!(ca = %label, %error, "could not keep the delta for relaying");
            }
        }
        Some(())
    })
    .await
    .ok()??;
    Some(size)
}

/// Fetches that failed, and when each may be tried again.
///
/// A failure is recorded against the peer that made the announcement
/// together with the host its URL named, never against the host alone. The
/// URL in an announcement is the announcing peer's word: any peer can name
/// any allowed host, with a digest nothing there holds, and a failure kept
/// per host would let that one peer stop this node fetching what the host's
/// own node announces. A peer that does this silences only itself.
#[derive(Default)]
struct Backoff {
    failures: HashMap<(String, String), (u32, Instant)>,
}

/// Entries kept at most. Peers are few; this is a bound, not a size.
const BACKOFF_ENTRIES: usize = 1024;

impl Backoff {
    fn key(origin: &str, host: &str) -> (String, String) {
        (origin.to_owned(), host.to_owned())
    }

    fn blocked(&self, origin: &str, host: &str, now: Instant) -> bool {
        self.failures
            .get(&Self::key(origin, host))
            .is_some_and(|(_, until)| now < *until)
    }

    fn failed(&mut self, origin: &str, host: &str, now: Instant) -> Duration {
        let key = Self::key(origin, host);
        if !self.failures.contains_key(&key) && self.failures.len() >= BACKOFF_ENTRIES {
            // Forget what has long since expired, then whatever expires
            // first: the names are a peer's to choose.
            self.failures
                .retain(|_, (_, until)| now < *until + BACKOFF_MAX);
            if self.failures.len() >= BACKOFF_ENTRIES {
                if let Some(first) = self
                    .failures
                    .iter()
                    .min_by_key(|(_, (_, until))| *until)
                    .map(|(key, _)| key.clone())
                {
                    self.failures.remove(&first);
                }
            }
        }
        let entry = self.failures.entry(key).or_insert((0, now));
        entry.0 = entry.0.saturating_add(1);
        let wait = BACKOFF_BASE
            .saturating_mul(1u32 << (entry.0 - 1).min(8))
            .min(BACKOFF_MAX);
        entry.1 = now + wait;
        wait
    }

    fn succeeded(&mut self, origin: &str, host: &str) {
        self.failures.remove(&Self::key(origin, host));
    }
}

enum Trigger {
    Offer(Offer),
    Urgent,
}

/// The receiving end of the gossip consumer: hand it every message.
#[derive(Clone)]
pub struct PullHandle {
    tx: mpsc::Sender<Trigger>,
    urgent: Arc<Notify>,
}

impl PullHandle {
    /// Never blocks the gossip consumer: a full queue drops the trigger, and
    /// the anti-entropy pass finds the generation again.
    pub fn notify(&self, msg: &GossipMessage) {
        let trigger = match msg {
            GossipMessage::GenerationAnnouncement { .. } => match Offer::from_message(msg) {
                Some(offer) => Trigger::Offer(offer),
                None => return,
            },
            GossipMessage::UrgentRevocation { .. } => {
                // Cut short a jitter wait that is in progress.
                self.urgent.notify_one();
                Trigger::Urgent
            }
        };
        let _ = self.tx.try_send(trigger);
    }
}

struct Puller {
    state: AppState,
    settings: PullSettings,
    backoff: Backoff,
    urgent: Arc<Notify>,
}

impl Puller {
    /// Try one offer. `true`: installed.
    async fn attempt(&mut self, offer: &Offer) -> bool {
        if !may_pull(&self.state) {
            return false;
        }
        let label = match need(&self.state, offer) {
            Need::Nothing => return false,
            Need::Fork { label, epoch } => {
                crate::obs::record_bundle_pull(&label, "fork", 0, 0.0);
                crate::obs::audit!(
                    event = "bundle_pull_fork",
                    ca = %label,
                    peer = %offer.origin_node,
                    epoch,
                    manifest_digest = %hex::encode(offer.manifest_digest),
                    "a peer announced this node's epoch under a different manifest; not fetched"
                );
                tracing::error!(
                    ca = %label,
                    peer = %offer.origin_node,
                    epoch,
                    "a peer holds a different generation at this node's epoch: two signers"
                );
                return false;
            }
            Need::Fetch { label, .. } => label,
        };
        let host = match self.settings.check_url(&offer.url) {
            Ok((_, host)) => host,
            Err(why) => {
                self.refused(&label, offer, &PullError::RefusedUrl(why));
                return false;
            }
        };
        if self
            .backoff
            .blocked(&offer.origin_node, &host, Instant::now())
        {
            return false;
        }
        let started = Instant::now();
        let mut result = pull_offer(&self.state, &self.settings, &label, offer).await;
        if let Err(PullError::Busy(wait)) = result {
            tokio::time::sleep(wait).await;
            result = pull_offer(&self.state, &self.settings, &label, offer).await;
        }
        match result {
            Ok(bytes) => {
                self.backoff.succeeded(&offer.origin_node, &host);
                let seconds = started.elapsed().as_secs_f64();
                crate::obs::record_bundle_pull(&label, "installed", bytes, seconds);
                crate::obs::audit!(
                    event = "bundle_pull_installed",
                    ca = %label,
                    peer = %offer.origin_node,
                    url = %offer.url,
                    epoch = offer.epoch,
                    manifest_digest = %hex::encode(offer.manifest_digest),
                    bytes,
                    "installed a generation pulled from a peer"
                );
                // This node now holds the generation: say so, so that nodes
                // which missed the first announcement can fetch it from here.
                announce_held(&self.state).await;
                true
            }
            Err(PullError::NotAPuller) => false,
            Err(error) => {
                // A peer that is busy has not failed. Anybody can keep the
                // slots of a publishing node taken, and a back-off here
                // would turn that into this node not asking for minutes;
                // the next announcement or catch-up pass asks again.
                let wait = if matches!(error, PullError::Busy(_)) {
                    Duration::ZERO
                } else {
                    self.backoff
                        .failed(&offer.origin_node, &host, Instant::now())
                };
                crate::obs::record_bundle_pull(
                    &label,
                    error.result(),
                    0,
                    started.elapsed().as_secs_f64(),
                );
                crate::obs::audit!(
                    event = "bundle_pull_rejected",
                    ca = %label,
                    peer = %offer.origin_node,
                    url = %offer.url,
                    epoch = offer.epoch,
                    manifest_digest = %hex::encode(offer.manifest_digest),
                    result = error.result(),
                    backoff_secs = wait.as_secs(),
                    error = %error,
                    "a pulled generation was not installed"
                );
                tracing::warn!(
                    ca = %label,
                    peer = %offer.origin_node,
                    error = %error,
                    "bundle pull failed; serving the generation already held"
                );
                false
            }
        }
    }

    fn refused(&self, label: &str, offer: &Offer, error: &PullError) {
        crate::obs::record_bundle_pull(label, error.result(), 0, 0.0);
        crate::obs::audit!(
            event = "bundle_pull_rejected",
            ca = label,
            peer = %offer.origin_node,
            url = %offer.url,
            epoch = offer.epoch,
            result = error.result(),
            error = %error,
            "an announced bundle URL was not fetched"
        );
    }

    /// Everything peers have announced that this node is behind on, newest
    /// first.
    async fn catch_up(&mut self) {
        let Some(gossip) = self.state.gossip.clone() else {
            return;
        };
        let me = gossip.identity().name.clone();
        let mut offers: Vec<Offer> = gossip
            .generations()
            .await
            .iter()
            .filter(|record| record.origin_node != me)
            .filter_map(Offer::from_record)
            .collect();
        offers.sort_by_key(|offer| std::cmp::Reverse(offer.epoch));
        for offer in offers {
            // `need` is re-evaluated per offer: once the newest generation
            // is installed, the older offers for the scope need nothing.
            self.attempt(&offer).await;
        }
    }

    async fn wait_jitter(&self) {
        if self.settings.jitter.is_zero() {
            return;
        }
        let millis = rand::random_range(0..=self.settings.jitter.as_millis() as u64);
        tokio::select! {
            _ = tokio::time::sleep(Duration::from_millis(millis)) => {}
            _ = self.urgent.notified() => {}
        }
    }

    /// Whether an offer would be requested if tried now: this node is
    /// behind it, the URL is one it fetches, and the peer is not in its
    /// back-off. Only such an offer is worth the jitter wait — the wait
    /// spreads a fleet's fetches, and an offer that will not be fetched has
    /// nothing to spread. Without this, a peer that announces rubbish makes
    /// the one worker sleep up to `jitter_secs` per announcement, with real
    /// announcements queued behind it or dropped from a full queue.
    fn would_fetch(&self, offer: &Offer) -> bool {
        matches!(need(&self.state, offer), Need::Fetch { .. })
            && self.settings.check_url(&offer.url).is_ok_and(|(_, host)| {
                !self
                    .backoff
                    .blocked(&offer.origin_node, &host, Instant::now())
            })
    }

    async fn run(mut self, mut rx: mpsc::Receiver<Trigger>) {
        let mut tick = tokio::time::interval(self.settings.anti_entropy);
        tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        tick.tick().await;
        let mut urgent = UrgentGate::default();
        loop {
            let deferred = urgent.deferred_until();
            tokio::select! {
                trigger = rx.recv() => match trigger {
                    None => return,
                    Some(Trigger::Offer(offer)) => {
                        if self.would_fetch(&offer) {
                            self.wait_jitter().await;
                        }
                        self.attempt(&offer).await;
                    }
                    // An urgent revocation names a scope and an epoch, not a
                    // URL: fetch whatever has been announced, now — unless a
                    // pass for an urgent notice has only just run, in which
                    // case one more runs when the interval is up.
                    Some(Trigger::Urgent) => {
                        if urgent.run_now(Instant::now()) {
                            self.catch_up().await;
                        }
                    }
                },
                _ = tick.tick() => self.catch_up().await,
                _ = async {
                    match deferred {
                        Some(at) => tokio::time::sleep_until(at.into()).await,
                        None => std::future::pending().await,
                    }
                } => {
                    urgent.ran_deferred(Instant::now());
                    self.catch_up().await;
                }
            }
        }
    }
}

/// At most one catch-up pass for urgent notices per [`URGENT_INTERVAL`].
///
/// An urgent notice carries no date, so every copy gossip delivers is
/// admitted, and any peer can send them. Each used to run a whole pass over
/// the announcement table at once. The first of a burst still does; the
/// rest are answered by one more pass when the interval is up, so a notice
/// for a generation announced a moment later is not lost.
const URGENT_INTERVAL: Duration = Duration::from_secs(2);

#[derive(Default)]
struct UrgentGate {
    last: Option<Instant>,
    deferred: bool,
}

impl UrgentGate {
    /// An urgent notice arrived at `now`: run a pass now?
    fn run_now(&mut self, now: Instant) -> bool {
        match self.last {
            Some(last) if now.duration_since(last) < URGENT_INTERVAL => {
                self.deferred = true;
                false
            }
            _ => {
                self.last = Some(now);
                true
            }
        }
    }

    /// When the pass owed to notices that were held back is due.
    fn deferred_until(&self) -> Option<Instant> {
        self.last
            .filter(|_| self.deferred)
            .map(|last| last + URGENT_INTERVAL)
    }

    fn ran_deferred(&mut self, now: Instant) {
        self.deferred = false;
        self.last = Some(now);
    }
}

/// Start the puller. The returned handle is fed by the gossip consumer.
pub fn spawn(state: AppState, settings: PullSettings) -> PullHandle {
    let (tx, rx) = mpsc::channel(256);
    let urgent = Arc::new(Notify::new());
    let puller = Puller {
        state,
        settings,
        backoff: Backoff::default(),
        urgent: urgent.clone(),
    };
    tokio::spawn(puller.run(rx));
    PullHandle { tx, urgent }
}

/// Announce every generation this node holds — with its URL here when
/// `gossip.advertise_bundle_url` is set, and without one otherwise. The
/// announcement is how the rest of the fleet knows what this node serves
/// ([`crate::fleet`]). A no-op without gossip.
pub async fn announce_held(state: &AppState) {
    let Some(gossip) = state.gossip.as_ref() else {
        return;
    };
    let base = state
        .admin
        .config
        .gossip
        .as_ref()
        .and_then(|g| g.advertise_bundle_url.as_deref());
    for bundle in state.responder.committed_bundles() {
        let url = base.map(|base| {
            crate::publish::offer_url(&state.admin.config, base, &bundle.manifest_digest)
        });
        for (issuer_key_hash, epoch) in &bundle.scopes {
            if let Err(e) = gossip
                .announce_generation(
                    bundle.producer_id.clone(),
                    issuer_key_hash.clone(),
                    *epoch,
                    bundle.manifest_digest,
                    url.clone(),
                )
                .await
            {
                tracing::warn!(error = %e, ca = %bundle.label, "gossip re-announce failed");
            }
        }
    }
}

/// Announce what this node holds again on an interval. Announcements are
/// best-effort and a node that was down heard none of them; this is what a
/// late or recovering node catches up from.
pub fn spawn_announcer(state: AppState, every: Duration) {
    tokio::spawn(async move {
        let mut tick = tokio::time::interval(every);
        tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        tick.tick().await;
        loop {
            tick.tick().await;
            announce_held(&state).await;
        }
    });
}

#[cfg(test)]
mod tests {
    use super::*;

    fn settings(allowed: &[&str], insecure: bool) -> PullSettings {
        let entries: Vec<String> = allowed.iter().map(|s| s.to_string()).collect();
        let (allowed_hosts, unusable_hosts) = PullSettings::read_hosts(&entries);
        PullSettings {
            allowed_hosts,
            unusable_hosts,
            max_bytes: 1024,
            insecure,
            anti_entropy: Duration::from_secs(300),
            jitter: Duration::ZERO,
            client: reqwest::Client::new(),
        }
    }

    #[test]
    fn only_the_bundle_route_on_an_allowed_host_is_fetched() {
        let s = settings(&["ocsp-1.example", "10.0.0.5:2560"], false);
        let digest = "ab".repeat(32);
        let ok = format!("https://ocsp-1.example/.well-known/ahu/by-digest/{digest}");
        assert_eq!(s.check_url(&ok).unwrap().1, "ocsp-1.example");
        assert!(
            s.check_url("https://OCSP-1.example/.well-known/ahu/issuing.ahu")
                .is_ok()
        );

        for (url, why) in [
            // A host nobody listed — the metadata-service case.
            (
                "https://169.254.169.254/.well-known/ahu/x.ahu",
                "not in gossip.pull.allowed_hosts",
            ),
            // The right host on another port is another service.
            (
                "https://ocsp-1.example:8443/.well-known/ahu/x.ahu",
                "not in gossip.pull.allowed_hosts",
            ),
            (
                "http://ocsp-1.example/.well-known/ahu/x.ahu",
                "http:// is refused",
            ),
            (
                "https://ocsp-1.example/api/admin/config",
                "only the bundle route",
            ),
            (
                "https://ocsp-1.example/.well-known/ahu/../../api/admin/config",
                "only the bundle route",
            ),
            // Encoded separators and dots are one path segment to this
            // node's URL parser and a way out of the route to a proxy that
            // decodes them.
            (
                "https://ocsp-1.example/.well-known/ahu/%2e%2e%2f%2e%2e%2fapi%2fadmin%2fconfig",
                "only the bundle route",
            ),
            (
                "https://ocsp-1.example/.well-known/ahu/by-digest/ab%2F..%2F..%2Fapi",
                "only the bundle route",
            ),
            (
                "https://ocsp-1.example/.well-known/ahu/x.ahu;jsessionid=1",
                "only the bundle route",
            ),
            (
                "https://ocsp-1.example/.well-known/ahu/x.ahu?next=http://evil",
                "only the bundle route",
            ),
            (
                "https://user:pw@ocsp-1.example/.well-known/ahu/x.ahu",
                "credentials",
            ),
            (
                "file:///var/lib/hoike/state/state.json",
                "not http or https",
            ),
            ("not a url", "not a URL"),
        ] {
            let err = s.check_url(url).unwrap_err();
            assert!(err.contains(why), "{url}: {err}");
        }

        // `insecure` admits http, and nothing else changes.
        let s = settings(&["10.0.0.5:2560"], true);
        assert!(
            s.check_url("http://10.0.0.5:2560/.well-known/ahu/x.ahu")
                .is_ok()
        );
        assert!(
            s.check_url("http://10.0.0.6:2560/.well-known/ahu/x.ahu")
                .is_err()
        );
    }

    /// An entry is compared as the URL parser writes a host, not as typed.
    #[test]
    fn an_allowed_host_matches_however_it_is_written() {
        let s = settings(
            &[
                "ocsp-1.example:443",
                "OCSP-2.Example.",
                "bücher.example",
                "::1",
                "[fd00::5]:2560",
                "10.0.0.5:80",
                "http://not-a-host",
                "host:port",
                "",
            ],
            true,
        );
        assert_eq!(s.unusable_hosts(), ["http://not-a-host", "host:port", ""]);
        for url in [
            "https://ocsp-1.example/.well-known/ahu/x.ahu",
            "https://ocsp-1.example:443/.well-known/ahu/x.ahu",
            "https://ocsp-2.example/.well-known/ahu/x.ahu",
            "https://ocsp-2.example./.well-known/ahu/x.ahu",
            "https://bücher.example/.well-known/ahu/x.ahu",
            "https://xn--bcher-kva.example/.well-known/ahu/x.ahu",
            "https://[::1]/.well-known/ahu/x.ahu",
            "https://[0:0:0:0:0:0:0:1]/.well-known/ahu/x.ahu",
            "https://[fd00::5]:2560/.well-known/ahu/x.ahu",
            "http://10.0.0.5/.well-known/ahu/x.ahu",
        ] {
            assert!(s.check_url(url).is_ok(), "{url}: {:?}", s.check_url(url));
        }
        for url in [
            // A port is still part of the entry.
            "https://ocsp-1.example:8443/.well-known/ahu/x.ahu",
            "http://ocsp-1.example/.well-known/ahu/x.ahu",
            "https://ocsp-2.example:8443/.well-known/ahu/x.ahu",
            "https://[::1]:2560/.well-known/ahu/x.ahu",
            "https://[fd00::5]/.well-known/ahu/x.ahu",
            "https://10.0.0.5/.well-known/ahu/x.ahu",
            // And a name is the whole name.
            "https://ocsp-1.example.evil.example/.well-known/ahu/x.ahu",
            "https://evil-ocsp-1.example/.well-known/ahu/x.ahu",
            "https://not-a-host/.well-known/ahu/x.ahu",
        ] {
            let err = s.check_url(url).unwrap_err();
            assert!(
                err.contains("not in gossip.pull.allowed_hosts"),
                "{url}: {err}"
            );
        }
    }

    #[test]
    fn a_burst_of_urgent_notices_is_two_passes_not_one_each() {
        let mut gate = UrgentGate::default();
        let start = Instant::now();
        assert!(gate.run_now(start), "the first runs at once");
        assert_eq!(gate.deferred_until(), None);
        for millis in [1, 50, 900] {
            assert!(!gate.run_now(start + Duration::from_millis(millis)));
        }
        // What was held back is owed one pass, when the interval is up.
        assert_eq!(gate.deferred_until(), Some(start + URGENT_INTERVAL));
        gate.ran_deferred(start + URGENT_INTERVAL);
        assert_eq!(gate.deferred_until(), None);
        assert!(!gate.run_now(start + URGENT_INTERVAL + Duration::from_millis(1)));
        // And a notice after a quiet interval runs at once again.
        assert!(gate.run_now(start + URGENT_INTERVAL * 3));
    }

    #[test]
    fn a_failing_host_is_left_alone_for_longer_each_time() {
        let mut backoff = Backoff::default();
        let now = Instant::now();
        assert!(!backoff.blocked("p", "a", now));
        assert_eq!(backoff.failed("p", "a", now), Duration::from_secs(30));
        assert!(backoff.blocked("p", "a", now + Duration::from_secs(29)));
        assert!(!backoff.blocked("p", "a", now + Duration::from_secs(31)));
        assert!(
            !backoff.blocked("p", "b", now),
            "another host is not affected"
        );
        assert!(
            !backoff.blocked("q", "a", now),
            "nor is what another peer announces at the same host"
        );
        assert_eq!(backoff.failed("p", "a", now), Duration::from_secs(60));
        for _ in 0..20 {
            backoff.failed("p", "a", now);
        }
        assert_eq!(backoff.failed("p", "a", now), BACKOFF_MAX);
        backoff.succeeded("p", "a");
        assert!(!backoff.blocked("p", "a", now));

        // Names are a peer's to choose: the table stays bounded.
        for n in 0..BACKOFF_ENTRIES * 2 {
            backoff.failed(&format!("peer-{n}"), "a", now);
        }
        assert!(backoff.failures.len() <= BACKOFF_ENTRIES);
    }
}
