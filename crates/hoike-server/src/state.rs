use hoike_core::ResponderState;
use hoike_core::config::Config;
use std::collections::HashMap;
use std::sync::Arc;
use std::time::Instant;
use tokio::sync::Mutex;

#[derive(Clone)]
pub struct AppState {
    pub responder: Arc<ResponderState>,
    pub live_signers: Arc<std::sync::RwLock<HashMap<String, Arc<LiveSignerState>>>>,
    pub signer: Option<Arc<SignerContext>>,
    /// Handle to the running gossip node, when this process participates in the
    /// SWIM mesh. `None` when gossip is disabled — admin fleet endpoints then
    /// report an empty/disabled roster instead of members and generations.
    pub gossip: Option<Arc<hoike_gossip::GossipNode>>,
    pub admin: Arc<AdminState>,
    /// Startup-validated outbound clients for nonce forwarding (F10/S8),
    /// keyed by CA label. Built once by `forwarding::build_forward_clients`;
    /// each forward-enabled CA gets exactly one client under its own trust
    /// policy, so two CAs can never share (or silently overwrite) roots.
    pub forward_clients: Arc<HashMap<String, reqwest::Client>>,
    /// Per CA label: how much more nonce work may start (see
    /// [`NONCE_WORK_PER_CA`]).
    nonce_work: Arc<HashMap<String, Arc<tokio::sync::Semaphore>>>,
}

/// How many requests with a nonce one CA may have under way at a time:
/// waiting for its live signer or signing, or forwarded and unanswered.
///
/// A pre-signed answer is a lookup. A nonce asks for a signature with the
/// responder key — one at a time, behind a lock — or for a request to the
/// signer that may take ten seconds, and the listener takes nonces from
/// anyone. Unbounded, the requests queue for the key or open connections to
/// the signer for as long as they keep coming. Past this many, a request is
/// answered `tryLater`: the client asks again, or asks without a nonce and
/// is served the stored response.
///
/// The bound is per CA so that one CA's slow signer does not take another's
/// turn. Sixty-four waiting on one key is a second or two of work for a key
/// in a file and several for a token; more than that waiting is no longer
/// an answer a client is still there for.
pub const NONCE_WORK_PER_CA: usize = 64;

/// Held while one request's nonce work is under way
/// ([`AppState::begin_nonce_work`]).
pub struct NonceWork(#[allow(dead_code)] Option<tokio::sync::OwnedSemaphorePermit>);

pub struct LiveSignerState {
    pub signer: Mutex<hoike_sign::live::LiveSignerKey>,
    pub responder_key_bytes: Vec<u8>,
    pub validity_secs: u64,
    pub responder_cert_der: Option<Vec<u8>>,
}

/// Shared on-demand signing context. Holds the persistent revocation sources
/// (DogtagSync retains a sync cookie — must be shared, not rebuilt each pass)
/// behind a mutex that serializes on-demand signing (admin API) against the
/// background signer loop, so epoch derivation (from the state store) and
/// `{label}.ahu` writes never interleave.
pub struct SignerContext {
    pub sources: Mutex<hoike_sign::PersistentSources>,
    /// Whether this node may sign right now. Every signing path reads it
    /// after taking `sources`, and activation changes it under `sources`, so
    /// activation never lands in the middle of a pass. A stall can, and the
    /// pass asks again before each CA and before it publishes
    /// (`SignerControl::publish_gate`): what it has signed is dropped.
    pub control: crate::signer_control::SignerControl,
}

impl SignerContext {
    /// A context for an active signer that reports a second signer and
    /// keeps signing.
    pub fn new(sources: hoike_sign::PersistentSources) -> Self {
        Self::from_config(sources, &hoike_core::config::SignerConfig::default())
    }

    /// A context whose starting state comes from the `[signer]` block.
    pub fn from_config(
        sources: hoike_sign::PersistentSources,
        signer: &hoike_core::config::SignerConfig,
    ) -> Self {
        let mut control = crate::signer_control::SignerControl::new(signer);
        if let Some(lease) = sources.lease() {
            control = control.with_lease(lease.clone());
        }
        let mut sources = sources;
        sources.set_publish_gate(control.publish_gate());
        SignerContext {
            sources: Mutex::new(sources),
            control,
        }
    }

    /// [`Self::from_config`] for a node with a state directory: a stall is
    /// recorded there, and a node that starts with one recorded is stalled.
    pub fn from_config_in(
        sources: hoike_sign::PersistentSources,
        signer: &hoike_core::config::SignerConfig,
        state_dir: &std::path::Path,
    ) -> Self {
        let mut ctx = Self::from_config(sources, signer);
        ctx.control = ctx
            .control
            .with_stall_record(crate::signer_control::stall_record(state_dir));
        ctx
    }
}

pub struct AdminState {
    pub config: Config,
    pub started_at: Instant,
    pub sessions: Mutex<HashMap<String, Session>>,
}

#[derive(Clone)]
pub struct Session {
    pub operator_name: String,
    pub role: OperatorRole,
    pub expires_at: Instant,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum OperatorRole {
    Administrator,
    Operator,
    Viewer,
}

impl OperatorRole {
    pub fn rank(self) -> u8 {
        match self {
            Self::Viewer => 1,
            Self::Operator => 2,
            Self::Administrator => 3,
        }
    }

    pub fn has_at_least(self, min: Self) -> bool {
        self.rank() >= min.rank()
    }
}

impl std::str::FromStr for OperatorRole {
    type Err = String;
    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s {
            "administrator" => Ok(Self::Administrator),
            "operator" => Ok(Self::Operator),
            "viewer" => Ok(Self::Viewer),
            other => Err(format!("unknown role: {other}")),
        }
    }
}

impl std::fmt::Display for OperatorRole {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Administrator => write!(f, "administrator"),
            Self::Operator => write!(f, "operator"),
            Self::Viewer => write!(f, "viewer"),
        }
    }
}

impl AppState {
    /// Fallible since F10: building the per-CA forwarding clients validates
    /// the `forward_ca` material at startup, so an unreadable, empty, or
    /// malformed root bundle (or a root pinned to a non-HTTPS target) fails
    /// here instead of degrading the forward channel at request time.
    pub fn new(responder: ResponderState, config: Config) -> Result<Self, String> {
        let forward_clients = crate::forwarding::build_forward_clients(&config)?;
        let nonce_work = config
            .ca
            .iter()
            .map(|ca| {
                (
                    ca.label.clone(),
                    Arc::new(tokio::sync::Semaphore::new(NONCE_WORK_PER_CA)),
                )
            })
            .collect();
        Ok(AppState {
            responder: Arc::new(responder),
            live_signers: Arc::new(std::sync::RwLock::new(HashMap::new())),
            signer: None,
            gossip: None,
            admin: Arc::new(AdminState {
                config,
                started_at: Instant::now(),
                sessions: Mutex::new(HashMap::new()),
            }),
            forward_clients: Arc::new(forward_clients),
            nonce_work: Arc::new(nonce_work),
        })
    }

    /// Leave to start nonce work for a CA, held until the returned permit is
    /// dropped; `None` when [`NONCE_WORK_PER_CA`] requests are at it already.
    pub fn begin_nonce_work(&self, label: &str) -> Option<NonceWork> {
        match self.nonce_work.get(label) {
            Some(slots) => slots
                .clone()
                .try_acquire_owned()
                .ok()
                .map(|p| NonceWork(Some(p))),
            // No `[[ca]]` block: nothing signs or forwards for it.
            None => Some(NonceWork(None)),
        }
    }

    /// Outbound forwarding client for a CA label (F10/S8). `None` when the CA
    /// has no client — a forwarding lookup without one is a configuration
    /// mismatch the handler reports, never a cross-CA trust fallback.
    pub fn forward_client_for(&self, label: &str) -> Option<&reqwest::Client> {
        self.forward_clients.get(label)
    }

    /// Single-CA compatibility builder; never provides a cross-CA fallback.
    pub fn with_live_signer(self, live: LiveSignerState) -> Self {
        let labels: Vec<_> = self
            .admin
            .config
            .ca
            .iter()
            .filter(|ca| ca.nonce_policy == "live")
            .map(|ca| ca.label.clone())
            .collect();
        assert_eq!(
            labels.len(),
            1,
            "with_live_signer requires exactly one live CA"
        );
        self.with_live_signer_for(&labels[0], live)
    }

    pub fn with_live_signer_for(self, label: &str, live: LiveSignerState) -> Self {
        self.live_signers
            .write()
            .expect("live signer lock poisoned")
            .insert(label.into(), Arc::new(live));
        self
    }

    pub fn live_signer_for(&self, label: &str) -> Option<Arc<LiveSignerState>> {
        self.live_signers.read().ok()?.get(label).cloned()
    }

    pub fn reload_live_signer(&self, ca: &hoike_core::config::CaConfig) -> Result<(), String> {
        if ca.nonce_policy != "live" {
            return Ok(());
        }
        let live = LiveSignerState::from_config_with_crypto(ca, &self.admin.config.crypto)?;
        self.live_signers
            .write()
            .map_err(|e| e.to_string())?
            .insert(ca.label.clone(), Arc::new(live));
        Ok(())
    }

    /// Attach the shared on-demand signing context. The returned `Arc` is also
    /// cloned into the background signer loop so both paths share one mutex.
    pub fn with_signer_context(mut self, ctx: SignerContext) -> Self {
        self.signer = Some(Arc::new(ctx));
        self
    }

    /// Attach a handle to the running gossip node so admin fleet endpoints can
    /// read membership and the generation table, and so the signer path can
    /// announce new generations.
    pub fn with_gossip(mut self, gossip: Arc<hoike_gossip::GossipNode>) -> Self {
        self.gossip = Some(gossip);
        self
    }
}

impl LiveSignerState {
    /// Load under the `compatibility` crypto policy.
    pub fn from_config(ca: &hoike_core::config::CaConfig) -> Result<Self, String> {
        Self::from_config_with_crypto(ca, &hoike_core::config::CryptoConfig::default())
    }

    /// Load the CA's live signing key, enforcing the configured `[crypto]`
    /// policy on the key and algorithm.
    pub fn from_config_with_crypto(
        ca: &hoike_core::config::CaConfig,
        crypto: &hoike_core::config::CryptoConfig,
    ) -> Result<Self, String> {
        let policy =
            hoike_sign::crypto::policy_from_config(crypto).map_err(|e| format!("[crypto]: {e}"))?;
        let material = hoike_sign::live::load_live_material_with_policy(ca, &policy)?;
        Ok(Self {
            signer: Mutex::new(material.key),
            responder_key_bytes: material.responder_key_bytes,
            validity_secs: ca.validity_secs,
            responder_cert_der: material.responder_cert_der,
        })
    }
}
