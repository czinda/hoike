use serde::Deserialize;
use std::path::PathBuf;

#[derive(Debug, Deserialize, Clone)]
#[serde(deny_unknown_fields)]
pub struct Config {
    pub server: ServerConfig,
    pub storage: StorageConfig,
    #[serde(default)]
    pub ca: Vec<CaConfig>,
    pub gossip: Option<GossipConfigSection>,
    /// Cryptographic policy. Omitted means the `compatibility` profile.
    #[serde(default)]
    pub crypto: CryptoConfig,
    /// How this node behaves as one of several signers. Omitted means an
    /// active signer that reports a second signer and keeps signing.
    #[serde(default)]
    pub signer: SignerConfig,
    /// The audit stream as a file of its own. Omitted: audit events go to
    /// the diagnostic stream only, as they always have.
    pub audit: Option<AuditConfig>,
}

/// `[audit]` — a second copy of every audit event, one JSON record per line,
/// each naming the digest of the record before it (`hoike audit verify`).
#[derive(Debug, Deserialize, Clone, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct AuditConfig {
    /// The file to append to. Created if absent; its directory must exist.
    /// A node that cannot open it does not start.
    pub path: PathBuf,
    /// An Ed25519 PKCS#8 private key the node signs checkpoints with: a
    /// record that signs for every record before it. A key for this and
    /// nothing else.
    pub checkpoint_key: Option<PathBuf>,
    /// The longest that records wait for a checkpoint.
    #[serde(default = "default_checkpoint_secs")]
    pub checkpoint_secs: u64,
    /// Also hand every record to journald (identifier `hoike-audit`), to be
    /// forwarded off the host. A node that finds no journald does not start.
    #[serde(default)]
    pub journal: bool,
}

fn default_checkpoint_secs() -> u64 {
    300
}

/// `[signer]` — settings for running more than one signer host for a CA.
///
/// hoike has no election: one signer is active because an operator made it
/// so. These settings make the other one a real state (`standby`), make a
/// second active signer visible (`on_foreign_signer`), and let edges see a
/// fork in the generation chain (`chain_generations`).
#[derive(Debug, Deserialize, Clone, Default, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct SignerConfig {
    /// Start without signing. The node loads and checks everything a signing
    /// pass needs, follows the bundles delivered to its bundle directory, and
    /// signs nothing until `POST /api/admin/signer/activate` or a restart
    /// without this setting.
    #[serde(default)]
    pub standby: bool,
    /// What to do when another node announces a generation for a CA this
    /// node signs.
    #[serde(default)]
    pub on_foreign_signer: OnForeignSigner,
    /// The gossip node names of the other signer hosts for this node's CAs.
    /// Empty (the default): with `on_foreign_signer = "stall"`, an
    /// announcement from any node stalls this signer. Set: only an
    /// announcement from one of these nodes does, and one from any other
    /// node is reported and signing continues. Every node announces the
    /// generations it holds, so without this list any node that can gossip —
    /// an edge, or with `auth_mode = "permissive"` anything that can reach
    /// the gossip port — can stop this signer with one announcement.
    #[serde(default)]
    pub other_signers: Vec<String>,
    /// Put the digest of the previous generation's manifest in every
    /// generation. Readers from 0.3.2 and earlier refuse a chained generation
    /// that does not directly follow the one they hold, so every edge is
    /// upgraded before this is switched on.
    #[serde(default)]
    pub chain_generations: bool,
    /// Threads that sign responses in a pass. Unset, 0 or 1 signs on one
    /// thread. Signing is most of a pass and each response is signed on its
    /// own, so a pass shortens almost in proportion until the cores (or,
    /// with a PKCS#11 key, the token's sessions) run out. The bundle is the
    /// same either way.
    #[serde(default)]
    pub sign_threads: usize,
    /// `[signer.lease]`: hold a lease in a shared database before signing,
    /// and take every epoch from it. Without it, this node signs whenever it
    /// is not in standby.
    #[serde(default)]
    pub lease: Option<LeaseConfig>,
}

/// `[signer.lease]`: the shared row that makes one signer per CA active and
/// hands out epochs (`hoike_core::lease`).
#[derive(Debug, Deserialize, Clone, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct LeaseConfig {
    /// `"postgres"` or `"mariadb"`. SQLite cannot be shared between hosts.
    pub backend: String,
    /// Name of the environment variable holding the DSN. The DSN itself
    /// never appears in configuration.
    pub dsn_env: String,
    /// PEM bundle the database server's certificate must chain to.
    #[serde(default)]
    pub tls_ca: Option<PathBuf>,
    /// PEM client certificate, with `tls_key`.
    #[serde(default)]
    pub tls_cert: Option<PathBuf>,
    #[serde(default)]
    pub tls_key: Option<PathBuf>,
    /// How long a grant lasts without being renewed. A node renews every
    /// third of this.
    #[serde(default = "default_lease_ttl_secs")]
    pub ttl_secs: u64,
    /// How long before its own deadline a node stops relying on the lease.
    #[serde(default = "default_lease_margin_secs")]
    pub margin_secs: u64,
    /// This node's name in the lease. Defaults to `gossip.node_name`.
    #[serde(default)]
    pub holder: Option<String>,
}

fn default_lease_ttl_secs() -> u64 {
    60
}

fn default_lease_margin_secs() -> u64 {
    15
}

/// The lease backends, as `signer.lease.backend` spells them.
pub const LEASE_BACKENDS: &[&str] = &["postgres", "mariadb"];

impl LeaseConfig {
    /// The name this node holds the lease under.
    pub fn holder_name(&self, gossip: Option<&GossipConfigSection>) -> Option<String> {
        self.holder
            .clone()
            .or_else(|| gossip.map(|g| g.node_name.clone()))
            .filter(|name| !name.is_empty())
    }

    fn validate(&self, gossip: Option<&GossipConfigSection>) -> Result<(), String> {
        if !LEASE_BACKENDS.contains(&self.backend.as_str()) {
            return Err(format!(
                "signer.lease.backend \"{}\" — expected one of: {} (a lease is shared between \
                 hosts, so sqlite is not one of them)",
                self.backend,
                LEASE_BACKENDS.join(", ")
            ));
        }
        if self.dsn_env.is_empty() {
            return Err(
                "signer.lease.dsn_env must name the environment variable holding the DSN".into(),
            );
        }
        if self.tls_cert.is_some() != self.tls_key.is_some() {
            return Err("signer.lease.tls_cert and tls_key are set together".into());
        }
        if !(15..=3600).contains(&self.ttl_secs) {
            return Err(format!(
                "signer.lease.ttl_secs = {} — expected 15 to 3600",
                self.ttl_secs
            ));
        }
        // A renewal every ttl/3 has to land while the lease is still relied
        // on, with one missed round to spare.
        if self.margin_secs == 0 || self.margin_secs * 3 > self.ttl_secs {
            return Err(format!(
                "signer.lease.margin_secs = {} — expected 1 to {} (a third of ttl_secs)",
                self.margin_secs,
                self.ttl_secs / 3
            ));
        }
        match self.holder_name(gossip) {
            None => Err(
                "signer.lease.holder is not set and there is no gossip.node_name to use: every \
                 signer needs its own name in the lease"
                    .into(),
            ),
            Some(name) if name.len() > 128 => {
                Err("signer.lease.holder is longer than 128 bytes".into())
            }
            Some(_) => Ok(()),
        }
    }
}

/// What a signer does when it sees another signer's generation for one of its
/// own CAs. A closed set, like `ServerMode`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum OnForeignSigner {
    /// Log, write an audit event, count it, and keep signing.
    #[default]
    Alert,
    /// The same, and stop signing until an operator activates this node
    /// again: a stall rather than a fork.
    Stall,
}

impl OnForeignSigner {
    /// Every accepted spelling, in documentation order.
    pub const NAMES: [&'static str; 2] = ["alert", "stall"];

    pub fn as_str(self) -> &'static str {
        match self {
            OnForeignSigner::Alert => "alert",
            OnForeignSigner::Stall => "stall",
        }
    }

    /// Exact lowercase match only.
    pub fn parse(value: &str) -> Option<Self> {
        match value {
            "alert" => Some(OnForeignSigner::Alert),
            "stall" => Some(OnForeignSigner::Stall),
            _ => None,
        }
    }
}

impl std::fmt::Display for OnForeignSigner {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.as_str())
    }
}

impl serde::Serialize for OnForeignSigner {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(self.as_str())
    }
}

impl<'de> Deserialize<'de> for OnForeignSigner {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let value = String::deserialize(deserializer)?;
        OnForeignSigner::parse(&value).ok_or_else(|| {
            serde::de::Error::custom(format!(
                "invalid signer.on_foreign_signer \"{value}\" — expected one of: {} (exact lowercase)",
                OnForeignSigner::NAMES.join(", ")
            ))
        })
    }
}

/// `[crypto]` — administrator cryptographic policy, enforced by the signer
/// independently of where keys live.
#[derive(Debug, Deserialize, Clone)]
#[serde(deny_unknown_fields)]
pub struct CryptoConfig {
    /// Built-in profile: `compatibility` (default), `enterprise`,
    /// `high-assurance`, `cnsa-1.0`, `pqc-only`, `cnsa-2.0`. A profile
    /// restricts the algorithms Hoike will sign with; it does not by itself
    /// establish CNSA or FIPS 140-3 compliance.
    #[serde(default = "default_crypto_policy")]
    pub policy: String,
    /// Override the profile's minimum RSA modulus size in bits. Cannot
    /// re-enable RSA in a profile that disables it.
    pub minimum_rsa_bits: Option<usize>,
    /// Override the profile's permitted curves (`p256`, `p384`, `p521`).
    pub allowed_curves: Option<Vec<String>>,
    /// Override whether SHA-1 CertIDs may be produced. Independent of
    /// signature digests: SHA-1 signatures are never generated.
    pub allow_sha1_certid: Option<bool>,
}

impl Default for CryptoConfig {
    fn default() -> Self {
        CryptoConfig {
            policy: default_crypto_policy(),
            minimum_rsa_bits: None,
            allowed_curves: None,
            allow_sha1_certid: None,
        }
    }
}

fn default_crypto_policy() -> String {
    "compatibility".into()
}

/// Built-in `[crypto] policy` profile names.
pub const CRYPTO_POLICY_PROFILES: &[&str] = &[
    "compatibility",
    "enterprise",
    "high-assurance",
    "cnsa-1.0",
    "pqc-only",
    "cnsa-2.0",
];

/// Every `sig_alg` value a CA may configure.
pub const SIGNATURE_ALGORITHMS: &[&str] = &[
    "ecdsa-p256",
    "ecdsa-p384",
    "ecdsa-p521",
    "rsa-pkcs1-sha256",
    "rsa-pkcs1-sha384",
    "rsa-pkcs1-sha512",
    "rsa-pss-sha256",
    "rsa-pss-sha384",
    "rsa-pss-sha512",
    "ml-dsa-44",
    "ml-dsa-65",
    "ml-dsa-87",
];

/// Every `seal_alg` value a CA may configure: the algorithms the `ahu`
/// reader verifies a bundle seal with. Mirrors
/// `hoike_sign::seal_algorithm_names()` (hoike-core cannot depend on it; a
/// test in hoike-sign holds the two together).
pub const SEAL_ALGORITHMS: &[&str] = &[
    "ecdsa-p256",
    "rsa-pkcs1-sha256",
    "rsa-pkcs1-sha384",
    "rsa-pkcs1-sha512",
    "rsa-pss-sha256",
    "rsa-pss-sha384",
    "rsa-pss-sha512",
    "ml-dsa-44",
    "ml-dsa-65",
    "ml-dsa-87",
];

#[derive(Debug, Deserialize, Clone)]
#[serde(deny_unknown_fields)]
pub struct GossipConfigSection {
    #[serde(default)]
    pub enabled: bool,
    #[serde(default = "default_gossip_bind")]
    pub bind: String,
    #[serde(default)]
    pub seeds: Vec<String>,
    #[serde(default = "default_gossip_node_name")]
    pub node_name: String,
    /// Explicit inbound authentication policy for gossip broadcasts (FPT_ITT.1,
    /// F09): "required" (default) or "permissive". Validated against those two
    /// values here; the CLI bridges the string to hoike-gossip's `AuthMode`.
    /// `required` drops unsigned/unknown/forged broadcasts and needs an
    /// `identity_key`; `permissive` is the documented rollout mode that still
    /// accepts unsigned legacy broadcasts while verifying signed ones.
    #[serde(default = "default_gossip_auth_mode")]
    pub auth_mode: String,
    /// Path to an Ed25519 PKCS#8 private key used to sign outbound gossip
    /// messages (design §6.3, FPT_ITT.1). Required when gossip is enabled in
    /// `auth_mode = "required"`; optional while rolling out in permissive mode.
    pub identity_key: Option<PathBuf>,
    /// Deprecated unbound key list. Nonempty values fail configuration with
    /// migration instructions; use peer_identities to authorize each key's
    /// node identity.
    #[serde(default)]
    pub peer_keys: Vec<PathBuf>,
    #[serde(default)]
    pub peer_identities: std::collections::BTreeMap<String, PathBuf>,
    /// The base URL other nodes fetch this node's bundles from, for example
    /// `https://ocsp-1.example`. Set, every generation this node announces
    /// carries `<base>/.well-known/ahu/by-digest/<manifest digest>`. Needs
    /// `server.publish_bundles = true`.
    pub advertise_bundle_url: Option<String>,
    /// How often this node announces the generations it holds. The fleet
    /// view is built from these, and with `advertise_bundle_url` a node that
    /// was down catches up from them. Default 300.
    #[serde(default = "default_reannounce_secs")]
    pub reannounce_secs: u64,
    /// Fetch and install the generations other nodes announce.
    pub pull: Option<GossipPullConfig>,
}

fn default_reannounce_secs() -> u64 {
    300
}

/// `[gossip.pull]` — pull-on-announce. A node acts on an announcement only
/// by fetching the sealed bundle it names and admitting it exactly as it
/// admits a file: gossip carries no status and there is no way around
/// admission.
#[derive(Debug, Deserialize, Clone, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct GossipPullConfig {
    #[serde(default)]
    pub enabled: bool,
    /// The hosts a bundle may be fetched from, as `host` or `host:port`,
    /// exactly as they appear in the announced URL. An announcement is signed
    /// by a peer, but a compromised peer must not be able to point the fleet
    /// at an arbitrary URL, and gossip membership is not authenticated.
    #[serde(default)]
    pub allowed_hosts: Vec<String>,
    /// The largest bundle this node will download, in bytes. No default:
    /// the operator knows the size of their bundles.
    pub max_bundle_bytes: Option<u64>,
    /// Allow `http://` URLs. A bundle is authenticated by its seal either
    /// way; TLS keeps the transfer private and the peer identified.
    #[serde(default)]
    pub insecure: bool,
    /// PEM roots for `https://` peers, replacing the public web roots.
    pub ca_cert: Option<PathBuf>,
    /// Whole-transfer timeout.
    #[serde(default = "default_pull_timeout_secs")]
    pub timeout_secs: u64,
    /// How often this node compares what peers have announced with what it
    /// holds and fetches anything it is behind on — and, when it advertises
    /// a URL, how often it announces what it holds again.
    #[serde(default = "default_pull_anti_entropy_secs")]
    pub anti_entropy_secs: u64,
    /// Upper bound of the random delay before an announced generation is
    /// fetched, so a fleet does not arrive at one node together. Not applied
    /// to an urgent revocation.
    #[serde(default = "default_pull_jitter_secs")]
    pub jitter_secs: u64,
}

fn default_pull_timeout_secs() -> u64 {
    120
}
fn default_pull_anti_entropy_secs() -> u64 {
    300
}
fn default_pull_jitter_secs() -> u64 {
    5
}

/// Split an `http(s)://host[:port]` base URL into scheme and authority.
/// Nothing else is accepted: no path, query, fragment or credentials.
pub fn parse_base_url(value: &str) -> Result<(&str, &str), String> {
    let (scheme, rest) = value
        .split_once("://")
        .filter(|(scheme, _)| matches!(*scheme, "http" | "https"))
        .ok_or_else(|| format!("'{value}' must start with http:// or https://"))?;
    let authority = rest.strip_suffix('/').unwrap_or(rest);
    if authority.is_empty()
        || authority.contains(['/', '?', '#', '@', ' '])
        || authority.starts_with(':')
    {
        return Err(format!(
            "'{value}' must be scheme://host[:port] with no path, query or credentials"
        ));
    }
    Ok((scheme, authority))
}

fn default_gossip_bind() -> String {
    "0.0.0.0:7946".into()
}
fn default_gossip_node_name() -> String {
    std::env::var("HOSTNAME").unwrap_or_else(|_| "hoike-node".into())
}
fn default_gossip_auth_mode() -> String {
    "required".into()
}

/// What a node does: `server.mode`.
///
/// A closed set. An unrecognised value is a parse error, so a typo such as
/// `"signr"` can never run as an undefined serving-only node (C17). The
/// lowercase spellings are the configuration, log and admin-API contract —
/// the web UI compares against them.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum ServerMode {
    /// Serves pre-signed bundles; holds no signing key.
    #[default]
    Edge,
    /// Produces bundles; serves live-nonce answers only where configured.
    Signer,
    /// Produces bundles and serves them from the same process.
    Combined,
}

impl ServerMode {
    /// Every accepted spelling, in documentation order.
    pub const NAMES: [&'static str; 3] = ["edge", "signer", "combined"];

    pub fn as_str(self) -> &'static str {
        match self {
            ServerMode::Edge => "edge",
            ServerMode::Signer => "signer",
            ServerMode::Combined => "combined",
        }
    }

    /// Exact lowercase match only: `Signer` and ` signer` are errors.
    pub fn parse(value: &str) -> Option<Self> {
        match value {
            "edge" => Some(ServerMode::Edge),
            "signer" => Some(ServerMode::Signer),
            "combined" => Some(ServerMode::Combined),
            _ => None,
        }
    }

    /// Whether this mode runs the signer loop and needs signing material.
    pub fn signs(self) -> bool {
        match self {
            ServerMode::Edge => false,
            ServerMode::Signer | ServerMode::Combined => true,
        }
    }
}

impl std::fmt::Display for ServerMode {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.as_str())
    }
}

impl serde::Serialize for ServerMode {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(self.as_str())
    }
}

impl<'de> Deserialize<'de> for ServerMode {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let value = String::deserialize(deserializer)?;
        ServerMode::parse(&value).ok_or_else(|| {
            serde::de::Error::custom(format!(
                "invalid server.mode \"{value}\" — expected one of: {} (exact lowercase)",
                ServerMode::NAMES.join(", ")
            ))
        })
    }
}

/// What to do with an OCSP request that carries more than one `CertID`.
///
/// RFC 9919 (and RFC 5019 before it) requires a client to send exactly one
/// `Request`, and a responder that serves pre-signed answers cannot combine
/// them: the response is one signed object. A closed set, like `ServerMode`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum MultiCertId {
    /// Answer for the first `CertID` and ignore the rest. The behaviour of
    /// every release before the setting existed.
    #[default]
    First,
    /// Answer `malformedRequest`.
    Reject,
}

impl MultiCertId {
    /// Every accepted spelling, in documentation order.
    pub const NAMES: [&'static str; 2] = ["first", "reject"];

    pub fn as_str(self) -> &'static str {
        match self {
            MultiCertId::First => "first",
            MultiCertId::Reject => "reject",
        }
    }

    /// Exact lowercase match only.
    pub fn parse(value: &str) -> Option<Self> {
        match value {
            "first" => Some(MultiCertId::First),
            "reject" => Some(MultiCertId::Reject),
            _ => None,
        }
    }
}

impl std::fmt::Display for MultiCertId {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.as_str())
    }
}

impl serde::Serialize for MultiCertId {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(self.as_str())
    }
}

impl<'de> Deserialize<'de> for MultiCertId {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let value = String::deserialize(deserializer)?;
        MultiCertId::parse(&value).ok_or_else(|| {
            serde::de::Error::custom(format!(
                "invalid server.multi_certid \"{value}\" — expected one of: {} (exact lowercase)",
                MultiCertId::NAMES.join(", ")
            ))
        })
    }
}

#[derive(Debug, Deserialize, Clone)]
#[serde(deny_unknown_fields)]
pub struct ServerConfig {
    #[serde(default)]
    pub mode: ServerMode,
    #[serde(default = "default_listen")]
    pub listen: String,
    /// The most octets of a request that are read: of a POST body as it
    /// arrives, and of a GET path once decoded. A longer request is answered
    /// `malformedRequest`. (A request over 8192 octets is refused whatever
    /// this says: `request::MAX_REQUEST_SIZE`.)
    #[serde(default = "default_max_request")]
    pub max_request: usize,
    /// Handling of a request with more than one `CertID`: `"first"` (default)
    /// answers for the first, `"reject"` answers `malformedRequest`. Either
    /// way the request is counted in `hoike_requests_multi_certid_total`.
    #[serde(default)]
    pub multi_certid: MultiCertId,
    /// Serve the bundles this node holds at `GET /.well-known/ahu/` on the
    /// OCSP listener, for other nodes to pull. Off by default: a bundle is
    /// public, sealed data, but it is large.
    #[serde(default)]
    pub publish_bundles: bool,
    pub admin: Option<AdminConfig>,
    pub webui: Option<WebUiConfig>,
    /// Optional dedicated listener for the Prometheus `/metrics` endpoint, e.g.
    /// "127.0.0.1:9184". Kept off the public OCSP port. Requires a build with
    /// the `metrics` feature to expose data; otherwise `/metrics` returns 503.
    pub metrics_listen: Option<String>,
    /// Optional dedicated listener for the health probes, e.g.
    /// "127.0.0.1:2563": `GET /healthz` (the process is up) and
    /// `GET /readyz` (every configured CA has a bundle loaded and inside its
    /// validity window; 503 otherwise). Plain HTTP, no feature needed, no
    /// authentication: it says nothing a client of the OCSP port could not
    /// work out. The same two routes are also on `metrics_listen`.
    pub health_listen: Option<String>,
    /// Optional dedicated listener for the admin API + web UI, e.g.
    /// "127.0.0.1:2561". When set, the management surface binds here instead of
    /// riding the public OCSP port — required to give it a trusted path
    /// (NIAP PPCA FTP_TRP.1) without wrapping the plaintext OCSP data plane.
    /// Pair with `admin_tls` to terminate TLS. When unset, admin/UI remain on
    /// `listen` for backward compatibility.
    pub admin_listen: Option<String>,
    /// TLS material for the `admin_listen` listener. Requires a build with the
    /// `tls` feature; startup fails if TLS support is unavailable.
    pub admin_tls: Option<TlsConfig>,
    /// TLS material for the `metrics_listen` listener. Requires the `tls`
    /// feature. When unset the metrics listener stays plaintext (private-bound).
    pub metrics_tls: Option<TlsConfig>,
}

/// PEM certificate/key material for a TLS-terminated listener.
///
/// `client_ca`, when set, turns on mutual TLS: clients must present a
/// certificate chaining to one of these anchors (NIAP PPCA FCS_TLSS_EXT.2).
/// When absent, the listener does server-auth TLS only (FCS_TLSS_EXT.1) and
/// authentication falls to the existing bcrypt/RBAC login.
#[derive(Debug, Deserialize, Clone)]
#[serde(deny_unknown_fields)]
pub struct TlsConfig {
    /// Path to the server certificate chain (PEM, leaf first).
    pub cert: PathBuf,
    /// Path to the server private key (PKCS#8 or RSA/SEC1 PEM).
    pub key: PathBuf,
    /// Optional PEM bundle of CAs trusted to sign client certificates.
    /// Presence enables mutual TLS (client-cert required).
    pub client_ca: Option<PathBuf>,
}

#[derive(Debug, Deserialize, Clone)]
#[serde(deny_unknown_fields)]
pub struct WebUiConfig {
    pub static_dir: Option<PathBuf>,
}

#[derive(Debug, Deserialize, Clone)]
#[serde(deny_unknown_fields)]
pub struct AdminConfig {
    #[serde(default = "default_session_ttl")]
    pub session_ttl_secs: u64,
    #[serde(default)]
    pub operators: Vec<OperatorConfig>,
}

#[derive(Debug, Deserialize, Clone)]
#[serde(deny_unknown_fields)]
pub struct OperatorConfig {
    pub name: String,
    pub password_hash: String,
    #[serde(default = "default_operator_role")]
    pub role: String,
}

fn default_session_ttl() -> u64 {
    3600
}
fn default_operator_role() -> String {
    "viewer".into()
}

#[derive(Debug, Deserialize, Clone)]
#[serde(deny_unknown_fields)]
pub struct StorageConfig {
    pub bundle_dir: PathBuf,
    #[serde(default = "default_state_db")]
    pub state_db: PathBuf,
    /// DER or PEM CA certificates for the bounded direct-issuer seal profile.
    #[serde(default)]
    pub seal_trust_anchors: Option<Vec<PathBuf>>,
    #[serde(default)]
    pub seal_authorizations: Vec<SealAuthorization>,
    /// Explicitly trusted signer certificates, distinct from CA trust anchors.
    #[serde(default)]
    pub seal_signer_pins: Vec<PathBuf>,
    /// Permit structure-only demo admission when no seal trust or scope
    /// authorizations are configured. Never bypasses configured trust checks.
    #[serde(default)]
    pub allow_unauthenticated_bundles: bool,
}

/// Optional restriction of trusted seal certificates to producer and CA scope.
#[derive(Debug, Deserialize, Clone)]
#[serde(deny_unknown_fields)]
pub struct SealAuthorization {
    pub producer_id: String,
    pub issuer_key_hash: String,
    /// SHA-256 of the DER signer certificate, hex encoded.
    pub signer_sha256: String,
}

/// The per-CA `issuer_name_hash` / `issuer_key_hash` settings, which no
/// longer exist.
///
/// They were documented as explicit routing and had no effect: every scope
/// in a CA's bundle manifest was registered under the CA's label whatever
/// they said. An operator could write a constraint and believe it held. The
/// keys are still recognised so that a file that sets one is refused with
/// this explanation rather than with a bare "unknown field" — whatever the
/// value is, matching, mismatched, incomplete or malformed.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct RetiredIssuerHash;

/// The refusal for a configuration that sets a retired issuer hash.
pub const RETIRED_ISSUER_HASH: &str = "`issuer_name_hash` and `issuer_key_hash` are not CA settings: remove them. \
     They never restricted anything — a CA is routed by the scopes in its admitted bundle's \
     manifest. To restrict which producer and seal signer may supply a CA's scope, use \
     [[storage.seal_authorizations]] (producer_id, issuer_key_hash, signer_sha256)";

impl<'de> Deserialize<'de> for RetiredIssuerHash {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        // Consume whatever was written so the error is about the setting,
        // not about the shape of its value.
        serde::de::IgnoredAny::deserialize(deserializer)?;
        Err(serde::de::Error::custom(RETIRED_ISSUER_HASH))
    }
}

#[derive(Debug, Deserialize, Clone)]
#[serde(deny_unknown_fields)]
pub struct CaConfig {
    pub label: String,
    pub bundle_file: Option<PathBuf>,
    #[serde(default = "default_nonce_policy")]
    pub nonce_policy: String,
    #[serde(default = "default_completeness")]
    pub completeness: String,
    /// Retired. Accepted until 0.3.2 as "explicit routing" and never read:
    /// a CA is routed by the scopes in its admitted bundle's manifest. A
    /// configuration that still sets it is refused, with the setting that
    /// does restrict scopes named in the error ([`RetiredIssuerHash`]).
    #[serde(default)]
    pub issuer_name_hash: RetiredIssuerHash,
    /// Retired; see `issuer_name_hash`.
    #[serde(default)]
    pub issuer_key_hash: RetiredIssuerHash,
    /// URL to forward nonce-bearing requests to (for nonce_policy = "forward").
    /// Must be `https://` (trusted channel, FTP_ITC.1) unless `forward_insecure`
    /// is set.
    pub forward_to: Option<String>,
    /// Allow a plaintext `http://` `forward_to` target. Lab/testing only —
    /// `hoike check` refuses a cleartext forward URL without this escape hatch.
    #[serde(default)]
    pub forward_insecure: bool,
    /// Optional PEM CA bundle for the forward target's server certificate.
    ///
    /// When set, the CA's forwarding client trusts only these roots (the
    /// bundled WebPKI roots are disabled) and the bundle must parse to at
    /// least one certificate; an unreadable, empty, or malformed file fails
    /// startup and `hoike check`. A `forward_ca` on a non-HTTPS `forward_to`
    /// is a configuration error. Without `forward_ca`, the forward channel
    /// validates against reqwest's bundled WebPKI roots (the `rustls-tls`
    /// feature) — not the operating system trust store.
    pub forward_ca: Option<PathBuf>,
    /// Revocation source (required for combined/signer mode)
    pub source: Option<SourceConfig>,
    /// Batch production interval in seconds (combined/signer mode)
    #[serde(default = "default_batch_interval")]
    pub batch_interval: u64,
    /// OCSP response validity in seconds
    #[serde(default = "default_validity_secs")]
    pub validity_secs: u64,
    /// Upper bound (seconds) of randomized jitter added to `nextUpdate` so a
    /// fleet's responses do not all expire simultaneously (thundering-herd
    /// avoidance). Bounded by the source's own nextUpdate. Default 7200.
    #[serde(default = "default_jitter_secs")]
    pub jitter_secs: u64,
    /// CertID hash coverage baked into produced bundles:
    /// `"dual"` (both SHA-256 and SHA-1, default), `"sha256"`, or `"sha1"`.
    #[serde(default = "default_certid_compat")]
    pub certid_compat: String,
    /// Fraction of a response's validity window advertised as HTTP
    /// `Cache-Control: max-age` at the edge. Must be in `(0, 1]`. Default 0.5.
    #[serde(default = "default_max_age_fraction")]
    pub max_age_fraction: f64,
    /// Drop entries for certificates that expired more than this many seconds
    /// ago, bounding bundle size. Requires per-certificate `notAfter`, which
    /// only the 389 DS syncrepl source supplies — a no-op for CRL sources.
    /// `0` (default) disables pruning.
    #[serde(default)]
    pub archive_cutoff_secs: u64,
    /// What the signer does between scheduled passes when it sees a newly
    /// revoked certificate: `true` or `"full"` (default) signs a whole
    /// off-cycle generation; `"delta"` signs only the newly revoked
    /// certificates, keeps every other response of the current generation,
    /// and also writes `<label>.delta.ahu`; `false` waits for the next
    /// `batch_interval`.
    #[serde(default)]
    pub urgent_revocation: UrgentRevocation,
    /// Scheduled and on-demand passes keep the responses of the current
    /// generation that still say what the source says and have at least half
    /// of a new response's validity left, and sign only the rest. Off by
    /// default: every such pass then signs every response.
    #[serde(default)]
    pub incremental_signing: bool,
    /// DER bytes of the issuer DN (for CertID computation in signer mode).
    /// Base64-encoded in config, decoded on load.
    pub issuer_name_der_b64: Option<String>,
    /// Raw issuer public key bytes (for CertID computation in signer mode).
    /// Base64-encoded in config, decoded on load.
    pub issuer_key_bytes_b64: Option<String>,
    /// Signing algorithm: ecdsa-p256 (default), ml-dsa-44, ml-dsa-65, ml-dsa-87
    #[serde(default = "default_sig_alg")]
    pub sig_alg: String,
    /// Signing key configuration (required for signer/combined mode).
    pub signing_key: Option<SigningKeyConfig>,
    /// Path to the delegated OCSP signing certificate (DER or PEM).
    /// Embedded in each OCSPResponse per RFC 9919 §3.2.2 so clients
    /// can validate the response without pre-caching the responder cert.
    pub responder_cert: Option<PathBuf>,
    /// Key rotation monitoring configuration.
    pub key_rotation: Option<KeyRotationConfigToml>,
    /// Path to PKCS#8 PEM/DER key for bundle seal signing: ECDSA P-256,
    /// ML-DSA-44/65/87 or RSA, detected from the file.
    /// Required together with `seal_cert` for production signing keys
    /// (file/PKCS#11); must hold a key distinct from the OCSP signing key.
    /// Demo signing may omit both (a distinct ephemeral pair is generated),
    /// but configuring exactly one of the two is always an error.
    pub seal_key: Option<PathBuf>,
    /// The seal key on a PKCS#11 token instead of in a file: the same fields
    /// as `signing_key` with `type = "pkcs11"` (no other type is accepted).
    /// Mutually exclusive with `seal_key`, and requires `seal_cert`, whose
    /// public key selects the seal algorithm and must be the token key's.
    pub seal_signing_key: Option<SigningKeyConfig>,
    /// Path to the DER/PEM certificate for the seal signer.
    /// Required together with `seal_key` for production signing keys, and
    /// with `seal_signing_key`; a half-configured pair is always an error.
    pub seal_cert: Option<PathBuf>,
    /// Seal signature algorithm, one of [`SEAL_ALGORITHMS`]. Optional: an
    /// ECDSA P-256 or ML-DSA seal key has exactly one algorithm, and an RSA
    /// seal key defaults to `rsa-pss-sha256`. Set it to choose another RSA
    /// padding or digest; it must fit the key in `seal_key` or
    /// `seal_signing_key`.
    pub seal_alg: Option<String>,
}

impl CaConfig {
    /// Returns true for the algorithms every key backend (file, PKCS#11,
    /// demo) has always supported: ECDSA P-256 and ML-DSA.
    pub fn is_legacy_sig_alg(&self) -> bool {
        self.sig_alg == "ecdsa-p256" || self.is_ml_dsa()
    }

    /// Returns true if the configured sig_alg is an ML-DSA variant.
    pub fn is_ml_dsa(&self) -> bool {
        matches!(
            self.sig_alg.as_str(),
            "ml-dsa-44" | "ml-dsa-65" | "ml-dsa-87"
        )
    }

    /// Validate source-specific options. Feed capability and backend
    /// availability are runtime/build concerns (enforced at store
    /// construction); this pass only rejects values that can never work and
    /// combinations that would silently weaken the completeness claim.
    fn validate_source(&self) -> crate::error::Result<()> {
        if let Some(SourceConfig::Crl {
            path,
            url,
            fetch_timeout_secs,
            max_bytes,
            ca_cert,
            ldap_bind_dn,
            ldap_bind_password_env,
            ldap_tls,
            ..
        }) = self.source.as_ref()
        {
            let ldap_settings =
                ldap_bind_dn.is_some() || ldap_bind_password_env.is_some() || ldap_tls.is_some();
            let fail = |what: String| {
                Err(crate::error::CoreError::Config(format!(
                    "CA '{}': {what}",
                    self.label
                )))
            };
            return match (path, url) {
                (Some(_), Some(_)) | (None, None) => fail(
                    "a crl source needs exactly one of path (a file) and url (fetched by the \
                     signer)"
                        .into(),
                ),
                (Some(_), None) => {
                    if fetch_timeout_secs.is_some()
                        || max_bytes.is_some()
                        || ca_cert.is_some()
                        || ldap_settings
                    {
                        return fail(
                            "fetch_timeout_secs, max_bytes, ca_cert and the ldap_* settings \
                             apply to a crl source with url, not path"
                                .into(),
                        );
                    }
                    Ok(())
                }
                (None, Some(url)) => {
                    let https = url.starts_with("https://");
                    let ldaps = url.starts_with("ldaps://");
                    let ldap = url.starts_with("ldap://");
                    if *fetch_timeout_secs == Some(0) || *max_bytes == Some(0) {
                        return fail("fetch_timeout_secs and max_bytes must be at least 1".into());
                    }
                    if ldap || ldaps {
                        // The URL itself (DN, attribute, scope) is read by the
                        // signer; `hoike check` reports what it finds.
                        let cleartext = match ldap_tls.as_deref() {
                            None | Some("starttls") => false,
                            Some("none") => true,
                            Some(other) => {
                                return fail(format!(
                                    "ldap_tls \"{other}\" is not one of: starttls, none"
                                ));
                            }
                        };
                        if ldaps && ldap_tls.is_some() {
                            return fail(
                                "ldap_tls applies to an ldap:// crl url; ldaps:// is always TLS"
                                    .into(),
                            );
                        }
                        if ldap_bind_dn.is_some() != ldap_bind_password_env.is_some() {
                            return fail(
                                "ldap_bind_dn and ldap_bind_password_env go together".into(),
                            );
                        }
                        if cleartext && ldap_bind_dn.is_some() {
                            return fail(
                                "a bind password is never sent in cleartext: use ldaps://, \
                                 leave ldap_tls at starttls, or bind anonymously"
                                    .into(),
                            );
                        }
                        if cleartext && ca_cert.is_some() {
                            return fail(
                                "ca_cert pins TLS trust; this crl url is set to ldap_tls = \
                                 \"none\""
                                    .into(),
                            );
                        }
                        return Ok(());
                    }
                    if ldap_settings {
                        return fail(
                            "the ldap_* settings apply to an ldap:// or ldaps:// crl url".into(),
                        );
                    }
                    if !https && !url.starts_with("http://") {
                        return fail(format!(
                            "crl url \"{url}\" must start with http://, https://, ldap:// or \
                             ldaps://"
                        ));
                    }
                    if ca_cert.is_some() && !https {
                        return fail(
                            "ca_cert pins the TLS trust of an https:// crl url; this url is \
                             http://"
                                .into(),
                        );
                    }
                    if *fetch_timeout_secs == Some(0) || *max_bytes == Some(0) {
                        return fail("fetch_timeout_secs and max_bytes must be at least 1".into());
                    }
                    Ok(())
                }
            };
        }
        let Some(SourceConfig::DogtagSync {
            feed,
            reconcile_secs,
            mirror_backend,
            mirror_dsn_env,
            mirror_tls_ca,
            mirror_tls_cert,
            mirror_tls_key,
            ..
        }) = self.source.as_ref()
        else {
            return Ok(());
        };
        const FEEDS: [&str; 4] = ["changelog", "timestamp", "syncrepl", "fullpoll"];
        const BACKENDS: [&str; 3] = ["sqlite", "postgres", "mariadb"];
        let feed = feed.as_deref().unwrap_or("changelog");
        if !FEEDS.contains(&feed) {
            return Err(crate::error::CoreError::Config(format!(
                "CA '{}' has invalid source feed '{}' — expected one of: {}",
                self.label,
                feed,
                FEEDS.join(", ")
            )));
        }
        let backend = mirror_backend.as_deref().unwrap_or("sqlite");
        if !BACKENDS.contains(&backend) {
            return Err(crate::error::CoreError::Config(format!(
                "CA '{}' has invalid mirror_backend '{}' — expected one of: {}",
                self.label,
                backend,
                BACKENDS.join(", ")
            )));
        }
        if backend != "sqlite" && mirror_dsn_env.as_deref().is_none_or(str::is_empty) {
            return Err(crate::error::CoreError::Config(format!(
                "CA '{}': mirror_backend '{}' requires mirror_dsn_env naming the environment \
                 variable that holds the DSN (a set, non-empty value) — the DSN is never \
                 stored in the config file",
                self.label, backend
            )));
        }
        let any_tls =
            mirror_tls_ca.is_some() || mirror_tls_cert.is_some() || mirror_tls_key.is_some();
        if backend == "sqlite" && any_tls {
            return Err(crate::error::CoreError::Config(format!(
                "CA '{}': mirror_tls_* applies to the postgres and mariadb mirror backends; \
                 the sqlite mirror is a local file",
                self.label
            )));
        }
        if mirror_tls_cert.is_some() != mirror_tls_key.is_some() {
            return Err(crate::error::CoreError::Config(format!(
                "CA '{}': mirror_tls_cert and mirror_tls_key must be set together",
                self.label
            )));
        }
        if mirror_tls_cert.is_some() && mirror_tls_ca.is_none() {
            return Err(crate::error::CoreError::Config(format!(
                "CA '{}': mirror_tls_cert needs mirror_tls_ca: a client certificate is only \
                 presented over a TLS connection to a server authenticated by that CA",
                self.label
            )));
        }
        // The timestamp feed cannot observe deletions, so an
        // authoritative-complete claim needs a bound on the delete view.
        if feed == "timestamp"
            && self.completeness == "authoritative-complete"
            && reconcile_secs.is_none()
        {
            return Err(crate::error::CoreError::Config(format!(
                "CA '{}': feed = \"timestamp\" cannot observe deletions, so completeness = \
                 \"authoritative-complete\" requires reconcile_secs (the full-poll \
                 reconciliation interval) — configure reconcile_secs or use completeness = \
                 \"partial\"",
                self.label
            )));
        }
        Ok(())
    }
}

/// TOML-level key rotation configuration.
#[derive(Debug, Deserialize, Clone)]
#[serde(deny_unknown_fields)]
pub struct KeyRotationConfigToml {
    /// Days before cert expiry to trigger rotation warning/action (default: 7).
    #[serde(default = "default_renew_before_days")]
    pub renew_before_days: u64,
    /// Hours between checks of the responder certificate's expiry
    /// (default: 1). The signer loop wakes at this cadence between signing
    /// passes; a signing pass also checks, so the certificate is never checked
    /// less often than once per `batch_interval`. Must be at least 1.
    #[serde(default = "default_check_interval_hours")]
    pub check_interval_hours: u64,
    /// Shell command to execute when rotation is needed. It runs as
    /// `sh -c <command>` with no arguments: name the certificate and key
    /// paths in the command itself.
    pub rotation_command: Option<String>,
}

impl KeyRotationConfigToml {
    /// `check_interval_hours` in seconds.
    pub fn check_interval_secs(&self) -> u64 {
        self.check_interval_hours.saturating_mul(3600)
    }
}

fn default_renew_before_days() -> u64 {
    7
}
fn default_check_interval_hours() -> u64 {
    1
}

/// How to obtain the signing key for OCSP response production.
#[derive(Debug, Deserialize, Clone)]
#[serde(tag = "type")]
pub enum SigningKeyConfig {
    /// Load from a PKCS#8 PEM or DER file on disk.
    #[serde(rename = "file")]
    File { path: PathBuf },

    /// Sign via a PKCS#11 hardware security module.
    ///
    /// Supported HSMs: Thales Luna, Entrust nShield, Utimaco CryptoServer,
    /// FutureX Vectera Plus, SoftHSM2 (testing).
    #[serde(rename = "pkcs11")]
    Pkcs11 {
        /// Path to the vendor's PKCS#11 shared library.
        module: String,
        /// Find slot by token label (e.g., Luna partition name).
        token_label: Option<String>,
        /// Explicit slot ID (alternative to token_label).
        slot_id: Option<u64>,
        /// Login PIN (plaintext — prefer pin_env for production).
        pin: Option<String>,
        /// Environment variable containing the login PIN.
        pin_env: Option<String>,
        /// Find key by CKA_LABEL.
        key_label: Option<String>,
        /// Find key by CKA_ID (hex-encoded).
        key_id: Option<String>,
        /// Maximum concurrent PKCS#11 sessions kept open on the token for
        /// this key (default 4). Signing blocks when all are in use.
        session_pool_size: Option<usize>,
    },

    /// Ephemeral demo key for testing only. Produces a warning on every use.
    #[serde(rename = "demo")]
    Demo,
}

#[derive(Debug, Deserialize, Clone)]
#[serde(tag = "type")]
// Parsed once at startup and stored per CA; the variant size difference is
// irrelevant, so prefer the flat field list over boxing for consumers.
#[allow(clippy::large_enum_variant)]
pub enum SourceConfig {
    #[serde(rename = "crl")]
    Crl {
        /// A CRL file, PEM or DER, read on every pass. Exactly one of `path`
        /// and `url`.
        path: Option<PathBuf>,
        /// A URL the signer fetches the CRL from, with a cache under
        /// `state_db/crl-cache/`: `http://`, `https://`, or an RFC 4516
        /// `ldap://` / `ldaps://` URL naming the entry and attribute that hold
        /// the CRL in a directory (builds with `dogtag-sync`).
        url: Option<String>,
        issuer_cert: Option<PathBuf>,
        /// `url` only: total seconds allowed for one fetch (default 30).
        fetch_timeout_secs: Option<u64>,
        /// `url` only: largest CRL accepted, in bytes (default 256 MiB).
        max_bytes: Option<u64>,
        /// `https`, `ldaps` and StartTLS `ldap` URLs: the CA(s) the host's
        /// certificate must chain to, PEM or DER. Without it the public web
        /// roots (https) or the platform's trust store (LDAP) are trusted.
        ca_cert: Option<PathBuf>,
        /// LDAP URLs only: simple bind as this DN. Anonymous without it.
        ldap_bind_dn: Option<String>,
        /// LDAP URLs only: the *name* of the environment variable holding the
        /// bind password. The password never appears in config.
        ldap_bind_password_env: Option<String>,
        /// `ldap://` URLs only: `"starttls"` (default) upgrades before
        /// anything else is sent; `"none"` stays in cleartext and is refused
        /// together with a bind.
        ldap_tls: Option<String>,
    },

    /// RFC 4533 syncrepl against a Dogtag 389 DS certificate repository.
    ///
    /// Initial refresh loads the full cert population; subsequent refreshes
    /// send the stored sync cookie so 389 DS returns only changes.
    /// Produces both `Good` and `Revoked` entries — enables
    /// `authoritative-complete` bundles.
    #[serde(rename = "dogtag-sync")]
    DogtagSync {
        /// LDAP URL, e.g. `ldap://ds-iot.cert-lab.local:3389`
        ldap_url: String,
        /// Search base DN, e.g. `ou=certificateRepository,ou=ca,o=pki-iot-ca-CA`
        base_dn: String,
        /// Bind DN (e.g. `cn=Directory Manager`)
        #[serde(default = "default_bind_dn")]
        bind_dn: String,
        /// Bind password (plaintext — prefer `bind_password_env`)
        bind_password: Option<String>,
        /// Environment variable holding the bind password
        bind_password_env: Option<String>,
        /// Path to checkpoint the sync cookie (default: state_db/sync-cookie.dat)
        cookie_path: Option<PathBuf>,
        /// LDAP filter (default: `(objectClass=certificateRecord)`)
        #[serde(default = "default_sync_filter")]
        filter: Option<String>,
        /// Transport security for the LDAP connection (FTP_ITC.1):
        /// `"ldaps"` (implicit TLS), `"starttls"` (upgrade before bind), or
        /// `"none"` (plaintext — the default, for backward compatibility).
        /// With `starttls` the upgrade completes *before* the bind, so the bind
        /// password is never sent in cleartext.
        #[serde(default = "default_ldap_tls")]
        tls: String,
        /// Optional PEM CA bundle to validate the directory server's TLS
        /// certificate against (instead of the system roots).
        ca_cert: Option<PathBuf>,
        /// Change feed for steady-state issuance mirror updates:
        /// `"changelog"` (default), `"timestamp"`, `"syncrepl"`, or
        /// `"fullpoll"`. Whether the directory supports the selected feed is
        /// a runtime concern, not a configuration error.
        #[serde(default)]
        feed: Option<String>,
        /// Full-poll reconciliation interval in seconds — the backstop that
        /// bounds how stale the delete view can be. Required for the
        /// `timestamp` feed when the CA claims `authoritative-complete`.
        #[serde(default)]
        reconcile_secs: Option<u64>,
        /// Issuance mirror backend: `"sqlite"` (default), `"postgres"`, or
        /// `"mariadb"`. Build-feature availability is enforced at store
        /// construction.
        #[serde(default)]
        mirror_backend: Option<String>,
        /// Environment variable holding the SQL mirror DSN (never the DSN
        /// itself — same indirection as `bind_password_env`). Required for
        /// non-sqlite backends; SQLite lives under `storage.state_db`.
        #[serde(default)]
        mirror_dsn_env: Option<String>,
        /// PEM bundle of the CA certificates the SQL mirror server's TLS
        /// certificate must chain to. Required when the DSN requests TLS
        /// (`sslmode=verify-full`, `ssl-mode=VERIFY_IDENTITY`); the DSN
        /// chooses the mode, this names what is trusted.
        #[serde(default)]
        mirror_tls_ca: Option<PathBuf>,
        /// PEM client certificate chain for a mirror server that
        /// authenticates clients by certificate. Set with `mirror_tls_key`.
        #[serde(default)]
        mirror_tls_cert: Option<PathBuf>,
        /// PEM private key for `mirror_tls_cert`.
        #[serde(default)]
        mirror_tls_key: Option<PathBuf>,
    },
}

fn default_ldap_tls() -> String {
    "none".into()
}

fn default_bind_dn() -> String {
    "cn=Directory Manager".into()
}

fn default_sync_filter() -> Option<String> {
    Some("(objectClass=certificateRecord)".into())
}

fn default_listen() -> String {
    "0.0.0.0:2560".into()
}
fn default_max_request() -> usize {
    8192
}
fn default_state_db() -> PathBuf {
    PathBuf::from("/var/lib/hoike/state")
}
fn default_sig_alg() -> String {
    "ecdsa-p256".into()
}
fn default_nonce_policy() -> String {
    "ignore".into()
}
fn default_completeness() -> String {
    "partial".into()
}
fn default_batch_interval() -> u64 {
    3600
}
fn default_validity_secs() -> u64 {
    86400
}
fn default_jitter_secs() -> u64 {
    7200
}
fn default_certid_compat() -> String {
    "dual".into()
}
fn default_max_age_fraction() -> f64 {
    0.5
}
/// `[[ca]] urgent_revocation`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum UrgentRevocation {
    /// `false`: no off-cycle generation.
    Off,
    /// `true` or `"full"`: a whole off-cycle generation.
    #[default]
    Full,
    /// `"delta"`: an off-cycle generation that re-signs only what changed,
    /// published as a full bundle and as a delta.
    Delta,
}

impl UrgentRevocation {
    /// Whether the signer watches for new revocations between passes.
    pub fn enabled(self) -> bool {
        self != UrgentRevocation::Off
    }

    pub fn as_str(self) -> &'static str {
        match self {
            UrgentRevocation::Off => "false",
            UrgentRevocation::Full => "full",
            UrgentRevocation::Delta => "delta",
        }
    }
}

impl<'de> Deserialize<'de> for UrgentRevocation {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct Visitor;
        impl serde::de::Visitor<'_> for Visitor {
            type Value = UrgentRevocation;

            fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                f.write_str("true, false, \"full\" or \"delta\"")
            }

            fn visit_bool<E: serde::de::Error>(self, value: bool) -> Result<Self::Value, E> {
                Ok(if value {
                    UrgentRevocation::Full
                } else {
                    UrgentRevocation::Off
                })
            }

            fn visit_str<E: serde::de::Error>(self, value: &str) -> Result<Self::Value, E> {
                match value {
                    "full" => Ok(UrgentRevocation::Full),
                    "delta" => Ok(UrgentRevocation::Delta),
                    other => Err(E::custom(format!(
                        "invalid urgent_revocation \"{other}\" — expected true, false, \
                         \"full\" or \"delta\""
                    ))),
                }
            }
        }
        deserializer.deserialize_any(Visitor)
    }
}

impl Config {
    pub fn from_file(path: &std::path::Path) -> crate::error::Result<Self> {
        let contents = std::fs::read_to_string(path)?;
        toml::from_str(&contents).map_err(|e| crate::error::CoreError::Config(e.to_string()))
    }

    pub fn is_combined(&self) -> bool {
        matches!(self.server.mode, ServerMode::Combined)
    }

    /// Resolve the configured bundle destination for a CA label (design
    /// §S5). The selected `bundle_file` wins; otherwise use
    /// `bundle_dir/<label>.ahu`. Never infer a destination from an uploaded
    /// filename.
    ///
    /// Rejects unknown labels, legacy unscoped configuration (no `[[ca]]`
    /// entries — there is no per-CA destination to select), unsafe label
    /// file-name components, and a destination shared with another
    /// configured CA label: replacing it would ambiguously serve multiple
    /// labels from one file.
    /// Where a delta for `label` is published and looked for: beside the
    /// bundle, `<label>.delta.ahu` for a default destination.
    pub fn delta_destination(&self, label: &str) -> crate::error::Result<std::path::PathBuf> {
        Ok(self.bundle_destination(label)?.with_extension("delta.ahu"))
    }

    pub fn bundle_destination(&self, label: &str) -> crate::error::Result<std::path::PathBuf> {
        if self.ca.is_empty() {
            return Err(crate::error::CoreError::Config(
                "no [[ca]] entries are configured — legacy unscoped configuration has no \
                 per-CA bundle destination; configure a labeled CA before producing or \
                 importing bundles"
                    .into(),
            ));
        }
        if label.is_empty() || label == "." || label == ".." || label.contains(['/', '\\']) {
            return Err(crate::error::CoreError::Config(format!(
                "CA label '{label}' is not a safe bundle file name"
            )));
        }
        let selected = self.ca.iter().find(|ca| ca.label == label).ok_or_else(|| {
            crate::error::CoreError::Config(format!(
                "unknown CA label '{label}' — configured labels: {}",
                self.ca
                    .iter()
                    .map(|ca| ca.label.as_str())
                    .collect::<Vec<_>>()
                    .join(", ")
            ))
        })?;
        let destination = selected
            .bundle_file
            .clone()
            .unwrap_or_else(|| self.storage.bundle_dir.join(format!("{label}.ahu")));
        let canonical = |p: &std::path::Path| p.canonicalize().unwrap_or_else(|_| p.to_path_buf());
        let mine = canonical(&destination);
        for ca in &self.ca {
            if ca.label == label {
                continue;
            }
            let other = ca
                .bundle_file
                .clone()
                .unwrap_or_else(|| self.storage.bundle_dir.join(format!("{}.ahu", ca.label)));
            if canonical(&other) == mine {
                return Err(crate::error::CoreError::Config(format!(
                    "CA label '{label}' destination {} is also configured for CA '{}' — give \
                     each label a distinct destination",
                    destination.display(),
                    ca.label
                )));
            }
        }
        Ok(destination)
    }

    pub fn is_signer(&self) -> bool {
        matches!(self.server.mode, ServerMode::Signer)
    }

    pub fn needs_signing(&self) -> bool {
        self.server.mode.signs()
    }

    /// Validate the actual build before binding listeners or producing bundles.
    pub fn validate_transport(
        &self,
        tls_supported: bool,
        metrics_supported: bool,
    ) -> crate::error::Result<()> {
        let fail = |s: &str| crate::error::CoreError::Config(s.into());
        if self.audit.as_ref().is_some_and(|a| a.checkpoint_secs == 0) {
            return Err(fail("audit.checkpoint_secs must be at least 1"));
        }
        if (self.server.admin_tls.is_some() || self.server.metrics_tls.is_some()) && !tls_supported
        {
            return Err(fail(
                "TLS configured but this binary was built without the tls feature",
            ));
        }
        // A binary without the `metrics` feature compiles the recorder to
        // no-ops, so `metrics_listen` would bind a port that answers every
        // scrape with 503. Refuse the config instead: an operator who wires up
        // a Prometheus job deserves a startup error, not a listener that is
        // silently and permanently empty. Same contract as `admin_tls` above.
        if self.server.metrics_listen.is_some() && !metrics_supported {
            return Err(fail(
                "metrics_listen configured but this binary was built without the metrics feature; \
                 rebuild with --features metrics or remove metrics_listen",
            ));
        }
        if self.server.admin_tls.is_some() && self.server.admin_listen.is_none() {
            return Err(fail(
                "admin_tls requires admin_listen; refusing plaintext management fallback",
            ));
        }
        if self.server.metrics_tls.is_some() && self.server.metrics_listen.is_none() {
            return Err(fail("metrics_tls requires metrics_listen"));
        }
        self.validate_for_mode()
    }

    pub fn validate_for_mode(&self) -> crate::error::Result<()> {
        if self.signer != SignerConfig::default() && !self.server.mode.signs() {
            return Err(crate::error::CoreError::Config(format!(
                "[signer] settings apply to signer and combined nodes only (server.mode is \"{}\")",
                self.server.mode
            )));
        }
        for ca in &self.ca {
            // A response is kept while more than half of its validity is
            // left. With passes this far apart none ever is.
            if ca.incremental_signing && ca.batch_interval.saturating_mul(2) >= ca.validity_secs {
                return Err(crate::error::CoreError::Config(format!(
                    "CA '{}': incremental_signing needs batch_interval ({}) under half of \
                     validity_secs ({}): a response is kept only while more than half of its \
                     validity is left",
                    ca.label, ca.batch_interval, ca.validity_secs
                )));
            }
        }
        if let Some(lease) = &self.signer.lease {
            lease
                .validate(self.gossip.as_ref())
                .map_err(crate::error::CoreError::Config)?;
        }
        if self.signer.on_foreign_signer == OnForeignSigner::Stall
            && !self.gossip.as_ref().is_some_and(|g| g.enabled)
        {
            return Err(crate::error::CoreError::Config(
                "signer.on_foreign_signer = \"stall\" needs gossip: another signer is seen \
                 only through its generation announcements"
                    .into(),
            ));
        }
        if !self.signer.other_signers.is_empty() {
            if self.signer.on_foreign_signer != OnForeignSigner::Stall {
                return Err(crate::error::CoreError::Config(
                    "signer.other_signers names the nodes whose announcements stall this \
                     signer: it needs signer.on_foreign_signer = \"stall\""
                        .into(),
                ));
            }
            let own = self.gossip.as_ref().map(|g| g.node_name.as_str());
            let mut seen = std::collections::HashSet::new();
            for name in &self.signer.other_signers {
                if name.is_empty() || Some(name.as_str()) == own || !seen.insert(name) {
                    return Err(crate::error::CoreError::Config(format!(
                        "signer.other_signers: '{name}' must be the gossip.node_name of another \
                         signer host, listed once"
                    )));
                }
            }
        }
        if let Some(g) = self.gossip.as_ref() {
            if !g.peer_keys.is_empty() {
                return Err(crate::error::CoreError::Config("replace gossip.peer_keys with peer_identities mapping node names to public-key files".into()));
            }
            if !matches!(g.auth_mode.as_str(), "required" | "permissive") {
                return Err(crate::error::CoreError::Config(format!(
                    "gossip.auth_mode must be \"required\" or \"permissive\" (got '{}')",
                    g.auth_mode
                )));
            }
            let fail = |m: String| Err(crate::error::CoreError::Config(m));
            if let Some(base) = &g.advertise_bundle_url {
                if let Err(e) = parse_base_url(base) {
                    return fail(format!("gossip.advertise_bundle_url: {e}"));
                }
                if !self.server.publish_bundles {
                    return fail(
                        "gossip.advertise_bundle_url needs server.publish_bundles = true: \
                         the URL would name a route this node does not serve"
                            .into(),
                    );
                }
                if !g.enabled {
                    return fail("gossip.advertise_bundle_url needs gossip.enabled = true".into());
                }
                if g.reannounce_secs == 0 {
                    return fail("gossip.reannounce_secs must be at least 1".into());
                }
            }
            if let Some(pull) = g.pull.as_ref().filter(|p| p.enabled) {
                if !g.enabled {
                    return fail("gossip.pull needs gossip.enabled = true".into());
                }
                if pull.allowed_hosts.is_empty() {
                    return fail(
                        "gossip.pull.allowed_hosts is empty: list every host (host or \
                         host:port) bundles may be fetched from"
                            .into(),
                    );
                }
                for host in &pull.allowed_hosts {
                    if host.is_empty() || host.contains(['/', '@', ' ', '?', '#']) {
                        return fail(format!(
                            "gossip.pull.allowed_hosts: '{host}' must be host or host:port"
                        ));
                    }
                }
                match pull.max_bundle_bytes {
                    None | Some(0) => {
                        return fail(
                            "gossip.pull.max_bundle_bytes is required: the largest bundle, \
                             in bytes, this node will download"
                                .into(),
                        );
                    }
                    Some(_) => {}
                }
                if pull.timeout_secs == 0 || pull.anti_entropy_secs == 0 {
                    return fail(
                        "gossip.pull.timeout_secs and anti_entropy_secs must be at least 1".into(),
                    );
                }
                if pull.ca_cert.is_some() && pull.insecure {
                    return fail(
                        "gossip.pull.ca_cert pins TLS trust and gossip.pull.insecure allows \
                         cleartext: set one"
                            .into(),
                    );
                }
            }
        }
        let mut labels = std::collections::HashSet::new();
        for ca in &self.ca {
            if ca.label.is_empty()
                || ca.label == "."
                || ca.label == ".."
                || ca.label.contains(['/', '\\'])
                || !labels.insert(&ca.label)
            {
                return Err(crate::error::CoreError::Config(
                    "CA labels must be unique nonempty file names".into(),
                ));
            }
            if let Some(url) = &ca.forward_to {
                if !url.starts_with("https://")
                    && !(ca.forward_insecure && url.starts_with("http://"))
                {
                    return Err(crate::error::CoreError::Config(format!(
                        "CA '{}': forward_to requires https:// (or explicit forward_insecure for http://)",
                        ca.label
                    )));
                }
            }
        }
        if !CRYPTO_POLICY_PROFILES.contains(&self.crypto.policy.as_str()) {
            return Err(crate::error::CoreError::Config(format!(
                "[crypto] policy '{}' is not a known profile — expected one of: {}",
                self.crypto.policy,
                CRYPTO_POLICY_PROFILES.join(", ")
            )));
        }
        if let Some(curves) = &self.crypto.allowed_curves {
            for curve in curves {
                if !["p256", "p384", "p521"].contains(&curve.as_str()) {
                    return Err(crate::error::CoreError::Config(format!(
                        "[crypto] allowed_curves: unknown curve '{curve}' — expected p256, p384 or p521"
                    )));
                }
            }
        }
        let valid_sig_algs = SIGNATURE_ALGORITHMS;
        for ca in &self.ca {
            if let Some(SigningKeyConfig::Pkcs11 {
                session_pool_size: Some(0),
                ..
            }) = &ca.signing_key
            {
                return Err(crate::error::CoreError::Config(format!(
                    "CA '{}': session_pool_size must be at least 1",
                    ca.label
                )));
            }
            if let Some(SigningKeyConfig::Pkcs11 {
                session_pool_size: Some(0),
                ..
            }) = &ca.seal_signing_key
            {
                return Err(crate::error::CoreError::Config(format!(
                    "CA '{}': seal_signing_key: session_pool_size must be at least 1",
                    ca.label
                )));
            }
            if !ca.is_legacy_sig_alg() && valid_sig_algs.contains(&ca.sig_alg.as_str()) {
                // Demo keys exist only for ECDSA P-256 and ML-DSA. Refuse,
                // rather than substitute, anything else.
                if matches!(&ca.signing_key, Some(SigningKeyConfig::Demo)) {
                    return Err(crate::error::CoreError::Config(format!(
                        "CA '{}': sig_alg '{}' requires a file-based or PKCS#11 signing key \
                         (demo keys support ecdsa-p256 and ML-DSA only)",
                        ca.label, ca.sig_alg
                    )));
                }
            }
            if !valid_sig_algs.contains(&ca.sig_alg.as_str()) {
                return Err(crate::error::CoreError::Config(format!(
                    "CA '{}' has invalid sig_alg '{}' — expected one of: {}",
                    ca.label,
                    ca.sig_alg,
                    valid_sig_algs.join(", ")
                )));
            }
            // Live nonce signing follows the batch matrix: any algorithm
            // with a file or PKCS#11 key; the demo key is P-256 only.
            if ca.is_ml_dsa()
                && ca.nonce_policy == "live"
                && matches!(&ca.signing_key, Some(SigningKeyConfig::Demo))
            {
                return Err(crate::error::CoreError::Config(format!(
                    "CA '{}': nonce_policy=live with {} requires a file-based or PKCS#11 \
                     signing key (the demo live key is ecdsa-p256 only)",
                    ca.label, ca.sig_alg
                )));
            }
            let valid_certid_compat = ["dual", "sha256", "sha1"];
            if !valid_certid_compat.contains(&ca.certid_compat.as_str()) {
                return Err(crate::error::CoreError::Config(format!(
                    "CA '{}' has invalid certid_compat '{}' — expected one of: {}",
                    ca.label,
                    ca.certid_compat,
                    valid_certid_compat.join(", ")
                )));
            }
            if !(ca.max_age_fraction > 0.0 && ca.max_age_fraction <= 1.0) {
                return Err(crate::error::CoreError::Config(format!(
                    "CA '{}' has invalid max_age_fraction {} — must be in the range (0, 1]",
                    ca.label, ca.max_age_fraction
                )));
            }
            ca.validate_source()?;
            if let Some(rotation) = &ca.key_rotation {
                if rotation.check_interval_hours == 0 {
                    return Err(crate::error::CoreError::Config(format!(
                        "CA '{}': key_rotation.check_interval_hours must be at least 1 — \
                         0 would check the responder certificate continuously",
                        ca.label
                    )));
                }
            }
        }
        if self.needs_signing() {
            for ca in &self.ca {
                if ca.source.is_none() {
                    return Err(crate::error::CoreError::Config(format!(
                        "CA '{}' has no source configured, required for {} mode",
                        ca.label, self.server.mode
                    )));
                }
                if ca.signing_key.is_none() {
                    return Err(crate::error::CoreError::Config(format!(
                        "CA '{}' has no signing_key configured, required for {} mode. \
                         Use type='file' with a PKCS#8 key, type='pkcs11' for HSM, \
                         or type='demo' for testing only.",
                        ca.label, self.server.mode
                    )));
                }
                // F07: production signing requires a complete persistent seal
                // pair. Demo signing may generate a distinct ephemeral seal
                // pair only when neither seal input is supplied; a
                // half-configured pair is always an error.
                if let Some(seal_signing_key) = &ca.seal_signing_key {
                    let problem = if ca.seal_key.is_some() {
                        Some("seal_key and seal_signing_key are mutually exclusive")
                    } else if !matches!(seal_signing_key, SigningKeyConfig::Pkcs11 { .. }) {
                        Some(
                            "seal_signing_key must be type = \"pkcs11\" (use seal_key for a \
                             key file)",
                        )
                    } else if ca.seal_cert.is_none() {
                        Some("seal_signing_key requires seal_cert")
                    } else {
                        None
                    };
                    if let Some(problem) = problem {
                        return Err(crate::error::CoreError::Config(format!(
                            "CA '{}': {problem}",
                            ca.label
                        )));
                    }
                }
                let has_seal_key = ca.seal_key.is_some() || ca.seal_signing_key.is_some();
                if let Some(seal_alg) = &ca.seal_alg {
                    if !SEAL_ALGORITHMS.contains(&seal_alg.as_str()) {
                        return Err(crate::error::CoreError::Config(format!(
                            "CA '{}' has invalid seal_alg '{}' — expected one of: {}",
                            ca.label,
                            seal_alg,
                            SEAL_ALGORITHMS.join(", ")
                        )));
                    }
                    if !has_seal_key {
                        return Err(crate::error::CoreError::Config(format!(
                            "CA '{}': seal_alg is set but no seal_key or seal_signing_key is \
                             configured — it selects the algorithm of a configured seal key",
                            ca.label
                        )));
                    }
                }
                match (has_seal_key, ca.seal_cert.is_some()) {
                    (false, false) => {
                        if !matches!(&ca.signing_key, Some(SigningKeyConfig::Demo)) {
                            return Err(crate::error::CoreError::Config(format!(
                                "CA '{}': production signing requires a persistent seal_key \
                                 (or seal_signing_key) and seal_cert pair — configure both, or \
                                 use the demo signing key for testing",
                                ca.label
                            )));
                        }
                    }
                    (true, false) | (false, true) => {
                        return Err(crate::error::CoreError::Config(format!(
                            "CA '{}': seal_key and seal_cert must be configured together — a \
                             half-configured seal pair is always an error",
                            ca.label
                        )));
                    }
                    (true, true) => {}
                }
            }
            if self.ca.is_empty() {
                return Err(crate::error::CoreError::Config(format!(
                    "{} mode requires at least one [[ca]] with a source",
                    self.server.mode
                )));
            }
        }
        Ok(())
    }
}
