//! PKCS#11 provider: signing with keys that never leave a hardware token.
//!
//! * **Mechanism discovery.** The token's signing mechanisms are read once
//!   at open. Each algorithm uses the combined hash-and-sign mechanism when
//!   the token offers it (`CKM_ECDSA_SHA384`, `CKM_SHA256_RSA_PKCS`,
//!   `CKM_SHA256_RSA_PKCS_PSS`, …) and otherwise the raw mechanism
//!   (`CKM_ECDSA`, `CKM_RSA_PKCS`, `CKM_RSA_PKCS_PSS`) over a digest computed
//!   in-process — for raw RSA PKCS#1 that means building the `DigestInfo`
//!   here. An algorithm with neither is absent from
//!   [`capabilities`](CryptoProvider::capabilities) and signing with it is
//!   [`CryptoError::Unsupported`]. There is no software fallback.
//! * **Signature encoding.** `CKM_ECDSA*` return fixed-width `r || s`; the
//!   provider converts to the DER `ECDSA-Sig-Value` OCSP and CMS carry.
//! * **Session pool.** Up to `session_pool_size` sessions are opened on
//!   demand and reused; callers block when all are busy. A session the token
//!   reports as invalid, closed or logged out is discarded and the operation
//!   retried once on a fresh session with the key looked up again.
//! * **Public keys.** The private key is never read. Its public half is taken
//!   from the token (the matching public-key object, or the RSA modulus and
//!   exponent, which are public attributes of the private-key object) or from
//!   a caller-supplied candidate such as the responder certificate. Whatever
//!   the source, it is accepted only after a signature made by the token
//!   verifies under it.
//!
//! This provider signs only. Verification and digests belong to the software
//! provider; hashing for the raw mechanisms is done in-process on the public
//! message.

use std::sync::{Arc, Condvar, Mutex};

use cryptoki::context::Pkcs11;
use cryptoki::error::{Error as CkError, RvError};
use cryptoki::mechanism::rsa::{PkcsMgfType, PkcsPssParams};
use cryptoki::mechanism::{Mechanism, MechanismType};
use cryptoki::object::{Attribute, AttributeType, KeyType, ObjectClass, ObjectHandle};
use cryptoki::session::{Session, UserType};
use cryptoki::slot::Slot;
use cryptoki::types::AuthPin;
use der::{Decode, Encode, Sequence};
use tracing::{info, warn};

use crate::crypto::algorithm::{
    Curve, DigestAlgorithm, KeyAlgorithm, MlDsaParameterSet, SignatureAlgorithm,
};
use crate::crypto::encoding::ecdsa_raw_to_der;
use crate::crypto::error::CryptoError;
use crate::crypto::key::{KeyHandle, PublicKey};
use crate::crypto::provider::{CryptoProvider, FipsStatus, ProviderCapabilities};
use crate::crypto::providers::software::SoftwareProvider;
use crate::pkcs11::{Pkcs11Config, find_slot, shared_context};

pub const PKCS11_PROVIDER_NAME: &str = "pkcs11";

/// Default number of pooled sessions per provider.
pub const DEFAULT_SESSION_POOL_SIZE: usize = 4;

/// Message signed once at key load to prove the public key.
const SELF_TEST_MESSAGE: &[u8] = b"hoike PKCS#11 key load self-test v1";

const SHA2: [DigestAlgorithm; 3] = [
    DigestAlgorithm::Sha256,
    DigestAlgorithm::Sha384,
    DigestAlgorithm::Sha512,
];

fn ck(context: &str, e: CkError) -> CryptoError {
    CryptoError::Signing(format!("PKCS#11 {context}: {e}"))
}

/// Errors after which a fresh session (and login) can succeed.
fn session_is_dead(e: &CkError) -> bool {
    matches!(
        e,
        CkError::Pkcs11(
            RvError::SessionHandleInvalid
                | RvError::SessionClosed
                | RvError::UserNotLoggedIn
                | RvError::DeviceRemoved
                | RvError::TokenNotPresent,
            _
        )
    )
}

/// DigestInfo ::= SEQUENCE { digestAlgorithm AlgorithmIdentifier, digest OCTET STRING }
#[derive(Sequence)]
struct DigestInfo {
    algorithm: spki::AlgorithmIdentifierOwned,
    digest: der::asn1::OctetString,
}

/// The key's object handle is no longer valid on an otherwise live session.
fn handle_is_stale(e: &CkError) -> bool {
    matches!(
        e,
        CkError::Pkcs11(RvError::KeyHandleInvalid | RvError::ObjectHandleInvalid, _)
    )
}

/// The `DigestInfo` that raw `CKM_RSA_PKCS` signs (RFC 8017 §9.2).
fn digest_info(digest: DigestAlgorithm, hash: &[u8]) -> Result<Vec<u8>, CryptoError> {
    let enc = |e: der::Error| CryptoError::Encoding(e.to_string());
    DigestInfo {
        algorithm: spki::AlgorithmIdentifierOwned {
            oid: der::asn1::ObjectIdentifier::new_unwrap(digest.oid()),
            parameters: Some(der::asn1::Null.into()),
        },
        digest: der::asn1::OctetString::new(hash).map_err(enc)?,
    }
    .to_der()
    .map_err(enc)
}

fn pss_params(digest: DigestAlgorithm) -> Result<PkcsPssParams, CryptoError> {
    let (hash_alg, mgf) = match digest {
        DigestAlgorithm::Sha256 => (MechanismType::SHA256, PkcsMgfType::MGF1_SHA256),
        DigestAlgorithm::Sha384 => (MechanismType::SHA384, PkcsMgfType::MGF1_SHA384),
        DigestAlgorithm::Sha512 => (MechanismType::SHA512, PkcsMgfType::MGF1_SHA512),
        DigestAlgorithm::Sha1 => {
            return Err(CryptoError::UnknownAlgorithm("rsa-pss-sha1".into()));
        }
    };
    Ok(PkcsPssParams {
        hash_alg,
        mgf,
        // Salt as long as the digest: the only shape Hoike emits or accepts.
        s_len: (digest.output_len() as u64).into(),
    })
}

/// How one signature algorithm maps onto the token.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Plan {
    /// The token hashes and signs.
    Combined,
    /// Hash in-process, sign the digest on the token.
    Raw,
}

fn combined_type(algorithm: SignatureAlgorithm) -> Option<MechanismType> {
    use DigestAlgorithm::{Sha256, Sha384, Sha512};
    Some(match algorithm {
        SignatureAlgorithm::Ecdsa(Sha256) => MechanismType::ECDSA_SHA256,
        SignatureAlgorithm::Ecdsa(Sha384) => MechanismType::ECDSA_SHA384,
        SignatureAlgorithm::Ecdsa(Sha512) => MechanismType::ECDSA_SHA512,
        SignatureAlgorithm::RsaPkcs1(Sha256) => MechanismType::SHA256_RSA_PKCS,
        SignatureAlgorithm::RsaPkcs1(Sha384) => MechanismType::SHA384_RSA_PKCS,
        SignatureAlgorithm::RsaPkcs1(Sha512) => MechanismType::SHA512_RSA_PKCS,
        SignatureAlgorithm::RsaPss(Sha256) => MechanismType::SHA256_RSA_PKCS_PSS,
        SignatureAlgorithm::RsaPss(Sha384) => MechanismType::SHA384_RSA_PKCS_PSS,
        SignatureAlgorithm::RsaPss(Sha512) => MechanismType::SHA512_RSA_PKCS_PSS,
        SignatureAlgorithm::MlDsa(_) => MechanismType::ML_DSA,
        _ => return None,
    })
}

/// Every mechanism [`combined_type`] or [`raw_type`] can name.
const KNOWN_SIGNING_MECHANISMS: &[MechanismType] = &[
    MechanismType::ECDSA,
    MechanismType::ECDSA_SHA256,
    MechanismType::ECDSA_SHA384,
    MechanismType::ECDSA_SHA512,
    MechanismType::RSA_PKCS,
    MechanismType::SHA256_RSA_PKCS,
    MechanismType::SHA384_RSA_PKCS,
    MechanismType::SHA512_RSA_PKCS,
    MechanismType::RSA_PKCS_PSS,
    MechanismType::SHA256_RSA_PKCS_PSS,
    MechanismType::SHA384_RSA_PKCS_PSS,
    MechanismType::SHA512_RSA_PKCS_PSS,
    MechanismType::ML_DSA,
];

fn raw_type(algorithm: SignatureAlgorithm) -> Option<MechanismType> {
    match algorithm {
        SignatureAlgorithm::Ecdsa(d) if d != DigestAlgorithm::Sha1 => Some(MechanismType::ECDSA),
        SignatureAlgorithm::RsaPkcs1(d) if d != DigestAlgorithm::Sha1 => {
            Some(MechanismType::RSA_PKCS)
        }
        SignatureAlgorithm::RsaPss(d) if d != DigestAlgorithm::Sha1 => {
            Some(MechanismType::RSA_PKCS_PSS)
        }
        _ => None,
    }
}

/// Where a key lives on the token. Kept so the key can be found again after
/// session recovery.
#[derive(Clone)]
struct KeyLocator {
    label: Option<String>,
    id: Option<Vec<u8>>,
}

impl KeyLocator {
    fn describe(&self) -> String {
        let mut parts = Vec::new();
        if let Some(label) = &self.label {
            parts.push(format!("CKA_LABEL={label}"));
        }
        if let Some(id) = &self.id {
            parts.push(format!("CKA_ID={}", hex::encode(id)));
        }
        parts.join(", ")
    }

    fn template(&self, class: ObjectClass) -> Vec<Attribute> {
        let mut template = vec![Attribute::Class(class)];
        if let Some(label) = &self.label {
            template.push(Attribute::Label(label.as_bytes().to_vec()));
        }
        if let Some(id) = &self.id {
            template.push(Attribute::Id(id.clone()));
        }
        template
    }

    fn find_private(&self, session: &Session) -> Result<ObjectHandle, CryptoError> {
        let mut template = self.template(ObjectClass::PRIVATE_KEY);
        template.push(Attribute::Sign(true));
        let handles = session
            .find_objects(&template)
            .map_err(|e| ck("find key", e))?;
        match handles.as_slice() {
            [] => Err(CryptoError::InvalidKey(format!(
                "no PKCS#11 signing key matches [{}]",
                self.describe()
            ))),
            [one] => Ok(*one),
            // Signing with "whichever came first" is not acceptable for a
            // provider that must be explicit about which key it uses.
            many => Err(CryptoError::InvalidKey(format!(
                "{} PKCS#11 signing keys match [{}]; narrow with key_label and key_id",
                many.len(),
                self.describe()
            ))),
        }
    }
}

/// State behind a [`KeyHandle`] issued by this provider.
struct Pkcs11Key {
    /// Identity of the issuing provider instance (module + slot).
    token: String,
    locator: KeyLocator,
    handle: Mutex<ObjectHandle>,
}

struct PoolState {
    idle: Vec<Session>,
    open: usize,
}

/// A provider bound to one token (module + slot) and one login.
pub struct Pkcs11Provider {
    ctx: Pkcs11,
    slot: Slot,
    token: String,
    pin: String,
    mechanisms: Vec<MechanismType>,
    pool: Mutex<PoolState>,
    available: Condvar,
    pool_size: usize,
}

impl std::fmt::Debug for Pkcs11Provider {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // Never the PIN.
        f.debug_struct("Pkcs11Provider")
            .field("token", &self.token)
            .field("pool_size", &self.pool_size)
            .finish_non_exhaustive()
    }
}

impl Pkcs11Provider {
    /// Load the module, select the slot, discover the token's signing
    /// mechanisms and log in on a first session.
    pub fn open(config: &Pkcs11Config) -> Result<Self, CryptoError> {
        let pkcs11_err = |e: crate::SignError| CryptoError::Signing(e.to_string());
        let ctx = shared_context(&config.module_path).map_err(pkcs11_err)?;
        let slot = find_slot(&ctx, config).map_err(pkcs11_err)?;

        // Ask the token about exactly the mechanisms Hoike can drive rather
        // than listing everything it has: the answer is the same and vendor
        // mechanisms unknown to the binding are never touched.
        let mut mechanisms = Vec::new();
        for mechanism in KNOWN_SIGNING_MECHANISMS {
            match ctx.get_mechanism_info(slot, *mechanism) {
                // Only mechanisms the token will actually sign with count.
                Ok(info) if info.sign() => mechanisms.push(*mechanism),
                Ok(_) | Err(CkError::Pkcs11(RvError::MechanismInvalid, _)) => {}
                Err(e) => return Err(ck("mechanism info", e)),
            }
        }

        let provider = Self {
            ctx,
            slot,
            token: format!("{}#{}", config.module_path, slot.id()),
            pin: config.pin.clone(),
            mechanisms,
            pool: Mutex::new(PoolState {
                idle: Vec::new(),
                open: 0,
            }),
            available: Condvar::new(),
            pool_size: config.session_pool_size.max(1),
        };
        // Prove the PIN now rather than at the first signature.
        let session = provider.checkout()?;
        provider.give_back(session);
        info!(
            target: "audit",
            event = "pkcs11_provider_opened",
            module = %config.module_path,
            slot = %slot.id(),
            token_label = config.token_label.as_deref().unwrap_or(""),
            signing_mechanisms = provider.mechanisms.len(),
            session_pool_size = provider.pool_size,
            "PKCS#11 provider opened"
        );
        Ok(provider)
    }

    fn open_session(&self) -> Result<Session, CryptoError> {
        let session = self
            .ctx
            .open_ro_session(self.slot)
            .map_err(|e| ck("open session", e))?;
        // C_Login is token-wide; a second login on a logged-in token reports
        // CKR_USER_ALREADY_LOGGED_IN, which is exactly the state wanted.
        match session.login(UserType::User, Some(&AuthPin::new(self.pin.clone().into()))) {
            Ok(()) | Err(CkError::Pkcs11(RvError::UserAlreadyLoggedIn, _)) => Ok(session),
            Err(e) => Err(ck("login", e)),
        }
    }

    fn lock_pool(&self) -> Result<std::sync::MutexGuard<'_, PoolState>, CryptoError> {
        self.pool
            .lock()
            .map_err(|_| CryptoError::Signing("PKCS#11 session pool lock poisoned".into()))
    }

    /// Take an idle session, open one if the pool has room, or wait.
    fn checkout(&self) -> Result<Session, CryptoError> {
        let mut pool = self.lock_pool()?;
        loop {
            if let Some(session) = pool.idle.pop() {
                return Ok(session);
            }
            if pool.open < self.pool_size {
                pool.open += 1;
                drop(pool);
                return self.open_session().inspect_err(|_| self.forget());
            }
            pool = self
                .available
                .wait(pool)
                .map_err(|_| CryptoError::Signing("PKCS#11 session pool lock poisoned".into()))?;
        }
    }

    fn give_back(&self, session: Session) {
        if let Ok(mut pool) = self.pool.lock() {
            pool.idle.push(session);
        }
        self.available.notify_one();
    }

    /// Account for a session that was dropped instead of returned.
    fn forget(&self) {
        if let Ok(mut pool) = self.pool.lock() {
            pool.open = pool.open.saturating_sub(1);
        }
        self.available.notify_one();
    }

    /// Sessions currently open (idle or in use). For tests and status output.
    pub fn open_sessions(&self) -> usize {
        self.pool.lock().map(|p| p.open).unwrap_or(0)
    }

    /// Close every idle session, as a token reset would. The next operation
    /// opens fresh ones. Exposed so recovery can be exercised.
    pub fn close_idle_sessions(&self) {
        if let Ok(mut pool) = self.pool.lock() {
            let closed = pool.idle.len();
            pool.idle.clear();
            pool.open = pool.open.saturating_sub(closed);
        }
        self.available.notify_all();
    }

    /// Narrow the mechanisms this provider will use to those `keep` accepts,
    /// for a deployment that must avoid a mechanism the token advertises.
    /// It can only remove: nothing the token did not report is ever added.
    pub fn retain_mechanisms(&mut self, keep: impl FnMut(&MechanismType) -> bool) {
        self.mechanisms.retain(keep);
    }

    /// The mechanism this token would sign `algorithm` with, for status
    /// output: e.g. `CKM_SHA384_RSA_PKCS_PSS (token hashes and signs)`.
    /// `None` when the token offers no mechanism for it.
    pub fn mechanism_for(&self, algorithm: SignatureAlgorithm) -> Option<String> {
        match self.plan(algorithm)? {
            Plan::Combined => {
                combined_type(algorithm).map(|m| format!("{m} (token hashes and signs)"))
            }
            Plan::Raw => raw_type(algorithm).map(|m| format!("{m} (digest computed in-process)")),
        }
    }

    /// Number of signing mechanisms Hoike can use that the token offers.
    pub fn signing_mechanism_count(&self) -> usize {
        self.mechanisms.len()
    }

    /// Module path and slot this provider is bound to.
    pub fn token(&self) -> &str {
        &self.token
    }

    fn plan(&self, algorithm: SignatureAlgorithm) -> Option<Plan> {
        if combined_type(algorithm).is_some_and(|m| self.mechanisms.contains(&m)) {
            Some(Plan::Combined)
        } else if raw_type(algorithm).is_some_and(|m| self.mechanisms.contains(&m)) {
            Some(Plan::Raw)
        } else {
            None
        }
    }

    /// Build the mechanism and the bytes handed to `C_Sign`.
    fn prepare<'m>(
        &self,
        algorithm: SignatureAlgorithm,
        plan: Plan,
        message: &'m [u8],
    ) -> Result<(Mechanism<'static>, std::borrow::Cow<'m, [u8]>), CryptoError> {
        use DigestAlgorithm::{Sha256, Sha384, Sha512};
        use std::borrow::Cow;
        let hash = |digest| SoftwareProvider::new().digest(digest, message);
        let unknown = || CryptoError::UnknownAlgorithm(algorithm.to_string());
        Ok(match (algorithm, plan) {
            (SignatureAlgorithm::Ecdsa(d), Plan::Combined) => (
                match d {
                    Sha256 => Mechanism::EcdsaSha256,
                    Sha384 => Mechanism::EcdsaSha384,
                    Sha512 => Mechanism::EcdsaSha512,
                    DigestAlgorithm::Sha1 => return Err(unknown()),
                },
                Cow::Borrowed(message),
            ),
            (SignatureAlgorithm::Ecdsa(d), Plan::Raw) => (Mechanism::Ecdsa, Cow::Owned(hash(d)?)),
            (SignatureAlgorithm::RsaPkcs1(d), Plan::Combined) => (
                match d {
                    Sha256 => Mechanism::Sha256RsaPkcs,
                    Sha384 => Mechanism::Sha384RsaPkcs,
                    Sha512 => Mechanism::Sha512RsaPkcs,
                    DigestAlgorithm::Sha1 => return Err(unknown()),
                },
                Cow::Borrowed(message),
            ),
            (SignatureAlgorithm::RsaPkcs1(d), Plan::Raw) => {
                (Mechanism::RsaPkcs, Cow::Owned(digest_info(d, &hash(d)?)?))
            }
            (SignatureAlgorithm::RsaPss(d), Plan::Combined) => {
                let params = pss_params(d)?;
                (
                    match d {
                        Sha256 => Mechanism::Sha256RsaPkcsPss(params),
                        Sha384 => Mechanism::Sha384RsaPkcsPss(params),
                        Sha512 => Mechanism::Sha512RsaPkcsPss(params),
                        DigestAlgorithm::Sha1 => return Err(unknown()),
                    },
                    Cow::Borrowed(message),
                )
            }
            (SignatureAlgorithm::RsaPss(d), Plan::Raw) => {
                (Mechanism::RsaPkcsPss(pss_params(d)?), Cow::Owned(hash(d)?))
            }
            // Pure ML-DSA, empty context, hedged where the token supports it.
            (SignatureAlgorithm::MlDsa(_), _) => (
                Mechanism::MlDsa(cryptoki::mechanism::dsa::SignAdditionalContext::new(
                    cryptoki::mechanism::dsa::HedgeType::Preferred,
                    None,
                )),
                Cow::Borrowed(message),
            ),
        })
    }

    /// One `C_Sign`, with a single retry if the token reports the session
    /// dead or the key's object handle stale. Private-object handles do not
    /// survive the token losing its login state (a reset, or every session
    /// closing), so the key is located again by its label/ID before the
    /// retry. Any other failure is returned as it is.
    fn sign_on_token(
        &self,
        key: &Pkcs11Key,
        mechanism: &Mechanism<'_>,
        data: &[u8],
    ) -> Result<Vec<u8>, CryptoError> {
        let handle_lock = || {
            key.handle
                .lock()
                .map_err(|_| CryptoError::Signing("PKCS#11 key handle lock poisoned".into()))
        };
        let session = self.checkout()?;
        let handle = *handle_lock()?;
        let first = match session.sign(mechanism, handle, data) {
            Ok(signature) => {
                self.give_back(session);
                return Ok(signature);
            }
            Err(e) => e,
        };
        let session = if session_is_dead(&first) {
            drop(session);
            self.forget();
            // Every pooled session shares the token's fate.
            self.close_idle_sessions();
            self.checkout()?
        } else if handle_is_stale(&first) {
            session
        } else {
            // The session and key are healthy: a rejected mechanism
            // parameter or key attribute poisons neither.
            self.give_back(session);
            return Err(ck("sign", first));
        };
        warn!(
            target: "audit",
            event = "pkcs11_session_recovered",
            token = %self.token,
            key = %key.locator.describe(),
            error = %first,
            "PKCS#11 session or key handle lost; locating the key again and retrying once"
        );
        let retried = key.locator.find_private(&session).and_then(|fresh| {
            *handle_lock()? = fresh;
            session
                .sign(mechanism, fresh, data)
                .map_err(|e| ck("sign (after session recovery)", e))
        });
        match retried {
            Ok(signature) => {
                self.give_back(session);
                Ok(signature)
            }
            Err(e) => {
                drop(session);
                self.forget();
                Err(e)
            }
        }
    }

    fn key_state<'k>(&self, key: &'k KeyHandle) -> Result<&'k Pkcs11Key, CryptoError> {
        let state = key.downcast::<Pkcs11Key>().ok_or_else(|| {
            CryptoError::KeyMismatch(format!(
                "key belongs to provider '{}', not '{PKCS11_PROVIDER_NAME}'",
                key.provider()
            ))
        })?;
        if state.token != self.token {
            return Err(CryptoError::KeyMismatch(format!(
                "key belongs to token {}, not {}",
                state.token, self.token
            )));
        }
        Ok(state)
    }

    fn sign_with(
        &self,
        state: &Pkcs11Key,
        key_algorithm: KeyAlgorithm,
        algorithm: SignatureAlgorithm,
        message: &[u8],
    ) -> Result<Vec<u8>, CryptoError> {
        if !key_algorithm.is_compatible_with(algorithm) {
            return Err(CryptoError::KeyMismatch(format!(
                "a {key_algorithm} key cannot produce {algorithm} signatures"
            )));
        }
        let plan = self
            .plan(algorithm)
            .ok_or_else(|| CryptoError::Unsupported {
                provider: PKCS11_PROVIDER_NAME.to_string(),
                operation: format!("{algorithm} signing (the token offers no mechanism for it)"),
            })?;
        let (mechanism, data) = self.prepare(algorithm, plan, message)?;
        let signature = self.sign_on_token(state, &mechanism, &data)?;
        match key_algorithm {
            KeyAlgorithm::Ec(curve) => ecdsa_raw_to_der(&signature, curve),
            KeyAlgorithm::Rsa | KeyAlgorithm::MlDsa(_) => Ok(signature),
        }
    }

    /// Read what the token says about the private key's type.
    fn key_algorithm(
        &self,
        session: &Session,
        handle: ObjectHandle,
    ) -> Result<KeyAlgorithm, CryptoError> {
        let attrs = session
            .get_attributes(
                handle,
                &[
                    AttributeType::KeyType,
                    AttributeType::EcParams,
                    AttributeType::ParameterSet,
                ],
            )
            .map_err(|e| ck("read key attributes", e))?;
        let key_type = attrs
            .iter()
            .find_map(|a| match a {
                Attribute::KeyType(t) => Some(*t),
                _ => None,
            })
            .ok_or_else(|| CryptoError::InvalidKey("token did not report CKA_KEY_TYPE".into()))?;
        if key_type == KeyType::RSA {
            return Ok(KeyAlgorithm::Rsa);
        }
        if key_type == KeyType::EC {
            let params = attrs
                .iter()
                .find_map(|a| match a {
                    Attribute::EcParams(p) => Some(p.as_slice()),
                    _ => None,
                })
                .ok_or_else(|| {
                    CryptoError::InvalidKey("token did not report CKA_EC_PARAMS".into())
                })?;
            let oid = der::asn1::ObjectIdentifier::from_der(params).map_err(|_| {
                CryptoError::InvalidKey("EC key parameters are not a named curve".into())
            })?;
            return Curve::from_oid(&oid.to_string())
                .map(KeyAlgorithm::Ec)
                .ok_or_else(|| CryptoError::UnknownAlgorithm(format!("elliptic curve {oid}")));
        }
        if key_type == KeyType::ML_DSA {
            use cryptoki::object::{MlDsaParameterSetType as P, ParameterSetType};
            let set = attrs
                .iter()
                .find_map(|a| match a {
                    Attribute::ParameterSet(p) => Some(*p),
                    _ => None,
                })
                .ok_or_else(|| {
                    CryptoError::InvalidKey("token did not report CKA_PARAMETER_SET".into())
                })?;
            return Ok(KeyAlgorithm::MlDsa(
                if set == ParameterSetType::from(P::ML_DSA_44) {
                    MlDsaParameterSet::MlDsa44
                } else if set == ParameterSetType::from(P::ML_DSA_65) {
                    MlDsaParameterSet::MlDsa65
                } else if set == ParameterSetType::from(P::ML_DSA_87) {
                    MlDsaParameterSet::MlDsa87
                } else {
                    return Err(CryptoError::UnknownAlgorithm(format!(
                        "ML-DSA parameter set {set}"
                    )));
                },
            ));
        }
        Err(CryptoError::UnknownAlgorithm(format!(
            "PKCS#11 key type {key_type}"
        )))
    }

    /// Public keys the token itself can supply for this private key.
    fn token_public_keys(
        &self,
        session: &Session,
        locator: &KeyLocator,
        private: ObjectHandle,
        algorithm: KeyAlgorithm,
    ) -> Vec<PublicKey> {
        let mut found = Vec::new();
        let read = |handle, types: &[AttributeType]| {
            session.get_attributes(handle, types).unwrap_or_default()
        };
        let bytes_of = |attrs: &[Attribute], want: AttributeType| {
            attrs.iter().find_map(|a| match (a, want) {
                (Attribute::Modulus(v), AttributeType::Modulus)
                | (Attribute::PublicExponent(v), AttributeType::PublicExponent)
                | (Attribute::EcPoint(v), AttributeType::EcPoint)
                | (Attribute::Value(v), AttributeType::Value) => Some(v.clone()),
                _ => None,
            })
        };
        let rsa_from = |attrs: &[Attribute]| {
            let n = bytes_of(attrs, AttributeType::Modulus)?;
            let e = bytes_of(attrs, AttributeType::PublicExponent)?;
            rsa_public_key_der(&n, &e)
        };

        let publics = session
            .find_objects(&locator.template(ObjectClass::PUBLIC_KEY))
            .unwrap_or_default();
        for handle in publics {
            let bytes = match algorithm {
                KeyAlgorithm::Rsa => rsa_from(&read(
                    handle,
                    &[AttributeType::Modulus, AttributeType::PublicExponent],
                )),
                KeyAlgorithm::Ec(curve) => bytes_of(
                    &read(handle, &[AttributeType::EcPoint]),
                    AttributeType::EcPoint,
                )
                .and_then(|point| unwrap_ec_point(&point, curve)),
                KeyAlgorithm::MlDsa(_) => {
                    bytes_of(&read(handle, &[AttributeType::Value]), AttributeType::Value)
                }
            };
            if let Some(key) = bytes.and_then(|b| PublicKey::new(algorithm, b).ok()) {
                found.push(key);
            }
        }
        // The modulus and public exponent are public attributes of an RSA
        // private-key object; reading them exports nothing secret.
        if algorithm == KeyAlgorithm::Rsa {
            if let Some(key) = rsa_from(&read(
                private,
                &[AttributeType::Modulus, AttributeType::PublicExponent],
            ))
            .and_then(|b| PublicKey::new(algorithm, b).ok())
            {
                found.push(key);
            }
        }
        found
    }

    /// Locate a signing key and establish its public half.
    ///
    /// `algorithm` is the signature algorithm the key will be used with; the
    /// token must offer a mechanism for it. `candidates` are public keys the
    /// caller believes may correspond to the key (a responder certificate's,
    /// or the CA's for CA-direct signing); they are tried after the token's
    /// own. One signature is made on the token and the first public key it
    /// verifies under is bound to the handle. No candidate verifying is an
    /// error: Hoike does not sign with a key whose public half it cannot name.
    pub fn load_key(
        &self,
        key_label: Option<&str>,
        key_id: Option<&[u8]>,
        algorithm: SignatureAlgorithm,
        candidates: &[PublicKey],
    ) -> Result<KeyHandle, CryptoError> {
        if key_label.is_none() && key_id.is_none() {
            return Err(CryptoError::InvalidKey(
                "PKCS#11 config must specify key_label or key_id to identify the signing key"
                    .into(),
            ));
        }
        let locator = KeyLocator {
            label: key_label.map(str::to_owned),
            id: key_id.map(<[u8]>::to_vec),
        };

        let session = self.checkout()?;
        let looked_up = locator.find_private(&session).and_then(|handle| {
            let key_algorithm = self.key_algorithm(&session, handle)?;
            let from_token = self.token_public_keys(&session, &locator, handle, key_algorithm);
            Ok((handle, key_algorithm, from_token))
        });
        self.give_back(session);
        let (handle, key_algorithm, mut publics) = looked_up?;

        let state = Pkcs11Key {
            token: self.token.clone(),
            locator: locator.clone(),
            handle: Mutex::new(handle),
        };
        publics.extend(
            candidates
                .iter()
                .filter(|c| c.algorithm() == key_algorithm)
                .cloned(),
        );

        // Self-test: the token signs once; the public key must verify it.
        let signature = self.sign_with(&state, key_algorithm, algorithm, SELF_TEST_MESSAGE)?;
        let software = SoftwareProvider::new();
        let public = publics
            .into_iter()
            .find(|candidate| {
                software
                    .verify(candidate, &algorithm, SELF_TEST_MESSAGE, &signature)
                    .is_ok()
            })
            .ok_or_else(|| {
                CryptoError::InvalidKey(format!(
                    "cannot establish the public key for PKCS#11 key [{}]: the token exposes no \
                     matching public key object and no configured certificate verifies its \
                     signature — store the public key on the token or configure responder_cert",
                    locator.describe()
                ))
            })?;

        info!(
            target: "audit",
            event = "pkcs11_key_loaded",
            token = %self.token,
            key = %locator.describe(),
            key_algorithm = %key_algorithm,
            signature_algorithm = %algorithm,
            mechanism = ?self.mechanism_for(algorithm),
            "PKCS#11 signing key loaded and self-tested"
        );
        Ok(KeyHandle::new(
            PKCS11_PROVIDER_NAME,
            public,
            Arc::new(state),
        ))
    }
}

/// DER `RSAPublicKey` from the big-endian modulus and exponent attributes.
fn rsa_public_key_der(modulus: &[u8], exponent: &[u8]) -> Option<Vec<u8>> {
    #[derive(Sequence)]
    struct RsaPublicKey<'a> {
        modulus: der::asn1::UintRef<'a>,
        public_exponent: der::asn1::UintRef<'a>,
    }
    RsaPublicKey {
        modulus: der::asn1::UintRef::new(modulus).ok()?,
        public_exponent: der::asn1::UintRef::new(exponent).ok()?,
    }
    .to_der()
    .ok()
}

/// `CKA_EC_POINT` is a DER OCTET STRING around the SEC1 point; a few tokens
/// return the bare point. Accept either, uncompressed only.
fn unwrap_ec_point(attribute: &[u8], curve: Curve) -> Option<Vec<u8>> {
    let expected = 1 + 2 * curve.scalar_len();
    if attribute.len() == expected && attribute[0] == 0x04 {
        return Some(attribute.to_vec());
    }
    let inner = der::asn1::OctetString::from_der(attribute).ok()?;
    (inner.as_bytes().len() == expected).then(|| inner.as_bytes().to_vec())
}

impl CryptoProvider for Pkcs11Provider {
    fn name(&self) -> &'static str {
        PKCS11_PROVIDER_NAME
    }

    fn capabilities(&self) -> ProviderCapabilities {
        let mut signing = Vec::new();
        for digest in SHA2 {
            if self.plan(SignatureAlgorithm::Ecdsa(digest)).is_some() {
                for curve in Curve::ALL {
                    signing.push((SignatureAlgorithm::Ecdsa(digest), KeyAlgorithm::Ec(curve)));
                }
            }
            for algorithm in [
                SignatureAlgorithm::RsaPkcs1(digest),
                SignatureAlgorithm::RsaPss(digest),
            ] {
                if self.plan(algorithm).is_some() {
                    signing.push((algorithm, KeyAlgorithm::Rsa));
                }
            }
        }
        for set in MlDsaParameterSet::ALL {
            if self.plan(SignatureAlgorithm::MlDsa(set)).is_some() {
                signing.push((SignatureAlgorithm::MlDsa(set), KeyAlgorithm::MlDsa(set)));
            }
        }
        ProviderCapabilities {
            signing,
            verification: Vec::new(),
            digests: Vec::new(),
            hardware_backed: true,
            // Whether the token is a validated module in approved mode is not
            // something PKCS#11 reports; no claim is made.
            fips: FipsStatus::NotValidated,
        }
    }

    fn sign(
        &self,
        key: &KeyHandle,
        algorithm: &SignatureAlgorithm,
        message: &[u8],
    ) -> Result<Vec<u8>, CryptoError> {
        let state = self.key_state(key)?;
        self.sign_with(state, key.algorithm(), *algorithm, message)
    }

    fn verify(
        &self,
        _key: &PublicKey,
        algorithm: &SignatureAlgorithm,
        _message: &[u8],
        _signature: &[u8],
    ) -> Result<(), CryptoError> {
        Err(CryptoError::Unsupported {
            provider: PKCS11_PROVIDER_NAME.to_string(),
            operation: format!("{algorithm} verification (this provider only signs)"),
        })
    }

    fn digest(&self, algorithm: DigestAlgorithm, _message: &[u8]) -> Result<Vec<u8>, CryptoError> {
        Err(CryptoError::Unsupported {
            provider: PKCS11_PROVIDER_NAME.to_string(),
            operation: format!("{algorithm} digests (this provider only signs)"),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn digest_info_matches_rfc_8017_prefixes() {
        // RFC 8017 §9.2 note 1: the DER prefixes for SHA-256/384/512.
        for (digest, prefix) in [
            (
                DigestAlgorithm::Sha256,
                "3031300d060960864801650304020105000420",
            ),
            (
                DigestAlgorithm::Sha384,
                "3041300d060960864801650304020205000430",
            ),
            (
                DigestAlgorithm::Sha512,
                "3051300d060960864801650304020305000440",
            ),
        ] {
            let hash = vec![0xab; digest.output_len()];
            let encoded = digest_info(digest, &hash).unwrap();
            assert_eq!(hex::encode(&encoded[..19]), prefix, "{digest}");
            assert_eq!(&encoded[19..], hash.as_slice());
        }
    }

    #[test]
    fn ec_point_attribute_is_unwrapped() {
        let mut point = vec![0x04];
        point.extend_from_slice(&[0x11; 96]);
        assert_eq!(unwrap_ec_point(&point, Curve::P384).unwrap(), point);
        let mut wrapped = vec![0x04, 97];
        wrapped.extend_from_slice(&point);
        assert_eq!(unwrap_ec_point(&wrapped, Curve::P384).unwrap(), point);
        // Wrong curve, compressed point, garbage.
        assert!(unwrap_ec_point(&wrapped, Curve::P256).is_none());
        assert!(unwrap_ec_point(&[0x02; 49], Curve::P384).is_none());
        assert!(unwrap_ec_point(b"x", Curve::P384).is_none());
    }

    #[test]
    fn pss_parameters_use_the_digest_length_salt() {
        for digest in SHA2 {
            let params = pss_params(digest).unwrap();
            assert_eq!(u64::from(params.s_len), digest.output_len() as u64);
        }
        assert!(pss_params(DigestAlgorithm::Sha1).is_err());
    }

    #[test]
    fn rsa_public_key_is_der_encoded() {
        let der_bytes = rsa_public_key_der(&[0x00, 0x80, 0x01], &[0x01, 0x00, 0x01]).unwrap();
        assert_eq!(hex::encode(der_bytes), "300a02030080010203010001");
    }
}
