//! CMS SignedData seal creation for ahu bundles.
//!
//! Creates a detached CMS SignedData (RFC 5652) over the manifest bytes.
//! The seal proves that a specific producer assembled the bundle; it does not
//! make the OCSP responses more trustworthy (their own signatures do that).
//!
//! A seal key may be ECDSA P-256, ML-DSA-44/65/87 or RSA (RSASSA-PKCS1-v1_5
//! or RSASSA-PSS over SHA-256/384/512). Key files load through the crypto
//! provider layer ([`load_seal_key`]); `[crypto] policy` applies to the seal
//! key exactly as it does to an OCSP signing key.
//!
//! Uses the der 0.8 ecosystem (via cms crate), separate from the OCSP-side
//! der 0.7 types. Signature algorithm identifiers come from the one encoder
//! in `crypto::encoding` and cross over as DER.

use cms::content_info::ContentInfo;
use cms::signed_data::{
    CertificateSet, DigestAlgorithmIdentifiers, EncapsulatedContentInfo, SignedData, SignerInfo,
    SignerInfos,
};
use der_v08::asn1::{ObjectIdentifier, OctetString, SetOfVec};
use der_v08::{Any, Decode, Encode};
use sha2::{Digest, Sha256, Sha384, Sha512};
use std::sync::Arc;
use tracing::warn;
use x509_cert_v03::attr::{Attribute, AttributeValue, Attributes};
use x509_cert_v03::certificate::Certificate;

use crate::crypto::encoding::signature_algorithm_identifier;
use crate::crypto::{
    CryptoError, CryptoPolicy, CryptoProvider, Curve, DigestAlgorithm, KeyAlgorithm, KeyHandle,
    MlDsaParameterSet, ProviderSigner, PublicKey, SIGNING_ALGORITHMS, SignatureAlgorithm,
    SigningAlgorithm, SoftwareProvider, signing_algorithm,
};
use crate::error::{Result, SignError};

// OIDs
const ID_SIGNED_DATA: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.840.113549.1.7.2");
const ID_CT_DATA: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.840.113549.1.7.1");
const ID_CONTENT_TYPE: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.840.113549.1.9.3");
const ID_MESSAGE_DIGEST: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.840.113549.1.9.4");

/// Seal signing key.
///
/// The first four variants hold a key in memory — demo material, tests and
/// library callers. [`SealKey::Provider`] holds a key behind the crypto
/// provider layer, bound to one seal algorithm; it is what [`load_seal_key`]
/// returns for every key file, whatever its type.
#[derive(Clone)]
pub enum SealKey {
    EcdsaP256(p256::ecdsa::SigningKey),
    MlDsa44(ml_dsa::SigningKey<ml_dsa::MlDsa44>),
    MlDsa65(ml_dsa::SigningKey<ml_dsa::MlDsa65>),
    MlDsa87(ml_dsa::SigningKey<ml_dsa::MlDsa87>),
    Provider(ProviderSigner),
}

impl std::fmt::Debug for SealKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // Never print key material.
        f.debug_struct("SealKey")
            .field("algorithm", &self.algorithm_name())
            .field("key", &self.key_algorithm())
            .finish_non_exhaustive()
    }
}

/// Whether a registry algorithm can seal a bundle. The `ahu` reader verifies
/// ECDSA on P-256 only, every ML-DSA parameter set, and RSA with either
/// padding over SHA-256/384/512 — nothing the reader cannot check is ever
/// produced.
fn can_seal(signature: SignatureAlgorithm, key: KeyAlgorithm) -> bool {
    match (signature, key) {
        (SignatureAlgorithm::Ecdsa(DigestAlgorithm::Sha256), KeyAlgorithm::Ec(Curve::P256)) => true,
        (SignatureAlgorithm::MlDsa(a), KeyAlgorithm::MlDsa(b)) => a == b,
        (SignatureAlgorithm::RsaPkcs1(d) | SignatureAlgorithm::RsaPss(d), KeyAlgorithm::Rsa) => {
            d != DigestAlgorithm::Sha1
        }
        _ => false,
    }
}

/// Every value a `seal_alg` setting may take, in registry order.
pub fn seal_algorithm_names() -> Vec<&'static str> {
    SIGNING_ALGORITHMS
        .iter()
        .filter(|a| can_seal(a.signature, a.key))
        .map(|a| a.name)
        .collect()
}

/// The RSA seal algorithm used when `seal_alg` is not set. An RSA key file
/// does not say which padding or digest to sign with; ECDSA P-256 and ML-DSA
/// keys have exactly one seal algorithm each and need no setting.
pub const DEFAULT_RSA_SEAL_ALGORITHM: &str = "rsa-pss-sha256";

/// Choose the seal algorithm for a key of type `key`: the configured
/// `seal_alg` when there is one (it must fit the key), otherwise the key
/// type's own.
fn resolve_seal_algorithm(
    key: KeyAlgorithm,
    seal_alg: Option<&str>,
) -> Result<&'static SigningAlgorithm> {
    let Some(name) = seal_alg else {
        let name = match key {
            KeyAlgorithm::Ec(Curve::P256) => "ecdsa-p256",
            KeyAlgorithm::MlDsa(set) => set.name(),
            KeyAlgorithm::Rsa => DEFAULT_RSA_SEAL_ALGORITHM,
            KeyAlgorithm::Ec(_) => {
                return Err(SignError::Seal(format!(
                    "a {key} key cannot seal bundles — seal keys are ECDSA P-256, \
                     ML-DSA-44/65/87 or RSA"
                )));
            }
        };
        return Ok(signing_algorithm(name)?);
    };
    let algorithm = signing_algorithm(name)
        .ok()
        .filter(|a| can_seal(a.signature, a.key))
        .ok_or_else(|| {
            SignError::Seal(format!(
                "seal_alg '{name}' is not a seal algorithm — expected one of: {}",
                seal_algorithm_names().join(", ")
            ))
        })?;
    if algorithm.key != key {
        return Err(SignError::Seal(format!(
            "seal key is {key} but seal_alg is {name} (which needs a {} key)",
            algorithm.key
        )));
    }
    Ok(algorithm)
}

/// Bind a provider-held key to a seal algorithm, failing closed unless the
/// provider can sign with it and `policy` allows it. Nothing is signed.
pub fn seal_key_from_handle(
    provider: Arc<dyn CryptoProvider>,
    key: KeyHandle,
    seal_alg: Option<&str>,
    policy: &CryptoPolicy,
) -> Result<SealKey> {
    let algorithm = resolve_seal_algorithm(key.algorithm(), seal_alg)?;
    let signer = ProviderSigner::new(provider, key, algorithm.signature, policy).map_err(|e| {
        // The RSA default is a choice made for the operator; when policy
        // refuses it, say how to make another.
        let hint = if seal_alg.is_none()
            && algorithm.key == KeyAlgorithm::Rsa
            && matches!(e, CryptoError::PolicyViolation { .. })
        {
            format!(
                " ({} is the default for RSA seal keys; set seal_alg to choose another)",
                algorithm.name
            )
        } else {
            String::new()
        };
        SignError::Seal(format!("seal key: {e}{hint}"))
    })?;
    Ok(SealKey::Provider(signer))
}

/// Load a seal key from a PKCS#8 PEM or DER file.
///
/// The key type is read from the file: ECDSA P-256, ML-DSA-44/65/87 (the
/// RFC 9881 `seed` and `both` encodings) or RSA. `seal_alg` is needed only to
/// choose an RSA padding and digest other than [`DEFAULT_RSA_SEAL_ALGORITHM`];
/// when given, it must fit the key. `policy` is applied to the key exactly as
/// it is to an OCSP signing key.
pub fn load_seal_key(
    path: &std::path::Path,
    seal_alg: Option<&str>,
    policy: &CryptoPolicy,
) -> Result<SealKey> {
    let key = SoftwareProvider::new()
        .load_key_file(path)
        .map_err(|e| SignError::Seal(format!("load seal key {}: {e}", path.display())))?;
    seal_key_from_handle(SoftwareProvider::shared(), key, seal_alg, policy)
}

impl SealKey {
    /// A seal key from PKCS#8 DER held in memory — [`load_seal_key`] without
    /// the file.
    pub fn from_pkcs8_der(
        pkcs8_der: &[u8],
        seal_alg: Option<&str>,
        policy: &CryptoPolicy,
    ) -> Result<Self> {
        let key = SoftwareProvider::new()
            .load_pkcs8_der(pkcs8_der)
            .map_err(|e| SignError::Seal(format!("seal key: {e}")))?;
        seal_key_from_handle(SoftwareProvider::shared(), key, seal_alg, policy)
    }

    /// The signature algorithm this key seals with.
    pub fn signature_algorithm(&self) -> SignatureAlgorithm {
        match self {
            SealKey::EcdsaP256(_) => SignatureAlgorithm::Ecdsa(DigestAlgorithm::Sha256),
            SealKey::MlDsa44(_) => SignatureAlgorithm::MlDsa(MlDsaParameterSet::MlDsa44),
            SealKey::MlDsa65(_) => SignatureAlgorithm::MlDsa(MlDsaParameterSet::MlDsa65),
            SealKey::MlDsa87(_) => SignatureAlgorithm::MlDsa(MlDsaParameterSet::MlDsa87),
            SealKey::Provider(signer) => signer.algorithm(),
        }
    }

    /// The type of the key.
    pub fn key_algorithm(&self) -> KeyAlgorithm {
        match self {
            SealKey::EcdsaP256(_) => KeyAlgorithm::Ec(Curve::P256),
            SealKey::MlDsa44(_) => KeyAlgorithm::MlDsa(MlDsaParameterSet::MlDsa44),
            SealKey::MlDsa65(_) => KeyAlgorithm::MlDsa(MlDsaParameterSet::MlDsa65),
            SealKey::MlDsa87(_) => KeyAlgorithm::MlDsa(MlDsaParameterSet::MlDsa87),
            SealKey::Provider(signer) => signer.public_key().algorithm(),
        }
    }

    /// The seal algorithm's configuration name — what `seal_alg` would say
    /// and what `ahu::SealVerification::signature_algorithm` reports.
    pub fn algorithm_name(&self) -> &'static str {
        let (signature, key) = (self.signature_algorithm(), self.key_algorithm());
        SIGNING_ALGORITHMS
            .iter()
            .find(|a| a.signature == signature && a.key == key)
            .map_or("unsupported", |a| a.name)
    }

    /// The seal key's public half, as SPKI `subjectPublicKey` contents.
    pub fn public_key_bytes(&self) -> Vec<u8> {
        use ml_dsa::Keypair;
        match self {
            SealKey::EcdsaP256(key) => p256::PublicKey::from(p256::ecdsa::VerifyingKey::from(key))
                .to_sec1_bytes()
                .to_vec(),
            SealKey::MlDsa44(key) => key.verifying_key().encode().to_vec(),
            SealKey::MlDsa65(key) => key.verifying_key().encode().to_vec(),
            SealKey::MlDsa87(key) => key.verifying_key().encode().to_vec(),
            SealKey::Provider(signer) => signer.public_key().as_bytes().to_vec(),
        }
    }

    /// The seal key's public half.
    pub fn public_key(&self) -> Result<PublicKey> {
        match self {
            SealKey::Provider(signer) => Ok(signer.public_key().clone()),
            _ => Ok(PublicKey::new(
                self.key_algorithm(),
                self.public_key_bytes(),
            )?),
        }
    }

    /// The digest of the manifest carried in the `message-digest` attribute.
    ///
    /// ECDSA and RSA use the digest their signature algorithm names, so one
    /// digest covers the content and the signed attributes (RFC 5652 §5.4).
    /// ML-DSA signs the attributes whole and has no digest of its own;
    /// SHA-512 is the one RFC 9882 requires every implementation to support
    /// and the only SHA-2 digest it lists as suitable for all three
    /// parameter sets.
    fn content_digest(&self) -> DigestAlgorithm {
        match self.signature_algorithm() {
            SignatureAlgorithm::Ecdsa(d)
            | SignatureAlgorithm::RsaPkcs1(d)
            | SignatureAlgorithm::RsaPss(d) => d,
            SignatureAlgorithm::MlDsa(_) => DigestAlgorithm::Sha512,
        }
    }

    /// The `signatureAlgorithm` to place in the `SignerInfo` (and in a
    /// self-signed certificate), produced by the one encoder the OCSP path
    /// uses and carried across to the `der` 0.8 types CMS speaks.
    fn signature_identifier(&self) -> Result<spki_v08::AlgorithmIdentifierOwned> {
        use der::Encode as _;
        let encoded = signature_algorithm_identifier(self.signature_algorithm())?
            .to_der()
            .map_err(|e| SignError::Seal(format!("encode signature algorithm: {e}")))?;
        spki_v08::AlgorithmIdentifierOwned::from_der(&encoded)
            .map_err(|e| SignError::Seal(format!("signature algorithm: {e}")))
    }

    fn sign_attrs(&self, attrs_der: &[u8]) -> Result<Vec<u8>> {
        match self {
            SealKey::EcdsaP256(key) => {
                use p256::ecdsa::signature::hazmat::PrehashSigner;
                let hash = Sha256::digest(attrs_der);
                let sig: p256::ecdsa::Signature = key
                    .sign_prehash(&hash)
                    .map_err(|e| SignError::Seal(format!("ECDSA sign: {e}")))?;
                Ok(ecdsa_raw_to_der(&sig.to_bytes()))
            }
            SealKey::MlDsa44(key) => sign_ml_dsa(key, attrs_der),
            SealKey::MlDsa65(key) => sign_ml_dsa(key, attrs_der),
            SealKey::MlDsa87(key) => sign_ml_dsa(key, attrs_der),
            SealKey::Provider(signer) => signer
                .sign_message(attrs_der)
                .map_err(|e| SignError::Seal(format!("seal signature: {e}"))),
        }
    }
}

fn digest_of(algorithm: DigestAlgorithm, data: &[u8]) -> Result<Vec<u8>> {
    Ok(match algorithm {
        DigestAlgorithm::Sha256 => Sha256::digest(data).to_vec(),
        DigestAlgorithm::Sha384 => Sha384::digest(data).to_vec(),
        DigestAlgorithm::Sha512 => Sha512::digest(data).to_vec(),
        DigestAlgorithm::Sha1 => {
            return Err(SignError::Seal("SHA-1 is never used in a seal".into()));
        }
    })
}

fn sign_ml_dsa<P>(key: &ml_dsa::SigningKey<P>, data: &[u8]) -> Result<Vec<u8>>
where
    P: ml_dsa::MlDsaParams,
    ml_dsa::SigningKey<P>: ml_dsa::Signer<ml_dsa::Signature<P>>,
{
    use ml_dsa::Signer as Signer3;
    let sig: ml_dsa::Signature<P> = key
        .try_sign(data)
        .map_err(|e| SignError::Seal(format!("ML-DSA sign: {e}")))?;
    let encoded = sig.encode();
    let bytes: &[u8] = encoded.as_ref();
    Ok(bytes.to_vec())
}

/// Create a detached CMS SignedData seal over the manifest bytes.
///
/// Accepts any `SealKey`. The manifest digest and the signature over the
/// signed attributes use the digest the seal algorithm calls for (SHA-512
/// for ML-DSA, which signs the attributes whole).
pub fn create_cms_seal(
    manifest_bytes: &[u8],
    seal_key: &SealKey,
    seal_cert_der: &[u8],
) -> Result<Vec<u8>> {
    let digest = seal_key.content_digest();
    let manifest_digest = digest_of(digest, manifest_bytes)?;
    let digest_alg = spki_v08::AlgorithmIdentifierOwned {
        oid: ObjectIdentifier::new_unwrap(digest.oid()),
        parameters: None,
    };

    let cert = Certificate::from_der(seal_cert_der)
        .map_err(|e| SignError::Seal(format!("parse seal cert: {e}")))?;

    let content_type_attr = build_content_type_attr()?;
    let message_digest_attr = build_message_digest_attr(&manifest_digest)?;

    let signed_attrs = Attributes::try_from(vec![content_type_attr, message_digest_attr])
        .map_err(|e| SignError::Seal(format!("build signed attrs: {e}")))?;

    let signed_attrs_der = signed_attrs
        .to_der()
        .map_err(|e| SignError::Seal(format!("encode signed attrs: {e}")))?;

    let sig_bytes = seal_key.sign_attrs(&signed_attrs_der)?;

    let signer_info = SignerInfo {
        version: cms::content_info::CmsVersion::V1,
        sid: cms::signed_data::SignerIdentifier::from(&cert),
        digest_alg: digest_alg.clone(),
        signed_attrs: Some(signed_attrs),
        signature_algorithm: seal_key.signature_identifier()?,
        signature: OctetString::new(sig_bytes)
            .map_err(|e| SignError::Seal(format!("sig octet string: {e}")))?,
        unsigned_attrs: None,
    };

    let digest_algorithms = DigestAlgorithmIdentifiers::try_from(vec![digest_alg])
        .map_err(|e| SignError::Seal(format!("digest algs: {e}")))?;

    let cert_set = CertificateSet::try_from(vec![cms::cert::CertificateChoices::Certificate(cert)])
        .map_err(|e| SignError::Seal(format!("cert set: {e}")))?;

    let signer_infos = SignerInfos::try_from(vec![signer_info])
        .map_err(|e| SignError::Seal(format!("signer infos: {e}")))?;

    // Detached: no eContent
    let encap_content_info = EncapsulatedContentInfo {
        econtent_type: ID_CT_DATA,
        econtent: None,
    };

    let signed_data = SignedData {
        version: cms::content_info::CmsVersion::V1,
        digest_algorithms,
        encap_content_info,
        certificates: Some(cert_set),
        crls: None,
        signer_infos,
    };

    // Wrap in ContentInfo
    let signed_data_der = signed_data
        .to_der()
        .map_err(|e| SignError::Seal(format!("encode SignedData: {e}")))?;

    let content_info = ContentInfo {
        content_type: ID_SIGNED_DATA,
        content: Any::from_der(&signed_data_der)
            .map_err(|e| SignError::Seal(format!("wrap ContentInfo: {e}")))?,
    };

    content_info
        .to_der()
        .map_err(|e| SignError::Seal(format!("encode ContentInfo: {e}")))
}

fn build_content_type_attr() -> Result<Attribute> {
    let oid_der = ID_CT_DATA
        .to_der()
        .map_err(|e| SignError::Seal(format!("encode content type OID: {e}")))?;
    let attr_val = AttributeValue::from_der(&oid_der)
        .map_err(|e| SignError::Seal(format!("attr value from OID: {e}")))?;
    let mut values = SetOfVec::new();
    values
        .insert(attr_val)
        .map_err(|e| SignError::Seal(format!("insert content type: {e}")))?;
    Ok(Attribute {
        oid: ID_CONTENT_TYPE,
        values,
    })
}

fn build_message_digest_attr(digest: &[u8]) -> Result<Attribute> {
    let octet_string = OctetString::new(digest.to_vec())
        .map_err(|e| SignError::Seal(format!("digest octet string: {e}")))?;
    let octet_der = octet_string
        .to_der()
        .map_err(|e| SignError::Seal(format!("encode digest: {e}")))?;
    let attr_val = AttributeValue::from_der(&octet_der)
        .map_err(|e| SignError::Seal(format!("attr value from digest: {e}")))?;
    let mut values = SetOfVec::new();
    values
        .insert(attr_val)
        .map_err(|e| SignError::Seal(format!("insert message digest: {e}")))?;
    Ok(Attribute {
        oid: ID_MESSAGE_DIGEST,
        values,
    })
}

/// Synthetic payload for the seal material preflight. Domain-separated so a
/// preflight seal can never be confused with a manifest seal.
const SEAL_PREFLIGHT_PAYLOAD: &[u8] = b"hoike:seal-preflight:v1";

/// Load a configured seal certificate, normalizing PEM or DER input to DER.
///
/// PEM input may carry ordinary line endings and whitespace; the label must
/// be a CERTIFICATE. The result must parse as an X.509 certificate (same
/// der 0.8 codec CMS seal creation uses) before it is returned, so malformed
/// input fails here instead of at bundle publication.
pub fn load_seal_certificate(path: &std::path::Path) -> Result<Vec<u8>> {
    let data = std::fs::read(path)
        .map_err(|e| SignError::Seal(format!("read seal certificate {}: {e}", path.display())))?;
    let der = if data.starts_with(b"-----BEGIN") {
        let pem = String::from_utf8(data).map_err(|e| {
            SignError::Seal(format!(
                "seal certificate {} PEM is not valid UTF-8: {e}",
                path.display()
            ))
        })?;
        // Validate the PEM label — reject non-certificate files.
        let first_line = pem.lines().next().unwrap_or("");
        if !first_line.contains("CERTIFICATE") {
            return Err(SignError::Seal(format!(
                "seal certificate {} has unexpected PEM label: {} — expected CERTIFICATE",
                path.display(),
                first_line.trim()
            )));
        }
        let mut b64 = String::new();
        for line in pem.lines() {
            if line.starts_with("-----") {
                continue;
            }
            b64.push_str(line.trim());
        }
        use base64::Engine;
        base64::engine::general_purpose::STANDARD
            .decode(&b64)
            .map_err(|e| {
                SignError::Seal(format!(
                    "seal certificate {} PEM base64 decode: {e}",
                    path.display()
                ))
            })?
    } else {
        data
    };
    Certificate::from_der(&der)
        .map_err(|e| SignError::Seal(format!("parse seal certificate {}: {e}", path.display())))?;
    Ok(der)
}

/// Prove the seal key/certificate pair before publication.
///
/// Creates a real CMS seal over the domain-separated preflight payload and
/// verifies it with `ahu::verify_seal_with_pins` using the configured
/// certificate as an exact pin at `now`. This exercises the actual signing
/// algorithm, the key/certificate binding, validity, and the supported
/// certificate profile.
pub fn validate_seal_materials(key: &SealKey, cert_der: &[u8], now: u64) -> Result<()> {
    let seal = create_cms_seal(SEAL_PREFLIGHT_PAYLOAD, key, cert_der)?;
    ahu::verify_seal_with_pins(SEAL_PREFLIGHT_PAYLOAD, &seal, &[cert_der.to_vec()], now)
        .map_err(|e| SignError::Seal(format!("seal material preflight: {e}")))?;
    Ok(())
}

/// Domain-separated message signed by the OCSP signer to prove its key is
/// not the seal key (F07). A signature over this message that verifies under
/// the seal public key proves prohibited key reuse.
const SEAL_OCSP_KEY_SEPARATION_MESSAGE: &[u8] = b"hoike:seal-ocsp-key-separation:v1";

/// Prove that the OCSP signer's key is distinct from the configured seal
/// key (F07).
///
/// Signs the domain-separated separation message with the OCSP signer through
/// the same fallible `Signer`/`SignatureBitStringEncoding` bridge bundle
/// production uses (software P-256 with `Sig = p256::ecdsa::DerSignature`, or
/// the PKCS#11 bridge with `Sig = hoike_sign::Pkcs11EcdsaSignature`), parses
/// the result as a valid DER P-256 signature, and rejects the configuration
/// if it verifies under the seal key's public key — proving the same key
/// material is configured for both roles even through different file names.
/// ML-DSA and RSA seal keys are a different kind of key from an ECDSA P-256
/// OCSP signer and always pass. Any signer or encoding error fails the
/// preflight: this never silently skips the check.
pub fn ensure_distinct_ecdsa_seal_key<S, Sig>(signer: &S, seal: &SealKey) -> Result<()>
where
    S: signature::Signer<Sig>,
    Sig: spki::SignatureBitStringEncoding,
{
    let seal_verifying = match seal.key_algorithm() {
        KeyAlgorithm::Ec(Curve::P256) => {
            p256::ecdsa::VerifyingKey::from_sec1_bytes(&seal.public_key_bytes())
                .map_err(|e| SignError::Seal(format!("seal public key: {e}")))?
        }
        // A P-256 ECDSA signature cannot verify under a key of another
        // type: the two are distinct by construction.
        _ => return Ok(()),
    };
    let sig = signer
        .try_sign(SEAL_OCSP_KEY_SEPARATION_MESSAGE)
        .map_err(|e| SignError::Seal(format!("seal/OCSP key separation proof signing: {e}")))?;
    let der_sig = p256::ecdsa::DerSignature::try_from(
        sig.to_bitstring()
            .map_err(|e| {
                SignError::Seal(format!("seal/OCSP key separation signature encoding: {e}"))
            })?
            .as_bytes()
            .ok_or_else(|| {
                SignError::Seal("seal/OCSP key separation signature has unused bits".into())
            })?,
    )
    .map_err(|e| {
        SignError::Seal(format!(
            "seal/OCSP key separation signature is not valid DER ECDSA: {e}"
        ))
    })?;
    // ecdsa 0.17 verifies via signature v3.
    use p256::ecdsa::signature::Verifier;
    if seal_verifying
        .verify(SEAL_OCSP_KEY_SEPARATION_MESSAGE, &der_sig)
        .is_ok()
    {
        return Err(SignError::Seal(
            "the OCSP signing key and the seal key are the same key — configure distinct \
             seal material (ahu spec §2.3)"
                .into(),
        ));
    }
    Ok(())
}

/// Prove an OCSP signing key is not the seal key (F07) when the signer's
/// public key is known — the provider path, where any algorithm may sign.
///
/// Keys of different types cannot be the same key; keys of the same type are
/// the same key exactly when their public halves are equal. Unlike
/// [`ensure_distinct_ecdsa_seal_key`] this needs no trial signature, and it
/// covers every pairing — ML-DSA with ML-DSA and RSA with RSA included.
pub fn ensure_distinct_from_seal_key(
    signer_public: &crate::crypto::PublicKey,
    seal: &SealKey,
) -> Result<()> {
    if signer_public.as_bytes() == seal.public_key_bytes().as_slice() {
        return Err(SignError::Seal(
            "the OCSP signing key and the seal key are the same key — configure distinct \
             seal material (ahu spec §2.3)"
                .into(),
        ));
    }
    Ok(())
}

/// Convert raw ECDSA P-256 signature (r || s, 64 bytes) to DER encoding.
fn ecdsa_raw_to_der(raw: &[u8]) -> Vec<u8> {
    if raw.len() != 64 {
        return raw.to_vec();
    }
    let r = &raw[..32];
    let s = &raw[32..];

    fn encode_integer(val: &[u8]) -> Vec<u8> {
        let start = val.iter().position(|&b| b != 0).unwrap_or(val.len() - 1);
        let val = &val[start..];
        let needs_pad = val.first().is_some_and(|&b| b & 0x80 != 0);
        let len = val.len() + usize::from(needs_pad);
        let mut out = vec![0x02, len as u8];
        if needs_pad {
            out.push(0x00);
        }
        out.extend_from_slice(val);
        out
    }

    let r_enc = encode_integer(r);
    let s_enc = encode_integer(s);
    let total = r_enc.len() + s_enc.len();
    let mut out = vec![0x30, total as u8];
    out.extend_from_slice(&r_enc);
    out.extend_from_slice(&s_enc);
    out
}

/// Generate a self-signed seal certificate for testing/demo use.
pub fn generate_seal_cert(signing_key: &p256::ecdsa::SigningKey) -> Result<Vec<u8>> {
    generate_seal_cert_for_key(&SealKey::EcdsaP256(signing_key.clone()))
}

/// Generate a fresh, random ECDSA P-256 seal key for explicit demo mode
/// (F07).
///
/// Distinct from the fixed demo OCSP key and from any persistent seal key by
/// construction, so the demo signing path can never trip — or silently
/// satisfy — the OCSP/seal key-separation proof.
pub fn demo_ephemeral_seal_key() -> p256::ecdsa::SigningKey {
    // The p256 0.14 line draws randomness from rand_core 0.10, which is not
    // the rand_core hoike-sign depends on — pull raw OS entropy here and
    // construct the key from a secret scalar, rejecting the (negligible)
    // zero-scalar case exactly like `Generate::try_generate_from_rng` does.
    use rand_core::{OsRng, RngCore};
    loop {
        let mut bytes = p256::FieldBytes::default();
        OsRng.fill_bytes(&mut bytes);
        if let Ok(key) = p256::ecdsa::SigningKey::from_bytes(&bytes) {
            return key;
        }
    }
}

/// A fresh, random seal key for `seal_alg`, held only in memory — demo
/// material and tests. Production seal keys are provisioned as files with a
/// certificate from the deployment's CA. RSA keys are 3072 bits.
pub fn ephemeral_seal_key(seal_alg: &str) -> Result<SealKey> {
    use rand_core::{OsRng, RngCore};
    let algorithm = signing_algorithm(seal_alg)
        .ok()
        .filter(|a| can_seal(a.signature, a.key))
        .ok_or_else(|| {
            SignError::Seal(format!(
                "'{seal_alg}' is not a seal algorithm — expected one of: {}",
                seal_algorithm_names().join(", ")
            ))
        })?;
    let mut seed = [0u8; 32];
    OsRng.fill_bytes(&mut seed);
    Ok(match algorithm.key {
        KeyAlgorithm::Ec(_) => SealKey::EcdsaP256(demo_ephemeral_seal_key()),
        KeyAlgorithm::MlDsa(MlDsaParameterSet::MlDsa44) => {
            SealKey::MlDsa44(ml_dsa::SigningKey::<ml_dsa::MlDsa44>::from_seed(
                (&seed).into(),
            ))
        }
        KeyAlgorithm::MlDsa(MlDsaParameterSet::MlDsa65) => {
            SealKey::MlDsa65(ml_dsa::SigningKey::<ml_dsa::MlDsa65>::from_seed(
                (&seed).into(),
            ))
        }
        KeyAlgorithm::MlDsa(MlDsaParameterSet::MlDsa87) => {
            SealKey::MlDsa87(ml_dsa::SigningKey::<ml_dsa::MlDsa87>::from_seed(
                (&seed).into(),
            ))
        }
        KeyAlgorithm::Rsa => {
            use aws_lc_rs::encoding::AsDer;
            let pkcs8 = aws_lc_rs::rsa::KeyPair::generate(aws_lc_rs::rsa::KeySize::Rsa3072)
                .and_then(|key| key.as_der().map(|der| der.as_ref().to_vec()))
                .map_err(|e| SignError::Seal(format!("generate RSA seal key: {e}")))?;
            SealKey::from_pkcs8_der(&pkcs8, Some(seal_alg), &CryptoPolicy::compatibility())?
        }
    })
}

/// A fresh, random demo seal key in an algorithm `policy` allows: ECDSA
/// P-256 where it is permitted, otherwise ML-DSA-87 (the one parameter set
/// every profile that permits ML-DSA includes). Errors when the policy
/// permits neither, rather than sealing outside it.
fn demo_ephemeral_seal(policy: &CryptoPolicy) -> std::result::Result<SealKey, String> {
    let set = MlDsaParameterSet::MlDsa87;
    for (name, signature, key) in [
        (
            "ecdsa-p256",
            SignatureAlgorithm::Ecdsa(DigestAlgorithm::Sha256),
            KeyAlgorithm::Ec(Curve::P256),
        ),
        (
            set.name(),
            SignatureAlgorithm::MlDsa(set),
            KeyAlgorithm::MlDsa(set),
        ),
    ] {
        if policy.check_signing_kind(signature, key).is_ok() {
            return ephemeral_seal_key(name).map_err(seal_message);
        }
    }
    Err(format!(
        "cryptographic policy '{}' permits neither an ECDSA P-256 nor an ML-DSA-87 demo \
         seal — configure seal_key and seal_cert",
        policy.name
    ))
}

/// [`load_or_generate_seal_material_with_policy`] under the default
/// `compatibility` policy with no `seal_alg`.
pub fn load_or_generate_seal_material(
    seal_key: Option<&std::path::Path>,
    seal_cert: Option<&std::path::Path>,
    demo: bool,
) -> std::result::Result<(SealKey, Vec<u8>), String> {
    load_or_generate_seal_material_with_policy(
        seal_key,
        seal_cert,
        None,
        demo,
        &CryptoPolicy::compatibility(),
    )
}

/// Resolve seal material under the shared F07 policy — the single source of
/// truth for the seal-material decision, consumed by the configured loader
/// (`orchestrate::load_seal_materials`) and the one-shot `hoike sign` path.
/// (`hoike-core`'s config validation mirrors the structural rules; it cannot
/// depend on `hoike-sign`.)
///
/// - both `seal_key` and `seal_cert` → load the persistent pair (ECDSA
///   P-256, ML-DSA or RSA key, detected from the file; the certificate is
///   PEM/DER-normalized) and prove it with the real CMS preflight;
/// - exactly one → error: a half-configured seal pair is always an error;
/// - neither → error for production; explicit demo generates a distinct
///   ephemeral pair (warned, NOT FOR PRODUCTION) and proves it the same way.
///
/// `seal_alg` chooses the padding and digest of an RSA seal key and must fit
/// the key when given; it is meaningless without a configured key. `policy`
/// is the `[crypto]` policy: a seal key it forbids is refused here, before
/// anything is sealed — a `cnsa-2.0` signer cannot seal with P-256.
///
/// Errors are policy messages without caller context; callers prefix their
/// own scope (CA label, flag-name guidance).
pub fn load_or_generate_seal_material_with_policy(
    seal_key: Option<&std::path::Path>,
    seal_cert: Option<&std::path::Path>,
    seal_alg: Option<&str>,
    demo: bool,
    policy: &CryptoPolicy,
) -> std::result::Result<(SealKey, Vec<u8>), String> {
    let (seal_key, seal_cert_der) = match (seal_key, seal_cert) {
        (Some(key_path), Some(cert_path)) => {
            let key = load_seal_key(key_path, seal_alg, policy).map_err(seal_message)?;
            let cert =
                load_seal_certificate(cert_path).map_err(|e| format!("load seal cert: {e}"))?;
            (key, cert)
        }
        (Some(_), None) | (None, Some(_)) => {
            return Err("seal_key and seal_cert must be configured together — \
                 a half-configured seal pair is always an error"
                .into());
        }
        (None, None) => {
            if seal_alg.is_some() {
                return Err(
                    "seal_alg is set but no seal_key is configured — it selects \
                     the algorithm of a configured seal key"
                        .into(),
                );
            }
            if !demo {
                return Err("production signing requires a persistent seal_key and \
                     seal_cert pair — configure both, or use the demo signing \
                     key for testing"
                    .into());
            }
            warn!(
                "no seal material configured — generating a distinct ephemeral \
                 demo seal pair (NOT FOR PRODUCTION)"
            );
            let key = demo_ephemeral_seal(policy)?;
            let cert = generate_seal_cert_for_key(&key)
                .map_err(|e| format!("generate demo seal cert: {e}"))?;
            (key, cert)
        }
    };
    prove_seal_material(seal_key, seal_cert_der, policy)
}

/// The seal pair for a key on a PKCS#11 token.
///
/// `seal_cert` is read first: its public key selects the seal algorithm (with
/// `seal_alg`, which must fit it), and is offered to the token as the key's
/// public half for tokens that hold no public-key object. There is no
/// fallback of any kind: a token that cannot be used is an error. The pair is
/// then held to the same policy and CMS preflight as a file pair.
#[cfg(feature = "pkcs11")]
pub fn load_pkcs11_seal_material_with_policy(
    config: &crate::Pkcs11Config,
    seal_cert: &std::path::Path,
    seal_alg: Option<&str>,
    policy: &CryptoPolicy,
) -> std::result::Result<(SealKey, Vec<u8>), String> {
    use der::Decode as _;
    let cert_der = load_seal_certificate(seal_cert).map_err(|e| format!("load seal cert: {e}"))?;
    let certificate =
        x509_cert::Certificate::from_der(&cert_der).map_err(|e| format!("load seal cert: {e}"))?;
    let public = PublicKey::from_spki(&certificate.tbs_certificate.subject_public_key_info)
        .map_err(|e| format!("seal cert: {e}"))?;
    let algorithm = resolve_seal_algorithm(public.algorithm(), seal_alg).map_err(seal_message)?;
    let signer = crate::crypto::pkcs11_signer(config, algorithm.name, policy, &[public])
        .map_err(|e| e.to_string())?;
    prove_seal_material(SealKey::Provider(signer), cert_der, policy)
}

/// What every seal pair must pass, wherever its key is held.
fn prove_seal_material(
    seal_key: SealKey,
    seal_cert_der: Vec<u8>,
    policy: &CryptoPolicy,
) -> std::result::Result<(SealKey, Vec<u8>), String> {
    // The policy decision is made for every key however it was obtained;
    // provider keys were already checked when they were bound.
    let public = seal_key.public_key().map_err(seal_message)?;
    policy
        .check_signing(seal_key.signature_algorithm(), &public)
        .map_err(|e| format!("seal key: {e}"))?;
    // F08: prove the pair on every load — callers run this per signing pass
    // (background loop, on-demand signing, post-rotation reload), so the
    // verdict is never a startup-only cache. Failures propagate before any
    // bundle is produced or published.
    let now = crate::source::unix_now().map_err(|e| format!("clock: {e}"))?;
    validate_seal_materials(&seal_key, &seal_cert_der, now).map_err(|e| e.to_string())?;
    Ok((seal_key, seal_cert_der))
}

/// A seal error as its bare message, without the `SignError` variant prefix.
fn seal_message(e: SignError) -> String {
    match e {
        SignError::Seal(message) => message,
        other => other.to_string(),
    }
}

/// Generate a self-signed seal certificate for any `SealKey` — demo material
/// and tests. The certificate is signed with the key's own seal algorithm
/// and carries no extensions.
pub fn generate_seal_cert_for_key(seal_key: &SealKey) -> Result<Vec<u8>> {
    build_certificate(
        seal_key,
        "hoike-seal",
        &seal_key.public_key()?,
        "hoike-seal",
        None,
    )
}

/// What a certificate issued by [`issue_seal_cert`] is for.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SealCertRole {
    /// A CA usable as a `seal_trust_anchors` entry: BasicConstraints CA and
    /// keyCertSign, both critical.
    Ca,
    /// A seal signer: critical digitalSignature key usage.
    Signer,
}

/// Issue a certificate for `subject`, signed by `issuer` with its seal
/// algorithm — a throwaway PKI for tests and demonstrations (fresh two-year
/// validity, serial derived from the subject key). Real seal certificates
/// come from the deployment's CA.
///
/// The issuer and subject may hold keys of different types, which is how a
/// classical CA certifies an ML-DSA seal key during a migration.
pub fn issue_seal_cert(
    issuer: &SealKey,
    issuer_cn: &str,
    subject: &PublicKey,
    subject_cn: &str,
    role: SealCertRole,
) -> Result<Vec<u8>> {
    build_certificate(issuer, issuer_cn, subject, subject_cn, Some(role))
}

fn build_certificate(
    issuer: &SealKey,
    issuer_cn: &str,
    subject: &PublicKey,
    subject_cn: &str,
    role: Option<SealCertRole>,
) -> Result<Vec<u8>> {
    use der_v08::Encode as _;
    let alg_id_der = issuer
        .signature_identifier()?
        .to_der()
        .map_err(|e| SignError::Seal(format!("encode signature algorithm: {e}")))?;
    let spki_der = subject.to_spki_der()?;

    let mut tbs = Vec::new();
    tbs.extend_from_slice(&[0xA0, 0x03, 0x02, 0x01, 0x02]);
    match role {
        // The historic demo certificate: serial 1, no extensions.
        None => tbs.extend_from_slice(&[0x02, 0x01, 0x01]),
        Some(_) => {
            // A positive serial unique to the subject key and name, so two
            // certificates from one issuer never share issuer-and-serial.
            let mut hasher = Sha256::new();
            hasher.update(&spki_der);
            hasher.update(subject_cn.as_bytes());
            let mut serial = hasher.finalize()[..8].to_vec();
            serial[0] = (serial[0] & 0x7F) | 0x40;
            tbs.extend_from_slice(&tlv(0x02, &serial));
        }
    }
    tbs.extend_from_slice(&alg_id_der);
    tbs.extend_from_slice(&encode_cn(issuer_cn));
    tbs.extend_from_slice(&encode_validity()?);
    tbs.extend_from_slice(&encode_cn(subject_cn));
    tbs.extend_from_slice(&spki_der);
    if let Some(role) = role {
        // KeyUsage is a BIT STRING; bit 0 is digitalSignature, bit 5 is
        // keyCertSign.
        let key_usage: &[u8] = match role {
            SealCertRole::Ca => &[0x03, 0x02, 0x02, 0x04],
            SealCertRole::Signer => &[0x03, 0x02, 0x07, 0x80],
        };
        let critical = [0x01, 0x01, 0xFF];
        let mut extensions = Vec::new();
        if role == SealCertRole::Ca {
            let mut basic = vec![0x06, 0x03, 0x55, 0x1D, 0x13];
            basic.extend_from_slice(&critical);
            basic.extend_from_slice(&tlv(0x04, &wrap_seq(&critical)));
            extensions.extend_from_slice(&wrap_seq(&basic));
        }
        let mut usage = vec![0x06, 0x03, 0x55, 0x1D, 0x0F];
        usage.extend_from_slice(&critical);
        usage.extend_from_slice(&tlv(0x04, key_usage));
        extensions.extend_from_slice(&wrap_seq(&usage));
        tbs.extend_from_slice(&tlv(0xA3, &wrap_seq(&extensions)));
    }
    let tbs_seq = wrap_seq(&tbs);

    let sig_bytes = issuer.sign_attrs(&tbs_seq)?;

    let mut cert = Vec::new();
    cert.extend_from_slice(&tbs_seq);
    cert.extend_from_slice(&alg_id_der);
    cert.extend_from_slice(&encode_bitstring(&sig_bytes));

    Ok(wrap_seq(&cert))
}

fn encode_bitstring(data: &[u8]) -> Vec<u8> {
    let bs_len = data.len() + 1; // +1 for unused-bits byte
    let mut bs = vec![0x03];
    encode_der_length(&mut bs, bs_len);
    bs.push(0x00); // unused bits
    bs.extend_from_slice(data);
    bs
}

/// Append a DER definite-length encoding to `out`.
fn encode_der_length(out: &mut Vec<u8>, len: usize) {
    if len < 128 {
        out.push(len as u8);
    } else if len < 256 {
        out.push(0x81);
        out.push(len as u8);
    } else if len < 65536 {
        out.push(0x82);
        out.push((len >> 8) as u8);
        out.push((len & 0xFF) as u8);
    } else {
        out.push(0x83);
        out.push((len >> 16) as u8);
        out.push(((len >> 8) & 0xFF) as u8);
        out.push((len & 0xFF) as u8);
    }
}

fn encode_cn(cn: &str) -> Vec<u8> {
    let cn_oid = &[0x06, 0x03, 0x55, 0x04, 0x03];
    let cn_val = tlv(0x0C, cn.as_bytes());
    let mut attr = Vec::new();
    attr.extend_from_slice(cn_oid);
    attr.extend_from_slice(&cn_val);
    let attr_seq = wrap_seq(&attr);
    let rdn_set = tlv(0x31, &attr_seq);
    wrap_seq(&rdn_set)
}

/// Fresh validity window for generated (demo) certificates, anchored at the
/// generation time instead of a fixed historic range: backdated five minutes
/// for clock skew and expiring two years out, so generated material is always
/// freshly valid and never a fixed-window fixture.
fn encode_validity() -> Result<Vec<u8>> {
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_err(|e| SignError::Seal(format!("clock: {e}")))?;
    let not_before = now.as_secs().saturating_sub(300);
    let not_after = now.as_secs().saturating_add(2 * 365 * 86400);
    let mut v = Vec::new();
    // Tag 0x17 is UTCTime (YYMMDDHHMMSSZ), which der 0.7's `Time` CHOICE
    // accepts for years 1950–2049.
    v.extend_from_slice(&tlv(0x17, format_utc_time(not_before).as_bytes()));
    v.extend_from_slice(&tlv(0x17, format_utc_time(not_after).as_bytes()));
    Ok(wrap_seq(&v))
}

/// Format a unix timestamp as an RFC 5280 UTCTime `YYMMDDHHMMSSZ` literal
/// (valid for years 1950–2049, which covers generated demo material).
fn format_utc_time(unix_secs: u64) -> String {
    let days = unix_secs / 86400;
    let secs = unix_secs % 86400;
    // Howard Hinnant's civil-from-days conversion.
    let z = days as i64 + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146_096) / 365;
    let year = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = doy - (153 * mp + 2) / 5 + 1;
    let month = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = if month <= 2 { year + 1 } else { year };
    format!(
        "{:02}{:02}{:02}{:02}{:02}{:02}Z",
        year % 100,
        month,
        day,
        secs / 3600,
        (secs % 3600) / 60,
        secs % 60
    )
}

fn wrap_seq(content: &[u8]) -> Vec<u8> {
    tlv(0x30, content)
}

fn tlv(tag: u8, content: &[u8]) -> Vec<u8> {
    let mut out = vec![tag];
    encode_der_length(&mut out, content.len());
    out.extend_from_slice(content);
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn test_key() -> p256::ecdsa::SigningKey {
        let secret = [7u8; 32];
        p256::ecdsa::SigningKey::from_bytes((&secret).into()).unwrap()
    }

    #[test]
    fn generate_seal_cert_parseable() {
        let key = test_key();
        let cert_der = generate_seal_cert(&key).unwrap();
        let cert = Certificate::from_der(&cert_der).unwrap();
        assert_eq!(cert.tbs_certificate().serial_number().as_bytes(), &[0x01]);
    }

    /// F07: the shared seal-material policy decision. One implementation,
    /// unit-tested here, consumed by the configured loader and the one-shot
    /// CLI sign path.
    #[test]
    fn load_or_generate_seal_material_policy() {
        use p256::pkcs8::EncodePrivateKey;

        let dir = tempfile::tempdir().unwrap();
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs();
        let key = test_key();
        let cert_der = generate_seal_cert(&key).unwrap();
        let key_path = dir.path().join("seal.p8");
        std::fs::write(&key_path, key.to_pkcs8_der().unwrap().as_bytes()).unwrap();
        let cert_path = dir.path().join("seal.der");
        std::fs::write(&cert_path, &cert_der).unwrap();
        let missing = dir.path().join("missing");

        // A complete pair loads and passes the CMS preflight.
        let (loaded, cert) =
            load_or_generate_seal_material(Some(&key_path), Some(&cert_path), false).unwrap();
        assert_eq!(loaded.algorithm_name(), "ecdsa-p256");
        assert_eq!(cert, cert_der);

        // Exactly one input is always an error, in either direction, demo or
        // not.
        for demo in [false, true] {
            let err = load_or_generate_seal_material(Some(&key_path), None, demo)
                .expect_err("half pair (key only) must error");
            assert!(err.contains("half-configured"), "demo={demo}: {err}");
            let err = load_or_generate_seal_material(None, Some(&cert_path), demo)
                .expect_err("half pair (cert only) must error");
            assert!(err.contains("half-configured"), "demo={demo}: {err}");
        }

        // Neither input errors for production...
        let err = load_or_generate_seal_material(None, None, false)
            .expect_err("production without seal material must error");
        assert!(err.contains("persistent"), "{err}");

        // ...and generates distinct ephemeral material for explicit demo.
        let (demo_seal, demo_cert) = load_or_generate_seal_material(None, None, true).unwrap();
        let SealKey::EcdsaP256(demo_key) = &demo_seal else {
            panic!("demo seal material must be ECDSA P-256");
        };
        assert_ne!(
            demo_key.verifying_key(),
            crate::demo_ecdsa_p256_key().verifying_key(),
            "demo seal key must be distinct from the demo OCSP key"
        );
        let (second, _) = load_or_generate_seal_material(None, None, true).unwrap();
        let SealKey::EcdsaP256(second_key) = &second else {
            panic!("demo seal material must be ECDSA P-256");
        };
        assert_ne!(
            second_key.verifying_key(),
            demo_key.verifying_key(),
            "ephemeral demo seal keys must be freshly generated"
        );
        assert!(validate_seal_materials(&demo_seal, &demo_cert, now).is_ok());

        // Load failures propagate: unreadable key or certificate files.
        assert!(
            load_or_generate_seal_material(Some(&missing), Some(&cert_path), false).is_err(),
            "unreadable seal key must fail the load"
        );
        assert!(
            load_or_generate_seal_material(Some(&key_path), Some(&missing), false).is_err(),
            "unreadable seal certificate must fail the load"
        );
    }

    #[test]
    fn seal_round_trip() {
        let key = test_key();
        let seal_key = SealKey::EcdsaP256(key.clone());
        let cert_der = generate_seal_cert(&key).unwrap();
        let manifest = b"test manifest data for seal verification";

        let seal = create_cms_seal(manifest, &seal_key, &cert_der).unwrap();
        assert!(!seal.is_empty());

        let ci = ContentInfo::from_der(&seal).unwrap();
        assert_eq!(ci.content_type, ID_SIGNED_DATA);

        let sd = ci.content.decode_as::<SignedData>().unwrap();
        assert!(sd.certificates.is_some());
        assert_eq!(sd.signer_infos.0.len(), 1);
        assert!(sd.encap_content_info.econtent.is_none());
    }

    #[test]
    fn seal_has_message_digest_attr() {
        let key = test_key();
        let seal_key = SealKey::EcdsaP256(key.clone());
        let cert_der = generate_seal_cert(&key).unwrap();
        let manifest = b"manifest";

        let seal = create_cms_seal(manifest, &seal_key, &cert_der).unwrap();
        let ci = ContentInfo::from_der(&seal).unwrap();
        let sd = ci.content.decode_as::<SignedData>().unwrap();
        let si = &sd.signer_infos.0.as_slice()[0];

        let attrs = si.signed_attrs.as_ref().expect("signed_attrs required");
        assert!(
            attrs.iter().any(|a| a.oid == ID_MESSAGE_DIGEST),
            "must contain message-digest attribute"
        );
        assert!(
            attrs.iter().any(|a| a.oid == ID_CONTENT_TYPE),
            "must contain content-type attribute"
        );
    }

    #[test]
    fn ml_dsa_87_seal_cert_parseable() {
        let sk = ml_dsa::SigningKey::<ml_dsa::MlDsa87>::from_seed((&[42u8; 32]).into());
        let seal_key = SealKey::MlDsa87(sk);
        let cert_der = generate_seal_cert_for_key(&seal_key).unwrap();
        let cert = Certificate::from_der(&cert_der).unwrap();
        assert_eq!(cert.tbs_certificate().serial_number().as_bytes(), &[0x01]);
    }

    #[test]
    fn ml_dsa_87_seal_round_trip() {
        let sk = ml_dsa::SigningKey::<ml_dsa::MlDsa87>::from_seed((&[99u8; 32]).into());
        let seal_key = SealKey::MlDsa87(sk);
        let cert_der = generate_seal_cert_for_key(&seal_key).unwrap();
        let manifest = b"ML-DSA sealed manifest";

        let seal = create_cms_seal(manifest, &seal_key, &cert_der).unwrap();
        assert!(!seal.is_empty());

        let ci = ContentInfo::from_der(&seal).unwrap();
        let sd = ci.content.decode_as::<SignedData>().unwrap();
        let si = &sd.signer_infos.0.as_slice()[0];

        let sig_alg = si.signature_algorithm.oid.to_string();
        assert_eq!(sig_alg, MlDsaParameterSet::MlDsa87.oid());
        assert_eq!(
            si.digest_alg.oid.to_string(),
            DigestAlgorithm::Sha512.oid(),
            "ML-DSA seals carry a SHA-512 message digest (RFC 9882)"
        );
        assert!(
            si.signature.as_bytes().len() > 4000,
            "ML-DSA-87 sig should be ~4627 bytes"
        );
    }
}
