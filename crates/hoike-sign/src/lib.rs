pub mod crl;
pub mod crl_fetch;
pub mod crl_ldap;
pub mod crypto;
#[cfg(feature = "dogtag-sync")]
pub mod dogtag_sync;
pub mod ecdsa_bridge;
pub mod error;
pub mod generate;
pub mod keyfile;
pub mod live;
pub mod mirror;
pub mod ml_dsa_bridge;
pub mod orchestrate;
#[cfg(feature = "pkcs11")]
pub mod pkcs11;
pub mod rotation;
pub mod seal;
pub mod source;
pub mod verify;

pub use crl::CrlSource;
#[cfg(feature = "dogtag-sync")]
pub use dogtag_sync::{DogtagSyncConfig, DogtagSyncSource, FeedKind};
pub use ecdsa_bridge::{ECDSA_WITH_SHA256_OID, EcdsaP256Signer, EcdsaSignatureBytes};
pub use error::{Result, SignError};
pub use generate::datetime_to_epoch;
pub use generate::{
    CertIdCompat, GenerationConfig, GenerationTimings, produce_bundle, produce_bundle_timed,
    produce_dual_bundle,
};
pub use keyfile::{demo_ecdsa_p256_key, load_ecdsa_p256_key, load_ml_dsa_key};
pub use live::{LiveCertStatus, extract_status_from_response, sign_live_response, status_for_cert};
pub use ml_dsa_bridge::{
    ML_DSA_44_OID, ML_DSA_65_OID, ML_DSA_87_OID, MlDsaSignatureBytes, MlDsaSigner,
    MlDsaSignerVariant, load_ml_dsa_signer_from_pkcs8_der, ml_dsa_44_signer, ml_dsa_65_signer,
    ml_dsa_87_signer, ml_dsa_signature_size,
};
pub use orchestrate::{
    COMBINED_PRODUCER_ID, PassOutcome, PersistentSources, PublishGate, SignedDelta, SignedScope,
    create_persistent_sources, decode_issuer_key, revoked_in_generation, revoked_serials_for_scope,
    revoked_serials_held, sign_and_write_all, sign_and_write_each, sign_and_write_scope,
    sign_and_write_scope_delta, sign_ca_scope, sign_ca_scope_delta, write_bundle,
};
#[cfg(feature = "pkcs11")]
pub use pkcs11::{
    Pkcs11Config, Pkcs11EcdsaSignature, Pkcs11MlDsaSignature, Pkcs11MlDsaSigner,
    Pkcs11MlDsaSignerBridge, Pkcs11Signer, Pkcs11SignerBridge,
};
pub use rotation::{
    CertInfo, RotationStatus, check_and_log_rotation, check_rotation_needed, format_cert_info,
    run_rotation_command,
};
#[cfg(feature = "pkcs11")]
pub use seal::load_pkcs11_seal_material_with_policy;
pub use seal::{
    DEFAULT_RSA_SEAL_ALGORITHM, SealCertRole, SealKey, create_cms_seal, demo_ephemeral_seal_key,
    ensure_distinct_ecdsa_seal_key, ensure_distinct_from_seal_key, ephemeral_seal_key,
    generate_seal_cert, generate_seal_cert_for_key, issue_seal_cert,
    load_or_generate_seal_material, load_or_generate_seal_material_with_policy,
    load_seal_certificate, load_seal_key, seal_algorithm_names, seal_key_from_handle,
    validate_seal_materials,
};
pub use source::{
    CaIdentity, CertificateStatus, CompletenessProof, Epoch, RevocationSource, StatusChange,
    StatusSnapshot,
};
pub use verify::{verify_ocsp_response_signature, verify_ocsp_response_signature_with_policy};
