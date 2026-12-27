//! Helpers shared by the PKCS#11 token tests (SoftHSM2 and Kryoptic).
//!
//! Each test binary uses a different subset, hence the blanket allow.
#![allow(dead_code)]

use std::path::{Path, PathBuf};
use std::process::Command;

use der::{Decode, Encode};
use hoike_sign::crypto::encoding::signature_algorithm_identifier;
use hoike_sign::crypto::{
    CryptoError, CryptoPolicy, ProviderSigner, PublicKey, pkcs11_signer, signing_algorithm,
};
use hoike_sign::source::unix_now;
use hoike_sign::{
    CaIdentity, CertificateStatus, Epoch, PersistentSources, Pkcs11Config, RevocationSource,
    StatusChange, StatusSnapshot, verify_ocsp_response_signature_with_policy,
};

/// Whether the `openssl` binary implements ML-DSA (OpenSSL 3.5 or later).
pub fn openssl_has_ml_dsa() -> bool {
    Command::new("openssl")
        .args(["list", "-signature-algorithms"])
        .output()
        .map(|o| String::from_utf8_lossy(&o.stdout).contains("ML-DSA-65"))
        .unwrap_or(false)
}

pub fn tool_available(tool: &str, arg: &str) -> bool {
    Command::new(tool).arg(arg).output().is_ok()
}

pub fn run(tool: &str, dir: &Path, args: &[&str]) -> String {
    let out = Command::new(tool)
        .args(args)
        .current_dir(dir)
        .output()
        .unwrap_or_else(|e| panic!("run {tool}: {e}"));
    let text = format!(
        "{}{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(out.status.success(), "{tool} {args:?} failed:\n{text}");
    text
}

/// An initialised token: its module, label and user PIN, and the scratch
/// directory the test writes into.
pub struct Token {
    pub dir: tempfile::TempDir,
    pub module: String,
    pub label: String,
    pub pin: String,
}

impl Token {
    pub fn pkcs11_tool(&self, args: &[&str]) -> String {
        let mut full = vec!["--module", &self.module, "--login", "--pin", &self.pin];
        full.extend_from_slice(args);
        run("pkcs11-tool", self.dir.path(), &full)
    }

    pub fn keygen(&self, key_type: &str, label: &str, id: &str) {
        self.pkcs11_tool(&[
            "--keypairgen",
            "--key-type",
            key_type,
            "--label",
            label,
            "--id",
            id,
        ]);
    }

    pub fn config(&self, label: Option<&str>, id: Option<&[u8]>) -> Pkcs11Config {
        Pkcs11Config {
            module_path: self.module.clone(),
            slot_id: None,
            token_label: Some(self.label.clone()),
            pin: self.pin.clone(),
            key_label: label.map(str::to_owned),
            key_id: id.map(<[u8]>::to_vec),
            session_pool_size: 3,
        }
    }

    pub fn signer(&self, label: &str, sig_alg: &str) -> Result<ProviderSigner, CryptoError> {
        pkcs11_signer(
            &self.config(Some(label), None),
            sig_alg,
            &CryptoPolicy::compatibility(),
            &[],
        )
    }
}

/// `openssl dgst -verify` over a signature the token produced.
pub fn openssl_verifies(dir: &Path, sig_alg: &str, public: &PublicKey, msg: &[u8], sig: &[u8]) {
    let name = |ext: &str| format!("{sig_alg}.{ext}");
    std::fs::write(dir.join(name("pub.der")), public.to_spki_der().unwrap()).unwrap();
    std::fs::write(dir.join(name("msg")), msg).unwrap();
    std::fs::write(dir.join(name("sig")), sig).unwrap();
    let digest = match signing_algorithm(sig_alg).unwrap().signature.digest() {
        Some(hoike_sign::crypto::DigestAlgorithm::Sha384) => "-sha384",
        Some(hoike_sign::crypto::DigestAlgorithm::Sha512) => "-sha512",
        _ => "-sha256",
    };
    let (pub_file, sig_file, msg_file) = (name("pub.der"), name("sig"), name("msg"));
    if sig_alg.starts_with("ml-dsa") {
        // Pure ML-DSA signs the message itself: no digest option.
        let text = run(
            "openssl",
            dir,
            &[
                "pkeyutl", "-verify", "-pubin", "-keyform", "DER", "-inkey", &pub_file, "-rawin",
                "-in", &msg_file, "-sigfile", &sig_file,
            ],
        );
        assert!(
            text.contains("Signature Verified Successfully"),
            "{sig_alg}: {text}"
        );
        return;
    }
    let mut args = vec![
        "dgst",
        digest,
        "-keyform",
        "DER",
        "-verify",
        &pub_file,
        "-signature",
        &sig_file,
    ];
    if sig_alg.starts_with("rsa-pss") {
        args.extend([
            "-sigopt",
            "rsa_padding_mode:pss",
            "-sigopt",
            "rsa_pss_saltlen:digest",
            "-sigopt",
            "rsa_mgf1_md:",
        ]);
        // The MGF1 digest equals the message digest.
        let last = args.len() - 1;
        args[last] = match digest {
            "-sha384" => "rsa_mgf1_md:sha384",
            "-sha512" => "rsa_mgf1_md:sha512",
            _ => "rsa_mgf1_md:sha256",
        };
    }
    args.push(&msg_file);
    let text = run("openssl", dir, &args);
    assert!(text.contains("Verified OK"), "{sig_alg}: {text}");
}

pub struct MockSource;

impl RevocationSource for MockSource {
    fn snapshot(&self, _ca: &CaIdentity) -> hoike_sign::Result<StatusSnapshot> {
        let now = unix_now()?;
        Ok(StatusSnapshot {
            entries: [
                (vec![0x01], CertificateStatus::Good),
                (vec![0x02], CertificateStatus::Good),
            ]
            .into_iter()
            .collect(),
            this_update: now,
            next_update: Some(now + 86400),
            ..Default::default()
        })
    }
    fn changes_since(
        &self,
        _ca: &CaIdentity,
        _since: Epoch,
    ) -> hoike_sign::Result<Vec<StatusChange>> {
        Ok(vec![])
    }
    fn supports_streaming(&self) -> bool {
        false
    }
}

/// A certificate for the token key, self-signed *by the token*: an OpenSSL
/// certificate for a throwaway key with the subject key replaced and the
/// signature redone on the HSM.
pub fn token_certificate(dir: &Path, sig_alg: &str, signer: &ProviderSigner) -> (PathBuf, PathBuf) {
    let throwaway = format!("{sig_alg}.throwaway.pem");
    run(
        "openssl",
        dir,
        &[
            "req",
            "-x509",
            "-newkey",
            "ec",
            "-pkeyopt",
            "ec_paramgen_curve:P-256",
            "-nodes",
            "-keyout",
            "throwaway.key",
            "-subj",
            "/CN=hoike hsm responder",
            "-days",
            "2",
            "-addext",
            "keyUsage=critical,digitalSignature",
            "-outform",
            "DER",
            "-out",
            &throwaway,
        ],
    );
    let mut cert =
        x509_cert::Certificate::from_der(&std::fs::read(dir.join(&throwaway)).unwrap()).unwrap();
    let algorithm = signature_algorithm_identifier(signer.algorithm()).unwrap();
    cert.tbs_certificate.subject_public_key_info =
        spki::SubjectPublicKeyInfoOwned::from_der(&signer.public_key().to_spki_der().unwrap())
            .unwrap();
    cert.tbs_certificate.signature = algorithm.clone();
    cert.signature_algorithm = algorithm;
    let signature = signer
        .sign_message(&cert.tbs_certificate.to_der().unwrap())
        .unwrap();
    cert.signature = der::asn1::BitString::from_bytes(&signature).unwrap();
    let der_path = dir.join(format!("{sig_alg}.hsm.cert.der"));
    let pem_path = dir.join(format!("{sig_alg}.hsm.cert.pem"));
    std::fs::write(&der_path, cert.to_der().unwrap()).unwrap();
    run(
        "openssl",
        dir,
        &[
            "x509",
            "-inform",
            "DER",
            "-in",
            der_path.to_str().unwrap(),
            "-out",
            pem_path.to_str().unwrap(),
        ],
    );
    (pem_path, der_path)
}

pub fn fresh_seal_cert(key: &p256::ecdsa::SigningKey) -> Vec<u8> {
    use p256::ecdsa::signature::Signer;
    let mut cert =
        x509_cert::Certificate::from_der(&hoike_sign::generate_seal_cert(key).unwrap()).unwrap();
    let now = unix_now().unwrap();
    let time = |seconds: u64| {
        x509_cert::time::Time::UtcTime(
            der::asn1::UtcTime::from_unix_duration(std::time::Duration::from_secs(seconds))
                .unwrap(),
        )
    };
    cert.tbs_certificate.validity = x509_cert::time::Validity {
        not_before: time(now - 60),
        not_after: time(now + 86400),
    };
    let sig: p256::ecdsa::Signature = key.sign(&cert.tbs_certificate.to_der().unwrap());
    cert.signature = der::asn1::BitString::from_bytes(sig.to_der().as_bytes()).unwrap();
    cert.to_der().unwrap()
}

/// A seal certificate for a key on the token, under a name of its own so
/// that it outlives the next [`token_certificate`] for the same algorithm.
pub fn token_seal_certificate(token: &Token, sig_alg: &str, key_label: &str) -> PathBuf {
    let signer = token
        .signer(key_label, sig_alg)
        .unwrap_or_else(|e| panic!("seal key {key_label}: {e}"));
    let (_, der) = token_certificate(token.dir.path(), sig_alg, &signer);
    let path = token.dir.path().join(format!("{key_label}.seal.der"));
    std::fs::rename(der, &path).unwrap();
    path
}

/// A configured signer scope whose signing key and seal key are both on the
/// token: two `[ca.*]` key blocks, no private key on disk.
pub fn hsm_seal_scope(
    token: &Token,
    sig_alg: &str,
    key_label: &str,
    seal_key_label: &str,
    seal_cert: &Path,
) -> (hoike_core::Config, PersistentSources, PathBuf) {
    let seal_block = format!(
        r#"[ca.seal_signing_key]
type = "pkcs11"
module = "{module}"
token_label = "{token_label}"
pin = "{pin}"
key_label = "{seal_key_label}"
session_pool_size = 2
"#,
        module = token.module,
        token_label = token.label,
        pin = token.pin,
    );
    scope(
        token,
        &format!("{sig_alg}-{key_label}-{seal_key_label}"),
        sig_alg,
        key_label,
        None,
        seal_cert,
        "",
        &seal_block,
    )
}

/// A configured signer scope whose signing key is on the token and whose seal
/// key is a file.
pub fn hsm_scope(
    token: &Token,
    sig_alg: &str,
    key_label: &str,
    responder_cert: Option<&Path>,
) -> (hoike_core::Config, PersistentSources, PathBuf) {
    use p256::pkcs8::EncodePrivateKey;
    let dir = token.dir.path();
    let seal_key = p256::ecdsa::SigningKey::from_bytes((&[0x5e; 32]).into()).unwrap();
    let seal_key_path = dir.join("seal.p8");
    std::fs::write(&seal_key_path, seal_key.to_pkcs8_der().unwrap().as_bytes()).unwrap();
    let seal_cert_path = dir.join("seal.der");
    std::fs::write(&seal_cert_path, fresh_seal_cert(&seal_key)).unwrap();
    scope(
        token,
        &format!("{sig_alg}-{key_label}"),
        sig_alg,
        key_label,
        responder_cert,
        &seal_cert_path,
        &format!("seal_key = \"{}\"", seal_key_path.display()),
        "",
    )
}

/// `seal_field` goes into the `[[ca]]` table, `seal_block` after it.
#[allow(clippy::too_many_arguments)]
fn scope(
    token: &Token,
    name: &str,
    sig_alg: &str,
    key_label: &str,
    responder_cert: Option<&Path>,
    seal_cert: &Path,
    seal_field: &str,
    seal_block: &str,
) -> (hoike_core::Config, PersistentSources, PathBuf) {
    let dir = token.dir.path();
    let bundle_path = dir.join(format!("{name}.ahu"));
    let responder = responder_cert
        .map(|p| format!("responder_cert = \"{}\"\n", p.display()))
        .unwrap_or_default();
    let config_path = dir.join(format!("{name}.toml"));
    std::fs::write(
        &config_path,
        format!(
            r#"
[server]
[storage]
bundle_dir = "{dir}/bundles-{name}"
state_db = "{dir}/state-{name}"
seal_signer_pins = ["{seal_cert}"]
[[ca]]
label = "test"
issuer_name_der_b64 = "bmFtZQ=="
issuer_key_bytes_b64 = "a2V5"
bundle_file = "{bundle}"
sig_alg = "{alg}"
certid_compat = "sha256"
{seal_field}
seal_cert = "{seal_cert}"
{responder}
[ca.signing_key]
type = "pkcs11"
module = "{module}"
token_label = "{token_label}"
pin = "{pin}"
key_label = "{key_label}"
session_pool_size = 2
{seal_block}
"#,
            dir = dir.display(),
            alg = sig_alg,
            seal_cert = seal_cert.display(),
            bundle = bundle_path.display(),
            module = token.module,
            token_label = token.label,
            pin = token.pin,
        ),
    )
    .unwrap();
    let config = hoike_core::Config::from_file(&config_path).unwrap();
    let state_file = config.storage.state_db.join("state.json");
    if !state_file.exists() {
        hoike_core::StateStore::initialize(&state_file).unwrap();
    }
    let mut sources = PersistentSources::new();
    sources.insert("test".to_string(), Box::new(MockSource));
    (config, sources, bundle_path)
}

/// Sign a scope whose seal key is on the token and check the result as an
/// edge would: the bundle is admitted by the pinned loader.
pub fn assert_token_sealed_pass(
    config: &hoike_core::Config,
    sources: &PersistentSources,
    bundle_path: &Path,
) {
    let ca = &config.ca[0];
    hoike_sign::orchestrate::preflight_signer_material(ca, &config.crypto)
        .unwrap_or_else(|e| panic!("preflight: {e}"));
    let signed = hoike_sign::sign_and_write_scope(config, sources, ca)
        .unwrap_or_else(|e| panic!("sign: {e}"));
    assert_eq!(signed.entry_count, 2);
    let bundle = ahu::Bundle::from_file(bundle_path).unwrap();
    hoike_core::admission::authenticate_bundle(&bundle, &config.storage, unix_now().unwrap())
        .unwrap_or_else(|e| panic!("bundle admission: {e}"));
}

/// The message a scope's preflight fails with.
pub fn preflight_error(config: &hoike_core::Config) -> String {
    hoike_sign::orchestrate::preflight_signer_material(&config.ca[0], &config.crypto)
        .expect_err("preflight must fail")
}

/// Live nonce signing with the scope's configured key: the response carries
/// the nonce and the configured algorithm, and verifies in Hoike and OpenSSL.
pub fn assert_live_nonce_signing(
    dir: &Path,
    ca: &hoike_core::config::CaConfig,
    cert_pem: &Path,
    policy: &CryptoPolicy,
) {
    use hoike_sign::live::{
        LiveCertStatus, LiveEcdsaSignature, load_live_material_with_policy, sign_live_response,
    };
    let sig_alg = ca.sig_alg.as_str();
    let mut material = load_live_material_with_policy(ca, policy)
        .unwrap_or_else(|e| panic!("{sig_alg}: live material: {e}"));
    let cert_id = x509_ocsp::CertId {
        hash_algorithm: spki::AlgorithmIdentifierOwned {
            oid: der::asn1::ObjectIdentifier::new_unwrap("2.16.840.1.101.3.4.2.1"),
            parameters: None,
        },
        issuer_name_hash: der::asn1::OctetString::new(vec![0xAA; 32]).unwrap(),
        issuer_key_hash: der::asn1::OctetString::new(vec![0xBB; 32]).unwrap(),
        serial_number: x509_cert::serial_number::SerialNumber::new(&[7u8]).unwrap(),
    };
    let nonce = [0x5a_u8; 32];
    let response = sign_live_response::<_, LiveEcdsaSignature>(
        &cert_id.to_der().unwrap(),
        LiveCertStatus::Good,
        &nonce,
        &material.responder_key_bytes,
        &mut material.key,
        unix_now().unwrap(),
        3600,
        material.responder_cert_der.as_deref(),
    )
    .unwrap_or_else(|e| panic!("{sig_alg}: live signing: {e}"));
    assert_eq!(
        verify_ocsp_response_signature_with_policy(&response, policy)
            .unwrap_or_else(|e| panic!("{sig_alg}: live response: {e}")),
        Some(signing_algorithm(sig_alg).unwrap().signature)
    );
    let parsed = x509_ocsp::OcspResponse::from_der(&response).unwrap();
    let basic =
        x509_ocsp::BasicOcspResponse::from_der(parsed.response_bytes.unwrap().response.as_bytes())
            .unwrap();
    assert_eq!(basic.nonce().unwrap().0.as_bytes(), &nonce);
    if !sig_alg.starts_with("ml-dsa") || openssl_has_ml_dsa() {
        let file = format!("{sig_alg}-live.ocsp.der");
        std::fs::write(dir.join(&file), &response).unwrap();
        let out = Command::new("openssl")
            .args([
                "ocsp",
                "-respin",
                &file,
                "-VAfile",
                cert_pem.to_str().unwrap(),
            ])
            .current_dir(dir)
            .output()
            .unwrap();
        let text = format!(
            "{}{}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );
        assert!(
            text.contains("Response verify OK"),
            "{sig_alg} live: {text}"
        );
    }
}

pub fn responses(bundle_path: &Path) -> Vec<Vec<u8>> {
    let bundle = ahu::Bundle::from_file(bundle_path).unwrap();
    bundle
        .index
        .iter()
        .filter_map(|record| bundle.entry_bytes(record).map(<[u8]>::to_vec))
        .collect()
}
