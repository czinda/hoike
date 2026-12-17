//! CMS seal verification for ahu bundles.
//!
//! Verifies the detached CMS SignedData seal over the manifest bytes.
//! This confirms the bundle was produced by a specific signer and has
//! not been tampered with.
//!
//! Seal signers may hold an ECDSA P-256, ML-DSA-44/65/87 or RSA key
//! (RSASSA-PKCS1-v1_5 or RSASSA-PSS, SHA-256/384/512, 2048–8192 bit). The
//! message digest is bound to the signature algorithm: a seal whose
//! `digestAlgorithm` is not the one its signature algorithm calls for is
//! rejected rather than interpreted.

#[cfg(feature = "seal-verify")]
mod verify_impl {
    use cms::content_info::ContentInfo;
    use cms::signed_data::SignedData;
    use der::asn1::ObjectIdentifier;
    use der::{Decode, Encode};
    use sha2::{Digest, Sha256, Sha384, Sha512};
    use spki::AlgorithmIdentifierOwned;

    use crate::error::{AhuError, Result};

    const ID_SIGNED_DATA: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.840.113549.1.7.2");
    const ID_MESSAGE_DIGEST: ObjectIdentifier =
        ObjectIdentifier::new_unwrap("1.2.840.113549.1.9.4");

    /// Result of seal verification.
    #[derive(Debug)]
    pub struct SealVerification {
        pub signature_valid: bool,
        pub digest_matches: bool,
        pub signer_subject: String,
        pub signer_sha256: String,
        /// The seal's signature algorithm, named as the signer configuration
        /// names it: `ecdsa-p256`, `ml-dsa-44|65|87`,
        /// `rsa-pkcs1-sha256|384|512` or `rsa-pss-sha256|384|512`.
        pub signature_algorithm: String,
        /// The digest of the manifest carried in `message-digest`:
        /// `sha256`, `sha384` or `sha512`.
        pub digest_algorithm: String,
        /// The signer certificate's key: `ec-p256`, `ml-dsa-65`, `rsa-3072`…
        pub signer_key: String,
    }

    /// Message digests a seal may carry.
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    enum SealDigest {
        Sha256,
        Sha384,
        Sha512,
    }

    impl SealDigest {
        const ALL: [SealDigest; 3] = [Self::Sha256, Self::Sha384, Self::Sha512];

        const fn oid(self) -> ObjectIdentifier {
            ObjectIdentifier::new_unwrap(match self {
                Self::Sha256 => "2.16.840.1.101.3.4.2.1",
                Self::Sha384 => "2.16.840.1.101.3.4.2.2",
                Self::Sha512 => "2.16.840.1.101.3.4.2.3",
            })
        }

        const fn name(self) -> &'static str {
            match self {
                Self::Sha256 => "sha256",
                Self::Sha384 => "sha384",
                Self::Sha512 => "sha512",
            }
        }

        const fn output_len(self) -> u32 {
            match self {
                Self::Sha256 => 32,
                Self::Sha384 => 48,
                Self::Sha512 => 64,
            }
        }

        fn from_oid(oid: ObjectIdentifier) -> Option<Self> {
            Self::ALL.into_iter().find(|d| d.oid() == oid)
        }

        fn hash(self, data: &[u8]) -> Vec<u8> {
            match self {
                Self::Sha256 => Sha256::digest(data).to_vec(),
                Self::Sha384 => Sha384::digest(data).to_vec(),
                Self::Sha512 => Sha512::digest(data).to_vec(),
            }
        }
    }

    /// FIPS 204 parameter sets.
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    enum MlDsaSet {
        MlDsa44,
        MlDsa65,
        MlDsa87,
    }

    impl MlDsaSet {
        const ALL: [MlDsaSet; 3] = [Self::MlDsa44, Self::MlDsa65, Self::MlDsa87];

        /// One OID names both the key type and the signature algorithm.
        const fn oid(self) -> ObjectIdentifier {
            ObjectIdentifier::new_unwrap(match self {
                Self::MlDsa44 => "2.16.840.1.101.3.4.3.17",
                Self::MlDsa65 => "2.16.840.1.101.3.4.3.18",
                Self::MlDsa87 => "2.16.840.1.101.3.4.3.19",
            })
        }

        const fn name(self) -> &'static str {
            match self {
                Self::MlDsa44 => "ml-dsa-44",
                Self::MlDsa65 => "ml-dsa-65",
                Self::MlDsa87 => "ml-dsa-87",
            }
        }
    }

    /// A signature algorithm this reader verifies.
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    enum SealSignature {
        /// ecdsa-with-SHA256; the key must be on P-256.
        EcdsaP256,
        /// Pure ML-DSA over the whole message.
        MlDsa(MlDsaSet),
        /// RSASSA-PKCS1-v1_5.
        RsaPkcs1(SealDigest),
        /// RSASSA-PSS with MGF1 over the same digest and a salt as long as
        /// the digest — the only PSS shape accepted.
        RsaPss(SealDigest),
    }

    const ID_ECDSA_SHA256_V: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.840.10045.4.3.2");
    const ID_EC_PUBLIC_KEY: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.840.10045.2.1");
    const ID_P256: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.840.10045.3.1.7");
    const ID_RSA_ENCRYPTION: ObjectIdentifier =
        ObjectIdentifier::new_unwrap("1.2.840.113549.1.1.1");
    const ID_SHA256_WITH_RSA: ObjectIdentifier =
        ObjectIdentifier::new_unwrap("1.2.840.113549.1.1.11");
    const ID_SHA384_WITH_RSA: ObjectIdentifier =
        ObjectIdentifier::new_unwrap("1.2.840.113549.1.1.12");
    const ID_SHA512_WITH_RSA: ObjectIdentifier =
        ObjectIdentifier::new_unwrap("1.2.840.113549.1.1.13");
    const ID_RSASSA_PSS: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.840.113549.1.1.10");
    const ID_MGF1: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.840.113549.1.1.8");

    /// Smallest and largest RSA modulus a seal signer or its issuing CA may
    /// use. The floor is the weakest size still approved for signatures; the
    /// ceiling bounds the work an unauthenticated seal can make a reader do.
    const RSA_MIN_BITS: usize = 2048;
    const RSA_MAX_BITS: usize = 8192;
    /// FIPS 186-5 §A.1.1: the public exponent is odd and at least 2^16 + 1.
    const RSA_MIN_PUBLIC_EXPONENT: u64 = 65_537;

    /// RSASSA-PSS-params (RFC 4055 §3.1). The DEFAULT-valued fields are
    /// OPTIONAL here so "absent" (the SHA-1 defaults, never accepted) can be
    /// told from "present".
    #[derive(der::Sequence)]
    struct RsaPssParams {
        #[asn1(context_specific = "0", tag_mode = "EXPLICIT", optional = "true")]
        hash: Option<AlgorithmIdentifierOwned>,
        #[asn1(context_specific = "1", tag_mode = "EXPLICIT", optional = "true")]
        mask_gen: Option<AlgorithmIdentifierOwned>,
        #[asn1(context_specific = "2", tag_mode = "EXPLICIT", optional = "true")]
        salt_length: Option<u32>,
        #[asn1(context_specific = "3", tag_mode = "EXPLICIT", optional = "true")]
        trailer_field: Option<u32>,
    }

    /// RSAPublicKey ::= SEQUENCE { modulus INTEGER, publicExponent INTEGER }
    #[derive(der::Sequence)]
    struct RsaPublicKeyDer<'a> {
        modulus: der::asn1::UintRef<'a>,
        public_exponent: der::asn1::UintRef<'a>,
    }

    fn null_or_absent(parameters: &Option<der::Any>) -> bool {
        use der::Tagged;
        match parameters {
            None => true,
            Some(any) => any.tag() == der::Tag::Null && any.value().is_empty(),
        }
    }

    /// A SHA-2 digest `AlgorithmIdentifier` with NULL or absent parameters
    /// (RFC 4055 §2.1 requires accepting both).
    fn strict_digest(id: &AlgorithmIdentifierOwned, what: &str) -> Result<SealDigest> {
        let digest = SealDigest::from_oid(id.oid).ok_or_else(|| {
            AhuError::SealInvalid(format!(
                "{what} {} is not SHA-256, SHA-384 or SHA-512",
                id.oid
            ))
        })?;
        if !null_or_absent(&id.parameters) {
            return Err(AhuError::SealInvalid(format!(
                "{what} parameters must be NULL or absent"
            )));
        }
        Ok(digest)
    }

    fn parse_pss_parameters(parameters: &Option<der::Any>) -> Result<SealDigest> {
        let bad = |why: &str| AhuError::SealInvalid(format!("RSASSA-PSS parameters: {why}"));
        let params: RsaPssParams = parameters
            .as_ref()
            .ok_or_else(|| bad("required"))?
            .decode_as()
            .map_err(|e: der::Error| bad(&e.to_string()))?;
        // An absent hash or mask generation function means SHA-1.
        let hash = params
            .hash
            .ok_or_else(|| bad("hashAlgorithm absent (the SHA-1 default) is rejected"))?;
        let digest = strict_digest(&hash, "RSASSA-PSS hashAlgorithm")?;
        let mgf = params
            .mask_gen
            .ok_or_else(|| bad("maskGenAlgorithm absent (the SHA-1 default) is rejected"))?;
        if mgf.oid != ID_MGF1 {
            return Err(bad("the mask generation function must be MGF1"));
        }
        let mgf_hash: AlgorithmIdentifierOwned = mgf
            .parameters
            .as_ref()
            .ok_or_else(|| bad("MGF1 parameters are required"))?
            .decode_as()
            .map_err(|e: der::Error| bad(&e.to_string()))?;
        if strict_digest(&mgf_hash, "MGF1 digest")? != digest {
            return Err(bad("the MGF1 digest differs from the message digest"));
        }
        // saltLength DEFAULT 20 — an absent field never equals a SHA-2 length.
        if params.salt_length != Some(digest.output_len()) {
            return Err(bad("saltLength must equal the digest length"));
        }
        if !matches!(params.trailer_field, None | Some(1)) {
            return Err(bad("trailerField must be 1"));
        }
        Ok(digest)
    }

    impl SealSignature {
        /// Interpret a `signatureAlgorithm` as it appears in a certificate
        /// or a `SignerInfo`. Unknown algorithms are an error, never a guess.
        fn parse(id: &AlgorithmIdentifierOwned) -> Result<Self> {
            let oid = id.oid;
            if oid == ID_ECDSA_SHA256_V {
                return Ok(Self::EcdsaP256);
            }
            if let Some(set) = MlDsaSet::ALL.into_iter().find(|s| s.oid() == oid) {
                return Ok(Self::MlDsa(set));
            }
            let pkcs1 = [
                (ID_SHA256_WITH_RSA, SealDigest::Sha256),
                (ID_SHA384_WITH_RSA, SealDigest::Sha384),
                (ID_SHA512_WITH_RSA, SealDigest::Sha512),
            ];
            if let Some((_, digest)) = pkcs1.into_iter().find(|(o, _)| *o == oid) {
                if !null_or_absent(&id.parameters) {
                    return Err(AhuError::SealInvalid(
                        "RSA PKCS#1 v1.5 signature parameters must be NULL or absent".into(),
                    ));
                }
                return Ok(Self::RsaPkcs1(digest));
            }
            if oid == ID_RSASSA_PSS {
                return Ok(Self::RsaPss(parse_pss_parameters(&id.parameters)?));
            }
            Err(AhuError::SealInvalid(format!(
                "unsupported/mismatched signature algorithm {oid}"
            )))
        }

        /// As [`parse`](Self::parse), for a CMS `SignerInfo`, where RFC 5754
        /// §3.2 also allows the bare `rsaEncryption` identifier for PKCS#1
        /// v1.5 — the digest is then the `SignerInfo`'s own.
        fn parse_signer_info(id: &AlgorithmIdentifierOwned, digest: SealDigest) -> Result<Self> {
            if id.oid == ID_RSA_ENCRYPTION {
                if !null_or_absent(&id.parameters) {
                    return Err(AhuError::SealInvalid(
                        "rsaEncryption signature parameters must be NULL or absent".into(),
                    ));
                }
                return Ok(Self::RsaPkcs1(digest));
            }
            Self::parse(id)
        }

        /// Whether a `SignerInfo` signed with this algorithm may carry
        /// `digest` as its message digest.
        ///
        /// ECDSA and RSA hash the signed attributes with the digest their
        /// algorithm names, and RFC 5652 §5.4 uses that same digest for the
        /// content. ML-DSA signs the attributes whole; SHA-512 is the digest
        /// RFC 9882 requires every implementation to support and the one the
        /// reference writer emits, and SHA-256 is what the first 0.1 writers
        /// emitted.
        fn accepts_content_digest(self, digest: SealDigest) -> bool {
            match self {
                Self::EcdsaP256 => digest == SealDigest::Sha256,
                Self::RsaPkcs1(d) | Self::RsaPss(d) => digest == d,
                Self::MlDsa(_) => matches!(digest, SealDigest::Sha256 | SealDigest::Sha512),
            }
        }

        fn name(self) -> String {
            match self {
                Self::EcdsaP256 => "ecdsa-p256".into(),
                Self::MlDsa(set) => set.name().into(),
                Self::RsaPkcs1(d) => format!("rsa-pkcs1-{}", d.name()),
                Self::RsaPss(d) => format!("rsa-pss-{}", d.name()),
            }
        }
    }

    /// Verify a CMS seal against the manifest bytes.
    ///
    /// Checks:
    /// 1. Parses as valid CMS SignedData with exactly one signer
    /// 2. The message-digest signed attribute matches the digest of
    ///    `manifest_bytes` under the signer's digest algorithm, and that
    ///    algorithm is the one the signature algorithm calls for
    /// 3. The signature over the signed attributes verifies under the signer
    ///    certificate's key (ECDSA P-256, ML-DSA or RSA)
    ///
    /// This authenticates nothing by itself: the signer certificate comes
    /// from the seal. Use [`verify_seal_with_pins`] or
    /// [`verify_seal_with_anchors`] to decide whether the signer is trusted.
    pub fn verify_seal(manifest_bytes: &[u8], seal_bytes: &[u8]) -> Result<SealVerification> {
        if seal_bytes.is_empty() {
            return Err(AhuError::SealInvalid("seal section is empty".into()));
        }

        // Parse ContentInfo
        let content_info = ContentInfo::from_der(seal_bytes)
            .map_err(|e| AhuError::SealInvalid(format!("parse ContentInfo: {e}")))?;

        if content_info.content_type != ID_SIGNED_DATA {
            return Err(AhuError::SealInvalid(format!(
                "unexpected content type: {}",
                content_info.content_type
            )));
        }

        // Parse SignedData
        let signed_data = content_info
            .content
            .decode_as::<SignedData>()
            .map_err(|e| AhuError::SealInvalid(format!("parse SignedData: {e}")))?;

        // Must have exactly one signer
        let signer_infos = &signed_data.signer_infos.0;
        if signer_infos.len() != 1 {
            return Err(AhuError::SealInvalid(
                "exactly one signer is required".into(),
            ));
        }
        let signer_info = &signer_infos.as_slice()[0];
        let digest = SealDigest::from_oid(signer_info.digest_alg.oid).ok_or_else(|| {
            AhuError::SealInvalid(format!(
                "unsupported seal digest algorithm {} (SHA-256, SHA-384 and SHA-512 are supported)",
                signer_info.digest_alg.oid
            ))
        })?;
        if signed_data.digest_algorithms.len() != 1
            || signed_data.digest_algorithms.as_slice()[0].oid != digest.oid()
        {
            return Err(AhuError::SealInvalid(
                "digestAlgorithms must hold exactly the signer's digest algorithm".into(),
            ));
        }
        // Bind the content digest to the signature algorithm before any
        // public-key operation: no algorithm is ever paired with a digest
        // other than its own.
        let algorithm = SealSignature::parse_signer_info(&signer_info.signature_algorithm, digest)?;
        if !algorithm.accepts_content_digest(digest) {
            return Err(AhuError::SealInvalid(format!(
                "seal digest {} does not match signature algorithm {}",
                digest.name(),
                algorithm.name()
            )));
        }
        let data_oid = der::asn1::ObjectIdentifier::new_unwrap("1.2.840.113549.1.7.1");
        if signed_data.encap_content_info.econtent_type != data_oid
            || signed_data.encap_content_info.econtent.is_some()
        {
            return Err(AhuError::SealInvalid(
                "expected detached CMS data content".into(),
            ));
        }
        let content_oid = der::asn1::ObjectIdentifier::new_unwrap("1.2.840.113549.1.9.3");
        let attrs = signer_info
            .signed_attrs
            .as_ref()
            .ok_or_else(|| AhuError::SealInvalid("missing signed attributes".into()))?;
        let content_attrs: Vec<_> = attrs.iter().filter(|a| a.oid == content_oid).collect();
        if content_attrs.len() != 1
            || content_attrs[0].values.len() != 1
            || content_attrs[0].values.as_slice()[0]
                .decode_as::<der::asn1::ObjectIdentifier>()
                .ok()
                != Some(data_oid)
        {
            return Err(AhuError::SealInvalid(
                "invalid content-type attribute".into(),
            ));
        }

        // Verify message-digest attribute matches the manifest digest
        let manifest_digest = digest.hash(manifest_bytes);
        let digest_matches = verify_message_digest(signer_info, &manifest_digest)?;

        if !digest_matches {
            return Err(AhuError::SealInvalid(
                "message-digest attribute does not match manifest hash".into(),
            ));
        }

        // Extract signer certificate
        let cert = extract_signer_cert(&signed_data)?;

        let signer_subject = format!("{}", cert.tbs_certificate().subject());

        // Verify signature over signed attributes
        let signature_valid = verify_signature(signer_info, algorithm, cert)?;
        if !signature_valid {
            return Err(AhuError::SealInvalid("invalid CMS signature".into()));
        }
        let signer_sha256 = hex::encode(Sha256::digest(
            cert.to_der()
                .map_err(|e| AhuError::SealInvalid(e.to_string()))?,
        ));

        Ok(SealVerification {
            signature_valid,
            digest_matches,
            signer_subject,
            signer_sha256,
            signature_algorithm: algorithm.name(),
            digest_algorithm: digest.name().into(),
            signer_key: describe_key(cert)?,
        })
    }

    fn verify_message_digest(
        signer_info: &cms::signed_data::SignerInfo,
        expected_digest: &[u8],
    ) -> Result<bool> {
        let attrs = signer_info
            .signed_attrs
            .as_ref()
            .ok_or_else(|| AhuError::SealInvalid("no signed attributes".into()))?;

        let matches: Vec<_> = attrs
            .iter()
            .filter(|a| a.oid == ID_MESSAGE_DIGEST)
            .collect();
        if matches.len() != 1 || matches[0].values.len() != 1 {
            return Err(AhuError::SealInvalid(
                "exactly one message-digest value required".into(),
            ));
        }
        let octet = matches[0].values.as_slice()[0]
            .decode_as::<der::asn1::OctetString>()
            .map_err(|e| AhuError::SealInvalid(format!("invalid digest attribute: {e}")))?;
        Ok(octet.as_bytes() == expected_digest)
    }

    fn extract_signer_cert(
        signed_data: &SignedData,
    ) -> Result<&x509_cert::certificate::Certificate> {
        use cms::signed_data::SignerIdentifier;
        use x509_cert::ext::pkix::SubjectKeyIdentifier;
        let signer = signed_data
            .signer_infos
            .0
            .as_slice()
            .first()
            .ok_or_else(|| AhuError::SealInvalid("missing signer".into()))?;
        let certs = signed_data
            .certificates
            .as_ref()
            .ok_or_else(|| AhuError::SealInvalid("missing certificates".into()))?;
        let mut found = None;
        for choice in certs.0.iter() {
            if let cms::cert::CertificateChoices::Certificate(cert) = choice {
                let tbs = cert.tbs_certificate();
                let matches = match &signer.sid {
                    SignerIdentifier::IssuerAndSerialNumber(id) => {
                        &id.issuer == tbs.issuer() && &id.serial_number == tbs.serial_number()
                    }
                    SignerIdentifier::SubjectKeyIdentifier(id) => tbs
                        .get_extension::<SubjectKeyIdentifier>()
                        .ok()
                        .flatten()
                        .is_some_and(|(_, ski)| &ski == id),
                };
                if matches {
                    if found.is_some() {
                        return Err(AhuError::SealInvalid("ambiguous signer certificate".into()));
                    }
                    found = Some(cert);
                }
            }
        }
        found.ok_or_else(|| {
            AhuError::SealInvalid("signer identifier has no matching certificate".into())
        })
    }

    /// Authenticate a seal with a deliberately bounded certificate profile:
    /// an ECDSA P-256, ML-DSA or RSA signer directly issued by a configured CA
    /// anchor (whose own key may be any of those, independently of the
    /// signer's), or the configured CA itself. Intermediate paths and
    /// extensions whose semantics are not implemented fail closed. This is
    /// not general PKIX.
    pub fn verify_seal_with_anchors(
        manifest: &[u8],
        seal: &[u8],
        anchors_der: &[Vec<u8>],
        now: u64,
    ) -> Result<SealVerification> {
        use x509_cert::certificate::Certificate;
        let verification = verify_seal(manifest, seal)?;
        let ci = ContentInfo::from_der(seal).map_err(|e| AhuError::SealInvalid(e.to_string()))?;
        let sd = ci
            .content
            .decode_as::<SignedData>()
            .map_err(|e| AhuError::SealInvalid(e.to_string()))?;
        let signer = extract_signer_cert(&sd)?;
        validate_cert_profile(signer, now, false)?;
        if anchors_der.is_empty() {
            return Err(AhuError::SealInvalid("no trust anchors".into()));
        }
        let anchors = anchors_der
            .iter()
            .map(|bytes| {
                Certificate::from_der(bytes)
                    .map_err(|e| AhuError::SealInvalid(format!("invalid trust anchor: {e}")))
            })
            .collect::<Result<Vec<_>>>()?;
        for anchor in &anchors {
            validate_cert_profile(anchor, now, true)?;
        }
        for anchor in &anchors {
            if signer == anchor {
                return Ok(verification);
            }
            if signer.tbs_certificate().issuer() != anchor.tbs_certificate().subject() {
                continue;
            }
            if signer.signature_algorithm() != signer.tbs_certificate().signature() {
                return Err(AhuError::SealInvalid(
                    "certificate signature algorithms disagree".into(),
                ));
            }
            let bytes = signer
                .tbs_certificate()
                .to_der()
                .map_err(|e| AhuError::SealInvalid(e.to_string()))?;
            let sig = signer.signature().as_bytes().ok_or_else(|| {
                AhuError::SealInvalid("invalid certificate signature bits".into())
            })?;
            let algorithm = SealSignature::parse(signer.signature_algorithm())?;
            if verify_bytes(&bytes, sig, algorithm, anchor)? {
                return Ok(verification);
            }
        }
        Err(AhuError::SealInvalid("signer is not directly issued by a configured CA trust anchor (intermediate paths unsupported)".into()))
    }

    /// Authenticate an explicitly pinned end-entity signing certificate.
    /// Pins are exact DER certificate matches, not CA trust anchors.
    pub fn verify_seal_with_pins(
        manifest: &[u8],
        seal: &[u8],
        pins_der: &[Vec<u8>],
        now: u64,
    ) -> Result<SealVerification> {
        let verification = verify_seal(manifest, seal)?;
        let ci = ContentInfo::from_der(seal).map_err(|e| AhuError::SealInvalid(e.to_string()))?;
        let sd = ci
            .content
            .decode_as::<SignedData>()
            .map_err(|e| AhuError::SealInvalid(e.to_string()))?;
        let signer = extract_signer_cert(&sd)?;
        validate_cert_profile(signer, now, false)?;
        let signer_der = signer
            .to_der()
            .map_err(|e| AhuError::SealInvalid(e.to_string()))?;
        // Decode and canonicalize configured certificates as CMS does. The
        // X.509 codec normalizes Time encodings (including legacy demo certs).
        let pins = pins_der
            .iter()
            .map(|pin| {
                x509_cert::certificate::Certificate::from_der(pin)
                    .and_then(|cert| cert.to_der())
                    .map_err(|e| AhuError::SealInvalid(format!("invalid signer pin: {e}")))
            })
            .collect::<Result<Vec<_>>>()?;
        if !pins.iter().any(|pin| pin == &signer_der) {
            return Err(AhuError::SealInvalid(
                "signer certificate does not match an explicit pin".into(),
            ));
        }
        Ok(verification)
    }

    fn validate_cert_profile(
        cert: &x509_cert::certificate::Certificate,
        now: u64,
        ca: bool,
    ) -> Result<()> {
        use x509_cert::ext::pkix::{BasicConstraints, KeyUsage};
        let tbs = cert.tbs_certificate();
        let validity = tbs.validity();
        if now < validity.not_before.to_unix_duration().as_secs()
            || now >= validity.not_after.to_unix_duration().as_secs()
        {
            return Err(AhuError::SealInvalid(
                "certificate outside validity period".into(),
            ));
        }
        if let Some(exts) = tbs.extensions() {
            let mut seen = std::collections::HashSet::new();
            for ext in exts {
                let oid = ext.extn_id.to_string();
                if !seen.insert(oid.clone()) {
                    return Err(AhuError::SealInvalid(
                        "duplicate certificate extension".into(),
                    ));
                }
                // Reject constraints/EKU/policy extensions even when marked noncritical:
                // ignoring their scope could expand authorization.
                if !matches!(
                    oid.as_str(),
                    "2.5.29.14" | "2.5.29.15" | "2.5.29.19" | "2.5.29.35"
                ) {
                    return Err(AhuError::SealInvalid(format!(
                        "unsupported seal certificate extension {oid}"
                    )));
                }
            }
        }
        let usage = tbs
            .get_extension::<KeyUsage>()
            .map_err(|e| AhuError::SealInvalid(e.to_string()))?;
        if usage.is_some_and(|(_, ku)| {
            if ca {
                !ku.key_cert_sign()
            } else {
                !ku.digital_signature()
            }
        }) {
            return Err(AhuError::SealInvalid(
                "certificate key usage does not permit operation".into(),
            ));
        }
        if ca
            && !tbs
                .get_extension::<BasicConstraints>()
                .map_err(|e| AhuError::SealInvalid(e.to_string()))?
                .is_some_and(|(_, bc)| bc.ca)
        {
            return Err(AhuError::SealInvalid(
                "trust anchor must be a CA certificate; signer pins are a separate policy".into(),
            ));
        }
        Ok(())
    }

    fn verify_signature(
        signer_info: &cms::signed_data::SignerInfo,
        algorithm: SealSignature,
        cert: &x509_cert::certificate::Certificate,
    ) -> Result<bool> {
        let signed_attrs = signer_info
            .signed_attrs
            .as_ref()
            .ok_or_else(|| AhuError::SealInvalid("no signed attrs for verification".into()))?;

        let attrs_der = signed_attrs
            .to_der()
            .map_err(|e| AhuError::SealInvalid(format!("encode signed attrs: {e}")))?;

        verify_bytes(
            &attrs_der,
            signer_info.signature.as_bytes(),
            algorithm,
            cert,
        )
    }

    /// The key a certificate certifies, restricted to the types this reader
    /// verifies with.
    enum CertKey<'a> {
        EcP256(&'a [u8]),
        MlDsa(MlDsaSet, &'a [u8]),
        Rsa(rsa::PublicKey),
    }

    fn cert_key(cert: &x509_cert::certificate::Certificate) -> Result<CertKey<'_>> {
        let spki = cert.tbs_certificate().subject_public_key_info();
        let bytes = spki
            .subject_public_key
            .as_bytes()
            .ok_or_else(|| AhuError::SealInvalid("no public key bits".into()))?;
        let oid = spki.algorithm.oid;
        if oid == ID_EC_PUBLIC_KEY {
            let curve = spki
                .algorithm
                .parameters
                .as_ref()
                .and_then(|p| p.decode_as::<ObjectIdentifier>().ok());
            if curve != Some(ID_P256) {
                return Err(AhuError::SealInvalid("expected P-256 key algorithm".into()));
            }
            return Ok(CertKey::EcP256(bytes));
        }
        if let Some(set) = MlDsaSet::ALL.into_iter().find(|s| s.oid() == oid) {
            return Ok(CertKey::MlDsa(set, bytes));
        }
        if oid == ID_RSA_ENCRYPTION {
            if !null_or_absent(&spki.algorithm.parameters) {
                return Err(AhuError::SealInvalid(
                    "rsaEncryption key parameters must be NULL".into(),
                ));
            }
            return Ok(CertKey::Rsa(rsa_public_key(bytes)?));
        }
        Err(AhuError::SealInvalid(format!(
            "unsupported certificate key algorithm {oid}"
        )))
    }

    fn rsa_public_key(rsa_public_key_der: &[u8]) -> Result<rsa::PublicKey> {
        use rsa::traits::PublicKeyParts;
        let key = RsaPublicKeyDer::from_der(rsa_public_key_der)
            .map_err(|e| AhuError::SealInvalid(format!("parse RSA public key: {e}")))?;
        let key = rsa::PublicKey::new_with_size_limits(
            rsa::BoxedUint::from_be_slice_vartime(key.modulus.as_bytes()),
            rsa::BoxedUint::from_be_slice_vartime(key.public_exponent.as_bytes()),
            RSA_MIN_BITS..=RSA_MAX_BITS,
        )
        .map_err(|e| {
            AhuError::SealInvalid(format!(
                "RSA public key rejected ({RSA_MIN_BITS}–{RSA_MAX_BITS} bit moduli are accepted): {e}"
            ))
        })?;
        if key.e() < &rsa::BoxedUint::from(RSA_MIN_PUBLIC_EXPONENT) {
            return Err(AhuError::SealInvalid(format!(
                "RSA public exponent is below {RSA_MIN_PUBLIC_EXPONENT}"
            )));
        }
        Ok(key)
    }

    fn describe_key(cert: &x509_cert::certificate::Certificate) -> Result<String> {
        use rsa::traits::PublicKeyParts;
        Ok(match cert_key(cert)? {
            CertKey::EcP256(_) => "ec-p256".into(),
            CertKey::MlDsa(set, _) => set.name().into(),
            CertKey::Rsa(key) => format!("rsa-{}", key.n().bit_width_vartime()),
        })
    }

    /// Verify `sig_bytes` over `bytes` under the key `cert` certifies. The
    /// key type must be the one `algorithm` requires; a mismatch is an error.
    fn verify_bytes(
        bytes: &[u8],
        sig_bytes: &[u8],
        algorithm: SealSignature,
        cert: &x509_cert::certificate::Certificate,
    ) -> Result<bool> {
        match (algorithm, cert_key(cert)?) {
            (SealSignature::EcdsaP256, CertKey::EcP256(key)) => {
                verify_ecdsa_seal(bytes, sig_bytes, key)
            }
            (SealSignature::EcdsaP256, _) => {
                Err(AhuError::SealInvalid("expected P-256 key algorithm".into()))
            }
            (SealSignature::MlDsa(alg), CertKey::MlDsa(set, key)) if alg == set => match set {
                MlDsaSet::MlDsa44 => verify_ml_dsa_seal::<ml_dsa::MlDsa44>(bytes, sig_bytes, key),
                MlDsaSet::MlDsa65 => verify_ml_dsa_seal::<ml_dsa::MlDsa65>(bytes, sig_bytes, key),
                MlDsaSet::MlDsa87 => verify_ml_dsa_seal::<ml_dsa::MlDsa87>(bytes, sig_bytes, key),
            },
            (SealSignature::RsaPkcs1(digest), CertKey::Rsa(key)) => Ok(match digest {
                SealDigest::Sha256 => verify_rsa_pkcs1::<Sha256>(key, bytes, sig_bytes),
                SealDigest::Sha384 => verify_rsa_pkcs1::<Sha384>(key, bytes, sig_bytes),
                SealDigest::Sha512 => verify_rsa_pkcs1::<Sha512>(key, bytes, sig_bytes),
            }),
            (SealSignature::RsaPss(digest), CertKey::Rsa(key)) => Ok(match digest {
                SealDigest::Sha256 => verify_rsa_pss::<Sha256>(key, bytes, sig_bytes),
                SealDigest::Sha384 => verify_rsa_pss::<Sha384>(key, bytes, sig_bytes),
                SealDigest::Sha512 => verify_rsa_pss::<Sha512>(key, bytes, sig_bytes),
            }),
            _ => Err(AhuError::SealInvalid(format!(
                "unsupported/mismatched signature algorithm {} for the certificate's key",
                algorithm.name()
            ))),
        }
    }

    fn verify_rsa_pkcs1<D>(key: rsa::PublicKey, message: &[u8], sig_bytes: &[u8]) -> bool
    where
        D: Digest + der::oid::AssociatedOid,
    {
        use rsa::signature::Verifier;
        let Ok(signature) = rsa::pkcs1v15::Signature::try_from(sig_bytes) else {
            return false;
        };
        rsa::pkcs1v15::VerifyingKey::<D>::new(key)
            .verify(message, &signature)
            .is_ok()
    }

    /// RSASSA-PSS with the salt length fixed at the digest length, matching
    /// the only parameters [`parse_pss_parameters`] accepts.
    fn verify_rsa_pss<D>(key: rsa::PublicKey, message: &[u8], sig_bytes: &[u8]) -> bool
    where
        D: Digest + sha2::digest::FixedOutputReset,
    {
        use rsa::signature::Verifier;
        let Ok(signature) = rsa::pss::Signature::try_from(sig_bytes) else {
            return false;
        };
        rsa::pss::VerifyingKey::<D>::new(key)
            .verify(message, &signature)
            .is_ok()
    }

    fn verify_ecdsa_seal(attrs_der: &[u8], sig_bytes: &[u8], pub_key_bytes: &[u8]) -> Result<bool> {
        let attrs_hash = Sha256::digest(attrs_der);

        let verifying_key = p256::ecdsa::VerifyingKey::from_sec1_bytes(pub_key_bytes)
            .map_err(|e| AhuError::SealInvalid(format!("parse P-256 public key: {e}")))?;

        let signature = p256::ecdsa::DerSignature::from_bytes(sig_bytes)
            .map_err(|e| AhuError::SealInvalid(format!("parse ECDSA signature: {e}")))?;

        use p256::ecdsa::signature::hazmat::PrehashVerifier;
        match verifying_key.verify_prehash(&attrs_hash, &signature) {
            Ok(()) => Ok(true),
            Err(_) => Ok(false),
        }
    }

    fn verify_ml_dsa_seal<P>(
        attrs_der: &[u8],
        sig_bytes: &[u8],
        pub_key_bytes: &[u8],
    ) -> Result<bool>
    where
        P: ml_dsa::MlDsaParams,
    {
        let encoded = ml_dsa::EncodedVerifyingKey::<P>::try_from(pub_key_bytes)
            .map_err(|_| AhuError::SealInvalid("invalid ML-DSA public key size".into()))?;
        let vk = ml_dsa::VerifyingKey::<P>::decode(&encoded);

        let sig = ml_dsa::Signature::<P>::try_from(sig_bytes)
            .map_err(|_| AhuError::SealInvalid("invalid ML-DSA signature".into()))?;

        use ml_dsa::Verifier;
        match vk.verify(attrs_der, &sig) {
            Ok(()) => Ok(true),
            Err(_) => Ok(false),
        }
    }

    #[cfg(test)]
    mod tests {
        use super::*;
        use der::Any;

        fn sha(digest: SealDigest, null: bool) -> AlgorithmIdentifierOwned {
            AlgorithmIdentifierOwned {
                oid: digest.oid(),
                parameters: null.then(|| Any::from_der(&[0x05, 0x00]).unwrap()),
            }
        }

        fn pss(params: RsaPssParams) -> AlgorithmIdentifierOwned {
            AlgorithmIdentifierOwned {
                oid: ID_RSASSA_PSS,
                parameters: Some(Any::encode_from(&params).unwrap()),
            }
        }

        fn mgf1(digest: SealDigest) -> AlgorithmIdentifierOwned {
            AlgorithmIdentifierOwned {
                oid: ID_MGF1,
                parameters: Some(Any::encode_from(&sha(digest, true)).unwrap()),
            }
        }

        fn well_formed(digest: SealDigest) -> RsaPssParams {
            RsaPssParams {
                hash: Some(sha(digest, true)),
                mask_gen: Some(mgf1(digest)),
                salt_length: Some(digest.output_len()),
                trailer_field: None,
            }
        }

        fn rejected(id: &AlgorithmIdentifierOwned) -> String {
            SealSignature::parse(id).unwrap_err().to_string()
        }

        /// RSASSA-PSS is accepted in exactly one shape per digest: that
        /// digest, MGF1 over the same digest, a salt as long as the digest,
        /// the standard trailer. Everything else — above all the all-default
        /// parameters, which mean SHA-1 — is refused by name.
        #[test]
        fn pss_parameters_are_accepted_in_one_shape_only() {
            for digest in SealDigest::ALL {
                assert_eq!(
                    SealSignature::parse(&pss(well_formed(digest))).unwrap(),
                    SealSignature::RsaPss(digest)
                );
                // An explicit trailerField of 1 and digest parameters left
                // absent are the same algorithm.
                let mut explicit = well_formed(digest);
                explicit.trailer_field = Some(1);
                explicit.hash = Some(sha(digest, false));
                assert_eq!(
                    SealSignature::parse(&pss(explicit)).unwrap(),
                    SealSignature::RsaPss(digest)
                );
            }

            let digest = SealDigest::Sha256;
            // Parameters absent altogether.
            let bare = AlgorithmIdentifierOwned {
                oid: ID_RSASSA_PSS,
                parameters: None,
            };
            assert!(rejected(&bare).contains("required"));
            // The empty SEQUENCE: every field at its SHA-1 default.
            let defaults = RsaPssParams {
                hash: None,
                mask_gen: None,
                salt_length: None,
                trailer_field: None,
            };
            assert!(rejected(&pss(defaults)).contains("SHA-1"));

            let mut no_mgf = well_formed(digest);
            no_mgf.mask_gen = None;
            assert!(rejected(&pss(no_mgf)).contains("maskGenAlgorithm"));

            let mut mixed = well_formed(digest);
            mixed.mask_gen = Some(mgf1(SealDigest::Sha384));
            assert!(rejected(&pss(mixed)).contains("MGF1 digest differs"));

            let mut not_mgf1 = well_formed(digest);
            not_mgf1.mask_gen = Some(AlgorithmIdentifierOwned {
                oid: ID_SHA256_WITH_RSA,
                parameters: Some(Any::encode_from(&sha(digest, true)).unwrap()),
            });
            assert!(rejected(&pss(not_mgf1)).contains("must be MGF1"));

            for salt in [None, Some(0), Some(20), Some(48)] {
                let mut wrong_salt = well_formed(digest);
                wrong_salt.salt_length = salt;
                assert!(
                    rejected(&pss(wrong_salt)).contains("saltLength"),
                    "salt {salt:?}"
                );
            }

            let mut trailer = well_formed(digest);
            trailer.trailer_field = Some(2);
            assert!(rejected(&pss(trailer)).contains("trailerField"));

            let mut sha1 = well_formed(digest);
            sha1.hash = Some(AlgorithmIdentifierOwned {
                oid: ObjectIdentifier::new_unwrap("1.3.14.3.2.26"),
                parameters: None,
            });
            assert!(rejected(&pss(sha1)).contains("is not SHA-256, SHA-384 or SHA-512"));
        }

        /// Signature algorithm identifiers resolve by OID with the
        /// parameters each standard allows; the SHA-1 and MD5 RSA
        /// identifiers and anything unknown are refused.
        #[test]
        fn signature_algorithm_identifiers_are_parsed_strictly() {
            let id = |oid: ObjectIdentifier, parameters: Option<&[u8]>| AlgorithmIdentifierOwned {
                oid,
                parameters: parameters.map(|der| Any::from_der(der).unwrap()),
            };
            let null: &[u8] = &[0x05, 0x00];
            for (oid, digest) in [
                (ID_SHA256_WITH_RSA, SealDigest::Sha256),
                (ID_SHA384_WITH_RSA, SealDigest::Sha384),
                (ID_SHA512_WITH_RSA, SealDigest::Sha512),
            ] {
                let expected = SealSignature::RsaPkcs1(digest);
                assert_eq!(
                    SealSignature::parse(&id(oid, Some(null))).unwrap(),
                    expected
                );
                assert_eq!(SealSignature::parse(&id(oid, None)).unwrap(), expected);
                // An INTEGER where NULL belongs.
                assert!(rejected(&id(oid, Some(&[0x02, 0x01, 0x00]))).contains("NULL or absent"));
            }
            for legacy in ["1.2.840.113549.1.1.5", "1.2.840.113549.1.1.4"] {
                let oid = ObjectIdentifier::new_unwrap(legacy);
                assert!(rejected(&id(oid, Some(null))).contains("unsupported"));
            }
            // `rsaEncryption` names a key, not a signature, outside a
            // SignerInfo.
            assert!(rejected(&id(ID_RSA_ENCRYPTION, Some(null))).contains("unsupported"));
            assert_eq!(
                SealSignature::parse_signer_info(
                    &id(ID_RSA_ENCRYPTION, Some(null)),
                    SealDigest::Sha512
                )
                .unwrap(),
                SealSignature::RsaPkcs1(SealDigest::Sha512)
            );
            assert!(
                SealSignature::parse_signer_info(
                    &id(ID_RSA_ENCRYPTION, Some(&[0x02, 0x01, 0x00])),
                    SealDigest::Sha256
                )
                .is_err()
            );

            assert_eq!(
                SealSignature::parse(&id(ID_ECDSA_SHA256_V, None)).unwrap(),
                SealSignature::EcdsaP256
            );
            for set in MlDsaSet::ALL {
                assert_eq!(
                    SealSignature::parse(&id(set.oid(), None)).unwrap(),
                    SealSignature::MlDsa(set)
                );
            }
            // ecdsa-with-SHA384: a real algorithm the profile does not use.
            let p384 = ObjectIdentifier::new_unwrap("1.2.840.10045.4.3.3");
            assert!(rejected(&id(p384, None)).contains("unsupported"));
        }

        /// Each signature algorithm takes one content digest, except ML-DSA,
        /// which takes SHA-512 and the SHA-256 the first 0.1 writers used.
        #[test]
        fn each_algorithm_takes_its_own_content_digest() {
            use SealDigest::{Sha256, Sha512};
            let accepts = |alg: SealSignature| {
                SealDigest::ALL
                    .into_iter()
                    .filter(|d| alg.accepts_content_digest(*d))
                    .collect::<Vec<_>>()
            };
            assert_eq!(accepts(SealSignature::EcdsaP256), [Sha256]);
            for digest in SealDigest::ALL {
                assert_eq!(accepts(SealSignature::RsaPkcs1(digest)), [digest]);
                assert_eq!(accepts(SealSignature::RsaPss(digest)), [digest]);
            }
            for set in MlDsaSet::ALL {
                assert_eq!(accepts(SealSignature::MlDsa(set)), [Sha256, Sha512]);
            }
        }

        /// DER `RSAPublicKey` with a modulus of exactly `bits` bits.
        fn rsa_key_der(bits: usize, exponent: &[u8]) -> Vec<u8> {
            let mut modulus = vec![0xFF; bits.div_ceil(8)];
            modulus[0] = 0xFF >> ((8 - bits % 8) % 8);
            let last = modulus.len() - 1;
            modulus[last] = 0x01; // odd
            RsaPublicKeyDer {
                modulus: der::asn1::UintRef::new(&modulus).unwrap(),
                public_exponent: der::asn1::UintRef::new(exponent).unwrap(),
            }
            .to_der()
            .unwrap()
        }

        /// RSA keys are accepted from 2048 to 8192 bits with a public
        /// exponent of at least 65537; the bounds hold before any
        /// exponentiation is attempted.
        #[test]
        fn rsa_public_keys_are_bounded() {
            use rsa::traits::PublicKeyParts;
            let f4: &[u8] = &[0x01, 0x00, 0x01];
            for bits in [2048, 3072, 4096, 8192] {
                let key = rsa_public_key(&rsa_key_der(bits, f4)).unwrap();
                assert_eq!(key.n().bit_width_vartime() as usize, bits);
            }
            let rejected = |bits, exponent: &[u8]| {
                rsa_public_key(&rsa_key_der(bits, exponent))
                    .unwrap_err()
                    .to_string()
            };
            for bits in [512, 1024, 2047] {
                assert!(
                    rejected(bits, f4).contains("RSA public key rejected"),
                    "{bits}"
                );
            }
            for bits in [8193, 16384] {
                assert!(
                    rejected(bits, f4).contains("RSA public key rejected"),
                    "{bits}"
                );
            }
            // e = 3 and e = 17: valid RSA, below the accepted floor.
            assert!(rejected(2048, &[0x03]).contains("public exponent"));
            assert!(rejected(2048, &[0x11]).contains("public exponent"));
            // An even exponent is not an RSA key at all.
            assert!(rejected(2048, &[0x01, 0x00, 0x02]).contains("rejected"));
            assert!(rsa_public_key(b"not DER").is_err());
        }
    }
}

#[cfg(feature = "seal-verify")]
pub use verify_impl::{
    SealVerification, verify_seal, verify_seal_with_anchors, verify_seal_with_pins,
};
