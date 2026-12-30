use der::asn1::{Null, OctetString};
use der::{Decode, Encode};
use sha1::Sha1;
use sha2::{Digest, Sha256};
use signature::Signer;
use spki::{AlgorithmIdentifierOwned, DynSignatureAlgorithmIdentifier, SignatureBitStringEncoding};
use x509_ocsp::builder::OcspResponseBuilder;
use x509_ocsp::{CertId, CertStatus, OcspGeneralizedTime, ResponderId, SingleResponse};

use ahu::{
    BundleBuilder, BundleType, Completeness, Continuity, Integrity, Manifest,
    ResponderId as AhuResponderId, ResponderIdType, Window,
};

use crate::error::{Result, SignError};
use crate::source::{CaIdentity, CertificateStatus, StatusSnapshot};

#[derive(Debug, Clone)]
pub struct GenerationConfig {
    pub producer_id: String,
    pub epoch: u64,
    pub validity_secs: u64,
    pub jitter_secs: u64,
    pub certid_compat: CertIdCompat,
    pub completeness: Completeness,
    /// Prune entries for certificates that expired more than this many seconds
    /// ago. 0 disables pruning. Only effective when the source supplies each
    /// certificate's `notAfter` (389 DS syncrepl); a no-op for CRL sources,
    /// which carry no per-certificate expiry.
    pub archive_cutoff_secs: u64,
    /// Number of SingleResponse elements per signed BasicOCSPResponse.
    /// 1 = one signature per certificate (default).
    /// >1 = batch N certificates under one signature, amortizing signature cost.
    pub bucket_size: usize,
    /// Digest of the manifest this generation follows, written to
    /// `continuity.prev_manifest_digest`. `None` leaves the generation
    /// unchained.
    pub prev_manifest_digest: Option<[u8; 32]>,
    /// Threads that sign responses. 1 (the default) signs on the calling
    /// thread. Responses are independent of each other, so more threads
    /// change how long a pass takes and nothing about the bundle: records
    /// are added in the same order either way. With a PKCS#11 key the
    /// token's session pool is the real limit.
    pub sign_threads: usize,
}

/// The latest revocation time among a snapshot's entries.
fn newest_revocation(snapshot: &StatusSnapshot) -> Option<u64> {
    snapshot
        .entries
        .values()
        .filter_map(|status| match status {
            crate::source::CertificateStatus::Revoked {
                revocation_time, ..
            } => Some(*revocation_time),
            crate::source::CertificateStatus::Good => None,
        })
        .max()
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CertIdCompat {
    Sha256Only,
    Sha1Only,
    Dual,
}

impl CertIdCompat {
    /// Parse the config/CLI string form (`dual` | `sha256` | `sha1`).
    /// Shared by the `hoike sign` CLI and the signer orchestration so the
    /// accepted values never drift between them.
    pub fn parse(s: &str) -> std::result::Result<Self, String> {
        match s {
            "dual" => Ok(CertIdCompat::Dual),
            "sha256" => Ok(CertIdCompat::Sha256Only),
            "sha1" => Ok(CertIdCompat::Sha1Only),
            other => Err(format!(
                "unknown certid_compat '{other}' (expected: dual, sha256, sha1)"
            )),
        }
    }
}

impl Default for GenerationConfig {
    fn default() -> Self {
        GenerationConfig {
            producer_id: "hoike-signer".into(),
            epoch: 1,
            validity_secs: 86400,
            jitter_secs: 7200,
            certid_compat: CertIdCompat::Dual,
            completeness: Completeness::Partial,
            archive_cutoff_secs: 0,
            bucket_size: 1,
            prev_manifest_digest: None,
            sign_threads: 1,
        }
    }
}

/// Where the wall time of one [`produce_bundle`] call went.
///
/// Measurement only: nothing in the signer reads these. They exist so the
/// performance harness (`hoike-perf signer-pass`) can say which phase a
/// generation spends its time in without re-implementing the generation.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct GenerationTimings {
    /// Building CertIDs, entry keys and `SingleResponse`s for every serial.
    pub prepare: std::time::Duration,
    /// Signing and DER-encoding every response.
    pub sign: std::time::Duration,
    /// Sorting the index, digesting the sections, sealing and serializing.
    pub build: std::time::Duration,
    /// Signed responses produced (one per bucket).
    pub signatures: u64,
}

pub fn produce_bundle<S, Sig>(
    ca: &CaIdentity,
    snapshot: &StatusSnapshot,
    config: &GenerationConfig,
    signer: &mut S,
    seal_fn: impl FnOnce(&[u8]) -> Result<Vec<u8>>,
    responder_cert_der: Option<&[u8]>,
) -> Result<Vec<u8>>
where
    S: Signer<Sig> + DynSignatureAlgorithmIdentifier + Sync,
    Sig: SignatureBitStringEncoding,
{
    produce_bundle_timed(ca, snapshot, config, signer, seal_fn, responder_cert_der)
        .map(|(bytes, _)| bytes)
}

/// [`produce_bundle`], also reporting where the time went.
pub fn produce_bundle_timed<S, Sig>(
    ca: &CaIdentity,
    snapshot: &StatusSnapshot,
    config: &GenerationConfig,
    signer: &mut S,
    seal_fn: impl FnOnce(&[u8]) -> Result<Vec<u8>>,
    responder_cert_der: Option<&[u8]>,
) -> Result<(Vec<u8>, GenerationTimings)>
where
    S: Signer<Sig> + DynSignatureAlgorithmIdentifier + Sync,
    Sig: SignatureBitStringEncoding,
{
    let mut timings = GenerationTimings::default();
    let now = snapshot.this_update;
    let source_end = snapshot.validate_at(crate::source::unix_now()?)?;
    let next_update_base = now
        .checked_add(config.validity_secs)
        .ok_or_else(|| SignError::Config("validity overflows".into()))?
        .min(source_end);
    if next_update_base <= crate::source::unix_now()? {
        return Err(SignError::Config(
            "generated response would already be expired".into(),
        ));
    }
    let produced_at = ocsp_time(crate::source::unix_now()?)?;

    let issuer_name_hash_sha256 = Sha256::digest(&ca.issuer_name_der);
    let issuer_key_hash_sha256 = Sha256::digest(&ca.issuer_key_bytes);
    let issuer_name_hash_sha1 = Sha1::digest(&ca.issuer_name_der);
    let issuer_key_hash_sha1 = Sha1::digest(&ca.issuer_key_bytes);

    // RFC 6960: KeyHash = SHA-1 of the responder's public key.
    // When delegated (responder_cert provided), hash the cert's SPKI.
    // When CA-direct, hash the CA's key bytes.
    let responder_key_hash = if let Some(cert_der) = responder_cert_der {
        extract_spki_key_hash(cert_der)?
    } else {
        Sha1::digest(&ca.issuer_key_bytes).to_vec()
    };
    let responder_id =
        ResponderId::ByKey(OctetString::new(responder_key_hash.clone()).map_err(SignError::Der)?);

    let sha256_oid = const_oid::ObjectIdentifier::new_unwrap("2.16.840.1.101.3.4.2.1");
    let sha1_oid = const_oid::ObjectIdentifier::new_unwrap("1.3.14.3.2.26");

    let responder_chain = responder_cert_der.map(|cert| vec![cert.to_vec()]);

    let mut ca_scopes = vec![ahu::CaScope {
        hash_algorithm: sha256_oid.as_bytes().to_vec(),
        issuer_name_hash: issuer_name_hash_sha256.to_vec(),
        issuer_key_hash: issuer_key_hash_sha256.to_vec(),
        epoch: config.epoch,
        responder_id: AhuResponderId {
            id_type: ResponderIdType::ByKey,
            value: responder_key_hash.to_vec(),
        },
        responder_chain: responder_chain.clone(),
        signature_algorithm: vec![],
        completeness: config.completeness,
    }];

    // Dual and Sha1Only modes produce SHA-1 CertID entries; register a SHA-1
    // ca_scope so the router can route requests with SHA-1 issuer hashes.
    if matches!(
        config.certid_compat,
        CertIdCompat::Dual | CertIdCompat::Sha1Only
    ) {
        ca_scopes.push(ahu::CaScope {
            hash_algorithm: sha1_oid.as_bytes().to_vec(),
            issuer_name_hash: issuer_name_hash_sha1.to_vec(),
            issuer_key_hash: issuer_key_hash_sha1.to_vec(),
            epoch: config.epoch,
            responder_id: AhuResponderId {
                id_type: ResponderIdType::ByKey,
                value: responder_key_hash.to_vec(),
            },
            responder_chain: responder_chain.clone(),
            signature_algorithm: vec![],
            completeness: config.completeness,
        });
    }

    // For Sha256Only, remove the SHA-256 scope if only SHA-1 is wanted —
    // but Sha256Only should keep just the SHA-256 scope (already the default).

    let mut manifest = Manifest {
        format_version: 1,
        // UUIDv7: time-ordered, so a directory of bundles sorts by production
        // time on identity alone, and an operator correlating a served
        // response with a producer's logs has something to correlate on. A nil
        // id made every bundle ever produced indistinguishable.
        bundle_id: uuid::Uuid::now_v7(),
        producer_id: config.producer_id.clone(),
        created_at: crate::source::unix_now()?,
        bundle_type: BundleType::Full,
        ca_scopes,
        window: Window {
            produced_at: crate::source::unix_now()?,
            this_update_min: now,
            next_update_min: next_update_base,
            next_update_max: next_update_base
                .saturating_add(config.jitter_secs)
                .min(source_end),
        },
        integrity: Integrity {
            index_digest: [0; 32],
            data_digest: [0; 32],
        },
        entry_count: 0,
        continuity: Continuity {
            prev_manifest_digest: config.prev_manifest_digest,
            base_manifest_digest: None,
            chain_length: 0,
        },
        shard: None,
        compression: None,
        extensions: None,
    };
    // The newest revocation the source reported, for the edges to measure
    // how long a revocation takes to reach them.
    if let Some(newest) = newest_revocation(snapshot) {
        manifest.set_newest_revocation(newest);
    }

    let mut builder = BundleBuilder::new(manifest);
    let this_update = ocsp_time(now)?;

    let started = std::time::Instant::now();
    let prepared = prepare_entries(
        snapshot,
        config,
        &sha256_oid,
        &sha1_oid,
        &issuer_name_hash_sha256,
        &issuer_key_hash_sha256,
        &issuer_name_hash_sha1,
        &issuer_key_hash_sha1,
        this_update,
        next_update_base,
    )?;
    timings.prepare = started.elapsed();
    timings.signatures = prepared.len().div_ceil(config.bucket_size.max(1)) as u64;

    let started = std::time::Instant::now();
    sign_and_add_entries(
        &mut builder,
        &prepared,
        config.bucket_size,
        config.sign_threads,
        signer,
        &responder_id,
        responder_cert_der,
        produced_at,
        0,
    )?;
    timings.sign = started.elapsed();

    let started = std::time::Instant::now();
    let bytes = builder
        .build(|manifest_bytes| {
            seal_fn(manifest_bytes).map_err(|e| ahu::AhuError::Write(e.to_string()))
        })
        .map_err(SignError::Bundle)?;
    timings.build = started.elapsed();
    Ok((bytes, timings))
}

/// Produce a dual-algorithm bundle containing both classical and post-quantum
/// signed responses for every serial, indexed under the same entry keys with
/// different discriminators.
#[allow(clippy::too_many_arguments)]
pub fn produce_dual_bundle<S1, Sig1, S2, Sig2>(
    ca: &CaIdentity,
    snapshot: &StatusSnapshot,
    config: &GenerationConfig,
    signer_classical: &mut S1,
    signer_pq: &mut S2,
    disc_pq: u16,
    seal_fn: impl FnOnce(&[u8]) -> Result<Vec<u8>>,
    responder_cert_classical: Option<&[u8]>,
    responder_cert_pq: Option<&[u8]>,
) -> Result<Vec<u8>>
where
    S1: Signer<Sig1> + DynSignatureAlgorithmIdentifier + Sync,
    Sig1: SignatureBitStringEncoding,
    S2: Signer<Sig2> + DynSignatureAlgorithmIdentifier + Sync,
    Sig2: SignatureBitStringEncoding,
{
    let now = snapshot.this_update;
    let source_end = snapshot.validate_at(crate::source::unix_now()?)?;
    let next_update_base = now
        .checked_add(config.validity_secs)
        .ok_or_else(|| SignError::Config("validity overflows".into()))?
        .min(source_end);
    if next_update_base <= crate::source::unix_now()? {
        return Err(SignError::Config(
            "generated response would already be expired".into(),
        ));
    }
    let produced_at = ocsp_time(crate::source::unix_now()?)?;

    let issuer_name_hash_sha256 = Sha256::digest(&ca.issuer_name_der);
    let issuer_key_hash_sha256 = Sha256::digest(&ca.issuer_key_bytes);
    let issuer_name_hash_sha1 = Sha1::digest(&ca.issuer_name_der);
    let issuer_key_hash_sha1 = Sha1::digest(&ca.issuer_key_bytes);

    let responder_key_hash_classical = if let Some(cert_der) = responder_cert_classical {
        extract_spki_key_hash(cert_der)?
    } else {
        Sha1::digest(&ca.issuer_key_bytes).to_vec()
    };

    let responder_key_hash_pq = if let Some(cert_der) = responder_cert_pq {
        extract_spki_key_hash(cert_der)?
    } else {
        Sha1::digest(&ca.issuer_key_bytes).to_vec()
    };

    let sha256_oid = const_oid::ObjectIdentifier::new_unwrap("2.16.840.1.101.3.4.2.1");
    let sha1_oid = const_oid::ObjectIdentifier::new_unwrap("1.3.14.3.2.26");

    let responder_chain_classical = responder_cert_classical.map(|cert| vec![cert.to_vec()]);
    let responder_chain_pq = responder_cert_pq.map(|cert| vec![cert.to_vec()]);

    let mut ca_scopes = vec![
        ahu::CaScope {
            hash_algorithm: sha256_oid.as_bytes().to_vec(),
            issuer_name_hash: issuer_name_hash_sha256.to_vec(),
            issuer_key_hash: issuer_key_hash_sha256.to_vec(),
            epoch: config.epoch,
            responder_id: AhuResponderId {
                id_type: ResponderIdType::ByKey,
                value: responder_key_hash_classical.to_vec(),
            },
            responder_chain: responder_chain_classical.clone(),
            signature_algorithm: vec![],
            completeness: config.completeness,
        },
        ahu::CaScope {
            hash_algorithm: sha256_oid.as_bytes().to_vec(),
            issuer_name_hash: issuer_name_hash_sha256.to_vec(),
            issuer_key_hash: issuer_key_hash_sha256.to_vec(),
            epoch: config.epoch,
            responder_id: AhuResponderId {
                id_type: ResponderIdType::ByKey,
                value: responder_key_hash_pq.to_vec(),
            },
            responder_chain: responder_chain_pq.clone(),
            signature_algorithm: vec![],
            completeness: config.completeness,
        },
    ];

    if matches!(
        config.certid_compat,
        CertIdCompat::Dual | CertIdCompat::Sha1Only
    ) {
        ca_scopes.push(ahu::CaScope {
            hash_algorithm: sha1_oid.as_bytes().to_vec(),
            issuer_name_hash: issuer_name_hash_sha1.to_vec(),
            issuer_key_hash: issuer_key_hash_sha1.to_vec(),
            epoch: config.epoch,
            responder_id: AhuResponderId {
                id_type: ResponderIdType::ByKey,
                value: responder_key_hash_classical.to_vec(),
            },
            responder_chain: responder_chain_classical,
            signature_algorithm: vec![],
            completeness: config.completeness,
        });
        ca_scopes.push(ahu::CaScope {
            hash_algorithm: sha1_oid.as_bytes().to_vec(),
            issuer_name_hash: issuer_name_hash_sha1.to_vec(),
            issuer_key_hash: issuer_key_hash_sha1.to_vec(),
            epoch: config.epoch,
            responder_id: AhuResponderId {
                id_type: ResponderIdType::ByKey,
                value: responder_key_hash_pq.to_vec(),
            },
            responder_chain: responder_chain_pq,
            signature_algorithm: vec![],
            completeness: config.completeness,
        });
    }

    let mut manifest = Manifest {
        format_version: 1,
        // UUIDv7: time-ordered, so a directory of bundles sorts by production
        // time on identity alone, and an operator correlating a served
        // response with a producer's logs has something to correlate on. A nil
        // id made every bundle ever produced indistinguishable.
        bundle_id: uuid::Uuid::now_v7(),
        producer_id: config.producer_id.clone(),
        created_at: crate::source::unix_now()?,
        bundle_type: BundleType::Full,
        ca_scopes,
        window: Window {
            produced_at: crate::source::unix_now()?,
            this_update_min: now,
            next_update_min: next_update_base,
            next_update_max: next_update_base
                .saturating_add(config.jitter_secs)
                .min(source_end),
        },
        integrity: Integrity {
            index_digest: [0; 32],
            data_digest: [0; 32],
        },
        entry_count: 0,
        continuity: Continuity {
            prev_manifest_digest: config.prev_manifest_digest,
            base_manifest_digest: None,
            chain_length: 0,
        },
        shard: None,
        compression: None,
        extensions: None,
    };
    // The newest revocation the source reported, for the edges to measure
    // how long a revocation takes to reach them.
    if let Some(newest) = newest_revocation(snapshot) {
        manifest.set_newest_revocation(newest);
    }

    let mut builder = BundleBuilder::new(manifest);
    let this_update = ocsp_time(now)?;

    let prepared = prepare_entries(
        snapshot,
        config,
        &sha256_oid,
        &sha1_oid,
        &issuer_name_hash_sha256,
        &issuer_key_hash_sha256,
        &issuer_name_hash_sha1,
        &issuer_key_hash_sha1,
        this_update,
        next_update_base,
    )?;

    let responder_id_classical =
        ResponderId::ByKey(OctetString::new(responder_key_hash_classical).map_err(SignError::Der)?);
    let responder_id_pq =
        ResponderId::ByKey(OctetString::new(responder_key_hash_pq).map_err(SignError::Der)?);

    sign_and_add_entries(
        &mut builder,
        &prepared,
        config.bucket_size,
        config.sign_threads,
        signer_classical,
        &responder_id_classical,
        responder_cert_classical,
        produced_at,
        0,
    )?;
    sign_and_add_entries(
        &mut builder,
        &prepared,
        config.bucket_size,
        config.sign_threads,
        signer_pq,
        &responder_id_pq,
        responder_cert_pq,
        produced_at,
        disc_pq,
    )?;

    builder
        .build(|manifest_bytes| {
            seal_fn(manifest_bytes).map_err(|e| ahu::AhuError::Write(e.to_string()))
        })
        .map_err(SignError::Bundle)
}

/// archive_cutoff: drop long-expired certificates so the bundle does not grow
/// without bound. Only entries with a KNOWN notAfter are eligible — an entry
/// whose expiry is unknown (every CRL-sourced entry) is never pruned, so a
/// still-revoked certificate can never silently degrade to "unknown". This
/// makes the feature a safe no-op for CRL sources.
pub(crate) fn archived(snapshot: &StatusSnapshot, archive_cutoff_secs: u64, serial: &[u8]) -> bool {
    archive_cutoff_secs > 0
        && snapshot.not_after.get(serial).is_some_and(|not_after| {
            not_after.saturating_add(archive_cutoff_secs) < snapshot.this_update
        })
}

/// The certificates a pass over `snapshot` gives responses to, and the entry
/// keys each is stored under: what [`produce_bundle`] writes, without signing
/// anything.
pub fn entry_keys(
    ca: &CaIdentity,
    snapshot: &StatusSnapshot,
    certid_compat: CertIdCompat,
    archive_cutoff_secs: u64,
) -> Result<Vec<(crate::source::SerialBytes, Vec<[u8; 32]>)>> {
    let sha256_oid = const_oid::ObjectIdentifier::new_unwrap("2.16.840.1.101.3.4.2.1");
    let sha1_oid = const_oid::ObjectIdentifier::new_unwrap("1.3.14.3.2.26");
    let forms: Vec<(const_oid::ObjectIdentifier, Vec<u8>, Vec<u8>)> = {
        let sha256 = || {
            (
                sha256_oid,
                Sha256::digest(&ca.issuer_name_der).to_vec(),
                Sha256::digest(&ca.issuer_key_bytes).to_vec(),
            )
        };
        let sha1 = || {
            (
                sha1_oid,
                Sha1::digest(&ca.issuer_name_der).to_vec(),
                Sha1::digest(&ca.issuer_key_bytes).to_vec(),
            )
        };
        match certid_compat {
            CertIdCompat::Sha256Only => vec![sha256()],
            CertIdCompat::Sha1Only => vec![sha1()],
            CertIdCompat::Dual => vec![sha256(), sha1()],
        }
    };
    let mut out = Vec::with_capacity(snapshot.entries.len());
    for serial in snapshot.entries.keys() {
        if archived(snapshot, archive_cutoff_secs, serial) {
            continue;
        }
        let number = x509_cert::serial_number::SerialNumber::new(serial).map_err(SignError::Der)?;
        let mut keys = Vec::with_capacity(forms.len());
        for (oid, name_hash, key_hash) in &forms {
            let cert_id = build_certid(*oid, name_hash, key_hash, number.clone())?;
            keys.push(Sha256::digest(cert_id.to_der().map_err(SignError::Der)?).into());
        }
        out.push((serial.clone(), keys));
    }
    Ok(out)
}

/// When a response signed now over `snapshot` would stop being valid, jitter
/// aside: `validity_secs` from the snapshot's time, or the source's own end
/// if that comes first.
pub fn fresh_validity_end(snapshot: &StatusSnapshot, validity_secs: u64) -> Result<u64> {
    let source_end = snapshot.validate_at(crate::source::unix_now()?)?;
    Ok(snapshot
        .this_update
        .checked_add(validity_secs)
        .ok_or_else(|| SignError::Config("validity overflows".into()))?
        .min(source_end))
}

/// Who signed a stored response and how: a digest over its ResponderID, its
/// signature algorithm and the certificates it carries. Two responses of one
/// signing pass have the same; after a new responder certificate or another
/// `sig_alg` they do not. `None` for a response that does not parse.
pub fn signer_profile(response_der: &[u8]) -> Option<[u8; 32]> {
    let response = x509_ocsp::OcspResponse::from_der(response_der).ok()?;
    let basic =
        x509_ocsp::BasicOcspResponse::from_der(response.response_bytes?.response.as_bytes())
            .ok()?;
    let mut h = Sha256::new();
    h.update(basic.tbs_response_data.responder_id.to_der().ok()?);
    h.update(basic.signature_algorithm.to_der().ok()?);
    h.update(basic.certs.to_der().ok()?);
    Some(h.finalize().into())
}

/// What a stored response says about one certificate, for deciding whether
/// it can be kept: `(thisUpdate, nextUpdate)` when the response is about
/// `serial` alone, states exactly `status`, and carries a `nextUpdate`.
/// `None` for anything else, including a response that does not parse.
pub fn response_validity(
    response_der: &[u8],
    serial: &[u8],
    status: &CertificateStatus,
) -> Option<(u64, u64)> {
    let response = x509_ocsp::OcspResponse::from_der(response_der).ok()?;
    let basic =
        x509_ocsp::BasicOcspResponse::from_der(response.response_bytes?.response.as_bytes())
            .ok()?;
    let number = x509_cert::serial_number::SerialNumber::new(serial).ok()?;
    let expected = match status {
        CertificateStatus::Good => CertStatus::good(),
        CertificateStatus::Revoked {
            revocation_time,
            reason,
        } => CertStatus::revoked(x509_ocsp::RevokedInfo {
            revocation_time: ocsp_time(*revocation_time).ok()?,
            revocation_reason: *reason,
        }),
    }
    .to_der()
    .ok()?;
    let singles = &basic.tbs_response_data.responses;
    if singles.is_empty() {
        return None;
    }
    let (mut this_update, mut next_update) = (u64::MAX, u64::MAX);
    for single in singles {
        if single.cert_id.serial_number != number || single.cert_status.to_der().ok()? != expected {
            return None;
        }
        this_update = this_update.min(single.this_update.0.to_unix_duration().as_secs());
        next_update = next_update.min(single.next_update?.0.to_unix_duration().as_secs());
    }
    Some((this_update, next_update))
}

fn build_certid(
    hash_oid: const_oid::ObjectIdentifier,
    name_hash: &[u8],
    key_hash: &[u8],
    serial: x509_cert::serial_number::SerialNumber,
) -> Result<CertId> {
    Ok(CertId {
        hash_algorithm: AlgorithmIdentifierOwned {
            oid: hash_oid,
            parameters: Some(Null.into()),
        },
        issuer_name_hash: OctetString::new(name_hash.to_vec()).map_err(SignError::Der)?,
        issuer_key_hash: OctetString::new(key_hash.to_vec()).map_err(SignError::Der)?,
        serial_number: serial,
    })
}

/// Add multiple entry keys all pointing to the same response blob.
/// Pairs consecutive keys via add_dual_entry so ALIAS dedup stores the
/// data once. An odd key out gets a regular add_entry (one extra data copy
/// per bucket — negligible vs the signature amortization savings).
fn add_shared_entries(
    builder: &mut BundleBuilder,
    keys: &[[u8; 32]],
    response_der: Vec<u8>,
    discriminator: u16,
) {
    match keys.len() {
        0 => {}
        1 => {
            builder.add_entry_with_discriminator(keys[0], discriminator, response_der);
        }
        2 => {
            builder.add_dual_entry_with_discriminator(
                keys[0],
                keys[1],
                response_der,
                discriminator,
            );
        }
        _ => {
            let mut i = 0;
            while i + 1 < keys.len() {
                builder.add_dual_entry_with_discriminator(
                    keys[i],
                    keys[i + 1],
                    response_der.clone(),
                    discriminator,
                );
                i += 2;
            }
            if i < keys.len() {
                builder.add_entry_with_discriminator(keys[i], discriminator, response_der);
            }
        }
    }
}

struct PreparedEntry {
    entry_keys: Vec<[u8; 32]>,
    single_responses: Vec<SingleResponse>,
}

#[allow(clippy::too_many_arguments)]
fn prepare_entries(
    snapshot: &StatusSnapshot,
    config: &GenerationConfig,
    sha256_oid: &const_oid::ObjectIdentifier,
    sha1_oid: &const_oid::ObjectIdentifier,
    issuer_name_hash_sha256: &[u8],
    issuer_key_hash_sha256: &[u8],
    issuer_name_hash_sha1: &[u8],
    issuer_key_hash_sha1: &[u8],
    this_update: OcspGeneralizedTime,
    next_update_base: u64,
) -> Result<Vec<PreparedEntry>> {
    let mut prepared = Vec::with_capacity(snapshot.entries.len());
    // C12: one CertID per snapshot serial. Sources hand over canonical
    // serials, so a collision means a source did not — refuse here, naming
    // both spellings, instead of writing a bundle the reader will reject.
    // Keys are compared within this snapshot only: the SHA-256 and SHA-1
    // CertIDs of one serial are distinct keys, and a second algorithm's
    // records reuse these keys under another discriminator.
    let mut seen_keys: std::collections::HashMap<[u8; 32], &Vec<u8>> =
        std::collections::HashMap::with_capacity(snapshot.entries.len());
    for (serial, status) in &snapshot.entries {
        if archived(snapshot, config.archive_cutoff_secs, serial) {
            continue;
        }

        let cert_status = match status {
            CertificateStatus::Good => CertStatus::good(),
            CertificateStatus::Revoked {
                revocation_time,
                reason,
            } => {
                let revoked_info = x509_ocsp::RevokedInfo {
                    revocation_time: ocsp_time(*revocation_time)?,
                    revocation_reason: *reason,
                };
                CertStatus::revoked(revoked_info)
            }
        };

        let serial_number =
            x509_cert::serial_number::SerialNumber::new(serial).map_err(SignError::Der)?;

        let entry_key_jitter = {
            let mut h = Sha256::new();
            h.update(serial);
            let d: [u8; 32] = h.finalize().into();
            let frac = u32::from_be_bytes([d[0], d[1], d[2], d[3]]) as u64;
            ((frac as u128 * config.jitter_secs as u128) / u32::MAX as u128) as u64
        };
        let next_update_time = next_update_base.saturating_add(entry_key_jitter).min(
            snapshot
                .next_update
                .ok_or_else(|| SignError::Config("missing source expiry".into()))?,
        );
        let next_update = ocsp_time(next_update_time)?;

        match config.certid_compat {
            CertIdCompat::Sha256Only => {
                let cert_id = build_certid(
                    *sha256_oid,
                    issuer_name_hash_sha256,
                    issuer_key_hash_sha256,
                    serial_number,
                )?;
                let certid_der = cert_id.to_der().map_err(SignError::Der)?;
                let entry_key: [u8; 32] = Sha256::digest(&certid_der).into();
                let single = SingleResponse::new(cert_id, cert_status, this_update)
                    .with_next_update(next_update);
                prepared.push(PreparedEntry {
                    entry_keys: vec![entry_key],
                    single_responses: vec![single],
                });
            }
            CertIdCompat::Sha1Only => {
                let cert_id = build_certid(
                    *sha1_oid,
                    issuer_name_hash_sha1,
                    issuer_key_hash_sha1,
                    serial_number,
                )?;
                let certid_der = cert_id.to_der().map_err(SignError::Der)?;
                let entry_key: [u8; 32] = Sha256::digest(&certid_der).into();
                let single = SingleResponse::new(cert_id, cert_status, this_update)
                    .with_next_update(next_update);
                prepared.push(PreparedEntry {
                    entry_keys: vec![entry_key],
                    single_responses: vec![single],
                });
            }
            CertIdCompat::Dual => {
                let cert_id_sha256 = build_certid(
                    *sha256_oid,
                    issuer_name_hash_sha256,
                    issuer_key_hash_sha256,
                    serial_number.clone(),
                )?;
                let cert_id_sha1 = build_certid(
                    *sha1_oid,
                    issuer_name_hash_sha1,
                    issuer_key_hash_sha1,
                    serial_number,
                )?;
                let ek256: [u8; 32] =
                    Sha256::digest(&cert_id_sha256.to_der().map_err(SignError::Der)?).into();
                let ek1: [u8; 32] =
                    Sha256::digest(&cert_id_sha1.to_der().map_err(SignError::Der)?).into();

                let single_sha256 = SingleResponse::new(cert_id_sha256, cert_status, this_update)
                    .with_next_update(next_update);
                let single_sha1 = SingleResponse::new(cert_id_sha1, cert_status, this_update)
                    .with_next_update(next_update);

                prepared.push(PreparedEntry {
                    entry_keys: vec![ek256, ek1],
                    single_responses: vec![single_sha256, single_sha1],
                });
            }
        }
        if let Some(entry) = prepared.last() {
            for key in &entry.entry_keys {
                if let Some(first) = seen_keys.insert(*key, serial) {
                    return Err(SignError::DuplicateCertId {
                        serial_a: hex::encode_upper(first),
                        serial_b: hex::encode_upper(serial),
                    });
                }
            }
        }
    }
    Ok(prepared)
}

#[allow(clippy::too_many_arguments)]
fn sign_and_add_entries<S, Sig>(
    builder: &mut BundleBuilder,
    prepared: &[PreparedEntry],
    bucket_size: usize,
    sign_threads: usize,
    signer: &S,
    responder_id: &ResponderId,
    responder_cert_der: Option<&[u8]>,
    produced_at: OcspGeneralizedTime,
    discriminator: u16,
) -> Result<()>
where
    S: Signer<Sig> + DynSignatureAlgorithmIdentifier + Sync,
    Sig: SignatureBitStringEncoding,
{
    let bucket_size = bucket_size.max(1);

    // Parse the responder certificate once, outside the loop, to avoid
    // redundant DER decoding on every bucket iteration.
    let parsed_cert = responder_cert_der
        .map(|c| x509_cert::Certificate::from_der(c).map_err(SignError::Der))
        .transpose()?;

    let buckets: Vec<&[PreparedEntry]> = prepared.chunks(bucket_size).collect();
    // One signed response per bucket: its entry keys and its DER.
    // Set by the thread that fails, so that the others stop: the pass has
    // failed, and every further signature is a call to the key (an HSM, a
    // KMS) for a response nobody will publish.
    let failed = std::sync::atomic::AtomicBool::new(false);
    struct OnFailure<'a>(&'a std::sync::atomic::AtomicBool, bool);
    impl Drop for OnFailure<'_> {
        fn drop(&mut self) {
            if !self.1 {
                self.0.store(true, std::sync::atomic::Ordering::Relaxed);
            }
        }
    }
    let sign_buckets = |buckets: &[&[PreparedEntry]]| -> Result<Vec<SignedBucket>> {
        // Dropped unfinished on an error and on a panic alike.
        let mut finished = OnFailure(&failed, false);
        let mut shared = SharedSigner(signer);
        let mut signed = Vec::with_capacity(buckets.len());
        for bucket in buckets {
            if failed.load(std::sync::atomic::Ordering::Relaxed) {
                // Another thread's error is the one reported.
                break;
            }
            let mut response_builder = OcspResponseBuilder::new(responder_id.clone());
            let mut all_keys: Vec<[u8; 32]> = Vec::new();
            for entry in *bucket {
                for single in &entry.single_responses {
                    response_builder = response_builder.with_single_response(single.clone());
                }
                all_keys.extend_from_slice(&entry.entry_keys);
            }
            let certs = parsed_cert.as_ref().map(|c| vec![c.clone()]);
            let ocsp_response = response_builder
                .sign(&mut shared, certs, produced_at)
                .map_err(SignError::from)?;
            signed.push((all_keys, ocsp_response.to_der().map_err(SignError::Der)?));
        }
        finished.1 = true;
        Ok(signed)
    };

    let threads = sign_threads.clamp(1, buckets.len().max(1));
    let signed: Vec<Vec<SignedBucket>> = if threads == 1 {
        vec![sign_buckets(&buckets)?]
    } else {
        // Contiguous shares, joined in order: the records reach the builder
        // in the order one thread would have produced them.
        let share = buckets.len().div_ceil(threads);
        std::thread::scope(|scope| {
            let workers: Vec<_> = buckets
                .chunks(share)
                .map(|part| scope.spawn(|| sign_buckets(part)))
                .collect();
            // Every thread is joined before any result is looked at: a
            // thread left to the scope to join takes the whole process with
            // it if it panicked.
            let joined: Vec<_> = workers.into_iter().map(|worker| worker.join()).collect();
            joined
                .into_iter()
                .map(|outcome| {
                    outcome.map_err(|_| SignError::Config("a signing thread panicked".into()))?
                })
                .collect::<Result<Vec<_>>>()
        })?
    };
    if failed.load(std::sync::atomic::Ordering::Relaxed) {
        // Unreachable while a failure is always some thread's `Err`; a share
        // cut short must never reach the builder as if it were whole.
        return Err(SignError::Config("a signing thread stopped early".into()));
    }

    for (all_keys, response_der) in signed.into_iter().flatten() {
        add_shared_entries(builder, &all_keys, response_der, discriminator);
    }
    Ok(())
}

/// The entry keys one signed response answers, and the response.
type SignedBucket = (Vec<[u8; 32]>, Vec<u8>);

/// Lends one signer to several threads. The OCSP builder asks for a
/// `&mut` signer although signing takes `&self`; each thread wraps the
/// shared reference in its own `SharedSigner` and hands out `&mut` to that.
struct SharedSigner<'a, S>(&'a S);

impl<S, Sig> Signer<Sig> for SharedSigner<'_, S>
where
    S: Signer<Sig>,
{
    fn try_sign(&self, msg: &[u8]) -> std::result::Result<Sig, signature::Error> {
        self.0.try_sign(msg)
    }
}

impl<S> DynSignatureAlgorithmIdentifier for SharedSigner<'_, S>
where
    S: DynSignatureAlgorithmIdentifier,
{
    fn signature_algorithm_identifier(&self) -> spki::Result<AlgorithmIdentifierOwned> {
        self.0.signature_algorithm_identifier()
    }
}

/// Extract SHA-1 hash of the subject public key from a DER-encoded certificate.
/// This is the ResponderID KeyHash per RFC 6960: SHA-1 of the BIT STRING
/// subjectPublicKey value (excluding tag and length).
fn extract_spki_key_hash(cert_der: &[u8]) -> Result<Vec<u8>> {
    use der::Decode;
    let cert = x509_cert::Certificate::from_der(cert_der)
        .map_err(|e| SignError::KeyLoad(format!("parse responder cert for SPKI: {e}")))?;
    let spki = &cert.tbs_certificate.subject_public_key_info;
    let key_bytes = spki.subject_public_key.raw_bytes();
    Ok(Sha1::digest(key_bytes).to_vec())
}

pub fn ocsp_time(epoch_secs: u64) -> Result<OcspGeneralizedTime> {
    let dt = epoch_to_datetime(epoch_secs)?;
    Ok(OcspGeneralizedTime::from(dt))
}

pub fn datetime_to_epoch(dt: der::DateTime) -> u64 {
    let year = dt.year() as u64;
    let month = dt.month() as u64;
    let day = dt.day() as u64;
    let hour = dt.hour() as u64;
    let minutes = dt.minutes() as u64;
    let seconds = dt.seconds() as u64;

    let mut days: u64 = 0;
    for y in 1970..year {
        days += if y % 4 == 0 && (y % 100 != 0 || y % 400 == 0) {
            366
        } else {
            365
        };
    }
    let mdays = [0, 31, 28, 31, 30, 31, 30, 31, 31, 30, 31, 30, 31];
    for m in 1..month {
        days += mdays[m as usize] as u64;
        if m == 2 && (year % 4 == 0 && (year % 100 != 0 || year % 400 == 0)) {
            days += 1;
        }
    }
    days += day - 1;
    days * 86400 + hour * 3600 + minutes * 60 + seconds
}

pub fn epoch_to_datetime(secs: u64) -> Result<der::DateTime> {
    let days = secs / 86400;
    let time_of_day = secs % 86400;
    let hours = (time_of_day / 3600) as u8;
    let minutes = ((time_of_day % 3600) / 60) as u8;
    let seconds = (time_of_day % 60) as u8;

    let (year, month, day) = days_to_ymd(days);
    der::DateTime::new(year as u16, month as u8, day as u8, hours, minutes, seconds)
        .map_err(SignError::Der)
}

fn days_to_ymd(days: u64) -> (u64, u64, u64) {
    let z = days + 719468;
    let era = z / 146097;
    let doe = z - era * 146097;
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = if m <= 2 { y + 1 } else { y };
    (y, m, d)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::source::CertificateStatus;
    use der::{Decode, Encode};
    use p256::ecdsa::SigningKey;
    use std::collections::BTreeMap;
    use x509_cert::ext::pkix::CrlReason;

    fn test_signing_key() -> SigningKey {
        let secret = [1u8; 32];
        SigningKey::from_bytes((&secret).into()).unwrap()
    }

    fn test_snapshot() -> StatusSnapshot {
        let mut entries = BTreeMap::new();
        entries.insert(vec![42u8], CertificateStatus::Good);
        entries.insert(
            vec![100u8],
            CertificateStatus::Revoked {
                revocation_time: 1700000000,
                reason: Some(CrlReason::KeyCompromise),
            },
        );
        entries.insert(vec![0x01, 0x00], CertificateStatus::Good);

        StatusSnapshot {
            entries,
            this_update: crate::source::unix_now().unwrap(),
            next_update: Some(crate::source::unix_now().unwrap() + 86400),
            ..Default::default()
        }
    }

    fn test_ca() -> CaIdentity {
        CaIdentity {
            label: "test-ca".into(),
            issuer_name_der: b"CN=Test CA,O=Hoike Test".to_vec(),
            issuer_key_bytes: b"test-ca-public-key-bytes".to_vec(),
        }
    }

    /// Every produced bundle must carry a distinct, time-ordered identity: a
    /// nil `bundle_id` makes two artifacts indistinguishable in an audit trail,
    /// and that is what shipped before.
    #[test]
    fn produced_bundles_carry_distinct_time_ordered_ids() {
        let ca = test_ca();
        let snapshot = test_snapshot();
        let config = GenerationConfig::default();

        let produce = || {
            let mut key = crate::EcdsaP256Signer::new(test_signing_key());
            let bytes = produce_bundle::<_, crate::EcdsaSignatureBytes>(
                &ca,
                &snapshot,
                &config,
                &mut key,
                |m| Ok(Sha256::digest(m).to_vec()),
                None,
            )
            .unwrap();
            ahu::Bundle::from_bytes(&bytes).unwrap().manifest.bundle_id
        };

        let first = produce();
        let second = produce();

        assert!(!first.is_nil(), "a produced bundle must be identifiable");
        assert_ne!(first, second, "each production run is its own artifact");
        assert_eq!(first.get_version_num(), 7, "UUIDv7, so ids sort by time");
        // v7's leading 48 bits are a millisecond timestamp, so the later run's
        // id must not sort before the earlier one.
        assert!(first.as_bytes()[..6] <= second.as_bytes()[..6]);
    }

    /// C12: a source that hands over one serial number in two spellings is
    /// refused with both named, in every CertID mode, before anything is
    /// signed or sealed.
    #[test]
    fn two_spellings_of_one_serial_are_refused() {
        let ca = test_ca();
        for compat in [
            CertIdCompat::Sha256Only,
            CertIdCompat::Sha1Only,
            CertIdCompat::Dual,
        ] {
            let mut snapshot = test_snapshot();
            snapshot
                .entries
                .insert(vec![0x00, 42u8], CertificateStatus::Good);
            let config = GenerationConfig {
                certid_compat: compat,
                ..Default::default()
            };
            let mut key = crate::EcdsaP256Signer::new(test_signing_key());
            let mut sealed = false;
            let err = produce_bundle::<_, crate::EcdsaSignatureBytes>(
                &ca,
                &snapshot,
                &config,
                &mut key,
                |m| {
                    sealed = true;
                    Ok(Sha256::digest(m).to_vec())
                },
                None,
            )
            .unwrap_err();
            match err {
                SignError::DuplicateCertId { serial_a, serial_b } => {
                    assert_eq!((serial_a.as_str(), serial_b.as_str()), ("002A", "2A"));
                }
                other => panic!("expected DuplicateCertId, got {other}"),
            }
            assert!(!sealed, "nothing may be sealed");
        }
    }

    #[test]
    fn produce_sha256_only_bundle() {
        let ca = test_ca();
        let snapshot = test_snapshot();
        let config = GenerationConfig {
            certid_compat: CertIdCompat::Sha256Only,
            ..Default::default()
        };
        let mut key = crate::EcdsaP256Signer::new(test_signing_key());

        let bundle_bytes = produce_bundle::<_, crate::EcdsaSignatureBytes>(
            &ca,
            &snapshot,
            &config,
            &mut key,
            |m| Ok(Sha256::digest(m).to_vec()),
            None,
        )
        .unwrap();

        let bundle = ahu::Bundle::from_bytes(&bundle_bytes).unwrap();
        let result = ahu::verify_structure(&bundle).unwrap();
        assert!(result.index_digest_ok);
        assert!(result.data_digest_ok);
        assert!(result.sort_order_ok);
        assert_eq!(bundle.manifest.entry_count, 3);
    }

    #[test]
    fn archive_cutoff_prunes_only_known_expired_entries() {
        let ca = test_ca();
        let now = crate::source::unix_now().unwrap();
        let mut entries = BTreeMap::new();
        entries.insert(vec![42u8], CertificateStatus::Good); // long expired -> pruned
        entries.insert(vec![100u8], CertificateStatus::Good); // no notAfter -> kept
        entries.insert(vec![0x01, 0x00], CertificateStatus::Good); // recently expired -> kept
        let mut not_after = BTreeMap::new();
        not_after.insert(vec![42u8], now - 100_000);
        not_after.insert(vec![0x01, 0x00], now); // within the cutoff window
        let snapshot = StatusSnapshot {
            entries,
            this_update: now,
            next_update: Some(now + 86400),
            not_after,
        };
        let config = GenerationConfig {
            certid_compat: CertIdCompat::Sha256Only, // one index entry per certificate
            archive_cutoff_secs: 10,
            ..Default::default()
        };
        let mut key = crate::EcdsaP256Signer::new(test_signing_key());

        let bundle_bytes = produce_bundle::<_, crate::EcdsaSignatureBytes>(
            &ca,
            &snapshot,
            &config,
            &mut key,
            |m| Ok(Sha256::digest(m).to_vec()),
            None,
        )
        .unwrap();

        let bundle = ahu::Bundle::from_bytes(&bundle_bytes).unwrap();
        // Serial 42 (expired 100_000s ago, cutoff 10s) is dropped; the unknown-expiry
        // entry and the recently-expired entry both survive.
        assert_eq!(bundle.manifest.entry_count, 2);
    }

    #[test]
    fn archive_cutoff_disabled_keeps_all_entries() {
        let ca = test_ca();
        let now = crate::source::unix_now().unwrap();
        let mut entries = BTreeMap::new();
        entries.insert(vec![42u8], CertificateStatus::Good);
        let mut not_after = BTreeMap::new();
        not_after.insert(vec![42u8], now - 100_000);
        let snapshot = StatusSnapshot {
            entries,
            this_update: now,
            next_update: Some(now + 86400),
            not_after,
        };
        let config = GenerationConfig {
            certid_compat: CertIdCompat::Sha256Only, // one index entry per certificate
            ..Default::default()                     // archive_cutoff_secs = 0
        };
        let mut key = crate::EcdsaP256Signer::new(test_signing_key());
        let bundle_bytes = produce_bundle::<_, crate::EcdsaSignatureBytes>(
            &ca,
            &snapshot,
            &config,
            &mut key,
            |m| Ok(Sha256::digest(m).to_vec()),
            None,
        )
        .unwrap();
        let bundle = ahu::Bundle::from_bytes(&bundle_bytes).unwrap();
        assert_eq!(bundle.manifest.entry_count, 1);
    }

    #[test]
    fn produce_dual_certid_bundle() {
        let ca = test_ca();
        let snapshot = test_snapshot();
        let config = GenerationConfig {
            certid_compat: CertIdCompat::Dual,
            ..Default::default()
        };
        let mut key = crate::EcdsaP256Signer::new(test_signing_key());

        let bundle_bytes = produce_bundle::<_, crate::EcdsaSignatureBytes>(
            &ca,
            &snapshot,
            &config,
            &mut key,
            |m| Ok(Sha256::digest(m).to_vec()),
            None,
        )
        .unwrap();

        let bundle = ahu::Bundle::from_bytes(&bundle_bytes).unwrap();
        let result = ahu::verify_structure(&bundle).unwrap();
        assert!(result.index_digest_ok);
        assert!(result.data_digest_ok);
        // 3 certs × 2 CertIDs each = 6 index records
        assert_eq!(bundle.manifest.entry_count, 6);
    }

    #[test]
    fn round_trip_lookup() {
        let ca = test_ca();
        let snapshot = test_snapshot();
        let config = GenerationConfig {
            certid_compat: CertIdCompat::Sha256Only,
            ..Default::default()
        };
        let mut key = crate::EcdsaP256Signer::new(test_signing_key());

        let bundle_bytes = produce_bundle::<_, crate::EcdsaSignatureBytes>(
            &ca,
            &snapshot,
            &config,
            &mut key,
            |m| Ok(Sha256::digest(m).to_vec()),
            None,
        )
        .unwrap();

        let bundle = ahu::Bundle::from_bytes(&bundle_bytes).unwrap();

        let sha256_oid = const_oid::ObjectIdentifier::new_unwrap("2.16.840.1.101.3.4.2.1");
        let name_hash = Sha256::digest(&ca.issuer_name_der);
        let key_hash = Sha256::digest(&ca.issuer_key_bytes);
        let serial = x509_cert::serial_number::SerialNumber::new(&[42u8]).unwrap();
        let cert_id = build_certid(sha256_oid, &name_hash, &key_hash, serial).unwrap();
        let certid_der = cert_id.to_der().unwrap();
        let entry_key: [u8; 32] = Sha256::digest(&certid_der).into();

        let response = bundle
            .lookup(&entry_key)
            .expect("entry for serial 42 not found");
        assert!(!response.is_empty());

        let ocsp_resp = <x509_ocsp::OcspResponse as Decode>::from_der(response)
            .expect("invalid OCSP response DER");
        assert_eq!(
            ocsp_resp.response_status,
            x509_ocsp::OcspResponseStatus::Successful
        );
    }

    fn large_snapshot(n: usize) -> StatusSnapshot {
        let mut entries = BTreeMap::new();
        for i in 0..n {
            let serial = (i as u32 + 1).to_be_bytes().to_vec();
            if i % 5 == 0 {
                entries.insert(
                    serial,
                    CertificateStatus::Revoked {
                        revocation_time: 1700000000,
                        reason: Some(CrlReason::Unspecified),
                    },
                );
            } else {
                entries.insert(serial, CertificateStatus::Good);
            }
        }
        StatusSnapshot {
            entries,
            this_update: crate::source::unix_now().unwrap(),
            next_update: Some(crate::source::unix_now().unwrap() + 86400),
            ..Default::default()
        }
    }

    #[test]
    fn batching_bucket_5_produces_correct_bundle() {
        let ca = test_ca();
        let snapshot = large_snapshot(10);
        let config = GenerationConfig {
            certid_compat: CertIdCompat::Sha256Only,
            bucket_size: 5,
            ..Default::default()
        };
        let mut key = crate::EcdsaP256Signer::new(test_signing_key());

        let bundle_bytes = produce_bundle::<_, crate::EcdsaSignatureBytes>(
            &ca,
            &snapshot,
            &config,
            &mut key,
            |m| Ok(Sha256::digest(m).to_vec()),
            None,
        )
        .unwrap();

        let bundle = ahu::Bundle::from_bytes(&bundle_bytes).unwrap();
        let result = ahu::verify_structure(&bundle).unwrap();
        assert!(result.index_digest_ok);
        assert!(result.data_digest_ok);
        assert!(result.sort_order_ok);
        // 10 entries, each with its own index record
        assert_eq!(bundle.manifest.entry_count, 10);
    }

    #[test]
    fn batching_preserves_lookup() {
        let ca = test_ca();
        let snapshot = large_snapshot(20);
        let config = GenerationConfig {
            certid_compat: CertIdCompat::Sha256Only,
            bucket_size: 5,
            ..Default::default()
        };
        let mut key = crate::EcdsaP256Signer::new(test_signing_key());

        let bundle_bytes = produce_bundle::<_, crate::EcdsaSignatureBytes>(
            &ca,
            &snapshot,
            &config,
            &mut key,
            |m| Ok(Sha256::digest(m).to_vec()),
            None,
        )
        .unwrap();

        let bundle = ahu::Bundle::from_bytes(&bundle_bytes).unwrap();

        let sha256_oid = const_oid::ObjectIdentifier::new_unwrap("2.16.840.1.101.3.4.2.1");
        let name_hash = Sha256::digest(&ca.issuer_name_der);
        let key_hash_val = Sha256::digest(&ca.issuer_key_bytes);

        // Verify every entry can be looked up and returns valid OCSP DER
        for i in 0..20u32 {
            let serial_bytes = (i + 1).to_be_bytes().to_vec();
            let serial = x509_cert::serial_number::SerialNumber::new(&serial_bytes).unwrap();
            let cert_id = build_certid(sha256_oid, &name_hash, &key_hash_val, serial).unwrap();
            let certid_der = cert_id.to_der().unwrap();
            let entry_key: [u8; 32] = Sha256::digest(&certid_der).into();

            let response = bundle
                .lookup(&entry_key)
                .unwrap_or_else(|| panic!("entry for serial {} not found", i + 1));
            assert!(!response.is_empty(), "empty response for serial {}", i + 1);

            let ocsp_resp = <x509_ocsp::OcspResponse as Decode>::from_der(response)
                .unwrap_or_else(|e| panic!("invalid DER for serial {}: {e}", i + 1));
            assert_eq!(
                ocsp_resp.response_status,
                x509_ocsp::OcspResponseStatus::Successful
            );
        }
    }

    /// Several signing threads produce the bundle one thread produces:
    /// the same records in the same order. ECDSA here is deterministic
    /// (RFC 6979), so the index and data sections must match byte for byte.
    #[test]
    fn signing_threads_do_not_change_the_bundle() {
        let ca = test_ca();
        let snapshot = large_snapshot(53);
        let key = crate::EcdsaP256Signer::new(test_signing_key());
        let sha256_oid = const_oid::ObjectIdentifier::new_unwrap("2.16.840.1.101.3.4.2.1");
        let sha1_oid = const_oid::ObjectIdentifier::new_unwrap("1.3.14.3.2.26");
        let responder_id = ResponderId::ByKey(
            OctetString::new(Sha1::digest(&ca.issuer_key_bytes).to_vec()).unwrap(),
        );
        let produced_at = ocsp_time(snapshot.this_update).unwrap();

        for (compat, bucket_size) in [
            (CertIdCompat::Sha256Only, 1),
            (CertIdCompat::Dual, 1),
            (CertIdCompat::Sha256Only, 7),
        ] {
            let config = GenerationConfig {
                certid_compat: compat,
                bucket_size,
                ..Default::default()
            };
            let prepared = prepare_entries(
                &snapshot,
                &config,
                &sha256_oid,
                &sha1_oid,
                &Sha256::digest(&ca.issuer_name_der),
                &Sha256::digest(&ca.issuer_key_bytes),
                &Sha1::digest(&ca.issuer_name_der),
                &Sha1::digest(&ca.issuer_key_bytes),
                ocsp_time(snapshot.this_update).unwrap(),
                snapshot.this_update + 3600,
            )
            .unwrap();
            let build = |threads: usize| {
                let mut manifest = ahu::Bundle::from_bytes(
                    &produce_bundle::<_, crate::EcdsaSignatureBytes>(
                        &ca,
                        &snapshot,
                        &config,
                        &mut crate::EcdsaP256Signer::new(test_signing_key()),
                        |m| Ok(Sha256::digest(m).to_vec()),
                        None,
                    )
                    .unwrap(),
                )
                .unwrap()
                .manifest;
                manifest.bundle_id = uuid::Uuid::nil();
                let mut builder = BundleBuilder::new(manifest);
                sign_and_add_entries(
                    &mut builder,
                    &prepared,
                    bucket_size,
                    threads,
                    &key,
                    &responder_id,
                    None,
                    produced_at,
                    0,
                )
                .unwrap();
                let bundle = ahu::Bundle::from_bytes(
                    &builder.build(|m| Ok(Sha256::digest(m).to_vec())).unwrap(),
                )
                .unwrap();
                (bundle.index, bundle.data)
            };
            let one = build(1);
            assert!(!one.0.is_empty());
            for threads in [2, 3, 8, 200] {
                assert!(
                    build(threads) == one,
                    "{compat:?} bucket {bucket_size} threads {threads}"
                );
            }
        }
    }

    /// The demo key behind a counter: the call numbered `fails_at` is
    /// refused, and with `then_panics` every call after it panics.
    struct Faulty {
        key: crate::EcdsaP256Signer,
        calls: std::sync::atomic::AtomicUsize,
        fails_at: usize,
        then_panics: bool,
    }

    impl Signer<crate::EcdsaSignatureBytes> for Faulty {
        fn try_sign(
            &self,
            msg: &[u8],
        ) -> std::result::Result<crate::EcdsaSignatureBytes, signature::Error> {
            let call = self.calls.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            // Long enough for the other threads to be told.
            std::thread::sleep(std::time::Duration::from_millis(5));
            if call == self.fails_at {
                return Err(signature::Error::new());
            }
            if call > self.fails_at && self.then_panics {
                panic!("the token went away");
            }
            self.key.try_sign(msg)
        }
    }

    impl DynSignatureAlgorithmIdentifier for Faulty {
        fn signature_algorithm_identifier(&self) -> spki::Result<AlgorithmIdentifierOwned> {
            self.key.signature_algorithm_identifier()
        }
    }

    fn sign_with(faulty: &Faulty, certificates: usize, threads: usize) -> Result<()> {
        let ca = test_ca();
        let snapshot = large_snapshot(certificates);
        let sha256_oid = const_oid::ObjectIdentifier::new_unwrap("2.16.840.1.101.3.4.2.1");
        let sha1_oid = const_oid::ObjectIdentifier::new_unwrap("1.3.14.3.2.26");
        let responder_id = ResponderId::ByKey(
            OctetString::new(Sha1::digest(&ca.issuer_key_bytes).to_vec()).unwrap(),
        );
        let config = GenerationConfig::default();
        let prepared = prepare_entries(
            &snapshot,
            &config,
            &sha256_oid,
            &sha1_oid,
            &Sha256::digest(&ca.issuer_name_der),
            &Sha256::digest(&ca.issuer_key_bytes),
            &Sha1::digest(&ca.issuer_name_der),
            &Sha1::digest(&ca.issuer_key_bytes),
            ocsp_time(snapshot.this_update).unwrap(),
            snapshot.this_update + 3600,
        )
        .unwrap();
        let manifest = ahu::Bundle::from_bytes(
            &produce_bundle::<_, crate::EcdsaSignatureBytes>(
                &ca,
                &large_snapshot(1),
                &config,
                &mut crate::EcdsaP256Signer::new(test_signing_key()),
                |m| Ok(Sha256::digest(m).to_vec()),
                None,
            )
            .unwrap(),
        )
        .unwrap()
        .manifest;
        let mut builder = BundleBuilder::new(manifest);
        sign_and_add_entries(
            &mut builder,
            &prepared,
            1,
            threads,
            faulty,
            &responder_id,
            None,
            ocsp_time(snapshot.this_update).unwrap(),
            0,
        )
    }

    /// When one signing thread fails the pass has failed, and the others
    /// stop asking the key for signatures nobody will use.
    #[test]
    fn a_failed_signing_thread_stops_the_others() {
        let faulty = Faulty {
            key: crate::EcdsaP256Signer::new(test_signing_key()),
            calls: 0.into(),
            fails_at: 0,
            then_panics: false,
        };
        assert!(sign_with(&faulty, 400, 4).is_err());
        let calls = faulty.calls.into_inner();
        assert!(calls < 40, "{calls} signatures asked for of 400");
    }

    /// A signing thread that panics is an error of the pass, whichever
    /// thread is found to have failed first.
    #[test]
    fn a_panic_in_a_signing_thread_is_an_error_not_a_panic() {
        let faulty = Faulty {
            key: crate::EcdsaP256Signer::new(test_signing_key()),
            calls: 0.into(),
            fails_at: 0,
            then_panics: true,
        };
        let outcome =
            std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| sign_with(&faulty, 8, 4)));
        assert!(
            matches!(outcome, Ok(Err(_))),
            "the pass panicked: {}",
            outcome.is_err()
        );
    }

    #[test]
    fn batching_reduces_data_size() {
        let ca = test_ca();
        let snapshot = large_snapshot(50);
        let mut key = crate::EcdsaP256Signer::new(test_signing_key());

        // Unbatched
        let config_1 = GenerationConfig {
            certid_compat: CertIdCompat::Sha256Only,
            bucket_size: 1,
            ..Default::default()
        };
        let unbatched = produce_bundle::<_, crate::EcdsaSignatureBytes>(
            &ca,
            &snapshot,
            &config_1,
            &mut key,
            |m| Ok(Sha256::digest(m).to_vec()),
            None,
        )
        .unwrap();

        // Batched with bucket_size=10
        let config_10 = GenerationConfig {
            certid_compat: CertIdCompat::Sha256Only,
            bucket_size: 10,
            ..Default::default()
        };
        let batched = produce_bundle::<_, crate::EcdsaSignatureBytes>(
            &ca,
            &snapshot,
            &config_10,
            &mut key,
            |m| Ok(Sha256::digest(m).to_vec()),
            None,
        )
        .unwrap();

        // Batched should be smaller (fewer signatures)
        assert!(
            batched.len() < unbatched.len(),
            "batched ({}) should be smaller than unbatched ({})",
            batched.len(),
            unbatched.len()
        );
    }

    #[test]
    fn produce_dual_bundle_round_trip() {
        let ca = test_ca();
        let snapshot = large_snapshot(5);
        let config = GenerationConfig {
            certid_compat: CertIdCompat::Sha256Only,
            ..Default::default()
        };

        let mut ecdsa_signer = crate::EcdsaP256Signer::new(test_signing_key());
        let mut ml_dsa_signer = crate::ml_dsa_87_signer(&[42u8; 32]);

        let bundle_bytes =
            produce_dual_bundle::<_, crate::EcdsaSignatureBytes, _, crate::MlDsaSignatureBytes>(
                &ca,
                &snapshot,
                &config,
                &mut ecdsa_signer,
                &mut ml_dsa_signer,
                ahu::ALG_DISC_ML_DSA_87,
                |m| Ok(Sha256::digest(m).to_vec()),
                None,
                None,
            )
            .unwrap();

        let bundle = ahu::Bundle::from_bytes(&bundle_bytes).unwrap();
        let result = ahu::verify_structure(&bundle).unwrap();
        assert!(result.index_digest_ok);
        assert!(result.data_digest_ok);
        assert!(result.sort_order_ok);

        assert_eq!(bundle.index.len(), 10, "5 serials × 2 algorithms");
    }

    #[test]
    fn dual_bundle_lookup_by_discriminator() {
        let ca = test_ca();
        let snapshot = large_snapshot(3);
        let config = GenerationConfig {
            certid_compat: CertIdCompat::Sha256Only,
            ..Default::default()
        };

        let mut ecdsa_signer = crate::EcdsaP256Signer::new(test_signing_key());
        let mut ml_dsa_signer = crate::ml_dsa_87_signer(&[7u8; 32]);

        let bundle_bytes =
            produce_dual_bundle::<_, crate::EcdsaSignatureBytes, _, crate::MlDsaSignatureBytes>(
                &ca,
                &snapshot,
                &config,
                &mut ecdsa_signer,
                &mut ml_dsa_signer,
                ahu::ALG_DISC_ML_DSA_87,
                |m| Ok(Sha256::digest(m).to_vec()),
                None,
                None,
            )
            .unwrap();

        let bundle = ahu::Bundle::from_bytes(&bundle_bytes).unwrap();

        let sha256_oid = const_oid::ObjectIdentifier::new_unwrap("2.16.840.1.101.3.4.2.1");
        let name_hash = Sha256::digest(&ca.issuer_name_der);
        let key_hash_val = Sha256::digest(&ca.issuer_key_bytes);

        let serial = x509_cert::serial_number::SerialNumber::new(&[1u8]).unwrap();
        let cert_id = build_certid(sha256_oid, &name_hash, &key_hash_val, serial).unwrap();
        let certid_der = cert_id.to_der().unwrap();
        let entry_key: [u8; 32] = Sha256::digest(&certid_der).into();

        let classical = bundle.lookup(&entry_key);
        assert!(classical.is_some(), "disc=0 lookup should find classical");

        let pq = bundle.lookup_preferred(&entry_key, &[ahu::ALG_DISC_ML_DSA_87]);
        assert!(pq.is_some(), "disc=4 lookup should find ML-DSA-87");

        assert_ne!(
            classical.unwrap().len(),
            pq.unwrap().len(),
            "classical and PQ responses should differ in size"
        );
    }
    #[test]
    fn source_expiry_caps_every_signed_entry_even_with_large_jitter() {
        let mut snapshot = test_snapshot();
        let end = crate::source::unix_now().unwrap() + 30;
        snapshot.next_update = Some(end);
        let config = GenerationConfig {
            jitter_secs: u64::MAX,
            ..Default::default()
        };
        let mut key = crate::EcdsaP256Signer::new(test_signing_key());
        let bytes = produce_bundle::<_, crate::EcdsaSignatureBytes>(
            &test_ca(),
            &snapshot,
            &config,
            &mut key,
            |_| Ok(vec![]),
            None,
        )
        .unwrap();
        let bundle = ahu::Bundle::from_bytes(&bytes).unwrap();
        assert!(bundle.manifest.window.next_update_max <= end);
        for entry in &bundle.index {
            let response = bundle.lookup(&entry.entry_key).unwrap();
            let response = x509_ocsp::OcspResponse::from_der(response).unwrap();
            let basic = x509_ocsp::BasicOcspResponse::from_der(
                response.response_bytes.unwrap().response.as_bytes(),
            )
            .unwrap();
            for single in basic.tbs_response_data.responses {
                assert!(single.next_update.unwrap().0.to_unix_duration().as_secs() <= end);
            }
        }
    }

    #[test]
    fn expired_source_is_rejected_before_signing() {
        let mut snapshot = test_snapshot();
        snapshot.this_update = 1;
        snapshot.next_update = Some(2);
        let mut key = crate::EcdsaP256Signer::new(test_signing_key());
        assert!(
            produce_bundle::<_, crate::EcdsaSignatureBytes>(
                &test_ca(),
                &snapshot,
                &GenerationConfig::default(),
                &mut key,
                |_| panic!("must not seal stale evidence"),
                None
            )
            .is_err()
        );
    }
}
