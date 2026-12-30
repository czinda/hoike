//! Pure bundle operations shared by the CLI and admin API: structural diff and
//! delta-chain application. These functions take parsed `Bundle`s and return
//! data structures — no printing, no filesystem, no `std::process::exit`. The
//! CLI formats the result for a terminal; the server serializes it to JSON.

use std::collections::{BTreeMap, HashSet};

#[cfg(test)]
use sha2::{Digest, Sha256};

use crate::bundle::{Bundle, BundleBuilder};
use crate::error::{AhuError, Result};
use crate::index::{self, IndexFlags};
use crate::manifest::BundleType;
use uuid::Uuid;

/// A single entry identified by its key plus algorithm discriminator. Dual-algorithm
/// bundles hold the same `entry_key` under different discriminators, so both fields
/// are needed to name an entry uniquely.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct EntryRef {
    pub entry_key: [u8; 32],
    pub discriminator: u16,
}

/// Structural difference between two bundles (A → B), computed over
/// `(entry_key, discriminator)` pairs. "Changed" means the key exists in both
/// but the response bytes differ.
#[derive(Debug, Clone)]
pub struct DiffResult {
    pub a_entry_count: usize,
    pub b_entry_count: usize,
    pub a_epochs: Vec<u64>,
    pub b_epochs: Vec<u64>,
    pub added: Vec<EntryRef>,
    pub removed: Vec<EntryRef>,
    pub changed: Vec<EntryRef>,
    pub unchanged: usize,
}

/// Compute the structural diff of two bundles. Never fails: it only reads the
/// already-parsed index and data sections.
pub fn diff(a: &Bundle, b: &Bundle) -> DiffResult {
    let a_keys: HashSet<([u8; 32], u16)> = a
        .index
        .iter()
        .map(|r| (r.entry_key, r.discriminator))
        .collect();
    let b_keys: HashSet<([u8; 32], u16)> = b
        .index
        .iter()
        .map(|r| (r.entry_key, r.discriminator))
        .collect();

    let to_ref = |(entry_key, discriminator): &([u8; 32], u16)| EntryRef {
        entry_key: *entry_key,
        discriminator: *discriminator,
    };

    let added: Vec<EntryRef> = b_keys.difference(&a_keys).map(to_ref).collect();
    let removed: Vec<EntryRef> = a_keys.difference(&b_keys).map(to_ref).collect();

    let mut changed = Vec::new();
    let mut unchanged = 0usize;
    for pair @ (key, disc) in a_keys.intersection(&b_keys) {
        let a_data = index::binary_search_with_discriminator(&a.index, key, *disc)
            .and_then(|idx| a.entry_at(idx));
        let b_data = index::binary_search_with_discriminator(&b.index, key, *disc)
            .and_then(|idx| b.entry_at(idx));
        if a_data != b_data {
            changed.push(to_ref(pair));
        } else {
            unchanged += 1;
        }
    }

    DiffResult {
        a_entry_count: a.index.len(),
        b_entry_count: b.index.len(),
        a_epochs: a.manifest.ca_scopes.iter().map(|s| s.epoch).collect(),
        b_epochs: b.manifest.ca_scopes.iter().map(|s| s.epoch).collect(),
        added,
        removed,
        changed,
        unchanged,
    }
}

/// Per-delta application statistics.
#[derive(Debug, Clone)]
pub struct DeltaStat {
    pub added: usize,
    pub replaced: usize,
    pub removed: usize,
    /// The delta's `chain_length` exceeded the recommended maximum (24).
    pub chain_length_warning: bool,
}

/// Result of materializing a base bundle plus an ordered chain of deltas.
#[derive(Debug, Clone)]
pub struct ApplyResult {
    /// Serialized full bundle bytes.
    pub bytes: Vec<u8>,
    pub entry_count: usize,
    /// Epoch assigned to the materialized bundle's scopes (max seen + 1).
    pub final_epoch: u64,
    pub deltas: Vec<DeltaStat>,
}

/// Recommended maximum delta-chain length before a full re-base is advised.
pub const MAX_CHAIN_LENGTH: u64 = 24;

/// Apply an ordered chain of delta bundles onto a full base bundle, producing a
/// materialized full bundle. Verifies the continuity chain (base digest, then
/// `prev_manifest_digest` links) and rejects type mismatches. Callers are
/// responsible for authenticating inputs against their configured trust policy.
/// Output is an UNSIGNED INTERMEDIATE, with an empty seal; it must be sealed
/// before installation on an authenticated responder.
pub fn apply(base: &Bundle, deltas: &[Bundle]) -> Result<ApplyResult> {
    apply_sealed(base, deltas, |_| Ok(Vec::new()))
}

/// Materialize a delta chain and authenticate its final manifest using `seal_fn`.
/// The caller must authenticate every input and authorize the output signer.
pub fn apply_sealed<F>(base: &Bundle, deltas: &[Bundle], seal_fn: F) -> Result<ApplyResult>
where
    F: FnOnce(&[u8]) -> Result<Vec<u8>>,
{
    crate::verify_structure(base)?;
    if base.manifest.bundle_type != BundleType::Full {
        return Err(AhuError::InvalidOperation(
            "base bundle must be a full bundle, not a delta".into(),
        ));
    }

    // Working set keyed by (entry_key, discriminator) so dual-algorithm entries
    // are tracked independently.
    type RetainedEntry = (Vec<u8>, IndexFlags, crate::Window);
    let mut working_set: BTreeMap<([u8; 32], u16), RetainedEntry> = BTreeMap::new();
    for record in &base.index {
        if let Some(data) = base.entry_bytes(record) {
            working_set.insert(
                (record.entry_key, record.discriminator),
                (data.to_vec(), record.flags, base.manifest.window.clone()),
            );
        }
    }

    let base_manifest_digest = crate::manifest_digest(&base.manifest_bytes);
    let mut prev_manifest_digest = base_manifest_digest;
    let mut max_epoch = base
        .manifest
        .ca_scopes
        .iter()
        .map(|s| s.epoch)
        .max()
        .unwrap_or(0);

    let mut stats = Vec::with_capacity(deltas.len());

    for (i, delta) in deltas.iter().enumerate() {
        if delta.manifest.bundle_type != BundleType::Delta {
            return Err(AhuError::InvalidOperation(format!(
                "delta {} is a full bundle, expected a delta",
                i + 1
            )));
        }

        crate::verify_structure(delta)?;
        if delta.manifest.continuity.base_manifest_digest != Some(base_manifest_digest) {
            return Err(AhuError::InvalidOperation(format!(
                "delta {} base_manifest_digest does not match base bundle",
                i + 1
            )));
        }
        let scopes = |bundle: &Bundle| {
            bundle
                .manifest
                .ca_scopes
                .iter()
                .map(|scope| {
                    (
                        scope.hash_algorithm.clone(),
                        scope.issuer_name_hash.clone(),
                        scope.issuer_key_hash.clone(),
                    )
                })
                .collect::<std::collections::BTreeSet<_>>()
        };
        if delta.manifest.producer_id != base.manifest.producer_id || scopes(delta) != scopes(base)
        {
            return Err(AhuError::InvalidOperation(format!(
                "delta {} producer/CA scopes do not match base",
                i + 1
            )));
        }
        // Every delta must chain from its predecessor.
        if let Some(ref prev_digest) = delta.manifest.continuity.prev_manifest_digest {
            if *prev_digest != prev_manifest_digest {
                return Err(AhuError::InvalidOperation(format!(
                    "delta {} prev_manifest_digest chain broken (expected {}, got {})",
                    i + 1,
                    hex::encode(prev_manifest_digest),
                    hex::encode(prev_digest),
                )));
            }
        }

        let chain_length_warning = delta.manifest.continuity.chain_length > MAX_CHAIN_LENGTH;

        let mut added = 0usize;
        let mut replaced = 0usize;
        let mut removed = 0usize;

        for record in &delta.index {
            let key = (record.entry_key, record.discriminator);
            if record.flags.contains(IndexFlags::TOMBSTONE) {
                if working_set.remove(&key).is_some() {
                    removed += 1;
                }
            } else if let Some(data) = delta.entry_bytes(record) {
                if working_set
                    .insert(
                        key,
                        (data.to_vec(), record.flags, delta.manifest.window.clone()),
                    )
                    .is_some()
                {
                    replaced += 1;
                } else {
                    added += 1;
                }
            }
        }

        for scope in &delta.manifest.ca_scopes {
            max_epoch = max_epoch.max(scope.epoch);
        }
        prev_manifest_digest = crate::manifest_digest(&delta.manifest_bytes);

        stats.push(DeltaStat {
            added,
            replaced,
            removed,
            chain_length_warning,
        });
    }

    // Build the materialized full bundle from the base manifest.
    let mut manifest = base.manifest.clone();
    manifest.bundle_type = BundleType::Full;
    manifest.continuity.chain_length = 0;
    manifest.continuity.prev_manifest_digest = Some(prev_manifest_digest);
    manifest.continuity.base_manifest_digest = None;
    // The materialized bundle is a different bundle from its base, so it must
    // not carry the base's identity — two distinct artifacts answering to one
    // `bundle_id` is exactly what makes an incident harder to reconstruct. It
    // is derived, not random: `apply` is a pure function, so the id comes from
    // the chain head digest (UUIDv8, the version reserved for
    // application-defined layouts) and every replay of the same chain produces
    // the same identity.
    let mut derived = [0u8; 16];
    derived.copy_from_slice(&prev_manifest_digest[..16]);
    manifest.bundle_id = Uuid::new_v8(derived);

    let final_epoch = max_epoch
        .checked_add(1)
        .ok_or_else(|| AhuError::InvalidOperation("epoch exhausted".into()))?;
    for scope in &mut manifest.ca_scopes {
        scope.epoch = final_epoch;
    }

    // Retained payloads carry their source validity envelope. Taking the
    // earliest expiry is conservative even for batched/multi-algorithm data;
    // replaced and tombstoned payloads no longer constrain the result.
    if !working_set.is_empty() {
        let windows: Vec<_> = working_set.values().map(|(_, _, w)| w).collect();
        if windows
            .iter()
            .any(|w| w.this_update_min > w.next_update_min || w.next_update_min > w.next_update_max)
        {
            return Err(AhuError::InvalidOperation(
                "inconsistent source validity window".into(),
            ));
        }
        manifest.window.this_update_min = windows.iter().map(|w| w.this_update_min).min().unwrap();
        manifest.window.produced_at = windows.iter().map(|w| w.produced_at).max().unwrap();
        let expires = windows.iter().map(|w| w.next_update_min).min().unwrap();
        if manifest.window.produced_at >= expires {
            return Err(AhuError::InvalidOperation(
                "retained response validity windows do not overlap".into(),
            ));
        }
        manifest.window.next_update_min = expires;
        manifest.window.next_update_max = expires;
    }
    let mut builder = BundleBuilder::new(manifest);
    for ((entry_key, disc), (data, _flags, _window)) in &working_set {
        builder.add_entry_with_discriminator(*entry_key, *disc, data.clone());
    }

    let bytes = builder.build(seal_fn)?;
    let entry_count = working_set.len();

    Ok(ApplyResult {
        bytes,
        entry_count,
        final_epoch,
        deltas: stats,
    })
}

/// Manifest extension of a delta: the complete manifest of the full bundle
/// the delta produces when applied to its base.
pub const EXT_TARGET_MANIFEST: &str = "ahu.delta.target-manifest";
/// Manifest extension of a delta: the seal over that manifest.
pub const EXT_TARGET_SEAL: &str = "ahu.delta.target-seal";

/// What names a record in a bundle: its entry key and discriminator.
pub type RecordKey = ([u8; 32], u16);

fn scope_identities(
    manifest: &crate::Manifest,
) -> std::collections::BTreeSet<(Vec<u8>, Vec<u8>, Vec<u8>)> {
    manifest
        .ca_scopes
        .iter()
        .map(|scope| {
            (
                scope.hash_algorithm.clone(),
                scope.issuer_name_hash.clone(),
                scope.issuer_key_hash.clone(),
            )
        })
        .collect()
}

fn same_lineage(a: &crate::Manifest, b: &crate::Manifest) -> bool {
    a.producer_id == b.producer_id && scope_identities(a) == scope_identities(b)
}

fn records_of(bundle: &Bundle) -> Result<BTreeMap<RecordKey, (IndexFlags, &[u8])>> {
    let mut out = BTreeMap::new();
    for record in &bundle.index {
        let data = bundle.entry_bytes(record).ok_or_else(|| {
            AhuError::InvalidOperation("an index record points outside the data section".into())
        })?;
        out.insert(
            (record.entry_key, record.discriminator),
            (record.flags, data),
        );
    }
    Ok(out)
}

fn extension_bytes<'a>(manifest: &'a crate::Manifest, name: &str) -> Option<&'a [u8]> {
    manifest
        .extensions
        .as_ref()?
        .iter()
        .find(|(key, _)| key == name)
        .and_then(|(_, value)| value.as_bytes())
        .map(Vec::as_slice)
}

/// What a delta says about itself, before anything is applied.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DeltaLink {
    /// Manifest digest of the full bundle the delta applies to.
    pub base: [u8; 32],
    /// Manifest digest of the full bundle it produces.
    pub target: [u8; 32],
}

/// Read a delta's base and target. `Ok(None)` for a delta that names no
/// target (one written for [`apply`], not for [`materialize`]).
pub fn delta_link(delta: &Bundle) -> Result<Option<DeltaLink>> {
    if delta.manifest.bundle_type != BundleType::Delta {
        return Err(AhuError::InvalidOperation("not a delta bundle".into()));
    }
    let Some(base) = delta.manifest.continuity.base_manifest_digest else {
        return Err(AhuError::InvalidOperation("the delta names no base".into()));
    };
    Ok(
        extension_bytes(&delta.manifest, EXT_TARGET_MANIFEST).map(|target| DeltaLink {
            base,
            target: crate::manifest_digest(target),
        }),
    )
}

/// The manifest and seal of the bundle a delta produces, as the delta
/// carries them: `(manifest, seal)`. `None` when either is missing. Neither
/// is checked here; [`materialize`] holds the delta's records to the
/// manifest, and the caller's admission holds the manifest to the seal.
pub fn delta_target(delta: &Bundle) -> Option<(&[u8], &[u8])> {
    Some((
        extension_bytes(&delta.manifest, EXT_TARGET_MANIFEST)?,
        extension_bytes(&delta.manifest, EXT_TARGET_SEAL)?,
    ))
}

/// Build the full bundle that results from laying `patch` over `base`: every
/// record of `base` that `patch` does not replace, and every record of
/// `patch`. Both are full bundles of one producer and CA; `patch` is the
/// newer generation, and its manifest — epoch, identity, continuity — becomes
/// the result's, with the validity window widened to cover the records kept
/// from `base`.
///
/// This is how a signer makes a generation that differs from the last one in
/// a few records without signing the rest again. The caller authenticates
/// both inputs; `seal_fn` seals the result.
pub fn overlay<F>(base: &Bundle, patch: &Bundle, seal_fn: F) -> Result<Vec<u8>>
where
    F: FnOnce(&[u8]) -> Result<Vec<u8>>,
{
    check_same_responder_and_newer(base, patch)?;
    let (b, p) = (&base.manifest.window, &patch.manifest.window);
    if p.produced_at >= b.next_update_min {
        return Err(AhuError::InvalidOperation(
            "the base's responses are no longer valid".into(),
        ));
    }

    let mut records = records_of(base)?;
    records.extend(records_of(patch)?);

    let mut manifest = patch.manifest.clone();
    manifest.window = crate::Window {
        produced_at: p.produced_at.max(b.produced_at),
        this_update_min: p.this_update_min.min(b.this_update_min),
        next_update_min: p.next_update_min.min(b.next_update_min),
        next_update_max: p.next_update_max.max(b.next_update_max),
    };
    let mut builder = BundleBuilder::new(manifest);
    for ((entry_key, discriminator), (flags, data)) in records {
        builder.add_record(entry_key, discriminator, flags, data.to_vec());
    }
    builder.build(seal_fn)
}

/// The validity of the records [`carry_forward`] keeps, as their producer
/// read it from the responses themselves.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct KeptValidity {
    /// Earliest `thisUpdate` among them.
    pub this_update_min: u64,
    /// Earliest `nextUpdate` among them.
    pub next_update_min: u64,
    /// Latest `nextUpdate` among them.
    pub next_update_max: u64,
}

/// Build the full bundle that holds the records of `base` named in `keep`
/// and every record of `patch`: the next generation of a CA when only some
/// of its responses were signed again. A record of `base` not in `keep` is
/// dropped; one that `patch` also carries is replaced.
///
/// `patch` is the newer generation and its manifest becomes the result's.
/// The validity window covers both parts: `kept` is the validity of the
/// records kept, which this crate cannot read (it does not parse OCSP) and
/// the caller therefore states. The latest revocation time on record is the
/// later of the two bundles'.
///
/// The caller authenticates both inputs and decides which records are still
/// right to serve; `seal_fn` seals the result.
pub fn carry_forward<F>(
    base: &Bundle,
    patch: &Bundle,
    keep: &std::collections::BTreeSet<RecordKey>,
    kept: KeptValidity,
    seal_fn: F,
) -> Result<Vec<u8>>
where
    F: FnOnce(&[u8]) -> Result<Vec<u8>>,
{
    check_same_responder_and_newer(base, patch)?;
    let p = &patch.manifest.window;
    let mut records = records_of(base)?;
    records.retain(|key, _| keep.contains(key));
    if records.len() != keep.len() {
        return Err(AhuError::InvalidOperation(
            "a record to keep is not in the base".into(),
        ));
    }
    let kept_any = !records.is_empty();
    if kept_any
        && (kept.next_update_min <= p.produced_at
            || kept.this_update_min > p.produced_at
            || kept.next_update_max < kept.next_update_min)
    {
        return Err(AhuError::InvalidOperation(
            "the records to keep are not valid at the new generation's time".into(),
        ));
    }
    let signed_any = !patch.index.is_empty();
    records.extend(records_of(patch)?);

    let mut manifest = patch.manifest.clone();
    manifest.window = match (kept_any, signed_any) {
        (true, true) => crate::Window {
            produced_at: p.produced_at,
            this_update_min: p.this_update_min.min(kept.this_update_min),
            next_update_min: p.next_update_min.min(kept.next_update_min),
            next_update_max: p.next_update_max.max(kept.next_update_max),
        },
        (true, false) => crate::Window {
            produced_at: p.produced_at,
            this_update_min: kept.this_update_min,
            next_update_min: kept.next_update_min,
            next_update_max: kept.next_update_max,
        },
        (false, _) => p.clone(),
    };
    if let Some(newest) = base
        .manifest
        .newest_revocation()
        .max(patch.manifest.newest_revocation())
    {
        manifest.set_newest_revocation(newest);
    }
    let mut builder = BundleBuilder::new(manifest);
    for ((entry_key, discriminator), (flags, data)) in records {
        builder.add_record(entry_key, discriminator, flags, data.to_vec());
    }
    builder.build(seal_fn)
}

/// What [`overlay`] and [`carry_forward`] both require of their inputs: two
/// full bundles of one producer, CA and responder, the second the newer.
fn check_same_responder_and_newer(base: &Bundle, patch: &Bundle) -> Result<()> {
    crate::verify_structure(base)?;
    crate::verify_structure(patch)?;
    if base.manifest.bundle_type != BundleType::Full
        || patch.manifest.bundle_type != BundleType::Full
    {
        return Err(AhuError::InvalidOperation(
            "overlay takes two full bundles".into(),
        ));
    }
    if !same_lineage(&base.manifest, &patch.manifest) {
        return Err(AhuError::InvalidOperation(
            "the two bundles are not of the same producer and CA scopes".into(),
        ));
    }
    // The result's manifest describes every response in it, kept or new, so
    // both must come from one responder identity and algorithm.
    let responder = |manifest: &crate::Manifest| {
        let mut scopes: Vec<_> = manifest
            .ca_scopes
            .iter()
            .map(|s| {
                (
                    s.issuer_key_hash.clone(),
                    s.hash_algorithm.clone(),
                    s.responder_id.clone(),
                    s.responder_chain.clone(),
                    s.signature_algorithm.clone(),
                )
            })
            .collect();
        scopes.sort_by(|a, b| (&a.0, &a.1).cmp(&(&b.0, &b.1)));
        scopes
    };
    if responder(&base.manifest) != responder(&patch.manifest) {
        return Err(AhuError::InvalidOperation(
            "the two bundles were not signed by the same responder".into(),
        ));
    }
    let base_epoch = base.manifest.ca_scopes.iter().map(|s| s.epoch).max();
    let patch_epoch = patch.manifest.ca_scopes.iter().map(|s| s.epoch).min();
    if patch_epoch <= base_epoch {
        return Err(AhuError::InvalidOperation(
            "the newer bundle's epoch is not above the base's".into(),
        ));
    }
    Ok(())
}

/// Build the delta that turns `base` into `target`: the records `target`
/// adds or changes, a tombstone for each record it drops, and — in the
/// manifest's extensions — `target`'s own manifest and seal, so that
/// [`materialize`] gives back `target` itself, byte for byte.
///
/// The delta carries `target`'s scopes and epoch. `seal_fn` seals the delta;
/// that seal is not what a reader relies on, since what it installs is
/// `target`, under `target`'s seal.
pub fn build_delta<F>(base: &Bundle, target: &Bundle, seal_fn: F) -> Result<Vec<u8>>
where
    F: FnOnce(&[u8]) -> Result<Vec<u8>>,
{
    crate::verify_structure(base)?;
    crate::verify_structure(target)?;
    if base.manifest.bundle_type != BundleType::Full
        || target.manifest.bundle_type != BundleType::Full
    {
        return Err(AhuError::InvalidOperation(
            "a delta is built from two full bundles".into(),
        ));
    }
    if !same_lineage(&base.manifest, &target.manifest) {
        return Err(AhuError::InvalidOperation(
            "the two bundles are not of the same producer and CA scopes".into(),
        ));
    }
    let base_epoch = base.manifest.ca_scopes.iter().map(|s| s.epoch).max();
    let target_epoch = target.manifest.ca_scopes.iter().map(|s| s.epoch).min();
    if target_epoch <= base_epoch {
        return Err(AhuError::InvalidOperation(
            "the target's epoch is not above the base's".into(),
        ));
    }

    let base_digest = crate::manifest_digest(&base.manifest_bytes);
    let target_digest = crate::manifest_digest(&target.manifest_bytes);
    let old = records_of(base)?;
    let new = records_of(target)?;

    let mut manifest = target.manifest.clone();
    manifest.bundle_type = BundleType::Delta;
    manifest.continuity = crate::Continuity {
        prev_manifest_digest: Some(base_digest),
        base_manifest_digest: Some(base_digest),
        chain_length: 1,
    };
    // One delta per (base, target), and a pure function of the two.
    let mut id = [0u8; 16];
    for (i, byte) in id.iter_mut().enumerate() {
        *byte = base_digest[i] ^ target_digest[i + 16];
    }
    manifest.bundle_id = Uuid::new_v8(id);
    manifest.extensions = Some(vec![
        (
            EXT_TARGET_MANIFEST.to_owned(),
            ciborium::Value::Bytes(target.manifest_bytes.clone()),
        ),
        (
            EXT_TARGET_SEAL.to_owned(),
            ciborium::Value::Bytes(target.seal_bytes.clone()),
        ),
    ]);

    let mut builder = BundleBuilder::new(manifest);
    for (key, (flags, data)) in &new {
        if old.get(key) != Some(&(*flags, *data)) {
            builder.add_record(key.0, key.1, *flags, data.to_vec());
        }
    }
    for key in old.keys() {
        if !new.contains_key(key) {
            builder.add_tombstone(key.0, key.1);
        }
    }
    builder.build(seal_fn)
}

/// Apply a delta from [`build_delta`] to its base and return the full bundle
/// it stands for — the same bytes the producer holds, with the producer's
/// seal over the same manifest.
///
/// Nothing here is trusted and nothing needs to be: the result is an
/// ordinary sealed full bundle, and the caller admits it exactly as it would
/// admit that bundle from a file. A delta that does not reproduce the
/// manifest it names is refused.
pub fn materialize(base: &Bundle, delta: &Bundle) -> Result<Vec<u8>> {
    crate::verify_structure(base)?;
    crate::verify_structure(delta)?;
    if base.manifest.bundle_type != BundleType::Full {
        return Err(AhuError::InvalidOperation(
            "base bundle must be a full bundle, not a delta".into(),
        ));
    }
    let link = delta_link(delta)?.ok_or_else(|| {
        AhuError::InvalidOperation("the delta does not carry the manifest it produces".into())
    })?;
    if link.base != crate::manifest_digest(&base.manifest_bytes) {
        return Err(AhuError::InvalidOperation(
            "the delta applies to a different base".into(),
        ));
    }
    let target_manifest_bytes = extension_bytes(&delta.manifest, EXT_TARGET_MANIFEST)
        .expect("delta_link found the extension");
    let target_seal = extension_bytes(&delta.manifest, EXT_TARGET_SEAL).ok_or_else(|| {
        AhuError::InvalidOperation("the delta does not carry the seal of what it produces".into())
    })?;
    let target = crate::Manifest::from_cbor(target_manifest_bytes)?;
    if target.bundle_type != BundleType::Full {
        return Err(AhuError::InvalidOperation(
            "the delta does not produce a full bundle".into(),
        ));
    }
    if !same_lineage(&base.manifest, &target) || !same_lineage(&base.manifest, &delta.manifest) {
        return Err(AhuError::InvalidOperation(
            "delta producer/CA scopes do not match base".into(),
        ));
    }

    // The delta is not authenticated, and nothing below is checked against
    // the seal until the whole bundle is rebuilt. Its index may not claim
    // more payload than its data section holds: a record's payload once, and
    // one shared by `ALIAS` records once however many share it — what the
    // layout rules of §2 write. Without this, many records over one range
    // have the reader write that range out once for each.
    let mut shared = std::collections::BTreeSet::new();
    let mut claimed = 0u64;
    for record in &delta.index {
        if record.is_tombstone()
            || (record.is_alias() && !shared.insert((record.data_offset, record.data_length)))
        {
            continue;
        }
        claimed = claimed.saturating_add(u64::from(record.data_length));
    }
    if claimed > delta.data.len() as u64 {
        return Err(AhuError::InvalidOperation(format!(
            "the delta's records claim more payload than its data section holds \
             ({claimed} bytes of {})",
            delta.data.len()
        )));
    }

    let mut records: BTreeMap<RecordKey, (IndexFlags, &[u8])> = records_of(base)?;
    for record in &delta.index {
        let key = (record.entry_key, record.discriminator);
        if record.flags.contains(IndexFlags::TOMBSTONE) {
            records.remove(&key);
        } else {
            let data = delta.entry_bytes(record).ok_or_else(|| {
                AhuError::InvalidOperation("an index record points outside the data section".into())
            })?;
            records.insert(key, (record.flags, data));
        }
    }

    // No copy of a payload is made until the output is written, so what
    // this holds is the base, the delta and the bundle rebuilt from them.
    let mut builder = BundleBuilder::new(target);
    for ((entry_key, discriminator), (flags, data)) in records {
        builder.add_record_borrowed(entry_key, discriminator, flags, data);
    }
    // The builder writes the index and data digests it computed into the
    // manifest. If the result is the named manifest, bit for bit, then the
    // records are the ones that manifest — and the seal over it — commit to.
    builder.build(|rebuilt| {
        if rebuilt != target_manifest_bytes {
            return Err(AhuError::InvalidOperation(
                "applying the delta does not reproduce the bundle it names".into(),
            ));
        }
        Ok(target_seal.to_vec())
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::manifest::{
        CaScope, Completeness, Continuity, Integrity, Manifest, ResponderId, ResponderIdType,
        Window,
    };
    use uuid::Uuid;

    /// Build a bare manifest of the given type/epoch. Continuity is filled in by
    /// the caller for delta cases.
    fn manifest(bundle_type: BundleType, epoch: u64) -> Manifest {
        Manifest {
            format_version: 1,
            bundle_id: Uuid::nil(),
            producer_id: "test".into(),
            created_at: 1700000000,
            bundle_type,
            ca_scopes: vec![CaScope {
                hash_algorithm: vec![0x01],
                issuer_name_hash: vec![0xAA; 32],
                issuer_key_hash: vec![0xBB; 32],
                epoch,
                responder_id: ResponderId {
                    id_type: ResponderIdType::ByKey,
                    value: vec![0xCC; 20],
                },
                responder_chain: None,
                signature_algorithm: vec![0x02],
                completeness: Completeness::AuthoritativeComplete,
            }],
            window: Window {
                produced_at: 1700000000,
                this_update_min: 1700000000,
                next_update_min: 1700086400,
                next_update_max: 1700093600,
            },
            integrity: Integrity {
                index_digest: [0; 32],
                data_digest: [0; 32],
            },
            entry_count: 0,
            continuity: Continuity {
                prev_manifest_digest: None,
                base_manifest_digest: None,
                chain_length: 0,
            },
            shard: None,
            compression: None,
            extensions: None,
        }
    }

    fn seal(m: &[u8]) -> Result<Vec<u8>> {
        Ok(Sha256::digest(m).to_vec())
    }

    // Keep mutated test manifests consistent so operation-specific checks,
    // rather than a representation mismatch, determine their outcomes.
    fn reseal(bundle: &mut Bundle) {
        bundle.manifest_bytes = bundle.manifest.to_cbor();
        bundle.seal_bytes = seal(&bundle.manifest_bytes).unwrap();
        *bundle = Bundle::from_bytes(&bundle.to_bytes().unwrap()).unwrap();
    }

    fn key(byte: u8) -> [u8; 32] {
        [byte; 32]
    }

    /// Build a full base bundle with the given (key_byte, response) entries.
    fn full_bundle(epoch: u64, entries: &[(u8, &[u8])]) -> Bundle {
        let mut builder = BundleBuilder::new(manifest(BundleType::Full, epoch));
        for (k, resp) in entries {
            builder.add_entry(key(*k), resp.to_vec());
        }
        let bytes = builder.build(seal).unwrap();
        Bundle::from_bytes(&bytes).unwrap()
    }

    #[test]
    fn diff_detects_added_removed_changed() {
        // A: {1 => "old", 2 => "same"}   B: {2 => "same", 3 => "new"} with 1 changed dropped.
        let a = full_bundle(1, &[(1, b"one"), (2, b"same")]);
        // B replaces key 2's payload, drops key 1, adds key 3.
        let b = full_bundle(2, &[(2, b"CHANGED"), (3, b"three")]);

        let d = diff(&a, &b);
        assert_eq!(d.a_entry_count, 2);
        assert_eq!(d.b_entry_count, 2);
        assert_eq!(d.a_epochs, vec![1]);
        assert_eq!(d.b_epochs, vec![2]);

        assert_eq!(d.added.len(), 1, "key 3 added");
        assert_eq!(d.added[0].entry_key, key(3));
        assert_eq!(d.removed.len(), 1, "key 1 removed");
        assert_eq!(d.removed[0].entry_key, key(1));
        assert_eq!(d.changed.len(), 1, "key 2 payload changed");
        assert_eq!(d.changed[0].entry_key, key(2));
        assert_eq!(d.unchanged, 0);
    }

    #[test]
    fn diff_identical_bundles_all_unchanged() {
        let a = full_bundle(1, &[(1, b"one"), (2, b"two")]);
        let b = full_bundle(1, &[(1, b"one"), (2, b"two")]);
        let d = diff(&a, &b);
        assert!(d.added.is_empty());
        assert!(d.removed.is_empty());
        assert!(d.changed.is_empty());
        assert_eq!(d.unchanged, 2);
    }

    /// Build a delta that chains from `prev` (which may be the base or a prior
    /// delta), setting continuity digests correctly.
    fn delta_from(
        prev: &Bundle,
        base: &Bundle,
        epoch: u64,
        chain_length: u64,
        adds: &[(u8, &[u8])],
        tombstones: &[u8],
    ) -> Bundle {
        let mut m = manifest(BundleType::Delta, epoch);
        m.continuity.base_manifest_digest = Some(crate::manifest_digest(&base.manifest_bytes));
        m.continuity.prev_manifest_digest = Some(crate::manifest_digest(&prev.manifest_bytes));
        m.continuity.chain_length = chain_length;
        let mut builder = BundleBuilder::new(m);
        for (k, resp) in adds {
            builder.add_entry(key(*k), resp.to_vec());
        }
        for k in tombstones {
            builder.add_tombstone(key(*k), 0);
        }
        let bytes = builder.build(seal).unwrap();
        Bundle::from_bytes(&bytes).unwrap()
    }

    #[test]
    fn apply_single_delta_add_replace_remove() {
        let base = full_bundle(5, &[(1, b"one"), (2, b"two")]);
        // Delta: replace 1, remove 2, add 3.
        let delta = delta_from(&base, &base, 6, 1, &[(1, b"ONE"), (3, b"three")], &[2]);

        let result = apply(&base, &[delta]).unwrap();
        assert_eq!(result.entry_count, 2, "one + three remain (two tombstoned)");
        assert_eq!(result.final_epoch, 7, "max epoch (6) + 1");
        assert_eq!(result.deltas.len(), 1);
        assert_eq!(result.deltas[0].added, 1, "key 3");
        assert_eq!(result.deltas[0].replaced, 1, "key 1");
        assert_eq!(result.deltas[0].removed, 1, "key 2");
        assert!(!result.deltas[0].chain_length_warning);

        // The materialized bundle must parse and reflect the applied changes.
        let materialized = Bundle::from_bytes(&result.bytes).unwrap();
        assert_eq!(materialized.manifest.bundle_type, BundleType::Full);
        assert_eq!(materialized.index.len(), 2);
        let idx1 =
            index::binary_search_with_discriminator(&materialized.index, &key(1), 0).unwrap();
        assert_eq!(materialized.entry_at(idx1), Some(&b"ONE"[..]));
        assert!(index::binary_search_with_discriminator(&materialized.index, &key(2), 0).is_none());
    }

    /// The materialized bundle is a distinct artifact, so it must not answer to
    /// the base bundle's identity — and because `apply` is pure, replaying the
    /// same chain must reproduce the same identity.
    #[test]
    fn applied_bundle_gets_its_own_derived_identity() {
        let base = full_bundle(5, &[(1, b"one")]);
        let delta = delta_from(&base, &base, 6, 1, &[(2, b"two")], &[]);

        let first = Bundle::from_bytes(&apply(&base, std::slice::from_ref(&delta)).unwrap().bytes)
            .unwrap()
            .manifest
            .bundle_id;
        let again = Bundle::from_bytes(&apply(&base, &[delta]).unwrap().bytes)
            .unwrap()
            .manifest
            .bundle_id;

        assert!(!first.is_nil());
        assert_ne!(
            first, base.manifest.bundle_id,
            "the result must not inherit the base's identity"
        );
        assert_eq!(first, again, "apply is pure: same chain, same identity");
        assert_eq!(first.get_version_num(), 8, "application-defined layout");

        // A different chain over the same base yields a different identity.
        let other = delta_from(&base, &base, 6, 1, &[(3, b"three")], &[]);
        let other_id = Bundle::from_bytes(&apply(&base, &[other]).unwrap().bytes)
            .unwrap()
            .manifest
            .bundle_id;
        assert_ne!(first, other_id);
    }

    #[test]
    fn apply_two_delta_chain() {
        let base = full_bundle(5, &[(1, b"one")]);
        let d1 = delta_from(&base, &base, 6, 1, &[(2, b"two")], &[]);
        let d2 = delta_from(&d1, &base, 7, 2, &[(3, b"three")], &[]);

        let result = apply(&base, &[d1, d2]).unwrap();
        assert_eq!(result.entry_count, 3);
        assert_eq!(result.final_epoch, 8);
        assert_eq!(result.deltas.len(), 2);
    }

    #[test]
    fn apply_rejects_full_bundle_as_delta() {
        let base = full_bundle(5, &[(1, b"one")]);
        let not_a_delta = full_bundle(6, &[(2, b"two")]);
        let err = apply(&base, &[not_a_delta]).unwrap_err();
        assert!(matches!(err, AhuError::InvalidOperation(_)));
    }

    #[test]
    fn apply_rejects_delta_as_base() {
        let base = full_bundle(5, &[(1, b"one")]);
        let delta = delta_from(&base, &base, 6, 1, &[(2, b"two")], &[]);
        // Passing the delta as the base must be rejected.
        let err = apply(&delta, &[]).unwrap_err();
        assert!(matches!(err, AhuError::InvalidOperation(_)));
    }

    #[test]
    fn apply_rejects_broken_chain() {
        let base = full_bundle(5, &[(1, b"one")]);
        let d1 = delta_from(&base, &base, 6, 1, &[(2, b"two")], &[]);
        // d2 chains from d1, but we apply [d2] directly onto base — prev digest mismatch.
        let d2 = delta_from(&d1, &base, 7, 2, &[(3, b"three")], &[]);
        let err = apply(&base, &[d2]).unwrap_err();
        assert!(matches!(err, AhuError::InvalidOperation(_)));
    }

    #[test]
    fn apply_flags_chain_length_warning() {
        let base = full_bundle(5, &[(1, b"one")]);
        let delta = delta_from(&base, &base, 6, MAX_CHAIN_LENGTH + 1, &[(2, b"two")], &[]);
        let result = apply(&base, &[delta]).unwrap();
        assert!(result.deltas[0].chain_length_warning);
    }
    #[test]
    fn every_delta_must_reference_base_even_without_predecessor() {
        let base = full_bundle(1, &[(1, b"one")]);
        let first = delta_from(&base, &base, 2, 1, &[], &[]);
        let mut second = delta_from(&first, &base, 3, 2, &[], &[]);
        second.manifest.continuity.base_manifest_digest = Some([0xff; 32]);
        second.manifest.continuity.prev_manifest_digest = None;
        reseal(&mut second);
        assert!(matches!(
            apply(&base, &[first, second]),
            Err(AhuError::InvalidOperation(_))
        ));
    }

    #[test]
    fn delta_validity_tracks_retained_payloads_and_output_is_unsigned() {
        let base = full_bundle(1, &[(1, b"one"), (2, b"two")]);
        let mut delta = delta_from(&base, &base, 2, 1, &[(1, b"ONE")], &[]);
        let expiry = base.manifest.window.produced_at + 10;
        delta.manifest.window.next_update_min = expiry;
        delta.manifest.window.next_update_max = expiry;
        reseal(&mut delta);
        let output = apply(&base, &[delta]).unwrap();
        let materialized = Bundle::from_bytes(&output.bytes).unwrap();
        assert_eq!(materialized.manifest.window.next_update_max, expiry);
        assert!(materialized.seal_bytes.is_empty());
    }

    #[test]
    fn delta_cannot_change_producer_or_ca_scope() {
        let base = full_bundle(1, &[(1, b"one")]);
        let mut delta = delta_from(&base, &base, 2, 1, &[], &[]);
        delta.manifest.producer_id = "other".into();
        reseal(&mut delta);
        assert!(matches!(
            apply(&base, &[delta]),
            Err(AhuError::InvalidOperation(_))
        ));
        let mut delta = delta_from(&base, &base, 2, 1, &[], &[]);
        delta.manifest.ca_scopes[0].issuer_key_hash = vec![0xff; 32];
        reseal(&mut delta);
        assert!(matches!(
            apply(&base, &[delta]),
            Err(AhuError::InvalidOperation(_))
        ));
    }

    /// A full bundle with single, dual (alias) and second-algorithm records,
    /// as a signer writes them.
    fn rich_bundle(epoch: u64, tag: &[u8], singles: &[u8], duals: &[(u8, u8)]) -> Bundle {
        let mut builder = BundleBuilder::new(manifest(BundleType::Full, epoch));
        for k in singles {
            builder.add_entry(key(*k), [tag, &[*k]].concat());
            builder.add_entry_with_discriminator(key(*k), 7, [tag, b"-pq", &[*k]].concat());
        }
        for (a, b) in duals {
            builder.add_dual_entry(key(*a), key(*b), [tag, b"-dual", &[*a]].concat());
        }
        Bundle::from_bytes(&builder.build(seal).unwrap()).unwrap()
    }

    fn other_seal(m: &[u8]) -> Result<Vec<u8>> {
        Ok([b"delta:".as_slice(), &Sha256::digest(m)].concat())
    }

    #[test]
    fn a_delta_gives_back_the_target_bundle_byte_for_byte() {
        // Adds, changes, removals, alias pairs and a second algorithm.
        let base = rich_bundle(4, b"old", &[1, 2, 3, 9], &[(20, 21), (22, 23)]);
        let target = rich_bundle(5, b"new", &[2, 4], &[(22, 23), (24, 25)]);
        let target_bytes = target.to_bytes().unwrap();

        let delta_bytes = build_delta(&base, &target, other_seal).unwrap();
        let delta = Bundle::from_bytes(&delta_bytes).unwrap();
        assert_eq!(delta.manifest.bundle_type, BundleType::Delta);
        assert_eq!(delta.manifest.continuity.chain_length, 1);
        assert_eq!(
            delta_link(&delta).unwrap(),
            Some(DeltaLink {
                base: crate::manifest_digest(&base.manifest_bytes),
                target: crate::manifest_digest(&target.manifest_bytes),
            })
        );
        assert_eq!(materialize(&base, &delta).unwrap(), target_bytes);
        // The same inputs give the same delta.
        assert_eq!(
            build_delta(&base, &target, other_seal).unwrap(),
            delta_bytes
        );
    }

    #[test]
    fn a_delta_carries_only_what_changed() {
        let unchanged: Vec<(u8, &[u8])> = (1..=40).map(|k| (k, b"same".as_slice())).collect();
        let base = full_bundle(1, &[unchanged.clone(), vec![(50, b"good")]].concat());
        let target = full_bundle(
            2,
            &[unchanged, vec![(50, b"revoked"), (51, b"added")]].concat(),
        );
        let delta = Bundle::from_bytes(&build_delta(&base, &target, seal).unwrap()).unwrap();
        let keys: Vec<[u8; 32]> = delta.index.iter().map(|r| r.entry_key).collect();
        assert_eq!(keys, vec![key(50), key(51)]);
        assert_eq!(
            materialize(&base, &delta).unwrap(),
            target.to_bytes().unwrap()
        );

        // A record the target drops is a tombstone.
        let smaller = full_bundle(3, &[(1, b"same")]);
        let delta = Bundle::from_bytes(&build_delta(&target, &smaller, seal).unwrap()).unwrap();
        assert_eq!(delta.index.len(), 41);
        assert!(delta.index.iter().all(|r| r.is_tombstone()));
        assert_eq!(
            materialize(&target, &delta).unwrap(),
            smaller.to_bytes().unwrap()
        );
    }

    #[test]
    fn a_delta_is_refused_unless_it_reproduces_what_it_names() {
        let base = full_bundle(1, &[(1, b"one"), (2, b"two")]);
        let target = full_bundle(2, &[(1, b"one"), (2, b"TWO"), (3, b"three")]);
        let good = Bundle::from_bytes(&build_delta(&base, &target, seal).unwrap()).unwrap();

        // Another base.
        let stranger = full_bundle(1, &[(1, b"one"), (2, b"2")]);
        let err = materialize(&stranger, &good).unwrap_err();
        assert!(err.to_string().contains("different base"), "{err}");

        // The right base, but records that are not the target's: a record
        // changed, one withheld, one added.
        let rebuild = |edit: &dyn Fn(&mut BundleBuilder)| {
            let mut builder = BundleBuilder::new(good.manifest.clone());
            edit(&mut builder);
            Bundle::from_bytes(&builder.build(seal).unwrap()).unwrap()
        };
        for forged in [
            rebuild(&|b| {
                b.add_entry(key(2), b"good".to_vec());
                b.add_entry(key(3), b"three".to_vec());
            }),
            rebuild(&|b| b.add_entry(key(3), b"three".to_vec())),
            rebuild(&|b| {
                b.add_entry(key(2), b"TWO".to_vec());
                b.add_entry(key(3), b"three".to_vec());
                b.add_entry(key(4), b"extra".to_vec());
            }),
            rebuild(&|b| {
                b.add_entry(key(2), b"TWO".to_vec());
                b.add_entry(key(3), b"three".to_vec());
                b.add_tombstone(key(1), 0);
            }),
        ] {
            let err = materialize(&base, &forged).unwrap_err();
            assert!(err.to_string().contains("does not reproduce"), "{err}");
        }

        // A delta written for `apply` names no target.
        let plain = delta_from(&base, &base, 2, 1, &[(2, b"TWO")], &[]);
        assert_eq!(delta_link(&plain).unwrap(), None);
        assert!(materialize(&base, &plain).is_err());
        // A full bundle is not a delta.
        assert!(delta_link(&target).is_err());
        assert!(materialize(&base, &target).is_err());
    }

    /// A delta is not authenticated. One whose index records together claim
    /// more payload than its data section holds — many records over one
    /// range — would have the reader copy that range once per record.
    #[test]
    fn a_delta_whose_records_claim_more_than_its_data_is_refused_before_any_copy() {
        let base = full_bundle(1, &[(1, b"one")]);
        let target = full_bundle(2, &[(1, b"one"), (2, b"two")]);
        let good = Bundle::from_bytes(&build_delta(&base, &target, seal).unwrap()).unwrap();

        let hostile = |flags: IndexFlags, ranges: &dyn Fn(u32) -> (u64, u32)| {
            let mut delta = Bundle::from_bytes(&good.to_bytes().unwrap()).unwrap();
            delta.data = vec![0x5A; 64 * 1024];
            delta.index = (0..1000u32)
                .map(|i| {
                    let mut entry_key = [0u8; 32];
                    entry_key[..4].copy_from_slice(&i.to_be_bytes());
                    let (data_offset, data_length) = ranges(i);
                    crate::index::IndexRecord {
                        entry_key,
                        data_offset,
                        data_length,
                        flags,
                        discriminator: 0,
                    }
                })
                .collect();
            let mut index = Vec::new();
            for record in &delta.index {
                record.write_to(&mut index).unwrap();
            }
            delta.manifest.integrity.index_digest = Sha256::digest(&index).into();
            delta.manifest.integrity.data_digest = Sha256::digest(&delta.data).into();
            delta.manifest.entry_count = delta.index.len() as u64;
            reseal(&mut delta);
            // Structurally sound: this is what a reader is handed.
            crate::verify_structure(&delta).unwrap();
            delta
        };
        let whole = |_: u32| (0u64, 64 * 1024u32);
        let staggered = |i: u32| (u64::from(i), 64 * 1024 - i);
        for delta in [
            // 1000 records over one 64 KiB range.
            hostile(IndexFlags::empty(), &whole),
            // The same as shared payloads, each range a little different.
            hostile(IndexFlags::ALIAS | IndexFlags::MULTI, &staggered),
        ] {
            let err = materialize(&base, &delta).unwrap_err();
            assert!(
                err.to_string().contains("more payload than its data"),
                "{err}"
            );
        }

        // Shared payloads over one range are one payload, as the builder
        // writes them: not refused for their number, only for not being
        // the target.
        let shared = hostile(IndexFlags::ALIAS | IndexFlags::MULTI, &whole);
        let err = materialize(&base, &shared).unwrap_err();
        assert!(err.to_string().contains("does not reproduce"), "{err}");
    }

    #[test]
    fn a_delta_is_built_only_forward_within_one_lineage() {
        let base = full_bundle(3, &[(1, b"one")]);
        for (target, why) in [
            (full_bundle(3, &[(1, b"uno")]), "epoch is not above"),
            (full_bundle(2, &[(1, b"uno")]), "epoch is not above"),
        ] {
            let err = build_delta(&base, &target, seal).unwrap_err();
            assert!(err.to_string().contains(why), "{err}");
        }
        let mut foreign = full_bundle(4, &[(1, b"uno")]);
        foreign.manifest.producer_id = "someone-else".into();
        reseal(&mut foreign);
        let err = build_delta(&base, &foreign, seal).unwrap_err();
        assert!(err.to_string().contains("same producer"), "{err}");
    }

    #[test]
    fn carry_forward_keeps_what_it_is_told_to_and_drops_the_rest() {
        let mut base = rich_bundle(4, b"old", &[1, 2, 3], &[(20, 21)]);
        base.manifest.set_newest_revocation(70);
        reseal(&mut base);
        let mut patch = rich_bundle(5, b"new", &[2, 9], &[]);
        patch.manifest.window.produced_at += 600;
        patch.manifest.window.this_update_min += 600;
        patch.manifest.window.next_update_min += 600;
        patch.manifest.window.next_update_max += 600;
        patch.manifest.set_newest_revocation(50);
        reseal(&mut patch);

        let records = |wanted: &[u8]| -> std::collections::BTreeSet<RecordKey> {
            base.index
                .iter()
                .filter(|record| wanted.iter().any(|n| record.entry_key == key(*n)))
                .map(|record| (record.entry_key, record.discriminator))
                .collect()
        };
        let (b, p) = (base.manifest.window.clone(), patch.manifest.window.clone());
        let kept = KeptValidity {
            this_update_min: b.this_update_min,
            next_update_min: b.next_update_min,
            next_update_max: b.next_update_max,
        };

        // Keep 1 and the pair; 2 is replaced, 3 is dropped, 9 is new.
        let keep = records(&[1, 20, 21]);
        let merged =
            Bundle::from_bytes(&carry_forward(&base, &patch, &keep, kept, seal).unwrap()).unwrap();
        crate::verify_structure(&merged).unwrap();
        assert_eq!(merged.manifest.ca_scopes[0].epoch, 5);
        assert_eq!(merged.index.len(), keep.len() + patch.index.len());
        for n in [1, 20, 21] {
            assert_eq!(merged.lookup(&key(n)), base.lookup(&key(n)));
        }
        for n in [2, 9] {
            assert_eq!(merged.lookup(&key(n)), patch.lookup(&key(n)));
        }
        assert_eq!(merged.lookup(&key(3)), None);
        let w = &merged.manifest.window;
        assert_eq!(w.produced_at, p.produced_at);
        assert_eq!(w.this_update_min, b.this_update_min);
        assert_eq!(w.next_update_min, b.next_update_min);
        assert_eq!(w.next_update_max, p.next_update_max);
        // The later of the two revocation times on record.
        assert_eq!(merged.manifest.newest_revocation(), Some(70));

        // Nothing kept: the result is the patch's records under its window.
        let none = std::collections::BTreeSet::new();
        let alone =
            Bundle::from_bytes(&carry_forward(&base, &patch, &none, kept, seal).unwrap()).unwrap();
        assert_eq!(alone.index.len(), patch.index.len());
        assert_eq!(alone.manifest.window, p);

        // A record that is not in the base cannot be kept.
        let mut missing = keep.clone();
        missing.insert((key(99), 0));
        assert!(carry_forward(&base, &patch, &missing, kept, seal).is_err());
        // Nor records that are not valid when the new generation is made.
        let expired = KeptValidity {
            next_update_min: p.produced_at,
            ..kept
        };
        assert!(carry_forward(&base, &patch, &keep, expired, seal).is_err());
        // Nor across epochs that do not rise.
        assert!(carry_forward(&patch, &base, &none, kept, seal).is_err());
    }

    #[test]
    fn overlay_keeps_the_base_and_takes_the_patch() {
        let base = rich_bundle(4, b"old", &[1, 2, 3], &[(20, 21)]);
        let mut patch = rich_bundle(5, b"new", &[2], &[]);
        // Signed later, expiring no later than the base.
        patch.manifest.window.produced_at += 600;
        patch.manifest.window.this_update_min += 600;
        patch.manifest.window.next_update_max = patch.manifest.window.next_update_min;
        reseal(&mut patch);

        let merged = Bundle::from_bytes(&overlay(&base, &patch, seal).unwrap()).unwrap();
        assert_eq!(merged.manifest.bundle_type, BundleType::Full);
        assert_eq!(merged.manifest.ca_scopes[0].epoch, 5);
        assert_eq!(merged.index.len(), base.index.len());
        assert_eq!(merged.lookup(&key(1)), base.lookup(&key(1)));
        assert_eq!(merged.lookup(&key(20)), base.lookup(&key(20)));
        assert_eq!(merged.lookup(&key(2)), patch.lookup(&key(2)));
        assert_eq!(
            merged.lookup_preferred(&key(2), &[7]),
            patch.lookup_preferred(&key(2), &[7])
        );
        // The window covers both sets of responses.
        let (w, b, p) = (
            &merged.manifest.window,
            &base.manifest.window,
            &patch.manifest.window,
        );
        assert_eq!(w.this_update_min, b.this_update_min);
        assert_eq!(w.produced_at, p.produced_at);
        assert_eq!(w.next_update_min, b.next_update_min);
        assert_eq!(w.next_update_max, b.next_update_max);
        crate::verify_structure(&merged).unwrap();

        // And the delta between the base and the result is the patch alone.
        let delta = Bundle::from_bytes(&build_delta(&base, &merged, seal).unwrap()).unwrap();
        assert_eq!(delta.index.len(), patch.index.len());
        assert_eq!(
            materialize(&base, &delta).unwrap(),
            merged.to_bytes().unwrap()
        );

        // Not backwards, and not over an expired base.
        assert!(overlay(&patch, &base, seal).is_err());
        let mut late = rich_bundle(6, b"late", &[2], &[]);
        late.manifest.window.produced_at = base.manifest.window.next_update_min;
        reseal(&mut late);
        let err = overlay(&base, &late, seal).unwrap_err();
        assert!(err.to_string().contains("no longer valid"), "{err}");

        // Nor across a change of responder: the kept responses would be
        // described by a manifest that names another signer.
        let mut rotated = rich_bundle(5, b"new", &[2], &[]);
        rotated.manifest.ca_scopes[0].responder_id.value = vec![0xEE; 20];
        reseal(&mut rotated);
        let err = overlay(&base, &rotated, seal).unwrap_err();
        assert!(err.to_string().contains("same responder"), "{err}");
    }
}
