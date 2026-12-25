use ahu::{Bundle, BundleType, Completeness, ResponderIdType};
use std::path::Path;

type Result<T> = std::result::Result<T, Box<dyn std::error::Error>>;

pub fn inspect(path: &Path) -> Result<()> {
    let bundle = Bundle::from_file(path)?;
    let m = &bundle.manifest;

    println!("═══ ahu bundle ═══");
    println!("  File:           {}", path.display());
    println!(
        "  Format:         {}.{}",
        bundle.header.format_major, bundle.header.format_minor
    );
    println!("  Bundle ID:      {}", m.bundle_id);
    println!("  Producer:       {}", m.producer_id);
    println!("  Created:        {} (epoch)", m.created_at);
    println!(
        "  Type:           {}",
        match m.bundle_type {
            BundleType::Full => "full",
            BundleType::Delta => "delta",
        }
    );
    println!("  Entry count:    {}", m.entry_count);
    println!("  Index records:  {}", bundle.index.len());

    println!("\n── Window ──");
    println!("  produced_at:      {}", m.window.produced_at);
    println!("  this_update_min:  {}", m.window.this_update_min);
    println!("  next_update_min:  {}", m.window.next_update_min);
    println!("  next_update_max:  {}", m.window.next_update_max);

    println!("\n── Integrity ──");
    println!("  index_digest: {}", hex::encode(m.integrity.index_digest));
    println!("  data_digest:  {}", hex::encode(m.integrity.data_digest));

    println!("\n── Continuity ──");
    println!("  chain_length: {}", m.continuity.chain_length);
    if let Some(prev) = &m.continuity.prev_manifest_digest {
        println!("  prev_manifest_digest: {}", hex::encode(prev));
    }
    if let Some(base) = &m.continuity.base_manifest_digest {
        println!("  base_manifest_digest: {}", hex::encode(base));
    }
    if m.bundle_type == BundleType::Delta {
        if let Ok(Some(link)) = ahu::delta_link(&bundle) {
            println!(
                "  produces manifest:    {} (carried with its seal)",
                hex::encode(link.target)
            );
        }
    }

    println!("\n── CA Scopes ({}) ──", m.ca_scopes.len());
    for (i, scope) in m.ca_scopes.iter().enumerate() {
        println!("  [{}]", i);
        println!(
            "    hash_algorithm:     {}",
            hex::encode(&scope.hash_algorithm)
        );
        println!(
            "    issuer_name_hash:   {}",
            hex::encode(&scope.issuer_name_hash)
        );
        println!(
            "    issuer_key_hash:    {}",
            hex::encode(&scope.issuer_key_hash)
        );
        println!("    epoch:              {}", scope.epoch);
        println!(
            "    responder_id:       {} ({})",
            hex::encode(&scope.responder_id.value),
            match scope.responder_id.id_type {
                ResponderIdType::ByName => "byName",
                ResponderIdType::ByKey => "byKey",
            }
        );
        println!(
            "    signature_alg:      {}",
            hex::encode(&scope.signature_algorithm)
        );
        println!(
            "    completeness:       {}",
            match scope.completeness {
                Completeness::Partial => "partial",
                Completeness::AuthoritativeComplete => "authoritative-complete",
            }
        );
        if let Some(chain) = &scope.responder_chain {
            println!("    responder_chain:    {} cert(s)", chain.len());
        }
    }

    if let Some(shard) = &m.shard {
        println!("\n── Shard ──");
        println!("  index: {} of {}", shard.shard_index, shard.shard_count);
        println!("  function: {}", shard.shard_fn);
    }

    if let Some(comp) = &m.compression {
        println!("\n── Compression ──");
        println!(
            "  algorithm: {}",
            match comp.algorithm {
                ahu::CompressionAlgorithm::None => "none",
                ahu::CompressionAlgorithm::Zstd => "zstd",
            }
        );
        if let Some(dict) = &comp.dictionary_digest {
            println!("  dictionary: {}", hex::encode(dict));
        }
    }

    // The seal names its own signer, so this is a description, not a trust
    // decision: `ahu verify --config` (or the edge's admission) decides that.
    println!("\n── Seal ──");
    if bundle.seal_bytes.is_empty() {
        println!("  none");
    } else {
        match ahu::verify_seal(&bundle.manifest_bytes, &bundle.seal_bytes) {
            Ok(seal) => {
                println!("  algorithm:      {}", seal.signature_algorithm);
                println!("  signer key:     {}", seal.signer_key);
                println!("  manifest digest: {}", seal.digest_algorithm);
                println!("  signer:         {}", seal.signer_subject);
                println!("  signer SHA-256: {}", seal.signer_sha256);
                println!(
                    "  signature:      consistent with the embedded certificate (trust NOT checked)"
                );
            }
            Err(e) => println!("  INVALID — {e}"),
        }
    }

    println!("\n── Layout ──");
    println!("  header:   0..{}", ahu::header::HEADER_SIZE);
    println!(
        "  manifest: {}..{} ({} bytes)",
        bundle.header.manifest_offset,
        bundle.header.manifest_offset + bundle.header.manifest_length as u64,
        bundle.header.manifest_length
    );
    println!(
        "  seal:     {}..{} ({} bytes)",
        bundle.header.seal_offset,
        bundle.header.seal_offset + bundle.header.seal_length as u64,
        bundle.header.seal_length
    );
    println!(
        "  index:    {}..{} ({} bytes, {} records)",
        bundle.header.index_offset,
        bundle.header.index_offset + bundle.header.index_length,
        bundle.header.index_length,
        bundle.index.len()
    );
    println!(
        "  data:     {}..{} ({} bytes)",
        bundle.header.data_offset,
        bundle.header.data_offset + bundle.header.data_length,
        bundle.header.data_length
    );

    let mut disc_counts: std::collections::BTreeMap<u16, usize> = std::collections::BTreeMap::new();
    for record in &bundle.index {
        *disc_counts.entry(record.discriminator).or_default() += 1;
    }
    if disc_counts.len() > 1 || disc_counts.keys().any(|&k| k != 0) {
        println!("\n── Discriminators ──");
        for (disc, count) in &disc_counts {
            let name = match *disc {
                0 => "default/classical",
                2 => "ML-DSA-44",
                3 => "ML-DSA-65",
                4 => "ML-DSA-87",
                _ => "unknown",
            };
            println!("  disc={disc}: {count} entries ({name})");
        }
    }

    Ok(())
}

pub fn verify(
    path: &Path,
    config_path: Option<&Path>,
    structure_only: bool,
    verify_entries: bool,
) -> Result<()> {
    let config = match (config_path, structure_only, verify_entries) {
        (Some(path), false, _) => Some(hoike_core::Config::from_file(path)?),
        (None, true, false) => None,
        _ => {
            return Err(
                "select --config PATH [--entries] or --structure-only; these modes are mutually exclusive"
                    .into(),
            );
        }
    };
    let bundle = Bundle::from_file(path)?;

    println!("Verifying {}...", path.display());

    let result = ahu::verify_structure(&bundle)?;

    println!("  Header:           OK");
    println!("  Manifest parse:   OK");
    println!(
        "  Index digest:     {}",
        if result.index_digest_ok { "OK" } else { "FAIL" }
    );
    println!(
        "  Data digest:      {}",
        if result.data_digest_ok { "OK" } else { "FAIL" }
    );
    println!(
        "  Sort order:       {}",
        if result.sort_order_ok { "OK" } else { "FAIL" }
    );
    println!(
        "  Entry bounds:     {}",
        if result.entry_bounds_ok { "OK" } else { "FAIL" }
    );
    println!(
        "  Entry count:      {}",
        if result.entry_count_matches {
            "OK".to_string()
        } else {
            format!(
                "MISMATCH (manifest says {}, index has {})",
                bundle.manifest.entry_count,
                bundle.index.len()
            )
        }
    );
    println!(
        "  Seal present:     {}",
        if result.seal_present { "yes" } else { "NO" }
    );

    for warning in &result.warnings {
        println!("  WARNING: {warning}");
    }
    if !result.entry_count_matches {
        return Err("bundle entry count does not match index record count".into());
    }

    let manifest_hash = ahu::manifest_digest(&bundle.manifest_bytes);
    println!("\n  Manifest digest: {}", hex::encode(manifest_hash));

    if let Some(config) = &config {
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)?
            .as_secs();
        let seal = hoike_core::admission::authenticate_bundle(&bundle, &config.storage, now)
            .map_err(|e| format!("bundle authentication failed: {e}"))?;
        println!("  CMS seal:         authenticated");
        println!(
            "  Seal algorithm:   {} (signer key {}, manifest digest {})",
            seal.signature_algorithm, seal.signer_key, seal.digest_algorithm
        );
        println!("  Signer SHA-256:   {}", seal.signer_sha256);
    }

    if verify_entries {
        use der::Decode;
        use x509_ocsp::{OcspResponse, OcspResponseStatus};

        println!("\n── Entry signature verification ──");
        println!("  Embedded keys only; responder-chain trust not checked.");
        let mut verified = 0usize;
        let mut failed = 0usize;
        let mut unchecked = 0usize;
        let mut unsigned_errors = 0usize;
        let mut missing = 0usize;
        for record in &bundle.index {
            if record.is_tombstone() {
                continue;
            }
            if let Some(entry_bytes) = bundle.entry_bytes(record) {
                // The signature helper accepts unsigned OCSP errors. Classify
                // them first so they are never counted as verified signatures.
                let verification = match OcspResponse::from_der(entry_bytes) {
                    Ok(response) if response.response_status != OcspResponseStatus::Successful => {
                        if response.response_bytes.is_none() {
                            unsigned_errors += 1;
                            continue;
                        }
                        Err(hoike_sign::SignError::Verify(
                            "OCSP error response must not contain responseBytes".into(),
                        ))
                    }
                    Ok(_) => hoike_sign::verify_ocsp_response_signature(entry_bytes),
                    Err(e) => Err(hoike_sign::SignError::Verify(format!(
                        "parse OcspResponse: {e}"
                    ))),
                };
                match verification {
                    Ok(()) => verified += 1,
                    Err(hoike_sign::SignError::NoCert) => {
                        unchecked += 1;
                    }
                    Err(e) => {
                        eprintln!("  FAIL: {} — {e}", hex::encode(&record.entry_key[..8]));
                        failed += 1;
                    }
                }
            } else {
                eprintln!("  MISSING DATA: {}", hex::encode(&record.entry_key[..8]));
                missing += 1;
            }
        }
        let total = verified + failed + unchecked + unsigned_errors + missing;
        println!("  Total entries:    {total}");
        println!("  Verified:         {verified}");
        println!("  Unsigned errors:  {unsigned_errors} (no signature required)");
        if unchecked > 0 {
            println!("  Unchecked:        {unchecked} (no embedded responder cert)");
        }
        if missing > 0 {
            println!("  Missing data:     {missing}");
        }
        if failed > 0 || missing > 0 {
            println!("  FAILED:           {failed}");
            return Err("entry signature verification failed".into());
        }
        if unchecked > 0 {
            return Err(
                "entry signature verification incomplete: missing responder certificates".into(),
            );
        }
    }

    // Discriminator distribution (show before final verdict)
    let mut disc_counts: std::collections::BTreeMap<u16, usize> = std::collections::BTreeMap::new();
    for record in &bundle.index {
        *disc_counts.entry(record.discriminator).or_default() += 1;
    }
    if disc_counts.len() > 1 || disc_counts.keys().any(|&k| k != 0) {
        println!("\n── Discriminators ──");
        for (disc, count) in &disc_counts {
            let name = match *disc {
                0 => "default/classical",
                2 => "ML-DSA-44",
                3 => "ML-DSA-65",
                4 => "ML-DSA-87",
                _ => "unknown",
            };
            println!("  disc={disc}: {count} entries ({name})");
        }
    }

    if structure_only {
        println!("\nStructure valid; authenticity not checked.");
    } else {
        println!("\nBundle authenticated. Installation eligibility not checked.");
    }
    Ok(())
}

pub fn extract(path: &Path, certid_hex: &str, output: Option<&Path>) -> Result<()> {
    let bundle = Bundle::from_file(path)?;

    let key_bytes = hex::decode(certid_hex)?;
    if key_bytes.len() != 32 {
        return Err(format!(
            "entry key must be 32 bytes (64 hex chars), got {} bytes",
            key_bytes.len()
        )
        .into());
    }
    let mut entry_key = [0u8; 32];
    entry_key.copy_from_slice(&key_bytes);

    match bundle.lookup(&entry_key) {
        Some(response_bytes) => {
            if let Some(out_path) = output {
                std::fs::write(out_path, response_bytes)?;
                println!(
                    "Extracted {} bytes to {}",
                    response_bytes.len(),
                    out_path.display()
                );
            } else {
                println!("{}", hex::encode(response_bytes));
            }
            Ok(())
        }
        None => {
            eprintln!("No entry found for key {certid_hex}");
            std::process::exit(1);
        }
    }
}

pub fn diff(a_path: &Path, b_path: &Path) -> Result<()> {
    let a = Bundle::from_file(a_path)?;
    let b = Bundle::from_file(b_path)?;

    let d = ahu::diff(&a, &b);

    println!("═══ ahu diff ═══");
    println!("  A: {} (epoch {:?})", a_path.display(), d.a_epochs);
    println!("  B: {} (epoch {:?})", b_path.display(), d.b_epochs);
    println!();
    println!("  Entries in A:    {}", d.a_entry_count);
    println!("  Entries in B:    {}", d.b_entry_count);
    println!("  Added:           {}", d.added.len());
    println!("  Removed:         {}", d.removed.len());
    println!("  Changed:         {}", d.changed.len());
    println!("  Unchanged:       {}", d.unchanged);

    let print_refs = |label: &str, sign: char, refs: &[ahu::EntryRef]| {
        if !refs.is_empty() && refs.len() <= 20 {
            println!("\n── {label} ──");
            for r in refs {
                if r.discriminator == 0 {
                    println!("  {sign} {}", hex::encode(r.entry_key));
                } else {
                    println!(
                        "  {sign} {} (disc={})",
                        hex::encode(r.entry_key),
                        r.discriminator
                    );
                }
            }
        }
    };
    print_refs("Added", '+', &d.added);
    print_refs("Removed", '-', &d.removed);

    Ok(())
}

/// `ahu delta`: the delta between two full bundles, for carrying the newer
/// one to a node that holds the older. No key is involved. The delta names
/// the target's manifest and seal, and a reader that applies it gets the
/// target bundle back byte for byte and admits that; the delta's own seal
/// is left empty because nothing relies on it (format spec §4.1).
pub fn delta(base_path: &Path, target_path: &Path, output_path: &Path) -> Result<()> {
    // The delta is a file of its own: written over an input, the bundle a
    // node without the base needs would be gone.
    for (input, role) in [(base_path, "base"), (target_path, "target")] {
        if let (Ok(input), Ok(output)) = (
            std::fs::canonicalize(input),
            std::fs::canonicalize(output_path),
        ) {
            if input == output {
                return Err(format!("the output file is the {role} bundle").into());
            }
        }
    }
    let base = Bundle::from_file(base_path)?;
    let target_bytes = std::fs::read(target_path)?;
    let target = Bundle::from_bytes(&target_bytes)?;

    let bytes = ahu::build_delta(&base, &target, |_| Ok(Vec::new()))?;

    // Prove it before anything is written: the destination will rebuild the
    // target from this delta and must arrive at these exact bytes. A target
    // laid out differently from the way this tool writes bundles cannot be
    // carried as a delta.
    let built = Bundle::from_bytes(&bytes)?;
    if ahu::materialize(&base, &built)? != target_bytes {
        return Err(
            "applying the delta to the base does not give back the target byte for byte; \
             transfer the full bundle instead"
                .into(),
        );
    }

    let (mut changed, mut removed) = (0usize, 0usize);
    for record in &built.index {
        if record.is_tombstone() {
            removed += 1;
        } else {
            changed += 1;
        }
    }
    hoike_sign::orchestrate::write_bundle_atomic(output_path, &bytes)
        .map_err(std::io::Error::other)?;
    println!(
        "Wrote delta: {} ({} bytes; the full bundle is {} bytes)",
        output_path.display(),
        bytes.len(),
        target_bytes.len()
    );
    println!(
        "  Records: {changed} added or changed, {removed} removed, of {} in the target",
        target.index.len()
    );
    println!(
        "  Applies to manifest {}",
        hex::encode(ahu::manifest_digest(&base.manifest_bytes))
    );
    println!(
        "  Produces manifest   {}",
        hex::encode(ahu::manifest_digest(&target.manifest_bytes))
    );
    if bytes.len() >= target_bytes.len() {
        println!(
            "  Note: the delta is no smaller than the full bundle (it carries the target's manifest \
             and seal); with this little unchanged, carry the bundle."
        );
    }
    println!(
        "The destination installs it with `hoike import`, which rebuilds the target and admits\n\
         it under the target's own seal. A node that holds another generation needs the full bundle."
    );
    Ok(())
}

pub fn apply(
    base_path: &Path,
    delta_paths: &[std::path::PathBuf],
    output_path: &Path,
    seal_key_path: Option<&Path>,
    seal_cert_path: Option<&Path>,
    seal_alg: Option<&str>,
    input_signer_pins: &[std::path::PathBuf],
) -> Result<()> {
    if seal_key_path.is_some() != seal_cert_path.is_some() {
        return Err("--seal-key and --seal-cert must be supplied together".into());
    }
    if seal_key_path.is_some() && input_signer_pins.is_empty() {
        return Err(
            "signed output requires --input-signer-pin to authenticate every input bundle".into(),
        );
    }
    println!("Loading base bundle: {}", base_path.display());
    let base = Bundle::from_file(base_path)?;
    ahu::verify_structure(&base)?;

    let mut deltas = Vec::with_capacity(delta_paths.len());
    for (i, delta_path) in delta_paths.iter().enumerate() {
        println!("Loading delta {}: {}", i + 1, delta_path.display());
        let delta = Bundle::from_file(delta_path)?;
        ahu::verify_structure(&delta)?;
        deltas.push(delta);
    }

    // A delta that carries the manifest and seal of the bundle it produces
    // needs no key here: applying it gives back that bundle itself, under
    // its producer's seal, or fails.
    if seal_key_path.is_none() && deltas.len() == 1 {
        if let Some(link) = ahu::delta_link(&deltas[0])? {
            let bytes = ahu::materialize(&base, &deltas[0])?;
            hoike_sign::orchestrate::write_bundle_atomic(output_path, &bytes)
                .map_err(std::io::Error::other)?;
            println!(
                "\nWrote the bundle the delta names: {} ({} bytes, manifest {})\n\
                 It carries its producer's seal; the destination admits it like any other bundle.",
                output_path.display(),
                bytes.len(),
                hex::encode(link.target)
            );
            return Ok(());
        }
    }

    let result = if let (Some(key_path), Some(cert_path)) = (seal_key_path, seal_cert_path) {
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)?
            .as_secs();
        let pins = input_signer_pins
            .iter()
            .map(|path| read_certificate(path))
            .collect::<Result<Vec<_>>>()?;
        for bundle in std::iter::once(&base).chain(deltas.iter()) {
            ahu::verify_seal_with_pins(&bundle.manifest_bytes, &bundle.seal_bytes, &pins, now)?;
        }
        // `ahu` reads no configuration, so the seal key is held to the
        // default policy; a signer's `[crypto] policy` applies where the
        // bundle is produced.
        let key = hoike_sign::load_seal_key(
            key_path,
            seal_alg,
            &hoike_sign::crypto::CryptoPolicy::compatibility(),
        )?;
        let cert = read_certificate(cert_path)?;
        let applied = ahu::ops::apply_sealed(&base, &deltas, |manifest| {
            hoike_sign::create_cms_seal(manifest, &key, &cert)
                .map_err(|e| ahu::AhuError::SealInvalid(e.to_string()))
        })?;
        let output = Bundle::from_bytes(&applied.bytes)?;
        // Reject mismatched keys, expired certificates and disallowed key usage
        // before publishing any bytes to the destination.
        ahu::verify_seal_with_pins(&output.manifest_bytes, &output.seal_bytes, &[cert], now)?;
        println!(
            "Output status: CMS sealed ({}); configure the signer in the destination trust policy.",
            key.algorithm_name()
        );
        applied
    } else {
        eprintln!(
            "WARNING: output is an UNSIGNED INTERMEDIATE. Seal with an authorized key before trusted installation."
        );
        ahu::apply(&base, &deltas)?
    };

    for (i, stat) in result.deltas.iter().enumerate() {
        if stat.chain_length_warning {
            eprintln!(
                "  WARNING: delta {} chain_length exceeds recommended max ({})",
                i + 1,
                ahu::ops::MAX_CHAIN_LENGTH
            );
        }
        println!(
            "  Delta {}: +{} ~{} -{}",
            i + 1,
            stat.added,
            stat.replaced,
            stat.removed
        );
    }

    hoike_sign::orchestrate::write_bundle_atomic(output_path, &result.bytes)
        .map_err(std::io::Error::other)?;
    println!(
        "\nWrote materialized bundle: {} ({} bytes, {} entries, epoch {})",
        output_path.display(),
        result.bytes.len(),
        result.entry_count,
        result.final_epoch,
    );

    Ok(())
}

fn read_certificate(path: &Path) -> Result<Vec<u8>> {
    use der::{Decode, DecodePem, Encode};
    let bytes = std::fs::read(path)?;
    let cert = if bytes.starts_with(b"-----BEGIN") {
        x509_cert::Certificate::from_pem(&bytes)?
    } else {
        x509_cert::Certificate::from_der(&bytes)?
    };
    Ok(cert.to_der()?)
}
