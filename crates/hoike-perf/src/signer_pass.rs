//! One full signing pass, timed phase by phase.
//!
//! The pass is the real one: rows are read from a SQLite issuance mirror
//! through `hoike_sign::mirror::Store`, turned into a `StatusSnapshot` the
//! way the directory source does it, signed by `produce_bundle_timed` and
//! published with the same atomic, fsynced write the signer uses. Only the
//! directory itself is absent — the mirror is filled from a synthetic
//! population first, and that seeding is reported as setup, outside the pass.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::time::Instant;

use hoike_sign::mirror::{MirrorRow, MirrorStatus, Store};
use hoike_sign::{
    CaIdentity, CertIdCompat, CertificateStatus, GenerationConfig, GenerationTimings, SealKey,
    StatusSnapshot,
};
use serde::Serialize;
use sha2::{Digest, Sha256};

use crate::corpus::{CertIdDigest, Corpus, encode_request};
use crate::population::{is_revoked, issued_serial, unissued_serial};

const LABEL: &str = "perf-ca";
const BINDING: &str = "perf-ca";
const ISSUER_NAME: &[u8] = b"CN=hoike-perf Issuing CA,O=hoike-perf";
const ISSUER_KEY: &[u8] = b"hoike-perf synthetic issuer public key";
const SEED_CHUNK: usize = 20_000;

#[derive(clap::Args)]
pub struct Args {
    /// Certificates in the population.
    #[arg(long, default_value_t = 100_000)]
    entries: u64,
    /// OCSP signature algorithm: ecdsa-p256, ml-dsa-44, ml-dsa-65, ml-dsa-87.
    #[arg(long, default_value = "ecdsa-p256")]
    alg: String,
    /// CertID digests to index: sha256, sha1 or dual.
    #[arg(long, default_value = "sha256")]
    certid: String,
    /// Certificates per signed response (1 = one signature each).
    #[arg(long, default_value_t = 1)]
    bucket_size: usize,
    /// Threads that sign.
    #[arg(long, default_value_t = 1)]
    sign_threads: usize,
    /// Revoked share of the population, in hundredths of a percent.
    #[arg(long, default_value_t = 200)]
    revoked_basis_points: u32,
    /// Seed for the serial population.
    #[arg(long, default_value_t = 1)]
    seed: u64,
    /// Keep the bundle, edge config, seal certificate and request corpus here.
    #[arg(long)]
    out: Option<PathBuf>,
    /// Requests to write to the corpus for serials in the bundle.
    #[arg(long, default_value_t = 100_000)]
    corpus_hits: u64,
    /// Requests to write to the corpus for serials not in the bundle.
    #[arg(long, default_value_t = 10_000)]
    corpus_misses: u64,
    /// Address the generated edge config listens on.
    #[arg(long, default_value = "127.0.0.1:2560")]
    listen: String,
    /// Write the result as JSON to this file.
    #[arg(long)]
    json: Option<PathBuf>,
}

#[derive(Serialize)]
struct Report {
    entries: u64,
    algorithm: String,
    certid: String,
    bucket_size: usize,
    signatures: u64,
    bundle_bytes: u64,
    bytes_per_entry: f64,
    /// Filling the mirror: setup, not part of the pass.
    setup_seed_mirror_secs: f64,
    mirror_read_secs: f64,
    snapshot_secs: f64,
    prepare_secs: f64,
    sign_secs: f64,
    build_secs: f64,
    write_secs: f64,
    pass_secs: f64,
    signatures_per_sec: f64,
    peak_rss_bytes: u64,
    sign_threads: u32,
}

pub fn run(args: Args) -> Result<(), String> {
    let compat = CertIdCompat::parse(&args.certid)?;
    if args.entries == 0 {
        return Err("--entries must be at least 1".into());
    }
    let scratch = tempfile::tempdir().map_err(|e| format!("scratch directory: {e}"))?;
    let out_dir = match &args.out {
        Some(dir) => {
            std::fs::create_dir_all(dir).map_err(|e| format!("{}: {e}", dir.display()))?;
            dir.canonicalize()
                .map_err(|e| format!("{}: {e}", dir.display()))?
        }
        None => scratch.path().to_path_buf(),
    };

    // Setup: fill the mirror.
    let store = Store::open_sqlite(&scratch.path().join("mirror.sqlite3")).map_err(text)?;
    let now = unix_now();
    let started = Instant::now();
    seed_mirror(&store, &args, now)?;
    let seed_mirror = started.elapsed();

    // The pass.
    let pass_started = Instant::now();

    let started = Instant::now();
    let rows = store.snapshot_rows(BINDING).map_err(text)?;
    let mirror_read = started.elapsed();
    if rows.len() as u64 != args.entries {
        return Err(format!(
            "mirror returned {} rows for {} seeded serials (serial collision?)",
            rows.len(),
            args.entries
        ));
    }

    let started = Instant::now();
    let snapshot = snapshot_from_rows(rows, now)?;
    let snapshot_time = started.elapsed();

    let ca = CaIdentity {
        label: LABEL.into(),
        issuer_name_der: ISSUER_NAME.to_vec(),
        issuer_key_bytes: ISSUER_KEY.to_vec(),
    };
    let config = GenerationConfig {
        producer_id: "hoike-perf".into(),
        certid_compat: compat,
        bucket_size: args.bucket_size,
        sign_threads: args.sign_threads,
        ..Default::default()
    };
    let seal_key = hoike_sign::demo_ephemeral_seal_key();
    let seal_cert = hoike_sign::generate_seal_cert(&seal_key).map_err(text)?;
    let seal_key = SealKey::EcdsaP256(seal_key);
    let (bundle, timings) = sign(&args.alg, &ca, &snapshot, &config, &seal_key, &seal_cert)?;
    drop(snapshot);

    let bundle_path = out_dir.join(format!("{LABEL}.ahu"));
    let started = Instant::now();
    hoike_sign::orchestrate::write_bundle_atomic(&bundle_path, &bundle)?;
    let write = started.elapsed();
    let pass = pass_started.elapsed();

    let report = Report {
        entries: args.entries,
        algorithm: args.alg.clone(),
        certid: args.certid.clone(),
        bucket_size: args.bucket_size,
        signatures: timings.signatures,
        bundle_bytes: bundle.len() as u64,
        bytes_per_entry: bundle.len() as f64 / args.entries as f64,
        setup_seed_mirror_secs: seed_mirror.as_secs_f64(),
        mirror_read_secs: mirror_read.as_secs_f64(),
        snapshot_secs: snapshot_time.as_secs_f64(),
        prepare_secs: timings.prepare.as_secs_f64(),
        sign_secs: timings.sign.as_secs_f64(),
        build_secs: timings.build.as_secs_f64(),
        write_secs: write.as_secs_f64(),
        pass_secs: pass.as_secs_f64(),
        signatures_per_sec: timings.signatures as f64 / timings.sign.as_secs_f64().max(1e-9),
        peak_rss_bytes: peak_rss_bytes(),
        sign_threads: args.sign_threads.max(1) as u32,
    };
    print_report(&report);
    if let Some(path) = &args.json {
        let json = serde_json::to_string_pretty(&report).map_err(text)?;
        std::fs::write(path, json + "\n").map_err(|e| format!("{}: {e}", path.display()))?;
    }

    if args.out.is_some() {
        write_serving_files(&out_dir, &bundle_path, &seal_cert, &args, compat)?;
        println!("\nServing files in {}:", out_dir.display());
        println!(
            "  hoike serve --config {}",
            out_dir.join("hoike.toml").display()
        );
        println!(
            "  hoike-perf load --target {} --corpus {}",
            args.listen,
            out_dir.join("requests.corpus").display()
        );
    }
    Ok(())
}

fn seed_mirror(store: &Store, args: &Args, now: u64) -> Result<(), String> {
    let mut chunk = Vec::with_capacity(SEED_CHUNK);
    for index in 0..args.entries {
        let status = if is_revoked(index, args.revoked_basis_points) {
            MirrorStatus::Revoked {
                revoked_on: now - 3600,
                rev_reason: Some(1),
            }
        } else {
            MirrorStatus::Good
        };
        chunk.push(MirrorRow {
            serial: issued_serial(args.seed, index),
            entry_uuid: None,
            status,
            not_after: Some(now + 365 * 86400),
            changed_at: now - 3600,
        });
        if chunk.len() == SEED_CHUNK {
            store.upsert_rows(BINDING, &chunk).map_err(text)?;
            chunk.clear();
        }
    }
    if !chunk.is_empty() {
        store.upsert_rows(BINDING, &chunk).map_err(text)?;
    }
    Ok(())
}

/// The conversion `DogtagSyncSource::snapshot` performs on mirror rows.
fn snapshot_from_rows(rows: Vec<MirrorRow>, now: u64) -> Result<StatusSnapshot, String> {
    let mut entries = BTreeMap::new();
    let mut not_after = BTreeMap::new();
    for row in rows {
        let status = match row.status {
            MirrorStatus::Good => CertificateStatus::Good,
            MirrorStatus::Revoked { revoked_on, .. } => CertificateStatus::Revoked {
                revocation_time: revoked_on,
                reason: Some(x509_cert::ext::pkix::CrlReason::KeyCompromise),
            },
            MirrorStatus::Excluded => return Err("excluded row in mirror snapshot".into()),
        };
        if let Some(ts) = row.not_after {
            not_after.insert(row.serial.clone(), ts);
        }
        entries.insert(row.serial, status);
    }
    Ok(StatusSnapshot {
        entries,
        this_update: now,
        next_update: Some(now + 86400),
        not_after,
    })
}

fn sign(
    alg: &str,
    ca: &CaIdentity,
    snapshot: &StatusSnapshot,
    config: &GenerationConfig,
    seal_key: &SealKey,
    seal_cert: &[u8],
) -> Result<(Vec<u8>, GenerationTimings), String> {
    let seal = |manifest: &[u8]| hoike_sign::create_cms_seal(manifest, seal_key, seal_cert);
    // A fixed key: the harness measures signing, not key generation, and a
    // fixed key keeps two runs comparable.
    let secret = [0x5au8; 32];
    match alg {
        "ecdsa-p256" => {
            let key = p256::ecdsa::SigningKey::from_bytes((&secret).into())
                .map_err(|e| format!("P-256 key: {e}"))?;
            let mut signer = hoike_sign::EcdsaP256Signer::new(key);
            hoike_sign::produce_bundle_timed::<_, hoike_sign::EcdsaSignatureBytes>(
                ca,
                snapshot,
                config,
                &mut signer,
                seal,
                None,
            )
        }
        "ml-dsa-44" => {
            let mut signer = hoike_sign::ml_dsa_44_signer(&secret);
            hoike_sign::produce_bundle_timed::<_, hoike_sign::MlDsaSignatureBytes>(
                ca,
                snapshot,
                config,
                &mut signer,
                seal,
                None,
            )
        }
        "ml-dsa-65" => {
            let mut signer = hoike_sign::ml_dsa_65_signer(&secret);
            hoike_sign::produce_bundle_timed::<_, hoike_sign::MlDsaSignatureBytes>(
                ca,
                snapshot,
                config,
                &mut signer,
                seal,
                None,
            )
        }
        "ml-dsa-87" => {
            let mut signer = hoike_sign::ml_dsa_87_signer(&secret);
            hoike_sign::produce_bundle_timed::<_, hoike_sign::MlDsaSignatureBytes>(
                ca,
                snapshot,
                config,
                &mut signer,
                seal,
                None,
            )
        }
        other => {
            return Err(format!(
                "unknown --alg '{other}' (expected: ecdsa-p256, ml-dsa-44, ml-dsa-65, ml-dsa-87)"
            ));
        }
    }
    .map_err(text)
}

fn write_serving_files(
    dir: &Path,
    bundle_path: &Path,
    seal_cert: &[u8],
    args: &Args,
    compat: CertIdCompat,
) -> Result<(), String> {
    let io = |path: &Path, e: std::io::Error| format!("{}: {e}", path.display());
    let pin = dir.join("seal-signer.der");
    std::fs::write(&pin, seal_cert).map_err(|e| io(&pin, e))?;

    let config = format!(
        "# Written by `hoike-perf signer-pass`. A keyless edge serving one\n\
         # synthetic CA; the seal certificate is pinned, so the bundle goes\n\
         # through authenticated admission like a production one.\n\
         [server]\nmode = \"edge\"\nlisten = \"{listen}\"\n\n\
         [storage]\nbundle_dir = \"{dir}\"\nstate_db = \"{dir}/state\"\n\
         seal_signer_pins = [\"{pin}\"]\n\n\
         [[ca]]\nlabel = \"{LABEL}\"\nbundle_file = \"{bundle}\"\n\
         nonce_policy = \"ignore\"\ncompleteness = \"partial\"\n",
        listen = args.listen,
        dir = dir.display(),
        pin = pin.display(),
        bundle = bundle_path.display(),
    );
    let config_path = dir.join("hoike.toml");
    std::fs::write(&config_path, config).map_err(|e| io(&config_path, e))?;

    // Requests use SHA-256 CertIDs unless the bundle indexes SHA-1 only.
    let (digest, name_hash, key_hash) = match compat {
        CertIdCompat::Sha1Only => {
            use sha1::Digest as _;
            (
                CertIdDigest::Sha1,
                sha1::Sha1::digest(ISSUER_NAME).to_vec(),
                sha1::Sha1::digest(ISSUER_KEY).to_vec(),
            )
        }
        _ => (
            CertIdDigest::Sha256,
            Sha256::digest(ISSUER_NAME).to_vec(),
            Sha256::digest(ISSUER_KEY).to_vec(),
        ),
    };
    let mut corpus = Corpus::default();
    // Hits are spread over the whole population, not its first serials.
    let hits = args.corpus_hits.min(args.entries);
    for n in 0..hits {
        let index = (u128::from(n) * u128::from(args.entries) / u128::from(hits)) as u64;
        let serial = issued_serial(args.seed, index);
        corpus
            .hits
            .push(encode_request(digest, &name_hash, &key_hash, &serial)?);
    }
    for n in 0..args.corpus_misses {
        let serial = unissued_serial(args.seed, n);
        corpus
            .misses
            .push(encode_request(digest, &name_hash, &key_hash, &serial)?);
    }
    corpus.write(&dir.join("requests.corpus"))
}

fn print_report(r: &Report) {
    let share = |secs: f64| 100.0 * secs / r.pass_secs.max(1e-9);
    println!(
        "Signer pass: {} entries, {}, certid {}, bucket {}",
        r.entries, r.algorithm, r.certid, r.bucket_size
    );
    println!(
        "  (setup: seed mirror        {:>10.3} s)",
        r.setup_seed_mirror_secs
    );
    for (name, secs) in [
        ("mirror read", r.mirror_read_secs),
        ("snapshot", r.snapshot_secs),
        ("prepare", r.prepare_secs),
        ("sign", r.sign_secs),
        ("build + seal", r.build_secs),
        ("write (fsync)", r.write_secs),
    ] {
        println!("  {name:<26} {secs:>10.3} s  {:>5.1} %", share(secs));
    }
    println!("  {:<26} {:>10.3} s", "pass total", r.pass_secs);
    println!(
        "  {} signatures, {:.0} per second on {} thread(s)",
        r.signatures, r.signatures_per_sec, r.sign_threads
    );
    println!(
        "  bundle {:.1} MiB ({:.0} bytes per entry), peak RSS {:.1} MiB",
        r.bundle_bytes as f64 / 1048576.0,
        r.bytes_per_entry,
        r.peak_rss_bytes as f64 / 1048576.0
    );
}

/// Peak resident set of this process. `ru_maxrss` is bytes on macOS and
/// kilobytes on Linux.
fn peak_rss_bytes() -> u64 {
    // SAFETY: `getrusage` writes one `rusage` into the buffer it is given.
    let usage = unsafe {
        let mut usage: libc::rusage = std::mem::zeroed();
        if libc::getrusage(libc::RUSAGE_SELF, &mut usage) != 0 {
            return 0;
        }
        usage
    };
    let raw = u64::try_from(usage.ru_maxrss).unwrap_or(0);
    if cfg!(target_os = "macos") {
        raw
    } else {
        raw * 1024
    }
}

fn unix_now() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

fn text(e: impl std::fmt::Display) -> String {
    e.to_string()
}
