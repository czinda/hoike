use clap::Parser;
use std::path::PathBuf;
use std::str::FromStr;
use std::sync::Arc;
use tracing::{error, info, warn};

#[derive(Parser)]
#[command(
    name = "hoike",
    // From CARGO_PKG_VERSION. A released binary that cannot say what it is
    // leaves an operator with only the image tag to go on, and the security
    // target records software identification (FPT_IDV_EXT.1) as a requirement.
    version,
    about = "hoike — OCSP responder for pre-signed ahu bundles"
)]
struct Cli {
    #[command(subcommand)]
    command: Commands,
}

#[derive(clap::Subcommand)]
#[allow(clippy::large_enum_variant)]
enum Commands {
    /// Start the OCSP responder
    Serve {
        /// Config file path
        #[arg(long, default_value = "hoike.toml")]
        config: PathBuf,
    },
    /// Explicitly initialize a fresh state directory (refuses existing state)
    InitState {
        /// Config file path
        #[arg(long, default_value = "hoike.toml")]
        config: PathBuf,
    },
    /// Check configuration and bundle trust without installing or changing state
    Check {
        /// Config file path
        #[arg(long, default_value = "hoike.toml")]
        config: PathBuf,
        /// Also contact outside services: fetch each CRL configured by URL
        /// and verify it, and read each CA's signer lease row (nothing is
        /// written)
        #[arg(long)]
        online: bool,
    },
    /// Produce a signed ahu bundle from a revocation source
    Sign {
        /// Run one signing pass from a signer's configuration and exit: the
        /// pass a running signer runs, with its sources, keys, epoch
        /// numbering and `incremental_signing`, installed in the node's
        /// state as an import is. For a signer that is not left running (an
        /// offline signing host). Every other option but --ca and
        /// --delta-out belongs to the form without a configuration.
        #[arg(
            long,
            value_name = "PATH",
            conflicts_with_all = [
                "crl", "crl_url", "output", "issuer", "epoch", "certid_compat",
                "good_serials", "sig_alg", "issuer_name_b64", "issuer_key_b64",
                "signing_key", "seal_key", "seal_cert", "seal_alg", "dual_alg",
                "pq_signing_key", "demo_key",
            ]
        )]
        config: Option<PathBuf>,
        /// With --config: also write the delta from the generation held
        /// before the pass to the one it produced, for carrying to a node
        /// that holds the earlier one. The pass replaces the file: one
        /// already there must be a delta, and after a pass that wrote no
        /// delta it is not there
        #[arg(long, value_name = "PATH", requires = "config")]
        delta_out: Option<PathBuf>,
        /// CA label (with --config: sign this CA only; default every CA
        /// that has a source)
        #[arg(long, required_unless_present = "config")]
        ca: Option<String>,
        /// CRL file to ingest (DER or PEM)
        #[arg(
            long,
            required_unless_present_any = ["crl_url", "config"],
            conflicts_with = "crl_url"
        )]
        crl: Option<PathBuf>,
        /// Fetch the CRL from this URL instead of a file: http://, https://,
        /// or (built with dogtag-sync) an ldap:// or ldaps:// URL read
        /// anonymously over TLS (one fetch, 30 second limit, no cache)
        #[arg(long)]
        crl_url: Option<String>,
        /// Output bundle path
        #[arg(short, long, default_value = "output.ahu")]
        output: PathBuf,
        /// Issuer certificate (DER) for CertID computation
        #[arg(long)]
        issuer: Option<PathBuf>,
        /// Epoch number for this generation
        #[arg(long, default_value = "1")]
        epoch: u64,
        /// CertID compatibility mode
        #[arg(long, default_value = "dual")]
        certid_compat: String,
        /// Include known-good serials from a file (one hex serial per line)
        #[arg(long)]
        good_serials: Option<PathBuf>,
        /// Signing algorithm: ecdsa-p256 (default), ecdsa-p384, ecdsa-p521,
        /// rsa-pkcs1-sha{256,384,512}, rsa-pss-sha{256,384,512}, ml-dsa-44,
        /// ml-dsa-65, ml-dsa-87. RSA and the larger curves need --signing-key.
        #[arg(long, default_value = "ecdsa-p256")]
        sig_alg: String,
        /// Base64-encoded DER issuer name (for correct CertID hashes)
        #[arg(long)]
        issuer_name_b64: Option<String>,
        /// Base64-encoded issuer public key bytes (for correct CertID hashes)
        #[arg(long)]
        issuer_key_b64: Option<String>,
        /// Path to PKCS#8 PEM or DER signing key file
        #[arg(long, conflicts_with = "demo_key")]
        signing_key: Option<PathBuf>,
        /// Path to PKCS#8 PEM or DER seal key file: ECDSA P-256, ML-DSA-44/65/87
        /// or RSA, detected from the file (required with --seal-cert for
        /// file/HSM production signing; must be distinct from the signing key)
        #[arg(long)]
        seal_key: Option<PathBuf>,
        /// Path to PEM or DER seal certificate (required with --seal-key for
        /// file/HSM production signing)
        #[arg(long)]
        seal_cert: Option<PathBuf>,
        /// Seal algorithm for an RSA --seal-key: rsa-pss-sha{256,384,512} or
        /// rsa-pkcs1-sha{256,384,512} (default rsa-pss-sha256). ECDSA P-256
        /// and ML-DSA seal keys need no setting.
        #[arg(long, requires = "seal_key")]
        seal_alg: Option<String>,
        /// Produce a dual-algorithm bundle: --sig-alg is the classical algorithm,
        /// --dual-alg is the post-quantum algorithm (e.g. ml-dsa-87)
        #[arg(long)]
        dual_alg: Option<String>,
        /// Path to PKCS#8 PEM or DER PQ signing key file (for --dual-alg)
        #[arg(long)]
        pq_signing_key: Option<PathBuf>,
        /// Use an ephemeral demo key (NOT FOR PRODUCTION)
        #[arg(long)]
        demo_key: bool,
    },
    /// Query a running OCSP responder with optional algorithm preference
    Query {
        /// Responder URL (e.g. http://localhost:2560)
        #[arg(long)]
        url: String,
        /// Subject certificate to ask about (PEM or DER). Supplies the serial
        /// number, and cross-checks its issuer against --issuer.
        #[arg(long)]
        cert: Option<PathBuf>,
        /// Issuing CA certificate (PEM or DER). Supplies both issuer hashes.
        #[arg(long, conflicts_with_all = ["issuer_name_b64", "issuer_key_b64"])]
        issuer: Option<PathBuf>,
        /// Hex-encoded serial number (not needed with --cert)
        #[arg(long)]
        serial: Option<String>,
        /// Base64-encoded DER issuer name (pre-extracted; prefer --issuer)
        #[arg(long, requires = "issuer_key_b64")]
        issuer_name_b64: Option<String>,
        /// Base64-encoded issuer public key bytes (pre-extracted; prefer --issuer)
        #[arg(long, requires = "issuer_name_b64")]
        issuer_key_b64: Option<String>,
        /// Preferred signature algorithms (comma-separated, e.g. "ml-dsa-87,ecdsa-p256")
        #[arg(long)]
        prefer: Option<String>,
    },
    /// Install an authenticated bundle into a configured CA destination
    /// (offline; enclave/air-gap deployments)
    Import {
        /// Path to the .ahu bundle to install
        #[arg(long)]
        bundle: PathBuf,
        /// Configured CA label whose destination to install into
        #[arg(long)]
        ca: String,
        /// Config file (to determine the CA destination and state directory)
        #[arg(long, default_value = "hoike.toml")]
        config: PathBuf,
    },
    /// Work with the audit file written under `[audit] path`
    Audit {
        #[command(subcommand)]
        command: AuditCommand,
    },
}

#[derive(clap::Subcommand)]
enum AuditCommand {
    /// Check the chain through one or more audit files. Exits 1 if a record
    /// was changed or removed.
    Verify {
        /// The files, oldest first (a rotated log: `audit.jsonl.1 audit.jsonl`)
        #[arg(required = true)]
        files: Vec<PathBuf>,
        /// The sequence number and digest of the last record, as an earlier
        /// run printed them (`SEQ:DIGEST`), held somewhere the file's
        /// writers cannot reach. The files must contain that record.
        #[arg(long, value_name = "SEQ:DIGEST")]
        expect_head: Option<String>,
        /// The public half of the node's `[audit] checkpoint_key` (PEM or
        /// DER, as `openssl pkey -pubout` writes it). Every checkpoint must
        /// be signed by it and there must be at least one. May be repeated,
        /// for a key that was replaced.
        #[arg(long, value_name = "FILE")]
        checkpoint_key: Vec<PathBuf>,
        /// The files given are the whole record: the first record must be
        /// the first of its chain. Without this, files whose first records
        /// are missing verify with a note, as a rotated file given alone
        /// does.
        #[arg(long)]
        from_start: bool,
    },
}

fn main() {
    let cli = Cli::parse();

    {
        use tracing_subscriber::prelude::*;
        // The diagnostic stream obeys RUST_LOG. The audit layer does not: an
        // audit record is written whatever the diagnostic level is.
        let diagnostics = tracing_subscriber::fmt::layer().with_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| "info,tower_http=debug".parse().unwrap()),
        );
        tracing_subscriber::registry()
            .with(diagnostics)
            .with(hoike_server::audit_log::layer())
            .init();
    }

    match cli.command {
        Commands::Audit {
            command:
                AuditCommand::Verify {
                    files,
                    expect_head,
                    checkpoint_key,
                    from_start,
                },
        } => run_audit_verify(files, expect_head, checkpoint_key, from_start),
        Commands::Serve { config } => {
            let rt = tokio::runtime::Runtime::new().expect("failed to create tokio runtime");
            rt.block_on(run_server(config));
        }
        Commands::InitState { config } => {
            run_init_state(config);
        }
        Commands::Check { config, online } => {
            run_check(config, online);
        }
        Commands::Sign {
            config: Some(config),
            delta_out,
            ca,
            ..
        } => run_sign_pass(config, ca, delta_out),
        Commands::Sign {
            config: None,
            delta_out: _,
            ca,
            crl,
            crl_url,
            output,
            issuer,
            epoch,
            certid_compat,
            good_serials,
            sig_alg,
            issuer_name_b64,
            issuer_key_b64,
            signing_key,
            seal_key,
            seal_cert,
            seal_alg,
            dual_alg,
            pq_signing_key,
            demo_key,
        } => {
            run_sign(
                ca.expect("clap requires --ca without --config"),
                crl,
                crl_url,
                output,
                issuer,
                epoch,
                certid_compat,
                good_serials,
                sig_alg,
                issuer_name_b64,
                issuer_key_b64,
                signing_key,
                seal_key,
                seal_cert,
                seal_alg,
                dual_alg,
                pq_signing_key,
                demo_key,
            );
        }
        Commands::Query {
            url,
            cert,
            issuer,
            serial,
            issuer_name_b64,
            issuer_key_b64,
            prefer,
        } => {
            run_query(
                url,
                cert,
                issuer,
                serial,
                issuer_name_b64,
                issuer_key_b64,
                prefer,
            );
        }
        Commands::Import { bundle, ca, config } => {
            run_import(bundle, ca, config);
        }
    }
}

/// `hoike audit verify`: report every place the chain does not hold, and the
/// head to keep. Exit 1 on any fault; files without a single record are one.
fn run_audit_verify(
    files: Vec<PathBuf>,
    expect_head: Option<String>,
    key_files: Vec<PathBuf>,
    from_start: bool,
) {
    let keys: Vec<_> = key_files
        .iter()
        .map(|path| {
            hoike_core::audit_log::load_checkpoint_public(path).unwrap_or_else(|e| {
                eprintln!("cannot read the checkpoint key: {e}");
                std::process::exit(2);
            })
        })
        .collect();
    let report = hoike_core::audit_log::verify_with_keys(&files, &keys).unwrap_or_else(|e| {
        eprintln!("cannot read the audit file: {e}");
        std::process::exit(2);
    });
    let mut faults = report.issues.len();
    for issue in &report.issues {
        println!("{}:{}: {}", issue.file.display(), issue.line, issue.what);
    }
    match (&report.head, report.first_seq) {
        (Some((seq, digest)), Some(first)) => {
            println!("records:  {} (sequence {first} to {seq})", report.records);
            if report.starts_mid_chain {
                println!(
                    "note:     the first record continues an earlier file that was not given; \
                     records before sequence {first} were not checked"
                );
            }
            println!("head:     {seq}:{digest}");
            if from_start && report.starts_mid_chain {
                faults += 1;
                println!(
                    "start:    the first record is sequence {first} and names a record before \
                     it: the start of the chain is not in these files"
                );
            }
        }
        _ => {
            // Nothing to hold: an emptied file is not a chain that holds.
            faults += 1;
            println!("records:  0");
            println!("empty:    no records in the files given");
        }
    }
    let last = report.head.as_ref().map_or(0, |(seq, _)| *seq);
    match (keys.is_empty(), report.signed_through) {
        (true, _) if report.checkpoints > 0 => println!(
            "note:     {} checkpoint signature(s) not checked: give --checkpoint-key",
            report.checkpoints
        ),
        (true, _) => {}
        (false, Some(through)) => println!(
            "signed:   through sequence {through}; {} later record(s) have no signature over \
             them yet",
            last - through
        ),
        (false, None) => {
            faults += 1;
            println!("signed:   NO checkpoint signed by the given key: nothing here is signed for");
        }
    }
    if let Some(expected) = expect_head {
        let found = expected.split_once(':').and_then(|(seq, digest)| {
            let seq: u64 = seq.parse().ok()?;
            Some(head_is_present(&files, seq, digest))
        });
        match found {
            Some(true) => println!("expected: the record {expected} is present"),
            Some(false) => {
                faults += 1;
                println!(
                    "expected: the record {expected} is NOT in these files: they were cut short \
                     or written again"
                );
            }
            None => {
                eprintln!("--expect-head takes SEQ:DIGEST, as `head:` prints it");
                std::process::exit(2);
            }
        }
    }
    if faults == 0 {
        println!("result:   the chain holds");
    } else {
        println!("result:   {faults} fault(s)");
        std::process::exit(1);
    }
}

/// Whether some line of `files` is record `seq` with digest `digest`.
fn head_is_present(files: &[PathBuf], seq: u64, digest: &str) -> bool {
    use std::io::BufRead;
    files.iter().any(|path| {
        std::fs::File::open(path).is_ok_and(|file| {
            std::io::BufReader::new(file)
                .split(b'\n')
                .map_while(Result::ok)
                .any(|line| {
                    hoike_core::audit_log::line_digest(&line) == digest
                        && serde_json::from_slice::<serde_json::Value>(&line)
                            .is_ok_and(|v| v["seq"] == seq)
                })
        })
    })
}

/// In the state directory: the number and digest of the last record this
/// node wrote to its audit file. The state directory is the node's alone;
/// the audit file is read, rotated and copied by others.
const AUDIT_HEAD_FILE: &str = "audit-head";

/// What `[audit]` asks for besides the file: the checkpoint key, loaded,
/// and journald's socket. `hoike check` and `hoike serve` both call this.
fn audit_options(
    config: &hoike_core::Config,
    audit: &hoike_core::config::AuditConfig,
) -> Result<hoike_server::audit_log::Options, String> {
    use hoike_core::audit_log::CheckpointKey;
    let checkpoint_key = match &audit.checkpoint_key {
        Some(path) => {
            let key =
                CheckpointKey::load(path).map_err(|e| format!("audit.checkpoint_key: {e}"))?;
            // The one other Ed25519 key a node holds. A key that signs
            // gossip frames must not also be the one that signs for the
            // audit trail.
            let gossip_key = config.gossip.as_ref().and_then(|g| g.identity_key.as_ref());
            if let Some(Ok(other)) = gossip_key.map(|p| CheckpointKey::load(p)) {
                if other.public_hex() == key.public_hex() {
                    return Err(
                        "audit.checkpoint_key is the gossip identity key: it must be a key of \
                         its own"
                            .into(),
                    );
                }
            }
            Some(key)
        }
        None => None,
    };
    Ok(hoike_server::audit_log::Options {
        checkpoint_key,
        head_file: Some(config.storage.state_db.join(AUDIT_HEAD_FILE)),
        journal_socket: audit
            .journal
            .then(|| PathBuf::from(hoike_server::audit_log::JOURNAL_SOCKET)),
    })
}

/// Open the audit file `[audit]` names, if it names one, and record this
/// start in it; `Ok(true)` when its checkpoints are signed. Call this
/// holding the state directory's writer lock. The file has one writer, and
/// the lock is what makes this process that one: opened before the lock, a
/// second process started by mistake would write its start into a chain
/// the first is still extending, and `hoike audit verify` would report the
/// break from then on.
fn open_audit_file(config: &hoike_core::Config, command: &'static str) -> Result<bool, String> {
    let Some(audit) = config.audit.as_ref() else {
        return Ok(false);
    };
    let options = audit_options(config, audit).map_err(|e| format!("Configuration error: {e}"))?;
    let signs = options.checkpoint_key.is_some();
    // Said at every start, and not refused: a node that starts today keeps
    // starting. `hoike check` says the same.
    if let Some(exposure) = audit
        .checkpoint_key
        .as_deref()
        .and_then(hoike_core::audit_log::checkpoint_key_exposure)
    {
        warn!("audit.checkpoint_key {exposure}");
    }
    let resume = hoike_server::audit_log::open(&audit.path, options)
        .map_err(|e| format!("Failed to open audit file {}: {e}", audit.path.display()))?;
    // The record of this start says how the file stood against the head
    // this node kept of its own last record: the checkpoint below signs for
    // everything in the file, and the file is whatever was left there.
    let resume_as = resume.as_str().unwrap_or("unchecked");
    match resume.mismatch() {
        Some((expected_head, found_head)) => {
            eprintln!(
                "hoike: the audit file {} does not end where this node left it \
                 (kept {expected_head}, found {found_head}); recorded, and \
                 `hoike audit verify` will report it",
                audit.path.display()
            );
            hoike_server::obs::audit!(
                event = "audit_log_opened",
                path = %audit.path.display(),
                version = env!("CARGO_PKG_VERSION"),
                command,
                resume = resume_as,
                expected_head = %expected_head,
                found_head = %found_head,
                "audit file opened: it does not end where this node left it"
            );
        }
        None => hoike_server::obs::audit!(
            event = "audit_log_opened",
            path = %audit.path.display(),
            version = env!("CARGO_PKG_VERSION"),
            command,
            resume = resume_as,
            "audit file opened"
        ),
    }
    // Now, which signs for whatever an earlier run left unsigned.
    hoike_server::audit_log::checkpoint();
    Ok(signs)
}

async fn run_server(config_path: PathBuf) {
    let config = hoike_core::Config::from_file(&config_path).unwrap_or_else(|e| {
        eprintln!("Failed to load config from {}: {e}", config_path.display());
        std::process::exit(1);
    });

    if let Err(e) = config.validate_transport(cfg!(feature = "tls"), cfg!(feature = "metrics")) {
        eprintln!("Configuration error: {e}");
        std::process::exit(1);
    }

    // F04: hold the exclusive writer lock on the state directory for the
    // entire lifetime of this server — listener, background signer loop, and
    // admin on-demand writers all retain it through the responder.
    let writer_guard = std::sync::Arc::new(
        hoike_core::StateDirectoryLock::acquire(&config.storage.state_db).unwrap_or_else(|e| {
            eprintln!(
                "Failed to lock state directory {}: {e}",
                config.storage.state_db.display()
            );
            std::process::exit(1);
        }),
    );

    // The audit file, before anything worth recording happens and after the
    // lock: the file is this process's to write only once it holds the state
    // directory. A node told to keep one and unable to does not start.
    let signs_checkpoints = open_audit_file(&config, "serve").unwrap_or_else(|e| {
        eprintln!("{e}");
        std::process::exit(1);
    });
    if let (true, Some(audit)) = (signs_checkpoints, config.audit.as_ref()) {
        // Signed at the start for whatever an earlier run left unsigned, and
        // from here for as long as the node runs.
        let every = std::time::Duration::from_secs(audit.checkpoint_secs);
        tokio::spawn(async move {
            let mut tick = tokio::time::interval(every);
            tick.tick().await;
            loop {
                tick.tick().await;
                hoike_server::audit_log::checkpoint();
            }
        });
    }

    // Validate existing state before any preflight, signing, or source
    // mutation. State is never initialized implicitly: a missing or incomplete
    // state directory is an operator error, not a fresh timeline.
    let state_file = config.storage.state_db.join("state.json");
    if let Err(e) = hoike_core::StateStore::open(&state_file) {
        eprintln!("State directory validation failed: {e}");
        if state_file.exists() {
            eprintln!(
                "Recovery means restoring the state directory — marks and committed \
                 snapshots together — from backup; it is never reset in place."
            );
        } else {
            eprintln!(
                "Run `hoike init-state --config {path}` once to initialize a new state \
                 directory.",
                path = config_path.display()
            );
        }
        std::process::exit(1);
    }

    let listen = config.server.listen.clone();
    let needs_signing = config.needs_signing();

    // Recover expired delegated certificates before initial signing or live loading.
    if needs_signing {
        for ca in &config.ca {
            // Hardware keys: prove the token can serve this configuration
            // before anything is signed or served.
            #[cfg(feature = "pkcs11")]
            match hoike_sign::orchestrate::probe_pkcs11_signing_key(ca, &config.crypto) {
                Ok(Some(report)) => info!(
                    ca = ca.label,
                    token = %report.token,
                    sig_alg = %ca.sig_alg,
                    mechanism = %report.mechanism,
                    "PKCS#11 signing key validated"
                ),
                Ok(None) => {}
                Err(e) => {
                    eprintln!("PKCS#11 signing key check failed for {}: {e}", ca.label);
                    std::process::exit(1);
                }
            }
            if let Err(e) = prepare_signer_material(ca, &config.crypto).await {
                eprintln!("Signing material preflight failed for {}: {e}", ca.label);
                std::process::exit(1);
            }
            // C18: load and check everything the first pass needs that does
            // not depend on the revocation source — policy, CertID digests,
            // signing key, responder certificate, seal pair — through the
            // loader the pass itself uses, so a configuration error is a
            // preflight error naming the CA rather than a failed first pass.
            // After the rotation step above: a renewed certificate is the one
            // checked.
            if let Err(e) = hoike_sign::orchestrate::preflight_signer_material(ca, &config.crypto) {
                eprintln!("Signing material preflight failed for {}: {e}", ca.label);
                std::process::exit(1);
            }
        }
    }

    // Create persistent revocation sources — stateful sources like DogtagSync
    // must survive across signer loop iterations to retain their in-memory
    // snapshot and sync cookie. Needed for both combined and signer modes.
    let mut persistent_sources = if needs_signing {
        Some(
            hoike_sign::create_persistent_sources(&config).unwrap_or_else(|e| {
                eprintln!("Failed to create revocation sources: {e}");
                std::process::exit(1);
            }),
        )
    } else {
        None
    };

    // C4 phase B: a node configured with a signer lease signs only while it
    // holds it, and takes its epochs from the lease store. What can be
    // checked without the database is checked here and stops the node; the
    // database being down does not — the lease is then simply not held.
    let lease_keeper = match (persistent_sources.as_mut(), config.signer.lease.as_ref()) {
        (Some(sources), Some(lease)) => {
            let keeper = hoike_sign::mirror::lease::open_lease_store(lease)
                .and_then(|store| {
                    hoike_sign::orchestrate::lease_keeper(
                        &config,
                        store,
                        hoike_core::lease::monotonic_clock(),
                    )
                })
                .unwrap_or_else(|e| {
                    eprintln!("Signer lease: {e}");
                    std::process::exit(1);
                });
            if let Some(keeper) = keeper.as_ref() {
                sources.set_lease(keeper.clone());
            }
            keeper
        }
        _ => None,
    };

    // Install the Prometheus recorder (no-op unless built with --features
    // metrics) before the initial signing pass and the first bundle load, so
    // a startup signing failure and an initial-load failure are both counted,
    // not just later ones.
    if hoike_server::install_metrics() {
        info!("Prometheus metrics recorder installed");
    }

    // In signing modes, run an initial signing pass before loading bundles so
    // there's something to serve immediately (combined) or a fresh generation
    // on disk (signer).
    if config.signer.standby && persistent_sources.is_some() {
        // A standby signs nothing, at startup included: the generation it
        // serves and numbers from is whatever the active signer delivered to
        // its bundle directory.
        warn!(
            mode = config.server.mode.as_str(),
            "signer.standby is set: no generation is produced until \
             POST /api/admin/signer/activate"
        );
        hoike_server::obs::audit!(
            event = "signer_standby",
            trigger = "startup",
            "signer started in standby"
        );
    } else if let Some(seen) = persistent_sources.as_ref().and_then(|_| {
        hoike_server::signer_control::recorded_stall(&hoike_server::signer_control::stall_record(
            &config.storage.state_db,
        ))
    }) {
        // Stalled when it stopped: only an operator ends that, so the pass
        // at start is not run either. Gossip is not up yet to say whether
        // the other signer is still there.
        warn!(
            mode = config.server.mode.as_str(),
            ca = %seen.ca,
            origin_node = %seen.origin_node,
            epoch = seen.epoch,
            "this signer was stalled when it stopped and still is: no generation is \
             produced until POST /api/admin/signer/activate"
        );
        hoike_server::obs::audit!(
            event = "signer_stalled",
            trigger = "startup",
            ca = %seen.ca,
            origin_node = %seen.origin_node,
            epoch = seen.epoch,
            "signer started stalled"
        );
    } else if lease_keeper.as_ref().is_some_and(|keeper| {
        // The first round, before anything is signed. The pass below
        // renews around itself; the renewal task takes over once the server
        // is up.
        let round = keeper.tick();
        hoike_server::lease::report(keeper, round, &mut false);
        !keeper.holds()
    }) {
        // Like a standby, but not by configuration: another node holds the
        // lease, or the lease store cannot be reached.
        warn!(
            mode = config.server.mode.as_str(),
            "the signer lease is not held: no generation is produced until it is"
        );
    } else if let Some(sources) = persistent_sources.as_ref() {
        info!(
            mode = config.server.mode.as_str(),
            "running initial bundle production"
        );
        // Nothing else renews the lease yet, and a first pass over a large
        // CA outlasts one grant.
        let first_pass = || hoike_sign::sign_and_write_all(&config, sources);
        let produced = match lease_keeper.as_deref() {
            Some(keeper) => hoike_server::lease::renew_while(keeper, first_pass),
            None => first_pass(),
        };
        if let Err(e) = produced {
            hoike_server::obs::record_signer_generation_failure("startup");
            hoike_server::obs::audit!(
                event = "signer_generation_failed",
                trigger = "startup",
                error = %e,
                "initial signing pass failed"
            );
            if !config.is_combined() {
                // A signer exists to produce bundles; with none produced it
                // has nothing to do.
                eprintln!("Initial signer pass failed: {e}");
                std::process::exit(1);
            }
            // C18: a combined node also serves. Its signing material passed
            // the preflight above, so this failure is the revocation source
            // — unreachable, or its data expired. Taking the responder down
            // with it would turn a source outage into an OCSP outage while a
            // valid generation sits on disk. Keep serving that generation;
            // the signer loop retries at the next `batch_interval`. If there
            // is no generation to serve, the bundle load below fails and
            // says so.
            eprintln!(
                "Initial signer pass failed: {e}\n\
                 Continuing in combined mode: serving the generation already on disk. \
                 The signer retries at the next batch_interval."
            );
            error!(
                error = %e,
                "initial signer pass failed; serving the generation already on disk"
            );
        }
    }

    let state = hoike_core::ResponderState::load(config.clone(), writer_guard.clone())
        .unwrap_or_else(|e| {
            hoike_server::obs::record_bundle_load_failure(
                "all",
                hoike_server::obs::load_failure_reason(&e),
            );
            hoike_server::obs::audit!(
                event = "bundle_load_failed",
                trigger = "initial_load",
                reason = hoike_server::obs::load_failure_reason(&e),
                error = %e,
                "initial bundle load failed"
            );
            eprintln!("Failed to initialize responder: {e}");
            if config.signer.lease.is_some() && !config.signer.standby {
                eprintln!(
                    "This node does not hold the signer lease, so it produced no generation \
                     of its own. A node that follows starts from the holder's current \
                     bundle: install it with `hoike import --bundle <file> --ca <label> \
                     --config {}` (or deliver it to the bundle directory) and start again.",
                    config_path.display()
                );
            }
            if config.signer.standby {
                eprintln!(
                    "signer.standby is set, so this node produced no generation of its own. \
                     A standby starts from the active signer's current bundle: install it \
                     with `hoike import --bundle <file> --ca <label> --config {}` (or \
                     deliver it to the bundle directory) and start again.",
                    config_path.display()
                );
            }
            std::process::exit(1);
        });

    // F10: per-CA forwarding clients are validated here — an unreadable,
    // empty, or malformed `forward_ca` bundle (or a root pinned to a
    // non-HTTPS target) aborts startup instead of degrading the forward
    // channel at request time.
    let mut app_state = hoike_server::AppState::new(state, config.clone()).unwrap_or_else(|e| {
        eprintln!("Failed to build per-CA forwarding clients: {e}");
        std::process::exit(1);
    });

    // Attach the shared signing context (holds the persistent sources behind a
    // mutex) so the admin API and the background loop serialize on one lock.
    if let Some(sources) = persistent_sources {
        let ctx = hoike_server::SignerContext::from_config_in(
            sources,
            &config.signer,
            &config.storage.state_db,
        );
        app_state = app_state.with_signer_context(ctx);
    }

    // A distinct signer is required for every live CA.
    for ca in config.ca.iter().filter(|ca| ca.nonce_policy == "live") {
        let live = hoike_server::LiveSignerState::from_config_with_crypto(ca, &config.crypto)
            .unwrap_or_else(|e| {
                eprintln!("Failed to load live signer for {}: {e}", ca.label);
                std::process::exit(1);
            });
        app_state = app_state.with_live_signer_for(&ca.label, live);
    }

    // Start gossip BEFORE the signer loop so the loop can announce generations
    // through the live node. The handle is kept (wrapped in `Arc`, attached to
    // `AppState`) rather than dropped, so admin fleet endpoints and the signer
    // path can reach membership, the generation table, and `announce_generation`.
    if let Some(gossip_cfg) = &config.gossip {
        if gossip_cfg.enabled {
            let (msg_tx, mut msg_rx) =
                tokio::sync::mpsc::channel::<hoike_gossip::GossipMessage>(256);

            // Bridge the core TOML string to the explicit policy (already
            // validated by Config::validate_for_mode; a mismatch here is still
            // fatal rather than defaulted).
            let auth_mode =
                hoike_gossip::AuthMode::from_str(&gossip_cfg.auth_mode).unwrap_or_else(|e| {
                    eprintln!("Invalid gossip configuration: {e}");
                    std::process::exit(1);
                });

            let gc = hoike_gossip::GossipConfig {
                enabled: true,
                bind: gossip_cfg.bind.clone(),
                seeds: gossip_cfg.seeds.clone(),
                node_name: gossip_cfg.node_name.clone(),
                auth_mode,
                identity_key: gossip_cfg.identity_key.clone(),
                peer_keys: gossip_cfg.peer_keys.clone(),
                peer_identities: gossip_cfg.peer_identities.clone(),
            };

            // F09: an invalid enabled gossip configuration or unreadable key
            // material is a fatal startup error — never a warning-and-continue
            // that would silently run unauthenticated gossip. Partitioned or
            // unreachable peers are NOT startup failures; they only degrade
            // gossip, never OCSP serving.
            let gossip_node = match hoike_gossip::GossipNode::start(gc, msg_tx).await {
                Ok(node) => node,
                Err(e) => {
                    eprintln!("gossip startup failed: {e}");
                    std::process::exit(1);
                }
            };
            info!("gossip node started");
            let gossip_node = std::sync::Arc::new(gossip_node);
            app_state = app_state.with_gossip(gossip_node.clone());

            // Consumer: fold received announcements into the generation
            // table so the fleet view can attribute epochs to nodes and
            // compute per-node staleness.
            let consumer_node = gossip_node.clone();
            let consumer_state = app_state.clone();
            // Pull-on-announce: fetch and admit the generations peers
            // announce. Off unless `[gossip.pull] enabled = true`.
            let puller = match hoike_server::pull::PullSettings::from_config(&config) {
                Ok(Some(settings)) => {
                    info!("gossip pull-on-announce enabled");
                    Some(hoike_server::pull::spawn(app_state.clone(), settings))
                }
                Ok(None) => None,
                Err(e) => {
                    eprintln!("gossip pull startup failed: {e}");
                    std::process::exit(1);
                }
            };
            // Every node says, on an interval, what it holds. The fleet view
            // is built from that, and where the node publishes its bundles a
            // late or recovering node catches up from it.
            {
                hoike_server::pull::spawn_announcer(
                    app_state.clone(),
                    std::time::Duration::from_secs(gossip_cfg.reannounce_secs.max(1)),
                );
            }
            tokio::spawn(async move {
                while let Some(msg) = msg_rx.recv().await {
                    match &msg {
                        hoike_gossip::GossipMessage::GenerationAnnouncement {
                            producer_id,
                            epoch,
                            origin_node,
                            bundle_url,
                            ..
                        } => {
                            info!(
                                origin = %origin_node,
                                producer = %producer_id,
                                epoch,
                                url = bundle_url.as_deref().unwrap_or("none"),
                                "received generation announcement"
                            );
                            consumer_node.record_generation(&msg).await;
                            // On a signer: is this another signer producing
                            // for one of this node's own CAs?
                            hoike_server::weigh_generation_announcement(&consumer_state, &msg);
                            if let Some(puller) = &puller {
                                puller.notify(&msg);
                            }
                        }
                        hoike_gossip::GossipMessage::UrgentRevocation {
                            producer_id,
                            epoch,
                            origin_node,
                            ..
                        } => {
                            info!(
                                origin = %origin_node,
                                producer = %producer_id,
                                epoch,
                                "received urgent revocation notice"
                            );
                            if let Some(puller) = &puller {
                                puller.notify(&msg);
                            }
                        }
                    }
                }
            });
        }
    }

    // In signing modes, start the background signer loop. It shares the same
    // `SignerContext` mutex as the admin API so on-demand and periodic signing
    // never race on epoch/cookie/write. It also gets the gossip handle so each
    // successful pass announces the new generation to the mesh.
    if needs_signing {
        if let Some(ctx) = app_state.signer.clone() {
            let signer_state = app_state.clone();
            let signer_config = config.clone();
            let signer_gossip = app_state.gossip.clone();
            // A standby follows until it is activated; a node with a lease
            // follows whenever it is not the holder, for as long as it runs.
            if ctx.control.is_standby() || ctx.control.lease().is_some() {
                let follower_state = app_state.clone();
                let follower_ctx = ctx.clone();
                tokio::spawn(async move {
                    follow_bundles_in_standby(follower_state, follower_ctx).await;
                });
            }
            // Renew the lease, and wake the signer loop when it is gained:
            // a new holder signs at once, not at its next interval.
            let lease_gained = Arc::new(tokio::sync::Notify::new());
            hoike_server::lease::spawn_keeper(app_state.clone(), lease_gained.clone());
            tokio::spawn(async move {
                run_signer_loop(
                    signer_state,
                    signer_config,
                    ctx,
                    signer_gossip,
                    lease_gained,
                )
                .await;
            });
        }
    } else {
        // Serving-only modes (edge/enclave) never run the signer loop, but
        // their bundle directory is still live — the signer publishes each
        // new generation to it (shared transfer volume). Pull-on-announce
        // is off by default, so poll: on an interval, hot-reload the router
        // when a bundle file has changed. A reload re-reads the bundle dir
        // with anti-rollback checks.
        let edge_state = app_state.responder.clone();
        let edge_app = app_state.clone();
        tokio::spawn(async move {
            let interval = reload_interval_secs();
            loop {
                tokio::time::sleep(std::time::Duration::from_secs(interval)).await;
                // A delta delivered beside the bundle first: it leaves the
                // full bundle it stands for at the configured path.
                hoike_server::follow_delta_files(&edge_app);
                if let Err(e) = edge_state.reload_if_changed() {
                    hoike_server::obs::record_bundle_load_failure(
                        "all",
                        hoike_server::obs::load_failure_reason(&e),
                    );
                    warn!(error = %e, "edge bundle reload failed; serving previous generation");
                }
            }
        });
    }

    // The recorder was installed earlier (before the initial load). If
    // configured, expose it on a dedicated private listener — never the public
    // OCSP port. Optionally TLS-terminated (server.metrics_tls).
    if let Some(metrics_listen) = config.server.metrics_listen.clone() {
        let metrics_state = app_state.clone();
        let metrics_tls = config.server.metrics_tls.clone();
        tokio::spawn(async move {
            let router = hoike_server::build_metrics_router(metrics_state);
            serve_listener("metrics", &metrics_listen, router, metrics_tls).await;
        });
    }

    // Health probes on their own listener: plain HTTP, in every build.
    if let Some(health_listen) = config.server.health_listen.clone() {
        let health_state = app_state.clone();
        tokio::spawn(async move {
            let router = hoike_server::health::build_health_router(health_state);
            serve_listener("health", &health_listen, router, None).await;
        });
    }

    // Dedicated admin/UI listener (NIAP PPCA FTP_TRP.1 trusted path). When
    // `admin_listen` is set, the management surface moves off the OCSP port and
    // TLS terminates here, leaving the OCSP data plane plaintext. When unset,
    // admin/UI stay nested on the OCSP router (legacy single-port layout).
    if let Some(admin_listen) = config.server.admin_listen.clone() {
        let admin_state = app_state.clone();
        let admin_tls = config.server.admin_tls.clone();
        if admin_tls.is_none() {
            warn!(
                listen = %admin_listen,
                "admin listener configured without admin_tls — management surface is PLAINTEXT"
            );
        }
        tokio::spawn(async move {
            let router = hoike_server::build_admin_router_standalone(admin_state);
            serve_listener("admin", &admin_listen, router, admin_tls).await;
        });
    }

    let app = hoike_server::build_router(app_state);

    let listener = tokio::net::TcpListener::bind(&listen)
        .await
        .unwrap_or_else(|e| {
            eprintln!("Failed to bind to {listen}: {e}");
            std::process::exit(1);
        });

    info!(listen = %listen, mode = config.server.mode.as_str(), "hoike OCSP responder starting");
    axum::serve(listener, app).await.unwrap();
}

/// Serve an axum router on `addr`, using TLS when `tls` is `Some` and the binary
/// was built with `--features tls`. Falls back to plaintext otherwise (warning
/// if TLS was requested but unavailable). Used for the metrics and admin
/// management listeners; the OCSP data plane is always plaintext.
async fn serve_listener(
    name: &str,
    addr: &str,
    router: axum::Router,
    tls: Option<hoike_core::config::TlsConfig>,
) {
    #[cfg(feature = "tls")]
    if let Some(tls) = tls.as_ref() {
        info!(listen = %addr, listener = name, "TLS listener starting");
        if let Err(e) = hoike_server::tls::serve_router_tls(addr, router, tls).await {
            warn!(error = %e, listener = name, "TLS listener exited");
        }
        return;
    }
    #[cfg(not(feature = "tls"))]
    if tls.is_some() {
        warn!(
            listener = name,
            "TLS configured but binary built without --features tls — listener disabled"
        );
        return;
    }

    match tokio::net::TcpListener::bind(addr).await {
        Ok(l) => {
            info!(listen = %addr, listener = name, "listener starting");
            if let Err(e) = axum::serve(l, router).await {
                warn!(error = %e, listener = name, "listener exited");
            }
        }
        Err(e) => {
            warn!(error = %e, listen = %addr, listener = name, "failed to bind listener")
        }
    }
}

/// Renewal runs before startup and every generation; an invalid replacement
/// must never reach bundle publication. Valid external renewals need no command.
///
/// Live-nonce material is validated under the configured `[crypto]` policy —
/// the policy the serving signer is loaded with — not the compatibility
/// default, so this check cannot pass material the real load then refuses.
async fn prepare_signer_material(
    ca: &hoike_core::config::CaConfig,
    crypto: &hoike_core::config::CryptoConfig,
) -> Result<(), String> {
    if let Some(cert) = hoike_sign::orchestrate::load_responder_cert(ca)? {
        let renew_before = ca
            .key_rotation
            .as_ref()
            .map(|r| r.renew_before_days.saturating_mul(86400))
            .unwrap_or(7 * 86400);
        let status = hoike_sign::check_and_log_rotation(&ca.label, &cert, renew_before)
            .map_err(|e| e.to_string())?;
        if matches!(
            status,
            hoike_sign::RotationStatus::RenewSoon { .. } | hoike_sign::RotationStatus::Expired
        ) {
            if let Some(command) = ca
                .key_rotation
                .as_ref()
                .and_then(|r| r.rotation_command.clone())
            {
                let label = ca.label.clone();
                tokio::task::spawn_blocking(move || {
                    hoike_sign::run_rotation_command(&label, &command)
                })
                .await
                .map_err(|e| e.to_string())??;
            }
        }
        // Re-read after rotation, including on restart with an expired certificate.
        let replacement = hoike_sign::orchestrate::load_responder_cert(ca)?
            .ok_or("responder certificate disappeared")?;
        let parsed =
            hoike_sign::rotation::parse_certificate(&replacement).map_err(|e| e.to_string())?;
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_err(|e| e.to_string())?
            .as_secs();
        if now
            < parsed
                .tbs_certificate
                .validity
                .not_before
                .to_unix_duration()
                .as_secs()
            || now
                >= parsed
                    .tbs_certificate
                    .validity
                    .not_after
                    .to_unix_duration()
                    .as_secs()
        {
            return Err("responder certificate is not currently valid after renewal check".into());
        }
    }
    if ca.nonce_policy == "live" {
        load_live_signer(ca, crypto)?;
    }
    Ok(())
}

/// Off-cycle urgent-revocation poll cadence (seconds). When any CA enables
/// `urgent_revocation`, the loop also wakes every `URGENT_POLL_SECS` between
/// full passes and checks for newly-revoked serials, so a fresh revocation
/// does not wait a whole batch interval to propagate.
const URGENT_POLL_SECS: u64 = 300;

/// The urgent-revocation poll cadence in force: `HOIKE_URGENT_POLL_SECS` in
/// the service environment (any positive integer), else
/// [`URGENT_POLL_SECS`]. Each poll reads the revocation source, so a short
/// interval costs a source read that often.
fn urgent_poll_secs() -> u64 {
    std::env::var("HOIKE_URGENT_POLL_SECS")
        .ok()
        .and_then(|v| v.parse::<u64>().ok())
        .filter(|v| *v > 0)
        .unwrap_or(URGENT_POLL_SECS)
}

/// What is due on one wake of the signer loop.
#[derive(Debug, PartialEq, Eq)]
struct SignerWake {
    /// A full signing pass. It checks every CA's signing material itself.
    full: bool,
    /// CAs whose responder certificate is due an expiry check between
    /// signing passes (`key_rotation.check_interval_hours`).
    rotation_due: Vec<String>,
    /// Run the off-cycle urgent-revocation check.
    urgent: bool,
}

/// One CA's between-passes certificate check timer.
#[derive(Debug)]
struct RotationTimer {
    label: String,
    interval: u64,
    elapsed: u64,
}

/// When the signer loop wakes, and what each wake does.
///
/// Three cadences share one timer: the full signing pass
/// (`min(batch_interval)`), the urgent-revocation poll ([`URGENT_POLL_SECS`],
/// when any CA enables it) and the responder-certificate expiry check
/// (`key_rotation.check_interval_hours`, per CA with a `key_rotation` block
/// and a `responder_cert`). The loop sleeps until the earliest of them is
/// due, so no cadence is rounded up to a multiple of another.
///
/// A full pass checks every CA's certificate and covers new revocations, so
/// it restarts every timer: the certificate is never checked less often than
/// it was before `check_interval_hours` took effect (C11) — only more often,
/// when the setting asks for it.
#[derive(Debug)]
struct SignerSchedule {
    full_interval: u64,
    urgent: bool,
    urgent_interval: u64,
    rotation: Vec<RotationTimer>,
    since_full: u64,
    since_urgent: u64,
}

impl SignerSchedule {
    fn from_config(config: &hoike_core::Config) -> Self {
        let full_interval = config
            .ca
            .iter()
            .map(|c| c.batch_interval)
            .min()
            .unwrap_or(3600)
            .max(1);
        let urgent = config
            .ca
            .iter()
            .any(|c| c.urgent_revocation.enabled() && c.source.is_some());
        let rotation = config
            .ca
            .iter()
            .filter(|c| c.responder_cert.is_some())
            .filter_map(|c| {
                c.key_rotation.as_ref().map(|r| RotationTimer {
                    label: c.label.clone(),
                    // Validation refuses 0; never spin if it is bypassed.
                    interval: r.check_interval_secs().max(1),
                    elapsed: 0,
                })
            })
            .collect();
        Self {
            full_interval,
            urgent,
            urgent_interval: urgent_poll_secs(),
            rotation,
            since_full: 0,
            since_urgent: 0,
        }
    }

    /// The shortest rotation-check interval, if any CA has one.
    fn rotation_interval(&self) -> Option<u64> {
        self.rotation.iter().map(|t| t.interval).min()
    }

    /// Seconds until the earliest cadence is next due.
    fn next_sleep(&self) -> u64 {
        let mut next = self.full_interval.saturating_sub(self.since_full);
        if self.urgent {
            next = next.min(self.urgent_interval.saturating_sub(self.since_urgent));
        }
        for timer in &self.rotation {
            next = next.min(timer.interval.saturating_sub(timer.elapsed));
        }
        next.max(1)
    }

    /// Account for `slept` seconds and report what is due.
    fn advance(&mut self, slept: u64) -> SignerWake {
        self.since_full = self.since_full.saturating_add(slept);
        if self.since_full >= self.full_interval {
            self.since_full = 0;
            self.since_urgent = 0;
            for timer in &mut self.rotation {
                timer.elapsed = 0;
            }
            return SignerWake {
                full: true,
                rotation_due: Vec::new(),
                urgent: false,
            };
        }
        let mut rotation_due = Vec::new();
        for timer in &mut self.rotation {
            timer.elapsed = timer.elapsed.saturating_add(slept);
            if timer.elapsed >= timer.interval {
                timer.elapsed = 0;
                rotation_due.push(timer.label.clone());
            }
        }
        let mut urgent = false;
        if self.urgent {
            self.since_urgent = self.since_urgent.saturating_add(slept);
            if self.since_urgent >= self.urgent_interval {
                self.since_urgent = 0;
                urgent = true;
            }
        }
        SignerWake {
            full: false,
            rotation_due,
            urgent,
        }
    }
}

/// The responder-certificate check between signing passes: the material half
/// of a full pass, for the CAs whose `check_interval_hours` has elapsed.
///
/// A certificate that has entered its renewal window is logged and, when a
/// `rotation_command` is configured, renewed now rather than at the next
/// `batch_interval`; live-nonce signing then picks the replacement up at
/// once. No generation is produced: batch signing reads the certificate at
/// its next pass. Runs under the signing-context lock, like every other
/// writer of signing material.
async fn rotation_check_pass(
    state: &hoike_server::AppState,
    config: &hoike_core::Config,
    ctx: &Arc<hoike_server::SignerContext>,
    due: &[String],
) {
    let _sources = ctx.sources.lock().await;
    for ca in config.ca.iter().filter(|ca| due.contains(&ca.label)) {
        match prepare_signer_material(ca, &config.crypto).await {
            Ok(()) => {
                if let Err(e) = state.reload_live_signer(ca) {
                    error!(ca = ca.label, error = %e, "rotation check: live material reload failed");
                }
            }
            Err(e) => {
                error!(ca = ca.label, error = %e, "rotation check: signing material rejected");
            }
        }
    }
}

/// How often a node that does not sign re-reads its bundle directory.
fn reload_interval_secs() -> u64 {
    std::env::var("HOIKE_RELOAD_INTERVAL_SECS")
        .ok()
        .and_then(|v| v.parse::<u64>().ok())
        .filter(|v| *v > 0)
        .unwrap_or(15)
}

/// A standby signer follows the active one the way an edge does: it re-reads
/// its bundle directory on an interval, with the same admission checks. Its
/// state store therefore records each generation the active signer delivers,
/// and the first epoch it signs after activation follows the last of them.
/// Ends at activation — from then on this node writes the directory itself.
/// A node with a signer lease does the same whenever it is not the holder,
/// and never stops: it may lose the lease again.
/// Runs under the signing-context lock, so a reload and an activation never
/// interleave.
async fn follow_bundles_in_standby(
    state: hoike_server::AppState,
    ctx: Arc<hoike_server::SignerContext>,
) {
    let interval = reload_interval_secs();
    info!(
        interval_secs = interval,
        "following the bundle directory while this node does not sign"
    );
    loop {
        tokio::time::sleep(std::time::Duration::from_secs(interval)).await;
        let _sources = ctx.sources.lock().await;
        if !ctx.control.follows() {
            if ctx.control.lease().is_some() {
                // The holder writes the directory itself.
                continue;
            }
            info!("standby ended: this node signs its own generations now");
            return;
        }
        hoike_server::follow_delta_files(&state);
        if let Err(e) = state.responder.reload_if_changed() {
            hoike_server::obs::record_bundle_load_failure(
                "all",
                hoike_server::obs::load_failure_reason(&e),
            );
            warn!(error = %e, "standby bundle reload failed; keeping the previous generation");
        }
    }
}

/// Whether a signing pass may start. Logs why not, once per state change.
fn signer_may_sign(ctx: &hoike_server::SignerContext, held: &mut Option<&'static str>) -> bool {
    match ctx.control.hold() {
        None => {
            if held.take().is_some() {
                info!("signer loop: signing resumed");
            }
            true
        }
        Some(hold) => {
            if *held != Some(hold.as_str()) {
                warn!(state = hold.as_str(), "signer loop: not signing — {hold}");
                *held = Some(hold.as_str());
            }
            false
        }
    }
}

async fn run_signer_loop(
    state: hoike_server::AppState,
    config: hoike_core::Config,
    ctx: Arc<hoike_server::SignerContext>,
    gossip: Option<Arc<hoike_gossip::GossipNode>>,
    lease_gained: Arc<tokio::sync::Notify>,
) {
    let mut schedule = SignerSchedule::from_config(&config);
    let any_urgent = schedule.urgent;

    info!(
        interval_secs = schedule.full_interval,
        poll_secs = schedule.next_sleep(),
        urgent = any_urgent,
        rotation_check_secs = schedule.rotation_interval(),
        mode = config.server.mode.as_str(),
        "signer loop starting"
    );

    // Seed the per-CA known-revoked sets so certificates already revoked at
    // startup do not trigger an off-cycle pass on the first wake: those the
    // generation this node holds already states revoked. One the source
    // revoked while this node was down is not among them, and gets its pass.
    let mut known_revoked = KnownRevoked::new();
    if any_urgent {
        let sources = ctx.sources.lock().await;
        let committed = state.responder.committed_bundles();
        for ca in &config.ca {
            if ca.urgent_revocation.enabled() && ca.source.is_some() {
                let held = committed
                    .iter()
                    .find(|bundle| bundle.label == ca.label)
                    .map(|bundle| bundle.path.as_path());
                match seed_known_revoked(ca, &sources, held) {
                    Ok(set) => {
                        known_revoked.insert(ca.label.clone(), set);
                    }
                    Err(e) => {
                        warn!(ca = ca.label, error = %e, "urgent-revocation seed snapshot failed")
                    }
                }
            }
        }
    }

    // The hold (standby or stalled) last logged, so it is logged on change.
    let mut held: Option<&'static str> = None;

    loop {
        let sleep_secs = schedule.next_sleep();
        let wake = tokio::select! {
            _ = tokio::time::sleep(std::time::Duration::from_secs(sleep_secs)) => {
                schedule.advance(sleep_secs)
            }
            // This node has just become the lease holder: a whole pass now,
            // so the fleet is not left on the last holder's generation until
            // the next interval.
            _ = lease_gained.notified() => {
                info!("signer loop: signer lease gained, signing now");
                schedule.advance(u64::MAX)
            }
        };

        if !wake.full {
            // Between full passes: the certificate check first, so an urgent
            // off-cycle bundle is signed under a certificate that was just
            // looked at. A full pass covers both, so neither runs there.
            if !wake.rotation_due.is_empty() {
                rotation_check_pass(&state, &config, &ctx, &wake.rotation_due).await;
            }
            if wake.urgent && signer_may_sign(&ctx, &mut held) {
                urgent_revocation_pass(&state, &config, &ctx, &gossip, &mut known_revoked).await;
            }
            continue;
        }

        // Serialize key rotation and generation against on-demand management.
        let sources = ctx.sources.lock().await;
        // Checked under the lock: an activation that is in progress has
        // finished, and its reload of the bundle directory with it.
        if !signer_may_sign(&ctx, &mut held) {
            continue;
        }
        let mut material_ready = true;
        for ca in &config.ca {
            match prepare_signer_material(ca, &config.crypto).await {
                Ok(()) => {
                    if let Err(e) = state.reload_live_signer(ca) {
                        error!(ca = ca.label, error = %e, "live material reload failed");
                        material_ready = false;
                    }
                }
                Err(e) => {
                    error!(ca = ca.label, error = %e, "signing material rejected; preserving active generation");
                    material_ready = false;
                }
            }
        }
        if !material_ready {
            continue;
        }

        info!("signer loop: starting production cycle");
        let gen_start = std::time::Instant::now();
        // Off the worker: a pass blocks for as long as it signs, and the
        // lease is renewed by a task of this runtime.
        // Every CA is tried. What was signed is in the bundle directory
        // whether or not another CA failed, so it is loaded and announced
        // either way: left unloaded, this node's own mark would not move,
        // and the next pass would give the same epoch to another manifest.
        let pass = hoike_server::lease::off_the_worker(|| {
            hoike_sign::sign_and_write_each(&config, &sources)
        });
        // The urgent-revocation detector goes on from what this pass
        // signed — not from the source as it is once the pass has ended, and
        // not at all for a CA the pass failed on.
        rebaseline_after_pass(&mut known_revoked, &config, &pass.signed);
        for (label, e) in &pass.failed {
            hoike_server::obs::record_signer_generation_failure("scheduled");
            hoike_server::obs::audit!(
                event = "signer_generation_failed",
                ca = %label,
                trigger = "scheduled",
                error = %e,
                "scheduled production failed"
            );
            error!(ca = %label, error = %e, "signer loop: production failed");
        }
        let signed = pass.signed;
        if signed.is_empty() {
            continue;
        }
        let gen_secs = gen_start.elapsed().as_secs_f64();
        for s in &signed {
            hoike_server::obs::record_signer_generation(&s.label, gen_secs);
            let (signed, kept) = s.signed_and_kept();
            hoike_server::obs::record_signer_certificates(&s.label, signed, kept);
            // The completeness-downgrade audit event is emitted by
            // orchestrate at the downgrade decision; the loop adds
            // the operational log line and — like both admin sign
            // paths — the metric.
            if let Some(reason) = &s.completeness_downgrade {
                warn!(ca = %s.label, reason = %reason, "completeness downgraded");
                hoike_server::obs::record_completeness_downgrade(&s.label);
            }
            hoike_server::obs::audit!(
                event = "signer_generation",
                ca = %s.label,
                trigger = "scheduled",
                epoch = s.epoch,
                bundle_id = %s.bundle_id,
                entry_count = s.entry_count,
                signed,
                kept,
                "produced bundle on schedule"
            );
        }
        if let Err(e) = state.responder.reload() {
            hoike_server::obs::record_bundle_load_failure(
                "all",
                hoike_server::obs::load_failure_reason(&e),
            );
            hoike_server::obs::audit!(
                event = "bundle_load_failed",
                trigger = "scheduled_reload",
                reason = hoike_server::obs::load_failure_reason(&e),
                error = %e,
                "reload failed after scheduled production"
            );
            error!(error = %e, "signer loop: reload failed after production");
        } else {
            info!(
                scopes = signed.len(),
                "signer loop: bundles produced and reloaded"
            );
            // Announce each new generation to the mesh (best-effort).
            for s in &signed {
                hoike_server::announce_bundle(&state, &s.bytes).await;
            }
        }
    }
}

/// Per CA label, the revoked serials the urgent-revocation detector takes as
/// dealt with: a generation states them.
type KnownRevoked = std::collections::HashMap<String, std::collections::BTreeSet<Vec<u8>>>;

/// Where the detector starts on a node that has just come up: the serials
/// the source reports revoked that the generation held (the snapshot at
/// `held`) also states revoked, or that a pass would archive. Without a generation, or with one that
/// cannot be read, everything the source reports — as before a first pass.
fn seed_known_revoked(
    ca: &hoike_core::config::CaConfig,
    sources: &hoike_sign::PersistentSources,
    held: Option<&std::path::Path>,
) -> std::result::Result<std::collections::BTreeSet<Vec<u8>>, String> {
    match held.map(ahu::Bundle::from_file) {
        Some(Ok(bundle)) => hoike_sign::revoked_serials_held(ca, sources, &bundle),
        Some(Err(e)) => {
            warn!(ca = ca.label, error = %e, "urgent-revocation seed: the held generation cannot be read");
            hoike_sign::revoked_serials_for_scope(ca, sources)
        }
        None => hoike_sign::revoked_serials_for_scope(ca, sources),
    }
}

/// Move the detector's baseline to what a scheduled pass signed
/// ([`hoike_sign::SignedScope::revoked`]).
///
/// The source is not asked again: a certificate revoked after the pass read
/// it is in no generation yet, and a baseline that included it would leave
/// it `good` until the next scheduled pass. A pass that failed moves
/// nothing — what it would have signed is still owed.
fn rebaseline_after_pass(
    known: &mut KnownRevoked,
    config: &hoike_core::Config,
    signed: &[hoike_sign::SignedScope],
) {
    for scope in signed {
        let urgent = config
            .ca
            .iter()
            .any(|ca| ca.label == scope.label && ca.urgent_revocation.enabled());
        if let (true, Some(revoked)) = (urgent, &scope.revoked) {
            known.insert(scope.label.clone(), revoked.clone());
        }
    }
}

/// One off-cycle urgent-revocation pass: for each opted-in CA, snapshot the
/// source, diff against the last-known revoked set, and — if new revocations
/// appeared — produce and reload an off-cycle bundle for just that scope, then
/// announce it (generation + explicit urgent notice) over gossip.
async fn urgent_revocation_pass(
    state: &hoike_server::AppState,
    config: &hoike_core::Config,
    ctx: &Arc<hoike_server::SignerContext>,
    gossip: &Option<Arc<hoike_gossip::GossipNode>>,
    known_revoked: &mut KnownRevoked,
) {
    let sources = ctx.sources.lock().await;
    if ctx.control.hold().is_some() {
        return;
    }
    for ca in &config.ca {
        if !(ca.urgent_revocation.enabled() && ca.source.is_some()) {
            continue;
        }
        let current = match hoike_sign::revoked_serials_for_scope(ca, &sources) {
            Ok(set) => set,
            Err(e) => {
                warn!(ca = ca.label, error = %e, "urgent-revocation snapshot failed");
                continue;
            }
        };
        let previous = known_revoked.entry(ca.label.clone()).or_default();
        let new_count = current.difference(previous).count();
        if new_count == 0 {
            continue;
        }

        // Newly-revoked serials detected — produce an off-cycle bundle for this
        // scope. Prepare and reload its signing material first, mirroring the
        // scheduled path, so a bad key/cert preserves the active generation.
        if let Err(e) = prepare_signer_material(ca, &config.crypto).await {
            error!(ca = ca.label, error = %e, "urgent: signing material rejected");
            continue;
        }
        if let Err(e) = state.reload_live_signer(ca) {
            error!(ca = ca.label, error = %e, "urgent: live material reload failed");
            continue;
        }

        let gen_start = std::time::Instant::now();
        // `urgent_revocation = "delta"`: sign the newly revoked certificates
        // only and keep the rest of the current generation. When there is
        // nothing to build on, or that fails, sign a whole generation: a
        // revocation must not wait on the cheaper path.
        let mut form = "full";
        let mut delta_bytes = 0usize;
        let delta = if ca.urgent_revocation == hoike_core::config::UrgentRevocation::Delta {
            let newly_revoked: std::collections::BTreeSet<Vec<u8>> =
                current.difference(previous).cloned().collect();
            match hoike_server::lease::off_the_worker(|| {
                hoike_sign::sign_and_write_scope_delta(config, &sources, ca, &newly_revoked)
            }) {
                Ok(Some(signed)) => {
                    form = "delta";
                    delta_bytes = signed.delta.len();
                    Some(signed.scope)
                }
                Ok(None) => {
                    info!(
                        ca = ca.label,
                        "urgent: no current generation to build a delta on; signing a full one"
                    );
                    None
                }
                Err(e) => {
                    warn!(ca = ca.label, error = %e, "urgent: delta production failed; signing a full generation");
                    None
                }
            }
        } else {
            None
        };
        let produced = match delta {
            Some(signed) => Ok(signed),
            None => hoike_server::lease::off_the_worker(|| {
                hoike_sign::sign_and_write_scope(config, &sources, ca)
            }),
        };
        match produced {
            Ok(signed) => {
                hoike_server::obs::record_signer_generation(
                    &signed.label,
                    gen_start.elapsed().as_secs_f64(),
                );
                hoike_server::obs::audit!(
                    event = "signer_generation",
                    ca = %signed.label,
                    trigger = "urgent",
                    form,
                    epoch = signed.epoch,
                    bundle_id = %signed.bundle_id,
                    entry_count = signed.entry_count,
                    new_revocations = new_count,
                    bundle_bytes = signed.bytes.len(),
                    delta_bytes,
                    "produced off-cycle bundle on new revocation"
                );
                // Commit the new baseline only after a successful production:
                // what a whole generation was signed from, or, for a delta
                // (which signed the new revocations of `current` onto the
                // generation before), what this pass compared.
                *previous = signed.revoked.clone().unwrap_or(current);
                if let Err(e) = state.responder.reload() {
                    error!(ca = ca.label, error = %e, "urgent: reload failed after production");
                } else if let Some(g) = gossip.as_ref() {
                    hoike_server::announce_bundle(state, &signed.bytes).await;
                    match hoike_sign::decode_issuer_key(ca) {
                        Ok(key_bytes) => {
                            use sha2::Digest as _;
                            let ikh = sha2::Sha256::digest(&key_bytes).to_vec();
                            if let Err(e) = g
                                .announce_urgent_revocation(
                                    hoike_sign::COMBINED_PRODUCER_ID.to_string(),
                                    ikh,
                                    signed.epoch,
                                )
                                .await
                            {
                                warn!(ca = ca.label, error = %e, "urgent: gossip broadcast failed");
                            }
                        }
                        Err(e) => {
                            warn!(ca = ca.label, error = %e, "urgent: issuer key hash unavailable")
                        }
                    }
                }
            }
            Err(e) => {
                hoike_server::obs::record_signer_generation_failure("urgent");
                hoike_server::obs::audit!(
                    event = "signer_generation_failed",
                    ca = %ca.label,
                    trigger = "urgent",
                    error = %e,
                    "off-cycle production failed"
                );
                error!(ca = ca.label, error = %e, "urgent: production failed");
            }
        }
    }
}

fn decode_b64_field(
    b64: &Option<String>,
    field_name: &str,
    ca_label: &str,
    fallback: &str,
) -> std::result::Result<Vec<u8>, String> {
    match b64 {
        Some(val) => {
            use base64::Engine;
            base64::engine::general_purpose::STANDARD
                .decode(val)
                .map_err(|e| format!("CA '{}': invalid base64 in {}: {e}", ca_label, field_name))
        }
        None => Ok(fallback.as_bytes().to_vec()),
    }
}

fn load_live_signer(
    ca: &hoike_core::config::CaConfig,
    crypto: &hoike_core::config::CryptoConfig,
) -> std::result::Result<hoike_server::LiveSignerState, String> {
    hoike_server::LiveSignerState::from_config_with_crypto(ca, crypto)
}

/// The three values a CertID is built from, however the operator supplied them.
#[derive(Debug)]
struct CertIdInputs {
    serial: Vec<u8>,
    issuer_name_der: Vec<u8>,
    issuer_key_bytes: Vec<u8>,
}

/// Resolve CertID inputs from certificate files, pre-extracted base64, or a mix.
///
/// Takes file *contents* rather than paths so the resolution rules are testable
/// without a filesystem. The hashed values must match what the signer hashes
/// (`orchestrate::decode_issuer_name` / `decode_issuer_key`): the issuing
/// certificate's **subject** DER and the raw bits of its SPKI public key. A
/// subject certificate contributes only its serial number — the issuer hashes
/// cannot be derived from it — so `--cert` still needs an issuer, and when both
/// are present the leaf's issuer field is checked against the issuer's subject.
fn resolve_certid_inputs(
    serial_hex: Option<&str>,
    cert_bytes: Option<&[u8]>,
    issuer_bytes: Option<&[u8]>,
    issuer_name_b64: Option<&str>,
    issuer_key_b64: Option<&str>,
) -> std::result::Result<CertIdInputs, String> {
    use base64::Engine;
    use der::Encode;

    let subject = cert_bytes
        .map(|bytes| {
            hoike_sign::rotation::parse_certificate(bytes)
                .map_err(|e| format!("parsing --cert: {e}"))
        })
        .transpose()?;
    let issuer = issuer_bytes
        .map(|bytes| {
            hoike_sign::rotation::parse_certificate(bytes)
                .map_err(|e| format!("parsing --issuer: {e}"))
        })
        .transpose()?;

    let serial = match (serial_hex, &subject) {
        (Some(hex_str), _) => {
            let from_flag = hex::decode(hex_str.trim_start_matches("0x"))
                .map_err(|e| format!("invalid --serial hex: {e}"))?;
            // Both given and disagreeing is an operator error worth stopping
            // on: one of the two is about a different certificate.
            if let Some(cert) = &subject {
                let from_cert = cert.tbs_certificate.serial_number.as_bytes();
                if from_cert != from_flag.as_slice() {
                    return Err(format!(
                        "--serial {} does not match the serial number in --cert ({})",
                        hex::encode_upper(&from_flag),
                        hex::encode_upper(from_cert)
                    ));
                }
            }
            from_flag
        }
        (None, Some(cert)) => cert.tbs_certificate.serial_number.as_bytes().to_vec(),
        (None, None) => {
            return Err("no serial number: pass --cert FILE or --serial HEX".into());
        }
    };

    let (issuer_name_der, issuer_key_bytes) = match (&issuer, issuer_name_b64, issuer_key_b64) {
        (Some(ca), _, _) => {
            let name = ca
                .tbs_certificate
                .subject
                .to_der()
                .map_err(|e| format!("encoding --issuer subject: {e}"))?;
            let key = ca
                .tbs_certificate
                .subject_public_key_info
                .subject_public_key
                .as_bytes()
                .ok_or("the --issuer public key has unused bits")?
                .to_vec();
            if let Some(cert) = &subject {
                let leaf_issuer = cert
                    .tbs_certificate
                    .issuer
                    .to_der()
                    .map_err(|e| format!("encoding --cert issuer: {e}"))?;
                if leaf_issuer != name {
                    return Err(format!(
                        "--issuer did not issue --cert: the certificate names issuer '{}' \
                         but --issuer has subject '{}'. The responder would answer \
                         'unauthorized' for this pair.",
                        cert.tbs_certificate.issuer, ca.tbs_certificate.subject
                    ));
                }
            }
            (name, key)
        }
        (None, Some(name_b64), Some(key_b64)) => (
            base64::engine::general_purpose::STANDARD
                .decode(name_b64)
                .map_err(|e| format!("invalid --issuer-name-b64: {e}"))?,
            base64::engine::general_purpose::STANDARD
                .decode(key_b64)
                .map_err(|e| format!("invalid --issuer-key-b64: {e}"))?,
        ),
        _ => {
            return Err(
                "no issuer: pass --issuer FILE, or both --issuer-name-b64 and --issuer-key-b64"
                    .into(),
            );
        }
    };

    Ok(CertIdInputs {
        serial,
        issuer_name_der,
        issuer_key_bytes,
    })
}

#[allow(clippy::too_many_arguments)]
fn run_query(
    url: String,
    cert: Option<PathBuf>,
    issuer: Option<PathBuf>,
    serial_hex: Option<String>,
    issuer_name_b64: Option<String>,
    issuer_key_b64: Option<String>,
    prefer: Option<String>,
) {
    use der::{Decode, Encode, asn1::OctetString};
    use sha2::{Digest, Sha256};

    let read = |path: &PathBuf, flag: &str| {
        std::fs::read(path).unwrap_or_else(|e| {
            eprintln!("Cannot read {flag} {}: {e}", path.display());
            std::process::exit(1);
        })
    };
    let cert_bytes = cert.as_ref().map(|p| read(p, "--cert"));
    let issuer_bytes = issuer.as_ref().map(|p| read(p, "--issuer"));

    let inputs = resolve_certid_inputs(
        serial_hex.as_deref(),
        cert_bytes.as_deref(),
        issuer_bytes.as_deref(),
        issuer_name_b64.as_deref(),
        issuer_key_b64.as_deref(),
    )
    .unwrap_or_else(|e| {
        eprintln!("{e}");
        std::process::exit(1);
    });
    let CertIdInputs {
        serial: serial_bytes,
        issuer_name_der,
        issuer_key_bytes,
    } = inputs;
    let serial_hex = hex::encode_upper(&serial_bytes);

    let sha256_oid = const_oid::ObjectIdentifier::new_unwrap("2.16.840.1.101.3.4.2.1");
    let name_hash = Sha256::digest(&issuer_name_der);
    let key_hash = Sha256::digest(&issuer_key_bytes);

    let cert_id = x509_ocsp::CertId {
        hash_algorithm: spki::AlgorithmIdentifierOwned {
            oid: sha256_oid,
            parameters: Some(der::asn1::Any::from(der::asn1::Null)),
        },
        issuer_name_hash: OctetString::new(name_hash.to_vec()).unwrap(),
        issuer_key_hash: OctetString::new(key_hash.to_vec()).unwrap(),
        serial_number: x509_cert::serial_number::SerialNumber::new(&serial_bytes).unwrap_or_else(
            |e| {
                eprintln!("Invalid serial: {e}");
                std::process::exit(1);
            },
        ),
    };

    let request_item = x509_ocsp::Request {
        req_cert: cert_id,
        single_request_extensions: None,
    };

    let mut request_extensions = Vec::new();

    if let Some(prefer_str) = &prefer {
        let pref_ext_der = build_preferred_sig_algs_extension(prefer_str);
        let pref_oid = const_oid::ObjectIdentifier::new_unwrap("1.3.6.1.5.5.7.48.1.8");
        request_extensions.push(x509_cert::ext::Extension {
            extn_id: pref_oid,
            critical: false,
            extn_value: OctetString::new(pref_ext_der).unwrap(),
        });
    }

    let tbs = x509_ocsp::TbsRequest {
        version: Default::default(),
        requestor_name: None,
        request_list: vec![request_item],
        request_extensions: if request_extensions.is_empty() {
            None
        } else {
            Some(request_extensions)
        },
    };
    let ocsp_request = x509_ocsp::OcspRequest {
        tbs_request: tbs,
        optional_signature: None,
    };

    let request_der = ocsp_request.to_der().unwrap_or_else(|e| {
        eprintln!("Failed to encode OcspRequest: {e}");
        std::process::exit(1);
    });

    println!("Sending OCSP request to {url}");
    println!("  Serial:    {serial_hex}");
    // The two hashes are what routing keys on, so printing them lets an
    // operator compare a failing query against `ahu inspect`'s CA scopes
    // directly instead of guessing which side is wrong.
    println!("  Issuer name hash (SHA-256): {}", hex::encode(name_hash));
    println!("  Issuer key hash  (SHA-256): {}", hex::encode(key_hash));
    println!("  Request:   {} bytes", request_der.len());
    if let Some(p) = &prefer {
        println!("  Prefer:    {p}");
    }

    let response = ureq::post(&url)
        .header("Content-Type", "application/ocsp-request")
        .send(&request_der);

    match response {
        Ok(resp) => {
            let status = resp.status();
            let body = resp.into_body().read_to_vec().unwrap_or_else(|e| {
                eprintln!("Failed to read response body: {e}");
                std::process::exit(1);
            });

            println!("\n── Response ──");
            println!("  HTTP status: {status}");
            println!("  Body size:   {} bytes", body.len());

            match x509_ocsp::OcspResponse::from_der(&body) {
                Ok(ocsp_resp) => {
                    println!("  OCSP status: {:?}", ocsp_resp.response_status);
                    if let Some(resp_bytes) = &ocsp_resp.response_bytes {
                        match x509_ocsp::BasicOcspResponse::from_der(resp_bytes.response.as_bytes())
                        {
                            Ok(basic) => {
                                let alg_oid = basic.signature_algorithm.oid.to_string();
                                let sig_len = basic.signature.raw_bytes().len();
                                let alg_name = match alg_oid.as_str() {
                                    "1.2.840.10045.4.3.2" => "ecdsa-p256-sha256",
                                    "2.16.840.1.101.3.4.3.17" => "ml-dsa-44",
                                    "2.16.840.1.101.3.4.3.18" => "ml-dsa-65",
                                    "2.16.840.1.101.3.4.3.19" => "ml-dsa-87",
                                    other => other,
                                };
                                println!("  Algorithm:   {alg_name}");
                                println!("  Signature:   {sig_len} bytes");
                                let resp_count = basic.tbs_response_data.responses.len();
                                println!("  Responses:   {resp_count}");

                                // Print cert status for each single response
                                for (idx, single_resp) in
                                    basic.tbs_response_data.responses.iter().enumerate()
                                {
                                    print!("    [{idx}] ");
                                    match &single_resp.cert_status {
                                        x509_ocsp::CertStatus::Good(_) => println!("Status: GOOD"),
                                        x509_ocsp::CertStatus::Revoked(info) => {
                                            println!("Status: REVOKED");
                                            if let Some(reason) = &info.revocation_reason {
                                                println!("        Reason: {:?}", reason);
                                            }
                                        }
                                        x509_ocsp::CertStatus::Unknown(_) => {
                                            println!("Status: UNKNOWN")
                                        }
                                    }
                                }
                            }
                            Err(e) => {
                                eprintln!("  Failed to parse BasicOcspResponse: {e}");
                            }
                        }
                    }
                }
                Err(e) => {
                    eprintln!("  Failed to parse OcspResponse: {e}");
                    eprintln!("  Raw (hex): {}", hex::encode(&body));
                }
            }
        }
        Err(e) => {
            eprintln!("HTTP request failed: {e}");
            std::process::exit(1);
        }
    }
}

/// Build the DER-encoded PreferredSignatureAlgorithms extension value.
///
/// Uses the same `#[derive(der::Sequence)]` struct used for parsing in
/// hoike-core, ensuring encode/decode symmetry. RFC 6960 §4.4.7.1.
fn build_preferred_sig_algs_extension(prefer_str: &str) -> Vec<u8> {
    use der::Encode;

    #[derive(der::Sequence)]
    struct PreferredSignatureAlgorithm {
        sig_identifier: spki::AlgorithmIdentifierOwned,
    }

    let alg_ids: Vec<PreferredSignatureAlgorithm> = prefer_str
        .split(',')
        .map(|alg| {
            let (oid_str, params) = match alg.trim() {
                // ECDSA-with-SHA256 requires parameters = NULL per RFC 5754 §3.2
                "ecdsa-p256" => (
                    "1.2.840.10045.4.3.2",
                    Some(der::asn1::Any::from(der::asn1::Null)),
                ),
                // ML-DSA algorithms: parameters absent per RFC 9881 §9
                "ml-dsa-44" => ("2.16.840.1.101.3.4.3.17", None),
                "ml-dsa-65" => ("2.16.840.1.101.3.4.3.18", None),
                "ml-dsa-87" => ("2.16.840.1.101.3.4.3.19", None),
                other => {
                    eprintln!("Unknown algorithm for --prefer: {other}");
                    std::process::exit(1);
                }
            };
            PreferredSignatureAlgorithm {
                sig_identifier: spki::AlgorithmIdentifierOwned {
                    oid: const_oid::ObjectIdentifier::new_unwrap(oid_str),
                    parameters: params,
                },
            }
        })
        .collect();

    alg_ids.to_der().unwrap_or_else(|e| {
        eprintln!("Failed to encode PreferredSignatureAlgorithms: {e}");
        std::process::exit(1);
    })
}

/// Offline, recoverable authenticated installation (design §S5, audit
/// remediation F05).
///
/// The source is read exactly once; everything published comes from those
/// checked bytes. The writer guard is acquired (and validated by
/// installation) so a running server — which holds the same exclusive lock —
/// makes this fail promptly. There is no `--force` escape hatch and no
/// SIGHUP suggestion: completion instructs the operator to start the server.
fn run_import(bundle_path: PathBuf, ca_label: String, config_path: PathBuf) {
    let config = match hoike_core::Config::from_file(&config_path) {
        Ok(c) => c,
        Err(e) => {
            eprintln!("Failed to load config from {}: {e}", config_path.display());
            std::process::exit(1);
        }
    };

    println!("Loading bundle: {}", bundle_path.display());
    let bytes = match std::fs::read(&bundle_path) {
        Ok(b) => b,
        Err(e) => {
            eprintln!("Failed to read bundle {}: {e}", bundle_path.display());
            std::process::exit(1);
        }
    };

    // Offline operation: hold the exclusive writer lock on the state
    // directory for the full lifetime of the installation. A running server
    // holds the same lock, so import fails promptly instead of racing it.
    let guard = match hoike_core::StateDirectoryLock::acquire(&config.storage.state_db) {
        Ok(guard) => guard,
        Err(e) => {
            eprintln!("  Writer lock:  FAIL — {e}");
            eprintln!("  Import is offline: stop the writer process holding the state directory.");
            std::process::exit(1);
        }
    };

    // A delta is carried to an offline node the same way a bundle is. What
    // is installed is the full bundle it stands for, rebuilt against the
    // generation this node holds and admitted like any other.
    let is_delta = ahu::Bundle::from_bytes(&bytes)
        .is_ok_and(|bundle| bundle.manifest.bundle_type == ahu::BundleType::Delta);
    if is_delta {
        println!("Applying the delta to the generation held for CA \'{ca_label}\'...");
        match hoike_core::install_delta(&config, &ca_label, &bytes, &guard) {
            Ok(hoike_core::DeltaOutcome::Installed(result)) => {
                if let Ok(bundle) = ahu::Bundle::from_file(&result.destination) {
                    println!("  Producer:  {}", bundle.manifest.producer_id);
                    println!("  Entries:   {}", bundle.manifest.entry_count);
                    for (i, scope) in bundle.manifest.ca_scopes.iter().enumerate() {
                        println!("    [{i}] epoch={}", scope.epoch);
                    }
                }
                println!("\n  Installed → {}", result.destination.display());
                if let Some(warning) = &result.publication_warning {
                    eprintln!("\n  WARNING: {warning}");
                }
            }
            Ok(hoike_core::DeltaOutcome::NotApplicable(why)) => {
                use hoike_core::DeltaMismatch::*;
                match why {
                    AlreadyHeld => {
                        println!(
                            "  Nothing to do: this node already holds the generation the delta produces."
                        );
                    }
                    OtherBase => {
                        eprintln!(
                            "Import failed: the delta applies to a generation this node does not \
                             hold. Import the full bundle instead."
                        );
                        std::process::exit(1);
                    }
                    NoBase => {
                        eprintln!(
                            "Import failed: this node holds no generation for CA \'{ca_label}\' \
                             to apply a delta to. Import a full bundle first."
                        );
                        std::process::exit(1);
                    }
                }
            }
            Err(e) => {
                eprintln!("Import failed: {e}");
                std::process::exit(1);
            }
        }
        return;
    }

    println!("Authenticating and installing for CA \'{ca_label}\'...");
    match hoike_core::install_bundle(&config, &ca_label, &bytes, &guard) {
        Ok(result) => {
            if let Ok(bundle) = ahu::Bundle::from_bytes(&bytes) {
                println!("  Producer:  {}", bundle.manifest.producer_id);
                println!("  Entries:   {}", bundle.manifest.entry_count);
                for (i, scope) in bundle.manifest.ca_scopes.iter().enumerate() {
                    println!("    [{i}] epoch={}", scope.epoch);
                }
            }
            println!("\n  Installed → {}", result.destination.display());
            if let Some(warning) = &result.publication_warning {
                eprintln!("\n  WARNING: {warning}");
            }
            println!(
                "\n  To serve: hoike serve --config {}",
                config_path.display()
            );
            println!("  Import is offline by design; start the server to serve this generation.");
        }
        Err(e) => {
            eprintln!("Import failed: {e}");
            std::process::exit(1);
        }
    }
}

/// Explicitly initialize a fresh state directory (F04). Initialization is the
/// operator's acknowledgment that the directory is new: an existing state file
/// or any recovery material in the directory is refused. There is no `--force`
/// reset; recovery means restoring marks and snapshots together.
fn run_init_state(config_path: PathBuf) {
    let config = hoike_core::Config::from_file(&config_path).unwrap_or_else(|e| {
        eprintln!("Failed to load config from {}: {e}", config_path.display());
        std::process::exit(1);
    });

    // Hold the writer lock while initializing so a concurrent writer cannot
    // race the emptiness check.
    let _guard =
        hoike_core::StateDirectoryLock::acquire(&config.storage.state_db).unwrap_or_else(|e| {
            eprintln!("Failed to lock state directory: {e}");
            std::process::exit(1);
        });

    let state_path = config.storage.state_db.join("state.json");
    match hoike_core::StateStore::initialize(&state_path) {
        Ok(_store) => {
            println!(
                "Initialized empty state directory: {}",
                config.storage.state_db.display()
            );
            println!("  State file: {}", state_path.display());
            println!(
                "  Existing state is never reset; to recover, restore marks and snapshots together."
            );
        }
        Err(e) => {
            eprintln!("Failed to initialize state: {e}");
            std::process::exit(1);
        }
    }
}

fn run_check(config_path: PathBuf, online: bool) {
    let config = match hoike_core::Config::from_file(&config_path) {
        Ok(c) => {
            println!("  Config:    OK ({})", config_path.display());
            c
        }
        Err(e) => {
            eprintln!("  Config:    FAIL — {e}");
            std::process::exit(1);
        }
    };

    // The value cannot be an unrecognised string here: `server.mode` is a
    // closed set and anything else failed the parse above (C17).
    println!(
        "  Mode:      {} ({})",
        config.server.mode,
        if config.server.mode.signs() {
            "produces bundles: yes"
        } else {
            "produces bundles: no, holds no signing key"
        }
    );
    println!("  Listen:    {}", config.server.listen);
    println!("  Bundle:    {}", config.storage.bundle_dir.display());

    if let Err(e) = config.validate_transport(cfg!(feature = "tls"), cfg!(feature = "metrics")) {
        // Labelled for what it checks: build features, listener pairing and
        // mode constraints — not the `mode` value printed above, which is
        // what the old "Mode: FAIL" label implied.
        eprintln!("  Build/transport: FAIL — {e}");
        std::process::exit(1);
    }

    // Check responder certificate expiry for each CA
    for ca in &config.ca {
        if let Some(cert_path) = &ca.responder_cert {
            match std::fs::read(cert_path) {
                Ok(cert_der) => match hoike_sign::format_cert_info(&cert_der) {
                    Ok(info) => {
                        println!("\n  ── Responder Cert ({}) ──", ca.label);
                        println!("    Subject:  {}", info.subject);
                        println!("    Issuer:   {}", info.issuer);
                        println!("    Days remaining: {}", info.days_remaining);
                        if config.needs_signing() {
                            println!("    Expiry check: {}", expiry_check_cadence(&config, ca));
                        }
                        println!(
                            "    OCSP Signing EKU: {}",
                            if info.has_ocsp_signing_eku {
                                "yes"
                            } else {
                                "NOT FOUND — clients may reject"
                            }
                        );
                        if info.is_expired {
                            eprintln!("    STATUS: EXPIRED");
                        } else if info.days_remaining <= 30 {
                            eprintln!("    WARNING: expires in {} days", info.days_remaining);
                        } else {
                            println!("    Status:   OK");
                        }
                    }
                    Err(e) => {
                        eprintln!("    Cert parse: FAIL — {e}");
                    }
                },
                Err(e) => {
                    eprintln!("    Cert read ({})): FAIL — {e}", cert_path.display());
                }
            }
        }
    }

    check_pkcs11_keys(&config);
    check_seal_keys(&config);
    check_signing_material(&config);
    check_crl_urls(&config, online);
    check_signer_roles(&config);
    check_signer_lease(&config, online);

    // ── Transport / Trusted Channels (NIAP PPCA v2.1) ──
    // Surface cleartext management and inter-component channels. The OCSP data
    // plane on `server.listen` is intentionally plaintext (responses are
    // CMS/signature-authenticated) and is not flagged here.
    check_trusted_channels(&config);

    // Resolve bundle selection before checking bundles so configuration and
    // selection errors (unscoped legacy config, duplicate destinations, an
    // empty bundle directory, invalid nonce policy) are labeled as config
    // failures rather than masquerading as bundle verification failures.
    let bundle_paths = match hoike_core::router::configured_bundle_paths(&config) {
        Ok(paths) => paths,
        Err(e) => {
            eprintln!("  Bundle selection: FAIL — {e}");
            std::process::exit(1);
        }
    };

    if let Err(e) = check_bundles(&config, &bundle_paths) {
        eprintln!("  Bundle:    FAIL — {e}");
        std::process::exit(1);
    }
}

/// How often a running signer looks at this CA's responder certificate.
///
/// Every signing pass checks it — and passes run at the shortest
/// `batch_interval` of any CA — and `key_rotation.check_interval_hours` adds
/// checks between passes. Printed by `hoike check` so the cadence an operator
/// configured is the one they read back.
fn expiry_check_cadence(config: &hoike_core::Config, ca: &hoike_core::config::CaConfig) -> String {
    let pass = config
        .ca
        .iter()
        .map(|c| c.batch_interval)
        .min()
        .unwrap_or(ca.batch_interval);
    match &ca.key_rotation {
        Some(rotation) if rotation.check_interval_secs() < pass => format!(
            "every {} s (key_rotation.check_interval_hours = {}), and at each signing pass",
            rotation.check_interval_secs(),
            rotation.check_interval_hours
        ),
        Some(rotation) => format!(
            "at each signing pass, every {pass} s (check_interval_hours = {} is not shorter)",
            rotation.check_interval_hours
        ),
        None => format!("at each signing pass, every {pass} s (no key_rotation block)"),
    }
}

/// Probe each signing CA's PKCS#11 key on its token: mechanism for the
/// configured `sig_alg`, key lookup and type, an on-token self-test
/// signature, `[crypto]` policy, and agreement with `responder_cert`. Any
/// failure exits 1 — a token that cannot serve the configuration would fail
/// every signing pass. Makes one signature per key; writes nothing.
fn check_pkcs11_keys(config: &hoike_core::Config) {
    use hoike_core::config::SigningKeyConfig;
    if !config.needs_signing() {
        return;
    }
    let mut failed = false;
    for ca in &config.ca {
        if !matches!(ca.signing_key, Some(SigningKeyConfig::Pkcs11 { .. })) {
            continue;
        }
        println!("\n  ── PKCS#11 Signing Key ({}) ──", ca.label);
        println!("    sig_alg:   {}", ca.sig_alg);
        #[cfg(feature = "pkcs11")]
        match hoike_sign::orchestrate::probe_pkcs11_signing_key(ca, &config.crypto) {
            Ok(Some(report)) => {
                println!(
                    "    Token:     {} ({} usable signing mechanisms)",
                    report.token, report.signing_mechanisms
                );
                match report.rsa_bits {
                    Some(bits) => println!("    Key:       {} ({bits} bits)", report.key_algorithm),
                    None => println!("    Key:       {}", report.key_algorithm),
                }
                println!("    Mechanism: {}", report.mechanism);
                println!("    Self-test: signature made on the token verified");
                println!("    Status:    OK");
            }
            Ok(None) => {}
            Err(e) => {
                eprintln!("    Status:    FAIL — {e}");
                failed = true;
            }
        }
        #[cfg(not(feature = "pkcs11"))]
        {
            eprintln!("    Status:    FAIL — this build has no 'pkcs11' feature");
            failed = true;
        }
    }
    if failed {
        std::process::exit(1);
    }
}

/// Load and check each signing CA's material exactly as a signing pass does
/// before it touches the revocation source (C18): `[crypto]` policy against
/// `sig_alg` and `certid_compat`, the signing key (file, PKCS#11 or demo),
/// the responder certificate against that key, the seal pair, key
/// separation, and live-nonce material. Any failure exits 1 with the message
/// the first signing pass would have failed with. Reads keys and, for a
/// PKCS#11 key, makes one self-test signature; writes nothing and does not
/// contact the revocation source. Skipped on an edge, which holds no key.
/// CRL sources configured by URL: the cached CRL and, with `--online`, a fetch.
///
/// Offline, a missing or expired cache is reported but is not a failure — a
/// signer that has not run yet has none. Online, a CRL that cannot be fetched
/// or does not verify is a failure. Nothing is written either way: the cache
/// belongs to the running signer.
/// Report how this node behaves as one of several signer hosts.
fn check_signer_roles(config: &hoike_core::Config) {
    if !config.needs_signing() {
        return;
    }
    let signer = &config.signer;
    let gossip = config.gossip.as_ref().is_some_and(|g| g.enabled);
    println!("\n  Signer role:");
    if signer.standby {
        println!(
            "    Start:     STANDBY — signs nothing until POST /api/admin/signer/activate \
             (Administrator); follows the bundle directory meanwhile"
        );
    } else {
        println!("    Start:     active — signs at startup and on schedule");
    }
    if gossip {
        println!(
            "    2nd signer: on_foreign_signer={} — another node's generation for a CA this \
             node signs is {}",
            signer.on_foreign_signer,
            match signer.on_foreign_signer {
                hoike_core::config::OnForeignSigner::Alert =>
                    "logged, audited and counted; signing continues",
                hoike_core::config::OnForeignSigner::Stall =>
                    "logged, audited and counted, and signing stops until activation",
            }
        );
        if signer.on_foreign_signer == hoike_core::config::OnForeignSigner::Stall {
            if signer.other_signers.is_empty() {
                println!(
                    "    WARNING:   signer.other_signers is empty — an announcement from ANY \
                     gossip node, an edge included, stalls this signer; list the other signer \
                     hosts"
                );
            } else {
                println!(
                    "    Stalled by: {} only; other nodes' announcements are reported",
                    signer.other_signers.join(", ")
                );
            }
        }
    } else {
        println!(
            "    2nd signer: NOT DETECTED — gossip is off, so this node cannot see another \
             signer; only one signer host may run per CA"
        );
    }
    if signer.chain_generations {
        println!(
            "    Chain:     on — each generation names the one it follows. Readers from \
             0.3.2 and earlier refuse a chained generation after a missed one: every edge \
             must be upgraded"
        );
    } else {
        println!("    Chain:     off — generations name no predecessor");
    }
    println!(
        "    Threads:   {} signing thread(s) per pass",
        signer.sign_threads.max(1)
    );
}

/// The signer lease: what can be told without the database and, with
/// `--online`, the row for each CA. Takes nothing and changes no row.
fn check_signer_lease(config: &hoike_core::Config, online: bool) {
    use hoike_sign::mirror::Channel;
    use hoike_sign::mirror::lease as sql;
    let Some(lease) = config
        .signer
        .lease
        .as_ref()
        .filter(|_| config.needs_signing())
    else {
        if config.needs_signing() {
            println!(
                "    Lease:     none — nothing stops two signer hosts signing the same CA; \
                 run one, or configure [signer.lease]"
            );
        }
        return;
    };
    let holder = lease
        .holder_name(config.gossip.as_ref())
        .unwrap_or_default();
    println!(
        "    Lease:     {} — this node competes as \"{holder}\"; ttl {}s, stops relying on \
         it {}s early; the lease store issues every epoch",
        lease.backend, lease.ttl_secs, lease.margin_secs
    );
    if config.signer.standby {
        println!("               (standby: does not compete until activated)");
    }
    let fail = |why: String| -> ! {
        eprintln!("    FAIL: signer lease: {why}");
        std::process::exit(1);
    };
    match sql::lease_channel(lease) {
        Ok(Channel::VerifyFull) => {
            println!("    Lease DB:  TLS, server certificate and host name verified against tls_ca")
        }
        Ok(Channel::VerifyCa) => eprintln!(
            "    WARNING: the lease database uses TLS without host name verification: any \
             server holding a certificate from tls_ca can grant or refuse the lease."
        ),
        Ok(Channel::Cleartext) => eprintln!(
            "    WARNING: the lease database is cleartext by explicit opt-out: anyone on the \
             path can grant or refuse the lease. Lab use only."
        ),
        // The error text never contains the DSN.
        Err(e) => fail(e),
    }
    println!(
        "    Lease DB:  a signing dependency — while it cannot be reached no signer signs, \
         and it must not lose acknowledged writes (synchronous replication, no restore to \
         an older state without the runbook step)"
    );
    if !online {
        println!("    Lease row: not read (run `hoike check --online`)");
        return;
    }
    let keeper = sql::open_lease_store(lease)
        .and_then(|store| {
            hoike_sign::orchestrate::lease_keeper(
                config,
                store,
                hoike_core::lease::monotonic_clock(),
            )
        })
        .unwrap_or_else(|e| fail(e));
    let Some(keeper) = keeper else {
        return;
    };
    let marks = hoike_core::StateStore::open(&config.storage.state_db.join("state.json")).ok();
    for (scope, row) in keeper.rows() {
        // What stands between this node's first epoch as holder and one the
        // fleet already holds.
        if let Ok(row) = &row {
            let own_mark = marks.as_ref().and_then(|marks| {
                let (producer, issuer_key_hash) = scope.split_once(':')?;
                marks.get_high_water(producer, issuer_key_hash)
            });
            if let Some(note) = hoike_core::lease::numbering_note(row.as_ref(), own_mark) {
                println!("    WARNING: lease {scope}: {note}.");
            }
        }
        match row {
            Ok(Some(row)) => println!(
                "    Lease row: {scope}: holder \"{}\" ({}), term {}, epoch {} (confirmed {})",
                row.holder,
                if row.live { "live" } else { "expired" },
                row.term,
                row.epoch,
                row.confirmed_epoch
            ),
            Ok(None) => println!("    Lease row: {scope}: never held"),
            Err(e) => fail(e.to_string()),
        }
    }
}

fn check_crl_urls(config: &hoike_core::Config, online: bool) {
    use hoike_sign::RevocationSource;
    let mut failed = false;
    let now = hoike_sign::source::unix_now().unwrap_or(0);
    let age = |then: u64| format_duration_coarse(now.saturating_sub(then));
    for ca in &config.ca {
        let settings = match hoike_sign::orchestrate::crl_fetch_settings(config, ca) {
            Ok(Some(settings)) => settings,
            Ok(None) => continue,
            Err(e) => {
                println!("\n  ── CRL by URL ({}) ──", ca.label);
                eprintln!("    Status:    FAIL — {e}");
                failed = true;
                continue;
            }
        };
        println!("\n  ── CRL by URL ({}) ──", ca.label);
        println!("    URL:       {}", settings.url);
        if settings.url.starts_with("https://") {
            println!(
                "    TLS trust: {}",
                if settings.tls_roots.is_some() {
                    "ca_cert only"
                } else {
                    "public web roots (set ca_cert to pin the CRL host's CA)"
                }
            );
        }
        if let Ok(directory) = hoike_sign::crl_ldap::LdapCrlUrl::parse(&settings.url) {
            println!(
                "    Directory: {} — {} at \"{}\"",
                directory.server,
                directory.attribute_name(),
                directory.base_dn
            );
            let cleartext = settings.ldap.cleartext;
            println!(
                "    Transport: {}",
                match (
                    directory.implicit_tls,
                    cleartext,
                    settings.tls_roots.is_some()
                ) {
                    (false, true, _) =>
                        "CLEARTEXT (ldap_tls = \"none\") — the CRL is signed, but the search \
                         is readable on the wire",
                    (true, _, true) => "TLS (ldaps), ca_cert only",
                    (true, _, false) =>
                        "TLS (ldaps), platform trust store (set ca_cert to pin the directory's CA)",
                    (false, false, true) => "StartTLS before anything is sent, ca_cert only",
                    (false, false, false) =>
                        "StartTLS before anything is sent, platform trust store (set ca_cert \
                         to pin the directory's CA)",
                }
            );
            match (&settings.ldap.bind_dn, &settings.ldap.bind_password_env) {
                (Some(dn), Some(variable)) => println!(
                    "    Bind:      {dn} (password from ${variable}: {})",
                    if std::env::var_os(variable).is_some() {
                        "set"
                    } else {
                        "NOT SET in this environment"
                    }
                ),
                _ => println!("    Bind:      anonymous"),
            }
        }
        println!(
            "    Limits:    {} s per fetch, {} bytes",
            settings.timeout.as_secs(),
            settings.max_bytes
        );
        match hoike_sign::crl_fetch::CrlUrlSource::new(settings.clone()) {
            Ok(cached) => {
                let status = cached.status();
                match (status.cached_this_update, status.cached_next_update) {
                    (Some(this_update), Some(next_update)) if next_update > now => println!(
                        "    Cache:     CRL issued {} ago, valid for another {}",
                        age(this_update),
                        format_duration_coarse(next_update - now)
                    ),
                    (Some(this_update), Some(next_update)) => println!(
                        "    Cache:     EXPIRED {} ago (issued {} ago) — a pass fails unless \
                         the fetch succeeds",
                        age(next_update),
                        age(this_update)
                    ),
                    _ => println!("    Cache:     none yet — the first pass must fetch"),
                }
            }
            Err(e) => {
                eprintln!("    Status:    FAIL — {e}");
                failed = true;
                continue;
            }
        }
        if !online {
            println!("    Fetch:     not attempted (run `hoike check --online`)");
            continue;
        }
        let identity = hoike_sign::orchestrate::decode_issuer_name(ca).and_then(|name| {
            Ok(hoike_sign::CaIdentity {
                label: ca.label.clone(),
                issuer_name_der: name,
                issuer_key_bytes: hoike_sign::orchestrate::decode_issuer_key(ca)?,
            })
        });
        let fetched = identity.and_then(|identity| {
            let source =
                hoike_sign::crl_fetch::CrlUrlSource::new(hoike_sign::crl_fetch::CrlFetchSettings {
                    cache_dir: None,
                    ..settings
                })
                .map_err(|e| e.to_string())?;
            let snapshot = source.snapshot(&identity).map_err(|e| e.to_string())?;
            Ok((snapshot, source.status()))
        });
        match fetched {
            Ok((snapshot, status)) => println!(
                "    Fetch:     OK — verified, {} revoked, valid for another {}{}",
                snapshot.entries.len(),
                format_duration_coarse(snapshot.next_update.unwrap_or(now).saturating_sub(now)),
                status
                    .cached_crl_number
                    .map(|n| format!(", cRLNumber 0x{n}"))
                    .unwrap_or_default()
            ),
            Err(e) => {
                eprintln!("    Fetch:     FAIL — {e}");
                failed = true;
            }
        }
    }
    if failed {
        std::process::exit(1);
    }
}

/// What `hoike check` says about a `dogtag-sync` source with `tls = "none"`
/// (the default), or `None` when the URL is `ldaps://` and so is TLS anyway.
///
/// Certificate records are not signed, unlike a CRL: whoever can alter the
/// search on the wire decides what the signer signs. That holds with or
/// without a bind; a bind adds the password.
fn dogtag_cleartext_warning(ldap_url: &str, has_bind_pw: bool) -> Option<String> {
    if ldap_url.to_ascii_lowercase().starts_with("ldaps://") {
        return None;
    }
    let password = if has_bind_pw {
        " and the bind password crosses in cleartext"
    } else {
        ""
    };
    Some(format!(
        "dogtag-sync reads {ldap_url} without TLS (tls = \"none\", the default): the \
         directory's records are not signed, so anyone on the path can turn a revoked \
         certificate into a valid one before it is signed{password}. Set tls = \"starttls\" or \
         tls = \"ldaps\", with ca_cert (FTP_ITC.1)."
    ))
}

/// What `hoike check` says about a timestamp feed with no reconciliation.
///
/// The feed finds a change by its `modifyTimestamp`. One that reaches the
/// directory more than five minutes after the stamp it carries (a lagging
/// replica, a clock far behind) is below the search and is never read; only
/// a full reconciliation finds it, and without `reconcile_secs` none runs.
fn timestamp_feed_warning(feed: Option<&str>, reconcile_secs: Option<u64>) -> Option<String> {
    (feed == Some("timestamp") && reconcile_secs.is_none()).then(|| {
        "dogtag-sync feed = \"timestamp\" has no reconcile_secs: a revocation that reaches \
         this directory more than five minutes after its modifyTimestamp (replication lag, \
         clock skew) is never read, and stays `good`. Set reconcile_secs, or use the \
         changelog feed."
            .to_string()
    })
}

/// "45 s", "12 min", "5 h", "3 d" — enough to read a CRL's age at a glance.
fn format_duration_coarse(seconds: u64) -> String {
    match seconds {
        0..=119 => format!("{seconds} s"),
        120..=7199 => format!("{} min", seconds / 60),
        7200..=172_799 => format!("{} h", seconds / 3600),
        _ => format!("{} d", seconds / 86400),
    }
}

fn check_signing_material(config: &hoike_core::Config) {
    if !config.needs_signing() {
        return;
    }
    let mut failed = false;
    for ca in &config.ca {
        println!("\n  ── Signing Material ({}) ──", ca.label);
        match hoike_sign::orchestrate::preflight_signer_material(ca, &config.crypto) {
            Ok(report) => {
                println!("    Policy:    {}", report.policy);
                println!("    sig_alg:   {} — allowed", report.algorithm);
                println!(
                    "    Key:       {} — loaded ({} provider)",
                    report.key_source, report.provider
                );
                println!("    CertID:    {} — allowed", report.certid_compat);
                println!(
                    "    Responder cert: {}",
                    if report.responder_cert {
                        "certifies the signing key"
                    } else {
                        "none configured"
                    }
                );
                println!(
                    "    Live nonce: {}",
                    if report.live {
                        "signing material loaded"
                    } else {
                        "off"
                    }
                );
                println!("    Status:    OK");
            }
            Err(e) => {
                eprintln!("    Status:    FAIL — {e}");
                failed = true;
            }
        }
    }
    if failed {
        std::process::exit(1);
    }
}

/// Load each signing CA's configured seal pair exactly as a signing pass
/// does — key type, `seal_alg`, `[crypto]` policy, and a real CMS seal made
/// and verified against the configured certificate — and report what it
/// seals with. Any failure exits 1: the signer could not publish a bundle.
/// Makes one signature per key in memory; writes nothing.
fn check_seal_keys(config: &hoike_core::Config) {
    if !config.needs_signing() {
        return;
    }
    let policy = match hoike_sign::crypto::policy_from_config(&config.crypto) {
        Ok(policy) => policy,
        Err(e) => {
            eprintln!("  [crypto]:  FAIL — {e}");
            std::process::exit(1);
        }
    };
    let mut failed = false;
    for ca in &config.ca {
        // Demo signing without a seal pair generates an ephemeral one per
        // pass; there is nothing persistent to check.
        if ca.seal_key.is_none() && ca.seal_cert.is_none() && ca.seal_signing_key.is_none() {
            continue;
        }
        println!("\n  ── Seal Key ({}) ──", ca.label);
        match hoike_sign::orchestrate::load_seal_materials_with_policy(ca, &policy) {
            Ok((key, cert_der)) => {
                use sha2::Digest;
                let bits = key
                    .public_key()
                    .ok()
                    .and_then(|public| public.rsa_bits())
                    .map(|bits| format!(" ({bits} bits)"))
                    .unwrap_or_default();
                if ca.seal_signing_key.is_some() {
                    println!("    Held on:   PKCS#11 token");
                }
                println!("    seal_alg:  {}", key.algorithm_name());
                println!("    Key:       {}{bits}", key.key_algorithm());
                println!(
                    "    Signer SHA-256: {}",
                    hex::encode(sha2::Sha256::digest(&cert_der))
                );
                println!("    Policy:    {} — allowed", policy.name);
                println!("    Self-test: seal made and verified against seal_cert");
                println!("    Status:    OK");
                // The seal is what every edge trusts a bundle by. Signing
                // responses with a post-quantum key while sealing with a
                // classical one leaves the bundle only classically
                // authenticated.
                let seal_is_pq = matches!(
                    key.key_algorithm(),
                    hoike_sign::crypto::KeyAlgorithm::MlDsa(_)
                );
                if ca.is_ml_dsa() && !seal_is_pq {
                    eprintln!(
                        "    WARNING: sig_alg {} is post-quantum but the seal is {} — edges \
                         authenticate bundles by the seal; use an ML-DSA seal key",
                        ca.sig_alg,
                        key.algorithm_name()
                    );
                }
            }
            Err(e) => {
                eprintln!("    Status:    FAIL — {e}");
                failed = true;
            }
        }
    }
    if failed {
        std::process::exit(1);
    }
}

fn check_bundles(
    config: &hoike_core::Config,
    paths: &[std::path::PathBuf],
) -> hoike_core::error::Result<()> {
    use hoike_core::admission::{AdmissionTrust, admit_bundle};
    use std::collections::HashSet;

    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_err(|e| hoike_core::CoreError::Config(e.to_string()))?
        .as_secs();
    let mut checked = HashSet::new();
    let mut scopes = HashSet::new();
    let mut entries = 0;
    let mut demo = false;
    for path in paths {
        if !checked.insert(path.canonicalize().unwrap_or_else(|_| path.clone())) {
            continue;
        }
        // Name the file in both arms. `ahu::Bundle::from_file` surfaces a bare
        // `I/O error: No such file or directory (os error 2)`, which left an
        // operator with no way to see *which* path was expected — and the
        // `bundle_dir/<label>.ahu` convention is easy to miss.
        let bundle = ahu::Bundle::from_file(path).map_err(|e| {
            hoike_core::CoreError::Config(format!("reading bundle {}: {e}", path.display()))
        })?;
        let trust = admit_bundle(&bundle, &config.storage, now).map_err(|e| {
            hoike_core::CoreError::Config(format!("admitting bundle {}: {e}", path.display()))
        })?;
        println!("\n  Bundle:    {}", path.display());
        match trust {
            AdmissionTrust::Authenticated {
                signer_sha256,
                seal_algorithm,
            } => {
                println!(
                    "    Seal: authenticated ({seal_algorithm}, signer SHA-256: {signer_sha256})"
                );
            }
            AdmissionTrust::UnauthenticatedDemo => {
                println!("    Unauthenticated demo admission; authenticity not checked.");
                demo = true;
            }
        }
        entries += bundle.manifest.entry_count;
        for scope in &bundle.manifest.ca_scopes {
            scopes.insert((
                scope.issuer_name_hash.clone(),
                scope.issuer_key_hash.clone(),
            ));
            println!(
                "    Scope: {} epoch={} completeness={:?}",
                hex::encode(&scope.issuer_key_hash),
                scope.epoch,
                scope.completeness,
            );
        }
    }
    println!("\n  Bundles:   {}", checked.len());
    println!("  Scopes:    {}", scopes.len());
    println!("  Entries:   {entries}");
    if demo {
        println!("\n  Read-only demo checks passed; bundle authenticity not checked.");
    } else {
        println!("\n  Read-only configuration and bundle authentication checks passed.");
    }
    println!("  Installation eligibility not checked.");
    Ok(())
}

/// Validate transport-security posture for the management and inter-component
/// channels (NIAP PPCA FTP_TRP.1 / FTP_ITC.1). Warnings are advisory; a
/// cleartext `forward_to` without the explicit `forward_insecure` escape hatch
/// is a hard failure (exit 1), matching how other `hoike check` gates behave.
fn check_trusted_channels(config: &hoike_core::Config) {
    println!("\n  ── Transport / Trusted Channels (NIAP PPCA) ──");
    let mut hard_fail = false;

    // Admin trusted path (FTP_TRP.1).
    let has_operators = config
        .server
        .admin
        .as_ref()
        .is_some_and(|a| !a.operators.is_empty());

    // A plain edge configures none of these channels, and an empty heading
    // reads as "the check did not run" rather than "there is nothing to check".
    // Say which it is.
    let any_channel = has_operators
        || config.server.admin_listen.is_some()
        || config.server.metrics_listen.is_some()
        || config.ca.iter().any(|ca| ca.forward_to.is_some())
        || config.ca.iter().any(|ca| ca.archive_cutoff_secs > 0)
        || config.ca.iter().any(|ca| {
            matches!(
                &ca.source,
                Some(hoike_core::config::SourceConfig::DogtagSync { .. })
            )
        })
        || config.gossip.as_ref().is_some_and(|g| g.enabled);
    if !any_channel {
        println!(
            "    None configured — the OCSP data plane on server.listen is the only \
             channel, and it is plaintext by design (responses carry their own \
             signatures and CMS seal)."
        );
    }
    match (&config.server.admin_listen, &config.server.admin_tls) {
        (None, _) if has_operators => {
            eprintln!(
                "    WARNING: admin API rides the OCSP port (no admin_listen) — operator \
                 credentials and session cookies cross in cleartext. Set server.admin_listen \
                 + server.admin_tls for a trusted path (FTP_TRP.1)."
            );
        }
        (Some(addr), None) => {
            eprintln!(
                "    WARNING: admin_listen ({addr}) has no admin_tls — the management channel \
                 is plaintext. Configure server.admin_tls (FCS_TLSS_EXT.1)."
            );
        }
        (Some(addr), Some(_)) => {
            println!("    Admin:     TLS on {addr} (FCS_TLSS_EXT.1)");
        }
        _ => {}
    }

    // Metrics channel.
    match (&config.server.metrics_listen, &config.server.metrics_tls) {
        (Some(addr), None) => {
            eprintln!(
                "    WARNING: metrics_listen ({addr}) has no metrics_tls — Prometheus scrape \
                 traffic is plaintext. Bind privately or set server.metrics_tls."
            );
        }
        (Some(addr), Some(_)) => {
            println!("    Metrics:   TLS on {addr}");
        }
        _ => {}
    }

    match &config.audit {
        Some(audit) => {
            println!(
                "    Audit:     chained records in {} (check with `hoike audit verify`)",
                audit.path.display()
            );
            match audit_options(config, audit) {
                Ok(options) => {
                    match &options.checkpoint_key {
                        Some(key) => {
                            println!(
                                "               checkpoints signed every {} s at most, public key {}",
                                audit.checkpoint_secs,
                                key.public_hex()
                            );
                            if let Some(exposure) = audit
                                .checkpoint_key
                                .as_deref()
                                .and_then(hoike_core::audit_log::checkpoint_key_exposure)
                            {
                                eprintln!("    WARNING: audit.checkpoint_key {exposure}.");
                            }
                        }
                        None => println!(
                            "               no checkpoint_key: the file is chained, not signed"
                        ),
                    }
                    match &options.journal_socket {
                        Some(socket) if socket.exists() => println!(
                            "               records also go to journald as `{}`",
                            hoike_server::audit_log::JOURNAL_IDENTIFIER
                        ),
                        Some(socket) => {
                            eprintln!(
                                "    Audit: FAIL — audit.journal is set and there is no \
                                 journald socket at {}",
                                socket.display()
                            );
                            std::process::exit(1);
                        }
                        None => println!(
                            "               journal = false: records stay on this host unless \
                             the file is shipped"
                        ),
                    }
                }
                Err(e) => {
                    eprintln!("    Audit: FAIL — {e}");
                    std::process::exit(1);
                }
            }
        }
        None => println!(
            "    Audit:     on the diagnostic stream only; no [audit] file, nothing to verify"
        ),
    }
    if let Some(addr) = &config.server.health_listen {
        println!("    Health:    /healthz and /readyz on {addr} (plain HTTP, no authentication)");
    }

    // Forward proxy channel (FTP_ITC.1). The clients are built exactly as
    // `serve` builds them, so a broken `forward_ca` fails `hoike check` the
    // same way startup would — without opening a listener or sending a
    // request.
    let forward_clients = match hoike_server::build_forward_clients(config) {
        Ok(clients) => clients,
        Err(e) => {
            eprintln!("    FAIL: forwarding client configuration: {e}");
            hard_fail = true;
            std::collections::HashMap::new()
        }
    };
    for ca in &config.ca {
        if let Some(url) = &ca.forward_to {
            if url.starts_with("https://") {
                println!("    Forward ({}): https (FTP_ITC.1)", ca.label);
                if ca.forward_ca.is_some() {
                    if forward_clients.contains_key(&ca.label) {
                        println!(
                            "      forward_ca: pinned private root(s), built-in roots disabled"
                        );
                    }
                } else {
                    println!("      trust: bundled WebPKI roots");
                }
            } else if ca.forward_insecure {
                eprintln!(
                    "    WARNING: CA '{}' forwards to cleartext {url} (forward_insecure=true) — \
                     lab/testing only.",
                    ca.label
                );
            } else {
                eprintln!(
                    "    FAIL: CA '{}' forward_to is cleartext ({url}). Use https:// or set \
                     forward_insecure=true for lab use (FTP_ITC.1).",
                    ca.label
                );
                hard_fail = true;
            }
        }
    }

    // 389 DS syncrepl channel (FTP_ITC.1).
    for ca in &config.ca {
        if let Some(hoike_core::config::SourceConfig::DogtagSync {
            ldap_url,
            bind_password,
            bind_password_env,
            tls,
            feed,
            reconcile_secs,
            ..
        }) = &ca.source
        {
            if let Some(warning) = timestamp_feed_warning(feed.as_deref(), *reconcile_secs) {
                eprintln!("    WARNING: CA '{}' {warning}", ca.label);
            }
            let has_bind_pw = bind_password.is_some() || bind_password_env.is_some();
            match tls.as_str() {
                "ldaps" | "starttls" => {
                    println!("    Syncrepl ({}): {tls} (FTP_ITC.1)", ca.label);
                }
                "none" => {
                    if let Some(warning) = dogtag_cleartext_warning(ldap_url, has_bind_pw) {
                        eprintln!("    WARNING: CA '{}' {warning}", ca.label);
                    }
                }
                other => {
                    eprintln!(
                        "    FAIL: CA '{}' dogtag-sync tls={other:?} is invalid (expected \
                         ldaps|starttls|none).",
                        ca.label
                    );
                    hard_fail = true;
                }
            }
        }
    }

    // SQL issuance mirror channel (FTP_ITC.1). The posture is decided by the
    // same gate the signer applies when it opens the store; nothing connects.
    for ca in &config.ca {
        if let Some(hoike_core::config::SourceConfig::DogtagSync {
            mirror_backend: Some(backend),
            mirror_dsn_env,
            mirror_tls_ca,
            mirror_tls_cert,
            mirror_tls_key,
            ..
        }) = &ca.source
        {
            if backend == "sqlite" {
                continue;
            }
            let Some(var) = mirror_dsn_env.as_deref().filter(|v| !v.is_empty()) else {
                continue; // config validation reports the missing name
            };
            let Ok(dsn) = std::env::var(var) else {
                eprintln!(
                    "    WARNING: CA '{}' SQL mirror ({backend}): ${var} is not set here, so \
                     the channel was not checked. Run `hoike check` with the signer's \
                     environment (FTP_ITC.1).",
                    ca.label
                );
                continue;
            };
            for path in [mirror_tls_ca, mirror_tls_cert, mirror_tls_key]
                .into_iter()
                .flatten()
            {
                if let Err(e) = std::fs::File::open(path) {
                    eprintln!(
                        "    FAIL: CA '{}' SQL mirror: cannot read {}: {e}",
                        ca.label,
                        path.display()
                    );
                    hard_fail = true;
                }
            }
            let tls = hoike_sign::mirror::MirrorTls {
                ca: mirror_tls_ca.clone(),
                client_cert: mirror_tls_cert.clone(),
                client_key: mirror_tls_key.clone(),
            };
            let client_cert = if mirror_tls_cert.is_some() {
                ", client certificate"
            } else {
                ""
            };
            let posture = hoike_sign::mirror::channel_posture(backend, &dsn, &tls);
            if backend == "mariadb" && posture.as_ref().is_ok_and(|c| c.is_tls()) {
                println!(
                    "    NOTE: CA '{}' SQL mirror: the MariaDB client also accepts a server \
                     certificate issued by a public web CA, in addition to mirror_tls_ca.",
                    ca.label
                );
            }
            match posture {
                Ok(hoike_sign::mirror::Channel::VerifyFull) => println!(
                    "    SQL mirror ({}): {backend} over TLS, server certificate and host \
                     name verified against mirror_tls_ca{client_cert} (FTP_ITC.1)",
                    ca.label
                ),
                Ok(hoike_sign::mirror::Channel::VerifyCa) => eprintln!(
                    "    WARNING: CA '{}' SQL mirror ({backend}) uses TLS without host name \
                     verification: any server holding a certificate from mirror_tls_ca is \
                     accepted. Use the full-verification mode (FTP_ITC.1).",
                    ca.label
                ),
                Ok(hoike_sign::mirror::Channel::Cleartext) => eprintln!(
                    "    WARNING: CA '{}' SQL mirror ({backend}) is cleartext by explicit \
                     opt-out: issuance data and the database password cross unencrypted. \
                     Lab use only (FTP_ITC.1).",
                    ca.label
                ),
                // The error text never contains the DSN.
                Err(e) => {
                    eprintln!("    FAIL: CA '{}' SQL mirror: {e}", ca.label);
                    hard_fail = true;
                }
            }
        }
    }

    // archive_cutoff_secs is only effective when the source supplies each
    // certificate's notAfter — that is 389 DS syncrepl. On a CRL-backed CA it is
    // a silent no-op (CRLs carry no per-certificate expiry), so warn rather than
    // let an operator believe pruning is happening.
    for ca in &config.ca {
        if ca.archive_cutoff_secs > 0
            && !matches!(
                &ca.source,
                Some(hoike_core::config::SourceConfig::DogtagSync { .. })
            )
        {
            eprintln!(
                "    WARNING: CA '{}' sets archive_cutoff_secs={} but its source provides no \
                 per-certificate notAfter (only 389 DS syncrepl does) — pruning has no effect.",
                ca.label, ca.archive_cutoff_secs
            );
        }
    }

    // Gossip message authentication (FPT_ITT.1, F09). The same auth-loading
    // helper GossipNode::start uses decides the effective policy, so check
    // reports what serve would actually run — and fails on the same invalid
    // configurations that would abort startup.
    if let Some(g) = config.gossip.as_ref().filter(|g| g.enabled) {
        let auth = hoike_gossip::AuthMode::from_str(&g.auth_mode).and_then(|mode| {
            let gc = hoike_gossip::GossipConfig {
                enabled: true,
                bind: g.bind.clone(),
                seeds: g.seeds.clone(),
                node_name: g.node_name.clone(),
                auth_mode: mode,
                identity_key: g.identity_key.clone(),
                peer_keys: g.peer_keys.clone(),
                peer_identities: g.peer_identities.clone(),
            };
            hoike_gossip::load_authentication(&gc).map(|(signer, _)| (mode, signer))
        });
        match auth {
            Ok((mode, signer)) => {
                let peers = g.peer_identities.len();
                let identities = if peers == 1 { "identity" } else { "identities" };
                match mode {
                    hoike_gossip::AuthMode::Required => println!(
                        "    Gossip:    auth_mode=required — signed outbound; unsigned, forged, \
                         and unknown-origin broadcasts rejected ({peers} peer {identities} + \
                         self) (FPT_ITT.1)"
                    ),
                    hoike_gossip::AuthMode::Permissive => println!(
                        "    Gossip:    auth_mode=permissive — ROLLOUT MODE ({}): unsigned \
                         broadcasts are still accepted; signed frames are verified against \
                         {peers} provisioned {identities}. Switch to auth_mode=\"required\" \
                         once every node signs (FPT_ITT.1).",
                        if signer.is_some() {
                            "signing outbound"
                        } else {
                            "not yet signing"
                        }
                    ),
                }
            }
            Err(e) => {
                eprintln!("    FAIL: gossip authentication configuration: {e}");
                hard_fail = true;
            }
        }
    }

    // Bundle distribution: what this node serves to peers and what it will
    // fetch from them.
    if config.server.publish_bundles {
        println!(
            "    Publish:   bundles are served at /.well-known/ahu/ on the OCSP listener \
             (unauthenticated; at most 8 transfers at once){}",
            match config
                .gossip
                .as_ref()
                .and_then(|g| g.advertise_bundle_url.as_deref())
            {
                Some(base) => format!("; announced as {base}"),
                None => "; not announced (gossip.advertise_bundle_url is unset)".to_owned(),
            }
        );
    }
    match hoike_server::pull::PullSettings::from_config(config) {
        Ok(Some(settings)) => {
            let pull = config.gossip.as_ref().and_then(|g| g.pull.as_ref());
            for entry in settings.unusable_hosts() {
                println!(
                    "    WARNING:   gossip.pull.allowed_hosts entry '{entry}' is not a host or \
                     host:port; no URL matches it"
                );
            }
            if let Some(pull) = pull {
                println!(
                    "    Pull:      announced generations are fetched from {} and admitted like \
                     an imported file (limit {} bytes){}",
                    pull.allowed_hosts.join(", "),
                    pull.max_bundle_bytes.unwrap_or(0),
                    if pull.insecure {
                        " — INSECURE: http:// allowed; the seal still authenticates the bundle, \
                         the transfer is neither private nor protected from interference"
                    } else {
                        ""
                    }
                );
                if config.needs_signing() && !config.signer.standby {
                    println!(
                        "               this node is an active signer and pulls nothing until \
                         it is a standby"
                    );
                }
                let no_seal_trust = config.storage.seal_signer_pins.is_empty()
                    && config
                        .storage
                        .seal_trust_anchors
                        .as_ref()
                        .is_none_or(|anchors| anchors.is_empty());
                if no_seal_trust {
                    println!(
                        "    WARNING:   no seal_signer_pins or seal_trust_anchors are configured; \
                         every pulled bundle is refused"
                    );
                }
            }
        }
        Ok(None) => {}
        Err(e) => {
            eprintln!("    FAIL: gossip pull configuration: {e}");
            hard_fail = true;
        }
    }

    if hard_fail {
        std::process::exit(1);
    }
}

/// Whether two paths name one file, whether or not the file is there yet.
/// `canonicalize` answers only for what exists: for the rest, the nearest
/// directory that does exist is resolved and the names below it are taken as
/// written. Paths that cannot be resolved are not the same file.
fn names_one_file(a: &std::path::Path, b: &std::path::Path) -> bool {
    fn resolved(path: &std::path::Path) -> Option<PathBuf> {
        let path = std::path::absolute(path).ok()?;
        let mut below = Vec::new();
        let mut at = path.as_path();
        loop {
            if let Ok(real) = std::fs::canonicalize(at) {
                return Some(
                    below
                        .iter()
                        .rev()
                        .fold(real, |whole, name| whole.join(name)),
                );
            }
            below.push(at.file_name()?);
            at = at.parent()?;
        }
    }
    matches!((resolved(a), resolved(b)), (Some(a), Some(b)) if a == b)
}

#[cfg(test)]
mod names_one_file_tests {
    use super::names_one_file;

    #[test]
    fn a_file_is_itself_whether_or_not_it_is_there() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
        std::fs::create_dir(root.join("bundles")).unwrap();
        std::fs::write(root.join("bundles/there.ahu"), b"x").unwrap();
        let roundabout = root.join("bundles/../bundles");

        assert!(names_one_file(
            &root.join("bundles/there.ahu"),
            &roundabout.join("there.ahu")
        ));
        // Not there yet, in a directory that is.
        assert!(names_one_file(
            &root.join("bundles/later.ahu"),
            &roundabout.join("later.ahu")
        ));
        // Not there yet, and neither is its directory.
        assert!(names_one_file(
            &root.join("new/later.ahu"),
            &root.join("bundles/../new/later.ahu")
        ));

        assert!(!names_one_file(
            &root.join("bundles/there.ahu"),
            &root.join("bundles/later.ahu")
        ));
        assert!(!names_one_file(
            &root.join("bundles/later.ahu"),
            &root.join("new/later.ahu")
        ));
    }

    #[cfg(unix)]
    #[test]
    fn a_link_to_the_directory_names_the_same_files() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
        std::fs::create_dir(root.join("bundles")).unwrap();
        std::os::unix::fs::symlink(root.join("bundles"), root.join("link")).unwrap();

        assert!(names_one_file(
            &root.join("bundles/later.ahu"),
            &root.join("link/later.ahu")
        ));
        assert!(names_one_file(
            &root.join("bundles/new/later.ahu"),
            &root.join("link/new/later.ahu")
        ));
    }
}

/// `hoike sign --config`: one signing pass from a signer's configuration,
/// and then exit.
///
/// Nothing here signs or admits by a rule of its own. The generation is
/// signed by `orchestrate::sign_scope`, the pass a running signer runs — so
/// the epoch comes from the state store, and `incremental_signing` keeps
/// what it keeps there — and installed by `hoike_core::install_bundle`, the
/// installation `hoike import` runs. Not `ResponderState::load`: a server
/// that finds its bundle refused goes back to the generation it committed
/// before and starts, and here that would report a generation this node
/// never took. Installing also means the bundle directory only ever holds a
/// generation this node admitted. The delta is the keyless one `ahu delta`
/// builds, from the generation committed before the pass.
fn run_sign_pass(config_path: PathBuf, only: Option<String>, delta_out: Option<PathBuf>) {
    /// Say why, sign for what the audit file holds, and stop.
    fn die(message: impl std::fmt::Display) -> ! {
        eprintln!("{message}");
        hoike_server::audit_log::checkpoint();
        std::process::exit(1);
    }
    let config = hoike_core::Config::from_file(&config_path).unwrap_or_else(|e| {
        die(format!(
            "Failed to load config from {}: {e}",
            config_path.display()
        ))
    });
    if !config.server.mode.signs() {
        die(format!(
            "server.mode = \"{}\" does not sign; `hoike sign --config` needs a signer or combined configuration.",
            config.server.mode.as_str()
        ));
    }
    if let Some(seen) = hoike_server::signer_control::recorded_stall(
        &hoike_server::signer_control::stall_record(&config.storage.state_db),
    ) {
        die(format!(
            "This signer is stalled: node '{}' announced epoch {} for CA '{}'. Confirm which \
             signer should be active, then activate this one (POST /api/admin/signer/activate \
             on the running node).",
            seen.origin_node, seen.epoch, seen.ca
        ));
    }
    if config.signer.standby || config.signer.lease.is_some() {
        die(
            "This configuration takes its turn to sign from `signer.standby` or `[signer.lease]`, \
             which only a running node can hold. Run `hoike serve`.",
        );
    }
    let selected: Vec<&hoike_core::config::CaConfig> = config
        .ca
        .iter()
        .filter(|ca| ca.source.is_some())
        .filter(|ca| only.as_ref().is_none_or(|label| *label == ca.label))
        .collect();
    if selected.is_empty() {
        die(match &only {
            Some(label) => format!("No CA '{label}' with a revocation source is configured."),
            None => "No CA with a revocation source is configured.".to_string(),
        });
    }
    if delta_out.is_some() && selected.len() != 1 {
        die("--delta-out writes one delta: name the CA with --ca.");
    }
    if let (Some(path), [ca]) = (&delta_out, selected.as_slice()) {
        // The pass removes the named file before it signs and writes it
        // again only if there is a delta. So the file is never the bundle
        // (there yet or not: the pass writes the bundle first, and the
        // delta would go over it), and what is already there is a delta or
        // the pass does not start.
        if config
            .bundle_destination(&ca.label)
            .is_ok_and(|bundle| names_one_file(path, &bundle))
        {
            die(format!(
                "--delta-out {} is the bundle of CA '{}': the delta is a file of its own.",
                path.display(),
                ca.label
            ));
        }
        match std::fs::read(path) {
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(e) => die(format!("--delta-out {}: {e}", path.display())),
            Ok(there) => {
                let is_delta = ahu::Bundle::from_bytes(&there)
                    .is_ok_and(|b| b.manifest.bundle_type == ahu::BundleType::Delta);
                if !is_delta {
                    die(format!(
                        "--delta-out {} exists and is not a delta. The pass replaces the file \
                         it names: name another, or remove this one.",
                        path.display()
                    ));
                }
            }
        }
    }

    // The exclusive writer lock, as for every command that writes state.
    let guard =
        hoike_core::StateDirectoryLock::acquire(&config.storage.state_db).unwrap_or_else(|e| {
            die(format!(
                "Failed to lock state directory {}: {e}\n\
                 A running `hoike serve` holds it; it signs on its own schedule.",
                config.storage.state_db.display()
            ))
        });
    // From here on the named file is this pass's delta, or it is not there:
    // what an earlier pass left would be carried as if it were this one's.
    // (Not before the lock: the process that holds it may be writing there.)
    if let Some(path) = &delta_out {
        match std::fs::remove_file(path) {
            Ok(()) => {}
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(e) => die(format!("--delta-out {}: {e}", path.display())),
        }
    }
    // The audit file has one writer, and holding the lock is what makes this
    // process that one. A pass told to keep the file and unable to does not
    // sign.
    if let Err(e) = open_audit_file(&config, "sign") {
        die(e);
    }

    // What this node holds for the CA: the generation the pass builds on,
    // and the one a delta is from. The committed snapshot, not the file in
    // the bundle directory.
    let held: Vec<Option<Vec<u8>>> = {
        let store = hoike_core::StateStore::open(&config.storage.state_db.join("state.json"))
            .unwrap_or_else(|e| die(format!("State directory validation failed: {e}")));
        selected
            .iter()
            .map(|ca| {
                delta_out.as_ref()?;
                let path = store.active_bundle_path(&ca.label)?;
                Some(std::fs::read(path).unwrap_or_else(|e| {
                    die(format!(
                        "The generation this node holds for CA '{}' cannot be read ({}): {e}",
                        ca.label,
                        path.display()
                    ))
                }))
            })
            .collect()
    };
    for ca in &selected {
        if let Err(e) = hoike_sign::orchestrate::preflight_signer_material(ca, &config.crypto) {
            die(format!(
                "Signing material preflight failed for {}: {e}",
                ca.label
            ));
        }
    }
    // The sources of the CAs this pass signs, and no others: a pass for one
    // CA opens nothing of another's and does not fail on it.
    let sources = hoike_sign::orchestrate::create_persistent_sources_for(&config, |ca| {
        selected.iter().any(|picked| picked.label == ca.label)
    })
    .unwrap_or_else(|e| die(format!("Revocation source: {e}")));

    for (ca, previous) in selected.iter().zip(held) {
        let signed =
            hoike_sign::orchestrate::sign_scope(&config, &sources, ca).unwrap_or_else(|e| {
                hoike_server::obs::audit!(
                    event = "signer_generation_failed",
                    ca = %ca.label,
                    trigger = "command",
                    error = %e,
                    "signing pass failed"
                );
                die(format!("Signing pass failed for CA '{}': {e}", ca.label))
            });
        // Commit: authenticate and install what was signed, as an import
        // does. Refused, nothing of it is in the bundle directory.
        let installed = hoike_core::install_bundle(&config, &ca.label, &signed.bytes, &guard)
            .unwrap_or_else(|e| {
                hoike_server::obs::audit!(
                    event = "signer_generation_failed",
                    ca = %ca.label,
                    trigger = "command",
                    epoch = signed.epoch,
                    bundle_id = %signed.bundle_id,
                    error = %e,
                    "generation signed and not installed"
                );
                die(format!(
                    "CA '{}': the generation was signed and this node did not install it: {e}\n\
                     Carry nothing from this pass. A signer admits its own bundles: if the seal \
                     was refused, `seal_signer_pins` / `seal_trust_anchors` must cover its own \
                     seal certificate.",
                    ca.label
                ))
            });
        let (signed_now, kept) = signed.signed_and_kept();
        hoike_server::obs::audit!(
            event = "signer_generation",
            ca = %signed.label,
            trigger = "command",
            epoch = signed.epoch,
            bundle_id = %signed.bundle_id,
            entry_count = signed.entry_count,
            signed = signed_now,
            kept,
            bundle_bytes = signed.bytes.len(),
            "produced bundle on command"
        );
        if let Some(warning) = &installed.publication_warning {
            // Committed, and the file an operator would carry is the old one.
            die(format!(
                "CA '{}': epoch {} is committed, but {warning}\n\
                 Carry nothing from the bundle directory until a pass has written it.",
                signed.label, signed.epoch
            ));
        }
        println!(
            "CA '{}': epoch {}, {} entries ({} certificates signed, {} kept), {} bytes\n  {}",
            signed.label,
            signed.epoch,
            signed.entry_count,
            signed_now,
            kept,
            signed.bytes.len(),
            installed.destination.display()
        );
        let Some(delta_path) = &delta_out else {
            continue;
        };
        let Some(previous) = previous else {
            println!(
                "  No delta: this node held no generation before the pass. Carry the full bundle."
            );
            continue;
        };
        let delta = ahu::Bundle::from_bytes(&previous)
            .and_then(|base| {
                let target = ahu::Bundle::from_bytes(&signed.bytes)?;
                let delta = ahu::build_delta(&base, &target, |_| Ok(Vec::new()))?;
                let rebuilt = ahu::materialize(&base, &ahu::Bundle::from_bytes(&delta)?)?;
                if rebuilt != signed.bytes {
                    return Err(ahu::AhuError::InvalidOperation(
                        "applying the delta does not give back the bundle".into(),
                    ));
                }
                Ok(delta)
            })
            .unwrap_or_else(|e| {
                die(format!(
                    "The generation is signed and committed, but no delta could be built: {e}\n\
                     Carry the full bundle."
                ))
            });
        hoike_sign::orchestrate::write_bundle_atomic(delta_path, &delta).unwrap_or_else(|e| die(e));
        println!(
            "  Delta from the previous generation: {} bytes\n  {}",
            delta.len(),
            delta_path.display()
        );
        if delta.len() >= signed.bytes.len() {
            println!(
                "  Note: the delta is no smaller than the bundle. With this little kept, carry \
                 the bundle."
            );
        }
    }
    hoike_server::audit_log::checkpoint();
}

#[allow(clippy::too_many_arguments)]
fn run_sign(
    ca_label: String,
    crl_path: Option<PathBuf>,
    crl_url: Option<String>,
    output: PathBuf,
    issuer_path: Option<PathBuf>,
    epoch: u64,
    certid_compat: String,
    good_serials: Option<PathBuf>,
    sig_alg: String,
    issuer_name_b64: Option<String>,
    issuer_key_b64: Option<String>,
    signing_key_path: Option<PathBuf>,
    seal_key_path: Option<PathBuf>,
    seal_cert_path: Option<PathBuf>,
    seal_alg: Option<String>,
    dual_alg: Option<String>,
    pq_signing_key_path: Option<PathBuf>,
    demo_key: bool,
) {
    use hoike_sign::{
        CaIdentity, CertIdCompat, CertificateStatus, CrlSource, GenerationConfig, RevocationSource,
    };

    // Resolve signing key — require explicit --signing-key or --demo-key
    if signing_key_path.is_none() && !demo_key {
        eprintln!(
            "Error: no signing key specified.\n\n\
             Provide one of:\n  \
             --signing-key PATH   PKCS#8 PEM or DER key file\n  \
             --demo-key           Ephemeral key for testing only (NOT FOR PRODUCTION)\n"
        );
        std::process::exit(1);
    }

    let compat = CertIdCompat::parse(&certid_compat).unwrap_or_else(|e| {
        eprintln!("{e}");
        std::process::exit(1);
    });

    let crl_data = match (&crl_path, &crl_url) {
        (Some(path), _) => std::fs::read(path).unwrap_or_else(|e| {
            eprintln!("Failed to read CRL from {}: {e}", path.display());
            std::process::exit(1);
        }),
        (None, Some(url)) => {
            // The same fetcher the signer uses, once and without a cache. The
            // bytes are authenticated below exactly as a file's are.
            let settings = hoike_sign::crl_fetch::CrlFetchSettings {
                label: ca_label.clone(),
                url: url.clone(),
                issuer_cert: Vec::new(),
                cache_dir: None,
                timeout: std::time::Duration::from_secs(
                    hoike_sign::crl_fetch::DEFAULT_FETCH_TIMEOUT_SECS,
                ),
                min_interval: std::time::Duration::ZERO,
                max_bytes: hoike_sign::crl_fetch::DEFAULT_MAX_BYTES,
                tls_roots: None,
                ldap: Default::default(),
            };
            hoike_sign::crl_fetch::fetch_once(&settings).unwrap_or_else(|e| {
                eprintln!("Failed to fetch CRL from {url}: {e}");
                std::process::exit(1);
            })
        }
        (None, None) => {
            eprintln!("Error: provide --crl FILE or --crl-url URL");
            std::process::exit(1);
        }
    };

    let source = CrlSource::from_bytes(crl_data).unwrap_or_else(|e| {
        eprintln!("Failed to parse CRL: {e}");
        std::process::exit(1);
    });

    let issuer_bytes = issuer_path
        .as_ref()
        .and_then(|p| std::fs::read(p).ok())
        .unwrap_or_else(|| {
            eprintln!(
                "--issuer must name a readable authorized CRL issuer certificate (PEM or DER)"
            );
            std::process::exit(1);
        });
    let issuer_cert = hoike_sign::rotation::parse_certificate(&issuer_bytes).unwrap_or_else(|e| {
        eprintln!("Invalid issuer certificate: {e}");
        std::process::exit(1);
    });
    let source = source
        .with_issuer_certificate(&issuer_bytes)
        .unwrap_or_else(|e| {
            eprintln!("CRL authentication setup failed: {e}");
            std::process::exit(1);
        });
    use base64::Engine as _;
    use der::Encode as _;
    let issuer_name_b64 = issuer_name_b64.or_else(|| {
        Some(
            base64::engine::general_purpose::STANDARD.encode(
                issuer_cert
                    .tbs_certificate
                    .subject
                    .to_der()
                    .expect("valid issuer name"),
            ),
        )
    });
    let issuer_key_b64 = issuer_key_b64.or_else(|| {
        Some(
            base64::engine::general_purpose::STANDARD.encode(
                issuer_cert
                    .tbs_certificate
                    .subject_public_key_info
                    .subject_public_key
                    .raw_bytes(),
            ),
        )
    });

    let issuer_name_der = decode_b64_field(
        &issuer_name_b64,
        "issuer_name_b64",
        &ca_label,
        &format!("CN={ca_label}"),
    )
    .unwrap_or_else(|e| {
        eprintln!("{e}");
        std::process::exit(1);
    });
    if issuer_name_b64.is_none() {
        warn!(
            ca = ca_label,
            "no --issuer-name-b64 provided — using synthetic placeholder. \
             CertID hashes will not match real client requests."
        );
    }

    let issuer_key_bytes = decode_b64_field(
        &issuer_key_b64,
        "issuer_key_b64",
        &ca_label,
        &format!("{ca_label}-key"),
    )
    .unwrap_or_else(|e| {
        eprintln!("{e}");
        std::process::exit(1);
    });

    let ca = CaIdentity {
        label: ca_label.clone(),
        issuer_name_der,
        issuer_key_bytes,
    };

    let mut snapshot = source.snapshot(&ca).unwrap_or_else(|e| {
        eprintln!("Failed to snapshot CRL: {e}");
        std::process::exit(1);
    });

    if let Some(good_path) = good_serials {
        let content = std::fs::read_to_string(&good_path).unwrap_or_else(|e| {
            eprintln!(
                "Failed to read good serials from {}: {e}",
                good_path.display()
            );
            std::process::exit(1);
        });
        // C12: every good serial is parsed into the canonical form the CRL
        // adapter also uses, so one number written two ways (`0A`, `000A`)
        // is one entry, and the revocation wins. An unreadable line is an
        // error: a skipped serial is a certificate that answers
        // `unauthorized`.
        let mut already_revoked = 0usize;
        for (index, line) in content.lines().enumerate() {
            let line = line.trim();
            if line.is_empty() || line.starts_with('#') {
                continue;
            }
            let serial = hoike_sign::source::parse_hex_serial(line).unwrap_or_else(|e| {
                eprintln!(
                    "Invalid serial in {} line {}: '{line}' — {e}",
                    good_path.display(),
                    index + 1
                );
                std::process::exit(1);
            });
            match snapshot.entries.entry(serial) {
                std::collections::btree_map::Entry::Vacant(slot) => {
                    slot.insert(CertificateStatus::Good);
                }
                std::collections::btree_map::Entry::Occupied(slot) => {
                    if matches!(slot.get(), CertificateStatus::Revoked { .. }) {
                        already_revoked += 1;
                    }
                }
            }
        }
        if already_revoked > 0 {
            eprintln!(
                "Note: {already_revoked} serial(s) in {} are revoked in the CRL; they are \
                 signed as revoked.",
                good_path.display()
            );
        }
    }

    info!(
        ca = ca_label,
        revoked = snapshot.entries.values().filter(|s| matches!(s, CertificateStatus::Revoked { .. })).count(),
        good = snapshot.entries.values().filter(|s| matches!(s, CertificateStatus::Good)).count(),
        sig_alg = %sig_alg,
        "snapshot loaded"
    );

    let config = GenerationConfig {
        producer_id: "hoike-cli".into(),
        epoch,
        certid_compat: compat,
        ..Default::default()
    };

    // F07: seal material resolution. The policy — complete persistent pair,
    // half-pair error, demo-only distinct ephemeral fallback, and the F08 CMS
    // pair preflight — lives in the shared `load_or_generate_seal_material`
    // helper the configured orchestration path also uses. The CLI only adds
    // flag-name guidance and exits nonzero on failure.
    let seal_inputs_missing = seal_key_path.is_none() && seal_cert_path.is_none();
    let (cli_seal_key, cli_seal_cert) = hoike_sign::load_or_generate_seal_material_with_policy(
        seal_key_path.as_deref(),
        seal_cert_path.as_deref(),
        seal_alg.as_deref(),
        demo_key,
        &hoike_sign::crypto::CryptoPolicy::compatibility(),
    )
    .unwrap_or_else(|e| {
        eprintln!("Error: {e}");
        if seal_inputs_missing && !demo_key {
            eprintln!(
                "\nProvide a complete persistent pair:\n  \
                     --seal-key PATH    PKCS#8 PEM or DER seal key: ECDSA P-256, ML-DSA or RSA \
                     (distinct from the signing key)\n  \
                     --seal-cert PATH   PEM or DER seal certificate\n\n\
                     Or use --demo-key, which generates a distinct ephemeral seal \
                     pair for testing only (NOT FOR PRODUCTION)."
            );
        }
        std::process::exit(1);
    });
    // F07: prove the classical ECDSA OCSP signing key is distinct from the
    // seal key before producing anything. Runs per loaded signer below; a
    // failure exits before any bundle is written.
    let separation_preflight = |signer: &p256::ecdsa::SigningKey| {
        hoike_sign::ensure_distinct_ecdsa_seal_key::<_, hoike_sign::EcdsaSignatureBytes>(
            &hoike_sign::EcdsaP256Signer::new(signer.clone()),
            &cli_seal_key,
        )
        .unwrap_or_else(|e| {
            eprintln!("Seal/OCSP key separation preflight failed: {e}");
            std::process::exit(1);
        });
    };
    let seal_fn = |m: &[u8]| -> hoike_sign::Result<Vec<u8>> {
        hoike_sign::create_cms_seal(m, &cli_seal_key, &cli_seal_cert)
    };

    let bundle_bytes = if let Some(pq_alg) = &dual_alg {
        let disc_pq = match pq_alg.as_str() {
            "ml-dsa-44" => ahu::ALG_DISC_ML_DSA_44,
            "ml-dsa-65" => ahu::ALG_DISC_ML_DSA_65,
            "ml-dsa-87" => ahu::ALG_DISC_ML_DSA_87,
            other => {
                eprintln!("Unknown --dual-alg: {other}");
                std::process::exit(1);
            }
        };
        let mut ecdsa_signer = hoike_sign::EcdsaP256Signer::new(if let Some(key_path) = &signing_key_path {
            let key = hoike_sign::load_ecdsa_p256_key(key_path).unwrap_or_else(|e| {
                eprintln!("Failed to load classical signing key: {e}");
                std::process::exit(1);
            });
            // F07: the dual-algorithm classical ECDSA signer must stay
            // distinct from the seal key before anything is produced.
            separation_preflight(&key);
            key
        } else if demo_key {
            warn!("using ephemeral ECDSA demo key — NOT FOR PRODUCTION");
            let key = hoike_sign::demo_ecdsa_p256_key();
            separation_preflight(&key);
            key
        } else {
            eprintln!("--dual-alg requires --signing-key (classical) or --demo-key");
            std::process::exit(1);
        });
        let mut pq_signer = if let Some(pq_path) = &pq_signing_key_path {
            let v = hoike_sign::load_ml_dsa_key(pq_path).unwrap_or_else(|e| {
                eprintln!("Failed to load PQ signing key: {e}");
                std::process::exit(1);
            });
            if v.algorithm_name() != pq_alg.as_str() {
                eprintln!(
                    "PQ key is {} but --dual-alg is {}",
                    v.algorithm_name(), pq_alg
                );
                std::process::exit(1);
            }
            v
        } else if demo_key {
            warn!("using ephemeral ML-DSA demo key — NOT FOR PRODUCTION");
            hoike_sign::MlDsaSignerVariant::demo(pq_alg).unwrap_or_else(|e| {
                eprintln!("{e}");
                std::process::exit(1);
            })
        } else {
            eprintln!("--dual-alg requires --pq-signing-key or --demo-key");
            std::process::exit(1);
        };
        match &mut pq_signer {
            hoike_sign::MlDsaSignerVariant::MlDsa44(s) => {
                hoike_sign::produce_dual_bundle::<_, hoike_sign::EcdsaSignatureBytes, _, hoike_sign::MlDsaSignatureBytes>(
                    &ca, &snapshot, &config, &mut ecdsa_signer, s, disc_pq, seal_fn, None, None,
                )
            }
            hoike_sign::MlDsaSignerVariant::MlDsa65(s) => {
                hoike_sign::produce_dual_bundle::<_, hoike_sign::EcdsaSignatureBytes, _, hoike_sign::MlDsaSignatureBytes>(
                    &ca, &snapshot, &config, &mut ecdsa_signer, s, disc_pq, seal_fn, None, None,
                )
            }
            hoike_sign::MlDsaSignerVariant::MlDsa87(s) => {
                hoike_sign::produce_dual_bundle::<_, hoike_sign::EcdsaSignatureBytes, _, hoike_sign::MlDsaSignatureBytes>(
                    &ca, &snapshot, &config, &mut ecdsa_signer, s, disc_pq, seal_fn, None, None,
                )
            }
        }
    } else if let Some(key_path) = &signing_key_path {
        // File-based keys of every algorithm sign through the crypto provider
        // layer; the key type must match --sig-alg exactly.
        let mut signer = hoike_sign::crypto::software_file_signer(
            key_path,
            &sig_alg,
            &hoike_sign::crypto::CryptoPolicy::compatibility(),
        )
        .unwrap_or_else(|e| {
            eprintln!("Failed to load signing key: {e}");
            if matches!(e, hoike_sign::crypto::CryptoError::UnknownAlgorithm(_)) {
                eprintln!(
                    "Supported --sig-alg values: {}",
                    hoike_sign::crypto::registry::signing_algorithm_names().join(", ")
                );
            }
            std::process::exit(1);
        });
        // F07: prove the OCSP signing key is not the seal key before
        // producing anything — the same key under a different file name is
        // still rejected.
        hoike_sign::ensure_distinct_from_seal_key(signer.public_key(), &cli_seal_key)
            .unwrap_or_else(|e| {
                eprintln!("Seal/OCSP key separation preflight failed: {e}");
                std::process::exit(1);
            });
        info!(
            ca = ca_label,
            key = %key_path.display(),
            alg = %sig_alg,
            "using file-based signing key"
        );
        hoike_sign::produce_bundle::<_, hoike_sign::crypto::ProviderSignature>(
            &ca, &snapshot, &config, &mut signer, seal_fn, None,
        )
    } else if !demo_key {
        eprintln!(
            "No signing key provided. Use --signing-key <path> for a PKCS#8 key file, \
             or --demo-key for testing."
        );
        std::process::exit(1);
    } else { match sig_alg.as_str() {
        "ecdsa-p256" => {
            warn!("using ephemeral ECDSA demo key — NOT FOR PRODUCTION");
            let signer = hoike_sign::demo_ecdsa_p256_key();
            separation_preflight(&signer);
            hoike_sign::produce_bundle::<_, hoike_sign::EcdsaSignatureBytes>(
                &ca,
                &snapshot,
                &config,
                &mut hoike_sign::EcdsaP256Signer::new(signer),
                seal_fn,
                None,
            )
        }
        "ml-dsa-44" | "ml-dsa-65" | "ml-dsa-87" => {
            warn!("using ephemeral ML-DSA demo key — NOT FOR PRODUCTION");
            let mut variant = hoike_sign::MlDsaSignerVariant::demo(&sig_alg).unwrap_or_else(|e| {
                eprintln!("{e}");
                std::process::exit(1);
            });
            variant.sign_bundle(&ca, &snapshot, &config, seal_fn, None)
        }
        other => {
            eprintln!(
                "--demo-key supports ecdsa-p256, ml-dsa-44, ml-dsa-65 and ml-dsa-87, not {other}; \
                 use --signing-key for RSA and the larger curves"
            );
            std::process::exit(1);
        }
    } }
    .unwrap_or_else(|e| {
        eprintln!("Failed to produce bundle: {e}");
        std::process::exit(1);
    });

    hoike_sign::orchestrate::write_bundle_atomic(&output, &bundle_bytes).unwrap_or_else(|e| {
        eprintln!("Failed to write bundle to {}: {e}", output.display());
        std::process::exit(1);
    });

    let entry_count = ahu::Bundle::from_bytes(&bundle_bytes)
        .map(|b| b.manifest.entry_count)
        .unwrap_or(0);
    let avg_size = if entry_count > 0 {
        bundle_bytes.len() / entry_count as usize
    } else {
        0
    };
    let sig_overhead = hoike_sign::ml_dsa_signature_size(&sig_alg);

    println!("Bundle size: {} bytes", bundle_bytes.len());
    println!("  Entries:           {entry_count}");
    println!("  Avg response size: {avg_size} bytes");
    if sig_overhead > 0 {
        println!("  Signature overhead: ~{sig_overhead} bytes ({sig_alg})");
    }
    println!("  Output:            {}", output.display());
}

#[cfg(test)]
mod rotation_preflight_tests {
    use super::*;
    use der::{Decode, Encode};
    use p256::pkcs8::EncodePrivateKey;

    #[tokio::test]
    async fn expired_live_certificate_is_renewed_before_startup_and_bad_pair_rejected() {
        let dir = tempfile::tempdir().unwrap();
        let key = hoike_sign::demo_ecdsa_p256_key();
        let valid = hoike_sign::generate_seal_cert(&key).unwrap();
        let mut expired = x509_cert::Certificate::from_der(&valid).unwrap();
        expired.tbs_certificate.validity.not_after = x509_cert::time::Time::GeneralTime(
            der::asn1::GeneralizedTime::from_unix_duration(std::time::Duration::from_secs(
                1_700_000_000,
            ))
            .unwrap(),
        );
        std::fs::write(
            dir.path().join("key.der"),
            key.to_pkcs8_der().unwrap().as_bytes(),
        )
        .unwrap();
        std::fs::write(dir.path().join("valid.der"), &valid).unwrap();
        std::fs::write(dir.path().join("active.der"), expired.to_der().unwrap()).unwrap();
        let config_path = dir.path().join("config.toml");
        std::fs::write(
            &config_path,
            format!(
                r#"
[server]
mode = "combined"
[storage]
bundle_dir = '{0}'
[[ca]]
label = "test"
nonce_policy = "live"
responder_cert = '{0}/active.der'
[ca.signing_key]
type = "file"
path = '{0}/key.der'
[ca.key_rotation]
renew_before_days = 7
rotation_command = "cp '{0}/valid.der' '{0}/active.der'"
"#,
                dir.path().display()
            ),
        )
        .unwrap();
        let config = hoike_core::Config::from_file(&config_path).unwrap();
        assert!(load_live_signer(&config.ca[0], &config.crypto).is_err());
        prepare_signer_material(&config.ca[0], &config.crypto)
            .await
            .unwrap();
        assert_eq!(std::fs::read(dir.path().join("active.der")).unwrap(), valid);
        assert!(load_live_signer(&config.ca[0], &config.crypto).is_ok());
        let other = p256::ecdsa::SigningKey::from_bytes((&[13u8; 32]).into()).unwrap();
        std::fs::write(
            dir.path().join("key.der"),
            other.to_pkcs8_der().unwrap().as_bytes(),
        )
        .unwrap();
        assert!(
            prepare_signer_material(&config.ca[0], &config.crypto)
                .await
                .is_err()
        );
    }
}

/// C18: the material check that guards startup and every pass validates
/// live-nonce material under the configured `[crypto]` policy. It used to
/// substitute the compatibility policy, so it passed a key the serving signer
/// — loaded with the real policy — then refused.
#[cfg(test)]
mod live_policy_preflight_tests {
    use super::*;
    use p256::pkcs8::EncodePrivateKey;

    #[tokio::test]
    async fn live_material_is_checked_under_the_configured_policy() {
        let dir = tempfile::tempdir().unwrap();
        let key = hoike_sign::demo_ecdsa_p256_key();
        std::fs::write(
            dir.path().join("key.der"),
            key.to_pkcs8_der().unwrap().as_bytes(),
        )
        .unwrap();
        let config = |crypto: &str| {
            let path = dir.path().join("config.toml");
            std::fs::write(
                &path,
                format!(
                    r#"
[server]
mode = "combined"
[storage]
bundle_dir = '{0}'
{crypto}
[[ca]]
label = "test"
nonce_policy = "live"
issuer_name_der_b64 = "bmFtZQ=="
issuer_key_bytes_b64 = "{1}"
[ca.signing_key]
type = "file"
path = '{0}/key.der'
"#,
                    dir.path().display(),
                    {
                        use base64::Engine;
                        base64::engine::general_purpose::STANDARD
                            .encode(key.verifying_key().to_sec1_point(false).as_bytes())
                    }
                ),
            )
            .unwrap();
            hoike_core::Config::from_file(&path).unwrap()
        };

        let allowed = config("");
        prepare_signer_material(&allowed.ca[0], &allowed.crypto)
            .await
            .unwrap();

        let refused = config("[crypto]\nallowed_curves = [\"p384\"]\n");
        let err = prepare_signer_material(&refused.ca[0], &refused.crypto)
            .await
            .unwrap_err();
        assert!(err.contains("policy") && err.contains("p256"), "{err}");
    }
}

/// C11: `key_rotation.check_interval_hours` used to be parsed and never read,
/// so the responder certificate was looked at once per `batch_interval`.
#[cfg(test)]
mod signer_schedule_tests {
    use super::*;
    use der::{Decode, Encode};
    use p256::pkcs8::EncodePrivateKey;

    fn config(dir: &std::path::Path, ca_blocks: &str) -> hoike_core::Config {
        let path = dir.join("schedule.toml");
        std::fs::write(
            &path,
            format!(
                "[server]\nmode = \"signer\"\n[storage]\nbundle_dir = '{}'\n{ca_blocks}",
                dir.display()
            ),
        )
        .unwrap();
        hoike_core::Config::from_file(&path).unwrap()
    }

    fn ca_block(label: &str, batch: u64, urgent: bool, extra: &str) -> String {
        format!(
            "[[ca]]\nlabel = \"{label}\"\nbatch_interval = {batch}\n\
             urgent_revocation = {urgent}\n{extra}\n\
             [ca.source]\ntype = \"crl\"\npath = \"unused.crl\"\nissuer_cert = \"unused.pem\"\n"
        )
    }

    fn signed(label: &str, revoked: Option<&[u8]>) -> hoike_sign::SignedScope {
        hoike_sign::SignedScope {
            label: label.into(),
            bytes: Vec::new(),
            entry_count: 0,
            epoch: 1,
            completeness_downgrade: None,
            bundle_id: uuid::Uuid::nil(),
            carried_forward: None,
            revoked: revoked.map(|serials| serials.iter().map(|s| vec![*s]).collect()),
        }
    }

    /// The urgent detector's baseline after a scheduled pass is what the
    /// pass signed, and a failed pass leaves it where it was.
    #[test]
    fn the_urgent_baseline_follows_what_a_pass_signed() {
        let dir = tempfile::tempdir().unwrap();
        let config = config(
            dir.path(),
            &[
                ca_block("urgent", 3600, true, ""),
                ca_block("plain", 3600, false, ""),
            ]
            .concat(),
        );
        let set = |serials: &[u8]| -> std::collections::BTreeSet<Vec<u8>> {
            serials.iter().map(|s| vec![*s]).collect()
        };
        let mut known = KnownRevoked::new();
        known.insert("urgent".into(), set(&[1]));

        // A pass that signed nothing of the CA: nothing is taken as dealt
        // with.
        rebaseline_after_pass(&mut known, &config, &[]);
        assert_eq!(known["urgent"], set(&[1]));

        // A pass that signed serials 1 and 2 revoked. Serial 3, revoked at
        // the source since, is not in the baseline: the next poll finds it.
        let produced = vec![signed("urgent", Some(&[1, 2])), signed("plain", Some(&[9]))];
        rebaseline_after_pass(&mut known, &config, &produced);
        assert_eq!(known["urgent"], set(&[1, 2]));
        assert!(!known.contains_key("plain"));

        // A generation that does not say what it was signed from.
        rebaseline_after_pass(&mut known, &config, &[signed("urgent", None)]);
        assert_eq!(known["urgent"], set(&[1, 2]));
    }

    /// Run the schedule for `total` seconds; return `(time, wake)` per wake.
    fn run(schedule: &mut SignerSchedule, total: u64) -> Vec<(u64, SignerWake)> {
        let mut now = 0;
        let mut wakes = Vec::new();
        loop {
            let sleep = schedule.next_sleep();
            if now + sleep > total {
                return wakes;
            }
            now += sleep;
            wakes.push((now, schedule.advance(sleep)));
        }
    }

    #[test]
    fn an_hourly_check_runs_between_daily_passes() {
        let dir = tempfile::tempdir().unwrap();
        let config = config(
            dir.path(),
            &ca_block(
                "a",
                86400,
                false,
                "responder_cert = \"r.pem\"\n[ca.key_rotation]\ncheck_interval_hours = 1",
            ),
        );
        let mut schedule = SignerSchedule::from_config(&config);
        assert_eq!(schedule.next_sleep(), 3600);
        assert_eq!(schedule.rotation_interval(), Some(3600));

        let wakes = run(&mut schedule, 2 * 86400);
        let rotation: Vec<u64> = wakes
            .iter()
            .filter(|(_, w)| w.rotation_due == ["a"])
            .map(|(t, _)| *t)
            .collect();
        let full: Vec<u64> = wakes
            .iter()
            .filter(|(_, w)| w.full)
            .map(|(t, _)| *t)
            .collect();
        assert_eq!(full, [86400, 2 * 86400]);
        // 23 checks between each pair of passes; the pass itself is the 24th.
        assert_eq!(rotation.len(), 46);
        assert_eq!(rotation[0], 3600);
        assert_eq!(rotation[22], 23 * 3600);
        assert_eq!(rotation[23], 86400 + 3600);
        assert!(wakes.iter().all(|(_, w)| !w.urgent));
    }

    #[test]
    fn no_key_rotation_block_leaves_the_cadence_unchanged() {
        let dir = tempfile::tempdir().unwrap();
        // A responder certificate alone adds no timer; neither does a
        // key_rotation block with no certificate to check.
        let blocks = ca_block("a", 7200, false, "responder_cert = \"r.pem\"")
            + &ca_block(
                "b",
                9000,
                false,
                "[ca.key_rotation]\ncheck_interval_hours = 1",
            );
        let mut schedule = SignerSchedule::from_config(&config(dir.path(), &blocks));
        assert_eq!(schedule.rotation_interval(), None);
        let wakes = run(&mut schedule, 3 * 7200);
        assert_eq!(wakes.len(), 3);
        assert!(
            wakes
                .iter()
                .all(|(_, w)| w.full && w.rotation_due.is_empty())
        );

        // With urgent revocation on, the poll is the existing five minutes.
        let mut schedule =
            SignerSchedule::from_config(&config(dir.path(), &ca_block("a", 7200, true, "")));
        assert_eq!(schedule.next_sleep(), URGENT_POLL_SECS);
        let wakes = run(&mut schedule, 7200);
        assert_eq!(wakes.iter().filter(|(_, w)| w.urgent).count(), 23);
        assert_eq!(
            wakes.last().unwrap(),
            &(
                7200,
                SignerWake {
                    full: true,
                    rotation_due: vec![],
                    urgent: false
                }
            )
        );
    }

    /// The cadences do not round each other up: a pass that is due between
    /// two certificate checks runs when it is due.
    #[test]
    fn a_signing_pass_is_not_delayed_by_the_check_interval() {
        let dir = tempfile::tempdir().unwrap();
        let blocks = ca_block(
            "a",
            5000,
            false,
            "responder_cert = \"r.pem\"\n[ca.key_rotation]\ncheck_interval_hours = 1",
        ) + &ca_block(
            "b",
            20000,
            false,
            "responder_cert = \"r.pem\"\n[ca.key_rotation]\ncheck_interval_hours = 2",
        );
        let mut schedule = SignerSchedule::from_config(&config(dir.path(), &blocks));
        let wakes = run(&mut schedule, 10000);
        let summary: Vec<(u64, bool, Vec<String>)> = wakes
            .into_iter()
            .map(|(t, w)| (t, w.full, w.rotation_due))
            .collect();
        assert_eq!(
            summary,
            [
                (3600, false, vec!["a".to_string()]),
                (5000, true, vec![]),
                (8600, false, vec!["a".to_string()]),
                (10000, true, vec![]),
            ]
        );
    }

    #[test]
    fn check_warns_about_a_cleartext_directory_with_or_without_a_bind() {
        let with_bind = dogtag_cleartext_warning("ldap://ds.example:389", true).unwrap();
        assert!(with_bind.contains("not signed"), "{with_bind}");
        assert!(with_bind.contains("bind password"), "{with_bind}");
        // An anonymous read is altered on the wire just as easily.
        let anonymous = dogtag_cleartext_warning("ldap://ds.example:389", false).unwrap();
        assert!(anonymous.contains("not signed"), "{anonymous}");
        assert!(!anonymous.contains("bind password"), "{anonymous}");
        // An ldaps:// URL is TLS whatever `tls` says.
        assert_eq!(dogtag_cleartext_warning("ldaps://ds.example", true), None);
        assert_eq!(dogtag_cleartext_warning("LDAPS://ds.example", false), None);
    }

    #[test]
    fn check_warns_about_a_timestamp_feed_that_never_reconciles() {
        let warning = timestamp_feed_warning(Some("timestamp"), None).unwrap();
        assert!(warning.contains("reconcile_secs"), "{warning}");
        assert_eq!(timestamp_feed_warning(Some("timestamp"), Some(3600)), None);
        assert_eq!(timestamp_feed_warning(Some("changelog"), None), None);
        assert_eq!(timestamp_feed_warning(None, None), None);
    }

    #[test]
    fn check_reports_the_effective_cadence() {
        let dir = tempfile::tempdir().unwrap();
        let blocks = ca_block(
            "hourly",
            86400,
            false,
            "responder_cert = \"r.pem\"\n[ca.key_rotation]\ncheck_interval_hours = 1",
        ) + &ca_block(
            "slow",
            86400,
            false,
            "responder_cert = \"r.pem\"\n[ca.key_rotation]\ncheck_interval_hours = 48",
        ) + &ca_block("none", 86400, false, "responder_cert = \"r.pem\"");
        let config = config(dir.path(), &blocks);
        let line = |i: usize| expiry_check_cadence(&config, &config.ca[i]);
        assert!(line(0).starts_with("every 3600 s (key_rotation.check_interval_hours = 1)"));
        assert!(
            line(1).starts_with("at each signing pass, every 86400 s (check_interval_hours = 48")
        );
        assert!(line(2).contains("no key_rotation block"));
    }

    /// One loadable bundle, so the responder state under the loop starts.
    fn write_placeholder_bundle(path: &std::path::Path) {
        use ahu::{
            BundleBuilder, BundleType, CaScope, Completeness, Continuity, Integrity, Manifest,
            ResponderId, ResponderIdType, Window,
        };
        use sha2::{Digest, Sha256};
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs();
        let manifest = Manifest {
            format_version: 1,
            bundle_id: uuid::Uuid::nil(),
            producer_id: "signer-schedule-test".into(),
            created_at: now - 1,
            bundle_type: BundleType::Full,
            ca_scopes: vec![CaScope {
                hash_algorithm: vec![0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x01],
                issuer_name_hash: Sha256::digest(b"test").to_vec(),
                issuer_key_hash: Sha256::digest(b"test-key").to_vec(),
                epoch: 1,
                responder_id: ResponderId {
                    id_type: ResponderIdType::ByKey,
                    value: vec![0xCC; 20],
                },
                responder_chain: None,
                signature_algorithm: vec![0x02],
                completeness: Completeness::Partial,
            }],
            window: Window {
                produced_at: now - 1,
                this_update_min: now - 1,
                next_update_min: now + 86400,
                next_update_max: now + 93600,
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
        };
        let bytes = BundleBuilder::new(manifest)
            .build(|m| Ok(Sha256::digest(m).to_vec()))
            .unwrap();
        std::fs::write(path, bytes).unwrap();
    }

    /// The exit criterion, on the real loop with the clock paused: with
    /// `check_interval_hours = 1` and a daily `batch_interval`, a certificate
    /// inside its renewal window is renewed within the hour, and no
    /// generation is produced to do it.
    #[tokio::test(start_paused = true)]
    async fn a_certificate_in_its_renewal_window_is_rotated_within_the_hour() {
        let dir = tempfile::tempdir().unwrap();
        let d = dir.path();
        let key = hoike_sign::demo_ecdsa_p256_key();
        std::fs::write(d.join("key.der"), key.to_pkcs8_der().unwrap().as_bytes()).unwrap();

        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs();
        let reissue = |not_after: u64| {
            let mut cert =
                x509_cert::Certificate::from_der(&hoike_sign::generate_seal_cert(&key).unwrap())
                    .unwrap();
            cert.tbs_certificate.validity.not_after = x509_cert::time::Time::GeneralTime(
                der::asn1::GeneralizedTime::from_unix_duration(std::time::Duration::from_secs(
                    not_after,
                ))
                .unwrap(),
            );
            cert.to_der().unwrap()
        };
        // Three days left: inside the 7-day renewal window, still valid.
        let expiring = reissue(now + 3 * 86400);
        let renewed = reissue(now + 300 * 86400);
        std::fs::write(d.join("active.der"), &expiring).unwrap();
        std::fs::write(d.join("renewed.der"), &renewed).unwrap();

        std::fs::create_dir_all(d.join("bundles")).unwrap();
        write_placeholder_bundle(&d.join("bundles/test.ahu"));
        let config_path = d.join("hoike.toml");
        std::fs::write(
            &config_path,
            format!(
                r#"
[server]
mode = "combined"
[storage]
bundle_dir = '{0}/bundles'
state_db = '{0}/state'
allow_unauthenticated_bundles = true
[[ca]]
label = "test"
batch_interval = 86400
urgent_revocation = false
responder_cert = '{0}/active.der'
[ca.signing_key]
type = "file"
path = '{0}/key.der'
[ca.source]
type = "crl"
path = '{0}/unused.crl'
issuer_cert = '{0}/unused.pem'
[ca.key_rotation]
renew_before_days = 7
check_interval_hours = 1
rotation_command = "echo run >> '{0}/runs' && cp '{0}/renewed.der' '{0}/active.der'"
"#,
                d.display()
            ),
        )
        .unwrap();
        let config = hoike_core::Config::from_file(&config_path).unwrap();
        hoike_core::StateStore::initialize(&config.storage.state_db.join("state.json")).unwrap();
        let guard =
            Arc::new(hoike_core::StateDirectoryLock::acquire(&config.storage.state_db).unwrap());
        let responder = hoike_core::ResponderState::load(config.clone(), guard).unwrap();
        let state = hoike_server::AppState::new(responder, config.clone())
            .unwrap()
            .with_signer_context(hoike_server::SignerContext::new(
                hoike_sign::PersistentSources::new(),
            ));
        let ctx = state.signer.clone().unwrap();
        let bundle_before = std::fs::read(d.join("bundles/test.ahu")).unwrap();

        let handle = tokio::spawn(run_signer_loop(
            state,
            config,
            ctx,
            None,
            Arc::new(tokio::sync::Notify::new()),
        ));

        // The command runs on a blocking thread in real time while the test
        // clock is paused, so wait for its effect rather than for a duration.
        let runs = || {
            std::fs::read_to_string(d.join("runs"))
                .map(|s| s.lines().count())
                .unwrap_or(0)
        };
        let wait_for = |what: &'static str, done: &dyn Fn() -> bool| {
            for _ in 0..500 {
                if done() {
                    return;
                }
                std::thread::sleep(std::time::Duration::from_millis(10));
            }
            panic!("timed out waiting for {what}");
        };

        // Nothing happens before the first hour is up.
        tokio::time::sleep(std::time::Duration::from_secs(3599)).await;
        std::thread::sleep(std::time::Duration::from_millis(100));
        assert_eq!(runs(), 0, "the check must not run before its interval");
        assert_eq!(std::fs::read(d.join("active.der")).unwrap(), expiring);

        // At one hour the certificate is noticed and rotated.
        tokio::time::sleep(std::time::Duration::from_secs(2)).await;
        wait_for("the rotation command", &|| {
            runs() == 1 && std::fs::read(d.join("active.der")).unwrap() == renewed
        });

        // The renewed certificate is outside the window: later checks run
        // (hourly) but do not rotate again.
        tokio::time::sleep(std::time::Duration::from_secs(5 * 3600)).await;
        std::thread::sleep(std::time::Duration::from_millis(100));
        assert_eq!(runs(), 1, "a certificate outside its window is left alone");

        // No signing pass was due in those six hours, and none ran.
        assert_eq!(
            std::fs::read(d.join("bundles/test.ahu")).unwrap(),
            bundle_before,
            "the rotation check must not produce a generation"
        );
        handle.abort();
    }
}

#[cfg(test)]
mod query_input_tests {
    use super::*;

    /// The demo fixtures are a real CA and real leaves, so they exercise the
    /// same DER paths an operator's certificates take.
    fn fixture(name: &str) -> Vec<u8> {
        let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../demo/fixtures")
            .join(name);
        std::fs::read(&path).unwrap_or_else(|e| panic!("reading {}: {e}", path.display()))
    }

    #[test]
    fn certificate_files_supply_serial_and_both_issuer_hashes() {
        let leaf = fixture("cert-0A.pem");
        let ca = fixture("ca-cert.pem");

        let from_files =
            resolve_certid_inputs(None, Some(&leaf), Some(&ca), None, None).expect("cert + issuer");
        assert_eq!(
            hex::encode_upper(&from_files.serial),
            "0A",
            "the serial comes from the certificate"
        );

        // The same CertID must come out of the pre-extracted form, or the new
        // inputs would silently address a different scope than the old ones.
        use base64::Engine as _;
        let b64 = base64::engine::general_purpose::STANDARD;
        let from_b64 = resolve_certid_inputs(
            Some("0A"),
            None,
            None,
            Some(&b64.encode(&from_files.issuer_name_der)),
            Some(&b64.encode(&from_files.issuer_key_bytes)),
        )
        .expect("pre-extracted form still works");
        assert_eq!(from_b64.serial, from_files.serial);
        assert_eq!(from_b64.issuer_name_der, from_files.issuer_name_der);
        assert_eq!(from_b64.issuer_key_bytes, from_files.issuer_key_bytes);
    }

    #[test]
    fn an_issuer_that_did_not_issue_the_certificate_is_refused() {
        // A self-signed certificate used as the issuer of a demo leaf: the
        // names do not match, so the query would come back `unauthorized` with
        // no explanation. Say so before sending it.
        let leaf = fixture("cert-01.pem");
        // `generate_seal_cert` returns DER already; `--issuer` accepts DER.
        let unrelated = hoike_sign::generate_seal_cert(&hoike_sign::demo_ecdsa_p256_key()).unwrap();
        let err = resolve_certid_inputs(None, Some(&leaf), Some(&unrelated), None, None)
            .expect_err("mismatched issuer must not be sent");
        assert!(err.contains("did not issue"), "{err}");
    }

    #[test]
    fn a_serial_that_contradicts_the_certificate_is_refused() {
        let leaf = fixture("cert-0A.pem");
        let ca = fixture("ca-cert.pem");
        let err = resolve_certid_inputs(Some("01"), Some(&leaf), Some(&ca), None, None)
            .expect_err("contradictory serial");
        assert!(err.contains("does not match"), "{err}");
    }

    #[test]
    fn missing_inputs_name_what_is_missing() {
        let ca = fixture("ca-cert.pem");
        let leaf = fixture("cert-01.pem");
        let no_serial = resolve_certid_inputs(None, None, Some(&ca), None, None).unwrap_err();
        assert!(
            no_serial.contains("--cert FILE or --serial HEX"),
            "{no_serial}"
        );
        let no_issuer = resolve_certid_inputs(None, Some(&leaf), None, None, None).unwrap_err();
        assert!(no_issuer.contains("--issuer FILE"), "{no_issuer}");
    }
}
