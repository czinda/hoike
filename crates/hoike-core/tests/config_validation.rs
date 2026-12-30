use hoike_core::Config;

#[test]
fn combined_mode_without_source_is_error() {
    let dir = tempfile::tempdir().unwrap();
    let config_path = dir.path().join("hoike.toml");

    std::fs::write(
        &config_path,
        r#"
[server]
mode = "combined"
listen = "127.0.0.1:0"

[storage]
bundle_dir = "/tmp/hoike-test"

[[ca]]
label = "test-ca"
"#,
    )
    .unwrap();

    let config = Config::from_file(&config_path).unwrap();
    let result = config.validate_for_mode();
    assert!(result.is_err());
    let msg = result.unwrap_err().to_string();
    assert!(msg.contains("no source configured"), "got: {msg}");
}

#[test]
fn edge_mode_without_source_is_ok() {
    let dir = tempfile::tempdir().unwrap();
    let bundle_dir = dir.path().join("bundles");
    std::fs::create_dir_all(&bundle_dir).unwrap();

    let config_path = dir.path().join("hoike.toml");
    std::fs::write(
        &config_path,
        format!(
            r#"
[server]
mode = "edge"

[storage]
bundle_dir = "{}"

[[ca]]
label = "test-ca"
"#,
            bundle_dir.display()
        ),
    )
    .unwrap();

    let config = Config::from_file(&config_path).unwrap();
    assert!(config.validate_for_mode().is_ok());
}

#[test]
fn combined_mode_with_source_is_ok() {
    let dir = tempfile::tempdir().unwrap();
    let config_path = dir.path().join("hoike.toml");
    let crl_path = dir.path().join("test.crl");
    std::fs::write(&crl_path, b"placeholder").unwrap();

    std::fs::write(
        &config_path,
        format!(
            r#"
[server]
mode = "combined"

[storage]
bundle_dir = "{dir}"

[[ca]]
label = "test-ca"
batch_interval = 60

[ca.source]
type = "crl"
path = "{crl}"

[ca.signing_key]
type = "demo"
"#,
            dir = dir.path().display(),
            crl = crl_path.display(),
        ),
    )
    .unwrap();

    let config = Config::from_file(&config_path).unwrap();
    assert!(config.validate_for_mode().is_ok());
    assert!(config.is_combined());
    assert!(config.needs_signing());
    assert_eq!(config.ca[0].batch_interval, 60);
}

#[test]
fn combined_mode_without_signing_key_is_error() {
    let dir = tempfile::tempdir().unwrap();
    let config_path = dir.path().join("hoike.toml");
    let crl_path = dir.path().join("test.crl");
    std::fs::write(&crl_path, b"placeholder").unwrap();

    std::fs::write(
        &config_path,
        format!(
            r#"
[server]
mode = "combined"

[storage]
bundle_dir = "{dir}"

[[ca]]
label = "test-ca"

[ca.source]
type = "crl"
path = "{crl}"
"#,
            dir = dir.path().display(),
            crl = crl_path.display(),
        ),
    )
    .unwrap();

    let config = Config::from_file(&config_path).unwrap();
    let result = config.validate_for_mode();
    assert!(result.is_err());
    let msg = result.unwrap_err().to_string();
    assert!(msg.contains("signing_key"), "got: {msg}");
}

#[test]
fn pkcs11_config_without_pin_allows_interactive_prompt() {
    let dir = tempfile::tempdir().unwrap();
    let config_path = dir.path().join("hoike.toml");
    let crl_path = dir.path().join("test.crl");
    std::fs::write(&crl_path, b"placeholder").unwrap();

    std::fs::write(
        &config_path,
        format!(
            r#"
[server]
mode = "combined"

[storage]
bundle_dir = "{dir}"

[[ca]]
label = "test-ca"

seal_key = "{seal_key}"
seal_cert = "{seal_cert}"

[ca.source]
type = "crl"
path = "{crl}"

[ca.signing_key]
type = "pkcs11"
module = "/usr/lib/libCryptoki2_64.so"
token_label = "my-partition"
key_label = "hoike-responder"
"#,
            dir = dir.path().display(),
            crl = crl_path.display(),
            seal_key = dir.path().join("seal-key.p8").display(),
            seal_cert = dir.path().join("seal-signer.pem").display(),
        ),
    )
    .unwrap();

    let config = Config::from_file(&config_path).unwrap();
    let result = config.validate_for_mode();
    assert!(
        result.is_ok(),
        "PKCS#11 without pin/pin_env should pass validation (interactive prompt at runtime)"
    );
}

#[test]
fn file_signing_key_config_parses() {
    let dir = tempfile::tempdir().unwrap();
    let config_path = dir.path().join("hoike.toml");
    let crl_path = dir.path().join("test.crl");
    let key_path = dir.path().join("responder.pem");
    let seal_key_path = dir.path().join("seal-key.p8");
    let seal_cert_path = dir.path().join("seal-signer.pem");
    std::fs::write(&crl_path, b"placeholder").unwrap();
    std::fs::write(&key_path, b"placeholder").unwrap();
    std::fs::write(&seal_key_path, b"placeholder").unwrap();
    std::fs::write(&seal_cert_path, b"placeholder").unwrap();

    std::fs::write(
        &config_path,
        format!(
            r#"
[server]
mode = "combined"

[storage]
bundle_dir = "{dir}"

[[ca]]
label = "test-ca"

seal_key = "{seal_key}"
seal_cert = "{seal_cert}"

[ca.source]
type = "crl"
path = "{crl}"

[ca.signing_key]
type = "file"
path = "{key}"
"#,
            dir = dir.path().display(),
            crl = crl_path.display(),
            key = key_path.display(),
            seal_key = seal_key_path.display(),
            seal_cert = seal_cert_path.display(),
        ),
    )
    .unwrap();

    let config = Config::from_file(&config_path).unwrap();
    assert!(config.validate_for_mode().is_ok());
    assert!(matches!(
        config.ca[0].signing_key,
        Some(hoike_core::config::SigningKeyConfig::File { .. })
    ));
}

#[test]
fn gossip_config_parsing() {
    let dir = tempfile::tempdir().unwrap();
    let bundle_dir = dir.path().join("bundles");
    std::fs::create_dir_all(&bundle_dir).unwrap();
    let config_path = dir.path().join("hoike.toml");

    std::fs::write(
        &config_path,
        format!(
            r#"
[server]
mode = "edge"

[storage]
bundle_dir = "{}"

[gossip]
enabled = true
bind = "0.0.0.0:7947"
seeds = ["edge-a.pki.example:7946", "edge-b.pki.example:7946"]
node_name = "test-edge-01"
auth_mode = "permissive"

[[ca]]
label = "test-ca"
"#,
            bundle_dir.display()
        ),
    )
    .unwrap();

    let config = Config::from_file(&config_path).unwrap();
    let gossip = config
        .gossip
        .as_ref()
        .expect("gossip section should be present");
    assert!(gossip.enabled);
    assert_eq!(gossip.bind, "0.0.0.0:7947");
    assert_eq!(gossip.seeds.len(), 2);
    assert_eq!(gossip.node_name, "test-edge-01");
    assert_eq!(gossip.auth_mode, "permissive");
    config.validate_for_mode().unwrap();
}

/// F09: `gossip.auth_mode` is an explicit policy string. It defaults to
/// "required" and unknown values are configuration errors; "permissive" is
/// the only documented rollout mode.
#[test]
fn gossip_auth_mode_defaults_to_required_and_rejects_unknown_values() {
    let config = parse_config(
        "[server]\nmode = 'edge'\n[storage]\nbundle_dir = 'b'\n[gossip]\nenabled = true\n[[ca]]\nlabel = 't'\n",
    );
    let gossip = config.gossip.as_ref().expect("gossip section present");
    assert_eq!(gossip.auth_mode, "required");
    config.validate_for_mode().unwrap();

    let config = parse_config(
        "[server]\nmode = 'edge'\n[storage]\nbundle_dir = 'b'\n[gossip]\nauth_mode = 'permissive'\n[[ca]]\nlabel = 't'\n",
    );
    config.validate_for_mode().unwrap();

    let config = parse_config(
        "[server]\nmode = 'edge'\n[storage]\nbundle_dir = 'b'\n[gossip]\nauth_mode = 'strict'\n[[ca]]\nlabel = 't'\n",
    );
    let err = config.validate_for_mode().unwrap_err();
    assert!(
        err.to_string().contains("auth_mode"),
        "error must identify auth_mode: {err}"
    );
}

/// F09 (retained): nonempty legacy `gossip.peer_keys` fails configuration
/// with migration instructions — an unbound key list cannot authorize node
/// identities.
#[test]
fn gossip_legacy_peer_keys_rejected() {
    let config = parse_config(
        "[server]\nmode = 'edge'\n[storage]\nbundle_dir = 'b'\n[gossip]\nenabled = true\n\
         peer_keys = ['a.pub', 'b.pub']\n[[ca]]\nlabel = 't'\n",
    );
    let err = config.validate_for_mode().unwrap_err();
    assert!(
        err.to_string().contains("peer_identities"),
        "error must point at the migration target: {err}"
    );
}

#[test]
fn gossip_absent_is_none() {
    let dir = tempfile::tempdir().unwrap();
    let bundle_dir = dir.path().join("bundles");
    std::fs::create_dir_all(&bundle_dir).unwrap();
    let config_path = dir.path().join("hoike.toml");

    std::fs::write(
        &config_path,
        format!(
            r#"
[server]
mode = "edge"

[storage]
bundle_dir = "{}"

[[ca]]
label = "test-ca"
"#,
            bundle_dir.display()
        ),
    )
    .unwrap();

    let config = Config::from_file(&config_path).unwrap();
    assert!(config.gossip.is_none());
}

fn parse_config(text: &str) -> Config {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("config.toml");
    std::fs::write(&path, text).unwrap();
    Config::from_file(&path).unwrap()
}

/// F07: signer/combined CAs with a persistent signing key must configure a
/// complete `seal_key` + `seal_cert` pair. Demo signing may omit both, but a
/// half-configured pair is always an error.
#[test]
fn seal_pair_must_be_complete_for_production_and_optional_only_in_demo() {
    let seal_key = "/etc/hoike/seal-key.p8";
    let seal_cert = "/etc/hoike/seal-signer.pem";
    let ca = |signing: &str, seal: &str| {
        format!(
            r#"
[server]
mode = "signer"

[storage]
bundle_dir = "/tmp/bundles"

[[ca]]
label = "test-ca"
{seal}

[ca.source]
type = "crl"
path = "/tmp/test.crl"

[ca.signing_key]
{signing}
"#
        )
    };

    // Persistent file signing key: neither or exactly one seal input fails.
    for (name, seal) in [
        ("neither", ""),
        ("seal key only", &format!("seal_key = \"{seal_key}\"\n")),
        ("seal cert only", &format!("seal_cert = \"{seal_cert}\"\n")),
    ] {
        let config = parse_config(&ca("type = \"file\"\npath = \"/tmp/ocsp.p8\"", seal));
        let result = config.validate_for_mode();
        assert!(result.is_err(), "{name}: must be an error");
        let msg = result.unwrap_err().to_string();
        assert!(
            msg.contains("seal"),
            "{name}: error must name the seal material: {msg}"
        );
    }

    // A complete pair validates for a persistent signing key.
    let config = parse_config(&ca(
        "type = \"file\"\npath = \"/tmp/ocsp.p8\"",
        &format!("seal_key = \"{seal_key}\"\nseal_cert = \"{seal_cert}\"\n"),
    ));
    assert!(config.validate_for_mode().is_ok());

    // Demo signing without seal inputs still validates (distinct ephemeral
    // seal material is generated at signing time).
    let config = parse_config(&ca("type = \"demo\"", ""));
    assert!(config.validate_for_mode().is_ok());

    // Demo signing with a complete explicit pair validates too.
    let config = parse_config(&ca(
        "type = \"demo\"",
        &format!("seal_key = \"{seal_key}\"\nseal_cert = \"{seal_cert}\"\n"),
    ));
    assert!(config.validate_for_mode().is_ok());

    // A half-configured pair is an error even in demo mode.
    for (name, seal) in [
        (
            "demo seal key only",
            &format!("seal_key = \"{seal_key}\"\n"),
        ),
        (
            "demo seal cert only",
            &format!("seal_cert = \"{seal_cert}\"\n"),
        ),
    ] {
        let config = parse_config(&ca("type = \"demo\"", seal));
        let result = config.validate_for_mode();
        assert!(result.is_err(), "{name}: must be an error");
        let msg = result.unwrap_err().to_string();
        assert!(
            msg.contains("seal"),
            "{name}: error must name the seal material: {msg}"
        );
    }

    // Edge mode does not sign, so seal material is not required.
    let config = parse_config(
        r#"
[server]
mode = "edge"

[storage]
bundle_dir = "/tmp/bundles"

[[ca]]
label = "test-ca"
"#,
    );
    assert!(config.validate_for_mode().is_ok());
}

/// `seal_alg` names the seal algorithm of a configured seal key: every
/// algorithm the bundle reader verifies is accepted, anything else — an OCSP
/// signing algorithm the reader cannot verify a seal with, a typo — is a
/// refused config, and so is the setting without a key to apply it to.
#[test]
fn seal_alg_accepts_the_seal_algorithms_and_needs_a_seal_key() {
    let ca = |signing: &str, seal: &str| {
        format!(
            r#"
[server]
mode = "signer"

[storage]
bundle_dir = "/tmp/bundles"

[[ca]]
label = "test-ca"
{seal}

[ca.source]
type = "crl"
path = "/tmp/test.crl"

[ca.signing_key]
{signing}
"#
        )
    };
    let file_key = "type = \"file\"\npath = \"/tmp/ocsp.p8\"";
    let pair = "seal_key = \"/etc/hoike/seal-key.p8\"\nseal_cert = \"/etc/hoike/seal.pem\"\n";

    // Absent: the key file decides (P-256 and ML-DSA have one algorithm each,
    // RSA takes the default).
    let config = parse_config(&ca(file_key, pair));
    assert_eq!(config.ca[0].seal_alg, None);
    config.validate_for_mode().unwrap();

    for seal_alg in hoike_core::config::SEAL_ALGORITHMS {
        let config = parse_config(&ca(file_key, &format!("{pair}seal_alg = \"{seal_alg}\"\n")));
        assert_eq!(config.ca[0].seal_alg.as_deref(), Some(*seal_alg));
        config
            .validate_for_mode()
            .unwrap_or_else(|e| panic!("{seal_alg}: {e}"));
    }
    assert_eq!(
        hoike_core::config::SEAL_ALGORITHMS.len(),
        10,
        "P-256, six RSA forms and three ML-DSA parameter sets"
    );

    // Valid OCSP signing algorithms that are not seal algorithms, and typos.
    for seal_alg in [
        "ecdsa-p384",
        "ecdsa-p521",
        "rsa-pss",
        "ml-dsa",
        "ed25519",
        "",
    ] {
        let config = parse_config(&ca(file_key, &format!("{pair}seal_alg = \"{seal_alg}\"\n")));
        let msg = config.validate_for_mode().unwrap_err().to_string();
        assert!(
            msg.contains("invalid seal_alg") && msg.contains("rsa-pss-sha256"),
            "'{seal_alg}': the error must list the accepted names: {msg}"
        );
    }

    // No seal key to apply it to: the demo seal is generated, not selected.
    let config = parse_config(&ca("type = \"demo\"", "seal_alg = \"ml-dsa-65\"\n"));
    let msg = config.validate_for_mode().unwrap_err().to_string();
    assert!(
        msg.contains("seal_alg") && msg.contains("seal_key"),
        "{msg}"
    );
}

/// A build without the `metrics` feature compiles the recorder to no-ops, so
/// `metrics_listen` would bind a port answering every scrape with 503. That
/// must be a refused config, not a silently dead listener.
#[test]
fn metrics_listen_requires_the_metrics_feature() {
    let config = parse_config(
        r#"
[server]
mode = "edge"
metrics_listen = "127.0.0.1:2561"

[storage]
bundle_dir = "/tmp/bundles"

[[ca]]
label = "test-ca"
"#,
    );
    let err = config
        .validate_transport(true, false)
        .unwrap_err()
        .to_string();
    assert!(
        err.contains("without the metrics feature"),
        "unexpected error: {err}"
    );
    // The same config is fine on a binary that has the feature.
    assert!(config.validate_transport(true, true).is_ok());

    // And a config that never asks for a metrics listener is unaffected by
    // the feature being absent.
    let no_metrics = parse_config(
        r#"
[server]
mode = "edge"

[storage]
bundle_dir = "/tmp/bundles"

[[ca]]
label = "test-ca"
"#,
    );
    assert!(no_metrics.validate_transport(true, false).is_ok());
}

#[test]
fn configured_tls_never_degrades_to_plaintext() {
    let config = parse_config(
        r#"
[server]
admin_listen = "127.0.0.1:8443"
[server.admin_tls]
cert = "cert.pem"
key = "key.pem"
[storage]
bundle_dir = "/tmp/bundles"
"#,
    );
    assert!(
        config
            .validate_transport(false, true)
            .unwrap_err()
            .to_string()
            .contains("without the tls feature")
    );
    assert!(config.validate_transport(true, true).is_ok());
    let mut no_listener = config.clone();
    no_listener.server.admin_listen = None;
    assert!(
        no_listener
            .validate_transport(true, true)
            .unwrap_err()
            .to_string()
            .contains("admin_listen")
    );
}

#[test]
fn plaintext_forwarding_requires_explicit_opt_in() {
    let mut config = parse_config(
        r#"
[server]
[storage]
bundle_dir = "/tmp/bundles"
[[ca]]
label = "test"
forward_to = "http://127.0.0.1/ocsp"
"#,
    );
    assert!(config.validate_for_mode().is_err());
    config.ca[0].forward_insecure = true;
    assert!(config.validate_for_mode().is_ok());
    config.ca[0].forward_to = Some("file:///etc/passwd".into());
    assert!(config.validate_for_mode().is_err());
}

#[test]
fn generic_source_defaults_to_partial_completeness() {
    let config = parse_config(
        r#"
[server]
[storage]
bundle_dir = "/tmp/bundles"
[[ca]]
label = "test"
"#,
    );
    assert_eq!(config.ca[0].completeness, "partial");
}

#[test]
fn unauthenticated_bundle_admission_requires_explicit_opt_in() {
    let config = parse_config("[server]\n[storage]\nbundle_dir='bundles'\n");
    assert!(!config.storage.allow_unauthenticated_bundles);
    let demo = parse_config(
        "[server]\n[storage]\nbundle_dir='bundles'\nallow_unauthenticated_bundles=true\n",
    );
    assert!(demo.storage.allow_unauthenticated_bundles);
}

#[test]
fn max_chain_is_no_longer_a_configurable_field() {
    // `storage.max_chain` advertised an unimplemented delta-chain limit.
    // Configurations that still set it must fail parsing (unknown-field
    // rejection) instead of silently accepting an ignored security bound.
    let dir = tempfile::tempdir().unwrap();
    let config_path = dir.path().join("hoike.toml");
    std::fs::write(
        &config_path,
        "[server]\n[storage]\nbundle_dir='/tmp/bundles'\nmax_chain = 1\n",
    )
    .unwrap();
    let err = Config::from_file(&config_path).unwrap_err().to_string();
    assert!(err.contains("unknown field"), "{err}");
    assert!(err.contains("max_chain"), "{err}");
}

/// A combined-mode dogtag-sync CA with `source_extra` appended to its source
/// block, so each feed/backend test only states the options it exercises.
fn dogtag_sync_config(source_extra: &str, completeness: &str) -> Config {
    parse_config(&format!(
        r#"
[server]
mode = "combined"

[storage]
bundle_dir = "/tmp/bundles"

[[ca]]
label = "test-ca"
completeness = "{completeness}"

[ca.source]
type = "dogtag-sync"
ldap_url = "ldap://ds.example:3389"
base_dn = "ou=certificateRepository,ou=ca,o=test"
{source_extra}

[ca.signing_key]
type = "demo"
"#
    ))
}

#[test]
fn dogtag_feed_rejects_unknown_values() {
    let config = dogtag_sync_config(r#"feed = "changel0g""#, "partial");
    let msg = config.validate_for_mode().unwrap_err().to_string();
    assert!(msg.contains("feed"), "error must name feed: {msg}");
    for valid in ["changelog", "timestamp", "syncrepl", "fullpoll"] {
        assert!(
            msg.contains(valid),
            "error must name valid feed '{valid}': {msg}"
        );
    }
}

#[test]
fn dogtag_mirror_backend_rejects_unknown_values() {
    let config = dogtag_sync_config(r#"mirror_backend = "oracle""#, "partial");
    let msg = config.validate_for_mode().unwrap_err().to_string();
    assert!(
        msg.contains("mirror_backend"),
        "error must name mirror_backend: {msg}"
    );
    for valid in ["sqlite", "postgres", "mariadb"] {
        assert!(
            msg.contains(valid),
            "error must name valid backend '{valid}': {msg}"
        );
    }
}

#[test]
fn timestamp_feed_requires_reconcile_secs_for_authoritative_complete() {
    let config = dogtag_sync_config(r#"feed = "timestamp""#, "authoritative-complete");
    let msg = config.validate_for_mode().unwrap_err().to_string();
    assert!(
        msg.contains("reconcile_secs"),
        "error must name reconcile_secs: {msg}"
    );
    assert!(
        msg.contains("partial"),
        "error must offer the partial fallback: {msg}"
    );

    // A reconciliation interval, or a partial completeness claim, is accepted.
    let config = dogtag_sync_config(
        "feed = \"timestamp\"\nreconcile_secs = 86400",
        "authoritative-complete",
    );
    config.validate_for_mode().unwrap();
    let config = dogtag_sync_config(r#"feed = "timestamp""#, "partial");
    config.validate_for_mode().unwrap();
}

#[test]
fn non_sqlite_backend_requires_dsn_env() {
    let config = dogtag_sync_config(r#"mirror_backend = "postgres""#, "partial");
    let msg = config.validate_for_mode().unwrap_err().to_string();
    assert!(
        msg.contains("mirror_dsn_env"),
        "error must name mirror_dsn_env: {msg}"
    );

    // A set, non-empty name completes the pair.
    let config = dogtag_sync_config(
        "mirror_backend = \"postgres\"\nmirror_dsn_env = \"HOIKE_MIRROR_DSN\"",
        "partial",
    );
    config.validate_for_mode().unwrap();
}

/// `mirror_tls_*` names the trust material for a PostgreSQL or MariaDB
/// mirror connection; settings that could never take effect are rejected.
#[test]
fn mirror_tls_settings_are_validated() {
    let pg = "mirror_backend = \"postgres\"\nmirror_dsn_env = \"HOIKE_MIRROR_DSN\"\n";

    // A pinned CA, with or without a client identity.
    dogtag_sync_config(
        &format!("{pg}mirror_tls_ca = \"/etc/hoike/db-ca.pem\""),
        "partial",
    )
    .validate_for_mode()
    .unwrap();
    dogtag_sync_config(
        &format!(
            "{pg}mirror_tls_ca = \"/etc/hoike/db-ca.pem\"\n\
             mirror_tls_cert = \"/etc/hoike/db-client.pem\"\n\
             mirror_tls_key = \"/etc/hoike/db-client.key\""
        ),
        "partial",
    )
    .validate_for_mode()
    .unwrap();

    // The SQLite mirror is a local file: there is no channel to secure.
    for backend in ["", "mirror_backend = \"sqlite\"\n"] {
        let msg = dogtag_sync_config(
            &format!("{backend}mirror_tls_ca = \"/etc/hoike/db-ca.pem\""),
            "partial",
        )
        .validate_for_mode()
        .unwrap_err()
        .to_string();
        assert!(msg.contains("mirror_tls_"), "{msg}");
        assert!(msg.contains("postgres and mariadb"), "{msg}");
    }

    // Half a client identity.
    for half in ["mirror_tls_cert", "mirror_tls_key"] {
        let msg = dogtag_sync_config(
            &format!("{pg}mirror_tls_ca = \"/ca.pem\"\n{half} = \"/client.pem\""),
            "partial",
        )
        .validate_for_mode()
        .unwrap_err()
        .to_string();
        assert!(msg.contains("must be set together"), "{msg}");
    }

    // A client certificate without a CA to authenticate the server.
    let msg = dogtag_sync_config(
        &format!("{pg}mirror_tls_cert = \"/client.pem\"\nmirror_tls_key = \"/client.key\""),
        "partial",
    )
    .validate_for_mode()
    .unwrap_err()
    .to_string();
    assert!(msg.contains("needs mirror_tls_ca"), "{msg}");
}

#[test]
fn empty_dsn_env_is_rejected_at_validation() {
    // `mirror_dsn_env = ""` is the same missing choice as omitting it:
    // without this check it passes validation and fails at startup with
    // a confusing environment-variable error.
    let config = dogtag_sync_config(
        "mirror_backend = \"postgres\"\nmirror_dsn_env = \"\"",
        "partial",
    );
    let msg = config.validate_for_mode().unwrap_err().to_string();
    assert!(
        msg.contains("mirror_dsn_env"),
        "error must name mirror_dsn_env: {msg}"
    );
}

#[test]
fn feed_and_backend_defaults_accepted() {
    let config = dogtag_sync_config("", "partial");
    config.validate_for_mode().unwrap();

    // Defaults ("changelog", "sqlite") are resolved by the consumers, not
    // baked into the core config type.
    match config.ca[0].source.as_ref().expect("source configured") {
        hoike_core::config::SourceConfig::DogtagSync {
            feed,
            reconcile_secs,
            mirror_backend,
            mirror_dsn_env,
            ..
        } => {
            assert!(feed.is_none());
            assert!(reconcile_secs.is_none());
            assert!(mirror_backend.is_none());
            assert!(mirror_dsn_env.is_none());
        }
        other => panic!("expected dogtag-sync source, got {other:?}"),
    }
}

fn crypto_agility_config(crypto: &str, ca_extra: &str, signing: &str) -> Config {
    parse_config(&format!(
        r#"
[server]
mode = "signer"

[storage]
bundle_dir = "/tmp/bundles"
{crypto}
[[ca]]
label = "test-ca"
seal_key = "/etc/hoike/seal-key.p8"
seal_cert = "/etc/hoike/seal-signer.pem"
{ca_extra}

[ca.source]
type = "crl"
path = "/tmp/test.crl"
issuer_cert = "/tmp/issuer.pem"

[ca.signing_key]
{signing}
"#
    ))
}

const FILE_KEY: &str = "type = \"file\"\npath = \"/etc/hoike/ocsp.p8\"";

/// Every registered `sig_alg` validates with a file key; unknown names do not.
#[test]
fn sig_alg_accepts_every_registered_algorithm() {
    for alg in hoike_core::config::SIGNATURE_ALGORITHMS {
        crypto_agility_config("", &format!("sig_alg = \"{alg}\""), FILE_KEY)
            .validate_for_mode()
            .unwrap_or_else(|e| panic!("{alg}: {e}"));
    }
    for alg in ["rsa", "ecdsa-p224", "ed25519", "rsa-pss-sha1", "ECDSA-P384"] {
        let err = crypto_agility_config("", &format!("sig_alg = \"{alg}\""), FILE_KEY)
            .validate_for_mode()
            .unwrap_err()
            .to_string();
        assert!(err.contains("invalid sig_alg"), "{alg}: {err}");
    }
}

/// The new classical algorithms sign pre-computed responses with a file key
/// or a PKCS#11 key, and sign live nonce responses with the same keys. Demo
/// keys are refused rather than substituted.
#[test]
fn new_algorithms_accept_file_and_pkcs11_keys_only() {
    let pkcs11 = "type = \"pkcs11\"\nmodule = \"/usr/lib/softhsm/libsofthsm2.so\"\nkey_label = \"k\"\nsession_pool_size = 2";
    for alg in [
        "ecdsa-p384",
        "ecdsa-p521",
        "rsa-pss-sha384",
        "rsa-pkcs1-sha256",
    ] {
        crypto_agility_config("", &format!("sig_alg = \"{alg}\""), pkcs11)
            .validate_for_mode()
            .unwrap_or_else(|e| panic!("{alg} with a PKCS#11 key: {e}"));
        let err = crypto_agility_config("", &format!("sig_alg = \"{alg}\""), "type = \"demo\"")
            .validate_for_mode()
            .unwrap_err()
            .to_string();
        assert!(
            err.contains("requires a file-based or PKCS#11 signing key"),
            "{alg}: {err}"
        );
        // Live nonce signing follows the same matrix.
        for signing in [FILE_KEY, pkcs11] {
            crypto_agility_config(
                "",
                &format!("sig_alg = \"{alg}\"\nnonce_policy = \"live\""),
                signing,
            )
            .validate_for_mode()
            .unwrap_or_else(|e| panic!("{alg} live: {e}"));
        }
    }
    crypto_agility_config(
        "",
        "sig_alg = \"ml-dsa-65\"\nnonce_policy = \"live\"",
        pkcs11,
    )
    .validate_for_mode()
    .unwrap();
    let err = crypto_agility_config(
        "",
        "sig_alg = \"ml-dsa-65\"\nnonce_policy = \"live\"",
        "type = \"demo\"",
    )
    .validate_for_mode()
    .unwrap_err()
    .to_string();
    assert!(err.contains("demo live key is ecdsa-p256 only"), "{err}");
    let err = crypto_agility_config(
        "",
        "",
        "type = \"pkcs11\"\nmodule = \"/m.so\"\nkey_label = \"k\"\nsession_pool_size = 0",
    )
    .validate_for_mode()
    .unwrap_err()
    .to_string();
    assert!(
        err.contains("session_pool_size must be at least 1"),
        "{err}"
    );
}

/// `[crypto]` is optional and defaults to the compatibility profile; unknown
/// profiles, curves and fields are rejected.
#[test]
fn crypto_policy_section_is_validated() {
    let config = crypto_agility_config("", "", FILE_KEY);
    assert_eq!(config.crypto.policy, "compatibility");
    config.validate_for_mode().unwrap();

    for profile in hoike_core::config::CRYPTO_POLICY_PROFILES {
        crypto_agility_config(&format!("[crypto]\npolicy = \"{profile}\"\n"), "", FILE_KEY)
            .validate_for_mode()
            .unwrap_or_else(|e| panic!("{profile}: {e}"));
    }
    let custom = crypto_agility_config(
        "[crypto]\npolicy = \"enterprise\"\nminimum_rsa_bits = 4096\nallowed_curves = [\"p384\", \"p521\"]\nallow_sha1_certid = false\n",
        "",
        FILE_KEY,
    );
    custom.validate_for_mode().unwrap();
    assert_eq!(custom.crypto.minimum_rsa_bits, Some(4096));

    let err = crypto_agility_config("[crypto]\npolicy = \"fips\"\n", "", FILE_KEY)
        .validate_for_mode()
        .unwrap_err()
        .to_string();
    assert!(err.contains("not a known profile"), "{err}");
    let err = crypto_agility_config("[crypto]\nallowed_curves = [\"p224\"]\n", "", FILE_KEY)
        .validate_for_mode()
        .unwrap_err()
        .to_string();
    assert!(err.contains("unknown curve"), "{err}");

    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("config.toml");
    std::fs::write(
        &path,
        "[server]\n[storage]\nbundle_dir = \"/tmp/b\"\n[crypto]\nallow_software_fallback = true\n",
    )
    .unwrap();
    assert!(
        Config::from_file(&path).is_err(),
        "unknown [crypto] keys are rejected"
    );
}

/// C17: `server.mode` is a closed set. A typo used to parse, skip every
/// signer check and run as an undefined serving-only node.
fn parse_with_server_section(server: &str) -> Result<Config, String> {
    let dir = tempfile::tempdir().unwrap();
    let config_path = dir.path().join("hoike.toml");
    std::fs::write(
        &config_path,
        format!(
            "[server]\n{server}\n[storage]\nbundle_dir = \"{}\"\n",
            dir.path().display()
        ),
    )
    .unwrap();
    Config::from_file(&config_path).map_err(|e| e.to_string())
}

#[test]
fn unrecognised_server_mode_is_a_parse_error() {
    for bad in ["signr", "Signer", " signer", "EDGE", "", "edge,signer"] {
        let err = match parse_with_server_section(&format!("mode = \"{bad}\"")) {
            Ok(config) => panic!("mode {bad:?} was accepted as {}", config.server.mode),
            Err(e) => e,
        };
        assert!(
            err.contains(&format!("invalid server.mode \"{bad}\"")),
            "mode {bad:?}: the error must name the key and the value, got: {err}"
        );
        assert!(
            err.contains("expected one of: edge, signer, combined"),
            "mode {bad:?}: the error must list the accepted values, got: {err}"
        );
    }
}

/// C10: `server.multi_certid` is a closed set, and omitting it keeps the
/// behaviour every earlier release had.
#[test]
fn multi_certid_is_first_by_default_and_a_closed_set() {
    use hoike_core::config::MultiCertId;

    assert_eq!(
        parse_with_server_section("").unwrap().server.multi_certid,
        MultiCertId::First
    );
    for (text, expected) in [
        ("first", MultiCertId::First),
        ("reject", MultiCertId::Reject),
    ] {
        let config = parse_with_server_section(&format!("multi_certid = \"{text}\"")).unwrap();
        assert_eq!(config.server.multi_certid, expected);
    }
    for bad in ["all", "Reject", "", "first "] {
        let err = match parse_with_server_section(&format!("multi_certid = \"{bad}\"")) {
            Ok(config) => panic!("{bad:?} was accepted as {}", config.server.multi_certid),
            Err(e) => e,
        };
        assert!(
            err.contains(&format!("invalid server.multi_certid \"{bad}\""))
                && err.contains("expected one of: first, reject"),
            "{bad:?}: {err}"
        );
    }
}

#[test]
fn recognised_server_modes_parse_and_an_omitted_mode_is_edge() {
    use hoike_core::config::ServerMode;

    let omitted = parse_with_server_section("").unwrap();
    assert_eq!(omitted.server.mode, ServerMode::Edge);
    assert!(!omitted.needs_signing());

    for (text, mode, signs) in [
        ("edge", ServerMode::Edge, false),
        ("signer", ServerMode::Signer, true),
        ("combined", ServerMode::Combined, true),
    ] {
        let config = parse_with_server_section(&format!("mode = \"{text}\"")).unwrap();
        assert_eq!(config.server.mode, mode);
        assert_eq!(config.needs_signing(), signs, "{text}");
        // The admin API and the logs emit the configured spelling; the web UI
        // compares against it.
        assert_eq!(config.server.mode.to_string(), text);
        assert_eq!(
            serde_json::to_value(config.server.mode).unwrap(),
            serde_json::Value::String(text.into())
        );
    }
}

#[test]
fn a_non_string_server_mode_is_a_parse_error() {
    assert!(parse_with_server_section("mode = 1").is_err());
}

/// C3: a CRL source is a file or a URL, never both and never neither, and the
/// fetch settings belong to the URL form.
#[test]
fn crl_source_takes_exactly_one_of_path_and_url() {
    let parse = |source: &str| {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("hoike.toml");
        std::fs::write(
            &path,
            format!(
                "[server]\n[storage]\nbundle_dir = \"{}\"\n[[ca]]\nlabel = \"a\"\n\
                 [ca.source]\ntype = \"crl\"\nissuer_cert = \"/x/ca.pem\"\n{source}\n",
                dir.path().display()
            ),
        )
        .unwrap();
        // Source settings are checked with the mode (`hoike check`, `serve`).
        Config::from_file(&path)
            .and_then(|config| config.validate_for_mode())
            .map_err(|e| e.to_string())
    };

    for good in [
        r#"path = "/x/ca.crl""#,
        r#"url = "http://crl.example/ca.crl""#,
        "url = \"https://crl.example/ca.crl\"\nca_cert = \"/x/host-ca.pem\"\n\
         fetch_timeout_secs = 10\nmax_bytes = 1048576",
        // A CRL in a directory: the URL's own parts are read by the signer.
        r#"url = "ldaps://ds.example/cn=CA,o=pki?certificateRevocationList;binary""#,
        "url = \"ldap://ds.example/cn=CA,o=pki\"\nca_cert = \"/x/ds-ca.pem\"\n\
         ldap_bind_dn = \"uid=hoike,o=pki\"\nldap_bind_password_env = \"CRL_PW\"",
        "url = \"ldap://ds.example/cn=CA,o=pki\"\nldap_tls = \"none\"",
    ] {
        parse(good).unwrap_or_else(|e| panic!("{good}: {e}"));
    }
    for (bad, expected) in [
        ("", "exactly one of path"),
        (
            "path = \"/x/ca.crl\"\nurl = \"http://crl.example/ca.crl\"",
            "exactly one of path",
        ),
        (
            r#"url = "ftp://crl.example/ca""#,
            "http://, https://, ldap:// or ldaps://",
        ),
        (
            r#"url = "crl.example/ca.crl""#,
            "http://, https://, ldap:// or ldaps://",
        ),
        (
            "url = \"ldap://ds.example/cn=CA\"\nldap_bind_dn = \"uid=hoike,o=pki\"",
            "go together",
        ),
        (
            "url = \"ldap://ds.example/cn=CA\"\nldap_tls = \"none\"\n\
             ldap_bind_dn = \"uid=hoike,o=pki\"\nldap_bind_password_env = \"CRL_PW\"",
            "never sent in cleartext",
        ),
        (
            "url = \"ldap://ds.example/cn=CA\"\nldap_tls = \"none\"\nca_cert = \"/x/ca.pem\"",
            "ca_cert pins TLS trust",
        ),
        (
            "url = \"ldap://ds.example/cn=CA\"\nldap_tls = \"ldaps\"",
            "not one of: starttls, none",
        ),
        (
            "url = \"ldaps://ds.example/cn=CA\"\nldap_tls = \"starttls\"",
            "ldaps:// is always TLS",
        ),
        (
            "url = \"http://crl.example/ca.crl\"\nldap_bind_dn = \"uid=hoike,o=pki\"",
            "apply to an ldap:// or ldaps:// crl url",
        ),
        (
            "path = \"/x/ca.crl\"\nldap_tls = \"none\"",
            "apply to a crl source with url",
        ),
        (
            "url = \"http://crl.example/ca.crl\"\nca_cert = \"/x/host-ca.pem\"",
            "ca_cert pins the TLS trust of an https://",
        ),
        (
            "url = \"http://crl.example/ca.crl\"\nfetch_timeout_secs = 0",
            "at least 1",
        ),
        (
            "path = \"/x/ca.crl\"\nmax_bytes = 10",
            "apply to a crl source with url",
        ),
    ] {
        let err = parse(bad)
            .err()
            .unwrap_or_else(|| panic!("accepted: {bad}"));
        assert!(err.contains(expected), "{bad}: {err}");
        assert!(err.contains("CA 'a'"), "{bad}: {err}");
    }
}

/// `[signer]` is for nodes that sign; `on_foreign_signer` is a closed set;
/// and a stall needs the channel another signer is seen through.
#[test]
fn signer_block_is_for_signing_nodes_and_stall_needs_gossip() {
    use hoike_core::config::OnForeignSigner;

    let parse = |mode: &str, signer: &str, gossip: &str| -> Result<Config, String> {
        let dir = tempfile::tempdir().unwrap();
        let config_path = dir.path().join("hoike.toml");
        std::fs::write(
            &config_path,
            format!(
                "[server]\nmode = \"{mode}\"\n[storage]\nbundle_dir = \"{}\"\n{signer}\n{gossip}\n\
                 [[ca]]\nlabel = \"a\"\n[ca.source]\ntype = \"crl\"\n\
                 path = \"/x/ca.crl\"\nissuer_cert = \"/x/ca.pem\"\n\
                 [ca.signing_key]\ntype = \"demo\"\n",
                dir.path().display()
            ),
        )
        .unwrap();
        let config = Config::from_file(&config_path).map_err(|e| e.to_string())?;
        config.validate_for_mode().map_err(|e| e.to_string())?;
        Ok(config)
    };
    let gossip = "[gossip]\nenabled = true\nbind = \"127.0.0.1:7946\"\nnode_name = \"a\"\n";

    let defaults = parse("signer", "", "").unwrap().signer;
    assert!(!defaults.standby && !defaults.chain_generations);
    assert_eq!(defaults.on_foreign_signer, OnForeignSigner::Alert);

    let set = parse(
        "combined",
        "[signer]\nstandby = true\nchain_generations = true\non_foreign_signer = \"stall\"\n",
        gossip,
    )
    .unwrap()
    .signer;
    assert!(set.standby && set.chain_generations);
    assert_eq!(set.on_foreign_signer, OnForeignSigner::Stall);

    let err = parse("edge", "[signer]\nstandby = true\n", "").unwrap_err();
    assert!(
        err.contains("[signer] settings apply to signer and combined nodes only"),
        "{err}"
    );
    // An empty block on an edge changes nothing and is not refused.
    parse("edge", "[signer]\n", "").unwrap();

    let err = parse("signer", "[signer]\non_foreign_signer = \"stall\"\n", "").unwrap_err();
    assert!(err.contains("needs gossip"), "{err}");

    for bad in ["Stall", "stop", ""] {
        let err = parse(
            "signer",
            &format!("[signer]\non_foreign_signer = \"{bad}\"\n"),
            gossip,
        )
        .unwrap_err();
        assert!(
            err.contains(&format!("invalid signer.on_foreign_signer \"{bad}\""))
                && err.contains("expected one of: alert, stall"),
            "{bad:?}: {err}"
        );
    }
    let err = parse("signer", "[signer]\nstandbye = true\n", "").unwrap_err();
    assert!(err.contains("standbye"), "{err}");

    // The nodes whose announcements stall this signer: off unless listed,
    // only with "stall", and never this node itself.
    assert!(defaults.other_signers.is_empty());
    let listed = parse(
        "signer",
        "[signer]\non_foreign_signer = \"stall\"\nother_signers = [\"signer-b\"]\n",
        gossip,
    )
    .unwrap()
    .signer;
    assert_eq!(listed.other_signers, ["signer-b"]);
    let err = parse(
        "signer",
        "[signer]\nother_signers = [\"signer-b\"]\n",
        gossip,
    )
    .unwrap_err();
    assert!(
        err.contains("needs signer.on_foreign_signer = \"stall\""),
        "{err}"
    );
    for bad in ["\"\"", "\"signer-b\", \"signer-b\""] {
        let err = parse(
            "signer",
            &format!("[signer]\non_foreign_signer = \"stall\"\nother_signers = [{bad}]\n"),
            gossip,
        )
        .unwrap_err();
        assert!(err.contains("signer.other_signers"), "{bad}: {err}");
    }

    // C4 phase B: the lease. Off unless configured; a shared SQL database,
    // named by an environment variable; every signer has a name in it.
    assert!(parse("signer", "", "").unwrap().signer.lease.is_none());
    let lease = |body: &str| format!("[signer.lease]\n{body}");
    let minimal = "backend = \"postgres\"\ndsn_env = \"HOIKE_LEASE_DSN\"\n";
    let set = parse(
        "signer",
        &lease(&format!("{minimal}holder = \"signer-1\"\n")),
        "",
    )
    .unwrap()
    .signer
    .lease
    .unwrap();
    assert_eq!((set.ttl_secs, set.margin_secs), (60, 15));
    assert_eq!(set.holder_name(None).as_deref(), Some("signer-1"));
    // Without a name of its own a node is known by its gossip name.
    let named = parse("combined", &lease(minimal), gossip).unwrap();
    assert_eq!(
        named
            .signer
            .lease
            .unwrap()
            .holder_name(named.gossip.as_ref())
            .as_deref(),
        Some("a")
    );
    for (body, expected) in [
        (minimal.to_string(), "every signer needs its own name"),
        (
            "backend = \"sqlite\"\ndsn_env = \"X\"\nholder = \"s\"\n".to_string(),
            "sqlite is not one of them",
        ),
        (
            "backend = \"mariadb\"\ndsn_env = \"\"\nholder = \"s\"\n".to_string(),
            "must name the environment variable",
        ),
        (
            format!("{minimal}holder = \"s\"\nttl_secs = 10\n"),
            "expected 15 to 3600",
        ),
        (
            format!("{minimal}holder = \"s\"\nmargin_secs = 21\n"),
            "expected 1 to 20",
        ),
        (
            format!("{minimal}holder = \"s\"\nmargin_secs = 0\n"),
            "expected 1 to 20",
        ),
        (
            format!("{minimal}holder = \"s\"\ntls_cert = \"/x/c.pem\"\n"),
            "tls_cert and tls_key are set together",
        ),
        (
            format!("{minimal}holder = \"{}\"\n", "n".repeat(129)),
            "longer than 128 bytes",
        ),
        // The DSN is never written in the file.
        (
            format!("{minimal}holder = \"s\"\ndsn = \"postgres://u:p@h/db\"\n"),
            "unknown field `dsn`",
        ),
    ] {
        let err = parse("signer", &lease(&body), "").unwrap_err();
        assert!(err.contains(expected), "{body}: {err}");
    }
    let err = parse("edge", &lease(&format!("{minimal}holder = \"s\"\n")), "").unwrap_err();
    assert!(
        err.contains("[signer] settings apply to signer and combined nodes only"),
        "{err}"
    );
}

/// C5: publishing and pulling bundles are both off by default, and a pull
/// configuration that would fetch from anywhere, or without a size bound,
/// is refused.
#[test]
fn bundle_publish_and_pull_settings_are_validated() {
    let parse = |server: &str, gossip: &str| -> Result<Config, String> {
        let dir = tempfile::tempdir().unwrap();
        let config_path = dir.path().join("hoike.toml");
        std::fs::write(
            &config_path,
            format!(
                "[server]\nmode = \"edge\"\n{server}\n[storage]\nbundle_dir = \"{}\"\n{gossip}\n\
                 [[ca]]\nlabel = \"a\"\n",
                dir.path().display()
            ),
        )
        .unwrap();
        let config = Config::from_file(&config_path).map_err(|e| e.to_string())?;
        config.validate_for_mode().map_err(|e| e.to_string())?;
        Ok(config)
    };
    let gossip = "[gossip]\nenabled = true\nbind = \"127.0.0.1:7946\"\nnode_name = \"a\"\n";
    let pull = |body: &str| format!("{gossip}[gossip.pull]\nenabled = true\n{body}");

    let defaults = parse("", gossip).unwrap();
    assert!(!defaults.server.publish_bundles);
    let g = defaults.gossip.unwrap();
    assert!(g.pull.is_none() && g.advertise_bundle_url.is_none());
    assert_eq!(g.reannounce_secs, 300);

    let full = parse(
        "publish_bundles = true",
        &format!(
            "{gossip}advertise_bundle_url = \"https://ocsp-1.example\"\n[gossip.pull]\nenabled = \
             true\nallowed_hosts = [\"ocsp-2.example\", \"10.0.0.5:2560\"]\nmax_bundle_bytes = \
             1048576\n"
        ),
    )
    .unwrap();
    let p = full.gossip.unwrap().pull.unwrap();
    assert!(p.enabled && !p.insecure);
    assert_eq!(
        (p.timeout_secs, p.anti_entropy_secs, p.jitter_secs),
        (120, 300, 5)
    );

    // A disabled block is inert, whatever it lacks.
    parse("", &format!("{gossip}[gossip.pull]\nenabled = false\n")).unwrap();

    for (server, gossip, why) in [
        (
            "",
            format!("{gossip}advertise_bundle_url = \"https://ocsp-1.example\"\n"),
            "needs server.publish_bundles = true",
        ),
        (
            "publish_bundles = true",
            format!("{gossip}advertise_bundle_url = \"ocsp-1.example\"\n"),
            "must start with http:// or https://",
        ),
        (
            "publish_bundles = true",
            format!("{gossip}advertise_bundle_url = \"https://ocsp-1.example/bundles\"\n"),
            "no path, query or credentials",
        ),
        (
            "publish_bundles = true",
            format!("{gossip}advertise_bundle_url = \"https://u:p@ocsp-1.example\"\n"),
            "no path, query or credentials",
        ),
        ("", pull("max_bundle_bytes = 1\n"), "allowed_hosts is empty"),
        (
            "",
            pull("allowed_hosts = [\"https://ocsp-1.example/\"]\nmax_bundle_bytes = 1\n"),
            "must be host or host:port",
        ),
        (
            "",
            pull("allowed_hosts = [\"ocsp-1.example\"]\n"),
            "max_bundle_bytes is required",
        ),
        (
            "",
            pull("allowed_hosts = [\"ocsp-1.example\"]\nmax_bundle_bytes = 0\n"),
            "max_bundle_bytes is required",
        ),
        (
            "",
            pull(
                "allowed_hosts = [\"ocsp-1.example\"]\nmax_bundle_bytes = 1\ninsecure = \
                 true\nca_cert = \"/x/ca.pem\"\n",
            ),
            "set one",
        ),
        (
            "",
            pull("allowed_hosts = [\"ocsp-1.example\"]\nmax_bundle_bytes = 1\nfollow = true\n"),
            "follow",
        ),
        (
            "",
            "[gossip]\nenabled = false\nbind = \"127.0.0.1:7946\"\nnode_name = \"a\"\n\
             [gossip.pull]\nenabled = true\nallowed_hosts = [\"x\"]\nmax_bundle_bytes = 1\n"
                .to_owned(),
            "gossip.pull needs gossip.enabled = true",
        ),
    ] {
        let err = parse(server, &gossip).unwrap_err();
        assert!(err.contains(why), "expected {why:?}: {err}");
    }
}

/// C1: `urgent_revocation` keeps its boolean form and gains two names.
#[test]
fn urgent_revocation_takes_a_boolean_or_a_form() {
    use hoike_core::config::UrgentRevocation;
    let with = |value: &str| {
        let text = format!(
            "[server]\nmode = 'edge'\n[storage]\nbundle_dir = '/tmp/hoike-test'\n[[ca]]\nlabel = \
             'a'\n{value}"
        );
        toml::from_str::<Config>(&text).map(|config| config.ca[0].urgent_revocation)
    };
    assert_eq!(with("").unwrap(), UrgentRevocation::Full);
    assert_eq!(
        with("urgent_revocation = true").unwrap(),
        UrgentRevocation::Full
    );
    assert_eq!(
        with("urgent_revocation = 'full'").unwrap(),
        UrgentRevocation::Full
    );
    assert_eq!(
        with("urgent_revocation = false").unwrap(),
        UrgentRevocation::Off
    );
    assert_eq!(
        with("urgent_revocation = 'delta'").unwrap(),
        UrgentRevocation::Delta
    );
    assert!(!UrgentRevocation::Off.enabled() && UrgentRevocation::Delta.enabled());
    let error = with("urgent_revocation = 'incremental'")
        .unwrap_err()
        .to_string();
    assert!(
        error.contains("expected true, false, \"full\" or \"delta\""),
        "{error}"
    );

    let config = toml::from_str::<Config>(
        "[server]\nmode = 'edge'\n[storage]\nbundle_dir = '/srv/bundles'\n[[ca]]\nlabel = 'a'\n",
    )
    .unwrap();
    assert_eq!(
        config.delta_destination("a").unwrap(),
        std::path::Path::new("/srv/bundles/a.delta.ahu")
    );
}

/// `incremental_signing` keeps a response while more than half of its
/// validity is left; passes that far apart would keep none.
#[test]
fn incremental_signing_needs_passes_closer_than_half_the_validity() {
    let config = |ca: &str| {
        parse_config(&format!(
            "[server]\nmode = \"combined\"\n[storage]\nbundle_dir = \"/tmp/x\"\n\
             [[ca]]\nlabel = \"test-ca\"\n{ca}\n\
             [ca.source]\ntype = \"crl\"\npath = \"/tmp/x.crl\"\n\
             [ca.signing_key]\ntype = \"demo\"\n"
        ))
    };
    assert!(!config("").ca[0].incremental_signing, "off by default");
    config("incremental_signing = true")
        .validate_for_mode()
        .unwrap();
    config("incremental_signing = true\nbatch_interval = 3600\nvalidity_secs = 7201")
        .validate_for_mode()
        .unwrap();
    let err = config("incremental_signing = true\nbatch_interval = 3600\nvalidity_secs = 7200")
        .validate_for_mode()
        .unwrap_err()
        .to_string();
    assert!(
        err.contains("incremental_signing needs batch_interval"),
        "{err}"
    );
    // Without the setting the same pair is as valid as it ever was.
    config("batch_interval = 3600\nvalidity_secs = 7200")
        .validate_for_mode()
        .unwrap();
}

fn seal_token_config(signing: &str, ca_fields: &str, seal_block: &str) -> Config {
    parse_config(&format!(
        r#"
[server]
mode = "signer"

[storage]
bundle_dir = "/tmp/bundles"

[[ca]]
label = "test-ca"
{ca_fields}

[ca.source]
type = "crl"
path = "/tmp/test.crl"

[ca.signing_key]
{signing}

[ca.seal_signing_key]
{seal_block}
"#
    ))
}

const TOKEN_KEY: &str = "type = \"pkcs11\"\nmodule = \"/nonexistent/pkcs11.so\"\n\
                         token_label = \"T\"\nkey_label = \"bundle-seal\"\npin_env = \"UNSET\"";
const SEAL_CERT: &str = "seal_cert = \"/etc/hoike/seal.pem\"";

/// A seal key may live on a PKCS#11 token instead of in a file.
#[test]
fn seal_signing_key_on_a_token_completes_the_seal_pair() {
    for signing in [TOKEN_KEY, "type = \"demo\""] {
        seal_token_config(signing, SEAL_CERT, TOKEN_KEY)
            .validate_for_mode()
            .unwrap();
    }
    seal_token_config(
        TOKEN_KEY,
        &format!("{SEAL_CERT}\nseal_alg = \"rsa-pss-sha384\""),
        TOKEN_KEY,
    )
    .validate_for_mode()
    .unwrap();
}

#[test]
fn seal_signing_key_is_refused_when_it_is_not_unambiguous() {
    for (name, fields, seal_block, expected) in [
        (
            "both seal keys",
            format!("{SEAL_CERT}\nseal_key = \"/etc/hoike/seal.p8\""),
            TOKEN_KEY,
            "seal_key and seal_signing_key are mutually exclusive",
        ),
        (
            "no certificate",
            String::new(),
            TOKEN_KEY,
            "seal_signing_key requires seal_cert",
        ),
        (
            "file type",
            SEAL_CERT.to_string(),
            "type = \"file\"\npath = \"/etc/hoike/seal.p8\"",
            "seal_signing_key must be type = \"pkcs11\"",
        ),
        (
            "demo type",
            SEAL_CERT.to_string(),
            "type = \"demo\"",
            "seal_signing_key must be type = \"pkcs11\"",
        ),
        (
            "empty session pool",
            SEAL_CERT.to_string(),
            "type = \"pkcs11\"\nmodule = \"m\"\nsession_pool_size = 0",
            "session_pool_size must be at least 1",
        ),
    ] {
        // Demo signing is the lenient case: it must not excuse any of these.
        for signing in [TOKEN_KEY, "type = \"demo\""] {
            let err = seal_token_config(signing, &fields, seal_block)
                .validate_for_mode()
                .expect_err(name)
                .to_string();
            assert!(err.contains(expected), "{name}: {err}");
        }
    }
}
