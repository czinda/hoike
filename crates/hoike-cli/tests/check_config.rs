// SPDX-License-Identifier: GPL-3.0-or-later
//! `hoike check` must refuse what `hoike serve` would mis-run.
//!
//! Each case here is a configuration that used to print `Config: OK` and then
//! behave differently from what the file said.

use std::path::Path;
use std::process::{Command, Output};

fn check(config: &Path) -> Output {
    Command::new(env!("CARGO_BIN_EXE_hoike"))
        .arg("check")
        .arg("--config")
        .arg(config)
        .output()
        .expect("failed to run hoike check")
}

fn text(output: &Output) -> String {
    format!(
        "{}{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    )
}

fn write_config(dir: &Path, body: &str) -> std::path::PathBuf {
    std::fs::create_dir_all(dir.join("bundles")).unwrap();
    let path = dir.join("hoike.toml");
    std::fs::write(&path, body.replace("{dir}", &dir.display().to_string())).unwrap();
    path
}

/// C17: a mistyped `server.mode` used to print `Config: OK` and `Mode: signr`,
/// and `hoike serve` then ran with no signer loop and no signing-key checks.
#[test]
fn check_refuses_an_unrecognised_server_mode() {
    let dir = tempfile::tempdir().unwrap();
    let config = write_config(
        dir.path(),
        "[server]\nmode = \"signr\"\n[storage]\nbundle_dir = \"{dir}/bundles\"\n",
    );
    let output = check(&config);
    let out = text(&output);
    assert_eq!(output.status.code(), Some(1), "{out}");
    assert!(out.contains("Config:    FAIL"), "{out}");
    assert!(out.contains("invalid server.mode \"signr\""), "{out}");
    assert!(
        out.contains("expected one of: edge, signer, combined"),
        "{out}"
    );
    assert!(!out.contains("Mode:"), "no mode may be reported: {out}");
}

/// `hoike serve` reads the same file through the same parser.
#[test]
fn serve_refuses_an_unrecognised_server_mode() {
    let dir = tempfile::tempdir().unwrap();
    let config = write_config(
        dir.path(),
        "[server]\nmode = \"Signer\"\nlisten = \"127.0.0.1:0\"\n[storage]\nbundle_dir = \"{dir}/bundles\"\n",
    );
    let output = Command::new(env!("CARGO_BIN_EXE_hoike"))
        .arg("serve")
        .arg("--config")
        .arg(&config)
        .output()
        .expect("failed to run hoike serve");
    let out = text(&output);
    assert!(!output.status.success(), "{out}");
    assert!(out.contains("invalid server.mode \"Signer\""), "{out}");
}

/// Issue 62: the per-CA issuer hash settings never restricted routing. A
/// file that sets one used to print `Config: OK`; `hoike check` and
/// `hoike serve` now refuse it with the same message.
#[test]
fn check_and_serve_refuse_a_retired_issuer_hash_setting() {
    let dir = tempfile::tempdir().unwrap();
    let config = write_config(
        dir.path(),
        "[server]\nmode = \"edge\"\nlisten = \"127.0.0.1:0\"\n[storage]\nbundle_dir = \"{dir}/bundles\"\n\n[[ca]]\nlabel = \"prod\"\nissuer_key_hash = \"00112233\"\n",
    );
    let checked = check(&config);
    let out = text(&checked);
    assert_eq!(checked.status.code(), Some(1), "{out}");
    assert!(out.contains("Config:    FAIL"), "{out}");

    let served = Command::new(env!("CARGO_BIN_EXE_hoike"))
        .arg("serve")
        .arg("--config")
        .arg(&config)
        .output()
        .expect("failed to run hoike serve");
    assert!(!served.status.success(), "{}", text(&served));

    for output in [text(&checked), text(&served)] {
        assert!(
            output.contains("`issuer_name_hash` and `issuer_key_hash` are not CA settings"),
            "{output}"
        );
        assert!(
            output.contains("[[storage.seal_authorizations]]"),
            "{output}"
        );
    }
}

/// The mode line says what the mode implies, so a reader does not have to
/// know that `edge` holds no key.
#[test]
fn check_reports_what_the_mode_implies() {
    let dir = tempfile::tempdir().unwrap();
    let config = write_config(
        dir.path(),
        "[server]\nmode = \"edge\"\n[storage]\nbundle_dir = \"{dir}/bundles\"\n",
    );
    let out = text(&check(&config));
    assert!(
        out.contains("Mode:      edge (produces bundles: no, holds no signing key)"),
        "{out}"
    );
}

/// C11: `check_interval_hours` is now read by the signer loop, so a zero —
/// which would check continuously — is refused, naming the key.
#[test]
fn check_refuses_a_zero_rotation_check_interval() {
    let dir = tempfile::tempdir().unwrap();
    let config = write_config(
        dir.path(),
        "[server]\nmode = \"edge\"\n[storage]\nbundle_dir = \"{dir}/bundles\"\n\
         [[ca]]\nlabel = \"test\"\n[ca.key_rotation]\ncheck_interval_hours = 0\n",
    );
    let output = check(&config);
    let out = text(&output);
    assert_eq!(output.status.code(), Some(1), "{out}");
    assert!(
        out.contains("CA 'test': key_rotation.check_interval_hours must be at least 1"),
        "{out}"
    );
}
