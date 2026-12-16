//! FPT_IDV_EXT.1: both shipped binaries must identify themselves.
//!
//! A released artifact that cannot answer `--version` leaves an operator with
//! only the container tag or the filename to go on, and the security target
//! records software identification as a requirement. Both binaries derive the
//! string from `CARGO_PKG_VERSION`, so this also pins the two to the same
//! workspace version: a partial release bump fails here.

use std::process::Command;

/// The version both binaries are expected to report — the `hoike-cli` package
/// version, which the release process keeps in step across the workspace.
const EXPECTED: &str = env!("CARGO_PKG_VERSION");

fn version_output(bin: &str) -> String {
    let out = Command::new(bin)
        .arg("--version")
        .output()
        .unwrap_or_else(|e| panic!("failed to run {bin} --version: {e}"));
    assert!(
        out.status.success(),
        "{bin} --version exited {:?}\nstdout: {}\nstderr: {}",
        out.status.code(),
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr),
    );
    String::from_utf8(out.stdout).expect("version output is not UTF-8")
}

#[test]
fn hoike_reports_its_version() {
    let text = version_output(env!("CARGO_BIN_EXE_hoike"));
    let trimmed = text.trim();
    assert_eq!(
        trimmed,
        format!("hoike {EXPECTED}"),
        "unexpected `hoike --version` output"
    );
}

#[test]
fn ahu_reports_its_version() {
    let text = version_output(env!("CARGO_BIN_EXE_ahu"));
    let trimmed = text.trim();
    assert_eq!(
        trimmed,
        format!("ahu {EXPECTED}"),
        "unexpected `ahu --version` output"
    );
}

/// `-V` is clap's short form; operators and scripts use both.
#[test]
fn the_short_flag_works_too() {
    for bin in [env!("CARGO_BIN_EXE_hoike"), env!("CARGO_BIN_EXE_ahu")] {
        let out = Command::new(bin)
            .arg("-V")
            .output()
            .unwrap_or_else(|e| panic!("failed to run {bin} -V: {e}"));
        assert!(out.status.success(), "{bin} -V exited non-zero");
        let text = String::from_utf8_lossy(&out.stdout);
        assert!(
            text.contains(EXPECTED),
            "{bin} -V did not report {EXPECTED}: {text}"
        );
    }
}
