//! `hoike audit verify` against files on disk: exit 0 when the chain holds,
//! 1 when a record was changed or removed or the expected head is missing.

use std::path::Path;
use std::process::Command;

fn write(path: &Path, count: u64) {
    let mut writer = hoike_core::audit_log::ChainWriter::open(path).unwrap();
    for epoch in 0..count {
        let mut fields = serde_json::Map::new();
        fields.insert("ca".into(), "issuing-ca".into());
        fields.insert("epoch".into(), epoch.into());
        writer.append("signer_generation", fields).unwrap();
    }
}

fn verify(args: &[&str]) -> (i32, String) {
    let out = Command::new(env!("CARGO_BIN_EXE_hoike"))
        .args(["audit", "verify"])
        .args(args)
        .output()
        .unwrap();
    (
        out.status.code().unwrap(),
        String::from_utf8_lossy(&out.stdout).into_owned(),
    )
}

#[test]
fn verify_reports_an_edit_a_removal_and_a_file_cut_short() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("audit.jsonl");
    let file = path.to_str().unwrap();
    write(&path, 5);

    let (code, out) = verify(&[file]);
    assert_eq!(code, 0, "{out}");
    assert!(out.contains("records:  5 (sequence 1 to 5)"), "{out}");
    assert!(out.contains("result:   the chain holds"), "{out}");
    let head = out
        .lines()
        .find_map(|l| l.strip_prefix("head:     "))
        .unwrap()
        .to_owned();
    assert!(head.starts_with("5:"), "{head}");
    let (code, out) = verify(&[file, "--expect-head", &head]);
    assert_eq!(code, 0, "{out}");

    let original = std::fs::read_to_string(&path).unwrap();
    let lines: Vec<&str> = original.lines().collect();
    let put = |lines: &[&str]| std::fs::write(&path, lines.join("\n") + "\n").unwrap();

    // One record edited.
    let edited = lines[1].replace("issuing-ca", "another-ca");
    put(&[lines[0], &edited, lines[2], lines[3], lines[4]]);
    let (code, out) = verify(&[file]);
    assert_eq!(code, 1, "{out}");
    assert!(
        out.contains("audit.jsonl:3: record 3 does not follow"),
        "{out}"
    );

    // One record removed.
    put(&[lines[0], lines[1], lines[3], lines[4]]);
    let (code, out) = verify(&[file]);
    assert_eq!(code, 1, "{out}");
    assert!(out.contains("audit.jsonl:3:"), "{out}");

    // The last two removed: the chain holds, and only the head kept
    // elsewhere shows it.
    put(&lines[..3]);
    let (code, out) = verify(&[file]);
    assert_eq!(code, 0, "{out}");
    let (code, out) = verify(&[file, "--expect-head", &head]);
    assert_eq!(code, 1, "{out}");
    assert!(out.contains("NOT in these files"), "{out}");

    // More written since the head was taken: it is still there.
    put(&lines);
    write(&path, 2);
    let (code, out) = verify(&[file, "--expect-head", &head]);
    assert_eq!(code, 0, "{out}");
    assert!(out.contains("sequence 1 to 7"), "{out}");
}
