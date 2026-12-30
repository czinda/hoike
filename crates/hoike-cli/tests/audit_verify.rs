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
fn verify_wants_a_checkpoint_from_the_given_key() {
    use ed25519_dalek::pkcs8::EncodePublicKey;
    use hoike_core::audit_log::{ChainWriter, CheckpointKey};
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("audit.jsonl");
    let file = path.to_str().unwrap();
    let key = CheckpointKey::from_seed([9; 32]);
    let pem = |key: &CheckpointKey, name: &str| {
        let out = dir.path().join(name);
        let text = key.public().to_public_key_pem(Default::default()).unwrap();
        std::fs::write(&out, text).unwrap();
        out.to_str().unwrap().to_owned()
    };
    let public = pem(&key, "pub.pem");
    let other = pem(&CheckpointKey::from_seed([10; 32]), "other.pem");

    // Chained and never signed: fine alone, a fault once a key is named.
    write(&path, 2);
    let (code, out) = verify(&[file]);
    assert_eq!(code, 0, "{out}");
    let (code, out) = verify(&[file, "--checkpoint-key", &public]);
    assert_eq!(code, 1, "{out}");
    assert!(
        out.contains("NO checkpoint signed by the given key"),
        "{out}"
    );

    ChainWriter::open(&path)
        .unwrap()
        .append_checkpoint(&key)
        .unwrap();
    write(&path, 1);
    let (code, out) = verify(&[file]);
    assert_eq!(code, 0, "{out}");
    assert!(
        out.contains("1 checkpoint signature(s) not checked"),
        "{out}"
    );
    let (code, out) = verify(&[file, "--checkpoint-key", &public]);
    assert_eq!(code, 0, "{out}");
    assert!(
        out.contains("signed:   through sequence 3; 1 later record(s)"),
        "{out}"
    );
    let (code, out) = verify(&[file, "--checkpoint-key", &other]);
    assert_eq!(code, 1, "{out}");
    assert!(out.contains("a key that was not given"), "{out}");
    // Either of two keys.
    let (code, _) = verify(&[
        file,
        "--checkpoint-key",
        &other,
        "--checkpoint-key",
        &public,
    ]);
    assert_eq!(code, 0);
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

/// A file with nothing in it is not a chain that holds: it is what is left
/// of an audit file that was emptied.
#[test]
fn verify_does_not_pass_a_file_with_no_records() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("audit.jsonl");
    let file = path.to_str().unwrap();
    std::fs::write(&path, b"").unwrap();
    let (code, out) = verify(&[file]);
    assert_eq!(code, 1, "{out}");
    assert!(out.contains("records:  0"), "{out}");
    assert!(out.contains("no records in the files given"), "{out}");
    assert!(!out.contains("the chain holds"), "{out}");

    // One empty file beside one with records is a rotation that had just
    // happened, and is not a fault.
    let older = dir.path().join("audit.jsonl.1");
    write(&older, 2);
    let (code, out) = verify(&[older.to_str().unwrap(), file]);
    assert_eq!(code, 0, "{out}");
}

/// The first records cut off leave a file that reads like a rotated one.
/// `--from-start` is for whoever holds every file: it wants sequence 1.
#[test]
fn verify_from_start_wants_the_first_record() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("audit.jsonl");
    let file = path.to_str().unwrap();
    write(&path, 5);
    let (code, out) = verify(&[file, "--from-start"]);
    assert_eq!(code, 0, "{out}");

    let original = std::fs::read_to_string(&path).unwrap();
    let lines: Vec<&str> = original.lines().collect();
    std::fs::write(&path, lines[2..].join("\n") + "\n").unwrap();
    let (code, out) = verify(&[file]);
    assert_eq!(code, 0, "{out}");
    assert!(
        out.contains("records before sequence 3 were not checked"),
        "{out}"
    );
    let (code, out) = verify(&[file, "--from-start"]);
    assert_eq!(code, 1, "{out}");
    assert!(
        out.contains("start:    the first record is sequence 3"),
        "{out}"
    );
}
