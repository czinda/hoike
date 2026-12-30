//! The chained audit file: one JSON record per line, each naming the
//! SHA-256 of the line before it.
//!
//! ```text
//! {"event":"bundle_install","fields":{...},"prev":"<hex>","seq":7,"time_unix_ms":...}
//! ```
//!
//! `prev` is the digest of the previous line's bytes, exactly as they are in
//! the file, without the newline; the first record of a chain carries
//! [`GENESIS`]. `seq` counts up by one. So a record that is changed or
//! removed shows at the record after it.
//!
//! What the chain does not show is the end of the file being cut off, or the
//! whole file being rewritten by someone who can write it: nothing in the
//! file says where it should end. Two things answer that. [`Report::head`]
//! is the value to hold somewhere else. And a node given a
//! [`CheckpointKey`] writes `audit_checkpoint` records, each an Ed25519
//! signature over its own sequence number and `prev` — so over every record
//! before it — which someone without the key cannot write again.

use std::fs::{File, OpenOptions};
use std::io::{self, BufRead, Read, Seek, SeekFrom, Write};
use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
use std::path::{Path, PathBuf};

use ed25519_dalek::pkcs8::{DecodePrivateKey, DecodePublicKey};
use ed25519_dalek::{Signature, Signer, SigningKey, Verifier, VerifyingKey};
use sha2::{Digest, Sha256};

/// `event` of a checkpoint record.
pub const CHECKPOINT_EVENT: &str = "audit_checkpoint";

/// Leads what a checkpoint signs, so that the key's signature on anything
/// else is not a checkpoint.
const CHECKPOINT_DOMAIN: &[u8] = b"hoike-audit-checkpoint-v1\0";

/// What the checkpoint record numbered `seq`, naming `prev`, signs.
fn checkpoint_message(seq: u64, prev: &str) -> Vec<u8> {
    let mut message = CHECKPOINT_DOMAIN.to_vec();
    message.extend_from_slice(&seq.to_be_bytes());
    message.extend_from_slice(prev.as_bytes());
    message
}

fn bad_key(path: &Path, what: impl std::fmt::Display) -> io::Error {
    io::Error::new(
        io::ErrorKind::InvalidData,
        format!("{}: {what}", path.display()),
    )
}

/// The key a node signs its audit checkpoints with: an Ed25519 private key
/// in a PKCS#8 file, PEM or DER. Used for nothing else.
pub struct CheckpointKey(SigningKey);

impl CheckpointKey {
    pub fn load(path: &Path) -> io::Result<Self> {
        let bytes = std::fs::read(path)?;
        let key = match std::str::from_utf8(&bytes) {
            Ok(text) if text.contains("-----BEGIN") => SigningKey::from_pkcs8_pem(text),
            _ => SigningKey::from_pkcs8_der(&bytes),
        };
        key.map(Self)
            .map_err(|e| bad_key(path, format!("not an Ed25519 PKCS#8 private key: {e}")))
    }

    pub fn from_seed(seed: [u8; 32]) -> Self {
        Self(SigningKey::from_bytes(&seed))
    }

    pub fn public(&self) -> VerifyingKey {
        self.0.verifying_key()
    }

    /// The public key as a checkpoint record carries it.
    pub fn public_hex(&self) -> String {
        hex::encode(self.public().as_bytes())
    }
}

/// What is wrong with who may read the checkpoint key file at `path`:
/// `None` when only its owner can, or when the file cannot be examined
/// (loading it reports that).
///
/// A checkpoint holds against someone who can write the audit file and
/// cannot read this key. The audit file is made group-readable on purpose;
/// a key readable by the same group, or by everyone, signs for nothing.
pub fn checkpoint_key_exposure(path: &Path) -> Option<String> {
    let mode = std::fs::metadata(path).ok()?.mode() & 0o777;
    (mode & 0o077 != 0).then(|| {
        format!(
            "{} is mode {mode:04o}: readable or writable by others than its owner, who can \
             then sign a rewritten audit file. Make it 0400, owned by the user hoike runs as",
            path.display()
        )
    })
}

/// The public half, from a SubjectPublicKeyInfo file (PEM or DER), as
/// `openssl pkey -pubout` writes it.
pub fn load_checkpoint_public(path: &Path) -> io::Result<VerifyingKey> {
    let bytes = std::fs::read(path)?;
    let key = match std::str::from_utf8(&bytes) {
        Ok(text) if text.contains("-----BEGIN") => VerifyingKey::from_public_key_pem(text),
        _ => VerifyingKey::from_public_key_der(&bytes),
    };
    key.map_err(|e| bad_key(path, format!("not an Ed25519 public key: {e}")))
}

/// The pace of an audit event that anyone who can send a request can cause.
///
/// An audit record costs a line in a file that is kept, and a lock every
/// other record waits for. An event a client causes at will — a request for
/// a serial no bundle holds — is therefore recorded at most once an
/// interval, with the number passed over since the record before; the
/// request counters count every one.
#[derive(Debug, Default)]
pub struct Paced {
    /// Unix seconds of the last record; zero before the first.
    last: std::sync::atomic::AtomicU64,
    passed_over: std::sync::atomic::AtomicU64,
}

impl Paced {
    pub const fn new() -> Self {
        Self {
            last: std::sync::atomic::AtomicU64::new(0),
            passed_over: std::sync::atomic::AtomicU64::new(0),
        }
    }

    /// Whether the event that happened at `now` (unix seconds) is one to
    /// record, at most one every `every` seconds: `Some` with the number
    /// of events passed over since the last recorded one, `None` when this
    /// one is passed over too.
    pub fn due(&self, now: u64, every: u64) -> Option<u64> {
        use std::sync::atomic::Ordering::Relaxed;
        let last = self.last.load(Relaxed);
        let due = last == 0 || now.saturating_sub(last) >= every;
        if due
            && self
                .last
                .compare_exchange(last, now.max(1), Relaxed, Relaxed)
                .is_ok()
        {
            return Some(self.passed_over.swap(0, Relaxed));
        }
        self.passed_over.fetch_add(1, Relaxed);
        None
    }

    /// [`due`](Self::due) at the present time.
    pub fn due_now(&self, every: u64) -> Option<u64> {
        self.due(unix_ms() / 1000, every)
    }
}

/// Seconds between two records of one client-caused audit event.
pub const CLIENT_EVENT_INTERVAL_SECS: u64 = 10;

/// `prev` of the first record of a chain.
pub const GENESIS: &str = "0000000000000000000000000000000000000000000000000000000000000000";

/// How much of an existing file's end is read to find where its chain
/// stands. A record is a few hundred bytes.
const TAIL_BYTES: u64 = 1 << 20;

/// The digest a following record names for `line` (no newline).
pub fn line_digest(line: &[u8]) -> String {
    hex::encode(Sha256::digest(line))
}

fn unix_ms() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

/// `event` of the record a node writes when it opens the file.
pub const OPENED_EVENT: &str = "audit_log_opened";

/// `fields.resume` of an [`OPENED_EVENT`] record written by a node that
/// found the file ending somewhere other than where it had left it.
pub const RESUME_MISMATCH: &str = "mismatch";

/// How the file a writer opened stood against the head the node kept of its
/// own last record ([`ChainWriter::open_with_head`]).
///
/// A writer takes up the chain from the last line of the file, whoever wrote
/// that line: the file alone cannot say. The head is kept where the file's
/// other writers — log tooling, whoever handles a copy — do not reach, and
/// it is what tells a file this node left from one that was cut, changed or
/// added to while the node was stopped.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Resume {
    /// No head is kept (the writer was opened without one).
    Unchecked,
    /// An empty file and no head: the first record of a new chain.
    New,
    /// The file ends with the record the head names.
    Continues,
    /// The file holds records and there is no head to hold them to: the
    /// first start that keeps one.
    NoHead,
    /// An empty file and a head: the file the head was kept of is no longer
    /// at this path — renamed by log rotation while no writer was running,
    /// or removed — and the chain goes on from the head in a new one.
    NewFile,
    /// The file does not end with the record the head names. Each is a
    /// sequence number and the digest of that record's line.
    Mismatch {
        expected: (u64, String),
        found: (u64, String),
    },
}

impl Resume {
    /// The value of `fields.resume` in the [`OPENED_EVENT`] record; `None`
    /// when nothing was compared.
    pub fn as_str(&self) -> Option<&'static str> {
        match self {
            Resume::Unchecked => None,
            Resume::New => Some("new"),
            Resume::Continues => Some("continues"),
            Resume::NoHead => Some("no_head"),
            Resume::NewFile => Some("new_file"),
            Resume::Mismatch { .. } => Some(RESUME_MISMATCH),
        }
    }

    /// For a mismatch, the head that was kept and the end that was found,
    /// each as `SEQ:DIGEST`.
    pub fn mismatch(&self) -> Option<(String, String)> {
        match self {
            Resume::Mismatch { expected, found } => Some((
                format!("{}:{}", expected.0, expected.1),
                format!("{}:{}", found.0, found.1),
            )),
            _ => None,
        }
    }
}

/// The head as the head file holds it: one line of fixed length, so that it
/// is replaced by one write.
fn head_line(seq: u64, digest: &str) -> String {
    format!("{seq:020}:{digest}\n")
}

fn read_head(file: &mut File) -> Option<(u64, String)> {
    let mut text = String::new();
    file.seek(SeekFrom::Start(0)).ok()?;
    file.read_to_string(&mut text).ok()?;
    let (seq, digest) = text.trim_end().split_once(':')?;
    let known = digest.len() == 64 && digest.bytes().all(|b| b.is_ascii_hexdigit());
    known.then_some((seq.parse().ok()?, digest.to_owned()))
}

/// Appends records to the audit file, continuing the chain already in it.
pub struct ChainWriter {
    path: PathBuf,
    file: File,
    /// (device, inode) of `file`, to notice the path being rotated away.
    identity: (u64, u64),
    next_seq: u64,
    prev: String,
    /// Where the head of the chain is kept, when it is kept.
    head: Option<File>,
    resume: Resume,
    /// The last write failed, and may have left part of a line.
    unsettled: bool,
    /// Tests: let the next write put down this many octets and then fail,
    /// as a full disk does.
    #[cfg(test)]
    cut_next_write: Option<usize>,
}

impl ChainWriter {
    /// Open `path` for appending, creating it (mode 0640) if it is not
    /// there. A file that ends in a partial line, from a crash mid-write, is
    /// ended with a newline: the partial line stays, and `verify` reports it.
    pub fn open(path: &Path) -> io::Result<Self> {
        Self::open_inner(path, None)
    }

    /// [`open`](Self::open), keeping the head of the chain — the number and
    /// digest of the last record this writer wrote — in the file `head`
    /// (created mode 0600), and comparing what an earlier writer left there
    /// with the end of the audit file as it is now ([`Self::resume`]).
    ///
    /// `head` belongs somewhere only the node writes: the state directory.
    /// It is rewritten with each record and not forced to disk, like the
    /// audit file itself, so after a power loss the two can disagree.
    pub fn open_with_head(path: &Path, head: &Path) -> io::Result<Self> {
        Self::open_inner(path, Some(head))
    }

    fn open_inner(path: &Path, head: Option<&Path>) -> io::Result<Self> {
        let mut file = open_append(path)?;
        let (mut next_seq, mut prev, torn) = chain_position(&mut file)?;
        let empty = file.metadata()?.len() == 0;
        if torn {
            file.write_all(b"\n")?;
        }
        let mut head = match head {
            Some(head) => Some(
                OpenOptions::new()
                    .read(true)
                    .write(true)
                    .create(true)
                    .truncate(false)
                    .mode(0o600)
                    .open(head)?,
            ),
            None => None,
        };
        let resume = match head.as_mut() {
            None => Resume::Unchecked,
            Some(head) => match read_head(head) {
                None if empty => Resume::New,
                // A new file where there was a chain: it goes on from the
                // record the head names, as it would have had the writer
                // been running when the old file was renamed away. Its
                // first record then names a record that is not in it, so
                // it does not read as a chain from the beginning.
                Some(kept) if empty => {
                    next_seq = kept.0 + 1;
                    prev = kept.1;
                    Resume::NewFile
                }
                None => Resume::NoHead,
                Some(kept) if kept == (next_seq - 1, prev.clone()) => Resume::Continues,
                Some(expected) => Resume::Mismatch {
                    expected,
                    found: (next_seq - 1, prev.clone()),
                },
            },
        };
        let meta = file.metadata()?;
        Ok(Self {
            path: path.to_owned(),
            file,
            identity: (meta.dev(), meta.ino()),
            next_seq,
            prev,
            head,
            resume,
            unsettled: false,
            #[cfg(test)]
            cut_next_write: None,
        })
    }

    /// How the file stood against the kept head when it was opened.
    pub fn resume(&self) -> &Resume {
        &self.resume
    }

    /// Append one record. `fields` is what the event carried.
    ///
    /// If the path no longer names the file that is open — it was renamed
    /// by log rotation, or removed — a new file is created there and the
    /// chain goes on in it: its first record names the last record of the
    /// old file.
    pub fn append(
        &mut self,
        event: &str,
        fields: serde_json::Map<String, serde_json::Value>,
    ) -> io::Result<String> {
        if self.unsettled {
            // Before looking for a rotation: what the failed write left is
            // in the file that is open.
            self.settle()?;
        }
        self.follow_rotation()?;
        let record = serde_json::json!({
            "seq": self.next_seq,
            "prev": self.prev,
            "time_unix_ms": unix_ms(),
            "event": event,
            "fields": fields,
        });
        let line = record.to_string();
        // One write for the line and its newline, so that another process
        // reading the file does not see half of it.
        let mut bytes = Vec::with_capacity(line.len() + 1);
        bytes.extend_from_slice(line.as_bytes());
        bytes.push(b'\n');
        if let Err(e) = self.write_line(&bytes) {
            self.unsettled = true;
            return Err(e);
        }
        self.prev = line_digest(line.as_bytes());
        if let Some(head) = self.head.as_ref() {
            use std::os::unix::fs::FileExt;
            // Best effort. A head that could not be written is behind the
            // file, and the next start says that the two disagree.
            let _ = head.write_all_at(head_line(self.next_seq, &self.prev).as_bytes(), 0);
        }
        self.next_seq += 1;
        Ok(line)
    }

    /// Append a checkpoint: a record signed over its own sequence number
    /// and the digest of the record before it.
    pub fn append_checkpoint(&mut self, key: &CheckpointKey) -> io::Result<String> {
        let signature = key.0.sign(&checkpoint_message(self.next_seq, &self.prev));
        let mut fields = serde_json::Map::new();
        fields.insert("key".into(), key.public_hex().into());
        fields.insert("sig".into(), hex::encode(signature.to_bytes()).into());
        self.append(CHECKPOINT_EVENT, fields)
    }

    fn write_line(&mut self, bytes: &[u8]) -> io::Result<()> {
        #[cfg(test)]
        if let Some(octets) = self.cut_next_write.take() {
            self.file.write_all(&bytes[..octets])?;
            return Err(io::Error::other("no space left on device"));
        }
        self.file.write_all(bytes)
    }

    /// After a write that failed: end the part of a line it may have left,
    /// so that the next record starts a line of its own, and name that
    /// part as the line before — what [`open`](Self::open) does with a
    /// file that a crash left ending mid-line. Written straight after it,
    /// the next record would share its line: neither would be read, and
    /// the record after would name a line that is not in the file.
    fn settle(&mut self) -> io::Result<()> {
        if self.file.metadata()?.len() > 0 {
            let (_, prev, torn) = chain_position(&mut self.file)?;
            if torn {
                self.file.write_all(b"\n")?;
            }
            self.prev = prev;
        }
        self.unsettled = false;
        Ok(())
    }

    /// Sequence number of the next record.
    pub fn next_seq(&self) -> u64 {
        self.next_seq
    }

    fn follow_rotation(&mut self) -> io::Result<()> {
        let current = std::fs::metadata(&self.path)
            .ok()
            .map(|m| (m.dev(), m.ino()));
        if current == Some(self.identity) {
            return Ok(());
        }
        let file = open_append(&self.path)?;
        let meta = file.metadata()?;
        self.file = file;
        self.identity = (meta.dev(), meta.ino());
        Ok(())
    }
}

fn open_append(path: &Path) -> io::Result<File> {
    OpenOptions::new()
        .read(true)
        .append(true)
        .create(true)
        .mode(0o640)
        .open(path)
}

/// Where the chain in `file` stands: the next sequence number, the digest
/// the next record names, and whether the file ends in a partial line.
fn chain_position(file: &mut File) -> io::Result<(u64, String, bool)> {
    let len = file.metadata()?.len();
    if len == 0 {
        return Ok((1, GENESIS.to_owned(), false));
    }
    let start = len.saturating_sub(TAIL_BYTES);
    file.seek(SeekFrom::Start(start))?;
    let mut tail = Vec::new();
    file.read_to_end(&mut tail)?;
    let torn = tail.last() != Some(&b'\n');
    let body = if torn {
        &tail[..]
    } else {
        &tail[..tail.len() - 1]
    };
    let mut lines: Vec<&[u8]> = body.split(|b| *b == b'\n').collect();
    if start > 0 && lines.len() > 1 {
        // The first piece began mid-line.
        lines.remove(0);
    }
    let last = lines.last().copied().unwrap_or(&[]);
    let seq = lines
        .iter()
        .rev()
        .find_map(|line| parse_record(line).map(|r| r.seq))
        .unwrap_or(0);
    Ok((seq + 1, line_digest(last), torn))
}

struct Parsed {
    seq: u64,
    prev: String,
    /// The key and signature, hex, when the record is a checkpoint.
    checkpoint: Option<(String, String)>,
    /// For the record of a start that found the file ending somewhere other
    /// than where the node had left it: the head kept and the end found.
    resume_mismatch: Option<(String, String)>,
}

fn parse_record(line: &[u8]) -> Option<Parsed> {
    let value: serde_json::Value = serde_json::from_slice(line).ok()?;
    let checkpoint =
        (value.get("event").and_then(|e| e.as_str()) == Some(CHECKPOINT_EVENT)).then(|| {
            let field = |name| value["fields"][name].as_str().unwrap_or("").to_owned();
            (field("key"), field("sig"))
        });
    let resume_mismatch = (value.get("event").and_then(|e| e.as_str()) == Some(OPENED_EVENT)
        && value["fields"]["resume"].as_str() == Some(RESUME_MISMATCH))
    .then(|| {
        let field = |name| value["fields"][name].as_str().unwrap_or("?").to_owned();
        (field("expected_head"), field("found_head"))
    });
    Some(Parsed {
        seq: value.get("seq")?.as_u64()?,
        prev: value.get("prev")?.as_str()?.to_owned(),
        checkpoint,
        resume_mismatch,
    })
}

/// Why the checkpoint `record` does not stand under any of `keys`.
fn checkpoint_fault(record: &Parsed, keys: &[VerifyingKey]) -> Option<String> {
    let (key_hex, sig_hex) = record.checkpoint.as_ref()?;
    let Some(key) = keys.iter().find(|k| hex::encode(k.as_bytes()) == *key_hex) else {
        return Some(format!(
            "checkpoint {} is signed by a key that was not given ({key_hex})",
            record.seq
        ));
    };
    let signature = hex::decode(sig_hex)
        .ok()
        .and_then(|bytes| <[u8; 64]>::try_from(bytes).ok())
        .map(|bytes| Signature::from_bytes(&bytes));
    match signature {
        Some(sig)
            if key
                .verify(&checkpoint_message(record.seq, &record.prev), &sig)
                .is_ok() =>
        {
            None
        }
        _ => Some(format!(
            "checkpoint {}: the signature does not verify",
            record.seq
        )),
    }
}

/// Something wrong at one line of one file.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Issue {
    pub file: PathBuf,
    /// 1-based.
    pub line: u64,
    pub what: String,
}

/// What [`verify`] found.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Report {
    /// Lines that are records.
    pub records: u64,
    pub first_seq: Option<u64>,
    /// The last record: its sequence number and the digest of its line.
    /// Kept somewhere the file's writers cannot reach, this is what shows a
    /// file cut short or rewritten.
    pub head: Option<(u64, String)>,
    /// The first record does not start a chain: what came before it was not
    /// given. Not a fault in itself — it is what a rotated file looks like.
    pub starts_mid_chain: bool,
    /// Checkpoint records seen.
    pub checkpoints: u64,
    /// The last checkpoint whose signature stood under a given key, when
    /// keys were given: everything up to this sequence number is signed
    /// for.
    pub signed_through: Option<u64>,
    pub issues: Vec<Issue>,
}

impl Report {
    pub fn is_intact(&self) -> bool {
        self.issues.is_empty()
    }
}

/// Check the chain through `paths`, in the order given — oldest first, for
/// a rotated log. Checkpoint signatures are not checked.
pub fn verify(paths: &[PathBuf]) -> io::Result<Report> {
    verify_with_keys(paths, &[])
}

/// [`verify`], and every checkpoint must be signed by one of `keys` (when
/// any are given).
pub fn verify_with_keys(paths: &[PathBuf], keys: &[VerifyingKey]) -> io::Result<Report> {
    let mut report = Report::default();
    // What the next record has to name, and the number it has to carry.
    // `None` where it cannot be known: at the very start, or for the number
    // after a line that is not a record.
    let mut expect_prev: Option<String> = None;
    let mut expect_seq: Option<u64> = None;

    for path in paths {
        let reader = io::BufReader::new(File::open(path)?);
        for (index, line) in reader.split(b'\n').enumerate() {
            let line = line?;
            let mut issue = |what: String| {
                report.issues.push(Issue {
                    file: path.clone(),
                    line: index as u64 + 1,
                    what,
                })
            };
            let digest = line_digest(&line);
            let Some(record) = parse_record(&line) else {
                issue("not an audit record (damaged, or a write cut short)".into());
                expect_prev = Some(digest);
                expect_seq = None;
                continue;
            };
            match &expect_prev {
                Some(expected) if *expected != record.prev => issue(format!(
                    "record {} does not follow the line before it: that line was changed, \
                     or records between them were removed",
                    record.seq
                )),
                Some(_) => {}
                None => report.starts_mid_chain = record.prev != GENESIS,
            }
            if let Some(expected) = expect_seq {
                if record.seq != expected {
                    issue(format!(
                        "sequence number {} where {} was due",
                        record.seq, expected
                    ));
                }
            }
            if let Some((expected, found)) = &record.resume_mismatch {
                issue(format!(
                    "the start recorded as {} found the file ending at {found} where the node \
                     had last written {expected}: the end of the file was cut, changed or added \
                     to while the node was stopped (a power loss can do this too)",
                    record.seq
                ));
            }
            if record.checkpoint.is_some() {
                report.checkpoints += 1;
                if !keys.is_empty() {
                    match checkpoint_fault(&record, keys) {
                        Some(fault) => issue(fault),
                        None => report.signed_through = Some(record.seq),
                    }
                }
            }
            report.records += 1;
            report.first_seq.get_or_insert(record.seq);
            report.head = Some((record.seq, digest.clone()));
            expect_prev = Some(digest);
            expect_seq = Some(record.seq + 1);
        }
    }
    Ok(report)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn fields(n: u64) -> serde_json::Map<String, serde_json::Value> {
        let mut map = serde_json::Map::new();
        map.insert("ca".into(), "issuing-ca".into());
        map.insert("epoch".into(), n.into());
        map
    }

    fn write(path: &Path, count: u64) {
        let mut writer = ChainWriter::open(path).unwrap();
        for n in 0..count {
            writer.append("bundle_install", fields(n)).unwrap();
        }
    }

    fn lines(path: &Path) -> Vec<String> {
        std::fs::read_to_string(path)
            .unwrap()
            .lines()
            .map(str::to_owned)
            .collect()
    }

    fn put(path: &Path, lines: &[String]) {
        std::fs::write(path, lines.join("\n") + "\n").unwrap();
    }

    #[test]
    fn an_untouched_file_verifies_and_a_reopened_one_continues() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("audit.jsonl");
        write(&path, 3);
        write(&path, 2);
        let report = verify(std::slice::from_ref(&path)).unwrap();
        assert!(report.is_intact(), "{report:?}");
        assert_eq!(report.records, 5);
        assert_eq!(report.first_seq, Some(1));
        assert!(!report.starts_mid_chain);
        let all = lines(&path);
        assert_eq!(
            report.head,
            Some((5, line_digest(all[4].as_bytes()))),
            "the head is the last line's digest"
        );
        assert!(all[0].contains(GENESIS));
    }

    #[test]
    fn a_changed_record_and_a_removed_record_are_found() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("audit.jsonl");
        write(&path, 6);
        let original = lines(&path);

        // One character of record 3 changed: record 4 no longer follows it.
        let mut edited = original.clone();
        edited[2] = edited[2].replace("issuing-ca", "issuing-cb");
        put(&path, &edited);
        let report = verify(std::slice::from_ref(&path)).unwrap();
        assert_eq!(report.issues.len(), 1, "{report:?}");
        assert_eq!(report.issues[0].line, 4);

        // Record 3 removed: record 4 follows record 2, and the count skips.
        let mut removed = original.clone();
        removed.remove(2);
        put(&path, &removed);
        let report = verify(std::slice::from_ref(&path)).unwrap();
        assert_eq!(
            report.issues.iter().map(|i| i.line).collect::<Vec<_>>(),
            [3, 3]
        );
        assert!(report.issues[1].what.contains("sequence number 4 where 3"));

        // A record put in.
        let mut inserted = original.clone();
        inserted.insert(3, original[1].clone());
        put(&path, &inserted);
        assert!(!verify(std::slice::from_ref(&path)).unwrap().is_intact());

        // The end cut off is what the chain alone cannot show: the head is
        // how it shows.
        put(&path, &original[..4]);
        let cut = verify(std::slice::from_ref(&path)).unwrap();
        assert!(cut.is_intact());
        assert_eq!(cut.head.unwrap().0, 4);
    }

    #[test]
    fn checkpoints_sign_for_what_came_before_them() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("audit.jsonl");
        let key = CheckpointKey::from_seed([7; 32]);
        let other = CheckpointKey::from_seed([8; 32]);
        let mut writer = ChainWriter::open(&path).unwrap();
        writer.append("a", fields(1)).unwrap();
        writer.append("b", fields(2)).unwrap();
        writer.append_checkpoint(&key).unwrap();
        writer.append("c", fields(4)).unwrap();
        writer.append_checkpoint(&key).unwrap();
        writer.append("d", fields(6)).unwrap();
        drop(writer);
        let original = lines(&path);
        let paths = [path.clone()];

        let report = verify_with_keys(&paths, &[key.public()]).unwrap();
        assert!(report.is_intact(), "{report:?}");
        assert_eq!(report.checkpoints, 2);
        assert_eq!(report.signed_through, Some(5));
        assert_eq!(report.head.as_ref().unwrap().0, 6);

        // Without a key they are counted and not judged.
        let unchecked = verify(&paths).unwrap();
        assert!(unchecked.is_intact());
        assert_eq!((unchecked.checkpoints, unchecked.signed_through), (2, None));

        // Another key did not sign them.
        let wrong = verify_with_keys(&paths, &[other.public()]).unwrap();
        assert_eq!(wrong.issues.len(), 2, "{wrong:?}");
        assert_eq!(wrong.signed_through, None);

        // The file written again from record 2 on, by someone with another
        // key: the chain holds, and the signatures are what do not.
        let mut forger = {
            put(&path, &original[..1]);
            ChainWriter::open(&path).unwrap()
        };
        forger.append("b", fields(99)).unwrap();
        forger.append_checkpoint(&other).unwrap();
        drop(forger);
        assert!(verify(&paths).unwrap().is_intact());
        let forged = verify_with_keys(&paths, &[key.public()]).unwrap();
        assert_eq!(forged.issues.len(), 1, "{forged:?}");
        assert!(forged.issues[0].what.contains("a key that was not given"));

        // A genuine checkpoint moved to sign for other records.
        let mut moved = original.clone();
        moved[4] = moved[2].replace("\"seq\":3", "\"seq\":5");
        put(&path, &moved);
        let report = verify_with_keys(&paths, &[key.public()]).unwrap();
        assert!(
            report
                .issues
                .iter()
                .any(|i| i.what.contains("does not verify")),
            "{report:?}"
        );
    }

    #[test]
    fn checkpoint_keys_load_from_openssl_files() {
        use ed25519_dalek::pkcs8::{EncodePrivateKey, EncodePublicKey};
        let dir = tempfile::tempdir().unwrap();
        let key = CheckpointKey::from_seed([3; 32]);
        let private = dir.path().join("key.pem");
        let public = dir.path().join("pub.pem");
        std::fs::write(
            &private,
            key.0.to_pkcs8_pem(Default::default()).unwrap().as_bytes(),
        )
        .unwrap();
        std::fs::write(
            &public,
            key.public().to_public_key_pem(Default::default()).unwrap(),
        )
        .unwrap();
        assert_eq!(
            CheckpointKey::load(&private).unwrap().public_hex(),
            key.public_hex()
        );
        assert_eq!(load_checkpoint_public(&public).unwrap(), key.public());
        assert!(CheckpointKey::load(&public).is_err());
        assert!(load_checkpoint_public(&dir.path().join("absent")).is_err());
    }

    #[test]
    fn the_chain_goes_on_through_a_rotated_file() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("audit.jsonl");
        let rotated = dir.path().join("audit.jsonl.1");
        let mut writer = ChainWriter::open(&path).unwrap();
        writer.append("a", fields(1)).unwrap();
        writer.append("b", fields(2)).unwrap();
        std::fs::rename(&path, &rotated).unwrap();
        writer.append("c", fields(3)).unwrap();
        writer.append("d", fields(4)).unwrap();
        assert_eq!(lines(&rotated).len(), 2);
        assert_eq!(lines(&path).len(), 2);

        let both = verify(&[rotated.clone(), path.clone()]).unwrap();
        assert!(both.is_intact(), "{both:?}");
        assert_eq!(both.records, 4);

        // The newer file alone is a chain that starts in the middle.
        let newer = verify(std::slice::from_ref(&path)).unwrap();
        assert!(newer.is_intact());
        assert!(newer.starts_mid_chain);
        assert_eq!(newer.first_seq, Some(3));

        // In the wrong order the join does not hold.
        assert!(!verify(&[path, rotated]).unwrap().is_intact());
    }

    /// What a node writes at a start, as `hoike serve` does: the record of
    /// the start, saying how the file stood, and a checkpoint over it.
    fn start(path: &Path, head: &Path, key: &CheckpointKey) -> ChainWriter {
        let mut writer = ChainWriter::open_with_head(path, head).unwrap();
        let mut fields = serde_json::Map::new();
        if let Some(resume) = writer.resume().as_str() {
            fields.insert("resume".into(), resume.into());
        }
        if let Some((expected, found)) = writer.resume().mismatch() {
            fields.insert("expected_head".into(), expected.into());
            fields.insert("found_head".into(), found.into());
        }
        writer.append(OPENED_EVENT, fields).unwrap();
        writer.append_checkpoint(key).unwrap();
        writer
    }

    /// A start signs a checkpoint over everything in the file, and the file
    /// is whatever its last writer left. Records written into it while the
    /// node was stopped must not come out signed for and unremarked.
    #[test]
    fn a_file_changed_while_the_node_was_stopped_is_reported_by_the_next_start() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("audit.jsonl");
        let head = dir.path().join("audit-head");
        let key = CheckpointKey::from_seed([7; 32]);
        let paths = [path.clone()];

        let mut writer = start(&path, &head, &key);
        assert_eq!(writer.resume(), &Resume::New);
        writer.append("operator_login", fields(1)).unwrap();
        writer.append("bundle_install", fields(2)).unwrap();
        drop(writer);

        // Stopped and started with nobody in between: nothing to report.
        let mut writer = start(&path, &head, &key);
        assert_eq!(writer.resume(), &Resume::Continues);
        writer.append("operator_login", fields(3)).unwrap();
        writer.append("key_rotation", fields(4)).unwrap();
        drop(writer);
        let report = verify_with_keys(&paths, &[key.public()]).unwrap();
        assert!(report.is_intact(), "{report:?}");
        let left = report.head.clone().unwrap();

        // Someone who can write the file and has no key takes the last two
        // records out and puts one of their own in, chained.
        let original = lines(&path);
        put(&path, &original[..original.len() - 2]);
        ChainWriter::open(&path)
            .unwrap()
            .append("bundle_install", fields(99))
            .unwrap();
        assert!(verify(&paths).unwrap().is_intact(), "the chain alone holds");

        let writer = start(&path, &head, &key);
        let Resume::Mismatch { expected, found } = writer.resume().clone() else {
            panic!("{:?}", writer.resume());
        };
        assert_eq!(expected, left);
        assert_eq!(found.0, left.0 - 1);
        drop(writer);
        let report = verify_with_keys(&paths, &[key.public()]).unwrap();
        assert_eq!(report.issues.len(), 1, "{report:?}");
        assert!(
            report.issues[0].what.contains("while the node was stopped"),
            "{report:?}"
        );
        assert!(
            report.issues[0]
                .what
                .contains(&format!("{}:{}", left.0, left.1))
        );

        // The whole file written again, with no checkpoint in it.
        std::fs::remove_file(&path).unwrap();
        write(&path, 4);
        let writer = start(&path, &head, &key);
        assert!(matches!(writer.resume(), Resume::Mismatch { .. }));
        drop(writer);
        assert!(
            !verify_with_keys(&paths, &[key.public()])
                .unwrap()
                .is_intact()
        );
    }

    /// A file written before a head was kept is taken up as it is, and says
    /// so; from then on it is held to the head.
    #[test]
    fn a_file_with_no_head_kept_is_taken_up_and_then_held_to_one() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("audit.jsonl");
        let head = dir.path().join("audit-head");
        let key = CheckpointKey::from_seed([7; 32]);
        write(&path, 3);
        assert_eq!(
            ChainWriter::open(&path).unwrap().resume(),
            &Resume::Unchecked
        );
        let writer = start(&path, &head, &key);
        assert_eq!(writer.resume(), &Resume::NoHead);
        drop(writer);
        assert_eq!(start(&path, &head, &key).resume(), &Resume::Continues);
        let report = verify_with_keys(&[path], &[key.public()]).unwrap();
        assert!(report.is_intact(), "{report:?}");
        assert_eq!(
            std::fs::metadata(&head).unwrap().mode() & 0o777,
            0o600,
            "the head is the node's alone"
        );
    }

    /// Rotation is a rename, and the chain crosses it in the running
    /// writer's memory. A node that restarts before it has written to the
    /// new path — a restart in logrotate's `postrotate`, a signing pass on
    /// a host that is never left running — must not begin again at 1.
    #[test]
    fn the_chain_goes_on_through_a_rotation_and_a_restart() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("audit.jsonl");
        let rotated = dir.path().join("audit.jsonl.1");
        let head = dir.path().join("audit-head");
        let key = CheckpointKey::from_seed([7; 32]);

        let mut writer = start(&path, &head, &key);
        writer.append("bundle_install", fields(1)).unwrap();
        drop(writer);
        std::fs::rename(&path, &rotated).unwrap();

        let mut writer = start(&path, &head, &key);
        assert_eq!(writer.resume(), &Resume::NewFile);
        writer.append("bundle_install", fields(2)).unwrap();
        drop(writer);

        let both = verify_with_keys(&[rotated.clone(), path.clone()], &[key.public()]).unwrap();
        assert!(both.is_intact(), "{both:?}");
        assert_eq!(both.records, 6);
        assert_eq!(
            both.head.as_ref().unwrap().0,
            6,
            "numbered on from the old file"
        );

        // The new file alone is not a chain from the beginning: an audit
        // file removed between two runs cannot pass for a first one.
        let newer = verify(std::slice::from_ref(&path)).unwrap();
        assert!(newer.is_intact(), "{newer:?}");
        assert!(newer.starts_mid_chain);
        assert_eq!(newer.first_seq, Some(4));
        assert_eq!(start(&path, &head, &key).resume(), &Resume::Continues);
    }

    /// A write that fails part-way — a full disk — leaves part of a line
    /// and a writer that goes on. The record after it must be a line of
    /// its own: one damaged line is reported, and nothing else is lost.
    #[test]
    fn a_write_that_fails_part_way_costs_one_line() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("audit.jsonl");
        let mut writer = ChainWriter::open(&path).unwrap();
        writer.append("a", fields(1)).unwrap();
        writer.append("b", fields(2)).unwrap();
        writer.cut_next_write = Some(17);
        assert!(writer.append("lost", fields(3)).is_err());
        writer.append("c", fields(4)).unwrap();
        writer.append("d", fields(5)).unwrap();
        // One that fails before anything is written leaves nothing to end.
        writer.cut_next_write = Some(0);
        assert!(writer.append("lost", fields(6)).is_err());
        writer.append("e", fields(7)).unwrap();
        drop(writer);

        let all = lines(&path);
        assert_eq!(all.len(), 6, "{all:?}");
        assert_eq!(all[2].len(), 17);
        let report = verify(std::slice::from_ref(&path)).unwrap();
        assert_eq!(report.issues.len(), 1, "{report:?}");
        assert_eq!(report.issues[0].line, 3);
        assert_eq!(report.records, 5);
        assert_eq!(report.head.unwrap().0, 5);
    }

    #[test]
    fn a_paced_event_is_recorded_once_an_interval_with_the_count_between() {
        let paced = Paced::new();
        assert_eq!(paced.due(1000, 10), Some(0), "the first is recorded");
        for _ in 0..500 {
            assert_eq!(paced.due(1000, 10), None);
        }
        assert_eq!(paced.due(1009, 10), None);
        assert_eq!(paced.due(1010, 10), Some(501));
        assert_eq!(paced.due(1011, 10), None);
        // A clock set back passes events over; it does not open the gate.
        assert_eq!(paced.due(900, 10), None);
        assert_eq!(paced.due(1020, 10), Some(2));
    }

    #[test]
    fn a_checkpoint_key_others_can_read_is_said_to_be_exposed() {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("checkpoint.key");
        std::fs::write(&path, b"key").unwrap();
        let exposure = |mode: u32| {
            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(mode)).unwrap();
            checkpoint_key_exposure(&path)
        };
        assert_eq!(exposure(0o400), None);
        assert_eq!(exposure(0o600), None);
        for open in [0o440, 0o640, 0o644, 0o604, 0o620] {
            let said = exposure(open).unwrap_or_else(|| panic!("{open:o} passed"));
            assert!(said.contains(&format!("mode {open:04o}")), "{said}");
        }
        assert_eq!(checkpoint_key_exposure(&dir.path().join("absent")), None);
    }

    #[test]
    fn a_write_cut_short_is_kept_reported_and_written_past() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("audit.jsonl");
        write(&path, 2);
        let mut file = OpenOptions::new().append(true).open(&path).unwrap();
        file.write_all(b"{\"seq\":3,\"prev\":\"ab").unwrap();
        drop(file);

        write(&path, 2);
        let all = lines(&path);
        assert_eq!(all.len(), 5);
        let report = verify(&[path]).unwrap();
        assert_eq!(report.issues.len(), 1, "{report:?}");
        assert_eq!(report.issues[0].line, 3);
        assert_eq!(report.records, 4);
        assert_eq!(report.head.unwrap().0, 4);
    }
}
