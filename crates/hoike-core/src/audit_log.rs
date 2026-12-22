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
//! file says where it should end. [`Report::head`] is the value to hold
//! somewhere else for that.

use std::fs::{File, OpenOptions};
use std::io::{self, BufRead, Read, Seek, SeekFrom, Write};
use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
use std::path::{Path, PathBuf};

use sha2::{Digest, Sha256};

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

/// Appends records to the audit file, continuing the chain already in it.
pub struct ChainWriter {
    path: PathBuf,
    file: File,
    /// (device, inode) of `file`, to notice the path being rotated away.
    identity: (u64, u64),
    next_seq: u64,
    prev: String,
}

impl ChainWriter {
    /// Open `path` for appending, creating it (mode 0640) if it is not
    /// there. A file that ends in a partial line, from a crash mid-write, is
    /// ended with a newline: the partial line stays, and `verify` reports it.
    pub fn open(path: &Path) -> io::Result<Self> {
        let mut file = open_append(path)?;
        let (next_seq, prev, torn) = chain_position(&mut file)?;
        if torn {
            file.write_all(b"\n")?;
        }
        let meta = file.metadata()?;
        Ok(Self {
            path: path.to_owned(),
            file,
            identity: (meta.dev(), meta.ino()),
            next_seq,
            prev,
        })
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
    ) -> io::Result<()> {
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
        self.file.write_all(&bytes)?;
        self.prev = line_digest(line.as_bytes());
        self.next_seq += 1;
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
}

fn parse_record(line: &[u8]) -> Option<Parsed> {
    let value: serde_json::Value = serde_json::from_slice(line).ok()?;
    Some(Parsed {
        seq: value.get("seq")?.as_u64()?,
        prev: value.get("prev")?.as_str()?.to_owned(),
    })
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
    pub issues: Vec<Issue>,
}

impl Report {
    pub fn is_intact(&self) -> bool {
        self.issues.is_empty()
    }
}

/// Check the chain through `paths`, in the order given — oldest first, for
/// a rotated log.
pub fn verify(paths: &[PathBuf]) -> io::Result<Report> {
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
