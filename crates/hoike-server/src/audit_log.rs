//! The audit stream on its own: every event on the `audit` target, written
//! as a chained record to the file named by `[audit] path`
//! (`hoike_core::audit_log`). The events still reach the diagnostic stream
//! as before; this is a second copy, with nothing else mixed in, that
//! `hoike audit verify` can check.
//!
//! The layer is installed once, at process start, before the configuration
//! is read. It writes nothing until [`open`] names the file.
//!
//! Two additions, each off unless asked for. With a checkpoint key the node
//! signs for what it has written ([`checkpoint`]). With a journal socket
//! every record, exactly as it is in the file, is also handed to journald
//! under the identifier [`JOURNAL_IDENTIFIER`], which is how the records
//! leave the host: the chain a collector receives can be checked there.

use std::os::unix::net::UnixDatagram;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Mutex, OnceLock};

use hoike_core::audit_log::{ChainWriter, CheckpointKey, Resume};
use tracing::field::{Field, Visit};
use tracing_subscriber::Layer;

/// journald's socket for structured entries.
pub const JOURNAL_SOCKET: &str = "/run/systemd/journal/socket";
/// `SYSLOG_IDENTIFIER` of the records: `journalctl -t hoike-audit`.
pub const JOURNAL_IDENTIFIER: &str = "hoike-audit";

struct Sink {
    writer: ChainWriter,
    key: Option<CheckpointKey>,
    /// Records since the last checkpoint.
    unsigned: u64,
    journal: Option<(UnixDatagram, PathBuf)>,
}

static SINK: OnceLock<Mutex<Sink>> = OnceLock::new();
static RECORDS: AtomicU64 = AtomicU64::new(0);
static FAILURES: AtomicU64 = AtomicU64::new(0);
static CHECKPOINTS: AtomicU64 = AtomicU64::new(0);
static JOURNAL_FAILURES: AtomicU64 = AtomicU64::new(0);

/// What [`open`] is given besides the file.
#[derive(Default)]
pub struct Options {
    /// Sign checkpoints with this key.
    pub checkpoint_key: Option<CheckpointKey>,
    /// Also hand every record to journald at this socket.
    pub journal_socket: Option<PathBuf>,
    /// Keep the head of the chain in this file, and hold the audit file to
    /// it at the next start (`ChainWriter::open_with_head`).
    pub head_file: Option<PathBuf>,
}

/// Start writing audit records to `path`, continuing the chain in it.
/// Called once, at startup; a second call is an error. A journal socket
/// that is not there is an error too: a node told to send its records to
/// journald and unable to does not start.
///
/// Returns how the file stood against the head kept of it, for the caller
/// to put in the record of this start.
pub fn open(path: &Path, options: Options) -> std::io::Result<Resume> {
    let journal = match options.journal_socket {
        Some(socket) => {
            if !socket.exists() {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::NotFound,
                    format!("no journald socket at {}", socket.display()),
                ));
            }
            Some((journal_socket()?, socket))
        }
        None => None,
    };
    let writer = match options.head_file.as_deref() {
        Some(head) => ChainWriter::open_with_head(path, head)?,
        None => ChainWriter::open(path)?,
    };
    let resume = writer.resume().clone();
    let sink = Sink {
        writer,
        key: options.checkpoint_key,
        unsigned: 0,
        journal,
    };
    SINK.set(Mutex::new(sink))
        .map_err(|_| std::io::Error::other("the audit file is already open"))?;
    Ok(resume)
}

/// Whether [`open`] has named a file.
pub fn is_open() -> bool {
    SINK.get().is_some()
}

/// Since start.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Counts {
    /// Records written to the file.
    pub records: u64,
    /// Records that could not be written to the file.
    pub failures: u64,
    /// Checkpoints signed and written.
    pub checkpoints: u64,
    /// Records written to the file that journald did not take.
    pub journal_failures: u64,
}

pub fn counts() -> Counts {
    Counts {
        records: RECORDS.load(Ordering::Relaxed),
        failures: FAILURES.load(Ordering::Relaxed),
        checkpoints: CHECKPOINTS.load(Ordering::Relaxed),
        journal_failures: JOURNAL_FAILURES.load(Ordering::Relaxed),
    }
}

/// Sign for the records written since the last checkpoint. Does nothing
/// without a key, or when there is nothing new to sign for. Called at
/// startup — which signs for whatever an earlier run left unsigned — and
/// then on a timer.
pub fn checkpoint() {
    let Some(sink) = SINK.get() else { return };
    let Ok(mut sink) = sink.lock() else { return };
    let sink = &mut *sink;
    let Some(key) = sink.key.as_ref() else { return };
    if sink.unsigned == 0 {
        return;
    }
    let written = sink.writer.append_checkpoint(key);
    if written.is_ok() {
        sink.unsigned = 0;
        CHECKPOINTS.fetch_add(1, Ordering::Relaxed);
    }
    sink.finish(written);
}

impl Sink {
    /// Count a write, and pass a written line on to journald.
    fn finish(&mut self, written: std::io::Result<String>) {
        let line = match written {
            Ok(line) => line,
            Err(e) => {
                // Not through `tracing`: this may run inside it. The first
                // failure and every thousandth are said on stderr; all of
                // them are counted.
                if FAILURES.fetch_add(1, Ordering::Relaxed) % 1000 == 0 {
                    eprintln!("hoike: audit record not written to the audit file: {e}");
                }
                return;
            }
        };
        RECORDS.fetch_add(1, Ordering::Relaxed);
        let Some((socket, path)) = self.journal.as_ref() else {
            return;
        };
        // One entry per record: the record is one line, so the plain
        // `FIELD=value` form holds it. Priority 5 is "notice".
        if let Err(e) = hand_to_journal(socket, path, &line) {
            if JOURNAL_FAILURES.fetch_add(1, Ordering::Relaxed) % 1000 == 0 {
                eprintln!("hoike: audit record not handed to journald: {e}");
            }
        }
    }
}

/// The socket records are handed to journald on.
///
/// Not one that waits. A datagram to a socket whose queue is full blocks
/// the sender until the reader takes one, and the sender here holds the
/// audit file's lock on the thread that raised the event: a journald that
/// stopped reading would stop every thread with something to record, the
/// ones answering requests among them. A record journald has no room for
/// is counted as not handed over; it is in the file.
fn journal_socket() -> std::io::Result<UnixDatagram> {
    let socket = UnixDatagram::unbound()?;
    socket.set_nonblocking(true)?;
    Ok(socket)
}

/// Hand one record to journald at `path`.
fn hand_to_journal(socket: &UnixDatagram, path: &Path, line: &str) -> std::io::Result<()> {
    let entry = format!("PRIORITY=5\nSYSLOG_IDENTIFIER={JOURNAL_IDENTIFIER}\nMESSAGE={line}\n");
    socket.send_to(entry.as_bytes(), path).map(|_| ())
}

/// The layer to add to the process's subscriber. It takes events on the
/// `audit` target only.
pub fn layer<S>() -> impl Layer<S>
where
    S: tracing::Subscriber + for<'a> tracing_subscriber::registry::LookupSpan<'a>,
{
    AuditLayer.with_filter(
        tracing_subscriber::filter::filter_fn(|meta| meta.target() == "audit")
            .with_max_level_hint(tracing::Level::INFO),
    )
}

struct AuditLayer;

impl<S: tracing::Subscriber> Layer<S> for AuditLayer {
    fn on_event(
        &self,
        event: &tracing::Event<'_>,
        _ctx: tracing_subscriber::layer::Context<'_, S>,
    ) {
        let Some(sink) = SINK.get() else {
            return;
        };
        let mut fields = Fields::default();
        event.record(&mut fields);
        let name = match fields.0.remove("event") {
            Some(serde_json::Value::String(name)) => name,
            Some(other) => other.to_string(),
            None => String::new(),
        };
        let Ok(mut sink) = sink.lock() else {
            FAILURES.fetch_add(1, Ordering::Relaxed);
            return;
        };
        let written = sink.writer.append(&name, fields.0);
        if written.is_ok() {
            sink.unsigned += 1;
        }
        sink.finish(written);
    }
}

#[derive(Default)]
struct Fields(serde_json::Map<String, serde_json::Value>);

impl Visit for Fields {
    fn record_str(&mut self, field: &Field, value: &str) {
        self.0.insert(field.name().into(), value.into());
    }
    fn record_u64(&mut self, field: &Field, value: u64) {
        self.0.insert(field.name().into(), value.into());
    }
    fn record_i64(&mut self, field: &Field, value: i64) {
        self.0.insert(field.name().into(), value.into());
    }
    fn record_bool(&mut self, field: &Field, value: bool) {
        self.0.insert(field.name().into(), value.into());
    }
    fn record_f64(&mut self, field: &Field, value: f64) {
        self.0.insert(field.name().into(), value.into());
    }
    fn record_debug(&mut self, field: &Field, value: &dyn std::fmt::Debug) {
        self.0
            .insert(field.name().into(), format!("{value:?}").into());
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tracing_subscriber::prelude::*;

    /// journald reads its socket when it can. While it does not — stopped,
    /// hung, or its socket held open by systemd with nothing behind it —
    /// the socket's queue fills, and a record handed over then must fail,
    /// not wait: the hand-over is made under the audit file's lock, on the
    /// thread that raised the event.
    #[test]
    fn a_journal_that_is_not_reading_does_not_hold_the_writer() {
        let dir = tempfile::tempdir().unwrap();
        let socket_path = dir.path().join("journal.socket");
        // Bound and never read.
        let _journal = UnixDatagram::bind(&socket_path).unwrap();
        let (done, outcome) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            let socket = journal_socket().unwrap();
            let line = "x".repeat(4096);
            // Far more than a socket queues.
            let refused =
                (0..100_000).find_map(|_| hand_to_journal(&socket, &socket_path, &line).err());
            let _ = done.send(refused.map(|e| e.kind()));
        });
        let refused = outcome
            .recv_timeout(std::time::Duration::from_secs(20))
            .expect("the hand-over waits for journald to read");
        assert_eq!(refused, Some(std::io::ErrorKind::WouldBlock));
    }

    /// One test: the file is process-wide.
    #[test]
    fn audit_events_and_nothing_else_reach_the_file_in_a_chain() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("audit.jsonl");
        // Stands in for journald.
        let socket_path = dir.path().join("journal.socket");
        let journal = UnixDatagram::bind(&socket_path).unwrap();
        journal.set_nonblocking(true).unwrap();
        let key = CheckpointKey::from_seed([5; 32]);
        let public = key.public();

        let subscriber = tracing_subscriber::registry().with(layer());
        tracing::subscriber::with_default(subscriber, || {
            crate::audit!(event = "before_open", "not written: no file yet");
            assert!(!is_open());
            checkpoint();
            let absent = Options {
                journal_socket: Some(dir.path().join("no.socket")),
                ..Options::default()
            };
            assert!(open(&path, absent).is_err(), "no journald, no start");
            assert!(!is_open());
            let options = Options {
                checkpoint_key: Some(key),
                journal_socket: Some(socket_path.clone()),
                head_file: None,
            };
            open(&path, options).unwrap();
            assert!(open(&path, Options::default()).is_err());
            checkpoint();
            assert_eq!(counts().checkpoints, 0, "nothing to sign for yet");

            crate::audit!(
                event = "bundle_install",
                ca = "issuing-ca",
                epoch = 7u64,
                digest = %"ab12",
                complete = true,
                "bundle installed"
            );
            tracing::info!(ca = "issuing-ca", "a diagnostic line");
            tracing::warn!(target: "audit", event = "request_rejected", reason = ?Some("size"), "refused");
            checkpoint();
            checkpoint();
        });

        let text = std::fs::read_to_string(&path).unwrap();
        let records: Vec<serde_json::Value> = text
            .lines()
            .map(|line| serde_json::from_str(line).unwrap())
            .collect();
        assert_eq!(records.len(), 3, "{text}");
        assert_eq!(records[2]["event"], "audit_checkpoint");
        assert_eq!(records[0]["seq"], 1);
        assert_eq!(records[0]["event"], "bundle_install");
        assert_eq!(records[0]["fields"]["ca"], "issuing-ca");
        assert_eq!(records[0]["fields"]["epoch"], 7);
        assert_eq!(records[0]["fields"]["digest"], "ab12");
        assert_eq!(records[0]["fields"]["complete"], true);
        assert_eq!(records[0]["fields"]["message"], "bundle installed");
        assert_eq!(records[1]["event"], "request_rejected");
        assert_eq!(records[1]["fields"]["reason"], "Some(\"size\")");
        assert_eq!(
            counts(),
            Counts {
                records: 3,
                failures: 0,
                checkpoints: 1,
                journal_failures: 0
            }
        );

        let report = hoike_core::audit_log::verify_with_keys(&[path], &[public]).unwrap();
        assert!(report.is_intact(), "{report:?}");
        assert_eq!(report.records, 3);
        assert_eq!(report.signed_through, Some(3));

        // journald was handed the same three lines, in order.
        let mut buffer = [0u8; 4096];
        for line in text.lines() {
            let n = journal.recv(&mut buffer).unwrap();
            assert_eq!(
                std::str::from_utf8(&buffer[..n]).unwrap(),
                format!("PRIORITY=5\nSYSLOG_IDENTIFIER=hoike-audit\nMESSAGE={line}\n")
            );
        }
        assert!(journal.recv(&mut buffer).is_err(), "and nothing else");

        // journald gone: the file still gets the record, and it is counted.
        drop(journal);
        std::fs::remove_file(&socket_path).unwrap();
        let subscriber = tracing_subscriber::registry().with(layer());
        tracing::subscriber::with_default(subscriber, || {
            crate::audit!(event = "bundle_install", "journald is away");
        });
        assert_eq!(counts().records, 4);
        assert_eq!(counts().journal_failures, 1);
    }
}
