//! The audit stream on its own: every event on the `audit` target, written
//! as a chained record to the file named by `[audit] path`
//! (`hoike_core::audit_log`). The events still reach the diagnostic stream
//! as before; this is a second copy, with nothing else mixed in, that
//! `hoike audit verify` can check.
//!
//! The layer is installed once, at process start, before the configuration
//! is read. It writes nothing until [`open`] names the file.

use std::path::Path;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Mutex, OnceLock};

use hoike_core::audit_log::ChainWriter;
use tracing::field::{Field, Visit};
use tracing_subscriber::Layer;

static WRITER: OnceLock<Mutex<ChainWriter>> = OnceLock::new();
static RECORDS: AtomicU64 = AtomicU64::new(0);
static FAILURES: AtomicU64 = AtomicU64::new(0);

/// Start writing audit records to `path`, continuing the chain in it.
/// Called once, at startup; a second call is an error.
pub fn open(path: &Path) -> std::io::Result<()> {
    let writer = ChainWriter::open(path)?;
    WRITER
        .set(Mutex::new(writer))
        .map_err(|_| std::io::Error::other("the audit file is already open"))
}

/// Whether [`open`] has named a file.
pub fn is_open() -> bool {
    WRITER.get().is_some()
}

/// Records written, and records that could not be written, since start.
pub fn counts() -> (u64, u64) {
    (
        RECORDS.load(Ordering::Relaxed),
        FAILURES.load(Ordering::Relaxed),
    )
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
        let Some(writer) = WRITER.get() else {
            return;
        };
        let mut fields = Fields::default();
        event.record(&mut fields);
        let name = match fields.0.remove("event") {
            Some(serde_json::Value::String(name)) => name,
            Some(other) => other.to_string(),
            None => String::new(),
        };
        let written = writer
            .lock()
            .map_err(|_| std::io::Error::other("audit writer lock poisoned"))
            .and_then(|mut writer| writer.append(&name, fields.0));
        match written {
            Ok(()) => {
                RECORDS.fetch_add(1, Ordering::Relaxed);
            }
            Err(e) => {
                // Not through `tracing`: this runs inside it. The first
                // failure and every thousandth are said on stderr; all of
                // them are counted.
                if FAILURES.fetch_add(1, Ordering::Relaxed) % 1000 == 0 {
                    eprintln!("hoike: audit record not written to the audit file: {e}");
                }
            }
        }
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

    /// One test: the file is process-wide.
    #[test]
    fn audit_events_and_nothing_else_reach_the_file_in_a_chain() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("audit.jsonl");
        let subscriber = tracing_subscriber::registry().with(layer());
        tracing::subscriber::with_default(subscriber, || {
            crate::audit!(event = "before_open", "not written: no file yet");
            assert!(!is_open());
            open(&path).unwrap();
            assert!(open(&path).is_err());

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
        });

        let text = std::fs::read_to_string(&path).unwrap();
        let records: Vec<serde_json::Value> = text
            .lines()
            .map(|line| serde_json::from_str(line).unwrap())
            .collect();
        assert_eq!(records.len(), 2, "{text}");
        assert_eq!(records[0]["seq"], 1);
        assert_eq!(records[0]["event"], "bundle_install");
        assert_eq!(records[0]["fields"]["ca"], "issuing-ca");
        assert_eq!(records[0]["fields"]["epoch"], 7);
        assert_eq!(records[0]["fields"]["digest"], "ab12");
        assert_eq!(records[0]["fields"]["complete"], true);
        assert_eq!(records[0]["fields"]["message"], "bundle installed");
        assert_eq!(records[1]["event"], "request_rejected");
        assert_eq!(records[1]["fields"]["reason"], "Some(\"size\")");
        assert_eq!(counts().0, 2);

        let report = hoike_core::audit_log::verify(&[path]).unwrap();
        assert!(report.is_intact(), "{report:?}");
        assert_eq!(report.records, 2);
    }
}
