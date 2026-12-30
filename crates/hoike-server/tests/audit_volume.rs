//! What requests can make a node write on the `audit` target.
//!
//! The OCSP listener takes requests from anyone. An audit record is a line
//! in a file that is kept and a lock every other record waits for, so an
//! event a client causes at will is recorded at a bounded pace, with the
//! number passed over; the request counters count every one.
//!
//! The pace is kept per process: one test.

mod support;

use std::sync::{Arc, Mutex};

use support::{cert_id, post, request, serve};
use tracing::field::{Field, Visit};
use tracing_subscriber::prelude::*;

/// Every event on the `audit` target: its `event` and its fields.
#[derive(Clone, Default)]
struct Audited(Arc<Mutex<Vec<(String, String)>>>);

#[derive(Default)]
struct Fields(String, String);

impl Visit for Fields {
    fn record_str(&mut self, field: &Field, value: &str) {
        if field.name() == "event" {
            self.0 = value.to_owned();
        }
        self.1.push_str(&format!("{}={value} ", field.name()));
    }
    fn record_u64(&mut self, field: &Field, value: u64) {
        self.1.push_str(&format!("{}={value} ", field.name()));
    }
    fn record_debug(&mut self, field: &Field, value: &dyn std::fmt::Debug) {
        self.1.push_str(&format!("{}={value:?} ", field.name()));
    }
}

impl<S: tracing::Subscriber> tracing_subscriber::Layer<S> for Audited {
    fn on_event(&self, event: &tracing::Event<'_>, _: tracing_subscriber::layer::Context<'_, S>) {
        if event.metadata().target() == "audit" {
            let mut fields = Fields::default();
            event.record(&mut fields);
            self.0.lock().unwrap().push((fields.0, fields.1));
        }
    }
}

impl Audited {
    fn of(&self, event: &str) -> Vec<String> {
        let all = self.0.lock().unwrap();
        all.iter()
            .filter(|(name, _)| name == event)
            .map(|(_, fields)| fields.clone())
            .collect()
    }
}

#[tokio::test]
async fn requests_do_not_set_the_pace_of_the_audit_trail() {
    let (app, _dir) = serve();
    let audited = Audited::default();
    let _guard =
        tracing::subscriber::set_default(tracing_subscriber::registry().with(audited.clone()));
    // Whatever loading the node recorded is not what is counted here.
    let before = audited.0.lock().unwrap().len();

    // Serials no bundle holds, of an issuer the node serves and of one it
    // does not: every one is answered `unauthorized`.
    for serial in 2..=200u8 {
        let issuer = if serial % 2 == 0 {
            "shared"
        } else {
            "elsewhere"
        };
        let body = post(&app, request(&cert_id(issuer, serial))).await;
        assert_eq!(body, hoike_core::UNAUTHORIZED);
    }
    // And one both blocks hold, asked for again and again.
    for _ in 0..200 {
        assert_eq!(post(&app, request(&cert_id("shared", 1))).await, b"stored");
    }

    let rejected = audited.of("request_rejected");
    let collisions = audited.of("routing_collision");
    assert!(
        (1..=2).contains(&rejected.len()),
        "199 rejected requests in one burst: {rejected:?}"
    );
    assert!(rejected[0].contains("serial=02"), "{rejected:?}");
    assert!(
        rejected[0].contains("unrecorded_since_last=0"),
        "{rejected:?}"
    );
    assert!(
        (1..=2).contains(&collisions.len()),
        "200 collisions in one burst: {collisions:?}"
    );
    let all = audited.0.lock().unwrap().len() - before;
    assert!(all <= 4, "{all} audit events for 399 requests");
}
