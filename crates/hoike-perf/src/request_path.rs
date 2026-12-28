//! The request path, in process.
//!
//! `load` measures what a client sees over a socket, and that is mostly the
//! kernel and the HTTP stack: a change to what the responder does for one
//! request disappears in it. This drives the responder's own router with no
//! socket in between and reports time and allocations per request.
//!
//! The figure includes the harness — building the request, axum's routing
//! and extractors, reading the body back — so the same loop also runs
//! against a router whose handlers answer with nothing. Both figures are
//! reported; the difference is the responder's own work.
//!
//! With more than one thread, each thread drives the same router on its own
//! core. Nothing here waits on I/O, so anything short of linear scaling is
//! the threads getting in each other's way: shared reference counts, locks,
//! the allocator.

use std::path::PathBuf;
use std::sync::{Arc, Barrier};
use std::time::{Duration, Instant};

use axum::Router;
use axum::body::{Body, Bytes};
use axum::http::{Method, Request, StatusCode, Uri, header};
use axum::routing::{get, post};
use base64::Engine;
use http_body_util::BodyExt;
use serde::Serialize;
use tower::ServiceExt;

use crate::alloc_count;
use crate::corpus::Corpus;
use crate::population::SplitMix;

/// A body this short is a bare `OCSPResponse` status: no signed answer.
const ERROR_RESPONSE_OCTETS: usize = 5;
/// The measured requests are timed in this many equal batches.
const BATCHES: u64 = 20;

#[derive(clap::Args)]
pub struct Args {
    /// Edge configuration written by `signer-pass --out`, its state
    /// directory initialised with `hoike init-state`.
    #[arg(long)]
    config: PathBuf,
    /// Request corpus written by `signer-pass --out`.
    #[arg(long)]
    corpus: PathBuf,
    /// `post` or `get`.
    #[arg(long, default_value = "post")]
    method: String,
    /// Threads, each driving the router on its own.
    #[arg(long, default_value_t = 1)]
    threads: usize,
    /// Measured requests per thread.
    #[arg(long, default_value_t = 1_000_000)]
    requests: u64,
    /// Requests per thread before measurement starts.
    #[arg(long, default_value_t = 100_000)]
    warmup: u64,
    /// Share of requests, in percent, for serials not in the bundle.
    #[arg(long, default_value_t = 0.0)]
    miss_percent: f64,
    /// Install the Prometheus recorder first, as `hoike serve` does. Needs a
    /// build with `--features metrics`.
    #[arg(long)]
    metrics: bool,
    /// Seed for request selection.
    #[arg(long, default_value_t = 1)]
    seed: u64,
    /// Write the result as JSON to this file.
    #[arg(long)]
    json: Option<PathBuf>,
}

#[derive(Serialize)]
struct Report {
    method: String,
    threads: usize,
    requests_per_thread: u64,
    miss_percent: f64,
    metrics: bool,
    entries: u64,
    signed_responses: u64,
    error_responses: u64,
    /// Mean size of a signed response body.
    signed_response_octets: f64,
    responder: Figures,
    /// The same loop against handlers that answer with nothing.
    harness: Figures,
}

#[derive(Serialize)]
struct Figures {
    /// Nanoseconds per request: the median of the batch means, all threads.
    ns_median: f64,
    /// The lowest batch mean: the cost with the least interference.
    ns_lowest: f64,
    /// Allocations per request, on the thread that served it.
    allocations: f64,
    /// Octets requested from the allocator per request.
    allocated_octets: f64,
    /// Requests per second, all threads together.
    throughput: f64,
}

/// One prepared request.
enum Payload {
    Post(Bytes),
    Get(Uri),
}

struct Plan {
    hits: Vec<Payload>,
    misses: Vec<Payload>,
    miss_fraction: f64,
}

#[derive(Default)]
struct Outcome {
    batch_ns: Vec<f64>,
    elapsed: Duration,
    allocations: u64,
    allocated_octets: u64,
    signed: u64,
    signed_octets: u64,
    errors: u64,
    http_errors: u64,
}

pub fn run(args: Args) -> Result<(), String> {
    let get = match args.method.as_str() {
        "post" => false,
        "get" => true,
        other => return Err(format!("unknown --method '{other}' (expected: post, get)")),
    };
    if args.threads == 0 || args.requests < BATCHES {
        return Err(format!(
            "--threads must be at least 1 and --requests at least {BATCHES}"
        ));
    }
    if !(0.0..=100.0).contains(&args.miss_percent) {
        return Err("--miss-percent is 0 to 100".into());
    }
    let corpus = Corpus::read(&args.corpus)?;
    if corpus.hits.is_empty() {
        return Err("the corpus holds no hit requests".into());
    }
    if args.miss_percent > 0.0 && corpus.misses.is_empty() {
        return Err("--miss-percent needs miss requests in the corpus".into());
    }
    let plan = Arc::new(Plan {
        hits: prepare(corpus.hits, get)?,
        misses: prepare(corpus.misses, get)?,
        miss_fraction: args.miss_percent / 100.0,
    });

    // The responder, built the way `hoike serve` builds it.
    let config = hoike_core::Config::from_file(&args.config).map_err(text)?;
    let guard = Arc::new(
        hoike_core::StateDirectoryLock::acquire(&config.storage.state_db).map_err(|e| {
            format!(
                "state directory {}: {e} (is a responder running on it?)",
                config.storage.state_db.display()
            )
        })?,
    );
    if args.metrics && !hoike_server::install_metrics() {
        return Err(
            "--metrics needs a build with the recorder: cargo build --release -p hoike-perf \
             --features metrics"
                .into(),
        );
    }
    let responder = hoike_core::ResponderState::load(config.clone(), guard).map_err(|e| {
        format!(
            "{e} (a new state directory needs `hoike init-state --config {}` once)",
            args.config.display()
        )
    })?;
    let entries = responder.total_entries();
    let state = hoike_server::AppState::new(responder, config)?;
    let router = hoike_server::build_router(state);

    alloc_count::enable();
    let harness = measure(&empty_router(), &plan, &args)?;
    let outcomes = measure(&router, &plan, &args)?;

    let signed: u64 = outcomes.iter().map(|o| o.signed).sum();
    let signed_octets: u64 = outcomes.iter().map(|o| o.signed_octets).sum();
    let errors: u64 = outcomes.iter().map(|o| o.errors).sum();
    let http_errors: u64 = outcomes.iter().map(|o| o.http_errors).sum();
    if http_errors > 0 {
        return Err(format!(
            "{http_errors} requests were not answered with HTTP 200"
        ));
    }
    if signed == 0 {
        return Err(
            "no request got a signed response: does the corpus belong to this bundle?".into(),
        );
    }
    let report = Report {
        method: args.method.clone(),
        threads: args.threads,
        requests_per_thread: args.requests,
        miss_percent: args.miss_percent,
        metrics: args.metrics,
        entries,
        signed_responses: signed,
        error_responses: errors,
        signed_response_octets: signed_octets as f64 / signed as f64,
        responder: figures(&outcomes, args.requests),
        harness: figures(&harness, args.requests),
    };
    print_report(&report);
    if let Some(path) = &args.json {
        let json = serde_json::to_string_pretty(&report).map_err(text)?;
        std::fs::write(path, json + "\n").map_err(|e| format!("{}: {e}", path.display()))?;
    }
    Ok(())
}

/// GET carries the request in the path: base64, then percent-encoded
/// (RFC 6960 appendix A.1). Encoded once, here.
fn prepare(requests: Vec<Vec<u8>>, get: bool) -> Result<Vec<Payload>, String> {
    requests
        .into_iter()
        .map(|der| {
            if !get {
                return Ok(Payload::Post(Bytes::from(der)));
            }
            let b64 = base64::engine::general_purpose::STANDARD.encode(&der);
            let path =
                percent_encoding::utf8_percent_encode(&b64, percent_encoding::NON_ALPHANUMERIC);
            format!("/{path}")
                .parse::<Uri>()
                .map(Payload::Get)
                .map_err(|e| format!("request path: {e}"))
        })
        .collect()
}

/// The responder's routes with handlers that take the same extractors and
/// answer with an empty body.
fn empty_router() -> Router {
    async fn post_nothing(_headers: axum::http::HeaderMap, _body: Bytes) -> StatusCode {
        StatusCode::OK
    }
    async fn get_nothing(axum::extract::Path(_path): axum::extract::Path<String>) -> StatusCode {
        StatusCode::OK
    }
    Router::new()
        .route("/", post(post_nothing))
        .route("/{*path}", get(get_nothing))
}

/// Run the warm-up and the measured requests on every thread at once.
fn measure(router: &Router, plan: &Arc<Plan>, args: &Args) -> Result<Vec<Outcome>, String> {
    let start = Arc::new(Barrier::new(args.threads));
    let mut handles = Vec::new();
    for id in 0..args.threads {
        let router = router.clone();
        let plan = Arc::clone(plan);
        let start = Arc::clone(&start);
        let seed = args
            .seed
            .wrapping_add(id as u64)
            .wrapping_mul(0x2545_F491_4F6C_DD1D);
        let (warmup, requests) = (args.warmup, args.requests);
        handles.push(std::thread::spawn(move || {
            drive(&router, &plan, &start, seed, warmup, requests)
        }));
    }
    handles
        .into_iter()
        .map(|handle| {
            handle
                .join()
                .map_err(|_| "a benchmark thread panicked".to_string())?
        })
        .collect()
}

fn drive(
    router: &Router,
    plan: &Plan,
    start: &Barrier,
    seed: u64,
    warmup: u64,
    requests: u64,
) -> Result<Outcome, String> {
    // No I/O and no timers: the request path uses neither.
    let runtime = tokio::runtime::Builder::new_current_thread()
        .build()
        .map_err(|e| format!("runtime: {e}"))?;
    runtime.block_on(async {
        let mut rng = SplitMix::new(seed);
        let mut outcome = Outcome::default();
        for _ in 0..warmup {
            exchange(router, plan, &mut rng).await?;
        }
        start.wait();

        let (allocations, octets) = alloc_count::thread_totals();
        let began = Instant::now();
        let per_batch = requests / BATCHES;
        let mut sent = 0;
        for batch in 0..BATCHES {
            // The last batch takes what the division left over.
            let count = if batch + 1 == BATCHES {
                requests - sent
            } else {
                per_batch
            };
            let batch_began = Instant::now();
            for _ in 0..count {
                let (status, body_len) = exchange(router, plan, &mut rng).await?;
                if status != StatusCode::OK {
                    outcome.http_errors += 1;
                } else if body_len <= ERROR_RESPONSE_OCTETS {
                    outcome.errors += 1;
                } else {
                    outcome.signed += 1;
                    outcome.signed_octets += body_len as u64;
                }
            }
            outcome
                .batch_ns
                .push(batch_began.elapsed().as_nanos() as f64 / count as f64);
            sent += count;
        }
        outcome.elapsed = began.elapsed();
        let (allocations_after, octets_after) = alloc_count::thread_totals();
        outcome.allocations = allocations_after - allocations;
        outcome.allocated_octets = octets_after - octets;
        Ok(outcome)
    })
}

/// One request through the router, and its whole response body.
async fn exchange(
    router: &Router,
    plan: &Plan,
    rng: &mut SplitMix,
) -> Result<(StatusCode, usize), String> {
    let payload = if plan.miss_fraction > 0.0 && rng.next_f64() < plan.miss_fraction {
        &plan.misses[rng.below(plan.misses.len() as u64) as usize]
    } else {
        &plan.hits[rng.below(plan.hits.len() as u64) as usize]
    };
    let request = match payload {
        Payload::Post(der) => Request::builder()
            .method(Method::POST)
            .uri(Uri::from_static("/"))
            .header(header::CONTENT_TYPE, "application/ocsp-request")
            .body(Body::from(der.clone())),
        Payload::Get(uri) => Request::builder()
            .method(Method::GET)
            .uri(uri.clone())
            .body(Body::empty()),
    }
    .map_err(text)?;
    // The clone is what the HTTP server does for every request it hands to
    // the router.
    let response = match router.clone().oneshot(request).await {
        Ok(response) => response,
        Err(never) => match never {},
    };
    let status = response.status();
    let body = response
        .into_body()
        .collect()
        .await
        .map_err(text)?
        .to_bytes();
    Ok((status, body.len()))
}

fn figures(outcomes: &[Outcome], requests_per_thread: u64) -> Figures {
    let mut batches: Vec<f64> = outcomes
        .iter()
        .flat_map(|o| o.batch_ns.iter().copied())
        .collect();
    batches.sort_by(f64::total_cmp);
    let requests = (requests_per_thread * outcomes.len() as u64) as f64;
    Figures {
        ns_median: batches[batches.len() / 2],
        ns_lowest: batches[0],
        allocations: outcomes.iter().map(|o| o.allocations).sum::<u64>() as f64 / requests,
        allocated_octets: outcomes.iter().map(|o| o.allocated_octets).sum::<u64>() as f64
            / requests,
        throughput: outcomes
            .iter()
            .map(|o| requests_per_thread as f64 / o.elapsed.as_secs_f64().max(1e-9))
            .sum(),
    }
}

fn print_report(r: &Report) {
    println!(
        "Request path ({}, {} thread(s), {} requests each, {:.0} % misses, metrics {}): {} entries",
        r.method,
        r.threads,
        r.requests_per_thread,
        r.miss_percent,
        if r.metrics { "on" } else { "off" },
        r.entries
    );
    let line = |name: &str, f: &Figures| {
        println!(
            "  {name:<18} {:>8.0} ns/request (lowest batch {:>6.0})  {:>6.1} allocations  {:>8.0} octets  {:>10.0} requests/s",
            f.ns_median, f.ns_lowest, f.allocations, f.allocated_octets, f.throughput
        );
    };
    line("responder", &r.responder);
    line("harness alone", &r.harness);
    println!(
        "  {:<18} {:>8.0} ns/request                        {:>6.1} allocations  {:>8.0} octets",
        "responder's own",
        r.responder.ns_median - r.harness.ns_median,
        r.responder.allocations - r.harness.allocations,
        r.responder.allocated_octets - r.harness.allocated_octets
    );
    println!(
        "  responses: {} signed ({:.0} octets each), {} errors",
        r.signed_responses, r.signed_response_octets, r.error_responses
    );
}

fn text(e: impl std::fmt::Display) -> String {
    e.to_string()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn figures_take_the_median_and_the_lowest_batch() {
        let outcome = |batch_ns: Vec<f64>, millis: u64| Outcome {
            batch_ns,
            elapsed: Duration::from_millis(millis),
            allocations: 300,
            allocated_octets: 6_000,
            ..Outcome::default()
        };
        let f = figures(
            &[
                outcome(vec![30.0, 10.0], 500),
                outcome(vec![20.0, 40.0], 250),
            ],
            100,
        );
        assert_eq!((f.ns_lowest, f.ns_median), (10.0, 30.0));
        // 600 allocations and 12,000 octets over 200 requests.
        assert_eq!((f.allocations, f.allocated_octets), (3.0, 60.0));
        // 100 requests in 0.5 s and 100 in 0.25 s.
        assert_eq!(f.throughput, 600.0);
    }

    #[test]
    fn a_get_request_is_a_path_the_responder_decodes() {
        let der = vec![0x30, 0x03, 0xfb, 0xff, 0x3e];
        let prepared = prepare(vec![der.clone()], true).unwrap();
        let Payload::Get(uri) = &prepared[0] else {
            panic!("expected a GET payload");
        };
        let path = uri.path().strip_prefix('/').unwrap();
        assert_eq!(hoike_core::decode_get_path(path).unwrap(), der);
    }
}
