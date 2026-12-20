//! An open-loop OCSP load driver.
//!
//! Request `i` is *due* at `start + i / rate`, whatever the server is doing.
//! Latency is counted from that instant. A closed-loop driver (send, wait,
//! send) slows down with the server and so never records the requests that a
//! stall would have delayed; this one does.
//!
//! The schedule is kept by one dedicated thread, not by async timers: the
//! runtime's timer has millisecond resolution and rounds up, which would add
//! up to a millisecond to every measurement. The thread releases one permit
//! at each due instant and a waiting connection takes it.
//!
//! `--rate 0` switches to closed-loop, which is the right tool for one
//! thing only: finding the saturation throughput to pick open-loop rates from.
//!
//! Limits of this slice: HTTP/1.1 keep-alive over plain TCP. No TLS and no
//! HTTP/2 yet.

use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use base64::Engine;
use http_body_util::{BodyExt, Full};
use hyper::Request;
use hyper::body::Bytes;
use hyper::client::conn::http1::SendRequest;
use hyper_util::rt::TokioIo;
use serde::Serialize;
use std::time::Instant;
use tokio::net::TcpStream;
use tokio::sync::Semaphore;

use crate::corpus::Corpus;
use crate::population::SplitMix;

/// A body this short is a bare `OCSPResponse` status (`unauthorized`,
/// `tryLater`, ...): the responder had no signed answer.
const ERROR_RESPONSE_OCTETS: usize = 5;

#[derive(clap::Args)]
pub struct Args {
    /// Responder address, `host:port`.
    #[arg(long, default_value = "127.0.0.1:2560")]
    target: String,
    /// Request corpus written by `signer-pass --out`.
    #[arg(long)]
    corpus: PathBuf,
    /// Requests per second. 0 = closed loop, as fast as the connections go.
    #[arg(long, default_value_t = 1000.0)]
    rate: f64,
    /// Measured seconds, after the warm-up.
    #[arg(long, default_value_t = 30)]
    duration: u64,
    /// Seconds of load before measurement starts.
    #[arg(long, default_value_t = 5)]
    warmup: u64,
    /// Keep-alive connections.
    #[arg(long, default_value_t = 16)]
    connections: usize,
    /// `post` or `get`.
    #[arg(long, default_value = "post")]
    method: String,
    /// Share of requests, in percent, for serials not in the bundle.
    #[arg(long, default_value_t = 0.0)]
    miss_percent: f64,
    /// Zipf exponent for choosing among hits. 0 = uniform.
    #[arg(long, default_value_t = 0.0)]
    zipf: f64,
    /// Seed for request selection.
    #[arg(long, default_value_t = 1)]
    seed: u64,
    /// Driver threads.
    #[arg(long, default_value_t = 2)]
    threads: usize,
    /// Write the result as JSON to this file.
    #[arg(long)]
    json: Option<PathBuf>,
}

#[derive(Serialize)]
struct Report {
    mode: &'static str,
    method: String,
    target_rate: f64,
    achieved_rate: f64,
    duration_secs: f64,
    connections: usize,
    miss_percent: f64,
    zipf: f64,
    requests: u64,
    signed_responses: u64,
    error_responses: u64,
    http_errors: u64,
    transport_errors: u64,
    /// Microseconds, from the instant the request was due (open loop) or
    /// sent (closed loop).
    latency_us: Latency,
}

#[derive(Serialize, Default)]
struct Latency {
    p50: u64,
    p90: u64,
    p99: u64,
    p999: u64,
    max: u64,
    mean: u64,
}

/// What every worker shares.
struct Plan {
    host: String,
    get: bool,
    hits: Vec<Bytes>,
    misses: Vec<Bytes>,
    /// Cumulative Zipf weights over `hits`; empty for uniform choice.
    zipf_cdf: Vec<f64>,
    miss_fraction: f64,
    /// `None` in closed-loop mode.
    interval: Option<Duration>,
    start: Instant,
    measure_from: Instant,
    end: Instant,
    next: AtomicU64,
    /// One permit per due request, released by the pacer thread.
    gate: Semaphore,
}

#[derive(Default)]
struct Tally {
    latencies_us: Vec<u32>,
    signed: u64,
    error_responses: u64,
    http_errors: u64,
    transport_errors: u64,
}

pub fn run(args: Args) -> Result<(), String> {
    let get = match args.method.as_str() {
        "post" => false,
        "get" => true,
        other => return Err(format!("unknown --method '{other}' (expected: post, get)")),
    };
    if args.connections == 0 || args.duration == 0 {
        return Err("--connections and --duration must be at least 1".into());
    }
    if !(0.0..=100.0).contains(&args.miss_percent) || args.rate < 0.0 || args.zipf < 0.0 {
        return Err("--miss-percent is 0 to 100; --rate and --zipf are not negative".into());
    }
    let corpus = Corpus::read(&args.corpus)?;
    if corpus.hits.is_empty() {
        return Err("the corpus holds no hit requests".into());
    }
    if args.miss_percent > 0.0 && corpus.misses.is_empty() {
        return Err("--miss-percent needs miss requests in the corpus".into());
    }
    // GET carries the request in the path: base64, then percent-encoded
    // (RFC 6960 appendix A.1). Encoded once, here.
    let prepare = |requests: Vec<Vec<u8>>| -> Vec<Bytes> {
        requests
            .into_iter()
            .map(|der| {
                if get {
                    let b64 = base64::engine::general_purpose::STANDARD.encode(&der);
                    let path = percent_encoding::utf8_percent_encode(
                        &b64,
                        percent_encoding::NON_ALPHANUMERIC,
                    );
                    Bytes::from(format!("/{path}"))
                } else {
                    Bytes::from(der)
                }
            })
            .collect()
    };
    let hits = prepare(corpus.hits);
    let misses = prepare(corpus.misses);
    let zipf_cdf = zipf_cdf(hits.len(), args.zipf);

    let runtime = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(args.threads.max(1))
        .enable_all()
        .build()
        .map_err(|e| format!("runtime: {e}"))?;
    let tallies = runtime.block_on(async {
        let start = Instant::now() + Duration::from_millis(200);
        let measure_from = start + Duration::from_secs(args.warmup);
        let plan = Arc::new(Plan {
            host: args.target.clone(),
            get,
            hits,
            misses,
            zipf_cdf,
            miss_fraction: args.miss_percent / 100.0,
            interval: (args.rate > 0.0).then(|| Duration::from_secs_f64(1.0 / args.rate)),
            start,
            measure_from,
            end: measure_from + Duration::from_secs(args.duration),
            next: AtomicU64::new(0),
            gate: Semaphore::new(0),
        });
        if let Some(interval) = plan.interval {
            let plan = Arc::clone(&plan);
            std::thread::spawn(move || pace(&plan, interval));
        }
        let mut workers = Vec::new();
        for id in 0..args.connections {
            let plan = Arc::clone(&plan);
            let seed = args
                .seed
                .wrapping_add(id as u64)
                .wrapping_mul(0x2545_F491_4F6C_DD1D);
            workers.push(tokio::spawn(worker(plan, seed)));
        }
        let mut tallies = Vec::new();
        for handle in workers {
            tallies.push(handle.await.map_err(|e| format!("worker: {e}"))?);
        }
        Ok::<_, String>(tallies)
    })?;

    let mut total = Tally::default();
    for tally in tallies {
        total.latencies_us.extend(tally.latencies_us);
        total.signed += tally.signed;
        total.error_responses += tally.error_responses;
        total.http_errors += tally.http_errors;
        total.transport_errors += tally.transport_errors;
    }
    if total.latencies_us.is_empty() {
        return Err(format!(
            "no request completed ({} transport errors): is a responder listening on {}?",
            total.transport_errors, args.target
        ));
    }
    total.latencies_us.sort_unstable();
    let requests = total.latencies_us.len() as u64;
    let report = Report {
        mode: if args.rate > 0.0 {
            "open-loop"
        } else {
            "closed-loop"
        },
        method: args.method.clone(),
        target_rate: args.rate,
        achieved_rate: requests as f64 / args.duration as f64,
        duration_secs: args.duration as f64,
        connections: args.connections,
        miss_percent: args.miss_percent,
        zipf: args.zipf,
        requests,
        signed_responses: total.signed,
        error_responses: total.error_responses,
        http_errors: total.http_errors,
        transport_errors: total.transport_errors,
        latency_us: summarize(&total.latencies_us),
    };
    print_report(&report);
    if let Some(path) = &args.json {
        let json = serde_json::to_string_pretty(&report).map_err(|e| e.to_string())?;
        std::fs::write(path, json + "\n").map_err(|e| format!("{}: {e}", path.display()))?;
    }
    Ok(())
}

async fn worker(plan: Arc<Plan>, seed: u64) -> Tally {
    let mut rng = SplitMix::new(seed);
    let mut tally = Tally::default();
    let mut sender: Option<SendRequest<Full<Bytes>>> = None;
    loop {
        // Open loop: wait for the pacer to release a request, then claim
        // the oldest unclaimed slot. A connection that was busy when its
        // slot came due sends late, and the lateness is measured.
        let due = match plan.interval {
            Some(interval) => {
                match plan.gate.acquire().await {
                    Ok(permit) => permit.forget(),
                    Err(_) => break,
                }
                let slot = plan.next.fetch_add(1, Ordering::Relaxed);
                plan.start + interval.mul_f64(slot as f64)
            }
            None => {
                let now = Instant::now();
                if now >= plan.end {
                    break;
                }
                now
            }
        };

        let payload = choose(&plan, &mut rng);
        let outcome = exchange(&plan, &mut sender, payload).await;
        let finished = Instant::now();
        if due < plan.measure_from {
            continue;
        }
        match outcome {
            Ok((status, body_len)) => {
                let micros = finished.duration_since(due).as_micros();
                tally
                    .latencies_us
                    .push(u32::try_from(micros).unwrap_or(u32::MAX));
                if status != 200 {
                    tally.http_errors += 1;
                } else if body_len <= ERROR_RESPONSE_OCTETS {
                    tally.error_responses += 1;
                } else {
                    tally.signed += 1;
                }
            }
            Err(()) => {
                tally.transport_errors += 1;
                sender = None;
                // Do not spin against a responder that is not there.
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        }
    }
    tally
}

/// Release one permit at each due instant until the run ends, then close the
/// gate so the workers stop. Sleeps while a slot is far off and spins for
/// the last stretch, which costs one core and buys microsecond pacing.
fn pace(plan: &Plan, interval: Duration) {
    const SPIN: Duration = Duration::from_micros(200);
    let mut slot = 0u64;
    loop {
        let due = plan.start + interval.mul_f64(slot as f64);
        if due >= plan.end {
            break;
        }
        loop {
            let now = Instant::now();
            if now >= due {
                break;
            }
            let remaining = due - now;
            if remaining > SPIN {
                std::thread::sleep(remaining - SPIN);
            } else {
                std::hint::spin_loop();
            }
        }
        plan.gate.add_permits(1);
        slot += 1;
    }
    plan.gate.close();
}

fn choose(plan: &Plan, rng: &mut SplitMix) -> Bytes {
    if plan.miss_fraction > 0.0 && rng.next_f64() < plan.miss_fraction {
        return plan.misses[rng.below(plan.misses.len() as u64) as usize].clone();
    }
    let index = if plan.zipf_cdf.is_empty() {
        rng.below(plan.hits.len() as u64) as usize
    } else {
        let draw = rng.next_f64();
        plan.zipf_cdf
            .partition_point(|c| *c < draw)
            .min(plan.hits.len() - 1)
    };
    plan.hits[index].clone()
}

/// One request and its whole response body. `Err` means the connection is
/// not usable any more.
async fn exchange(
    plan: &Plan,
    sender: &mut Option<SendRequest<Full<Bytes>>>,
    payload: Bytes,
) -> Result<(u16, usize), ()> {
    if sender.is_none() {
        let stream = TcpStream::connect(&plan.host).await.map_err(|_| ())?;
        stream.set_nodelay(true).map_err(|_| ())?;
        let (new_sender, connection) = hyper::client::conn::http1::handshake(TokioIo::new(stream))
            .await
            .map_err(|_| ())?;
        tokio::spawn(connection);
        *sender = Some(new_sender);
    }
    let connection = sender.as_mut().ok_or(())?;
    let request = if plan.get {
        let path = std::str::from_utf8(&payload).map_err(|_| ())?;
        Request::get(path)
            .header(hyper::header::HOST, &plan.host)
            .body(Full::new(Bytes::new()))
    } else {
        Request::post("/")
            .header(hyper::header::HOST, &plan.host)
            .header(hyper::header::CONTENT_TYPE, "application/ocsp-request")
            .body(Full::new(payload))
    }
    .map_err(|_| ())?;
    connection.ready().await.map_err(|_| ())?;
    let response = connection.send_request(request).await.map_err(|_| ())?;
    let status = response.status().as_u16();
    let body = response
        .into_body()
        .collect()
        .await
        .map_err(|_| ())?
        .to_bytes();
    Ok((status, body.len()))
}

/// Cumulative Zipf distribution over `n` ranks; empty when `exponent` is 0.
fn zipf_cdf(n: usize, exponent: f64) -> Vec<f64> {
    if exponent == 0.0 {
        return Vec::new();
    }
    let mut cdf = Vec::with_capacity(n);
    let mut sum = 0.0;
    for rank in 1..=n {
        sum += 1.0 / (rank as f64).powf(exponent);
        cdf.push(sum);
    }
    for value in &mut cdf {
        *value /= sum;
    }
    cdf
}

fn summarize(sorted: &[u32]) -> Latency {
    let at = |quantile: f64| -> u64 {
        let rank = ((sorted.len() as f64) * quantile).ceil() as usize;
        u64::from(sorted[rank.clamp(1, sorted.len()) - 1])
    };
    let sum: u64 = sorted.iter().map(|v| u64::from(*v)).sum();
    Latency {
        p50: at(0.50),
        p90: at(0.90),
        p99: at(0.99),
        p999: at(0.999),
        max: u64::from(*sorted.last().unwrap_or(&0)),
        mean: sum / sorted.len().max(1) as u64,
    }
}

fn print_report(r: &Report) {
    println!(
        "Load ({}, {}): target {:.0}/s, achieved {:.0}/s over {:.0} s on {} connections",
        r.mode, r.method, r.target_rate, r.achieved_rate, r.duration_secs, r.connections
    );
    println!(
        "  {} requests: {} signed, {} error responses, {} HTTP errors, {} transport errors",
        r.requests, r.signed_responses, r.error_responses, r.http_errors, r.transport_errors
    );
    let l = &r.latency_us;
    println!(
        "  latency (us): p50 {}  p90 {}  p99 {}  p99.9 {}  max {}  mean {}",
        l.p50, l.p90, l.p99, l.p999, l.max, l.mean
    );
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn percentiles_use_the_nearest_rank() {
        let sorted: Vec<u32> = (1..=1000).collect();
        let l = summarize(&sorted);
        assert_eq!(
            (l.p50, l.p90, l.p99, l.p999, l.max),
            (500, 900, 990, 999, 1000)
        );
        assert_eq!(summarize(&[7]).p999, 7);
    }

    #[test]
    fn zipf_cdf_is_monotonic_and_ends_at_one() {
        assert!(zipf_cdf(10, 0.0).is_empty());
        let cdf = zipf_cdf(100, 1.1);
        assert!(cdf.windows(2).all(|w| w[0] < w[1]));
        assert!((cdf[99] - 1.0).abs() < 1e-12);
        assert!(cdf[0] > 0.15, "rank 1 carries the most weight");
    }
}
