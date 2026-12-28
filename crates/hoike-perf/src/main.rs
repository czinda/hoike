//! `hoike-perf` — the measurement harness behind `docs/performance.md`.
//!
//! Three questions, three subcommands:
//!
//! * `signer-pass` — where does one full signing pass spend its time
//!   (mirror read, snapshot, prepare, sign, build, write) at N entries?
//! * `load` — what does an edge answer, and how fast, at a fixed request
//!   rate? The driver is open-loop: latency is measured from the instant a
//!   request was *due*, not the instant it was sent, so a stalled server
//!   cannot hide its stall (coordinated omission).
//! * `request-path` — what does the responder itself do for one request?
//!   The router is driven in process, with no socket, and time and
//!   allocations are counted per request.
//!
//! `signer-pass --out DIR` leaves a bundle, a pinned seal certificate, an
//! edge config and a request corpus in DIR, which is everything `load`,
//! `request-path` and a `hoike serve` need.

mod alloc_count;
mod corpus;
mod load;
mod population;
mod request_path;
mod signer_pass;

use clap::{Parser, Subcommand};

/// Counts allocations for `request-path`; one branch per allocation for the
/// other subcommands.
#[global_allocator]
static ALLOCATOR: alloc_count::Counting = alloc_count::Counting;

#[derive(Parser)]
#[command(name = "hoike-perf", version, about)]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// Time one full signing pass, phase by phase.
    SignerPass(signer_pass::Args),
    /// Drive an OCSP responder at a constant rate and report latency.
    Load(load::Args),
    /// Drive the responder's router in process: time and allocations per request.
    RequestPath(request_path::Args),
}

fn main() {
    let cli = Cli::parse();
    let result = match cli.command {
        Command::SignerPass(args) => signer_pass::run(args),
        Command::Load(args) => load::run(args),
        Command::RequestPath(args) => request_path::run(args),
    };
    if let Err(message) = result {
        eprintln!("hoike-perf: {message}");
        std::process::exit(1);
    }
}
