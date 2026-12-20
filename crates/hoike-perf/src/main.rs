//! `hoike-perf` — the measurement harness behind `docs/performance.md`.
//!
//! Two questions, two subcommands:
//!
//! * `signer-pass` — where does one full signing pass spend its time
//!   (mirror read, snapshot, prepare, sign, build, write) at N entries?
//! * `load` — what does an edge answer, and how fast, at a fixed request
//!   rate? The driver is open-loop: latency is measured from the instant a
//!   request was *due*, not the instant it was sent, so a stalled server
//!   cannot hide its stall (coordinated omission).
//!
//! `signer-pass --out DIR` leaves a bundle, a pinned seal certificate, an
//! edge config and a request corpus in DIR, which is everything `load` and a
//! `hoike serve` need.

mod corpus;
mod load;
mod population;
mod signer_pass;

use clap::{Parser, Subcommand};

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
}

fn main() {
    let cli = Cli::parse();
    let result = match cli.command {
        Command::SignerPass(args) => signer_pass::run(args),
        Command::Load(args) => load::run(args),
    };
    if let Err(message) = result {
        eprintln!("hoike-perf: {message}");
        std::process::exit(1);
    }
}
