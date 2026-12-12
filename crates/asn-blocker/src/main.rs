use clap::Parser;

/// Block unwanted networks (ASNs) in CrowdSec.
#[derive(Parser)]
#[command(name = "asn-blocker", version)]
struct Cli {}

fn main() {
    Cli::parse();
}
