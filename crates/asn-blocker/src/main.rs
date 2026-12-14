//! asn-blocker: the web interface, the scheduler and the command line in one binary.

mod cli;
#[cfg(feature = "demo")]
mod demo;
mod logging;
mod serve;
mod wiring;

use std::process::ExitCode;

use clap::Parser;

use crate::cli::{Cli, Command};

fn main() -> ExitCode {
    let cli = Cli::parse();
    let command = cli.command.unwrap_or(Command::Serve);
    #[cfg(feature = "demo")]
    let logged = matches!(command, Command::Serve | Command::Demo { .. });
    #[cfg(not(feature = "demo"))]
    let logged = matches!(command, Command::Serve);
    if logged {
        logging::init();
    }
    let runtime = match tokio::runtime::Builder::new_multi_thread().enable_all().build() {
        Ok(r) => r,
        Err(e) => {
            eprintln!("cannot start the runtime: {e}");
            return ExitCode::from(1);
        }
    };
    runtime.block_on(cli::run(command))
}
