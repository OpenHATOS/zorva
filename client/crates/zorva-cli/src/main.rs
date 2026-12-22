//! Entry point for the `zorva-cli` CLI binary.

use clap::Parser;
use std::process::ExitCode;
use zorva_cli::{Cli, CliError, run};

#[tokio::main]
async fn main() -> ExitCode {
    let cli = Cli::parse();
    match run(cli).await {
        Ok(output) => {
            println!("{output}");
            ExitCode::SUCCESS
        }
        // The script gave its own messages.
        Err(CliError::ScriptExit(code)) => ExitCode::from(code),
        Err(err) => {
            eprintln!("error: {err}");
            ExitCode::FAILURE
        }
    }
}
