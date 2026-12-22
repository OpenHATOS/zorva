//! Entry point for `zorva-analyzer-guest`.

use std::process::{Command, ExitCode};

use zorva_analyzer_guest::client;
use zorva_analyzer_guest::init::{self, GUEST_PATH, LinuxGuest};

fn main() -> ExitCode {
    let mut arguments = std::env::args().skip(1);
    let outcome = match (arguments.next().as_deref(), arguments.next()) {
        (Some("--init"), None) => run_init(),
        (Some("--agent"), None) => block_on(client::run()),
        _ => Err("usage: zorva-analyzer-guest --init | --agent".into()),
    };
    match outcome {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            eprintln!("zorva-analyzer-guest: {error}");
            ExitCode::FAILURE
        }
    }
}

type Outcome = Result<(), Box<dyn std::error::Error>>;

fn run_init() -> Outcome {
    // On a normal system these steps would hide mounts and restart the host.
    if std::process::id() != 1 {
        return Err("--init must run as PID 1 of an analysis VM".into());
    }
    if let Err(error) = start_agent() {
        eprintln!("zorva-analyzer-guest: {error}");
        if let Err(report) = block_on(client::report_failure(error.to_string())) {
            eprintln!("zorva-analyzer-guest: cannot report the failure: {report}");
        }
    }
    init::restart()?;
    Ok(())
}

fn start_agent() -> Outcome {
    init::prepare_guest(&mut LinuxGuest)?;
    let mut agent = Command::new("/proc/self/exe");
    agent.arg("--agent").env_clear().env("PATH", GUEST_PATH);
    if !init::supervise(&mut agent)? {
        // The agent already sent its own error to the host.
        eprintln!("zorva-analyzer-guest: the agent failed");
    }
    Ok(())
}

fn block_on(future: impl Future<Output = Result<(), client::AgentError>>) -> Outcome {
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()?;
    let outcome = runtime.block_on(future);
    // A failed session must not wait for a tool that still runs.
    runtime.shutdown_background();
    Ok(outcome?)
}
