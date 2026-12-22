//! Entry point for `zorva-analyzer-guest`.

use std::process::{Command, ExitCode};

use zorva_analyzer_guest::client::{self, StaticAnalyzer};
use zorva_analyzer_guest::dynamic::run::SampleAnalyzer;
use zorva_analyzer_guest::dynamic::sandbox;
use zorva_analyzer_guest::init::{self, GUEST_PATH, InitStep, LinuxGuest};

fn main() -> ExitCode {
    let words: Vec<String> = std::env::args().skip(1).collect();
    if let [mode, argv @ ..] = words.as_slice()
        && mode == "--start-sample"
    {
        return match sandbox::run(argv) {
            Ok(()) => ExitCode::SUCCESS,
            Err(error) => {
                // The agent reads the first line.
                println!("error: {error}");
                ExitCode::FAILURE
            }
        };
    }
    let mut arguments = std::env::args().skip(1);
    let outcome = match (arguments.next().as_deref(), arguments.next()) {
        (Some("--init"), None) => run_init(init::init_steps(), "--agent"),
        (Some("--init-dynamic"), None) => run_init(init::dynamic_init_steps(), "--agent-dynamic"),
        (Some("--agent"), None) => block_on(client::run(StaticAnalyzer)),
        (Some("--agent-dynamic"), None) => block_on(client::run(SampleAnalyzer)),
        _ => Err(
            "usage: zorva-analyzer-guest --init | --init-dynamic | --agent | --agent-dynamic"
                .into(),
        ),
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

fn run_init(steps: Vec<InitStep>, agent: &str) -> Outcome {
    // On a normal system these steps would hide mounts and restart the host.
    if std::process::id() != 1 {
        return Err("init must run as PID 1 of an analysis VM".into());
    }
    if let Err(error) = start_agent(steps, agent) {
        eprintln!("zorva-analyzer-guest: {error}");
        if let Err(report) = block_on(client::report_failure(error.to_string())) {
            eprintln!("zorva-analyzer-guest: cannot report the failure: {report}");
        }
    }
    init::restart()?;
    Ok(())
}

fn start_agent(steps: Vec<InitStep>, mode: &str) -> Outcome {
    init::prepare_guest(&mut LinuxGuest, steps)?;
    let mut agent = Command::new("/proc/self/exe");
    agent.arg(mode).env_clear().env("PATH", GUEST_PATH);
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
