//! Entry point for the `zorva` desktop application.

use clap::Parser as _;
use zorva::{App, resolve_service_url};

#[cfg(target_os = "linux")]
mod notifier;
#[cfg(target_os = "linux")]
mod tray;
#[cfg(any(windows, test))]
mod windows_notify;

fn main() -> Result<(), Box<dyn std::error::Error>> {
    #[cfg(target_os = "linux")]
    if std::env::args_os()
        .nth(1)
        .is_some_and(|arg| arg == "--notifier")
    {
        return notifier::run();
    }

    #[cfg(windows)]
    if std::env::args_os()
        .nth(1)
        .is_some_and(|arg| arg == "--notifier")
    {
        return windows_notify::run();
    }

    let args: Vec<_> = std::env::args_os().collect();
    if is_cli_request(&args) {
        let cli = zorva_cli::Cli::parse_from(args);
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()?;
        println!("{}", runtime.block_on(zorva_cli::run(cli))?);
        return Ok(());
    }

    run_window()?;
    Ok(())
}

fn is_cli_request(args: &[std::ffi::OsString]) -> bool {
    args.iter()
        .skip(1)
        .any(|arg| arg == "telemetry" || arg == "status")
}

fn run_window() -> iced::Result {
    let service_url = resolve_service_url();
    iced::application(
        move || App::new(service_url.clone()),
        App::update,
        App::view,
    )
    .title(App::title)
    .run()
}

#[cfg(test)]
mod tests {
    use super::is_cli_request;
    use std::ffi::OsString;

    #[test]
    fn desktop_startup_and_telemetry_cli_are_distinct() {
        let args = |values: &[&str]| values.iter().map(OsString::from).collect::<Vec<_>>();
        assert!(!is_cli_request(&args(&["zorva"])));
        assert!(!is_cli_request(&args(&["zorva", "--notifier"])));
        assert!(is_cli_request(&args(&[
            "zorva",
            "telemetry",
            "metrics",
            "--json"
        ])));
        assert!(is_cli_request(&args(&["zorva", "--json", "status"])));
    }
}
