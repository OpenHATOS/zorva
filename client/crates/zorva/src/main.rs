//! Entry point for the `zorva` desktop application.

use zorva::{App, resolve_service_url};

#[cfg(target_os = "linux")]
mod notifier;
#[cfg(target_os = "linux")]
mod tray;

fn main() -> Result<(), Box<dyn std::error::Error>> {
    #[cfg(target_os = "linux")]
    if std::env::args_os()
        .nth(1)
        .is_some_and(|arg| arg == "--notifier")
    {
        return notifier::run();
    }

    run_window()?;
    Ok(())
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
