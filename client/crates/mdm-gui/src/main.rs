//! Entry point for the `mdm-gui` desktop application.

use mdm_gui::{App, resolve_service_url};

fn main() -> iced::Result {
    let service_url = resolve_service_url();
    iced::application(App::title, App::update, App::view).run_with(move || App::new(service_url))
}
