//! Entry point for the `mdm-gui` desktop application.

use mdm_gui::{App, resolve_service_url};

fn main() -> iced::Result {
    let service_url = resolve_service_url();
    iced::application(
        move || App::new(service_url.clone()),
        App::update,
        App::view,
    )
    .title(App::title)
    .run()
}
