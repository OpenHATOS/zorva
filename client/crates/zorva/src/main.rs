//! Entry point for the `zorva` desktop application.

use zorva::{App, resolve_service_url};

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
