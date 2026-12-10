use std::collections::HashMap;
use std::time::Duration;

use zorva::resolve_service_url;
use zorva_core::protection::{ProtectionStatus, ServiceStatus};
use zorva_ipc::LocalServiceClient;

use crate::tray::{self, Tray};

#[tokio::main]
pub(crate) async fn run() -> Result<(), Box<dyn std::error::Error>> {
    let client = LocalServiceClient::new(resolve_service_url())?;
    let bus = zbus::Connection::session().await?;
    bus.request_name(tray::SERVICE).await?;
    let tray = Tray::default();
    tray.register(&bus).await?;
    let mut previous = None;
    let mut interval = tokio::time::interval(Duration::from_secs(5));
    interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);

    loop {
        interval.tick().await;
        let status = client.protection_status().await.ok();
        if let Err(error) = tray
            .update(&bus, status.as_ref().map(|status| status.protection_status))
            .await
        {
            eprintln!("Zorva tray update failed: {error}");
        }
        let Some(status) = status else {
            continue;
        };
        if let Some(message) = previous.as_ref().and_then(|old| alert(old, &status)) {
            let result = bus
                .call_method(
                    Some("org.freedesktop.Notifications"),
                    "/org/freedesktop/Notifications",
                    Some("org.freedesktop.Notifications"),
                    "Notify",
                    &(
                        "Zorva",
                        0u32,
                        "security-high",
                        "Zorva protection",
                        message,
                        Vec::<String>::new(),
                        HashMap::<String, zbus::Variant<'_>>::new(),
                        -1i32,
                    ),
                )
                .await;
            if let Err(error) = result {
                eprintln!("Zorva desktop notification failed: {error}");
            }
        }
        previous = Some(status);
    }
}

fn alert(previous: &ServiceStatus, current: &ServiceStatus) -> Option<&'static str> {
    if current.protection_status == ProtectionStatus::Isolated
        && previous.protection_status != ProtectionStatus::Isolated
    {
        Some("This device is isolated from the network. Open Zorva to see its status.")
    } else if current.quarantined_count > previous.quarantined_count {
        Some("Zorva quarantined a file. Open Zorva to view quarantine.")
    } else {
        None
    }
}
