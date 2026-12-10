use std::sync::Arc;

use tokio::sync::RwLock;
use zorva_core::protection::ProtectionStatus;

pub(crate) const SERVICE: &str = "org.openhatos.Zorva.Notifier";
const PATH: &str = "/StatusNotifierItem";

#[derive(Clone, Default)]
pub(crate) struct Tray(Arc<RwLock<Option<ProtectionStatus>>>);

#[zbus::interface(name = "org.kde.StatusNotifierItem")]
impl Tray {
    #[zbus(property)]
    #[expect(clippy::unused_self, reason = "D-Bus interface requires a receiver")]
    fn category(&self) -> &'static str {
        "SystemServices"
    }

    #[zbus(property)]
    #[expect(clippy::unused_self, reason = "D-Bus interface requires a receiver")]
    fn id(&self) -> &'static str {
        "zorva"
    }

    #[zbus(property)]
    #[expect(clippy::unused_self, reason = "D-Bus interface requires a receiver")]
    fn title(&self) -> &'static str {
        "Zorva"
    }

    #[zbus(property)]
    async fn status(&self) -> &'static str {
        if *self.0.read().await == Some(ProtectionStatus::Protected) {
            "Active"
        } else {
            "NeedsAttention"
        }
    }

    #[zbus(property)]
    async fn icon_name(&self) -> &'static str {
        match *self.0.read().await {
            Some(ProtectionStatus::Protected) => "security-high",
            Some(ProtectionStatus::Degraded) => "security-medium",
            Some(ProtectionStatus::Isolated) => "network-offline",
            None => "security-low",
        }
    }

    #[expect(clippy::unused_self, reason = "D-Bus interface requires a receiver")]
    fn activate(&self, x: i32, y: i32) -> zbus::fdo::Result<()> {
        let _ = (x, y);
        let mut child = std::env::current_exe()
            .and_then(|exe| tokio::process::Command::new(exe).spawn())
            .map_err(|error| zbus::fdo::Error::Failed(error.to_string()))?;
        tokio::spawn(async move {
            let _ = child.wait().await;
        });
        Ok(())
    }

    #[zbus(signal)]
    async fn new_icon(emitter: &zbus::object_server::SignalEmitter<'_>) -> zbus::Result<()>;

    #[zbus(signal)]
    async fn new_status(
        emitter: &zbus::object_server::SignalEmitter<'_>,
        status: &str,
    ) -> zbus::Result<()>;
}

impl Tray {
    pub(crate) async fn register(&self, bus: &zbus::Connection) -> zbus::Result<()> {
        bus.object_server().at(PATH, self.clone()).await?;
        // Notifications still work on desktops without a tray host.
        let _ = bus
            .call_method(
                Some("org.kde.StatusNotifierWatcher"),
                "/StatusNotifierWatcher",
                Some("org.kde.StatusNotifierWatcher"),
                "RegisterStatusNotifierItem",
                &(SERVICE,),
            )
            .await;
        Ok(())
    }

    pub(crate) async fn update(
        &self,
        bus: &zbus::Connection,
        status: Option<ProtectionStatus>,
    ) -> zbus::Result<()> {
        let mut current = self.0.write().await;
        if *current == status {
            return Ok(());
        }
        *current = status;
        drop(current);

        let interface = bus.object_server().interface::<_, Self>(PATH).await?;
        let emitter = interface.signal_emitter();
        let item = interface.get().await;
        item.status_changed(emitter).await?;
        item.icon_name_changed(emitter).await?;
        Self::new_icon(emitter).await?;
        Self::new_status(emitter, item.status().await).await
    }
}
