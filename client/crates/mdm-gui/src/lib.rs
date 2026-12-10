//! Zorva desktop application built with Iced.
//!
//! Communicates asynchronously with the local `mdm-serviced` daemon via [`LocalServiceClient`]
//! so network and IPC I/O never blocks the UI thread.

use iced::widget::{button, column, container, row, scrollable, text, text_input};
use iced::{Element, Length, Task};
use mdm_ipc::{
    DEFAULT_SERVICE_URL, EnrollRequest, LocalChecksResponse, LocalServiceClient,
    LocalServiceStatus, SyncOutcome, mdm_core,
};

/// Top-level GUI state model.
#[derive(Debug, Clone)]
pub struct App {
    service_url: String,
    api_url_input: String,
    status: Option<LocalServiceStatus>,
    health: Option<LocalChecksResponse>,
    protection: Option<Result<eep_core::ServiceStatus, String>>,
    banner: String,
    busy: bool,
}

/// Messages processed by the Elm-style update loop.
#[derive(Debug, Clone)]
pub enum Message {
    /// Request a fresh status snapshot from `mdm-serviced`.
    RefreshStatus,
    /// Status fetch completed.
    StatusLoaded(Result<Box<LocalServiceStatus>, String>),
    /// Local endpoint protection status loaded.
    ProtectionLoaded(Result<Box<eep_core::ServiceStatus>, String>),
    /// Cached device health checks loaded.
    ChecksLoaded(Result<Box<LocalChecksResponse>, String>),
    /// User clicked "Re-run Checks".
    RunChecks,
    /// User edited the remote API URL field.
    ApiUrlChanged(String),
    /// Submit enrollment with the entered API URL.
    Enroll,
    /// Trigger an immediate sync via `mdm-serviced`.
    SyncNow,
    /// Sync request completed.
    SyncFinished(Result<SyncOutcome, String>),
}

impl App {
    /// Initializes the GUI state and kicks off an initial status fetch.
    pub fn new(service_url: String) -> (Self, Task<Message>) {
        let app = Self {
            service_url: service_url.clone(),
            api_url_input: String::new(),
            status: None,
            health: None,
            protection: None,
            banner: "Connecting to local mdm-serviced...".to_owned(),
            busy: true,
        };
        let task = Task::batch([
            Task::perform(fetch_status(service_url.clone()), Message::StatusLoaded),
            Task::perform(fetch_checks(service_url.clone()), Message::ChecksLoaded),
            Task::perform(fetch_protection(service_url), Message::ProtectionLoaded),
        ]);
        (app, task)
    }

    /// Returns the window title.
    #[must_use]
    pub fn title(&self) -> String {
        "Zorva".to_owned()
    }

    /// Processes a [`Message`] and returns any follow-up async [`Task`].
    pub fn update(&mut self, message: Message) -> Task<Message> {
        match message {
            Message::RefreshStatus => {
                self.busy = true;
                "Refreshing status...".clone_into(&mut self.banner);
                Task::batch([
                    Task::perform(
                        fetch_status(self.service_url.clone()),
                        Message::StatusLoaded,
                    ),
                    Task::perform(
                        fetch_checks(self.service_url.clone()),
                        Message::ChecksLoaded,
                    ),
                    Task::perform(
                        fetch_protection(self.service_url.clone()),
                        Message::ProtectionLoaded,
                    ),
                ])
            }
            Message::ProtectionLoaded(status) => {
                self.protection = Some(status.map(|status| *status));
                Task::none()
            }
            Message::ChecksLoaded(Ok(health)) => {
                self.busy = false;
                if let Some(alert) = critical_high_failing_alert(&health) {
                    self.banner = alert;
                }
                self.health = Some(*health);
                Task::none()
            }
            Message::ChecksLoaded(Err(err)) => {
                self.busy = false;
                self.banner = format!("Checks unavailable: {err}");
                Task::none()
            }
            Message::RunChecks => {
                self.busy = true;
                "Re-evaluating local security checks...".clone_into(&mut self.banner);
                Task::perform(run_checks(self.service_url.clone()), Message::ChecksLoaded)
            }
            Message::StatusLoaded(Ok(status)) => {
                self.busy = false;
                if let Some(url) = &status.api_url {
                    self.api_url_input.clone_from(url);
                }
                "Connected to local MDM service.".clone_into(&mut self.banner);
                self.status = Some(*status);
                Task::none()
            }
            Message::StatusLoaded(Err(err)) => {
                self.busy = false;
                self.banner = format!("Local service unavailable: {err}");
                Task::none()
            }
            Message::ApiUrlChanged(value) => {
                self.api_url_input = value;
                Task::none()
            }
            Message::Enroll => {
                self.busy = true;
                "Saving remote API configuration...".clone_into(&mut self.banner);
                Task::perform(
                    enroll_device(self.service_url.clone(), self.api_url_input.clone()),
                    Message::StatusLoaded,
                )
            }
            Message::SyncNow => {
                self.busy = true;
                "Syncing with remote API...".clone_into(&mut self.banner);
                Task::perform(sync_device(self.service_url.clone()), Message::SyncFinished)
            }
            Message::SyncFinished(Ok(outcome)) => {
                self.busy = false;
                self.banner = outcome.message;
                Task::perform(
                    fetch_status(self.service_url.clone()),
                    Message::StatusLoaded,
                )
            }
            Message::SyncFinished(Err(err)) => {
                self.busy = false;
                self.banner = format!("Sync failed: {err}");
                Task::none()
            }
        }
    }

    /// Renders the declarative GUI view.
    #[must_use]
    pub fn view(&self) -> Element<'_, Message> {
        let device_summary = if let Some(status) = &self.status {
            let pkg = &status.device.status.package_summary;
            let security_line = if pkg.security_updates_count > 0 {
                format!(
                    "WARNING: {} unapplied security patch(es)!",
                    pkg.security_updates_count
                )
            } else {
                "Security patches: Up to date".to_owned()
            };
            column![
                text(format!("Hostname: {}", status.device.hostname)),
                text(format!("Device ID: {}", status.device.id)),
                text(format!("Platform: {}", status.device.platform)),
                text(format!("OS: {}", status.device.status.os_version)),
                text(format!("Enrollment: {:?}", status.device.enrollment)),
                text(format!("Compliant: {}", status.device.status.compliant)),
                text(format!(
                    "Packages: {} installed, {} updates available",
                    pkg.installed_count, pkg.updates_available_count
                )),
                text(security_line),
            ]
            .spacing(6)
        } else {
            column![text("No status loaded yet.")]
        };

        let controls = row![
            text_input("https://mdm.example.com", &self.api_url_input)
                .on_input(Message::ApiUrlChanged)
                .width(Length::Fill),
            button("Enroll").on_press(Message::Enroll),
            button("Sync").on_press(Message::SyncNow),
            button("Re-run Checks").on_press(Message::RunChecks),
            button("Refresh").on_press(Message::RefreshStatus),
        ]
        .spacing(8);

        let health_summary = if let Some(h) = &self.health {
            let mut items = column![text(format!(
                "Device Health: {:?} (Score: {}%, {} check(s))",
                h.state,
                h.score,
                h.results.len()
            ))]
            .spacing(4);
            let mut sorted = h.results.clone();
            sorted.sort_by_key(|r| u8::from(r.status == mdm_core::CheckStatus::Pass));
            for res in sorted.into_iter().take(6) {
                let fix = res
                    .remediation_hint
                    .as_deref()
                    .map_or(String::new(), |hint| format!(" — Fix: {hint}"));
                items = items.push(text(format!(
                    "[{:?}] {}: {}{fix}",
                    res.status, res.check_id, res.summary
                )));
            }
            items
        } else {
            column![text("Device Health: loading cached checks...")]
        };

        let protection_summary = match &self.protection {
            Some(Ok(status))
                if status.protection_status == eep_core::ProtectionStatus::Isolated =>
            {
                "Protection: host isolated".to_owned()
            }
            Some(Ok(status))
                if status.engine_health.download_watcher_active
                    || status.engine_health.fanotify_active =>
            {
                format!("Protection: {:?}", status.protection_status)
            }
            Some(Ok(status)) if status.engine_health.persistence_auditor_active => {
                "Protection: startup configuration auditing and on-demand scans".to_owned()
            }
            Some(Ok(_)) => "Protection: on-demand scans".to_owned(),
            Some(Err(error)) => format!("Protection status unavailable: {error}"),
            None => "Loading protection status…".to_owned(),
        };

        let content = column![
            text("Zorva").size(24),
            text(&self.banner),
            device_summary,
            text(protection_summary),
            health_summary,
            controls,
        ]
        .spacing(16)
        .padding(20);

        container(scrollable(content))
            .width(Length::Fill)
            .height(Length::Fill)
            .into()
    }
}

/// Resolves the local service URL from `MDM_SERVICE_URL` or falls back to [`DEFAULT_SERVICE_URL`].
#[must_use]
pub fn resolve_service_url() -> String {
    std::env::var("MDM_SERVICE_URL").unwrap_or_else(|_| DEFAULT_SERVICE_URL.to_owned())
}

async fn fetch_status(service_url: String) -> Result<Box<LocalServiceStatus>, String> {
    let client = LocalServiceClient::new(service_url).map_err(|e| e.to_string())?;
    client
        .status()
        .await
        .map(Box::new)
        .map_err(|e| e.to_string())
}

async fn enroll_device(
    service_url: String,
    api_url: String,
) -> Result<Box<LocalServiceStatus>, String> {
    let client = LocalServiceClient::new(service_url).map_err(|e| e.to_string())?;
    client
        .enroll(&EnrollRequest {
            api_url,
            enrollment_token: None,
        })
        .await
        .map(Box::new)
        .map_err(|e| e.to_string())
}

async fn sync_device(service_url: String) -> Result<SyncOutcome, String> {
    let client = LocalServiceClient::new(service_url).map_err(|e| e.to_string())?;
    client.sync().await.map_err(|e| e.to_string())
}

async fn fetch_protection(service_url: String) -> Result<Box<eep_core::ServiceStatus>, String> {
    let client = LocalServiceClient::new(service_url).map_err(|e| e.to_string())?;
    client
        .protection_status()
        .await
        .map(Box::new)
        .map_err(|e| e.to_string())
}

async fn fetch_checks(service_url: String) -> Result<Box<LocalChecksResponse>, String> {
    let client = LocalServiceClient::new(service_url).map_err(|e| e.to_string())?;
    client
        .checks_results()
        .await
        .map(Box::new)
        .map_err(|e| e.to_string())
}

async fn run_checks(service_url: String) -> Result<Box<LocalChecksResponse>, String> {
    let client = LocalServiceClient::new(service_url).map_err(|e| e.to_string())?;
    client
        .checks_run()
        .await
        .map(Box::new)
        .map_err(|e| e.to_string())
}

/// Returns an alert banner if any Critical or High severity check is currently failing.
#[must_use]
pub fn critical_high_failing_alert(health: &LocalChecksResponse) -> Option<String> {
    let failing: Vec<String> = health
        .results
        .iter()
        .filter(|r| r.status == mdm_core::CheckStatus::Fail)
        .filter(|r| {
            health.catalog.iter().any(|d| {
                d.id == r.check_id
                    && matches!(
                        d.severity,
                        mdm_core::Severity::Critical | mdm_core::Severity::High
                    )
            })
        })
        .map(|r| r.check_id.as_str().to_owned())
        .collect();
    if failing.is_empty() {
        None
    } else {
        Some(format!(
            "ALERT: High/Critical security checks failing: {}",
            failing.join(", ")
        ))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn api_url_changed_updates_input_state() {
        let mut app = App {
            service_url: DEFAULT_SERVICE_URL.to_owned(),
            api_url_input: String::new(),
            status: None,
            health: None,
            protection: None,
            banner: String::new(),
            busy: false,
        };

        let _ = app.update(Message::ApiUrlChanged(
            "https://mdm.openhatos.org".to_owned(),
        ));
        assert_eq!(app.api_url_input, "https://mdm.openhatos.org");
    }

    #[test]
    fn status_load_error_clears_busy_flag() {
        let mut app = App {
            service_url: DEFAULT_SERVICE_URL.to_owned(),
            api_url_input: String::new(),
            status: None,
            health: None,
            protection: None,
            banner: String::new(),
            busy: true,
        };

        let _ = app.update(Message::StatusLoaded(Err("connection refused".to_owned())));
        assert!(!app.busy);
        assert!(app.banner.contains("connection refused"));
    }
}
