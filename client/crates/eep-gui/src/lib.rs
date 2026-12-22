//! Desktop GUI (`eep-gui`) built with Iced (Elm architecture).
//!
//! Communicates asynchronously with the local `eep-service` daemon over its Unix domain socket
//! (`/run/eep/eep.sock`) so IPC I/O never blocks the UI thread.

pub mod notifications;
pub mod tray;

use std::sync::Arc;
use std::time::{Duration, Instant};

use eep_client::LocalServiceClient;
use iced::widget::{button, column, container, row, scrollable, text, text_input};
use iced::{Element, Length, Task};
use tokio::sync::RwLock;
use tracing::{info, warn};
use uuid::Uuid;
use zorva_core::protection::{
    CreateRuleRequest, DEFAULT_LOCAL_SOCKET_PATH, PolicyRule, ProtectionStatus, QuarantineEntry,
    RuleAction, RuleKind, SecurityEvent, ServiceStatus,
};

use crate::notifications::{
    EventTracker, NotificationRateLimiter, map_event_to_notification, send_dbus_notification,
};
use crate::tray::TrayPosture;

/// Active view tab inside `eep-gui`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Tab {
    /// Protection status, engine health, and feed counts.
    Overview,
    /// Recent blocked network requests and file detections.
    Events,
    /// Quarantined files with restore/delete controls.
    Quarantine,
    /// Custom IP/FQDN/URL allow and block rules.
    Rules,
    /// Local package vulnerability and security advisory reports.
    Vulnerabilities,
}

/// Snapshot bundled from a full refresh against `eep-service`.
#[derive(Debug, Clone)]
pub struct DashboardSnapshot {
    /// Current local service status.
    pub status: ServiceStatus,
    /// Recent security events.
    pub events: Vec<SecurityEvent>,
    /// Current quarantine entries.
    pub quarantine: Vec<QuarantineEntry>,
    /// Custom policy rules.
    pub rules: Vec<PolicyRule>,
}

/// Messages driving the Elm-architecture update loop.
#[derive(Debug, Clone)]
pub enum Message {
    /// Switch active navigation tab.
    SelectTab(Tab),
    /// Refresh all dashboard data from `eep-service`.
    Refresh,
    /// Refresh local package vulnerability reports.
    RefreshVulnerabilities,
    /// Vulnerability report refresh completed.
    VulnerabilitiesLoaded(Box<eep_client::VulnerabilityReports>),
    /// Trigger threat feed refresh on `eep-service`.
    UpdateFeeds,
    /// Toggle host network isolation on `eep-service`.
    ToggleIsolation,
    /// Toggle `nftables` DNS bypass protection on `eep-service`.
    ToggleDnsBypass,
    /// Restore a quarantined file (allowlisting its SHA-256).
    RestoreQuarantine(Uuid),
    /// Permanently delete a quarantined file.
    DeleteQuarantine(Uuid),
    /// Update the new rule text input value.
    RuleInputChanged(String),
    /// Select indicator kind for the new rule form.
    SelectRuleKind(RuleKind),
    /// Submit a new block rule.
    AddBlockRule,
    /// Submit a new allow rule.
    AddAllowRule,
    /// Remove an existing custom rule.
    DeleteRule(Uuid),
    /// Result of an asynchronous dashboard refresh.
    SnapshotLoaded(Result<Box<DashboardSnapshot>, String>),
    /// Edit the USB reporting mode.
    UsbModeChanged(String),
    /// Edit the USB allowlist.
    UsbAllowlistChanged(String),
    /// Toggle opt-in USB allowlist or read-only enforcement.
    UsbEnforceToggled,
    /// Edit the declared local recovery method.
    UsbRecoveryMethodChanged(String),
    /// Save the USB policy (with preview snapshot confirmation when enforcing).
    SaveUsbPolicy,
    /// USB policy update completed.
    UsbPolicySaved(Result<Box<zorva_core::protection::UsbPolicyStatus>, String>),
    /// Preview current form values without saving them.
    PreviewUsbPolicy,
    /// USB policy preview completed.
    UsbPolicyPreviewed(Result<Box<zorva_core::protection::UsbPolicyPreview>, String>),
    /// Safely recover Zorva's recorded `USBGuard` state.
    RecoverUsbPolicy,
    /// `USBGuard` recovery completed.
    UsbPolicyRecovered(Result<Box<zorva_core::protection::UsbPolicyRecoveryResult>, String>),
}

#[derive(Debug, Clone)]
struct UsbPolicyForm {
    mode: String,
    allowlist: String,
    enforce: bool,
    recovery_method: String,
    preview_snapshot_id: Option<String>,
    dirty: bool,
    preview: Option<String>,
}

impl Default for UsbPolicyForm {
    fn default() -> Self {
        Self {
            mode: "audit".to_owned(),
            allowlist: String::new(),
            enforce: false,
            recovery_method: String::new(),
            preview_snapshot_id: None,
            dirty: false,
            preview: None,
        }
    }
}

/// Application state for the desktop GUI.
#[derive(Debug, Clone)]
pub struct AppModel {
    socket_path: String,
    active_tab: Tab,
    status: Option<ServiceStatus>,
    events: Vec<SecurityEvent>,
    quarantine: Vec<QuarantineEntry>,
    rules: Vec<PolicyRule>,
    new_rule_kind: RuleKind,
    new_rule_value: String,
    last_error: Option<String>,
    loading: bool,
    usb_form: UsbPolicyForm,
    vulnerabilities: Option<eep_client::VulnerabilityReports>,
    vulnerabilities_loading: bool,
}

impl AppModel {
    /// Creates a new GUI model targeting the configured local service socket or URL.
    #[must_use]
    pub fn new(socket_path: impl Into<String>) -> Self {
        Self {
            socket_path: socket_path.into(),
            active_tab: Tab::Overview,
            status: None,
            events: Vec::new(),
            quarantine: Vec::new(),
            rules: Vec::new(),
            new_rule_kind: RuleKind::Fqdn,
            new_rule_value: String::new(),
            last_error: None,
            loading: false,
            usb_form: UsbPolicyForm::default(),
            vulnerabilities: None,
            vulnerabilities_loading: false,
        }
    }

    /// Returns the currently selected tab.
    #[must_use]
    pub const fn active_tab(&self) -> Tab {
        self.active_tab
    }

    /// Returns the most recently fetched [`ServiceStatus`], if available.
    #[must_use]
    pub fn status(&self) -> Option<&ServiceStatus> {
        self.status.as_ref()
    }

    /// Returns the most recent error message, if any.
    #[must_use]
    pub fn last_error(&self) -> Option<&str> {
        self.last_error.as_deref()
    }

    /// Handles a [`Message`] and returns an optional asynchronous [`Task`].
    #[expect(
        clippy::too_many_lines,
        reason = "Desktop message dispatcher covers all views and actions"
    )]
    pub fn update(&mut self, message: Message) -> Task<Message> {
        match message {
            Message::SelectTab(tab) => {
                self.active_tab = tab;
                if tab == Tab::Vulnerabilities && self.vulnerabilities.is_none() {
                    return self.refresh_vulnerabilities();
                }
                Task::none()
            }
            Message::Refresh => self.start_refresh(|_| async { Ok(()) }),
            Message::RefreshVulnerabilities => self.refresh_vulnerabilities(),
            Message::VulnerabilitiesLoaded(report) => {
                self.vulnerabilities_loading = false;
                self.vulnerabilities = Some(*report);
                Task::none()
            }
            Message::UpdateFeeds => self.start_refresh(|client| async move {
                let _ = client.update_feeds().await.map_err(|e| e.to_string())?;
                Ok(())
            }),
            Message::ToggleIsolation => {
                let target_isolated = self
                    .status
                    .as_ref()
                    .is_none_or(|s| s.protection_status != ProtectionStatus::Isolated);
                self.start_refresh(move |client| async move {
                    let _ = client
                        .set_isolation(target_isolated)
                        .await
                        .map_err(|e| e.to_string())?;
                    Ok(())
                })
            }
            Message::ToggleDnsBypass => {
                let target_enabled = self
                    .status
                    .as_ref()
                    .is_none_or(|s| !s.engine_health.dns_bypass_protection_active);
                self.start_refresh(move |client| async move {
                    let _ = client
                        .set_dns_bypass_protection(target_enabled)
                        .await
                        .map_err(|e| e.to_string())?;
                    Ok(())
                })
            }
            Message::RestoreQuarantine(id) => self.start_refresh(move |client| async move {
                let _ = client
                    .restore_quarantine(id, true)
                    .await
                    .map_err(|e| e.to_string())?;
                Ok(())
            }),
            Message::DeleteQuarantine(id) => self.start_refresh(move |client| async move {
                client
                    .delete_quarantine(id)
                    .await
                    .map_err(|e| e.to_string())
            }),
            Message::RuleInputChanged(val) => {
                self.new_rule_value = val;
                Task::none()
            }
            Message::SelectRuleKind(kind) => {
                self.new_rule_kind = kind;
                Task::none()
            }
            Message::AddBlockRule => self.submit_rule(RuleAction::Block),
            Message::AddAllowRule => self.submit_rule(RuleAction::Allow),
            Message::DeleteRule(id) => self.start_refresh(move |client| async move {
                client.delete_rule(id).await.map_err(|e| e.to_string())
            }),
            Message::SnapshotLoaded(result) => {
                self.loading = false;
                match result {
                    Ok(snapshot) => {
                        if !self.usb_form.dirty
                            && let Some(policy) = &snapshot.status.usb_policy
                        {
                            if self.usb_form.mode != policy.mode
                                || self.usb_form.allowlist != policy.allowlist.join(", ")
                            {
                                self.usb_form.preview = None;
                            }
                            self.usb_form.mode.clone_from(&policy.mode);
                            self.usb_form.allowlist = policy.allowlist.join(", ");
                        }
                        self.status = Some(snapshot.status);
                        self.events = snapshot.events;
                        self.quarantine = snapshot.quarantine;
                        self.rules = snapshot.rules;
                        self.last_error = None;
                    }
                    Err(err) => {
                        self.last_error = Some(err);
                    }
                }
                Task::none()
            }
            Message::UsbModeChanged(value) => self.set_usb_input(value, true),
            Message::UsbAllowlistChanged(value) => self.set_usb_input(value, false),
            Message::UsbEnforceToggled => {
                self.usb_form.enforce = !self.usb_form.enforce;
                self.usb_form.dirty = true;
                self.usb_form.preview = None;
                self.usb_form.preview_snapshot_id = None;
                Task::none()
            }
            Message::UsbRecoveryMethodChanged(value) => {
                self.usb_form.recovery_method = value;
                self.usb_form.dirty = true;
                Task::none()
            }
            Message::SaveUsbPolicy => self.save_usb_policy(),
            Message::UsbPolicySaved(result) => self.finish_usb_policy(result),
            Message::PreviewUsbPolicy => self.preview_usb_policy(),
            Message::UsbPolicyPreviewed(result) => self.finish_usb_preview(result),
            Message::RecoverUsbPolicy => self.recover_usb_policy(),
            Message::UsbPolicyRecovered(result) => self.finish_usb_recovery(result),
        }
    }

    fn refresh_vulnerabilities(&mut self) -> Task<Message> {
        if self.vulnerabilities_loading {
            return Task::none();
        }
        self.vulnerabilities_loading = true;
        let target = std::env::var("MDM_SERVICE_URL")
            .unwrap_or_else(|_| eep_client::DEFAULT_AGENT_URL.to_owned());
        Task::perform(
            async move { Box::new(eep_client::fetch_vulnerability_reports(&target).await) },
            Message::VulnerabilitiesLoaded,
        )
    }

    fn view_vulnerabilities(&self) -> Element<'_, Message> {
        let mut items = column![
            text("Local vulnerability inventory"),
            button("Refresh vulnerability report").on_press_maybe(
                (!self.vulnerabilities_loading).then_some(Message::RefreshVulnerabilities)
            )
        ]
        .spacing(6);
        if self.vulnerabilities_loading {
            items = items.push(text("Loading local reports…"));
        }
        if let Some(report) = &self.vulnerabilities {
            for line in report.lines() {
                items = items.push(text(line));
            }
        }
        scrollable(items).height(Length::Fill).into()
    }

    fn set_usb_input(&mut self, value: String, mode: bool) -> Task<Message> {
        if mode {
            self.usb_form.mode = value;
        } else {
            self.usb_form.allowlist = value;
        }
        self.usb_form.dirty = true;
        self.usb_form.preview = None;
        self.usb_form.preview_snapshot_id = None;
        Task::none()
    }

    fn usb_policy_from_form(
        &self,
        include_confirmation: bool,
    ) -> zorva_core::protection::UsbPolicyUpdate {
        let recovery_method = self.usb_form.recovery_method.trim();
        zorva_core::protection::UsbPolicyUpdate {
            mode: self.usb_form.mode.trim().to_owned(),
            allowlist: self
                .usb_form
                .allowlist
                .split(',')
                .map(str::trim)
                .filter(|entry| !entry.is_empty())
                .map(str::to_owned)
                .collect(),
            enforce: self.usb_form.enforce,
            confirm_snapshot_id: include_confirmation
                .then(|| self.usb_form.preview_snapshot_id.clone())
                .flatten(),
            recovery_method: (!recovery_method.is_empty()).then(|| recovery_method.to_owned()),
        }
    }

    fn preview_usb_policy(&mut self) -> Task<Message> {
        if self.loading {
            return Task::none();
        }
        let policy = self.usb_policy_from_form(false);
        self.loading = true;
        self.last_error = None;
        self.usb_form.preview = None;
        self.usb_form.preview_snapshot_id = None;
        let target = self.socket_path.clone();
        Task::perform(
            async move {
                let client = LocalServiceClient::new(&target).map_err(|error| error.to_string())?;
                client
                    .preview_usb_policy(&policy)
                    .await
                    .map(Box::new)
                    .map_err(|error| error.to_string())
            },
            Message::UsbPolicyPreviewed,
        )
    }

    fn finish_usb_preview(
        &mut self,
        result: Result<Box<zorva_core::protection::UsbPolicyPreview>, String>,
    ) -> Task<Message> {
        self.loading = false;
        match result {
            Ok(preview) => {
                self.usb_form.preview_snapshot_id = Some(preview.snapshot_id.clone());
                self.usb_form.preview = Some(preview.summary());
                self.last_error = None;
            }
            Err(error) => {
                self.usb_form.preview = None;
                self.usb_form.preview_snapshot_id = None;
                self.last_error = Some(error);
            }
        }
        Task::none()
    }

    fn save_usb_policy(&mut self) -> Task<Message> {
        if self.loading {
            return Task::none();
        }
        let policy = self.usb_policy_from_form(true);
        self.usb_form.preview = None;
        self.loading = true;
        self.last_error = None;
        let target = self.socket_path.clone();
        Task::perform(
            async move {
                let client = LocalServiceClient::new(&target).map_err(|error| error.to_string())?;
                client
                    .set_usb_policy(&policy)
                    .await
                    .map(Box::new)
                    .map_err(|error| error.to_string())
            },
            Message::UsbPolicySaved,
        )
    }

    fn finish_usb_policy(
        &mut self,
        result: Result<Box<zorva_core::protection::UsbPolicyStatus>, String>,
    ) -> Task<Message> {
        self.loading = false;
        match result {
            Ok(policy) => {
                self.usb_form.mode.clone_from(&policy.mode);
                self.usb_form.allowlist = policy.allowlist.join(", ");
                self.usb_form.enforce = policy.enforcement_requested;
                self.usb_form.preview_snapshot_id = None;
                self.usb_form.dirty = false;
                if let Some(status) = &mut self.status {
                    status.usb_policy = Some(*policy);
                }
                self.last_error = None;
            }
            Err(error) => self.last_error = Some(error),
        }
        Task::none()
    }

    fn recover_usb_policy(&mut self) -> Task<Message> {
        if self.loading {
            return Task::none();
        }
        self.loading = true;
        self.last_error = None;
        let target = self.socket_path.clone();
        Task::perform(
            async move {
                let client = LocalServiceClient::new(&target).map_err(|error| error.to_string())?;
                client
                    .recover_usb_policy()
                    .await
                    .map(Box::new)
                    .map_err(|error| error.to_string())
            },
            Message::UsbPolicyRecovered,
        )
    }

    fn finish_usb_recovery(
        &mut self,
        result: Result<Box<zorva_core::protection::UsbPolicyRecoveryResult>, String>,
    ) -> Task<Message> {
        self.loading = false;
        match result {
            Ok(outcome) => {
                self.usb_form.preview = Some(outcome.message.clone());
                if outcome.restored {
                    self.usb_form.enforce = false;
                    if let Some(status) = &mut self.status
                        && let Some(policy) = &mut status.usb_policy
                    {
                        policy.enforcement_active = false;
                        policy.enforcement_requested = false;
                        policy.enforcement_state = outcome.enforcement_state;
                        policy.enforcement_note = None;
                    }
                    self.last_error = None;
                } else {
                    self.last_error = Some(outcome.message);
                }
            }
            Err(error) => self.last_error = Some(error),
        }
        Task::none()
    }

    fn start_refresh<F, Fut>(&mut self, action: F) -> Task<Message>
    where
        F: FnOnce(LocalServiceClient) -> Fut + Send + 'static,
        Fut: std::future::Future<Output = Result<(), String>> + Send + 'static,
    {
        if self.loading {
            return Task::none();
        }
        self.loading = true;
        self.last_error = None;
        let target = self.socket_path.clone();
        Task::perform(
            async move {
                let client = LocalServiceClient::new(&target).map_err(|e| e.to_string())?;
                action(client).await?;
                fetch_snapshot(target).await.map(Box::new)
            },
            Message::SnapshotLoaded,
        )
    }

    fn submit_rule(&mut self, action: RuleAction) -> Task<Message> {
        if self.loading {
            return Task::none();
        }
        let value = self.new_rule_value.trim().to_owned();
        if value.is_empty() {
            self.last_error = Some("Enter an IP, FQDN, or URL before adding a rule.".to_owned());
            return Task::none();
        }
        let kind = self.new_rule_kind;
        self.new_rule_value.clear();
        self.start_refresh(move |client| async move {
            let _ = client
                .add_rule(&CreateRuleRequest {
                    kind,
                    value,
                    action,
                    reason: Some("Added from eep-gui".to_owned()),
                })
                .await
                .map_err(|e| e.to_string())?;
            Ok(())
        })
    }

    /// Renders the desktop UI tree.
    #[must_use]
    pub fn view(&self) -> Element<'_, Message> {
        let header = text("OpenHATOS EEP — Fedora Endpoint Protection").size(24);
        let socket_line = text(format!("Service IPC: {}", self.socket_path)).size(13);

        let tabs = row![
            button("Overview").on_press(Message::SelectTab(Tab::Overview)),
            button(text(format!("Events ({})", self.events.len())))
                .on_press(Message::SelectTab(Tab::Events)),
            button(text(format!("Quarantine ({})", self.quarantine.len())))
                .on_press(Message::SelectTab(Tab::Quarantine)),
            button(text(format!("Rules ({})", self.rules.len())))
                .on_press(Message::SelectTab(Tab::Rules)),
            button("Vulnerabilities").on_press(Message::SelectTab(Tab::Vulnerabilities)),
            button("Refresh").on_press(Message::Refresh),
        ]
        .spacing(10);

        let body: Element<'_, Message> = match self.active_tab {
            Tab::Overview => self.view_overview(),
            Tab::Events => self.view_events(),
            Tab::Quarantine => self.view_quarantine(),
            Tab::Rules => self.view_rules(),
            Tab::Vulnerabilities => self.view_vulnerabilities(),
        };

        let mut content = column![header, socket_line, tabs, body].spacing(16);
        if let Some(err) = self.last_error.as_deref() {
            content = content.push(text(format!("Error: {err}")));
        }

        container(content)
            .padding(24)
            .width(Length::Fill)
            .height(Length::Fill)
            .into()
    }

    fn view_overview(&self) -> Element<'_, Message> {
        let Some(status) = &self.status else {
            let msg = if self.loading {
                "Contacting local eep-service..."
            } else {
                "No status loaded yet. Click Refresh to query eep-service."
            };
            return column![text(msg)].into();
        };

        let isolate_label = if status.protection_status == ProtectionStatus::Isolated {
            "Disable Isolation"
        } else {
            "Isolate Host"
        };
        let dns_bypass_label = if status.engine_health.dns_bypass_protection_active {
            "Disable DNS Bypass Protection"
        } else {
            "Enable DNS Bypass Protection"
        };

        scrollable(
            column![
                text(format!("Hostname: {}", status.hostname)),
                text(format!("Protection Status: {:?}", status.protection_status)),
                text(status.usb_policy.as_ref().map_or_else(
                    || "USB policy: not reported".to_owned(),
                    zorva_core::protection::UsbPolicyStatus::summary
                )),
                self.view_usb_controls(),
                text(format!(
                    "nftables IP Blocker: {}",
                    if status.engine_health.nftables_active {
                        "Active"
                    } else {
                        "Inactive"
                    }
                )),
                text(format!(
                    "Local DNS FQDN Filter: {}",
                    if status.engine_health.dns_filter_active {
                        "Active"
                    } else {
                        "Inactive"
                    }
                )),
                text(format!(
                    "DNS Bypass Protection: {}",
                    if status.engine_health.dns_bypass_protection_active {
                        "Active"
                    } else {
                        "Inactive"
                    }
                )),
                text(format!(
                    "Download Scanner: {}",
                    if status.engine_health.download_watcher_active {
                        "Active"
                    } else {
                        "Inactive"
                    }
                )),
                text(format!(
                    "Execution Guard: {}",
                    status.engine_health.execution_guard_summary()
                )),
                text(format!(
                    "Threat Feeds: {} IPs | {} FQDNs | {} SHA-256 hashes",
                    status.feed_stats.blocked_ips,
                    status.feed_stats.blocked_fqdns,
                    status.feed_stats.blocked_hashes,
                )),
                text(format!("Quarantined Files: {}", status.quarantined_count)),
                row![
                    button("Update Feeds").on_press(Message::UpdateFeeds),
                    button(isolate_label).on_press(Message::ToggleIsolation),
                    button(dns_bypass_label).on_press(Message::ToggleDnsBypass),
                ]
                .spacing(12),
            ]
            .spacing(8),
        )
        .height(Length::Fill)
        .into()
    }

    fn view_usb_controls(&self) -> Element<'_, Message> {
        column![
            text(if self.usb_form.enforce {
                "USB policy (enforcing allowlist or read_only requires preview confirmation)"
            } else {
                "USB reporting policy (decisions are not enforced)"
            }),
            text_input(
                "Mode: off, audit, allowlist, or read_only",
                &self.usb_form.mode
            )
            .on_input_maybe((!self.loading).then_some(Message::UsbModeChanged)),
            text_input(
                "Allowed VID:PID pairs, separated by commas",
                &self.usb_form.allowlist
            )
            .on_input_maybe((!self.loading).then_some(Message::UsbAllowlistChanged)),
            text_input(
                "Recovery method when enforcing (for example ssh or serial)",
                &self.usb_form.recovery_method
            )
            .on_input_maybe((!self.loading).then_some(Message::UsbRecoveryMethodChanged)),
            row![
                button(if self.usb_form.enforce {
                    "Disable USBGuard enforcement opt-in"
                } else {
                    "Enable USBGuard enforcement opt-in"
                })
                .on_press_maybe((!self.loading).then_some(Message::UsbEnforceToggled)),
                button("Preview USB policy")
                    .on_press_maybe((!self.loading).then_some(Message::PreviewUsbPolicy)),
                button("Recover USBGuard state")
                    .on_press_maybe((!self.loading).then_some(Message::RecoverUsbPolicy)),
            ]
            .spacing(8),
            text(self.usb_form.preview.as_ref().map_or(
                "",
                |_| "Preview is a point-in-time observation; no policy was saved."
            )),
            text(self.usb_form.preview.as_deref().unwrap_or("")),
            button(if self.usb_form.enforce {
                "Confirm and apply USBGuard enforcement"
            } else {
                "Save USB reporting policy"
            })
            .on_press_maybe(
                (!self.loading
                    && (!self.usb_form.enforce || self.usb_form.preview_snapshot_id.is_some()))
                .then_some(Message::SaveUsbPolicy)
            ),
        ]
        .spacing(6)
        .into()
    }

    fn view_events(&self) -> Element<'_, Message> {
        if self.events.is_empty() {
            return column![text("No security events recorded yet.")].into();
        }
        let mut list = column![].spacing(6);
        for ev in &self.events {
            let mut label = if let Some(proc_ctx) = &ev.process {
                format!(
                    "[{}] {:?} — {} ({}) [lineage: {}]",
                    ev.occurred_at, ev.kind, ev.summary, ev.target, proc_ctx.lineage
                )
            } else {
                format!(
                    "[{}] {:?} — {} ({})",
                    ev.occurred_at, ev.kind, ev.summary, ev.target
                )
            };
            if let Some(hash) = &ev.file_sha256 {
                label.push_str("\nFile SHA-256: ");
                label.push_str(hash);
            }
            if let Some(ip) = ev.network_src_ip {
                label.push_str("\nDNS source IP: ");
                label.push_str(&ip.to_string());
            }
            list = list.push(text(label));
        }
        scrollable(list).height(Length::Fill).into()
    }

    fn view_quarantine(&self) -> Element<'_, Message> {
        if self.quarantine.is_empty() {
            return column![text("Quarantine vault is empty.")].into();
        }
        let mut list = column![].spacing(10);
        for entry in &self.quarantine {
            let id = entry.id;
            list = list.push(
                row![
                    text(format!("{} ({})", entry.original_path, entry.rule_name))
                        .width(Length::Fill),
                    button("Restore").on_press(Message::RestoreQuarantine(id)),
                    button("Delete").on_press(Message::DeleteQuarantine(id)),
                ]
                .spacing(8),
            );
        }
        scrollable(list).height(Length::Fill).into()
    }

    fn view_rules(&self) -> Element<'_, Message> {
        let kind_selector = row![
            button("FQDN").on_press(Message::SelectRuleKind(RuleKind::Fqdn)),
            button("IP/CIDR").on_press(Message::SelectRuleKind(RuleKind::Ip)),
            button("URL").on_press(Message::SelectRuleKind(RuleKind::Url)),
            button("Executable").on_press(Message::SelectRuleKind(RuleKind::Executable)),
            text(format!("Selected: {:?}", self.new_rule_kind)),
        ]
        .spacing(8);

        let form = row![
            text_input(
                "Enter domain, IP/CIDR, URL, or /absolute/executable...",
                &self.new_rule_value
            )
            .on_input(Message::RuleInputChanged),
            button("Block").on_press(Message::AddBlockRule),
            button("Allow").on_press(Message::AddAllowRule),
        ]
        .spacing(8);

        let mut list = column![].spacing(6);
        for rule in &self.rules {
            let id = rule.id;
            list = list.push(
                row![
                    text(format!("{:?} {:?}: {}", rule.action, rule.kind, rule.value))
                        .width(Length::Fill),
                    button("Remove").on_press(Message::DeleteRule(id)),
                ]
                .spacing(8),
            );
        }

        column![kind_selector, form, scrollable(list).height(Length::Fill)]
            .spacing(12)
            .into()
    }
}

async fn fetch_snapshot(target: String) -> Result<DashboardSnapshot, String> {
    let client = LocalServiceClient::new(&target).map_err(|e| e.to_string())?;
    let status = client.status().await.map_err(|e| e.to_string())?;
    let events = client.list_events(50).await.map_err(|e| e.to_string())?;
    let quarantine = client.list_quarantine().await.map_err(|e| e.to_string())?;
    let rules = client.list_rules().await.map_err(|e| e.to_string())?;
    Ok(DashboardSnapshot {
        status,
        events,
        quarantine,
        rules,
    })
}

/// Runs the lightweight background desktop notifier and `StatusNotifier` tray indicator.
///
/// Polls `eep-service` over `socket_path` every 3 seconds, updates the tray posture, and
/// dispatches rate-limited `FreeDesktop` D-Bus notifications for new [`SecurityEvent`]s.
///
/// # Errors
///
/// Returns an error if the local service client cannot be constructed.
pub async fn run_notifier(socket_path: String) -> Result<(), String> {
    const EVENT_PAGE_SIZE: usize = 100;
    const MAX_PAGES_PER_TICK: usize = 50;

    let client = LocalServiceClient::new(&socket_path).map_err(|e| e.to_string())?;
    let posture = Arc::new(RwLock::new(TrayPosture::Offline));
    let mut last_posture = TrayPosture::Offline;

    #[cfg(target_os = "linux")]
    let tray_conn = match crate::tray::register_tray_indicator(Arc::clone(&posture)).await {
        Ok(conn) => {
            info!("registered StatusNotifierItem tray indicator");
            Some(conn)
        }
        Err(err) => {
            warn!(error = %err, "tray indicator registration unavailable; continuing with notifications");
            None
        }
    };

    let startup_time = std::time::SystemTime::now();
    let mut tracker = EventTracker::default();
    let mut limiter = NotificationRateLimiter::default();
    let mut event_cursor: Option<u64> = client
        .list_events_feed(None, 1)
        .await
        .ok()
        .map(|page| page.next_cursor);

    let mut ticker = tokio::time::interval(Duration::from_secs(3));
    loop {
        ticker.tick().await;

        let next_posture = match client.status().await {
            Ok(status) => TrayPosture::from_status(Some(&status)),
            Err(_) => TrayPosture::Offline,
        };
        if next_posture != last_posture {
            *posture.write().await = next_posture;
            last_posture = next_posture;
            #[cfg(target_os = "linux")]
            if let Some(ref conn) = tray_conn
                && let Err(err) = crate::tray::notify_posture_changed(conn, next_posture).await
            {
                warn!(error = %err, "failed to emit tray posture change signals");
            }
        }

        let Some(mut cursor) = event_cursor else {
            if let Ok(page) = client.list_events_feed(None, 1).await {
                if let Ok(recent) = client.list_events(100).await {
                    for ev in tracker.collect_new(&recent) {
                        if std::time::SystemTime::try_from(ev.occurred_at)
                            .is_ok_and(|t| t >= startup_time)
                            && limiter.should_notify(&ev, Instant::now())
                        {
                            let notif = map_event_to_notification(&ev);
                            if let Err(err) = send_dbus_notification(&notif).await {
                                warn!(error = %err, "failed to dispatch desktop notification");
                            }
                        }
                    }
                }
                event_cursor = Some(page.next_cursor);
            }
            continue;
        };

        for _ in 0..MAX_PAGES_PER_TICK {
            let Ok(page) = client.list_events_feed(Some(cursor), EVENT_PAGE_SIZE).await else {
                break;
            };
            let page_len = page.events.len();
            let next_cursor = page.next_cursor;
            event_cursor = Some(next_cursor);

            for ev in tracker.collect_new_chronological(&page.events) {
                if limiter.should_notify(&ev, Instant::now()) {
                    let notif = map_event_to_notification(&ev);
                    if let Err(err) = send_dbus_notification(&notif).await {
                        warn!(error = %err, "failed to dispatch desktop notification");
                    }
                }
            }

            if page_len < EVENT_PAGE_SIZE || next_cursor == cursor {
                break;
            }
            cursor = next_cursor;
        }
    }
}

/// Launches the Iced desktop application.
///
/// # Errors
///
/// Returns an [`iced::Error`] if the GUI runtime fails to initialize.
pub fn run() -> iced::Result {
    let socket_path =
        std::env::var("EEP_SOCKET_PATH").unwrap_or_else(|_| DEFAULT_LOCAL_SOCKET_PATH.to_owned());

    iced::application(
        move || {
            let mut model = AppModel::new(socket_path.clone());
            let initial_task = model.update(Message::Refresh);
            (model, initial_task)
        },
        AppModel::update,
        AppModel::view,
    )
    .title("OpenHATOS EEP")
    .run()
}

#[cfg(test)]
mod tests {
    use zorva_core::protection::{EngineHealth, FeedStats};

    use super::*;

    #[test]
    fn usb_preview_keeps_edits_and_clears_stale_results() {
        let mut model = AppModel::new("/tmp/nonexistent.sock");
        let _ = model.update(Message::UsbModeChanged("audit".into()));
        let preview = zorva_core::protection::UsbPolicyPreview {
            proposal: zorva_core::protection::UsbPolicyUpdate {
                mode: "audit".into(),
                allowlist: vec![],
                ..Default::default()
            },
            current: None,
            devices: vec![],
            affected_devices: vec![],
            snapshot_id: "snapshot".into(),
        };
        let _ = model.update(Message::UsbPolicyPreviewed(Ok(Box::new(preview))));
        assert!(
            model
                .usb_form
                .preview
                .as_ref()
                .unwrap()
                .contains("Decisions are not enforced")
        );
        assert!(model.usb_form.dirty);
        let _ = model.update(Message::UsbAllowlistChanged("1234:5678".into()));
        assert!(model.usb_form.preview.is_none());
        let _ = model.update(Message::UsbPolicyPreviewed(Err("denied".into())));
        assert_eq!(model.last_error(), Some("denied"));
        assert_eq!(model.usb_form.allowlist, "1234:5678");
    }

    #[test]
    fn tab_switching_and_snapshot_updates_work_headlessly() {
        let mut model = AppModel::new(DEFAULT_LOCAL_SOCKET_PATH);
        assert_eq!(model.active_tab(), Tab::Overview);

        let _ = model.update(Message::SelectTab(Tab::Quarantine));
        assert_eq!(model.active_tab(), Tab::Quarantine);

        let _ = model.update(Message::SnapshotLoaded(Err("socket offline".to_owned())));
        assert_eq!(model.last_error(), Some("socket offline"));

        let status = ServiceStatus {
            endpoint_id: Uuid::new_v4(),
            hostname: "fedora-ws".to_owned(),
            os: "linux".to_owned(),
            version: "0.1.0".to_owned(),
            protection_status: ProtectionStatus::Protected,
            engine_health: EngineHealth::default(),
            feed_stats: FeedStats::default(),
            quarantined_count: 0,
            api_connected: false,
            api_url: None,
            last_sync_at: None,
            active_alerts: Vec::new(),
            usb_policy: None,
        };

        let _ = model.update(Message::SnapshotLoaded(Ok(Box::new(DashboardSnapshot {
            status: status.clone(),
            events: Vec::new(),
            quarantine: Vec::new(),
            rules: Vec::new(),
        }))));
        assert!(model.last_error().is_none());
        assert_eq!(model.status(), Some(&status));

        let _ = model.update(Message::UsbModeChanged("allowlist".to_owned()));
        let _ = model.update(Message::UsbAllowlistChanged("1234:5678".to_owned()));
        let _ = model.update(Message::UsbPolicySaved(Err("denied".to_owned())));
        assert_eq!(model.last_error(), Some("denied"));
        assert_eq!(model.usb_form.allowlist, "1234:5678");
        assert!(model.usb_form.dirty);
        let policy = zorva_core::protection::UsbPolicyStatus {
            mode: "allowlist".into(),
            valid_mode: true,
            allowlist: vec!["1234:5678".into()],
            enforcement_active: false,
            enforcement_requested: false,
            enforcement_state: zorva_core::protection::UsbEnforcementState::Inactive,
            enforcement_note: None,
        };
        let _ = model.update(Message::UsbPolicySaved(Ok(Box::new(policy.clone()))));
        assert!(!model.usb_form.dirty);
        assert_eq!(model.status().unwrap().usb_policy.as_ref(), Some(&policy));
        model.loading = true;
        model.new_rule_value = "example.test".into();
        let _ = model.update(Message::AddBlockRule);
        assert_eq!(model.new_rule_value, "example.test");
    }
}
