//! Zorva desktop application built with Iced.
//!
//! Communicates asynchronously with the local `zorvad` daemon via [`LocalServiceClient`]
//! so network and IPC I/O never blocks the UI thread.

use iced::widget::{button, column, container, operation, row, scrollable, text, text_input};
use iced::{Element, Length, Task};
use zorva_ipc::{
    DEFAULT_SERVICE_URL, EnrollRequest, LocalChecksResponse, LocalServiceClient,
    LocalServiceStatus, LocalVulnerabilities, SyncOutcome, zorva_core,
};

mod protection;

use protection::ProtectionDetails;
pub use protection::ProtectionView;

const ENROLLMENT_CODE_INPUT_ID: &str = "enrollment-code";

/// Enrollment code entered by the device user.
#[derive(Clone, Default)]
pub struct EnrollmentCodeInput(String);

impl std::fmt::Debug for EnrollmentCodeInput {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("EnrollmentCodeInput(REDACTED)")
    }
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
    saving: bool,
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
            saving: false,
        }
    }
}

/// Top-level GUI state model.
#[derive(Debug, Clone)]
pub struct App {
    service_url: String,
    api_url_input: String,
    enrollment_code: EnrollmentCodeInput,
    enrolling_with_code: bool,
    status: Option<LocalServiceStatus>,
    health: Option<LocalChecksResponse>,
    package_advisories: Option<Result<zorva_ipc::LocalPackageAdvisories, String>>,
    vulnerabilities: Option<Result<LocalVulnerabilities, String>>,
    protection: Option<Result<zorva_core::protection::ServiceStatus, String>>,
    protection_details: ProtectionDetails,
    usb_form: UsbPolicyForm,
    banner: String,
    busy: bool,
}

/// Messages processed by the Elm-style update loop.
#[derive(Debug, Clone)]
pub enum Message {
    /// Request a fresh status snapshot from `zorvad`.
    RefreshStatus,
    /// Status fetch completed.
    StatusLoaded(Result<Box<LocalServiceStatus>, String>),
    /// Local endpoint protection status loaded.
    ProtectionLoaded(Result<Box<zorva_core::protection::ServiceStatus>, String>),
    /// Update the USB reporting mode field.
    UsbModeChanged(String),
    /// Update the comma-separated USB allowlist field.
    UsbAllowlistChanged(String),
    /// Toggle opt-in USB allowlist or read-only enforcement.
    UsbEnforceToggled,
    /// Update the declared local recovery method when enforcing.
    UsbRecoveryMethodChanged(String),
    /// Save USB policy after administrator authorization.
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
    /// Open a protection detail view.
    OpenProtection(ProtectionView),
    /// Protection details loaded or authorization failed.
    ProtectionDetailsLoaded(ProtectionView, Result<Vec<String>, String>),
    /// Close the protection detail view and clear its data.
    CloseProtection,
    /// Cached device health checks loaded.
    ChecksLoaded(Result<Box<LocalChecksResponse>, String>),
    /// Local package-manager advisory inventory loaded.
    PackageAdvisoriesLoaded(Result<Box<zorva_ipc::LocalPackageAdvisories>, String>),
    /// Cached vulnerability matches loaded from the local agent.
    VulnerabilitiesLoaded(Result<Box<LocalVulnerabilities>, String>),
    /// User clicked "Re-run Checks".
    RunChecks,
    /// User edited the remote API URL field.
    ApiUrlChanged(String),
    /// Submit enrollment with the entered API URL.
    Enroll,
    /// User edited the masked enrollment code.
    EnrollmentCodeChanged(EnrollmentCodeInput),
    /// Redeem the entered enrollment code.
    EnrollWithCode,
    /// Enrollment code redemption completed.
    CodeEnrolled(Result<Box<LocalServiceStatus>, String>),
    /// Trigger an immediate sync via `zorvad`.
    SyncNow,
    /// Sync request completed.
    SyncFinished(Result<SyncOutcome, String>),
}

impl App {
    /// Initializes the GUI state and kicks off an initial status fetch.
    pub fn new(service_url: String) -> (Self, Task<Message>) {
        let app = Self {
            service_url,
            api_url_input: String::new(),
            enrollment_code: EnrollmentCodeInput::default(),
            enrolling_with_code: false,
            status: None,
            health: None,
            package_advisories: None,
            vulnerabilities: None,
            protection: None,
            protection_details: ProtectionDetails::default(),
            usb_form: UsbPolicyForm::default(),
            banner: "Connecting to local zorvad...".to_owned(),
            busy: true,
        };
        let task = app.refresh();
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
                self.refresh()
            }
            Message::ProtectionLoaded(status) => self.set_protection(status),
            msg @ (Message::UsbModeChanged(_)
            | Message::UsbAllowlistChanged(_)
            | Message::UsbEnforceToggled
            | Message::UsbRecoveryMethodChanged(_)
            | Message::SaveUsbPolicy
            | Message::UsbPolicySaved(_)
            | Message::PreviewUsbPolicy
            | Message::UsbPolicyPreviewed(_)
            | Message::RecoverUsbPolicy
            | Message::UsbPolicyRecovered(_)) => self.handle_usb_message(msg),
            Message::VulnerabilitiesLoaded(result) => self.set_vulnerabilities(result),
            Message::OpenProtection(view) => self.open_protection(view),
            Message::ProtectionDetailsLoaded(view, result) => {
                self.protection_details = ProtectionDetails::Loaded(view, result);
                Task::none()
            }
            Message::CloseProtection => {
                self.protection_details = ProtectionDetails::Closed;
                Task::none()
            }
            Message::ChecksLoaded(Ok(health)) => self.finish_checks_loaded(*health),
            Message::ChecksLoaded(Err(err)) => self.set_checks_error(&err),
            Message::PackageAdvisoriesLoaded(result) => self.set_package_advisories(result),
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
                let standalone = status.api_url.is_none();
                self.status = Some(*status);
                if standalone {
                    operation::focus(ENROLLMENT_CODE_INPUT_ID)
                } else {
                    Task::none()
                }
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
            Message::EnrollmentCodeChanged(value) => {
                self.enrollment_code = value;
                Task::none()
            }
            Message::EnrollWithCode => self.redeem_code(),
            Message::CodeEnrolled(result) => self.finish_code_enrollment(result),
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

    fn redeem_code(&mut self) -> Task<Message> {
        if self.enrolling_with_code || self.enrollment_code.0.trim().is_empty() {
            return Task::none();
        }
        let code = std::mem::take(&mut self.enrollment_code);
        let Ok(bundle) = zorva_core::EnrollmentCodeBundle::decode_compact(&code.0) else {
            "Invalid enrolment code. Paste the complete code from your administrator."
                .clone_into(&mut self.banner);
            return Task::none();
        };
        self.enrolling_with_code = true;
        "Enrolling device…".clone_into(&mut self.banner);
        Task::perform(
            enroll_with_code(self.service_url.clone(), bundle),
            Message::CodeEnrolled,
        )
    }

    fn finish_code_enrollment(
        &mut self,
        result: Result<Box<LocalServiceStatus>, String>,
    ) -> Task<Message> {
        self.enrolling_with_code = false;
        match result {
            Ok(status) => {
                self.busy = false;
                if let Some(url) = &status.api_url {
                    self.api_url_input.clone_from(url);
                }
                self.status = Some(*status);
                "Device enrolled.".clone_into(&mut self.banner);
                Task::none()
            }
            Err(err) => {
                self.banner = format!("Enrolment failed: {err}");
                operation::focus(ENROLLMENT_CODE_INPUT_ID)
            }
        }
    }

    fn refresh(&self) -> Task<Message> {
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
            Task::perform(
                fetch_vulnerabilities(self.service_url.clone()),
                Message::VulnerabilitiesLoaded,
            ),
            Task::perform(
                fetch_package_advisories(self.service_url.clone()),
                Message::PackageAdvisoriesLoaded,
            ),
        ])
    }

    fn set_protection(
        &mut self,
        status: Result<Box<zorva_core::protection::ServiceStatus>, String>,
    ) -> Task<Message> {
        if !self.usb_form.dirty
            && let Ok(value) = &status
            && let Some(policy) = &value.usb_policy
        {
            if self.usb_form.mode != policy.mode
                || self.usb_form.allowlist != policy.allowlist.join(", ")
            {
                self.usb_form.preview = None;
            }
            self.usb_form.mode.clone_from(&policy.mode);
            self.usb_form.allowlist = policy.allowlist.join(", ");
        }
        self.protection = Some(status.map(|value| *value));
        Task::none()
    }

    fn open_protection(&mut self, view: ProtectionView) -> Task<Message> {
        self.protection_details = ProtectionDetails::Loading(view);
        Task::perform(
            protection::fetch(self.service_url.clone(), view),
            move |result| Message::ProtectionDetailsLoaded(view, result),
        )
    }

    fn finish_checks_loaded(&mut self, health: LocalChecksResponse) -> Task<Message> {
        self.busy = false;
        if let Some(alert) = critical_high_failing_alert(&health) {
            self.banner = alert;
        }
        self.health = Some(health);
        Task::none()
    }

    fn handle_usb_message(&mut self, message: Message) -> Task<Message> {
        match message {
            Message::UsbModeChanged(value) => self.set_usb_input(value, true),
            Message::UsbAllowlistChanged(value) => self.set_usb_input(value, false),
            Message::UsbEnforceToggled => self.toggle_usb_enforce(),
            Message::UsbRecoveryMethodChanged(value) => self.set_usb_recovery_method(value),
            Message::SaveUsbPolicy => self.save_usb_policy(),
            Message::UsbPolicySaved(result) => self.finish_usb_policy(result),
            Message::PreviewUsbPolicy => self.preview_usb_policy(),
            Message::UsbPolicyPreviewed(result) => self.finish_usb_preview(result),
            Message::RecoverUsbPolicy => self.recover_usb_policy(),
            Message::UsbPolicyRecovered(result) => self.finish_usb_recovery(result),
            _ => Task::none(),
        }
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

    fn toggle_usb_enforce(&mut self) -> Task<Message> {
        self.usb_form.enforce = !self.usb_form.enforce;
        self.usb_form.dirty = true;
        self.usb_form.preview = None;
        self.usb_form.preview_snapshot_id = None;
        Task::none()
    }

    fn set_usb_recovery_method(&mut self, value: String) -> Task<Message> {
        self.usb_form.recovery_method = value;
        self.usb_form.dirty = true;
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
        if self.usb_form.saving {
            return Task::none();
        }
        let policy = self.usb_policy_from_form(false);
        self.usb_form.saving = true;
        self.usb_form.preview = None;
        self.usb_form.preview_snapshot_id = None;
        "Authorizing USB policy preview…".clone_into(&mut self.banner);
        let target = self.service_url.clone();
        Task::perform(
            async move {
                let client = LocalServiceClient::new(target).map_err(|error| error.to_string())?;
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
        self.usb_form.saving = false;
        match result {
            Ok(preview) => {
                self.usb_form.preview_snapshot_id = Some(preview.snapshot_id.clone());
                self.usb_form.preview = Some(preview.summary());
                "USB preview is a point-in-time observation; no policy was saved."
                    .clone_into(&mut self.banner);
            }
            Err(error) => {
                self.usb_form.preview = None;
                self.usb_form.preview_snapshot_id = None;
                self.banner = format!("USB policy preview failed: {error}");
            }
        }
        Task::none()
    }

    fn save_usb_policy(&mut self) -> Task<Message> {
        if self.usb_form.saving {
            return Task::none();
        }
        let policy = self.usb_policy_from_form(true);
        self.usb_form.preview = None;
        self.usb_form.saving = true;
        "Authorizing USB policy change…".clone_into(&mut self.banner);
        Task::perform(
            set_usb_policy(self.service_url.clone(), policy),
            Message::UsbPolicySaved,
        )
    }

    fn finish_usb_policy(
        &mut self,
        result: Result<Box<zorva_core::protection::UsbPolicyStatus>, String>,
    ) -> Task<Message> {
        self.usb_form.saving = false;
        match result {
            Ok(policy) => {
                self.usb_form.mode.clone_from(&policy.mode);
                self.usb_form.allowlist = policy.allowlist.join(", ");
                self.usb_form.enforce = policy.enforcement_requested;
                self.usb_form.preview_snapshot_id = None;
                self.usb_form.dirty = false;
                if policy.enforcement_active {
                    "USB enforcement is active and verified.".clone_into(&mut self.banner);
                } else if let Some(note) = &policy.enforcement_note {
                    self.banner = format!("USB policy saved (enforcement inactive): {note}");
                } else {
                    "USB reporting policy saved; USB access is not enforced."
                        .clone_into(&mut self.banner);
                }
                Task::perform(
                    fetch_protection(self.service_url.clone()),
                    Message::ProtectionLoaded,
                )
            }
            Err(error) => {
                self.banner = format!("USB policy update failed: {error}");
                Task::none()
            }
        }
    }

    fn recover_usb_policy(&mut self) -> Task<Message> {
        if self.usb_form.saving {
            return Task::none();
        }
        self.usb_form.saving = true;
        "Authorizing USBGuard recovery…".clone_into(&mut self.banner);
        let target = self.service_url.clone();
        Task::perform(
            async move {
                let client = LocalServiceClient::new(target).map_err(|error| error.to_string())?;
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
        self.usb_form.saving = false;
        match result {
            Ok(outcome) => {
                self.usb_form.preview = Some(outcome.message.clone());
                if outcome.restored {
                    self.usb_form.enforce = false;
                    self.usb_form.preview_snapshot_id = None;
                    self.banner = outcome.message;
                    return Task::perform(
                        fetch_protection(self.service_url.clone()),
                        Message::ProtectionLoaded,
                    );
                }
                self.banner = format!("USBGuard recovery stopped: {}", outcome.message);
            }
            Err(error) => {
                self.banner = format!("USBGuard recovery failed: {error}");
            }
        }
        Task::none()
    }

    fn usb_policy_controls(&self) -> iced::widget::Column<'_, Message> {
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
            .on_input_maybe((!self.usb_form.saving).then_some(Message::UsbModeChanged)),
            text_input(
                "Allowed VID:PID pairs, separated by commas",
                &self.usb_form.allowlist
            )
            .on_input_maybe((!self.usb_form.saving).then_some(Message::UsbAllowlistChanged)),
            text_input(
                "Recovery method when enforcing (for example ssh or serial)",
                &self.usb_form.recovery_method
            )
            .on_input_maybe((!self.usb_form.saving).then_some(Message::UsbRecoveryMethodChanged)),
            row![
                button(if self.usb_form.enforce {
                    "Disable USBGuard enforcement opt-in"
                } else {
                    "Enable USBGuard enforcement opt-in"
                })
                .on_press_maybe((!self.usb_form.saving).then_some(Message::UsbEnforceToggled)),
                button("Preview USB policy")
                    .on_press_maybe((!self.usb_form.saving).then_some(Message::PreviewUsbPolicy)),
                button("Recover USBGuard state")
                    .on_press_maybe((!self.usb_form.saving).then_some(Message::RecoverUsbPolicy)),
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
                (!self.usb_form.saving
                    && (!self.usb_form.enforce || self.usb_form.preview_snapshot_id.is_some()))
                .then_some(Message::SaveUsbPolicy)
            ),
        ]
        .spacing(6)
    }

    fn package_advisory_view(&self) -> iced::widget::Column<'_, Message> {
        let lines = match &self.package_advisories {
            Some(Ok(inventory)) => package_advisory_lines(inventory),
            Some(Err(_)) => vec!["Package security advisories unavailable.".to_owned()],
            None => vec!["Package security advisories: loading...".to_owned()],
        };
        lines
            .into_iter()
            .fold(column![].spacing(4), |items, line| items.push(text(line)))
    }

    fn set_vulnerabilities(
        &mut self,
        result: Result<Box<LocalVulnerabilities>, String>,
    ) -> Task<Message> {
        self.vulnerabilities = Some(result.map(|value| *value));
        Task::none()
    }

    fn set_package_advisories(
        &mut self,
        result: Result<Box<zorva_ipc::LocalPackageAdvisories>, String>,
    ) -> Task<Message> {
        self.package_advisories = Some(result.map(|inventory| *inventory));
        Task::none()
    }

    fn set_checks_error(&mut self, error: &str) -> Task<Message> {
        self.busy = false;
        self.banner = format!("Checks unavailable: {error}");
        Task::none()
    }

    #[expect(
        clippy::too_many_lines,
        reason = "Keep the report and its coverage warnings together"
    )]
    fn vulnerability_view(&self) -> iced::widget::Column<'_, Message> {
        match &self.vulnerabilities {
            Some(Ok(report)) => {
                let mut items = column![text(format!(
                    "Vulnerability matches: {} (advisory cache updated {})",
                    report.findings.len(),
                    report.cache_updated_at
                ))]
                .spacing(4);
                if let Some(warning) = report.cache_freshness.warning("OSV cache file") {
                    items = items.push(text(warning));
                }
                if report.kev_updated_at.is_some()
                    && let Some(warning) =
                        report.kev_freshness.warning("Known-exploited catalog file")
                {
                    items = items.push(text(warning));
                }
                match report.rpm_inventory_last_refresh_ok {
                    Some(true) => {},
                    Some(false) => items = items.push(text("RPM inventory refresh failed; matches may be incomplete or based on an older inventory.")),
                    None => items = items.push(text("RPM inventory refresh status is unknown.")),
                }
                if let Some(updated) = report.rpm_inventory_collected_at {
                    items = items.push(text(format!("RPM inventory collected {updated}")));
                }
                if !report.flatpak_included {
                    items =
                        items.push(text("Flatpak inventory was not available for this report."));
                }
                if report.flatpak_included {
                    items = items.push(text("On enrolled devices, recent user Flatpak reports are sent to the management server."));
                    items = items.push(text(
                        "Other users’ private Flatpak installations may not be included.",
                    ));
                    match report.flatpak_apps_unversioned {
                        Some(count) if count > 0 => items = items.push(text(format!(
                            "{count} Flatpak application(s) have no reported version and were not checked."
                        ))),
                        None => items = items.push(text("Flatpak application inventory was unavailable or not reported.")),
                        _ => {}
                    }
                }
                for user in &report.user_flatpak_coverage {
                    items = items.push(text(format!("User {} Flatpak inventory received {} (applications without versions: {}; runtimes without versions: {}).", user.uid, user.received_at,
                        user.apps_unversioned.map_or_else(|| "unknown".to_owned(), |count| count.to_string()),
                        user.runtimes_unversioned.map_or_else(|| "unknown".to_owned(), |count| count.to_string()))));
                }
                if let Some(warning) = zorva_core::protection::advisories::unsupported_range_warning(
                    &report.unsupported_range_advisories,
                ) {
                    items = items.push(text(warning));
                }
                if report.unscoped_advisories > 0 {
                    items = items.push(text(format!(
                        "{} advisories do not identify an ecosystem; their matches are uncertain.",
                        report.unscoped_advisories
                    )));
                }
                match &report.sources_without_scoped_advisories {
                    Some(sources) if !sources.is_empty() => items = items.push(text(format!(
                        "The feed has no scoped advisory records for {sources:?}; coverage is unknown."
                    ))),
                    None => items = items.push(text("The agent did not report whether the feed covers available sources.")),
                    _ => {}
                }
                if !report.ignored_ecosystems.is_empty() {
                    let names: Vec<String> = report
                        .ignored_ecosystems
                        .iter()
                        .take(3)
                        .map(|name| name.chars().take(80).collect())
                        .collect();
                    items = items.push(text(format!(
                        "{} feed ecosystems were skipped; examples: {names:?}.",
                        report.ignored_ecosystems.len(),
                    )));
                }
                if !report.flatpak_runtimes_included {
                    items = items.push(text(
                        "Flatpak runtime inventory was not available for this report.",
                    ));
                } else if report.flatpak_runtimes_unversioned > 0 {
                    items = items.push(text(format!(
                        "{} Flatpak runtime(s) have no reported version and were not checked.",
                        report.flatpak_runtimes_unversioned
                    )));
                }
                if let Some(updated) = report.kev_updated_at {
                    items = items.push(text(format!("Known-exploited catalog updated {updated}")));
                } else {
                    items = items.push(text(
                        "Known-exploited catalog unavailable; exploitation status is unknown.",
                    ));
                }
                for finding in report.findings.iter().take(6) {
                    items = items.push(text(format!(
                        "{}: {}{} — {}",
                        finding.package,
                        finding.advisory.id,
                        if finding.advisory.known_exploited {
                            " [known exploitation]"
                        } else {
                            ""
                        },
                        finding.remediation()
                    )));
                }
                if report.findings.len() > 6 {
                    items = items.push(text(
                        "More matches are available with zorva-cli inventory vulns.",
                    ));
                }
                items
            }
            Some(Err(_)) => column![text(
                "Vulnerability matches unavailable: advisory cache or package inventory is not ready."
            )],
            None => column![text("Vulnerability matches: loading...")],
        }
    }

    fn code_controls(&self) -> Option<iced::widget::Row<'_, Message>> {
        self.status
            .as_ref()
            .filter(|status| status.api_url.is_none())
            .map(|_| {
                let enabled =
                    !self.enrolling_with_code && !self.enrollment_code.0.trim().is_empty();
                row![
                    text_input("Enrolment code", &self.enrollment_code.0)
                        .id(ENROLLMENT_CODE_INPUT_ID)
                        .secure(true)
                        .on_input_maybe((!self.enrolling_with_code).then_some(|value| {
                            Message::EnrollmentCodeChanged(EnrollmentCodeInput(value))
                        }))
                        .on_submit_maybe(enabled.then_some(Message::EnrollWithCode))
                        .width(Length::Fill),
                    button("Enrol with code")
                        .on_press_maybe(enabled.then_some(Message::EnrollWithCode)),
                ]
                .spacing(8)
            })
    }

    fn device_summary(&self) -> iced::widget::Column<'_, Message> {
        if let Some(status) = &self.status {
            let pkg = &status.device.status.package_summary;
            let security_line =
                if pkg.security_advisories_status != zorva_core::PackageDataStatus::Available {
                    "Security patches: Unknown (advisory data unavailable)".to_owned()
                } else if pkg.security_updates_count > 0 {
                    format!(
                        "WARNING: {} unapplied security patch(es)!",
                        pkg.security_updates_count
                    )
                } else {
                    "Security patches: No pending advisories reported".to_owned()
                };
            let mut summary = column![
                text(format!("Hostname: {}", status.device.hostname)),
                text(format!("Device ID: {}", status.device.id)),
                text(format!("Platform: {}", status.device.platform)),
                text(format!("OS: {}", status.device.status.os_version)),
                text(format!("Enrollment: {:?}", status.device.enrollment)),
                text(format!("Compliant: {}", status.device.status.compliant)),
                text(
                    if pkg.updates_status == zorva_core::PackageDataStatus::Available {
                        format!(
                            "Packages: {} installed, {} updates available",
                            pkg.installed_count, pkg.updates_available_count
                        )
                    } else {
                        format!(
                            "Packages: {} installed, update availability unknown",
                            pkg.installed_count
                        )
                    }
                ),
                text(security_line),
            ]
            .spacing(6);
            for line in telemetry_summary_lines(
                status.device.spec.telemetry.as_ref(),
                status.device.status.telemetry.as_ref(),
                status.telemetry_spool_limit_bytes,
            ) {
                summary = summary.push(text(line));
            }
            if let Some(deep_scan) = &status.deep_scan {
                for (label, value) in deep_scan.lines() {
                    summary = summary.push(text(format!("{label}: {value}")));
                }
            }
            summary
        } else {
            column![text("No status loaded yet.")]
        }
    }

    /// Renders the declarative GUI view.
    #[must_use]
    pub fn view(&self) -> Element<'_, Message> {
        let controls = row![
            text_input("https://mdm.example.com", &self.api_url_input)
                .on_input(Message::ApiUrlChanged)
                .width(Length::Fill),
            button("Set server URL").on_press(Message::Enroll),
            button("Sync").on_press(Message::SyncNow),
            button("Re-run Checks").on_press(Message::RunChecks),
            button("Refresh").on_press(Message::RefreshStatus),
        ]
        .spacing(8);

        let health_summary = if let Some(h) = &self.health {
            let summary = if h.state == zorva_core::DeviceState::Stale && h.results.is_empty() {
                "Device Health: Stale (score unavailable)".to_owned()
            } else if h.state == zorva_core::DeviceState::Stale {
                format!(
                    "Device Health: Stale (last score: {}%, {} check(s))",
                    h.score,
                    h.results.len()
                )
            } else {
                format!(
                    "Device Health: {:?} (Score: {}%, {} check(s))",
                    h.state,
                    h.score,
                    h.results.len()
                )
            };
            let mut items = column![text(summary)].spacing(4);
            if h.excepted_checks.is_none() {
                items = items.push(text(
                    "Exception information is unavailable from this agent.",
                ));
            }
            let mut sorted = h.results.clone();
            sorted.sort_by_key(|r| u8::from(r.status == zorva_core::CheckStatus::Pass));
            for res in sorted.into_iter().take(6) {
                let fix = res
                    .remediation_hint
                    .as_deref()
                    .map_or(String::new(), |hint| format!(" — Fix: {hint}"));
                items = items.push(text(format!(
                    "[{:?}{}] {}: {}{fix}",
                    res.status,
                    if h.excepted_checks
                        .as_ref()
                        .is_some_and(|ids| ids.contains(&res.check_id))
                    {
                        ", excepted; enforcement still applies"
                    } else {
                        ""
                    },
                    res.check_id,
                    res.summary
                )));
            }
            items
        } else {
            column![text("Device Health: loading cached checks...")]
        };

        let protection_summary = match &self.protection {
            Some(Ok(status))
                if status.protection_status
                    == zorva_core::protection::ProtectionStatus::Isolated =>
            {
                "Protection: host isolated".to_owned()
            }
            Some(Ok(status))
                if status.engine_health.download_watcher_active
                    || status.engine_health.fanotify_active =>
            {
                protection_with_guard(status)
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
            self.code_controls(),
            self.device_summary(),
            text(protection_summary),
            text(usb_policy_summary(self.protection.as_ref())),
            self.usb_policy_controls(),
            self.protection_details.view(),
            health_summary,
            self.package_advisory_view(),
            self.vulnerability_view(),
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

async fn enroll_with_code(
    service_url: String,
    bundle: zorva_core::EnrollmentCodeBundle,
) -> Result<Box<LocalServiceStatus>, String> {
    let client = LocalServiceClient::new(service_url).map_err(|err| err.to_string())?;
    client
        .enroll_with_code(&bundle)
        .await
        .map(Box::new)
        .map_err(|err| err.to_string())
}

async fn sync_device(service_url: String) -> Result<SyncOutcome, String> {
    let client = LocalServiceClient::new(service_url).map_err(|e| e.to_string())?;
    client.sync().await.map_err(|e| e.to_string())
}

async fn fetch_protection(
    service_url: String,
) -> Result<Box<zorva_core::protection::ServiceStatus>, String> {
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

async fn fetch_vulnerabilities(service_url: String) -> Result<Box<LocalVulnerabilities>, String> {
    let client = LocalServiceClient::new(service_url).map_err(|err| err.to_string())?;
    client
        .vulnerabilities()
        .await
        .map(Box::new)
        .map_err(|err| err.to_string())
}

async fn set_usb_policy(
    service_url: String,
    policy: zorva_core::protection::UsbPolicyUpdate,
) -> Result<Box<zorva_core::protection::UsbPolicyStatus>, String> {
    let client = LocalServiceClient::new(service_url).map_err(|error| error.to_string())?;
    client
        .set_usb_policy(&policy)
        .await
        .map(Box::new)
        .map_err(|error| error.to_string())
}

fn protection_with_guard(status: &zorva_core::protection::ServiceStatus) -> String {
    format!(
        "Protection: {:?}; execution guard: {}",
        status.protection_status,
        status.engine_health.execution_guard_summary()
    )
}

fn telemetry_summary_lines(
    policy: Option<&zorva_core::TelemetryPolicy>,
    runtime: Option<&zorva_core::TelemetryStatus>,
    spool_limit: Option<u64>,
) -> Vec<String> {
    let configured = policy.is_some_and(|value| value.metrics.is_some() || value.logs.is_some());
    if !configured {
        return vec![
            "Telemetry: off".to_owned(),
            "User session logs: not sent".to_owned(),
        ];
    }
    let mut lines = vec!["Telemetry: configured".to_owned()];
    if let Some(policy) = policy {
        let metrics = policy.metrics.as_ref().map_or_else(
            || "off".to_owned(),
            |metrics| format!("configured every {} s", metrics.interval_secs),
        );
        let metrics_running =
            runtime.map_or(
                "unknown",
                |value| {
                    if value.metrics_on { "yes" } else { "no" }
                },
            );
        let logs = if policy.logs.is_some() {
            "configured"
        } else {
            "off"
        };
        let logs_running =
            runtime.map_or("unknown", |value| if value.logs_on { "yes" } else { "no" });
        lines.push(format!(
            "Telemetry: metrics {metrics}; running {metrics_running}; logs {logs} (running {logs_running})"
        ));
        if policy.metrics.is_some() {
            lines.push(
                "Collected metrics: CPU, memory, swap, disk use, load, network bytes, uptime"
                    .to_owned(),
            );
        }
        if let Some(logs) = &policy.logs {
            let priority = format!("{:?}", logs.min_priority).to_ascii_lowercase();
            lines.push(format!("Configured log priority: {priority} and higher"));
            if !logs.exclude_units.is_empty() {
                lines.push(format!("Excluded units: {}", logs.exclude_units.join(", ")));
            }
            let privacy = if logs.include_user_sessions {
                "configured to include user sessions"
            } else {
                "not sent"
            };
            lines.push(format!("User session logs: {privacy}"));
        } else {
            lines.push("User session logs: not sent".to_owned());
        }
    }
    if let Some(runtime) = runtime {
        let last_upload = runtime
            .last_upload_at
            .map_or_else(|| "none reported".to_owned(), |time| time.to_string());
        lines.push(format!("Last upload: {last_upload}"));
        let waiting = match spool_limit {
            Some(limit) => format!(
                "Waiting to send: {} (limit {})",
                format_bytes(runtime.spool_bytes),
                format_bytes(limit)
            ),
            None => format!("Waiting to send: {}", format_bytes(runtime.spool_bytes)),
        };
        lines.push(waiting);
        lines.push(format!(
            "Telemetry queue: {} bytes; {} dropped records",
            runtime.spool_bytes, runtime.dropped_records
        ));
        if let Some(error) = &runtime.last_error {
            lines.push(format!("Last telemetry error: {error}"));
        }
    } else {
        lines.push("Telemetry state: unavailable or not enrolled".to_owned());
    }
    lines
}

fn format_bytes(bytes: u64) -> String {
    const UNITS: [&str; 5] = ["bytes", "KiB", "MiB", "GiB", "TiB"];
    if bytes < 1024 {
        return format!("{bytes} bytes");
    }
    let mut divisor = 1_u64;
    let mut unit = 0;
    while bytes / divisor >= 1024 && unit + 1 < UNITS.len() {
        divisor *= 1024;
        unit += 1;
    }
    let tenths = (u128::from(bytes) * 10 + u128::from(divisor) / 2) / u128::from(divisor);
    format!("{}.{:01} {}", tenths / 10, tenths % 10, UNITS[unit])
}

fn usb_policy_summary(
    protection: Option<&Result<zorva_core::protection::ServiceStatus, String>>,
) -> String {
    let Some(Ok(status)) = protection else {
        return "USB policy: unavailable or loading".to_owned();
    };
    let Some(policy) = &status.usb_policy else {
        return "USB policy: not reported".to_owned();
    };
    policy.summary()
}

async fn fetch_package_advisories(
    service_url: String,
) -> Result<Box<zorva_ipc::LocalPackageAdvisories>, String> {
    let client = LocalServiceClient::new(service_url).map_err(|err| err.to_string())?;
    client
        .package_advisories()
        .await
        .map(Box::new)
        .map_err(|err| err.to_string())
}

fn package_advisory_lines(inventory: &zorva_ipc::LocalPackageAdvisories) -> Vec<String> {
    if inventory.status != zorva_core::PackageDataStatus::Available {
        return vec!["Package security advisories: unknown (data unavailable).".to_owned()];
    }
    let mut lines = vec![format!(
        "Package security advisories: {} (inventory collected {})",
        inventory.advisories.len(),
        inventory.collected_at
    )];
    if let Some(warning) = inventory
        .inventory_freshness
        .warning("Fedora advisory inventory")
    {
        lines.push(warning);
    }
    if inventory.kev_updated_at.is_some()
        && let Some(warning) = inventory
            .kev_freshness
            .warning("Known-exploited catalog file")
    {
        lines.push(warning);
    }
    if let Some(updated) = inventory.kev_updated_at {
        lines.push(format!("Known-exploited catalog updated {updated}"));
    } else {
        lines.push(
            "Known-exploited catalog unavailable; exploitation status is unknown.".to_owned(),
        );
    }
    for entry in inventory.advisories.iter().take(6) {
        let advisory = &entry.advisory;
        let cves = if advisory.cves.is_empty() {
            "No CVEs reported".to_owned()
        } else {
            advisory.cves.join(", ")
        };
        let exploited = if entry.known_exploited_cves.is_empty() {
            String::new()
        } else {
            format!(
                " [known exploitation: {}]",
                entry.known_exploited_cves.join(", ")
            )
        };
        lines.push(format!(
            "{} [{}]: {} — {cves}{exploited}",
            advisory.id, advisory.severity, advisory.title
        ));
    }
    if !inventory.advisories.is_empty() {
        lines.push(
            "Review package updates with zorva-cli inventory packages --security-only.".to_owned(),
        );
    }
    if inventory.advisories.len() > 6 {
        lines.push("More advisories are available in the CLI.".to_owned());
    }
    lines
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
        .filter(|r| r.status == zorva_core::CheckStatus::Fail)
        .filter(|r| {
            health.catalog.iter().any(|d| {
                d.id == r.check_id
                    && matches!(
                        d.severity,
                        zorva_core::Severity::Critical | zorva_core::Severity::High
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
    fn usb_preview_keeps_edits_and_clears_stale_results() {
        let (mut model, _) = App::new(DEFAULT_SERVICE_URL.to_owned());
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
        assert!(model.banner.contains("denied"));
        assert_eq!(model.usb_form.allowlist, "1234:5678");
    }

    #[test]
    fn usb_policy_form_preserves_edits_after_failed_save() {
        let (mut app, _) = App::new(DEFAULT_SERVICE_URL.to_owned());
        let _ = app.update(Message::UsbModeChanged("allowlist".to_owned()));
        let _ = app.update(Message::UsbAllowlistChanged("1234:5678".to_owned()));
        let _ = app.update(Message::UsbPolicySaved(Err("denied".to_owned())));
        assert_eq!(app.usb_form.mode, "allowlist");
        assert_eq!(app.usb_form.allowlist, "1234:5678");
        assert!(app.usb_form.dirty);
        assert!(!app.usb_form.saving);
        assert!(app.banner.contains("denied"));
    }

    #[test]
    fn package_advisories_show_details_and_do_not_hide_unavailable_data() {
        let advisory = zorva_core::SecurityAdvisory {
            id: "FEDORA-2026-test".into(),
            title: "Example update".into(),
            severity: zorva_core::AdvisorySeverity::Important,
            cves: vec!["CVE-2026-12345".into()],
            packages: vec!["example".into()],
            issued_at: None,
        };
        let mut inventory = zorva_ipc::LocalPackageAdvisories {
            collected_at: std::time::SystemTime::now().into(),
            inventory_freshness: zorva_ipc::AdvisoryFreshness::Recent,
            status: zorva_core::PackageDataStatus::Available,
            kev_updated_at: Some(std::time::SystemTime::now().into()),
            kev_freshness: zorva_ipc::AdvisoryFreshness::Recent,
            advisories: vec![zorva_ipc::LocalPackageAdvisory {
                advisory,
                known_exploited_cves: vec!["CVE-2026-12345".into()],
            }],
        };
        let lines = package_advisory_lines(&inventory).join("\n");
        assert!(lines.contains("FEDORA-2026-test"));
        assert!(lines.contains("CVE-2026-12345"));
        assert!(lines.contains("--security-only"));
        assert!(lines.contains("known exploitation"));
        inventory.inventory_freshness = zorva_ipc::AdvisoryFreshness::Stale;
        inventory.kev_freshness = zorva_ipc::AdvisoryFreshness::Future;
        let warnings = package_advisory_lines(&inventory).join("\n");
        assert!(warnings.contains("older than 48 hours"));
        assert!(warnings.contains("future timestamp"));
        inventory.kev_updated_at = None;
        inventory.advisories[0].known_exploited_cves.clear();
        assert!(
            package_advisory_lines(&inventory)
                .join("\n")
                .contains("exploitation status is unknown")
        );
        inventory.status = zorva_core::PackageDataStatus::Unavailable;
        let lines = package_advisory_lines(&inventory).join("\n");
        assert!(lines.contains("unknown"));
        assert!(!lines.contains("FEDORA-2026-test"));
    }

    #[test]
    fn telemetry_summary_shows_settings_upload_and_queue() {
        let policy = zorva_core::TelemetryPolicy {
            metrics: Some(zorva_core::MetricsPolicy { interval_secs: 60 }),
            logs: Some(zorva_core::LogsPolicy {
                min_priority: zorva_core::JournalPriority::Warning,
                include_user_sessions: false,
                exclude_units: vec!["noisy.service".into()],
            }),
        };
        let runtime = zorva_core::TelemetryStatus {
            metrics_on: true,
            logs_on: true,
            last_upload_at: Some(std::time::SystemTime::now().into()),
            spool_bytes: 5 * 1024 * 1024,
            dropped_records: 2,
            last_error: Some("store unavailable".into()),
        };
        let lines = telemetry_summary_lines(Some(&policy), Some(&runtime), Some(64 * 1024 * 1024))
            .join("\n");
        assert!(lines.contains("Telemetry: configured"));
        assert!(lines.contains("configured every 60 s; running yes"));
        assert!(lines.contains("logs configured (running yes)"));
        assert!(lines.contains("Configured log priority: warning and higher"));
        assert!(lines.contains("Excluded units: noisy.service"));
        assert!(lines.contains("User session logs: not sent"));
        assert!(lines.contains("Last upload:"));
        assert!(!lines.contains("Last upload: none reported"));
        assert!(lines.contains("Waiting to send: 5.0 MiB (limit 64.0 MiB)"));
        assert!(lines.contains("Telemetry queue: 5242880 bytes; 2 dropped records"));
        assert!(lines.contains("Last telemetry error: store unavailable"));
    }

    #[test]
    fn telemetry_summary_reports_disabled_state() {
        let lines = telemetry_summary_lines(None, None, None).join("\n");
        assert!(lines.contains("Telemetry: off"));
        assert!(lines.contains("User session logs: not sent"));
    }

    #[test]
    fn enrollment_code_is_redacted_and_cleared_after_invalid_submission() {
        let (mut app, _) = App::new(DEFAULT_SERVICE_URL.to_owned());
        let input = EnrollmentCodeInput("example-secret".to_owned());
        assert!(!format!("{input:?}").contains("example-secret"));

        let _ = app.update(Message::EnrollmentCodeChanged(input));
        let _ = app.update(Message::EnrollWithCode);

        assert_eq!(app.enrollment_code.0, "");
        assert!(!app.enrolling_with_code);
        assert!(app.banner.contains("Invalid enrolment code"));
        assert!(!app.banner.contains("example-secret"));
    }

    #[test]
    fn api_url_changed_updates_input_state() {
        let mut app = App {
            service_url: DEFAULT_SERVICE_URL.to_owned(),
            api_url_input: String::new(),
            enrollment_code: EnrollmentCodeInput::default(),
            enrolling_with_code: false,
            status: None,
            health: None,
            package_advisories: None,
            vulnerabilities: None,
            protection: None,
            protection_details: ProtectionDetails::default(),
            usb_form: UsbPolicyForm::default(),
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
            enrollment_code: EnrollmentCodeInput::default(),
            enrolling_with_code: false,
            status: None,
            health: None,
            package_advisories: None,
            vulnerabilities: None,
            protection: None,
            protection_details: ProtectionDetails::default(),
            usb_form: UsbPolicyForm::default(),
            banner: String::new(),
            busy: true,
        };

        let _ = app.update(Message::StatusLoaded(Err("connection refused".to_owned())));
        assert!(!app.busy);
        assert!(app.banner.contains("connection refused"));
    }
}
