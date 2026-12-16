//! Built-in Windows baseline in report mode (`windows.*` checks).
//!
//! The four checks read Windows state through [`WindowsEvidence`]. On Windows,
//! [`NativeEvidence`] reads the edition, build, firewall profiles, Defender
//! status, system volume protection and the restart state through
//! [`windows_native`]. On a build without a reader, those checks give `Unknown`.
//! Typed fixtures drive the same rules in tests on any host.
//!
//! Rules for every check:
//! - Missing evidence gives `Unknown`. It never gives `Pass`.
//! - An empty assessment gives `Unknown`. It never gives `Pass`.
//! - A known exclusion gives `NotApplicable`.
//! - Summaries are fixed English text. Provider text and localized output are
//!   never copied into results.
//!
//! The checks are report-only. They never change a Windows setting.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;

use chrono::{DateTime, Utc};
use zorva_core::{
    CheckDefinition, CheckId, CheckMode, CheckResult, CheckStatus, DeviceSpec, EnforcementOutcome,
    Platform,
};

use crate::checks::{CheckContext, CheckFuture, CheckProvider};
use crate::host;
use crate::windows_native;

pub use zorva_core::windows_baseline::*;

/// Why a probe gave no observation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EvidenceGap {
    /// No native reader exists in this build.
    NotImplemented,
    /// The reader lacks the access rights that the probe needs.
    AccessDenied,
    /// The computer does not provide the feature or the provider that gives the value,
    /// for example a computer without device encryption support. The reader did not fail.
    Missing,
    /// The reader ran but could not read a usable value, for example a timeout or
    /// output in an unexpected form.
    Failed,
}

/// Result of one probe: either an observation or a stated gap.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Probe<T> {
    /// The probe observed the value.
    Observed(T),
    /// The probe gave no value.
    Gap(EvidenceGap),
}

/// Antivirus mode reported by Defender.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DefenderMode {
    /// Defender protects the computer.
    Active,
    /// Another product is the primary antivirus. Defender is passive.
    Passive,
}

/// Defender status used by the real-time check.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DefenderState {
    /// Antivirus mode.
    pub mode: DefenderMode,
    /// Whether real-time protection is on.
    pub realtime_on: bool,
    /// Whether Defender antivirus is turned on.
    pub antivirus_on: bool,
    /// Age of the signatures in days, when reported.
    pub signature_age_days: Option<u32>,
}

/// Protection status of the system volume.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DiskProtection {
    /// Protection is on.
    Protected,
    /// Protection is turned off for a while.
    Suspended,
    /// Protection is off.
    Unprotected,
    /// Windows did not report a protection status.
    NotReported,
}

/// Encryption progress of the system volume.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EncryptionProgress {
    /// Encryption has finished.
    Complete,
    /// Encryption is still running.
    InProgress,
    /// Windows paused encryption before completion.
    Paused,
    /// Decryption is active or paused.
    Decrypting,
    /// Windows did not report progress.
    NotReported,
}

/// Disk protection state of the system volume.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DiskState {
    /// Protection status.
    pub protection: DiskProtection,
    /// Encryption progress.
    pub progress: EncryptionProgress,
}

/// Restart state reported by Windows Update.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct UpdateState {
    /// Whether a restart is pending.
    pub restart_required: bool,
    /// When Windows Update made the assessment.
    pub assessed_at: Option<DateTime<Utc>>,
}

/// Reads Windows state for the baseline checks.
///
/// Implementations must not change system state. Each method returns a [`Probe`].
pub trait WindowsEvidence: Send + Sync {
    /// Edition and build of the computer.
    fn host(&self) -> Probe<WindowsHost>;
    /// Enabled state of each firewall profile.
    fn firewall(&self) -> Probe<Vec<FirewallProfileState>>;
    /// Defender status.
    fn defender(&self) -> Probe<DefenderState>;
    /// Protection status of the system volume.
    fn disk(&self) -> Probe<DiskState>;
    /// Restart state from Windows Update.
    fn update(&self) -> Probe<UpdateState>;
}

/// Native reader. Every probe reads the device through [`windows_native`], in one
/// read-only snapshot.
#[derive(Debug, Default, Clone, Copy)]
pub struct NativeEvidence;

impl WindowsEvidence for NativeEvidence {
    fn host(&self) -> Probe<WindowsHost> {
        windows_native::current().host
    }

    fn firewall(&self) -> Probe<Vec<FirewallProfileState>> {
        windows_native::current().firewall
    }

    fn defender(&self) -> Probe<DefenderState> {
        windows_native::current().defender
    }

    fn disk(&self) -> Probe<DiskState> {
        windows_native::current().disk
    }

    fn update(&self) -> Probe<UpdateState> {
        windows_native::current().update
    }
}

/// Returns the spec used when the agent starts without a manager and without a local policy file.
///
/// A local policy file is authoritative. Its spec is used unchanged, so an
/// administrator who writes a file controls every setting, including the checks.
#[must_use]
pub fn standalone_spec(local_policy: Option<&DeviceSpec>, platform: Platform) -> DeviceSpec {
    match local_policy {
        Some(policy) => policy.clone(),
        None if host::runs_windows_baseline(platform) => DeviceSpec {
            checks: default_checks(),
            ..DeviceSpec::default()
        },
        None => DeviceSpec::default(),
    }
}

/// Verdict for one check, with fixed text for the summary and the local next step.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Verdict {
    /// Outcome.
    pub status: CheckStatus,
    /// Short fixed English summary.
    pub summary: String,
    /// Local next step for the administrator or user.
    pub next_step: String,
}

impl Verdict {
    fn new(status: CheckStatus, summary: impl Into<String>, next_step: impl Into<String>) -> Self {
        Self {
            status,
            summary: summary.into(),
            next_step: next_step.into(),
        }
    }
}

/// Verdict for a probe gap. A gap never gives a pass.
fn gap_verdict(gap: EvidenceGap, what: &str) -> Verdict {
    match gap {
        EvidenceGap::NotImplemented => Verdict::new(
            CheckStatus::Unknown,
            format!("This build cannot read {what} yet."),
            "Check this setting in Windows Security on this computer. A later release reads it.",
        ),
        EvidenceGap::AccessDenied => Verdict::new(
            CheckStatus::Error,
            format!("Zorva lacks access to read {what}."),
            "Run the Zorva service with its installed account, then run the check again.",
        ),
        EvidenceGap::Missing => Verdict::new(
            CheckStatus::Unknown,
            format!("This computer does not provide {what}."),
            "Check this setting in Windows Settings on this computer. Zorva cannot read it here.",
        ),
        EvidenceGap::Failed => Verdict::new(
            CheckStatus::Unknown,
            format!("Zorva could not read {what} on this computer."),
            "Check this setting in Windows Security on this computer. Run the check again later.",
        ),
    }
}

/// Decides whether the host is qualified for `applicability`.
///
/// Returns `Err` with the verdict that the check must give instead of its rule.
fn applicability_verdict(applicability: Applicability, host: WindowsHost) -> Result<(), Verdict> {
    match host.edition {
        WindowsEdition::Server | WindowsEdition::SMode => Err(Verdict::new(
            CheckStatus::NotApplicable,
            "Windows Server and S mode are outside this baseline.",
            "No Zorva result is shown for this computer. Use a separate baseline for this edition.",
        )),
        edition if !applicability.editions.contains(&edition) => Err(Verdict::new(
            CheckStatus::Unknown,
            "This Windows edition is not qualified for the baseline.",
            "Check this setting in Windows Security on this computer.",
        )),
        _ if !applicability
            .builds
            .iter()
            .any(|range| (range.min..=range.max).contains(&host.build)) =>
        {
            Err(Verdict::new(
                CheckStatus::Unknown,
                "This Windows build is not qualified for the baseline.",
                "Update Windows to a qualified build, or check this setting in Windows Security.",
            ))
        }
        _ => Ok(()),
    }
}

fn firewall_verdict(probe: Probe<Vec<FirewallProfileState>>) -> Verdict {
    let profiles = match probe {
        Probe::Gap(gap) => return gap_verdict(gap, "firewall profiles"),
        Probe::Observed(profiles) => profiles,
    };
    let reported: BTreeSet<FirewallProfile> = profiles.iter().map(|p| p.profile).collect();
    let all = [
        FirewallProfile::Domain,
        FirewallProfile::Private,
        FirewallProfile::Public,
    ];
    if !all.iter().all(|profile| reported.contains(profile)) {
        return Verdict::new(
            CheckStatus::Unknown,
            "Not every firewall profile was reported.",
            "Open Windows Security, then Firewall & network protection, and check each profile.",
        );
    }
    let off: Vec<&str> = profiles
        .iter()
        .filter(|p| !p.enabled)
        .map(|p| p.profile.label())
        .collect();
    if off.is_empty() {
        Verdict::new(
            CheckStatus::Pass,
            "The firewall is on for every profile.",
            "No action needed.",
        )
    } else {
        Verdict::new(
            CheckStatus::Fail,
            format!("The firewall is off for: {}.", off.join(", ")),
            "Turn on the firewall for each listed profile in Windows Security.",
        )
    }
}

fn defender_verdict(probe: Probe<DefenderState>) -> Verdict {
    let state = match probe {
        Probe::Gap(gap) => return gap_verdict(gap, "Defender status"),
        Probe::Observed(state) => state,
    };
    match state.mode {
        DefenderMode::Passive => Verdict::new(
            CheckStatus::Unknown,
            "Microsoft Defender is in passive mode.",
            "Another antivirus product may protect this computer. Check that product's own console.",
        ),
        DefenderMode::Active if !state.antivirus_on => Verdict::new(
            CheckStatus::Fail,
            "Microsoft Defender antivirus is turned off.",
            "Turn on Microsoft Defender antivirus in Windows Security.",
        ),
        DefenderMode::Active if !state.realtime_on => Verdict::new(
            CheckStatus::Fail,
            "Real-time protection is off.",
            "Turn on real-time protection in Windows Security.",
        ),
        DefenderMode::Active => match state.signature_age_days {
            None => Verdict::new(
                CheckStatus::Unknown,
                "The signature age was not reported.",
                "Open Windows Security and check the protection updates.",
            ),
            Some(days) if days > MAX_SIGNATURE_AGE_DAYS => Verdict::new(
                CheckStatus::Fail,
                format!("Protection signatures are {days} days old."),
                "Update protection in Windows Security.",
            ),
            Some(_) => Verdict::new(
                CheckStatus::Pass,
                "Real-time protection is on and the signatures are current.",
                "No action needed.",
            ),
        },
    }
}

fn disk_verdict(probe: Probe<DiskState>) -> Verdict {
    let state = match probe {
        Probe::Gap(gap) => return gap_verdict(gap, "disk protection"),
        Probe::Observed(state) => state,
    };
    match (state.protection, state.progress) {
        (_, EncryptionProgress::InProgress) => Verdict::new(
            CheckStatus::Unknown,
            "Encryption of the system volume is still in progress.",
            "Wait until encryption finishes, then run the check again.",
        ),
        (_, EncryptionProgress::Paused) => Verdict::new(
            CheckStatus::Unknown,
            "Encryption of the system volume is paused.",
            "Check the encryption progress in Windows Settings.",
        ),
        (_, EncryptionProgress::Decrypting) => Verdict::new(
            CheckStatus::Fail,
            "Decryption of the system volume has started.",
            "Check device encryption in Windows Settings.",
        ),
        (DiskProtection::Suspended, _) => Verdict::new(
            CheckStatus::Fail,
            "Protection of the system volume is suspended.",
            "Resume protection in the device encryption settings. Do not record recovery keys in Zorva.",
        ),
        (DiskProtection::Unprotected, _) => Verdict::new(
            CheckStatus::Fail,
            "The system volume is not protected.",
            "Turn on device encryption for the system volume in Windows Settings.",
        ),
        (DiskProtection::NotReported, _) => Verdict::new(
            CheckStatus::Unknown,
            "The protection status was not reported.",
            "Check device encryption for the system volume in Windows Settings.",
        ),
        (DiskProtection::Protected, EncryptionProgress::NotReported) => Verdict::new(
            CheckStatus::Unknown,
            "The encryption progress was not reported.",
            "Check device encryption for the system volume in Windows Settings.",
        ),
        (DiskProtection::Protected, EncryptionProgress::Complete) => Verdict::new(
            CheckStatus::Pass,
            "The system volume is protected and encryption has finished.",
            "No action needed.",
        ),
    }
}

/// Text that names the time of the last Windows Update assessment, or nothing when it is unknown.
fn assessment_note(assessed_at: Option<DateTime<Utc>>) -> String {
    match assessed_at {
        Some(time) => format!(
            " Windows Update last checked for updates at {}.",
            time.format("%Y-%m-%d %H:%M UTC")
        ),
        None => String::new(),
    }
}

fn update_verdict(probe: Probe<UpdateState>) -> Verdict {
    let state = match probe {
        Probe::Gap(gap) => return gap_verdict(gap, "the restart state"),
        Probe::Observed(state) => state,
    };
    // An assessment time after this read is not a finished assessment, for example after a
    // clock change. It never counts as a pass, and it is not shown as a check time.
    let now = Utc::now();
    let in_future = state.assessed_at.is_some_and(|time| time > now);
    let checked = assessment_note(state.assessed_at.filter(|time| *time <= now));
    if state.restart_required {
        return Verdict::new(
            CheckStatus::Fail,
            format!("A restart is pending to finish installed updates.{checked}"),
            "Restart this computer to finish installing updates.",
        );
    }
    if in_future {
        return Verdict::new(
            CheckStatus::Unknown,
            "The restart state has an assessment time in the future.",
            "Check the date and time of this computer, then run the check again.",
        );
    }
    if state.assessed_at.is_none() {
        return Verdict::new(
            CheckStatus::Unknown,
            "The restart state has no assessment time.",
            "Open Windows Update, check for updates, then run the check again.",
        );
    }
    Verdict::new(
        CheckStatus::Pass,
        format!(
            "No restart is pending.{checked} This does not prove that every update is installed."
        ),
        "Check Windows Update for missing updates.",
    )
}

/// Evaluates one baseline check from `evidence`. Returns `None` for an unknown check ID.
#[must_use]
pub fn evaluate_check(id: &str, evidence: &dyn WindowsEvidence) -> Option<Verdict> {
    let check = BASELINE_CHECKS.iter().find(|check| check.id == id)?;
    let host = match evidence.host() {
        Probe::Gap(gap) => {
            return Some(gap_verdict(gap, "the Windows edition and build"));
        }
        Probe::Observed(host) => host,
    };
    if let Err(verdict) = applicability_verdict(check.applicability, host) {
        return Some(verdict);
    }
    Some(match check.id {
        FIREWALL_ENABLED => firewall_verdict(evidence.firewall()),
        DEFENDER_REALTIME => defender_verdict(evidence.defender()),
        DISK_PROTECTED => disk_verdict(evidence.disk()),
        _ => update_verdict(evidence.update()),
    })
}

/// Native-only provider for the baseline. Registered only on a Windows host.
pub struct WindowsBaselineProvider {
    evidence: Arc<dyn WindowsEvidence>,
}

impl WindowsBaselineProvider {
    /// Creates a provider that reads through `evidence`.
    #[must_use]
    pub fn new(evidence: Arc<dyn WindowsEvidence>) -> Self {
        Self { evidence }
    }
}

fn result_from(check_id: &CheckId, verdict: Verdict, now: DateTime<Utc>) -> CheckResult {
    CheckResult {
        check_id: check_id.clone(),
        status: verdict.status,
        mode: CheckMode::Report,
        enforcement: EnforcementOutcome::NotAttempted,
        summary: verdict.summary,
        details: None,
        remediation_hint: Some(verdict.next_step),
        evaluated_at: now,
        duration_ms: 0,
    }
}

impl CheckProvider for WindowsBaselineProvider {
    fn definitions(&self) -> Vec<CheckDefinition> {
        definitions()
    }

    fn evaluate<'a>(
        &'a self,
        check_id: &'a CheckId,
        _params: &'a BTreeMap<String, zorva_core::ParamValue>,
        ctx: &'a CheckContext,
    ) -> CheckFuture<'a, Result<CheckResult, String>> {
        Box::pin(async move {
            let now = ctx.now();
            // The evidence reader runs a bounded child process and blocks, so it runs on
            // the blocking pool. It never runs on an async worker thread.
            let evidence = Arc::clone(&self.evidence);
            let id = check_id.as_str().to_owned();
            let joined =
                tokio::task::spawn_blocking(move || evaluate_check(&id, evidence.as_ref())).await;
            // Returns a fixed verdict and never an `Err`, so no raw provider text can reach the status view.
            let verdict = match joined {
                Ok(Some(verdict)) => verdict,
                Ok(None) => Verdict::new(
                    CheckStatus::Unknown,
                    "This provider does not run this check.",
                    "Remove this check from the policy, or update Zorva.",
                ),
                Err(_) => Verdict::new(
                    CheckStatus::Unknown,
                    "Zorva could not evaluate this check.",
                    "Run the check again. If it repeats, check this setting in Windows Security.",
                ),
            };
            Ok(result_from(check_id, verdict, now))
        })
    }
}

#[cfg(test)]
pub(crate) mod fixtures {
    //! Typed fixtures that stand in for native readers on Linux.

    use super::{
        DefenderMode, DefenderState, DiskProtection, DiskState, EncryptionProgress,
        FirewallProfile, FirewallProfileState, Probe, UpdateState, WindowsEdition, WindowsEvidence,
        WindowsHost,
    };
    use chrono::{TimeZone, Utc};

    /// Typed observations. A gap in any field is reported as a gap by that probe.
    #[derive(Debug, Clone)]
    pub struct FixtureEvidence {
        /// Host identity.
        pub host: Probe<WindowsHost>,
        /// Firewall profiles.
        pub firewall: Probe<Vec<FirewallProfileState>>,
        /// Defender status.
        pub defender: Probe<DefenderState>,
        /// Disk protection.
        pub disk: Probe<DiskState>,
        /// Restart state.
        pub update: Probe<UpdateState>,
    }

    impl WindowsEvidence for FixtureEvidence {
        fn host(&self) -> Probe<WindowsHost> {
            self.host
        }
        fn firewall(&self) -> Probe<Vec<FirewallProfileState>> {
            self.firewall.clone()
        }
        fn defender(&self) -> Probe<DefenderState> {
            self.defender
        }
        fn disk(&self) -> Probe<DiskState> {
            self.disk
        }
        fn update(&self) -> Probe<UpdateState> {
            self.update
        }
    }

    /// Windows 11 Pro, with every check in its passing state.
    pub fn healthy() -> FixtureEvidence {
        FixtureEvidence {
            host: Probe::Observed(WindowsHost {
                edition: WindowsEdition::Pro,
                build: 22631,
            }),
            firewall: Probe::Observed(all_profiles(true)),
            defender: Probe::Observed(DefenderState {
                mode: DefenderMode::Active,
                realtime_on: true,
                antivirus_on: true,
                signature_age_days: Some(1),
            }),
            disk: Probe::Observed(DiskState {
                protection: DiskProtection::Protected,
                progress: EncryptionProgress::Complete,
            }),
            update: Probe::Observed(UpdateState {
                restart_required: false,
                assessed_at: Some(Utc.with_ymd_and_hms(2026, 12, 14, 9, 0, 0).unwrap()),
            }),
        }
    }

    /// Windows 10 22H2 Home with the given edition.
    pub fn with_edition(edition: WindowsEdition, build: u32) -> FixtureEvidence {
        FixtureEvidence {
            host: Probe::Observed(WindowsHost { edition, build }),
            ..healthy()
        }
    }

    /// Returns one record per firewall profile.
    pub fn all_profiles(enabled: bool) -> Vec<FirewallProfileState> {
        [
            FirewallProfile::Domain,
            FirewallProfile::Private,
            FirewallProfile::Public,
        ]
        .into_iter()
        .map(|profile| FirewallProfileState { profile, enabled })
        .collect()
    }
}

#[cfg(test)]
mod tests {
    use super::fixtures::{FixtureEvidence, all_profiles, healthy, with_edition};
    use super::*;
    use chrono::TimeZone;
    use std::time::Duration as StdDuration;
    use zorva_core::{DeviceState, RemediationKind};

    fn verdict(id: &str, evidence: &FixtureEvidence) -> Verdict {
        evaluate_check(id, evidence).expect("baseline check")
    }

    fn statuses(evidence: &FixtureEvidence) -> Vec<CheckStatus> {
        BASELINE_CHECKS
            .iter()
            .map(|check| verdict(check.id, evidence).status)
            .collect()
    }

    #[test]
    fn typed_checks_are_stable_and_namespaced() {
        let ids: Vec<&str> = BASELINE_CHECKS.iter().map(|check| check.id).collect();
        assert_eq!(
            ids,
            [
                "windows.firewall.enabled",
                "windows.defender.realtime",
                "windows.disk.protected",
                "windows.update.restart"
            ]
        );
        for check in &BASELINE_CHECKS {
            assert!(CheckId::parse(check.id).is_ok(), "{}", check.id);
        }
    }

    #[test]
    fn baseline_defaults_to_report_mode_with_no_parameters() {
        let checks = default_checks();
        assert_eq!(checks.len(), 4);
        for check in &checks {
            assert_eq!(check.mode, CheckMode::Report, "{}", check.check_id);
            assert!(check.params.is_empty());
        }
        let defs = definitions();
        assert_eq!(defs.len(), 4);
        for def in &defs {
            assert_eq!(def.default_mode, CheckMode::Report);
            assert_eq!(def.remediation_kind, RemediationKind::Manual);
            assert_eq!(def.area, "windows");
        }
    }

    #[cfg(not(windows))]
    #[test]
    fn native_reader_on_this_build_gives_unknown_never_pass() {
        let reader = NativeEvidence;
        for check in &BASELINE_CHECKS {
            let verdict = evaluate_check(check.id, &reader).expect("check");
            assert_eq!(verdict.status, CheckStatus::Unknown, "{}", check.id);
            assert!(verdict.summary.contains("yet"), "{}", verdict.summary);
            assert_ne!(verdict.next_step, "");
        }
    }

    #[test]
    fn a_failed_read_is_unknown_with_a_local_next_step() {
        let verdict = gap_verdict(EvidenceGap::Failed, "firewall profiles");
        assert_eq!(verdict.status, CheckStatus::Unknown);
        assert_eq!(
            verdict.summary,
            "Zorva could not read firewall profiles on this computer."
        );
        assert_ne!(verdict.next_step, "");
        assert_eq!(
            firewall_verdict(Probe::Gap(EvidenceGap::Failed)).status,
            CheckStatus::Unknown,
            "a failed firewall read is not a pass"
        );
    }

    /// On Windows, the probes read the live device, and a cache expiry between two reads
    /// can change the result. The Windows wiring is covered by the native runner test instead.
    #[cfg(not(windows))]
    #[test]
    fn disk_and_restart_come_from_the_native_snapshot_and_have_no_reader_here() {
        let reader = NativeEvidence;
        assert_eq!(reader.disk(), windows_native::current().disk);
        assert_eq!(reader.update(), windows_native::current().update);
        assert_eq!(reader.disk(), Probe::Gap(EvidenceGap::NotImplemented));
        assert_eq!(reader.update(), Probe::Gap(EvidenceGap::NotImplemented));
    }

    #[test]
    fn a_missing_probe_is_unknown_and_says_the_computer_does_not_provide_it() {
        let missing = gap_verdict(EvidenceGap::Missing, "disk protection");
        assert_eq!(missing.status, CheckStatus::Unknown);
        assert_eq!(
            missing.summary,
            "This computer does not provide disk protection."
        );
        let failed = gap_verdict(EvidenceGap::Failed, "disk protection");
        assert_ne!(
            missing.summary, failed.summary,
            "a missing provider and a failed read have different texts"
        );
        assert_eq!(
            disk_verdict(Probe::Gap(EvidenceGap::Missing)).status,
            CheckStatus::Unknown,
            "absent encryption support is not a pass"
        );
        assert_eq!(
            update_verdict(Probe::Gap(EvidenceGap::Missing)).status,
            CheckStatus::Unknown
        );
    }

    #[test]
    fn the_restart_summary_shows_the_assessment_time_in_both_states() {
        let assessed_at = Some(Utc.with_ymd_and_hms(2026, 12, 14, 9, 0, 0).unwrap());
        let clear = update_verdict(Probe::Observed(UpdateState {
            restart_required: false,
            assessed_at,
        }));
        assert_eq!(clear.status, CheckStatus::Pass);
        assert!(
            clear
                .summary
                .contains("Windows Update last checked for updates at 2026-12-14 09:00 UTC."),
            "{}",
            clear.summary
        );
        let pending = update_verdict(Probe::Observed(UpdateState {
            restart_required: true,
            assessed_at,
        }));
        assert_eq!(pending.status, CheckStatus::Fail);
        assert!(
            pending.summary.ends_with("2026-12-14 09:00 UTC."),
            "{}",
            pending.summary
        );
    }

    #[test]
    fn a_missing_assessment_time_is_not_shown_as_a_time() {
        let verdict = update_verdict(Probe::Observed(UpdateState {
            restart_required: false,
            assessed_at: None,
        }));
        assert_eq!(verdict.status, CheckStatus::Unknown);
        assert!(!verdict.summary.contains("UTC"), "{}", verdict.summary);
    }

    #[test]
    fn healthy_fixture_passes_every_check() {
        assert_eq!(statuses(&healthy()), [CheckStatus::Pass; 4]);
    }

    #[test]
    fn firewall_names_each_disabled_profile_and_requires_all_profiles() {
        let mut evidence = healthy();
        evidence.firewall = Probe::Observed(vec![
            FirewallProfileState {
                profile: FirewallProfile::Domain,
                enabled: true,
            },
            FirewallProfileState {
                profile: FirewallProfile::Private,
                enabled: true,
            },
            FirewallProfileState {
                profile: FirewallProfile::Public,
                enabled: false,
            },
        ]);
        let result = verdict(FIREWALL_ENABLED, &evidence);
        assert_eq!(result.status, CheckStatus::Fail);
        assert_eq!(result.summary, "The firewall is off for: Public.");

        evidence.firewall = Probe::Observed(vec![FirewallProfileState {
            profile: FirewallProfile::Domain,
            enabled: true,
        }]);
        assert_eq!(
            verdict(FIREWALL_ENABLED, &evidence).status,
            CheckStatus::Unknown,
            "a missing profile is not a pass"
        );

        evidence.firewall = Probe::Observed(Vec::new());
        assert_eq!(
            verdict(FIREWALL_ENABLED, &evidence).status,
            CheckStatus::Unknown,
            "an empty assessment is not a pass"
        );
    }

    #[test]
    fn firewall_all_off_fails_with_each_profile_listed() {
        let mut evidence = healthy();
        evidence.firewall = Probe::Observed(all_profiles(false));
        let result = verdict(FIREWALL_ENABLED, &evidence);
        assert_eq!(result.status, CheckStatus::Fail);
        assert_eq!(
            result.summary,
            "The firewall is off for: Domain, Private, Public."
        );
    }

    #[test]
    fn defender_distinguishes_passive_off_stale_and_unreported() {
        let mut evidence = healthy();
        evidence.defender = Probe::Observed(DefenderState {
            mode: DefenderMode::Passive,
            realtime_on: false,
            antivirus_on: true,
            signature_age_days: Some(0),
        });
        assert_eq!(
            verdict(DEFENDER_REALTIME, &evidence).status,
            CheckStatus::Unknown,
            "passive mode does not show that the computer is unprotected or healthy"
        );

        evidence.defender = Probe::Observed(DefenderState {
            mode: DefenderMode::Active,
            realtime_on: false,
            antivirus_on: true,
            signature_age_days: Some(0),
        });
        assert_eq!(
            verdict(DEFENDER_REALTIME, &evidence).status,
            CheckStatus::Fail
        );

        evidence.defender = Probe::Observed(DefenderState {
            mode: DefenderMode::Active,
            realtime_on: true,
            antivirus_on: true,
            signature_age_days: Some(MAX_SIGNATURE_AGE_DAYS + 1),
        });
        let stale = verdict(DEFENDER_REALTIME, &evidence);
        assert_eq!(stale.status, CheckStatus::Fail);
        assert_eq!(stale.summary, "Protection signatures are 8 days old.");

        evidence.defender = Probe::Observed(DefenderState {
            mode: DefenderMode::Active,
            realtime_on: true,
            antivirus_on: true,
            signature_age_days: None,
        });
        assert_eq!(
            verdict(DEFENDER_REALTIME, &evidence).status,
            CheckStatus::Unknown
        );
    }

    #[test]
    fn defender_antivirus_turned_off_fails_even_when_realtime_is_on() {
        let mut evidence = healthy();
        evidence.defender = Probe::Observed(DefenderState {
            mode: DefenderMode::Active,
            realtime_on: true,
            antivirus_on: false,
            signature_age_days: Some(0),
        });
        let result = verdict(DEFENDER_REALTIME, &evidence);
        assert_eq!(result.status, CheckStatus::Fail);
        assert_eq!(
            result.summary,
            "Microsoft Defender antivirus is turned off."
        );
    }

    #[test]
    fn disk_distinguishes_suspended_partial_and_unavailable_states() {
        let mut evidence = healthy();
        let cases = [
            (
                DiskProtection::Unprotected,
                EncryptionProgress::InProgress,
                CheckStatus::Unknown,
            ),
            (
                DiskProtection::Unprotected,
                EncryptionProgress::Paused,
                CheckStatus::Unknown,
            ),
            (
                DiskProtection::Unprotected,
                EncryptionProgress::Decrypting,
                CheckStatus::Fail,
            ),
            (
                DiskProtection::Suspended,
                EncryptionProgress::Complete,
                CheckStatus::Fail,
            ),
            (
                DiskProtection::Unprotected,
                EncryptionProgress::NotReported,
                CheckStatus::Fail,
            ),
            (
                DiskProtection::NotReported,
                EncryptionProgress::Complete,
                CheckStatus::Unknown,
            ),
            (
                DiskProtection::Protected,
                EncryptionProgress::InProgress,
                CheckStatus::Unknown,
            ),
            (
                DiskProtection::Protected,
                EncryptionProgress::NotReported,
                CheckStatus::Unknown,
            ),
            (
                DiskProtection::Protected,
                EncryptionProgress::Complete,
                CheckStatus::Pass,
            ),
        ];
        for (protection, progress, expected) in cases {
            evidence.disk = Probe::Observed(DiskState {
                protection,
                progress,
            });
            assert_eq!(
                verdict(DISK_PROTECTED, &evidence).status,
                expected,
                "{protection:?} / {progress:?}"
            );
        }
    }

    #[test]
    fn update_restart_needs_an_assessment_time_before_it_passes() {
        let mut evidence = healthy();
        evidence.update = Probe::Observed(UpdateState {
            restart_required: true,
            assessed_at: None,
        });
        assert_eq!(
            verdict(UPDATE_RESTART, &evidence).status,
            CheckStatus::Fail,
            "a pending restart fails even without a time"
        );

        evidence.update = Probe::Observed(UpdateState {
            restart_required: false,
            assessed_at: None,
        });
        assert_eq!(
            verdict(UPDATE_RESTART, &evidence).status,
            CheckStatus::Unknown
        );

        evidence.update = Probe::Observed(UpdateState {
            restart_required: false,
            assessed_at: Some(Utc::now()),
        });
        let clear = verdict(UPDATE_RESTART, &evidence);
        assert_eq!(clear.status, CheckStatus::Pass);
        assert!(
            clear.summary.contains("does not prove"),
            "{}",
            clear.summary
        );
    }

    #[test]
    fn a_clear_restart_with_an_assessment_time_in_the_future_does_not_pass() {
        // A time after the read is not a finished assessment, for example after a clock change.
        let mut evidence = healthy();
        evidence.update = Probe::Observed(UpdateState {
            restart_required: false,
            assessed_at: Some(Utc::now() + chrono::TimeDelta::hours(1)),
        });
        let result = verdict(UPDATE_RESTART, &evidence);
        assert_eq!(result.status, CheckStatus::Unknown, "{}", result.summary);
        assert!(!result.summary.contains("UTC"), "{}", result.summary);
        assert!(
            result.next_step.contains("date and time"),
            "{}",
            result.next_step
        );
    }

    #[test]
    fn a_pending_restart_with_an_assessment_time_in_the_future_still_fails() {
        let mut evidence = healthy();
        evidence.update = Probe::Observed(UpdateState {
            restart_required: true,
            assessed_at: Some(Utc::now() + chrono::TimeDelta::hours(1)),
        });
        let result = verdict(UPDATE_RESTART, &evidence);
        assert_eq!(result.status, CheckStatus::Fail, "{}", result.summary);
        assert_eq!(
            result.next_step,
            "Restart this computer to finish installing updates."
        );
        assert!(!result.summary.contains("UTC"), "{}", result.summary);
    }

    #[test]
    fn a_clear_restart_shows_the_utc_time_that_windows_reported() {
        // Issue #65: the UTC clock read 02:25 and the search time was 02:19:19 UTC. The
        // summary must show that UTC time and must not show a converted time.
        let mut evidence = healthy();
        evidence.update = Probe::Observed(UpdateState {
            restart_required: false,
            assessed_at: Some(Utc.with_ymd_and_hms(2026, 12, 10, 2, 19, 19).unwrap()),
        });
        let result = verdict(UPDATE_RESTART, &evidence);
        assert_eq!(result.status, CheckStatus::Pass, "{}", result.summary);
        assert!(
            result
                .summary
                .contains("Windows Update last checked for updates at 2026-12-10 02:19 UTC."),
            "{}",
            result.summary
        );
    }

    #[test]
    fn missing_evidence_is_unknown_and_never_pass_for_every_check() {
        let evidence = FixtureEvidence {
            host: Probe::Observed(WindowsHost {
                edition: WindowsEdition::Pro,
                build: 22631,
            }),
            firewall: Probe::Gap(EvidenceGap::NotImplemented),
            defender: Probe::Gap(EvidenceGap::NotImplemented),
            disk: Probe::Gap(EvidenceGap::NotImplemented),
            update: Probe::Gap(EvidenceGap::NotImplemented),
        };
        assert_eq!(statuses(&evidence), [CheckStatus::Unknown; 4]);
    }

    #[test]
    fn access_denied_is_an_error_with_a_local_next_step() {
        let mut evidence = healthy();
        evidence.disk = Probe::Gap(EvidenceGap::AccessDenied);
        let result = verdict(DISK_PROTECTED, &evidence);
        assert_eq!(result.status, CheckStatus::Error);
        assert!(result.next_step.contains("installed account"));
    }

    #[test]
    fn unknown_host_identity_gives_unknown_for_every_check() {
        let mut evidence = healthy();
        evidence.host = Probe::Gap(EvidenceGap::NotImplemented);
        assert_eq!(statuses(&evidence), [CheckStatus::Unknown; 4]);
    }

    #[test]
    fn server_and_s_mode_are_not_applicable() {
        for edition in [WindowsEdition::Server, WindowsEdition::SMode] {
            let evidence = with_edition(edition, 20348);
            assert_eq!(statuses(&evidence), [CheckStatus::NotApplicable; 4]);
        }
    }

    #[test]
    fn unqualified_editions_and_builds_are_unknown() {
        for edition in [WindowsEdition::Education, WindowsEdition::Unrecognized] {
            assert_eq!(
                statuses(&with_edition(edition, 22631)),
                [CheckStatus::Unknown; 4],
                "{edition:?}"
            );
        }
        for build in [19041, 19044, 19046, 21999] {
            assert_eq!(
                statuses(&with_edition(WindowsEdition::Home, build)),
                [CheckStatus::Unknown; 4],
                "build {build}"
            );
        }
        // Windows 10 22H2 and every Windows 11 build are qualified.
        assert_eq!(
            statuses(&with_edition(WindowsEdition::Home, 19045)),
            [CheckStatus::Pass; 4]
        );
        assert_eq!(
            statuses(&with_edition(WindowsEdition::Enterprise, 26100)),
            [CheckStatus::Pass; 4]
        );
    }

    #[test]
    fn localized_windows_text_cannot_change_the_result() {
        // The evidence is typed, so a locale fact has no path into the verdict.
        let evidence = healthy();
        let mut facts_en = BTreeMap::new();
        facts_en.insert("locale".to_owned(), "en-US".to_owned());
        let mut facts_de = BTreeMap::new();
        facts_de.insert("locale".to_owned(), "de-DE".to_owned());
        let results_en: Vec<_> = BASELINE_CHECKS
            .iter()
            .map(|check| verdict(check.id, &evidence))
            .collect();
        let results_de: Vec<_> = BASELINE_CHECKS
            .iter()
            .map(|check| verdict(check.id, &evidence))
            .collect();
        assert_eq!(results_en, results_de);
        for result in results_en {
            assert!(result.summary.is_ascii(), "{}", result.summary);
        }
    }

    #[tokio::test]
    async fn unsupported_check_id_gives_unknown_not_an_error_text() {
        let provider = WindowsBaselineProvider::new(Arc::new(healthy()));
        let ctx = CheckContext::system(BTreeMap::new());
        let id = CheckId::parse("windows.not_a_check").expect("id");
        let params = BTreeMap::new();
        let result = provider
            .evaluate(&id, &params, &ctx)
            .await
            .expect("provider never returns an error");
        assert_eq!(result.status, CheckStatus::Unknown);
        assert_eq!(result.summary, "This provider does not run this check.");
    }

    #[tokio::test]
    async fn engine_applies_the_baseline_and_reports_each_check() {
        let mut engine = crate::checks::CheckEngine::new(StdDuration::from_secs(5));
        engine.register(Arc::new(WindowsBaselineProvider::new(Arc::new(healthy()))));
        let ctx = CheckContext::system(BTreeMap::new());
        let results = engine.evaluate_all(&default_checks(), &ctx).await;
        assert_eq!(results.len(), 4);
        assert!(results.iter().all(|r| r.mode == CheckMode::Report));
        assert!(results.iter().all(|r| r.status == CheckStatus::Pass));
    }

    #[tokio::test]
    async fn server_host_gives_not_applicable_for_every_check_through_the_engine() {
        let mut engine = crate::checks::CheckEngine::new(StdDuration::from_secs(5));
        engine.register(Arc::new(WindowsBaselineProvider::new(Arc::new(
            with_edition(WindowsEdition::Server, 20348),
        ))));
        let ctx = CheckContext::system(BTreeMap::new());
        let results = engine.evaluate_all(&default_checks(), &ctx).await;
        assert_eq!(results.len(), 4);
        for result in &results {
            assert_eq!(
                result.status,
                CheckStatus::NotApplicable,
                "{}",
                result.check_id
            );
        }
    }

    /// Reader whose host probe blocks its thread, as the PowerShell reader does while it waits.
    struct BlockingEvidence;

    impl WindowsEvidence for BlockingEvidence {
        fn host(&self) -> Probe<WindowsHost> {
            std::thread::sleep(StdDuration::from_millis(200));
            Probe::Gap(EvidenceGap::Failed)
        }
        fn firewall(&self) -> Probe<Vec<FirewallProfileState>> {
            Probe::Gap(EvidenceGap::Failed)
        }
        fn defender(&self) -> Probe<DefenderState> {
            Probe::Gap(EvidenceGap::Failed)
        }
        fn disk(&self) -> Probe<DiskState> {
            Probe::Gap(EvidenceGap::Failed)
        }
        fn update(&self) -> Probe<UpdateState> {
            Probe::Gap(EvidenceGap::Failed)
        }
    }

    #[tokio::test]
    async fn blocking_reader_runs_off_the_async_worker() {
        let ticks = Arc::new(std::sync::atomic::AtomicU32::new(0));
        let ticker = {
            let ticks = Arc::clone(&ticks);
            tokio::spawn(async move {
                loop {
                    tokio::time::sleep(StdDuration::from_millis(10)).await;
                    ticks.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                }
            })
        };
        let mut engine = crate::checks::CheckEngine::new(StdDuration::from_secs(5));
        engine.register(Arc::new(WindowsBaselineProvider::new(Arc::new(
            BlockingEvidence,
        ))));
        let ctx = CheckContext::system(BTreeMap::new());
        let results = engine.evaluate_all(&default_checks(), &ctx).await;
        ticker.abort();
        assert!(results.iter().all(|r| r.status == CheckStatus::Unknown));
        assert!(
            ticks.load(std::sync::atomic::Ordering::SeqCst) >= 5,
            "the reader blocked the async worker"
        );
    }

    #[tokio::test]
    async fn engine_timeout_gives_error_and_never_pass() {
        struct SlowProvider(WindowsBaselineProvider);
        impl CheckProvider for SlowProvider {
            fn definitions(&self) -> Vec<CheckDefinition> {
                self.0.definitions()
            }
            fn evaluate<'a>(
                &'a self,
                check_id: &'a CheckId,
                params: &'a BTreeMap<String, zorva_core::ParamValue>,
                ctx: &'a CheckContext,
            ) -> CheckFuture<'a, Result<CheckResult, String>> {
                Box::pin(async move {
                    tokio::time::sleep(StdDuration::from_secs(5)).await;
                    self.0.evaluate(check_id, params, ctx).await
                })
            }
        }
        let mut engine = crate::checks::CheckEngine::new(StdDuration::from_millis(20));
        engine.register(Arc::new(SlowProvider(WindowsBaselineProvider::new(
            Arc::new(healthy()),
        ))));
        let ctx = CheckContext::system(BTreeMap::new());
        let results = engine.evaluate_all(&default_checks(), &ctx).await;
        assert!(results.iter().all(|r| r.status == CheckStatus::Error));
        assert!(
            results
                .iter()
                .all(|r| r.summary.starts_with("check timed out")),
            "a timeout summary is fixed engine text"
        );
    }

    fn result(id: &str, status: CheckStatus) -> CheckResult {
        CheckResult {
            check_id: CheckId::parse(id).expect("id"),
            status,
            mode: CheckMode::Report,
            enforcement: EnforcementOutcome::NotAttempted,
            summary: String::new(),
            details: None,
            remediation_hint: None,
            evaluated_at: Utc::now(),
            duration_ms: 0,
        }
    }

    #[test]
    fn empty_assessment_is_never_compliant_and_scores_zero() {
        let none = BTreeSet::new();
        assert_eq!(
            assess(DeviceState::Compliant, 100, &[], &none),
            (DeviceState::AtRisk, 0)
        );
        let all_na = [result(FIREWALL_ENABLED, CheckStatus::NotApplicable)];
        assert_eq!(
            assess(DeviceState::Compliant, 100, &all_na, &none),
            (DeviceState::AtRisk, 0),
            "a server edition with only exclusions is not compliant"
        );
        assert_eq!(
            assess(DeviceState::Stale, 0, &[], &none),
            (DeviceState::Stale, 0),
            "a stale device stays stale"
        );
    }

    #[test]
    fn unknown_result_has_no_grace_period() {
        let none = BTreeSet::new();
        let results = [
            result(FIREWALL_ENABLED, CheckStatus::Pass),
            result(DEFENDER_REALTIME, CheckStatus::Unknown),
        ];
        // The RFC grace period would report Compliant for a fresh Unknown result.
        assert_eq!(
            assess(DeviceState::Compliant, 60, &results, &none),
            (DeviceState::AtRisk, 60)
        );
        let error = [result(DISK_PROTECTED, CheckStatus::Error)];
        assert_eq!(
            assess(DeviceState::Compliant, 0, &error, &none).0,
            DeviceState::AtRisk
        );
    }

    #[test]
    fn excepted_unresolved_result_counts_as_accepted() {
        let excepted: BTreeSet<CheckId> = [CheckId::parse(DEFENDER_REALTIME).expect("id")]
            .into_iter()
            .collect();
        let unknown_only = [result(DEFENDER_REALTIME, CheckStatus::Unknown)];
        assert_eq!(
            assess(DeviceState::Compliant, 100, &unknown_only, &excepted),
            (DeviceState::AtRisk, 0)
        );
        let results = [
            result(FIREWALL_ENABLED, CheckStatus::Pass),
            result(DEFENDER_REALTIME, CheckStatus::Unknown),
        ];
        assert_eq!(
            assess(DeviceState::Compliant, 100, &results, &excepted),
            (DeviceState::Compliant, 100)
        );
    }

    #[test]
    fn fail_keeps_its_base_state_when_assessed() {
        let none = BTreeSet::new();
        let results = [result(FIREWALL_ENABLED, CheckStatus::Fail)];
        assert_eq!(
            assess(DeviceState::AtRisk, 0, &results, &none),
            (DeviceState::AtRisk, 0)
        );
        assert_eq!(
            assess(DeviceState::NonCompliant, 0, &results, &none).0,
            DeviceState::NonCompliant
        );
    }

    #[test]
    fn standalone_spec_keeps_a_local_policy_file_unchanged() {
        let policy = DeviceSpec {
            policies: BTreeMap::from([("ci.offline-marker".to_owned(), "local".to_owned())]),
            ..DeviceSpec::default()
        };
        assert_eq!(
            standalone_spec(Some(&policy), Platform::Windows),
            policy,
            "a local file is authoritative, so no baseline is added to it"
        );
        assert_eq!(
            standalone_spec(None, Platform::Fedora),
            DeviceSpec::default(),
            "Linux keeps the empty default"
        );
        // The baseline is applied only on a Windows host, because only there are its providers registered.
        let windows = standalone_spec(None, Platform::Windows);
        if cfg!(windows) {
            assert_eq!(windows.checks.len(), 4);
        } else {
            assert_eq!(windows, DeviceSpec::default());
        }
        assert!(windows.policies.is_empty());
    }
}
