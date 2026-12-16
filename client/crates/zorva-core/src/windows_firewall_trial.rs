//! Opt-in trial that turns on one Windows Firewall profile with a durable recovery plan (issue #64).
//!
//! This module holds the rules only. It does no file or system I/O. The elevated CLI writes the
//! journal, the firewall settings and the scheduled recovery. It calls these functions for each
//! decision.
//!
//! Rules:
//! - The journal is written before the first firewall write. It holds the previous value, the boot
//!   and the deadline. Recovery needs nothing else.
//! - Recovery runs at the deadline, or after any reboot that happens before the trial ends.
//! - Recovery reverts only the value that Zorva wrote. An unchanged previous value needs no write.
//!   A value that a later external edit changed is kept.
//! - Confirmation needs a fresh read after the write. Standalone computers confirm with the typed
//!   code. Managed computers need a manager acknowledgement through [`ManagedAcknowledgement`].
//!   A missing manager acknowledgement triggers recovery.
//! - Repeated failed trials suspend new trials until an administrator clears the suspension.

use crate::windows_baseline::FirewallProfile;
use crate::windows_firewall_change::{
    ApprovalBasis, EnableReview, ProfileFacts, ReviewOutcome, confirmation_code,
};
use crate::{CheckMode, DeviceId};
use chrono::Duration;

/// Clock types. Callers use these names, so they need no direct dependency on `chrono`.
pub use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};

/// Version of the journal file. A journal with another version is never acted on.
pub const JOURNAL_VERSION: u32 = 1;
/// Seconds from the start of the trial to its deadline. Confirmation must finish before it.
pub const TRIAL_LIFETIME_SECS: i64 = 300;
/// Consecutive failed trials that suspend new trials.
pub const SUSPEND_AFTER_FAILURES: u32 = 2;

/// Lifecycle of one trial. `Confirmed`, `Recovered` and `NeedsAdmin` are final.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TrialState {
    /// The journal is written. No firewall write has started.
    Armed,
    /// A persistent write was requested. Readback is pending.
    Writing,
    /// A restore started. Verify both stores before recording recovery.
    Restoring(StoreValues),
    /// The write finished. The trial waits for confirmation.
    Applied,
    /// Confirmation passed. The change stays. Recovery does nothing.
    Confirmed,
    /// Recovery ran. The change is reverted or kept by an external edit.
    Recovered,
    /// Recovery could not read or verify the firewall. Nothing else was written. An administrator
    /// must check the computer.
    NeedsAdmin,
}

/// Values of one profile in the two stores. Zorva writes `true` to both stores.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct StoreValues {
    /// Enabled value in the active (effective) store.
    pub active: bool,
    /// Enabled value in the persistent local store.
    pub persistent: bool,
}

/// The value that Zorva writes to both stores.
pub const ZORVA_VALUE: StoreValues = StoreValues {
    active: true,
    persistent: true,
};

/// Durable record of one trial. It is written before the first firewall write.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TrialJournal {
    /// Version of this file. See [`JOURNAL_VERSION`].
    pub version: u32,
    /// Device that the trial belongs to.
    pub device_id: DeviceId,
    /// Profile that the trial turns on.
    pub profile: FirewallProfile,
    /// Digest of the review that the administrator confirmed locally.
    pub review_digest: String,
    /// Values read before the write. Recovery restores these values.
    pub previous: StoreValues,
    /// Boot identifier when the trial started. A different boot means a reboot happened.
    pub boot_id: String,
    /// When the trial started.
    pub armed_at: DateTime<Utc>,
    /// When recovery is due if the trial is not confirmed.
    pub deadline: DateTime<Utc>,
    /// Lifecycle state.
    pub state: TrialState,
    /// Commit the outcome and the failure count together.
    pub ledger: SuspensionLedger,
}

/// Count of failed trials. A suspended ledger refuses new trials.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct SuspensionLedger {
    /// Failed trials in a row, reset by a confirmed trial.
    pub consecutive_failures: u32,
    /// True when new trials are refused until an administrator clears the suspension.
    pub suspended: bool,
}

/// Final result of a trial, for the ledger.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TrialOutcome {
    /// The change was confirmed.
    Confirmed,
    /// The trial recovered or could not be verified.
    Failed,
}

impl SuspensionLedger {
    /// Records the final outcome of one trial.
    pub fn record(&mut self, outcome: TrialOutcome) {
        match outcome {
            TrialOutcome::Confirmed => {
                self.consecutive_failures = 0;
            }
            TrialOutcome::Failed => {
                self.consecutive_failures = self.consecutive_failures.saturating_add(1);
                if self.consecutive_failures >= SUSPEND_AFTER_FAILURES {
                    self.suspended = true;
                }
            }
        }
    }

    /// Clears the suspension and the failure count. Only an administrator action calls this.
    pub fn clear(&mut self) {
        *self = Self::default();
    }
}

/// Why a trial may not start. Each variant is a stable code.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StartRefusal {
    /// The ledger is suspended after repeated failures.
    Suspended,
    /// The review is blocked, or the check is not in enforce mode.
    NotReady,
    /// The review is for a managed computer. The manager acknowledgement is not connected.
    ManagedNotConnected,
    /// The review is past its lifetime.
    ReviewExpired,
    /// A store value is not the off value that the review must show.
    PreviousNotOff,
}

impl StartRefusal {
    /// Returns the stable code for this refusal.
    #[must_use]
    pub const fn code(self) -> &'static str {
        match self {
            Self::Suspended => "suspended",
            Self::NotReady => "not_ready",
            Self::ManagedNotConnected => "managed_not_connected",
            Self::ReviewExpired => "review_expired",
            Self::PreviousNotOff => "previous_not_off",
        }
    }
}

/// Builds the journal for a trial from a review that the administrator confirmed locally.
///
/// # Errors
///
/// Returns the first [`StartRefusal`] that applies. Nothing is built when a refusal applies.
pub fn plan_start(
    review: &EnableReview,
    ledger: &SuspensionLedger,
    boot_id: &str,
    now: DateTime<Utc>,
) -> Result<TrialJournal, StartRefusal> {
    if ledger.suspended {
        return Err(StartRefusal::Suspended);
    }
    if review.check_mode != CheckMode::Enforce {
        return Err(StartRefusal::NotReady);
    }
    match &review.outcome {
        ReviewOutcome::Blocked { .. } => return Err(StartRefusal::NotReady),
        ReviewOutcome::Ready { basis } => {
            if (*basis == ApprovalBasis::LocalConsent) == review.enrolled {
                return Err(StartRefusal::ManagedNotConnected);
            }
        }
    }
    if now >= review.expires_at {
        return Err(StartRefusal::ReviewExpired);
    }
    let (Some(active), Some(persistent)) =
        (review.facts.active_enabled, review.facts.persistent_enabled)
    else {
        return Err(StartRefusal::NotReady);
    };
    if active || persistent {
        return Err(StartRefusal::PreviousNotOff);
    }
    Ok(TrialJournal {
        version: JOURNAL_VERSION,
        device_id: review.device_id,
        profile: review.facts.profile,
        review_digest: review.digest.clone(),
        previous: StoreValues { active, persistent },
        boot_id: boot_id.to_owned(),
        armed_at: now,
        ledger: ledger.clone(),
        deadline: {
            let end = now + Duration::seconds(TRIAL_LIFETIME_SECS);
            if review.enrolled {
                end.min(review.expires_at)
            } else {
                end
            }
        },
        state: TrialState::Armed,
    })
}

/// Returns true when recovery must run now. Final trials never need recovery.
#[must_use]
pub fn recovery_due(journal: &TrialJournal, now: DateTime<Utc>, boot_id: &str) -> bool {
    matches!(
        journal.state,
        TrialState::Armed | TrialState::Writing | TrialState::Restoring(_) | TrialState::Applied
    ) && (now >= journal.deadline || boot_id != journal.boot_id)
}

/// What recovery does with the firewall setting.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RecoveryAction {
    /// Write the previous value to both stores. The Zorva value is still in place.
    RestorePrevious,
    /// The previous value is already in place. Write nothing.
    AlreadyPrevious,
    /// A later external edit changed the value. Keep it and write nothing.
    PreserveExternal,
    /// The state cannot be read or does not match the journal. Write nothing and report it.
    ManualRequired(&'static str),
}

/// Decides the recovery action from a fresh read of the profile.
///
/// A mixed state is restored only while the trial is `Writing`, because a partial write is
/// possible then. After `Applied`, a mixed state means an external edit, so it is kept.
#[must_use]
pub fn plan_recovery(journal: &TrialJournal, current: &ProfileFacts) -> RecoveryAction {
    if current.profile != journal.profile {
        return RecoveryAction::ManualRequired("the profile read does not match the journal");
    }
    let (Some(active), Some(persistent)) = (current.active_enabled, current.persistent_enabled)
    else {
        return RecoveryAction::ManualRequired("the firewall setting could not be read");
    };
    let now = StoreValues { active, persistent };
    if now == journal.previous {
        RecoveryAction::AlreadyPrevious
    } else if journal.state == TrialState::Armed {
        RecoveryAction::PreserveExternal
    } else if let TrialState::Restoring(before) = journal.state {
        // Windows can apply a partial persistent write to the active
        // store on reboot. The reverse transition is an external change.
        if now == before || now == ZORVA_VALUE {
            RecoveryAction::RestorePrevious
        } else if now.persistent == journal.previous.persistent {
            RecoveryAction::ManualRequired("the active store has not confirmed the restore")
        } else {
            RecoveryAction::PreserveExternal
        }
    } else if now == ZORVA_VALUE
        || (journal.state == TrialState::Writing && now.persistent == ZORVA_VALUE.persistent)
    {
        RecoveryAction::RestorePrevious
    } else {
        RecoveryAction::PreserveExternal
    }
}

/// Why a trial could not be confirmed. Each variant is a stable code.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ConfirmRefusal {
    /// The deadline passed before confirmation.
    Late,
    /// The fresh read after the write does not show the Zorva value.
    PostChangeMismatch,
    /// The typed code does not match the review digest.
    CodeMismatch,
    /// The manager acknowledgement was refused or is not connected. The reason is fixed text.
    ManagedNotAcknowledged(String),
}

impl ConfirmRefusal {
    /// Returns the stable code for this refusal.
    #[must_use]
    pub const fn code(&self) -> &'static str {
        match self {
            Self::Late => "late",
            Self::PostChangeMismatch => "post_change_mismatch",
            Self::CodeMismatch => "code_mismatch",
            Self::ManagedNotAcknowledged(_) => "managed_not_acknowledged",
        }
    }
}

/// Source of a fresh manager acknowledgement for a managed trial.
///
/// The server integration implements this trait. It must return `Ok` only for a fresh, positive
/// acknowledgement of this trial. Any other result, including an error, makes the trial recover.
pub trait ManagedAcknowledgement {
    /// Checks the acknowledgement for the trial after its write.
    ///
    /// # Errors
    ///
    /// Returns a fixed reason when no fresh positive acknowledgement exists.
    fn acknowledge(
        &self,
        journal: &TrialJournal,
        post: &ProfileFacts,
        now: DateTime<Utc>,
    ) -> Result<(), String>;
}

/// The acknowledgement that is used until the manager integration is connected. It always refuses.
#[derive(Debug, Clone, Copy, Default)]
pub struct NotConnected;

impl ManagedAcknowledgement for NotConnected {
    fn acknowledge(
        &self,
        _journal: &TrialJournal,
        _post: &ProfileFacts,
        _now: DateTime<Utc>,
    ) -> Result<(), String> {
        Err("the manager acknowledgement is not connected".to_owned())
    }
}

/// Checks that the fresh read after the write shows the Zorva value for the trial's profile.
fn post_change_ok(journal: &TrialJournal, post: &ProfileFacts) -> Result<(), ConfirmRefusal> {
    let shows_zorva = post.profile == journal.profile
        && post.active_enabled == Some(ZORVA_VALUE.active)
        && post.persistent_enabled == Some(ZORVA_VALUE.persistent);
    if shows_zorva {
        Ok(())
    } else {
        Err(ConfirmRefusal::PostChangeMismatch)
    }
}

/// Confirms a standalone trial with the code that the administrator typed after the write.
///
/// # Errors
///
/// Returns the first [`ConfirmRefusal`] that applies.
pub fn confirm_local(
    journal: &TrialJournal,
    post: &ProfileFacts,
    typed_code: &str,
    now: DateTime<Utc>,
) -> Result<(), ConfirmRefusal> {
    if now >= journal.deadline {
        return Err(ConfirmRefusal::Late);
    }
    post_change_ok(journal, post)?;
    if typed_code.trim().to_ascii_lowercase() != confirmation_code(&journal.review_digest) {
        return Err(ConfirmRefusal::CodeMismatch);
    }
    Ok(())
}

/// Confirms a managed trial with the manager acknowledgement. The acknowledgement is checked
/// only after the deadline and the post-change read pass.
///
/// # Errors
///
/// Returns the first [`ConfirmRefusal`] that applies.
pub fn confirm_managed(
    journal: &TrialJournal,
    post: &ProfileFacts,
    ack: &dyn ManagedAcknowledgement,
    now: DateTime<Utc>,
) -> Result<(), ConfirmRefusal> {
    if now >= journal.deadline {
        return Err(ConfirmRefusal::Late);
    }
    post_change_ok(journal, post)?;
    ack.acknowledge(journal, post, now)
        .map_err(ConfirmRefusal::ManagedNotAcknowledged)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::windows_firewall_change::review;

    fn now() -> DateTime<Utc> {
        DateTime::parse_from_rfc3339("2026-12-16T10:00:00Z")
            .expect("time")
            .with_timezone(&Utc)
    }

    fn device() -> DeviceId {
        DeviceId::from_uuid(uuid::Uuid::from_u128(0x64))
    }

    fn off_facts(profile: FirewallProfile) -> ProfileFacts {
        ProfileFacts {
            profile,
            active_enabled: Some(false),
            persistent_enabled: Some(false),
            group_policy_controlled: Some(false),
            other_management: Some(false),
            is_current_profile: Some(false),
            local_policy_modify: None,
            inbound_allow_rules: Some(2),
        }
    }

    fn ready_review(enrolled: bool) -> EnableReview {
        review(
            device(),
            enrolled,
            CheckMode::Enforce,
            off_facts(FirewallProfile::Public),
            now(),
        )
    }

    fn journal() -> TrialJournal {
        plan_start(
            &ready_review(false),
            &SuspensionLedger::default(),
            "boot-a",
            now(),
        )
        .expect("journal")
    }

    fn post(
        profile: FirewallProfile,
        active: Option<bool>,
        persistent: Option<bool>,
    ) -> ProfileFacts {
        ProfileFacts {
            active_enabled: active,
            persistent_enabled: persistent,
            ..off_facts(profile)
        }
    }

    #[test]
    fn a_ready_standalone_review_builds_an_armed_journal_with_the_previous_values() {
        let j = journal();
        assert_eq!(j.state, TrialState::Armed);
        assert_eq!(j.version, JOURNAL_VERSION);
        assert_eq!(j.profile, FirewallProfile::Public);
        assert_eq!(
            j.previous,
            StoreValues {
                active: false,
                persistent: false
            }
        );
        assert_eq!(j.boot_id, "boot-a");
        assert_eq!(j.deadline, now() + Duration::seconds(TRIAL_LIFETIME_SECS));
    }

    #[test]
    fn a_blocked_review_or_report_mode_never_starts_a_trial() {
        let mut blocked = ready_review(false);
        blocked.outcome = ReviewOutcome::Blocked {
            blocker: crate::windows_firewall_change::Blocker::GroupPolicy,
        };
        assert_eq!(
            plan_start(&blocked, &SuspensionLedger::default(), "b", now()),
            Err(StartRefusal::NotReady)
        );
        let report = review(
            device(),
            false,
            CheckMode::Report,
            off_facts(FirewallProfile::Public),
            now(),
        );
        assert_eq!(
            plan_start(&report, &SuspensionLedger::default(), "b", now()),
            Err(StartRefusal::NotReady)
        );
    }

    #[test]
    fn an_enrolled_review_needs_both_approvals() {
        let mut enrolled = ready_review(true);
        let late = enrolled.expires_at - Duration::seconds(30);
        let trial =
            plan_start(&enrolled, &SuspensionLedger::default(), "b", late).expect("approved");
        assert_eq!(trial.deadline, enrolled.expires_at);
        enrolled.outcome = ReviewOutcome::Ready {
            basis: ApprovalBasis::LocalConsent,
        };
        assert_eq!(
            plan_start(&enrolled, &SuspensionLedger::default(), "b", now()),
            Err(StartRefusal::ManagedNotConnected)
        );
    }

    #[test]
    fn a_profile_that_is_not_off_in_both_stores_never_starts() {
        let mut review_value = ready_review(false);
        review_value.facts.persistent_enabled = Some(true);
        assert_eq!(
            plan_start(&review_value, &SuspensionLedger::default(), "b", now()),
            Err(StartRefusal::PreviousNotOff)
        );
    }

    #[test]
    fn an_expired_review_or_a_suspended_ledger_never_starts() {
        let r = ready_review(false);
        let late = r.expires_at;
        assert_eq!(
            plan_start(&r, &SuspensionLedger::default(), "b", late),
            Err(StartRefusal::ReviewExpired)
        );
        let suspended = SuspensionLedger {
            consecutive_failures: 2,
            suspended: true,
        };
        assert_eq!(
            plan_start(&r, &suspended, "b", now()),
            Err(StartRefusal::Suspended)
        );
    }

    #[test]
    fn recovery_is_not_due_inside_the_deadline_in_the_same_boot() {
        let j = journal();
        let inside = now() + Duration::seconds(TRIAL_LIFETIME_SECS - 1);
        assert!(!recovery_due(&j, inside, "boot-a"));
    }

    #[test]
    fn recovery_is_due_at_the_deadline_or_after_a_reboot() {
        let j = journal();
        assert!(recovery_due(&j, j.deadline, "boot-a"));
        assert!(recovery_due(&j, now(), "boot-b"));
    }

    #[test]
    fn a_final_trial_never_needs_recovery() {
        let mut j = journal();
        j.state = TrialState::Confirmed;
        assert!(!recovery_due(&j, j.deadline, "boot-b"));
        j.state = TrialState::Recovered;
        assert!(!recovery_due(&j, j.deadline, "boot-b"));
        j.state = TrialState::NeedsAdmin;
        assert!(!recovery_due(&j, j.deadline, "boot-b"));
    }

    #[test]
    fn recovery_restores_only_the_zorva_value() {
        let mut j = journal();
        j.state = TrialState::Applied;
        let zorva = post(FirewallProfile::Public, Some(true), Some(true));
        assert_eq!(plan_recovery(&j, &zorva), RecoveryAction::RestorePrevious);
    }

    #[test]
    fn recovery_writes_nothing_when_the_previous_value_is_already_in_place() {
        let j = journal();
        let off = post(FirewallProfile::Public, Some(false), Some(false));
        assert_eq!(plan_recovery(&j, &off), RecoveryAction::AlreadyPrevious);
    }

    #[test]
    fn recovery_keeps_a_mixed_state_after_the_write_finished() {
        let mut j = journal();
        j.state = TrialState::Applied;
        let mixed = post(FirewallProfile::Public, Some(true), Some(false));
        assert_eq!(plan_recovery(&j, &mixed), RecoveryAction::PreserveExternal);
    }

    #[test]
    fn recovery_restores_a_partial_write_that_may_have_started() {
        let mut j = journal();
        let enabled = post(FirewallProfile::Public, Some(true), Some(true));
        assert_eq!(
            plan_recovery(&j, &enabled),
            RecoveryAction::PreserveExternal
        );
        j.state = TrialState::Restoring(StoreValues {
            active: false,
            persistent: true,
        });
        let partial = post(FirewallProfile::Public, Some(false), Some(true));
        assert_eq!(plan_recovery(&j, &partial), RecoveryAction::RestorePrevious);
        assert_eq!(plan_recovery(&j, &enabled), RecoveryAction::RestorePrevious);
        let pending = post(FirewallProfile::Public, Some(true), Some(false));
        assert!(matches!(
            plan_recovery(&j, &pending),
            RecoveryAction::ManualRequired(_)
        ));
        j.state = TrialState::Writing;
        let mixed = post(FirewallProfile::Public, Some(true), Some(false));
        assert_eq!(plan_recovery(&j, &mixed), RecoveryAction::PreserveExternal);
        let wrote_persistent = post(FirewallProfile::Public, Some(false), Some(true));
        assert_eq!(
            plan_recovery(&j, &wrote_persistent),
            RecoveryAction::RestorePrevious
        );
    }

    #[test]
    fn recovery_refuses_an_unreadable_or_other_profile_read() {
        let j = journal();
        let unreadable = post(FirewallProfile::Public, None, Some(true));
        assert!(matches!(
            plan_recovery(&j, &unreadable),
            RecoveryAction::ManualRequired(_)
        ));
        let other = post(FirewallProfile::Domain, Some(true), Some(true));
        assert!(matches!(
            plan_recovery(&j, &other),
            RecoveryAction::ManualRequired(_)
        ));
    }

    #[test]
    fn local_confirmation_needs_the_zorva_value_the_code_and_the_deadline() {
        let j = journal();
        let zorva = post(FirewallProfile::Public, Some(true), Some(true));
        let code = confirmation_code(&j.review_digest);
        assert_eq!(
            confirm_local(&j, &zorva, &code.to_ascii_uppercase(), now()),
            Ok(())
        );
        assert_eq!(
            confirm_local(&j, &zorva, "wrong", now()),
            Err(ConfirmRefusal::CodeMismatch)
        );
        assert_eq!(
            confirm_local(&j, &off_facts(FirewallProfile::Public), &code, now()),
            Err(ConfirmRefusal::PostChangeMismatch)
        );
        assert_eq!(
            confirm_local(&j, &zorva, &code, j.deadline),
            Err(ConfirmRefusal::Late)
        );
    }

    #[test]
    fn the_default_managed_acknowledgement_is_not_connected_and_fails_closed() {
        let j = journal();
        let zorva = post(FirewallProfile::Public, Some(true), Some(true));
        assert_eq!(
            confirm_managed(&j, &zorva, &NotConnected, now()),
            Err(ConfirmRefusal::ManagedNotAcknowledged(
                "the manager acknowledgement is not connected".to_owned()
            ))
        );
    }

    struct Accepts;
    impl ManagedAcknowledgement for Accepts {
        fn acknowledge(
            &self,
            _: &TrialJournal,
            _: &ProfileFacts,
            _: DateTime<Utc>,
        ) -> Result<(), String> {
            Ok(())
        }
    }

    #[test]
    fn a_fresh_manager_acknowledgement_confirms_only_with_the_zorva_value() {
        let j = journal();
        let zorva = post(FirewallProfile::Public, Some(true), Some(true));
        assert_eq!(confirm_managed(&j, &zorva, &Accepts, now()), Ok(()));
        assert_eq!(
            confirm_managed(&j, &off_facts(FirewallProfile::Public), &Accepts, now()),
            Err(ConfirmRefusal::PostChangeMismatch)
        );
    }

    #[test]
    fn the_ledger_suspends_after_repeated_failures_and_a_success_resets_it() {
        let mut ledger = SuspensionLedger::default();
        ledger.record(TrialOutcome::Failed);
        assert!(!ledger.suspended);
        ledger.record(TrialOutcome::Confirmed);
        assert_eq!(ledger.consecutive_failures, 0);
        ledger.record(TrialOutcome::Failed);
        ledger.record(TrialOutcome::Failed);
        assert!(ledger.suspended);
        assert_eq!(
            plan_start(&ready_review(false), &ledger, "b", now()),
            Err(StartRefusal::Suspended)
        );
        ledger.clear();
        assert_eq!(ledger, SuspensionLedger::default());
    }

    #[test]
    fn refusal_codes_are_stable_and_distinct() {
        let start = [
            StartRefusal::Suspended,
            StartRefusal::NotReady,
            StartRefusal::ManagedNotConnected,
            StartRefusal::ReviewExpired,
            StartRefusal::PreviousNotOff,
        ];
        let codes: std::collections::BTreeSet<_> = start.iter().map(|r| r.code()).collect();
        assert_eq!(codes.len(), start.len());
        assert_eq!(ConfirmRefusal::Late.code(), "late");
    }
}
