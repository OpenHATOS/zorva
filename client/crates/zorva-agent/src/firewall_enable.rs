//! Service side of the Windows Firewall enable review (issue #63).
//!
//! The service polls the protected mailbox folder. For each request file it:
//!
//! 1. reads the file and deletes it at once;
//! 2. for a review, reads the firewall facts for one profile, decides whether the change may
//!    be confirmed, and holds a ready review in memory for a short time;
//! 3. for an approve, reads the facts again, checks the local consent and any managed
//!    authorization against the reviewed change, and records the outcome in the audit log.
//!
//! This module never changes the firewall. An accepted approval is recorded and answered,
//! and nothing else happens. The write is part of issue #64.
//!
//! A review session is single-use and expires after [`SESSION_LIFETIME`]. An approval that
//! cannot be audited is refused, so no approval exists without a record.

use std::collections::HashMap;
use std::io::Write as _;
use std::path::Path;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

use chrono::{DateTime, Utc};
use zorva_core::windows_baseline::FirewallProfile;
use zorva_core::windows_firewall_change::{
    ApprovalBasis, AuditOutcome, EnableAuditEvent, EnableReview, LocalConsent, ProfileFacts,
    Rejection, ReviewOutcome, SignedManagedAuthorization, authorize, review,
};
use zorva_core::{CheckMode, DeviceId, PolicyKeyRing};
use zorva_ipc::windows_firewall::{
    FirewallRequest, FirewallResponse, REQUEST_FILE_PREFIX, audit_path, read_request,
    write_response,
};

/// How long a ready review waits for the administrator to approve it.
pub(crate) const SESSION_LIFETIME: Duration = Duration::from_mins(5);

/// Read-only firewall facts for one profile.
pub trait FirewallControlEvidence: Send + Sync {
    /// Returns the facts of `profile`. It must not change the computer.
    fn facts(&self, profile: FirewallProfile) -> ProfileFacts;
}

/// Device facts that a review needs. The service reads them for each request.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ReviewContext {
    /// Device that the review belongs to.
    pub device_id: DeviceId,
    /// Whether the device is enrolled with a manager.
    pub enrolled: bool,
    /// Effective mode of the firewall check.
    pub check_mode: CheckMode,
}

/// Dependencies of one poll. They are borrowed so that tests can supply their own.
pub(crate) struct Deps<'a> {
    pub evidence: &'a dyn FirewallControlEvidence,
    pub keyring: &'a PolicyKeyRing,
    pub live: Option<&'a crate::ServiceState>,
    pub stopping: &'a AtomicBool,
}

struct PendingReview {
    review: EnableReview,
    expires: Instant,
}

/// Ready reviews that wait for an approval. Only the most recent review is kept.
#[derive(Default)]
pub(crate) struct Sessions {
    pending: HashMap<String, PendingReview>,
    managed_trial: Option<ManagedTrial>,
}

struct ManagedTrial {
    approval: String,
    review: EnableReview,
    origin: String,
    expires: Instant,
}

/// Facts with every value unknown. The decision blocks on any unknown value that it uses.
#[must_use]
pub fn unreadable_facts(profile: FirewallProfile) -> ProfileFacts {
    ProfileFacts {
        profile,
        active_enabled: None,
        persistent_enabled: None,
        group_policy_controlled: None,
        other_management: None,
        is_current_profile: None,
        local_policy_modify: None,
        inbound_allow_rules: None,
    }
}

/// Remove abandoned replies, never requests or the audit file. Limit work per sweep.
fn expire_replies(dir: &Path, now: std::time::SystemTime) {
    let Ok(entries) = std::fs::read_dir(dir) else {
        return;
    };
    for entry in entries
        .flatten()
        .filter(|entry| {
            let name = entry.file_name();
            let Some(id) = name
                .to_str()
                .and_then(|s| s.strip_prefix(zorva_ipc::windows_firewall::RESPONSE_FILE_PREFIX))
                .and_then(|s| s.strip_suffix(".json"))
            else {
                return false;
            };
            uuid::Uuid::parse_str(id).is_ok()
                && entry
                    .metadata()
                    .and_then(|m| m.modified())
                    .is_ok_and(|time| {
                        now.duration_since(time)
                            .is_ok_and(|age| age >= SESSION_LIFETIME)
                    })
        })
        .take(32)
    {
        let _ = std::fs::remove_file(entry.path());
    }
}

/// Handle one request per poll so shutdown and enrollment changes can interrupt a backlog.
pub(crate) fn process_pending(
    dir: &Path,
    context: ReviewContext,
    deps: &Deps<'_>,
    sessions: &mut Sessions,
) -> usize {
    let Ok(entries) = std::fs::read_dir(dir) else {
        return 0;
    };
    let mut handled = 0;
    for entry in entries.flatten() {
        if deps.stopping.load(Ordering::Acquire) || handled > 0 {
            break;
        }
        let name = entry.file_name();
        let Some(name) = name.to_str() else { continue };
        let Some(id) = name
            .strip_prefix(REQUEST_FILE_PREFIX)
            .and_then(|rest| rest.strip_suffix(".json"))
        else {
            continue;
        };
        let id = id.to_owned();
        let path = entry.path();
        let parsed = read_request(&path);
        // The request file is removed before anything else runs.
        if std::fs::remove_file(&path).is_err() {
            tracing::warn!("could not remove firewall request, deferring processing");
            continue;
        }
        let now = Utc::now();
        let response = match parsed {
            Err(detail) => FirewallResponse::Failed { detail },
            Ok(FirewallRequest::Review {
                profile,
                request_approval,
            }) => {
                let mut context = context;
                if !request_approval && context.check_mode == CheckMode::Enforce {
                    context.check_mode = CheckMode::Report;
                }
                handle_review(dir, context, deps, sessions, profile, now)
            }
            Ok(FirewallRequest::ConfirmTrial {
                approval,
                review_digest,
                profile,
            }) => confirm_trial(dir, deps, sessions, approval, &review_digest, profile),
            Ok(FirewallRequest::Approve {
                managed,
                session,
                profile,
                review_digest,
                confirm_profile,
                confirm_code,
            }) => handle_approve(
                dir,
                context,
                deps,
                sessions,
                &Approval {
                    managed: managed.as_deref(),
                    session: &session,
                    profile,
                    review_digest: &review_digest,
                    confirm_profile: &confirm_profile,
                    confirm_code: &confirm_code,
                },
                now,
            ),
        };
        if let Err(error) = write_response(dir, &id, &response) {
            tracing::warn!(%error, "could not write the firewall response");
        }
        handled += 1;
    }
    let now = Instant::now();
    sessions.pending.retain(|_, pending| now < pending.expires);
    handled
}

fn handle_review(
    dir: &Path,
    context: ReviewContext,
    deps: &Deps<'_>,
    sessions: &mut Sessions,
    profile: FirewallProfile,
    now: DateTime<Utc>,
) -> FirewallResponse {
    let expires = Instant::now() + SESSION_LIFETIME;
    let facts = deps.evidence.facts(profile);
    let reviewed = review(
        context.device_id,
        context.enrolled,
        context.check_mode,
        facts,
        now,
    );
    match &reviewed.outcome {
        ReviewOutcome::Ready { .. } => {
            let session = uuid::Uuid::new_v4().to_string();
            sessions.pending.clear();
            sessions.pending.insert(
                session.clone(),
                PendingReview {
                    review: reviewed.clone(),
                    expires,
                },
            );
            FirewallResponse::Review {
                session: Some(session),
                review: Box::new(reviewed),
            }
        }
        ReviewOutcome::Blocked { blocker } => {
            let event = audit_event(
                context.device_id,
                profile,
                AuditOutcome::Rejected,
                blocker.code(),
                None,
                &reviewed.digest,
                now,
            );
            if let Err(detail) = write_audit(dir, &event) {
                return audit_failure(&detail);
            }
            FirewallResponse::Review {
                session: None,
                review: Box::new(reviewed),
            }
        }
    }
}

/// The fields of an approve request, borrowed from the request file.
struct Approval<'a> {
    managed: Option<&'a SignedManagedAuthorization>,
    session: &'a str,
    profile: FirewallProfile,
    review_digest: &'a str,
    confirm_profile: &'a str,
    confirm_code: &'a str,
}

fn handle_approve(
    dir: &Path,
    context: ReviewContext,
    deps: &Deps<'_>,
    sessions: &mut Sessions,
    approval: &Approval<'_>,
    now: DateTime<Utc>,
) -> FirewallResponse {
    // A session is single-use. It is removed here, whatever the outcome.
    let Some(pending) = sessions.pending.remove(approval.session) else {
        return refuse(
            dir,
            context.device_id,
            approval.profile,
            approval.review_digest,
            &Rejection::NoReview,
            now,
        );
    };
    let reviewed = pending.review;
    let profile = reviewed.facts.profile;
    let reject = |reason: &Rejection| {
        refuse(
            dir,
            context.device_id,
            profile,
            &reviewed.digest,
            reason,
            Utc::now(),
        )
    };
    if Instant::now() >= pending.expires {
        return reject(&Rejection::ReviewExpired);
    }
    if approval.profile != profile {
        return reject(&Rejection::ConfirmationMismatch);
    }

    // The facts are read again at approval time, so a change since the review is stale.
    let facts = deps.evidence.facts(profile);
    // Keep enrollment and its trust anchors stable until the audit commit.
    let guard = deps.live.map(|state| state.inner.blocking_read());
    let current = guard.as_deref().map_or(context, review_context);
    let keys = deps
        .live
        .zip(guard.as_deref())
        .map(|(state, inner)| state.policy_keys_for(inner));
    if current != context || deps.stopping.load(Ordering::Acquire) {
        return reject(&Rejection::Stale);
    }
    if Instant::now() >= pending.expires {
        return reject(&Rejection::ReviewExpired);
    }
    let fresh = review(
        context.device_id,
        context.enrolled,
        context.check_mode,
        facts,
        reviewed.expires_at
            - chrono::Duration::seconds(zorva_core::windows_firewall_change::REVIEW_LIFETIME_SECS),
    );
    let consent = LocalConsent {
        review_digest: approval.review_digest.to_owned(),
        confirm_profile: approval.confirm_profile.to_owned(),
        confirm_code: approval.confirm_code.to_owned(),
    };
    let managed = approval.managed;
    let now = Utc::now();
    match authorize(
        &reviewed,
        &fresh,
        Some(&consent),
        managed,
        keys.as_ref().unwrap_or(deps.keyring),
        now,
    ) {
        Ok(authorized) => {
            let event = audit_event(
                context.device_id,
                profile,
                AuditOutcome::Approved,
                "approved",
                Some(authorized.basis),
                &reviewed.digest,
                now,
            );
            if let Err(detail) = write_audit(dir, &event) {
                return audit_failure(&detail);
            }
            let approval = uuid::Uuid::new_v4().to_string();
            sessions.managed_trial = guard.as_ref().and_then(|inner| {
                if !reviewed.enrolled {
                    return None;
                }
                let mut reviewed = reviewed;
                reviewed.expires_at = reviewed.expires_at.min(managed?.payload.expires_at);
                Some(ManagedTrial {
                    origin: inner.api_url.clone()?,
                    review: reviewed,
                    approval: approval.clone(),
                    expires: pending.expires,
                })
            });
            FirewallResponse::Approved {
                approval,
                profile,
                basis: authorized.basis,
            }
        }
        Err(rejection) => reject(&rejection),
    }
}

/// Consume a managed approval once, even if the new read or remote round trip fails.
fn confirm_trial(
    dir: &Path,
    deps: &Deps<'_>,
    sessions: &mut Sessions,
    approval: String,
    digest: &str,
    profile: FirewallProfile,
) -> FirewallResponse {
    let failed = || FirewallResponse::Failed {
        detail: "No fresh manager acknowledgement. Recover the trial locally.".into(),
    };
    // An expired mailbox request must not consume a newer approval.
    if !sessions.managed_trial.as_ref().is_some_and(|trial| {
        trial.approval == approval
            && trial.review.digest == digest
            && trial.review.facts.profile == profile
    }) {
        return failed();
    }
    let Some(trial) = sessions.managed_trial.take() else {
        return failed();
    };
    if Instant::now() >= trial.expires || Utc::now() >= trial.review.expires_at {
        return failed();
    }
    let Some(state) = deps.live else {
        return failed();
    };
    let mut expected = trial.review.facts.clone();
    expected.active_enabled = Some(true);
    expected.persistent_enabled = Some(true);
    if deps.evidence.facts(profile) != expected || deps.stopping.load(Ordering::Acquire) {
        return failed();
    }
    if !tokio::runtime::Handle::current().block_on(acknowledge(state, &trial))
        || deps.stopping.load(Ordering::Acquire)
        || Instant::now() >= trial.expires
        || Utc::now() >= trial.review.expires_at
    {
        return failed();
    }
    let basis = ApprovalBasis::LocalConsentAndManagedAuthorization;
    let event = audit_event(
        trial.review.device_id,
        profile,
        AuditOutcome::Approved,
        "managed_trial_acknowledged",
        Some(basis),
        digest,
        Utc::now(),
    );
    if let Err(detail) = write_audit(dir, &event) {
        return audit_failure(&detail);
    }
    FirewallResponse::Approved {
        approval,
        profile,
        basis,
    }
}

async fn acknowledge(state: &crate::ServiceState, trial: &ManagedTrial) -> bool {
    let device = trial.review.device_id;
    let matches = |inner: &crate::InnerState| {
        inner.device.id == device
            && inner.api_url.as_deref() == Some(trial.origin.as_str())
            && inner.device.enrollment == zorva_core::EnrollmentState::Enrolled
    };
    let sequence = {
        let guard = state.inner.read().await;
        if !matches(&guard) {
            return false;
        }
        guard.last_policy_sequence
    };
    crate::windows_native::invalidate_snapshot();
    let request = crate::sync_with_trial(
        state,
        Some((device, &trial.origin, trial.review.facts.profile)),
    );
    let Ok(Ok(outcome)) = tokio::time::timeout(Duration::from_secs(60), request).await else {
        return false;
    };
    let guard = state.inner.read().await;
    outcome.remote_synced
        && matches(&guard)
        && guard.last_policy_sequence > sequence
        && guard.active_bundle.is_some()
        && guard.last_sync == Some(outcome.timestamp)
}

fn refuse(
    dir: &Path,
    device_id: DeviceId,
    profile: FirewallProfile,
    digest: &str,
    rejection: &Rejection,
    now: DateTime<Utc>,
) -> FirewallResponse {
    let event = audit_event(
        device_id,
        profile,
        AuditOutcome::Rejected,
        rejection.code(),
        None,
        digest,
        now,
    );
    match write_audit(dir, &event) {
        Ok(()) => FirewallResponse::Refused {
            code: rejection.code().to_owned(),
            detail: rejection.message(),
        },
        Err(detail) => audit_failure(&detail),
    }
}

fn audit_failure(detail: &str) -> FirewallResponse {
    tracing::warn!(%detail, "firewall audit record could not be confirmed");
    FirewallResponse::Failed {
        detail: "Audit result uncertain. Check the firewall audit log before you start a new review. No change will proceed.".to_owned(),
    }
}

fn audit_event(
    device_id: DeviceId,
    profile: FirewallProfile,
    outcome: AuditOutcome,
    code: &str,
    basis: Option<ApprovalBasis>,
    digest: &str,
    now: DateTime<Utc>,
) -> EnableAuditEvent {
    EnableAuditEvent {
        event_id: uuid::Uuid::new_v4().to_string(),
        device_id,
        profile,
        outcome,
        code: code.to_owned(),
        basis,
        review_digest: digest.to_owned(),
        timestamp: now,
    }
}

/// Replace the single-writer log only after the entire new file is durable.
fn write_audit(dir: &Path, event: &EnableAuditEvent) -> Result<(), String> {
    commit_event(dir, event).map_err(|error| error.to_string())
}

fn commit_event(dir: &Path, event: &EnableAuditEvent) -> std::io::Result<()> {
    std::fs::create_dir_all(dir)?;
    let path = audit_path(dir);
    let mut temp = tempfile::NamedTempFile::new_in(dir)?;
    match std::fs::File::open(&path) {
        Ok(mut log) => {
            use std::io::{Read as _, Seek as _, SeekFrom};
            if log.metadata()?.len() > 0 {
                log.seek(SeekFrom::End(-1))?;
                let mut last = [0];
                log.read_exact(&mut last)?;
                if last != *b"\n" {
                    return Err(std::io::Error::other("Incomplete firewall audit record"));
                }
                log.rewind()?;
                std::io::copy(&mut log, &mut temp)?;
            }
        }
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
        Err(error) => return Err(error),
    }
    serde_json::to_writer(&mut temp, event)?;
    temp.write_all(b"\n")?;
    #[cfg(windows)]
    {
        crate::windows_native::replace_durable(temp, &path)
    }
    #[cfg(not(windows))]
    {
        temp.as_file().sync_all()?;
        temp.persist(path).map_err(|error| error.error)?;
        Ok(())
    }
}

/// Evidence on Windows. It runs the firewall probe for every request, so an approval never
/// relies on an earlier reading.
#[cfg(windows)]
pub(crate) struct NativeFirewallControl;

#[cfg(windows)]
impl FirewallControlEvidence for NativeFirewallControl {
    fn facts(&self, profile: FirewallProfile) -> ProfileFacts {
        match crate::windows_native::firewall_control() {
            crate::windows_baseline::Probe::Observed(all) => all
                .into_iter()
                .find(|facts| facts.profile == profile)
                .unwrap_or_else(|| unreadable_facts(profile)),
            crate::windows_baseline::Probe::Gap(_) => unreadable_facts(profile),
        }
    }
}

#[cfg(windows)]
const POLL_INTERVAL: Duration = Duration::from_millis(500);

/// Polls the mailbox until the service stops. Runs inside the service runtime. The reads of
/// the firewall state run on the blocking pool, never on an async worker.
#[cfg(windows)]
pub(crate) async fn run(
    state: crate::ServiceState,
    dir: std::path::PathBuf,
    stopping: std::sync::Arc<AtomicBool>,
) {
    let evidence: std::sync::Arc<dyn FirewallControlEvidence> =
        std::sync::Arc::new(NativeFirewallControl);

    let mut sessions = Sessions::default();
    let mut sweep = Instant::now();
    while !stopping.load(Ordering::Acquire) {
        if Instant::now() >= sweep {
            expire_replies(&dir, std::time::SystemTime::now());
            sweep = Instant::now() + Duration::from_secs(60);
        }
        if has_request(&dir) {
            let context = review_context(&*state.inner.read().await);
            let live = state.clone();
            let stop = stopping.clone();
            let (evidence, dir_for_task) = (evidence.clone(), dir.clone());
            sessions = tokio::task::spawn_blocking(move || {
                let deps = Deps {
                    evidence: evidence.as_ref(),
                    live: Some(&live),
                    stopping: &stop,
                    keyring: &PolicyKeyRing::new(),
                };
                process_pending(&dir_for_task, context, &deps, &mut sessions);
                sessions
            })
            .await
            .unwrap_or_default();
        }
        tokio::time::sleep(POLL_INTERVAL).await;
    }
}

#[cfg(windows)]
fn has_request(dir: &Path) -> bool {
    std::fs::read_dir(dir).is_ok_and(|entries| {
        entries.flatten().any(|entry| {
            entry
                .file_name()
                .to_str()
                .is_some_and(|name| name.starts_with(REQUEST_FILE_PREFIX))
        })
    })
}

/// Reads the device facts that a review needs from the service state.
fn review_context(inner: &crate::InnerState) -> ReviewContext {
    ReviewContext {
        device_id: inner.device.id,
        enrolled: inner.device.enrollment == zorva_core::EnrollmentState::Enrolled,
        // The separate one-shot request never promotes a baseline check.
        // Pending and revoked identities cannot fall back to standalone consent.
        check_mode: match inner.device.enrollment {
            zorva_core::EnrollmentState::Enrolled | zorva_core::EnrollmentState::Standalone => {
                CheckMode::Enforce
            }
            _ => CheckMode::Off,
        },
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Mutex;
    use zorva_core::PolicySigningKey;
    use zorva_core::windows_firewall_change::{
        MANAGED_PURPOSE, ManagedAuthorizationPayload, confirmation_code, sign_managed_authorization,
    };
    use zorva_ipc::windows_firewall::{take_response, write_request};

    /// Fake evidence whose facts the test can change between the review and the approval.
    struct FakeEvidence {
        facts: Mutex<ProfileFacts>,
    }

    impl FakeEvidence {
        fn new(facts: ProfileFacts) -> Self {
            Self {
                facts: Mutex::new(facts),
            }
        }

        fn set(&self, facts: ProfileFacts) {
            *self.facts.lock().expect("lock") = facts;
        }
    }

    impl FirewallControlEvidence for FakeEvidence {
        fn facts(&self, profile: FirewallProfile) -> ProfileFacts {
            let facts = self.facts.lock().expect("lock").clone();
            if facts.profile == profile {
                facts
            } else {
                unreadable_facts(profile)
            }
        }
    }

    /// Manager channel fake. It signs an authorization for the review when `issue` is set.
    struct FakeManaged {
        key: PolicySigningKey,
        issue: bool,
    }

    impl FakeManaged {
        fn for_review(&self, review: &EnableReview) -> Option<SignedManagedAuthorization> {
            if !self.issue {
                return None;
            }
            let now = Utc::now();
            sign_managed_authorization(
                &self.key,
                ManagedAuthorizationPayload {
                    purpose: MANAGED_PURPOSE.to_owned(),
                    device_id: review.device_id,
                    profile: review.facts.profile,
                    review_digest: review.digest.clone(),
                    issued_at: now - chrono::Duration::seconds(5),
                    expires_at: now + chrono::Duration::seconds(120),
                },
            )
            .ok()
        }
    }

    fn device() -> DeviceId {
        DeviceId::from_uuid(uuid::Uuid::from_u128(0x63))
    }

    fn ctx(enrolled: bool, check_mode: CheckMode) -> ReviewContext {
        ReviewContext {
            device_id: device(),
            enrolled,
            check_mode,
        }
    }

    fn ready(profile: FirewallProfile) -> ProfileFacts {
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

    fn scratch(name: &str) -> std::path::PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "zorva-firewall-enable-{name}-{}",
            uuid::Uuid::new_v4()
        ));
        std::fs::create_dir_all(&dir).expect("scratch dir");
        dir
    }

    #[test]
    fn managed_trial_cannot_reuse_an_approval_after_lost_contact() {
        let dir = tempfile::tempdir().unwrap();
        let profile = FirewallProfile::Private;
        let review = review(
            device(),
            true,
            CheckMode::Enforce,
            ready(profile),
            Utc::now(),
        );
        let mut sessions = Sessions {
            managed_trial: Some(ManagedTrial {
                approval: "issued".to_owned(),
                origin: "https://example.invalid".to_owned(),
                expires: Instant::now() + SESSION_LIFETIME,
                review: review.clone(),
            }),
            ..Sessions::default()
        };
        let mut post = ready(profile);
        post.active_enabled = Some(true);
        post.persistent_enabled = Some(true);
        let evidence = FakeEvidence::new(post);
        let (key, ring) = keys();
        let managed = FakeManaged { key, issue: false };
        for _ in 0..2 {
            let response = exchange(
                dir.path(),
                &FirewallRequest::ConfirmTrial {
                    approval: "issued".to_owned(),
                    review_digest: review.digest.clone(),
                    profile,
                },
                ctx(true, CheckMode::Enforce),
                &evidence,
                &managed,
                &ring,
                &mut sessions,
            );
            assert!(matches!(response, FirewallResponse::Failed { .. }));
            assert!(sessions.managed_trial.is_none());
        }
        assert_eq!(audit_of(dir.path()), Vec::new());
    }

    fn keys() -> (PolicySigningKey, PolicyKeyRing) {
        let key = PolicySigningKey::from_seed_bytes("manager-63", &[63; 32]).expect("key");
        let ring = PolicyKeyRing::from_keys(&[key.public_key()]).expect("ring");
        (key, ring)
    }

    /// Writes one request, runs one poll and returns the answer.
    fn exchange(
        dir: &Path,
        request: &FirewallRequest,
        context: ReviewContext,
        evidence: &dyn FirewallControlEvidence,
        managed: &FakeManaged,
        keyring: &PolicyKeyRing,
        sessions: &mut Sessions,
    ) -> FirewallResponse {
        let mut request = request.clone();
        if let FirewallRequest::Approve {
            session,
            managed: signed,
            ..
        } = &mut request
            && let Some(pending) = sessions.pending.get(session)
        {
            *signed = managed.for_review(&pending.review).map(Box::new);
        }
        let id = write_request(dir, &request).expect("write request");
        let deps = Deps {
            evidence,
            keyring,
            live: None,
            stopping: &AtomicBool::new(false),
        };
        process_pending(dir, context, &deps, sessions);
        take_response(dir, &id).expect("read").expect("answer")
    }

    fn review_of(response: &FirewallResponse) -> (Option<String>, EnableReview) {
        match response {
            FirewallResponse::Review { session, review } => (session.clone(), (**review).clone()),
            other => panic!("expected a review, got {other:?}"),
        }
    }

    fn approve(session: &str, profile: FirewallProfile, review: &EnableReview) -> FirewallRequest {
        FirewallRequest::Approve {
            managed: None,
            session: session.to_owned(),
            profile,
            review_digest: review.digest.clone(),
            confirm_profile: profile.label().to_owned(),
            confirm_code: confirmation_code(&review.digest),
        }
    }

    fn audit_of(dir: &Path) -> Vec<EnableAuditEvent> {
        match std::fs::read_to_string(audit_path(dir)) {
            Ok(text) => text
                .lines()
                .map(|line| serde_json::from_str(line).expect("audit line"))
                .collect(),
            Err(_) => Vec::new(),
        }
    }

    fn code_of(response: &FirewallResponse) -> &str {
        match response {
            FirewallResponse::Refused { code, .. } => code,
            other => panic!("expected a refusal, got {other:?}"),
        }
    }

    #[test]
    fn a_ready_review_holds_one_session_and_writes_no_audit_record() {
        let dir = scratch("ready");
        let (key, ring) = keys();
        let evidence = FakeEvidence::new(ready(FirewallProfile::Private));
        let managed = FakeManaged { key, issue: false };
        let mut sessions = Sessions::default();
        let answer = exchange(
            &dir,
            &FirewallRequest::Review {
                request_approval: true,
                profile: FirewallProfile::Private,
            },
            ctx(false, CheckMode::Enforce),
            &evidence,
            &managed,
            &ring,
            &mut sessions,
        );
        let (session, reviewed) = review_of(&answer);
        assert!(session.is_some());
        assert_eq!(
            reviewed.outcome,
            ReviewOutcome::Ready {
                basis: ApprovalBasis::LocalConsent
            }
        );
        assert_eq!(audit_of(&dir), Vec::new());
        std::fs::remove_dir_all(dir).ok();
    }

    #[test]
    fn a_blocked_review_has_no_session_and_its_refusal_is_audited() {
        let dir = scratch("blocked");
        let (key, ring) = keys();
        let mut facts = ready(FirewallProfile::Domain);
        facts.group_policy_controlled = Some(true);
        let evidence = FakeEvidence::new(facts);
        let managed = FakeManaged { key, issue: false };
        let mut sessions = Sessions::default();
        let answer = exchange(
            &dir,
            &FirewallRequest::Review {
                request_approval: true,
                profile: FirewallProfile::Domain,
            },
            ctx(false, CheckMode::Enforce),
            &evidence,
            &managed,
            &ring,
            &mut sessions,
        );
        let (session, _) = review_of(&answer);
        assert!(session.is_none());
        let audit = audit_of(&dir);
        assert_eq!(audit.len(), 1);
        assert_eq!(audit[0].outcome, AuditOutcome::Rejected);
        assert_eq!(audit[0].code, "group_policy");
        std::fs::remove_dir_all(dir).ok();
    }

    #[test]
    fn report_mode_never_yields_a_session_and_an_approval_without_one_changes_nothing() {
        let dir = scratch("report");
        let (key, ring) = keys();
        let evidence = FakeEvidence::new(ready(FirewallProfile::Private));
        let managed = FakeManaged { key, issue: false };
        let mut sessions = Sessions::default();
        let answer = exchange(
            &dir,
            &FirewallRequest::Review {
                request_approval: true,
                profile: FirewallProfile::Private,
            },
            ctx(false, CheckMode::Report),
            &evidence,
            &managed,
            &ring,
            &mut sessions,
        );
        let (session, reviewed) = review_of(&answer);
        assert!(session.is_none());
        assert_eq!(
            reviewed.outcome,
            ReviewOutcome::Blocked {
                blocker: zorva_core::windows_firewall_change::Blocker::NotEnforcing
            }
        );

        // Approval of the blocked review, with a made-up session, is refused and audited.
        let refused = exchange(
            &dir,
            &approve("made-up", FirewallProfile::Private, &reviewed),
            ctx(false, CheckMode::Report),
            &evidence,
            &managed,
            &ring,
            &mut sessions,
        );
        assert_eq!(code_of(&refused), "no_review");
        assert_eq!(audit_of(&dir).len(), 2);
        std::fs::remove_dir_all(dir).ok();
    }

    #[test]
    fn standalone_consent_is_recorded_and_the_session_is_single_use() {
        let dir = scratch("approve");
        let (key, ring) = keys();
        let evidence = FakeEvidence::new(ready(FirewallProfile::Private));
        let managed = FakeManaged { key, issue: false };
        let mut sessions = Sessions::default();
        let context = ctx(false, CheckMode::Enforce);
        let (session, reviewed) = review_of(&exchange(
            &dir,
            &FirewallRequest::Review {
                request_approval: true,
                profile: FirewallProfile::Private,
            },
            context,
            &evidence,
            &managed,
            &ring,
            &mut sessions,
        ));
        let session = session.expect("session");

        let answer = exchange(
            &dir,
            &approve(&session, FirewallProfile::Private, &reviewed),
            context,
            &evidence,
            &managed,
            &ring,
            &mut sessions,
        );
        assert!(matches!(
            answer,
            FirewallResponse::Approved {
                profile: FirewallProfile::Private,
                basis: ApprovalBasis::LocalConsent,
                ..
            }
        ));
        let audit = audit_of(&dir);
        assert_eq!(
            audit.last().map(|e| e.outcome),
            Some(AuditOutcome::Approved)
        );
        assert_eq!(audit.last().map(|e| e.code.as_str()), Some("approved"));

        let again = exchange(
            &dir,
            &approve(&session, FirewallProfile::Private, &reviewed),
            context,
            &evidence,
            &managed,
            &ring,
            &mut sessions,
        );
        assert_eq!(code_of(&again), "no_review");
        std::fs::remove_dir_all(dir).ok();
    }

    #[test]
    fn a_change_of_facts_after_the_review_makes_the_approval_stale() {
        let dir = scratch("stale");
        let (key, ring) = keys();
        let evidence = FakeEvidence::new(ready(FirewallProfile::Private));
        let managed = FakeManaged { key, issue: false };
        let mut sessions = Sessions::default();
        let context = ctx(false, CheckMode::Enforce);
        let (session, reviewed) = review_of(&exchange(
            &dir,
            &FirewallRequest::Review {
                request_approval: true,
                profile: FirewallProfile::Private,
            },
            context,
            &evidence,
            &managed,
            &ring,
            &mut sessions,
        ));
        let mut moved = ready(FirewallProfile::Private);
        moved.inbound_allow_rules = Some(5);
        evidence.set(moved);

        let answer = exchange(
            &dir,
            &approve(
                &session.expect("session"),
                FirewallProfile::Private,
                &reviewed,
            ),
            context,
            &evidence,
            &managed,
            &ring,
            &mut sessions,
        );
        assert_eq!(code_of(&answer), "stale_review");
        let audit = audit_of(&dir);
        assert_eq!(audit.last().map(|e| e.code.as_str()), Some("stale_review"));
        std::fs::remove_dir_all(dir).ok();
    }

    #[test]
    fn a_wrong_code_is_refused_and_spends_the_session() {
        let dir = scratch("wrong-code");
        let (key, ring) = keys();
        let evidence = FakeEvidence::new(ready(FirewallProfile::Private));
        let managed = FakeManaged { key, issue: false };
        let mut sessions = Sessions::default();
        let context = ctx(false, CheckMode::Enforce);
        let (session, reviewed) = review_of(&exchange(
            &dir,
            &FirewallRequest::Review {
                request_approval: true,
                profile: FirewallProfile::Private,
            },
            context,
            &evidence,
            &managed,
            &ring,
            &mut sessions,
        ));
        let session = session.expect("session");
        let wrong = FirewallRequest::Approve {
            managed: None,
            session: session.clone(),
            profile: FirewallProfile::Private,
            review_digest: reviewed.digest.clone(),
            confirm_profile: "Private".to_owned(),
            confirm_code: "00000000".to_owned(),
        };
        let answer = exchange(
            &dir,
            &wrong,
            context,
            &evidence,
            &managed,
            &ring,
            &mut sessions,
        );
        assert_eq!(code_of(&answer), "confirmation_mismatch");

        // The same session cannot be tried again with the right code.
        let retry = exchange(
            &dir,
            &approve(&session, FirewallProfile::Private, &reviewed),
            context,
            &evidence,
            &managed,
            &ring,
            &mut sessions,
        );
        assert_eq!(code_of(&retry), "no_review");
        std::fs::remove_dir_all(dir).ok();
    }

    #[test]
    fn the_approve_request_must_name_the_reviewed_profile() {
        let dir = scratch("profile");
        let (key, ring) = keys();
        let evidence = FakeEvidence::new(ready(FirewallProfile::Private));
        let managed = FakeManaged { key, issue: false };
        let mut sessions = Sessions::default();
        let context = ctx(false, CheckMode::Enforce);
        let (session, reviewed) = review_of(&exchange(
            &dir,
            &FirewallRequest::Review {
                request_approval: true,
                profile: FirewallProfile::Private,
            },
            context,
            &evidence,
            &managed,
            &ring,
            &mut sessions,
        ));
        let answer = exchange(
            &dir,
            &approve(
                &session.expect("session"),
                FirewallProfile::Public,
                &reviewed,
            ),
            context,
            &evidence,
            &managed,
            &ring,
            &mut sessions,
        );
        assert_eq!(code_of(&answer), "confirmation_mismatch");
        std::fs::remove_dir_all(dir).ok();
    }

    #[test]
    fn an_enrolled_device_needs_the_matching_managed_authorization() {
        let dir = scratch("enrolled");
        let (key, ring) = keys();
        let evidence = FakeEvidence::new(ready(FirewallProfile::Public));
        let context = ctx(true, CheckMode::Enforce);
        let mut sessions = Sessions::default();

        let without = FakeManaged {
            key: keys().0,
            issue: false,
        };
        let (session, reviewed) = review_of(&exchange(
            &dir,
            &FirewallRequest::Review {
                request_approval: true,
                profile: FirewallProfile::Public,
            },
            context,
            &evidence,
            &without,
            &ring,
            &mut sessions,
        ));
        assert_eq!(
            reviewed.outcome,
            ReviewOutcome::Ready {
                basis: ApprovalBasis::LocalConsentAndManagedAuthorization
            }
        );
        let missing = exchange(
            &dir,
            &approve(
                &session.expect("session"),
                FirewallProfile::Public,
                &reviewed,
            ),
            context,
            &evidence,
            &without,
            &ring,
            &mut sessions,
        );
        assert_eq!(code_of(&missing), "managed_missing");

        let with = FakeManaged { key, issue: true };
        let (session, reviewed) = review_of(&exchange(
            &dir,
            &FirewallRequest::Review {
                request_approval: true,
                profile: FirewallProfile::Public,
            },
            context,
            &evidence,
            &with,
            &ring,
            &mut sessions,
        ));
        let answer = exchange(
            &dir,
            &approve(
                &session.expect("session"),
                FirewallProfile::Public,
                &reviewed,
            ),
            context,
            &evidence,
            &with,
            &ring,
            &mut sessions,
        );
        assert!(matches!(
            answer,
            FirewallResponse::Approved {
                basis: ApprovalBasis::LocalConsentAndManagedAuthorization,
                ..
            }
        ));
        std::fs::remove_dir_all(dir).ok();
    }

    #[test]
    fn a_managed_authorization_on_a_standalone_device_is_refused() {
        let dir = scratch("unexpected");
        let (key, ring) = keys();
        let evidence = FakeEvidence::new(ready(FirewallProfile::Public));
        let managed = FakeManaged { key, issue: true };
        let mut sessions = Sessions::default();
        let context = ctx(false, CheckMode::Enforce);
        let (session, reviewed) = review_of(&exchange(
            &dir,
            &FirewallRequest::Review {
                request_approval: true,
                profile: FirewallProfile::Public,
            },
            context,
            &evidence,
            &managed,
            &ring,
            &mut sessions,
        ));
        let answer = exchange(
            &dir,
            &approve(
                &session.expect("session"),
                FirewallProfile::Public,
                &reviewed,
            ),
            context,
            &evidence,
            &managed,
            &ring,
            &mut sessions,
        );
        assert_eq!(code_of(&answer), "managed_unexpected");
        std::fs::remove_dir_all(dir).ok();
    }

    #[test]
    fn an_expired_session_is_refused_and_cannot_be_approved() {
        let dir = scratch("expired");
        let (key, ring) = keys();
        let evidence = FakeEvidence::new(ready(FirewallProfile::Private));
        let managed = FakeManaged { key, issue: false };
        let mut sessions = Sessions::default();
        let context = ctx(false, CheckMode::Enforce);
        let (session, reviewed) = review_of(&exchange(
            &dir,
            &FirewallRequest::Review {
                request_approval: true,
                profile: FirewallProfile::Private,
            },
            context,
            &evidence,
            &managed,
            &ring,
            &mut sessions,
        ));
        let session = session.expect("session");
        // The session was held until now, so the approval arrives at or after its expiry.
        if let Some(pending) = sessions.pending.get_mut(&session) {
            pending.expires = Instant::now();
        }
        let answer = exchange(
            &dir,
            &approve(&session, FirewallProfile::Private, &reviewed),
            context,
            &evidence,
            &managed,
            &ring,
            &mut sessions,
        );
        assert_eq!(code_of(&answer), "review_expired");
        std::fs::remove_dir_all(dir).ok();
    }

    #[test]
    fn an_approval_that_cannot_be_audited_is_not_granted() {
        let dir = scratch("audit-failure");
        let (key, ring) = keys();
        let evidence = FakeEvidence::new(ready(FirewallProfile::Private));
        let managed = FakeManaged { key, issue: false };
        let mut sessions = Sessions::default();
        let context = ctx(false, CheckMode::Enforce);
        let (session, reviewed) = review_of(&exchange(
            &dir,
            &FirewallRequest::Review {
                request_approval: true,
                profile: FirewallProfile::Private,
            },
            context,
            &evidence,
            &managed,
            &ring,
            &mut sessions,
        ));
        // A folder at the audit path makes the append fail.
        std::fs::create_dir_all(audit_path(&dir)).expect("block audit path");
        let answer = exchange(
            &dir,
            &approve(
                &session.expect("session"),
                FirewallProfile::Private,
                &reviewed,
            ),
            context,
            &evidence,
            &managed,
            &ring,
            &mut sessions,
        );
        assert!(matches!(answer, FirewallResponse::Failed { .. }));
        std::fs::remove_dir_all(dir).ok();
    }

    #[test]
    fn an_unreadable_request_is_answered_and_removed() {
        let dir = scratch("garbage");
        let (_, ring) = keys();
        let evidence = FakeEvidence::new(ready(FirewallProfile::Private));
        let mut sessions = Sessions::default();
        let path = zorva_ipc::windows_firewall::request_path(&dir, "bad");
        std::fs::write(&path, br#"{"op":"review","profile":"private","x":1}"#).expect("write");
        let deps = Deps {
            evidence: &evidence,
            keyring: &ring,
            live: None,
            stopping: &AtomicBool::new(false),
        };
        process_pending(&dir, ctx(false, CheckMode::Enforce), &deps, &mut sessions);
        assert!(!path.exists());
        let answer = take_response(&dir, "bad").expect("read").expect("answer");
        assert!(matches!(answer, FirewallResponse::Failed { .. }));
        std::fs::remove_dir_all(dir).ok();
    }

    #[test]
    fn the_audit_log_holds_codes_and_digests_and_no_typed_confirmation() {
        let dir = scratch("secret");
        let (key, ring) = keys();
        let evidence = FakeEvidence::new(ready(FirewallProfile::Private));
        let managed = FakeManaged { key, issue: false };
        let mut sessions = Sessions::default();
        let context = ctx(false, CheckMode::Enforce);
        let (session, reviewed) = review_of(&exchange(
            &dir,
            &FirewallRequest::Review {
                request_approval: true,
                profile: FirewallProfile::Private,
            },
            context,
            &evidence,
            &managed,
            &ring,
            &mut sessions,
        ));
        exchange(
            &dir,
            &approve(
                &session.expect("session"),
                FirewallProfile::Private,
                &reviewed,
            ),
            context,
            &evidence,
            &managed,
            &ring,
            &mut sessions,
        );
        let text = std::fs::read_to_string(audit_path(&dir)).expect("audit");
        assert!(text.contains(&reviewed.digest));
        assert!(text.contains("approved"));
        assert!(!text.contains("confirm"));
        std::fs::remove_dir_all(dir).ok();
    }
}

#[test]
fn sweep_only_removes_expired_replies_and_partial_audits_block_commits() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path();
    let id = uuid::Uuid::new_v4().to_string();
    let reply = zorva_ipc::windows_firewall::response_path(path, &id);
    let request = zorva_ipc::windows_firewall::request_path(path, &id);
    for file in [&reply, &request] {
        std::fs::write(file, b"test").unwrap();
    }
    let now = std::time::SystemTime::now();
    expire_replies(path, now);
    assert!(reply.exists());
    expire_replies(path, now + SESSION_LIFETIME + Duration::from_secs(1));
    assert!(!reply.exists() && request.exists());
    std::fs::write(audit_path(path), b"partial").unwrap();
    let event = audit_event(
        DeviceId::new(),
        FirewallProfile::Private,
        AuditOutcome::Rejected,
        "test",
        None,
        "digest",
        Utc::now(),
    );
    assert!(write_audit(path, &event).is_err());
    assert_eq!(std::fs::read(audit_path(path)).unwrap(), b"partial");
}
