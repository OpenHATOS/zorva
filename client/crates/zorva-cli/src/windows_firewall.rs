//! Windows Firewall enable review through the agent's firewall mailbox (issue #63).
//!
//! The administrator runs `zorva enable-firewall <profile>` in an elevated console. The command
//! asks the service for a review, shows what would change and what the change needs, and then
//! needs the profile name and the review code typed on the console. Only then does it send the
//! approval. This release records the approval and changes nothing on the computer.
//!
//! The review code is shown on the console only. It never appears in process arguments, in a
//! log or in the audit record.

use std::fmt::Write as _;
#[cfg(windows)]
use std::io::{BufRead, Write};
#[cfg(windows)]
use std::path::Path;
#[cfg(windows)]
use std::time::{Duration, Instant};

use zorva_core::windows_baseline::FirewallProfile;
use zorva_core::windows_firewall_change::{
    ApprovalBasis, EnableReview, LocalPolicyModify, ProfileFacts, ReviewOutcome, confirmation_code,
    remote_access_risk,
};
#[cfg(windows)]
use zorva_ipc::windows_firewall::{
    FirewallRequest, FirewallResponse, take_response, write_request,
};

use crate::CliError;

/// How long the service may take to read the firewall state for a review.
#[cfg(windows)]
const REVIEW_TIMEOUT: Duration = Duration::from_secs(60);
/// How long the service may take to record an approval.
#[cfg(windows)]
const APPROVE_TIMEOUT: Duration = Duration::from_secs(60);
#[cfg(windows)]
const POLL_INTERVAL: Duration = Duration::from_millis(200);

/// Parses a profile name from the command line.
///
/// # Errors
///
/// Returns [`CliError::InvalidArgs`] for any name other than `domain`, `private` or `public`.
pub(crate) fn parse_profile(name: &str) -> Result<FirewallProfile, CliError> {
    match name.trim().to_ascii_lowercase().as_str() {
        "domain" => Ok(FirewallProfile::Domain),
        "private" => Ok(FirewallProfile::Private),
        "public" => Ok(FirewallProfile::Public),
        _ => Err(CliError::InvalidArgs(
            "The profile must be domain, private or public.".to_owned(),
        )),
    }
}

fn state_text(value: Option<bool>, on: &str, off: &str) -> String {
    match value {
        Some(true) => on.to_owned(),
        Some(false) => off.to_owned(),
        None => "unknown".to_owned(),
    }
}

fn facts_lines(text: &mut String, facts: &ProfileFacts) {
    let _ = writeln!(
        text,
        "Active store:      {}",
        state_text(facts.active_enabled, "on", "off")
    );
    let _ = writeln!(
        text,
        "Persistent store:  {}",
        state_text(facts.persistent_enabled, "on", "off")
    );
    let _ = writeln!(
        text,
        "Group Policy:      {}",
        state_text(
            facts.group_policy_controlled,
            "controls this profile",
            "does not control it"
        )
    );
    let _ = writeln!(
        text,
        "Other management:  {}",
        state_text(facts.other_management, "present", "none")
    );
    let _ = writeln!(
        text,
        "Current profile:   {}",
        state_text(facts.is_current_profile, "yes", "no")
    );
    if facts.is_current_profile == Some(true) {
        let local = match facts.local_policy_modify {
            Some(LocalPolicyModify::Allowed) => "allowed",
            Some(LocalPolicyModify::GroupPolicyOverride) => "overridden by Group Policy",
            Some(LocalPolicyModify::InboundBlocked) => "inbound blocked by policy",
            Some(LocalPolicyModify::Unrecognized) => "a value this release does not recognize",
            None => "unknown",
        };
        let _ = writeln!(text, "Local policy:      {local}");
    }
    match facts.inbound_allow_rules {
        Some(count) => {
            let _ = writeln!(
                text,
                "Inbound allow rules: {count} enabled for this profile"
            );
        }
        None => text.push_str("Inbound allow rules: unknown\n"),
    }
}

/// Formats the review that the administrator reads before confirming. It names what would
/// change, the facts it used, and the approvals that it needs.
#[must_use]
pub(crate) fn render_review(review: &EnableReview) -> String {
    let profile = review.facts.profile;
    let mut text = String::new();
    text.push_str("Firewall change review. This review alone changes nothing.\n\n");
    let _ = writeln!(text, "Device:            {}", review.device_id.as_uuid());
    let _ = writeln!(text, "Profile:           {}", profile.label());
    if review.facts.active_enabled == Some(false) {
        text.push_str("Change:            off -> on\n");
    } else {
        text.push_str("Requested state:   on\n");
    }
    facts_lines(&mut text, &review.facts);
    let _ = writeln!(
        text,
        "Enrolled:          {}",
        if review.enrolled { "yes" } else { "no" }
    );
    let _ = writeln!(
        text,
        "Review expires:    {}",
        review.expires_at.to_rfc3339()
    );
    text.push('\n');
    let risk = review.facts.inbound_allow_rules.map_or_else(
        || "Unknown. Remote sessions may disconnect. Keep local access available.".to_owned(),
        |count| remote_access_risk(profile, count),
    );
    let _ = writeln!(text, "Remote access: {risk}");
    text.push('\n');
    match &review.outcome {
        ReviewOutcome::Blocked { blocker } => {
            let _ = writeln!(text, "Blocked: {}", blocker.message());
            text.push_str("No confirmation is possible for this change.\n");
        }
        ReviewOutcome::Ready { basis } => {
            let needs = match basis {
                ApprovalBasis::LocalConsent => "local consent",
                ApprovalBasis::LocalConsentAndManagedAuthorization => {
                    "local consent and the manager's authorization"
                }
            };
            let _ = writeln!(text, "Approvals needed: {needs}");
            let _ = writeln!(
                text,
                "Review code:       {}   <- type this to confirm",
                confirmation_code(&review.digest)
            );
        }
    }
    text
}

/// Waits for the service to answer a request, then removes the answer.
#[cfg(windows)]
async fn wait_for_answer(
    dir: &Path,
    id: &str,
    timeout: Duration,
) -> Result<FirewallResponse, CliError> {
    let deadline = Instant::now() + timeout;
    loop {
        match take_response(dir, id) {
            Ok(Some(response)) => return Ok(response),
            Ok(None) => {}
            Err(_) => {
                return Err(CliError::Firewall(
                    "The firewall answer could not be read.".to_owned(),
                ));
            }
        }
        if Instant::now() >= deadline {
            return Err(CliError::Firewall(
                "The Zorva service did not answer. Check that the ZorvaAgent service is running."
                    .to_owned(),
            ));
        }
        tokio::time::sleep(POLL_INTERVAL).await;
    }
}

#[cfg(windows)]
pub(crate) fn prompt_line(console: &mut impl BufRead, label: &str) -> Result<String, CliError> {
    let mut stderr = std::io::stderr();
    let _ = write!(stderr, "{label}");
    let _ = stderr.flush();
    let mut line = String::new();
    console
        .read_line(&mut line)
        .map_err(|err| CliError::Firewall(format!("could not read the confirmation: {err}")))?;
    Ok(line.trim().to_owned())
}

/// Result of an enable review that reached the approval step.
#[derive(Debug, Clone, PartialEq, Eq)]
#[cfg(windows)]
pub(crate) struct Outcome {
    /// `approved` when the approval was recorded. Nothing else reaches this type.
    pub grant: Option<(Box<EnableReview>, String)>,
    pub status: &'static str,
    /// Fixed text for the administrator.
    pub message: String,
}

/// Runs the review and the approval through the mailbox. The review is written to stderr.
///
/// `console` supplies the two typed confirmations. Nothing changes on the computer in this
/// release. An approval only records local consent.
///
/// # Errors
///
/// Returns [`CliError::Firewall`] when the service refuses the change, does not answer, or
/// the confirmation does not match the review.
#[cfg(windows)]
pub(crate) async fn enable_through_mailbox(
    dir: &Path,
    profile: FirewallProfile,
    request_approval: bool,
    console: &mut impl BufRead,
) -> Result<Outcome, CliError> {
    let review_id = write_request(
        dir,
        &FirewallRequest::Review {
            profile,
            request_approval,
        },
    )
    .map_err(|err| CliError::Firewall(format!("could not send the review request: {err}")))?;
    let answer = match wait_for_answer(dir, &review_id, REVIEW_TIMEOUT).await {
        Ok(answer) => answer,
        Err(err) => {
            let _ =
                std::fs::remove_file(zorva_ipc::windows_firewall::request_path(dir, &review_id));
            return Err(err);
        }
    };
    let (session, mut review) = match answer {
        FirewallResponse::Review { session, review } => (session, review),
        FirewallResponse::Failed { detail } => return Err(CliError::Firewall(detail)),
        FirewallResponse::Refused { detail, .. } => return Err(CliError::Firewall(detail)),
        FirewallResponse::Approved { .. } => {
            return Err(CliError::Firewall(
                "The service approved before the review. Nothing changed.".to_owned(),
            ));
        }
    };

    let mut stderr = std::io::stderr();
    let _ = write!(stderr, "{}", render_review(&review));
    let _ = stderr.flush();
    if !request_approval {
        return Ok(Outcome {
            grant: None,
            status: "preview",
            message: "Preview complete. Nothing changed.".into(),
        });
    }
    let Some(session) = session else {
        let reason = match &review.outcome {
            ReviewOutcome::Blocked { blocker } => blocker.message(),
            ReviewOutcome::Ready { .. } => {
                "The service did not open a confirmation. Review the change again.".to_owned()
            }
        };
        return Err(CliError::Firewall(reason));
    };

    let managed: Option<Box<zorva_core::windows_firewall_change::SignedManagedAuthorization>> =
        if review.enrolled {
            let json = serde_json::to_string(&review)
                .map_err(|_| CliError::Firewall("Cannot display review.".into()))?;
            eprintln!(
                "Paste the following review in Windows Fleet on your management server.\n{json}"
            );
            let response = prompt_line(console, "Paste the signed approval: ")?;
            Some(
                serde_json::from_str(&response)
                    .map_err(|_| CliError::Firewall("Invalid approval JSON.".into()))?,
            )
        } else {
            None
        };
    if let Some(authorization) = &managed {
        // The service validates this exact signed payload before returning the grant.
        review.expires_at = review.expires_at.min(authorization.payload.expires_at);
    }
    let typed_profile = prompt_line(console, "Type the profile name to confirm: ")?;
    let typed_code = prompt_line(console, "Type the review code to confirm: ")?;
    let approve_id = write_request(
        dir,
        &FirewallRequest::Approve {
            managed,
            session,
            profile,
            review_digest: review.digest.clone(),
            confirm_profile: typed_profile,
            confirm_code: typed_code,
        },
    )
    .map_err(|err| CliError::Firewall(format!("could not send the approval: {err}")))?;
    let answer = match wait_for_answer(dir, &approve_id, APPROVE_TIMEOUT).await {
        Ok(answer) => answer,
        Err(err) => {
            let _ =
                std::fs::remove_file(zorva_ipc::windows_firewall::request_path(dir, &approve_id));
            return Err(err);
        }
    };
    match answer {
        FirewallResponse::Approved {
            approval,
            profile: confirmed,
            basis,
        } if confirmed == profile
            && review.facts.profile == profile
            && review.outcome == (ReviewOutcome::Ready { basis }) =>
        {
            Ok(Outcome {
                grant: Some((review, approval)),
                status: "approved",
                message: format!(
                    "Local consent recorded for the {} profile. This review does not change the \
                 firewall, and the audit log records this approval.",
                    profile.label()
                ),
            })
        }
        FirewallResponse::Refused { detail, .. } | FirewallResponse::Failed { detail } => {
            Err(CliError::Firewall(detail))
        }
        FirewallResponse::Approved { .. } | FirewallResponse::Review { .. } => {
            Err(CliError::Firewall(
                "The service answered with a review. Nothing was approved.".to_owned(),
            ))
        }
    }
}

#[cfg(windows)]
pub(crate) async fn confirm_trial(
    dir: &Path,
    review: &EnableReview,
    approval: &str,
    remaining: Duration,
) -> bool {
    let request = FirewallRequest::ConfirmTrial {
        approval: approval.to_owned(),
        review_digest: review.digest.clone(),
        profile: review.facts.profile,
    };
    let Ok(id) = write_request(dir, &request) else {
        return false;
    };
    let answer = wait_for_answer(dir, &id, remaining.min(Duration::from_secs(110))).await;
    if answer.is_err() {
        let _ = std::fs::remove_file(zorva_ipc::windows_firewall::request_path(dir, &id));
    }
    matches!(answer,
        Ok(FirewallResponse::Approved { approval: issued, profile, basis: ApprovalBasis::LocalConsentAndManagedAuthorization })
            if issued == approval && profile == review.facts.profile)
}

#[cfg(test)]
mod tests {
    use super::*;
    use chrono::TimeZone;
    use zorva_core::DeviceId;
    use zorva_core::windows_firewall_change::{Blocker, ReviewOutcome, confirmation_code};

    fn facts(profile: FirewallProfile) -> ProfileFacts {
        ProfileFacts {
            profile,
            active_enabled: Some(false),
            persistent_enabled: Some(false),
            group_policy_controlled: Some(false),
            other_management: Some(false),
            is_current_profile: Some(false),
            local_policy_modify: None,
            inbound_allow_rules: Some(4),
        }
    }

    fn review(outcome: ReviewOutcome, facts: ProfileFacts) -> EnableReview {
        EnableReview {
            device_id: DeviceId::from_uuid(uuid::Uuid::from_u128(0x63)),
            enrolled: false,
            check_mode: zorva_core::CheckMode::Enforce,
            facts,
            digest: "ab12cd34".repeat(8),
            expires_at: chrono::Utc.with_ymd_and_hms(2026, 12, 16, 9, 5, 0).unwrap(),
            outcome,
        }
    }

    #[test]
    fn profile_names_parse_case_insensitively_and_reject_others() {
        assert_eq!(
            parse_profile(" Private ").unwrap(),
            FirewallProfile::Private
        );
        assert_eq!(parse_profile("DOMAIN").unwrap(), FirewallProfile::Domain);
        assert_eq!(parse_profile("public").unwrap(), FirewallProfile::Public);
        assert!(parse_profile("guest").is_err());
        assert!(parse_profile("").is_err());
    }

    #[test]
    fn a_ready_review_shows_the_profile_the_risk_and_the_review_code() {
        let review = review(
            ReviewOutcome::Ready {
                basis: ApprovalBasis::LocalConsent,
            },
            facts(FirewallProfile::Private),
        );
        let text = render_review(&review);
        assert!(text.contains("This review alone changes nothing."));
        assert!(text.contains("Profile:           Private"));
        assert!(text.contains("off -> on"));
        assert!(text.contains("4 enabled inbound allow rules"));
        assert!(text.contains(&format!(
            "Review code:       {}",
            confirmation_code(&review.digest)
        )));
        assert!(text.contains("Approvals needed: local consent"));
        assert!(!text.contains("manager's authorization"));
    }

    #[test]
    fn an_enrolled_review_names_the_manager_authorization() {
        let mut review = review(
            ReviewOutcome::Ready {
                basis: ApprovalBasis::LocalConsentAndManagedAuthorization,
            },
            facts(FirewallProfile::Public),
        );
        review.enrolled = true;
        assert!(render_review(&review).contains("the manager's authorization"));
    }

    #[test]
    fn a_blocked_review_gives_the_reason_and_no_confirmation_code() {
        let review = review(
            ReviewOutcome::Blocked {
                blocker: Blocker::GroupPolicy,
            },
            facts(FirewallProfile::Domain),
        );
        let text = render_review(&review);
        assert!(text.contains("Blocked: Group Policy or a domain join"));
        assert!(!text.contains("Review code:"));
        assert!(text.contains("No confirmation is possible"));
    }

    #[test]
    fn unknown_facts_are_shown_as_unknown_never_as_off() {
        let mut unknown = facts(FirewallProfile::Private);
        unknown.active_enabled = None;
        unknown.inbound_allow_rules = None;
        let text = render_review(&review(
            ReviewOutcome::Blocked {
                blocker: Blocker::Unreadable {
                    fact: "active firewall setting".to_owned(),
                },
            },
            unknown,
        ));
        assert!(text.contains("Active store:      unknown"));
        assert!(text.contains("Inbound allow rules: unknown"));
    }

    #[test]
    fn local_policy_is_shown_only_for_the_current_profile() {
        let mut current = facts(FirewallProfile::Private);
        current.is_current_profile = Some(true);
        current.local_policy_modify = Some(LocalPolicyModify::GroupPolicyOverride);
        let text = render_review(&review(
            ReviewOutcome::Blocked {
                blocker: Blocker::LocalPolicyLocked,
            },
            current,
        ));
        assert!(text.contains("Local policy:      overridden by Group Policy"));

        let other = render_review(&review(
            ReviewOutcome::Ready {
                basis: ApprovalBasis::LocalConsent,
            },
            facts(FirewallProfile::Private),
        ));
        assert!(!other.contains("Local policy:"));
    }
}
