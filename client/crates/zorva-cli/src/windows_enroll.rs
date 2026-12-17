//! Windows enrolment through the agent's enrollment mailbox.
//!
//! The administrator runs `zorva enroll -` in an elevated console and pastes the code on
//! standard input. The command asks the service for a review, shows it, and then needs the
//! manager host and the policy code typed on the console. Only then does it ask the service
//! to enrol. The service checks the review again before it uses the code.
//!
//! The enrolment code never appears in process arguments, in the output or in a log.

use std::fmt::Write as _;
use std::io::{BufRead, Write};
use std::path::Path;
use std::time::{Duration, Instant};

use zorva_core::EnrollmentPreview;
use zorva_ipc::windows_enrollment::{
    EnrollmentRequest, EnrollmentResponse, manager_host, policy_confirmation, take_response,
    write_request,
};

use crate::CliError;

/// How long the service may take to fetch the review from the manager.
const PREVIEW_TIMEOUT: Duration = Duration::from_mins(1);
/// How long the service may take to enrol after the administrator confirms.
const ACCEPT_TIMEOUT: Duration = Duration::from_mins(2);
const POLL_INTERVAL: Duration = Duration::from_millis(200);

/// Formats the review that the administrator confirms. It names what the device will do.
#[must_use]
pub(crate) fn render_preview(preview: &EnrollmentPreview, digest: &str) -> String {
    let host = manager_host(&preview.manager_origin).unwrap_or_else(|| "(invalid)".to_owned());
    let mut text = String::new();
    text.push_str("Enrolment review. Nothing changes until you confirm.\n\n");
    let _ = writeln!(text, "Manager:        {}", preview.manager_origin);
    let _ = writeln!(text, "Manager host:   {host}   <- type this to confirm");
    let _ = writeln!(text, "CA fingerprint: {}", preview.ca_fingerprint_sha256);
    let keys = if preview.policy_key_ids.is_empty() {
        "(none)".to_owned()
    } else {
        preview.policy_key_ids.join(", ")
    };
    let _ = writeln!(text, "Policy keys:    {keys}");
    match &preview.default_pack {
        Some(pack) => {
            let _ = writeln!(
                text,
                "Default pack:   {} {} ({} checks)",
                pack.pack_id, pack.pack_version, pack.check_count
            );
            let _ = writeln!(text, "Settings fingerprint: {}", pack.fingerprint);
            for check in &pack.checks {
                let _ = writeln!(
                    text,
                    "  - {}: {} ({:?})",
                    check.check_id, check.title, check.mode
                );
                for (name, value) in &check.params {
                    let _ = writeln!(text, "    {name:?} = {value:?}");
                }
            }
        }
        None => text.push_str("Default pack:   (none)\n"),
    }
    let _ = writeln!(
        text,
        "Code expires:   {}, uses remaining: {}",
        preview.expires_at.to_rfc3339(),
        preview.uses_remaining
    );
    let _ = writeln!(
        text,
        "Policy code:    {}   <- type this to confirm\n",
        policy_confirmation(digest)
    );
    text.push_str("After enrolment this computer will contact the manager.\n");
    text.push_str("- sends its device status and check results to the manager above.\n");
    text.push_str(
        "- applies the policy above and keeps the local settings that it does not set.\n",
    );
    text.push_str("- keeps the last policy it received when the manager cannot be reached.\n");
    text
}

/// Waits for the service to answer a request, then removes the answer.
///
/// # Errors
///
/// Returns [`CliError::Enrollment`] when no answer arrives in time or the answer cannot be read.
pub(crate) async fn wait_for_response(
    dir: &Path,
    id: &str,
    timeout: Duration,
) -> Result<EnrollmentResponse, CliError> {
    let deadline = Instant::now() + timeout;
    loop {
        match take_response(dir, id) {
            Ok(Some(response)) => return Ok(response),
            Ok(None) => {}
            Err(_) => {
                return Err(CliError::Enrollment(
                    "The enrolment answer could not be read.".to_owned(),
                ));
            }
        }
        if Instant::now() >= deadline {
            return Err(CliError::Enrollment(
                "The Zorva service did not answer. Check that the ZorvaAgent service is running."
                    .to_owned(),
            ));
        }
        tokio::time::sleep(POLL_INTERVAL).await;
    }
}

/// Reads one line from the console after showing a prompt.
pub(crate) fn prompt_line(console: &mut impl BufRead, label: &str) -> Result<String, CliError> {
    let mut stderr = std::io::stderr();
    let _ = write!(stderr, "{label}");
    let _ = stderr.flush();
    let mut line = String::new();
    console
        .read_line(&mut line)
        .map_err(|err| CliError::Enrollment(format!("could not read the confirmation: {err}")))?;
    Ok(line.trim().to_owned())
}

/// Checks that a code can be sent through the mailbox: it must be an enrolment code.
pub(crate) fn validate_code(raw: &str) -> Result<String, CliError> {
    let trimmed = raw.trim();
    zorva_core::EnrollmentCodeBundle::decode_compact(trimmed).map_err(CliError::InvalidArgs)?;
    Ok(trimmed.to_owned())
}

/// Runs the enrolment through the mailbox. The caller has already read and checked the code.
///
/// `console` supplies the two typed confirmations. The review is written to stderr, so
/// standard output stays free for the result.
///
/// # Errors
///
/// Returns [`CliError::Enrollment`] when the service refuses, does not answer, or the
/// confirmation does not match what it shows.
pub(crate) async fn enroll_through_mailbox(
    dir: &Path,
    code: &str,
    console: &mut impl BufRead,
) -> Result<String, CliError> {
    let preview_id = write_request(
        dir,
        &EnrollmentRequest::Preview {
            code: code.to_owned(),
        },
    )
    .map_err(|err| CliError::Enrollment(format!("could not send the code: {err}")))?;
    let answer = match wait_for_response(dir, &preview_id, PREVIEW_TIMEOUT).await {
        Ok(answer) => answer,
        Err(err) => {
            let _ = std::fs::remove_file(zorva_ipc::windows_enrollment::request_path(
                dir,
                &preview_id,
            ));
            return Err(err);
        }
    };
    let (session, preview, digest) = match answer {
        EnrollmentResponse::Preview {
            session,
            preview,
            digest,
        } if preview.digest_sha256() == digest => (session, preview, digest),
        EnrollmentResponse::Preview { .. } => {
            return Err(CliError::Enrollment(
                "The service returned an inconsistent review. Nothing was enrolled.".to_owned(),
            ));
        }
        EnrollmentResponse::Failed { detail } => return Err(CliError::Enrollment(detail)),
        EnrollmentResponse::Enrolled { .. } => {
            return Err(CliError::Enrollment(
                "The service enrolled before the review. Check the device status.".to_owned(),
            ));
        }
        EnrollmentResponse::Unenrolled { .. } => {
            return Err(CliError::Enrollment(
                "The service returned an unexpected unenrolment result.".to_owned(),
            ));
        }
    };

    let mut stderr = std::io::stderr();
    let _ = write!(stderr, "{}", render_preview(&preview, &digest));
    let _ = stderr.flush();
    let manager = prompt_line(console, "Type the manager host to confirm: ")?;
    let policy = prompt_line(console, "Type the policy code to confirm: ")?;

    // The service checks both values again and refuses a review that has changed.
    let accept_id = write_request(
        dir,
        &EnrollmentRequest::Accept {
            session,
            preview_digest: digest,
            confirm_manager: manager,
            confirm_policy: policy,
        },
    )
    .map_err(|err| CliError::Enrollment(format!("could not send the confirmation: {err}")))?;
    let outcome = match wait_for_response(dir, &accept_id, ACCEPT_TIMEOUT).await {
        Ok(outcome) => outcome,
        Err(CliError::Enrollment(_)) => {
            return Err(CliError::Enrollment(
                "The service did not report the result in time. Run `zorva-cli status` to see \
                 whether this device is enrolled before you try again."
                    .to_owned(),
            ));
        }
        Err(err) => return Err(err),
    };
    match outcome {
        EnrollmentResponse::Enrolled { manager_host } => Ok(format!(
            "Enrolled with {manager_host}. The policy shown above applies after the next sync \
             with the manager."
        )),
        EnrollmentResponse::Failed { detail } => Err(CliError::Enrollment(detail)),
        EnrollmentResponse::Preview { .. } => Err(CliError::Enrollment(
            "The service returned a review instead of a result. Nothing was enrolled.".to_owned(),
        )),
        EnrollmentResponse::Unenrolled { .. } => Err(CliError::Enrollment(
            "The service returned an unexpected unenrolment result.".to_owned(),
        )),
    }
}

/// Unenrols this computer through the ACL-protected enrollment mailbox.
///
/// The unenrollment token is written to the request file and deleted immediately by the
/// service on read. It is never printed in output or errors.
///
/// # Errors
///
/// Returns [`CliError::Enrollment`] when the service refuses, does not answer, or the
/// mailbox cannot be written.
#[cfg(any(windows, test))]
pub(crate) async fn unenroll_through_mailbox(dir: &Path, token: &str) -> Result<String, CliError> {
    let request_id = write_request(
        dir,
        &EnrollmentRequest::Unenroll {
            token: token.to_owned(),
        },
    )
    .map_err(|err| {
        CliError::Enrollment(format!("could not send the unenrollment request: {err}"))
    })?;
    let outcome = match wait_for_response(dir, &request_id, ACCEPT_TIMEOUT).await {
        Ok(outcome) => outcome,
        Err(err) => {
            let _ = std::fs::remove_file(zorva_ipc::windows_enrollment::request_path(
                dir,
                &request_id,
            ));
            return Err(err);
        }
    };
    match outcome {
        EnrollmentResponse::Unenrolled { message } => Ok(message),
        EnrollmentResponse::Failed { detail } => Err(CliError::Enrollment(detail)),
        EnrollmentResponse::Preview { .. } | EnrollmentResponse::Enrolled { .. } => {
            Err(CliError::Enrollment(
                "The service returned an unexpected response to the unenrollment request."
                    .to_owned(),
            ))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use zorva_ipc::windows_enrollment::write_response;

    #[tokio::test]
    async fn missing_mailbox_refuses_enrollment_without_disclosing_code() {
        let root = tempfile::tempdir().unwrap();
        let result = enroll_through_mailbox(
            &root.path().join("absent"),
            "test-code",
            &mut std::io::empty(),
        )
        .await
        .unwrap_err();
        assert!(!result.to_string().contains("test-code"));
    }

    #[tokio::test]
    async fn missing_mailbox_refuses_unenroll_without_disclosing_token() {
        let root = tempfile::tempdir().unwrap();
        let result = unenroll_through_mailbox(&root.path().join("absent"), "secret-unenroll-tok")
            .await
            .unwrap_err();
        assert!(!result.to_string().contains("secret-unenroll-tok"));
    }

    #[tokio::test]
    async fn unenroll_through_mailbox_returns_service_confirmation() {
        let root = tempfile::tempdir().unwrap();
        let dir = root.path().to_path_buf();
        let responder_dir = dir.clone();
        let responder = tokio::spawn(async move {
            for _ in 0..50 {
                if let Ok(entries) = std::fs::read_dir(&responder_dir) {
                    for entry in entries.flatten() {
                        let name = entry.file_name();
                        if let Some(id) = name
                            .to_str()
                            .and_then(|s| s.strip_prefix("request-"))
                            .and_then(|s| s.strip_suffix(".json"))
                        {
                            let _ = std::fs::remove_file(entry.path());
                            write_response(
                                &responder_dir,
                                id,
                                &EnrollmentResponse::Unenrolled {
                                    message: "Device unenrolled with server authorization."
                                        .to_owned(),
                                },
                            )
                            .unwrap();
                            return;
                        }
                    }
                }
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
        });

        let msg = unenroll_through_mailbox(&dir, "valid-token")
            .await
            .expect("unenroll succeeds");
        responder.await.unwrap();
        assert!(msg.contains("Device unenrolled"));
    }

    fn preview(with_pack: bool) -> EnrollmentPreview {
        let mut value = serde_json::json!({
            "manager_origin": "https://mdm.example.com",
            "ca_fingerprint_sha256": "AB:CD",
            "policy_key_ids": ["k1"],
            "expires_at": "2099-01-01T00:00:00Z",
            "uses_remaining": 1,
        });
        if with_pack {
            value["default_pack"] = serde_json::json!({
                "pack_id": "essentials",
                "pack_version": "3", "fingerprint": "test",
                "check_count": 1,
                "checks": [{"mode": "report", "params": {}, "check_id": "firewall.enabled", "title": "Firewall is on"}],
            });
        }
        serde_json::from_value(value).expect("preview fixture")
    }

    #[test]
    fn the_review_names_the_manager_host_policy_code_and_what_the_device_will_do() {
        let preview = preview(true);
        let digest = preview.digest_sha256();
        let text = render_preview(&preview, &digest);

        assert!(text.contains("Manager host:   mdm.example.com"), "{text}");
        assert!(text.contains(&policy_confirmation(&digest)), "{text}");
        assert!(text.contains("firewall.enabled: Firewall is on"), "{text}");
        assert!(
            text.contains("sends its device status and check results"),
            "{text}"
        );
        assert!(text.contains("keeps the last policy it received"), "{text}");
    }

    #[test]
    fn a_review_without_a_default_pack_says_so() {
        let preview = preview(false);
        let text = render_preview(&preview, &preview.digest_sha256());
        assert!(text.contains("Default pack:   (none)"), "{text}");
    }

    #[test]
    fn a_code_that_is_not_an_enrolment_code_is_refused_before_it_is_sent() {
        assert!(validate_code("not a code").is_err());
    }

    #[tokio::test]
    async fn a_delivered_answer_is_returned_once_and_removed() {
        let root = tempfile::tempdir().unwrap();
        let dir = root.path().to_path_buf();
        write_response(
            &dir,
            "abc",
            &EnrollmentResponse::Enrolled {
                manager_host: "mdm.example.com".to_owned(),
            },
        )
        .expect("write");

        let answer = wait_for_response(&dir, "abc", Duration::from_secs(2))
            .await
            .expect("answer");

        assert!(matches!(answer, EnrollmentResponse::Enrolled { .. }));
        assert!(take_response(&dir, "abc").expect("read").is_none());
    }

    #[tokio::test]
    async fn a_missing_answer_times_out_with_a_reason() {
        let root = tempfile::tempdir().unwrap();
        let dir = root.path().to_path_buf();
        let err = wait_for_response(&dir, "never", Duration::from_millis(300))
            .await
            .expect_err("timeout");
        assert!(err.to_string().contains("did not answer"), "{err}");
    }
}
