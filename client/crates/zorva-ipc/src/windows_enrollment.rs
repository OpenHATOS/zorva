//! Mailbox protocol for enrolling a Windows device through the agent service.
//!
//! The service runs as `LocalService` and seals the device key with DPAPI, so the
//! administrator's CLI cannot enrol the device itself. The service reads requests from a
//! mailbox folder inside the protected Zorva data folder. That folder grants access only
//! to SYSTEM, Administrators and the service account, so only an elevated administrator
//! can write a request.
//!
//! The protocol never puts an enrollment code in a command line or a response. A code
//! appears only in a request file, and the service deletes that file as soon as it reads it.
//! A preview session keeps the code in service memory until the accept request arrives.

use serde::{Deserialize, Serialize};
use std::io::{self, Read as _, Write as _};
use std::path::{Path, PathBuf};
use zorva_core::EnrollmentPreview;

/// Folder name, under the protected data folder, that holds the mailbox.
pub const ENROLLMENT_MAILBOX_DIR: &str = "enrollment";
/// Largest request or response file that the mailbox reads.
pub const MAX_MAILBOX_MESSAGE_BYTES: u64 = 16 * 1024;
/// Prefix of a request file written by the CLI.
pub const REQUEST_FILE_PREFIX: &str = "request-";
/// Prefix of a response file written by the service.
pub const RESPONSE_FILE_PREFIX: &str = "response-";
/// Number of characters of the preview digest that the administrator types to confirm the policy.
pub const POLICY_CONFIRMATION_CHARS: usize = 8;

/// A request from the administrator's CLI to the service.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "op", rename_all = "snake_case", deny_unknown_fields)]
pub enum EnrollmentRequest {
    /// Reads what the code will do. The code is kept in service memory until `accept`.
    Preview {
        /// Compact `mdm-enroll:` code. Never printed or logged.
        code: String,
    },
    /// Accepts the preview that the administrator reviewed.
    Accept {
        /// Session identifier that the preview response returned.
        session: String,
        /// Digest of the reviewed preview.
        preview_digest: String,
        /// Manager host, typed by the administrator to confirm the manager.
        confirm_manager: String,
        /// First characters of the digest, typed by the administrator to confirm the policy.
        confirm_policy: String,
    },
    /// Unenrols the device using a server-issued, single-use unenrollment token.
    Unenroll {
        /// Single-use unenrollment token issued by the manager. Never printed or logged.
        token: String,
    },
}

/// A response from the service to the CLI.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "status", rename_all = "snake_case", deny_unknown_fields)]
pub enum EnrollmentResponse {
    /// The code was read. The administrator reviews the preview before `accept`.
    Preview {
        /// Session identifier for the accept request.
        session: String,
        /// What the code will do.
        preview: Box<EnrollmentPreview>,
        /// Digest of `preview`, which `accept` must echo.
        digest: String,
    },
    /// The device enrolled. Local policy and local checks stay on the computer.
    Enrolled {
        /// Manager host that the device now trusts.
        manager_host: String,
    },
    /// The device unenrolled with manager authorization.
    Unenrolled {
        /// Short confirmation message for the administrator.
        message: String,
    },
    /// The request failed. The detail never contains the code or token.
    Failed {
        /// Short reason for the administrator.
        detail: String,
    },
}

/// Returns the host of a manager origin, or `None` when the origin is not a valid URL.
#[must_use]
pub fn manager_host(origin: &str) -> Option<String> {
    reqwest::Url::parse(origin.trim())
        .ok()
        .and_then(|url| url.host_str().map(str::to_ascii_lowercase))
}

/// Returns the policy confirmation text for a digest: its first characters in lowercase.
#[must_use]
pub fn policy_confirmation(digest: &str) -> String {
    digest
        .chars()
        .take(POLICY_CONFIRMATION_CHARS)
        .collect::<String>()
        .to_ascii_lowercase()
}

/// Checks the administrator's confirmation of the manager and the policy.
///
/// Returns `None` when both match, and a reason when either differs. The host and the
/// policy text are compared without regard to case or surrounding space.
#[must_use]
pub fn confirmation_error(
    preview: &EnrollmentPreview,
    digest: &str,
    confirm_manager: &str,
    confirm_policy: &str,
) -> Option<String> {
    let Some(host) = manager_host(&preview.manager_origin) else {
        return Some("the manager in the code is not a valid URL".to_owned());
    };
    if confirm_manager.trim().to_ascii_lowercase() != host {
        return Some(format!("the manager confirmation must be exactly {host}"));
    }
    if confirm_policy.trim().to_ascii_lowercase() != policy_confirmation(digest) {
        return Some(format!(
            "the policy confirmation must be exactly {}",
            policy_confirmation(digest)
        ));
    }
    None
}

/// Writes a request file atomically and returns its identifier.
///
/// # Errors
///
/// Returns an error if the file cannot be written in the mailbox folder.
pub fn write_request(dir: &Path, request: &EnrollmentRequest) -> io::Result<String> {
    let id = uuid::Uuid::new_v4().to_string();
    let json = serde_json::to_vec(request).map_err(io::Error::other)?;
    write_atomically(&request_path(dir, &id), &json)?;
    Ok(id)
}

/// Reads a request file, rejecting files over [`MAX_MAILBOX_MESSAGE_BYTES`].
///
/// # Errors
///
/// Returns a reason when the file is too large, cannot be read or is not a valid request.
pub fn read_request(path: &Path) -> Result<EnrollmentRequest, String> {
    let bytes = read_bounded(path)?;
    serde_json::from_slice(&bytes).map_err(|_| "invalid enrollment request".to_owned())
}

/// Writes a response file for a request atomically.
///
/// # Errors
///
/// Returns an error if the response cannot be written.
pub fn write_response(dir: &Path, id: &str, response: &EnrollmentResponse) -> io::Result<()> {
    let mut json = serde_json::to_vec(response).map_err(io::Error::other)?;
    if json.len() as u64 > MAX_MAILBOX_MESSAGE_BYTES {
        json = serde_json::to_vec(&EnrollmentResponse::Failed {
            detail: "The review is too large. Ask the administrator for a smaller pack.".into(),
        })
        .map_err(io::Error::other)?;
    }
    write_atomically(&response_path(dir, id), &json)
}

/// Reads and removes the response for a request, when it has arrived.
///
/// # Errors
///
/// Returns an error if a response exists but cannot be read or parsed.
pub fn take_response(dir: &Path, id: &str) -> io::Result<Option<EnrollmentResponse>> {
    let path = response_path(dir, id);
    if !path.exists() {
        return Ok(None);
    }
    let bytes = read_bounded(&path);
    std::fs::remove_file(&path)?;
    serde_json::from_slice(&bytes.map_err(io::Error::other)?)
        .map(Some)
        .map_err(io::Error::other)
}

/// Path of the request file for an identifier.
#[must_use]
pub fn request_path(dir: &Path, id: &str) -> PathBuf {
    dir.join(format!("{REQUEST_FILE_PREFIX}{id}.json"))
}

/// Mailbox folder inside the machine-wide `ProgramData\Zorva` folder.
#[must_use]
pub fn mailbox_dir_in(program_data: &Path) -> PathBuf {
    program_data.join("Zorva").join(ENROLLMENT_MAILBOX_DIR)
}

/// Path of the response file for an identifier.
#[must_use]
pub fn response_path(dir: &Path, id: &str) -> PathBuf {
    dir.join(format!("{RESPONSE_FILE_PREFIX}{id}.json"))
}

fn read_bounded(path: &Path) -> Result<Vec<u8>, String> {
    let file = std::fs::File::open(path).map_err(|err| format!("cannot open message: {err}"))?;
    let mut bytes = Vec::new();
    file.take(MAX_MAILBOX_MESSAGE_BYTES + 1)
        .read_to_end(&mut bytes)
        .map_err(|err| format!("cannot read message: {err}"))?;
    if bytes.len() as u64 > MAX_MAILBOX_MESSAGE_BYTES {
        return Err("message is larger than the mailbox limit".to_owned());
    }
    Ok(bytes)
}

fn write_atomically(path: &Path, bytes: &[u8]) -> io::Result<()> {
    if bytes.len() as u64 > MAX_MAILBOX_MESSAGE_BYTES {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "enrollment message too large",
        ));
    }
    let temp = path.with_extension("json.tmp");
    let mut file = std::fs::File::create_new(&temp)?;
    let result = file.write_all(bytes).and_then(|()| file.sync_all());
    drop(file);
    let result = result.and_then(|()| std::fs::rename(&temp, path));
    if result.is_err() {
        let _ = std::fs::remove_file(temp);
    }
    result
}

#[cfg(test)]
mod tests {
    use super::*;
    use zorva_core::{EnrollmentPreviewCheck, EnrollmentPreviewPack};

    fn preview(origin: &str) -> EnrollmentPreview {
        EnrollmentPreview {
            manager_origin: origin.to_owned(),
            ca_fingerprint_sha256: "ab".repeat(32),
            policy_key_ids: vec!["policy-1".to_owned()],
            default_pack: Some(EnrollmentPreviewPack {
                fingerprint: "aa".repeat(32),
                pack_id: "essentials".to_owned(),
                pack_version: "1".to_owned(),
                check_count: 1,
                checks: vec![EnrollmentPreviewCheck {
                    mode: zorva_core::CheckMode::Report,
                    params: std::collections::BTreeMap::new(),
                    check_id: "windows.firewall.enabled".to_owned(),
                    title: "Firewall is on".to_owned(),
                }],
            }),
            expires_at: chrono::DateTime::parse_from_rfc3339("2099-01-01T00:00:00Z")
                .expect("time")
                .with_timezone(&chrono::Utc),
            uses_remaining: 1,
        }
    }

    fn scratch_dir(name: &str) -> PathBuf {
        let dir =
            std::env::temp_dir().join(format!("zorva-mailbox-{name}-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&dir).expect("scratch dir");
        dir
    }

    #[test]
    fn request_file_round_trips_through_the_mailbox() {
        let dir = scratch_dir("request");
        let request = EnrollmentRequest::Preview {
            code: "mdm-enroll:abc".to_owned(),
        };
        let id = write_request(&dir, &request).expect("write");
        assert_eq!(
            read_request(&request_path(&dir, &id)).expect("read"),
            request
        );
        std::fs::remove_dir_all(dir).ok();
    }

    #[test]
    fn oversized_request_files_are_rejected_before_parsing() {
        let dir = scratch_dir("oversized");
        let path = request_path(&dir, "big");
        std::fs::write(
            &path,
            vec![b' '; usize::try_from(MAX_MAILBOX_MESSAGE_BYTES + 1).unwrap()],
        )
        .expect("write");
        assert!(
            read_request(&path)
                .unwrap_err()
                .contains("larger than the mailbox limit")
        );
        std::fs::remove_dir_all(dir).ok();
    }

    #[test]
    fn unknown_request_fields_are_refused() {
        let dir = scratch_dir("unknown");
        let path = request_path(&dir, "x");
        std::fs::write(&path, br#"{"op":"preview","code":"c","extra":true}"#).expect("write");
        assert!(read_request(&path).is_err());
        std::fs::remove_dir_all(dir).ok();
    }

    #[test]
    fn oversized_review_is_a_readable_failure_and_leaves_no_response() {
        let dir = scratch_dir("large");
        let mut view = preview("https://example.org");
        view.default_pack.as_mut().unwrap().pack_version = "a".repeat(17_000);
        write_response(
            &dir,
            "test",
            &EnrollmentResponse::Preview {
                session: "test".into(),
                preview: Box::new(view),
                digest: "test".into(),
            },
        )
        .unwrap();
        assert!(matches!(
            take_response(&dir, "test").unwrap(),
            Some(EnrollmentResponse::Failed { .. })
        ));
        std::fs::remove_dir(dir).unwrap();
    }

    #[test]
    fn response_is_delivered_once_and_then_removed() {
        let dir = scratch_dir("response");
        let response = EnrollmentResponse::Enrolled {
            manager_host: "mdm.example.com".to_owned(),
        };
        assert_eq!(take_response(&dir, "r1").expect("empty"), None);
        write_response(&dir, "r1", &response).expect("write");
        assert_eq!(take_response(&dir, "r1").expect("take"), Some(response));
        assert_eq!(take_response(&dir, "r1").expect("gone"), None);
        std::fs::remove_dir_all(dir).ok();
    }

    #[test]
    fn confirmation_requires_the_exact_manager_host_and_policy_text() {
        let p = preview("https://MDM.example.com:8443");
        let digest = p.digest_sha256();
        let policy = policy_confirmation(&digest);

        assert_eq!(
            confirmation_error(&p, &digest, "mdm.example.com", &policy),
            None
        );
        assert_eq!(
            confirmation_error(&p, &digest, "  Mdm.Example.Com ", &policy.to_uppercase()),
            None
        );
        assert!(confirmation_error(&p, &digest, "mdm.attacker.example", &policy).is_some());
        assert!(confirmation_error(&p, &digest, "mdm.example.com", "00000000").is_some());
        assert!(confirmation_error(&p, &digest, "", &policy).is_some());
    }

    #[test]
    fn confirmation_rejects_an_origin_that_is_not_a_url() {
        let p = preview("not a url");
        assert!(confirmation_error(&p, &p.digest_sha256(), "x", "x").is_some());
    }

    #[test]
    fn digest_confirmation_changes_when_the_policy_changes() {
        let reviewed = preview("https://mdm.example.com");
        let mut changed = reviewed.clone();
        changed.default_pack = None;
        let old_confirmation = policy_confirmation(&reviewed.digest_sha256());
        assert!(
            confirmation_error(
                &changed,
                &changed.digest_sha256(),
                "mdm.example.com",
                &old_confirmation
            )
            .is_some()
        );
    }
}
