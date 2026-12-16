//! Mailbox protocol for the Windows Firewall enable review (issue #63).
//!
//! The service runs as `LocalService`. It cannot read a request that an unprivileged user
//! writes, because the mailbox folder grants access only to SYSTEM, Administrators and the
//! service account. An elevated administrator's CLI writes a request, and the service answers
//! in a response file. The protocol never changes the firewall. It only reviews one profile
//! change and records whether an approval was accepted.
//!
//! A review is single-use and is held in service memory until its approval arrives. The
//! audit log is a JSON Lines file beside the mailbox. It records codes and digests only.

use serde::{Deserialize, Serialize};
use std::io::{self, Read as _, Write as _};
use std::path::{Path, PathBuf};
use zorva_core::windows_baseline::FirewallProfile;
use zorva_core::windows_firewall_change::{ApprovalBasis, EnableReview};

/// Folder name, under the protected data folder, that holds the mailbox and the audit log.
pub const FIREWALL_MAILBOX_DIR: &str = "firewall";
/// File name of the audit log, beside the mailbox files.
pub const AUDIT_FILE_NAME: &str = "firewall-enable-audit.jsonl";
/// Largest request or response file that the mailbox reads.
pub const MAX_MAILBOX_MESSAGE_BYTES: u64 = 16 * 1024;
/// Prefix of a request file written by the CLI.
pub const REQUEST_FILE_PREFIX: &str = "request-";
/// Prefix of a response file written by the service.
pub const RESPONSE_FILE_PREFIX: &str = "response-";

/// A request from the administrator's CLI to the service.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "op", rename_all = "snake_case", deny_unknown_fields)]
pub enum FirewallRequest {
    /// Reviews one profile change. Changes nothing.
    Review {
        /// Explicit one-time request. Absent requests are previews only.
        #[serde(default)]
        request_approval: bool,
        /// Profile to review.
        profile: FirewallProfile,
    },
    /// Require a fresh signed full sync after a managed trial write.
    ConfirmTrial {
        /// Single-use identifier issued when this computer accepted the signed approval.
        approval: String,
        /// Digest of the exact change the administrator reviewed.
        review_digest: String,
        /// Profile that is now enabled.
        profile: FirewallProfile,
    },
    /// Gives local consent to a review that the service returned.
    Approve {
        /// Manager signature for this review on an enrolled computer.
        #[serde(default)]
        managed: Option<Box<zorva_core::windows_firewall_change::SignedManagedAuthorization>>,
        /// Session identifier that the review response returned.
        session: String,
        /// Profile that the administrator names. It must match the reviewed profile.
        profile: FirewallProfile,
        /// Digest of the review that the administrator read.
        review_digest: String,
        /// Profile name typed by the administrator.
        confirm_profile: String,
        /// Confirmation code typed by the administrator.
        confirm_code: String,
    },
}

/// A response from the service to the CLI.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "status", rename_all = "snake_case", deny_unknown_fields)]
pub enum FirewallResponse {
    /// The review of the change. `session` is present only when the change may be confirmed.
    Review {
        /// Session for the approve request, when the review is ready.
        session: Option<String>,
        /// What the change would do and what it needs.
        review: Box<EnableReview>,
    },
    /// The approval was accepted. This release does not change the firewall.
    Approved {
        /// Identifier of the accepted approval.
        approval: String,
        /// Profile that the approval covers.
        profile: FirewallProfile,
        /// Approvals that were checked.
        basis: ApprovalBasis,
    },
    /// The approval was refused. Nothing changed.
    Refused {
        /// Stable code for the refusal.
        code: String,
        /// Fixed English reason for the administrator.
        detail: String,
    },
    /// The request could not be handled. The detail never contains a secret.
    Failed {
        /// Short reason for the administrator.
        detail: String,
    },
}

/// Writes a request file atomically and returns its identifier.
///
/// # Errors
///
/// Returns an error if the file cannot be written in the mailbox folder.
pub fn write_request(dir: &Path, request: &FirewallRequest) -> io::Result<String> {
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
pub fn read_request(path: &Path) -> Result<FirewallRequest, String> {
    let bytes = read_bounded(path)?;
    serde_json::from_slice(&bytes).map_err(|_| "invalid firewall request".to_owned())
}

/// Writes a response file for a request atomically.
///
/// # Errors
///
/// Returns an error if the response cannot be written.
pub fn write_response(dir: &Path, id: &str, response: &FirewallResponse) -> io::Result<()> {
    let mut json = serde_json::to_vec(response).map_err(io::Error::other)?;
    if json.len() as u64 > MAX_MAILBOX_MESSAGE_BYTES {
        json = serde_json::to_vec(&FirewallResponse::Failed {
            detail: "The review is too large to show. Report this to the Zorva maintainers."
                .to_owned(),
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
pub fn take_response(dir: &Path, id: &str) -> io::Result<Option<FirewallResponse>> {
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

/// Path of the response file for an identifier.
#[must_use]
pub fn response_path(dir: &Path, id: &str) -> PathBuf {
    dir.join(format!("{RESPONSE_FILE_PREFIX}{id}.json"))
}

/// Mailbox folder inside the machine-wide `ProgramData\Zorva` folder.
#[must_use]
pub fn mailbox_dir_in(program_data: &Path) -> PathBuf {
    program_data.join("Zorva").join(FIREWALL_MAILBOX_DIR)
}

/// Path of the audit log inside the mailbox folder.
#[must_use]
pub fn audit_path(dir: &Path) -> PathBuf {
    dir.join(AUDIT_FILE_NAME)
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
            "firewall message too large",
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

    fn scratch_dir(name: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "zorva-firewall-mailbox-{name}-{}",
            uuid::Uuid::new_v4()
        ));
        std::fs::create_dir_all(&dir).expect("scratch dir");
        dir
    }

    #[test]
    fn review_request_round_trips_and_names_only_the_profile() {
        let dir = scratch_dir("request");
        let request = FirewallRequest::Review {
            request_approval: false,
            profile: FirewallProfile::Private,
        };
        let id = write_request(&dir, &request).expect("write");
        assert_eq!(
            read_request(&request_path(&dir, &id)).expect("read"),
            request
        );
        std::fs::remove_dir_all(dir).ok();
    }

    #[test]
    fn unknown_request_fields_and_unknown_profiles_are_refused() {
        let dir = scratch_dir("unknown");
        let path = request_path(&dir, "x");
        std::fs::write(
            &path,
            br#"{"op":"review","profile":"private","force":true}"#,
        )
        .expect("write");
        assert!(read_request(&path).is_err());
        std::fs::write(&path, br#"{"op":"review","profile":"workgroup"}"#).expect("write");
        assert!(read_request(&path).is_err());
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
    fn response_is_delivered_once_and_then_removed() {
        let dir = scratch_dir("response");
        let response = FirewallResponse::Refused {
            code: "stale_review".to_owned(),
            detail: "The firewall state changed after the review.".to_owned(),
        };
        assert_eq!(take_response(&dir, "r1").expect("empty"), None);
        write_response(&dir, "r1", &response).expect("write");
        assert_eq!(take_response(&dir, "r1").expect("take"), Some(response));
        assert_eq!(take_response(&dir, "r1").expect("gone"), None);
        std::fs::remove_dir_all(dir).ok();
    }

    #[test]
    fn mailbox_and_audit_paths_sit_in_the_protected_folder() {
        let dir = mailbox_dir_in(Path::new(r"C:\ProgramData"));
        assert!(dir.ends_with(Path::new("Zorva").join(FIREWALL_MAILBOX_DIR)));
        assert!(audit_path(&dir).ends_with(AUDIT_FILE_NAME));
    }
}
