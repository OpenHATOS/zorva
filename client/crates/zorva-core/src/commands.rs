use crate::{DeviceId, PolicyBundleError, PolicyKeyRing, PolicySigningKey};
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};

/// Type of signed remote administrative action queued for a device.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RemoteCommandKind {
    /// Immediate session lock (`loginctl lock-sessions`).
    Lock,
    /// Graceful/scheduled `systemd` reboot.
    Reboot,
    /// Mask/restrict `kmscon` and getty virtual terminals.
    VtLockdown,
    /// Cryptographic wipe: destroy LUKS2/Stratis keyslots and evict TPM-sealed keys.
    CryptographicWipe,
    /// Isolate host network traffic (`firewall-cmd --panic-on` / restrictive isolation).
    IsolateHost,
    /// Release host network isolation.
    ReleaseIsolation,
    /// Trigger an immediate re-evaluation of all registered check providers.
    RerunChecks,
    /// Upload a quarantined file to deep scan, if the policy of the device permits it.
    RequestSample,
}

/// Lifecycle state of a queued remote command.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CommandLifecycle {
    /// Queued in `mdm-api` awaiting agent pickup.
    #[default]
    Queued,
    /// Delivered to the device agent.
    Delivered,
    /// Currently executing on the workstation.
    Running,
    /// Completed successfully.
    Succeeded,
    /// Execution failed.
    Failed,
    /// Command expired before execution.
    Expired,
}

/// Canonical payload signed by `mdm-api` for remote command execution.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RemoteCommandPayload {
    /// Unique command identifier (UUID).
    pub command_id: String,
    /// Target device identifier.
    pub device_id: DeviceId,
    /// Action to perform.
    pub kind: RemoteCommandKind,
    /// Monotonic command sequence number.
    pub sequence: u64,
    /// Issuance timestamp.
    pub issued_at: DateTime<Utc>,
    /// Expiration timestamp after which the agent must reject execution.
    pub expires_at: DateTime<Utc>,
    /// Target block device for `CryptographicWipe` (e.g., `/dev/nvme0n1p3`).
    #[serde(default)]
    pub wipe_target_device: Option<String>,
    /// SHA-256 of the file for `RequestSample`. Other commands do not have this field, so
    /// older agents can verify their signatures.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sample_sha256: Option<crate::deep_scan::Sha256Hex>,
    /// Optional admin user ID who issued this command (for audit trail).
    #[serde(default)]
    pub issued_by_admin_id: Option<String>,
}

/// Signed remote command envelope stored and exchanged between `mdm-api` and `mdm-serviced`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SignedRemoteCommand {
    /// Signed command payload.
    pub payload: RemoteCommandPayload,
    /// Key ID matching [`PolicySigningKey`].
    pub key_id: String,
    /// Base64-encoded Ed25519 signature over canonical JSON of [`RemoteCommandPayload`].
    pub signature_b64: String,
    /// Current lifecycle state.
    #[serde(default)]
    pub lifecycle: CommandLifecycle,
    /// Optional status/error output reported by the agent.
    #[serde(default)]
    pub result_message: Option<String>,
    /// Last lifecycle transition timestamp.
    pub updated_at: DateTime<Utc>,
    /// Timestamp when the server first delivered the command to the device agent.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub delivered_at: Option<DateTime<Utc>>,
    /// Timestamp when the device agent acknowledged accepting the command for execution.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub accepted_at: Option<DateTime<Utc>>,
    /// Timestamp when the command reached a terminal execution state (`succeeded`, `failed`, or `expired`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub executed_at: Option<DateTime<Utc>>,
}

/// Administrative request to enqueue a remote command on `mdm-api`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EnqueueCommandRequest {
    /// Requested action kind.
    pub kind: RemoteCommandKind,
    /// Optional TTL in seconds (defaults to 300s).
    #[serde(default)]
    pub expires_in_secs: Option<i64>,
    /// Explicit hostname confirmation required for `CryptographicWipe`.
    #[serde(default)]
    pub wipe_confirm_hostname: Option<String>,
    /// Explicit wipe target device required for `CryptographicWipe`.
    #[serde(default)]
    pub wipe_target_device: Option<String>,
    /// Fresh passkey re-authentication assertion required for `CryptographicWipe`.
    #[serde(default)]
    pub wipe_passkey_assertion: Option<crate::PasskeyAssertionRequest>,
}

/// Status update submitted by `mdm-serviced` for a command.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CommandExecutionResultRequest {
    /// New lifecycle state (`running`, `succeeded`, `failed`, `expired`).
    pub lifecycle: CommandLifecycle,
    /// Optional diagnostic output.
    #[serde(default)]
    pub message: Option<String>,
}

/// Signs a [`RemoteCommandPayload`] using an active [`PolicySigningKey`].
///
/// # Errors
///
/// Returns [`PolicyBundleError`] if canonical serialization or signing fails.
pub fn sign_remote_command(
    signing_key: &PolicySigningKey,
    payload: RemoteCommandPayload,
) -> Result<SignedRemoteCommand, PolicyBundleError> {
    let bytes = serde_json::to_vec(&payload).map_err(|_| PolicyBundleError::SigningFailed)?;
    let sig_b64 = signing_key.sign_raw(&bytes);
    let now = payload.issued_at;
    Ok(SignedRemoteCommand {
        payload,
        key_id: signing_key.key_id().to_owned(),
        signature_b64: sig_b64,
        lifecycle: CommandLifecycle::Queued,
        result_message: None,
        updated_at: now,
        delivered_at: None,
        accepted_at: None,
        executed_at: None,
    })
}

/// Verifies a [`SignedRemoteCommand`] signature, target device, and expiration window.
///
/// # Errors
///
/// Returns [`PolicyBundleError`] if signature verification, device matching, or TTL fails.
pub fn verify_remote_command(
    keyring: &PolicyKeyRing,
    cmd: &SignedRemoteCommand,
    expected_device_id: DeviceId,
    now: DateTime<Utc>,
) -> Result<(), PolicyBundleError> {
    if cmd.payload.device_id != expected_device_id {
        return Err(PolicyBundleError::DeviceMismatch {
            expected: expected_device_id,
            actual: cmd.payload.device_id,
        });
    }
    if now > cmd.payload.expires_at {
        return Err(PolicyBundleError::Expired);
    }
    let bytes = serde_json::to_vec(&cmd.payload)
        .map_err(|err| PolicyBundleError::InvalidPayload(err.to_string()))?;
    keyring.verify_raw(&cmd.key_id, &bytes, &cmd.signature_b64)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn other_commands_keep_their_signed_bytes() {
        let json = r#"{"command_id":"c1","device_id":"00000000-0000-0000-0000-000000000001","kind":"lock","sequence":4,"issued_at":"2026-12-22T00:00:00Z","expires_at":"2026-12-23T00:00:00Z","wipe_target_device":null,"issued_by_admin_id":null}"#;
        let payload: RemoteCommandPayload = serde_json::from_str(json).unwrap();
        assert_eq!(payload.sample_sha256, None);
        assert_eq!(serde_json::to_string(&payload).unwrap(), json);
    }
}
