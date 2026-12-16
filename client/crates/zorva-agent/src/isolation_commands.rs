//! Authenticated delivery of signed host isolation and release commands.

use chrono::Utc;
use serde::{Deserialize, Serialize};
use std::io::ErrorKind;
use std::path::Path;
use zorva_core::{
    ClientCertBundle, CommandExecutionResultRequest, CommandLifecycle, DeviceId,
    EffectiveCapabilities, RemoteCommandKind, SignedRemoteCommand, sha256_fingerprint_hex,
    verify_remote_command,
};

use crate::{ServiceState, device_http_client, guardrails, set_protection_isolation};

#[derive(Serialize, Deserialize)]
struct Receipt {
    sequence: u64,
    command_id: String,
    result: CommandExecutionResultRequest,
}

pub(super) async fn process(
    state: &ServiceState,
    api_url: &str,
    device_id: DeviceId,
    cert: &ClientCertBundle,
    mut commands: Vec<SignedRemoteCommand>,
) {
    let Some(state_path) = &state.state_path else {
        return;
    };
    let scope = sha256_fingerprint_hex(format!("{device_id}\n{api_url}").as_bytes());
    let path = state_path.with_extension(format!("isolation-{scope}.json"));
    let _guard = state.isolation_command_lock.lock().await;
    let mut last = match load_receipt(&path) {
        Ok(receipt) => receipt,
        Err(error) => {
            tracing::warn!(%error, "could not load isolation command receipt");
            return;
        }
    };
    let keyring = state.effective_policy_keyring().await;
    commands.sort_unstable_by_key(|command| command.payload.sequence);
    for command in commands {
        let payload = &command.payload;
        let isolate = match payload.kind {
            RemoteCommandKind::IsolateHost => true,
            RemoteCommandKind::ReleaseIsolation => false,
            _ => continue,
        };
        let Ok(id) = payload.command_id.parse::<uuid::Uuid>() else {
            continue;
        };
        if verify_remote_command(&keyring, &command, device_id, Utc::now()).is_err()
            || last.as_ref().is_some_and(|receipt| {
                payload.sequence < receipt.sequence
                    || (payload.sequence == receipt.sequence
                        && payload.command_id != receipt.command_id)
            })
        {
            continue;
        }

        if last
            .as_ref()
            .is_none_or(|receipt| payload.sequence > receipt.sequence)
        {
            // The computer checks its own capabilities before it changes anything (`#60`).
            // A refusal is a failed result, so the server records it.
            let (lifecycle, message) = if let Some(protection) = &state.protection
                && host_capabilities(state)
                    .await
                    .allows(payload.kind.required_capability())
            {
                let result =
                    set_protection_isolation(&state.inner, protection, isolate, Some(api_url))
                        .await;
                let lifecycle = if result.is_ok() {
                    CommandLifecycle::Succeeded
                } else {
                    CommandLifecycle::Failed
                };
                let message = match result {
                    Ok(_) if isolate => "Host isolated".to_owned(),
                    Ok(_) => "Host isolation released".to_owned(),
                    Err(error) => format!("{error:?}"),
                };
                (lifecycle, message)
            } else {
                (
                    CommandLifecycle::Failed,
                    "Refused: host isolation is unavailable on this computer.".to_owned(),
                )
            };
            let receipt = Receipt {
                sequence: payload.sequence,
                command_id: payload.command_id.clone(),
                result: CommandExecutionResultRequest {
                    lifecycle,
                    message: Some(message),
                },
            };
            if let Err(error) = save_receipt(&path, &receipt) {
                tracing::warn!(%error, %id, "could not save isolation command receipt");
                break;
            }
            last = Some(receipt);
        }

        let Some(receipt) = &last else { break };
        let Ok(client) = device_http_client(state, Some(cert)).await else {
            break;
        };
        let endpoint = format!("{api_url}/api/v1/devices/{device_id}/commands/{id}/result");
        if !client
            .post(endpoint)
            .json(&receipt.result)
            .send()
            .await
            .is_ok_and(|response| response.status().is_success())
        {
            tracing::warn!(%id, "could not report isolation command result; will retry on delivery");
            break;
        }
    }
}

/// Returns the capabilities of this computer. Windows has no enforcement, and Linux keeps the
/// legacy enforcement that earlier releases allowed (`#60`).
async fn host_capabilities(state: &ServiceState) -> EffectiveCapabilities {
    let platform = state.inner.read().await.device.platform;
    EffectiveCapabilities::for_device(platform, None)
}

fn load_receipt(path: &Path) -> std::io::Result<Option<Receipt>> {
    match std::fs::read(path) {
        Ok(bytes) => serde_json::from_slice(&bytes)
            .map(Some)
            .map_err(std::io::Error::other),
        Err(error) if error.kind() == ErrorKind::NotFound => Ok(None),
        Err(error) => Err(error),
    }
}

fn save_receipt(path: &Path, receipt: &Receipt) -> std::io::Result<()> {
    let bytes = serde_json::to_vec(receipt).map_err(std::io::Error::other)?;
    guardrails::validate_and_atomic_write(path, &bytes, |_| Ok(())).map_err(std::io::Error::other)
}
