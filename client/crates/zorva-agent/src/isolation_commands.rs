//! Authenticated delivery of signed remote commands (host isolation, lock, reboot, wipe, checks).

use chrono::Utc;
use serde::{Deserialize, Serialize};
use std::io::ErrorKind;
use std::path::Path;
use std::sync::Arc;
use zorva_core::{
    ClientCertBundle, CommandExecutionResultRequest, CommandLifecycle, DeviceId,
    EffectiveCapabilities, Platform, RemoteCommandKind, SignedRemoteCommand,
    sha256_fingerprint_hex, verify_remote_command,
};

use crate::commands::{RemoteCommandExecutor, SystemRemoteCommandExecutor};
use crate::{ServiceState, deep_scan, device_http_client, guardrails, set_protection_isolation};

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
    commands: Vec<SignedRemoteCommand>,
) {
    process_with_executor(
        state,
        api_url,
        device_id,
        cert,
        commands,
        Arc::new(SystemRemoteCommandExecutor),
    )
    .await;
}

pub(super) async fn process_with_executor(
    state: &ServiceState,
    api_url: &str,
    device_id: DeviceId,
    cert: &ClientCertBundle,
    mut commands: Vec<SignedRemoteCommand>,
    executor: Arc<dyn RemoteCommandExecutor>,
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
            // Acknowledge acceptance over mTLS before starting execution so the server
            // audit trail records `accepted_at` even for long-running or rebooting commands.
            if let Ok(client) = device_http_client(state, Some(cert)).await {
                let ack_endpoint = format!(
                    "{}/api/v1/devices/{device_id}/commands/{id}/ack",
                    api_url.trim_end_matches('/')
                );
                if !client
                    .post(ack_endpoint)
                    .send()
                    .await
                    .is_ok_and(|response| response.status().is_success())
                {
                    tracing::debug!(%id, "could not record remote command acceptance; continuing");
                }
            }
            // The computer checks its own capabilities before it changes anything (`#60`, `#86`).
            // A refusal is a failed result, so the server records it.
            let (lifecycle, message) =
                execute_verified_command(state, api_url, payload, Arc::clone(&executor)).await;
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

async fn execute_verified_command(
    state: &ServiceState,
    api_url: &str,
    payload: &zorva_core::RemoteCommandPayload,
    executor: Arc<dyn RemoteCommandExecutor>,
) -> (CommandLifecycle, String) {
    let (platform, capabilities) = host_capabilities(state).await;
    if !capabilities.allows(payload.kind.required_capability()) {
        return (
            CommandLifecycle::Failed,
            format!(
                "Refused: {:?} is unavailable on this computer.",
                payload.kind
            ),
        );
    }

    match payload.kind {
        RemoteCommandKind::IsolateHost | RemoteCommandKind::ReleaseIsolation => {
            let isolate = payload.kind == RemoteCommandKind::IsolateHost;
            if let Some(protection) = &state.protection {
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
            } else if platform == Platform::Windows {
                let outcome = tokio::task::spawn_blocking(move || {
                    if isolate {
                        executor.isolate_host()
                    } else {
                        executor.release_isolation()
                    }
                })
                .await
                .unwrap_or_else(|err| Err(format!("command worker failed: {err}")));
                match outcome {
                    Ok(_) => {
                        state.inner.write().await.isolation_active = isolate;
                        let message = if isolate {
                            "Host isolated".to_owned()
                        } else {
                            "Host isolation released".to_owned()
                        };
                        (CommandLifecycle::Succeeded, message)
                    }
                    Err(error) => (CommandLifecycle::Failed, error),
                }
            } else {
                (
                    CommandLifecycle::Failed,
                    "Refused: host isolation is unavailable on this computer.".to_owned(),
                )
            }
        }
        RemoteCommandKind::RerunChecks => {
            let _ = state.reconcile_now().await;
            (
                CommandLifecycle::Succeeded,
                "Scheduled immediate check re-evaluation".to_owned(),
            )
        }
        RemoteCommandKind::RequestSample => {
            let sha256 = payload
                .sample_sha256
                .as_ref()
                .map(zorva_core::deep_scan::Sha256Hex::as_str);
            command_result(deep_scan::request_sample(state, sha256).await)
        }
        RemoteCommandKind::Lock
        | RemoteCommandKind::Reboot
        | RemoteCommandKind::VtLockdown
        | RemoteCommandKind::CryptographicWipe => {
            let kind = payload.kind;
            let wipe_target = payload.wipe_target_device.clone();
            let outcome = tokio::task::spawn_blocking(move || match kind {
                RemoteCommandKind::Lock => executor.lock_sessions(),
                RemoteCommandKind::Reboot => executor.schedule_reboot(),
                RemoteCommandKind::VtLockdown => executor.lockdown_vt(),
                RemoteCommandKind::CryptographicWipe => match wipe_target {
                    Some(dev) => executor.cryptographic_wipe(&dev),
                    None => Err("wipe_target_device missing from wipe payload".to_owned()),
                },
                RemoteCommandKind::IsolateHost
                | RemoteCommandKind::ReleaseIsolation
                | RemoteCommandKind::RerunChecks
                | RemoteCommandKind::RequestSample => unreachable!(),
            })
            .await
            .unwrap_or_else(|err| Err(format!("command worker failed: {err}")));
            command_result(outcome)
        }
    }
}

/// Returns the platform and effective capabilities of this computer (`#60`, `#86`).
fn command_result(outcome: Result<String, String>) -> (CommandLifecycle, String) {
    match outcome {
        Ok(message) => (CommandLifecycle::Succeeded, message),
        Err(error) => (CommandLifecycle::Failed, error),
    }
}

async fn host_capabilities(state: &ServiceState) -> (Platform, EffectiveCapabilities) {
    let guard = state.inner.read().await;
    let platform = guard.device.platform;
    let linux = deep_scan::linux_details(state, platform);
    let agent = guard.device.status.agent.as_ref().or(linux.as_ref());
    (platform, EffectiveCapabilities::for_device(platform, agent))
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

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ServiceConfig;
    use std::collections::BTreeSet;
    use std::sync::Mutex;
    use zorva_core::{
        AGENT_PROTOCOL_VERSION, AgentDetails, CAPABILITY_CHECKS_EVALUATE, PolicySigningKey,
        RemoteCommandPayload, WINDOWS_ENFORCEMENT, sign_remote_command,
    };

    #[derive(Default)]
    struct RecordingExec {
        calls: Mutex<Vec<String>>,
    }

    impl RemoteCommandExecutor for RecordingExec {
        fn lock_sessions(&self) -> Result<String, String> {
            self.calls.lock().expect("lock").push("lock".to_owned());
            Ok("locked".to_owned())
        }

        fn schedule_reboot(&self) -> Result<String, String> {
            self.calls.lock().expect("lock").push("reboot".to_owned());
            Ok("rebooting".to_owned())
        }

        fn lockdown_vt(&self) -> Result<String, String> {
            self.calls.lock().expect("lock").push("vt".to_owned());
            Err("vt unsupported".to_owned())
        }

        fn cryptographic_wipe(&self, target_device: &str) -> Result<String, String> {
            self.calls
                .lock()
                .expect("lock")
                .push(format!("wipe:{target_device}"));
            Ok(format!("wiped {target_device}"))
        }

        fn isolate_host(&self) -> Result<String, String> {
            self.calls.lock().expect("lock").push("isolate".to_owned());
            Ok("isolated".to_owned())
        }

        fn release_isolation(&self) -> Result<String, String> {
            self.calls.lock().expect("lock").push("release".to_owned());
            Ok("released".to_owned())
        }

        fn rerun_checks(&self) -> Result<String, String> {
            self.calls.lock().expect("lock").push("rerun".to_owned());
            Ok("rerun".to_owned())
        }
    }

    async fn windows_state_with_agent(
        agent: Option<AgentDetails>,
    ) -> (ServiceState, PolicySigningKey) {
        let key = PolicySigningKey::generate("test-key").expect("key");
        let config = ServiceConfig {
            platform: Platform::Windows,
            trusted_policy_keys: vec![key.public_key()],
            ..Default::default()
        };
        let state = ServiceState::new(&config);
        state.inner.write().await.device.status.agent = agent;
        (state, key)
    }

    fn declared_windows_agent() -> AgentDetails {
        AgentDetails {
            protocol_version: AGENT_PROTOCOL_VERSION,
            observed_at: Utc::now(),
            edition: Some("Professional".to_owned()),
            build: Some(26300),
            revision: Some(9457),
            architecture: Some("x64".to_owned()),
            report_capabilities: BTreeSet::from([CAPABILITY_CHECKS_EVALUATE.to_owned()]),
            enforcement_capabilities: WINDOWS_ENFORCEMENT
                .iter()
                .map(|t| (*t).to_owned())
                .collect(),
        }
    }

    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn linux_accepts_a_sample_request_only_with_protection() {
        let directory = tempfile::tempdir().unwrap();
        let config = ServiceConfig {
            platform: Platform::Fedora,
            ..Default::default()
        };
        let mut state = ServiceState::new(&config);
        let kind = RemoteCommandKind::RequestSample;
        let allowed =
            |capabilities: EffectiveCapabilities| capabilities.allows(kind.required_capability());
        assert!(!allowed(host_capabilities(&state).await.1));
        state.protection = Some(
            zorva_protect::ServiceState::with_store(
                &crate::embedded_protection_config(&config, directory.path()),
                zorva_protect::store::Store::open_in_memory().unwrap(),
            )
            .unwrap(),
        );
        assert!(allowed(host_capabilities(&state).await.1));
        let payload = RemoteCommandPayload {
            command_id: uuid::Uuid::new_v4().to_string(),
            device_id: state.inner.read().await.device.id,
            kind,
            issued_by_admin_id: None,
            issued_at: Utc::now(),
            expires_at: Utc::now() + chrono::Duration::minutes(5),
            sequence: 1,
            wipe_target_device: None,
            sample_sha256: Some("a".repeat(64).parse().unwrap()),
        };
        let executor: Arc<dyn RemoteCommandExecutor> = Arc::new(RecordingExec::default());
        let (lifecycle, message) =
            execute_verified_command(&state, "https://mdm.example.com", &payload, executor).await;
        assert_eq!(lifecycle, CommandLifecycle::Failed);
        assert!(message.contains("does not permit the upload"), "{message}");
    }

    #[tokio::test]
    async fn windows_executes_declared_commands_and_refuses_linux_vt_lockdown() {
        let (state, key) = windows_state_with_agent(Some(declared_windows_agent())).await;
        let device_id = state.inner.read().await.device.id;
        let exec = Arc::new(RecordingExec::default());
        let exec_dyn: Arc<dyn RemoteCommandExecutor> = exec.clone();

        for (seq, kind, wipe_target, expected_lifecycle) in [
            (
                1,
                RemoteCommandKind::Lock,
                None,
                CommandLifecycle::Succeeded,
            ),
            (
                2,
                RemoteCommandKind::Reboot,
                None,
                CommandLifecycle::Succeeded,
            ),
            (
                3,
                RemoteCommandKind::IsolateHost,
                None,
                CommandLifecycle::Succeeded,
            ),
            (
                4,
                RemoteCommandKind::ReleaseIsolation,
                None,
                CommandLifecycle::Succeeded,
            ),
            (
                5,
                RemoteCommandKind::CryptographicWipe,
                Some("C:".to_owned()),
                CommandLifecycle::Succeeded,
            ),
            (
                6,
                RemoteCommandKind::VtLockdown,
                None,
                CommandLifecycle::Failed,
            ),
        ] {
            let payload = RemoteCommandPayload {
                command_id: uuid::Uuid::new_v4().to_string(),
                device_id,
                kind,
                issued_by_admin_id: Some("admin@example.com".to_owned()),
                issued_at: Utc::now(),
                expires_at: Utc::now() + chrono::Duration::minutes(5),
                sequence: seq,
                wipe_target_device: wipe_target,
                sample_sha256: None,
            };
            let _signed = sign_remote_command(&key, payload.clone()).expect("sign");
            let (lifecycle, _) = execute_verified_command(
                &state,
                "https://mdm.example.com",
                &payload,
                Arc::clone(&exec_dyn),
            )
            .await;
            assert_eq!(lifecycle, expected_lifecycle, "command {kind:?}");
        }

        let calls = exec.calls.lock().expect("lock").clone();
        assert_eq!(
            calls,
            vec!["lock", "reboot", "isolate", "release", "wipe:C:"]
        );
    }

    #[tokio::test]
    async fn legacy_windows_without_agent_details_refuses_enforcement_commands() {
        let (state, _key) = windows_state_with_agent(None).await;
        let device_id = state.inner.read().await.device.id;
        let exec = Arc::new(RecordingExec::default());
        let payload = RemoteCommandPayload {
            command_id: uuid::Uuid::new_v4().to_string(),
            device_id,
            kind: RemoteCommandKind::Lock,
            issued_by_admin_id: Some("admin@example.com".to_owned()),
            issued_at: Utc::now(),
            expires_at: Utc::now() + chrono::Duration::minutes(5),
            sequence: 1,
            wipe_target_device: None,
            sample_sha256: None,
        };
        let (lifecycle, _) =
            execute_verified_command(&state, "https://mdm.example.com", &payload, exec.clone())
                .await;
        assert_eq!(lifecycle, CommandLifecycle::Failed);
        assert!(exec.calls.lock().expect("lock").is_empty());
    }
}
