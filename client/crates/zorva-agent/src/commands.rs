use chrono::{DateTime, Utc};
use std::collections::HashSet;
use std::process::Command;
use zorva_core::{
    CommandExecutionResultRequest, CommandLifecycle, DeviceId, PolicyKeyRing, RemoteCommandKind,
    SignedRemoteCommand, verify_remote_command,
};

/// Trait abstracting execution of signed remote workstation commands (`Lock`, `Reboot`, `VtLockdown`, `CryptographicWipe`).
pub trait RemoteCommandExecutor: Send + Sync {
    /// Locks all active desktop sessions (`loginctl lock-sessions`).
    ///
    /// # Errors
    ///
    /// Returns an error string if locking sessions fails.
    fn lock_sessions(&self) -> Result<String, String>;

    /// Schedules a graceful reboot (`systemctl reboot`).
    ///
    /// # Errors
    ///
    /// Returns an error string if scheduling reboot fails.
    fn schedule_reboot(&self) -> Result<String, String>;

    /// Restricts/masks `kmscon` and getty virtual terminals.
    ///
    /// # Errors
    ///
    /// Returns an error string if VT lockdown fails.
    fn lockdown_vt(&self) -> Result<String, String>;

    /// Performs cryptographic wipe: erases LUKS2/Stratis keyslots, clears TPM tokens, and powers off.
    ///
    /// # Errors
    ///
    /// Returns an error string if wipe execution fails.
    fn cryptographic_wipe(&self, target_device: &str) -> Result<String, String>;

    /// Enables host network isolation (`firewall-cmd --panic-on`).
    ///
    /// # Errors
    ///
    /// Returns an error string if enabling isolation fails.
    fn isolate_host(&self) -> Result<String, String>;

    /// Releases host network isolation (`firewall-cmd --panic-off`).
    ///
    /// # Errors
    ///
    /// Returns an error string if releasing isolation fails.
    fn release_isolation(&self) -> Result<String, String>;

    /// Triggers an immediate re-evaluation of all local checks.
    ///
    /// # Errors
    ///
    /// Returns an error string if re-running checks fails.
    fn rerun_checks(&self) -> Result<String, String>;
}

/// Real platform remote command executor (used strictly on managed target hosts, never in unit tests).
#[derive(Debug, Default)]
pub struct SystemRemoteCommandExecutor;

/// Validates and normalizes a Windows drive letter for `BitLocker` cryptographic wipe.
///
/// Accepts `C:` or `C:\` (case-insensitive) and returns uppercase `C:`.
/// Rejects paths, UNC shares, arguments, and non-ASCII input so no untrusted text
/// ever reaches a system command.
///
/// # Errors
///
/// Returns an error string when `target_device` is not a valid Windows drive letter.
pub fn validate_windows_wipe_drive(target_device: &str) -> Result<String, String> {
    let trimmed = target_device.trim();
    let bytes = trimmed.as_bytes();
    let valid = match bytes {
        [letter, b':'] | [letter, b':', b'\\'] => letter.is_ascii_alphabetic(),
        _ => false,
    };
    if !valid {
        return Err(
            "Windows cryptographic wipe requires a drive letter such as C: or C:\\".to_owned(),
        );
    }
    Ok(format!("{}:", bytes[0].to_ascii_uppercase() as char))
}

#[cfg(target_os = "linux")]
impl RemoteCommandExecutor for SystemRemoteCommandExecutor {
    fn lock_sessions(&self) -> Result<String, String> {
        run_cmd("loginctl", &["lock-sessions"])
    }

    fn schedule_reboot(&self) -> Result<String, String> {
        run_cmd("systemctl", &["reboot"])
    }

    fn lockdown_vt(&self) -> Result<String, String> {
        run_cmd(
            "systemctl",
            &["mask", "--now", "kmscon@.service", "getty@.service"],
        )
    }

    fn cryptographic_wipe(&self, target_device: &str) -> Result<String, String> {
        let _ = run_cmd("cryptsetup", &["luksErase", "--batch-mode", target_device])?;
        let _ = run_cmd("systemctl", &["poweroff", "--force"]);
        Ok(format!("cryptographic wipe executed for {target_device}"))
    }

    fn isolate_host(&self) -> Result<String, String> {
        run_cmd("firewall-cmd", &["--panic-on"])
    }

    fn release_isolation(&self) -> Result<String, String> {
        run_cmd("firewall-cmd", &["--panic-off"])
    }

    fn rerun_checks(&self) -> Result<String, String> {
        Ok("scheduled immediate check re-evaluation".to_owned())
    }
}

#[cfg(windows)]
impl RemoteCommandExecutor for SystemRemoteCommandExecutor {
    fn lock_sessions(&self) -> Result<String, String> {
        // The Zorva agent runs as a Windows service in Session 0. Disconnecting active
        // interactive sessions via `tsdiscon` locks the workstation screen across sessions;
        // if no active session ID is parsed (e.g., interactive dev run), fall back to LockWorkStation.
        let script = r"
$ErrorActionPreference = 'Stop'
$locked = $false
$quser = & (Join-Path $env:SystemRoot 'System32\query.exe') session 2>$null
foreach ($line in $quser) {
    if ($line -match '^\s*>?\S+\s+\S+\s+(\d+)\s+Active\b') {
        & (Join-Path $env:SystemRoot 'System32\tsdiscon.exe') $Matches[1] | Out-Null
        $locked = $true
    }
}
if (-not $locked) {
    & (Join-Path $env:SystemRoot 'System32\rundll32.exe') 'user32.dll,LockWorkStation' | Out-Null
}
";
        run_windows_powershell(script, &[]).map(|()| "locked active Windows sessions".to_owned())
    }

    fn schedule_reboot(&self) -> Result<String, String> {
        run_windows_system32(
            "shutdown.exe",
            &[
                "/r",
                "/t",
                "15",
                "/f",
                "/c",
                "Zorva management requested a restart.",
            ],
        )
    }

    fn lockdown_vt(&self) -> Result<String, String> {
        Err("console VT lockdown is a Linux-only action and is not supported on Windows".to_owned())
    }

    fn cryptographic_wipe(&self, target_device: &str) -> Result<String, String> {
        let drive = validate_windows_wipe_drive(target_device)?;
        let script = r"
$ErrorActionPreference = 'Stop'
$drive = $env:ZORVA_WIPE_DRIVE
if ($drive -notmatch '^[A-Z]:$') {
    throw 'invalid wipe drive'
}
& (Join-Path $env:SystemRoot 'System32\manage-bde.exe') -protectors -delete $drive | Out-Null
if ($LASTEXITCODE -ne 0) {
    throw ('manage-bde failed with exit code ' + $LASTEXITCODE)
}
";
        run_windows_powershell(script, &[("ZORVA_WIPE_DRIVE", &drive)])?;
        let _ = run_windows_system32("shutdown.exe", &["/s", "/t", "0", "/f"]);
        Ok(format!("cryptographic wipe executed for {drive}"))
    }

    fn isolate_host(&self) -> Result<String, String> {
        run_windows_system32(
            "netsh.exe",
            &[
                "advfirewall",
                "set",
                "allprofiles",
                "firewallpolicy",
                "blockinbound,blockoutbound",
            ],
        )
    }

    fn release_isolation(&self) -> Result<String, String> {
        run_windows_system32(
            "netsh.exe",
            &[
                "advfirewall",
                "set",
                "allprofiles",
                "firewallpolicy",
                "blockinbound,allowoutbound",
            ],
        )
    }

    fn rerun_checks(&self) -> Result<String, String> {
        Ok("scheduled immediate check re-evaluation".to_owned())
    }
}

#[cfg(not(any(target_os = "linux", windows)))]
impl RemoteCommandExecutor for SystemRemoteCommandExecutor {
    fn lock_sessions(&self) -> Result<String, String> {
        Err("remote session lock is not supported on this platform".to_owned())
    }

    fn schedule_reboot(&self) -> Result<String, String> {
        Err("remote reboot is not supported on this platform".to_owned())
    }

    fn lockdown_vt(&self) -> Result<String, String> {
        Err("console VT lockdown is not supported on this platform".to_owned())
    }

    fn cryptographic_wipe(&self, _target_device: &str) -> Result<String, String> {
        Err("cryptographic wipe is not supported on this platform".to_owned())
    }

    fn isolate_host(&self) -> Result<String, String> {
        Err("host isolation is not supported on this platform".to_owned())
    }

    fn release_isolation(&self) -> Result<String, String> {
        Err("host isolation release is not supported on this platform".to_owned())
    }

    fn rerun_checks(&self) -> Result<String, String> {
        Ok("scheduled immediate check re-evaluation".to_owned())
    }
}

#[cfg(target_os = "linux")]
fn run_cmd(bin: &str, args: &[&str]) -> Result<String, String> {
    if !crate::host::linux_commands_available() {
        return Err(format!(
            "{bin} is a Linux tool and cannot run on this platform"
        ));
    }
    let output = Command::new(bin)
        .args(args)
        .output()
        .map_err(|err| format!("failed to invoke {bin}: {err}"))?;
    if output.status.success() {
        Ok(format!("{bin} {args:?} succeeded"))
    } else {
        Err(format!(
            "{bin} {:?} failed: {}",
            args,
            String::from_utf8_lossy(&output.stderr).trim()
        ))
    }
}

#[cfg(windows)]
fn system32_binary(name: &str) -> std::path::PathBuf {
    let root = std::env::var_os("SystemRoot")
        .filter(|value| !value.is_empty())
        .map_or_else(
            || std::path::PathBuf::from(r"C:\Windows"),
            std::path::PathBuf::from,
        );
    root.join("System32").join(name)
}

#[cfg(windows)]
fn run_windows_system32(bin: &str, args: &[&str]) -> Result<String, String> {
    let path = system32_binary(bin);
    let output = Command::new(&path)
        .args(args)
        .output()
        .map_err(|err| format!("failed to invoke {bin}: {err}"))?;
    if output.status.success() {
        Ok(format!("{bin} succeeded"))
    } else {
        Err(format!(
            "{bin} failed: {}",
            String::from_utf8_lossy(&output.stderr).trim()
        ))
    }
}

#[cfg(windows)]
fn run_windows_powershell(script: &str, env_vars: &[(&str, &str)]) -> Result<(), String> {
    use base64::{Engine as _, engine::general_purpose::STANDARD};
    let utf16: Vec<u8> = script.encode_utf16().flat_map(u16::to_le_bytes).collect();
    let encoded = STANDARD.encode(utf16);
    let ps_path = system32_binary(r"WindowsPowerShell\v1.0\powershell.exe");
    let mut command = Command::new(ps_path);
    command.args([
        "-NoLogo",
        "-NoProfile",
        "-NonInteractive",
        "-ExecutionPolicy",
        "Bypass",
        "-EncodedCommand",
        &encoded,
    ]);
    for (key, value) in env_vars {
        command.env(key, value);
    }
    let output = command
        .output()
        .map_err(|err| format!("failed to invoke Windows PowerShell: {err}"))?;
    if output.status.success() {
        Ok(())
    } else {
        Err(format!(
            "Windows PowerShell command failed: {}",
            String::from_utf8_lossy(&output.stderr).trim()
        ))
    }
}

/// Stateful processor enforcing Ed25519 signature verification, expiration, and replay protection.
#[derive(Debug, Default)]
pub struct CommandQueueProcessor {
    seen_command_ids: HashSet<String>,
    last_sequence: u64,
}

impl CommandQueueProcessor {
    /// Verifies and executes a signed remote command if valid and not replayed.
    pub fn process(
        &mut self,
        keyring: &PolicyKeyRing,
        expected_device: DeviceId,
        cmd: &SignedRemoteCommand,
        exec: &dyn RemoteCommandExecutor,
        now: DateTime<Utc>,
    ) -> CommandExecutionResultRequest {
        if self.seen_command_ids.contains(&cmd.payload.command_id)
            || cmd.payload.sequence <= self.last_sequence
        {
            return CommandExecutionResultRequest {
                lifecycle: CommandLifecycle::Failed,
                message: Some("rejected replayed remote command".to_owned()),
            };
        }

        if let Err(err) = verify_remote_command(keyring, cmd, expected_device, now) {
            let lifecycle = if matches!(err, zorva_core::PolicyBundleError::Expired) {
                CommandLifecycle::Expired
            } else {
                CommandLifecycle::Failed
            };
            return CommandExecutionResultRequest {
                lifecycle,
                message: Some(err.to_string()),
            };
        }

        self.seen_command_ids.insert(cmd.payload.command_id.clone());
        self.last_sequence = cmd.payload.sequence;

        let outcome = match cmd.payload.kind {
            RemoteCommandKind::Lock => exec.lock_sessions(),
            RemoteCommandKind::Reboot => exec.schedule_reboot(),
            RemoteCommandKind::VtLockdown => exec.lockdown_vt(),
            RemoteCommandKind::CryptographicWipe => {
                if let Some(ref dev) = cmd.payload.wipe_target_device {
                    exec.cryptographic_wipe(dev)
                } else {
                    Err("wipe_target_device missing from wipe payload".to_owned())
                }
            }
            RemoteCommandKind::IsolateHost => exec.isolate_host(),
            RemoteCommandKind::ReleaseIsolation => exec.release_isolation(),
            RemoteCommandKind::RerunChecks => exec.rerun_checks(),
            RemoteCommandKind::RequestSample => {
                Err("deep scan uploads are not available on this computer".to_owned())
            }
        };

        match outcome {
            Ok(msg) => CommandExecutionResultRequest {
                lifecycle: CommandLifecycle::Succeeded,
                message: Some(msg),
            },
            Err(err) => CommandExecutionResultRequest {
                lifecycle: CommandLifecycle::Failed,
                message: Some(err),
            },
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn windows_wipe_drive_validation_accepts_drive_letters_and_rejects_paths() {
        assert_eq!(validate_windows_wipe_drive("c:").unwrap(), "C:");
        assert_eq!(validate_windows_wipe_drive(" D:\\ ").unwrap(), "D:");
        for bad in [
            "",
            "/dev/sda",
            "C:\\Windows",
            "C:; shutdown /s",
            "\\\\server\\share",
            "1:",
        ] {
            assert!(
                validate_windows_wipe_drive(bad).is_err(),
                "{bad:?} must be rejected as a Windows wipe drive"
            );
        }
    }

    #[cfg(windows)]
    #[test]
    fn windows_executor_rejects_linux_vt_lockdown_and_unix_wipe_device() {
        let exec = SystemRemoteCommandExecutor;
        assert!(exec.lockdown_vt().is_err());
        assert!(exec.cryptographic_wipe("/dev/sda").is_err());
    }

    #[cfg(not(any(target_os = "linux", windows)))]
    #[test]
    fn remote_commands_never_start_linux_tools_off_supported_platforms() {
        let exec = SystemRemoteCommandExecutor;
        assert!(exec.lock_sessions().is_err());
        assert!(exec.schedule_reboot().is_err());
        assert!(exec.lockdown_vt().is_err());
        assert!(exec.cryptographic_wipe("/dev/sda").is_err());
        assert!(exec.isolate_host().is_err());
        assert!(exec.release_isolation().is_err());
    }
    use chrono::Duration;
    use std::sync::Mutex;
    use zorva_core::{PolicySigningKey, RemoteCommandPayload, sign_remote_command};

    #[derive(Default)]
    struct MockRemoteExec {
        actions: Mutex<Vec<String>>,
    }

    impl RemoteCommandExecutor for MockRemoteExec {
        fn lock_sessions(&self) -> Result<String, String> {
            self.actions.lock().expect("lock").push("lock".to_owned());
            Ok("locked".to_owned())
        }

        fn schedule_reboot(&self) -> Result<String, String> {
            self.actions.lock().expect("lock").push("reboot".to_owned());
            Ok("rebooting".to_owned())
        }

        fn lockdown_vt(&self) -> Result<String, String> {
            self.actions
                .lock()
                .expect("lock")
                .push("vt_lockdown".to_owned());
            Ok("vt masked".to_owned())
        }

        fn cryptographic_wipe(&self, target_device: &str) -> Result<String, String> {
            self.actions
                .lock()
                .expect("lock")
                .push(format!("wipe:{target_device}"));
            Ok("wiped".to_owned())
        }

        fn isolate_host(&self) -> Result<String, String> {
            self.actions
                .lock()
                .expect("lock")
                .push("isolate".to_owned());
            Ok("isolated".to_owned())
        }

        fn release_isolation(&self) -> Result<String, String> {
            self.actions
                .lock()
                .expect("lock")
                .push("release_isolation".to_owned());
            Ok("released".to_owned())
        }

        fn rerun_checks(&self) -> Result<String, String> {
            self.actions
                .lock()
                .expect("lock")
                .push("rerun_checks".to_owned());
            Ok("rerun".to_owned())
        }
    }

    #[test]
    fn executes_signed_command_and_rejects_replay_and_expiration() {
        let key = PolicySigningKey::generate("cmd-k1").expect("key");
        let keyring = PolicyKeyRing::from_keys(&[key.public_key()]).expect("ring");
        let device_id = DeviceId::new();
        let now = Utc::now();

        let cmd = sign_remote_command(
            &key,
            RemoteCommandPayload {
                command_id: "cmd-1".to_owned(),
                device_id,
                kind: RemoteCommandKind::VtLockdown,
                sequence: 1,
                issued_at: now,
                expires_at: now + Duration::minutes(5),
                wipe_target_device: None,
                sample_sha256: None,
                issued_by_admin_id: None,
            },
        )
        .expect("sign");

        let mut proc = CommandQueueProcessor::default();
        let exec = MockRemoteExec::default();

        let res = proc.process(&keyring, device_id, &cmd, &exec, now);
        assert_eq!(res.lifecycle, CommandLifecycle::Succeeded);
        assert_eq!(
            *exec.actions.lock().expect("lock"),
            vec!["vt_lockdown".to_owned()]
        );

        // Replay must fail.
        let replay = proc.process(&keyring, device_id, &cmd, &exec, now);
        assert_eq!(replay.lifecycle, CommandLifecycle::Failed);

        // Expired command must be rejected with Expired.
        let expired_cmd = sign_remote_command(
            &key,
            RemoteCommandPayload {
                command_id: "cmd-2".to_owned(),
                device_id,
                kind: RemoteCommandKind::Lock,
                sequence: 2,
                issued_at: now - Duration::minutes(10),
                expires_at: now - Duration::minutes(1),
                wipe_target_device: None,
                sample_sha256: None,
                issued_by_admin_id: None,
            },
        )
        .expect("sign");
        let exp_res = proc.process(&keyring, device_id, &expired_cmd, &exec, now);
        assert_eq!(exp_res.lifecycle, CommandLifecycle::Expired);
    }
}
