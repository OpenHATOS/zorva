use crate::checks::PreviewAction;
use std::collections::HashMap;
use std::path::Path;

/// Result of evaluating enforcement guardrails before/after remediation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum GuardrailDecision {
    /// First time entering `enforce` or pack version changed without `auto_confirm`.
    Previewed {
        /// Human-readable planned changes awaiting admin confirmation.
        changes: Vec<String>,
    },
    /// `automatic_opt_in` check has not been explicitly opted in for automatic fixing.
    RequiresOptIn,
    /// Circuit breaker tripped after 3 consecutive remediation failures.
    Suspended,
    /// Safe to execute remediation.
    Proceed,
}

/// Persistent per-check guardrail state tracked by `mdm-serviced`.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct CheckGuardrailState {
    /// Hash or version key of the last confirmed enforcement settings.
    pub confirmed_settings_key: Option<String>,
    /// Whether admin explicitly opted in for `automatic_opt_in` checks.
    pub opt_in_enabled: bool,
    /// Consecutive remediation failure counter.
    pub consecutive_failures: u32,
    /// Whether the circuit breaker has suspended enforcement.
    pub suspended: bool,
    /// Settings key for the current failure streak.
    pub failure_settings_key: Option<String>,
}

/// Shared enforcement guardrail coordinator (`RFC-0002 § 7.3`).
#[derive(Debug, Default)]
pub struct EnforcementGuardrails {
    states: HashMap<String, CheckGuardrailState>,
}

impl EnforcementGuardrails {
    /// Creates an empty [`EnforcementGuardrails`] tracker.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Evaluates whether a failing check may proceed to automatic remediation.
    pub fn evaluate_gate(
        &mut self,
        check_id: &str,
        settings_key: &str,
        is_opt_in_only: bool,
        auto_confirm: bool,
        preview: &PreviewAction,
    ) -> GuardrailDecision {
        let entry = self.states.entry(check_id.to_owned()).or_default();

        // Reset circuit breaker if pack/check settings changed since suspension.
        if entry
            .failure_settings_key
            .as_deref()
            .is_some_and(|k| k != settings_key)
        {
            entry.suspended = false;
            entry.consecutive_failures = 0;
            entry.failure_settings_key = None;
        }

        if entry.suspended {
            return GuardrailDecision::Suspended;
        }

        let confirmed = entry.confirmed_settings_key.as_deref() == Some(settings_key);
        if is_opt_in_only && !(confirmed && entry.opt_in_enabled) {
            return GuardrailDecision::RequiresOptIn;
        }

        if !auto_confirm && !confirmed {
            return GuardrailDecision::Previewed {
                changes: preview.planned_changes.clone(),
            };
        }

        GuardrailDecision::Proceed
    }

    /// Records explicit admin confirmation for a check at `settings_key`.
    pub fn confirm_enforcement(&mut self, check_id: &str, settings_key: &str, opt_in: bool) {
        let entry = self.states.entry(check_id.to_owned()).or_default();
        // Every reconciliation sees the same confirmed policy until its settings change.
        if entry.confirmed_settings_key.as_deref() == Some(settings_key) {
            entry.opt_in_enabled |= opt_in;
            return;
        }
        entry.opt_in_enabled = opt_in;
        entry.confirmed_settings_key = Some(settings_key.to_owned());
        entry.consecutive_failures = 0;
        entry.suspended = false;
        entry.failure_settings_key = None;
    }

    /// Records a successful remediation, resetting the failure streak.
    pub fn record_success(&mut self, check_id: &str) {
        let entry = self.states.entry(check_id.to_owned()).or_default();
        entry.consecutive_failures = 0;
        entry.suspended = false;
        entry.failure_settings_key = None;
    }

    /// Records a failed remediation, tripping the circuit breaker after 3 consecutive failures.
    ///
    /// Returns `true` if the circuit breaker tripped on this failure.
    pub fn record_failure(&mut self, check_id: &str, settings_key: &str) -> bool {
        let entry = self.states.entry(check_id.to_owned()).or_default();
        if entry.failure_settings_key.as_deref() != Some(settings_key) {
            entry.failure_settings_key = Some(settings_key.to_owned());
            entry.consecutive_failures = 0;
            entry.suspended = false;
        }
        entry.consecutive_failures = entry.consecutive_failures.saturating_add(1);
        if entry.consecutive_failures >= 3 {
            entry.suspended = true;
            return true;
        }
        false
    }
}

/// Atomically writes `new_content` to `target` after running `validator` on a staging file.
///
/// Leaves `target` untouched if `validator` returns an error.
///
/// # Errors
///
/// Returns a diagnostic string on I/O or validation failure.
pub fn validate_and_atomic_write<F>(
    target: &Path,
    new_content: &[u8],
    validator: F,
) -> Result<(), String>
where
    F: FnOnce(&Path) -> Result<(), String>,
{
    let parent = target
        .parent()
        .ok_or_else(|| format!("target path {} has no parent", target.display()))?;
    std::fs::create_dir_all(parent).map_err(|e| format!("create parent dir: {e}"))?;

    let tmp_name = format!(
        ".{}.mdm-tmp",
        target
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or("config")
    );
    let tmp_path = parent.join(tmp_name);
    std::fs::write(&tmp_path, new_content).map_err(|e| format!("write temp file: {e}"))?;

    if let Err(err) = validator(&tmp_path) {
        let _ = std::fs::remove_file(&tmp_path);
        return Err(format!("validation failed: {err}"));
    }

    std::fs::rename(&tmp_path, target).map_err(|e| {
        let _ = std::fs::remove_file(&tmp_path);
        format!("atomic rename failed: {e}")
    })
}

/// Runs `apply` with backup/restore rollback if `connectivity_check` fails afterwards.
///
/// # Errors
///
/// Returns an error if pre-check connectivity fails, `apply` fails, or post-check fails
/// (after restoring the backed-up file).
pub fn apply_with_connectivity_rollback<F, C>(
    watched_file: &Path,
    apply: F,
    mut connectivity_check: C,
) -> Result<(), String>
where
    F: FnOnce() -> Result<(), String>,
    C: FnMut() -> bool,
{
    if !connectivity_check() {
        return Err("mdm-api unreachable before remediation; aborting".to_owned());
    }

    let backup = std::fs::read(watched_file).ok();
    apply()?;

    if !connectivity_check() {
        if let Some(prev) = backup {
            let _ = std::fs::write(watched_file, prev);
        } else {
            let _ = std::fs::remove_file(watched_file);
        }
        return Err("mdm-api connectivity lost after remediation; rolled back".to_owned());
    }

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicUsize, Ordering};

    #[test]
    fn preview_confirm_and_circuit_breaker_flow() {
        let mut guardrails = EnforcementGuardrails::new();
        let preview = PreviewAction {
            summary: "Harden SSH".to_owned(),
            planned_changes: vec!["PermitRootLogin no".to_owned()],
        };

        // First run in enforce returns Previewed
        assert_eq!(
            guardrails.evaluate_gate("ssh.root_login", "pack-v1", false, false, &preview),
            GuardrailDecision::Previewed {
                changes: vec!["PermitRootLogin no".to_owned()]
            }
        );

        // Confirming allows remediation to proceed
        guardrails.confirm_enforcement("ssh.root_login", "pack-v1", false);
        assert_eq!(
            guardrails.evaluate_gate("ssh.root_login", "pack-v1", false, false, &preview),
            GuardrailDecision::Proceed
        );

        // 3 consecutive failures trip circuit breaker
        assert!(!guardrails.record_failure("ssh.root_login", "pack-v1"));
        guardrails.confirm_enforcement("ssh.root_login", "pack-v1", false);
        assert!(!guardrails.record_failure("ssh.root_login", "pack-v1"));
        guardrails.confirm_enforcement("ssh.root_login", "pack-v1", false);
        assert!(guardrails.record_failure("ssh.root_login", "pack-v1"));
        guardrails.confirm_enforcement("ssh.root_login", "pack-v1", false);
        assert_eq!(
            guardrails.evaluate_gate("ssh.root_login", "pack-v1", false, false, &preview),
            GuardrailDecision::Suspended
        );

        // Settings change resets circuit breaker (and requires new preview unless auto_confirm)
        assert_eq!(
            guardrails.evaluate_gate("ssh.root_login", "pack-v2", false, true, &preview),
            GuardrailDecision::Proceed
        );

        guardrails.confirm_enforcement("ssh.root_login", "pack-v2", true);
        assert_eq!(
            guardrails.evaluate_gate("ssh.root_login", "pack-v2", true, false, &preview),
            GuardrailDecision::Proceed
        );
        assert_eq!(
            guardrails.evaluate_gate("ssh.root_login", "pack-v3", true, true, &preview),
            GuardrailDecision::RequiresOptIn
        );
    }

    #[test]
    fn validator_failure_leaves_original_file_untouched() {
        let dir =
            std::env::temp_dir().join(format!("mdm-guardrail-val-{}", zorva_core::DeviceId::new()));
        std::fs::create_dir_all(&dir).expect("mkdir");
        let target = dir.join("sshd_config");
        std::fs::write(&target, b"original-config\n").expect("write original");

        let err = validate_and_atomic_write(&target, b"broken-config\n", |_| {
            Err("sshd -t failed".to_owned())
        })
        .expect_err("must reject invalid config");
        assert!(err.contains("sshd -t failed"));
        assert_eq!(
            std::fs::read_to_string(&target).expect("read"),
            "original-config\n"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn connectivity_loss_rolls_back_file_automatically() {
        let dir = std::env::temp_dir().join(format!(
            "mdm-guardrail-conn-{}",
            zorva_core::DeviceId::new()
        ));
        std::fs::create_dir_all(&dir).expect("mkdir");
        let target = dir.join("firewall.conf");
        std::fs::write(&target, b"safe-rules\n").expect("write safe");

        let calls = AtomicUsize::new(0);
        let err = apply_with_connectivity_rollback(
            &target,
            || std::fs::write(&target, b"lockout-rules\n").map_err(|e| e.to_string()),
            || calls.fetch_add(1, Ordering::SeqCst) == 0,
        )
        .expect_err("must roll back on connectivity loss");
        assert!(err.contains("rolled back"));
        assert_eq!(
            std::fs::read_to_string(&target).expect("read"),
            "safe-rules\n"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }
}
