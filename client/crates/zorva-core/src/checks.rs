use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::fmt;
use thiserror::Error;

/// Validation errors for check identifiers and typed parameters.
#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum CheckValidationError {
    /// Check ID does not follow the `area.rule` namespaced format.
    #[error("invalid check id '{0}': expected lowercase 'area.rule' format")]
    InvalidCheckId(String),
    /// Parameter value type does not match [`ParamSpec::kind`].
    #[error("parameter '{name}' expected {expected}, got {actual}")]
    TypeMismatch {
        /// Parameter name.
        name: String,
        /// Expected parameter kind.
        expected: &'static str,
        /// Actual value kind.
        actual: &'static str,
    },
    /// Integer parameter value falls outside `[min, max]`.
    #[error("integer parameter '{name}' value {value} out of range [{min:?}, {max:?}]")]
    OutOfRange {
        /// Parameter name.
        name: String,
        /// Provided value.
        value: i64,
        /// Optional inclusive minimum.
        min: Option<i64>,
        /// Optional inclusive maximum.
        max: Option<i64>,
    },
    /// String parameter value is not in [`ParamSpec::allowed_values`].
    #[error("parameter '{name}' value '{value}' is not in allowed set")]
    DisallowedValue {
        /// Parameter name.
        name: String,
        /// Provided value.
        value: String,
    },
}

/// Validated, namespaced security check identifier (`area.rule`, e.g. `disk.luks_enabled`).
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(try_from = "String", into = "String")]
pub struct CheckId(String);

impl CheckId {
    /// Parses and validates a check identifier in `area.rule` format.
    ///
    /// # Errors
    ///
    /// Returns [`CheckValidationError::InvalidCheckId`] if empty, longer than 128 bytes,
    /// missing a `.` separator, or containing characters outside `[a-z0-9_-]`.
    pub fn parse(raw: &str) -> Result<Self, CheckValidationError> {
        let trimmed = raw.trim();
        if trimmed.is_empty() || trimmed.len() > 128 {
            return Err(CheckValidationError::InvalidCheckId(raw.to_owned()));
        }
        let segments: Vec<&str> = trimmed.split('.').collect();
        if segments.len() < 2 {
            return Err(CheckValidationError::InvalidCheckId(raw.to_owned()));
        }
        for seg in segments {
            let mut chars = seg.chars();
            let Some(first) = chars.next() else {
                return Err(CheckValidationError::InvalidCheckId(raw.to_owned()));
            };
            if !first.is_ascii_lowercase() {
                return Err(CheckValidationError::InvalidCheckId(raw.to_owned()));
            }
            if !chars.all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '_' || c == '-')
            {
                return Err(CheckValidationError::InvalidCheckId(raw.to_owned()));
            }
        }
        Ok(Self(trimmed.to_owned()))
    }

    /// Returns the string slice representation of this check identifier.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }

    /// Returns the leading area namespace before the first `.`.
    #[must_use]
    pub fn area(&self) -> &str {
        self.0.split('.').next().unwrap_or(&self.0)
    }
}

impl fmt::Display for CheckId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl TryFrom<String> for CheckId {
    type Error = CheckValidationError;

    fn try_from(value: String) -> Result<Self, Self::Error> {
        Self::parse(&value)
    }
}

impl From<CheckId> for String {
    fn from(value: CheckId) -> Self {
        value.0
    }
}

/// Risk severity classification for a security check.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Severity {
    /// Critical security exposure.
    Critical,
    /// High-priority security requirement.
    High,
    /// Moderate hardening baseline.
    Medium,
    /// Low-severity informational hardening.
    Low,
}

/// Configured evaluation mode for a check.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CheckMode {
    /// Check is disabled and skipped on the endpoint.
    Off,
    /// Check is evaluated read-only and reported without remediation.
    Report,
    /// Check is evaluated and, if failing, remediated by the provider.
    Enforce,
}

/// External benchmark or standard reference (e.g., CIS, NIST, DISA STIG).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Reference {
    /// Benchmark framework name (e.g., `CIS Fedora Linux`, `NIST 800-53`).
    pub framework: String,
    /// Control identifier within the framework (e.g., `1.1.1`).
    pub id: String,
    /// Optional human-readable control title.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub title: Option<String>,
    /// Optional reference URL.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub url: Option<String>,
}

/// How a failing check can be remediated.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RemediationKind {
    /// Safe to auto-remediate whenever `enforce` mode is selected.
    Automatic,
    /// Can auto-remediate only with explicit opt-in / confirmation guardrail.
    AutomaticOptIn,
    /// Requires manual administrator or user action; never auto-remediated.
    Manual,
}

/// Supported parameter data types for configurable checks.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ParamType {
    /// Boolean flag.
    Bool,
    /// Signed 64-bit integer.
    Int,
    /// UTF-8 string.
    String,
    /// List of UTF-8 strings.
    List,
}

/// Typed parameter value passed to a check.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(untagged)]
pub enum ParamValue {
    /// Boolean value.
    Bool(bool),
    /// Signed 64-bit integer value.
    Int(i64),
    /// String value.
    String(String),
    /// List of strings.
    List(Vec<String>),
}

impl ParamValue {
    /// Returns the parameter kind tag matching this value.
    #[must_use]
    pub const fn kind(&self) -> ParamType {
        match self {
            Self::Bool(_) => ParamType::Bool,
            Self::Int(_) => ParamType::Int,
            Self::String(_) => ParamType::String,
            Self::List(_) => ParamType::List,
        }
    }

    const fn kind_name(&self) -> &'static str {
        match self {
            Self::Bool(_) => "bool",
            Self::Int(_) => "int",
            Self::String(_) => "string",
            Self::List(_) => "list",
        }
    }
}

/// Schema definition and constraints for a check parameter.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ParamSpec {
    /// Parameter key name.
    pub name: String,
    /// Human-readable parameter description.
    pub description: String,
    /// Expected parameter type.
    pub kind: ParamType,
    /// Default parameter value.
    pub default: ParamValue,
    /// Inclusive lower bound for [`ParamType::Int`].
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub min: Option<i64>,
    /// Inclusive upper bound for [`ParamType::Int`].
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max: Option<i64>,
    /// Optional allow-list for [`ParamType::String`] values.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub allowed_values: Vec<String>,
}

impl ParamSpec {
    /// Validates `value` against this parameter specification.
    ///
    /// # Errors
    ///
    /// Returns [`CheckValidationError`] on type mismatch, integer range violation,
    /// or disallowed string values.
    pub fn validate(&self, value: &ParamValue) -> Result<(), CheckValidationError> {
        if value.kind() != self.kind {
            let expected = match self.kind {
                ParamType::Bool => "bool",
                ParamType::Int => "int",
                ParamType::String => "string",
                ParamType::List => "list",
            };
            return Err(CheckValidationError::TypeMismatch {
                name: self.name.clone(),
                expected,
                actual: value.kind_name(),
            });
        }

        match value {
            ParamValue::Int(v) => {
                if self.min.is_some_and(|min| *v < min) || self.max.is_some_and(|max| *v > max) {
                    return Err(CheckValidationError::OutOfRange {
                        name: self.name.clone(),
                        value: *v,
                        min: self.min,
                        max: self.max,
                    });
                }
            }
            ParamValue::String(s)
                if !self.allowed_values.is_empty() && !self.allowed_values.contains(s) =>
            {
                return Err(CheckValidationError::DisallowedValue {
                    name: self.name.clone(),
                    value: s.clone(),
                });
            }
            ParamValue::Bool(_) | ParamValue::String(_) | ParamValue::List(_) => {}
        }
        Ok(())
    }
}

/// Static metadata describing a security check exposed by a provider.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CheckDefinition {
    /// Unique check identifier.
    pub id: CheckId,
    /// Short display title.
    pub title: String,
    /// Detailed check explanation.
    pub description: String,
    /// Logical area / category (e.g., `disk`, `kernel`, `ssh`).
    pub area: String,
    /// Severity level.
    pub severity: Severity,
    /// Default mode when included in a pack without override.
    pub default_mode: CheckMode,
    /// Remediation capability classification.
    pub remediation_kind: RemediationKind,
    /// Human-readable instructions for fixing a failure.
    pub remediation_hint: String,
    /// Whether enforcing this check requires explicit blast-radius confirmation.
    #[serde(default)]
    pub requires_confirmation: bool,
    /// Whether remediation requires a system reboot to take effect.
    #[serde(default)]
    pub reboot_required: bool,
    /// Supported typed parameters.
    #[serde(default)]
    pub params: Vec<ParamSpec>,
    /// External benchmark references.
    #[serde(default)]
    pub references: Vec<Reference>,
}

/// A single check entry inside a [`CheckPack`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PackEntry {
    /// Target check ID.
    pub check_id: CheckId,
    /// Configured mode in this pack.
    pub mode: CheckMode,
    /// Parameter overrides for this check.
    #[serde(default)]
    pub params: BTreeMap<String, ParamValue>,
}

/// Named collection of security checks and default modes (e.g., Essentials, Recommended, Strict).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CheckPack {
    /// Machine-readable pack identifier.
    pub id: String,
    /// Display name.
    pub name: String,
    /// Pack summary description.
    pub description: String,
    /// Semantic or date version string.
    pub version: String,
    /// Checks included in this pack.
    pub entries: Vec<PackEntry>,
}

/// Fully resolved check assignment delivered inside [`crate::DeviceSpec::checks`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ResolvedCheck {
    /// Target check ID.
    pub check_id: CheckId,
    /// Effective mode (`off` / `report` / `enforce`).
    pub mode: CheckMode,
    /// Resolved parameter values.
    #[serde(default)]
    pub params: BTreeMap<String, ParamValue>,
    /// Skip preview confirmation when pack entry explicitly enables auto-confirm.
    #[serde(default)]
    pub auto_confirm: bool,
    /// Admin has confirmed enforcement for the current pack/check settings.
    #[serde(default)]
    pub confirmed: bool,
    /// Admin explicitly opted in for `automatic_opt_in` remediation.
    #[serde(default)]
    pub opt_in_fix: bool,
    /// Version/hash key of the resolved pack + parameters for preview/circuit-breaker reset.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub settings_key: Option<String>,
    /// Optional expiration timestamp when this check is covered by an active exception.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub excepted_until: Option<DateTime<Utc>>,
}

/// Computes a stable fingerprint of the check settings that affect an evaluation.
///
/// Exception expiry is excluded because the server applies exceptions independently
/// when it scores the observed result.
///
/// # Errors
///
/// Returns an error if the settings cannot be serialized.
pub fn check_policy_fingerprint(checks: &[ResolvedCheck]) -> Result<String, serde_json::Error> {
    let mut normalized = checks.to_vec();
    for check in &mut normalized {
        check.excepted_until = None;
    }
    let mut data = b"zorva-check-policy-v1\0".to_vec();
    data.extend(serde_json::to_vec(&normalized)?);
    Ok(crate::sha256_fingerprint_hex(&data))
}

/// Outcome of evaluating a single check on an endpoint.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CheckStatus {
    /// Endpoint satisfies the check.
    Pass,
    /// Endpoint violates the check.
    Fail,
    /// Evaluation timed out, panicked, or encountered a system probe error.
    Error,
    /// Check does not apply to this hardware/OS/form factor.
    NotApplicable,
    /// Agent does not recognize or support this check ID.
    Unknown,
}

/// Outcome of enforcement when a failing check is configured in [`CheckMode::Enforce`].
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EnforcementOutcome {
    /// Check passed, was in `report`/`off` mode, or is manual-only.
    NotAttempted,
    /// First run in `enforce` (or after settings change) previewed planned changes without applying.
    Previewed {
        /// Planned changes awaiting admin confirmation.
        changes: Vec<String>,
    },
    /// Remediation succeeded and the post-remediation check passed.
    Applied,
    /// Remediation succeeded and the re-evaluation verified the fix.
    Fixed,
    /// Preview/dry-run completed without mutating state.
    DryRun,
    /// Guardrail or confirmation gate blocked automatic remediation.
    Blocked,
    /// Circuit breaker suspended enforcement after 3 consecutive failures.
    Suspended,
    /// Remediation attempted but failed.
    Failed,
}

/// Per-check evaluation result reported by `mdm-serviced` in [`crate::DeviceStatus::check_results`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CheckResult {
    /// Evaluated check identifier.
    pub check_id: CheckId,
    /// Evaluation status.
    pub status: CheckStatus,
    /// Mode in which the check was evaluated.
    pub mode: CheckMode,
    /// Enforcement outcome for failing checks in `enforce` mode.
    pub enforcement: EnforcementOutcome,
    /// Concise human-readable summary.
    pub summary: String,
    /// Optional structured or multi-line diagnostic detail.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub details: Option<String>,
    /// Optional actionable fix hint.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub remediation_hint: Option<String>,
    /// Evaluation timestamp (UTC).
    pub evaluated_at: DateTime<Utc>,
    /// Evaluation wall-clock duration in milliseconds.
    pub duration_ms: u64,
}

/// Aggregated compliance state derived from check results (`RFC-0002 § 8`).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DeviceState {
    /// All active (non-excepted) checks pass or are `not_applicable`.
    Compliant,
    /// Medium/Low failures or persistent (`>24h`) `error`/`unknown` checks exist.
    AtRisk,
    /// One or more non-excepted `Critical` or `High` checks failed.
    NonCompliant,
    /// Device has not checked in within the stale threshold (default 7 days).
    #[default]
    Stale,
}

impl DeviceState {
    /// Canonical lowercase snake-case string representation.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Compliant => "compliant",
            Self::AtRisk => "at_risk",
            Self::NonCompliant => "non_compliant",
            Self::Stale => "stale",
        }
    }
}

/// Returns the RFC-0002 § 8 scoring weight for a check [`Severity`].
#[must_use]
pub const fn severity_weight(severity: Severity) -> u32 {
    match severity {
        Severity::Critical => 10,
        Severity::High => 5,
        Severity::Medium => 2,
        Severity::Low => 1,
    }
}

/// Computes local agent [`DeviceState`] from a slice of [`CheckResult`] entries.
#[must_use]
pub fn compute_device_state(results: &[CheckResult]) -> DeviceState {
    let active: Vec<&CheckResult> = results
        .iter()
        .filter(|r| r.mode != CheckMode::Off && r.status != CheckStatus::NotApplicable)
        .collect();
    if active
        .iter()
        .any(|r| r.status == CheckStatus::Fail && r.mode == CheckMode::Enforce)
    {
        return DeviceState::NonCompliant;
    }
    if active.iter().any(|r| {
        matches!(
            r.status,
            CheckStatus::Fail | CheckStatus::Error | CheckStatus::Unknown
        )
    }) {
        return DeviceState::AtRisk;
    }
    DeviceState::Compliant
}

/// Computes `(DeviceState, score_0_to_100)` using full RFC-0002 § 8 rules.
#[must_use]
pub fn compute_device_compliance(
    results: &[CheckResult],
    severities: &BTreeMap<CheckId, Severity>,
    excepted_ids: &std::collections::BTreeSet<CheckId>,
    last_seen: DateTime<Utc>,
    now: DateTime<Utc>,
    stale_days: i64,
) -> (DeviceState, u8) {
    let active: Vec<&CheckResult> = results
        .iter()
        .filter(|r| r.mode != CheckMode::Off && r.status != CheckStatus::NotApplicable)
        .collect();

    let mut total_weight: u32 = 0;
    let mut passed_weight: u32 = 0;
    let mut has_crit_high_fail = false;
    let mut has_at_risk = false;

    for r in &active {
        let sev = severities
            .get(&r.check_id)
            .copied()
            .unwrap_or(Severity::Medium);
        let weight = severity_weight(sev);
        total_weight = total_weight.saturating_add(weight);

        let is_excepted = excepted_ids.contains(&r.check_id);
        if r.status == CheckStatus::Pass || is_excepted {
            passed_weight = passed_weight.saturating_add(weight);
            continue;
        }

        match r.status {
            CheckStatus::Fail => match sev {
                Severity::Critical | Severity::High => has_crit_high_fail = true,
                Severity::Medium | Severity::Low => has_at_risk = true,
            },
            CheckStatus::Error | CheckStatus::Unknown => {
                if (now - r.evaluated_at) >= chrono::Duration::hours(24) {
                    has_at_risk = true;
                }
            }
            CheckStatus::Pass | CheckStatus::NotApplicable => {}
        }
    }

    let score = passed_weight
        .saturating_mul(100)
        .checked_div(total_weight)
        .map_or(100, |v| u8::try_from(v).unwrap_or(100));

    let state = if (now - last_seen) > chrono::Duration::days(stale_days) {
        DeviceState::Stale
    } else if has_crit_high_fail {
        DeviceState::NonCompliant
    } else if has_at_risk {
        DeviceState::AtRisk
    } else {
        DeviceState::Compliant
    };

    (state, score)
}

/// Append-only status transition record stored in `check_result_changes`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CheckHistoryEntry {
    /// Target check ID.
    pub check_id: CheckId,
    /// Previous status (if any).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub previous_status: Option<CheckStatus>,
    /// New observed status.
    pub new_status: CheckStatus,
    /// Summary message recorded at transition time.
    pub summary: String,
    /// Transition timestamp (UTC).
    pub changed_at: DateTime<Utc>,
}

/// Per-device check compliance summary returned by `GET /api/v1/devices/{id}/checks`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DeviceChecksResponse {
    /// Device ID.
    pub device_id: crate::DeviceId,
    /// Computed device state.
    pub state: DeviceState,
    /// Weighted compliance score (0–100).
    pub score: u8,
    /// Latest check results.
    pub results: Vec<CheckResult>,
    /// Check IDs currently covered by active exceptions.
    #[serde(default)]
    pub excepted_checks: Vec<CheckId>,
}

/// Fleet-wide counts by [`DeviceState`].
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct FleetStateCounts {
    /// Devices in `compliant` state.
    pub compliant: usize,
    /// Devices in `at_risk` state.
    pub at_risk: usize,
    /// Devices in `non_compliant` state.
    pub non_compliant: usize,
    /// Devices in `stale` state.
    pub stale: usize,
}

/// Top failing check summary returned in [`FleetComplianceReport`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FailingCheckCount {
    /// Check identifier.
    pub check_id: CheckId,
    /// Human-readable title from catalog (or check ID if uncatalogued).
    pub title: String,
    /// Check severity.
    pub severity: Severity,
    /// Number of devices currently failing this check.
    pub failing_devices: usize,
}

/// Fleet-level compliance roll-up returned by `GET /api/v1/fleet/compliance`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FleetComplianceReport {
    /// Average fleet score (0–100).
    pub fleet_score: u8,
    /// Whether every device has a current snapshot and the fleet is nonempty.
    #[serde(default)]
    pub fleet_score_current: bool,
    /// Total registered devices.
    pub total_devices: usize,
    /// Device counts grouped by [`DeviceState`].
    pub counts_by_state: FleetStateCounts,
    /// Top 5 failing checks across the fleet.
    pub top_failing_checks: Vec<FailingCheckCount>,
}

/// Stored check pack record including built-in read-only flag.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StoredCheckPack {
    /// Pack definition.
    #[serde(flatten)]
    pub pack: CheckPack,
    /// Built-in packs (`essentials`, `recommended`, `strict`) cannot be mutated or deleted.
    #[serde(default)]
    pub builtin: bool,
}

/// Per-check override inside a [`DeviceAssignment`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CheckOverride {
    /// Target check ID.
    pub check_id: CheckId,
    /// Optional mode override (`off` / `report` / `enforce`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mode: Option<CheckMode>,
    /// Optional severity override.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub severity: Option<Severity>,
    /// Parameter overrides merged over the pack defaults.
    #[serde(default)]
    pub params: BTreeMap<String, ParamValue>,
}

/// Request to assign a check pack and per-check overrides to a device (`PUT /api/v1/devices/{id}/assignment`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DeviceAssignmentRequest {
    /// Target pack ID.
    pub pack_id: String,
    /// Per-check overrides applied on top of the pack entries.
    #[serde(default)]
    pub overrides: Vec<CheckOverride>,
    /// Optional UTC maintenance window (e.g. `"02:00-04:00"`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub maintenance_window_utc: Option<String>,
}

/// Stored check pack assignment for a device.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DeviceAssignment {
    /// Target device ID.
    pub device_id: crate::DeviceId,
    /// Assigned pack ID.
    pub pack_id: String,
    /// Pack version at assignment time.
    pub pack_version: String,
    /// Per-check overrides.
    #[serde(default)]
    pub overrides: Vec<CheckOverride>,
    /// Optional maintenance window in UTC.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub maintenance_window_utc: Option<String>,
    /// Resolved checks written into [`crate::DeviceSpec::checks`].
    #[serde(default)]
    pub resolved_checks: Vec<ResolvedCheck>,
    /// Checks that this device does not receive, with the reasons (`#60`).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub excluded_checks: Vec<crate::assignment_compat::Exclusion>,
    /// Last update timestamp.
    pub updated_at: DateTime<Utc>,
}

/// Request body for `POST /api/v1/devices/{id}/checks/{check}/confirm-enforcement`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ConfirmEnforcementRequest {
    /// Whether to also enable opt-in for `automatic_opt_in` checks.
    #[serde(default)]
    pub opt_in_fix: bool,
}

/// Response for `POST /api/v1/devices/{id}/checks/{check}/confirm-enforcement`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ConfirmEnforcementResponse {
    /// Target device ID.
    pub device_id: crate::DeviceId,
    /// Target check ID.
    pub check_id: CheckId,
    /// Whether enforcement is confirmed for the next sync bundle.
    pub confirmed: bool,
    /// Whether opt-in automatic fixing is enabled.
    pub opt_in_fix: bool,
}

/// Request to create or update a custom check pack (`POST /api/v1/packs`, `PUT /api/v1/packs/{id}`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UpsertCheckPackRequest {
    /// Machine-readable pack ID (required when creating; optional when updating).
    #[serde(default)]
    pub id: String,
    /// Display name.
    pub name: String,
    /// Description.
    pub description: String,
    /// Pack version string.
    pub version: String,
    /// Optional base built-in pack ID to clone entries from when `entries` is empty.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub copy_from: Option<String>,
    /// Pack entries.
    #[serde(default)]
    pub entries: Vec<PackEntry>,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn check_policy_fingerprint_tracks_order_and_settings_but_not_exceptions() {
        let make = |name: &str| ResolvedCheck {
            check_id: CheckId::parse(name).unwrap(),
            mode: CheckMode::Report,
            params: BTreeMap::new(),
            auto_confirm: false,
            confirmed: false,
            opt_in_fix: false,
            settings_key: None,
            excepted_until: None,
        };
        let first = make("fixture.first");
        let mut second = make("fixture.second");
        let original = check_policy_fingerprint(&[first.clone(), second.clone()]).unwrap();
        second.excepted_until = Some(Utc::now());
        assert_eq!(
            original,
            check_policy_fingerprint(&[first.clone(), second.clone()]).unwrap()
        );
        assert_ne!(
            original,
            check_policy_fingerprint(&[second.clone(), first.clone()]).unwrap()
        );
        second.params.insert("limit".into(), ParamValue::Int(4));
        assert_ne!(
            original,
            check_policy_fingerprint(&[first, second]).unwrap()
        );
    }

    #[test]
    fn check_id_validates_namespaced_lowercase_format() {
        assert!(CheckId::parse("disk.luks_enabled").is_ok());
        assert!(CheckId::parse("kernel.sysctl-kptr").is_ok());
        assert!(CheckId::parse("ssh.permit_root_login.v2").is_ok());

        assert!(CheckId::parse("").is_err());
        assert!(CheckId::parse("noperiod").is_err());
        assert!(CheckId::parse(".leading").is_err());
        assert!(CheckId::parse("trailing.").is_err());
        assert!(CheckId::parse("Upper.Case").is_err());
        assert!(CheckId::parse("bad space.rule").is_err());
        assert!(CheckId::parse("1digit.first").is_err());
    }

    #[test]
    fn param_spec_validates_types_ranges_and_allowed_values() {
        let int_spec = ParamSpec {
            name: "min_days".to_owned(),
            description: "Minimum days".to_owned(),
            kind: ParamType::Int,
            default: ParamValue::Int(7),
            min: Some(1),
            max: Some(30),
            allowed_values: vec![],
        };
        assert!(int_spec.validate(&ParamValue::Int(14)).is_ok());
        assert!(matches!(
            int_spec.validate(&ParamValue::Int(0)),
            Err(CheckValidationError::OutOfRange { .. })
        ));
        assert!(matches!(
            int_spec.validate(&ParamValue::Bool(true)),
            Err(CheckValidationError::TypeMismatch { .. })
        ));

        let str_spec = ParamSpec {
            name: "policy".to_owned(),
            description: "Crypto policy".to_owned(),
            kind: ParamType::String,
            default: ParamValue::String("DEFAULT".to_owned()),
            min: None,
            max: None,
            allowed_values: vec!["DEFAULT".to_owned(), "FUTURE".to_owned()],
        };
        assert!(
            str_spec
                .validate(&ParamValue::String("FUTURE".to_owned()))
                .is_ok()
        );
        assert!(matches!(
            str_spec.validate(&ParamValue::String("LEGACY".to_owned())),
            Err(CheckValidationError::DisallowedValue { .. })
        ));
    }

    #[test]
    fn check_types_round_trip_through_serde_json() {
        let def = CheckDefinition {
            id: CheckId::parse("disk.luks_enabled").expect("valid id"),
            title: "Root disk encrypted".to_owned(),
            description: "Requires LUKS2 encryption".to_owned(),
            area: "disk".to_owned(),
            severity: Severity::Critical,
            default_mode: CheckMode::Report,
            remediation_kind: RemediationKind::Manual,
            remediation_hint: "Re-enroll with LUKS2".to_owned(),
            requires_confirmation: false,
            reboot_required: false,
            params: vec![],
            references: vec![Reference {
                framework: "CIS".to_owned(),
                id: "1.4.1".to_owned(),
                title: None,
                url: None,
            }],
        };
        let encoded = serde_json::to_string(&def).expect("serialize");
        let decoded: CheckDefinition = serde_json::from_str(&encoded).expect("deserialize");
        assert_eq!(def, decoded);
    }

    #[test]
    fn compute_device_state_prioritizes_error_then_enforce_then_report() {
        let now = Utc::now();
        let make = |status: CheckStatus, mode: CheckMode| CheckResult {
            check_id: CheckId::parse("test.check").expect("id"),
            status,
            mode,
            enforcement: EnforcementOutcome::NotAttempted,
            summary: "s".to_owned(),
            details: None,
            remediation_hint: None,
            evaluated_at: now,
            duration_ms: 1,
        };

        assert_eq!(compute_device_state(&[]), DeviceState::Compliant);
        assert_eq!(
            compute_device_state(&[make(CheckStatus::Pass, CheckMode::Report)]),
            DeviceState::Compliant
        );
        assert_eq!(
            compute_device_state(&[make(CheckStatus::Fail, CheckMode::Report)]),
            DeviceState::AtRisk
        );
        assert_eq!(
            compute_device_state(&[
                make(CheckStatus::Fail, CheckMode::Report),
                make(CheckStatus::Fail, CheckMode::Enforce),
            ]),
            DeviceState::NonCompliant
        );
    }

    #[test]
    fn compute_device_compliance_implements_rfc0002_state_and_scoring() {
        let now = Utc::now();
        let id_crit = CheckId::parse("disk.luks").expect("id");
        let id_med = CheckId::parse("updates.reboot").expect("id");
        let id_err = CheckId::parse("ssh.hardened").expect("id");

        let severities = BTreeMap::from([
            (id_crit.clone(), Severity::Critical), // weight 10
            (id_med.clone(), Severity::Medium),    // weight 2
            (id_err.clone(), Severity::High),      // weight 5
        ]);
        let mut excepted = std::collections::BTreeSet::new();

        let mk = |id: &CheckId, status: CheckStatus, evaluated_at: DateTime<Utc>| CheckResult {
            check_id: id.clone(),
            status,
            mode: CheckMode::Report,
            enforcement: EnforcementOutcome::NotAttempted,
            summary: "s".to_owned(),
            details: None,
            remediation_hint: None,
            evaluated_at,
            duration_ms: 1,
        };

        // Critical fail -> NonCompliant; score = 2/12 = 16%
        let results = vec![
            mk(&id_crit, CheckStatus::Fail, now),
            mk(&id_med, CheckStatus::Pass, now),
        ];
        assert_eq!(
            compute_device_compliance(&results, &severities, &excepted, now, now, 7),
            (DeviceState::NonCompliant, 16)
        );

        // Excepted critical fail counts as passing -> Compliant, 100%
        excepted.insert(id_crit.clone());
        assert_eq!(
            compute_device_compliance(&results, &severities, &excepted, now, now, 7),
            (DeviceState::Compliant, 100)
        );

        // Medium fail -> AtRisk
        excepted.clear();
        let med_fail = vec![
            mk(&id_crit, CheckStatus::Pass, now),
            mk(&id_med, CheckStatus::Fail, now),
        ];
        assert_eq!(
            compute_device_compliance(&med_fail, &severities, &excepted, now, now, 7),
            (DeviceState::AtRisk, 83)
        );

        // Error older than 24h -> AtRisk; <24h -> Compliant
        let fresh_err = vec![mk(&id_err, CheckStatus::Error, now)];
        assert_eq!(
            compute_device_compliance(&fresh_err, &severities, &excepted, now, now, 7).0,
            DeviceState::Compliant
        );
        let old_err = vec![mk(
            &id_err,
            CheckStatus::Error,
            now - chrono::Duration::hours(25),
        )];
        assert_eq!(
            compute_device_compliance(&old_err, &severities, &excepted, now, now, 7).0,
            DeviceState::AtRisk
        );

        // Last seen > 7 days ago -> Stale
        assert_eq!(
            compute_device_compliance(
                &[mk(&id_crit, CheckStatus::Pass, now)],
                &severities,
                &excepted,
                now - chrono::Duration::days(8),
                now,
                7
            )
            .0,
            DeviceState::Stale
        );
    }
}
