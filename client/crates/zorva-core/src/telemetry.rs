//! Shared, opt-in device telemetry policy and status types.

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};

/// Metrics recognized by the planned host telemetry collector.
pub const METRIC_NAMES: &[&str] = &[
    "system.cpu.utilization",
    "system.memory.usage",
    "system.memory.utilization",
    "system.paging.usage",
    "system.filesystem.usage",
    "system.filesystem.utilization",
    "system.cpu.load_average.1m",
    "system.cpu.load_average.5m",
    "system.cpu.load_average.15m",
    "system.network.io",
    "system.uptime",
];

/// Opt-in telemetry signals. A missing signal is disabled.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct TelemetryPolicy {
    /// Host metrics settings.
    pub metrics: Option<MetricsPolicy>,
    /// System log settings.
    pub logs: Option<LogsPolicy>,
}

/// Host metric sampling settings.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MetricsPolicy {
    /// Sampling interval, in seconds.
    pub interval_secs: u32,
}
impl Default for MetricsPolicy {
    fn default() -> Self {
        Self { interval_secs: 60 }
    }
}

/// System journal collection settings.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LogsPolicy {
    /// Lowest priority collected.
    pub min_priority: JournalPriority,
    /// Whether to include records from user sessions.
    pub include_user_sessions: bool,
    /// Units whose records are excluded.
    pub exclude_units: Vec<String>,
}
impl Default for LogsPolicy {
    fn default() -> Self {
        Self {
            min_priority: JournalPriority::Info,
            include_user_sessions: false,
            exclude_units: Vec::new(),
        }
    }
}

/// System journal priority, ordered from emergency to debug.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum JournalPriority {
    Emerg,
    Alert,
    Crit,
    Err,
    Warning,
    Notice,
    Info,
    Debug,
}
impl JournalPriority {
    /// Returns the system journal's numeric priority.
    #[must_use]
    pub const fn as_u8(self) -> u8 {
        match self {
            Self::Emerg => 0,
            Self::Alert => 1,
            Self::Crit => 2,
            Self::Err => 3,
            Self::Warning => 4,
            Self::Notice => 5,
            Self::Info => 6,
            Self::Debug => 7,
        }
    }
}

/// A telemetry policy violates a configured limit.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum TelemetryPolicyError {
    /// The metrics interval is outside 15 through 3600 seconds.
    #[error("metrics interval must be between 15 and 3600 seconds")]
    InvalidInterval,
    /// More than 64 system units were excluded.
    #[error("at most 64 units may be excluded")]
    TooManyExcludedUnits,
    /// An excluded unit is empty, too long, or contains an invalid character.
    #[error("invalid excluded unit name")]
    InvalidUnit,
}
impl TelemetryPolicy {
    /// Checks the sampling and excluded-unit limits.
    ///
    /// # Errors
    /// Returns a [`TelemetryPolicyError`] when a setting is out of range.
    pub fn validate(&self) -> Result<(), TelemetryPolicyError> {
        if self
            .metrics
            .as_ref()
            .is_some_and(|m| !(15..=3600).contains(&m.interval_secs))
        {
            return Err(TelemetryPolicyError::InvalidInterval);
        }
        if let Some(logs) = &self.logs {
            if logs.exclude_units.len() > 64 {
                return Err(TelemetryPolicyError::TooManyExcludedUnits);
            }
            if logs.exclude_units.iter().any(|unit| {
                unit.is_empty()
                    || unit.len() > 256
                    || !unit
                        .bytes()
                        .all(|b| b.is_ascii_alphanumeric() || b"@._:-".contains(&b))
            }) {
                return Err(TelemetryPolicyError::InvalidUnit);
            }
        }
        Ok(())
    }
}

/// Most recent telemetry collector and spool status.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TelemetryStatus {
    /// Whether metrics collection is running.
    pub metrics_on: bool,
    /// Whether log collection is running.
    pub logs_on: bool,
    /// Last successful upload time.
    pub last_upload_at: Option<DateTime<Utc>>,
    /// Current spool size in bytes.
    pub spool_bytes: u64,
    /// Number of dropped records.
    pub dropped_records: u64,
    /// Most recent collection or export error.
    pub last_error: Option<String>,
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn validates_boundaries_and_unit_names() {
        let mut policy = TelemetryPolicy {
            metrics: Some(MetricsPolicy::default()),
            logs: Some(LogsPolicy::default()),
        };
        assert_eq!(policy.validate(), Ok(()));
        for interval in [15, 3600] {
            policy.metrics.as_mut().unwrap().interval_secs = interval;
            assert_eq!(policy.validate(), Ok(()));
        }
        for interval in [14, 3601] {
            policy.metrics.as_mut().unwrap().interval_secs = interval;
            assert_eq!(
                policy.validate(),
                Err(TelemetryPolicyError::InvalidInterval)
            );
        }
        policy.metrics = None;
        for unit in ["", "a b", "a/b", "é"] {
            policy.logs.as_mut().unwrap().exclude_units = vec![unit.into()];
            assert_eq!(policy.validate(), Err(TelemetryPolicyError::InvalidUnit));
        }
        policy.logs.as_mut().unwrap().exclude_units = vec!["a".repeat(256); 64];
        assert_eq!(policy.validate(), Ok(()));
        policy
            .logs
            .as_mut()
            .unwrap()
            .exclude_units
            .push("ok.service".into());
        assert_eq!(
            policy.validate(),
            Err(TelemetryPolicyError::TooManyExcludedUnits)
        );
        policy.logs.as_mut().unwrap().exclude_units = vec!["a".repeat(257)];
        assert_eq!(policy.validate(), Err(TelemetryPolicyError::InvalidUnit));
    }
    #[test]
    fn compatibility_and_priority_wire_format() {
        let spec: crate::DeviceSpec = serde_json::from_str("{}").unwrap();
        assert!(spec.telemetry.is_none());
        assert!(
            serde_json::to_value(spec)
                .unwrap()
                .get("telemetry")
                .is_none()
        );
        assert_eq!(
            serde_json::to_string(&JournalPriority::Warning).unwrap(),
            "\"warning\""
        );
        assert_eq!(JournalPriority::Debug.as_u8(), 7);
        assert_eq!(METRIC_NAMES.len(), 11);
    }
}
