//! Declarative RPM package directives, security patch policies, and maintenance window helpers.

use chrono::{DateTime, Timelike as _, Utc};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

use crate::AdvisorySeverity;

/// Declarative package action parsed from `DeviceSpec::packages` entries.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum PackageDirective {
    /// Ensure the named package is installed (e.g., `vim-enhanced` or `+vim-enhanced`).
    Install(String),
    /// Ensure the named package is absent (e.g., `-telnet` or `!telnet`).
    Remove(String),
    /// Ensure the named package is installed at a specific version/NEVRA (e.g., `curl=8.11.0-1.fc45`).
    Pin {
        /// Package name.
        name: String,
        /// Target version-release string.
        version: String,
    },
}

impl PackageDirective {
    /// Parses a declarative package entry into a [`PackageDirective`], rejecting unsafe characters.
    #[must_use]
    pub fn parse(raw: &str) -> Option<Self> {
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            return None;
        }
        if let Some(rest) = trimmed
            .strip_prefix('-')
            .or_else(|| trimmed.strip_prefix('!'))
        {
            let name = rest.trim();
            return is_valid_rpm_token(name).then(|| Self::Remove(name.to_owned()));
        }
        let candidate = trimmed.strip_prefix('+').unwrap_or(trimmed).trim();
        if let Some((name, version)) = candidate.split_once('=') {
            let name = name.trim();
            let version = version.trim();
            if is_valid_rpm_token(name) && is_valid_rpm_token(version) {
                return Some(Self::Pin {
                    name: name.to_owned(),
                    version: version.to_owned(),
                });
            }
            return None;
        }
        is_valid_rpm_token(candidate).then(|| Self::Install(candidate.to_owned()))
    }
}

/// Policy controlling automated `dnf5` security patching and offline updates.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SecurityPatchPolicy {
    /// Whether automated security patching is enabled.
    pub enabled: bool,
    /// Minimum advisory severity eligible for automatic remediation.
    pub min_severity: AdvisorySeverity,
    /// Optional UTC maintenance window formatted as `"HH:MM-HH:MM"`.
    pub maintenance_window_utc: Option<String>,
    /// Whether to stage updates via `dnf5 offline-upgrade` for next reboot.
    pub offline_update: bool,
}

impl Default for SecurityPatchPolicy {
    fn default() -> Self {
        Self {
            enabled: false,
            min_severity: AdvisorySeverity::Important,
            maintenance_window_utc: None,
            offline_update: false,
        }
    }
}

impl SecurityPatchPolicy {
    /// Extracts a [`SecurityPatchPolicy`] from `DeviceSpec::policies`.
    #[must_use]
    pub fn from_policies(policies: &BTreeMap<String, String>) -> Self {
        let enabled = policies
            .get("patches.auto_apply")
            .is_some_and(|v| v.eq_ignore_ascii_case("true") || v == "1");
        let min_severity = policies
            .get("patches.min_severity")
            .map_or(AdvisorySeverity::Important, |v| {
                AdvisorySeverity::from_label(v)
            });
        let maintenance_window_utc = policies
            .get("patches.maintenance_window_utc")
            .map(|v| v.trim().to_owned())
            .filter(|v| !v.is_empty());
        let offline_update = policies
            .get("patches.offline_update")
            .is_some_and(|v| v.eq_ignore_ascii_case("true") || v == "1");

        Self {
            enabled,
            min_severity,
            maintenance_window_utc,
            offline_update,
        }
    }
}

/// Outcome of a declarative package and security patch remediation pass.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct PackageRemediationReport {
    /// Packages newly installed during this pass.
    pub installed: Vec<String>,
    /// Packages removed during this pass.
    pub removed: Vec<String>,
    /// Packages pinned/installed at a specific version during this pass.
    pub pinned: Vec<String>,
    /// Whether online security upgrades were executed.
    pub security_upgraded: bool,
    /// Whether an offline update was staged for the next reboot.
    pub offline_staged: bool,
    /// Whether a reboot is required after kernel/critical library updates.
    pub reboot_required: bool,
    /// Non-fatal errors encountered during remediation.
    pub errors: Vec<String>,
}

/// Returns `true` if `now` falls within a `"HH:MM-HH:MM"` UTC maintenance window.
///
/// Supports both same-day windows (e.g., `"02:00-04:30"`) and overnight wrap-around
/// windows (e.g., `"22:00-03:00"`). Malformed windows return `false` (fail-closed).
#[must_use]
pub fn is_within_maintenance_window(window: &str, now: DateTime<Utc>) -> bool {
    let Some((start_raw, end_raw)) = window.trim().split_once('-') else {
        return false;
    };
    let (Some(start_mins), Some(end_mins)) = (parse_hh_mm(start_raw), parse_hh_mm(end_raw)) else {
        return false;
    };
    let current_mins = now.hour() * 60 + now.minute();
    if start_mins == end_mins {
        return true;
    }
    if start_mins < end_mins {
        current_mins >= start_mins && current_mins < end_mins
    } else {
        current_mins >= start_mins || current_mins < end_mins
    }
}

fn parse_hh_mm(raw: &str) -> Option<u32> {
    let (h_str, m_str) = raw.trim().split_once(':')?;
    let hours: u32 = h_str.parse().ok()?;
    let mins: u32 = m_str.parse().ok()?;
    if hours < 24 && mins < 60 {
        Some(hours * 60 + mins)
    } else {
        None
    }
}

fn is_valid_rpm_token(token: &str) -> bool {
    !token.is_empty()
        && !token.starts_with('-')
        && token
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-' | b'+' | b':'))
}

#[cfg(test)]
mod tests {
    use super::*;
    use chrono::TimeZone as _;

    #[test]
    fn parses_package_directives_and_rejects_unsafe_tokens() {
        assert_eq!(
            PackageDirective::parse("vim-enhanced"),
            Some(PackageDirective::Install("vim-enhanced".to_owned()))
        );
        assert_eq!(
            PackageDirective::parse("+htop"),
            Some(PackageDirective::Install("htop".to_owned()))
        );
        assert_eq!(
            PackageDirective::parse("-telnet"),
            Some(PackageDirective::Remove("telnet".to_owned()))
        );
        assert_eq!(
            PackageDirective::parse("!rsh"),
            Some(PackageDirective::Remove("rsh".to_owned()))
        );
        assert_eq!(
            PackageDirective::parse("curl=8.11.0-1.fc45"),
            Some(PackageDirective::Pin {
                name: "curl".to_owned(),
                version: "8.11.0-1.fc45".to_owned(),
            })
        );
        assert_eq!(PackageDirective::parse("pkg; rm -rf /"), None);
        assert_eq!(PackageDirective::parse("--enablerepo=evil"), None);
        assert_eq!(PackageDirective::parse("   "), None);
    }

    #[test]
    fn parses_security_patch_policy_and_maintenance_windows() {
        let policies = BTreeMap::from([
            ("patches.auto_apply".to_owned(), "true".to_owned()),
            ("patches.min_severity".to_owned(), "critical".to_owned()),
            (
                "patches.maintenance_window_utc".to_owned(),
                "22:00-03:00".to_owned(),
            ),
            ("patches.offline_update".to_owned(), "true".to_owned()),
        ]);
        let parsed = SecurityPatchPolicy::from_policies(&policies);
        assert!(parsed.enabled);
        assert_eq!(parsed.min_severity, AdvisorySeverity::Critical);
        assert!(parsed.offline_update);

        let inside_late = Utc.with_ymd_and_hms(2026, 12, 8, 23, 30, 0).unwrap();
        let inside_early = Utc.with_ymd_and_hms(2026, 12, 8, 2, 15, 0).unwrap();
        let outside = Utc.with_ymd_and_hms(2026, 12, 8, 12, 0, 0).unwrap();
        assert!(is_within_maintenance_window("22:00-03:00", inside_late));
        assert!(is_within_maintenance_window("22:00-03:00", inside_early));
        assert!(!is_within_maintenance_window("22:00-03:00", outside));
        assert!(!is_within_maintenance_window("invalid", inside_late));
    }
}
