//! Agent build identity and capability declarations carried in device status (`#58`).
//!
//! The whole [`AgentDetails`] object is optional on the wire. Peers that predate it omit
//! it, and peers that predate a field ignore it. This module is shared with the server, so
//! it must stay permissively licensed and free of server dependencies.

use crate::{Platform, RemoteCommandKind};
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;
use thiserror::Error;

/// Sync protocol revision spoken by agents that send [`AgentDetails`].
pub const AGENT_PROTOCOL_VERSION: u32 = 1;

/// Maximum length of an edition or architecture label, in bytes.
pub const MAX_AGENT_LABEL_LEN: usize = 64;

/// Maximum number of capability tokens in each capability class.
pub const MAX_CAPABILITY_TOKENS: usize = 64;

/// Maximum length of one capability token, in bytes.
pub const MAX_CAPABILITY_TOKEN_LEN: usize = 64;

/// Report capability: evaluate registered checks and send the results.
pub const CAPABILITY_CHECKS_EVALUATE: &str = "checks.evaluate";
/// Report capability: send quarantined files to deep scan (`RequestSample` command).
pub const CAPABILITY_DEEP_SCAN_SUBMIT: &str = "deep-scan.submit";
/// Enforcement capability: lock the user session (`Lock` command).
pub const CAPABILITY_SESSION_LOCK: &str = "session.lock";
/// Enforcement capability: restart the device (`Reboot` command).
pub const CAPABILITY_REBOOT: &str = "system.reboot";
/// Enforcement capability: restrict local console access (`VtLockdown` command).
pub const CAPABILITY_CONSOLE_LOCKDOWN: &str = "console.lockdown";
/// Enforcement capability: destroy disk encryption keys (`CryptographicWipe` command).
pub const CAPABILITY_DISK_WIPE: &str = "disk.wipe";
/// Enforcement capability: isolate or release host network traffic (`IsolateHost`, `ReleaseIsolation`).
pub const CAPABILITY_HOST_ISOLATION: &str = "network.isolate";

/// Enforcement capabilities that agents without [`AgentDetails`] on non-Windows platforms keep.
const LEGACY_ENFORCEMENT: [&str; 5] = [
    CAPABILITY_SESSION_LOCK,
    CAPABILITY_REBOOT,
    CAPABILITY_CONSOLE_LOCKDOWN,
    CAPABILITY_DISK_WIPE,
    CAPABILITY_HOST_ISOLATION,
];

/// Enforcement capabilities that a Windows agent may declare and receive (`#86`).
///
/// Linux-only console VT lockdown (`console.lockdown`) is intentionally excluded.
pub const WINDOWS_ENFORCEMENT: [&str; 4] = [
    CAPABILITY_SESSION_LOCK,
    CAPABILITY_REBOOT,
    CAPABILITY_DISK_WIPE,
    CAPABILITY_HOST_ISOLATION,
];

/// Operating system build identity and capability declarations reported by an agent.
///
/// The server stores the latest object from each authenticated sync. A peer that omits the
/// object is treated as a legacy peer (see [`EffectiveCapabilities::for_device`]).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AgentDetails {
    /// Sync protocol revision that the agent speaks. Required; must be at least 1.
    pub protocol_version: u32,
    /// When the agent observed these facts. Required.
    pub observed_at: DateTime<Utc>,
    /// Operating system edition label, for example `Professional`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub edition: Option<String>,
    /// Operating system build number. Must be non-zero when present.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub build: Option<u32>,
    /// Operating system revision within the build.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub revision: Option<u32>,
    /// Processor architecture label, for example `x64`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub architecture: Option<String>,
    /// Capability tokens for evaluating and reporting checks.
    #[serde(default, skip_serializing_if = "BTreeSet::is_empty")]
    pub report_capabilities: BTreeSet<String>,
    /// Capability tokens for changing the device under a remote command.
    #[serde(default, skip_serializing_if = "BTreeSet::is_empty")]
    pub enforcement_capabilities: BTreeSet<String>,
}

/// Reasons that [`AgentDetails::validate`] rejects a report.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum AgentDetailsError {
    /// The protocol version is zero.
    #[error("protocol version must be at least 1")]
    ProtocolVersion,
    /// The build number is zero.
    #[error("build number must be non-zero")]
    Build,
    /// A label is empty, too long, or contains characters that are not allowed.
    #[error("{0} must be 1 to 64 ASCII letters, digits, spaces or . _ ( ) -")]
    Label(&'static str),
    /// A capability token is empty, too long, or contains characters that are not allowed.
    #[error("capability token {0:?} is not valid")]
    CapabilityToken(String),
    /// A capability class has more tokens than the server accepts.
    #[error("too many capability tokens; the limit is 64")]
    TooManyCapabilities,
}

impl AgentDetails {
    /// Returns the declaration of a Linux agent that can send files to deep scan.
    ///
    /// The declaration includes each capability that a Linux agent without details has.
    #[must_use]
    pub fn linux_with_deep_scan(observed_at: DateTime<Utc>) -> Self {
        let tokens = |list: &[&str]| list.iter().map(|token| (*token).to_owned()).collect();
        Self {
            protocol_version: AGENT_PROTOCOL_VERSION,
            observed_at,
            edition: None,
            build: None,
            revision: None,
            architecture: None,
            report_capabilities: tokens(&[CAPABILITY_CHECKS_EVALUATE, CAPABILITY_DEEP_SCAN_SUBMIT]),
            enforcement_capabilities: tokens(&LEGACY_ENFORCEMENT),
        }
    }

    /// Checks bounds and character sets so that malformed input is rejected before storage.
    ///
    /// # Errors
    ///
    /// Returns [`AgentDetailsError`] for the first field that is out of bounds.
    pub fn validate(&self) -> Result<(), AgentDetailsError> {
        if self.protocol_version == 0 {
            return Err(AgentDetailsError::ProtocolVersion);
        }
        if self.build == Some(0) {
            return Err(AgentDetailsError::Build);
        }
        if let Some(edition) = &self.edition {
            validate_label("edition", edition)?;
        }
        if let Some(architecture) = &self.architecture {
            validate_label("architecture", architecture)?;
        }
        validate_tokens(&self.report_capabilities)?;
        validate_tokens(&self.enforcement_capabilities)
    }
}

fn validate_label(field: &'static str, value: &str) -> Result<(), AgentDetailsError> {
    let allowed = |c: char| c.is_ascii_alphanumeric() || " ._()-".contains(c);
    let well_formed = !value.is_empty()
        && value.len() <= MAX_AGENT_LABEL_LEN
        && value.trim() == value
        && value.chars().all(allowed);
    if well_formed {
        Ok(())
    } else {
        Err(AgentDetailsError::Label(field))
    }
}

fn validate_tokens(tokens: &BTreeSet<String>) -> Result<(), AgentDetailsError> {
    if tokens.len() > MAX_CAPABILITY_TOKENS {
        return Err(AgentDetailsError::TooManyCapabilities);
    }
    for token in tokens {
        let allowed =
            |c: char| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '.' || c == '-';
        let well_formed = !token.is_empty()
            && token.len() <= MAX_CAPABILITY_TOKEN_LEN
            && token.chars().all(allowed);
        if !well_formed {
            return Err(AgentDetailsError::CapabilityToken(token.clone()));
        }
    }
    Ok(())
}

/// A capability that a remote command needs before the server accepts it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RequiredCapability {
    /// The device must declare this report capability.
    Report(&'static str),
    /// The device must declare this enforcement capability.
    Enforcement(&'static str),
}

impl RemoteCommandKind {
    /// Returns the capability that a device must declare before it can run this command.
    #[must_use]
    pub const fn required_capability(self) -> RequiredCapability {
        match self {
            Self::Lock => RequiredCapability::Enforcement(CAPABILITY_SESSION_LOCK),
            Self::Reboot => RequiredCapability::Enforcement(CAPABILITY_REBOOT),
            Self::VtLockdown => RequiredCapability::Enforcement(CAPABILITY_CONSOLE_LOCKDOWN),
            Self::CryptographicWipe => RequiredCapability::Enforcement(CAPABILITY_DISK_WIPE),
            Self::IsolateHost | Self::ReleaseIsolation => {
                RequiredCapability::Enforcement(CAPABILITY_HOST_ISOLATION)
            }
            Self::RerunChecks => RequiredCapability::Report(CAPABILITY_CHECKS_EVALUATE),
            Self::RequestSample => RequiredCapability::Report(CAPABILITY_DEEP_SCAN_SUBMIT),
        }
    }
}

/// Capabilities that apply to one device after the legacy fallback is applied.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EffectiveCapabilities {
    report: BTreeSet<String>,
    enforcement: BTreeSet<String>,
}

impl EffectiveCapabilities {
    /// Returns the capabilities of a device.
    ///
    /// Declared details are used as they are, with two limits:
    ///
    /// - A protocol revision that this build does not know grants nothing, even when the
    ///   details claim write tokens. The check fails closed.
    /// - A Windows device only receives enforcement capabilities listed in
    ///   [`WINDOWS_ENFORCEMENT`]. Linux-only actions such as `console.lockdown` are never
    ///   granted to Windows even when claimed.
    ///
    /// Without details, the device is a legacy peer. A legacy Windows peer is report-only.
    /// Other legacy platforms keep the enforcement that earlier releases allowed, so that
    /// existing Linux policy does not change.
    #[must_use]
    pub fn for_device(platform: Platform, details: Option<&AgentDetails>) -> Self {
        let Some(details) = details else {
            return Self {
                report: BTreeSet::from([CAPABILITY_CHECKS_EVALUATE.to_owned()]),
                enforcement: if platform == Platform::Windows {
                    BTreeSet::new()
                } else {
                    LEGACY_ENFORCEMENT.iter().map(|t| (*t).to_owned()).collect()
                },
            };
        };
        if details.protocol_version != AGENT_PROTOCOL_VERSION {
            return Self {
                report: BTreeSet::new(),
                enforcement: BTreeSet::new(),
            };
        }
        Self {
            report: details.report_capabilities.clone(),
            enforcement: if platform == Platform::Windows {
                details
                    .enforcement_capabilities
                    .iter()
                    .filter(|token| WINDOWS_ENFORCEMENT.contains(&token.as_str()))
                    .cloned()
                    .collect()
            } else {
                details.enforcement_capabilities.clone()
            },
        }
    }

    /// Returns `true` when the device declares the required capability in the matching class.
    #[must_use]
    pub fn allows(&self, required: RequiredCapability) -> bool {
        match required {
            RequiredCapability::Report(token) => self.report.contains(token),
            RequiredCapability::Enforcement(token) => self.enforcement.contains(token),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{DeviceStatus, Platform, RemoteCommandKind};
    use chrono::{TimeZone as _, Utc};
    use serde_json::json;

    #[test]
    fn a_linux_agent_with_deep_scan_keeps_its_other_capabilities() {
        let details = AgentDetails::linux_with_deep_scan(observed());
        details.validate().unwrap();
        let declared = EffectiveCapabilities::for_device(Platform::Fedora, Some(&details));
        let legacy = EffectiveCapabilities::for_device(Platform::Fedora, None);
        for kind in [
            RemoteCommandKind::Lock,
            RemoteCommandKind::Reboot,
            RemoteCommandKind::VtLockdown,
            RemoteCommandKind::CryptographicWipe,
            RemoteCommandKind::IsolateHost,
            RemoteCommandKind::ReleaseIsolation,
            RemoteCommandKind::RerunChecks,
        ] {
            assert!(legacy.allows(kind.required_capability()));
            assert!(declared.allows(kind.required_capability()), "{kind:?}");
        }
        let sample = RemoteCommandKind::RequestSample.required_capability();
        assert!(declared.allows(sample));
        assert!(!legacy.allows(sample));
    }

    fn observed() -> chrono::DateTime<Utc> {
        Utc.with_ymd_and_hms(2026, 12, 16, 9, 0, 0).unwrap()
    }

    fn valid_details() -> AgentDetails {
        AgentDetails {
            protocol_version: AGENT_PROTOCOL_VERSION,
            observed_at: observed(),
            edition: Some("Professional".to_owned()),
            build: Some(26100),
            revision: Some(4946),
            architecture: Some("x64".to_owned()),
            report_capabilities: [CAPABILITY_CHECKS_EVALUATE.to_owned()].into(),
            enforcement_capabilities: [CAPABILITY_SESSION_LOCK.to_owned()].into(),
        }
    }

    fn status_json(agent: Option<serde_json::Value>) -> serde_json::Value {
        let mut value = json!({
            "os_version": "11 Pro",
            "compliant": true,
            "last_seen": "2026-12-16T09:00:00Z"
        });
        if let Some(agent) = agent {
            value["agent"] = agent;
        }
        value
    }

    #[test]
    fn legacy_device_status_without_agent_still_parses() {
        let status: DeviceStatus = serde_json::from_value(status_json(None)).unwrap();

        assert!(status.agent.is_none());
        assert_eq!(status.os_version, "11 Pro");
    }

    #[test]
    fn device_status_without_agent_omits_the_field_on_the_wire() {
        let status: DeviceStatus = serde_json::from_value(status_json(None)).unwrap();
        let wire = serde_json::to_value(&status).unwrap();

        assert!(wire.get("agent").is_none(), "{wire}");
    }

    #[test]
    fn agent_details_round_trip_through_device_status() {
        let mut status: DeviceStatus = serde_json::from_value(status_json(None)).unwrap();
        status.agent = Some(valid_details());

        let wire = serde_json::to_value(&status).unwrap();
        let decoded: DeviceStatus = serde_json::from_value(wire).unwrap();

        assert_eq!(decoded.agent, Some(valid_details()));
    }

    #[test]
    fn optional_agent_fields_may_be_absent() {
        let agent = json!({
            "protocol_version": 1,
            "observed_at": "2026-12-16T09:00:00Z"
        });
        let status: DeviceStatus = serde_json::from_value(status_json(Some(agent))).unwrap();
        let details = status.agent.expect("agent is present");

        assert_eq!(details.edition, None);
        assert_eq!(details.build, None);
        assert_eq!(details.revision, None);
        assert_eq!(details.architecture, None);
        assert!(details.report_capabilities.is_empty());
        assert!(details.enforcement_capabilities.is_empty());
    }

    #[test]
    fn agent_without_protocol_version_is_rejected_on_read() {
        let agent = json!({
            "observed_at": "2026-12-16T09:00:00Z",
            "report_capabilities": ["checks.evaluate"]
        });

        let result = serde_json::from_value::<DeviceStatus>(status_json(Some(agent)));

        assert!(result.is_err());
    }

    #[test]
    fn agent_without_observation_time_is_rejected_on_read() {
        let agent = json!({ "protocol_version": 1 });

        let result = serde_json::from_value::<DeviceStatus>(status_json(Some(agent)));

        assert!(result.is_err());
    }

    #[test]
    fn older_peer_that_ignores_unknown_fields_still_reads_known_fields() {
        #[derive(serde::Deserialize)]
        struct LegacyStatus {
            os_version: String,
            compliant: bool,
        }

        let mut status: DeviceStatus = serde_json::from_value(status_json(None)).unwrap();
        status.agent = Some(valid_details());
        let wire = serde_json::to_value(&status).unwrap();

        let legacy: LegacyStatus = serde_json::from_value(wire).unwrap();

        assert_eq!(legacy.os_version, "11 Pro");
        assert!(legacy.compliant);
    }

    #[test]
    fn complete_windows_details_validate() {
        assert_eq!(valid_details().validate(), Ok(()));
    }

    #[test]
    fn details_without_optional_labels_validate() {
        let details = AgentDetails {
            edition: None,
            build: None,
            revision: None,
            architecture: None,
            ..valid_details()
        };

        assert_eq!(details.validate(), Ok(()));
    }

    #[test]
    fn zero_protocol_version_is_rejected() {
        let details = AgentDetails {
            protocol_version: 0,
            ..valid_details()
        };

        assert_eq!(details.validate(), Err(AgentDetailsError::ProtocolVersion));
    }

    #[test]
    fn zero_build_number_is_rejected() {
        let details = AgentDetails {
            build: Some(0),
            ..valid_details()
        };

        assert_eq!(details.validate(), Err(AgentDetailsError::Build));
    }

    #[test]
    fn label_with_control_characters_is_rejected() {
        let details = AgentDetails {
            edition: Some("Pro\nInjected".to_owned()),
            ..valid_details()
        };

        assert_eq!(details.validate(), Err(AgentDetailsError::Label("edition")));
    }

    #[test]
    fn empty_or_overlong_architecture_is_rejected() {
        let empty = AgentDetails {
            architecture: Some(String::new()),
            ..valid_details()
        };
        let overlong = AgentDetails {
            architecture: Some("a".repeat(MAX_AGENT_LABEL_LEN + 1)),
            ..valid_details()
        };

        assert_eq!(
            empty.validate(),
            Err(AgentDetailsError::Label("architecture"))
        );
        assert_eq!(
            overlong.validate(),
            Err(AgentDetailsError::Label("architecture"))
        );
    }

    #[test]
    fn malformed_capability_tokens_are_rejected() {
        for bad in ["Checks.Evaluate", "checks evaluate", "", "checks/evaluate"] {
            let details = AgentDetails {
                report_capabilities: [bad.to_owned()].into(),
                ..valid_details()
            };

            assert_eq!(
                details.validate(),
                Err(AgentDetailsError::CapabilityToken(bad.to_owned())),
                "token {bad:?} must be rejected"
            );
        }
    }

    #[test]
    fn too_many_capability_tokens_are_rejected() {
        let tokens = (0..=MAX_CAPABILITY_TOKENS)
            .map(|i| format!("extra.token{i}"))
            .collect();
        let details = AgentDetails {
            enforcement_capabilities: tokens,
            ..valid_details()
        };

        assert_eq!(
            details.validate(),
            Err(AgentDetailsError::TooManyCapabilities)
        );
    }

    #[test]
    fn legacy_windows_peer_without_details_is_report_only() {
        let effective = EffectiveCapabilities::for_device(Platform::Windows, None);

        assert!(effective.allows(RequiredCapability::Report(CAPABILITY_CHECKS_EVALUATE)));
        assert!(!effective.allows(RequiredCapability::Enforcement(CAPABILITY_SESSION_LOCK)));
        assert!(!effective.allows(RequiredCapability::Enforcement(CAPABILITY_HOST_ISOLATION)));
    }

    #[test]
    fn legacy_linux_peer_without_details_keeps_earlier_enforcement() {
        let effective = EffectiveCapabilities::for_device(Platform::Fedora, None);

        assert!(effective.allows(RequiredCapability::Enforcement(CAPABILITY_SESSION_LOCK)));
        assert!(effective.allows(RequiredCapability::Enforcement(CAPABILITY_DISK_WIPE)));
        assert!(effective.allows(RequiredCapability::Report(CAPABILITY_CHECKS_EVALUATE)));
    }

    #[test]
    fn declared_details_grant_only_declared_capabilities() {
        let effective = EffectiveCapabilities::for_device(Platform::Fedora, Some(&valid_details()));

        assert!(effective.allows(RequiredCapability::Enforcement(CAPABILITY_SESSION_LOCK)));
        assert!(!effective.allows(RequiredCapability::Enforcement(CAPABILITY_REBOOT)));
        assert!(effective.allows(RequiredCapability::Report(CAPABILITY_CHECKS_EVALUATE)));
    }

    #[test]
    fn windows_receives_declared_windows_enforcement_but_never_linux_only_vt_lockdown() {
        let details = AgentDetails {
            enforcement_capabilities: [
                CAPABILITY_SESSION_LOCK,
                CAPABILITY_REBOOT,
                CAPABILITY_CONSOLE_LOCKDOWN,
                CAPABILITY_DISK_WIPE,
                CAPABILITY_HOST_ISOLATION,
            ]
            .map(str::to_owned)
            .into(),
            ..valid_details()
        };
        let effective = EffectiveCapabilities::for_device(Platform::Windows, Some(&details));

        for command in [
            RemoteCommandKind::Lock,
            RemoteCommandKind::Reboot,
            RemoteCommandKind::CryptographicWipe,
            RemoteCommandKind::IsolateHost,
            RemoteCommandKind::ReleaseIsolation,
        ] {
            assert!(
                effective.allows(command.required_capability()),
                "{command:?} must be allowed when declared by a Windows device"
            );
        }
        assert!(
            !effective.allows(RemoteCommandKind::VtLockdown.required_capability()),
            "VtLockdown is Linux-only and must be denied to a Windows device even when claimed"
        );
        assert!(effective.allows(RequiredCapability::Report(CAPABILITY_CHECKS_EVALUATE)));
    }

    #[test]
    fn unknown_protocol_revision_fails_closed_even_with_write_tokens() {
        let details = AgentDetails {
            protocol_version: AGENT_PROTOCOL_VERSION + 1,
            ..valid_details()
        };

        for platform in [Platform::Fedora, Platform::Windows] {
            let effective = EffectiveCapabilities::for_device(platform, Some(&details));

            assert!(!effective.allows(RequiredCapability::Report(CAPABILITY_CHECKS_EVALUATE)));
            assert!(!effective.allows(RequiredCapability::Enforcement(CAPABILITY_SESSION_LOCK)));
        }
    }

    #[test]
    fn report_capability_does_not_grant_enforcement_of_the_same_name() {
        let details = AgentDetails {
            report_capabilities: [CAPABILITY_SESSION_LOCK.to_owned()].into(),
            enforcement_capabilities: BTreeSet::new(),
            ..valid_details()
        };
        let effective = EffectiveCapabilities::for_device(Platform::Windows, Some(&details));

        assert!(!effective.allows(RequiredCapability::Enforcement(CAPABILITY_SESSION_LOCK)));
    }

    #[test]
    fn each_remote_command_requires_a_named_capability() {
        assert_eq!(
            RemoteCommandKind::Lock.required_capability(),
            RequiredCapability::Enforcement(CAPABILITY_SESSION_LOCK)
        );
        assert_eq!(
            RemoteCommandKind::Reboot.required_capability(),
            RequiredCapability::Enforcement(CAPABILITY_REBOOT)
        );
        assert_eq!(
            RemoteCommandKind::VtLockdown.required_capability(),
            RequiredCapability::Enforcement(CAPABILITY_CONSOLE_LOCKDOWN)
        );
        assert_eq!(
            RemoteCommandKind::CryptographicWipe.required_capability(),
            RequiredCapability::Enforcement(CAPABILITY_DISK_WIPE)
        );
        assert_eq!(
            RemoteCommandKind::IsolateHost.required_capability(),
            RequiredCapability::Enforcement(CAPABILITY_HOST_ISOLATION)
        );
        assert_eq!(
            RemoteCommandKind::ReleaseIsolation.required_capability(),
            RequiredCapability::Enforcement(CAPABILITY_HOST_ISOLATION)
        );
        assert_eq!(
            RemoteCommandKind::RerunChecks.required_capability(),
            RequiredCapability::Report(CAPABILITY_CHECKS_EVALUATE)
        );
    }

    #[test]
    fn windows_device_with_declared_details_refuses_undeclared_lock() {
        let mut details = valid_details();
        details.enforcement_capabilities = BTreeSet::new();
        let effective = EffectiveCapabilities::for_device(Platform::Windows, Some(&details));

        assert!(!effective.allows(RemoteCommandKind::Lock.required_capability()));
        assert!(effective.allows(RemoteCommandKind::RerunChecks.required_capability()));
    }
}
