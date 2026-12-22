use crate::{CheckOverride, DeviceId, DeviceSpec};
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

/// Default group priority when not explicitly configured.
#[must_use]
pub const fn default_group_priority() -> i32 {
    100
}

/// Device group definition with inherited `DeviceSpec`, check pack assignment, and membership list.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DeviceGroup {
    /// Unique group identifier.
    pub group_id: String,
    /// Human-readable group name (e.g., `engineering-laptops`).
    pub name: String,
    /// Deterministic resolution priority (ascending; higher priority overrides lower priority on ties).
    #[serde(default = "default_group_priority")]
    pub priority: i32,
    /// Descriptive tags attached to the group.
    #[serde(default)]
    pub tags: Vec<String>,
    /// Inherited `DeviceSpec` applied to members of this group.
    pub spec: DeviceSpec,
    /// Optional check pack assigned to this group.
    #[serde(default)]
    pub pack_id: Option<String>,
    /// Optional pinned pack version for this group.
    #[serde(default)]
    pub pack_version: Option<u32>,
    /// Group-level check overrides merged with per-device overrides (device wins).
    #[serde(default)]
    pub check_overrides: Vec<CheckOverride>,
    /// Member device IDs.
    #[serde(default)]
    pub device_ids: Vec<DeviceId>,
    /// Creation timestamp.
    pub created_at: DateTime<Utc>,
}

/// Request to create or update a [`DeviceGroup`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UpsertGroupRequest {
    /// Human-readable group name.
    pub name: String,
    /// Deterministic resolution priority (`default = 100`).
    #[serde(default)]
    pub priority: Option<i32>,
    /// Optional tags.
    #[serde(default)]
    pub tags: Vec<String>,
    /// Inherited policy spec.
    pub spec: DeviceSpec,
    /// Optional check pack assigned to this group.
    #[serde(default)]
    pub pack_id: Option<String>,
    /// Optional pinned pack version for this group.
    #[serde(default)]
    pub pack_version: Option<u32>,
    /// Group-level check overrides.
    #[serde(default)]
    pub check_overrides: Vec<CheckOverride>,
    /// Initial member device IDs.
    #[serde(default)]
    pub device_ids: Vec<DeviceId>,
}

/// Stage within a staged policy, check pack version, or update rollout ring.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RolloutStage {
    /// Initial 5% canary ring.
    Canary,
    /// Expanded 25% pilot ring.
    Pilot,
    /// Broad 100% fleet rollout.
    Broad,
    /// Automatically halted because failure threshold was exceeded.
    Halted,
    /// All stages completed cleanly.
    Completed,
}

/// Staged rollout ring tracking progress, pack version transitions, and failure thresholds.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RolloutRing {
    /// Unique rollout identifier.
    pub rollout_id: String,
    /// Descriptive rollout name (e.g., `Recommended v3 -> v4`).
    pub name: String,
    /// Target group ID.
    pub group_id: String,
    /// Optional check pack identifier being rolled out.
    #[serde(default)]
    pub pack_id: Option<String>,
    /// Source pack version before rollout.
    #[serde(default)]
    pub from_pack_version: Option<u32>,
    /// Target pack version being staged.
    #[serde(default)]
    pub to_pack_version: Option<u32>,
    /// Current rollout stage.
    pub stage: RolloutStage,
    /// Maximum tolerated failure percentage (`1..=100`) before automatic halt.
    pub failure_threshold_percent: u8,
    /// Total devices evaluated in the current stage.
    pub evaluated_count: u32,
    /// Number of failed devices in the current stage (includes check `Error` and `FixFailed`).
    pub failed_count: u32,
    /// Updated timestamp.
    pub updated_at: DateTime<Utc>,
}

/// Request to create a staged rollout ring.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CreateRolloutRequest {
    /// Descriptive rollout name.
    pub name: String,
    /// Target group ID.
    pub group_id: String,
    /// Optional check pack identifier being rolled out.
    #[serde(default)]
    pub pack_id: Option<String>,
    /// Source pack version before rollout.
    #[serde(default)]
    pub from_pack_version: Option<u32>,
    /// Target pack version being staged.
    #[serde(default)]
    pub to_pack_version: Option<u32>,
    /// Maximum tolerated failure percentage (`1..=100`).
    pub failure_threshold_percent: u8,
}

/// Append-only structured audit trail event (compatible with RFC 5425 syslog forwarding).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FleetAuditEvent {
    /// Unique audit event identifier.
    pub event_id: String,
    /// Optional target device ID.
    #[serde(default)]
    pub device_id: Option<DeviceId>,
    /// Event category (`sign_in`, `assignment`, `exception`, `key_reveal`, `remote_command`, `enforcement_confirm`, `group_update`, `rollout`).
    pub category: String,
    /// Actor identity.
    pub actor: String,
    /// Action summary.
    pub summary: String,
    /// Timestamp when the event was recorded.
    pub occurred_at: DateTime<Utc>,
}

/// Forwarding sink configuration for structured audit events (`rfc5425_syslog` or `webhook`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuditSinkConfig {
    /// Unique sink identifier.
    pub sink_id: String,
    /// Transport kind (`rfc5425_syslog` or `webhook`).
    pub kind: AuditSinkKind,
    /// Target endpoint URI (`https://...` webhook or `tls://host:6514`).
    pub target_url: String,
    /// Whether forwarding is active.
    #[serde(default = "default_true")]
    pub enabled: bool,
    /// Creation timestamp.
    pub created_at: DateTime<Utc>,
}

const fn default_true() -> bool {
    true
}

/// Transport type for audit event forwarding.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AuditSinkKind {
    /// mTLS RFC 5425 syslog endpoint.
    Rfc5425Syslog,
    /// JSON HTTPS webhook endpoint.
    Webhook,
}

/// Request to register an audit forwarding sink.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CreateAuditSinkRequest {
    /// Transport kind.
    pub kind: AuditSinkKind,
    /// Target endpoint URI.
    pub target_url: String,
}

fn escape_syslog_parameter(value: &str) -> String {
    let mut escaped = String::new();
    for ch in value.chars() {
        match ch {
            '\"' | '\\' | ']' => {
                escaped.push('\\');
                escaped.push(ch);
            }
            ch if ch.is_control() => escaped.push(' '),
            ch => escaped.push(ch),
        }
    }
    escaped
}

/// Formats a [`FleetAuditEvent`] as an RFC 5424/5425 syslog structured-data line.
#[must_use]
pub fn format_rfc5425_syslog(event: &FleetAuditEvent) -> String {
    let dev = event
        .device_id
        .map_or_else(|| "-".to_owned(), |id| id.to_string());
    format!(
        "<134>1 {} mdm-api - {} - [mdm@5425 category=\"{}\" actor=\"{}\" device_id=\"{}\"] {}",
        event.occurred_at.to_rfc3339(),
        event.event_id,
        escape_syslog_parameter(&event.category),
        escape_syslog_parameter(&event.actor),
        dev,
        event.summary
    )
}

/// Evaluates whether a rollout should halt based on `failed_count / evaluated_count`.
#[must_use]
pub fn should_halt_rollout(ring: &RolloutRing) -> bool {
    ring.evaluated_count > 0
        && u64::from(ring.failed_count) * 100
            > u64::from(ring.evaluated_count) * u64::from(ring.failure_threshold_percent)
}

/// Deterministic pack + check override resolution across ordered groups and per-device overrides.
///
/// Groups are sorted by `(priority, name, group_id)` ascending so later groups override earlier ones,
/// and per-device pack assignment and overrides always take final precedence.
#[must_use]
pub fn resolve_group_and_device_assignment(
    groups: &[&DeviceGroup],
    device_pack_id: Option<&str>,
    device_overrides: &[CheckOverride],
) -> (Option<String>, Vec<CheckOverride>) {
    let mut sorted: Vec<&DeviceGroup> = groups.to_vec();
    sorted.sort_by(|a, b| {
        a.priority
            .cmp(&b.priority)
            .then_with(|| a.name.cmp(&b.name))
            .then_with(|| a.group_id.cmp(&b.group_id))
    });

    let mut effective_pack: Option<String> = None;
    let mut merged_overrides: BTreeMap<String, CheckOverride> = BTreeMap::new();

    for group in sorted {
        if let Some(ref pack) = group.pack_id {
            effective_pack = Some(pack.clone());
        }
        for ov in &group.check_overrides {
            merged_overrides.insert(ov.check_id.as_str().to_owned(), ov.clone());
        }
    }

    if let Some(pack) = device_pack_id {
        effective_pack = Some(pack.to_owned());
    }
    for ov in device_overrides {
        merged_overrides.insert(ov.check_id.as_str().to_owned(), ov.clone());
    }

    (effective_pack, merged_overrides.into_values().collect())
}

/// Merges a base group [`DeviceSpec`] with a per-device [`DeviceSpec`] override.
#[must_use]
pub fn merge_device_spec(group_spec: &DeviceSpec, device_spec: &DeviceSpec) -> DeviceSpec {
    let mut merged = group_spec.clone();
    if device_spec.target_os_version.is_some() {
        merged
            .target_os_version
            .clone_from(&device_spec.target_os_version);
    }
    for (k, v) in &device_spec.policies {
        merged.policies.insert(k.clone(), v.clone());
    }
    for pkg in &device_spec.packages {
        if !merged.packages.contains(pkg) {
            merged.packages.push(pkg.clone());
        }
    }
    let mut checks_by_id: BTreeMap<String, crate::ResolvedCheck> = merged
        .checks
        .into_iter()
        .map(|c| (c.check_id.as_str().to_owned(), c))
        .collect();
    for c in &device_spec.checks {
        checks_by_id.insert(c.check_id.as_str().to_owned(), c.clone());
    }
    merged.checks = checks_by_id.into_values().collect();
    if let Some(device_protection) = &device_spec.protection {
        let group_protection = merged.protection.get_or_insert_with(Default::default);
        group_protection.dns_bypass = device_protection.dns_bypass.or(group_protection.dns_bypass);
        group_protection.report_events = device_protection
            .report_events
            .or(group_protection.report_events);
    }
    if device_spec.telemetry.is_some() {
        merged.telemetry.clone_from(&device_spec.telemetry);
    }
    if device_spec.deep_scan.is_some() {
        merged.deep_scan.clone_from(&device_spec.deep_scan);
    }
    merged
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{CheckId, CheckMode};
    use std::collections::BTreeMap;

    #[test]
    fn a_device_policy_can_turn_inherited_deep_scan_uploads_off() {
        use crate::deep_scan::{DeepScanPolicy, UploadMode};
        let parent = DeviceSpec {
            deep_scan: Some(DeepScanPolicy {
                upload_quarantined: UploadMode::Auto,
                ..DeepScanPolicy::default()
            }),
            ..DeviceSpec::default()
        };
        assert_eq!(
            merge_device_spec(&parent, &DeviceSpec::default()).deep_scan,
            parent.deep_scan
        );
        let child = DeviceSpec {
            deep_scan: Some(DeepScanPolicy::default()),
            ..DeviceSpec::default()
        };
        assert_eq!(
            merge_device_spec(&parent, &child).deep_scan,
            child.deep_scan
        );
    }

    #[test]
    fn telemetry_override_can_disable_inherited_signals() {
        let parent = DeviceSpec {
            telemetry: Some(crate::TelemetryPolicy {
                metrics: Some(crate::MetricsPolicy::default()),
                logs: None,
            }),
            ..Default::default()
        };
        assert_eq!(
            merge_device_spec(&parent, &DeviceSpec::default()).telemetry,
            parent.telemetry
        );
        let child = DeviceSpec {
            telemetry: Some(crate::TelemetryPolicy::default()),
            ..Default::default()
        };
        assert_eq!(
            merge_device_spec(&parent, &child).telemetry,
            child.telemetry
        );
    }

    #[test]
    fn merges_global_then_group_then_device_with_child_precedence() {
        let global = DeviceSpec {
            policies: BTreeMap::from([
                ("firewall".to_owned(), "enabled".to_owned()),
                ("selinux".to_owned(), "permissive".to_owned()),
                ("ssh".to_owned(), "hardened".to_owned()),
            ]),
            packages: vec!["vim-enhanced".to_owned()],
            ..Default::default()
        };
        let group = DeviceSpec {
            policies: BTreeMap::from([
                ("selinux".to_owned(), "enforcing".to_owned()),
                ("ssh".to_owned(), "strict".to_owned()),
            ]),
            packages: vec!["tmux".to_owned()],
            ..Default::default()
        };
        let device = DeviceSpec {
            policies: BTreeMap::from([("ssh".to_owned(), "audit".to_owned())]),
            ..Default::default()
        };

        let merged = merge_device_spec(&merge_device_spec(&global, &group), &device);
        assert_eq!(
            merged.policies.get("firewall").map(String::as_str),
            Some("enabled")
        );
        assert_eq!(
            merged.policies.get("selinux").map(String::as_str),
            Some("enforcing")
        );
        assert_eq!(
            merged.policies.get("ssh").map(String::as_str),
            Some("audit")
        );
        assert_eq!(
            merged.packages,
            vec!["vim-enhanced".to_owned(), "tmux".to_owned()]
        );
    }

    #[test]
    fn merges_group_and_device_specs_with_device_override() {
        let group = DeviceSpec {
            target_os_version: Some("fedora-45".to_owned()),
            policies: BTreeMap::from([
                ("firewall".to_owned(), "enabled".to_owned()),
                ("selinux".to_owned(), "enforcing".to_owned()),
            ]),
            packages: vec!["vim-enhanced".to_owned()],
            protection: Some(crate::ProtectionPolicy {
                dns_bypass: Some(true),
                report_events: Some(false),
            }),
            ..Default::default()
        };
        let device = DeviceSpec {
            target_os_version: None,
            policies: BTreeMap::from([("firewall".to_owned(), "strict".to_owned())]),
            packages: vec!["tmux".to_owned()],
            protection: Some(crate::ProtectionPolicy {
                dns_bypass: Some(false),
                report_events: None,
            }),
            ..Default::default()
        };

        let merged = merge_device_spec(&group, &device);
        assert_eq!(merged.target_os_version.as_deref(), Some("fedora-45"));
        assert_eq!(
            merged.policies.get("firewall").map(String::as_str),
            Some("strict")
        );
        assert_eq!(
            merged.policies.get("selinux").map(String::as_str),
            Some("enforcing")
        );
        assert_eq!(merged.packages, vec!["vim-enhanced", "tmux"]);
        assert_eq!(
            merged.protection,
            Some(crate::ProtectionPolicy {
                dns_bypass: Some(false),
                report_events: Some(false),
            })
        );
    }

    #[test]
    fn resolves_two_groups_deterministically_and_device_wins() {
        let g1 = DeviceGroup {
            group_id: "g1".to_owned(),
            name: "alpha".to_owned(),
            priority: 10,
            tags: vec![],
            spec: DeviceSpec::default(),
            pack_id: Some("essentials".to_owned()),
            pack_version: Some(1),
            check_overrides: vec![CheckOverride {
                check_id: CheckId::parse("ssh.server_hardened").expect("id"),
                mode: Some(CheckMode::Report),
                severity: None,
                params: BTreeMap::new(),
            }],
            device_ids: vec![],
            created_at: Utc::now(),
        };
        let g2 = DeviceGroup {
            group_id: "g2".to_owned(),
            name: "beta".to_owned(),
            priority: 20,
            tags: vec![],
            spec: DeviceSpec::default(),
            pack_id: Some("recommended".to_owned()),
            pack_version: Some(3),
            check_overrides: vec![
                CheckOverride {
                    check_id: CheckId::parse("ssh.server_hardened").expect("id"),
                    mode: Some(CheckMode::Enforce),
                    severity: None,
                    params: BTreeMap::new(),
                },
                CheckOverride {
                    check_id: CheckId::parse("firewall.enabled").expect("id"),
                    mode: Some(CheckMode::Report),
                    severity: None,
                    params: BTreeMap::new(),
                },
            ],
            device_ids: vec![],
            created_at: Utc::now(),
        };
        let dev_ov = vec![CheckOverride {
            check_id: CheckId::parse("firewall.enabled").expect("id"),
            mode: Some(CheckMode::Off),
            severity: None,
            params: BTreeMap::new(),
        }];

        // Order of input slice does not change deterministic output.
        let (pack_a, ov_a) = resolve_group_and_device_assignment(&[&g2, &g1], None, &dev_ov);
        let (pack_b, ov_b) = resolve_group_and_device_assignment(&[&g1, &g2], None, &dev_ov);
        assert_eq!(pack_a, pack_b);
        assert_eq!(pack_a.as_deref(), Some("recommended"));
        assert_eq!(ov_a, ov_b);
        let fw = ov_a
            .iter()
            .find(|o| o.check_id.as_str() == "firewall.enabled")
            .expect("fw");
        assert_eq!(fw.mode, Some(CheckMode::Off));
        let ssh = ov_a
            .iter()
            .find(|o| o.check_id.as_str() == "ssh.server_hardened")
            .expect("ssh");
        assert_eq!(ssh.mode, Some(CheckMode::Enforce));
    }

    #[test]
    fn halts_rollout_when_failure_rate_exceeds_threshold() {
        let ring = RolloutRing {
            rollout_id: "r1".to_owned(),
            name: "Recommended v3 -> v4".to_owned(),
            group_id: "g1".to_owned(),
            pack_id: Some("recommended".to_owned()),
            from_pack_version: Some(3),
            to_pack_version: Some(4),
            stage: RolloutStage::Canary,
            failure_threshold_percent: 33,
            evaluated_count: 3,
            failed_count: 1, // One third exceeds 33%.
            updated_at: Utc::now(),
        };
        assert!(should_halt_rollout(&ring));
        let equal = RolloutRing {
            evaluated_count: 100,
            failed_count: 33,
            ..ring
        };
        assert!(!should_halt_rollout(&equal));
    }

    #[test]
    fn escapes_syslog_structured_data() {
        let ev = FleetAuditEvent {
            event_id: "ev-1".to_owned(),
            device_id: None,
            category: "change".to_owned(),
            actor: "admin\" ]\\name\nnext".to_owned(),
            summary: "updated".to_owned(),
            occurred_at: Utc::now(),
        };
        let line = format_rfc5425_syslog(&ev);
        assert!(line.contains(r#"actor="admin\" \]\\name next""#));
    }

    #[test]
    fn formats_rfc5425_syslog_line() {
        let ev = FleetAuditEvent {
            event_id: "ev-1".to_owned(),
            device_id: None,
            category: "assignment".to_owned(),
            actor: "admin@example.com".to_owned(),
            summary: "assigned recommended".to_owned(),
            occurred_at: Utc::now(),
        };
        let line = format_rfc5425_syslog(&ev);
        assert!(line.contains("[mdm@5425 category=\"assignment\" actor=\"admin@example.com\""));
        assert!(line.ends_with("assigned recommended"));
    }
}
