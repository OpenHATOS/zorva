//! Open Cybersecurity Schema Framework (OCSF) projection of [`SecurityEvent`]s.
//!
//! Each event maps to one OCSF class. The class set is fixed; unmapped kinds
//! fall back to `Detection Finding` so a new kind never disappears silently.

use serde::Serialize;

use super::{AlertSeverity, EventKind, ExecutionOutcome, SecurityEvent};

/// OCSF schema version used for each projected event.
pub const OCSF_VERSION: &str = "1.4.0";

/// OCSF class identifiers used by Zorva.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OcsfClass {
    /// Generic `Base Event` (`0`) for events without sufficient class-specific context.
    Base,
    /// `File System Activity` (`1001`).
    FileSystem,
    /// `Process Activity` (`1007`).
    Process,
    /// `Detection Finding` (`2004`).
    DetectionFinding,
    /// `Network Activity` (`4001`).
    Network,
    /// `DNS Activity` (`4003`).
    Dns,
    /// `API Activity` (`6003`).
    Api,
}

impl OcsfClass {
    const fn uid(self) -> u32 {
        match self {
            Self::Base => 0,
            Self::FileSystem => 1001,
            Self::Process => 1007,
            Self::DetectionFinding => 2004,
            Self::Network => 4001,
            Self::Dns => 4003,
            Self::Api => 6003,
        }
    }

    const fn name(self) -> &'static str {
        match self {
            Self::Base => "Base Event",
            Self::FileSystem => "File System Activity",
            Self::Process => "Process Activity",
            Self::DetectionFinding => "Detection Finding",
            Self::Network => "Network Activity",
            Self::Dns => "DNS Activity",
            Self::Api => "API Activity",
        }
    }

    const fn category_uid(self) -> u32 {
        match self {
            Self::Base => 0,
            Self::FileSystem | Self::Process => 1,
            Self::DetectionFinding => 2,
            Self::Network | Self::Dns => 4,
            Self::Api => 6,
        }
    }

    const fn category_name(self) -> &'static str {
        match self {
            Self::Base => "Uncategorized",
            Self::FileSystem | Self::Process => "System Activity",
            Self::DetectionFinding => "Findings",
            Self::Network | Self::Dns => "Network Activity",
            Self::Api => "Application Activity",
        }
    }
}

/// `activity_id` names used by the projected classes.
const fn activity_name(class: OcsfClass, activity_id: u32, kind: EventKind) -> &'static str {
    match (class, activity_id) {
        (OcsfClass::Base, 99) => match kind {
            EventKind::FeedUpdated => "Feed Updated",
            EventKind::FeedRollback => "Feed Rollback",
            EventKind::NetworkIpBlocked => "IP Blocked",
            EventKind::NetworkFqdnBlocked => "DNS Blocked",
            EventKind::FileQuarantined => "Quarantine",
            EventKind::FileRestored => "Restore",
            EventKind::SampleUploaded => "Upload",
            _ => "Other",
        },
        (OcsfClass::FileSystem, 99) => match kind {
            EventKind::FileQuarantined => "Quarantine",
            EventKind::FileRestored => "Restore",
            EventKind::SampleUploaded => "Upload",
            _ => "Other",
        },
        (OcsfClass::FileSystem | OcsfClass::Api, 3) => "Update",
        (OcsfClass::FileSystem, 5) => "Rename",
        (OcsfClass::Process, 1) => "Launch",
        (OcsfClass::Network, 6) => "Traffic",
        (OcsfClass::Dns, 1) => "Query",
        _ => "Create",
    }
}

const fn class_and_activity(kind: EventKind) -> (OcsfClass, u32) {
    match kind {
        EventKind::NetworkIpBlocked => (OcsfClass::Network, 6),
        EventKind::NetworkFqdnBlocked => (OcsfClass::Dns, 1),
        EventKind::FileQuarantined | EventKind::FileRestored | EventKind::SampleUploaded => {
            (OcsfClass::FileSystem, 99)
        }
        EventKind::FeedUpdated | EventKind::FeedRollback => (OcsfClass::Base, 99),
        EventKind::RansomwareCanaryTripped
        | EventKind::RansomwareEntropyBurst
        | EventKind::ExecutionBlocked
        | EventKind::FileMalicious
        | EventKind::IntegrityChanged
        | EventKind::UsbDeviceAttached
        | EventKind::SuspiciousProcessChain
        | EventKind::PersistenceChanged => (OcsfClass::DetectionFinding, 1),
    }
}

fn representable_class(event: &SecurityEvent) -> (OcsfClass, u32) {
    let class = class_and_activity(event.kind);
    let has_required_details = match class.0 {
        OcsfClass::Network => event.target.parse::<std::net::IpAddr>().is_ok(),
        OcsfClass::Dns => event.network_src_ip.is_some(),
        OcsfClass::FileSystem => file(&event.target, None).is_some(),
        _ => true,
    };
    if has_required_details {
        class
    } else {
        (OcsfClass::Base, 99)
    }
}

const fn severity_id(severity: AlertSeverity) -> u32 {
    match severity {
        AlertSeverity::Low => 2,
        AlertSeverity::Medium => 3,
        AlertSeverity::High => 4,
        AlertSeverity::Critical => 5,
    }
}

const fn severity_name(severity: AlertSeverity) -> &'static str {
    match severity {
        AlertSeverity::Low => "Low",
        AlertSeverity::Medium => "Medium",
        AlertSeverity::High => "High",
        AlertSeverity::Critical => "Critical",
    }
}

/// `status_id` for a blocked or failed action.
const fn status(kind: EventKind) -> Option<(u32, &'static str)> {
    match kind {
        EventKind::NetworkIpBlocked | EventKind::NetworkFqdnBlocked | EventKind::FeedRollback => {
            Some((2, "Failure"))
        }
        EventKind::FileQuarantined | EventKind::FileRestored | EventKind::FeedUpdated => {
            Some((1, "Success"))
        }
        EventKind::SuspiciousProcessChain
        | EventKind::RansomwareCanaryTripped
        | EventKind::RansomwareEntropyBurst
        | EventKind::FileMalicious
        | EventKind::IntegrityChanged
        | EventKind::UsbDeviceAttached
        | EventKind::PersistenceChanged
        | EventKind::ExecutionBlocked
        // The event is recorded before the upload, so the result is not known.
        | EventKind::SampleUploaded => None,
    }
}

#[derive(Serialize)]
struct OcsfMetadata {
    version: &'static str,
    uid: String,
    product: OcsfProduct,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    profiles: Vec<&'static str>,
}

#[derive(Serialize)]
struct OcsfProduct {
    name: &'static str,
    vendor_name: &'static str,
}

#[derive(Clone, Serialize)]
struct OcsfFile {
    name: String,
    path: String,
    type_id: u32,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    hashes: Vec<OcsfHash>,
}

#[derive(Clone, Serialize)]
struct OcsfHash {
    algorithm_id: u32,
    value: String,
}

fn file(path: &str, sha256: Option<&str>) -> Option<OcsfFile> {
    let name = std::path::Path::new(path).file_name()?.to_str()?;
    Some(OcsfFile {
        name: name.to_owned(),
        path: path.to_owned(),
        type_id: 0,
        hashes: sha256
            .map(|value| OcsfHash {
                algorithm_id: 3,
                value: value.to_owned(),
            })
            .into_iter()
            .collect(),
    })
}

#[derive(Clone, Serialize)]
struct OcsfProcess {
    pid: u32,
    #[serde(skip_serializing_if = "Option::is_none")]
    file: Option<OcsfFile>,
}

#[derive(Serialize)]
struct OcsfActor {
    app_name: &'static str,
}

#[derive(Serialize)]
struct OcsfDnsQuery {
    hostname: String,
}

#[derive(Serialize)]
struct OcsfNetworkEndpoint {
    ip: std::net::IpAddr,
}

fn dns_query(event: &SecurityEvent) -> Option<OcsfDnsQuery> {
    (event.kind == EventKind::NetworkFqdnBlocked && !event.target.is_empty()).then(|| {
        OcsfDnsQuery {
            hostname: event.target.clone(),
        }
    })
}

#[derive(Clone, Serialize)]
struct OcsfTechnique {
    uid: String,
}

#[derive(Clone, Serialize)]
struct OcsfAttack {
    technique: OcsfTechnique,
}

#[derive(Serialize)]
struct OcsfObservable {
    name: &'static str,
    type_id: u32,
    #[serde(rename = "type")]
    type_name: &'static str,
    value: String,
}

fn observables(file: Option<&OcsfFile>, query: Option<&OcsfDnsQuery>) -> Vec<OcsfObservable> {
    let mut values = Vec::new();
    if let Some(query) = query {
        values.push(OcsfObservable {
            name: "query.hostname",
            type_id: 99,
            type_name: "DNS hostname",
            value: query.hostname.clone(),
        });
    }
    if let Some(file) = file {
        values.push(OcsfObservable {
            name: "file.path",
            type_id: 99,
            type_name: "File path",
            value: file.path.clone(),
        });
        if let Some(hash) = file.hashes.first() {
            values.push(OcsfObservable {
                name: "file.hashes[0].value",
                type_id: 8,
                type_name: "Hash",
                value: hash.value.clone(),
            });
        }
    }
    values
}

#[derive(Serialize)]
struct OcsfUnmapped {
    kind: EventKind,
    target: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    rule: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    file_sha256: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    process: Option<OcsfProcess>,
}

#[derive(Serialize)]
struct OcsfFindingInfo {
    uid: String,
    title: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    desc: Option<String>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    attacks: Vec<OcsfAttack>,
}

/// One OCSF event. Field names follow the OCSF JSON encoding.
#[derive(Serialize)]
pub struct OcsfEvent {
    class_uid: u32,
    class_name: &'static str,
    category_uid: u32,
    category_name: &'static str,
    activity_id: u32,
    activity_name: &'static str,
    type_uid: u32,
    severity_id: u32,
    severity: &'static str,
    time: i64,
    #[serde(skip_serializing_if = "Option::is_none")]
    status_id: Option<u32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    status: Option<&'static str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    action_id: Option<u32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    action: Option<&'static str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    disposition_id: Option<u32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    disposition: Option<&'static str>,
    metadata: OcsfMetadata,
    message: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    finding_info: Option<OcsfFindingInfo>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    observables: Vec<OcsfObservable>,
    unmapped: OcsfUnmapped,
    #[serde(skip_serializing_if = "Option::is_none")]
    actor: Option<OcsfActor>,
    #[serde(skip_serializing_if = "Option::is_none")]
    file: Option<OcsfFile>,
    #[serde(skip_serializing_if = "Option::is_none")]
    query: Option<OcsfDnsQuery>,
    #[serde(skip_serializing_if = "Option::is_none")]
    src_endpoint: Option<OcsfNetworkEndpoint>,
    #[serde(skip_serializing_if = "Option::is_none")]
    dst_endpoint: Option<OcsfNetworkEndpoint>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    attacks: Vec<OcsfAttack>,
}

type ControlOutcome = (
    Option<u32>,
    Option<&'static str>,
    Option<u32>,
    Option<&'static str>,
);

fn control_outcome(event: &SecurityEvent) -> ControlOutcome {
    match (event.kind, event.execution_outcome) {
        (EventKind::ExecutionBlocked, Some(ExecutionOutcome::Blocked)) => {
            (Some(2), Some("Denied"), Some(2), Some("Blocked"))
        }
        (EventKind::ExecutionBlocked, Some(ExecutionOutcome::Audited)) => {
            (Some(3), Some("Observed"), None, None)
        }
        _ => (None, None, None, None),
    }
}

/// Projects one local security event into an OCSF event.
#[must_use]
pub fn project(event: &SecurityEvent) -> OcsfEvent {
    let (class, activity_id) = representable_class(event);
    let (status_id, status) = match status(event.kind) {
        Some((id, name)) => (Some(id), Some(name)),
        None => (None, None),
    };
    let (action_id, action, disposition_id, disposition) = control_outcome(event);
    let attacks: Vec<_> = event
        .techniques()
        .into_iter()
        .map(|uid| OcsfAttack {
            technique: OcsfTechnique { uid },
        })
        .collect();
    let target_file = (class == OcsfClass::FileSystem)
        .then(|| file(&event.target, event.file_sha256.as_deref()))
        .flatten();
    let query = (class == OcsfClass::Dns)
        .then(|| dns_query(event))
        .flatten();
    let observables = observables(target_file.as_ref(), query.as_ref());
    let process = event.process.as_ref().map(|process| OcsfProcess {
        pid: process.process.pid,
        file: process
            .process
            .exe
            .as_deref()
            .and_then(|exe| file(exe, process.process.sha256.as_deref())),
    });
    let actor = (class == OcsfClass::FileSystem).then_some(OcsfActor {
        app_name: "Zorva protection service",
    });
    OcsfEvent {
        class_uid: class.uid(),
        class_name: class.name(),
        category_uid: class.category_uid(),
        category_name: class.category_name(),
        activity_id,
        activity_name: activity_name(class, activity_id, event.kind),
        type_uid: class.uid() * 100 + activity_id,
        severity_id: severity_id(event.severity),
        severity: severity_name(event.severity),
        time: event.occurred_at.as_millisecond(),
        status_id,
        status,
        action_id,
        action,
        disposition_id,
        disposition,
        metadata: OcsfMetadata {
            version: OCSF_VERSION,
            uid: event.id.to_string(),
            product: OcsfProduct {
                name: "Zorva",
                vendor_name: "OpenHATOS",
            },
            profiles: if action_id.is_some() || !attacks.is_empty() {
                vec!["security_control"]
            } else {
                Vec::new()
            },
        },
        message: event.summary.clone(),
        finding_info: (class == OcsfClass::DetectionFinding).then(|| OcsfFindingInfo {
            uid: event.id.to_string(),
            title: event.summary.clone(),
            desc: event
                .process
                .as_ref()
                .map(|process| process.lineage.clone()),
            attacks: attacks.clone(),
        }),
        observables,
        unmapped: OcsfUnmapped {
            kind: event.kind,
            target: event.target.clone(),
            rule: event.rule_name.clone(),
            file_sha256: event.file_sha256.clone(),
            process,
        },
        actor,
        file: target_file,
        query,
        src_endpoint: (class == OcsfClass::Dns)
            .then_some(event.network_src_ip)
            .flatten()
            .map(|ip| OcsfNetworkEndpoint { ip }),
        dst_endpoint: (class == OcsfClass::Network)
            .then(|| {
                event
                    .target
                    .parse()
                    .ok()
                    .map(|ip| OcsfNetworkEndpoint { ip })
            })
            .flatten(),
        attacks,
    }
}

/// Serializes events as newline-delimited OCSF JSON, one event per line.
///
/// # Errors
///
/// Returns an error if an event cannot be serialized.
pub fn to_jsonl(events: &[SecurityEvent]) -> Result<String, serde_json::Error> {
    let mut output = String::new();
    for event in events {
        output.push_str(&serde_json::to_string(&project(event))?);
        output.push('\n');
    }
    Ok(output)
}

#[cfg(test)]
mod tests {
    use super::super::{ProcessContext, ProcessNode};
    use super::*;
    use jiff::Timestamp;
    use uuid::Uuid;

    fn event(kind: EventKind, severity: AlertSeverity) -> SecurityEvent {
        SecurityEvent {
            network_src_ip: None,
            file_sha256: None,
            execution_outcome: None,
            id: Uuid::from_u128(7),
            kind,
            mitre_techniques: crate::protection::event_techniques(kind),
            severity,
            summary: "blocked traffic".to_owned(),
            target: "203.0.113.10".to_owned(),
            rule_name: Some("feed-block".to_owned()),
            occurred_at: Timestamp::from_millisecond(1_700_000_000_000).expect("timestamp"),
            process: Some(ProcessContext {
                process: ProcessNode {
                    pid: 4242,
                    ppid: 1,
                    uid: Some(1000),
                    comm: "curl".to_owned(),
                    exe: Some("/usr/bin/curl".to_owned()),
                    executable_unlinked: None,
                    cmdline: None,
                    sha256: Some("ab".repeat(32)),
                    started_at: Timestamp::from_millisecond(1_700_000_000_000).expect("time"),
                },
                ancestors: Vec::new(),
                lineage: "systemd (1) -> curl (4242)".to_owned(),
                lineage_complete: None,
            }),
        }
    }

    fn json(event: &SecurityEvent) -> serde_json::Value {
        serde_json::to_value(project(event)).expect("serialize")
    }

    #[test]
    fn observables_have_types_and_reference_present_values() {
        for kind in [EventKind::NetworkFqdnBlocked, EventKind::FileQuarantined] {
            let mut sample = event(kind, AlertSeverity::High);
            sample.target = "/tmp/sample".to_owned();
            sample.network_src_ip = Some("192.0.2.20".parse().unwrap());
            let value = json(&sample);
            let observables = value["observables"].as_array().unwrap();
            assert_eq!(observables.len(), 1);
            for observable in observables {
                assert_eq!(observable["type_id"], 99);
                assert!(observable["type"].as_str().is_some_and(|s| !s.is_empty()));
                let name = observable["name"].as_str().unwrap();
                let pointer = format!("/{}", name.replace('.', "/"));
                assert_eq!(value.pointer(&pointer), Some(&observable["value"]));
            }
        }
    }

    #[test]
    fn file_hash_is_an_ocsf_observable_when_present() {
        let mut sample = event(EventKind::FileQuarantined, AlertSeverity::High);
        sample.target = "/tmp/sample".to_owned();
        sample.file_sha256 = Some("ab".repeat(32));
        let value = json(&sample);
        let hash = value["observables"]
            .as_array()
            .unwrap()
            .iter()
            .find(|entry| entry["name"] == "file.hashes[0].value")
            .unwrap();
        assert_eq!(hash["type_id"], 8);
        assert_eq!(hash["value"], value["unmapped"]["file_sha256"]);
        assert_eq!(hash["value"], "ab".repeat(32));
        sample.kind = EventKind::FileMalicious;
        let finding = json(&sample);
        assert!(finding.get("observables").is_none());
        assert_eq!(finding["unmapped"]["file_sha256"], "ab".repeat(32));
        sample.kind = EventKind::IntegrityChanged;
        let integrity = json(&sample);
        assert_eq!(integrity["class_uid"], 2004);
        assert_eq!(integrity["unmapped"]["target"], "/tmp/sample");
        assert_eq!(integrity["unmapped"]["file_sha256"], "ab".repeat(32));
    }

    #[test]
    fn projections_use_the_stored_techniques() {
        let mut sample = event(EventKind::ExecutionBlocked, AlertSeverity::High);
        sample.mitre_techniques = vec!["T9999".to_owned()];
        let projected = project(&sample);
        assert!(
            projected
                .attacks
                .iter()
                .any(|attack| attack.technique.uid == "T9999")
        );
        let value = json(&sample);
        assert_eq!(
            value["metadata"]["profiles"],
            serde_json::json!(["security_control"])
        );
        assert_eq!(value["attacks"], value["finding_info"]["attacks"]);
        let no_attacks = json(&event(EventKind::FileRestored, AlertSeverity::Low));
        assert!(no_attacks.get("attacks").is_none());
        assert!(no_attacks["metadata"].get("profiles").is_none());
        let activity = json(&event(EventKind::FileQuarantined, AlertSeverity::High));
        assert_eq!(
            activity["metadata"]["profiles"],
            serde_json::json!(["security_control"])
        );
        assert!(activity.get("finding_info").is_none());
    }

    #[test]
    fn maps_classes_severities_and_timestamps() {
        let value = json(&event(EventKind::NetworkIpBlocked, AlertSeverity::High));
        assert_eq!(value["class_uid"], 4001);
        assert_eq!(value["dst_endpoint"]["ip"], "203.0.113.10");
        assert_eq!(value["class_name"], "Network Activity");
        assert_eq!(value["category_uid"], 4);
        assert_eq!(value["activity_id"], 6);
        assert_eq!(value["type_uid"], 400_106);
        assert_eq!(value["severity_id"], 4);
        assert_eq!(value["severity"], "High");
        assert_eq!(value["status_id"], 2);
        assert_eq!(value["time"], 1_700_000_000_000_i64);
        assert_eq!(value["metadata"]["version"], OCSF_VERSION);
        assert_eq!(value["unmapped"]["process"]["pid"], 4242);
        assert_eq!(
            value["unmapped"]["process"]["file"]["hashes"][0]["algorithm_id"],
            3
        );
        assert_eq!(
            value["unmapped"]["process"]["file"]["path"],
            "/usr/bin/curl"
        );
        assert_eq!(value["unmapped"]["process"]["file"]["name"], "curl");
        assert_eq!(value["unmapped"]["process"]["file"]["type_id"], 0);
    }

    #[test]
    fn maps_every_kind_to_a_known_class() {
        for kind in [
            EventKind::NetworkIpBlocked,
            EventKind::NetworkFqdnBlocked,
            EventKind::FileMalicious,
            EventKind::FileQuarantined,
            EventKind::FileRestored,
            EventKind::SampleUploaded,
            EventKind::FeedUpdated,
            EventKind::FeedRollback,
            EventKind::SuspiciousProcessChain,
            EventKind::RansomwareCanaryTripped,
            EventKind::RansomwareEntropyBurst,
            EventKind::PersistenceChanged,
            EventKind::ExecutionBlocked,
        ] {
            let value = json(&event(kind, AlertSeverity::Critical));
            let class_uid = value["class_uid"].as_u64().expect("class uid");
            assert_eq!(value["metadata"]["uid"], Uuid::from_u128(7).to_string());
            if class_uid == 2004 {
                assert_eq!(value["finding_info"]["uid"], value["metadata"]["uid"]);
            } else {
                assert!(value.get("finding_info").is_none(), "{kind:?}");
            }
            assert!(
                matches!(class_uid, 0 | 1001 | 1007 | 2004 | 4001 | 4003 | 6003),
                "{kind:?} -> {class_uid}"
            );
            assert_eq!(value["severity_id"], 5);
            assert_eq!(
                value["type_uid"].as_u64(),
                Some(class_uid * 100 + value["activity_id"].as_u64().expect("activity"))
            );
        }
        let mut dns_event = event(EventKind::NetworkFqdnBlocked, AlertSeverity::Medium);
        dns_event.network_src_ip = Some("192.0.2.20".parse().unwrap());
        let dns = json(&dns_event);
        assert_eq!(dns["class_uid"], 4003);
        assert_eq!(dns["activity_id"], 1);
        assert_eq!(dns["activity_name"], "Query");
        assert_eq!(dns["type_uid"], 400_301);
        assert_eq!(dns["severity_id"], 3);
        let finding = json(&event(EventKind::ExecutionBlocked, AlertSeverity::Low));
        assert_eq!(finding["class_uid"], 2004);
        assert_eq!(finding["severity_id"], 2);
        assert!(finding.get("status_id").is_none());
        assert_eq!(finding["type_uid"], 200_401);
        let canary = json(&event(
            EventKind::RansomwareCanaryTripped,
            AlertSeverity::High,
        ));
        assert!(canary.get("status_id").is_none());
    }

    #[test]
    fn feed_events_use_base_class_and_keep_their_source_kind() {
        for (kind, expected_kind, expected_status, expected_activity) in [
            (EventKind::FeedUpdated, "feed_updated", 1, "Feed Updated"),
            (EventKind::FeedRollback, "feed_rollback", 2, "Feed Rollback"),
        ] {
            let value = json(&event(kind, AlertSeverity::Low));
            assert_eq!(value["class_uid"], 0);
            assert_eq!(value["category_uid"], 0);
            assert_eq!(value["activity_id"], 99);
            assert_eq!(value["activity_name"], expected_activity);
            assert_eq!(value["type_uid"], 99);
            assert_eq!(value["unmapped"]["kind"], expected_kind);
            assert_eq!(value["status_id"], expected_status);
            assert!(value.get("actor").is_none());
        }
    }

    #[test]
    fn dns_query_uses_the_observed_hostname_only_for_dns_events() {
        let mut sample = event(EventKind::NetworkFqdnBlocked, AlertSeverity::High);
        sample.target = "blocked.example".to_owned();
        sample.network_src_ip = Some("192.0.2.20".parse().unwrap());
        assert_eq!(json(&sample)["query"]["hostname"], "blocked.example");
        for ip in ["192.0.2.20", "2001:db8::20"] {
            sample.network_src_ip = Some(ip.parse().unwrap());
            assert_eq!(json(&sample)["src_endpoint"]["ip"], ip);
        }
        sample.network_src_ip = None;
        let legacy = json(&sample);
        assert_eq!(legacy["class_uid"], 0);
        assert_eq!(legacy["unmapped"]["target"], "blocked.example");
        assert!(legacy.get("src_endpoint").is_none());
        assert!(legacy.get("query").is_none());
        sample.target.clear();
        assert!(json(&sample).get("query").is_none());
        sample.kind = EventKind::NetworkIpBlocked;
        sample.target = "203.0.113.10".to_owned();
        assert!(json(&sample).get("query").is_none());
    }

    #[test]
    fn incomplete_activity_uses_a_base_event_without_losing_its_kind_or_target() {
        for (kind, target) in [
            (EventKind::NetworkIpBlocked, "203.0.113.0/24"),
            (EventKind::NetworkIpBlocked, "not-an-address"),
            (EventKind::NetworkFqdnBlocked, "legacy.example"),
            (EventKind::FileQuarantined, ""),
            (EventKind::FileRestored, "/"),
        ] {
            let mut sample = event(kind, AlertSeverity::High);
            sample.target = target.to_owned();
            let value = json(&sample);
            assert_eq!(value["class_uid"], 0, "{kind:?}");
            assert_eq!(
                value["unmapped"]["kind"],
                serde_json::to_value(kind).unwrap()
            );
            assert_eq!(value["unmapped"]["target"], target);
            assert!(value.get("file").is_none());
            assert!(value.get("actor").is_none());
            assert!(value.get("query").is_none());
            assert!(value.get("dst_endpoint").is_none());
        }
    }

    #[test]
    fn file_activity_uses_recorded_path_and_hash() {
        for kind in [EventKind::FileQuarantined, EventKind::FileRestored] {
            let mut sample = event(kind, AlertSeverity::High);
            sample.target = "/tmp/sample".to_owned();
            sample.file_sha256 = Some("ab".repeat(32));
            let value = json(&sample);
            assert_eq!(value["actor"]["app_name"], "Zorva protection service");
            assert_eq!(value["activity_id"], 99);
            assert_eq!(
                value["activity_name"],
                if kind == EventKind::FileQuarantined {
                    "Quarantine"
                } else {
                    "Restore"
                }
            );
            assert_eq!(value["file"]["path"], "/tmp/sample");
            assert_eq!(value["file"]["name"], "sample");
            assert_eq!(value["file"]["type_id"], 0);
            assert_eq!(value["file"]["hashes"][0]["algorithm_id"], 3);
            assert_eq!(value["file"]["hashes"][0]["value"], "ab".repeat(32));
            sample.file_sha256 = None;
            assert!(json(&sample)["file"].get("hashes").is_none());
            sample.target.clear();
            assert!(json(&sample).get("file").is_none());
        }
        assert!(
            json(&event(EventKind::NetworkIpBlocked, AlertSeverity::High))
                .get("file")
                .is_none()
        );
    }

    #[test]
    fn process_and_persistence_alerts_are_findings_without_invented_actors() {
        for kind in [
            EventKind::SuspiciousProcessChain,
            EventKind::PersistenceChanged,
        ] {
            let mut sample = event(kind, AlertSeverity::High);
            for include_process in [true, false] {
                if !include_process {
                    sample.process = None;
                }
                let value = json(&sample);
                assert_eq!(value["class_uid"], 2004);
                assert_eq!(value["finding_info"]["uid"], value["metadata"]["uid"]);
                assert!(value.get("status_id").is_none());
                assert!(value.get("actor").is_none());
                assert_eq!(value["unmapped"].get("process").is_some(), include_process);
            }
        }
    }

    #[test]
    fn execution_control_outcomes_are_not_finding_workflow_statuses() {
        let mut sample = event(EventKind::ExecutionBlocked, AlertSeverity::High);
        for outcome in [None, Some(ExecutionOutcome::Unconfirmed)] {
            sample.execution_outcome = outcome;
            assert!(json(&sample).get("status_id").is_none());
            assert!(json(&sample).get("action_id").is_none());
            assert!(json(&sample).get("disposition_id").is_none());
        }
        sample.execution_outcome = Some(ExecutionOutcome::Audited);
        let audited = json(&sample);
        assert!(audited.get("status_id").is_none());
        assert_eq!(audited["action_id"], 3);
        assert_eq!(audited["action"], "Observed");
        assert!(audited.get("disposition_id").is_none());
        sample.execution_outcome = Some(ExecutionOutcome::Blocked);
        let blocked = json(&sample);
        assert!(blocked.get("status_id").is_none());
        assert_eq!(blocked["action_id"], 2);
        assert_eq!(blocked["action"], "Denied");
        assert_eq!(blocked["disposition_id"], 2);
        assert_eq!(blocked["disposition"], "Blocked");
        assert_eq!(
            blocked["metadata"]["profiles"],
            serde_json::json!(["security_control"])
        );
    }

    #[test]
    fn writes_one_json_object_per_line() {
        let events = [
            event(EventKind::FileQuarantined, AlertSeverity::Critical),
            event(EventKind::PersistenceChanged, AlertSeverity::Low),
        ];
        let jsonl = to_jsonl(&events).expect("jsonl");
        let lines: Vec<&str> = jsonl.lines().collect();
        assert_eq!(lines.len(), 2);
        for line in lines {
            let value: serde_json::Value = serde_json::from_str(line).expect("ocsf json");
            assert_eq!(value["metadata"]["product"]["name"], "Zorva");
            assert!(value["time"].as_i64().expect("time") > 0);
        }
    }
}
