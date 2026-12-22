//! Analysis report for the server.

use std::time::Duration;

use serde_json::Value;
use zorva_analyzer_guest::dynamic::results::{DynamicRunResult, SampleExit};
use zorva_analyzer_guest::results::StaticRunResult;
use zorva_core::deep_scan::{
    AnalysisReport, DynamicReport, NetworkProfile, ReportChangedFile, ReportConnection,
    ReportLimit, ReportPersistence, ReportProcess, ReportToolError, StaticReport, Verdict,
};

use crate::network::NetworkRecord;
use crate::verdict::VerdictTrace;

/// Maximum length of each string in a report.
pub const MAX_STRING_CHARS: usize = 200;
/// Maximum size of the details. The server accepts a report body of 1 MiB.
const MAX_DETAILS_BYTES: usize = 900 * 1024;
/// Maximum size of the behavior without the network lists.
const MAX_DYNAMIC_BYTES: usize = 300 * 1024;
const MAX_DNS_NAMES: usize = 200;
const MAX_REQUESTS: usize = 300;

/// Facts of the analysis service about a run.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct RunInfo {
    /// Version of the guest image.
    pub image_version: String,
    /// Duration of the run.
    pub duration: Duration,
    /// Notes, for example about missing signatures.
    pub notes: Vec<String>,
    /// Behavior of the sample.
    pub dynamic: Option<DynamicReport>,
}

/// Makes the report about the behavior of a sample.
#[must_use]
pub fn dynamic_report(
    result: &DynamicRunResult,
    network: &NetworkRecord,
    image_version: &str,
    duration: Duration,
    profile: NetworkProfile,
) -> DynamicReport {
    let mut result = result.clone();
    result.limit_size(MAX_DYNAMIC_BYTES);
    let limits = result.limits.iter().map(|hit| ReportLimit {
        limit: name_of(&hit.limit),
        subject: hit.subject.clone(),
    });
    DynamicReport {
        image_version: image_version.to_owned(),
        duration_ms: millis(duration),
        network_profile: name_of(&profile),
        exit: match &result.exit {
            SampleExit::Code(code) => format!("exit code {code}"),
            SampleExit::Signal(signal) => format!("signal {signal}"),
            SampleExit::TimeLimit => "time limit".to_owned(),
            SampleExit::NotStarted(reason) => format!("not started: {reason}"),
        },
        tracer: name_of(&result.tracer),
        limits: limits.chain(network.limits.iter().cloned()).collect(),
        processes: result
            .processes
            .into_iter()
            .map(|process| ReportProcess {
                pid: process.pid,
                parent_pid: process.parent_pid,
                uid: process.uid,
                argv: process.argv,
            })
            .collect(),
        files: result
            .files
            .into_iter()
            .map(|file| ReportChangedFile {
                path: file.path,
                size: file.size,
                sha256: file.sha256,
                executable: file.executable,
            })
            .collect(),
        persistence: result
            .persistence
            .into_iter()
            .map(|change| ReportPersistence {
                kind: name_of(&change.kind),
                path: change.path,
            })
            .collect(),
        connections: result
            .connections
            .into_iter()
            .map(|connection| ReportConnection {
                pid: connection.pid,
                address: connection.address.to_string(),
                port: connection.port,
            })
            .collect(),
        dns_names: first(&network.dns_names, MAX_DNS_NAMES),
        requests: first(&network.requests, MAX_REQUESTS),
        tool_errors: result
            .tool_errors
            .into_iter()
            .map(|error| ReportToolError {
                tool: error.tool,
                message: error.message,
            })
            .collect(),
    }
}

/// The artifacts have the complete lists.
fn first<T: Clone>(list: &[T], count: usize) -> Vec<T> {
    list.iter().take(count).cloned().collect()
}

/// Returns the name of a value in the JSON format.
fn name_of(value: &impl serde::Serialize) -> String {
    to_value(value).as_str().unwrap_or_default().to_owned()
}

fn millis(duration: Duration) -> u64 {
    u64::try_from(duration.as_millis()).unwrap_or(u64::MAX)
}

/// Makes the report. The guest result can come from a guest that the sample
/// controls, so all strings and the total size have limits here also.
#[must_use]
pub fn build_report(
    trace: &VerdictTrace,
    result: Option<&StaticRunResult>,
    info: &RunInfo,
) -> AnalysisReport {
    let header = StaticReport {
        reasons: trace.reasons.clone(),
        trusted_signature: trace.trusted_signature.clone(),
        image_version: info.image_version.clone(),
        duration_ms: millis(info.duration),
        notes: info.notes.clone(),
        dynamic: info.dynamic.clone(),
        ..StaticReport::default()
    };
    let mut details = result.map_or_else(|| to_value(&header), |result| merge(&header, result));
    truncate_strings(&mut details);
    if json_size(&details) > MAX_DETAILS_BYTES {
        let mut small = header;
        small.dynamic = None;
        small
            .notes
            .push("the tool results were too large for the report".to_owned());
        details = to_value(&small);
        truncate_strings(&mut details);
    }
    AnalysisReport {
        verdict: trace.verdict,
        rule_verdict: trace.verdict,
        ai_verdict: None,
        summary: summary(trace),
        details,
    }
}

fn summary(trace: &VerdictTrace) -> String {
    let verdict = match trace.verdict {
        Verdict::Malicious => "Malicious",
        Verdict::Suspicious => "Suspicious",
        Verdict::Clean => "Clean",
        Verdict::Unknown => "Unknown",
    };
    let reason = trace
        .reasons
        .first()
        .filter(|reason| reason.verdict == trace.verdict)
        .map_or("no rule matched", |reason| reason.message.as_str());
    truncate(&format!("{verdict}: {reason}"))
}

/// Adds the guest result to the header fields.
fn merge(header: &StaticReport, result: &StaticRunResult) -> Value {
    let mut details = to_value(header);
    truncate_strings(&mut details);
    let mut result = result.clone();
    result.limit_size(MAX_DETAILS_BYTES.saturating_sub(json_size(&details)));
    let guest = to_value(&result);
    if let (Value::Object(details), Value::Object(guest)) = (&mut details, guest) {
        for (name, value) in guest {
            let name = match name.as_str() {
                "yara_hits" => "yara".to_owned(),
                "clamav_hits" => "clamav".to_owned(),
                _ => name,
            };
            details.insert(name, value);
        }
    }
    details
}

fn to_value(value: &impl serde::Serialize) -> Value {
    // These types have only text keys, so the conversion cannot fail.
    serde_json::to_value(value).unwrap_or_default()
}

fn json_size(value: &Value) -> usize {
    serde_json::to_vec(value).map_or(usize::MAX, |json| json.len())
}

fn truncate(text: &str) -> String {
    text.chars()
        .take(MAX_STRING_CHARS)
        .map(|c| {
            // PostgreSQL cannot store a NUL character in JSON.
            if c.is_control() && !matches!(c, '\n' | '\t') {
                char::REPLACEMENT_CHARACTER
            } else {
                c
            }
        })
        .collect()
}

fn truncate_strings(value: &mut Value) {
    match value {
        Value::String(text) => {
            *text = truncate(text);
        }
        Value::Array(items) => items.iter_mut().for_each(truncate_strings),
        Value::Object(fields) => fields.values_mut().for_each(truncate_strings),
        _ => {}
    }
}
