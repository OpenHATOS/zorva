//! Analysis report for the server.

use std::time::Duration;

use serde_json::Value;
use zorva_analyzer_guest::results::StaticRunResult;
use zorva_core::deep_scan::{AnalysisReport, StaticReport, Verdict};

use crate::verdict::VerdictTrace;

/// Maximum length of each string in a report.
pub const MAX_STRING_CHARS: usize = 200;
/// Maximum size of the details. The server accepts a report body of 1 MiB.
const MAX_DETAILS_BYTES: usize = 900 * 1024;

/// Facts of the analysis service about a run.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct RunInfo {
    /// Version of the guest image.
    pub image_version: String,
    /// Duration of the run.
    pub duration: Duration,
    /// Notes, for example about missing signatures.
    pub notes: Vec<String>,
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
        duration_ms: u64::try_from(info.duration.as_millis()).unwrap_or(u64::MAX),
        notes: info.notes.clone(),
        ..StaticReport::default()
    };
    let mut details = result.map_or_else(|| to_value(&header), |result| merge(&header, result));
    truncate_strings(&mut details);
    if json_size(&details) > MAX_DETAILS_BYTES {
        let mut small = header;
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
    let mut result = result.clone();
    result.limit_size(MAX_DETAILS_BYTES);
    let mut details = to_value(header);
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
