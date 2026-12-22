//! Verdict rules for a static run (RFC-0010 section 6.10).

use zorva_analyzer_guest::results::{
    BinaryFormat, Limit, LimitHit, ScriptFinding, ScriptRule, Severity, StaticRunResult,
};
use zorva_analyzer_guest::tools::unpack::is_container;
use zorva_core::deep_scan::{RuleReason, Verdict};

const MAX_REASONS: usize = 50;
/// Name of the sample in the guest results.
const SAMPLE_PATH: &str = "sample";
/// A failure of these tools hides information, but no detection.
const INFORMATION_TOOLS: &[&str] = &["capa", "floss", "shellcheck", "rpm", "osslsigncode", "gpgv"];

/// What the analysis service knows about a run.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct RunContext<'a> {
    /// The configuration has YARA rule sources, so the YARA scan must work.
    pub yara_expected: bool,
    /// Rules of a configured YARA source are missing.
    pub yara_incomplete: bool,
    /// Host from which the submitter got a script.
    pub source_host: Option<&'a str>,
}

/// Verdict with the rules that decided it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerdictTrace {
    /// Verdict of the rules.
    pub verdict: Verdict,
    /// Rules, the most important rule first.
    pub reasons: Vec<RuleReason>,
    /// Signer of the sample, when the administrator trusts its key.
    pub trusted_signature: Option<String>,
}

/// Applies the verdict rules to the result of a static run.
///
/// A rule that supports `malicious` always wins. A trusted signature then
/// removes the effect of the `suspicious` rules. The verdict is `clean` only
/// when all necessary scans finished.
#[must_use]
pub fn score_static(result: &StaticRunResult, context: RunContext<'_>) -> VerdictTrace {
    let mut reasons = detections(result, context);
    let incomplete = incomplete_reasons(result, context);
    let has = |reasons: &[RuleReason], verdict| reasons.iter().any(|r| r.verdict == verdict);
    let trusted = result
        .signatures
        .iter()
        // The signature of a file in an archive says nothing about the archive.
        .find(|check| check.valid && check.trusted_key && check.path == SAMPLE_PATH)
        .map(|check| {
            check
                .signer
                .clone()
                .unwrap_or_else(|| "unknown signer".to_owned())
        });

    let verdict = if has(&reasons, Verdict::Malicious) {
        Verdict::Malicious
    } else if has(&reasons, Verdict::Suspicious)
        && (trusted.is_none() || !incomplete.is_empty() || unpack_limit(result).is_some())
    {
        Verdict::Suspicious
    } else if incomplete.is_empty() {
        Verdict::Clean
    } else {
        Verdict::Unknown
    };
    if let Some(signer) = &trusted {
        reasons.push(reason(
            "signature.trusted",
            Verdict::Clean,
            format!("signed with the trusted key {signer}"),
        ));
    }
    reasons.extend(incomplete);
    // The reasons for the verdict come first. The sort keeps the rule order.
    reasons.sort_by_key(|r| r.verdict != verdict);
    reasons.truncate(MAX_REASONS);
    VerdictTrace {
        verdict,
        reasons,
        trusted_signature: trusted,
    }
}

/// Verdict for a run without a result.
#[must_use]
pub fn failed_run(message: &str) -> VerdictTrace {
    VerdictTrace {
        verdict: Verdict::Unknown,
        reasons: vec![reason(
            "run.failed",
            Verdict::Unknown,
            format!("the analysis failed: {message}"),
        )],
        trusted_signature: None,
    }
}

fn detections(result: &StaticRunResult, context: RunContext<'_>) -> Vec<RuleReason> {
    let mut reasons: Vec<RuleReason> = result
        .clamav_hits
        .iter()
        .map(|name| {
            reason(
                &format!("clamav.{name}"),
                Verdict::Malicious,
                format!("ClamAV detection {name}"),
            )
        })
        .collect();
    reasons.extend(result.yara_hits.iter().filter_map(|hit| {
        let id = format!("yara.{}.{}", hit.namespace, hit.rule);
        let message = format!("YARA rule {} matches {}", hit.rule, hit.path);
        Some(reason(&id, verdict_for(hit.severity_hint)?, message))
    }));
    reasons.extend(result.script_findings.iter().filter_map(|finding| {
        let (id, action) = script_rule(finding.rule);
        let verdict = verdict_for(finding.severity)?;
        if verdict == Verdict::Suspicious && downloads_from_own_host(finding, context.source_host) {
            return None;
        }
        let message = format!("{}:{} {action}", finding.path, finding.line);
        Some(reason(id, verdict, message))
    }));
    if let Some(file_type) = &result.file_type
        && file_type.format == BinaryFormat::Elf
        && file_type.packed
    {
        reasons.push(reason(
            "elf.packed",
            Verdict::Suspicious,
            "the executable code is packed".to_owned(),
        ));
    }
    if let Some(file) = result.unpacked.iter().find(|file| file.packed) {
        reasons.push(reason(
            "elf.packed",
            Verdict::Suspicious,
            format!("the executable code of {} is packed", file.path),
        ));
    }
    if let Some(hit) = unpack_limit(result) {
        reasons.push(reason(
            "run.limit_reached",
            Verdict::Suspicious,
            format!(
                "an unpack limit stopped the analysis of {}, so some files were not checked",
                hit.subject
            ),
        ));
    }
    reasons.sort_by_key(|r| r.verdict != Verdict::Malicious);
    reasons
}

/// Returns a limit that left files without a check.
fn unpack_limit(result: &StaticRunResult) -> Option<&LimitHit> {
    result.limits.iter().find(|hit| {
        matches!(
            hit.limit,
            Limit::MaxDepth | Limit::MaxBytes | Limit::MaxFiles
        )
    })
}

/// Reasons that make a `clean` verdict impossible.
fn incomplete_reasons(result: &StaticRunResult, context: RunContext<'_>) -> Vec<RuleReason> {
    let mut reasons = Vec::new();
    let mut unknown = |id: &str, message: String| {
        reasons.push(reason(id, Verdict::Unknown, message));
    };
    // Each tool blocks `clean`, unless it only gives information. Thus, a new
    // tool or a new limit cannot give a wrong `clean` verdict.
    let is_necessary =
        |tool: &str| !INFORMATION_TOOLS.contains(&tool) && (tool != "yr" || context.yara_expected);
    let mut tools: Vec<&str> = Vec::new();
    for error in &result.tool_errors {
        if is_necessary(&error.tool) && !tools.contains(&error.tool.as_str()) {
            tools.push(&error.tool);
            unknown(
                "run.scan_incomplete",
                format!("{} did not check all data: {}", error.tool, error.message),
            );
        }
    }
    for hit in &result.limits {
        match hit.limit {
            Limit::ToolTimeout if is_necessary(&hit.subject) => unknown(
                "run.scan_incomplete",
                format!("{} reached its time limit", hit.subject),
            ),
            Limit::ResultSize => unknown(
                "run.scan_incomplete",
                "the results were too large, so some are missing".to_owned(),
            ),
            // The other limits support `suspicious`.
            _ => {}
        }
    }
    if context.yara_incomplete {
        unknown(
            "run.scan_incomplete",
            "the rules of a configured YARA source are missing".to_owned(),
        );
    }
    match &result.file_type {
        None => unknown(
            "run.unsupported_type",
            "the file type is not known".to_owned(),
        ),
        Some(file_type) => {
            let mime = file_type.mime.as_str();
            if is_container(mime) {
                if result.unpacked.is_empty() {
                    unknown(
                        "run.not_unpacked",
                        format!("no tool could unpack the {mime} file"),
                    );
                }
            } else if file_type.format == BinaryFormat::Other && !is_script(mime) {
                unknown(
                    "run.unsupported_type",
                    format!("there is no analysis for the file type {mime}"),
                );
            }
        }
    }
    reasons
}

fn is_script(mime: &str) -> bool {
    mime == "text/x-shellscript"
        || mime
            .strip_prefix("text/x-")
            .or_else(|| mime.strip_prefix("application/x-"))
            .is_some_and(|name| {
                ["python", "script.python", "perl"]
                    .iter()
                    .any(|language| name.starts_with(language))
            })
}

fn verdict_for(severity: Severity) -> Option<Verdict> {
    match severity {
        Severity::Info => None,
        Severity::Suspicious => Some(Verdict::Suspicious),
        Severity::Malicious => Some(Verdict::Malicious),
    }
}

/// An install script often downloads its files from its own host.
fn downloads_from_own_host(finding: &ScriptFinding, source_host: Option<&str>) -> bool {
    finding.rule == ScriptRule::DownloadExecute
        && !finding.hosts.is_empty()
        && source_host.is_some_and(|source| {
            finding
                .hosts
                .iter()
                .all(|host| host.eq_ignore_ascii_case(source))
        })
}

fn script_rule(rule: ScriptRule) -> (&'static str, &'static str) {
    match rule {
        ScriptRule::DownloadExecute => {
            ("script.download_execute", "downloads a file and starts it")
        }
        ScriptRule::DecodeExecute => ("script.decode_execute", "decodes hidden data and starts it"),
        ScriptRule::ServiceCreate => (
            "script.service_create",
            "makes a service or a scheduled task",
        ),
        ScriptRule::CredentialRead => ("script.credential_read", "reads a credential file"),
    }
}

fn reason(rule_id: &str, verdict: Verdict, message: String) -> RuleReason {
    RuleReason {
        rule_id: rule_id.to_owned(),
        verdict,
        message,
    }
}
