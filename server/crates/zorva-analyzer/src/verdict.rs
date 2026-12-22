//! Verdict rules (RFC-0010 section 6.10).

use std::net::{IpAddr, Ipv4Addr};

use zorva_analyzer_guest::dynamic::results::{
    DynamicRunResult, PersistenceKind, SampleExit, Tracer,
};
use zorva_analyzer_guest::results::{
    BinaryFormat, Limit, LimitHit, ScriptFinding, ScriptRule, Severity, StaticRunResult,
};
use zorva_analyzer_guest::tools::unpack::is_container;
use zorva_core::deep_scan::{RuleReason, Verdict};

use crate::network::NetworkRecord;

const MAX_REASONS: usize = 50;
/// The guest agent prepares 24 documents. A program can compress a few files.
const MIN_ENCRYPTED_DOCUMENTS: u32 = 10;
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

/// End of the dynamic run of a sample.
#[derive(Debug)]
pub enum DynamicOutcome<'a> {
    /// The sample has a type that no VM can start, or its verdict is certain.
    NotNeeded,
    /// The service could not start the sample, with the reason.
    NotRun(String),
    /// The VM stopped without a result, with the reason.
    Stopped(String),
    /// The run ended with a result.
    Ran(&'a DynamicRunResult, &'a NetworkRecord),
}

/// Applies the verdict rules to the results of a sample.
///
/// A rule that supports `malicious` always wins. A trusted signature then
/// removes the effect of the `suspicious` rules. The verdict is `clean` only
/// when all necessary scans finished.
#[must_use]
pub fn score(
    result: &StaticRunResult,
    context: RunContext<'_>,
    dynamic: &DynamicOutcome<'_>,
) -> VerdictTrace {
    let mut reasons = detections(result, context);
    let mut incomplete = incomplete_reasons(result, context);
    let (behavior, dynamic_incomplete) = dynamic_reasons(result, dynamic);
    reasons.extend(behavior);
    reasons.sort_by_key(|r| r.verdict != Verdict::Malicious);
    incomplete.extend(dynamic_incomplete);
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

/// Applies the verdict rules to a sample without a dynamic run.
#[must_use]
pub fn score_static(result: &StaticRunResult, context: RunContext<'_>) -> VerdictTrace {
    score(result, context, &DynamicOutcome::NotNeeded)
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

/// Returns the detections of the dynamic run, and the reasons that make a
/// `clean` verdict impossible.
fn dynamic_reasons(
    result: &StaticRunResult,
    dynamic: &DynamicOutcome<'_>,
) -> (Vec<RuleReason>, Vec<RuleReason>) {
    let not_run = |message: &str| {
        let message = format!("the sample was not started: {message}");
        reason("dynamic.not_run", Verdict::Unknown, message)
    };
    let stopped = |message: &str| {
        let message = format!("the run of the sample stopped early: {message}");
        reason("dynamic.stopped_early", Verdict::Suspicious, message)
    };
    match dynamic {
        DynamicOutcome::NotNeeded => (Vec::new(), Vec::new()),
        DynamicOutcome::NotRun(message) => (Vec::new(), vec![not_run(message)]),
        DynamicOutcome::Stopped(message) => (vec![stopped(message)], Vec::new()),
        DynamicOutcome::Ran(run, network) => {
            let mut detections = behavior(result, run);
            let mut incomplete = Vec::new();
            let mut unknown = |message: String| {
                incomplete.push(reason("dynamic.incomplete", Verdict::Unknown, message));
            };
            if run.tracer == Tracer::None && !matches!(run.exit, SampleExit::NotStarted(_)) {
                unknown("no tracer recorded the sample until its end".to_owned());
            }
            for hit in &run.limits {
                unknown(format!("the run reached a limit of {}", hit.subject));
            }
            for hit in &network.limits {
                unknown(format!("the network reached the limit {}", hit.limit));
            }
            // A tracer that failed has no effect when the other one worked.
            for error in &run.tool_errors {
                if !matches!(error.tool.as_str(), "bpftrace" | "strace") {
                    unknown(format!("{} failed: {}", error.tool, error.message));
                }
            }
            match &run.exit {
                SampleExit::Code(_) => {}
                SampleExit::Signal(signal) => {
                    detections.push(stopped(&format!("signal {signal}")));
                }
                // A sample can wait until the analysis ends.
                SampleExit::TimeLimit => {
                    unknown("the sample still ran at the time limit".to_owned());
                }
                SampleExit::NotStarted(message) => incomplete.insert(0, not_run(message)),
            }
            (detections, incomplete)
        }
    }
}

fn behavior(result: &StaticRunResult, run: &DynamicRunResult) -> Vec<RuleReason> {
    let mut reasons = Vec::new();
    if run.encrypted_documents >= MIN_ENCRYPTED_DOCUMENTS {
        reasons.push(reason(
            "dynamic.encrypts_files",
            Verdict::Malicious,
            format!(
                "encrypted {} documents of the user",
                run.encrypted_documents
            ),
        ));
    }
    for change in &run.persistence {
        let (id, verdict) = match change.kind {
            PersistenceKind::Preload => ("dynamic.preload", Verdict::Malicious),
            // Many installers add a directory to `PATH`.
            PersistenceKind::ShellProfile => continue,
            _ => ("dynamic.persistence", Verdict::Suspicious),
        };
        let message = format!("changed {}, so a program starts again later", change.path);
        reasons.push(reason(id, verdict, message));
    }
    let known = result.floss.iter().flat_map(|floss| {
        [
            &floss.static_strings,
            &floss.stack_strings,
            &floss.tight_strings,
            &floss.decoded_strings,
        ]
        .into_iter()
        .flatten()
    });
    let known: Vec<IpAddr> = known.flat_map(|text| addresses(text)).collect();
    let connection = run.connections.iter().find(|connection| {
        known.contains(&connection.address) && !connection.address.is_loopback()
    });
    if let Some(connection) = connection {
        reasons.push(reason(
            "dynamic.known_address",
            Verdict::Suspicious,
            format!(
                "connected to {} port {}, which is an address in its own code",
                connection.address, connection.port
            ),
        ));
    }
    reasons
}

/// Finds the IP addresses in a text, also with a port after an IPv4 address.
fn addresses(text: &str) -> impl Iterator<Item = IpAddr> {
    text.split(|c: char| !(c.is_ascii_hexdigit() || matches!(c, '.' | ':')))
        .filter_map(|word| {
            let v4 = word.split(':').next().unwrap_or(word).trim_matches('.');
            v4.parse::<Ipv4Addr>()
                .map(IpAddr::V4)
                .or_else(|_| word.parse())
                .ok()
        })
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
