//! The part of a report that goes to the AI provider.
//!
//! The document has a fixed list of fields. A new field of the report stays on the host until
//! somebody adds it here. Text that can be a part of the sample, such as its strings, a script
//! in a command or the output of a tool, is not in the document.

use reqwest::Url;
use serde_json::{Value, json};
use zorva_core::deep_scan::{AnalysisReport, DynamicReport, ReportLimit, StaticReport, Verdict};

/// Maximum size of the document.
const MAX_DOCUMENT_BYTES: usize = 60 * 1024;
/// Maximum length of each list. The next number is for a document that is too large.
const LIST_LIMITS: [usize; 6] = [200, 100, 50, 20, 10, 5];
/// Replaces text that stays on the host.
const REMOVED: &str = "…";

/// Makes the document for the AI provider.
#[must_use]
pub fn document(report: &AnalysisReport) -> Value {
    let details: StaticReport = serde_json::from_value(report.details.clone()).unwrap_or_default();
    LIST_LIMITS
        .into_iter()
        .map(|limit| shortened_document(report.rule_verdict, &details, limit))
        .find(|document| document.to_string().len() <= MAX_DOCUMENT_BYTES)
        .unwrap_or_else(|| json!({ "rule_verdict": report.rule_verdict, "shortened": true }))
}

/// Takes the first entries of lists and remembers if it left some out.
struct Lists {
    limit: usize,
    shortened: bool,
}

impl Lists {
    fn take<T>(&mut self, list: &[T], entry: impl Fn(&T) -> Value) -> Vec<Value> {
        self.shortened |= list.len() > self.limit;
        list.iter().take(self.limit).map(entry).collect()
    }

    fn limits(&mut self, list: &[ReportLimit]) -> Vec<Value> {
        self.take(list, |hit| json!(hit.limit))
    }
}

fn shortened_document(rule_verdict: Verdict, details: &StaticReport, limit: usize) -> Value {
    let mut lists = Lists {
        limit,
        shortened: false,
    };
    let capabilities = details
        .capa
        .as_ref()
        .map_or(&[][..], |capa| &capa.capabilities);
    let mut document = json!({
        "rule_verdict": rule_verdict,
        "reasons": lists.take(&details.reasons, |reason| {
            // The message of an incomplete analysis can have the output of a tool.
            let detection = matches!(reason.verdict, Verdict::Malicious | Verdict::Suspicious);
            json!({
                "rule": reason.rule_id,
                "verdict": reason.verdict,
                "message": detection.then_some(&reason.message),
            })
        }),
        "file_type": details.file_type.as_ref().map(|kind| {
            json!({ "mime": kind.mime, "format": kind.format, "packed": kind.packed })
        }),
        "trusted_signature": details.trusted_signature.is_some(),
        "signatures": lists.take(&details.signatures, |check| {
            json!({ "kind": check.kind, "valid": check.valid, "trusted_key": check.trusted_key })
        }),
        "unpacked_files": details.unpacked.len(),
        "packed_files": details.unpacked.iter().filter(|file| file.packed).count(),
        "yara": lists.take(&details.yara, |hit| {
            json!({ "rule": hit.rule, "namespace": hit.namespace, "tags": hit.tags,
                "severity": hit.severity_hint })
        }),
        "clamav": lists.take(&details.clamav, |name| json!(name)),
        "capabilities": lists.take(capabilities, |capability| {
            json!({ "name": capability.name, "attack": capability.attack })
        }),
        "script_findings": lists.take(&details.script_findings, |finding| {
            json!({ "rule": finding.rule, "severity": finding.severity, "hosts": finding.hosts })
        }),
        "limits": lists.limits(&details.limits),
        "dynamic": details.dynamic.as_ref().map(|run| behavior(run, &mut lists)),
    });
    document["shortened"] = lists.shortened.into();
    document
}

fn behavior(run: &DynamicReport, lists: &mut Lists) -> Value {
    json!({
        "exit": run.exit,
        "network_profile": run.network_profile,
        "processes": lists.take(&run.processes, |process| {
            json!({ "pid": process.pid, "parent_pid": process.parent_pid, "uid": process.uid,
                "command": safe_command(&process.argv) })
        }),
        "changed_files": lists.take(&run.files, |file| {
            json!({ "path": file.path, "size": file.size, "sha256": file.sha256,
                "executable": file.executable })
        }),
        "persistence": lists.take(&run.persistence, |change| {
            json!({ "kind": change.kind, "path": change.path })
        }),
        "connections": lists.take(&run.connections, |connection| {
            json!({ "address": connection.address, "port": connection.port })
        }),
        "dns_names": lists.take(&run.dns_names, |name| json!(name)),
        "requests": lists.take(&run.requests, |request| {
            json!({ "method": request.method, "status": request.status, "size": request.size,
                "url": safe_url(&request.url).unwrap_or_else(|| REMOVED.to_owned()),
                "sha256": request.sha256 })
        }),
        "limits": lists.limits(&run.limits),
    })
}

/// Maximum number of arguments of a command.
const MAX_ARGUMENTS: usize = 20;

/// Removes the arguments that can be a secret or a part of the sample.
fn safe_command(argv: &[String]) -> Vec<String> {
    argv.iter()
        .take(MAX_ARGUMENTS)
        .enumerate()
        .map(|(index, argument)| {
            let plain = match index {
                0 => is_path(argument),
                // For example `enable` of `systemctl`.
                1 => {
                    (1..=20).contains(&argument.len())
                        && argument
                            .bytes()
                            .all(|b| b.is_ascii_lowercase() || b == b'-')
                }
                _ => false,
            };
            if plain {
                argument.clone()
            } else {
                safe_argument(argument)
            }
        })
        .collect()
}

fn safe_argument(argument: &str) -> String {
    let is_name = |text: &str| {
        !text.is_empty() && text.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
    };
    if let Some(long) = argument.strip_prefix("--") {
        let (name, value) = long
            .split_once('=')
            .map_or((long, false), |(name, _)| (name, true));
        return match (is_name(name) && name.len() <= 30, value) {
            (true, false) => argument.to_owned(),
            (true, true) => format!("--{name}={REMOVED}"),
            (false, _) => REMOVED.to_owned(),
        };
    }
    // A longer one can have a value, such as `-psecret`.
    let is_short_option = argument
        .strip_prefix('-')
        .is_some_and(|name| is_name(name) && name.len() <= 2);
    if is_short_option || argument.starts_with('/') && is_path(argument) {
        return argument.to_owned();
    }
    safe_url(argument).unwrap_or_else(|| REMOVED.to_owned())
}

fn is_path(text: &str) -> bool {
    !text.is_empty()
        && text
            .chars()
            .all(|c| c.is_alphanumeric() || "/._+-@:".contains(c))
}

/// Returns the scheme, the host and the path of an address.
fn safe_url(text: &str) -> Option<String> {
    let mut url: Url = text.parse().ok()?;
    if !matches!(url.scheme(), "http" | "https" | "ftp") {
        return None;
    }
    url.set_username("").ok()?;
    url.set_password(None).ok()?;
    url.set_query(None);
    url.set_fragment(None);
    Some(url.into())
}

#[cfg(test)]
mod tests {
    use serde_json::json;
    use zorva_core::deep_scan::Verdict;

    use super::*;

    fn report(details: Value) -> AnalysisReport {
        AnalysisReport {
            verdict: Verdict::Suspicious,
            rule_verdict: Verdict::Suspicious,
            ai_verdict: None,
            summary: "HIDDEN-summary".to_owned(),
            details,
        }
    }

    /// Text that starts with `HIDDEN` must stay on the host.
    fn full() -> AnalysisReport {
        report(json!({
            "reasons": [
                { "rule_id": "yara.x", "verdict": "malicious", "message": "SENT-reason" },
                { "rule_id": "SENT-id", "verdict": "unknown", "message": "HIDDEN-tool-output" }],
            "trusted_signature": "HIDDEN-signer", "image_version": "HIDDEN-image",
            "notes": ["HIDDEN-note"],
            "file_type": { "mime": "SENT-mime", "format": "elf", "packed": true },
            "unpacked": [{ "path": "HIDDEN-name", "size": 1, "sha256": "HIDDEN-hash", "depth": 1,
                "unpacker": "HIDDEN-tool", "packed": true }],
            "yara": [{ "rule": "SENT-rule", "namespace": "SENT-space", "tags": ["SENT-tag"],
                "severity_hint": "high", "path": "HIDDEN-path" }],
            "clamav": ["SENT-clamav"],
            "capa": { "capabilities": [{ "name": "SENT-capability", "namespace": "HIDDEN-ns",
                "attack": ["SENT-attack"] }] },
            "floss": { "static_strings": ["HIDDEN-static"], "stack_strings": ["HIDDEN-stack"],
                "tight_strings": ["HIDDEN-tight"], "decoded_strings": ["HIDDEN-decoded"] },
            "signatures": [{ "kind": "rpm", "path": "HIDDEN-path", "valid": true,
                "signer": "HIDDEN-signer", "trusted_key": false }],
            "shellcheck": [{ "path": "HIDDEN-path", "line": 1, "level": "error", "code": 1,
                "message": "HIDDEN-shellcheck" }],
            "script_findings": [{ "rule": "SENT-script", "severity": "high",
                "path": "HIDDEN-path", "line": 3, "hosts": ["SENT-host"] }],
            "limits": [{ "limit": "SENT-limit", "subject": "HIDDEN-subject" }],
            "tool_errors": [{ "tool": "HIDDEN-tool", "message": "HIDDEN-error" }],
            "a_new_field": "HIDDEN-new",
            "dynamic": {
                "image_version": "HIDDEN-image", "exit": "SENT-exit", "tracer": "HIDDEN-tracer",
                "network_profile": "simulated",
                "processes": [{ "pid": 1, "parent_pid": 0, "uid": 0,
                    "argv": ["/bin/SENT-program", "-c", "HIDDEN command", "HIDDENword"] }],
                "files": [{ "path": "/etc/SENT-file", "size": 1, "sha256": "SENT-hash",
                    "executable": true }],
                "persistence": [{ "kind": "SENT-kind", "path": "/etc/SENT-persistence" }],
                "connections": [{ "pid": 1, "address": "192.0.2.1", "port": 443 }],
                "dns_names": ["SENT-dns"],
                "requests": [{ "method": "GET", "status": 200, "size": 1, "sha256": "SENT-body",
                    "url": "https://HIDDEN-user:HIDDEN-password@example.org/SENT-path?t=HIDDEN-token#HIDDEN" }],
                "limits": [{ "limit": "SENT-run-limit", "subject": "HIDDEN-subject" }],
                "tool_errors": [{ "tool": "HIDDEN-tool", "message": "HIDDEN-error" }]
            }
        }))
    }

    #[test]
    fn the_document_has_only_the_permitted_fields() {
        let sent = document(&full()).to_string();
        assert!(!sent.contains("HIDDEN"), "{sent}");
        for name in [
            "reason",
            "id",
            "mime",
            "rule",
            "space",
            "tag",
            "clamav",
            "capability",
            "attack",
            "script",
            "host",
            "limit",
            "exit",
            "program",
            "file",
            "hash",
            "kind",
            "persistence",
            "dns",
            "path",
            "body",
            "run-limit",
        ] {
            assert!(sent.contains(&format!("SENT-{name}")), "{name}: {sent}");
        }
        assert!(sent.contains("\"rule_verdict\":\"suspicious\""), "{sent}");
    }

    #[test]
    fn strings_and_queries_do_not_leave_the_host() {
        for (argument, expected) in [
            ("-c", "-c"),
            ("--data", "--data"),
            ("--password=secret", "--password=…"),
            ("-psecret", "…"),
            ("/etc/cron.d/x", "/etc/cron.d/x"),
            ("/a b", "…"),
            ("https://u:p@a.example/x?key=1#2", "https://a.example/x"),
            ("Authorization: Bearer abc", "…"),
            ("rm -rf /", "…"),
            ("hunter2", "…"),
            ("", "…"),
        ] {
            assert_eq!(safe_argument(argument), expected, "{argument}");
        }
        assert_eq!(
            safe_command(&["/usr/bin/systemctl", "enable", "secret"].map(str::to_owned)),
            ["/usr/bin/systemctl", "enable", "…"]
        );
        assert_eq!(safe_command(&["my secret".to_owned()]), ["…"]);
    }

    #[test]
    fn the_document_has_a_size_limit() {
        let text = "é".repeat(200);
        let process = json!({ "pid": 1, "parent_pid": 1, "uid": 0,
            "argv": vec![format!("/{text}"); 100] });
        let request = json!({ "method": "GET", "url": format!("https://a.example/{text}"),
            "status": 200, "size": 1, "sha256": null });
        let reason = json!({ "rule_id": "a", "verdict": "malicious", "message": text });
        let sent = document(&report(json!({
            "reasons": vec![reason; 50],
            "clamav": vec![text.clone(); 1000],
            "dynamic": { "processes": vec![process; 1000], "requests": vec![request; 300],
                "dns_names": vec![text; 200] }
        })));
        assert!(sent.to_string().len() <= MAX_DOCUMENT_BYTES);
        assert_eq!(sent["shortened"], true);
        assert!(!sent["dynamic"]["processes"].as_array().unwrap().is_empty());
        assert_eq!(document(&full())["shortened"], false);
        // A list in an entry can also be too long.
        let finding = json!({ "rule": "a", "severity": "high", "path": "a", "line": 1,
            "hosts": vec!["a.example"; 20_000] });
        let sent = document(&report(json!({ "script_findings": [finding] })));
        assert_eq!(
            sent,
            json!({ "rule_verdict": "suspicious", "shortened": true })
        );
        // A report that this version cannot read gives only the verdict.
        let sent = document(&report(json!({ "clamav": "HIDDEN" })));
        assert!(!sent.to_string().contains("HIDDEN"));
    }
}
