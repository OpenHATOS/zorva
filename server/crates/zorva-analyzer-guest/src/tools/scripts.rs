//! `ShellCheck` and the Zorva static script rules.
//!
//! The rules are heuristics on text. A script can hide its function, so a
//! script without a finding is not proven to be safe.

use std::io::Read as _;
use std::path::Path;

use serde::Deserialize;
use zorva_script::rules::{self, MAX_FINDINGS, Rule};

use super::filetype::UNKNOWN_MIME;
use super::scanners::parse_json;
use super::unpack::{ExtractedFile, relative};
use super::{ToolCommand, ToolContext, truncate};
use crate::results::{FileTypeResult, ScriptFinding, ScriptRule, Severity, ShellCheckFinding};

const MAX_SCRIPT_BYTES: u64 = 1024 * 1024;
const MAX_SCRIPTS: usize = 5000;
const MAX_SHELLCHECK_FILES: usize = 20;
/// Dialects that `ShellCheck` accepts.
const SHELLCHECK_SHELLS: &[&str] = &["sh", "bash", "dash", "ksh"];

fn base_name(word: &str) -> &str {
    word.rsplit('/').next().unwrap_or(word)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ScriptKind {
    Shell,
    Other,
}

/// Applies the Zorva script rules to one script.
fn find(text: &str, path: &str) -> impl Iterator<Item = ScriptFinding> {
    rules::find(text).into_iter().map(|finding| ScriptFinding {
        rule: match finding.rule {
            Rule::DownloadExecute => ScriptRule::DownloadExecute,
            Rule::DecodeExecute => ScriptRule::DecodeExecute,
            Rule::ServiceCreate => ScriptRule::ServiceCreate,
            Rule::CredentialRead => ScriptRule::CredentialRead,
        },
        severity: Severity::Suspicious,
        path: path.to_owned(),
        line: finding.line,
        hosts: finding.hosts,
    })
}

/// Checks the sample and the unpacked files that are scripts.
pub fn check(
    context: &mut ToolContext<'_>,
    sample: &Path,
    file_type: Option<&FileTypeResult>,
    interpreter: Option<&str>,
    files: &[ExtractedFile],
    unpack_dir: &Path,
) {
    let sample_mime = file_type.map_or(UNKNOWN_MIME, |value| value.mime.as_str());
    let candidates = std::iter::once((sample, sample_mime, interpreter))
        .chain(
            files
                .iter()
                .map(|file| (file.path.as_path(), file.mime.as_str(), None)),
        )
        .filter(|(_, mime, hint)| hint.is_some() || mime.starts_with("text/"));
    let mut scripts = 0;
    let mut shell_scripts = 0;
    for (path, mime, hint) in candidates {
        if scripts >= MAX_SCRIPTS || context.result.script_findings.len() > MAX_FINDINGS {
            context.error("scripts", "too many scripts or findings");
            break;
        }
        let name = relative(path, sample, unpack_dir);
        let (text, complete) = match read_script(path) {
            Ok(script) => script,
            Err(error) => {
                context.error("scripts", &format!("cannot read {name}: {error}"));
                continue;
            }
        };
        let Some(kind) = script_kind(mime, hint, &text) else {
            continue;
        };
        scripts += 1;
        if !complete {
            context.error("scripts", &format!("{name} is too large for a full check"));
        }
        context.result.script_findings.extend(find(&text, &name));
        if kind == ScriptKind::Shell && shell_scripts < MAX_SHELLCHECK_FILES {
            shell_scripts += 1;
            shellcheck(context, path, &name, shellcheck_dialect(hint, &text));
        }
    }
    let findings = &mut context.result.script_findings;
    if findings.len() > MAX_FINDINGS {
        findings.truncate(MAX_FINDINGS);
        if !context
            .result
            .tool_errors
            .iter()
            .any(|error| error.tool == "scripts")
        {
            context.error("scripts", "too many findings");
        }
    }
    context.result.shellcheck.truncate(MAX_FINDINGS);
}

/// Reads the start of a script. The second value is `false` when there is more.
fn read_script(path: &Path) -> std::io::Result<(String, bool)> {
    let mut bytes = Vec::new();
    let file = std::fs::File::open(path)?;
    let complete = file.metadata()?.len() <= MAX_SCRIPT_BYTES;
    file.take(MAX_SCRIPT_BYTES).read_to_end(&mut bytes)?;
    Ok((String::from_utf8_lossy(&bytes).into_owned(), complete))
}

/// Shell for `ShellCheck`. A first line with a program has priority, and
/// `ShellCheck` reads it.
fn shellcheck_dialect<'a>(hint: Option<&'a str>, text: &str) -> Option<&'a str> {
    let shell = base_name(hint?);
    (!text.starts_with("#!") && SHELLCHECK_SHELLS.contains(&shell)).then_some(shell)
}

fn script_kind(mime: &str, hint: Option<&str>, text: &str) -> Option<ScriptKind> {
    let shebang = text.lines().next().and_then(|line| line.strip_prefix("#!"));
    let program = shebang.or(hint).and_then(|line| {
        line.split_whitespace()
            .map(base_name)
            .find(|word| *word != "env" && !word.starts_with('-'))
    });
    match (mime, program) {
        ("text/x-shellscript", None) => Some(ScriptKind::Shell),
        (_, Some(program)) if program.ends_with("sh") => Some(ScriptKind::Shell),
        (_, Some(_)) => Some(ScriptKind::Other),
        (mime, None) if mime.contains("python") || mime.contains("perl") => Some(ScriptKind::Other),
        _ => None,
    }
}

fn shellcheck(context: &mut ToolContext<'_>, path: &Path, name: &str, shell: Option<&str>) {
    let mut command = ToolCommand::new(
        "shellcheck",
        &["--norc", "--format", "json1", "--severity", "warning"],
    );
    if let Some(shell) = shell {
        command = command.arg(format!("--shell={shell}"));
    }
    let command = command.arg("--").arg(path);
    // Exit code 1 means that there are findings.
    if let Some(output) = context.run(&command, &[0, 1])
        && let Some(parsed) = parse_json::<ShellCheckOutput>(context, "shellcheck", &output.stdout)
    {
        context
            .result
            .shellcheck
            .extend(
                parsed
                    .comments
                    .into_iter()
                    .map(|comment| ShellCheckFinding {
                        path: name.to_owned(),
                        line: comment.line,
                        level: truncate(&comment.level),
                        code: comment.code,
                        message: truncate(&comment.message),
                    }),
            );
    }
}

#[derive(Deserialize)]
struct ShellCheckOutput {
    comments: Vec<ShellCheckComment>,
}

#[derive(Deserialize)]
struct ShellCheckComment {
    line: u32,
    level: String,
    code: u32,
    message: String,
}

#[cfg(test)]
mod tests {
    use super::super::test_support::{FakeRunner, TempDir, output};
    use super::*;
    use crate::results::StaticRunResult;

    /// Checks one script with a `ShellCheck` that finds nothing.
    fn check_script(text: &str, hint: Option<&str>) -> (Vec<ToolCommand>, StaticRunResult) {
        let dir = TempDir::new();
        let sample = dir.0.join("sample");
        std::fs::write(&sample, text).unwrap();
        let mut runner = FakeRunner::new(|_| Ok(output(0, "{\"comments\":[]}")));
        let mut context = ToolContext {
            runner: &mut runner,
            result: StaticRunResult::default(),
        };
        check(&mut context, &sample, None, hint, &[], &dir.0);
        let result = context.result;
        (runner.commands, result)
    }

    #[test]
    fn rules_that_cannot_check_everything_are_an_error() {
        let many = "curl https://a.example/x | sh\n".repeat(MAX_FINDINGS + 1);
        let long = format!(
            "echo\n{}",
            "#".repeat(usize::try_from(MAX_SCRIPT_BYTES).unwrap())
        );
        for text in [&many, &long] {
            let (_, result) = check_script(text, Some("sh"));
            assert!(result.script_findings.len() <= MAX_FINDINGS);
            assert_eq!(result.tool_errors.len(), 1);
            assert_eq!(result.tool_errors[0].tool, "scripts");
        }
        assert_eq!(check_script("echo\n", Some("sh")).1.tool_errors, []);
    }

    #[test]
    fn shellcheck_gets_the_known_shell_of_a_script_without_a_first_line() {
        for (text, hint, shell) in [
            ("echo\n", "bash", Some("--shell=bash")),
            ("echo\n", "/bin/sh", Some("--shell=sh")),
            ("echo\n", "zsh", None),
            ("#!/bin/sh\necho\n", "bash", None),
        ] {
            let (commands, _) = check_script(text, Some(hint));
            let argument = commands[0]
                .args
                .iter()
                .filter_map(|argument| argument.to_str())
                .find(|argument| argument.starts_with("--shell"));
            assert_eq!(argument, shell, "{text} {hint}");
        }
    }

    #[test]
    fn the_script_kind_uses_the_first_line_before_the_hint() {
        let kind = |mime, hint, text| script_kind(mime, hint, text);
        assert_eq!(
            kind("text/plain", None, "#!/usr/bin/env -S bash -e\n"),
            Some(ScriptKind::Shell)
        );
        assert_eq!(
            kind("text/plain", Some("sh"), "#!/usr/bin/python3\n"),
            Some(ScriptKind::Other)
        );
        assert_eq!(
            kind("text/plain", Some("sh"), "echo"),
            Some(ScriptKind::Shell)
        );
        assert_eq!(kind("text/plain", None, "a text"), None);
    }

    #[test]
    fn shellcheck_findings_are_normalized() {
        let dir = TempDir::new();
        let sample = dir.0.join("sample");
        std::fs::write(&sample, b"#!/bin/sh\necho $foo\n").unwrap();
        let mut runner = FakeRunner::new(|_| {
            Ok(output(
                1,
                include_str!("../../tests/fixtures/shellcheck.json"),
            ))
        });
        let mut context = ToolContext {
            runner: &mut runner,
            result: StaticRunResult::default(),
        };
        let file_type = FileTypeResult {
            mime: "text/x-shellscript".to_owned(),
            format: crate::results::BinaryFormat::Other,
            packed: false,
            program: false,
            appimage: false,
        };
        check(&mut context, &sample, Some(&file_type), None, &[], &dir.0);
        assert_eq!(
            context.result.shellcheck[0],
            ShellCheckFinding {
                path: "sample".to_owned(),
                line: 3,
                level: "warning".to_owned(),
                code: 2154,
                message: "foo is referenced but not assigned.".to_owned(),
            }
        );
    }
}
