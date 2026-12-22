//! `zorva-cli run-script`: downloads a script one time, checks it, and starts the same bytes.
//!
//! The script stays in memory until the decision. Thus the command leaves no file when the
//! user stops it before the start.

mod decide;
mod download;
mod start;

use std::ffi::OsString;
use std::io::{BufRead as _, BufReader, Write as _};
use std::time::Duration;

use base64::{Engine as _, engine::general_purpose::STANDARD};
use nix::sys::termios::{FlushArg, tcflush};
use reqwest::Url;
use sha2::{Digest as _, Sha256};
use tokio::time::{Instant, timeout, timeout_at};
use zorva_core::deep_scan::{ScriptDownload, Sha256Hex, UnknownScriptAction, Verdict};
use zorva_ipc::LocalServiceClient;
use zorva_ipc::scripts::{ScriptAnswer, ScriptList, ScriptSubmission};
use zorva_script::{interpreter, rules};

use self::decide::{Decision, Facts, decide};
use crate::CliError;

/// Exit code when the script did not start, as in a shell.
const NOT_STARTED: u8 = 126;
/// Time between two questions for the verdict.
const POLL: Duration = Duration::from_secs(3);
/// The local rules examine this part of the script, as the analysis service does.
const MAX_RULE_BYTES: usize = 1024 * 1024;
const MAX_SHOWN_FINDINGS: usize = 20;

/// Arguments of `zorva-cli run-script`.
#[derive(Debug, clap::Args)]
pub struct RunScriptArgs {
    /// Interpreter, for example `bash`. The default is the first line of the script, then `sh`.
    #[arg(long, value_name = "NAME")]
    pub shell: Option<String>,
    /// Do not ask when the script is on an allow list or has the verdict `clean`.
    #[arg(long)]
    pub yes: bool,
    /// Address of the script.
    pub url: String,
    /// Arguments for the script, after `--`.
    #[arg(last = true)]
    pub args: Vec<OsString>,
}

/// Text for the user. Standard output is only for the script.
fn show(text: &str) {
    eprintln!("{}", printable(text));
}

/// Removes characters that can change the terminal, the order of the text or the lines.
fn printable(text: &str) -> String {
    text.chars()
        .map(|c| match c {
            '\u{061c}'
            | '\u{200b}'..='\u{200f}'
            | '\u{2028}'..='\u{202e}'
            | '\u{2060}'..='\u{2069}'
            | '\u{feff}' => '?',
            c if c.is_control() => '?',
            c => c,
        })
        .collect()
}

/// Downloads, checks and starts a script. Returns the exit code.
pub(crate) async fn run(client: &LocalServiceClient, args: RunScriptArgs) -> Result<u8, CliError> {
    let url: Url = args
        .url
        .parse()
        .map_err(|_| CliError::InvalidArgs("the address of the script is not valid".to_owned()))?;
    let content = download::download(&url).await.map_err(|error| {
        CliError::InvalidArgs(printable(&format!("cannot download the script: {error}")))
    })?;
    let interpreter = interpreter::select(args.shell.as_deref(), &content)
        .map_err(|error| CliError::InvalidArgs(printable(&error)))?;
    let sha256: Sha256Hex = Sha256::digest(&content)
        .iter()
        .fold(String::new(), |text, byte| format!("{text}{byte:02x}"))
        .parse()
        .map_err(|_| CliError::InvalidArgs("cannot calculate the hash".to_owned()))?;
    let name = file_name(&url);
    show(&format!(
        "Downloaded {name} ({}) sha256 {sha256}",
        size(content.len())
    ));

    let mut facts = examine(client, &args, &content, &sha256).await;
    let good = facts.list == ScriptList::Allow || facts.verdict == Some(Verdict::Clean);
    if good && !is_default_interpreter(&interpreter, &content) {
        show(&format!(
            "The good result is for the interpreter that the script selects. It does not apply to {}.",
            interpreter.join(" ")
        ));
        show_findings(&content);
        facts.list = ScriptList::None;
        facts.verdict = None;
    }
    let refuse = |reason: &str| {
        show(&format!("Blocked: {reason}. The script did not start."));
        Ok(NOT_STARTED)
    };
    match decide(facts, args.yes) {
        Decision::Refuse(reason) => return refuse(reason),
        Decision::Start => {}
        Decision::Ask => match ask(&interpreter.join(" ")) {
            Ok(true) => {}
            Ok(false) => {
                show("The script did not start.");
                return Ok(NOT_STARTED);
            }
            Err(_) => return refuse("a person must answer a question, and there is no terminal"),
        },
    }
    match start::start(&interpreter, &name, &content, &args.args).await {
        Ok(code) => Ok(code),
        Err(error) => {
            let program = interpreter.first().map_or("", String::as_str);
            show(&format!("Cannot start the script with {program}: {error}"));
            Ok(NOT_STARTED)
        }
    }
}

/// Tells if the analysis starts the script with the same interpreter. The analysis does not
/// know the option of the user, because its result is for the complete organization.
fn is_default_interpreter(selected: &[String], content: &[u8]) -> bool {
    let Ok(default) = interpreter::select(None, content) else {
        return false;
    };
    // An option such as `-n` in the first line changes what the script does.
    let has_option = match default.as_slice() {
        [_] => false,
        [_, name] => name.contains(char::is_whitespace) || interpreter::program(&default) != name,
        _ => true,
    };
    let name = |argv: &[String]| {
        let program = interpreter::program(argv);
        program.rsplit('/').next().unwrap_or(program).to_owned()
    };
    selected == default || !has_option && name(selected) == name(&default)
}

/// Reads the lists, gets a verdict if the policy permits it, and shows the results.
async fn examine(
    client: &LocalServiceClient,
    args: &RunScriptArgs,
    content: &[u8],
    sha256: &Sha256Hex,
) -> Facts {
    let Ok(check) = client.check_script(sha256.clone()).await else {
        show("The Zorva agent did not answer, so the lists and the policy are not known.");
        show_findings(content);
        return Facts {
            list: ScriptList::None,
            verdict: None,
            unknown: UnknownScriptAction::AskUser,
        };
    };
    let note = check
        .note
        .as_ref()
        .map_or_else(String::new, |note| format!(" ({note})"));
    let mut verdict = None;
    match check.list {
        ScriptList::Deny => show(&format!("The script is on the deny list{note}.")),
        ScriptList::Allow => show(&format!("The script is on the allow list{note}.")),
        ScriptList::None => {
            if check.can_submit {
                verdict = analyse(client, args, content, sha256, check.wait_secs).await;
            } else {
                show("The script is on no list.");
            }
            if matches!(verdict, None | Some(Verdict::Unknown | Verdict::Suspicious)) {
                show_findings(content);
            }
        }
    }
    Facts {
        list: check.list,
        verdict,
        unknown: check.unknown_script,
    }
}

/// Sends the script to the server and waits for the verdict.
async fn analyse(
    client: &LocalServiceClient,
    args: &RunScriptArgs,
    content: &[u8],
    sha256: &Sha256Hex,
    wait_secs: u32,
) -> Option<Verdict> {
    let wait = Duration::from_secs(u64::from(wait_secs));
    let limit = if wait_secs < 120 {
        format!("{wait_secs} seconds")
    } else {
        format!("{} minutes", wait_secs / 60)
    };
    show(&format!(
        "The script is on no list. Your organization analyses it now. Waiting for a verdict \
         (up to {limit})…"
    ));
    let submission = ScriptSubmission {
        sha256: sha256.clone(),
        content_b64: STANDARD.encode(content),
        source_url: Some(args.url.clone()),
    };
    let end = Instant::now() + wait;
    let mut answer = match timeout_at(end, client.submit_script(&submission)).await {
        Ok(Ok(ScriptAnswer::NotSent { reason })) => {
            show(&format!("The analysis is not possible: {reason}."));
            return None;
        }
        Ok(Ok(answer)) => answer,
        // The agent continues after a time limit of the connection.
        Ok(Err(_)) | Err(_) => ScriptAnswer::Waiting,
    };
    loop {
        if let ScriptAnswer::Verdict { verdict, downloads } = answer {
            show_verdict(verdict, &downloads);
            return Some(verdict);
        }
        let now = Instant::now();
        if now >= end {
            show("There is no verdict yet.");
            return None;
        }
        tokio::time::sleep(POLL.min(end - now)).await;
        // The last question is at the end of the wait, so it has its own short limit.
        answer = match timeout(POLL, client.script_verdict(sha256.clone())).await {
            Ok(Ok(answer)) => answer,
            Ok(Err(_)) | Err(_) => ScriptAnswer::Waiting,
        };
    }
}

fn show_verdict(verdict: Verdict, downloads: &[ScriptDownload]) {
    let name = match verdict {
        Verdict::Clean => "clean",
        Verdict::Suspicious => "suspicious",
        Verdict::Malicious => "malicious",
        Verdict::Unknown => "unknown",
    };
    let files = match downloads.len() {
        0 => String::new(),
        1 => " In the analysis, the script downloaded 1 file:".to_owned(),
        count => format!(" In the analysis, the script downloaded {count} files:"),
    };
    show(&format!("Verdict: {name}.{files}"));
    for download in downloads {
        show(&format!("  {}  sha256 {}", download.url, download.sha256));
    }
}

/// Shows the result of the local rules. They do not decide.
fn show_findings(content: &[u8]) {
    let part = &content[..content.len().min(MAX_RULE_BYTES)];
    let findings = rules::find(&String::from_utf8_lossy(part));
    if part.len() < content.len() {
        show("The local rules examined only the first 1 MiB of the script.");
    }
    if findings.is_empty() {
        show("The local rules found nothing. This does not prove that the script is safe.");
        return;
    }
    show("The local rules found this:");
    for finding in findings.iter().take(MAX_SHOWN_FINDINGS) {
        let text = match finding.rule {
            rules::Rule::DownloadExecute => "downloads a file and starts it",
            rules::Rule::DecodeExecute => "decodes hidden data and starts it",
            rules::Rule::ServiceCreate => "makes a program that starts automatically",
            rules::Rule::CredentialRead => "reads a file with credentials",
        };
        let hosts = if finding.hosts.is_empty() {
            String::new()
        } else {
            format!(" (from {})", finding.hosts.join(", "))
        };
        show(&format!("  line {}: {text}{hosts}", finding.line));
    }
    if findings.len() > MAX_SHOWN_FINDINGS {
        show(&format!(
            "  and {} more",
            findings.len() - MAX_SHOWN_FINDINGS
        ));
    }
}

/// Asks the user in the terminal. The standard input is for the script.
fn ask(interpreter: &str) -> std::io::Result<bool> {
    let mut terminal = std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .open("/dev/tty")?;
    let question = printable(&format!("Start the script now with {interpreter}? [y/N] "));
    // Text from before the question is not an answer to it.
    tcflush(&terminal, FlushArg::TCIFLUSH)?;
    terminal.write_all(question.as_bytes())?;
    let mut answer = String::new();
    BufReader::new(terminal).read_line(&mut answer)?;
    Ok(matches!(
        answer.trim().to_ascii_lowercase().as_str(),
        "y" | "yes"
    ))
}

/// Returns a safe file name from the address.
fn file_name(url: &Url) -> String {
    let name: String = url
        .path_segments()
        .and_then(|mut segments| segments.next_back())
        .unwrap_or_default()
        .chars()
        .filter(|c| c.is_ascii_alphanumeric() || "._-".contains(*c))
        .take(64)
        .collect();
    let name = name.trim_start_matches(['.', '-']);
    if name.is_empty() {
        "script".to_owned()
    } else {
        name.to_owned()
    }
}

fn size(bytes: usize) -> String {
    if bytes < 1024 {
        format!("{bytes} bytes")
    } else {
        format!("{}.{} KiB", bytes / 1024, bytes % 1024 * 10 / 1024)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_file_name_has_no_unsafe_characters() {
        for (url, name) in [
            ("https://a.example/dir/install.sh?x=1", "install.sh"),
            ("https://a.example/", "script"),
            ("https://a.example/..%2f..%2fetc", "2f..2fetc"),
            ("https://a.example/-c", "c"),
            ("https://a.example/.%1b[2J", "1b2J"),
        ] {
            assert_eq!(file_name(&url.parse().unwrap()), name, "{url}");
        }
        assert_eq!(
            file_name(&format!("https://a/{}", "a".repeat(99)).parse().unwrap()).len(),
            64
        );
    }

    #[test]
    fn a_result_is_only_for_the_interpreter_of_the_script() {
        for (script, selected, expected) in [
            ("#!/bin/bash\n", "bash", true),
            ("#!/usr/bin/env bash\n", "/usr/bin/bash", true),
            ("echo", "sh", true),
            ("echo", "bash", false),
            ("#!/bin/true\n", "sh", false),
            // The analysis only reads this script. It does not start it.
            ("#!/bin/bash -n\n", "bash", false),
            ("#!/usr/bin/env -S bash -n\n", "bash", false),
            ("#!/usr/bin/env bash -n\n", "bash", false),
        ] {
            let script = script.as_bytes();
            let found = is_default_interpreter(&[selected.to_owned()], script);
            assert_eq!(found, expected, "{script:?} {selected}");
            // Without the option, both use the first line.
            let default = interpreter::select(None, script).unwrap();
            assert!(is_default_interpreter(&default, script));
        }
    }

    #[test]
    fn sizes_have_a_short_text() {
        assert_eq!(size(900), "900 bytes");
        assert_eq!(size(12_700), "12.4 KiB");
    }
}
