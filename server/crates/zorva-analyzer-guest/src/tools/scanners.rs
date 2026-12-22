//! YARA-X, `ClamAV`, capa and FLOSS.

use std::path::{Path, PathBuf};

use serde::Deserialize;
use serde::de::DeserializeOwned;
use serde_json::Value;

use super::unpack::relative;
use super::{ToolCommand, ToolContext, truncate};
use crate::results::{CapaResult, Capability, FlossResult, Severity, YaraHit};

const MAX_FLOSS_STRINGS: usize = 1000;
/// With its default limits, `clamscan` skips a file above 100 MB and does not
/// say so. The limits of the run replace them: 2000 MB is the largest file size
/// that `clamscan` accepts, and the time limit is that of the tool.
const CLAMSCAN_OPTIONS: &[&str] = &[
    "--recursive",
    "--no-summary",
    "--infected",
    "--max-filesize=2000M",
    "--max-scansize=4000M",
    "--pcre-max-filesize=2000M",
    "--max-files=20000",
    "--max-recursion=20",
    "--max-scantime=0",
    "--alert-exceeds-max=yes",
    "--alert-encrypted=yes",
];
/// These alerts are not malware. They show data that `clamscan` did not scan.
const NOT_SCANNED_ALERTS: &[&str] = &["Heuristics.Limits.Exceeded", "Heuristics.Encrypted"];

/// Scans the sample and the unpacked files with each YARA rule source.
///
/// Each directory below `rules_dir` is one source and gives the namespace. The
/// sources have separate scans, because one invalid rule stops a scan and the
/// JSON output has no namespace.
pub fn yara(context: &mut ToolContext<'_>, rules_dir: &Path, sample: &Path, unpack_dir: &Path) {
    let sources = match rule_sources(rules_dir) {
        Ok(sources) if !sources.is_empty() => sources,
        _ => {
            context.error("yr", "no YARA rules are available");
            return;
        }
    };
    for source in sources {
        let namespace = source
            .file_name()
            .map_or_default(|name| truncate(&name.to_string_lossy()));
        for (target, recursive) in [(sample, false), (unpack_dir, true)] {
            if !has_files(target) {
                continue;
            }
            let mut command =
                ToolCommand::new("yr", &["scan", "--output-format", "json", "--print-tags"])
                    .arg("--disable-warnings")
                    .arg("--disable-console-logs");
            if recursive {
                command = command.arg("--recursive");
            }
            let command = command.arg("--").arg(&source).arg(target);
            let Some(output) = context.run(&command, &[0]) else {
                continue;
            };
            let Some(parsed) = parse_json::<YaraOutput>(context, "yr", &output.stdout) else {
                continue;
            };
            context
                .result
                .yara_hits
                .extend(parsed.matches.into_iter().map(|hit| YaraHit {
                    rule: truncate(&hit.rule),
                    namespace: namespace.clone(),
                    severity_hint: severity(&hit.tags),
                    tags: hit.tags.iter().map(|tag| truncate(tag)).collect(),
                    path: relative(&hit.file, sample, unpack_dir),
                }));
        }
    }
}

fn rule_sources(rules_dir: &Path) -> std::io::Result<Vec<PathBuf>> {
    let mut sources = Vec::new();
    for entry in std::fs::read_dir(rules_dir)? {
        let entry = entry?;
        if entry.file_type()?.is_dir() {
            sources.push(entry.path());
        }
    }
    sources.sort();
    Ok(sources)
}

fn has_files(target: &Path) -> bool {
    target.is_file() || std::fs::read_dir(target).is_ok_and(|mut entries| entries.next().is_some())
}

fn severity(tags: &[String]) -> Severity {
    let has = |name: &str| tags.iter().any(|tag| tag.eq_ignore_ascii_case(name));
    if has("malicious") {
        Severity::Malicious
    } else if has("suspicious") {
        Severity::Suspicious
    } else {
        Severity::Info
    }
}

#[derive(Deserialize)]
struct YaraOutput {
    matches: Vec<YaraMatch>,
}

#[derive(Deserialize)]
struct YaraMatch {
    rule: String,
    file: PathBuf,
    #[serde(default)]
    tags: Vec<String>,
}

/// Scans the sample and the unpacked files with `ClamAV`.
pub fn clamav(
    context: &mut ToolContext<'_>,
    database_dir: &Path,
    sample: &Path,
    unpack_dir: &Path,
) {
    let mut command = CLAMSCAN_OPTIONS
        .iter()
        .fold(ToolCommand::new("clamscan", &[]), |command, option| {
            command.arg(*option)
        })
        // The guest has unpacked the archives and applied its limits.
        .arg("--database")
        .arg(database_dir)
        .arg(sample);
    if has_files(unpack_dir) {
        command = command.arg(unpack_dir);
    }
    // Exit code 1 means that a signature matched.
    if let Some(output) = context.run(&command, &[0, 1]) {
        let (not_scanned, mut names): (Vec<_>, Vec<_>) =
            parse_clamav(&output.stdout).into_iter().partition(|name| {
                NOT_SCANNED_ALERTS
                    .iter()
                    .any(|prefix| name.starts_with(prefix))
            });
        for name in not_scanned {
            context.error("clamscan", &format!("some data was not scanned: {name}"));
        }
        names.sort();
        names.dedup();
        context.result.clamav_hits = names;
    }
}

fn parse_clamav(stdout: &[u8]) -> Vec<String> {
    String::from_utf8_lossy(stdout)
        .lines()
        .filter_map(|line| line.strip_suffix(" FOUND"))
        // A file name can contain a colon, but a signature name cannot
        // contain a space.
        .filter_map(|line| line.rsplit_once(": "))
        .map(|(_, name)| truncate(name))
        .collect()
}

/// Finds the capabilities of an executable with capa.
pub fn capa(context: &mut ToolContext<'_>, sample: &Path) {
    let command = ToolCommand::new("capa", &["--json", "--quiet", "--"]).arg(sample);
    if let Some(output) = context.run(&command, &[0])
        && let Some(parsed) = parse_json::<Value>(context, "capa", &output.stdout)
    {
        context.result.capa = Some(normalize_capa(&parsed));
    }
}

fn normalize_capa(output: &Value) -> CapaResult {
    let text = |value: &Value| value.as_str().map(truncate);
    let capabilities = output["rules"]
        .as_object()
        .into_iter()
        .flatten()
        .filter(|(_, rule)| rule["meta"]["lib"] != Value::Bool(true))
        .map(|(name, rule)| Capability {
            name: truncate(name),
            namespace: text(&rule["meta"]["namespace"]),
            attack: rule["meta"]["attack"]
                .as_array()
                .into_iter()
                .flatten()
                .filter_map(|technique| text(&technique["id"]))
                .collect(),
        })
        .collect();
    CapaResult { capabilities }
}

/// Finds the strings of an executable with FLOSS.
pub fn floss(context: &mut ToolContext<'_>, sample: &Path) {
    let command = ToolCommand::new("floss", &["--json", "--quiet", "--"]).arg(sample);
    if let Some(output) = context.run(&command, &[0])
        && let Some(parsed) = parse_json::<FlossOutput>(context, "floss", &output.stdout)
    {
        let strings = parsed.strings;
        context.result.floss = Some(FlossResult {
            static_strings: normalize_strings(strings.static_strings),
            stack_strings: normalize_strings(strings.stack_strings),
            tight_strings: normalize_strings(strings.tight_strings),
            decoded_strings: normalize_strings(strings.decoded_strings),
        });
    }
}

fn normalize_strings(strings: Vec<FlossString>) -> Vec<String> {
    strings
        .into_iter()
        .take(MAX_FLOSS_STRINGS)
        .map(|value| truncate(&value.string))
        .collect()
}

#[derive(Deserialize)]
struct FlossOutput {
    strings: FlossStrings,
}

#[derive(Default, Deserialize)]
#[serde(default)]
#[expect(
    clippy::struct_field_names,
    reason = "the names are the JSON fields of FLOSS"
)]
struct FlossStrings {
    static_strings: Vec<FlossString>,
    stack_strings: Vec<FlossString>,
    tight_strings: Vec<FlossString>,
    decoded_strings: Vec<FlossString>,
}

#[derive(Deserialize)]
struct FlossString {
    string: String,
}

/// Parses tool output and records a tool error when it is not valid.
pub fn parse_json<T: DeserializeOwned>(
    context: &mut ToolContext<'_>,
    tool: &str,
    stdout: &[u8],
) -> Option<T> {
    match serde_json::from_slice(stdout) {
        Ok(value) => Some(value),
        Err(error) => {
            context.error(tool, &format!("invalid output: {error}"));
            None
        }
    }
}

#[cfg(test)]
mod tests {
    use super::super::ToolOutput;
    use super::super::test_support::{FakeRunner, TempDir, output};
    use super::*;
    use crate::results::StaticRunResult;

    fn with_output(
        code: i32,
        stdout: &'static str,
        check: impl FnOnce(&mut ToolContext<'_>),
    ) -> (StaticRunResult, Vec<ToolCommand>) {
        let mut runner = FakeRunner::new(move |_| Ok(output(code, stdout)));
        let mut context = ToolContext {
            runner: &mut runner,
            result: StaticRunResult::default(),
        };
        check(&mut context);
        let result = context.result;
        (result, runner.commands)
    }

    #[test]
    fn yara_reports_the_source_the_severity_and_the_file() {
        let dir = TempDir::new();
        let sample = dir.0.join("sample");
        std::fs::write(&sample, b"data").unwrap();
        for source in ["community", "zorva"] {
            std::fs::create_dir_all(dir.0.join("yara").join(source)).unwrap();
        }
        let json = include_str!("../../tests/fixtures/yara.json");
        let (result, commands) = with_output(0, json, |context| {
            yara(
                context,
                &dir.0.join("yara"),
                &sample,
                Path::new("/work/unpacked"),
            );
        });
        // The unpack directory does not exist, so each source has one scan.
        assert_eq!(commands.len(), 2);
        assert_eq!(result.yara_hits.len(), 2);
        assert_eq!(
            result.yara_hits[1],
            YaraHit {
                rule: "curl_pipe".to_owned(),
                namespace: "zorva".to_owned(),
                tags: vec!["suspicious".to_owned(), "linux".to_owned()],
                severity_hint: Severity::Suspicious,
                path: "0/in/s.sh".to_owned(),
            }
        );
    }

    #[test]
    fn a_broken_rule_source_does_not_hide_other_sources() {
        let dir = TempDir::new();
        let sample = dir.0.join("sample");
        std::fs::write(&sample, b"data").unwrap();
        for source in ["a-broken", "zorva"] {
            std::fs::create_dir_all(dir.0.join("yara").join(source)).unwrap();
        }
        let mut runner = FakeRunner::new(|command| {
            if command.args.iter().any(|arg| {
                Path::new(arg)
                    .file_name()
                    .is_some_and(|name| name == "a-broken")
            }) {
                Ok(ToolOutput {
                    stderr: b"error[E001]: syntax error".to_vec(),
                    ..output(1, "")
                })
            } else {
                Ok(output(0, include_str!("../../tests/fixtures/yara.json")))
            }
        });
        let mut context = ToolContext {
            runner: &mut runner,
            result: StaticRunResult::default(),
        };
        yara(
            &mut context,
            &dir.0.join("yara"),
            &sample,
            Path::new("/none"),
        );
        assert_eq!(context.result.yara_hits.len(), 1);
        assert!(
            context.result.tool_errors[0]
                .message
                .contains("syntax error")
        );
    }

    #[test]
    fn clamav_scans_large_files_and_reports_what_it_did_not_scan() {
        let (result, commands) = with_output(
            1,
            "/work/a: Eicar-Test FOUND\n\
             /work/b: Heuristics.Encrypted.Zip FOUND\n\
             /work/c: Heuristics.Limits.Exceeded.MaxFileSize FOUND\n",
            |context| {
                clamav(
                    context,
                    Path::new("/db"),
                    Path::new("/work/a"),
                    Path::new("/none"),
                );
            },
        );
        assert_eq!(result.clamav_hits, ["Eicar-Test"]);
        let tools: Vec<&str> = result.tool_errors.iter().map(|e| e.tool.as_str()).collect();
        assert_eq!(tools, ["clamscan", "clamscan"]);
        for option in [
            "--alert-encrypted=yes",
            "--alert-exceeds-max=yes",
            "--max-filesize=2000M",
            "--max-scansize=4000M",
            "--max-scantime=0",
        ] {
            assert!(commands[0].args.iter().any(|arg| arg == option), "{option}");
        }
    }

    #[test]
    fn missing_rules_are_an_error() {
        let (result, commands) = with_output(0, "", |context| {
            yara(
                context,
                Path::new("/none"),
                Path::new("/a"),
                Path::new("/b"),
            );
        });
        assert_eq!(commands, []);
        assert_eq!(result.tool_errors.len(), 1);
    }

    #[test]
    fn the_malicious_tag_wins() {
        let tags = ["suspicious".to_owned(), "Malicious".to_owned()];
        assert_eq!(severity(&tags), Severity::Malicious);
        assert_eq!(severity(&["linux".to_owned()]), Severity::Info);
    }

    #[test]
    fn clamav_names_are_unique_and_file_names_cannot_forge_them() {
        let text = include_str!("../../tests/fixtures/clamscan.txt");
        let (result, _) = with_output(1, text, |context| {
            clamav(context, Path::new("/db"), Path::new("/a"), Path::new("/b"));
        });
        assert_eq!(
            result.clamav_hits,
            ["Eicar-Test-Signature", "Zorva.Test.Curl.UNOFFICIAL"]
        );
    }

    #[test]
    fn a_clamav_failure_is_an_error_and_not_a_clean_scan() {
        let (result, _) = with_output(2, "", |context| {
            clamav(context, Path::new("/db"), Path::new("/a"), Path::new("/b"));
        });
        assert_eq!(result.tool_errors[0].tool, "clamscan");
    }

    #[test]
    fn capa_reports_rules_without_library_rules() {
        let json = include_str!("../../tests/fixtures/capa.json");
        let (result, _) = with_output(0, json, |context| capa(context, Path::new("/a")));
        assert_eq!(
            result.capa.unwrap().capabilities,
            [Capability {
                name: "create process on Windows".to_owned(),
                namespace: Some("host-interaction/process/create".to_owned()),
                attack: vec!["T1106".to_owned()],
            }]
        );
    }

    #[test]
    fn floss_reports_shortened_strings() {
        let json = include_str!("../../tests/fixtures/floss.json");
        let (result, _) = with_output(0, json, |context| floss(context, Path::new("/a")));
        let floss = result.floss.unwrap();
        assert_eq!(floss.static_strings, ["/lib64/ld-linux-x86-64.so.2"]);
        assert_eq!(floss.decoded_strings[0].chars().count(), 200);
    }

    #[test]
    fn invalid_json_is_an_error() {
        let (result, _) = with_output(0, "{", |context| floss(context, Path::new("/a")));
        assert_eq!(result.floss, None);
        assert_eq!(result.tool_errors[0].tool, "floss");
    }
}
