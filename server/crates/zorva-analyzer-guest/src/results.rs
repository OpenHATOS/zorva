//! Normalized results of the static tools.

use serde::{Deserialize, Serialize};

use crate::protocol::MAX_LINE_BYTES;

/// Maximum size of a serialized [`StaticRunResult`]. The difference to the line
/// limit is for the message around the result.
pub const MAX_RESULT_BYTES: usize = MAX_LINE_BYTES - 1024;
const MIN_KEPT_ENTRIES: usize = 100;

/// Normalized results of one static run.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct StaticRunResult {
    /// Type of the sample. `None` when `file` failed.
    pub file_type: Option<FileTypeResult>,
    /// Files from archives and installers.
    pub unpacked: Vec<UnpackedFile>,
    /// YARA-X matches.
    pub yara_hits: Vec<YaraHit>,
    /// Names of the `ClamAV` signatures that matched.
    pub clamav_hits: Vec<String>,
    /// Capabilities from capa.
    pub capa: Option<CapaResult>,
    /// Strings from FLOSS.
    pub floss: Option<FlossResult>,
    /// Package, Authenticode and detached signatures.
    pub signatures: Vec<SignatureCheck>,
    /// `ShellCheck` findings.
    pub shellcheck: Vec<ShellCheckFinding>,
    /// Findings of the Zorva script rules.
    pub script_findings: Vec<ScriptFinding>,
    /// Limits that the run reached.
    pub limits: Vec<LimitHit>,
    /// Tools that failed.
    pub tool_errors: Vec<ToolError>,
}

impl StaticRunResult {
    /// Removes the largest optional sections until the JSON has at most
    /// `max_bytes` bytes. Detections are the last to be shortened, and one entry
    /// of each kind stays, so the verdict does not change to `clean`.
    pub fn limit_size(&mut self, max_bytes: usize) {
        if self.fits(max_bytes) {
            return;
        }
        // The first entries stay when the list becomes shorter.
        self.limits.insert(
            0,
            LimitHit {
                limit: Limit::ResultSize,
                subject: "result".to_owned(),
            },
        );
        let steps: [fn(&mut Self); 6] = [
            |result| result.floss = None,
            |result| result.shellcheck.clear(),
            |result| result.capa = None,
            |result| {
                // A packed file has an effect on the verdict.
                result.unpacked.sort_by_key(|file| !file.packed);
                result.unpacked.truncate(MIN_KEPT_ENTRIES);
            },
            |result| {
                result.tool_errors.truncate(MIN_KEPT_ENTRIES);
                result.signatures.truncate(MIN_KEPT_ENTRIES);
            },
            |result| {
                result
                    .yara_hits
                    .sort_by_key(|hit| std::cmp::Reverse(hit.severity_hint));
                result.yara_hits.truncate(MIN_KEPT_ENTRIES);
                result.clamav_hits.truncate(MIN_KEPT_ENTRIES);
                result.script_findings.truncate(MIN_KEPT_ENTRIES);
            },
        ];
        for step in steps {
            step(self);
            if self.fits(max_bytes) {
                return;
            }
        }
        while !self.fits(max_bytes) {
            let longest = [
                self.unpacked.len(),
                self.signatures.len(),
                self.tool_errors.len(),
                self.limits.len(),
                self.yara_hits.len(),
                self.clamav_hits.len(),
                self.script_findings.len(),
            ]
            .into_iter()
            .max()
            .unwrap_or_default();
            if longest <= 1 {
                return;
            }
            let keep = longest / 2;
            self.unpacked.truncate(keep);
            self.signatures.truncate(keep);
            self.tool_errors.truncate(keep);
            self.limits.truncate(keep);
            self.yara_hits.truncate(keep);
            self.clamav_hits.truncate(keep);
            self.script_findings.truncate(keep);
        }
    }

    fn fits(&self, max_bytes: usize) -> bool {
        serde_json::to_vec(self).is_ok_and(|json| json.len() <= max_bytes)
    }
}

/// Type of a file.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FileTypeResult {
    /// MIME type from `file`.
    pub mime: String,
    /// Executable format.
    pub format: BinaryFormat,
    /// The executable code looks compressed or encrypted.
    pub packed: bool,
    /// The ELF file is a program, not a library or an object file.
    pub program: bool,
    /// The ELF file is an `AppImage`.
    pub appimage: bool,
}

/// Executable format.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum BinaryFormat {
    /// Linux executable or library.
    Elf,
    /// Windows executable or library.
    Pe,
    /// Not an executable of a known format.
    Other,
}

/// One file from an archive or installer.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UnpackedFile {
    /// Path below the unpack directory.
    pub path: String,
    /// Size in bytes.
    pub size: u64,
    /// SHA-256 in lowercase hexadecimal.
    pub sha256: String,
    /// Archive depth. Files from the sample have depth 1.
    pub depth: u32,
    /// Tool that extracted the file.
    pub unpacker: String,
    /// The file is an ELF file with compressed or encrypted code.
    #[serde(default)]
    pub packed: bool,
}

/// Severity of a rule match.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Severity {
    /// For information only.
    Info,
    /// Supports a `suspicious` verdict.
    Suspicious,
    /// Supports a `malicious` verdict.
    Malicious,
}

/// One YARA-X match.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct YaraHit {
    /// Rule name.
    pub rule: String,
    /// Name of the rule source.
    pub namespace: String,
    /// Rule tags.
    pub tags: Vec<String>,
    /// Severity from the tags `malicious` and `suspicious`.
    pub severity_hint: Severity,
    /// File that matched.
    pub path: String,
}

/// Capabilities from capa.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct CapaResult {
    /// Rules that matched, without library rules.
    pub capabilities: Vec<Capability>,
}

/// One capa rule match.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Capability {
    /// Rule name.
    pub name: String,
    /// Rule namespace.
    pub namespace: Option<String>,
    /// ATT&CK technique identifiers.
    pub attack: Vec<String>,
}

/// Strings from FLOSS.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct FlossResult {
    /// Plain strings.
    pub static_strings: Vec<String>,
    /// Strings that the code makes on the stack.
    pub stack_strings: Vec<String>,
    /// Strings that a tight loop decodes.
    pub tight_strings: Vec<String>,
    /// Strings that a decoder function makes.
    pub decoded_strings: Vec<String>,
}

/// Kind of a signature.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SignatureKind {
    /// RPM package signature.
    Rpm,
    /// Authenticode signature of a PE or MSI file.
    Authenticode,
    /// Detached `OpenPGP` signature.
    DetachedGpg,
}

/// Result of one signature check.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SignatureCheck {
    /// Kind of the signature.
    pub kind: SignatureKind,
    /// Signed file.
    pub path: String,
    /// The signature agrees with the file and the key is known.
    pub valid: bool,
    /// Key fingerprint, key ID or certificate subject.
    pub signer: Option<String>,
    /// The key is one of the trusted keys on the signatures disk.
    pub trusted_key: bool,
}

/// One `ShellCheck` finding.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ShellCheckFinding {
    /// Script file.
    pub path: String,
    /// Line number.
    pub line: u32,
    /// `error`, `warning`, `info` or `style`.
    pub level: String,
    /// `ShellCheck` code.
    pub code: u32,
    /// Finding text.
    pub message: String,
}

/// Zorva script rule.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ScriptRule {
    /// Downloads a file and starts it.
    DownloadExecute,
    /// Decodes data and starts it.
    DecodeExecute,
    /// Makes a service, timer or cron entry.
    ServiceCreate,
    /// Reads a credential file.
    CredentialRead,
}

/// One match of a Zorva script rule.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ScriptFinding {
    /// Rule that matched.
    pub rule: ScriptRule,
    /// Severity without knowledge of the script source.
    pub severity: Severity,
    /// Script file.
    pub path: String,
    /// Line number.
    pub line: u32,
    /// Download hosts. The analyzer compares them with the script source.
    pub hosts: Vec<String>,
}

/// Limit of a static run.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Limit {
    /// Archive depth.
    MaxDepth,
    /// Total size of unpacked files.
    MaxBytes,
    /// Number of unpacked files.
    MaxFiles,
    /// Time limit of one tool.
    ToolTimeout,
    /// Size of the result message.
    ResultSize,
}

/// A limit that the run reached.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LimitHit {
    /// Limit.
    pub limit: Limit,
    /// File or tool that reached the limit.
    pub subject: String,
}

/// Failure of one tool.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ToolError {
    /// Tool name.
    pub tool: String,
    /// Reason for the failure.
    pub message: String,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_short_result_keeps_the_most_severe_yara_match() {
        let hit = |rule: &str, severity_hint| YaraHit {
            rule: rule.to_owned(),
            namespace: "n".repeat(200),
            tags: vec![],
            severity_hint,
            path: "p".to_owned(),
        };
        let mut hits = vec![hit("info", Severity::Info); 500];
        hits.push(hit("bad", Severity::Malicious));
        let mut result = StaticRunResult {
            yara_hits: hits,
            ..StaticRunResult::default()
        };
        result.limit_size(10_000);
        assert_eq!(result.yara_hits[0].rule, "bad");
    }

    #[test]
    fn a_result_with_large_nested_data_fits_and_keeps_a_detection() {
        let mut result = StaticRunResult {
            script_findings: vec![
                ScriptFinding {
                    rule: ScriptRule::DownloadExecute,
                    severity: Severity::Suspicious,
                    path: "p".repeat(200),
                    line: 1,
                    hosts: vec!["h".repeat(200); 20],
                };
                100
            ],
            limits: vec![
                LimitHit {
                    limit: Limit::MaxDepth,
                    subject: "s".repeat(200),
                };
                1000
            ],
            ..StaticRunResult::default()
        };
        result.limit_size(20_000);
        assert!(serde_json::to_vec(&result).unwrap().len() <= 20_000);
        assert_eq!(result.script_findings[0].hosts.len(), 20);
        assert!(result.limits.iter().any(|hit| hit.limit == Limit::MaxDepth));
        assert!(
            result
                .limits
                .iter()
                .any(|hit| hit.limit == Limit::ResultSize)
        );
    }

    #[test]
    fn a_large_result_drops_strings_before_detections() {
        let mut result = StaticRunResult {
            floss: Some(FlossResult {
                static_strings: vec!["a".repeat(200); 100],
                ..FlossResult::default()
            }),
            clamav_hits: vec!["Eicar-Test-Signature".to_owned()],
            ..StaticRunResult::default()
        };
        result.limit_size(2_000);
        assert_eq!(result.floss, None);
        assert_eq!(result.clamav_hits.len(), 1);
        assert_eq!(result.limits[0].limit, Limit::ResultSize);
        assert!(serde_json::to_vec(&result).unwrap().len() <= 2_000);
    }

    #[test]
    fn a_short_result_keeps_a_packed_file() {
        let file = |packed| UnpackedFile {
            path: "p".repeat(200),
            size: 1,
            sha256: "a".repeat(64),
            depth: 1,
            unpacker: "7z".to_owned(),
            packed,
        };
        let mut unpacked = vec![file(false); 1000];
        unpacked.push(file(true));
        let mut result = StaticRunResult {
            unpacked,
            ..StaticRunResult::default()
        };
        result.limit_size(10_000);
        assert!(result.unpacked.iter().any(|file| file.packed));
    }

    #[test]
    fn a_small_result_is_not_changed() {
        let mut result = StaticRunResult {
            floss: Some(FlossResult::default()),
            ..StaticRunResult::default()
        };
        let before = result.clone();
        result.limit_size(MAX_RESULT_BYTES);
        assert_eq!(result, before);
    }

    #[test]
    fn a_result_from_an_older_image_is_refused() {
        let file_type = FileTypeResult {
            mime: "application/x-executable".to_owned(),
            format: BinaryFormat::Elf,
            packed: false,
            program: true,
            appimage: false,
        };
        let complete = serde_json::to_value(file_type).unwrap();
        // Without these fields, the service would not start the sample.
        for field in ["program", "appimage"] {
            let mut old = complete.clone();
            old.as_object_mut().unwrap().remove(field);
            assert!(
                serde_json::from_value::<FileTypeResult>(old).is_err(),
                "{field}"
            );
        }
    }
}
