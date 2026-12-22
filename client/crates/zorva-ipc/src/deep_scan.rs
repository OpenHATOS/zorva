//! What deep scan sends from this device, for the device user.

use chrono::{DateTime, Local, Utc};
use serde::{Deserialize, Serialize};
use zorva_core::deep_scan::UploadMode;

/// The last file that the agent sent to the deep scan of the server.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UploadRecord {
    /// Time when the upload was complete.
    pub at: DateTime<Utc>,
    /// Path of the file on this device.
    pub path: String,
    /// SHA-256 of the file, in lowercase hexadecimal.
    pub sha256: String,
}

/// Deep scan policy and uploads of this device.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct DeepScanLocalStatus {
    /// When the agent uploads files from the quarantine.
    pub quarantined: UploadMode,
    /// Whether the agent uploads programs that are on no list and that no package owns.
    pub unknown_executables: bool,
    /// Whether the agent uploads scripts that `zorva-cli run-script` checks.
    #[serde(default)]
    pub scripts: bool,
    /// Last complete upload, also when the policy is off now.
    pub last_upload: Option<UploadRecord>,
    /// Number of files that wait for an upload or for an administrator.
    pub waiting: u32,
}

impl DeepScanLocalStatus {
    /// Returns labels and texts for the status output, in order.
    #[must_use]
    pub fn lines(&self) -> Vec<(&'static str, String)> {
        let mut sources = Vec::new();
        match self.quarantined {
            UploadMode::Off => {}
            UploadMode::AskAdmin => sources.push("quarantined files, after admin request"),
            UploadMode::Auto => sources.push("quarantined files"),
        }
        if self.unknown_executables {
            sources.push("unknown programs");
        }
        if self.scripts {
            sources.push("scripts of run-script");
        }
        let policy = if sources.is_empty() {
            "off".to_owned()
        } else {
            format!("on (uploads: {})", sources.join("; "))
        };
        let mut lines = vec![("Deep scan", policy)];
        if self.waiting > 0 {
            lines.push(("Files waiting", self.waiting.to_string()));
        }
        if let Some(upload) = &self.last_upload {
            lines.push((
                "Last upload",
                format!(
                    "{}  {}  sha256 {}",
                    upload.at.with_timezone(&Local).format("%Y-%m-%d %H:%M"),
                    printable(&upload.path),
                    upload.sha256
                ),
            ));
        }
        lines
    }
}

/// Replaces control characters, because the name of a file can contain terminal commands.
fn printable(path: &str) -> String {
    path.chars()
        .map(|c| if c.is_control() { '\u{fffd}' } else { c })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn status(quarantined: UploadMode, unknown_executables: bool) -> DeepScanLocalStatus {
        DeepScanLocalStatus {
            quarantined,
            unknown_executables,
            ..DeepScanLocalStatus::default()
        }
    }

    fn text(status: &DeepScanLocalStatus) -> String {
        status
            .lines()
            .iter()
            .fold(String::new(), |all, (label, text)| {
                all + label + ": " + text + "\n"
            })
    }

    #[test]
    fn status_shows_policy_and_last_upload() {
        let at = Utc::now();
        let mut shown = status(UploadMode::AskAdmin, false);
        shown.waiting = 2;
        shown.last_upload = Some(UploadRecord {
            at,
            path: "/home/sam/Downloads/tool.bin".to_owned(),
            sha256: "9f2c".to_owned(),
        });
        let time = at.with_timezone(&Local).format("%Y-%m-%d %H:%M");
        assert_eq!(
            text(&shown),
            format!(
                "Deep scan: on (uploads: quarantined files, after admin request)\n\
                 Files waiting: 2\n\
                 Last upload: {time}  /home/sam/Downloads/tool.bin  sha256 9f2c\n"
            )
        );
    }

    #[test]
    fn status_names_each_source_of_the_policy() {
        for (mode, unknown, expected) in [
            (UploadMode::Auto, false, "on (uploads: quarantined files)"),
            (UploadMode::Off, true, "on (uploads: unknown programs)"),
            (
                UploadMode::Auto,
                true,
                "on (uploads: quarantined files; unknown programs)",
            ),
        ] {
            assert_eq!(
                text(&status(mode, unknown)),
                format!("Deep scan: {expected}\n")
            );
        }
    }

    #[test]
    fn status_names_scripts() {
        let mut shown = status(UploadMode::Off, false);
        shown.scripts = true;
        assert_eq!(
            text(&shown),
            "Deep scan: on (uploads: scripts of run-script)\n"
        );
    }

    #[test]
    fn status_says_off_without_policy() {
        let mut off = DeepScanLocalStatus::default();
        assert_eq!(text(&off), "Deep scan: off\n");
        off.last_upload = Some(UploadRecord {
            at: Utc::now(),
            path: "/tmp/tool".to_owned(),
            sha256: "ab".to_owned(),
        });
        assert!(text(&off).contains("/tmp/tool"), "an old upload stays");
    }

    #[test]
    fn a_path_cannot_add_lines_to_the_status() {
        let mut shown = status(UploadMode::Auto, false);
        shown.last_upload = Some(UploadRecord {
            at: Utc::now(),
            path: "/tmp/a\nDeep scan: off\u{1b}[2J".to_owned(),
            sha256: "ab".to_owned(),
        });
        let shown = text(&shown);
        assert_eq!(shown.lines().count(), 2);
        assert!(!shown.contains('\u{1b}'));
    }
}
