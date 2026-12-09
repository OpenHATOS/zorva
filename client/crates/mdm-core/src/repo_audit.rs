//! RPM 6.1 `OpenPGP` signature and `/usr` vs `/etc` repository audit types.

use serde::{Deserialize, Serialize};
use std::fmt::Write as _;

/// Filesystem origin of a DNF/RPM repository definition on Fedora Workstation 45.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum RepoSource {
    /// Distro-managed default repository under `/usr` (e.g., `/usr/share/dnf5/repos.d`).
    Usr,
    /// Local or admin override repository under `/etc/yum.repos.d` or `/etc/dnf/repos.d`.
    Etc,
}

/// Parsed DNF repository definition observed on a managed device.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RepoDefinition {
    /// Repository section identifier (e.g., `fedora`, `updates`).
    pub id: String,
    /// Human-readable repository name.
    pub name: Option<String>,
    /// Static `baseurl`, if configured.
    pub baseurl: Option<String>,
    /// Mirror `metalink`, if configured.
    pub metalink: Option<String>,
    /// Whether the repository is enabled.
    pub enabled: bool,
    /// Whether package `OpenPGP` signature verification (`gpgcheck`) is enabled.
    pub gpgcheck: bool,
    /// Whether repository metadata signature verification (`repo_gpgcheck`) is enabled.
    pub repo_gpgcheck: bool,
    /// Configured `OpenPGP` key URI(s).
    pub gpgkey: Option<String>,
    /// Whether the config originated under `/usr` or `/etc`.
    pub source: RepoSource,
    /// Full path of the `.repo` file.
    pub file_path: String,
}

/// Trusted RPM OpenPGP/Sequoia public key installed in the RPM database (`gpg-pubkey`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TrustedOpenPgpKey {
    /// Full RPM package identifier (e.g., `gpg-pubkey-1234abcd-5678ef90`).
    pub rpm_name: String,
    /// Short key ID extracted from `rpm_name`.
    pub key_id: String,
    /// Key summary / owner reported by RPM.
    pub summary: String,
}

/// Declarative corporate repository pushed via [`crate::DeviceSpec::managed_repos`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ManagedRepoSpec {
    /// Repository ID (alphanumeric, `_`, `-`, `.`).
    pub id: String,
    /// Human-readable repository name.
    pub name: String,
    /// HTTPS base URL of the internal repository.
    pub baseurl: String,
    /// URI or path of the `OpenPGP` public key.
    pub gpgkey: String,
    /// Whether the repository should be enabled.
    pub enabled: bool,
    /// Whether `gpgcheck=1` is enforced.
    pub gpgcheck: bool,
    /// Whether `repo_gpgcheck=1` is enforced.
    pub repo_gpgcheck: bool,
}

impl ManagedRepoSpec {
    /// Validates and renders a `.repo` INI file for `/etc/yum.repos.d/<id>.repo`.
    ///
    /// # Errors
    ///
    /// Returns an error string if `id` contains unsafe characters or any field contains newlines.
    pub fn render_repo_file(&self) -> Result<String, String> {
        if self.id.is_empty()
            || !self
                .id
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'.'))
        {
            return Err(format!("invalid repository id '{}'", self.id));
        }
        for (label, val) in [
            ("name", &self.name),
            ("baseurl", &self.baseurl),
            ("gpgkey", &self.gpgkey),
        ] {
            if val.trim().is_empty() || val.contains(['\n', '\r']) {
                return Err(format!("invalid repository field '{label}'"));
            }
        }

        let mut out = String::new();
        let _ = writeln!(out, "[{}]", self.id);
        let _ = writeln!(out, "name={}", self.name.trim());
        let _ = writeln!(out, "baseurl={}", self.baseurl.trim());
        let _ = writeln!(out, "enabled={}", u8::from(self.enabled));
        let _ = writeln!(out, "gpgcheck={}", u8::from(self.gpgcheck));
        let _ = writeln!(out, "repo_gpgcheck={}", u8::from(self.repo_gpgcheck));
        let _ = writeln!(out, "gpgkey={}", self.gpgkey.trim());
        Ok(out)
    }
}

/// Complete RPM 6.1 signature and repository posture audit report.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct RepoAuditReport {
    /// Discovered `/usr` and `/etc` repositories.
    #[serde(default)]
    pub repos: Vec<RepoDefinition>,
    /// Installed `gpg-pubkey` `OpenPGP` keys.
    #[serde(default)]
    pub trusted_keys: Vec<TrustedOpenPgpKey>,
    /// Locally installed RPM NEVRAs missing an `OpenPGP` signature.
    #[serde(default)]
    pub unsigned_packages: Vec<String>,
    /// Policy violations detected during the audit.
    #[serde(default)]
    pub violations: Vec<String>,
    /// `true` when `violations` is empty.
    pub compliant: bool,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn renders_valid_managed_repo_and_rejects_injection() {
        let valid = ManagedRepoSpec {
            id: "corp-internal".to_owned(),
            name: "Corporate Internal RPMs".to_owned(),
            baseurl: "https://pkg.internal.example/fedora/45/x86_64".to_owned(),
            gpgkey: "https://pkg.internal.example/RPM-GPG-KEY-corp".to_owned(),
            enabled: true,
            gpgcheck: true,
            repo_gpgcheck: true,
        };
        let ini = valid.render_repo_file().expect("render repo");
        assert!(ini.contains("[corp-internal]"));
        assert!(ini.contains("gpgcheck=1"));

        let mut bad_id = valid.clone();
        bad_id.id = "../evil".to_owned();
        assert!(bad_id.render_repo_file().is_err());

        let mut newline_inject = valid;
        newline_inject.baseurl = "https://ok\ngpgcheck=0".to_owned();
        assert!(newline_inject.render_repo_file().is_err());
    }
}
