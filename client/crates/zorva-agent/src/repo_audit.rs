//! RPM 6.1 signature and `/usr` vs `/etc` repository audit collector and reconciler.

use crate::reconciler::{PolicyReconciler, ReconcileContext};
use std::collections::BTreeSet;
use std::path::Path;
use std::process::Command;
use zorva_core::{
    DeviceSpec, PolicyReconciliationStatus, ReconciliationState, RepoAuditReport, RepoDefinition,
    RepoSource, TrustedOpenPgpKey,
};

/// Parses a `.repo` INI file into [`RepoDefinition`] entries.
#[must_use]
pub fn parse_repo_file(content: &str, source: RepoSource, file_path: &str) -> Vec<RepoDefinition> {
    let mut repos = Vec::new();
    let mut current: Option<RepoDefinition> = None;

    for raw_line in content.lines() {
        let line = raw_line.trim();
        if line.is_empty() || line.starts_with('#') || line.starts_with(';') {
            continue;
        }
        if line.starts_with('[') && line.ends_with(']') && line.len() > 2 {
            if let Some(prev) = current.take() {
                repos.push(prev);
            }
            let id = line[1..line.len() - 1].trim().to_owned();
            current = Some(RepoDefinition {
                id,
                name: None,
                baseurl: None,
                metalink: None,
                enabled: true,
                gpgcheck: false,
                repo_gpgcheck: false,
                gpgkey: None,
                source,
                file_path: file_path.to_owned(),
            });
            continue;
        }
        if let Some(ref mut repo) = current
            && let Some((key, val)) = line.split_once('=')
        {
            let k = key.trim().to_ascii_lowercase();
            let v = val.trim();
            match k.as_str() {
                "name" => repo.name = Some(v.to_owned()),
                "baseurl" => repo.baseurl = Some(v.to_owned()),
                "metalink" => repo.metalink = Some(v.to_owned()),
                "enabled" => repo.enabled = parse_bool_ini(v),
                "gpgcheck" => repo.gpgcheck = parse_bool_ini(v),
                "repo_gpgcheck" => repo.repo_gpgcheck = parse_bool_ini(v),
                "gpgkey" => repo.gpgkey = Some(v.to_owned()),
                _ => {}
            }
        }
    }

    if let Some(last) = current {
        repos.push(last);
    }
    repos
}

fn parse_bool_ini(val: &str) -> bool {
    matches!(
        val.trim().to_ascii_lowercase().as_str(),
        "1" | "true" | "yes"
    )
}

/// Parses `rpm -q gpg-pubkey --qf '%{NAME}-%{VERSION}-%{RELEASE}\t%{SUMMARY}\n'` output.
#[must_use]
pub fn parse_gpg_pubkeys(output: &str) -> Vec<TrustedOpenPgpKey> {
    output
        .lines()
        .filter_map(|line| {
            let trimmed = line.trim();
            if trimmed.is_empty() {
                return None;
            }
            let (rpm_name, summary) = trimmed.split_once('\t').unwrap_or((trimmed, ""));
            let key_id = rpm_name
                .strip_prefix("gpg-pubkey-")
                .and_then(|rest| rest.split('-').next())
                .unwrap_or(rpm_name)
                .to_owned();
            Some(TrustedOpenPgpKey {
                rpm_name: rpm_name.trim().to_owned(),
                key_id,
                summary: summary.trim().to_owned(),
            })
        })
        .collect()
}

/// Parses `rpm -qa --qf '%{NAME}-%{VERSION}-%{RELEASE}.%{ARCH}\t%{SIGPGP:pgpsig}\t%{SIGGPG:pgpsig}\n'`
/// and returns NEVRAs that lack any `OpenPGP` signature.
#[must_use]
pub fn parse_unsigned_rpms(output: &str) -> Vec<String> {
    output
        .lines()
        .filter_map(|line| {
            let trimmed = line.trim();
            if trimmed.is_empty() {
                return None;
            }
            let mut parts = trimmed.split('\t');
            let nevra = parts.next()?.trim();
            if nevra.starts_with("gpg-pubkey-") {
                return None;
            }
            let sigpgp = parts.next().unwrap_or("").trim();
            let siggpg = parts.next().unwrap_or("").trim();
            let has_sig = (!sigpgp.is_empty() && sigpgp != "(none)")
                || (!siggpg.is_empty() && siggpg != "(none)");
            (!has_sig).then(|| nevra.to_owned())
        })
        .collect()
}

/// Evaluates repository definitions and RPM signature posture against optional allowlist.
#[must_use]
pub fn audit_repo_posture(
    repos: Vec<RepoDefinition>,
    trusted_keys: Vec<TrustedOpenPgpKey>,
    unsigned_packages: Vec<String>,
    allowlist: Option<&BTreeSet<String>>,
) -> RepoAuditReport {
    let mut violations = Vec::new();

    for repo in &repos {
        if !repo.enabled {
            continue;
        }
        if !repo.gpgcheck {
            violations.push(format!(
                "enabled repository '{}' ({}) has gpgcheck=0",
                repo.id, repo.file_path
            ));
        }
        if let Some(allowed) = allowlist
            && !allowed.contains(&repo.id)
        {
            violations.push(format!(
                "unauthorized enabled repository '{}' ({})",
                repo.id, repo.file_path
            ));
        }
    }

    for pkg in &unsigned_packages {
        violations.push(format!("unsigned RPM package installed: {pkg}"));
    }

    let compliant = violations.is_empty();
    RepoAuditReport {
        repos,
        trusted_keys,
        unsigned_packages,
        violations,
        compliant,
    }
}

/// Collects a read-only RPM 6.1 and `/usr` vs `/etc` repo audit from the local system.
#[must_use]
pub fn collect_local_repo_audit(allowlist: Option<&BTreeSet<String>>) -> RepoAuditReport {
    let mut repos = Vec::new();
    for dir in ["/usr/share/dnf5/repos.d", "/usr/share/yum.repos.d"] {
        collect_repos_in_dir(Path::new(dir), RepoSource::Usr, &mut repos);
    }
    for dir in ["/etc/yum.repos.d", "/etc/dnf/repos.d"] {
        collect_repos_in_dir(Path::new(dir), RepoSource::Etc, &mut repos);
    }

    let trusted_keys = Command::new("rpm")
        .args([
            "-q",
            "gpg-pubkey",
            "--qf",
            "%{NAME}-%{VERSION}-%{RELEASE}\\t%{SUMMARY}\\n",
        ])
        .output()
        .ok()
        .filter(|o| o.status.success())
        .map_or_default(|o| parse_gpg_pubkeys(&String::from_utf8_lossy(&o.stdout)));

    let unsigned_packages = Command::new("rpm")
        .args([
            "-qa",
            "--qf",
            "%{NAME}-%{VERSION}-%{RELEASE}.%{ARCH}\\t%{SIGPGP:pgpsig}\\t%{SIGGPG:pgpsig}\\n",
        ])
        .output()
        .ok()
        .filter(|o| o.status.success())
        .map_or_default(|o| parse_unsigned_rpms(&String::from_utf8_lossy(&o.stdout)));

    audit_repo_posture(repos, trusted_keys, unsigned_packages, allowlist)
}

fn collect_repos_in_dir(dir: &Path, source: RepoSource, out: &mut Vec<RepoDefinition>) {
    let Ok(entries) = std::fs::read_dir(dir) else {
        return;
    };
    for entry in entries.flatten() {
        let path = entry.path();
        if path.extension().and_then(|e| e.to_str()) == Some("repo")
            && let Ok(content) = std::fs::read_to_string(&path)
        {
            out.extend(parse_repo_file(
                &content,
                source,
                &path.display().to_string(),
            ));
        }
    }
}

/// Reconciles RPM 6.1 repository allowlist and signature posture.
#[derive(Debug, Default)]
pub struct RepoPolicyReconciler;

impl PolicyReconciler for RepoPolicyReconciler {
    fn domain(&self) -> &'static str {
        "rpm-repos"
    }

    fn reconcile(
        &self,
        spec: &DeviceSpec,
        ctx: &ReconcileContext,
    ) -> Vec<PolicyReconciliationStatus> {
        let mut statuses = Vec::new();
        for repo in &spec.managed_repos {
            let valid = repo.render_repo_file().is_ok() && repo.gpgcheck;
            statuses.push(PolicyReconciliationStatus {
                domain: self.domain().to_owned(),
                key: format!("managed:{}", repo.id),
                state: if valid {
                    ReconciliationState::Converged
                } else {
                    ReconciliationState::Drifted
                },
                drifted: !valid,
                message: if valid {
                    format!("managed repository '{}' valid with gpgcheck=1", repo.id)
                } else {
                    format!(
                        "managed repository '{}' is invalid or disables gpgcheck",
                        repo.id
                    )
                },
                evaluated_at: ctx.now,
            });
        }
        statuses
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_usr_and_etc_repos_and_flags_gpgcheck_and_unauthorized() {
        let usr_repo = r"
[fedora]
name=Fedora 45 - $basearch
metalink=https://mirrors.fedoraproject.org/metalink?repo=fedora-45
enabled=1
gpgcheck=1
repo_gpgcheck=0
gpgkey=file:///etc/pki/rpm-gpg/RPM-GPG-KEY-fedora-45-primary
";
        let etc_repo = r"
[third-party-unsigned]
name=Third Party Repo
baseurl=https://example.invalid/repo
enabled=1
gpgcheck=0
";

        let mut repos = parse_repo_file(
            usr_repo,
            RepoSource::Usr,
            "/usr/share/dnf5/repos.d/fedora.repo",
        );
        repos.extend(parse_repo_file(
            etc_repo,
            RepoSource::Etc,
            "/etc/yum.repos.d/third-party.repo",
        ));

        let allowlist = BTreeSet::from(["fedora".to_owned()]);
        let unsigned = parse_unsigned_rpms(
            "bash-5.2-1.fc45.x86_64\tRSA/SHA256, Thu 01 Jan 2026\t(none)\nrogue-pkg-1.0-1.fc45.noarch\t(none)\t(none)\n",
        );
        let keys = parse_gpg_pubkeys(
            "gpg-pubkey-1234abcd-5678ef90\tFedora (45) <fedora@fedoraproject.org>\n",
        );

        let report = audit_repo_posture(repos, keys, unsigned, Some(&allowlist));
        assert!(!report.compliant);
        assert_eq!(report.trusted_keys.len(), 1);
        assert_eq!(
            report.unsigned_packages,
            vec!["rogue-pkg-1.0-1.fc45.noarch"]
        );
        assert_eq!(report.violations.len(), 3);
    }
}
