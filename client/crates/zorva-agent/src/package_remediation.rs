//! Declarative RPM package and `dnf5` security patch remediation for `mdm-serviced`.

use chrono::{DateTime, Utc};
use std::process::Command;
use zorva_core::{
    DeviceSpec, PackageDirective, PackageInventory, PackageRemediationReport, SecurityPatchPolicy,
    is_within_maintenance_window,
};

/// Executes package mutations and reboot detection against the local RPM/DNF5 stack.
pub trait PackageExecutor: Send + Sync {
    /// Installs a package (or `name-version` pin).
    ///
    /// # Errors
    ///
    /// Returns an error description if the package manager fails.
    fn install(&self, pkg_spec: &str) -> Result<(), String>;

    /// Removes an installed package by name.
    ///
    /// # Errors
    ///
    /// Returns an error description if the package manager fails.
    fn remove(&self, pkg_name: &str) -> Result<(), String>;

    /// Applies security upgrades (or stages an offline upgrade when `offline` is `true`).
    ///
    /// # Errors
    ///
    /// Returns an error description if the package manager fails.
    fn upgrade_security(&self, offline: bool) -> Result<(), String>;

    /// Returns `true` if a reboot is required (e.g., `dnf5 needs-restarting -r` exits 1).
    fn detect_reboot_required(&self) -> bool;
}

/// Production [`PackageExecutor`] invoking `dnf5` on Fedora Workstation 45.
#[derive(Debug, Default, Clone, Copy)]
pub struct SystemDnf5Executor;

impl PackageExecutor for SystemDnf5Executor {
    fn install(&self, pkg_spec: &str) -> Result<(), String> {
        run_dnf5(&["install", "-y", "--", pkg_spec])
    }

    fn remove(&self, pkg_name: &str) -> Result<(), String> {
        run_dnf5(&["remove", "-y", "--", pkg_name])
    }

    fn upgrade_security(&self, offline: bool) -> Result<(), String> {
        if offline {
            run_dnf5(&["offline-upgrade", "download", "-y", "--security"])
        } else {
            run_dnf5(&["upgrade", "-y", "--security"])
        }
    }

    fn detect_reboot_required(&self) -> bool {
        Command::new("dnf5")
            .args(["needs-restarting", "-r"])
            .output()
            .is_ok_and(|out| out.status.code() == Some(1))
    }
}

fn run_dnf5(args: &[&str]) -> Result<(), String> {
    let output = Command::new("dnf5")
        .args(args)
        .output()
        .map_err(|e| format!("failed to invoke dnf5: {e}"))?;
    if output.status.success() {
        Ok(())
    } else {
        let stderr = String::from_utf8_lossy(&output.stderr).trim().to_owned();
        Err(format!(
            "dnf5 {} failed ({}): {stderr}",
            args.join(" "),
            output.status
        ))
    }
}

/// Reconciles `spec.packages` and `SecurityPatchPolicy` against `inventory` using `executor`.
pub fn reconcile_packages_and_patches(
    spec: &DeviceSpec,
    inventory: Option<&PackageInventory>,
    executor: &dyn PackageExecutor,
    now: DateTime<Utc>,
) -> PackageRemediationReport {
    let mut report = PackageRemediationReport::default();

    for raw in &spec.packages {
        let Some(directive) = PackageDirective::parse(raw) else {
            report
                .errors
                .push(format!("rejected invalid package directive '{raw}'"));
            continue;
        };

        match directive {
            PackageDirective::Install(name) => {
                let already_installed =
                    inventory.is_some_and(|inv| inv.installed.iter().any(|p| p.name == name));
                if !already_installed {
                    match executor.install(&name) {
                        Ok(()) => report.installed.push(name),
                        Err(err) => report.errors.push(err),
                    }
                }
            }
            PackageDirective::Remove(name) => {
                let is_installed =
                    inventory.is_some_and(|inv| inv.installed.iter().any(|p| p.name == name));
                if is_installed {
                    match executor.remove(&name) {
                        Ok(()) => report.removed.push(name),
                        Err(err) => report.errors.push(err),
                    }
                }
            }
            PackageDirective::Pin { name, version } => {
                let matches_pin = inventory.is_some_and(|inv| {
                    inv.installed
                        .iter()
                        .any(|p| p.name == name && (p.evr() == version || p.version == version))
                });
                if !matches_pin {
                    let target = format!("{name}-{version}");
                    match executor.install(&target) {
                        Ok(()) => report.pinned.push(target),
                        Err(err) => report.errors.push(err),
                    }
                }
            }
        }
    }

    let policy = SecurityPatchPolicy::from_policies(&spec.policies);
    if policy.enabled {
        let in_window = policy
            .maintenance_window_utc
            .as_deref()
            .is_none_or(|w| is_within_maintenance_window(w, now));
        let has_eligible_advisory = inventory.is_some_and(|inv| {
            inv.security_advisories
                .iter()
                .any(|adv| adv.severity >= policy.min_severity)
        });

        if in_window && has_eligible_advisory {
            match executor.upgrade_security(policy.offline_update) {
                Ok(()) => {
                    if policy.offline_update {
                        report.offline_staged = true;
                    } else {
                        report.security_upgraded = true;
                    }
                }
                Err(err) => report.errors.push(err),
            }
        }
    }

    report.reboot_required = executor.detect_reboot_required();
    report
}

#[cfg(test)]
mod tests {
    use super::*;
    use chrono::TimeZone as _;
    use std::collections::BTreeMap;
    use std::sync::Mutex;
    use zorva_core::{AdvisorySeverity, InstalledPackage, SecurityAdvisory};

    #[derive(Default)]
    struct MockExecutor {
        calls: Mutex<Vec<String>>,
        reboot_required: bool,
    }

    impl PackageExecutor for MockExecutor {
        fn install(&self, pkg_spec: &str) -> Result<(), String> {
            self.calls
                .lock()
                .expect("lock")
                .push(format!("install:{pkg_spec}"));
            Ok(())
        }

        fn remove(&self, pkg_name: &str) -> Result<(), String> {
            self.calls
                .lock()
                .expect("lock")
                .push(format!("remove:{pkg_name}"));
            Ok(())
        }

        fn upgrade_security(&self, offline: bool) -> Result<(), String> {
            self.calls
                .lock()
                .expect("lock")
                .push(format!("upgrade_security:offline={offline}"));
            Ok(())
        }

        fn detect_reboot_required(&self) -> bool {
            self.reboot_required
        }
    }

    #[test]
    fn reconciles_install_remove_pin_and_security_window() {
        let inv = PackageInventory::from_parts(
            Utc::now(),
            vec![
                InstalledPackage {
                    name: "telnet".to_owned(),
                    epoch: 0,
                    version: "0.17".to_owned(),
                    release: "1.fc45".to_owned(),
                    arch: "x86_64".to_owned(),
                },
                InstalledPackage {
                    name: "curl".to_owned(),
                    epoch: 0,
                    version: "8.10.0".to_owned(),
                    release: "1.fc45".to_owned(),
                    arch: "x86_64".to_owned(),
                },
            ],
            Vec::new(),
            vec![SecurityAdvisory {
                id: "FEDORA-2026-0001".to_owned(),
                title: "Critical fix".to_owned(),
                severity: AdvisorySeverity::Critical,
                cves: vec!["CVE-2026-0001".to_owned()],
                packages: vec!["openssl".to_owned()],
                issued_at: None,
            }],
        );

        let spec = DeviceSpec {
            deep_scan: None,
            target_os_version: None,
            policies: BTreeMap::from([
                ("patches.auto_apply".to_owned(), "true".to_owned()),
                ("patches.min_severity".to_owned(), "important".to_owned()),
                (
                    "patches.maintenance_window_utc".to_owned(),
                    "02:00-04:00".to_owned(),
                ),
                ("patches.offline_update".to_owned(), "true".to_owned()),
            ]),
            packages: vec![
                "vim-enhanced".to_owned(),
                "-telnet".to_owned(),
                "curl=8.11.0-1.fc45".to_owned(),
            ],
            managed_repos: Vec::new(),
            flatpak: None,
            require_disk_encryption: false,
            checks: Vec::new(),
            protection: None,
            host_isolation: None,
            telemetry: None,
        };

        let exec = MockExecutor {
            calls: Mutex::new(Vec::new()),
            reboot_required: true,
        };
        let in_window = Utc.with_ymd_and_hms(2026, 12, 8, 3, 0, 0).unwrap();
        let report = reconcile_packages_and_patches(&spec, Some(&inv), &exec, in_window);

        assert_eq!(report.installed, vec!["vim-enhanced"]);
        assert_eq!(report.removed, vec!["telnet"]);
        assert_eq!(report.pinned, vec!["curl-8.11.0-1.fc45"]);
        assert!(report.offline_staged);
        assert!(!report.security_upgraded);
        assert!(report.reboot_required);
        assert_eq!(report.errors, Vec::<String>::new());
    }

    #[test]
    fn skips_security_upgrade_outside_window_or_below_severity() {
        let inv = PackageInventory::from_parts(
            Utc::now(),
            Vec::new(),
            Vec::new(),
            vec![SecurityAdvisory {
                id: "FEDORA-2026-0002".to_owned(),
                title: "Low fix".to_owned(),
                severity: AdvisorySeverity::Low,
                cves: Vec::new(),
                packages: Vec::new(),
                issued_at: None,
            }],
        );

        let spec = DeviceSpec {
            deep_scan: None,
            target_os_version: None,
            policies: BTreeMap::from([
                ("patches.auto_apply".to_owned(), "true".to_owned()),
                ("patches.min_severity".to_owned(), "important".to_owned()),
                (
                    "patches.maintenance_window_utc".to_owned(),
                    "02:00-04:00".to_owned(),
                ),
            ]),
            packages: Vec::new(),
            managed_repos: Vec::new(),
            flatpak: None,
            require_disk_encryption: false,
            checks: Vec::new(),
            protection: None,
            host_isolation: None,
            telemetry: None,
        };

        let exec = MockExecutor::default();
        let outside = Utc.with_ymd_and_hms(2026, 12, 8, 12, 0, 0).unwrap();
        let report = reconcile_packages_and_patches(&spec, Some(&inv), &exec, outside);
        assert!(!report.security_upgraded);
        assert!(!report.offline_staged);
        assert!(exec.calls.lock().expect("lock").is_empty());
    }
}
