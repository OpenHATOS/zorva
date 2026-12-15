//! Flatpak inventory collection and declarative remote/app policy reconciliation.

use chrono::Utc;
use std::process::Command;
use zorva_core::{
    FlatpakApp, FlatpakInstallation, FlatpakInventory, FlatpakPolicySpec, FlatpakRemote,
    FlatpakRuntime, FlatpakUpdate,
};

/// Executes system-wide Flatpak remote and application mutations on Fedora 45.
pub trait FlatpakExecutor: Send + Sync {
    /// Adds a Flatpak remote with the given name and URL.
    ///
    /// # Errors
    ///
    /// Returns an error description if `flatpak remote-add` fails.
    fn add_remote(&self, name: &str, url: &str) -> Result<(), String>;

    /// Removes a Flatpak remote by name.
    ///
    /// # Errors
    ///
    /// Returns an error description if `flatpak remote-delete` fails.
    fn remove_remote(&self, name: &str) -> Result<(), String>;

    /// Installs a system-wide Flatpak application.
    ///
    /// # Errors
    ///
    /// Returns an error description if `flatpak install` fails.
    fn install_app(&self, app_id: &str) -> Result<(), String>;

    /// Uninstalls a system-wide Flatpak application.
    ///
    /// # Errors
    ///
    /// Returns an error description if `flatpak uninstall` fails.
    fn uninstall_app(&self, app_id: &str) -> Result<(), String>;
}

/// Production [`FlatpakExecutor`] invoking `flatpak --system` on Fedora Workstation 45.
#[derive(Debug, Default, Clone, Copy)]
pub struct SystemFlatpakExecutor;

impl FlatpakExecutor for SystemFlatpakExecutor {
    fn add_remote(&self, name: &str, url: &str) -> Result<(), String> {
        run_flatpak(&["remote-add", "--system", "--if-not-exists", name, url])
    }

    fn remove_remote(&self, name: &str) -> Result<(), String> {
        run_flatpak(&["remote-delete", "--system", "--force", name])
    }

    fn install_app(&self, app_id: &str) -> Result<(), String> {
        run_flatpak(&["install", "--system", "-y", "--noninteractive", app_id])
    }

    fn uninstall_app(&self, app_id: &str) -> Result<(), String> {
        run_flatpak(&["uninstall", "--system", "-y", "--noninteractive", app_id])
    }
}

fn run_flatpak(args: &[&str]) -> Result<(), String> {
    let output = Command::new("flatpak")
        .args(args)
        .output()
        .map_err(|e| format!("failed to invoke flatpak: {e}"))?;
    if output.status.success() {
        Ok(())
    } else {
        let stderr = String::from_utf8_lossy(&output.stderr).trim().to_owned();
        Err(format!(
            "flatpak {} failed ({}): {stderr}",
            args.join(" "),
            output.status
        ))
    }
}

/// Parses `flatpak list --app --columns=application,name,version,branch,origin,installation,runtime` output.
#[must_use]
pub fn parse_flatpak_apps(output: &str) -> Vec<FlatpakApp> {
    output
        .lines()
        .filter_map(|line| {
            let line = line.trim_end_matches('\r');
            if line.trim().is_empty() {
                return None;
            }
            let cols: Vec<&str> = line.split('\t').collect();
            if cols.len() < 6 || cols[0].trim().is_empty() {
                return None;
            }
            let installation = if cols[5].eq_ignore_ascii_case("user") {
                FlatpakInstallation::User
            } else {
                FlatpakInstallation::System
            };
            let runtime = cols
                .get(6)
                .map(|s| s.trim())
                .filter(|s| !s.is_empty())
                .map(str::to_owned);
            Some(FlatpakApp {
                app_id: cols[0].trim().to_owned(),
                name: cols[1].trim().to_owned(),
                version: cols[2].trim().to_owned(),
                branch: cols[3].trim().to_owned(),
                origin: cols[4].trim().to_owned(),
                installation,
                runtime,
            })
        })
        .collect()
}

/// Parses the tab-separated output of `flatpak list --runtime`.
#[must_use]
pub fn parse_flatpak_runtimes(output: &str) -> Vec<FlatpakRuntime> {
    output
        .lines()
        .filter_map(|line| {
            let cols: Vec<&str> = line.trim_end_matches('\r').split('\t').collect();
            if cols.len() < 6 || cols[0].trim().is_empty() {
                return None;
            }
            let version = cols[2].trim();
            Some(FlatpakRuntime {
                runtime_id: cols[0].trim().to_owned(),
                name: cols[1].trim().to_owned(),
                version: (!version.is_empty() && version != "-").then(|| version.to_owned()),
                branch: cols[3].trim().to_owned(),
                origin: cols[4].trim().to_owned(),
                installation: if cols[5].trim().eq_ignore_ascii_case("user") {
                    FlatpakInstallation::User
                } else {
                    FlatpakInstallation::System
                },
            })
        })
        .collect()
}

/// Parses `flatpak remotes --show-disabled --columns=name,url,options` output.
#[must_use]
pub fn parse_flatpak_remotes(output: &str) -> Vec<FlatpakRemote> {
    output
        .lines()
        .filter_map(|line| {
            let trimmed = line.trim();
            if trimmed.is_empty() {
                return None;
            }
            let cols: Vec<&str> = trimmed.split('\t').collect();
            if cols.len() < 2 {
                return None;
            }
            let options = cols.get(2).copied().unwrap_or("");
            let installation = if options.contains("user") {
                FlatpakInstallation::User
            } else {
                FlatpakInstallation::System
            };
            Some(FlatpakRemote {
                name: cols[0].trim().to_owned(),
                url: cols[1].trim().to_owned(),
                installation,
                filtered: options.contains("filtered"),
                disabled: options.contains("disabled"),
            })
        })
        .collect()
}

/// Parses `flatpak remote-ls --updates --columns=application,branch,origin,version` output.
#[must_use]
pub fn parse_flatpak_updates(output: &str) -> Vec<FlatpakUpdate> {
    output
        .lines()
        .filter_map(|line| {
            let trimmed = line.trim();
            if trimmed.is_empty() {
                return None;
            }
            let cols: Vec<&str> = trimmed.split('\t').collect();
            if cols.len() < 3 {
                return None;
            }
            let version = cols
                .get(3)
                .map(|s| s.trim())
                .filter(|s| !s.is_empty())
                .map(str::to_owned);
            Some(FlatpakUpdate {
                app_id: cols[0].trim().to_owned(),
                branch: cols[1].trim().to_owned(),
                origin: cols[2].trim().to_owned(),
                version,
            })
        })
        .collect()
}

// A successful command can still return malformed or non-UTF-8 output. Keep
// parsed rows for display, but never claim that such an inventory is complete.
fn parse_collection<T>(
    output: Option<std::process::Output>,
    columns: usize,
    parse: fn(&str) -> Vec<T>,
) -> (Vec<T>, bool) {
    let Some(output) = output.filter(|output| output.status.success()) else {
        return (Vec::new(), false);
    };
    let Ok(text) = std::str::from_utf8(&output.stdout) else {
        return (Vec::new(), false);
    };
    let rows = parse(text);
    let nonempty = text.lines().filter(|line| !line.trim().is_empty());
    let mut valid = true;
    let mut count = 0;
    for line in nonempty {
        count += 1;
        if line.split('\t').count() < columns
            || line
                .split('\t')
                .next()
                .unwrap_or_default()
                .trim()
                .is_empty()
        {
            valid = false;
        }
    }
    let complete = valid && rows.len() == count;
    (rows, complete)
}

/// Collects a read-only [`FlatpakInventory`] from the local host (gracefully empty if `flatpak` is absent).
#[must_use]
pub fn collect_local_flatpak_inventory() -> FlatpakInventory {
    collect_flatpak_inventory_with(std::ffi::OsStr::new("flatpak"))
}

fn collect_flatpak_inventory_with(program: &std::ffi::OsStr) -> FlatpakInventory {
    let apps_output = Command::new(program)
        .args([
            "list",
            "--app",
            "--columns=application,name,version,branch,origin,installation,runtime",
        ])
        .output()
        .ok();
    let (apps, apps_collected) = parse_collection(apps_output, 6, parse_flatpak_apps);

    let remotes_output = Command::new(program)
        .args(["remotes", "--show-disabled", "--columns=name,url,options"])
        .output()
        .ok();
    let (remotes, remotes_collected) = parse_collection(remotes_output, 2, parse_flatpak_remotes);

    let updates_output = Command::new(program)
        .args([
            "remote-ls",
            "--updates",
            "--columns=application,branch,origin,version",
        ])
        .output()
        .ok();
    let (updates, updates_collected) = parse_collection(updates_output, 3, parse_flatpak_updates);

    let runtimes_output = Command::new(program)
        .args([
            "list",
            "--runtime",
            "--all",
            "--columns=application,name,version,branch,origin,installation",
        ])
        .output()
        .ok();
    let (runtimes, runtimes_collected) =
        parse_collection(runtimes_output, 6, parse_flatpak_runtimes);
    let mut inventory = FlatpakInventory::from_parts(Utc::now(), apps, remotes, updates);
    inventory.apps_collected = apps_collected;
    inventory.remotes_collected = Some(remotes_collected);
    inventory.updates_collected = Some(updates_collected);
    inventory.runtimes = runtimes;
    inventory.runtimes_collected = runtimes_collected;
    inventory
}

/// Enumerates only the current user's applications and runtimes.
#[must_use]
pub fn collect_user_flatpak_report() -> zorva_core::UserFlatpakReport {
    collect_user_flatpak_with(std::ffi::OsStr::new("flatpak"))
}

fn collect_user_flatpak_with(program: &std::ffi::OsStr) -> zorva_core::UserFlatpakReport {
    let apps_output = Command::new(program)
        .args([
            "list",
            "--user",
            "--app",
            "--columns=application,name,version,branch,origin,installation,runtime",
        ])
        .output()
        .ok();
    let (apps, apps_collected) = parse_collection(apps_output, 6, parse_flatpak_apps);
    let runtimes_output = Command::new(program)
        .args([
            "list",
            "--user",
            "--runtime",
            "--all",
            "--columns=application,name,version,branch,origin,installation",
        ])
        .output()
        .ok();
    let (runtimes, runtimes_collected) =
        parse_collection(runtimes_output, 6, parse_flatpak_runtimes);
    zorva_core::UserFlatpakReport {
        apps_collected,
        apps,
        runtimes_collected,
        runtimes,
    }
}

/// Outcome of reconciling [`FlatpakPolicySpec`] against observed [`FlatpakInventory`].
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct FlatpakReconcileOutcome {
    /// Remotes removed because they were blocked or not in `allowed_remotes`.
    pub removed_remotes: Vec<String>,
    /// Required apps installed.
    pub installed_apps: Vec<String>,
    /// Prohibited apps uninstalled.
    pub uninstalled_apps: Vec<String>,
    /// Errors encountered during reconciliation.
    pub errors: Vec<String>,
}

/// Enforces [`FlatpakPolicySpec`] (remote allowlist/blocklist and required/prohibited apps).
pub fn reconcile_flatpak_policy(
    policy: &FlatpakPolicySpec,
    inventory: &FlatpakInventory,
    executor: &dyn FlatpakExecutor,
) -> FlatpakReconcileOutcome {
    let mut outcome = FlatpakReconcileOutcome::default();

    for remote in &inventory.remotes {
        let blocked = policy.blocked_remotes.iter().any(|b| b == &remote.name);
        let disallowed = !policy.allowed_remotes.is_empty()
            && !policy.allowed_remotes.iter().any(|a| a == &remote.name);
        if (blocked || disallowed) && remote.installation == FlatpakInstallation::System {
            match executor.remove_remote(&remote.name) {
                Ok(()) => outcome.removed_remotes.push(remote.name.clone()),
                Err(e) => outcome.errors.push(e),
            }
        }
    }

    for app_id in &policy.required_apps {
        let installed = inventory
            .apps
            .iter()
            .any(|a| a.app_id == *app_id && a.installation == FlatpakInstallation::System);
        if !installed {
            match executor.install_app(app_id) {
                Ok(()) => outcome.installed_apps.push(app_id.clone()),
                Err(e) => outcome.errors.push(e),
            }
        }
    }

    for app_id in &policy.prohibited_apps {
        let installed = inventory
            .apps
            .iter()
            .any(|a| a.app_id == *app_id && a.installation == FlatpakInstallation::System);
        if installed {
            match executor.uninstall_app(app_id) {
                Ok(()) => outcome.uninstalled_apps.push(app_id.clone()),
                Err(e) => outcome.errors.push(e),
            }
        }
    }

    outcome
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Mutex;

    #[derive(Default)]
    struct MockFlatpakExecutor {
        calls: Mutex<Vec<String>>,
    }

    impl FlatpakExecutor for MockFlatpakExecutor {
        fn add_remote(&self, name: &str, url: &str) -> Result<(), String> {
            self.calls
                .lock()
                .expect("lock")
                .push(format!("add_remote:{name}:{url}"));
            Ok(())
        }

        fn remove_remote(&self, name: &str) -> Result<(), String> {
            self.calls
                .lock()
                .expect("lock")
                .push(format!("remove_remote:{name}"));
            Ok(())
        }

        fn install_app(&self, app_id: &str) -> Result<(), String> {
            self.calls
                .lock()
                .expect("lock")
                .push(format!("install:{app_id}"));
            Ok(())
        }

        fn uninstall_app(&self, app_id: &str) -> Result<(), String> {
            self.calls
                .lock()
                .expect("lock")
                .push(format!("uninstall:{app_id}"));
            Ok(())
        }
    }

    #[test]
    fn parses_flatpak_outputs_and_reconciles_policy() {
        let apps = parse_flatpak_apps(
            "org.gnome.Calculator\tCalculator\t47.0\tstable\tfedora\tsystem\torg.fedoraproject.Platform/x86_64/f45\n\
             com.example.Prohibited\tBadApp\t1.0\tstable\tflathub\tsystem\torg.gnome.Platform/x86_64/48\n",
        );
        let remotes = parse_flatpak_remotes(
            "fedora\tocis://registry.fedoraproject.org\tsystem,oci\n\
             untrusted-remote\thttps://evil.invalid/repo\tsystem,filtered\n",
        );
        let updates = parse_flatpak_updates("org.gnome.Calculator\tstable\tfedora\t47.1\n");
        let inv = FlatpakInventory::from_parts(Utc::now(), apps, remotes, updates);

        assert_eq!(inv.summary.installed_count, 2);
        assert_eq!(inv.summary.remotes_count, 2);
        assert_eq!(inv.summary.updates_available_count, 1);

        let policy = FlatpakPolicySpec {
            allowed_remotes: vec!["fedora".to_owned()],
            blocked_remotes: Vec::new(),
            required_apps: vec!["org.mozilla.firefox".to_owned()],
            prohibited_apps: vec!["com.example.Prohibited".to_owned()],
        };
        let exec = MockFlatpakExecutor::default();
        let outcome = reconcile_flatpak_policy(&policy, &inv, &exec);

        assert_eq!(outcome.removed_remotes, vec!["untrusted-remote"]);
        assert_eq!(outcome.installed_apps, vec!["org.mozilla.firefox"]);
        assert_eq!(outcome.uninstalled_apps, vec!["com.example.Prohibited"]);
        assert_eq!(outcome.errors, Vec::<String>::new());
    }

    #[test]
    #[cfg(unix)]
    fn collector_queries_all_runtimes_and_reports_partial_results() {
        use std::os::unix::fs::PermissionsExt as _;
        let directory =
            std::env::temp_dir().join(format!("zorva-flatpak-test-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir(&directory).unwrap();
        let executable = directory.join("flatpak");
        std::fs::write(&executable, r#"#!/bin/sh
case "$1:$2" in
 list:--app) printf 'org.example.App\tApp\t1\tstable\tremote\tsystem\t\nmalformed\n' ;;
 list:--runtime) test "$3" = --all || exit 9; printf 'org.example.Extension\tExtension\t1\tstable\tremote\tsystem\n' ;;
 remotes:*) exit 7 ;;
 remote-ls:*) exit 0 ;;
 *) exit 8 ;;
esac
"#).unwrap();
        std::fs::set_permissions(&executable, std::fs::Permissions::from_mode(0o700)).unwrap();
        let inventory = collect_flatpak_inventory_with(executable.as_os_str());
        assert!(!inventory.apps_collected);
        assert_eq!(inventory.apps.len(), 1);
        assert!(inventory.runtimes_collected);
        assert_eq!(inventory.runtimes[0].runtime_id, "org.example.Extension");
        assert_eq!(inventory.remotes_collected, Some(false));
        assert_eq!(inventory.updates_collected, Some(true));
        std::fs::remove_dir_all(directory).unwrap();
    }

    #[test]
    #[cfg(unix)]
    fn user_collector_queries_only_user_installations() {
        use std::os::unix::fs::PermissionsExt as _;
        let directory =
            std::env::temp_dir().join(format!("zorva-user-flatpak-test-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir(&directory).unwrap();
        let executable = directory.join("flatpak");
        std::fs::write(&executable, r#"#!/bin/sh
[ "$1" = list ] && [ "$2" = --user ] || exit 7
case "$3" in
 --app) printf 'org.example.User\tApp\t1\tstable\tremote\tuser\t\n' ;;
 --runtime) [ "$4" = --all ] || exit 8; printf 'org.example.Runtime\tRuntime\t2\tstable\tremote\tuser\n' ;;
 *) exit 9 ;;
esac
"#).unwrap();
        std::fs::set_permissions(&executable, std::fs::Permissions::from_mode(0o700)).unwrap();
        let report = collect_user_flatpak_with(executable.as_os_str());
        assert!(report.apps_collected && report.runtimes_collected);
        assert_eq!(report.apps[0].installation, FlatpakInstallation::User);
        assert_eq!(report.runtimes[0].installation, FlatpakInstallation::User);
        std::fs::remove_dir_all(directory).unwrap();
    }

    #[test]
    #[cfg(unix)]
    fn collection_rejects_failed_malformed_and_non_utf8_output() {
        use std::os::unix::process::ExitStatusExt as _;
        let output = |status, stdout: &[u8]| std::process::Output {
            status: std::process::ExitStatus::from_raw(status),
            stdout: stdout.to_vec(),
            stderr: vec![],
        };
        let app = b"org.example.App\tApp\t1.0\tstable\tremote\tsystem\t\n";
        let (apps, complete) = parse_collection(Some(output(0, app)), 6, parse_flatpak_apps);
        assert!(complete);
        assert_eq!(apps.len(), 1);
        assert_eq!(apps[0].runtime, None);
        let partial = b"org.example.App\tApp\t1.0\tstable\tremote\tsystem\t\nmalformed\n";
        let (apps, complete) = parse_collection(Some(output(0, partial)), 6, parse_flatpak_apps);
        assert_eq!(apps.len(), 1);
        assert!(!complete);
        assert!(!parse_collection(Some(output(256, app)), 6, parse_flatpak_apps).1);
        assert!(!parse_collection(Some(output(0, b"\xff")), 6, parse_flatpak_apps).1);
        assert!(parse_collection(Some(output(0, b"")), 6, parse_flatpak_apps).1);
        assert!(!parse_collection(None, 6, parse_flatpak_apps).1);
        let runtime = b"org.example.Platform\tPlatform\t1\tstable\tremote\tsystem\ninvalid\n";
        let (runtimes, complete) =
            parse_collection(Some(output(0, runtime)), 6, parse_flatpak_runtimes);
        assert_eq!(runtimes.len(), 1);
        assert!(!complete);
    }

    #[test]
    fn parses_runtimes_without_treating_branch_as_version() {
        let runtimes = parse_flatpak_runtimes(
            "org.example.Platform\tPlatform\t2.1\tstable\tflathub\tsystem\n\
             org.example.Extension\tExtension\t\t23.08\tflathub\tuser\n",
        );
        assert_eq!(runtimes.len(), 2);
        assert_eq!(runtimes[0].version.as_deref(), Some("2.1"));
        assert_eq!(runtimes[1].version, None);
        assert_eq!(runtimes[1].branch, "23.08");
        assert_eq!(runtimes[1].installation, FlatpakInstallation::User);
    }
}
