//! Read-only Fedora (`rpm` + `dnf5`) package and security advisory collector.

use chrono::{DateTime, Utc};
use serde_json::Value;
use std::collections::{BTreeMap, HashMap};
use std::ffi::OsString;
use std::path::PathBuf;
use std::process::{Command, Output, Stdio};
use std::time::Duration;
use zorva_core::{
    AdvisorySeverity, AvailableUpdate, InstalledPackage, PackageDataStatus, PackageInventory,
    SecurityAdvisory,
};

const QUERY_TIMEOUT: Duration = Duration::from_secs(60);
const MAX_QUERY_STDOUT: u64 = 64 * 1024 * 1024;
const MAX_QUERY_STDERR: u64 = 1024 * 1024;

async fn read_query_output(
    reader: impl tokio::io::AsyncRead + Unpin,
    limit: u64,
) -> std::io::Result<Vec<u8>> {
    use tokio::io::AsyncReadExt as _;
    let mut bytes = Vec::new();
    reader.take(limit + 1).read_to_end(&mut bytes).await?;
    if u64::try_from(bytes.len()).unwrap_or(u64::MAX) > limit {
        return Err(std::io::Error::other(
            "package query output exceeds its size limit",
        ));
    }
    Ok(bytes)
}

fn bounded_query(
    mut command: Command,
    timeout: Duration,
    stdout_limit: u64,
    stderr_limit: u64,
) -> std::io::Result<Output> {
    command
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    std::thread::scope(|scope| {
        scope
            .spawn(move || {
                let runtime = tokio::runtime::Builder::new_current_thread()
                    .enable_all()
                    .build()?;
                runtime.block_on(async move {
                    let mut command = tokio::process::Command::from(command);
                    command.kill_on_drop(true);
                    let mut child = command.spawn()?;
                    let stdout = child
                        .stdout
                        .take()
                        .ok_or_else(|| std::io::Error::other("package query stdout unavailable"))?;
                    let stderr = child
                        .stderr
                        .take()
                        .ok_or_else(|| std::io::Error::other("package query stderr unavailable"))?;
                    let result = tokio::time::timeout(timeout, async {
                        let (status, stdout, stderr) = tokio::try_join!(
                            child.wait(),
                            read_query_output(stdout, stdout_limit),
                            read_query_output(stderr, stderr_limit)
                        )?;
                        Ok(Output {
                            status,
                            stdout,
                            stderr,
                        })
                    })
                    .await;
                    match result {
                        Ok(Ok(output)) => Ok(output),
                        other => {
                            let _ = child.start_kill();
                            let _ =
                                tokio::time::timeout(Duration::from_secs(2), child.wait()).await;
                            match other {
                                Ok(Err(error)) => Err(error),
                                Err(_) => Err(std::io::Error::new(
                                    std::io::ErrorKind::TimedOut,
                                    "package query timed out",
                                )),
                                Ok(Ok(_)) => unreachable!(),
                            }
                        }
                    }
                })
            })
            .join()
            .map_err(|_| std::io::Error::other("package query worker panicked"))?
    })
}

/// Errors that can occur while collecting Fedora package inventory.
#[derive(Debug, thiserror::Error)]
pub enum CollectorError {
    /// Failed to prepare the agent's private DNF query directory.
    #[error("failed to prepare the DNF query directory: {0}")]
    DnfQueryDirectory(#[source] std::io::Error),

    /// Failed to spawn an external package-query tool (`rpm` or `dnf5`).
    #[error("failed to execute '{program}': {source}")]
    Spawn {
        /// Executable name.
        program: &'static str,
        /// Underlying I/O error.
        #[source]
        source: std::io::Error,
    },

    /// External command exited with an unexpected status code.
    #[error("'{program}' exited with status {code}: {stderr}")]
    CommandFailed {
        /// Executable name.
        program: &'static str,
        /// Process exit code (`-1` if terminated by signal).
        code: i32,
        /// Captured stderr output.
        stderr: String,
    },

    /// Failed to parse JSON output from `dnf5`.
    #[error("failed to parse dnf5 JSON output: {0}")]
    InvalidJson(#[from] serde_json::Error),

    /// DNF advisory output is not valid UTF-8.
    #[error("dnf5 advisory output is not valid UTF-8")]
    InvalidAdvisoryEncoding,

    /// The JSON does not contain recognisable advisory records.
    #[error("unexpected dnf5 advisory JSON format")]
    InvalidAdvisoryFormat,

    /// The JSON does not contain recognisable upgrade records.
    #[error("unexpected dnf5 upgrade JSON format")]
    InvalidUpgradeFormat,

    /// RPM returned output that is not valid UTF-8.
    #[error("RPM inventory output is not valid UTF-8")]
    InvalidRpmEncoding,

    /// RPM returned a row with missing, extra or invalid fields.
    #[error("invalid RPM inventory row {line}")]
    InvalidRpmRow {
        /// One-based row number in the RPM output.
        line: usize,
    },
}

/// Collects installed RPMs, available `dnf5` upgrades, and unapplied security advisories.
///
/// All commands are strictly read-only and never mutate system packages.
///
/// # Errors
///
/// Returns [`CollectorError`] if `rpm` fails. If `dnf5` metadata is unavailable or offline,
/// updates/advisories degrade gracefully with a warning log rather than failing collection.
pub fn collect_fedora_inventory() -> Result<PackageInventory, CollectorError> {
    let installed = query_installed_rpms()?;
    let installed_map: HashMap<(&str, &str), String> = installed
        .iter()
        .map(|pkg| ((pkg.name.as_str(), pkg.arch.as_str()), pkg.evr()))
        .collect();

    let advisories = query_dnf5_security_advisories();
    let updates = query_dnf5_check_upgrade(&installed_map);
    Ok(inventory_from_queries(installed, advisories, updates))
}

fn inventory_from_queries(
    installed: Vec<InstalledPackage>,
    advisories: Result<Vec<SecurityAdvisory>, CollectorError>,
    updates: Result<Vec<AvailableUpdate>, CollectorError>,
) -> PackageInventory {
    let (security_advisories, advisories_status) = match advisories {
        Ok(list) => (list, PackageDataStatus::Available),
        Err(err) => {
            tracing::warn!(%err, "failed to query dnf5 security advisories; continuing with empty list");
            (Vec::new(), PackageDataStatus::Unavailable)
        }
    };

    let (mut updates, updates_status) = match updates {
        Ok(list) => (list, PackageDataStatus::Available),
        Err(err) => {
            tracing::warn!(%err, "failed to query dnf5 check-upgrade; continuing with empty list");
            (Vec::new(), PackageDataStatus::Unavailable)
        }
    };

    correlate_updates_with_advisories(&mut updates, &security_advisories);

    let mut inventory =
        PackageInventory::from_parts(Utc::now(), installed, updates, security_advisories);
    inventory.summary.security_advisories_status = advisories_status;
    inventory.summary.updates_status = updates_status;
    inventory
}

fn query_installed_rpms() -> Result<Vec<InstalledPackage>, CollectorError> {
    let mut command = Command::new("rpm");
    command.args([
        "-qa",
        "--qf",
        "%{NAME}\t%{EPOCHNUM}\t%{VERSION}\t%{RELEASE}\t%{ARCH}\n",
    ]);
    let output = bounded_query(command, QUERY_TIMEOUT, MAX_QUERY_STDOUT, MAX_QUERY_STDERR)
        .map_err(|source| CollectorError::Spawn {
            program: "rpm",
            source,
        })?;

    if !output.status.success() {
        return Err(CollectorError::CommandFailed {
            program: "rpm",
            code: output.status.code().unwrap_or(-1),
            stderr: String::from_utf8_lossy(&output.stderr).trim().to_owned(),
        });
    }

    let stdout =
        String::from_utf8(output.stdout).map_err(|_| CollectorError::InvalidRpmEncoding)?;
    parse_rpm_qa(&stdout)
}

fn dnf5_query_command() -> Result<Command, CollectorError> {
    let mut command = Command::new("dnf5");
    if let Some(directory) = std::env::var_os("ZORVA_DNF_QUERY_DIR").filter(|path| !path.is_empty())
    {
        let directory = PathBuf::from(directory);
        std::fs::create_dir_all(&directory).map_err(CollectorError::DnfQueryDirectory)?;
        for option in [
            "--setopt=system_cachedir=",
            "--setopt=cachedir=",
            "--setopt=logdir=",
        ] {
            let mut argument = OsString::from(option);
            argument.push(&directory);
            command.arg(argument);
        }
    } else {
        command.arg("--setopt=logdir=/tmp");
    }
    Ok(command)
}

fn query_dnf5_check_upgrade(
    installed_map: &HashMap<(&str, &str), String>,
) -> Result<Vec<AvailableUpdate>, CollectorError> {
    let mut command = dnf5_query_command()?;
    command.args(["check-upgrade", "-q", "--json"]);
    let output = bounded_query(command, QUERY_TIMEOUT, MAX_QUERY_STDOUT, MAX_QUERY_STDERR)
        .map_err(|source| CollectorError::Spawn {
            program: "dnf5",
            source,
        })?;

    // Text output may return 100 for updates; JSON output can return 0 even with updates.
    let code = output.status.code().unwrap_or(-1);
    if code != 0 && code != 100 {
        return Err(CollectorError::CommandFailed {
            program: "dnf5",
            code,
            stderr: String::from_utf8_lossy(&output.stderr).trim().to_owned(),
        });
    }

    let json: Value = serde_json::from_slice(&output.stdout)?;
    parse_dnf5_upgrades_json(&json, installed_map)
}

fn query_dnf5_security_advisories() -> Result<Vec<SecurityAdvisory>, CollectorError> {
    let mut command = dnf5_query_command()?;
    command.args(["advisory", "info", "--security", "--available", "--json"]);
    let output = bounded_query(command, QUERY_TIMEOUT, MAX_QUERY_STDOUT, MAX_QUERY_STDERR)
        .map_err(|source| CollectorError::Spawn {
            program: "dnf5",
            source,
        })?;

    if !output.status.success() {
        return Err(CollectorError::CommandFailed {
            program: "dnf5",
            code: output.status.code().unwrap_or(-1),
            stderr: String::from_utf8_lossy(&output.stderr).trim().to_owned(),
        });
    }

    parse_dnf5_advisories_bytes(&output.stdout)
}

/// Parses tab-separated output from `rpm -qa --qf '%{NAME}\t%{EPOCHNUM}\t%{VERSION}\t%{RELEASE}\t%{ARCH}\n'`.
///
/// # Errors
///
/// Returns an error if a row is incomplete or its epoch is invalid.
pub fn parse_rpm_qa(output: &str) -> Result<Vec<InstalledPackage>, CollectorError> {
    let mut packages = Vec::new();
    for (index, line) in output.lines().enumerate() {
        if line.is_empty() {
            continue;
        }
        let invalid = || CollectorError::InvalidRpmRow { line: index + 1 };
        let mut parts = line.split('\t');
        let (Some(name), Some(epoch_str), Some(version), Some(release), Some(arch)) = (
            parts.next(),
            parts.next(),
            parts.next(),
            parts.next(),
            parts.next(),
        ) else {
            return Err(invalid());
        };
        if parts.next().is_some()
            || [name, epoch_str, version, release, arch]
                .iter()
                .any(|field| field.is_empty() || field.trim() != *field)
            || !epoch_str.bytes().all(|byte| byte.is_ascii_digit())
        {
            return Err(invalid());
        }
        let epoch = epoch_str.parse::<u32>().map_err(|_| invalid())?;
        packages.push(InstalledPackage {
            name: name.to_owned(),
            epoch,
            version: version.to_owned(),
            release: release.to_owned(),
            arch: arch.to_owned(),
        });
    }
    packages.sort_by(|a, b| a.name.cmp(&b.name).then_with(|| a.arch.cmp(&b.arch)));
    Ok(packages)
}

/// Parses structured `dnf5 check-upgrade --json` output.
///
/// # Errors
///
/// Returns an error if a section or package record has an unexpected format.
pub fn parse_dnf5_upgrades_json<S: std::hash::BuildHasher>(
    json: &Value,
    installed_map: &HashMap<(&str, &str), String, S>,
) -> Result<Vec<AvailableUpdate>, CollectorError> {
    fn fields(row: &Value) -> Result<(&str, &str, &str, &str), CollectorError> {
        let field = |key| {
            row.get(key)
                .and_then(Value::as_str)
                .filter(|value| !value.trim().is_empty())
                .ok_or(CollectorError::InvalidUpgradeFormat)
        };
        Ok((
            field("name")?,
            field("arch")?,
            field("evr")?,
            field("repository")?,
        ))
    }

    let sections = json
        .as_object()
        .ok_or(CollectorError::InvalidUpgradeFormat)?;
    let mut updates = Vec::new();
    for (section, rows) in sections {
        if section != "upgrades" && section != "obsoleting_packages" {
            return Err(CollectorError::InvalidUpgradeFormat);
        }
        for row in rows
            .as_array()
            .ok_or(CollectorError::InvalidUpgradeFormat)?
        {
            let (name, arch, evr, repository) = fields(row)?;
            if let Some(obsoletes) = row.get("obsoletes") {
                for old in obsoletes
                    .as_array()
                    .ok_or(CollectorError::InvalidUpgradeFormat)?
                {
                    fields(old)?;
                }
            }
            updates.push(AvailableUpdate {
                name: name.to_owned(),
                current_version: installed_map.get(&(name, arch)).cloned(),
                available_version: evr.to_owned(),
                arch: arch.to_owned(),
                repository: repository.to_owned(),
                advisory_id: None,
                severity: None,
            });
        }
    }
    updates.sort_by(|a, b| a.name.cmp(&b.name));
    Ok(updates)
}

/// Parses `dnf5 check-upgrade -q` output lines (`<name>.<arch> <available-evr> <repo>`).
#[must_use]
pub fn parse_dnf_check_upgrade<S: std::hash::BuildHasher>(
    output: &str,
    installed_map: &HashMap<(&str, &str), String, S>,
) -> Vec<AvailableUpdate> {
    let mut updates = Vec::new();
    for line in output.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty()
            || trimmed.starts_with("Obsoleting")
            || trimmed.starts_with("Updating")
            || trimmed.starts_with("Repositories")
        {
            continue;
        }
        let fields: Vec<&str> = trimmed.split_whitespace().collect();
        if fields.len() < 3 {
            continue;
        }
        let Some((name, arch)) = fields[0].rsplit_once('.') else {
            continue;
        };
        if name.is_empty() || arch.is_empty() {
            continue;
        }
        let available_version = fields[1].to_owned();
        let repository = fields[2].to_owned();
        let current_version = installed_map.get(&(name, arch)).cloned();

        updates.push(AvailableUpdate {
            name: name.to_owned(),
            current_version,
            available_version,
            arch: arch.to_owned(),
            repository,
            advisory_id: None,
            severity: None,
        });
    }
    updates.sort_by(|a, b| a.name.cmp(&b.name));
    updates
}

fn parse_dnf5_advisories_bytes(output: &[u8]) -> Result<Vec<SecurityAdvisory>, CollectorError> {
    let output =
        std::str::from_utf8(output).map_err(|_| CollectorError::InvalidAdvisoryEncoding)?;
    parse_dnf5_advisories_json(output)
}

/// Parses JSON output from `dnf5 advisory info --security --available --json`
/// (and also tolerates flat `dnf5 advisory list --json` rows).
///
/// # Errors
///
/// Returns an error if output is invalid JSON or has an unrecognised advisory format.
pub fn parse_dnf5_advisories_json(output: &str) -> Result<Vec<SecurityAdvisory>, CollectorError> {
    let root: Value = serde_json::from_str(output)?;
    let items = if let Some(arr) = root.as_array() {
        arr.as_slice()
    } else if let Some(arr) = root.get("advisories").and_then(Value::as_array) {
        arr.as_slice()
    } else {
        return Err(CollectorError::InvalidAdvisoryFormat);
    };

    let mut by_id: BTreeMap<String, SecurityAdvisory> = BTreeMap::new();

    for item in items {
        let Some(id) = item
            .get("Name")
            .or_else(|| item.get("name"))
            .or_else(|| item.get("Id"))
            .or_else(|| item.get("id"))
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
        else {
            return Err(CollectorError::InvalidAdvisoryFormat);
        };

        let title = item
            .get("Title")
            .or_else(|| item.get("title"))
            .and_then(Value::as_str)
            .unwrap_or(id)
            .trim()
            .to_owned();

        let severity = item
            .get("Severity")
            .or_else(|| item.get("severity"))
            .and_then(Value::as_str)
            .map_or(AdvisorySeverity::Unknown, AdvisorySeverity::from_label);

        let issued_at = item
            .get("Issued")
            .or_else(|| item.get("issued"))
            .or_else(|| item.get("buildtime"))
            .or_else(|| item.get("date"))
            .and_then(|v| {
                v.as_i64()
                    .and_then(|ts| DateTime::<Utc>::from_timestamp(ts, 0))
                    .or_else(|| {
                        v.as_str()
                            .and_then(|s| DateTime::parse_from_rfc3339(s).ok())
                            .map(|dt| dt.with_timezone(&Utc))
                    })
            });

        let cves = extract_advisory_cves(item)?;
        let packages = extract_advisory_packages(item)?;

        let entry = by_id
            .entry(id.to_owned())
            .or_insert_with(|| SecurityAdvisory {
                id: id.to_owned(),
                title,
                severity,
                cves: Vec::new(),
                packages: Vec::new(),
                issued_at,
            });
        if severity > entry.severity {
            entry.severity = severity;
        }
        for cve in cves {
            if !entry.cves.contains(&cve) {
                entry.cves.push(cve);
            }
        }
        for pkg in packages {
            if !entry.packages.contains(&pkg) {
                entry.packages.push(pkg);
            }
        }
    }

    let mut advisories: Vec<SecurityAdvisory> = by_id.into_values().collect();
    advisories.sort_by(|a, b| b.severity.cmp(&a.severity).then_with(|| a.id.cmp(&b.id)));
    Ok(advisories)
}

fn nonempty_string(value: &Value) -> Result<&str, CollectorError> {
    value
        .as_str()
        .filter(|s| !s.trim().is_empty())
        .ok_or(CollectorError::InvalidAdvisoryFormat)
}

fn extract_advisory_cves(item: &Value) -> Result<Vec<String>, CollectorError> {
    let mut cves = Vec::new();
    if let Some(references) = item.get("references").or_else(|| item.get("References")) {
        for reference in references
            .as_array()
            .ok_or(CollectorError::InvalidAdvisoryFormat)?
        {
            let kind = nonempty_string(
                reference
                    .get("Type")
                    .or_else(|| reference.get("type"))
                    .ok_or(CollectorError::InvalidAdvisoryFormat)?,
            )?;
            if kind.eq_ignore_ascii_case("cve") {
                let id = nonempty_string(
                    reference
                        .get("Id")
                        .or_else(|| reference.get("id"))
                        .ok_or(CollectorError::InvalidAdvisoryFormat)?,
                )?;
                cves.push(id.to_owned());
            }
        }
    }
    Ok(cves)
}

fn extract_advisory_packages(item: &Value) -> Result<Vec<String>, CollectorError> {
    fn append(packages: &mut Vec<String>, values: &Value) -> Result<(), CollectorError> {
        for value in values
            .as_array()
            .ok_or(CollectorError::InvalidAdvisoryFormat)?
        {
            packages.push(extract_package_label(value)?);
        }
        Ok(())
    }
    fn collection(packages: &mut Vec<String>, value: &Value) -> Result<(), CollectorError> {
        let object = value
            .as_object()
            .ok_or(CollectorError::InvalidAdvisoryFormat)?;
        if let Some(values) = object.get("packages") {
            append(packages, values)?;
        }
        Ok(())
    }
    let mut packages = Vec::new();
    if let Some(collections) = item.get("collections").or_else(|| item.get("Collections")) {
        if let Some(values) = collections.as_array() {
            for value in values {
                collection(&mut packages, value)?;
            }
        } else {
            collection(&mut packages, collections)?;
        }
    }
    if let Some(values) = item.get("packages") {
        append(&mut packages, values)?;
    }
    if let Some(name) = item.get("package_name") {
        let name = nonempty_string(name)?;
        let evr = item.get("evr").map(nonempty_string).transpose()?;
        let arch = item.get("arch").map(nonempty_string).transpose()?;
        packages.push(match (evr, arch) {
            (Some(evr), Some(arch)) => format!("{name}-{evr}.{arch}"),
            (None, None) => name.to_owned(),
            _ => return Err(CollectorError::InvalidAdvisoryFormat),
        });
    }
    Ok(packages)
}

fn extract_package_label(pkg: &Value) -> Result<String, CollectorError> {
    if pkg.is_string() {
        return Ok(nonempty_string(pkg)?.to_owned());
    }
    if let Some(nevra) = pkg.get("nevra") {
        return Ok(nonempty_string(nevra)?.to_owned());
    }
    let name = nonempty_string(
        pkg.get("name")
            .ok_or(CollectorError::InvalidAdvisoryFormat)?,
    )?;
    let evr = pkg.get("evr").map(nonempty_string).transpose()?;
    let arch = pkg.get("arch").map(nonempty_string).transpose()?;
    match (evr, arch) {
        (Some(evr), Some(arch)) => Ok(format!("{name}-{evr}.{arch}")),
        (None, None) => Ok(name.to_owned()),
        _ => Err(CollectorError::InvalidAdvisoryFormat),
    }
}

/// Annotates [`AvailableUpdate`] entries with matching security advisory IDs and severities.
pub fn correlate_updates_with_advisories(
    updates: &mut [AvailableUpdate],
    advisories: &[SecurityAdvisory],
) {
    for update in updates {
        for adv in advisories {
            let matches_pkg = adv.packages.iter().any(|package| {
                if package == &update.name {
                    return true;
                }
                let Some(nev) = package.strip_suffix(&format!(".{}", update.arch)) else {
                    return false;
                };
                let Some((name_version, release)) = nev.rsplit_once('-') else {
                    return false;
                };
                let Some((name, version)) = name_version.rsplit_once('-') else {
                    return false;
                };
                if name != update.name || version.is_empty() || release.is_empty() {
                    return false;
                }
                let fixed = format!("{version}-{release}");
                let compare = zorva_core::protection::advisories::evr_cmp;
                compare(&update.available_version, &fixed) != std::cmp::Ordering::Less
                    && update
                        .current_version
                        .as_ref()
                        .is_none_or(|current| compare(current, &fixed) == std::cmp::Ordering::Less)
            });
            if matches_pkg {
                let replace = update.severity.is_none_or(|cur| adv.severity > cur);
                if replace {
                    update.advisory_id = Some(adv.id.clone());
                    update.severity = Some(adv.severity);
                }
            }
        }
    }
}

/// Detects the OS pretty name from `/etc/os-release`, falling back to `default_version`.
#[must_use]
pub fn detect_os_version(default_version: &str) -> String {
    let Ok(contents) = std::fs::read_to_string("/etc/os-release") else {
        return default_version.to_owned();
    };
    parse_os_release_pretty_name(&contents).unwrap_or_else(|| default_version.to_owned())
}

/// Extracts `PRETTY_NAME` from `/etc/os-release` contents.
#[must_use]
pub fn parse_os_release_pretty_name(contents: &str) -> Option<String> {
    for line in contents.lines() {
        if let Some(raw) = line.strip_prefix("PRETTY_NAME=") {
            let trimmed = raw.trim().trim_matches('"').trim_matches('\'');
            if !trimmed.is_empty() {
                return Some(trimmed.to_owned());
            }
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[cfg(unix)]
    #[test]
    fn package_query_bounds_runtime_and_output() {
        let mut slow = Command::new("sleep");
        slow.arg("5");
        let error = bounded_query(slow, Duration::from_millis(100), 64, 64).unwrap_err();
        assert_eq!(error.kind(), std::io::ErrorKind::TimedOut);

        let mut noisy = Command::new("sh");
        noisy.args(["-c", "printf 123456789"]);
        let error = bounded_query(noisy, Duration::from_secs(2), 8, 64).unwrap_err();
        assert!(error.to_string().contains("size limit"));

        let mut noisy_stderr = Command::new("sh");
        noisy_stderr.args(["-c", "printf 123456789 >&2"]);
        let error = bounded_query(noisy_stderr, Duration::from_secs(2), 64, 8).unwrap_err();
        assert!(error.to_string().contains("size limit"));

        let mut normal = Command::new("sh");
        normal.args(["-c", "printf ok"]);
        let output = bounded_query(normal, Duration::from_secs(2), 64, 64).unwrap();
        assert!(output.status.success());
        assert_eq!(output.stdout, b"ok");
    }

    #[test]
    fn structured_upgrades_validate_all_sections_and_preserve_replacements() {
        let installed = HashMap::from([(("pkg", "x86_64"), "1-1".to_owned())]);
        let output = serde_json::json!({
            "upgrades": [{"name":"pkg", "arch":"x86_64", "evr":"2-1", "repository":"updates"}],
            "obsoleting_packages": [{"name":"new", "arch":"noarch", "evr":"3-1", "repository":"updates",
                "obsoletes":[{"name":"old", "arch":"noarch", "evr":"1-1", "repository":"installed"}]}]
        });
        let updates = parse_dnf5_upgrades_json(&output, &installed).unwrap();
        assert_eq!(updates.len(), 2);
        assert_eq!(updates[0].name, "new");
        assert_eq!(updates[1].current_version.as_deref(), Some("1-1"));
        assert_eq!(
            parse_dnf5_upgrades_json(&serde_json::json!({}), &installed).unwrap(),
            Vec::<AvailableUpdate>::new()
        );

        for invalid in [
            serde_json::json!([]),
            serde_json::json!({"unknown": []}),
            serde_json::json!({"upgrades": {}}),
            serde_json::json!({"upgrades": [{"name":"pkg"}]}),
            serde_json::json!({"upgrades": [{"name":"", "arch":"x", "evr":"1", "repository":"r"}]}),
            serde_json::json!({"obsoleting_packages": [{"name":"new", "arch":"x", "evr":"1", "repository":"r", "obsoletes":[{}]}]}),
        ] {
            let inventory = inventory_from_queries(
                Vec::new(),
                Ok(Vec::new()),
                parse_dnf5_upgrades_json(&invalid, &installed),
            );
            assert_eq!(
                inventory.summary.updates_status,
                PackageDataStatus::Unavailable
            );
            assert_eq!(
                inventory.summary.security_advisories_status,
                PackageDataStatus::Available
            );
        }
        assert!(serde_json::from_slice::<Value>(b"\xff").is_err());
    }

    #[test]
    fn failed_queries_are_not_reported_as_empty_successes() {
        let failure = || CollectorError::DnfQueryDirectory(std::io::Error::other("fixture"));
        let inventory = inventory_from_queries(Vec::new(), Err(failure()), Err(failure()));
        assert_eq!(
            inventory.summary.security_advisories_status,
            PackageDataStatus::Unavailable
        );
        assert_eq!(
            inventory.summary.updates_status,
            PackageDataStatus::Unavailable
        );
        let inventory = inventory_from_queries(Vec::new(), Ok(Vec::new()), Ok(Vec::new()));
        assert_eq!(
            inventory.summary.security_advisories_status,
            PackageDataStatus::Available
        );
        assert_eq!(
            inventory.summary.updates_status,
            PackageDataStatus::Available
        );
    }

    #[test]
    fn parses_rpm_qa_lines() {
        let raw = "openssl-libs\t1\t3.2.4\t1.fc45\tx86_64\n\
                   hatos-test-pkg\t0\t1.0.0\t1.fc45\tnoarch\n";
        let pkgs = parse_rpm_qa(raw).unwrap();
        assert_eq!(pkgs.len(), 2);
        assert_eq!(pkgs[0].name, "hatos-test-pkg");
        assert_eq!(pkgs[0].evr(), "1.0.0-1.fc45");
        assert_eq!(pkgs[1].name, "openssl-libs");
        assert_eq!(pkgs[1].evr(), "1:3.2.4-1.fc45");
    }

    #[test]
    fn advisory_correlation_requires_exact_package_and_architecture() {
        let advisory = |package: &str| SecurityAdvisory {
            id: "FEDORA-TEST".to_owned(),
            title: "fixture".to_owned(),
            severity: AdvisorySeverity::Important,
            cves: Vec::new(),
            packages: vec![package.to_owned()],
            issued_at: None,
        };
        let update = || AvailableUpdate {
            name: "example".to_owned(),
            current_version: None,
            available_version: "2-1.fc45".to_owned(),
            arch: "x86_64".to_owned(),
            repository: "updates".to_owned(),
            advisory_id: None,
            severity: None,
        };
        for package in [
            "example-extra",
            "example-extra-2-1.fc45.x86_64",
            "example-2-1.fc45.aarch64",
        ] {
            let mut updates = [update()];
            correlate_updates_with_advisories(&mut updates, &[advisory(package)]);
            assert_eq!(updates[0].advisory_id, None, "{package}");
        }
        for package in ["example", "example-2-1.fc45.x86_64"] {
            let mut updates = [update()];
            correlate_updates_with_advisories(&mut updates, &[advisory(package)]);
            assert_eq!(
                updates[0].advisory_id.as_deref(),
                Some("FEDORA-TEST"),
                "{package}"
            );
        }
        for (available, package, expected) in [
            ("1-9.fc45", "example-2-1.fc45.x86_64", false),
            ("2-1.fc45", "example-2-1.fc45.x86_64", true),
            ("2-2.fc45", "example-2-1.fc45.x86_64", true),
            ("1:1-1.fc45", "example-2-1.fc45.x86_64", true),
            ("2-1.fc45", "example-1:1-1.fc45.x86_64", false),
        ] {
            let mut updates = [update()];
            updates[0].available_version = available.to_owned();
            correlate_updates_with_advisories(&mut updates, &[advisory(package)]);
            assert_eq!(
                updates[0].advisory_id.is_some(),
                expected,
                "{available} / {package}"
            );
        }
        for (current, expected) in [("1-1.fc45", true), ("2-1.fc45", false), ("3-1.fc45", false)] {
            let mut updates = [update()];
            updates[0].current_version = Some(current.to_owned());
            correlate_updates_with_advisories(&mut updates, &[advisory("example-2-1.fc45.x86_64")]);
            assert_eq!(updates[0].advisory_id.is_some(), expected, "{current}");
        }
    }

    #[test]
    fn rejects_incomplete_or_invalid_rpm_inventory_rows() {
        for row in [
            "corrupted-line",
            "pkg\tbad\t1.0\t1.fc45\tx86_64",
            "pkg\t+1\t1.0\t1.fc45\tx86_64",
            "pkg\t4294967296\t1.0\t1.fc45\tx86_64",
            "pkg\t0\t1.0\t\tx86_64",
            "pkg\t0\t1.0\t1.fc45\tx86_64\textra",
            "pkg\t0\t1.0\t1.fc45\t x86_64",
        ] {
            let input = format!("good\t0\t1.0\t1.fc45\tx86_64\n{row}\n");
            assert!(
                matches!(
                    parse_rpm_qa(&input),
                    Err(CollectorError::InvalidRpmRow { line: 2 })
                ),
                "{row}"
            );
        }
        assert_eq!(parse_rpm_qa("").unwrap(), Vec::<InstalledPackage>::new());
    }

    #[test]
    fn parses_dnf5_check_upgrade_and_correlates_advisories() {
        let installed = HashMap::from([(("hatos-test-pkg", "noarch"), "1.0.0-1.fc45".to_owned())]);
        let raw_upgrades = "\nhatos-test-pkg.noarch   1.0.1-1.fc45   hatos-test\n";
        let mut updates = parse_dnf_check_upgrade(raw_upgrades, &installed);
        assert_eq!(updates.len(), 1);
        assert_eq!(updates[0].current_version.as_deref(), Some("1.0.0-1.fc45"));

        let advisory_json = r#"[
            {
                "name": "FEDORA-TEST-2026-0001",
                "title": "Security fix for hatos-test-pkg",
                "type": "security",
                "severity": "Important",
                "references": [
                    { "id": "CVE-2026-00001", "type": "cve", "title": "Test CVE" }
                ],
                "collections": [
                    {
                        "packages": [
                            { "name": "hatos-test-pkg", "evr": "1.0.1-1.fc45", "arch": "noarch" }
                        ]
                    }
                ]
            }
        ]"#;

        let advisories = parse_dnf5_advisories_json(advisory_json).expect("parse advisories");
        assert_eq!(advisories.len(), 1);
        assert_eq!(advisories[0].severity, AdvisorySeverity::Important);
        assert_eq!(advisories[0].cves, vec!["CVE-2026-00001"]);

        correlate_updates_with_advisories(&mut updates, &advisories);
        assert_eq!(
            updates[0].advisory_id.as_deref(),
            Some("FEDORA-TEST-2026-0001")
        );
        assert_eq!(updates[0].severity, Some(AdvisorySeverity::Important));
    }

    #[test]
    fn malformed_advisory_json_returns_error_without_panic() {
        assert!(parse_dnf5_advisories_json("{not valid json").is_err());
        assert!(parse_dnf5_advisories_json(r#"{"unexpected": []}"#).is_err());
        assert!(parse_dnf5_advisories_json(r#"[{"unexpected": "record"}]"#).is_err());
        assert!(parse_dnf5_advisories_json(r#"[{"name": "FEDORA-1"}, {}]"#).is_err());
        assert_eq!(
            parse_dnf5_advisories_json("[]").unwrap(),
            Vec::<SecurityAdvisory>::new()
        );
        let inventory = inventory_from_queries(
            Vec::new(),
            parse_dnf5_advisories_json(r#"{"unexpected": []}"#),
            Ok(Vec::new()),
        );
        assert_eq!(
            inventory.summary.security_advisories_status,
            PackageDataStatus::Unavailable
        );
        assert!(parse_dnf5_advisories_bytes(b" \n").is_err());
        assert!(matches!(
            parse_dnf5_advisories_bytes(b"[{\"name\":\"FEDORA-\xff\"}]"),
            Err(CollectorError::InvalidAdvisoryEncoding)
        ));
        let inventory =
            inventory_from_queries(Vec::new(), parse_dnf5_advisories_bytes(b""), Ok(Vec::new()));
        assert_eq!(
            inventory.summary.security_advisories_status,
            PackageDataStatus::Unavailable
        );
        assert_eq!(
            inventory.summary.updates_status,
            PackageDataStatus::Available
        );
    }

    #[test]
    fn malformed_advisory_details_are_not_silently_omitted() {
        let invalid = [
            serde_json::json!({"references": {}}),
            serde_json::json!({"references": [{"type":"cve"}]}),
            serde_json::json!({"references": [{"type":"cve", "id":""}]}),
            serde_json::json!({"references": [{}]}),
            serde_json::json!({"collections": null}),
            serde_json::json!({"collections": [3]}),
            serde_json::json!({"collections": {"packages": "bad"}}),
            serde_json::json!({"collections": {"packages": ["valid", {}]}}),
            serde_json::json!({"packages": [{"name":"pkg", "evr":"1"}]}),
            serde_json::json!({"package_name":"pkg", "arch": 7}),
        ];
        for details in invalid {
            let mut row = details.as_object().unwrap().clone();
            row.insert("name".into(), serde_json::json!("FEDORA-test"));
            let data = serde_json::to_string(&vec![row]).unwrap();
            let inventory = inventory_from_queries(
                Vec::new(),
                parse_dnf5_advisories_json(&data),
                Ok(Vec::new()),
            );
            assert_eq!(
                inventory.summary.security_advisories_status,
                PackageDataStatus::Unavailable,
                "{data}"
            );
            assert_eq!(
                inventory.summary.updates_status,
                PackageDataStatus::Available
            );
        }
        let empty = r#"[{"name":"FEDORA-test","references":[],"collections":{}}]"#;
        assert_eq!(parse_dnf5_advisories_json(empty).unwrap().len(), 1);
    }

    #[test]
    fn parses_real_fedora45_dnf5_advisory_json() {
        let raw = r#"[
          {
            "Name":"FEDORA-TEST-2026-0001",
            "Title":"hatos-test-pkg-1.0.1-1.fc45 security update",
            "Severity":"Important",
            "Type":"security",
            "Status":"final",
            "Issued":1796083200,
            "references":[
              {
                "Title":"CVE-2026-00001 synthetic test vulnerability",
                "Id":"CVE-2026-00001",
                "Type":"cve"
              }
            ],
            "collections":{
              "packages":[
                "hatos-test-pkg-1.0.1-1.fc45.noarch"
              ]
            }
          }
        ]"#;
        let advisories = parse_dnf5_advisories_json(raw).expect("parse fedora 45 json");
        assert_eq!(advisories.len(), 1);
        assert_eq!(advisories[0].id, "FEDORA-TEST-2026-0001");
        assert_eq!(advisories[0].severity, AdvisorySeverity::Important);
        assert_eq!(advisories[0].cves, vec!["CVE-2026-00001"]);
        assert_eq!(
            advisories[0].packages,
            vec!["hatos-test-pkg-1.0.1-1.fc45.noarch"]
        );
        assert!(advisories[0].issued_at.is_some());
    }

    #[cfg(target_os = "linux")]
    #[test]
    #[ignore = "requires Fedora with cached DNF5 security advisory metadata"]
    fn cached_fedora_advisories_parse_without_losing_references_or_packages() {
        let installed = query_installed_rpms().expect("query installed RPM inventory");
        assert!(!installed.is_empty(), "no installed RPM data to validate");
        let installed_map: HashMap<(&str, &str), String> = installed
            .iter()
            .map(|package| {
                (
                    (package.name.as_str(), package.arch.as_str()),
                    package.evr(),
                )
            })
            .collect();
        let mut updates = Command::new("dnf5");
        updates.args([
            "--cacheonly",
            "--setopt=logdir=/tmp",
            "check-upgrade",
            "-q",
            "--json",
        ]);
        let output = bounded_query(updates, QUERY_TIMEOUT, MAX_QUERY_STDOUT, MAX_QUERY_STDERR)
            .expect("run cached DNF5 update query");
        assert!(
            matches!(output.status.code(), Some(0 | 100)),
            "cached DNF5 update query failed"
        );
        let update_json: Value = serde_json::from_slice(&output.stdout).expect("DNF5 update JSON");
        parse_dnf5_upgrades_json(&update_json, &installed_map).expect("parse cached DNF5 updates");
        let mut command = Command::new("dnf5");
        command.args([
            "--cacheonly",
            "--setopt=logdir=/tmp",
            "advisory",
            "info",
            "--security",
            "--available",
            "--json",
        ]);
        let output = bounded_query(command, QUERY_TIMEOUT, MAX_QUERY_STDOUT, MAX_QUERY_STDERR)
            .expect("run cached DNF5 query");
        assert!(output.status.success(), "cached DNF5 query failed");
        let raw: serde_json::Value = serde_json::from_slice(&output.stdout).expect("DNF5 JSON");
        let rows = raw.as_array().expect("DNF5 advisory array");
        assert!(!rows.is_empty(), "no cached advisory data to validate");
        let expected_ids: std::collections::BTreeSet<_> = rows
            .iter()
            .map(|row| row["Name"].as_str().expect("advisory name"))
            .collect();
        let expected_cves: std::collections::BTreeSet<_> = rows
            .iter()
            .flat_map(|row| row["references"].as_array().expect("references"))
            .filter(|reference| {
                reference["Type"]
                    .as_str()
                    .is_some_and(|kind| kind.eq_ignore_ascii_case("cve"))
            })
            .map(|reference| reference["Id"].as_str().expect("CVE ID"))
            .collect();
        let expected_packages: std::collections::BTreeSet<_> = rows
            .iter()
            .flat_map(|row| row["collections"]["packages"].as_array().expect("packages"))
            .map(|package| package.as_str().expect("package label"))
            .collect();
        let parsed = parse_dnf5_advisories_bytes(&output.stdout).expect("parse cached advisories");
        let ids: std::collections::BTreeSet<_> = parsed.iter().map(|row| row.id.as_str()).collect();
        let cves: std::collections::BTreeSet<_> = parsed
            .iter()
            .flat_map(|row| row.cves.iter().map(String::as_str))
            .collect();
        let packages: std::collections::BTreeSet<_> = parsed
            .iter()
            .flat_map(|row| row.packages.iter().map(String::as_str))
            .collect();
        assert!(ids == expected_ids, "advisory identifiers differ");
        assert!(cves == expected_cves, "CVE references differ");
        assert!(packages == expected_packages, "package labels differ");
        for row in rows {
            let id = row["Name"].as_str().unwrap();
            let advisory = parsed.iter().find(|advisory| advisory.id == id).unwrap();
            for reference in row["references"].as_array().unwrap() {
                if reference["Type"]
                    .as_str()
                    .is_some_and(|kind| kind.eq_ignore_ascii_case("cve"))
                {
                    let cve = reference["Id"].as_str().unwrap();
                    assert!(
                        advisory.cves.iter().any(|value| value == cve),
                        "CVE attached to wrong advisory"
                    );
                }
            }
            for package in row["collections"]["packages"].as_array().unwrap() {
                let label = package.as_str().unwrap();
                assert!(
                    advisory.packages.iter().any(|value| value == label),
                    "package attached to wrong advisory"
                );
            }
        }
        println!("Validated {} cached Fedora advisories", parsed.len());
    }

    #[test]
    #[cfg(target_os = "linux")]
    #[ignore = "requires Fedora with cached DNF5 security advisory metadata"]
    fn cached_security_updates_correlate_with_fedora_advisories() {
        let installed = query_installed_rpms().expect("query installed RPM inventory");
        let installed_map: HashMap<(&str, &str), String> = installed
            .iter()
            .map(|package| {
                (
                    (package.name.as_str(), package.arch.as_str()),
                    package.evr(),
                )
            })
            .collect();
        let mut security = Command::new("dnf5");
        security.args([
            "--cacheonly",
            "--setopt=logdir=/tmp",
            "check-upgrade",
            "-q",
            "--json",
            "--security",
        ]);
        let output = bounded_query(security, QUERY_TIMEOUT, MAX_QUERY_STDOUT, MAX_QUERY_STDERR)
            .expect("run cached DNF5 security update query");
        assert!(matches!(output.status.code(), Some(0 | 100)));
        let json: Value = serde_json::from_slice(&output.stdout).expect("security update JSON");
        let mut updates =
            parse_dnf5_upgrades_json(&json, &installed_map).expect("parse security updates");
        assert!(
            !updates.is_empty(),
            "no cached security updates to validate"
        );
        let mut advisories = Command::new("dnf5");
        advisories.args([
            "--cacheonly",
            "--setopt=logdir=/tmp",
            "advisory",
            "info",
            "--security",
            "--available",
            "--json",
        ]);
        let output = bounded_query(
            advisories,
            QUERY_TIMEOUT,
            MAX_QUERY_STDOUT,
            MAX_QUERY_STDERR,
        )
        .expect("run cached DNF5 advisory query");
        assert!(output.status.success());
        let advisories = parse_dnf5_advisories_bytes(&output.stdout).expect("parse advisories");
        correlate_updates_with_advisories(&mut updates, &advisories);
        let missing = updates
            .iter()
            .filter(|update| update.advisory_id.is_none())
            .count();
        assert_eq!(missing, 0, "security updates without a matched advisory");
    }

    #[test]
    fn parses_os_release_pretty_name() {
        let sample =
            "NAME=\"Fedora Linux\"\nPRETTY_NAME=\"Fedora Linux 45 (Workstation Edition)\"\n";
        assert_eq!(
            parse_os_release_pretty_name(sample).as_deref(),
            Some("Fedora Linux 45 (Workstation Edition)")
        );
    }
}
