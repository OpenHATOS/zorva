//! Offline vulnerability matching against a cached advisory feed.
//!
//! The feed is a JSON array of [`VulnAdvisory`] records. Matching uses RPM
//! or `SemVer` comparison, so callers need no network access.

use std::cmp::Ordering;

use serde::{Deserialize, Serialize};

/// One advisory in the cached feed.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VulnAdvisory {
    /// Advisory identifier, such as `FEDORA-2026-1a2b3c4d`.
    pub id: String,
    /// Package name the advisory applies to.
    pub package: String,
    /// OSV ecosystem, if the feed identifies one.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ecosystem: Option<String>,
    /// First affected version, inclusive, when the feed provides a lower bound.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub introduced_version: Option<String>,
    /// Version that resolves the advisory, or an empty string when no fix is known.
    #[serde(default)]
    pub fixed_version: String,
    /// Last known affected version, inclusive, when no fixed version is known.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_affected: Option<String>,
    /// Exclusive upper bound of the advisory's documented scope, not a fix.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub limit_version: Option<String>,
    /// Exact affected version, when the OSV record enumerates versions directly.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub exact_version: Option<String>,
    /// Version ordering used by this advisory.
    #[serde(default)]
    pub version_scheme: VersionScheme,
    /// Severity label, when the feed provides one.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub severity: Option<String>,
    /// Associated CVE identifiers.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub cves: Vec<String>,
    /// Whether exploitation is known, for example from the KEV catalog.
    #[serde(default)]
    pub known_exploited: bool,
    /// CVEs matched against the known-exploited catalog, when available.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub known_exploited_cves: Vec<String>,
    /// Remediation command or hint, when the feed provides one.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub remediation: Option<String>,
}

/// Version ordering used for an advisory range.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum VersionScheme {
    /// RPM epoch, version and release ordering.
    #[default]
    Rpm,
    /// Semantic Versioning 2.0 precedence.
    Semver,
    /// A range whose version ordering is not supported.
    Unsupported,
}

/// Origin of an installed package.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum PackageSource {
    /// A Fedora RPM, with its release when known.
    Fedora { release: Option<String> },
    /// A Flatpak application or runtime.
    Flatpak,
    /// An RPM from an unknown or unsupported operating system.
    OtherRpm,
}

/// One installed package with its source identity.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InstalledSoftware {
    /// Package name or Flatpak identifier.
    pub name: String,
    /// Installed version.
    pub version: String,
    /// Package source.
    pub source: PackageSource,
}

/// Extracts a Fedora release from the agent's OS name, if recognizable.
#[must_use]
pub fn fedora_release(os_name: &str) -> Option<String> {
    let mut parts = os_name.split_ascii_whitespace();
    if !parts.next()?.eq_ignore_ascii_case("fedora") {
        return None;
    }
    let next = parts.next()?;
    let version = if next.eq_ignore_ascii_case("linux") {
        parts.next()?
    } else {
        next
    };
    (!version.is_empty() && version.bytes().all(|byte| byte.is_ascii_digit()))
        .then(|| version.to_owned())
}

/// Returns the RPM source identity for a device.
#[must_use]
pub fn rpm_source(platform: crate::Platform, os_name: &str) -> PackageSource {
    if platform == crate::Platform::Fedora {
        PackageSource::Fedora {
            release: fedora_release(os_name),
        }
    } else {
        PackageSource::OtherRpm
    }
}

/// Returns whether Flatpak reported a usable version rather than an empty placeholder.
#[must_use]
pub fn flatpak_version_known(version: &str) -> bool {
    let version = version.trim();
    !version.is_empty() && version != "-"
}

/// Builds source-aware package inputs from the agent's local inventory.
#[must_use]
pub fn inventory_software(
    packages: &crate::PackageInventory,
    flatpaks: Option<&crate::FlatpakInventory>,
    rpm_source: &PackageSource,
) -> Vec<InstalledSoftware> {
    let mut installed: Vec<_> = packages
        .installed
        .iter()
        .map(|package| InstalledSoftware {
            name: package.name.clone(),
            version: package.evr(),
            source: rpm_source.clone(),
        })
        .collect();
    if let Some(flatpaks) = flatpaks {
        installed.extend(
            flatpaks
                .apps
                .iter()
                .filter(|app| flatpaks.apps_collected && flatpak_version_known(&app.version))
                .map(|app| InstalledSoftware {
                    name: app.app_id.clone(),
                    version: app.version.trim().to_owned(),
                    source: PackageSource::Flatpak,
                }),
        );
        installed.extend(flatpaks.runtimes.iter().filter_map(|runtime| {
            runtime
                .version
                .as_ref()
                .filter(|version| flatpaks.runtimes_collected && flatpak_version_known(version))
                .map(|version| InstalledSoftware {
                    name: runtime.runtime_id.clone(),
                    version: version.trim().to_owned(),
                    source: PackageSource::Flatpak,
                })
        }));
        for user in &flatpaks.user_inventories {
            installed.extend(
                user.apps
                    .iter()
                    .filter(|app| user.apps_collected && flatpak_version_known(&app.version))
                    .map(|app| InstalledSoftware {
                        name: app.app_id.clone(),
                        version: app.version.trim().to_owned(),
                        source: PackageSource::Flatpak,
                    }),
            );
            installed.extend(user.runtimes.iter().filter_map(|runtime| {
                runtime
                    .version
                    .as_ref()
                    .filter(|version| user.runtimes_collected && flatpak_version_known(version))
                    .map(|version| InstalledSoftware {
                        name: runtime.runtime_id.clone(),
                        version: version.trim().to_owned(),
                        source: PackageSource::Flatpak,
                    })
            }));
        }
    }
    installed
}

/// An installed package that is older than an advisory's fixed version.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VulnerablePackage {
    /// Installed package name.
    pub package: String,
    /// Installed `[epoch:]version-release`.
    pub installed: String,
    /// Observed package source, absent in older results.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source: Option<PackageSource>,
    /// Advisory that applies.
    pub advisory: VulnAdvisory,
}

impl VulnerablePackage {
    /// Remediation command for this package.
    #[must_use]
    pub fn remediation(&self) -> String {
        self.advisory.remediation.clone().unwrap_or_else(|| {
            if self.advisory.fixed_version.is_empty() {
                return "No fixed version reported; check the advisory and vendor guidance"
                    .to_owned();
            }
            let safe_name = self
                .package
                .as_bytes()
                .first()
                .is_some_and(u8::is_ascii_alphanumeric)
                && self.package.bytes().all(|byte| {
                    byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'_' | b'+' | b'-')
                });
            if !safe_name {
                return "Review the advisory and update the package with its package manager"
                    .to_owned();
            }
            match self.source {
                Some(PackageSource::Flatpak) => format!("flatpak update {}", self.package),
                Some(PackageSource::Fedora { .. }) => format!("sudo dnf upgrade {}", self.package),
                Some(PackageSource::OtherRpm) | None => {
                    "Review the advisory and update the package with its package manager".to_owned()
                }
            }
        })
    }
}

/// Compares two RPM version strings with the RPM segment rules.
#[must_use]
pub fn rpmvercmp(left: &str, right: &str) -> Ordering {
    crate::vuln::rpm_vercmp(left, right)
}

/// Compares two `[epoch:]version-release` strings.
#[must_use]
pub fn evr_cmp(left: &str, right: &str) -> Ordering {
    crate::vuln::rpm_evr_cmp(left, right)
}

const ARCHITECTURES: [&str; 9] = [
    "x86_64",
    "aarch64",
    "i686",
    "noarch",
    "ppc64le",
    "s390x",
    "armv7hl",
    "riscv64",
    "x86_64_v3",
];

fn fixed_evr(advisory: &VulnAdvisory) -> String {
    let mut value = advisory.fixed_version.trim();
    if let Some(rest) = value.strip_prefix(&format!("{}-", advisory.package)) {
        value = rest;
        // A NEVRA ends with the architecture after the release.
        if let Some((head, arch)) = value.rsplit_once('.')
            && ARCHITECTURES.contains(&arch)
        {
            value = head;
        }
    }
    value.to_owned()
}

fn rpm_range_is_comparable(advisory: &VulnAdvisory) -> bool {
    advisory
        .introduced_version
        .as_deref()
        .is_none_or(crate::vuln::rpm_evr_is_comparable)
        && advisory
            .last_affected
            .as_deref()
            .is_none_or(crate::vuln::rpm_evr_is_comparable)
        && advisory
            .limit_version
            .as_deref()
            .is_none_or(crate::vuln::rpm_evr_is_comparable)
        && (advisory.fixed_version.is_empty()
            || crate::vuln::rpm_evr_is_comparable(&fixed_evr(advisory)))
}

fn semver_range_is_comparable(advisory: &VulnAdvisory) -> bool {
    advisory
        .introduced_version
        .as_deref()
        .is_none_or(|version| semver::Version::parse(version).is_ok())
        && advisory
            .last_affected
            .as_deref()
            .is_none_or(|version| semver::Version::parse(version).is_ok())
        && advisory
            .limit_version
            .as_deref()
            .is_none_or(|version| semver::Version::parse(version).is_ok())
        && (advisory.fixed_version.is_empty()
            || semver::Version::parse(&advisory.fixed_version).is_ok())
}

/// Returns `true` when the installed version is in the affected version range.
#[must_use]
pub fn advisory_applies(installed_evr: &str, advisory: &VulnAdvisory) -> bool {
    if let Some(exact) = &advisory.exact_version {
        return installed_evr == exact;
    }
    if advisory.version_scheme == VersionScheme::Unsupported {
        return false;
    }
    if advisory.version_scheme == VersionScheme::Rpm
        && (!crate::vuln::rpm_evr_is_comparable(installed_evr)
            || !rpm_range_is_comparable(advisory))
    {
        return false;
    }
    if advisory.version_scheme == VersionScheme::Semver && !semver_range_is_comparable(advisory) {
        return false;
    }
    let compare = |bound: &str| match advisory.version_scheme {
        VersionScheme::Rpm => Some(evr_cmp(installed_evr, bound)),
        VersionScheme::Semver => Some(
            semver::Version::parse(installed_evr)
                .ok()?
                .cmp_precedence(&semver::Version::parse(bound).ok()?),
        ),
        VersionScheme::Unsupported => None,
    };
    // Reject an unparseable SemVer even when the range has no bounds.
    if advisory.version_scheme == VersionScheme::Semver
        && semver::Version::parse(installed_evr).is_err()
    {
        return false;
    }
    if let Some(start) = &advisory.introduced_version
        && !matches!(compare(start), Some(Ordering::Equal | Ordering::Greater))
    {
        return false;
    }
    if let Some(limit) = &advisory.limit_version
        && compare(limit) != Some(Ordering::Less)
    {
        return false;
    }
    if !advisory.fixed_version.is_empty() {
        let fixed = match advisory.version_scheme {
            VersionScheme::Rpm => fixed_evr(advisory),
            VersionScheme::Semver | VersionScheme::Unsupported => advisory.fixed_version.clone(),
        };
        return compare(&fixed) == Some(Ordering::Less);
    }
    advisory
        .last_affected
        .as_ref()
        .is_none_or(|last| matches!(compare(last), Some(Ordering::Less | Ordering::Equal)))
}

/// Matches installed packages against a cached advisory feed.
///
/// Results list packages with known exploitation first.
/// This compatibility function does not check ecosystems. New callers should
/// use [`match_scoped_advisories`] with source-aware inventory.
#[must_use]
pub fn match_advisories<I>(installed: I, advisories: &[VulnAdvisory]) -> Vec<VulnerablePackage>
where
    I: IntoIterator<Item = (String, String)>,
{
    let mut by_name: std::collections::BTreeMap<String, std::collections::BTreeSet<String>> =
        std::collections::BTreeMap::new();
    for (name, version) in installed {
        by_name.entry(name).or_default().insert(version);
    }
    let mut matches: Vec<VulnerablePackage> = advisories
        .iter()
        .flat_map(|advisory| {
            by_name
                .get(&advisory.package)
                .into_iter()
                .flatten()
                .filter(|version| advisory_applies(version, advisory))
                .map(|version| VulnerablePackage {
                    package: advisory.package.clone(),
                    installed: version.clone(),
                    source: None,
                    advisory: advisory.clone(),
                })
        })
        .collect();
    matches.sort_by(|left, right| {
        right
            .advisory
            .known_exploited
            .cmp(&left.advisory.known_exploited)
            .then_with(|| left.package.cmp(&right.package))
    });
    let mut seen = std::collections::BTreeSet::new();
    matches.retain(|item| {
        seen.insert((
            item.advisory.id.clone(),
            item.package.clone(),
            item.installed.clone(),
        ))
    });
    matches
}

fn ecosystem_matches(ecosystem: &str, source: &PackageSource) -> bool {
    let (name, scope) = ecosystem
        .split_once(':')
        .map_or((ecosystem, None), |(name, scope)| (name, Some(scope)));
    match source {
        PackageSource::Fedora { release } if name.eq_ignore_ascii_case("fedora") => {
            scope.is_none_or(|required| release.as_deref() == Some(required))
        }
        PackageSource::Flatpak if name.eq_ignore_ascii_case("flatpak") => scope.is_none(),
        _ => false,
    }
}

/// Names available inventory sources for which the feed has no scoped records.
///
/// A matching record does not prove that a feed is complete for that source.
#[must_use]
pub fn sources_without_scoped_advisories(
    advisories: &[VulnAdvisory],
    sources: &[PackageSource],
) -> Vec<String> {
    let mut missing = std::collections::BTreeSet::new();
    for source in sources {
        if advisories.iter().any(|advisory| {
            advisory
                .ecosystem
                .as_deref()
                .is_some_and(|scope| ecosystem_matches(scope, source))
        }) {
            continue;
        }
        missing.insert(match source {
            PackageSource::Fedora {
                release: Some(release),
            } => format!("Fedora {release}"),
            PackageSource::Fedora { release: None } => "Fedora (release unknown)".to_owned(),
            PackageSource::Flatpak => "Flatpak".to_owned(),
            PackageSource::OtherRpm => "Other RPM".to_owned(),
        });
    }
    missing.into_iter().collect()
}

/// Summarizes advisory ecosystem data the matcher cannot verify or use.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct EcosystemCoverage {
    /// Number of distinct advisories that do not identify an ecosystem.
    pub unscoped_advisories: usize,
    /// Ecosystems that do not match any available package source.
    pub ignored_ecosystems: Vec<String>,
    /// Advisory IDs with unsupported ranges or uncheckable installed versions.
    pub unsupported_range_advisories: Vec<String>,
}

/// Reports unscoped and incompatible advisory ecosystems for the available sources.
#[must_use]
pub fn ecosystem_coverage(
    advisories: &[VulnAdvisory],
    sources: &[PackageSource],
) -> EcosystemCoverage {
    let mut unscoped = std::collections::BTreeSet::new();
    let mut ignored = std::collections::BTreeSet::new();
    let mut unsupported = std::collections::BTreeSet::new();
    for advisory in advisories {
        if (advisory.version_scheme == VersionScheme::Unsupported
            || (advisory.version_scheme == VersionScheme::Rpm
                && !rpm_range_is_comparable(advisory))
            || (advisory.version_scheme == VersionScheme::Semver
                && !semver_range_is_comparable(advisory)))
            && advisory.exact_version.is_none()
            && advisory.ecosystem.as_deref().is_none_or(|ecosystem| {
                sources
                    .iter()
                    .any(|source| ecosystem_matches(ecosystem, source))
            })
        {
            unsupported.insert(&advisory.id);
        }
        match &advisory.ecosystem {
            None => {
                unscoped.insert(&advisory.id);
            }
            Some(ecosystem)
                if !sources
                    .iter()
                    .any(|source| ecosystem_matches(ecosystem, source)) =>
            {
                ignored.insert(ecosystem.clone());
            }
            Some(_) => {}
        }
    }
    EcosystemCoverage {
        unscoped_advisories: unscoped.len(),
        ignored_ecosystems: ignored.into_iter().collect(),
        unsupported_range_advisories: unsupported.into_iter().cloned().collect(),
    }
}

/// Adds advisories whose ranges cannot be checked against an installed version.
/// Exact-version entries remain independently matchable.
pub fn include_uncheckable_versions(
    coverage: &mut EcosystemCoverage,
    installed: &[InstalledSoftware],
    advisories: &[VulnAdvisory],
) {
    let mut ids: std::collections::BTreeSet<String> = coverage
        .unsupported_range_advisories
        .iter()
        .cloned()
        .collect();
    for advisory in advisories {
        if advisory.version_scheme == VersionScheme::Unsupported
            || advisory.exact_version.is_some()
            || (advisory.package == "*" && advisory.ecosystem.is_none())
        {
            continue;
        }
        if installed.iter().any(|item| {
            (advisory.package == "*" || advisory.package == item.name)
                && advisory
                    .ecosystem
                    .as_deref()
                    .is_none_or(|scope| ecosystem_matches(scope, &item.source))
                && match advisory.version_scheme {
                    VersionScheme::Semver => semver::Version::parse(&item.version).is_err(),
                    VersionScheme::Rpm => !crate::vuln::rpm_evr_is_comparable(&item.version),
                    VersionScheme::Unsupported => false,
                }
        }) {
            ids.insert(advisory.id.clone());
        }
    }
    coverage.unsupported_range_advisories = ids.into_iter().collect();
}

/// Describes advisories that could not be fully checked because their version
/// ordering is unknown. Identifiers are bounded for display.
#[must_use]
pub fn unsupported_range_warning(ids: &[String]) -> Option<String> {
    if ids.is_empty() {
        return None;
    }
    let examples = ids
        .iter()
        .take(3)
        .map(|id| {
            id.chars()
                .filter(|ch| !ch.is_control())
                .take(80)
                .collect::<String>()
        })
        .collect::<Vec<_>>()
        .join(", ");
    Some(format!(
        "{} advisories were not fully checked because version ranges or installed version formats are unsupported. Examples: {examples}.",
        ids.len()
    ))
}

/// Matches advisories only against compatible package sources.
///
/// Unscoped advisories are still matched, but callers should display the
/// uncertainty returned by [`ecosystem_coverage`].
#[must_use]
pub fn match_scoped_advisories<I>(
    installed: I,
    advisories: &[VulnAdvisory],
) -> Vec<VulnerablePackage>
where
    I: IntoIterator<Item = InstalledSoftware>,
{
    let mut by_name: std::collections::BTreeMap<
        String,
        std::collections::BTreeSet<(String, PackageSource)>,
    > = std::collections::BTreeMap::new();
    for item in installed {
        by_name
            .entry(item.name)
            .or_default()
            .insert((item.version, item.source));
    }
    let mut matches = Vec::new();
    for advisory in advisories {
        // A wildcard without an ecosystem cannot safely identify a package source.
        let candidates: Box<dyn Iterator<Item = _>> = if advisory.package == "*" {
            if advisory.ecosystem.is_none() {
                continue;
            }
            Box::new(by_name.iter())
        } else {
            Box::new(by_name.get_key_value(&advisory.package).into_iter())
        };
        for (package, versions) in candidates {
            for (version, source) in versions {
                if advisory
                    .ecosystem
                    .as_deref()
                    .is_none_or(|scope| ecosystem_matches(scope, source))
                    && advisory_applies(version, advisory)
                {
                    matches.push(VulnerablePackage {
                        package: package.clone(),
                        installed: version.clone(),
                        source: Some(source.clone()),
                        advisory: advisory.clone(),
                    });
                }
            }
        }
    }
    matches.sort_by(|left, right| {
        right
            .advisory
            .known_exploited
            .cmp(&left.advisory.known_exploited)
            .then_with(|| left.package.cmp(&right.package))
    });
    let mut seen = std::collections::BTreeSet::new();
    matches.retain(|item| {
        seen.insert((
            item.advisory.id.clone(),
            item.package.clone(),
            item.installed.clone(),
            item.source.clone(),
        ))
    });
    matches
}

fn osv_metadata(record: &serde_json::Value, id: &str) -> (Vec<String>, Option<String>) {
    let aliases: Vec<String> = record
        .get("aliases")
        .and_then(serde_json::Value::as_array)
        .map_or_else(Vec::new, |aliases| {
            aliases
                .iter()
                .filter_map(serde_json::Value::as_str)
                .map(str::to_owned)
                .collect()
        });
    let mut cves: Vec<String> = aliases
        .iter()
        .filter(|alias| alias.starts_with("CVE-"))
        .cloned()
        .collect();
    if id.starts_with("CVE-") && !cves.iter().any(|cve| cve == id) {
        cves.push(id.to_owned());
    }
    let severity = record
        .pointer("/database_specific/severity")
        .and_then(serde_json::Value::as_str)
        .map(str::to_ascii_lowercase)
        .or_else(|| {
            record
                .get("severity")
                .and_then(serde_json::Value::as_array)
                .and_then(|items| items.first())
                .and_then(|item| item.get("type"))
                .and_then(serde_json::Value::as_str)
                .map(str::to_ascii_lowercase)
        });
    (cves, severity)
}

fn ordered_osv_events(
    events: &[serde_json::Value],
    scheme: VersionScheme,
) -> Option<Vec<&serde_json::Value>> {
    let mut ordered = Vec::with_capacity(events.len());
    let (mut has_fixed, mut has_last, mut has_introduced) = (false, false, false);
    for event in events {
        let object = event.as_object()?;
        if object.len() != 1 {
            return None;
        }
        let (kind, value) = object.iter().next()?;
        let version = value.as_str().filter(|value| !value.is_empty())?;
        let rank = match kind.as_str() {
            "introduced" => {
                has_introduced = true;
                0
            }
            "fixed" => {
                has_fixed = true;
                2
            }
            "last_affected" => {
                has_last = true;
                1
            }
            _ => return None,
        };
        let sentinel = kind == "introduced" && version == "0";
        if scheme == VersionScheme::Rpm && !sentinel && !crate::vuln::rpm_evr_is_comparable(version)
        {
            return None;
        }
        let parsed = if scheme == VersionScheme::Semver && !sentinel {
            Some(semver::Version::parse(version).ok()?)
        } else {
            None
        };
        ordered.push((event, version, rank, sentinel, parsed));
    }
    if !has_introduced || (has_fixed && has_last) {
        return None;
    }
    ordered.sort_by(|left, right| {
        right
            .3
            .cmp(&left.3)
            .then_with(|| {
                if left.3 && right.3 {
                    Ordering::Equal
                } else if scheme == VersionScheme::Semver {
                    match (&left.4, &right.4) {
                        (Some(a), Some(b)) => a.cmp_precedence(b),
                        _ => Ordering::Equal,
                    }
                } else {
                    evr_cmp(left.1, right.1)
                }
            })
            // A fixed version can also be the start of a later interval.
            .then_with(|| right.2.cmp(&left.2))
    });
    // After sorting, each interval must start once and end at most once.
    // Silently dropping extra events can report an incomplete feed as clean.
    let mut in_interval = false;
    for (_, _, rank, _, _) in &ordered {
        match (*rank, in_interval) {
            (0, false) => in_interval = true,
            (1 | 2, true) => in_interval = false,
            _ => return None,
        }
    }
    Some(ordered.into_iter().map(|(event, ..)| event).collect())
}

// Multiple limits form a union of versions below each limit, which is the
// same as using the greatest limit. An asterisk represents infinity.
fn osv_limit_and_events(
    events: &[serde_json::Value],
    scheme: VersionScheme,
) -> Option<(Option<String>, Vec<serde_json::Value>)> {
    let mut limit: Option<String> = None;
    let mut infinite = false;
    let mut other = Vec::new();
    for event in events {
        let object = event.as_object()?;
        if object.len() != 1 {
            return None;
        }
        let Some(value) = object.get("limit") else {
            other.push(event.clone());
            continue;
        };
        let value = value.as_str().filter(|value| !value.is_empty())?;
        if value.contains('*') {
            infinite = true;
            continue;
        }
        compare_osv_versions(value, value, scheme)?;
        if limit
            .as_deref()
            .is_none_or(|old| compare_osv_versions(value, old, scheme) == Some(Ordering::Greater))
        {
            limit = Some(value.to_owned());
        }
    }
    Some((if infinite { None } else { limit }, other))
}

fn compare_osv_versions(a: &str, b: &str, scheme: VersionScheme) -> Option<Ordering> {
    match scheme {
        VersionScheme::Rpm
            if crate::vuln::rpm_evr_is_comparable(a) && crate::vuln::rpm_evr_is_comparable(b) =>
        {
            Some(evr_cmp(a, b))
        }
        VersionScheme::Semver => Some(
            semver::Version::parse(a)
                .ok()?
                .cmp_precedence(&semver::Version::parse(b).ok()?),
        ),
        _ => None,
    }
}

fn cap_osv_ranges(
    ranges: &mut Vec<VulnAdvisory>,
    first: usize,
    limit: &str,
    scheme: VersionScheme,
) {
    let uncapped = ranges.split_off(first);
    for mut advisory in uncapped {
        if advisory
            .introduced_version
            .as_deref()
            .is_some_and(|start| compare_osv_versions(start, limit, scheme) != Some(Ordering::Less))
        {
            continue;
        }
        advisory.limit_version = Some(limit.to_owned());
        ranges.push(advisory);
    }
}

fn osv_range_scheme(range_type: Option<&str>, ecosystem: Option<&str>) -> VersionScheme {
    match range_type {
        Some("ECOSYSTEM")
            if ecosystem.is_some_and(|value| {
                value
                    .split(':')
                    .next()
                    .is_some_and(|name| name.eq_ignore_ascii_case("fedora"))
            }) =>
        {
            VersionScheme::Rpm
        }
        Some("SEMVER") => VersionScheme::Semver,
        _ => VersionScheme::Unsupported,
    }
}

fn osv_withdrawn(record: &serde_json::Value) -> Result<bool, String> {
    let Some(withdrawn) = record.get("withdrawn").filter(|value| !value.is_null()) else {
        return Ok(false);
    };
    let date = withdrawn
        .as_str()
        .ok_or_else(|| "OSV withdrawn timestamp is not a string".to_owned())?;
    let date = chrono::DateTime::parse_from_rfc3339(date)
        .map_err(|error| format!("invalid OSV withdrawn timestamp: {error}"))?;
    Ok(date <= chrono::Utc::now())
}

fn validate_osv_affected_entry(entry: &serde_json::Value) -> Result<&str, String> {
    let package = entry
        .pointer("/package/name")
        .and_then(serde_json::Value::as_str)
        .filter(|name| !name.trim().is_empty())
        .ok_or_else(|| "OSV affected package has no name".to_owned())?;
    if entry.get("ranges").is_some_and(|ranges| !ranges.is_array()) {
        return Err("OSV affected ranges are not an array".to_owned());
    }
    if let Some(versions) = entry.get("versions") {
        let valid = versions.as_array().is_some_and(|versions| {
            versions
                .iter()
                .all(|version| version.as_str().is_some_and(|version| !version.is_empty()))
        });
        if !valid {
            return Err("OSV affected versions are invalid".to_owned());
        }
    }
    Ok(package)
}

/// Builds advisories from one OSV record.
///
/// Each supported affected range or explicit version becomes one advisory.
///
/// # Errors
///
/// Returns a message when the record lacks an `id` or a usable `affected`
/// array.
#[expect(
    clippy::too_many_lines,
    reason = "Keep record validation and range conversion together"
)]
pub fn advisories_from_osv(record: &serde_json::Value) -> Result<Vec<VulnAdvisory>, String> {
    let id = record
        .get("id")
        .and_then(serde_json::Value::as_str)
        .ok_or_else(|| "OSV record has no id".to_owned())?;
    if osv_withdrawn(record)? {
        return Ok(Vec::new());
    }
    let (cves, severity) = osv_metadata(record, id);
    let affected = record
        .get("affected")
        .and_then(serde_json::Value::as_array)
        .ok_or_else(|| "OSV record has no affected packages".to_owned())?;
    let mut advisories = Vec::new();
    for entry in affected {
        let previous_len = advisories.len();
        let package = validate_osv_affected_entry(entry)?;
        let ecosystem = entry
            .pointer("/package/ecosystem")
            .and_then(serde_json::Value::as_str)
            .filter(|value| !value.trim().is_empty())
            .map(str::to_owned);
        let make_advisory =
            |start: &str, fixed: &str, last: Option<&str>, version_scheme| VulnAdvisory {
                id: format!("{id}:{package}"),
                package: package.to_owned(),
                ecosystem: ecosystem.clone(),
                introduced_version: (start != "0").then(|| start.to_owned()),
                fixed_version: fixed.to_owned(),
                last_affected: last.map(str::to_owned),
                limit_version: None,
                exact_version: None,
                version_scheme,
                severity: severity.clone(),
                cves: cves.clone(),
                known_exploited: false,
                known_exploited_cves: Vec::new(),
                remediation: None,
            };
        for range in entry
            .get("ranges")
            .and_then(serde_json::Value::as_array)
            .into_iter()
            .flatten()
        {
            // Git and other unsupported ranges cannot be compared to installed versions.
            let version_scheme = osv_range_scheme(
                range.get("type").and_then(serde_json::Value::as_str),
                ecosystem.as_deref(),
            );
            let Some(events) = range.get("events").and_then(serde_json::Value::as_array) else {
                advisories.push(make_advisory("0", "", None, VersionScheme::Unsupported));
                continue;
            };
            if version_scheme == VersionScheme::Unsupported {
                advisories.push(make_advisory("0", "", None, VersionScheme::Unsupported));
                continue;
            }
            // Keep a coverage marker for ranges that cannot be interpreted safely.
            let Some((limit, comparable_events)) = osv_limit_and_events(events, version_scheme)
            else {
                advisories.push(make_advisory("0", "", None, VersionScheme::Unsupported));
                continue;
            };
            let Some(events) = ordered_osv_events(&comparable_events, version_scheme) else {
                advisories.push(make_advisory("0", "", None, VersionScheme::Unsupported));
                continue;
            };
            let first_range_advisory = advisories.len();
            let mut introduced = None;
            for event in events {
                if let Some(start) = event.get("introduced").and_then(serde_json::Value::as_str) {
                    introduced.get_or_insert(start);
                } else if let Some(fixed) = event.get("fixed").and_then(serde_json::Value::as_str) {
                    if let Some(start) = introduced.take().filter(|_| !fixed.is_empty()) {
                        advisories.push(make_advisory(start, fixed, None, version_scheme));
                    }
                } else if let Some(last) = event
                    .get("last_affected")
                    .and_then(serde_json::Value::as_str)
                    && let Some(start) = introduced.take().filter(|_| !last.is_empty())
                {
                    advisories.push(make_advisory(start, "", Some(last), version_scheme));
                }
            }
            if let Some(start) = introduced {
                advisories.push(make_advisory(start, "", None, version_scheme));
            }
            if let Some(limit) = limit {
                cap_osv_ranges(
                    &mut advisories,
                    first_range_advisory,
                    &limit,
                    version_scheme,
                );
                if advisories.len() == first_range_advisory {
                    // Preserve an incomplete-coverage marker for an empty or contradictory range.
                    advisories.push(make_advisory("0", "", None, VersionScheme::Unsupported));
                }
            }
        }
        if let Some(versions) = entry.get("versions").and_then(serde_json::Value::as_array) {
            for version in versions
                .iter()
                .filter_map(serde_json::Value::as_str)
                .filter(|version| !version.is_empty())
            {
                let mut advisory = make_advisory("0", "", None, VersionScheme::Rpm);
                advisory.exact_version = Some(version.to_owned());
                advisories.push(advisory);
            }
        }
        if advisories.len() == previous_len {
            return Err("OSV affected package has no ranges or versions".to_owned());
        }
    }
    if advisories.is_empty() {
        return Err("OSV record has no supported affected ranges or versions".to_owned());
    }
    Ok(advisories)
}

/// Parses an OSV document or export, given as a record, an array, or `{"vulns": [...]}`.
///
/// # Errors
///
/// Returns a message when the JSON is malformed or contains no usable record.
pub fn advisories_from_osv_json(text: &str) -> Result<Vec<VulnAdvisory>, String> {
    let value: serde_json::Value =
        serde_json::from_str(text).map_err(|err| format!("invalid OSV JSON: {err}"))?;
    let records: Vec<&serde_json::Value> = if let Some(array) = value.as_array() {
        array.iter().collect()
    } else if let Some(array) = value.get("vulns").and_then(serde_json::Value::as_array) {
        array.iter().collect()
    } else if value.is_object() {
        vec![&value]
    } else {
        return Err("OSV JSON is not an object or array".to_owned());
    };
    let mut advisories = Vec::new();
    for record in records {
        advisories.extend(advisories_from_osv(record)?);
    }
    Ok(advisories)
}

/// Returns the canonical uppercase CVE identifier, if the syntax is valid.
#[must_use]
pub fn normalize_cve_id(value: &str) -> Option<String> {
    let upper = value.trim().to_ascii_uppercase();
    let mut parts = upper.split('-');
    let (Some("CVE"), Some(year), Some(number), None) =
        (parts.next(), parts.next(), parts.next(), parts.next())
    else {
        return None;
    };
    if year.len() == 4
        && year.bytes().all(|b| b.is_ascii_digit())
        && (4..=19).contains(&number.len())
        && number.bytes().all(|b| b.is_ascii_digit())
    {
        Some(upper)
    } else {
        None
    }
}

/// Reads a CVE list or the CISA known-exploited vulnerabilities catalog.
///
/// # Errors
///
/// Returns a message when the JSON, CVE identifiers, or declared count are invalid.
pub fn known_exploited_from_json(text: &str) -> Result<std::collections::BTreeSet<String>, String> {
    let value: serde_json::Value =
        serde_json::from_str(text).map_err(|err| format!("invalid KEV JSON: {err}"))?;
    let items = value
        .as_array()
        .or_else(|| value.get("cve_ids").and_then(serde_json::Value::as_array))
        .or_else(|| {
            value
                .get("vulnerabilities")
                .and_then(serde_json::Value::as_array)
        })
        .ok_or_else(|| "KEV JSON contains no CVE list".to_owned())?;
    if let Some(count) = value.get("count") {
        let declared = count
            .as_u64()
            .ok_or_else(|| "invalid KEV catalog count".to_owned())?;
        if usize::try_from(declared).ok() != Some(items.len()) {
            return Err("KEV catalog count does not match its entries".to_owned());
        }
    }
    items
        .iter()
        .map(|item| {
            item.as_str()
                .or_else(|| item.get("cveID").and_then(serde_json::Value::as_str))
                .and_then(normalize_cve_id)
                .ok_or_else(|| "KEV entry has an invalid CVE identifier".to_owned())
        })
        .collect()
}

/// Marks advisories whose CVE appears in the known-exploited set.
pub fn annotate_known_exploited(
    advisories: &mut [VulnAdvisory],
    known_exploited: &std::collections::BTreeSet<String>,
) {
    for advisory in advisories {
        advisory.known_exploited_cves = advisory
            .cves
            .iter()
            .filter_map(|cve| normalize_cve_id(cve))
            .filter(|id| known_exploited.contains(id))
            .collect::<std::collections::BTreeSet<_>>()
            .into_iter()
            .collect();
        advisory.known_exploited = !advisory.known_exploited_cves.is_empty();
    }
}

#[cfg(test)]
mod tests {
    use super::{
        InstalledSoftware, PackageSource, VersionScheme, VulnAdvisory, advisories_from_osv_json,
        advisory_applies, annotate_known_exploited, ecosystem_coverage, evr_cmp, fedora_release,
        known_exploited_from_json, match_advisories, match_scoped_advisories, rpmvercmp,
    };
    use std::cmp::Ordering;

    fn advisory(package: &str, fixed_version: &str) -> VulnAdvisory {
        VulnAdvisory {
            id: format!("FEDORA-2026-{package}"),
            package: package.to_owned(),
            ecosystem: None,
            introduced_version: None,
            fixed_version: fixed_version.to_owned(),
            last_affected: None,
            limit_version: None,
            exact_version: None,
            version_scheme: VersionScheme::Rpm,
            severity: Some("important".to_owned()),
            cves: vec!["CVE-2026-00001".to_owned()],
            known_exploited: false,
            known_exploited_cves: Vec::new(),
            remediation: None,
        }
    }

    #[test]
    fn annotation_identifies_only_catalog_cves_and_replaces_old_results() {
        let mut entry = advisory("example", "2.0");
        entry.cves = vec!["CVE-2026-1234".into(), "cve-2026-5678".into()];
        let mut entries = vec![entry];
        let catalog = ["CVE-2026-5678".to_owned()].into_iter().collect();
        annotate_known_exploited(&mut entries, &catalog);
        assert!(entries[0].known_exploited);
        assert_eq!(entries[0].known_exploited_cves, ["CVE-2026-5678"]);
        annotate_known_exploited(&mut entries, &std::collections::BTreeSet::new());
        assert!(!entries[0].known_exploited);
        assert_eq!(entries[0].known_exploited_cves.len(), 0);
    }

    #[test]
    fn identifies_sources_without_scoped_feed_records() {
        let mut fedora = advisory("pkg", "2.0-1");
        fedora.ecosystem = Some("Fedora:44".into());
        let mut flatpak = advisory("app", "2.0.0");
        flatpak.ecosystem = Some("Flatpak".into());
        let sources = [
            PackageSource::Fedora {
                release: Some("45".into()),
            },
            PackageSource::Flatpak,
            PackageSource::OtherRpm,
        ];
        assert_eq!(
            super::sources_without_scoped_advisories(&[fedora.clone(), flatpak.clone()], &sources),
            ["Fedora 45", "Other RPM"]
        );
        fedora.ecosystem = Some("Fedora".into());
        assert_eq!(
            super::sources_without_scoped_advisories(&[fedora, flatpak], &sources),
            ["Other RPM"]
        );
        assert_eq!(
            super::sources_without_scoped_advisories(&[advisory("pkg", "2.0")], &sources).len(),
            3
        );
    }

    #[test]
    fn kev_catalog_rejects_invalid_ids_and_inconsistent_counts() {
        let known = known_exploited_from_json(
            r#"{"count":1,"vulnerabilities":[{"cveID":" cve-2026-12345 "}]}"#,
        )
        .unwrap();
        assert!(known.contains("CVE-2026-12345"));
        let mut findings = vec![advisory("example", "2")];
        findings[0].cves = vec!["cve-2026-12345".into()];
        annotate_known_exploited(&mut findings, &known);
        assert!(findings[0].known_exploited);
        for invalid in [
            r#"{"count":2,"vulnerabilities":[{"cveID":"CVE-2026-12345"}]}"#,
            r#"{"count":"1","vulnerabilities":[{"cveID":"CVE-2026-12345"}]}"#,
            r#"["CVE-2026-12345", "invalid"]"#,
            r#"["CVE-26-12345"]"#,
            r#"["CVE-2026-123"]"#,
        ] {
            assert!(known_exploited_from_json(invalid).is_err(), "{invalid}");
        }
        assert!(known_exploited_from_json("[]").unwrap().is_empty());
    }

    #[test]
    fn compares_rpm_versions_without_network_access() {
        assert_eq!(rpmvercmp("1.0", "1.0"), Ordering::Equal);
        assert_eq!(rpmvercmp("1.0", "1.1"), Ordering::Less);
        assert_eq!(rpmvercmp("1.10", "1.9"), Ordering::Greater);
        assert_eq!(rpmvercmp("2.0", "2.0-1"), Ordering::Less);
        assert_eq!(rpmvercmp("1.0~rc1", "1.0"), Ordering::Less);
        assert_eq!(rpmvercmp("1.0a", "1.0"), Ordering::Greater);
        assert_eq!(evr_cmp("1:1.0-1", "2.0-1"), Ordering::Greater);
        assert_eq!(evr_cmp("3.0.8-1.fc45", "3.0.9-1.fc45"), Ordering::Less);
        assert_eq!(evr_cmp("2.0-10", "2.0-9"), Ordering::Greater);
        assert_eq!(evr_cmp("1.0-9", "1.0.1-1"), Ordering::Less);
        assert_eq!(evr_cmp("1.0^git1-1", "1.0.1-1"), Ordering::Less);
        assert_eq!(evr_cmp("1.0^git1-1", "1.0-1"), Ordering::Greater);
    }

    #[test]
    fn matches_advisories_for_older_installed_versions_only() {
        let feed = vec![
            advisory("openssl-libs", "3.0.9-1.fc45"),
            advisory("curl", "8.0.0-1.fc45"),
            advisory("bash", "bash-5.2.0-1.fc45.x86_64"),
        ];
        let installed = vec![
            ("openssl-libs".to_owned(), "3.0.8-1.fc45".to_owned()),
            ("curl".to_owned(), "8.0.1-1.fc45".to_owned()),
            ("bash".to_owned(), "5.1.0-1.fc45".to_owned()),
        ];

        let matches = match_advisories(installed, &feed);
        let names: Vec<&str> = matches.iter().map(|item| item.package.as_str()).collect();
        assert_eq!(names, ["bash", "openssl-libs"]);
        assert_eq!(
            matches[0].remediation(),
            "Review the advisory and update the package with its package manager"
        );
        assert_eq!(matches[1].installed, "3.0.8-1.fc45");
    }

    #[test]
    fn matches_each_distinct_installed_version_independent_of_order() {
        let feed = vec![advisory("example", "2.0-1")];
        let old = ("example".to_owned(), "1.0-1".to_owned());
        let new = ("example".to_owned(), "2.0-1".to_owned());
        for installed in [
            vec![old.clone(), new.clone()],
            vec![new, old.clone(), old.clone()],
        ] {
            let found = match_advisories(installed, &feed);
            assert_eq!(found.len(), 1);
            assert_eq!(found[0].installed, old.1);
        }
    }

    #[test]
    fn scoped_matching_separates_ecosystems_releases_and_package_sources() {
        let rpm = PackageSource::Fedora {
            release: Some("45".to_owned()),
        };
        let flatpak = PackageSource::Flatpak;
        let feed: Vec<_> = [
            Some("Fedora:45"),
            Some("Fedora:44"),
            Some("Debian:12"),
            Some("Flatpak"),
            None,
        ]
        .into_iter()
        .enumerate()
        .map(|(index, ecosystem)| {
            let mut item = advisory("org.example.App", "2.0");
            item.id = format!("CVE-test-{index}");
            item.ecosystem = ecosystem.map(str::to_owned);
            item
        })
        .collect();
        let installed = vec![
            InstalledSoftware {
                name: "org.example.App".to_owned(),
                version: "1.0".to_owned(),
                source: rpm.clone(),
            },
            InstalledSoftware {
                name: "org.example.App".to_owned(),
                version: "1.0".to_owned(),
                source: flatpak.clone(),
            },
        ];
        let coverage = ecosystem_coverage(&feed, &[rpm.clone(), flatpak.clone()]);
        assert_eq!(coverage.unscoped_advisories, 1);
        assert_eq!(coverage.ignored_ecosystems, ["Debian:12", "Fedora:44"]);
        let findings = match_scoped_advisories(installed, &feed);
        assert_eq!(findings.len(), 4);
        assert!(findings.iter().all(|item| !matches!(
            item.advisory.ecosystem.as_deref(),
            Some("Debian:12" | "Fedora:44")
        )));
        assert!(findings.iter().any(|item| item.source == Some(rpm.clone())
            && item.remediation().starts_with("sudo dnf upgrade")));
        assert!(
            findings
                .iter()
                .any(|item| item.source == Some(flatpak.clone())
                    && item.remediation().starts_with("flatpak update"))
        );
        assert_eq!(
            fedora_release("Fedora Linux 45 (Workstation Edition)").as_deref(),
            Some("45")
        );
        assert_eq!(fedora_release("Other Linux 45"), None);
        assert!(!super::ecosystem_matches(
            "Fedora:45",
            &PackageSource::Fedora { release: None }
        ));
    }

    #[test]
    fn generated_remediation_requires_a_known_source_and_safe_package_name() {
        let mut finding = super::VulnerablePackage {
            package: "openssl-libs".into(),
            installed: "1.0".into(),
            source: Some(PackageSource::Fedora {
                release: Some("45".into()),
            }),
            advisory: advisory("openssl-libs", "2.0"),
        };
        assert_eq!(finding.remediation(), "sudo dnf upgrade openssl-libs");
        finding.source = Some(PackageSource::Flatpak);
        finding.package = "org.example.App".into();
        assert_eq!(finding.remediation(), "flatpak update org.example.App");
        for name in ["-option", "name with spaces", "name;other", ""] {
            finding.package = name.into();
            assert_eq!(
                finding.remediation(),
                "Review the advisory and update the package with its package manager"
            );
        }
        finding.package = "openssl-libs".into();
        finding.source = Some(PackageSource::OtherRpm);
        assert_eq!(
            finding.remediation(),
            "Review the advisory and update the package with its package manager"
        );
        finding.source = None;
        assert_eq!(
            finding.remediation(),
            "Review the advisory and update the package with its package manager"
        );
    }

    #[test]
    fn converts_osv_records_and_annotates_known_exploitation() {
        let document = serde_json::json!({
            "vulns": [{
                "id": "FEDORA-2026-osv-1",
                "aliases": ["CVE-2026-12345"],
                "database_specific": {"severity": "HIGH"},
                "affected": [{
                    "package": {"name": "openssl-libs", "ecosystem": "Fedora"},
                    "ranges": [{"type": "ECOSYSTEM", "events": [
                        {"introduced": "0"}, {"fixed": "3.0.9-1.fc45"}
                    ]}]
                }]
            }]
        });
        let mut advisories = advisories_from_osv_json(&document.to_string()).expect("parse OSV");
        assert_eq!(advisories.len(), 1);
        assert_eq!(advisories[0].package, "openssl-libs");
        assert_eq!(advisories[0].ecosystem.as_deref(), Some("Fedora"));
        assert_eq!(advisories[0].fixed_version, "3.0.9-1.fc45");
        assert_eq!(advisories[0].severity.as_deref(), Some("high"));
        assert_eq!(advisories[0].cves, ["CVE-2026-12345"]);

        let kev =
            known_exploited_from_json(r#"{"cve_ids": ["CVE-2026-12345"]}"#).expect("parse KEV");
        annotate_known_exploited(&mut advisories, &kev);
        assert!(advisories[0].known_exploited);

        let matches = match_advisories(
            vec![("openssl-libs".to_owned(), "3.0.8-1.fc45".to_owned())],
            &advisories,
        );
        assert_eq!(matches.len(), 1);
        assert!(matches[0].advisory.known_exploited);
    }

    #[test]
    fn osv_affected_intervals_preserve_fixed_gaps_and_lower_bounds() {
        let document = serde_json::json!({
            "id": "FEDORA-2026-ranges",
            "affected": [{
                "package": {"name": "example", "ecosystem": "Fedora"},
                "ranges": [{"type": "ECOSYSTEM", "events": [
                    {"introduced": "1.0"}, {"fixed": "2.0"},
                    {"introduced": "3.0"}, {"fixed": "4.0"}
                ]}, {"type": "GIT", "events": [
                    {"introduced": "0"}, {"fixed": "abcdef"}
                ]}]
            }]
        });
        let feed = advisories_from_osv_json(&document.to_string()).unwrap();
        assert_eq!(feed.len(), 3);
        assert_eq!(
            feed.iter()
                .filter(|item| item.version_scheme == VersionScheme::Unsupported)
                .count(),
            1
        );
        for (version, expected) in [
            ("0.9", false),
            ("1.0", true),
            ("1.9", true),
            ("2.0", false),
            ("2.9", false),
            ("3.0", true),
            ("3.9", true),
            ("4.0", false),
        ] {
            assert_eq!(
                feed.iter().any(|item| advisory_applies(version, item)),
                expected,
                "{version}"
            );
        }
    }

    #[test]
    fn osv_reports_unfixed_and_last_affected_ranges_with_semver_ordering() {
        let document = serde_json::json!({
            "id": "CVE-2026-54321", "affected": [{
                "package": {"name": "example"}, "ranges": [
                    {"type": "SEMVER", "events": [{"introduced": "1.0.0-alpha.2"}, {"last_affected": "1.0.0"}]},
                    {"type": "SEMVER", "events": [{"introduced": "2.0.0"}]}
                ]
            }]
        });
        let feed = advisories_from_osv_json(&document.to_string()).unwrap();
        assert_eq!(feed.len(), 2);
        for (version, expected) in [
            ("1.0.0-alpha.1", false),
            ("1.0.0-alpha.2", true),
            ("1.0.0-alpha.10", true),
            ("1.0.0+build.4", true),
            ("1.0.1", false),
            ("2.0.0", true),
            ("9.0.0", true),
            ("not-semver", false),
        ] {
            assert_eq!(
                feed.iter().any(|item| advisory_applies(version, item)),
                expected,
                "{version}"
            );
        }
        let found = match_advisories(vec![("example".to_owned(), "2.1.0".to_owned())], &feed);
        assert_eq!(found.len(), 1);
        assert_eq!(found[0].advisory.fixed_version, "");
        assert!(found[0].remediation().contains("No fixed version reported"));
    }

    #[test]
    fn osv_respects_limits_and_reports_empty_version_boundaries() {
        let document = serde_json::json!({
            "id": "FEDORA-2026-limits", "affected": [{"package": {"name": "example", "ecosystem": "Fedora"}, "ranges": [
                {"type": "ECOSYSTEM", "events": [{"introduced": "0"}, {"fixed": "3"}, {"limit": "2"}]},
                {"type": "ECOSYSTEM", "events": [{"introduced": "0"}, {"fixed": ""}]},
                {"type": "ECOSYSTEM", "events": [{"introduced": "4"}, {"fixed": "5"}]}
            ]}]
        });
        let feed = advisories_from_osv_json(&document.to_string()).unwrap();
        assert_eq!(feed.len(), 3);
        assert_eq!(
            feed.iter()
                .filter(|item| item.version_scheme == VersionScheme::Unsupported)
                .count(),
            1
        );
        assert!(feed.iter().any(|item| advisory_applies("1", item)));
        assert!(!feed.iter().any(|item| advisory_applies("2", item)));
        assert!(feed.iter().any(|item| advisory_applies("4", item)));
    }

    #[test]
    fn osv_semver_limits_bound_ranges_and_multiple_limits_form_a_union() {
        let make_feed = |limits: serde_json::Value| {
            let mut events = vec![serde_json::json!({"introduced":"1.0.0"})];
            events.extend(limits.as_array().unwrap().iter().cloned());
            let record = serde_json::json!({"id":"TEST-LIMIT", "affected":[{
                "package":{"name":"app","ecosystem":"Flatpak"},
                "ranges":[{"type":"SEMVER","events":events}]
            }]});
            advisories_from_osv_json(&record.to_string()).unwrap()
        };
        let feed = make_feed(serde_json::json!([{"limit":"2.0.0"}, {"limit":"3.0.0"}]));
        assert_eq!(feed[0].fixed_version, "");
        assert_eq!(feed[0].limit_version.as_deref(), Some("3.0.0"));
        assert!(feed.iter().any(|item| advisory_applies("2.5.0", item)));
        assert!(!feed.iter().any(|item| advisory_applies("3.0.0", item)));
        let unlimited = make_feed(serde_json::json!([{"limit":"2.0.0"}, {"limit":"*"}]));
        assert!(unlimited.iter().any(|item| advisory_applies("3.0.0", item)));
        let invalid = make_feed(serde_json::json!([{"limit":"invalid"}]));
        assert_eq!(
            ecosystem_coverage(&invalid, &[PackageSource::Flatpak]).unsupported_range_advisories,
            ["TEST-LIMIT:app"]
        );
        for (end, limit, expected) in [
            (serde_json::json!({"last_affected":"3.0.0"}), "2.0.0", false),
            (serde_json::json!({"last_affected":"2.0.0"}), "3.0.0", true),
            (serde_json::json!({"fixed":"2.0.0"}), "3.0.0", false),
            (serde_json::json!({"fixed":"4.0.0"}), "2.0.0", false),
        ] {
            let document = serde_json::json!({"id":"TEST-END", "affected":[{
                "package":{"name":"app","ecosystem":"Flatpak"},
                "ranges":[{"type":"SEMVER","events":[{"introduced":"1.0.0"},end,{"limit":limit}]}]
            }]});
            let feed = advisories_from_osv_json(&document.to_string()).unwrap();
            if limit == "2.0.0" && !feed[0].fixed_version.is_empty() {
                assert_eq!(feed[0].fixed_version, "4.0.0");
            }
            assert_eq!(
                feed.iter().any(|item| advisory_applies("2.0.0", item)),
                expected
            );
        }
    }

    #[test]
    fn osv_sorts_range_events_before_matching() {
        let document = serde_json::json!({"id":"CVE-2026-55555", "affected":[{"package":{"name":"example"}, "ranges":[
            {"type":"SEMVER", "events":[{"fixed":"3.0.0"},{"introduced":"2.0.0"},{"fixed":"1.1.0"},{"introduced":"0"}]}
        ]}]});
        let feed = advisories_from_osv_json(&document.to_string()).unwrap();
        for (version, expected) in [
            ("1.0.0", true),
            ("1.1.0", false),
            ("1.9.0", false),
            ("2.0.0", true),
            ("3.0.0", false),
        ] {
            assert_eq!(
                feed.iter().any(|item| advisory_applies(version, item)),
                expected,
                "{version}"
            );
        }
    }

    #[test]
    fn ecosystem_wildcard_matches_only_packages_in_its_scope() {
        let document = serde_json::json!({
            "id": "FEDORA-2026-EOL", "affected": [{
                "package": {"name": "*", "ecosystem": "Fedora:45"},
                "ranges": [{"type": "ECOSYSTEM", "events": [{"introduced": "0"}]}]
            }]
        });
        let feed = advisories_from_osv_json(&document.to_string()).unwrap();
        let installed = vec![
            InstalledSoftware {
                name: "bash".into(),
                version: "1.0-1".into(),
                source: PackageSource::Fedora {
                    release: Some("45".into()),
                },
            },
            InstalledSoftware {
                name: "openssl".into(),
                version: "2.0-1".into(),
                source: PackageSource::Fedora {
                    release: Some("45".into()),
                },
            },
            InstalledSoftware {
                name: "other-release".into(),
                version: "1.0-1".into(),
                source: PackageSource::Fedora {
                    release: Some("44".into()),
                },
            },
            InstalledSoftware {
                name: "org.example.App".into(),
                version: "1.0".into(),
                source: PackageSource::Flatpak,
            },
        ];
        let found = match_scoped_advisories(installed.clone(), &feed);
        assert_eq!(found.len(), 2);
        assert_eq!(found[0].package, "bash");
        assert_eq!(found[1].package, "openssl");
        let mut unscoped = feed;
        unscoped[0].ecosystem = None;
        assert_eq!(match_scoped_advisories(installed, &unscoped), []);
    }

    #[test]
    fn unparseable_installed_semver_is_reported_as_incomplete_coverage() {
        let record = serde_json::json!({"id": "CVE-2026-12346", "affected": [{
            "package": {"name": "org.example.App", "ecosystem": "Flatpak"},
            "ranges": [{"type": "SEMVER", "events": [{"introduced": "0"}, {"fixed": "2.0.0"}]}]
        }]});
        let feed = advisories_from_osv_json(&record.to_string()).unwrap();
        let sources = [PackageSource::Flatpak];
        let software = |version: &str| {
            vec![InstalledSoftware {
                name: "org.example.App".into(),
                version: version.into(),
                source: PackageSource::Flatpak,
            }]
        };
        let mut coverage = ecosystem_coverage(&feed, &sources);
        super::include_uncheckable_versions(&mut coverage, &software("1.0"), &feed);
        assert_eq!(
            coverage.unsupported_range_advisories,
            ["CVE-2026-12346:org.example.App"]
        );
        let mut coverage = ecosystem_coverage(&feed, &sources);
        super::include_uncheckable_versions(&mut coverage, &software("1.0.0"), &feed);
        assert_eq!(coverage.unsupported_range_advisories, Vec::<String>::new());
        assert_eq!(match_scoped_advisories(software("1.0.0"), &feed).len(), 1);
    }

    #[test]
    fn malformed_cached_semver_bounds_are_reported_as_incomplete_coverage() {
        let source = PackageSource::Flatpak;
        let installed = || {
            vec![InstalledSoftware {
                name: "org.example.App".into(),
                version: "1.0.0".into(),
                source: source.clone(),
            }]
        };
        for field in [
            "introduced_version",
            "fixed_version",
            "last_affected",
            "limit_version",
        ] {
            let mut record = serde_json::json!({
                "id": "TEST-1", "package": "org.example.App", "ecosystem": "Flatpak",
                "version_scheme": "semver", "fixed_version": "2.0.0"
            });
            record[field] = serde_json::json!("not-semver");
            let advisory: super::VulnAdvisory = serde_json::from_value(record).unwrap();
            let feed = [advisory];
            assert_eq!(
                ecosystem_coverage(&feed, std::slice::from_ref(&source))
                    .unsupported_range_advisories,
                ["TEST-1"],
                "{field}"
            );
            assert!(
                match_scoped_advisories(installed(), &feed).is_empty(),
                "{field}"
            );
        }
    }

    #[test]
    fn malformed_rpm_epochs_are_reported_as_incomplete_coverage() {
        let record = serde_json::json!({"id": "CVE-2026-12347", "affected": [{
            "package": {"name": "pkg", "ecosystem": "Fedora:45"},
            "ranges": [{"type": "ECOSYSTEM", "events": [{"introduced": "0"}, {"fixed": "2:2.0-1.fc45"}]}]
        }]});
        let feed = advisories_from_osv_json(&record.to_string()).unwrap();
        let source = PackageSource::Fedora {
            release: Some("45".into()),
        };
        for version in [
            "bad:1.0-1.fc45",
            "18446744073709551616:1.0-1",
            "1::2",
            "1.0-",
        ] {
            let installed = vec![InstalledSoftware {
                name: "pkg".into(),
                version: version.into(),
                source: source.clone(),
            }];
            let mut coverage = ecosystem_coverage(&feed, std::slice::from_ref(&source));
            super::include_uncheckable_versions(&mut coverage, &installed, &feed);
            assert_eq!(
                coverage.unsupported_range_advisories,
                ["CVE-2026-12347:pkg"],
                "{version}"
            );
            assert!(
                match_scoped_advisories(installed, &feed).is_empty(),
                "{version}"
            );
        }
        let installed = vec![InstalledSoftware {
            name: "pkg".into(),
            version: "1:1.0~rc1-1.fc45".into(),
            source: source.clone(),
        }];
        let mut coverage = ecosystem_coverage(&feed, std::slice::from_ref(&source));
        super::include_uncheckable_versions(&mut coverage, &installed, &feed);
        assert_eq!(coverage.unsupported_range_advisories, Vec::<String>::new());
        assert_eq!(match_scoped_advisories(installed, &feed).len(), 1);

        let malformed = serde_json::json!({"id": "CVE-2026-12348", "affected": [{
            "package": {"name": "pkg", "ecosystem": "Fedora:45"},
            "ranges": [{"type": "ECOSYSTEM", "events": [{"introduced": "0"}, {"fixed": "bad:2.0"}]}]
        }]});
        let feed = advisories_from_osv_json(&malformed.to_string()).unwrap();
        let coverage = ecosystem_coverage(&feed, &[source]);
        assert_eq!(
            coverage.unsupported_range_advisories,
            ["CVE-2026-12348:pkg"]
        );
    }

    #[test]
    fn unsupported_ranges_never_use_rpm_ordering_but_exact_versions_still_match() {
        let record = serde_json::json!({
            "id": "CVE-2026-12345", "affected": [{
                "package": {"name": "org.example.App", "ecosystem": "Flatpak"},
                "versions": ["1.0"],
                "ranges": [{"type": "ECOSYSTEM", "events": [{"introduced": "0"}, {"fixed": "2.0"}]}]
            }]
        });
        let feed = advisories_from_osv_json(&record.to_string()).unwrap();
        let installed = |version: &str| {
            vec![InstalledSoftware {
                name: "org.example.App".into(),
                version: version.into(),
                source: PackageSource::Flatpak,
            }]
        };
        assert_eq!(match_scoped_advisories(installed("1.0"), &feed).len(), 1);
        assert_eq!(match_scoped_advisories(installed("1.5"), &feed), []);
        let coverage = ecosystem_coverage(&feed, &[PackageSource::Flatpak]);
        assert_eq!(
            coverage.unsupported_range_advisories,
            ["CVE-2026-12345:org.example.App"]
        );
        assert!(
            super::unsupported_range_warning(&coverage.unsupported_range_advisories)
                .unwrap()
                .contains("CVE-2026-12345:org.example.App")
        );
        let fedora = ecosystem_coverage(
            &feed,
            &[PackageSource::Fedora {
                release: Some("45".into()),
            }],
        );
        assert_eq!(fedora.unsupported_range_advisories, Vec::<String>::new());
    }

    #[test]
    fn malformed_osv_intervals_are_reported_as_incomplete() {
        let source = PackageSource::Fedora {
            release: Some("45".into()),
        };
        for events in [
            serde_json::json!([{"introduced":"0"}, {"introduced":"1"}, {"fixed":"2"}]),
            serde_json::json!([{"fixed":"1"}, {"introduced":"2"}]),
            serde_json::json!([{"introduced":"0"}, {"fixed":"1"}, {"fixed":"2"}]),
        ] {
            let document = serde_json::json!({"id":"CVE-2026-99999", "affected":[{
                "package":{"name":"example", "ecosystem":"Fedora"},
                "versions":["1"], "ranges":[{"type":"ECOSYSTEM", "events":events}]
            }]});
            let feed = advisories_from_osv_json(&document.to_string()).unwrap();
            let coverage = ecosystem_coverage(&feed, std::slice::from_ref(&source));
            assert_eq!(
                coverage.unsupported_range_advisories,
                ["CVE-2026-99999:example"]
            );
            let installed = |version: &str| {
                vec![InstalledSoftware {
                    name: "example".into(),
                    version: version.into(),
                    source: source.clone(),
                }]
            };
            assert_eq!(match_scoped_advisories(installed("1"), &feed).len(), 1);
            assert_eq!(match_scoped_advisories(installed("1.5"), &feed), []);
        }
    }

    #[test]
    fn adjacent_osv_intervals_are_valid() {
        let document = serde_json::json!({"id":"CVE-2026-99998", "affected":[{
            "package":{"name":"example", "ecosystem":"Fedora"},
            "ranges":[{"type":"ECOSYSTEM", "events":[
                {"introduced":"0"}, {"fixed":"1"}, {"introduced":"1"}, {"fixed":"2"}
            ]}]
        }]});
        let feed = advisories_from_osv_json(&document.to_string()).unwrap();
        assert_eq!(feed.len(), 2);
        assert!(
            feed.iter()
                .all(|advisory| advisory.version_scheme == VersionScheme::Rpm)
        );
        assert!(
            feed.iter()
                .any(|advisory| advisory_applies("1.5", advisory))
        );
    }

    #[test]
    fn osv_exact_versions_match_without_ranges_and_do_not_duplicate_ranges() {
        let document = serde_json::json!({
            "id": "CVE-2026-56789", "affected": [{"package": {"name": "example", "ecosystem": "Fedora"},
                "versions": ["1.0", "3.0"], "ranges": [{"type": "ECOSYSTEM", "events": [
                    {"introduced": "0"}, {"fixed": "2.0"}
                ]}]
            }]
        });
        let feed = advisories_from_osv_json(&document.to_string()).unwrap();
        let installed = vec![
            ("example".to_owned(), "1.0".to_owned()),
            ("example".to_owned(), "3.0".to_owned()),
            ("example".to_owned(), "4.0".to_owned()),
        ];
        let found = match_advisories(installed, &feed);
        assert_eq!(found.len(), 2);
        assert!(
            found
                .iter()
                .any(|item| item.installed == "1.0" && item.advisory.fixed_version == "2.0")
        );
        assert!(
            found.iter().any(|item| item.installed == "3.0"
                && item.advisory.exact_version.as_deref() == Some("3.0"))
        );
        let only = serde_json::json!({"id":"CVE-2026-56790", "affected":[{"package":{"name":"example"},"versions":["7.0"]}]});
        let only_feed = advisories_from_osv_json(&only.to_string()).unwrap();
        assert!(advisory_applies("7.0", &only_feed[0]));
        assert!(!advisory_applies("7.0.1", &only_feed[0]));
    }

    #[test]
    fn withdrawn_osv_records_are_not_reported() {
        let document = serde_json::json!({"vulns": [
            {"id":"CVE-2026-10000", "withdrawn":"2020-01-01T00:00:00Z", "affected":[{"package":{"name":"example"},"versions":["1.0"]}]},
            {"id":"CVE-2026-10001", "affected":[{"package":{"name":"example"},"versions":["1.0"]}]}
        ]});
        let feed = advisories_from_osv_json(&document.to_string()).unwrap();
        assert_eq!(feed.len(), 1);
        assert!(feed[0].id.starts_with("CVE-2026-10001"));
        let withdrawn_only = serde_json::json!({"vulns": [{"id":"CVE-2026-10000", "withdrawn":"2020-01-01T00:00:00Z"}]});
        assert_eq!(
            advisories_from_osv_json(&withdrawn_only.to_string()).unwrap(),
            Vec::new()
        );
        assert_eq!(
            advisories_from_osv_json(r#"{"vulns":[]}"#).unwrap(),
            Vec::new()
        );
        assert!(advisories_from_osv_json(r#"{"vulns":[{}]}"#).is_err());
    }

    #[test]
    fn malformed_osv_records_cannot_be_silently_dropped_from_a_feed() {
        let valid = serde_json::json!({"id":"CVE-2026-10001", "affected":[{
            "package":{"name":"example", "ecosystem":"Fedora"}, "versions":["1.0"]
        }]});
        let malformed = [
            serde_json::json!({}),
            serde_json::json!({"id":"bad", "affected":[{"package":{}, "versions":["1"]}]}),
            serde_json::json!({"id":"bad", "affected":[{"package":{"name":"x"}, "versions":["1"], "ranges":{}}]}),
            serde_json::json!({"id":"bad", "affected":[{"package":{"name":"x"}, "versions":["1", 2]}]}),
            serde_json::json!({"id":"bad", "affected":[{"package":{"name":"x"}, "versions":[]}]}),
        ];
        for bad in malformed {
            let feed = serde_json::json!({"vulns":[valid.clone(), bad]});
            assert!(advisories_from_osv_json(&feed.to_string()).is_err());
        }
    }

    #[test]
    fn legacy_advisory_without_lower_bound_still_matches() {
        let advisory: VulnAdvisory =
            serde_json::from_str(r#"{"id":"old","package":"example","fixed_version":"2.0"}"#)
                .unwrap();
        assert!(advisory_applies("1.0", &advisory));
        assert!(!advisory_applies("2.0", &advisory));
    }

    #[test]
    fn cisa_catalog_marks_osv_cve_identifiers_without_aliases() {
        let document = serde_json::json!({
            "id": "CVE-2026-12345",
            "affected": [{"package": {"name": "example"}, "ranges": [
                {"type": "ECOSYSTEM", "events": [{"introduced": "0"}, {"fixed": "2.0"}]}
            ]}]
        });
        let mut feed = advisories_from_osv_json(&document.to_string()).unwrap();
        let kev = known_exploited_from_json(r#"{"vulnerabilities":[{"cveID":"CVE-2026-12345"}]}"#)
            .unwrap();
        annotate_known_exploited(&mut feed, &kev);
        assert!(feed[0].known_exploited);
        assert!(known_exploited_from_json(r#"{"vulnerabilities":[{}]}"#).is_err());
    }

    #[test]
    fn flatpak_inventory_skips_missing_version_placeholders() {
        use crate::{
            FlatpakApp, FlatpakInstallation, FlatpakInventory, FlatpakRuntime, PackageInventory,
        };
        let packages = PackageInventory::from_parts(chrono::Utc::now(), vec![], vec![], vec![]);
        let app = |id: &str, version: &str| FlatpakApp {
            app_id: id.into(),
            name: id.into(),
            version: version.into(),
            branch: "stable".into(),
            origin: "flathub".into(),
            installation: FlatpakInstallation::System,
            runtime: None,
        };
        let runtime = |id: &str, version: Option<&str>| FlatpakRuntime {
            runtime_id: id.into(),
            name: id.into(),
            version: version.map(str::to_owned),
            branch: "stable".into(),
            origin: "flathub".into(),
            installation: FlatpakInstallation::System,
        };
        let mut flatpaks = FlatpakInventory::from_parts(
            chrono::Utc::now(),
            vec![
                app("app.blank", ""),
                app("app.dash", " - "),
                app("app.ok", " 1.0 "),
            ],
            vec![],
            vec![],
        );
        flatpaks.runtimes_collected = true;
        flatpaks.runtimes = vec![
            runtime("runtime.none", None),
            runtime("runtime.dash", Some("-")),
            runtime("runtime.ok", Some("2.0")),
        ];
        let installed =
            super::inventory_software(&packages, Some(&flatpaks), &super::PackageSource::OtherRpm);
        assert_eq!(installed.len(), 2);
        assert!(
            installed
                .iter()
                .any(|item| item.name == "app.ok" && item.version == "1.0")
        );
        assert!(
            installed
                .iter()
                .any(|item| item.name == "runtime.ok" && item.version == "2.0")
        );
        flatpaks.apps_collected = false;
        flatpaks.runtimes_collected = false;
        assert_eq!(
            super::inventory_software(&packages, Some(&flatpaks), &super::PackageSource::OtherRpm),
            []
        );
        let mut legacy = serde_json::to_value(&flatpaks).unwrap();
        legacy.as_object_mut().unwrap().remove("apps_collected");
        assert!(
            !serde_json::from_value::<FlatpakInventory>(legacy)
                .unwrap()
                .apps_collected
        );
    }

    #[test]
    fn matches_flatpak_style_versions() {
        let feed = vec![advisory("org.gnome.Calculator", "1.3.0")];
        assert!(advisory_applies("1.2.3", &feed[0]));
        assert!(!advisory_applies("1.3.0", &feed[0]));
        let matches = match_advisories(
            vec![("org.gnome.Calculator".to_owned(), "1.2.3".to_owned())],
            &feed,
        );
        assert_eq!(matches.len(), 1);
        assert_eq!(
            matches[0].remediation(),
            "Review the advisory and update the package with its package manager"
        );
    }

    #[test]
    fn known_exploitation_sorts_first() {
        let mut exploited = advisory("kernel", "6.5.0-1.fc45");
        exploited.known_exploited = true;
        let feed = vec![advisory("glibc", "2.39-1.fc45"), exploited];
        let installed = vec![
            ("glibc".to_owned(), "2.38-1.fc45".to_owned()),
            ("kernel".to_owned(), "6.4.0-1.fc45".to_owned()),
        ];

        let matches = match_advisories(installed, &feed);
        assert_eq!(matches[0].package, "kernel");
        assert!(matches[0].advisory.known_exploited);
    }

    #[test]
    fn an_equal_or_newer_installed_version_does_not_match() {
        let feed = vec![advisory("tar", "1.35-1.fc45")];
        assert!(advisory_applies("1.34-1.fc45", &feed[0]));
        assert!(!advisory_applies("1.35-1.fc45", &feed[0]));
        assert!(!advisory_applies("1.36-1.fc45", &feed[0]));
        let no_matches = match_advisories(vec![("other".to_owned(), "1.0-1".to_owned())], &feed);
        assert_eq!(no_matches.len(), 0);
    }
}
