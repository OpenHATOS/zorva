//! Offline vulnerability matching against a cached advisory feed.
//!
//! The feed is a JSON array of [`VulnAdvisory`] records. Matching uses RPM
//! version comparison, so callers need no network access.

use std::cmp::Ordering;

use serde::{Deserialize, Serialize};

/// One advisory in the cached feed.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VulnAdvisory {
    /// Advisory identifier, such as `FEDORA-2026-1a2b3c4d`.
    pub id: String,
    /// Package name the advisory applies to.
    pub package: String,
    /// First affected version, inclusive, when the feed provides a lower bound.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub introduced_version: Option<String>,
    /// Version that resolves the advisory, as `EVRA` or `NEVRA`.
    pub fixed_version: String,
    /// Severity label, when the feed provides one.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub severity: Option<String>,
    /// Associated CVE identifiers.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub cves: Vec<String>,
    /// Whether exploitation is known, for example from the KEV catalog.
    #[serde(default)]
    pub known_exploited: bool,
    /// Remediation command or hint, when the feed provides one.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub remediation: Option<String>,
}

/// An installed package that is older than an advisory's fixed version.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VulnerablePackage {
    /// Installed package name.
    pub package: String,
    /// Installed `[epoch:]version-release`.
    pub installed: String,
    /// Advisory that applies.
    pub advisory: VulnAdvisory,
}

impl VulnerablePackage {
    /// Remediation command for this package.
    #[must_use]
    pub fn remediation(&self) -> String {
        self.advisory.remediation.clone().unwrap_or_else(|| {
            if self.package.contains('.') {
                format!("flatpak update {}", self.package)
            } else {
                format!("sudo dnf upgrade {}", self.package)
            }
        })
    }
}

#[derive(Debug, PartialEq, Eq)]
enum Token {
    Tilde,
    Number(String),
    Alpha(String),
}

fn tokens(value: &str) -> Vec<Token> {
    let mut tokens = Vec::new();
    let mut current = String::new();
    let mut digits = None;
    for character in value.chars() {
        if character == '~' {
            if !current.is_empty() {
                tokens.push(if digits == Some(true) {
                    Token::Number(std::mem::take(&mut current))
                } else {
                    Token::Alpha(std::mem::take(&mut current))
                });
            }
            digits = None;
            tokens.push(Token::Tilde);
        } else if character.is_ascii_alphanumeric() {
            let is_digit = character.is_ascii_digit();
            if digits != Some(is_digit) && !current.is_empty() {
                tokens.push(if digits == Some(true) {
                    Token::Number(std::mem::take(&mut current))
                } else {
                    Token::Alpha(std::mem::take(&mut current))
                });
            }
            digits = Some(is_digit);
            current.push(character);
        } else if !current.is_empty() {
            tokens.push(if digits == Some(true) {
                Token::Number(std::mem::take(&mut current))
            } else {
                Token::Alpha(std::mem::take(&mut current))
            });
            digits = None;
        }
    }
    if !current.is_empty() {
        tokens.push(if digits == Some(true) {
            Token::Number(current)
        } else {
            Token::Alpha(current)
        });
    }
    tokens
}

fn compare_numbers(left: &str, right: &str) -> Ordering {
    let left = left.trim_start_matches('0');
    let right = right.trim_start_matches('0');
    left.len().cmp(&right.len()).then_with(|| left.cmp(right))
}

fn compare_tokens(left: &[Token], right: &[Token]) -> Ordering {
    for (index, left_token) in left.iter().enumerate() {
        let Some(right_token) = right.get(index) else {
            return if *left_token == Token::Tilde {
                Ordering::Less
            } else {
                Ordering::Greater
            };
        };
        let ordering = match (left_token, right_token) {
            (Token::Tilde, Token::Tilde) => Ordering::Equal,
            (Token::Tilde, _) | (Token::Alpha(_), Token::Number(_)) => Ordering::Less,
            (_, Token::Tilde) | (Token::Number(_), Token::Alpha(_)) => Ordering::Greater,
            (Token::Number(left), Token::Number(right)) => compare_numbers(left, right),
            (Token::Alpha(left), Token::Alpha(right)) => left.cmp(right),
        };
        if ordering != Ordering::Equal {
            return ordering;
        }
    }
    match right.get(left.len()) {
        None => Ordering::Equal,
        Some(Token::Tilde) => Ordering::Greater,
        Some(_) => Ordering::Less,
    }
}

/// Compares two RPM version strings with the RPM segment rules.
#[must_use]
pub fn rpmvercmp(left: &str, right: &str) -> Ordering {
    compare_tokens(&tokens(left), &tokens(right))
}

fn split_epoch(value: &str) -> (u64, &str) {
    value.split_once(':').map_or_else(
        || (0, value),
        |(epoch, rest)| (epoch.trim().parse().unwrap_or(0), rest),
    )
}

/// Compares two `[epoch:]version-release` strings.
#[must_use]
pub fn evr_cmp(left: &str, right: &str) -> Ordering {
    let (left_epoch, left_rest) = split_epoch(left);
    let (right_epoch, right_rest) = split_epoch(right);
    left_epoch
        .cmp(&right_epoch)
        .then_with(|| rpmvercmp(left_rest, right_rest))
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

/// Returns `true` when the installed version is in the affected version range.
#[must_use]
pub fn advisory_applies(installed_evr: &str, advisory: &VulnAdvisory) -> bool {
    advisory
        .introduced_version
        .as_ref()
        .is_none_or(|introduced| evr_cmp(installed_evr, introduced) != Ordering::Less)
        && evr_cmp(installed_evr, &fixed_evr(advisory)) == Ordering::Less
}

/// Matches installed packages against a cached advisory feed.
///
/// Results list packages with known exploitation first.
#[must_use]
pub fn match_advisories<I>(installed: I, advisories: &[VulnAdvisory]) -> Vec<VulnerablePackage>
where
    I: IntoIterator<Item = (String, String)>,
{
    let installed: std::collections::BTreeMap<String, String> = installed.into_iter().collect();
    let mut matches: Vec<VulnerablePackage> = advisories
        .iter()
        .filter_map(|advisory| {
            let installed_evr = installed.get(&advisory.package)?;
            advisory_applies(installed_evr, advisory).then(|| VulnerablePackage {
                package: advisory.package.clone(),
                installed: installed_evr.clone(),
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
    matches
}

/// Builds advisories from one OSV record.
///
/// Each supported, bounded affected range becomes one advisory.
///
/// # Errors
///
/// Returns a message when the record lacks an `id` or a usable `affected`
/// array.
pub fn advisories_from_osv(record: &serde_json::Value) -> Result<Vec<VulnAdvisory>, String> {
    let id = record
        .get("id")
        .and_then(serde_json::Value::as_str)
        .ok_or_else(|| "OSV record has no id".to_owned())?;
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
    let affected = record
        .get("affected")
        .and_then(serde_json::Value::as_array)
        .ok_or_else(|| "OSV record has no affected packages".to_owned())?;
    let mut advisories = Vec::new();
    for entry in affected {
        let Some(package) = entry
            .pointer("/package/name")
            .and_then(serde_json::Value::as_str)
        else {
            continue;
        };
        let Some(ranges) = entry.get("ranges").and_then(serde_json::Value::as_array) else {
            continue;
        };
        for range in ranges {
            // Git commit hashes are not comparable to installed package versions.
            if !matches!(
                range.get("type").and_then(serde_json::Value::as_str),
                Some("ECOSYSTEM" | "SEMVER")
            ) {
                continue;
            }
            let Some(events) = range.get("events").and_then(serde_json::Value::as_array) else {
                continue;
            };
            let mut introduced = None;
            for event in events {
                if let Some(start) = event.get("introduced").and_then(serde_json::Value::as_str) {
                    introduced = Some(start);
                } else if let Some(fixed) = event.get("fixed").and_then(serde_json::Value::as_str) {
                    if let Some(start) = introduced.take() {
                        advisories.push(VulnAdvisory {
                            id: format!("{id}:{package}"),
                            package: package.to_owned(),
                            introduced_version: (start != "0").then(|| start.to_owned()),
                            fixed_version: fixed.to_owned(),
                            severity: severity.clone(),
                            cves: cves.clone(),
                            known_exploited: false,
                            remediation: None,
                        });
                    }
                } else if event.get("last_affected").is_some() || event.get("limit").is_some() {
                    introduced = None;
                }
            }
        }
    }
    if advisories.is_empty() {
        return Err("OSV record has no fixed versions".to_owned());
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
        if let Ok(mut parsed) = advisories_from_osv(record) {
            advisories.append(&mut parsed);
        }
    }
    if advisories.is_empty() {
        return Err("OSV JSON contains no advisory with a fixed version".to_owned());
    }
    Ok(advisories)
}

/// Reads a CVE list or the CISA known-exploited vulnerabilities catalog.
///
/// # Errors
///
/// Returns a message when the JSON is malformed.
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
    Ok(items
        .iter()
        .filter_map(|item| {
            item.as_str()
                .or_else(|| item.get("cveID").and_then(serde_json::Value::as_str))
        })
        .map(str::to_owned)
        .collect())
}

/// Marks advisories whose CVE appears in the known-exploited set.
pub fn annotate_known_exploited(
    advisories: &mut [VulnAdvisory],
    known_exploited: &std::collections::BTreeSet<String>,
) {
    for advisory in advisories {
        advisory.known_exploited = advisory
            .cves
            .iter()
            .any(|cve| known_exploited.contains(cve));
    }
}

#[cfg(test)]
mod tests {
    use super::{
        VulnAdvisory, advisories_from_osv_json, advisory_applies, annotate_known_exploited,
        evr_cmp, known_exploited_from_json, match_advisories, rpmvercmp,
    };
    use std::cmp::Ordering;

    fn advisory(package: &str, fixed_version: &str) -> VulnAdvisory {
        VulnAdvisory {
            id: format!("FEDORA-2026-{package}"),
            package: package.to_owned(),
            introduced_version: None,
            fixed_version: fixed_version.to_owned(),
            severity: Some("important".to_owned()),
            cves: vec!["CVE-2026-00001".to_owned()],
            known_exploited: false,
            remediation: None,
        }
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
        assert_eq!(matches[0].remediation(), "sudo dnf upgrade bash");
        assert_eq!(matches[1].installed, "3.0.8-1.fc45");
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
        assert_eq!(feed.len(), 2);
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
            "flatpak update org.gnome.Calculator"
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
