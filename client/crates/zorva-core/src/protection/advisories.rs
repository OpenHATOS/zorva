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
        self.advisory
            .remediation
            .clone()
            .unwrap_or_else(|| format!("sudo dnf upgrade {}", self.package))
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

/// Returns `true` when the installed version is older than the fixed version.
#[must_use]
pub fn advisory_applies(installed_evr: &str, advisory: &VulnAdvisory) -> bool {
    evr_cmp(installed_evr, &fixed_evr(advisory)) == Ordering::Less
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

#[cfg(test)]
mod tests {
    use super::{VulnAdvisory, advisory_applies, evr_cmp, match_advisories, rpmvercmp};
    use std::cmp::Ordering;

    fn advisory(package: &str, fixed_version: &str) -> VulnAdvisory {
        VulnAdvisory {
            id: format!("FEDORA-2026-{package}"),
            package: package.to_owned(),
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
