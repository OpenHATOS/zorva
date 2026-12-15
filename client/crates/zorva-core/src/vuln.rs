//! Offline vulnerability matching for installed package versions.
//!
//! Advisory data arrives from a cached feed. Nothing here uses the network.

use serde::{Deserialize, Serialize};
use std::cmp::Ordering;

/// One package advisory from a cached Fedora, OSV, or vendor feed.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Advisory {
    /// Advisory identifier, for example `FEDORA-2026-1a2b`.
    pub id: String,
    /// Binary package name the advisory affects.
    pub package: String,
    /// First fixed version in `epoch:version-release` form. `None` means no fix is known.
    #[serde(default)]
    pub fixed_evr: Option<String>,
    /// Associated CVE identifier, when the feed provides one.
    #[serde(default)]
    pub cve: Option<String>,
    /// True when the CVE is in the Known Exploited Vulnerabilities catalog.
    #[serde(default)]
    pub kev: bool,
}

/// One installed package with its `epoch:version-release` string.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct InstalledPackage {
    /// Package name.
    pub name: String,
    /// Installed `epoch:version-release`.
    pub evr: String,
}

/// An installed package that matches an advisory.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VulnerabilityMatch<'p, 'a> {
    /// Name of the installed package.
    pub package: &'p InstalledPackage,
    /// Advisory that affects the installed version.
    pub advisory: &'a Advisory,
}

/// Compares two RPM version strings.
///
/// Tilde sorts before any other character and caret sorts after.
#[must_use]
pub fn rpm_vercmp(left: &str, right: &str) -> Ordering {
    if left == right {
        return Ordering::Equal;
    }
    let lhs = left.as_bytes();
    let rhs = right.as_bytes();
    let (mut li, mut ri) = (0_usize, 0_usize);
    loop {
        while li < lhs.len() && !is_boundary(lhs[li]) {
            li += 1;
        }
        while ri < rhs.len() && !is_boundary(rhs[ri]) {
            ri += 1;
        }
        if li >= lhs.len() || ri >= rhs.len() {
            let l_pending = li < lhs.len();
            let r_pending = ri < rhs.len();
            if !l_pending && !r_pending {
                return Ordering::Equal;
            }
            if l_pending && lhs[li] == b'~' {
                return Ordering::Less;
            }
            if r_pending && rhs[ri] == b'~' {
                return Ordering::Greater;
            }
            if l_pending && lhs[li] == b'^' {
                return Ordering::Greater;
            }
            if r_pending && rhs[ri] == b'^' {
                return Ordering::Less;
            }
            return l_pending.cmp(&r_pending);
        }
        if lhs[li] == b'~' || rhs[ri] == b'~' {
            if lhs[li] != b'~' {
                return Ordering::Greater;
            }
            if rhs[ri] != b'~' {
                return Ordering::Less;
            }
            li += 1;
            ri += 1;
            continue;
        }
        if lhs[li] == b'^' || rhs[ri] == b'^' {
            if lhs[li] != b'^' {
                return Ordering::Greater;
            }
            if rhs[ri] != b'^' {
                return Ordering::Less;
            }
            li += 1;
            ri += 1;
            continue;
        }
        let left_numeric = lhs[li].is_ascii_digit();
        if left_numeric != rhs[ri].is_ascii_digit() {
            return if left_numeric {
                Ordering::Greater
            } else {
                Ordering::Less
            };
        }
        let start_left = li;
        let start_right = ri;
        if left_numeric {
            while li < lhs.len() && lhs[li].is_ascii_digit() {
                li += 1;
            }
            while ri < rhs.len() && rhs[ri].is_ascii_digit() {
                ri += 1;
            }
            let left_digits = trim_zeros(&lhs[start_left..li]);
            let right_digits = trim_zeros(&rhs[start_right..ri]);
            let order = left_digits
                .len()
                .cmp(&right_digits.len())
                .then_with(|| left_digits.cmp(right_digits));
            if order != Ordering::Equal {
                return order;
            }
        } else {
            while li < lhs.len() && lhs[li].is_ascii_alphabetic() {
                li += 1;
            }
            while ri < rhs.len() && rhs[ri].is_ascii_alphabetic() {
                ri += 1;
            }
            let order = lhs[start_left..li].cmp(&rhs[start_right..ri]);
            if order != Ordering::Equal {
                return order;
            }
        }
    }
}

fn split_epoch(value: &str) -> (u64, &str) {
    value.split_once(':').map_or_else(
        || (0, value),
        |(epoch, rest)| (epoch.trim().parse().unwrap_or(0), rest),
    )
}

/// Returns whether an RPM epoch, version and optional release can be compared.
pub(crate) fn rpm_evr_is_comparable(value: &str) -> bool {
    let rest = if let Some((epoch, rest)) = value.split_once(':') {
        if epoch.is_empty()
            || !epoch.bytes().all(|byte| byte.is_ascii_digit())
            || epoch.parse::<u64>().is_err()
            || rest.contains(':')
        {
            return false;
        }
        rest
    } else {
        value
    };
    let valid_part = |part: &str| {
        !part.is_empty()
            && part.bytes().any(|byte| byte.is_ascii_alphanumeric())
            && part.bytes().all(|byte| {
                byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'_' | b'+' | b'~' | b'^')
            })
    };
    match rest.split_once('-') {
        Some((version, release)) => valid_part(version) && valid_part(release),
        None => valid_part(rest),
    }
}

/// Compares RPM `[epoch:]version-release` strings, treating a missing epoch as zero.
#[must_use]
pub fn rpm_evr_cmp(left: &str, right: &str) -> Ordering {
    let (left_epoch, left_rest) = split_epoch(left);
    let (right_epoch, right_rest) = split_epoch(right);
    let (left_version, left_release) = left_rest.rsplit_once('-').unwrap_or((left_rest, ""));
    let (right_version, right_release) = right_rest.rsplit_once('-').unwrap_or((right_rest, ""));
    left_epoch
        .cmp(&right_epoch)
        .then_with(|| rpm_vercmp(left_version, right_version))
        .then_with(|| rpm_vercmp(left_release, right_release))
}

const fn is_boundary(byte: u8) -> bool {
    byte.is_ascii_alphanumeric() || byte == b'~' || byte == b'^'
}

fn trim_zeros(digits: &[u8]) -> &[u8] {
    let first = digits.iter().position(|digit| *digit != b'0');
    first.map_or(&digits[digits.len()..], |index| &digits[index..])
}

/// Returns the installed packages that an advisory affects.
///
/// An advisory with no known fix matches every installed version of its package.
#[must_use]
pub fn matches<'p, 'a>(
    installed: &'p [InstalledPackage],
    advisories: &'a [Advisory],
) -> Vec<VulnerabilityMatch<'p, 'a>> {
    let mut found = Vec::new();
    for package in installed {
        for advisory in advisories {
            if advisory.package != package.name {
                continue;
            }
            let affected = advisory
                .fixed_evr
                .as_ref()
                .is_none_or(|fixed| rpm_evr_cmp(&package.evr, fixed) == Ordering::Less);
            if affected {
                found.push(VulnerabilityMatch { package, advisory });
            }
        }
    }
    found
}

#[cfg(test)]
mod tests {
    use super::*;

    fn package(name: &str, evr: &str) -> InstalledPackage {
        InstalledPackage {
            name: name.to_owned(),
            evr: evr.to_owned(),
        }
    }

    fn advisory(id: &str, package: &str, fixed: Option<&str>) -> Advisory {
        Advisory {
            id: id.to_owned(),
            package: package.to_owned(),
            fixed_evr: fixed.map(str::to_owned),
            cve: None,
            kev: false,
        }
    }

    #[test]
    fn orders_versions_like_rpm() {
        assert_eq!(rpm_vercmp("1.0", "1.0"), Ordering::Equal);
        assert_eq!(rpm_vercmp("1.0", "1.1"), Ordering::Less);
        assert_eq!(rpm_vercmp("1.10", "1.9"), Ordering::Greater);
        assert_eq!(rpm_vercmp("1.0", "1.0.1"), Ordering::Less);
        assert_eq!(rpm_vercmp("1.0a", "1.0"), Ordering::Greater);
        assert_eq!(rpm_vercmp("1.0~rc1", "1.0"), Ordering::Less);
        assert_eq!(rpm_vercmp("1.0^git1", "1.0"), Ordering::Greater);
        assert_eq!(rpm_vercmp("2:1.0", "1:9.9"), Ordering::Greater);
        assert_eq!(rpm_vercmp("1.0-1", "1.0-2"), Ordering::Less);
        assert_eq!(rpm_vercmp("1.0_1", "1.0.1"), Ordering::Equal);
        assert_eq!(rpm_vercmp("1.0", "1.0.0"), Ordering::Less);
    }

    /// Compare against the RPM implementation when the `rpm` CLI is installed.
    #[test]
    #[ignore = "requires RPM with its Lua version-comparison function"]
    fn evr_order_agrees_with_system_rpm() {
        let versions = [
            "0",
            "00",
            "1",
            "1.0",
            "1.0.0",
            "1.0.1",
            "1.0^git",
            "1.0^git1",
            "1.0~rc1",
            "1.0a",
            "1.0a1",
            "1_0",
            "1+0",
            "1-0",
            "1-1",
            "1-2",
            "1.0-1",
            "1.0-2",
            "1:1.0-1",
            "0:1.0-1",
            "2:0.1-1",
            "1.0-0.1",
            "1.0-1.fc45",
            "1.0-1.fc46",
            "1.0^git-1",
            "1.0-1^git",
            "1.0-1~rc",
        ];
        // The fixed fixtures contain no Lua metacharacters other than version
        // operators. Do not interpolate package data from a user or feed.
        let list = versions.join(",");
        let expression = format!(
            "%{{lua:for a in string.gmatch(\"{list}\",\"[^,]+\") do for b in string.gmatch(\"{list}\",\"[^,]+\") do print(rpm.vercmp(a,b)..\"\\n\") end end}}"
        );
        let output = std::process::Command::new("rpm")
            .args(["--eval", &expression])
            .output()
            .expect("start rpm");
        assert!(
            output.status.success(),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
        let stdout = String::from_utf8(output.stdout).expect("RPM output is UTF-8");
        let mut actual = stdout.split_whitespace();
        for left in versions {
            for right in versions {
                let reference: i32 = actual.next().expect("RPM result").parse().expect("integer");
                assert_eq!(
                    rpm_evr_cmp(left, right),
                    reference.cmp(&0),
                    "RPM comparison for {left:?} and {right:?}"
                );
            }
        }
        assert!(actual.next().is_none(), "unexpected additional RPM results");
    }

    #[test]
    fn matches_only_affected_versions_without_network() {
        let installed = [
            package("openssl", "3.2.2-1.fc45"),
            package("curl", "8.9.0-1.fc45"),
            package("bash", "5.2.26-1.fc45"),
        ];
        let advisories = [
            advisory("A-1", "openssl", Some("3.2.3-1.fc45")),
            advisory("A-2", "curl", Some("8.9.0-1.fc45")),
            advisory("A-3", "bash", None),
            advisory("A-4", "zlib", Some("1.3.1-1.fc45")),
        ];
        let found = matches(&installed, &advisories);
        let ids: Vec<&str> = found.iter().map(|hit| hit.advisory.id.as_str()).collect();
        assert_eq!(ids, vec!["A-1", "A-3"]);
        assert_eq!(found[0].package.name, "openssl");
    }

    #[test]
    fn matches_epochs_even_when_zero_is_implicit() {
        assert_eq!(rpm_evr_cmp("999.0-1", "1:1.0-1"), Ordering::Less);
        assert_eq!(rpm_evr_cmp("1:1.0-1", "999.0-1"), Ordering::Greater);
        assert_eq!(rpm_evr_cmp("0:1.0-1", "1.0-1"), Ordering::Equal);
        assert_eq!(rpm_evr_cmp("1.0-10", "1.0-9"), Ordering::Greater);
        let installed = [package("pkg", "999.0-1")];
        let fixed = [advisory("A", "pkg", Some("1:1.0-1"))];
        assert_eq!(matches(&installed, &fixed).len(), 1);
        let installed = [package("pkg", "1:1.0-1")];
        let fixed = [advisory("B", "pkg", Some("999.0-1"))];
        assert_eq!(matches(&installed, &fixed).len(), 0);
    }

    #[test]
    fn compares_epoch_before_version() {
        let installed = [package("pkg", "1:1.0-1")];
        let advisories = [advisory("A", "pkg", Some("2:0.1-1"))];
        assert_eq!(matches(&installed, &advisories).len(), 1);
        let advisories = [advisory("B", "pkg", Some("1:1.0-2"))];
        assert_eq!(matches(&installed, &advisories).len(), 1);
        let advisories = [advisory("C", "pkg", Some("1:0.9-9"))];
        assert_eq!(matches(&installed, &advisories).len(), 0);
    }
}
