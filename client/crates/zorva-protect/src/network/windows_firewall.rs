//! Windows Firewall threat IP/CIDR blocking and NRPT local DNS filtering (`#91`).
//!
//! All rules carry a fixed Zorva rule name prefix / NRPT comment so interrupted updates
//! and service shutdowns can cleanly remove only Zorva-owned rules without disturbing
//! administrator firewall or DNS settings. Contains no `unsafe` code.

use std::net::IpAddr;

use ipnet::{Ipv4Net, Ipv6Net};

/// Prefix applied to all Windows Firewall rules owned by Zorva threat blocking.
pub const ZORVA_BLOCK_RULE_PREFIX: &str = "Zorva Threat Block";
/// Comment tag applied to Windows NRPT rules owned by Zorva local DNS filtering.
pub const ZORVA_DNS_NRPT_COMMENT: &str = "Zorva Managed DNS Filter";
/// Maximum CIDR entries packed into one `netsh advfirewall` rule to stay below command limits.
pub const MAX_CIDRS_PER_RULE: usize = 64;

/// Renders deterministic `netsh advfirewall firewall add rule` argument lists for blocking
/// `ipv4` and `ipv6` threat CIDRs on both outbound and inbound directions.
#[must_use]
pub fn render_windows_block_commands(ipv4: &[Ipv4Net], ipv6: &[Ipv6Net]) -> Vec<Vec<String>> {
    let mut commands = Vec::new();
    let all_cidrs: Vec<String> = ipv4
        .iter()
        .map(ToString::to_string)
        .chain(ipv6.iter().map(ToString::to_string))
        .collect();
    for (idx, chunk) in all_cidrs.chunks(MAX_CIDRS_PER_RULE).enumerate() {
        let remote_ip = chunk.join(",");
        for dir in ["out", "in"] {
            let name = format!("{ZORVA_BLOCK_RULE_PREFIX} {dir} {idx}");
            commands.push(vec![
                "advfirewall".to_owned(),
                "firewall".to_owned(),
                "add".to_owned(),
                "rule".to_owned(),
                format!("name={name}"),
                format!("dir={dir}"),
                "action=block".to_owned(),
                format!("remoteip={remote_ip}"),
                "enable=yes".to_owned(),
            ]);
        }
    }
    commands
}

/// Validates a DNS namespace suffix for Windows NRPT rules (e.g., `.` for all domains or `.corp.internal`).
///
/// # Errors
///
/// Returns an error string when `namespace` is empty, does not start with `.`, or contains disallowed characters.
pub fn validate_nrpt_namespace(namespace: &str) -> Result<&str, String> {
    let trimmed = namespace.trim();
    let valid = !trimmed.is_empty()
        && trimmed.len() <= 253
        && trimmed.starts_with('.')
        && trimmed
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-'));
    if valid {
        Ok(trimmed)
    } else {
        Err(format!("invalid Windows NRPT namespace: {trimmed:?}"))
    }
}

/// Replaces all Zorva-owned Windows Firewall threat block rules with `ipv4` and `ipv6`.
///
/// # Errors
///
/// Returns an error string if clearing or adding Windows Firewall rules fails.
#[cfg(windows)]
pub fn apply_windows_blocklist(ipv4: &[Ipv4Net], ipv6: &[Ipv6Net]) -> Result<(), String> {
    clear_windows_blocklist()?;
    for args in render_windows_block_commands(ipv4, ipv6) {
        run_netsh(&args)?;
    }
    Ok(())
}

/// Removes all Zorva-owned Windows Firewall threat block rules.
///
/// # Errors
///
/// Returns an error string if PowerShell cannot remove the rules.
#[cfg(windows)]
pub fn clear_windows_blocklist() -> Result<(), String> {
    let script = r"
$ErrorActionPreference = 'Stop'
Get-NetFirewallRule -ErrorAction SilentlyContinue |
    Where-Object { $_.DisplayName -like ($env:ZORVA_RULE_PREFIX + '*') } |
    Remove-NetFirewallRule -ErrorAction Stop
";
    run_windows_ps(script, &[("ZORVA_RULE_PREFIX", ZORVA_BLOCK_RULE_PREFIX)])
}

/// Configures a Windows NRPT rule routing `namespace` queries to Zorva's local DNS filter at `dns_addr`.
///
/// # Errors
///
/// Returns an error string if `namespace` is invalid or `Add-DnsClientNrptRule` fails.
#[cfg(windows)]
pub fn apply_windows_dns_filter(namespace: &str, dns_addr: IpAddr) -> Result<(), String> {
    let ns = validate_nrpt_namespace(namespace)?;
    clear_windows_dns_filter()?;
    let addr = dns_addr.to_string();
    let script = r"
$ErrorActionPreference = 'Stop'
Add-DnsClientNrptRule -Namespace $env:ZORVA_NRPT_NS -NameServers $env:ZORVA_NRPT_DNS -Comment $env:ZORVA_NRPT_COMMENT | Out-Null
";
    run_windows_ps(
        script,
        &[
            ("ZORVA_NRPT_NS", ns),
            ("ZORVA_NRPT_DNS", &addr),
            ("ZORVA_NRPT_COMMENT", ZORVA_DNS_NRPT_COMMENT),
        ],
    )
}

/// Removes all Zorva-owned Windows NRPT DNS filter rules.
///
/// # Errors
///
/// Returns an error string if removing NRPT rules fails.
#[cfg(windows)]
pub fn clear_windows_dns_filter() -> Result<(), String> {
    let script = r"
$ErrorActionPreference = 'Stop'
Get-DnsClientNrptRule -ErrorAction SilentlyContinue |
    Where-Object { $_.Comment -eq $env:ZORVA_NRPT_COMMENT } |
    Remove-DnsClientNrptRule -Force -ErrorAction Stop
";
    run_windows_ps(script, &[("ZORVA_NRPT_COMMENT", ZORVA_DNS_NRPT_COMMENT)])
}

/// Formats a Windows NRPT configuration summary for diagnostics and testing.
///
/// # Errors
///
/// Returns an error string if `namespace` is invalid.
pub fn describe_windows_dns_filter(namespace: &str, dns_addr: IpAddr) -> Result<String, String> {
    let ns = validate_nrpt_namespace(namespace)?;
    Ok(format!("{ns} -> {dns_addr} ({ZORVA_DNS_NRPT_COMMENT})"))
}

#[cfg(windows)]
fn system32_binary(name: &str) -> std::path::PathBuf {
    let root = std::env::var_os("SystemRoot")
        .filter(|v| !v.is_empty())
        .map_or_else(
            || std::path::PathBuf::from(r"C:\Windows"),
            std::path::PathBuf::from,
        );
    root.join("System32").join(name)
}

#[cfg(windows)]
fn run_netsh(args: &[String]) -> Result<(), String> {
    let output = std::process::Command::new(system32_binary("netsh.exe"))
        .args(args)
        .output()
        .map_err(|err| format!("failed to invoke netsh.exe: {err}"))?;
    if output.status.success() {
        Ok(())
    } else {
        Err(format!(
            "netsh.exe failed: {}",
            String::from_utf8_lossy(&output.stderr).trim()
        ))
    }
}

#[cfg(windows)]
fn run_windows_ps(script: &str, env_vars: &[(&str, &str)]) -> Result<(), String> {
    let mut cmd =
        std::process::Command::new(system32_binary(r"WindowsPowerShell\v1.0\powershell.exe"));
    cmd.args([
        "-NoLogo",
        "-NoProfile",
        "-NonInteractive",
        "-ExecutionPolicy",
        "Bypass",
        "-Command",
        script,
    ]);
    for (k, v) in env_vars {
        cmd.env(k, v);
    }
    let output = cmd
        .output()
        .map_err(|err| format!("failed to invoke PowerShell: {err}"))?;
    if output.status.success() {
        Ok(())
    } else {
        Err(String::from_utf8_lossy(&output.stderr).trim().to_owned())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn renders_chunked_inbound_and_outbound_netsh_rules() {
        let ipv4: Vec<Ipv4Net> = (0..70)
            .map(|i| format!("198.51.100.{i}/32").parse().unwrap())
            .collect();
        let ipv6: Vec<Ipv6Net> = vec!["2001:db8::1/128".parse().unwrap()];
        let cmds = render_windows_block_commands(&ipv4, &ipv6);
        // 71 CIDRs -> 2 chunks * 2 directions = 4 rules.
        assert_eq!(cmds.len(), 4);
        assert!(cmds[0].iter().any(|a| a == "dir=out"));
        assert!(cmds[1].iter().any(|a| a == "dir=in"));
        assert!(cmds[2].iter().any(|a| a.contains("2001:db8::1/128")));
    }

    #[test]
    fn validates_windows_nrpt_namespaces() {
        assert_eq!(validate_nrpt_namespace(".").unwrap(), ".");
        assert_eq!(
            validate_nrpt_namespace(".corp.example").unwrap(),
            ".corp.example"
        );
        for bad in ["", "corp.example", ".bad;calc", ".bad space"] {
            assert!(validate_nrpt_namespace(bad).is_err());
        }
        let desc = describe_windows_dns_filter(".", "127.0.0.53".parse().unwrap()).unwrap();
        assert!(desc.contains("127.0.0.53"));
    }
}
