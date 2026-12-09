//! Atomically replace the protection rules in the daemon's own nftables table.

use std::fmt::Write as _;
use std::net::{IpAddr, SocketAddr};
use std::process::Stdio;

use ipnet::{Ipv4Net, Ipv6Net};
use thiserror::Error;
use tokio::io::AsyncWriteExt;
use tokio::process::Command;

/// Names of the tables owned by the standalone and unified daemons.
#[derive(Debug, Clone, Copy, Default)]
pub enum FirewallTable {
    /// Table of the standalone EEP compatibility daemon.
    #[default]
    Eep,
    /// Table of the unified Zorva daemon.
    Zorva,
}

impl FirewallTable {
    /// Name of the daemon-owned nftables table.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::Eep => "eep",
            Self::Zorva => "zorva",
        }
    }
}

/// Host isolation rules for the active table.
#[derive(Clone, Copy)]
pub enum IsolationMode<'a> {
    /// Apply only the configured block rules.
    Off,
    /// Preserve the standalone EEP isolation behavior.
    Legacy,
    /// Permit only local traffic, mesh traffic, and the management endpoint.
    Restricted(&'a [SocketAddr]),
}

/// Errors returned while applying or tearing down `nftables` rules.
#[derive(Debug, Error)]
pub enum NftError {
    /// Failed to spawn or communicate with the `nft` binary.
    #[error("failed to execute nft: {0}")]
    Io(#[from] std::io::Error),
    /// `nft` exited with a non-zero status code.
    #[error("nft exited with status {code}: {stderr}")]
    CommandFailed {
        /// Exit code returned by `nft`.
        code: i32,
        /// Captured stderr output.
        stderr: String,
    },
}

/// Configuration for blocking rogue outbound DNS, `DoT`, and `DoH` traffic in `table inet eep`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DnsBypassConfig {
    /// Effective UID of `eep-service` exempted from outbound DNS/`DoT`/`DoH` blocking.
    pub exempt_uid: u32,
    /// Public `DoH` IPv4 endpoints blocked on TCP/UDP port 443 for non-exempt UIDs.
    pub doh_ipv4: Vec<Ipv4Net>,
    /// Public `DoH` IPv6 endpoints blocked on TCP/UDP port 443 for non-exempt UIDs.
    pub doh_ipv6: Vec<Ipv6Net>,
}

/// Returns the current process's effective UID from `/proc/self/status` without `unsafe` code,
/// falling back to `0` (`root`) if unavailable.
#[must_use]
pub fn current_effective_uid() -> u32 {
    std::fs::read_to_string("/proc/self/status")
        .ok()
        .and_then(|status| parse_euid_from_proc_status(&status))
        .unwrap_or(0)
}

fn parse_euid_from_proc_status(status: &str) -> Option<u32> {
    for line in status.lines() {
        if let Some(rest) = line.strip_prefix("Uid:") {
            let mut fields = rest.split_whitespace();
            let _real = fields.next()?;
            let effective = fields.next()?;
            return effective.parse::<u32>().ok();
        }
    }
    None
}

fn append_ip_set<T: std::fmt::Display>(
    script: &mut String,
    name: &str,
    addr_type: &str,
    items: &[T],
) {
    let _ = writeln!(
        script,
        "    set {name} {{\n        type {addr_type}\n        flags interval"
    );
    if !items.is_empty() {
        script.push_str("        elements = { ");
        for (idx, net) in items.iter().enumerate() {
            if idx > 0 {
                script.push_str(", ");
            }
            let _ = write!(script, "{net}");
        }
        script.push_str(" }\n");
    }
    script.push_str("    }\n\n");
}

/// Renders an atomic replacement of the protection rules in the selected table.
#[must_use]
pub fn render_ruleset(
    table: FirewallTable,
    ipv4: &[Ipv4Net],
    ipv6: &[Ipv6Net],
    isolation: IsolationMode<'_>,
    dns_bypass: Option<&DnsBypassConfig>,
) -> String {
    let name = table.name();
    let mut script = format!("table inet {name}\n");
    match table {
        FirewallTable::Eep => {
            let _ = writeln!(script, "delete table inet {name}");
        }
        FirewallTable::Zorva => {
            for chain in ["input", "output"] {
                let _ = writeln!(script, "destroy chain inet {name} {chain}");
            }
            for set in [
                "blocked_ipv4",
                "blocked_ipv6",
                "blocked_doh_ipv4",
                "blocked_doh_ipv6",
            ] {
                let _ = writeln!(script, "destroy set inet {name} {set}");
            }
        }
    }
    let _ = writeln!(script, "table inet {name} {{");

    append_ip_set(&mut script, "blocked_ipv4", "ipv4_addr", ipv4);
    append_ip_set(&mut script, "blocked_ipv6", "ipv6_addr", ipv6);
    if let Some(cfg) = dns_bypass {
        append_ip_set(&mut script, "blocked_doh_ipv4", "ipv4_addr", &cfg.doh_ipv4);
        append_ip_set(&mut script, "blocked_doh_ipv6", "ipv6_addr", &cfg.doh_ipv6);
    }

    script.push_str(
        "    chain output {\n\
             type filter hook output priority -10; policy accept;\n\
             oifname \"lo\" accept\n",
    );

    if let Some(cfg) = dns_bypass {
        let uid = cfg.exempt_uid;
        let _ = write!(
            script,
            "        meta skuid != {uid} udp dport {{ 53, 853 }} counter reject with icmpx type admin-prohibited\n\
             meta skuid != {uid} tcp dport {{ 53, 853 }} counter reject with tcp reset\n\
             meta skuid != {uid} ip daddr @blocked_doh_ipv4 tcp dport 443 counter reject with tcp reset\n\
             meta skuid != {uid} ip daddr @blocked_doh_ipv4 udp dport 443 counter reject with icmp type admin-prohibited\n\
             meta skuid != {uid} ip6 daddr @blocked_doh_ipv6 tcp dport 443 counter reject with tcp reset\n\
             meta skuid != {uid} ip6 daddr @blocked_doh_ipv6 udp dport 443 counter reject with icmpv6 type admin-prohibited\n"
        );
    }

    match isolation {
        IsolationMode::Off => script.push_str(
            "        ip daddr @blocked_ipv4 counter reject with icmp type admin-prohibited\n\
             ip6 daddr @blocked_ipv6 counter reject with icmpv6 type admin-prohibited\n",
        ),
        IsolationMode::Legacy => script.push_str(
            "        ct state established,related accept\n        counter reject with icmpx type admin-prohibited\n",
        ),
        IsolationMode::Restricted(management) => {
            for &endpoint in management {
                append_management_rule(&mut script, endpoint, false);
            }
            script.push_str(
                "        oifname \"wg-mdm0\" accept\n\
                 icmpv6 type { nd-neighbor-solicit, nd-neighbor-advert, nd-router-solicit } accept\n\
                 counter reject with icmpx type admin-prohibited\n    }\n\
                 chain input {\n\
                 type filter hook input priority -10; policy drop;\n\
                 iifname \"lo\" accept\n\
                 iifname \"wg-mdm0\" accept\n\
                 icmpv6 type { nd-neighbor-solicit, nd-neighbor-advert, nd-router-advert } accept\n",
            );
            for &endpoint in management {
                append_management_rule(&mut script, endpoint, true);
            }
        }
    }
    script.push_str("    }\n}\n");
    script
}

fn append_management_rule(script: &mut String, endpoint: SocketAddr, inbound: bool) {
    let ip = endpoint.ip();
    let family = match ip {
        IpAddr::V4(_) => "ip",
        IpAddr::V6(_) => "ip6",
    };
    let port = endpoint.port();
    if inbound {
        let _ = writeln!(
            script,
            "        {family} saddr {ip} tcp sport {port} ct state established accept"
        );
    } else {
        let _ = writeln!(
            script,
            "        {family} daddr {ip} tcp dport {port} accept"
        );
    }
}

/// Applies the selected table atomically via `nft -f -`.
///
/// # Errors
///
/// Returns [`NftError`] if `nft` is missing, lacks `CAP_NET_ADMIN`, or rejects the script.
pub async fn apply_ruleset(
    table: FirewallTable,
    ipv4: &[Ipv4Net],
    ipv6: &[Ipv6Net],
    isolation: IsolationMode<'_>,
    dns_bypass: Option<&DnsBypassConfig>,
) -> Result<(), NftError> {
    let script = render_ruleset(table, ipv4, ipv6, isolation, dns_bypass);
    run_nft_script(&script).await
}

/// Removes the selected table if it exists.
///
/// # Errors
///
/// Returns [`NftError`] if `nft` cannot be executed.
pub async fn teardown(table: FirewallTable) -> Result<(), NftError> {
    // Declare before delete so teardown is idempotent even if the table does not exist yet.
    let table = table.name();
    run_nft_script(&format!("table inet {table}\ndelete table inet {table}\n")).await
}

async fn run_nft_script(script: &str) -> Result<(), NftError> {
    let mut child = Command::new("nft")
        .arg("-f")
        .arg("-")
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()?;

    if let Some(mut stdin) = child.stdin.take() {
        stdin.write_all(script.as_bytes()).await?;
        stdin.shutdown().await?;
    }

    let output = child.wait_with_output().await?;
    if !output.status.success() {
        return Err(NftError::CommandFailed {
            code: output.status.code().unwrap_or(-1),
            stderr: String::from_utf8_lossy(&output.stderr).trim().to_owned(),
        });
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn renders_atomic_nftables_script_with_ipv4_and_ipv6_sets() {
        let v4 = vec!["203.0.113.10/32".parse().expect("valid ipv4")];
        let v6 = vec!["2001:db8::1/128".parse().expect("valid ipv6")];
        let script = render_ruleset(FirewallTable::Zorva, &v4, &v6, IsolationMode::Off, None);

        assert!(script.contains("destroy chain inet zorva output"));
        assert!(script.contains("destroy set inet zorva blocked_ipv4"));
        assert!(!script.contains("delete table inet zorva"));
        assert!(!script.contains("inet eep"));
        assert!(script.contains("elements = { 203.0.113.10/32 }"));
        assert!(script.contains("elements = { 2001:db8::1/128 }"));
        assert!(script.contains("ip daddr @blocked_ipv4 counter reject"));
        assert!(script.contains("ip6 daddr @blocked_ipv6 counter reject"));
        assert!(!script.contains("set blocked_doh_ipv4 {"));
        assert!(!script.contains("meta skuid"));
    }

    #[test]
    fn renders_isolation_mode_script() {
        let script = render_ruleset(FirewallTable::Eep, &[], &[], IsolationMode::Legacy, None);
        assert!(script.contains("oifname \"lo\" accept"));
        assert!(script.contains("counter reject with icmpx type admin-prohibited"));
    }

    #[test]
    fn renders_dns_bypass_protection_rules_when_enabled() {
        let bypass = DnsBypassConfig {
            exempt_uid: 987,
            doh_ipv4: vec!["1.1.1.1/32".parse().expect("valid v4")],
            doh_ipv6: vec!["2606:4700:4700::1111/128".parse().expect("valid v6")],
        };
        let script = render_ruleset(
            FirewallTable::Eep,
            &[],
            &[],
            IsolationMode::Off,
            Some(&bypass),
        );

        assert!(script.contains("set blocked_doh_ipv4"));
        assert!(script.contains("set blocked_doh_ipv6"));
        assert!(script.contains("elements = { 1.1.1.1/32 }"));
        assert!(script.contains("elements = { 2606:4700:4700::1111/128 }"));
        assert!(script.contains("meta skuid != 987 udp dport { 53, 853 }"));
        assert!(script.contains("meta skuid != 987 tcp dport { 53, 853 }"));
        assert!(script.contains("meta skuid != 987 ip daddr @blocked_doh_ipv4 tcp dport 443"));
        assert!(script.contains("meta skuid != 987 ip daddr @blocked_doh_ipv4 udp dport 443"));
        assert!(script.contains("meta skuid != 987 ip6 daddr @blocked_doh_ipv6 tcp dport 443"));
        assert!(script.contains("meta skuid != 987 ip6 daddr @blocked_doh_ipv6 udp dport 443"));
    }

    #[test]
    fn parses_effective_uid_from_proc_status() {
        let sample = "Name:\teep-service\nUmask:\t0022\nUid:\t1000\t0\t0\t0\n";
        assert_eq!(parse_euid_from_proc_status(sample), Some(0));

        let non_root = "Uid:\t1000\t1001\t1001\t1001\n";
        assert_eq!(parse_euid_from_proc_status(non_root), Some(1001));

        assert_eq!(parse_euid_from_proc_status("Name:\tbad\n"), None);
        assert_eq!(parse_euid_from_proc_status("Uid:\t1000\n"), None);
    }

    #[test]
    fn renders_dns_bypass_before_isolation_established_rule() {
        let bypass = DnsBypassConfig {
            exempt_uid: 987,
            doh_ipv4: vec!["1.1.1.1/32".parse().expect("valid v4")],
            doh_ipv6: Vec::new(),
        };
        let script = render_ruleset(
            FirewallTable::Eep,
            &[],
            &[],
            IsolationMode::Legacy,
            Some(&bypass),
        );
        let bypass_pos = script
            .find("meta skuid != 987")
            .expect("dns bypass rule present");
        let established_pos = script
            .find("ct state established,related accept")
            .expect("established rule present");
        assert!(bypass_pos < established_pos);
    }
}
