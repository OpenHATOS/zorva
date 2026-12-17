//! Windows `WireGuardNT` tunnel, Firewall grant rules and NRPT `MagicDNS` integration (`#92`).
//!
//! Invokes `wg.exe` / `wireguard.exe` from `%ProgramFiles%\WireGuard\`, `netsh.exe` from
//! `%SystemRoot%\System32\`, and Windows NRPT PowerShell cmdlets with strict input
//! validation and zero `unsafe` code.

use std::fmt::Write as _;
use std::net::IpAddr;
use std::path::PathBuf;

use zorva_core::{CompiledPacketRule, NetworkMapPayload};

/// Prefix applied to Windows Firewall rules owned by Zorva mesh grants.
pub const MESH_FIREWALL_RULE_PREFIX: &str = "Zorva Mesh Grant";
/// Comment tag applied to Windows NRPT rules owned by Zorva mesh `MagicDNS`.
pub const MESH_MAGICDNS_NRPT_COMMENT: &str = "Zorva Mesh MagicDNS";

/// Resolves the path to a `WireGuard` binary (`wg.exe` or `wireguard.exe`) under `%ProgramFiles%\WireGuard`.
#[must_use]
pub fn wireguard_binary(name: &str) -> PathBuf {
    let base = std::env::var_os("ProgramFiles")
        .filter(|v| !v.is_empty())
        .map_or_else(|| PathBuf::from(r"C:\Program Files"), PathBuf::from);
    base.join("WireGuard").join(name)
}

/// Renders a standard `WireGuardNT` `.conf` file for `wireguard.exe /installtunnelservice`.
#[must_use]
pub fn render_windows_tunnel_conf(
    private_key: &str,
    address: &str,
    listen_port: u16,
    map: &NetworkMapPayload,
) -> String {
    let mut conf = String::new();
    let _ = writeln!(conf, "[Interface]");
    let _ = writeln!(conf, "PrivateKey = {}", private_key.trim());
    let _ = writeln!(conf, "Address = {}", address.trim());
    if listen_port > 0 {
        let _ = writeln!(conf, "ListenPort = {listen_port}");
    }
    for peer in &map.peers {
        let _ = writeln!(conf);
        let _ = writeln!(conf, "[Peer]");
        let _ = writeln!(conf, "PublicKey = {}", peer.wireguard_pubkey.trim());
        let _ = writeln!(conf, "AllowedIPs = {}/32", peer.ipv4_cgnat);
        if let Some(endpoint) = peer
            .endpoints
            .first()
            .map(|e| e.trim())
            .filter(|e| !e.is_empty())
        {
            let _ = writeln!(conf, "Endpoint = {endpoint}");
        }
        let _ = writeln!(conf, "PersistentKeepalive = 25");
    }
    conf
}

/// Renders `netsh advfirewall firewall add rule` argument lists enforcing Zorva mesh grant rules.
#[must_use]
pub fn render_windows_grant_firewall_rules(rules: &[CompiledPacketRule]) -> Vec<Vec<String>> {
    let mut commands = Vec::new();
    let mut seq = 0_usize;
    for rule in rules {
        let ports: Vec<&str> = if rule.ports.is_empty() {
            vec!["any"]
        } else {
            rule.ports.iter().map(String::as_str).collect()
        };
        for port_spec in ports {
            let (proto_raw, port_opt) = match port_spec.split_once(':') {
                Some((p, port)) => (p, Some(port)),
                None => (port_spec, None),
            };
            let proto = match proto_raw.to_ascii_lowercase().as_str() {
                "tcp" => "TCP",
                "udp" => "UDP",
                "icmp" => "ICMPV4",
                _ => "any",
            };
            let mut args = vec![
                "advfirewall".to_owned(),
                "firewall".to_owned(),
                "add".to_owned(),
                "rule".to_owned(),
                format!("name={MESH_FIREWALL_RULE_PREFIX} {seq}"),
                "dir=out".to_owned(),
                "action=allow".to_owned(),
                format!("protocol={proto}"),
                format!("remoteip={}", rule.destination.trim()),
                "enable=yes".to_owned(),
            ];
            if (proto == "TCP" || proto == "UDP")
                && let Some(port) = port_opt
                && port != "*"
            {
                args.push(format!("remoteport={port}"));
            }
            commands.push(args);
            seq += 1;
        }
    }
    commands
}

/// Validates a `MagicDNS` domain suffix for Windows NRPT rules (e.g., `.mesh.zorva.internal`).
///
/// # Errors
///
/// Returns an error string when `domain` is empty or contains disallowed characters.
pub fn normalize_magicdns_namespace(domain: &str) -> Result<String, String> {
    let trimmed = domain.trim().trim_end_matches('.');
    if trimmed.is_empty() || trimmed.len() > 250 {
        return Err("MagicDNS domain must be 1..=250 characters".to_owned());
    }
    let dotted = if trimmed.starts_with('.') {
        trimmed.to_owned()
    } else {
        format!(".{trimmed}")
    };
    let valid = dotted
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-'));
    if valid {
        Ok(dotted)
    } else {
        Err(format!("invalid MagicDNS domain: {domain:?}"))
    }
}

/// Loads or creates the Windows `WireGuard` interface key via `wg.exe` and returns its public key.
///
/// # Errors
///
/// Returns an error string if `wg.exe` is unavailable or key storage fails.
#[cfg(windows)]
pub fn wireguard_public_key_windows(path: &std::path::Path) -> Result<String, String> {
    use std::io::Write as _;
    use std::process::Command;

    if !path.exists() {
        let key = crate::command::run(Command::new(wireguard_binary("wg.exe")).arg("genkey"))?;
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent).map_err(|err| err.to_string())?;
        }
        std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(path)
            .and_then(|mut file| file.write_all(&key))
            .map_err(|err| err.to_string())?;
    }
    wireguard_existing_public_key_windows(path)
}

/// Reads the existing `WireGuard` public key on Windows without replacing the private key.
///
/// # Errors
///
/// Returns an error string if the key file cannot be read or `wg.exe pubkey` fails.
#[cfg(windows)]
pub fn wireguard_existing_public_key_windows(path: &std::path::Path) -> Result<String, String> {
    use std::process::{Command, Stdio};

    let key = std::fs::File::open(path).map_err(|err| err.to_string())?;
    let output = crate::command::run_with_input(
        Command::new(wireguard_binary("wg.exe"))
            .arg("pubkey")
            .stdin(Stdio::from(key)),
    )?;
    String::from_utf8(output)
        .map(|k| k.trim().to_owned())
        .map_err(|err| err.to_string())
}

/// Configures a Windows NRPT rule routing `domain` to the local `MagicDNS` responder at `dns_addr`.
///
/// # Errors
///
/// Returns an error string if `domain` is invalid or PowerShell fails.
#[cfg(windows)]
pub fn apply_windows_magicdns(domain: &str, dns_addr: IpAddr) -> Result<(), String> {
    let ns = normalize_magicdns_namespace(domain)?;
    clear_windows_magicdns()?;
    let addr = dns_addr.to_string();
    let script = r"
$ErrorActionPreference = 'Stop'
Add-DnsClientNrptRule -Namespace $env:ZORVA_MESH_NS -NameServers $env:ZORVA_MESH_DNS -Comment $env:ZORVA_MESH_COMMENT | Out-Null
";
    run_mesh_ps(
        script,
        &[
            ("ZORVA_MESH_NS", &ns),
            ("ZORVA_MESH_DNS", &addr),
            ("ZORVA_MESH_COMMENT", MESH_MAGICDNS_NRPT_COMMENT),
        ],
    )
}

/// Removes all Zorva-owned Windows NRPT `MagicDNS` rules.
///
/// # Errors
///
/// Returns an error string if PowerShell fails.
#[cfg(windows)]
pub fn clear_windows_magicdns() -> Result<(), String> {
    let script = r"
$ErrorActionPreference = 'Stop'
Get-DnsClientNrptRule -ErrorAction SilentlyContinue |
    Where-Object { $_.Comment -eq $env:ZORVA_MESH_COMMENT } |
    Remove-DnsClientNrptRule -Force -ErrorAction Stop
";
    run_mesh_ps(
        script,
        &[("ZORVA_MESH_COMMENT", MESH_MAGICDNS_NRPT_COMMENT)],
    )
}

/// Formats a Windows `MagicDNS` NRPT summary for diagnostics.
///
/// # Errors
///
/// Returns an error string when `domain` is invalid.
pub fn describe_windows_magicdns(domain: &str, dns_addr: IpAddr) -> Result<String, String> {
    let ns = normalize_magicdns_namespace(domain)?;
    Ok(format!("{ns} -> {dns_addr} ({MESH_MAGICDNS_NRPT_COMMENT})"))
}

#[cfg(windows)]
fn run_mesh_ps(script: &str, env_vars: &[(&str, &str)]) -> Result<(), String> {
    let root = std::env::var_os("SystemRoot")
        .filter(|v| !v.is_empty())
        .map_or_else(|| PathBuf::from(r"C:\Windows"), PathBuf::from);
    let ps_path = root
        .join("System32")
        .join(r"WindowsPowerShell\v1.0\powershell.exe");
    let mut cmd = std::process::Command::new(ps_path);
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
        .map_err(|err| format!("failed to invoke PowerShell for mesh DNS: {err}"))?;
    if output.status.success() {
        Ok(())
    } else {
        Err(String::from_utf8_lossy(&output.stderr).trim().to_owned())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use chrono::Utc;
    use std::net::Ipv4Addr;
    use zorva_core::MeshNodeConfig;

    #[test]
    fn renders_wireguard_nt_tunnel_config() {
        let self_node = MeshNodeConfig {
            device_id: zorva_core::DeviceId::new(),
            ipv4_cgnat: Ipv4Addr::new(100, 64, 0, 10),
            ipv6_ula: None,
            wireguard_pubkey: "BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB=".to_owned(),
            endpoints: Vec::new(),
            advertised_subnets: Vec::new(),
            magic_dns_label: "win-01".to_owned(),
        };
        let map = NetworkMapPayload {
            self_node,
            peers: vec![MeshNodeConfig {
                device_id: zorva_core::DeviceId::new(),
                ipv4_cgnat: Ipv4Addr::new(100, 64, 0, 1),
                ipv6_ula: None,
                wireguard_pubkey: "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=".to_owned(),
                endpoints: vec!["203.0.113.10:51820".to_owned()],
                advertised_subnets: Vec::new(),
                magic_dns_label: "server-01".to_owned(),
            }],
            dns_records: Vec::new(),
            packet_rules: Vec::new(),
            ingress_rules: Vec::new(),
            compiled_at: Utc::now(),
        };
        let conf = render_windows_tunnel_conf("PRIVKEY", "100.64.0.10/32", 51820, &map);
        assert!(conf.contains("[Interface]"));
        assert!(conf.contains("Address = 100.64.0.10/32"));
        assert!(conf.contains("AllowedIPs = 100.64.0.1/32"));
        assert!(conf.contains("Endpoint = 203.0.113.10:51820"));
    }

    #[test]
    fn renders_windows_grant_firewall_rules_and_validates_magicdns() {
        let rules = vec![CompiledPacketRule {
            grant_id: "grant-https".to_owned(),
            destination: "100.64.0.1/32".to_owned(),
            ports: vec!["tcp:443".to_owned()],
        }];
        let cmds = render_windows_grant_firewall_rules(&rules);
        assert_eq!(cmds.len(), 1);
        assert!(cmds[0].iter().any(|a| a == "protocol=TCP"));
        assert!(cmds[0].iter().any(|a| a == "remoteport=443"));

        let desc = describe_windows_magicdns("mesh.zorva.internal", "127.0.0.53".parse().unwrap())
            .unwrap();
        assert!(desc.starts_with(".mesh.zorva.internal -> 127.0.0.53"));
        assert!(normalize_magicdns_namespace("bad;domain").is_err());
    }
}
