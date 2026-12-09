use mdm_core::{
    CompiledPacketRule, MeshIngressRule, MeshNodeConfig, NetworkMapPayload, parse_mesh_cidr,
};
use serde::{Deserialize, Serialize};
use std::fmt::Write as _;
use std::io::Write as _;
use std::process::{Command, Stdio};

/// Default Linux kernel `WireGuard` interface managed by `mdm-serviced`.
pub const MESH_INTERFACE_NAME: &str = "wg-mdm0";
/// Zorva's shared `nftables` table, separate from `firewalld` tables.
pub const MESH_NFT_TABLE: &str = eep_service::network::nftables::FirewallTable::Zorva.name();

pub(crate) fn clear_mesh_chains() -> String {
    let mut script = format!("table inet {MESH_NFT_TABLE}\ndestroy table inet mdm_mesh\n");
    // Remove the hooks before the chains they reference.
    for chain in ["output_wg", "input_wg", "forward_wg", "grants", "ingress"] {
        let _ = writeln!(script, "destroy chain inet {MESH_NFT_TABLE} {chain}");
    }
    script
}

/// Observed `WireGuard` + `nftables` mesh data-plane status.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct MeshDataplaneStatus {
    /// Active overlay IPv4 address.
    #[serde(default)]
    pub ipv4_cgnat: Option<String>,
    /// Number of configured peer tunnels.
    #[serde(default)]
    pub peer_count: u32,
    /// Number of active `nftables` grant rules.
    #[serde(default)]
    pub rule_count: u32,
    /// Whether `wg-mdm0` and `nftables` grant rules are reconciled cleanly.
    #[serde(default)]
    pub compliant: bool,
    /// Diagnostic messages.
    #[serde(default)]
    pub notes: Vec<String>,
}

/// Trait abstracting `WireGuard` (`wg-mdm0`) and `nftables` grant rule application.
pub trait MeshDataplaneExecutor: Send + Sync {
    /// Applies rendered `WireGuard` configuration for `wg-mdm0`.
    ///
    /// # Errors
    ///
    /// Returns an error string if configuring the interface fails.
    fn apply_wireguard(&self, interface: &str, conf: &str) -> Result<(), String>;

    /// Applies `nftables` grant filter rules on `wg-mdm0` without disturbing `firewalld`.
    ///
    /// # Errors
    ///
    /// Returns an error string if applying `nftables` rules fails.
    fn apply_nftables(&self, ruleset: &str) -> Result<(), String>;
}

/// Real Fedora 45 `WireGuard` + `nftables` data-plane executor (never invoked in host unit tests).
#[derive(Debug, Default)]
pub struct SystemMeshDataplaneExecutor;

impl MeshDataplaneExecutor for SystemMeshDataplaneExecutor {
    fn apply_wireguard(&self, interface: &str, conf: &str) -> Result<(), String> {
        apply_config("wg", &["setconf", interface, "/dev/stdin"], conf)
    }

    fn apply_nftables(&self, ruleset: &str) -> Result<(), String> {
        apply_config("nft", &["-f", "-"], ruleset)
    }
}

fn apply_config(tool: &str, args: &[&str], config: &str) -> Result<(), String> {
    let mut child = Command::new(tool)
        .args(args)
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .map_err(|err| format!("failed to invoke {tool}: {err}"))?;
    let written = child
        .stdin
        .take()
        .expect("piped stdin")
        .write_all(config.as_bytes());
    let status = child
        .wait()
        .map_err(|err| format!("could not wait for {tool}: {err}"))?;
    if !status.success() {
        return Err(format!("{tool} exited with {status}"));
    }
    written.map_err(|err| format!("could not send configuration to {tool}: {err}"))
}

/// Renders `wg-mdm0` peer configuration from a [`NetworkMapPayload`].
///
/// # Errors
///
/// Returns an error if any peer configuration is invalid.
pub fn render_wireguard_peers(peers: &[MeshNodeConfig]) -> Result<String, String> {
    let mut out = String::from("# Managed by OpenHATOS MDM — wg-mdm0\n");
    for peer in peers {
        peer.validate().map_err(|err| err.to_string())?;
        let mut allowed = vec![format!("{}/32", peer.ipv4_cgnat)];
        if let Some(v6) = peer.ipv6_ula {
            allowed.push(format!("{v6}/128"));
        }
        allowed.extend(peer.advertised_subnets.iter().cloned());

        let _ = write!(
            out,
            "\n[Peer]\nPublicKey = {}\nAllowedIPs = {}\n",
            peer.wireguard_pubkey,
            allowed.join(", ")
        );
        if let Some(ep) = peer.endpoints.first() {
            let _ = writeln!(out, "Endpoint = {ep}");
        }
        let _ = writeln!(out, "PersistentKeepalive = 25");
    }
    Ok(out)
}

/// Renders IPv4 and IPv6 grant filters for local and forwarded mesh traffic.
///
/// # Errors
///
/// Returns an error if a destination or port rule is invalid.
pub fn render_nftables_grants(
    rules: &[CompiledPacketRule],
    ingress: &[MeshIngressRule],
) -> Result<String, String> {
    let mut out = clear_mesh_chains();
    let _ = write!(
        out,
        "table inet {MESH_NFT_TABLE} {{\n  chain output_wg {{\n    type filter hook output priority 0; policy accept;\n    oifname \"{MESH_INTERFACE_NAME}\" ct direction reply ct state established,related accept\n    oifname \"{MESH_INTERFACE_NAME}\" jump grants\n  }}\n  chain input_wg {{\n    type filter hook input priority 0; policy accept;\n    iifname \"{MESH_INTERFACE_NAME}\" ct direction reply ct state established,related accept\n    iifname \"{MESH_INTERFACE_NAME}\" jump ingress\n  }}\n  chain forward_wg {{\n    type filter hook forward priority 0; policy accept;\n    oifname \"{MESH_INTERFACE_NAME}\" jump grants\n    iifname \"{MESH_INTERFACE_NAME}\" ct state established,related accept\n    iifname \"{MESH_INTERFACE_NAME}\" drop\n  }}\n  chain grants {{\n"
    );
    for rule in rules {
        let (address, prefix) = rule.destination.parse::<std::net::IpAddr>().map_or_else(
            |_| parse_mesh_cidr(&rule.destination).map_err(|err| err.to_string()),
            |address| Ok((address, if address.is_ipv4() { 32 } else { 128 })),
        )?;
        let ip = if address.is_ipv4() { "ip" } else { "ip6" };
        render_ports(
            &mut out,
            &format!("{ip} daddr {address}/{prefix}"),
            &rule.ports,
        )?;
    }
    out.push_str("    drop\n  }\n  chain ingress {\n");
    for rule in ingress {
        let ip = if rule.source.is_ipv4() { "ip" } else { "ip6" };
        render_ports(
            &mut out,
            &format!("{ip} saddr {}", rule.source),
            &rule.ports,
        )?;
    }
    out.push_str("    drop\n  }\n}\n");
    Ok(out)
}

fn render_ports(out: &mut String, match_addr: &str, ports: &[String]) -> Result<(), String> {
    for port_spec in ports {
        if port_spec == "*" {
            let _ = writeln!(out, "    {match_addr} accept");
            continue;
        }
        let (proto, port) = port_spec
            .split_once(':')
            .filter(|(proto, _)| matches!(*proto, "tcp" | "udp"))
            .and_then(|(proto, port)| port.parse::<u16>().ok().map(|port| (proto, port)))
            .ok_or_else(|| format!("invalid mesh port rule '{port_spec}'"))?;
        let _ = writeln!(out, "    {match_addr} {proto} dport {port} accept");
    }
    Ok(())
}

/// Reconciles `wg-mdm0` peers and `nftables` grant rules from a verified [`NetworkMapPayload`].
#[must_use]
pub fn reconcile_mesh_dataplane(
    exec: &dyn MeshDataplaneExecutor,
    map: &NetworkMapPayload,
) -> MeshDataplaneStatus {
    let result = apply_map(exec, map);

    MeshDataplaneStatus {
        ipv4_cgnat: Some(map.self_node.ipv4_cgnat.to_string()),
        peer_count: u32::try_from(map.peers.len()).unwrap_or(u32::MAX),
        rule_count: u32::try_from(map.packet_rules.len()).unwrap_or(u32::MAX),
        compliant: result.is_ok(),
        notes: result.err().into_iter().collect(),
    }
}

fn apply_map(exec: &dyn MeshDataplaneExecutor, map: &NetworkMapPayload) -> Result<(), String> {
    let wg = render_wireguard_peers(&map.peers)?;
    let grants = render_nftables_grants(&map.packet_rules, &map.ingress_rules)?;
    exec.apply_nftables(&render_nftables_grants(&[], &[])?)?;
    exec.apply_wireguard(MESH_INTERFACE_NAME, &wg)?;
    exec.apply_nftables(&grants)
}

#[cfg(test)]
mod tests {
    use super::*;
    use chrono::Utc;
    use mdm_core::DeviceId;
    use std::net::Ipv4Addr;
    use std::sync::Mutex;

    #[derive(Default)]
    struct MockMeshExec {
        wg_confs: Mutex<Vec<String>>,
        nft_rules: Mutex<Vec<String>>,
    }

    impl MeshDataplaneExecutor for MockMeshExec {
        fn apply_wireguard(&self, _interface: &str, conf: &str) -> Result<(), String> {
            self.wg_confs.lock().expect("lock").push(conf.to_owned());
            Ok(())
        }

        fn apply_nftables(&self, ruleset: &str) -> Result<(), String> {
            self.nft_rules
                .lock()
                .expect("lock")
                .push(ruleset.to_owned());
            Ok(())
        }
    }

    fn fixture_map() -> NetworkMapPayload {
        NetworkMapPayload {
            self_node: MeshNodeConfig {
                device_id: DeviceId::new(),
                ipv4_cgnat: Ipv4Addr::new(100, 64, 0, 10),
                ipv6_ula: None,
                wireguard_pubkey: "AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE=".to_owned(),
                endpoints: Vec::new(),
                advertised_subnets: Vec::new(),
                magic_dns_label: "ws-01".to_owned(),
            },
            peers: vec![MeshNodeConfig {
                device_id: DeviceId::new(),
                ipv4_cgnat: Ipv4Addr::new(100, 64, 0, 20),
                ipv6_ula: None,
                wireguard_pubkey: "AgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgI=".to_owned(),
                endpoints: vec!["203.0.113.20:51820".to_owned()],
                advertised_subnets: vec!["10.20.0.0/16".to_owned()],
                magic_dns_label: "gw-01".to_owned(),
            }],
            dns_records: Vec::new(),
            ingress_rules: Vec::new(),
            packet_rules: vec![CompiledPacketRule {
                grant_id: "g-db".to_owned(),
                destination: "100.64.0.20".to_owned(),
                ports: vec!["tcp:5432".to_owned()],
            }],
            compiled_at: Utc::now(),
        }
    }

    #[test]
    fn rejects_invalid_mesh_values_before_touching_the_dataplane() {
        let exec = MockMeshExec::default();
        let mut map = fixture_map();
        map.peers[0].endpoints = vec!["localhost:51820\nAllowedIPs = 0.0.0.0/0".to_owned()];
        assert!(!reconcile_mesh_dataplane(&exec, &map).compliant);
        let mut map = fixture_map();
        map.packet_rules[0].ports = vec!["tcp:5432 accept".to_owned()];
        assert!(!reconcile_mesh_dataplane(&exec, &map).compliant);
        assert_eq!(exec.wg_confs.lock().expect("lock").len(), 0);
        assert_eq!(exec.nft_rules.lock().expect("lock").len(), 0);
    }

    #[test]
    #[ignore = "run in a disposable Linux user and network namespace with ip, wg, and nft"]
    fn reconciles_wireguard_and_nftables_in_a_network_namespace() {
        use eep_service::network::nftables::{FirewallTable, IsolationMode, render_ruleset};

        assert_ne!(
            std::path::PathBuf::from(
                std::env::var_os("ZORVA_TEST_PARENT_NETNS").expect("parent netns"),
            ),
            std::fs::read_link("/proc/self/ns/net").expect("current netns"),
            "requires a network namespace"
        );
        assert!(
            Command::new("ip")
                .args(["link", "add", MESH_INTERFACE_NAME, "type", "wireguard"])
                .status()
                .expect("create interface")
                .success()
        );
        let mut map = fixture_map();
        map.packet_rules.push(CompiledPacketRule {
            grant_id: "g-db-v6".to_owned(),
            destination: "fd7a::20/128".to_owned(),
            ports: vec!["udp:53".to_owned()],
        });
        let key_path = std::path::PathBuf::from(
            std::env::var_os("ZORVA_TEST_MESH_KEY_PATH").expect("test key path"),
        );
        let protection_rules = render_ruleset(
            FirewallTable::Zorva,
            &["192.0.2.42/32".parse().expect("fixture IP address")],
            &[],
            IsolationMode::Off,
            None,
        );
        SystemMeshDataplaneExecutor
            .apply_nftables(&protection_rules)
            .expect("apply protection rules before mesh starts");
        let status =
            crate::mesh_runtime::configure(&key_path, 51820, &map).expect("configure mesh");
        assert!(status.compliant, "{:?}", status.notes);
        let port = Command::new("wg")
            .args(["show", MESH_INTERFACE_NAME, "listen-port"])
            .output()
            .expect("listen port");
        assert!(port.status.success());
        assert_eq!(port.stdout, b"51820\n");
        let show = Command::new("nft")
            .args(["list", "table", "inet", MESH_NFT_TABLE])
            .output()
            .expect("list mesh rules");
        assert!(show.status.success());
        let rules = String::from_utf8(show.stdout).expect("rules");
        assert!(rules.contains("192.0.2.42"));
        assert!(rules.contains("ip6 daddr fd7a::20 udp dport 53 accept"));
        assert!(rules.contains("hook output priority filter; policy accept"));
        let installed = Command::new("wg")
            .args(["show", MESH_INTERFACE_NAME, "peers"])
            .output()
            .expect("list installed peers");
        assert!(installed.status.success());
        assert_eq!(
            String::from_utf8(installed.stdout)
                .expect("peer keys")
                .trim(),
            map.peers[0].wireguard_pubkey
        );
        map.peers.clear();
        map.packet_rules.clear();
        let status = crate::mesh_runtime::configure(&key_path, 51820, &map).expect("clear peers");
        assert!(status.compliant, "{:?}", status.notes);
        let result = Command::new("wg")
            .args(["show", MESH_INTERFACE_NAME, "peers"])
            .output()
            .expect("list peers");
        assert!(result.status.success());
        assert_eq!(result.stdout, [] as [u8; 0]);
        let show = Command::new("nft")
            .args(["list", "chain", "inet", MESH_NFT_TABLE, "grants"])
            .output()
            .expect("list cleared grants");
        assert!(show.status.success());
        let rules = String::from_utf8(show.stdout).expect("rules");
        assert!(!rules.contains("daddr"));
        assert!(rules.contains("drop"));

        SystemMeshDataplaneExecutor
            .apply_nftables(&protection_rules)
            .expect("replace protection rules while mesh is active");
        assert!(
            Command::new("nft")
                .args(["list", "chain", "inet", MESH_NFT_TABLE, "output_wg"])
                .output()
                .expect("list preserved mesh chain")
                .status
                .success()
        );
    }

    #[test]
    fn reconciles_wireguard_peers_and_isolated_nftables_grants() {
        let map = fixture_map();
        let exec = MockMeshExec::default();
        let status = reconcile_mesh_dataplane(&exec, &map);
        assert!(status.compliant);
        assert_eq!(status.peer_count, 1);
        assert_eq!(status.rule_count, 1);
        assert!(exec.wg_confs.lock().expect("lock")[0].contains("10.20.0.0/16"));
        let nft = &exec.nft_rules.lock().expect("lock")[1];
        assert!(nft.contains("table inet zorva"));
        assert!(!nft.contains("destroy table inet zorva"));
        assert!(nft.contains("ip daddr 100.64.0.20/32 tcp dport 5432 accept"));
    }
}
