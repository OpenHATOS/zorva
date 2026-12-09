use mdm_core::{CompiledPacketRule, MeshNodeConfig, NetworkMapPayload};
use serde::{Deserialize, Serialize};
use std::fmt::Write as _;
use std::process::Command;

/// Default Linux kernel `WireGuard` interface managed by `mdm-serviced`.
pub const MESH_INTERFACE_NAME: &str = "wg-mdm0";
/// Dedicated `nftables` table name (isolated from `firewalld` tables).
pub const MESH_NFT_TABLE: &str = "mdm_mesh";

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
        let path = format!("/run/mdm-serviced/{interface}.conf");
        std::fs::write(&path, conf).map_err(|err| format!("failed to write {path}: {err}"))?;
        let out = Command::new("wg")
            .args(["setconf", interface, &path])
            .output()
            .map_err(|err| format!("failed to invoke wg: {err}"))?;
        if out.status.success() {
            Ok(())
        } else {
            Err(format!(
                "wg setconf failed: {}",
                String::from_utf8_lossy(&out.stderr).trim()
            ))
        }
    }

    fn apply_nftables(&self, ruleset: &str) -> Result<(), String> {
        let path = "/run/mdm-serviced/mdm-mesh.nft";
        std::fs::write(path, ruleset).map_err(|err| format!("failed to write {path}: {err}"))?;
        let out = Command::new("nft")
            .args(["-f", path])
            .output()
            .map_err(|err| format!("failed to invoke nft: {err}"))?;
        if out.status.success() {
            Ok(())
        } else {
            Err(format!(
                "nft failed: {}",
                String::from_utf8_lossy(&out.stderr).trim()
            ))
        }
    }
}

/// Renders `wg-mdm0` peer configuration from a [`NetworkMapPayload`].
#[must_use]
pub fn render_wireguard_peers(peers: &[MeshNodeConfig]) -> String {
    let mut out = String::from("# Managed by OpenHATOS MDM — wg-mdm0\n");
    for peer in peers {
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
    out
}

/// Renders an isolated `inet mdm_mesh` `nftables` ruleset enforcing [`CompiledPacketRule`]s on `wg-mdm0`.
#[must_use]
pub fn render_nftables_grants(rules: &[CompiledPacketRule]) -> String {
    let mut out = format!(
        "table inet {MESH_NFT_TABLE}\ndelete table inet {MESH_NFT_TABLE}\ntable inet {MESH_NFT_TABLE} {{\n  chain forward_wg {{\n    type filter hook forward priority 0; policy drop;\n    iifname != \"{MESH_INTERFACE_NAME}\" oifname != \"{MESH_INTERFACE_NAME}\" accept\n    ct state established,related accept\n"
    );

    for rule in rules {
        for port_spec in &rule.ports {
            if port_spec == "*" {
                let _ = writeln!(out, "    ip daddr {} accept", rule.destination);
            } else if let Some((proto, port)) = port_spec.split_once(':') {
                let _ = writeln!(
                    out,
                    "    ip daddr {} {proto} dport {port} accept",
                    rule.destination
                );
            }
        }
    }

    out.push_str("  }\n}\n");
    out
}

/// Reconciles `wg-mdm0` peers and `nftables` grant rules from a verified [`NetworkMapPayload`].
#[must_use]
pub fn reconcile_mesh_dataplane(
    exec: &dyn MeshDataplaneExecutor,
    map: &NetworkMapPayload,
) -> MeshDataplaneStatus {
    let mut notes = Vec::new();
    let wg_conf = render_wireguard_peers(&map.peers);
    if let Err(err) = exec.apply_wireguard(MESH_INTERFACE_NAME, &wg_conf) {
        notes.push(err);
    }

    let nft_rules = render_nftables_grants(&map.packet_rules);
    if let Err(err) = exec.apply_nftables(&nft_rules) {
        notes.push(err);
    }

    MeshDataplaneStatus {
        ipv4_cgnat: Some(map.self_node.ipv4_cgnat.to_string()),
        peer_count: u32::try_from(map.peers.len()).unwrap_or(u32::MAX),
        rule_count: u32::try_from(map.packet_rules.len()).unwrap_or(u32::MAX),
        compliant: notes.is_empty(),
        notes,
    }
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

    #[test]
    fn reconciles_wireguard_peers_and_isolated_nftables_grants() {
        let map = NetworkMapPayload {
            self_node: MeshNodeConfig {
                device_id: DeviceId::new(),
                ipv4_cgnat: Ipv4Addr::new(100, 64, 0, 10),
                ipv6_ula: None,
                wireguard_pubkey: "A".repeat(44),
                endpoints: Vec::new(),
                advertised_subnets: Vec::new(),
                magic_dns_label: "ws-01".to_owned(),
            },
            peers: vec![MeshNodeConfig {
                device_id: DeviceId::new(),
                ipv4_cgnat: Ipv4Addr::new(100, 64, 0, 20),
                ipv6_ula: None,
                wireguard_pubkey: "B".repeat(44),
                endpoints: vec!["203.0.113.20:51820".to_owned()],
                advertised_subnets: vec!["10.20.0.0/16".to_owned()],
                magic_dns_label: "gw-01".to_owned(),
            }],
            dns_records: Vec::new(),
            packet_rules: vec![CompiledPacketRule {
                grant_id: "g-db".to_owned(),
                destination: "100.64.0.20".to_owned(),
                ports: vec!["tcp:5432".to_owned()],
            }],
            compiled_at: Utc::now(),
        };

        let exec = MockMeshExec::default();
        let status = reconcile_mesh_dataplane(&exec, &map);
        assert!(status.compliant);
        assert_eq!(status.peer_count, 1);
        assert_eq!(status.rule_count, 1);
        assert!(exec.wg_confs.lock().expect("lock")[0].contains("10.20.0.0/16"));
        let nft = &exec.nft_rules.lock().expect("lock")[0];
        assert!(nft.contains("table inet mdm_mesh"));
        assert!(nft.contains("ip daddr 100.64.0.20 tcp dport 5432 accept"));
    }
}
