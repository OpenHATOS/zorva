//! Linux mesh configuration, local DNS, and relay transport for Zorva.

mod command;
pub mod magicdns;
pub mod relay;
pub mod windows;

use std::collections::BTreeSet;
use std::fmt::Write as _;
use std::io::Write as _;
use std::net::{IpAddr, SocketAddr};
use std::path::Path;
use std::process::{Command, Stdio};
use zorva_core::{
    CompiledPacketRule, ManagementPathState, MeshDataplaneStatus, MeshIngressRule, MeshNodeConfig,
    NetworkMapPayload, parse_mesh_cidr,
};

/// Default Linux kernel `WireGuard` interface managed by `mdm-serviced`.
pub const MESH_INTERFACE_NAME: &str = "wg-mdm0";
/// Zorva's shared `nftables` table, separate from `firewalld` tables.
pub const MESH_NFT_TABLE: &str = zorva_protect::network::nftables::FirewallTable::Zorva.name();

fn clear_mesh_chains() -> String {
    let mut script = format!("table inet {MESH_NFT_TABLE}\ndestroy table inet mdm_mesh\n");
    // Remove the hooks before the chains they reference.
    for chain in ["output_wg", "input_wg", "forward_wg", "grants", "ingress"] {
        let _ = writeln!(script, "destroy chain inet {MESH_NFT_TABLE} {chain}");
    }
    script
}

const OWNER: &str = "zorva-managed-mesh";
const NETWORK_COMMAND_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(15);

/// Verified private management peer preserved across mesh map updates and firewall grants.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ManagementPeerConfig {
    /// Server `WireGuard` public key, Base64 encoded.
    pub server_public_key_b64: String,
    /// Server UDP endpoint, for example `203.0.113.5:51820`.
    pub endpoint: String,
    /// Expected device tunnel IPv4 CIDR, for example `100.64.0.2/32`.
    pub device_address: String,
    /// Verified private management HTTPS endpoints (`ip:port`) permitted in `nftables` `grants`.
    pub management_endpoints: Vec<SocketAddr>,
}

impl ManagementPeerConfig {
    /// Validates the management peer key, endpoint, device address, and private HTTPS endpoints.
    ///
    /// # Errors
    ///
    /// Returns an error string if any field is empty, malformed, or unsafe to render.
    pub fn validate(&self) -> Result<(), String> {
        use base64::{Engine as _, engine::general_purpose::STANDARD};
        let key_bytes = STANDARD
            .decode(self.server_public_key_b64.as_bytes())
            .map_err(|_| "invalid management peer WireGuard public key".to_owned())?;
        if key_bytes.len() != 32 {
            return Err("management peer WireGuard public key must decode to 32 bytes".to_owned());
        }
        if self.endpoint.is_empty()
            || self
                .endpoint
                .bytes()
                .any(|byte| byte.is_ascii_control() || byte.is_ascii_whitespace())
            || self.endpoint.rsplit_once(':').is_none_or(|(host, port)| {
                host.is_empty() || port.parse::<u16>().is_err_and(|_| true) || port == "0"
            })
        {
            return Err("invalid management peer WireGuard endpoint".to_owned());
        }
        let (addr, prefix) = parse_mesh_cidr(&self.device_address)
            .map_err(|err| format!("invalid management device address: {err}"))?;
        if !addr.is_ipv4() || prefix != 32 {
            return Err("management device address must be an IPv4 /32 CIDR".to_owned());
        }
        if self.management_endpoints.is_empty() {
            return Err("at least one verified private management endpoint is required".to_owned());
        }
        for endpoint in &self.management_endpoints {
            if endpoint.port() == 0 || endpoint.ip().is_unspecified() {
                return Err(format!("invalid private management endpoint '{endpoint}'"));
            }
        }
        Ok(())
    }

    fn allowed_host_cidrs(&self) -> Vec<String> {
        let mut cidrs = BTreeSet::new();
        for endpoint in &self.management_endpoints {
            match endpoint.ip() {
                IpAddr::V4(v4) => {
                    cidrs.insert(format!("{v4}/32"));
                }
                IpAddr::V6(v6) => {
                    cidrs.insert(format!("{v6}/128"));
                }
            }
        }
        cidrs.into_iter().collect()
    }
}

fn cidr_contains_ip(cidr: &str, ip: IpAddr) -> Result<bool, String> {
    let (net_ip, prefix) = parse_mesh_cidr(cidr).map_err(|err| err.to_string())?;
    match (net_ip, ip) {
        (IpAddr::V4(net), IpAddr::V4(addr)) => {
            let mask = if prefix == 0 {
                0_u32
            } else {
                !0_u32 << (32 - prefix)
            };
            Ok((u32::from(net) & mask) == (u32::from(addr) & mask))
        }
        (IpAddr::V6(net), IpAddr::V6(addr)) => {
            let mask = if prefix == 0 {
                0_u128
            } else {
                !0_u128 << (128 - prefix)
            };
            Ok((u128::from(net) & mask) == (u128::from(addr) & mask))
        }
        _ => Ok(false),
    }
}

fn peer_conflicts_with_management(
    peer: &MeshNodeConfig,
    management: &ManagementPeerConfig,
) -> Result<bool, String> {
    if peer.wireguard_pubkey == management.server_public_key_b64 {
        return Ok(false);
    }
    for endpoint in &management.management_endpoints {
        let target = endpoint.ip();
        if IpAddr::V4(peer.ipv4_cgnat) == target {
            return Ok(true);
        }
        if peer.ipv6_ula.is_some_and(|v6| IpAddr::V6(v6) == target) {
            return Ok(true);
        }
        for subnet in &peer.advertised_subnets {
            if cidr_contains_ip(subnet, target)? {
                return Ok(true);
            }
        }
    }
    Ok(false)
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
    let mut command = Command::new(tool);
    command.args(args);
    let output = command::run(
        command,
        Some(config.as_bytes().to_vec()),
        NETWORK_COMMAND_TIMEOUT,
    )?;
    if !output.status.success() {
        return Err(format!("{tool} exited with {}", output.status));
    }
    Ok(())
}

/// Renders `wg-mdm0` peer configuration from a [`NetworkMapPayload`].
///
/// # Errors
///
/// Returns an error if any peer configuration is invalid.
pub fn render_wireguard_peers(peers: &[MeshNodeConfig]) -> Result<String, String> {
    render_wireguard_peers_with_management(peers, None)
}

/// Renders `wg-mdm0` peer configuration while preserving a verified private management peer.
///
/// Rejects any non-management peer whose overlay address or advertised subnet covers a
/// verified private management IP so mesh updates cannot hijack management traffic.
///
/// # Errors
///
/// Returns an error if any peer or management configuration is invalid or conflicting.
pub fn render_wireguard_peers_with_management(
    peers: &[MeshNodeConfig],
    management: Option<&ManagementPeerConfig>,
) -> Result<String, String> {
    if let Some(mgmt) = management {
        mgmt.validate()?;
    }
    let mgmt_cidrs = management.map_or_default(ManagementPeerConfig::allowed_host_cidrs);
    let mut mgmt_merged = false;
    let mut out = String::from("# Managed by OpenHATOS MDM — wg-mdm0\n");

    for peer in peers {
        peer.validate().map_err(|err| err.to_string())?;
        if let Some(mgmt) = management
            && peer_conflicts_with_management(peer, mgmt)?
        {
            return Err(format!(
                "mesh peer '{}' overlaps with a verified private management endpoint",
                peer.device_id
            ));
        }

        let mut allowed = vec![format!("{}/32", peer.ipv4_cgnat)];
        if let Some(v6) = peer.ipv6_ula {
            allowed.push(format!("{v6}/128"));
        }
        allowed.extend(peer.advertised_subnets.iter().cloned());

        let mut endpoint = peer.endpoints.first().cloned();
        if let Some(mgmt) = management
            && peer.wireguard_pubkey == mgmt.server_public_key_b64
        {
            mgmt_merged = true;
            for cidr in &mgmt_cidrs {
                if !allowed.contains(cidr) {
                    allowed.push(cidr.clone());
                }
            }
            if endpoint.is_none() {
                endpoint = Some(mgmt.endpoint.clone());
            }
        }

        let _ = write!(
            out,
            "\n[Peer]\nPublicKey = {}\nAllowedIPs = {}\n",
            peer.wireguard_pubkey,
            allowed.join(", ")
        );
        if let Some(ep) = endpoint {
            let _ = writeln!(out, "Endpoint = {ep}");
        }
        let _ = writeln!(out, "PersistentKeepalive = 25");
    }

    if let Some(mgmt) = management
        && !mgmt_merged
    {
        let _ = write!(
            out,
            "\n[Peer]\nPublicKey = {}\nAllowedIPs = {}\nEndpoint = {}\nPersistentKeepalive = 25\n",
            mgmt.server_public_key_b64,
            mgmt_cidrs.join(", "),
            mgmt.endpoint
        );
    }

    Ok(out)
}

/// Renders the first `WireGuard` peer from a signed enrollment bootstrap.
///
/// The allowed ranges cover the whole Zorva CGNAT and ULA space so the device
/// can reach every private management address after the tunnel is up.
#[must_use]
pub fn render_bootstrap_peer(server_public_key: &str, endpoint: &str) -> String {
    format!(
        "# Managed by Zorva bootstrap\n\n[Peer]\nPublicKey = {server_public_key}\nAllowedIPs = 100.64.0.0/10, fd7a::/32\nEndpoint = {endpoint}\nPersistentKeepalive = 25\n"
    )
}

/// Returns the `ip` arguments that give the bootstrap interface an address
/// and routes for the Zorva overlay ranges.
#[must_use]
pub fn bootstrap_ip_commands(address: &str) -> Vec<Vec<String>> {
    let mut commands = vec![
        vec![
            "link".to_owned(),
            "set".to_owned(),
            "dev".to_owned(),
            MESH_INTERFACE_NAME.to_owned(),
            "up".to_owned(),
        ],
        vec![
            "-4".to_owned(),
            "address".to_owned(),
            "flush".to_owned(),
            "dev".to_owned(),
            MESH_INTERFACE_NAME.to_owned(),
            "scope".to_owned(),
            "global".to_owned(),
        ],
        vec![
            "address".to_owned(),
            "add".to_owned(),
            address.to_owned(),
            "dev".to_owned(),
            MESH_INTERFACE_NAME.to_owned(),
        ],
    ];
    for destination in ["100.64.0.0/10", "fd7a::/32"] {
        commands.push(vec![
            "route".to_owned(),
            "replace".to_owned(),
            destination.to_owned(),
            "dev".to_owned(),
            MESH_INTERFACE_NAME.to_owned(),
            "proto".to_owned(),
            "99".to_owned(),
        ]);
    }
    commands
}

/// Returns whether this attempt created the agent-owned interface.
fn ensure_owned_interface() -> Result<bool, String> {
    match interface_alias() {
        Ok(alias) if alias.trim() == OWNER => Ok(false),
        Ok(_) => Err("the mesh interface name is already in use".to_owned()),
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
            ip(&[
                "link",
                "add",
                "dev",
                MESH_INTERFACE_NAME,
                "type",
                "wireguard",
            ])?;
            if let Err(error) = ip(&["link", "set", "dev", MESH_INTERFACE_NAME, "alias", OWNER]) {
                let _ = ip(&["link", "delete", "dev", MESH_INTERFACE_NAME]);
                return Err(error);
            }
            Ok(true)
        }
        Err(err) => Err(err.to_string()),
    }
}

/// Applies the signed bootstrap peer to an agent-owned `wg-mdm0`.
///
/// The interface is created when it does not exist, the local private key is
/// installed after `setconf`, and the device address and overlay routes are
/// added. On failure, an interface created by this attempt is removed.
/// An existing interface is retained, but its configuration may have changed.
///
/// # Errors
///
/// Returns an error string if ownership checks, configuration, or addressing fail.
pub fn apply_bootstrap_peer(
    key: &Path,
    address: &str,
    server_public_key: &str,
    endpoint: &str,
) -> Result<(), String> {
    let created = ensure_owned_interface()?;
    let result = configure_bootstrap_peer(key, address, server_public_key, endpoint, false);
    finish_configuration(created, result, remove_owned_interface)
}

/// Restores a bootstrap only when the interface does not already exist.
/// Existing routes are never replaced. The return value is true when a new
/// interface was configured and false when an owned interface already existed.
///
/// # Errors
/// Returns an error if ownership, creation, configuration, or routing fails.
pub fn restore_bootstrap_peer(
    key: &Path,
    address: &str,
    server_public_key: &str,
    endpoint: &str,
) -> Result<bool, String> {
    match interface_alias() {
        Ok(alias) if alias.trim() == OWNER => return Ok(false),
        Ok(_) => return Err("the mesh interface name is already in use".to_owned()),
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {}
        Err(err) => return Err(err.to_string()),
    }
    // The kernel rejects an existing name, including one created after the check.
    ip(&[
        "link",
        "add",
        "dev",
        MESH_INTERFACE_NAME,
        "type",
        "wireguard",
    ])?;
    if let Err(error) = ip(&["link", "set", "dev", MESH_INTERFACE_NAME, "alias", OWNER]) {
        let _ = ip(&["link", "delete", "dev", MESH_INTERFACE_NAME]);
        return Err(error);
    }
    let result = configure_bootstrap_peer(key, address, server_public_key, endpoint, true);
    finish_configuration(true, result, || {
        // Do not alter the shared firewall during bootstrap recovery.
        ip(&["link", "delete", "dev", MESH_INTERFACE_NAME])
    })?;
    Ok(true)
}

fn configure_bootstrap_peer(
    key: &Path,
    address: &str,
    server_public_key: &str,
    endpoint: &str,
    preserve_routes: bool,
) -> Result<(), String> {
    SystemMeshDataplaneExecutor.apply_wireguard(
        MESH_INTERFACE_NAME,
        &render_bootstrap_peer(server_public_key, endpoint),
    )?;
    run(Command::new("wg")
        .args(["set", MESH_INTERFACE_NAME, "private-key"])
        .arg(key))?;
    for args in bootstrap_commands_for_apply(address, preserve_routes) {
        let borrowed: Vec<&str> = args.iter().map(String::as_str).collect();
        ip(&borrowed)?;
    }
    Ok(())
}

fn bootstrap_commands_for_apply(address: &str, preserve_routes: bool) -> Vec<Vec<String>> {
    let mut commands = bootstrap_ip_commands(address);
    if preserve_routes {
        for args in &mut commands {
            if args.first().is_some_and(|arg| arg == "route") {
                "add".clone_into(&mut args[1]);
            }
        }
    }
    commands
}

fn finish_configuration<T>(
    created: bool,
    result: Result<T, String>,
    cleanup: impl FnOnce() -> Result<(), String>,
) -> Result<T, String> {
    if result.is_err()
        && created
        && let Err(error) = cleanup()
    {
        tracing::warn!(%error, "could not remove the newly created mesh interface");
    }
    result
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
    render_nftables_grants_with_management(rules, ingress, None)
}

/// Renders IPv4 and IPv6 mesh grant filters while permitting only the verified private
/// management endpoint(s) without disturbing protection or isolation chains.
///
/// # Errors
///
/// Returns an error if a destination, port rule, or management endpoint is invalid.
pub fn render_nftables_grants_with_management(
    rules: &[CompiledPacketRule],
    ingress: &[MeshIngressRule],
    management: Option<&ManagementPeerConfig>,
) -> Result<String, String> {
    if let Some(mgmt) = management {
        mgmt.validate()?;
    }
    let mut out = clear_mesh_chains();
    let _ = write!(
        out,
        "table inet {MESH_NFT_TABLE} {{\n  chain output_wg {{\n    type filter hook output priority 0; policy accept;\n    oifname \"{MESH_INTERFACE_NAME}\" ct direction reply ct state established,related accept\n    oifname \"{MESH_INTERFACE_NAME}\" jump grants\n  }}\n  chain input_wg {{\n    type filter hook input priority 0; policy accept;\n    iifname \"{MESH_INTERFACE_NAME}\" ct direction reply ct state established,related accept\n    iifname \"{MESH_INTERFACE_NAME}\" jump ingress\n  }}\n  chain forward_wg {{\n    type filter hook forward priority 0; policy accept;\n    oifname \"{MESH_INTERFACE_NAME}\" jump grants\n    iifname \"{MESH_INTERFACE_NAME}\" ct state established,related accept\n    iifname \"{MESH_INTERFACE_NAME}\" drop\n  }}\n  chain grants {{\n"
    );
    if let Some(mgmt) = management {
        for endpoint in &mgmt.management_endpoints {
            let (family, prefix) = match endpoint.ip() {
                IpAddr::V4(_) => ("ip", 32),
                IpAddr::V6(_) => ("ip6", 128),
            };
            let _ = writeln!(
                out,
                "    {family} daddr {}/{prefix} tcp dport {} accept",
                endpoint.ip(),
                endpoint.port()
            );
        }
    }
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
    reconcile_mesh_dataplane_with_management(exec, map, None)
}

/// Reconciles `wg-mdm0` peers and `nftables` grant rules while preserving an optional
/// verified private management peer and management endpoint firewall rule.
#[must_use]
pub fn reconcile_mesh_dataplane_with_management(
    exec: &dyn MeshDataplaneExecutor,
    map: &NetworkMapPayload,
    management: Option<&ManagementPeerConfig>,
) -> MeshDataplaneStatus {
    let result = apply_map_with_management(exec, map, management);
    let extra_management_peer = usize::from(management.is_some_and(|mgmt| {
        !map.peers
            .iter()
            .any(|peer| peer.wireguard_pubkey == mgmt.server_public_key_b64)
    }));
    let management_path = match (management, result.is_ok()) {
        (None, _) => ManagementPathState::NotConfigured,
        (Some(_), true) => ManagementPathState::Active,
        (Some(_), false) => ManagementPathState::Degraded,
    };

    MeshDataplaneStatus {
        ipv4_cgnat: Some(map.self_node.ipv4_cgnat.to_string()),
        peer_count: u32::try_from(map.peers.len() + extra_management_peer).unwrap_or(u32::MAX),
        rule_count: u32::try_from(map.packet_rules.len()).unwrap_or(u32::MAX),
        compliant: result.is_ok(),
        management_path,
        notes: result.err().into_iter().collect(),
    }
}

fn apply_map_with_management(
    exec: &dyn MeshDataplaneExecutor,
    map: &NetworkMapPayload,
    management: Option<&ManagementPeerConfig>,
) -> Result<(), String> {
    if let Some(mgmt) = management {
        mgmt.validate()?;
        let self_cidr = format!("{}/32", map.self_node.ipv4_cgnat);
        if self_cidr != mgmt.device_address {
            return Err(format!(
                "mesh map address {self_cidr} does not match bootstrap address {}",
                mgmt.device_address
            ));
        }
    }
    let wg = render_wireguard_peers_with_management(&map.peers, management)?;
    let transition = render_nftables_grants_with_management(&[], &[], management)?;
    let grants =
        render_nftables_grants_with_management(&map.packet_rules, &map.ingress_rules, management)?;
    exec.apply_nftables(&transition)?;
    exec.apply_wireguard(MESH_INTERFACE_NAME, &wg)?;
    exec.apply_nftables(&grants)
}

/// Loads or creates the interface key and returns its public key.
///
/// # Errors
/// Returns an error if key storage or the `WireGuard` command fails.
#[cfg(unix)]
pub fn wireguard_public_key(path: &Path) -> Result<String, String> {
    use std::os::unix::fs::OpenOptionsExt as _;
    if !path.exists() {
        let key = run(Command::new("wg").arg("genkey"))?;
        std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(path)
            .and_then(|mut file| file.write_all(&key))
            .map_err(|err| err.to_string())?;
    }
    wireguard_existing_public_key(path)
}

/// Reads the public key without generating a replacement private key.
///
/// # Errors
/// Returns an error if the key cannot be read or the `WireGuard` command fails.
#[cfg(unix)]
pub fn wireguard_existing_public_key(path: &Path) -> Result<String, String> {
    let key = std::fs::File::open(path).map_err(|err| err.to_string())?;
    let output = run_with_input(Command::new("wg").arg("pubkey").stdin(Stdio::from(key)))?;
    String::from_utf8(output)
        .map(|key| key.trim().to_owned())
        .map_err(|err| err.to_string())
}

/// Loads or creates the Windows `WireGuard` key and returns its public key.
///
/// # Errors
/// Returns an error if `wg.exe` or key storage fails.
#[cfg(windows)]
pub fn wireguard_public_key(path: &Path) -> Result<String, String> {
    windows::wireguard_public_key_windows(path)
}

/// Reads the existing Windows `WireGuard` public key without replacing the private key.
///
/// # Errors
/// Returns an error if the key cannot be read or `wg.exe` fails.
#[cfg(windows)]
pub fn wireguard_existing_public_key(path: &Path) -> Result<String, String> {
    windows::wireguard_existing_public_key_windows(path)
}

/// Returns an error when the platform cannot manage `WireGuard`.
///
/// # Errors
/// Returns an error on unsupported platforms.
#[cfg(not(any(unix, windows)))]
pub fn wireguard_public_key(_path: &Path) -> Result<String, String> {
    Err("the mesh requires Linux or Windows".to_owned())
}

/// Returns an error on unsupported platforms.
///
/// # Errors
/// Returns an error on unsupported platforms.
#[cfg(not(any(unix, windows)))]
pub fn wireguard_existing_public_key(_path: &Path) -> Result<String, String> {
    Err("the mesh requires Linux or Windows".to_owned())
}

fn interface_alias() -> std::io::Result<String> {
    std::fs::read_to_string(format!("/sys/class/net/{MESH_INTERFACE_NAME}/ifalias"))
}

/// Creates or updates the agent-owned interface and applies a verified network map.
///
/// # Errors
/// Returns an error if interface ownership or configuration fails.
pub fn apply_network_map(
    key: &Path,
    port: u16,
    map: &NetworkMapPayload,
) -> Result<MeshDataplaneStatus, String> {
    apply_network_map_with_management(key, port, map, None)
}

/// Creates or updates the agent-owned interface and applies a verified network map while
/// preserving an optional verified private management peer, its host routes, and its
/// firewall grant rule.
///
/// # Errors
/// Returns an error if interface ownership or configuration fails.
pub fn apply_network_map_with_management(
    key: &Path,
    port: u16,
    map: &NetworkMapPayload,
    management: Option<&ManagementPeerConfig>,
) -> Result<MeshDataplaneStatus, String> {
    let created = ensure_owned_interface()?;
    finish_configuration(
        created,
        configure_with_management(key, port, map, management),
        remove_owned_interface,
    )
}

/// Clears only the mesh `nftables` chains (`output_wg`, `input_wg`, `forward_wg`,
/// `grants`, `ingress`) without removing `wg-mdm0` or altering host isolation chains.
///
/// # Errors
/// Returns an error if `nft` rejects the cleanup script.
pub fn clear_mesh_firewall_chains() -> Result<(), String> {
    SystemMeshDataplaneExecutor.apply_nftables(&clear_mesh_chains())
}

#[cfg(test)]
fn configure(
    key: &Path,
    port: u16,
    map: &NetworkMapPayload,
) -> Result<MeshDataplaneStatus, String> {
    configure_with_management(key, port, map, None)
}

fn configure_with_management(
    key: &Path,
    port: u16,
    map: &NetworkMapPayload,
    management: Option<&ManagementPeerConfig>,
) -> Result<MeshDataplaneStatus, String> {
    let status =
        reconcile_mesh_dataplane_with_management(&SystemMeshDataplaneExecutor, map, management);
    if !status.compliant {
        return Err(status.notes.join("; "));
    }
    // setconf replaces interface settings as well as peers, so restore the local identity.
    run(Command::new("wg")
        .args([
            "set",
            MESH_INTERFACE_NAME,
            "listen-port",
            &port.to_string(),
            "private-key",
        ])
        .arg(key))?;
    ip(&["link", "set", "dev", MESH_INTERFACE_NAME, "up"])?;
    for family in ["-4", "-6"] {
        ip(&[
            family,
            "address",
            "flush",
            "dev",
            MESH_INTERFACE_NAME,
            "scope",
            "global",
        ])?;
        let routes = run(Command::new("ip").args([
            family,
            "route",
            "show",
            "dev",
            MESH_INTERFACE_NAME,
            "proto",
            "99",
        ]))?;
        if !routes.is_empty() {
            ip(&[
                family,
                "route",
                "flush",
                "dev",
                MESH_INTERFACE_NAME,
                "proto",
                "99",
            ])?;
        }
    }
    ip(&[
        "address",
        "add",
        &format!("{}/32", map.self_node.ipv4_cgnat),
        "dev",
        MESH_INTERFACE_NAME,
    ])?;
    if let Some(ipv6) = map.self_node.ipv6_ula {
        ip(&[
            "address",
            "add",
            &format!("{ipv6}/128"),
            "dev",
            MESH_INTERFACE_NAME,
            "nodad",
        ])?;
    }
    let mut routes = BTreeSet::new();
    for peer in &map.peers {
        routes.insert(format!("{}/32", peer.ipv4_cgnat));
        if let Some(ipv6) = peer.ipv6_ula {
            routes.insert(format!("{ipv6}/128"));
        }
        for subnet in &peer.advertised_subnets {
            routes.insert(subnet.clone());
        }
    }
    if let Some(mgmt) = management {
        for cidr in mgmt.allowed_host_cidrs() {
            routes.insert(cidr);
        }
    }
    for destination in routes {
        add_route(&destination)?;
    }
    Ok(status)
}

fn add_route(destination: &str) -> Result<(), String> {
    ip(&[
        "route",
        "add",
        destination,
        "dev",
        MESH_INTERFACE_NAME,
        "proto",
        "99",
    ])
}

/// Removes the agent-owned interface and its firewall chains.
///
/// # Errors
/// Returns an error if the kernel rejects cleanup.
pub fn remove_owned_interface() -> Result<(), String> {
    match interface_alias() {
        Ok(alias) if alias.trim() == OWNER => {
            ip(&["link", "delete", "dev", MESH_INTERFACE_NAME])?;
            SystemMeshDataplaneExecutor.apply_nftables(&clear_mesh_chains())?;
        }
        Ok(_) => {}
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {}
        Err(err) => return Err(err.to_string()),
    }
    Ok(())
}

fn ip(args: &[&str]) -> Result<(), String> {
    run(Command::new("ip").args(args)).map(|_| ())
}

fn run(command: &mut Command) -> Result<Vec<u8>, String> {
    command.stdin(Stdio::null());
    run_with_input(command)
}

fn run_with_input(command: &mut Command) -> Result<Vec<u8>, String> {
    let name = command.get_program().to_string_lossy().into_owned();
    let command = std::mem::replace(command, Command::new("unused"));
    let output = command::run(command, None, NETWORK_COMMAND_TIMEOUT)?;
    if output.status.success() {
        Ok(output.stdout)
    } else {
        Err(format!(
            "{} failed: {}",
            name,
            String::from_utf8_lossy(&output.stderr).trim()
        ))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use chrono::Utc;
    use std::net::Ipv4Addr;
    use std::sync::Mutex;
    use zorva_core::DeviceId;

    #[test]
    fn bootstrap_recovery_does_not_replace_routes() {
        let commands = bootstrap_commands_for_apply("100.64.0.2/32", true);
        let routes: Vec<_> = commands
            .iter()
            .filter(|command| command[0] == "route")
            .collect();
        assert_eq!(routes.len(), 2);
        assert!(routes.iter().all(|route| route[1] == "add"));
    }

    #[test]
    fn failed_configuration_only_cleans_up_a_new_interface() {
        let calls = std::cell::Cell::new(0);
        let cleanup = || {
            calls.set(calls.get() + 1);
            Ok(())
        };
        let existing =
            finish_configuration::<()>(false, Err("configuration failed".to_owned()), cleanup);
        assert_eq!(existing.unwrap_err(), "configuration failed");
        assert_eq!(calls.get(), 0);
        let created =
            finish_configuration::<()>(true, Err("configuration failed".to_owned()), cleanup);
        assert_eq!(created.unwrap_err(), "configuration failed");
        assert_eq!(calls.get(), 1);
        finish_configuration(true, Ok(()), cleanup).unwrap();
        assert_eq!(calls.get(), 1);
    }

    #[test]
    #[cfg(target_os = "linux")]
    #[ignore = "requires disposable Linux user, mount, and network namespaces with namespace-local sysfs, ip, wg, nft, and dummy"]
    fn failed_update_keeps_existing_owned_interface_in_namespace() {
        let parent = std::env::var_os("ZORVA_TEST_PARENT_NETNS").expect("parent netns");
        assert_ne!(
            std::path::PathBuf::from(parent),
            std::fs::read_link("/proc/self/ns/net").unwrap()
        );
        assert!(
            Command::new("ip")
                .args(["link", "add", MESH_INTERFACE_NAME, "type", "dummy"])
                .status()
                .unwrap()
                .success()
        );
        assert!(
            Command::new("ip")
                .args(["link", "set", "dev", MESH_INTERFACE_NAME, "alias", OWNER])
                .status()
                .unwrap()
                .success()
        );
        assert!(
            !restore_bootstrap_peer(
                Path::new("/missing-key"),
                "100.64.0.2/32",
                "invalid",
                "invalid"
            )
            .unwrap()
        );
        assert_eq!(interface_alias().unwrap().trim(), OWNER);
        apply_config("nft", &["-f", "-"], "add table inet zorva\n").unwrap();
        let result = apply_network_map(Path::new("/unused-mesh-key"), 51820, &fixture_map());
        let error = result.unwrap_err();
        assert!(error.contains("wg"), "unexpected failure: {error}");
        assert_eq!(interface_alias().unwrap().trim(), OWNER);
    }

    #[test]
    #[cfg(target_os = "linux")]
    #[ignore = "requires disposable user, mount, and network namespaces with namespace-local sysfs, ip, wg, and WireGuard"]
    fn bootstrap_recovery_preserves_conflicting_routes_and_creates_wireguard() {
        let parent = std::env::var_os("ZORVA_TEST_PARENT_NETNS").expect("parent netns");
        assert_ne!(
            std::path::PathBuf::from(parent),
            std::fs::read_link("/proc/self/ns/net").unwrap()
        );
        let dir = std::env::temp_dir().join(format!("zorva-wg-recovery-{}", DeviceId::new()));
        std::fs::create_dir(&dir).unwrap();
        let key = dir.join("private-key");
        std::fs::write(&key, run(Command::new("wg").arg("genkey")).unwrap()).unwrap();
        let server_key = "AgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgI=";
        ip(&["link", "add", "recovery-dummy", "type", "dummy"]).unwrap();
        ip(&["link", "set", "dev", "recovery-dummy", "up"]).unwrap();
        ip(&["route", "add", "100.64.0.0/10", "dev", "recovery-dummy"]).unwrap();
        let error = restore_bootstrap_peer(&key, "100.64.0.2/32", server_key, "127.0.0.1:51820")
            .unwrap_err();
        assert!(error.contains("File exists"), "unexpected failure: {error}");
        assert!(interface_alias().is_err_and(|error| error.kind() == std::io::ErrorKind::NotFound));
        let routes = run(Command::new("ip").args(["route", "show", "100.64.0.0/10"])).unwrap();
        assert!(String::from_utf8_lossy(&routes).contains("recovery-dummy"));
        ip(&["route", "del", "100.64.0.0/10", "dev", "recovery-dummy"]).unwrap();
        assert!(
            restore_bootstrap_peer(&key, "100.64.0.2/32", server_key, "127.0.0.1:51820").unwrap()
        );
        let peers = run(Command::new("wg").args(["show", MESH_INTERFACE_NAME, "peers"])).unwrap();
        assert_eq!(String::from_utf8_lossy(&peers).trim(), server_key);
        let routes = run(Command::new("ip").args(["route", "show", "100.64.0.0/10"])).unwrap();
        assert!(String::from_utf8_lossy(&routes).contains(MESH_INTERFACE_NAME));
        ip(&["link", "delete", "dev", MESH_INTERFACE_NAME]).unwrap();
        std::fs::remove_file(key).unwrap();
        std::fs::remove_dir(dir).unwrap();
    }

    #[test]
    #[cfg(target_os = "linux")]
    #[ignore = "requires disposable user, mount, and network namespaces, nsenter, ip, wg, ping, veth, and WireGuard"]
    fn bootstrap_recovery_restores_tunnel_traffic_in_namespaces() {
        struct ChildGuard(std::process::Child);
        impl Drop for ChildGuard {
            fn drop(&mut self) {
                let _ = self.0.kill();
                let _ = self.0.wait();
            }
        }
        let parent = std::env::var_os("ZORVA_TEST_PARENT_NETNS").expect("parent netns");
        let current_netns = std::fs::read_link("/proc/self/ns/net").unwrap();
        assert_ne!(std::path::PathBuf::from(parent), current_netns);
        let child = ChildGuard(
            Command::new("unshare")
                .args(["--net", "sleep", "60"])
                .spawn()
                .unwrap(),
        );
        let pid = child.0.id().to_string();
        let path = format!("/proc/{pid}/ns/net");
        let mut entered = false;
        for _ in 0..100 {
            if std::fs::read_link(&path).is_ok_and(|ns| ns != current_netns) {
                entered = true;
                break;
            }
            std::thread::sleep(std::time::Duration::from_millis(10));
        }
        assert!(entered, "server namespace did not start");
        let server = |program: &str, args: &[&str]| {
            run(Command::new("nsenter")
                .args(["-t", &pid, "-n", program])
                .args(args))
            .unwrap();
        };
        let dir = std::env::temp_dir().join(format!("zorva-wg-traffic-{}", DeviceId::new()));
        std::fs::create_dir(&dir).unwrap();
        let client_key = dir.join("client.key");
        let server_key = dir.join("server.key");
        for key in [&client_key, &server_key] {
            std::fs::write(key, run(Command::new("wg").arg("genkey")).unwrap()).unwrap();
        }
        let client_public = wireguard_existing_public_key(&client_key).unwrap();
        let server_public = wireguard_existing_public_key(&server_key).unwrap();
        ip(&[
            "link",
            "add",
            "rec-veth0",
            "type",
            "veth",
            "peer",
            "name",
            "rec-veth1",
        ])
        .unwrap();
        ip(&["link", "set", "rec-veth1", "netns", &pid]).unwrap();
        ip(&["addr", "add", "10.254.47.1/30", "dev", "rec-veth0"]).unwrap();
        ip(&["link", "set", "rec-veth0", "up"]).unwrap();
        server("ip", &["addr", "add", "10.254.47.2/30", "dev", "rec-veth1"]);
        server("ip", &["link", "set", "rec-veth1", "up"]);
        server("ip", &["link", "set", "lo", "up"]);
        server("ip", &["link", "add", "wg-server", "type", "wireguard"]);
        server(
            "wg",
            &[
                "set",
                "wg-server",
                "listen-port",
                "51820",
                "private-key",
                server_key.to_str().unwrap(),
                "peer",
                &client_public,
                "allowed-ips",
                "100.64.0.2/32",
            ],
        );
        server("ip", &["addr", "add", "100.64.0.1/32", "dev", "wg-server"]);
        server("ip", &["link", "set", "wg-server", "up"]);
        server("ip", &["route", "add", "100.64.0.2/32", "dev", "wg-server"]);
        for _ in 0..2 {
            assert!(
                restore_bootstrap_peer(
                    &client_key,
                    "100.64.0.2/32",
                    &server_public,
                    "10.254.47.2:51820"
                )
                .unwrap()
            );
            run(Command::new("ping").args(["-c", "1", "-W", "5", "100.64.0.1"])).unwrap();
            ip(&["link", "delete", "dev", MESH_INTERFACE_NAME]).unwrap();
        }
        std::fs::remove_file(client_key).unwrap();
        std::fs::remove_file(server_key).unwrap();
        std::fs::remove_dir(dir).unwrap();
    }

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
    #[cfg(target_os = "linux")]
    #[ignore = "requires a disposable Linux user and network namespace with nft"]
    fn bounded_command_applies_nft_in_a_network_namespace() {
        let parent = std::env::var_os("ZORVA_TEST_PARENT_NETNS").expect("parent netns");
        assert_ne!(
            std::path::PathBuf::from(parent),
            std::fs::read_link("/proc/self/ns/net").unwrap()
        );
        apply_config("nft", &["-f", "-"], "add table inet zorva_bounded_test\n").unwrap();
        let output =
            run(Command::new("nft").args(["list", "table", "inet", "zorva_bounded_test"])).unwrap();
        assert!(
            String::from_utf8(output)
                .unwrap()
                .contains("zorva_bounded_test")
        );
    }

    #[test]
    #[cfg(target_os = "linux")]
    fn bounded_command_preserves_explicit_stdin_file() {
        let expected = std::fs::read("/etc/hostname").unwrap();
        let file = std::fs::File::open("/etc/hostname").unwrap();
        let output = run_with_input(Command::new("/usr/bin/cat").stdin(Stdio::from(file))).unwrap();
        assert_eq!(output, expected);
    }

    #[test]
    #[ignore = "run in a disposable Linux user and network namespace with ip, wg, and nft"]
    fn reconciles_wireguard_and_nftables_in_a_network_namespace() {
        use zorva_protect::network::nftables::{FirewallTable, IsolationMode, render_ruleset};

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
        let status = configure(&key_path, 51820, &map).expect("configure mesh");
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
        let status = configure(&key_path, 51820, &map).expect("clear peers");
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
    #[test]
    fn renders_the_bootstrap_peer_and_overlay_routes() {
        let text = render_bootstrap_peer("c2VydmVy", "203.0.113.5:51820");
        assert!(text.contains("PublicKey = c2VydmVy"));
        assert!(text.contains("Endpoint = 203.0.113.5:51820"));
        assert!(text.contains("AllowedIPs = 100.64.0.0/10, fd7a::/32"));
        let commands = bootstrap_ip_commands("100.64.0.2/32");
        assert!(
            commands
                .iter()
                .any(|args| args.contains(&"100.64.0.2/32".to_owned()))
        );
        assert!(
            commands
                .iter()
                .any(|args| args.contains(&"100.64.0.0/10".to_owned()))
        );
        assert!(
            commands
                .iter()
                .any(|args| args.contains(&"fd7a::/32".to_owned()))
        );
        assert!(commands.iter().any(|args| args.contains(&"up".to_owned())));
    }

    fn fixture_management_peer() -> ManagementPeerConfig {
        ManagementPeerConfig {
            server_public_key_b64: "AwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwM=".to_owned(),
            endpoint: "203.0.113.5:51820".to_owned(),
            device_address: "100.64.0.10/32".to_owned(),
            management_endpoints: vec!["100.64.0.1:443".parse().unwrap()],
        }
    }

    #[test]
    fn preserves_management_peer_and_exact_firewall_grant_across_mesh_updates() {
        let map = fixture_map();
        let mgmt = fixture_management_peer();
        let exec = MockMeshExec::default();
        let status = reconcile_mesh_dataplane_with_management(&exec, &map, Some(&mgmt));
        assert!(status.compliant, "{:?}", status.notes);
        assert_eq!(status.management_path, ManagementPathState::Active);
        assert_eq!(status.peer_count, 2);

        let wg = &exec.wg_confs.lock().expect("lock")[0];
        assert!(wg.contains(&mgmt.server_public_key_b64));
        assert!(wg.contains("AllowedIPs = 100.64.0.1/32"));
        assert!(wg.contains("Endpoint = 203.0.113.5:51820"));
        assert!(wg.contains(&map.peers[0].wireguard_pubkey));

        let nft_runs = exec.nft_rules.lock().expect("lock");
        assert_eq!(nft_runs.len(), 2);
        // Even the fail-closed transition ruleset preserves the private management endpoint.
        assert!(nft_runs[0].contains("ip daddr 100.64.0.1/32 tcp dport 443 accept"));
        assert!(!nft_runs[0].contains("100.64.0.20"));
        // Final grants ruleset permits management endpoint + mesh grant, without touching isolation chains.
        assert!(nft_runs[1].contains("ip daddr 100.64.0.1/32 tcp dport 443 accept"));
        assert!(nft_runs[1].contains("ip daddr 100.64.0.20/32 tcp dport 5432 accept"));
        assert!(!nft_runs[1].contains("destroy chain inet zorva output\n"));
        assert!(!nft_runs[1].contains("destroy chain inet zorva input\n"));
    }

    #[test]
    fn merges_management_peer_when_same_public_key_is_in_mesh_map() {
        let mut map = fixture_map();
        let mgmt = fixture_management_peer();
        map.peers[0]
            .wireguard_pubkey
            .clone_from(&mgmt.server_public_key_b64);
        let exec = MockMeshExec::default();
        let status = reconcile_mesh_dataplane_with_management(&exec, &map, Some(&mgmt));
        assert!(status.compliant, "{:?}", status.notes);
        assert_eq!(status.peer_count, 1);
        let wg = &exec.wg_confs.lock().expect("lock")[0];
        assert_eq!(wg.matches("[Peer]").count(), 1);
        assert!(wg.contains("100.64.0.1/32"));
        assert!(wg.contains("100.64.0.20/32"));
    }

    #[test]
    fn rejects_mesh_peer_overlapping_management_endpoint_or_bootstrap_address_mismatch() {
        let exec = MockMeshExec::default();
        let mgmt = fixture_management_peer();

        // Direct IP collision with management server.
        let mut direct_conflict = fixture_map();
        direct_conflict.peers[0].ipv4_cgnat = Ipv4Addr::new(100, 64, 0, 1);
        let status = reconcile_mesh_dataplane_with_management(&exec, &direct_conflict, Some(&mgmt));
        assert!(!status.compliant);
        assert_eq!(status.management_path, ManagementPathState::Degraded);
        assert!(exec.wg_confs.lock().expect("lock").is_empty());

        // Advertised subnet covering management IP.
        let mut subnet_conflict = fixture_map();
        subnet_conflict.peers[0].advertised_subnets = vec!["100.64.0.0/24".to_owned()];
        let status = reconcile_mesh_dataplane_with_management(&exec, &subnet_conflict, Some(&mgmt));
        assert!(!status.compliant);
        assert_eq!(status.management_path, ManagementPathState::Degraded);

        // Self address mismatch with bootstrap address.
        let mut self_mismatch = fixture_map();
        self_mismatch.self_node.ipv4_cgnat = Ipv4Addr::new(100, 64, 0, 99);
        let status = reconcile_mesh_dataplane_with_management(&exec, &self_mismatch, Some(&mgmt));
        assert!(!status.compliant);
        assert_eq!(status.management_path, ManagementPathState::Degraded);
        assert!(exec.wg_confs.lock().expect("lock").is_empty());
        assert!(exec.nft_rules.lock().expect("lock").is_empty());
    }

    #[test]
    fn dataplane_timeout_or_error_marks_management_path_degraded() {
        struct FailingExec;
        impl MeshDataplaneExecutor for FailingExec {
            fn apply_wireguard(&self, _interface: &str, _conf: &str) -> Result<(), String> {
                Err("wg timed out".to_owned())
            }
            fn apply_nftables(&self, _ruleset: &str) -> Result<(), String> {
                Ok(())
            }
        }
        let map = fixture_map();
        let mgmt = fixture_management_peer();
        let status = reconcile_mesh_dataplane_with_management(&FailingExec, &map, Some(&mgmt));
        assert!(!status.compliant);
        assert_eq!(status.management_path, ManagementPathState::Degraded);
        assert!(status.notes.iter().any(|note| note.contains("timed out")));
    }

    #[test]
    #[cfg(target_os = "linux")]
    #[ignore = "requires disposable Linux user, mount, and network namespaces with namespace-local sysfs, ip, wg, and nft"]
    fn preserves_management_peer_grants_and_isolation_in_namespace() {
        use zorva_protect::network::nftables::{FirewallTable, IsolationMode, render_ruleset};

        let parent = std::env::var_os("ZORVA_TEST_PARENT_NETNS").expect("parent netns");
        assert_ne!(
            std::path::PathBuf::from(parent),
            std::fs::read_link("/proc/self/ns/net").unwrap()
        );
        let dir = std::env::temp_dir().join(format!("zorva-mgmt-mesh-{}", DeviceId::new()));
        std::fs::create_dir(&dir).unwrap();
        let key = dir.join("mesh.key");
        std::fs::write(&key, run(Command::new("wg").arg("genkey")).unwrap()).unwrap();

        let mgmt = fixture_management_peer();
        // Install restricted host isolation first (priority -10).
        let isolation_rules = render_ruleset(
            FirewallTable::Zorva,
            &[],
            &[],
            IsolationMode::Restricted(&mgmt.management_endpoints),
            None,
        );
        SystemMeshDataplaneExecutor
            .apply_nftables(&isolation_rules)
            .expect("install restricted isolation");

        // Apply initial bootstrap peer, then apply a mesh map with management preserved.
        apply_bootstrap_peer(
            &key,
            &mgmt.device_address,
            &mgmt.server_public_key_b64,
            &mgmt.endpoint,
        )
        .expect("apply bootstrap peer");

        let map = fixture_map();
        let status = apply_network_map_with_management(&key, 51820, &map, Some(&mgmt))
            .expect("apply mesh map preserving management peer");
        assert!(status.compliant);
        assert_eq!(status.management_path, ManagementPathState::Active);

        // Both the management peer and the mesh peer exist on wg-mdm0.
        let peers = String::from_utf8(
            run(Command::new("wg").args(["show", MESH_INTERFACE_NAME, "peers"])).unwrap(),
        )
        .unwrap();
        assert!(peers.contains(&mgmt.server_public_key_b64));
        assert!(peers.contains(&map.peers[0].wireguard_pubkey));

        // Explicit /32 host route for the management IP is installed on wg-mdm0.
        let routes = String::from_utf8(
            run(Command::new("ip").args(["route", "show", "dev", MESH_INTERFACE_NAME])).unwrap(),
        )
        .unwrap();
        assert!(routes.contains("100.64.0.1"));

        // Both restricted isolation chains and mesh grants (permitting management endpoint) exist.
        let table = String::from_utf8(
            run(Command::new("nft").args(["list", "table", "inet", MESH_NFT_TABLE])).unwrap(),
        )
        .unwrap();
        assert!(table.contains("chain output {"));
        assert!(table.contains("chain input {"));
        assert!(table.contains("ip daddr 100.64.0.1 tcp dport 443 accept"));

        // Rollback path: clearing mesh firewall chains keeps wg-mdm0 and isolation chains intact.
        clear_mesh_firewall_chains().expect("clear mesh firewall chains");
        let after_clear = String::from_utf8(
            run(Command::new("nft").args(["list", "table", "inet", MESH_NFT_TABLE])).unwrap(),
        )
        .unwrap();
        assert!(after_clear.contains("chain output {"));
        assert!(!after_clear.contains("chain grants {"));
        assert_eq!(interface_alias().unwrap().trim(), OWNER);

        let _ = remove_owned_interface();
        let _ = std::fs::remove_dir_all(&dir);
    }
}
