use crate::{
    CheckId, CheckStatus, DeviceId, DeviceState, DeviceStatus, PolicyBundleError, PolicyKeyRing,
    PolicySigningKey,
};
use base64::{Engine as _, engine::general_purpose::STANDARD};
use chrono::{DateTime, Duration as ChronoDuration, Utc};
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use thiserror::Error;

/// Error returned when validating a mesh node, private resource, or access grant.
#[derive(Debug, Error, PartialEq, Eq)]
pub enum MeshValidationError {
    /// Overlay IPv4 address is outside `100.64.0.0/10`.
    #[error("overlay IPv4 {0} must be within CGNAT 100.64.0.0/10")]
    InvalidCgnatIpv4(String),
    /// Overlay IPv6 address is outside `fd7a::/48`.
    #[error("overlay IPv6 {0} must be within ULA fd7a::/48")]
    InvalidUlaIpv6(String),
    /// `WireGuard` public key is empty or invalid length.
    #[error("invalid WireGuard public key")]
    InvalidPublicKey,
    /// A `WireGuard` endpoint is not a socket address or DNS name with a port.
    #[error("invalid WireGuard endpoint '{0}'")]
    InvalidEndpoint(String),
    /// A subnet is not an IPv4 or IPv6 CIDR.
    #[error("invalid mesh subnet '{0}'")]
    InvalidSubnet(String),
    /// `MagicDNS` label contains disallowed characters or is empty.
    #[error("invalid MagicDNS label '{0}'")]
    InvalidDnsLabel(String),
    /// Port or protocol specification is invalid.
    #[error("invalid port/protocol rule '{0}'")]
    InvalidPortRule(String),
}

/// Overlay `WireGuard` node configuration for a managed device.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MeshNodeConfig {
    /// Owning device ID.
    pub device_id: DeviceId,
    /// Assigned CGNAT IPv4 address within `100.64.0.0/10`.
    pub ipv4_cgnat: Ipv4Addr,
    /// Optional assigned ULA IPv6 address within `fd7a::/48`.
    #[serde(default)]
    pub ipv6_ula: Option<Ipv6Addr>,
    /// Base64-encoded 32-byte `WireGuard` public key.
    pub wireguard_pubkey: String,
    /// Advertised `host:port` direct UDP endpoints.
    #[serde(default)]
    pub endpoints: Vec<String>,
    /// Advertised routed CIDR subnets (for subnet router nodes).
    #[serde(default)]
    pub advertised_subnets: Vec<String>,
    /// `MagicDNS` short hostname label (e.g., `alice-x1`).
    pub magic_dns_label: String,
}

impl MeshNodeConfig {
    /// Validates CGNAT IPv4 (`100.64.0.0/10`), optional ULA IPv6 (`fd7a::/48`), key, and DNS label.
    ///
    /// # Errors
    ///
    /// Returns [`MeshValidationError`] if any field violates mesh invariants.
    pub fn validate(&self) -> Result<(), MeshValidationError> {
        let octets = self.ipv4_cgnat.octets();
        // 100.64.0.0/10 -> first octet == 100, top 2 bits of second octet == 01 (64..=127).
        if octets[0] != 100 || !(64..=127).contains(&octets[1]) {
            return Err(MeshValidationError::InvalidCgnatIpv4(
                self.ipv4_cgnat.to_string(),
            ));
        }
        if let Some(v6) = self.ipv6_ula {
            let segs = v6.segments();
            if segs[0] != 0xfd7a {
                return Err(MeshValidationError::InvalidUlaIpv6(v6.to_string()));
            }
        }
        if !STANDARD
            .decode(&self.wireguard_pubkey)
            .is_ok_and(|key| key.len() == 32)
        {
            return Err(MeshValidationError::InvalidPublicKey);
        }
        for endpoint in &self.endpoints {
            if !valid_wireguard_endpoint(endpoint) {
                return Err(MeshValidationError::InvalidEndpoint(endpoint.clone()));
            }
        }
        for subnet in &self.advertised_subnets {
            parse_mesh_cidr(subnet)?;
        }
        validate_dns_label(&self.magic_dns_label)?;
        Ok(())
    }
}

/// Returns whether an endpoint is a valid IP address or DNS name with a nonzero port.
#[must_use]
pub fn valid_wireguard_endpoint(endpoint: &str) -> bool {
    if let Ok(addr) = endpoint.parse::<SocketAddr>() {
        return addr.port() != 0;
    }
    endpoint.rsplit_once(':').is_some_and(|(host, port)| {
        let host = host.strip_suffix('.').unwrap_or(host);
        host.len() <= 253
            && host
                .split('.')
                .all(|label| validate_dns_label(&label.to_ascii_lowercase()).is_ok())
            && port.parse::<u16>().is_ok_and(|port| port != 0)
    })
}

/// Parses a mesh subnet before it is sent to system network tools.
///
/// # Errors
///
/// Returns an error if the address or prefix length is invalid.
pub fn parse_mesh_cidr(subnet: &str) -> Result<(IpAddr, u8), MeshValidationError> {
    let invalid = || MeshValidationError::InvalidSubnet(subnet.to_owned());
    let (address, prefix) = subnet.split_once('/').ok_or_else(invalid)?;
    let address: IpAddr = address.parse().map_err(|_| invalid())?;
    let prefix: u8 = prefix.parse().map_err(|_| invalid())?;
    if prefix > if address.is_ipv4() { 32 } else { 128 } {
        return Err(invalid());
    }
    Ok((address, prefix))
}

/// Target kind for a named internal [`PrivateResource`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PrivateResourceKind {
    /// Direct mesh node IP/device.
    Node,
    /// Routed CIDR subnet exposed via a subnet router.
    SubnetCidr,
    /// Internal `MagicDNS` alias.
    DnsAlias,
}

/// Named internal corporate resource reachable over the private access mesh.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PrivateResource {
    /// Unique resource identifier.
    pub resource_id: String,
    /// Human-readable resource name (e.g., `corp-postgres-prod`).
    pub name: String,
    /// Resource kind.
    pub kind: PrivateResourceKind,
    /// Target device ID, CIDR, or FQDN depending on `kind`.
    pub target: String,
    /// Optional `MagicDNS` alias (`db.internal.mesh`).
    #[serde(default)]
    pub dns_alias: Option<String>,
}

/// Minimum required device compliance state for mesh access grants.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RequiredMeshState {
    /// Device must be fully `compliant`.
    #[default]
    Compliant,
    /// Device may be `compliant` or `at_risk` (still blocks `non_compliant` and `stale`).
    AtRisk,
}

/// Real-time RFC-0002 check-framework predicate evaluated before issuing mesh access grants.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct PosturePredicate {
    /// Minimum device compliance state (`compliant` or `at_risk`).
    #[serde(default)]
    pub require_state: Option<RequiredMeshState>,
    /// List of check IDs that must evaluate to `pass` (or excepted when `allow_excepted` is true).
    #[serde(default)]
    pub require_checks: Vec<CheckId>,
    /// Allow excepted checks in `require_checks` to satisfy the predicate.
    #[serde(default)]
    pub allow_excepted: bool,
    /// Maximum tolerated age (in seconds) for required check results before they count as failing.
    #[serde(default)]
    pub max_result_age_secs: Option<i64>,
}

impl PosturePredicate {
    /// Evaluates whether a device's observed [`DeviceStatus`] and active exceptions satisfy this predicate.
    #[must_use]
    pub fn matches_at(
        &self,
        status: &DeviceStatus,
        excepted_ids: &BTreeSet<CheckId>,
        now: DateTime<Utc>,
    ) -> bool {
        if status.check_results_complete == Some(false)
            && (self.require_state.is_some() || !self.require_checks.is_empty())
        {
            return false;
        }
        if let Some(req_state) = self.require_state {
            let state_ok = match req_state {
                RequiredMeshState::Compliant => status.state == DeviceState::Compliant,
                RequiredMeshState::AtRisk => {
                    matches!(status.state, DeviceState::Compliant | DeviceState::AtRisk)
                }
            };
            if !state_ok {
                return false;
            }
        }

        for cid in &self.require_checks {
            let Some(res) = status.check_results.iter().find(|r| &r.check_id == cid) else {
                if self.allow_excepted && excepted_ids.contains(cid) {
                    continue;
                }
                return false;
            };
            if let Some(max_age) = self.max_result_age_secs
                && (now - res.evaluated_at) > ChronoDuration::seconds(max_age)
            {
                return false;
            }
            let passed = res.status == CheckStatus::Pass
                || (self.allow_excepted && excepted_ids.contains(cid));
            if !passed {
                return false;
            }
        }

        true
    }

    /// Evaluates predicate at `Utc::now()` with no active exceptions.
    #[must_use]
    pub fn matches(&self, status: &DeviceStatus) -> bool {
        self.matches_at(status, &BTreeSet::new(), Utc::now())
    }
}

/// Posture-gated zero-trust access grant connecting source groups/tags to private resources.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AccessGrant {
    /// Unique grant identifier.
    pub grant_id: String,
    /// Descriptive grant name.
    pub name: String,
    /// Source device group names or tags.
    #[serde(default)]
    pub source_groups: Vec<String>,
    /// Destination [`PrivateResource::resource_id`]s.
    #[serde(default)]
    pub destination_resources: Vec<String>,
    /// Allowed `proto:port` rules (e.g., `tcp:5432`, `tcp:443`, `udp:53`).
    #[serde(default)]
    pub ports: Vec<String>,
    /// Real-time device posture requirements.
    #[serde(default)]
    pub posture: PosturePredicate,
    /// Optional grant expiration timestamp.
    #[serde(default)]
    pub expires_at: Option<DateTime<Utc>>,
}

impl AccessGrant {
    /// Validates port/protocol rules (`tcp:PORT`, `udp:PORT`, or `*`).
    ///
    /// # Errors
    ///
    /// Returns [`MeshValidationError::InvalidPortRule`] on malformed entries.
    pub fn validate(&self) -> Result<(), MeshValidationError> {
        for rule in &self.ports {
            if rule == "*" {
                continue;
            }
            let Some((proto, port_str)) = rule.split_once(':') else {
                return Err(MeshValidationError::InvalidPortRule(rule.clone()));
            };
            if !matches!(proto, "tcp" | "udp") || port_str.parse::<u16>().is_err() {
                return Err(MeshValidationError::InvalidPortRule(rule.clone()));
            }
        }
        Ok(())
    }
}

/// `MagicDNS` zone record entry published to mesh nodes.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DnsRecord {
    /// FQDN within the mesh zone (e.g., `alice-x1.corp.internal`).
    pub fqdn: String,
    /// Target CGNAT IPv4 address.
    pub ipv4: Ipv4Addr,
    /// Optional target ULA IPv6 address.
    #[serde(default)]
    pub ipv6: Option<Ipv6Addr>,
}

/// Provider-agnostic mesh coordination abstraction (native Rust `WireGuard` or external providers).
pub trait MeshProvider: Send + Sync {
    /// Provider name (e.g., `native-wireguard`, `headscale`).
    fn provider_name(&self) -> &'static str;
}

/// Request from a device agent to register its `WireGuard` public key and endpoints.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MeshRegisterRequest {
    /// Device identifier.
    pub device_id: DeviceId,
    /// Base64-encoded 32-byte `WireGuard` public key.
    pub wireguard_pubkey: String,
    /// Optional advertised `host:port` endpoints.
    #[serde(default)]
    pub endpoints: Vec<String>,
    /// Optional advertised subnets.
    #[serde(default)]
    pub advertised_subnets: Vec<String>,
    /// Desired `MagicDNS` short label (defaults to sanitized hostname).
    #[serde(default)]
    pub magic_dns_label: Option<String>,
}

/// Compiled packet-filter rule delivered in a Network Map.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CompiledPacketRule {
    /// Grant ID that authorized this rule.
    pub grant_id: String,
    /// Allowed destination IP address or CIDR.
    pub destination: String,
    /// Allowed `proto:port` rules.
    pub ports: Vec<String>,
}

/// Port grant for traffic initiated by an authorized mesh peer.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MeshIngressRule {
    /// Overlay address of the initiating device.
    pub source: IpAddr,
    /// Allowed destination ports, in the same format as outbound grants.
    pub ports: Vec<String>,
}

/// Canonical per-device Network Map payload compiled by `mdm-api`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NetworkMapPayload {
    /// Self node configuration.
    pub self_node: MeshNodeConfig,
    /// Authorized peer nodes reachable under active posture-gated grants.
    pub peers: Vec<MeshNodeConfig>,
    /// `MagicDNS` records for authorized nodes/resources.
    pub dns_records: Vec<DnsRecord>,
    /// Compiled packet filter rules.
    pub packet_rules: Vec<CompiledPacketRule>,
    /// Grants permitting peers to initiate traffic to this device.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub ingress_rules: Vec<MeshIngressRule>,
    /// Timestamp when the map was compiled.
    pub compiled_at: DateTime<Utc>,
}

/// Ed25519-signed Network Map envelope.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SignedNetworkMap {
    /// Compiled Network Map payload.
    pub payload: NetworkMapPayload,
    /// Signing key ID.
    pub key_id: String,
    /// Base64-encoded Ed25519 signature over canonical JSON.
    pub signature_b64: String,
}

/// Number of usable IPv4 host slots in the `100.64.0.0/10` overlay.
pub const MESH_OVERLAY_HOST_COUNT: u32 = (1 << 22) - 2;

/// Deterministically allocates a CGNAT IPv4 (`100.64.x.y`) and ULA IPv6 (`fd7a::...`) from an index.
///
/// Indices below [`MESH_OVERLAY_HOST_COUNT`] map to distinct usable IPv4 addresses.
/// Callers must reserve addresses separately when multiple devices can allocate concurrently.
#[must_use]
pub fn allocate_overlay_ips(slot_index: u32) -> (Ipv4Addr, Ipv6Addr) {
    let offset = slot_index.saturating_add(1);
    let b = u8::try_from(64 + ((offset >> 16) & 0x3f)).unwrap_or(64);
    let c = u8::try_from((offset >> 8) & 0xff).unwrap_or(0);
    let d = u8::try_from(offset & 0xff).unwrap_or(0);
    let v4 = Ipv4Addr::new(100, b, c, d);
    let v6 = Ipv6Addr::new(
        0xfd7a,
        0,
        0,
        0,
        0,
        0,
        u16::try_from((offset >> 16) & 0xffff).unwrap_or(0),
        u16::try_from(offset & 0xffff).unwrap_or(1),
    );
    (v4, v6)
}

/// Signs a [`NetworkMapPayload`] with [`PolicySigningKey`].
///
/// # Errors
///
/// Returns [`PolicyBundleError::SigningFailed`] if serialization fails.
pub fn sign_network_map(
    signing_key: &PolicySigningKey,
    payload: NetworkMapPayload,
) -> Result<SignedNetworkMap, PolicyBundleError> {
    let bytes = serde_json::to_vec(&payload).map_err(|_| PolicyBundleError::SigningFailed)?;
    let signature_b64 = signing_key.sign_raw(&bytes);
    Ok(SignedNetworkMap {
        payload,
        key_id: signing_key.key_id().to_owned(),
        signature_b64,
    })
}

/// Verifies a [`SignedNetworkMap`] using [`PolicyKeyRing`].
///
/// # Errors
///
/// Returns [`PolicyBundleError`] if signature verification fails.
pub fn verify_network_map(
    keyring: &PolicyKeyRing,
    map: &SignedNetworkMap,
) -> Result<(), PolicyBundleError> {
    let bytes = serde_json::to_vec(&map.payload)
        .map_err(|err| PolicyBundleError::InvalidPayload(err.to_string()))?;
    keyring.verify_raw(&map.key_id, &bytes, &map.signature_b64)
}

/// Observed status of the private management path over `wg-mdm0`.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum ManagementPathState {
    /// No signed private management bootstrap peer is configured.
    #[default]
    NotConfigured,
    /// The private management peer and path are configured and verified.
    Active,
    /// A private management peer is configured, but verification or recovery failed.
    Degraded,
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
    /// Observed state of the private management path.
    #[serde(default)]
    pub management_path: ManagementPathState,
    /// Diagnostic messages.
    #[serde(default)]
    pub notes: Vec<String>,
}

/// Request to issue a short-lived internal TLS leaf certificate for a `MagicDNS` FQDN.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MeshCertRequest {
    /// Authenticated requesting device ID.
    pub device_id: DeviceId,
    /// Requested `MagicDNS` FQDN (e.g., `ws-01.mesh.internal`).
    pub fqdn: String,
    /// Base64-encoded 32-byte Ed25519 public key for the leaf cert.
    pub public_key_b64: String,
    /// Requested validity period in hours (clamped to `1..=168`, default `24`).
    #[serde(default)]
    pub ttl_hours: Option<i64>,
}

/// Issued short-lived internal TLS certificate + CA chain + expiration timestamp.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MeshCertResponse {
    /// Unique certificate serial/ID.
    pub cert_id: String,
    /// Device owning the certificate.
    pub device_id: DeviceId,
    /// Certified FQDN.
    pub fqdn: String,
    /// Leaf certificate PEM.
    pub cert_pem: String,
    /// Org CA certificate PEM.
    pub ca_pem: String,
    /// UTC expiration timestamp.
    pub expires_at: DateTime<Utc>,
}

fn validate_dns_label(label: &str) -> Result<(), MeshValidationError> {
    if label.is_empty()
        || label.len() > 63
        || label.starts_with('-')
        || label.ends_with('-')
        || !label
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
    {
        return Err(MeshValidationError::InvalidDnsLabel(label.to_owned()));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn overlay_slots_have_distinct_ipv4_addresses_across_the_pool() {
        let base = u32::from(Ipv4Addr::new(100, 64, 0, 0));
        for slot in 0..MESH_OVERLAY_HOST_COUNT {
            let (ipv4, _) = allocate_overlay_ips(slot);
            assert_eq!(u32::from(ipv4), base + slot + 1, "slot {slot}");
        }
        assert_eq!(allocate_overlay_ips(255).0, Ipv4Addr::new(100, 64, 1, 0));
        assert_eq!(allocate_overlay_ips(256).0, Ipv4Addr::new(100, 64, 1, 1));
    }

    #[test]
    fn validates_cgnat_ula_and_rejects_public_ips() {
        let valid = MeshNodeConfig {
            device_id: DeviceId::new(),
            ipv4_cgnat: Ipv4Addr::new(100, 64, 0, 10),
            ipv6_ula: Some("fd7a::10".parse().expect("v6")),
            wireguard_pubkey: "AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE=".to_owned(),
            endpoints: vec!["203.0.113.5:51820".to_owned()],
            advertised_subnets: Vec::new(),
            magic_dns_label: "ws-01".to_owned(),
        };
        assert!(valid.validate().is_ok());

        let invalid = MeshNodeConfig {
            ipv4_cgnat: Ipv4Addr::new(192, 168, 1, 10),
            ..valid
        };
        assert!(matches!(
            invalid.validate(),
            Err(MeshValidationError::InvalidCgnatIpv4(_))
        ));
    }

    #[test]
    fn validates_grant_port_rules() {
        let grant = AccessGrant {
            grant_id: "g1".to_owned(),
            name: "DB Access".to_owned(),
            source_groups: vec!["eng".to_owned()],
            destination_resources: vec!["res-db".to_owned()],
            ports: vec!["tcp:5432".to_owned(), "udp:53".to_owned()],
            posture: PosturePredicate {
                require_state: Some(RequiredMeshState::Compliant),
                require_checks: vec![CheckId::parse("disk.root_encrypted").expect("id")],
                allow_excepted: true,
                max_result_age_secs: Some(3600),
            },
            expires_at: None,
        };
        assert!(grant.validate().is_ok());

        let now = Utc::now();
        let disk_id = CheckId::parse("disk.root_encrypted").expect("id");
        let mut status = DeviceStatus {
            os_version: "45".to_owned(),
            compliant: true,
            last_seen: now,
            last_contact: None,
            package_summary: crate::PackageSummary::default(),
            facts: std::collections::BTreeMap::new(),
            policy_statuses: Vec::new(),
            applied_policy_sequence: None,
            tamper_events: Vec::new(),
            reboot_required: false,
            repo_audit: None,
            flatpak_summary: None,
            firmware_summary: None,
            disk_encryption: None,
            check_results: vec![crate::CheckResult {
                check_id: disk_id.clone(),
                status: CheckStatus::Pass,
                mode: crate::CheckMode::Enforce,
                enforcement: crate::EnforcementOutcome::NotAttempted,
                summary: "LUKS2 encrypted".to_owned(),
                details: None,
                remediation_hint: None,
                evaluated_at: now,
                duration_ms: 4,
            }],
            check_results_complete: Some(true),
            check_policy_fingerprint: None,
            protection_state: None,
            protection_summary: None,
            mesh_state: None,
            agent: None,
            telemetry: None,
            state: DeviceState::Compliant,
        };
        assert!(grant.posture.matches_at(&status, &BTreeSet::new(), now));
        status.check_results_complete = Some(false);
        let check_only = PosturePredicate {
            require_state: None,
            ..grant.posture.clone()
        };
        assert!(!check_only.matches_at(&status, &BTreeSet::new(), now));
        let unrestricted = PosturePredicate::default();
        assert!(unrestricted.matches_at(&status, &BTreeSet::new(), now));
        status.check_results_complete = Some(true);

        // Stale check result (> max_result_age_secs) must fail predicate.
        assert!(!grant.posture.matches_at(
            &status,
            &BTreeSet::new(),
            now + ChronoDuration::hours(2)
        ));

        // Failed check fails unless excepted & allow_excepted is true.
        status.check_results[0].status = CheckStatus::Fail;
        assert!(!grant.posture.matches_at(&status, &BTreeSet::new(), now));
        assert!(
            grant
                .posture
                .matches_at(&status, &BTreeSet::from([disk_id]), now)
        );
    }

    #[test]
    fn management_path_state_defaults_for_legacy_status_json() {
        let legacy: MeshDataplaneStatus = serde_json::from_str(
            r#"{"ipv4_cgnat":"100.64.0.10","peer_count":1,"rule_count":2,"compliant":true,"notes":[]}"#,
        )
        .expect("parse legacy mesh status");
        assert_eq!(legacy.management_path, ManagementPathState::NotConfigured);
        assert_eq!(
            serde_json::to_string(&ManagementPathState::Active).unwrap(),
            "\"active\""
        );
        assert_eq!(
            serde_json::to_string(&ManagementPathState::Degraded).unwrap(),
            "\"degraded\""
        );
        assert_eq!(
            serde_json::to_string(&ManagementPathState::NotConfigured).unwrap(),
            "\"not-configured\""
        );
    }
}
