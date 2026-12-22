//! Agent lifecycle for the optional `WireGuard` mesh.

use std::net::SocketAddr;
use std::path::{Path, PathBuf};

use crate::auth::PeerConnectInfo;
use axum::{
    Extension, Json,
    extract::{ConnectInfo, State},
    http::StatusCode,
};
use zorva_core::{
    ClientCertBundle, DeviceId, EnrollmentState, ManagementPathState, MeshCertRequest,
    MeshCertResponse, MeshDataplaneStatus, MeshRegisterRequest, NetworkMapPayload,
    SignedNetworkMap, enrollment::SignedWireGuardBootstrap,
};
use zorva_mesh::{
    ManagementPeerConfig, apply_network_map_with_management, clear_mesh_firewall_chains,
    magicdns::MeshDnsAnswers, relay::MeshRelay, remove_owned_interface, wireguard_public_key,
};

use crate::{ServiceState, device_http_client, enrollment_code};

#[derive(Debug, Clone)]
struct VerifiedMeshConfig {
    map: NetworkMapPayload,
    management: Option<ManagementPeerConfig>,
}

#[derive(Debug)]
pub(super) struct MeshRuntime {
    endpoint: SocketAddr,
    relay_url: Option<reqwest::Url>,
    relay: Option<MeshRelay>,
    key: PathBuf,
    stopped: bool,
    status: MeshDataplaneStatus,
    last_verified: Option<VerifiedMeshConfig>,
    pub(super) dns: std::sync::Arc<MeshDnsAnswers>,
}

impl MeshRuntime {
    pub(super) fn new(
        endpoint: SocketAddr,
        state_path: &Path,
        relay_url: Option<reqwest::Url>,
    ) -> Self {
        Self {
            endpoint,
            relay_url,
            relay: None,
            key: state_path.with_extension("mesh.key"),
            stopped: false,
            status: MeshDataplaneStatus::default(),
            last_verified: None,
            dns: std::sync::Arc::default(),
        }
    }
}

pub(super) fn validate_config(config: &crate::ServiceConfig) -> std::io::Result<()> {
    if config.mesh_endpoint.is_some_and(|endpoint| {
        endpoint.port() == 0 || endpoint.ip().is_unspecified() || config.state_path.is_none()
    }) {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "mesh requires an explicit UDP address and port and a persistent state path",
        ));
    }
    if config.mesh_relay_url.as_ref().is_some_and(|url| {
        config.mesh_endpoint.is_none()
            || url.scheme() != "https"
            || url.host().is_none()
            || !url.username().is_empty()
            || url.password().is_some()
            || url.fragment().is_some()
            || url.query().is_some()
    }) {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "mesh relay mode requires an HTTPS base URL and a mesh endpoint",
        ));
    }
    Ok(())
}

pub(super) async fn attach_dns(
    state: &ServiceState,
    protection: zorva_protect::ServiceState,
) -> zorva_protect::ServiceState {
    match &state.mesh {
        Some(mesh) => protection.with_local_dns_answers(mesh.lock().await.dns.clone()),
        None => protection,
    }
}

fn observed_management_path(
    inner: &crate::InnerState,
    mesh_status: &MeshDataplaneStatus,
) -> (ManagementPathState, Option<String>) {
    if inner.pending_bootstrap.is_some() {
        let note = inner
            .device
            .status
            .facts
            .get("wireguard_bootstrap")
            .cloned()
            .unwrap_or_else(|| "pending: private management handoff".to_owned());
        return (ManagementPathState::Degraded, Some(note));
    }
    if inner.management_bootstrap.is_none() {
        return (ManagementPathState::NotConfigured, None);
    }
    let fact = inner
        .device
        .status
        .facts
        .get("wireguard_bootstrap")
        .map(String::as_str);
    if mesh_status.management_path == ManagementPathState::Degraded {
        return (ManagementPathState::Degraded, None);
    }
    if let Some(detail) = fact {
        if detail.starts_with("ready:") {
            return (ManagementPathState::Active, None);
        }
        return (ManagementPathState::Degraded, Some(detail.to_owned()));
    }
    (
        ManagementPathState::Degraded,
        Some("private management path has not been verified".to_owned()),
    )
}

pub(super) async fn status(state: &ServiceState) -> MeshDataplaneStatus {
    let mut status = match &state.mesh {
        Some(mesh) => mesh.lock().await.status.clone(),
        None => MeshDataplaneStatus::default(),
    };
    let inner = state.inner.read().await;
    let (management_path, detail) = observed_management_path(&inner, &status);
    status.management_path = management_path;
    if let Some(note) = detail
        && !status.notes.iter().any(|existing| existing == &note)
    {
        status.notes.push(note);
    }
    status
}

pub(super) async fn configuration_state(
    state: &ServiceState,
) -> zorva_core::MeshConfigurationState {
    use zorva_core::MeshConfigurationState;
    if state.mesh.is_none() {
        return MeshConfigurationState::Disabled;
    }
    let status = status(state).await;
    if status.compliant {
        MeshConfigurationState::Configured
    } else if status.notes.is_empty() {
        MeshConfigurationState::Pending
    } else {
        MeshConfigurationState::Error
    }
}

pub(super) async fn issue_certificate(
    State(state): State<ServiceState>,
    peer: Option<Extension<ConnectInfo<PeerConnectInfo>>>,
    Json(request): Json<MeshCertRequest>,
) -> Result<(StatusCode, Json<MeshCertResponse>), StatusCode> {
    if peer
        .and_then(|Extension(ConnectInfo(info))| info.peer)
        .is_none_or(|peer| peer.uid != 0)
    {
        return Err(StatusCode::FORBIDDEN);
    }
    if state.mesh.is_none() {
        return Err(StatusCode::CONFLICT);
    }
    let (url, cert) = {
        let guard = state.inner.read().await;
        if guard.device.enrollment != EnrollmentState::Enrolled
            || guard.device.id != request.device_id
        {
            return Err(StatusCode::FORBIDDEN);
        }
        let url = guard
            .api_url
            .as_ref()
            .filter(|url| url.starts_with("https://"))
            .ok_or(StatusCode::CONFLICT)?;
        let cert = guard.client_cert.as_ref().ok_or(StatusCode::CONFLICT)?;
        (url.clone(), cert.clone())
    };
    let response = device_http_client(&state, Some(&cert))
        .await
        .map_err(|_| StatusCode::BAD_GATEWAY)?
        .post(format!("{url}/api/v1/mesh/certs"))
        .json(&request)
        .send()
        .await
        .map_err(|_| StatusCode::BAD_GATEWAY)?;
    let status = response.status();
    if status != StatusCode::CREATED {
        return Err(if status.is_client_error() {
            status
        } else {
            StatusCode::BAD_GATEWAY
        });
    }
    let certificate = response.json().await.map_err(|_| StatusCode::BAD_GATEWAY)?;
    Ok((StatusCode::CREATED, Json(certificate)))
}

pub(super) async fn refresh(
    state: &ServiceState,
    url: &str,
    device: DeviceId,
    cert: &ClientCertBundle,
) {
    let Some(mesh) = &state.mesh else { return };
    let mut mesh = mesh.lock().await;
    if mesh.stopped {
        return;
    }
    if let Err(error) = sync(state, url, device, cert, &mut mesh).await {
        tracing::warn!(%error, "could not reconcile the mesh");
        mesh.status.compliant = false;
        if state.inner.read().await.management_bootstrap.is_some() {
            mesh.status.management_path = ManagementPathState::Degraded;
        }
        mesh.status.notes = vec![error];
    }
}

fn management_bootstrap_present(inner: &crate::InnerState) -> bool {
    inner.management_bootstrap.is_some() || inner.pending_bootstrap.is_some()
}

fn allow_mesh_update(inner: &crate::InnerState) -> Result<(), String> {
    if inner.isolation_active {
        return Err("mesh update paused while host isolation is active".to_owned());
    }
    if inner.pending_bootstrap.is_some() {
        return Err("mesh update paused while private management handoff is pending".to_owned());
    }
    Ok(())
}

async fn resolve_verified_management_peer(
    state: &ServiceState,
    signed: &SignedWireGuardBootstrap,
    url: &str,
    device: DeviceId,
    wireguard_public_key: &str,
) -> Result<ManagementPeerConfig, String> {
    let ring = state.effective_policy_keyring().await;
    zorva_core::enrollment::verify_wireguard_bootstrap(&ring, signed)
        .map_err(|err| format!("saved management bootstrap signature is invalid: {err}"))?;
    let payload = &signed.payload;
    if payload.device_id != device {
        return Err("saved management bootstrap names a different device".to_owned());
    }
    if payload.private_management_url.trim_end_matches('/') != url.trim_end_matches('/') {
        return Err("saved management bootstrap origin does not match sync URL".to_owned());
    }
    if payload.device_public_key_b64 != wireguard_public_key {
        return Err("saved management bootstrap names a different WireGuard key".to_owned());
    }
    let last_peer = state.inner.read().await.last_management_peer;
    let pin = crate::resolve_management_pin(&payload.private_management_url, last_peer)
        .await
        .map_err(|err| format!("could not resolve private management endpoint: {err:?}"))?;
    let config = ManagementPeerConfig {
        server_public_key_b64: payload.server_public_key_b64.clone(),
        endpoint: payload.endpoint.clone(),
        device_address: payload.address.clone(),
        management_endpoints: pin.addresses,
    };
    config.validate()?;
    Ok(config)
}

#[derive(Debug, Clone)]
struct MeshApplyInput {
    key: PathBuf,
    port: u16,
    map: NetworkMapPayload,
    management: Option<ManagementPeerConfig>,
    bootstrap: Option<SignedWireGuardBootstrap>,
}

trait MeshApplyBackend: Send + Sync {
    async fn apply(
        &self,
        key: &Path,
        port: u16,
        map: &NetworkMapPayload,
        management: Option<&ManagementPeerConfig>,
    ) -> Result<MeshDataplaneStatus, String>;

    async fn restore_bootstrap(&self, signed: &SignedWireGuardBootstrap) -> Result<(), String>;

    async fn probe_management(&self, origin: &str) -> Result<(), String>;
}

struct LiveMeshApplyBackend<'a> {
    state: &'a ServiceState,
    cert: &'a ClientCertBundle,
}

impl MeshApplyBackend for LiveMeshApplyBackend<'_> {
    async fn apply(
        &self,
        key: &Path,
        port: u16,
        map: &NetworkMapPayload,
        management: Option<&ManagementPeerConfig>,
    ) -> Result<MeshDataplaneStatus, String> {
        let key = key.to_path_buf();
        let map = map.clone();
        let management = management.cloned();
        tokio::task::spawn_blocking(move || {
            apply_network_map_with_management(&key, port, &map, management.as_ref())
        })
        .await
        .map_err(|err| err.to_string())?
    }

    async fn restore_bootstrap(&self, signed: &SignedWireGuardBootstrap) -> Result<(), String> {
        enrollment_code::apply_signed_bootstrap(self.state, signed).await?;
        tokio::task::spawn_blocking(clear_mesh_firewall_chains)
            .await
            .map_err(|err| err.to_string())??;
        Ok(())
    }

    async fn probe_management(&self, origin: &str) -> Result<(), String> {
        enrollment_code::probe_private_endpoint(self.state, self.cert, origin).await
    }
}

async fn apply_and_verify_with_rollback<B: MeshApplyBackend>(
    backend: &B,
    mesh: &mut MeshRuntime,
    input: MeshApplyInput,
    url: &str,
) -> Result<MeshDataplaneStatus, String> {
    let apply_result = backend
        .apply(
            &input.key,
            input.port,
            &input.map,
            input.management.as_ref(),
        )
        .await;
    let status = match apply_result {
        Ok(status) => status,
        Err(error) => {
            rollback_after_failure(backend, mesh, &input, &error).await;
            return Err(error);
        }
    };

    if input.management.is_some()
        && let Err(probe_error) = backend.probe_management(url).await
    {
        let reason =
            format!("private management path verification failed after mesh update: {probe_error}");
        rollback_after_failure(backend, mesh, &input, &reason).await;
        return Err(reason);
    }

    mesh.last_verified = Some(VerifiedMeshConfig {
        map: input.map,
        management: input.management,
    });
    Ok(status)
}

async fn rollback_after_failure<B: MeshApplyBackend>(
    backend: &B,
    mesh: &mut MeshRuntime,
    input: &MeshApplyInput,
    reason: &str,
) {
    let rollback = if let Some(previous) = mesh.last_verified.clone() {
        backend
            .apply(
                &input.key,
                input.port,
                &previous.map,
                previous.management.as_ref(),
            )
            .await
            .map(|_| ())
    } else if let Some(signed) = &input.bootstrap {
        backend.restore_bootstrap(signed).await
    } else {
        Ok(())
    };
    if let Err(rollback_error) = rollback {
        tracing::warn!(
            %reason,
            %rollback_error,
            "could not restore previous verified mesh configuration"
        );
    } else if input.bootstrap.is_some() || mesh.last_verified.is_some() {
        tracing::warn!(%reason, "rolled back to previous verified mesh configuration");
    }
}

async fn fetch_verified_network_map(
    state: &ServiceState,
    http: &reqwest::Client,
    endpoint: &str,
    device: DeviceId,
    wireguard_public_key: &str,
    mesh_endpoint: SocketAddr,
) -> Result<SignedNetworkMap, String> {
    let request = MeshRegisterRequest {
        device_id: device,
        wireguard_pubkey: wireguard_public_key.to_owned(),
        endpoints: vec![mesh_endpoint.to_string()],
        advertised_subnets: Vec::new(),
        magic_dns_label: None,
    };
    http.post(format!("{endpoint}/register"))
        .json(&request)
        .send()
        .await
        .and_then(reqwest::Response::error_for_status)
        .map_err(|err| err.to_string())?;
    let map: SignedNetworkMap = http
        .get(format!("{endpoint}/map/{device}"))
        .send()
        .await
        .and_then(reqwest::Response::error_for_status)
        .map_err(|err| err.to_string())?
        .json()
        .await
        .map_err(|err| err.to_string())?;
    zorva_core::verify_network_map(&state.effective_policy_keyring().await, &map)
        .map_err(|err| err.to_string())?;
    if map.payload.self_node.device_id != device
        || map.payload.self_node.wireguard_pubkey != wireguard_public_key
    {
        return Err("signed mesh map has a different local identity".to_owned());
    }
    map.payload
        .self_node
        .validate()
        .map_err(|err| err.to_string())?;
    Ok(map)
}

async fn sync(
    state: &ServiceState,
    url: &str,
    device: DeviceId,
    cert: &ClientCertBundle,
    mesh: &mut MeshRuntime,
) -> Result<(), String> {
    let saved_bootstrap = {
        let guard = state.inner.read().await;
        allow_mesh_update(&guard)?;
        guard.management_bootstrap.clone()
    };
    let path = mesh.key.clone();
    let wireguard_public_key = tokio::task::spawn_blocking(move || wireguard_public_key(&path))
        .await
        .map_err(|err| err.to_string())??;
    let management_peer = match &saved_bootstrap {
        Some(signed) => Some(
            resolve_verified_management_peer(state, signed, url, device, &wireguard_public_key)
                .await?,
        ),
        None => None,
    };

    let http = device_http_client(state, Some(cert))
        .await
        .map_err(|err| err.to_string())?;
    let endpoint = format!("{url}/api/v1/mesh");
    let mut map = fetch_verified_network_map(
        state,
        &http,
        &endpoint,
        device,
        &wireguard_public_key,
        mesh.endpoint,
    )
    .await?;

    let bridge = if let Some(origin) = &mesh.relay_url {
        let relay = crate::management_http_builder(state.management_ca.as_ref())
            .https_only(true)
            .build()
            .map_err(|err| err.to_string())?;
        mesh.relay = None;
        Some(
            MeshRelay::start(
                relay,
                origin,
                http,
                format!("{endpoint}/relay-ticket/{device}"),
                wireguard_public_key,
                mesh.endpoint.port(),
                &mut map.payload.peers,
            )
            .await?,
        )
    } else {
        None
    };

    {
        let current = state.inner.read().await;
        if current.api_url.as_deref() != Some(url)
            || current.device.id != device
            || current.client_cert.is_none()
            || current.device.enrollment != EnrollmentState::Enrolled
            || current.management_bootstrap != saved_bootstrap
        {
            return Err("enrollment changed before the mesh map could be applied".to_owned());
        }
        allow_mesh_update(&current)?;
    }

    let records = std::mem::take(&mut map.payload.dns_records);
    let backend = LiveMeshApplyBackend { state, cert };
    let input = MeshApplyInput {
        key: mesh.key.clone(),
        port: mesh.endpoint.port(),
        map: map.payload,
        management: management_peer,
        bootstrap: saved_bootstrap.clone(),
    };
    let applied = apply_and_verify_with_rollback(&backend, mesh, input, url).await;
    match applied {
        Ok(status) => {
            mesh.status = status;
            mesh.relay = bridge;
            mesh.dns.replace(&records);
            if saved_bootstrap.is_some() {
                let mut guard = state.inner.write().await;
                if guard.management_bootstrap == saved_bootstrap {
                    guard
                        .device
                        .status
                        .facts
                        .insert("wireguard_bootstrap".to_owned(), format!("ready: {url}"));
                }
            }
            Ok(())
        }
        Err(err) => {
            if mesh.last_verified.is_none() {
                mesh.dns.replace(&[]);
            }
            Err(err)
        }
    }
}

pub(super) async fn clear(state: &ServiceState, stop: bool) {
    let Some(mesh) = &state.mesh else { return };
    let mut mesh = mesh.lock().await;
    mesh.stopped |= stop;
    mesh.relay = None;
    mesh.dns.replace(&[]);
    let current = state.inner.read().await;
    if stop
        && current.device.enrollment != EnrollmentState::Revoked
        && management_bootstrap_present(&current)
    {
        return;
    }
    mesh.last_verified = None;
    match tokio::task::spawn_blocking(remove_owned_interface).await {
        Ok(Ok(())) => mesh.status = MeshDataplaneStatus::default(),
        Ok(Err(error)) => tracing::warn!(%error, "could not remove mesh interface"),
        Err(error) => tracing::warn!(%error, "mesh cleanup task failed"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use base64::{Engine as _, engine::general_purpose::STANDARD};
    use std::net::Ipv4Addr;
    use std::sync::{Arc, Mutex};
    use zorva_core::{CompiledPacketRule, MeshNodeConfig};

    fn sample_map(device: DeviceId, self_ip: Ipv4Addr, peer_ip: Ipv4Addr) -> NetworkMapPayload {
        NetworkMapPayload {
            self_node: MeshNodeConfig {
                device_id: device,
                ipv4_cgnat: self_ip,
                ipv6_ula: None,
                wireguard_pubkey: "AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE=".to_owned(),
                endpoints: Vec::new(),
                advertised_subnets: Vec::new(),
                magic_dns_label: "ws-01".to_owned(),
            },
            peers: vec![MeshNodeConfig {
                device_id: DeviceId::new(),
                ipv4_cgnat: peer_ip,
                ipv6_ula: None,
                wireguard_pubkey: "AgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgI=".to_owned(),
                endpoints: vec!["203.0.113.20:51820".to_owned()],
                advertised_subnets: Vec::new(),
                magic_dns_label: "gw-01".to_owned(),
            }],
            dns_records: Vec::new(),
            ingress_rules: Vec::new(),
            packet_rules: vec![CompiledPacketRule {
                grant_id: "g-1".to_owned(),
                destination: peer_ip.to_string(),
                ports: vec!["tcp:443".to_owned()],
            }],
            compiled_at: chrono::Utc::now(),
        }
    }

    fn sample_management_peer(server_key: &str, endpoint: &str) -> ManagementPeerConfig {
        ManagementPeerConfig {
            server_public_key_b64: server_key.to_owned(),
            endpoint: endpoint.to_owned(),
            device_address: "100.64.0.2/32".to_owned(),
            management_endpoints: vec!["100.64.0.1:443".parse().unwrap()],
        }
    }

    #[derive(Default)]
    struct FakeMeshBackend {
        applied_peers: Mutex<Vec<Option<String>>>,
        bootstrap_restores: Mutex<usize>,
        fail_next_probe: Mutex<bool>,
    }

    impl MeshApplyBackend for Arc<FakeMeshBackend> {
        fn apply(
            &self,
            _key: &Path,
            _port: u16,
            map: &NetworkMapPayload,
            management: Option<&ManagementPeerConfig>,
        ) -> impl std::future::Future<Output = Result<MeshDataplaneStatus, String>> {
            self.applied_peers
                .lock()
                .unwrap()
                .push(management.map(|m| m.server_public_key_b64.clone()));
            std::future::ready(Ok(MeshDataplaneStatus {
                ipv4_cgnat: Some(map.self_node.ipv4_cgnat.to_string()),
                peer_count: u32::try_from(map.peers.len() + usize::from(management.is_some()))
                    .unwrap_or(u32::MAX),
                rule_count: u32::try_from(map.packet_rules.len()).unwrap_or(u32::MAX),
                compliant: true,
                management_path: if management.is_some() {
                    ManagementPathState::Active
                } else {
                    ManagementPathState::NotConfigured
                },
                notes: Vec::new(),
            }))
        }

        fn restore_bootstrap(
            &self,
            _signed: &SignedWireGuardBootstrap,
        ) -> impl std::future::Future<Output = Result<(), String>> {
            *self.bootstrap_restores.lock().unwrap() += 1;
            std::future::ready(Ok(()))
        }

        fn probe_management(
            &self,
            _origin: &str,
        ) -> impl std::future::Future<Output = Result<(), String>> {
            let mut fail = self.fail_next_probe.lock().unwrap();
            if *fail {
                *fail = false;
                return std::future::ready(Err("private /readyz unreachable".to_owned()));
            }
            std::future::ready(Ok(()))
        }
    }

    #[tokio::test]
    async fn pending_bootstrap_and_isolation_pause_mesh_updates_while_verified_bootstrap_is_allowed()
     {
        let state = ServiceState::new(&crate::ServiceConfig::default());
        let mut inner = state.inner.write().await;
        assert!(allow_mesh_update(&inner).is_ok());

        // Verified management bootstrap is now allowed to run mesh updates (preserving the peer).
        inner.management_bootstrap = Some(crate::tests::test_signed_bootstrap(inner.device.id));
        assert!(allow_mesh_update(&inner).is_ok());

        // Active host isolation pauses mesh updates.
        inner.isolation_active = true;
        assert!(
            allow_mesh_update(&inner)
                .unwrap_err()
                .contains("host isolation")
        );
        inner.isolation_active = false;

        // Pending (uncompleted) bootstrap handoff still pauses mesh updates.
        inner.pending_bootstrap = inner.management_bootstrap.take();
        assert!(
            allow_mesh_update(&inner)
                .unwrap_err()
                .contains("handoff is pending")
        );
        let device = inner.device.id;
        drop(inner);
        let ca = zorva_core::DeviceCa::generate().unwrap();
        let public = STANDARD
            .decode(state.identity_key.public_key_b64())
            .unwrap();
        let cert = ca.issue_client_cert(device, &public, 3600).unwrap();
        let key_dir =
            std::env::temp_dir().join(format!("zorva-mesh-blocked-{}", uuid::Uuid::new_v4()));
        let mut mesh = MeshRuntime::new("127.0.0.1:51820".parse().unwrap(), &key_dir, None);
        let error = sync(&state, "https://127.0.0.1", device, &cert, &mut mesh)
            .await
            .unwrap_err();
        assert!(error.contains("handoff is pending"));
        assert!(!mesh.key.exists());
    }

    #[tokio::test]
    async fn failed_management_probe_rolls_back_to_previous_verified_peer_or_bootstrap() {
        let device = DeviceId::new();
        let key_dir =
            std::env::temp_dir().join(format!("zorva-mesh-rollback-{}", uuid::Uuid::new_v4()));
        let mut mesh = MeshRuntime::new("127.0.0.1:51820".parse().unwrap(), &key_dir, None);
        let backend = Arc::new(FakeMeshBackend::default());
        let bootstrap = crate::tests::test_signed_bootstrap(device);

        let key = mesh.key.clone();
        // First attempt with no previous mesh config fails probe -> rolls back to bootstrap peer.
        *backend.fail_next_probe.lock().unwrap() = true;
        let first_mgmt = sample_management_peer(
            "AwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwM=",
            "203.0.113.5:51820",
        );
        let err = apply_and_verify_with_rollback(
            &backend,
            &mut mesh,
            MeshApplyInput {
                key: key.clone(),
                port: 51820,
                map: sample_map(
                    device,
                    Ipv4Addr::new(100, 64, 0, 2),
                    Ipv4Addr::new(100, 64, 0, 20),
                ),
                management: Some(first_mgmt.clone()),
                bootstrap: Some(bootstrap.clone()),
            },
            "https://100.64.0.1",
        )
        .await
        .unwrap_err();
        assert!(err.contains("verification failed"));
        assert_eq!(*backend.bootstrap_restores.lock().unwrap(), 1);
        assert!(mesh.last_verified.is_none());

        // Second attempt succeeds -> commits last_verified with first_mgmt.
        let ok_status = apply_and_verify_with_rollback(
            &backend,
            &mut mesh,
            MeshApplyInput {
                key: key.clone(),
                port: 51820,
                map: sample_map(
                    device,
                    Ipv4Addr::new(100, 64, 0, 2),
                    Ipv4Addr::new(100, 64, 0, 20),
                ),
                management: Some(first_mgmt.clone()),
                bootstrap: Some(bootstrap.clone()),
            },
            "https://100.64.0.1",
        )
        .await
        .expect("verified apply");
        assert_eq!(ok_status.management_path, ManagementPathState::Active);
        assert!(mesh.last_verified.is_some());

        // Replacement management peer fails probe -> rolls back to previous verified first_mgmt!
        *backend.fail_next_probe.lock().unwrap() = true;
        let replacement_mgmt = sample_management_peer(
            "BAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQ=",
            "203.0.113.9:51820",
        );
        let err = apply_and_verify_with_rollback(
            &backend,
            &mut mesh,
            MeshApplyInput {
                key,
                port: 51820,
                map: sample_map(
                    device,
                    Ipv4Addr::new(100, 64, 0, 2),
                    Ipv4Addr::new(100, 64, 0, 21),
                ),
                management: Some(replacement_mgmt),
                bootstrap: Some(bootstrap),
            },
            "https://100.64.0.1",
        )
        .await
        .unwrap_err();
        assert!(err.contains("verification failed"));
        let applied = backend.applied_peers.lock().unwrap();
        // Last applied key must be the rolled-back first_mgmt key.
        assert_eq!(
            applied.last().and_then(|k| k.as_deref()),
            Some(first_mgmt.server_public_key_b64.as_str())
        );
        // last_verified still holds the original verified management peer.
        assert_eq!(
            mesh.last_verified
                .as_ref()
                .and_then(|v| v.management.as_ref())
                .map(|m| m.server_public_key_b64.as_str()),
            Some(first_mgmt.server_public_key_b64.as_str())
        );
    }

    #[tokio::test]
    async fn local_mesh_status_reports_not_configured_active_and_degraded_management_path() {
        let state = ServiceState::new(&crate::ServiceConfig::default());
        assert_eq!(
            status(&state).await.management_path,
            ManagementPathState::NotConfigured
        );

        {
            let mut inner = state.inner.write().await;
            inner.management_bootstrap = Some(crate::tests::test_signed_bootstrap(inner.device.id));
            inner.device.status.facts.insert(
                "wireguard_bootstrap".to_owned(),
                "ready: https://100.64.0.1".to_owned(),
            );
        }
        assert_eq!(
            status(&state).await.management_path,
            ManagementPathState::Active
        );

        {
            let mut inner = state.inner.write().await;
            inner.device.status.facts.insert(
                "wireguard_bootstrap".to_owned(),
                "failed: tunnel timeout".to_owned(),
            );
        }
        let degraded = status(&state).await;
        assert_eq!(degraded.management_path, ManagementPathState::Degraded);
        assert!(
            degraded
                .notes
                .iter()
                .any(|note| note.contains("tunnel timeout"))
        );
    }

    #[tokio::test]
    #[cfg(target_os = "linux")]
    #[ignore = "requires disposable user, mount, and network namespaces with namespace-local sysfs, ip, nft, and dummy"]
    async fn shutdown_retains_bootstrap_interface_but_unenrollment_removes_it() {
        let parent = std::env::var_os("ZORVA_TEST_PARENT_NETNS").expect("parent netns");
        assert_ne!(
            std::path::PathBuf::from(parent),
            std::fs::read_link("/proc/self/ns/net").unwrap()
        );
        assert!(
            std::process::Command::new("ip")
                .args(["link", "add", "wg-mdm0", "type", "dummy"])
                .status()
                .unwrap()
                .success()
        );
        assert!(
            std::process::Command::new("ip")
                .args([
                    "link",
                    "set",
                    "dev",
                    "wg-mdm0",
                    "alias",
                    "zorva-managed-mesh"
                ])
                .status()
                .unwrap()
                .success()
        );
        let config = crate::ServiceConfig {
            mesh_endpoint: Some("127.0.0.1:51820".parse().unwrap()),
            state_path: Some(
                std::env::temp_dir().join(format!("zorva-shutdown-{}", uuid::Uuid::new_v4())),
            ),
            ..crate::ServiceConfig::default()
        };
        let state = ServiceState::new(&config);
        {
            let mut inner = state.inner.write().await;
            inner.device.enrollment = EnrollmentState::Enrolled;
            inner.management_bootstrap = Some(crate::tests::test_signed_bootstrap(inner.device.id));
        }
        clear(&state, true).await;
        assert!(std::path::Path::new("/sys/class/net/wg-mdm0").exists());
        {
            let mut inner = state.inner.write().await;
            inner.management_bootstrap = None;
            inner.device.enrollment = EnrollmentState::Revoked;
        }
        clear(&state, false).await;
        assert!(!std::path::Path::new("/sys/class/net/wg-mdm0").exists());
    }

    #[tokio::test]
    async fn certificate_issuance_requires_root_unix_credentials() {
        let state = ServiceState::new(&crate::ServiceConfig::default());
        let request = MeshCertRequest {
            device_id: state.inner.read().await.device.id,
            fqdn: "peer.mesh.internal".to_owned(),
            public_key_b64: String::new(),
            ttl_hours: None,
        };
        let result = issue_certificate(State(state), None, Json(request)).await;
        assert!(matches!(result, Err(StatusCode::FORBIDDEN)));
    }
}
