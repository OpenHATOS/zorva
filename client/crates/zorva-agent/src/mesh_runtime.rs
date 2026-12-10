//! Agent lifecycle for the optional `WireGuard` mesh.

use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

use crate::auth::PeerConnectInfo;
use axum::{
    Extension, Json,
    extract::{ConnectInfo, State},
    http::StatusCode,
};
use zorva_core::{EnrollmentState, MeshCertRequest, MeshCertResponse};

use zorva_core::{
    ClientCertBundle, DeviceId, MeshRegisterRequest, NetworkMapPayload, SignedNetworkMap,
};

use crate::mesh::{
    MESH_INTERFACE_NAME, MeshDataplaneExecutor, MeshDataplaneStatus, SystemMeshDataplaneExecutor,
    clear_mesh_chains, reconcile_mesh_dataplane,
};
use crate::{ServiceState, device_http_client};

const OWNER: &str = "zorva-managed-mesh";

#[derive(Debug)]
pub(super) struct MeshRuntime {
    endpoint: SocketAddr,
    relay_url: Option<reqwest::Url>,
    relay: Option<crate::mesh_relay::MeshRelay>,
    key: PathBuf,
    stopped: bool,
    status: MeshDataplaneStatus,
    pub(super) dns: std::sync::Arc<crate::magicdns::MeshDnsAnswers>,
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

pub(super) async fn status(state: &ServiceState) -> MeshDataplaneStatus {
    match &state.mesh {
        Some(mesh) => mesh.lock().await.status.clone(),
        None => MeshDataplaneStatus::default(),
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
        mesh.status.notes = vec![error];
    }
}

async fn sync(
    state: &ServiceState,
    url: &str,
    device: DeviceId,
    cert: &ClientCertBundle,
    mesh: &mut MeshRuntime,
) -> Result<(), String> {
    let path = mesh.key.clone();
    let public_key = tokio::task::spawn_blocking(move || public_key(&path))
        .await
        .map_err(|err| err.to_string())??;
    let http = device_http_client(state, Some(cert))
        .await
        .map_err(|err| err.to_string())?;
    let endpoint = format!("{url}/api/v1/mesh");
    let request = MeshRegisterRequest {
        device_id: device,
        wireguard_pubkey: public_key.clone(),
        endpoints: vec![mesh.endpoint.to_string()],
        advertised_subnets: Vec::new(),
        magic_dns_label: None,
    };
    http.post(format!("{endpoint}/register"))
        .json(&request)
        .send()
        .await
        .and_then(reqwest::Response::error_for_status)
        .map_err(|err| err.to_string())?;
    let mut map: SignedNetworkMap = http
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
        || map.payload.self_node.wireguard_pubkey != public_key
    {
        return Err("signed mesh map has a different local identity".to_owned());
    }
    map.payload
        .self_node
        .validate()
        .map_err(|err| err.to_string())?;

    let bridge = if let Some(origin) = &mesh.relay_url {
        let relay = crate::management_http_builder(state.management_ca.as_ref())
            .https_only(true)
            .build()
            .map_err(|err| err.to_string())?;
        mesh.relay = None;
        Some(
            crate::mesh_relay::MeshRelay::start(
                relay,
                origin,
                http,
                format!("{endpoint}/relay-ticket/{device}"),
                public_key,
                mesh.endpoint.port(),
                &mut map.payload.peers,
            )
            .await?,
        )
    } else {
        None
    };

    let current = state.inner.read().await;
    if current.api_url.as_deref() != Some(url)
        || current.device.id != device
        || current.client_cert.is_none()
        || current.device.enrollment != zorva_core::EnrollmentState::Enrolled
    {
        return Err("enrollment changed before the mesh map could be applied".to_owned());
    }
    let key = mesh.key.clone();
    let port = mesh.endpoint.port();
    let records = std::mem::take(&mut map.payload.dns_records);
    let applied = tokio::task::spawn_blocking(move || apply(&key, port, &map.payload))
        .await
        .map_err(|err| err.to_string())?;
    drop(current);
    match applied {
        Ok(status) => {
            mesh.status = status;
            mesh.relay = bridge;
            mesh.dns.replace(&records);
        }
        Err(err) => {
            mesh.dns.replace(&[]);
            return Err(err);
        }
    }
    Ok(())
}

pub(super) async fn clear(state: &ServiceState, stop: bool) {
    let Some(mesh) = &state.mesh else { return };
    let mut mesh = mesh.lock().await;
    mesh.stopped |= stop;
    mesh.relay = None;
    mesh.dns.replace(&[]);
    match tokio::task::spawn_blocking(remove_owned_interface).await {
        Ok(Ok(())) => mesh.status = MeshDataplaneStatus::default(),
        Ok(Err(error)) => tracing::warn!(%error, "could not remove mesh interface"),
        Err(error) => tracing::warn!(%error, "mesh cleanup task failed"),
    }
}

#[cfg(unix)]
fn public_key(path: &Path) -> Result<String, String> {
    use std::io::Write as _;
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
    let key = std::fs::File::open(path).map_err(|err| err.to_string())?;
    let output = run(Command::new("wg").arg("pubkey").stdin(Stdio::from(key)))?;
    String::from_utf8(output)
        .map(|key| key.trim().to_owned())
        .map_err(|err| err.to_string())
}

#[cfg(not(unix))]
fn public_key(_path: &Path) -> Result<String, String> {
    Err("the mesh requires Linux".to_owned())
}

fn interface_alias() -> std::io::Result<String> {
    std::fs::read_to_string(format!("/sys/class/net/{MESH_INTERFACE_NAME}/ifalias"))
}

fn apply(key: &Path, port: u16, map: &NetworkMapPayload) -> Result<MeshDataplaneStatus, String> {
    match interface_alias() {
        Ok(alias) if alias.trim() == OWNER => {}
        Ok(_) => return Err("the mesh interface name is already in use".to_owned()),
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
        }
        Err(err) => return Err(err.to_string()),
    }
    match configure(key, port, map) {
        Ok(status) => Ok(status),
        Err(error) => {
            if let Err(cleanup) = remove_owned_interface() {
                tracing::warn!(%cleanup, "mesh cleanup after configuration failure failed");
            }
            Err(error)
        }
    }
}

pub(super) fn configure(
    key: &Path,
    port: u16,
    map: &NetworkMapPayload,
) -> Result<MeshDataplaneStatus, String> {
    let status = reconcile_mesh_dataplane(&SystemMeshDataplaneExecutor, map);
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
    for peer in &map.peers {
        add_route(&format!("{}/32", peer.ipv4_cgnat))?;
        if let Some(ipv6) = peer.ipv6_ula {
            add_route(&format!("{ipv6}/128"))?;
        }
        for subnet in &peer.advertised_subnets {
            add_route(subnet)?;
        }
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

fn remove_owned_interface() -> Result<(), String> {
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
    let output = command.output().map_err(|err| err.to_string())?;
    if output.status.success() {
        Ok(output.stdout)
    } else {
        Err(format!(
            "{} failed: {}",
            command.get_program().to_string_lossy(),
            String::from_utf8_lossy(&output.stderr).trim()
        ))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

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
