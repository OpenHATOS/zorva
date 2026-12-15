//! Agent lifecycle for the optional `WireGuard` mesh.

use std::net::SocketAddr;
use std::path::{Path, PathBuf};

use crate::auth::PeerConnectInfo;
use axum::{
    Extension, Json,
    extract::{ConnectInfo, State},
    http::StatusCode,
};
use zorva_core::{EnrollmentState, MeshCertRequest, MeshCertResponse};

use zorva_core::{ClientCertBundle, DeviceId, MeshRegisterRequest, SignedNetworkMap};

use crate::{ServiceState, device_http_client};
use zorva_core::MeshDataplaneStatus;
use zorva_mesh::{
    apply_network_map, magicdns::MeshDnsAnswers, relay::MeshRelay, remove_owned_interface,
    wireguard_public_key,
};

#[derive(Debug)]
pub(super) struct MeshRuntime {
    endpoint: SocketAddr,
    relay_url: Option<reqwest::Url>,
    relay: Option<MeshRelay>,
    key: PathBuf,
    stopped: bool,
    status: MeshDataplaneStatus,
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
        mesh.status.notes = vec![error];
    }
}

fn management_bootstrap_present(inner: &crate::InnerState) -> bool {
    inner.management_bootstrap.is_some() || inner.pending_bootstrap.is_some()
}

fn allow_mesh_update(inner: &crate::InnerState) -> Result<(), String> {
    if management_bootstrap_present(inner) {
        return Err(
            "mesh update paused: private management peer cannot yet be preserved".to_owned(),
        );
    }
    Ok(())
}

async fn sync(
    state: &ServiceState,
    url: &str,
    device: DeviceId,
    cert: &ClientCertBundle,
    mesh: &mut MeshRuntime,
) -> Result<(), String> {
    allow_mesh_update(&*state.inner.read().await)?;
    let path = mesh.key.clone();
    let wireguard_public_key = tokio::task::spawn_blocking(move || wireguard_public_key(&path))
        .await
        .map_err(|err| err.to_string())??;
    let http = device_http_client(state, Some(cert))
        .await
        .map_err(|err| err.to_string())?;
    let endpoint = format!("{url}/api/v1/mesh");
    let request = MeshRegisterRequest {
        device_id: device,
        wireguard_pubkey: wireguard_public_key.clone(),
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
        || map.payload.self_node.wireguard_pubkey != wireguard_public_key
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

    let current = state.inner.read().await;
    if current.api_url.as_deref() != Some(url)
        || current.device.id != device
        || current.client_cert.is_none()
        || current.device.enrollment != zorva_core::EnrollmentState::Enrolled
    {
        return Err("enrollment changed before the mesh map could be applied".to_owned());
    }
    allow_mesh_update(&current)?;
    let key = mesh.key.clone();
    let port = mesh.endpoint.port();
    let records = std::mem::take(&mut map.payload.dns_records);
    let applied = tokio::task::spawn_blocking(move || apply_network_map(&key, port, &map.payload))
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
    let current = state.inner.read().await;
    if stop
        && current.device.enrollment != EnrollmentState::Revoked
        && management_bootstrap_present(&current)
    {
        return;
    }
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

    #[tokio::test]
    async fn bootstrap_blocks_mesh_update() {
        let state = ServiceState::new(&crate::ServiceConfig::default());
        let mut inner = state.inner.write().await;
        assert!(allow_mesh_update(&inner).is_ok());
        inner.management_bootstrap = Some(crate::tests::test_signed_bootstrap(inner.device.id));
        assert!(
            allow_mesh_update(&inner)
                .unwrap_err()
                .contains("private management peer")
        );
        inner.pending_bootstrap = inner.management_bootstrap.take();
        assert!(allow_mesh_update(&inner).is_err());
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
        assert!(error.contains("private management peer"));
        assert!(!mesh.key.exists());
        let mut inner = state.inner.write().await;
        inner.pending_bootstrap = None;
        assert!(allow_mesh_update(&inner).is_ok());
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
