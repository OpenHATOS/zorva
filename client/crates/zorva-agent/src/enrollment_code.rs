use axum::{
    Extension, Json,
    extract::{ConnectInfo, State},
    http::StatusCode,
    response::{IntoResponse, Response},
};
use base64::{Engine as _, engine::general_purpose::STANDARD};
use zorva_core::{
    ClientCertBundle, CsrEnrollRequest, CsrEnrollResponse, EnrollmentCodeBundle, PolicyKeyRing,
    ProblemDetails, verify_ca_pin_sha256,
};
use zorva_ipc::LocalServiceStatus;

use crate::{PeerConnectInfo, PolkitAction, ServiceState, authorize_mutation};

pub(crate) async fn enroll(
    State(state): State<ServiceState>,
    peer: Option<Extension<ConnectInfo<PeerConnectInfo>>>,
    Json(bundle): Json<EnrollmentCodeBundle>,
) -> Response {
    if let Err(response) = authorize_mutation(&state, peer, PolkitAction::Enroll).await {
        return response.into_response();
    }
    enroll_bundle(&state, bundle, ManagerRule::RequireUnenrolled, None).await
}

/// Which manager a code may enrol the device with.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum ManagerRule {
    /// The device must have no manager. Used by the HTTP API.
    RequireUnenrolled,
    /// The device may have no manager, or the same manager again. A different manager is
    /// refused until the device is unenrolled locally. Used by the Windows mailbox.
    #[cfg(any(windows, test))]
    SameManagerOnly,
}

/// Returns the reason a code may not enrol the device, or `None` when it may.
pub(crate) fn manager_conflict(
    current: Option<&str>,
    origin: &str,
    rule: ManagerRule,
) -> Option<String> {
    match (rule, current?, origin) {
        (ManagerRule::RequireUnenrolled, _, _) => {
            Some("A management server is already configured.".to_owned())
        }
        #[cfg(any(windows, test))]
        (ManagerRule::SameManagerOnly, current, origin)
            if current.trim_end_matches('/') == origin =>
        {
            None
        }
        #[cfg(any(windows, test))]
        (ManagerRule::SameManagerOnly, _, _) => Some(
            "This device is enrolled with another management server. Switching servers needs \
             local unenrolment, which this Windows release does not provide."
                .to_owned(),
        ),
    }
}

/// Validates an enrollment origin and returns it without a trailing slash.
///
/// # Errors
///
/// Returns the reason when the origin is not an HTTPS server origin.
pub(crate) fn validated_enrollment_origin(api_url: &str) -> Result<String, String> {
    let url = reqwest::Url::parse(api_url.trim())
        .map_err(|_| "Invalid enrollment server URL.".to_owned())?;
    if url.scheme() != "https"
        || url.host_str().is_none()
        || !url.username().is_empty()
        || url.password().is_some()
        || url.query().is_some()
        || url.fragment().is_some()
        || url.path() != "/"
    {
        return Err("The enrollment code must use an HTTPS server origin.".to_owned());
    }
    Ok(url.as_str().trim_end_matches('/').to_owned())
}

/// Asks the manager what the code will do. The code is not used.
///
/// The CA pin is checked before the code is sent. The returned origin is the one in the
/// code, not the one the server reports, so the administrator reviews what the code names.
///
/// # Errors
///
/// Returns a reason when the origin is invalid, the server cannot be reached, the CA pin
/// does not match, or the server refuses the code.
#[cfg(any(windows, test))]
pub(crate) async fn fetch_preview(
    state: &ServiceState,
    bundle: &EnrollmentCodeBundle,
) -> Result<zorva_core::EnrollmentPreview, String> {
    let api_url = validated_enrollment_origin(&bundle.api_url)?;
    let unavailable = "Could not contact the enrollment server.".to_owned();
    let ca = state
        .http
        .get(format!("{api_url}/api/v1/ca.pem"))
        .send()
        .await
        .and_then(reqwest::Response::error_for_status)
        .map_err(|_| unavailable.clone())?
        .text()
        .await
        .map_err(|_| unavailable.clone())?;
    if !matches_pin(&ca, &bundle.ca_fingerprint_sha256) {
        return Err("The enrollment CA fingerprint does not match.".to_owned());
    }
    let response = state
        .http
        .post(format!("{api_url}/api/v1/enroll/preview"))
        .json(&zorva_core::EnrollmentPreviewRequest {
            token: bundle.token.clone(),
            ca_fingerprint_sha256: bundle.ca_fingerprint_sha256.clone(),
        })
        .send()
        .await
        .map_err(|_| unavailable)?;
    if !response.status().is_success() {
        return Err(format!(
            "The server did not accept the enrollment code (HTTP {}).",
            response.status().as_u16()
        ));
    }
    let mut preview = response
        .json::<zorva_core::EnrollmentPreview>()
        .await
        .map_err(|_| "The server returned an unreadable enrollment preview.".to_owned())?;
    let mut trusted: Vec<_> = bundle
        .trusted_policy_keys
        .iter()
        .map(|key| key.key_id.clone())
        .collect();
    trusted.sort();
    preview.policy_key_ids.sort();
    if trusted.is_empty()
        || trusted != preview.policy_key_ids
        || PolicyKeyRing::from_keys(&bundle.trusted_policy_keys).is_err()
    {
        return Err("The manager's policy keys do not match the enrollment code.".to_owned());
    }
    // Display the CA pin we actually checked, not an unverified response field.
    preview
        .ca_fingerprint_sha256
        .clone_from(&bundle.ca_fingerprint_sha256);
    preview.manager_origin = api_url;
    Ok(preview)
}

/// Enrolls with an already validated bundle. The caller has checked who may enrol.
pub(crate) async fn enroll_bundle(
    state: &ServiceState,
    bundle: EnrollmentCodeBundle,
    rule: ManagerRule,
    reviewed: Option<&str>,
) -> Response {
    let api_url = match validated_enrollment_origin(&bundle.api_url) {
        Ok(url) => url,
        Err(detail) => return error(StatusCode::BAD_REQUEST, detail),
    };
    let _enrollment = state.enrollment_lock.lock().await;
    let csr = {
        let guard = state.inner.read().await;
        if guard.isolation_active {
            return crate::isolation_configuration_conflict();
        }
        if let (Some(pending), None) = (guard.pending_bootstrap.clone(), guard.api_url.as_ref()) {
            let keys = guard.code_policy_keys.clone();
            drop(guard);
            return retry_pending_bootstrap(state, &pending, &keys).await;
        }
        if let Some(detail) = manager_conflict(guard.api_url.as_deref(), &api_url, rule) {
            return error(StatusCode::CONFLICT, detail);
        }
        let wireguard_pubkey_b64 = state.enrollment_wireguard_public_key();
        let wireguard_key_signature_b64 = match &wireguard_pubkey_b64 {
            Some(key) => match state
                .identity_key
                .sign_wireguard_binding(guard.device.id, key)
            {
                Ok(signature) => Some(signature),
                Err(_) => {
                    return error(
                        StatusCode::INTERNAL_SERVER_ERROR,
                        "Could not sign the WireGuard public key.",
                    );
                }
            },
            None => None,
        };
        CsrEnrollRequest {
            hostname: guard.device.hostname.clone(),
            platform: guard.device.platform,
            form_factor: guard.device.form_factor,
            csr: state.identity_key.sign_csr(guard.device.id),
            wireguard_pubkey_b64,
            wireguard_key_signature_b64,
        }
    };
    if bundle.trusted_policy_keys.is_empty()
        || PolicyKeyRing::from_keys(&bundle.trusted_policy_keys).is_err()
    {
        return error(
            StatusCode::BAD_REQUEST,
            "The enrollment code must contain valid policy keys.",
        );
    }
    if csr.wireguard_pubkey_b64.is_some()
        && !state
            .identity_store
            .as_ref()
            .is_some_and(|store| store.contains_key(&state.identity_key))
    {
        return error(
            StatusCode::INTERNAL_SERVER_ERROR,
            "The device identity is not safely stored; enrollment was not attempted.",
        );
    }
    let enrolled = match request_certificate(state, &api_url, &bundle, &csr, reviewed).await {
        Ok(enrolled) => enrolled,
        Err((status, detail)) => return error(status, detail),
    };
    if let Err(response) = stage_if_needed(state, &bundle, &enrolled).await {
        return response;
    }
    let bootstrap = apply_bootstrap(state, &bundle, &enrolled).await;
    finish_enrollment(state, bundle, enrolled, bootstrap, &api_url).await
}

pub(super) async fn finish_enrollment(
    state: &ServiceState,
    bundle: EnrollmentCodeBundle,
    enrolled: CsrEnrollResponse,
    bootstrap: Result<Option<String>, String>,
    api_url: &str,
) -> Response {
    let completed_bootstrap = if matches!(&bootstrap, Ok(Some(_))) {
        enrolled.wireguard_bootstrap.clone()
    } else {
        None
    };
    let mut guard = state.inner.write().await;
    if guard.isolation_active {
        return crate::isolation_configuration_conflict();
    }
    if enrolled.wireguard_bootstrap.is_none()
        && let Err(detail) = persist_certificate(state, &enrolled.certificate)
    {
        return error(StatusCode::INTERNAL_SERVER_ERROR, detail);
    }
    let (url, fact) = bootstrap_state(&bootstrap, api_url);
    guard.api_url = url;
    // A new certificate and policy-key set must be followed by a verified sync.
    guard.last_sync = None;
    guard.management_bootstrap = if matches!(&bootstrap, Ok(Some(_))) {
        enrolled.wireguard_bootstrap.clone()
    } else {
        None
    };
    guard.pending_bootstrap = match &bootstrap {
        Err(_) => enrolled.wireguard_bootstrap.clone(),
        Ok(_) => None,
    };
    guard
        .device
        .status
        .facts
        .insert("wireguard_bootstrap".to_owned(), fact);
    guard.enrollment_token = None;
    guard.code_policy_keys = bundle.trusted_policy_keys;
    guard.device.enrollment = enrolled.enrollment;
    guard.device.status.facts.insert(
        "cert_serial".to_owned(),
        enrolled.certificate.serial_hex.clone(),
    );
    guard.client_cert = Some(enrolled.certificate);
    let snapshot = LocalServiceStatus {
        device: guard.device.clone(),
        api_url: guard.api_url.clone(),
        last_sync: guard.last_sync,
        telemetry_spool_limit_bytes: None,
        deep_scan: None,
    };
    drop(guard);
    #[cfg(target_os = "linux")]
    if let Some(runtime) = &state.telemetry_runtime
        && let Err(error) = runtime.refresh(state, false).await
    {
        tracing::warn!(%error, "could not stop telemetry during code enrollment");
    }
    if let Some(signed) = &completed_bootstrap {
        if let Err(detail) = persist_completed_handoff(state, signed).await {
            return error(StatusCode::INTERNAL_SERVER_ERROR, detail);
        }
    } else {
        state.persist_current().await;
    }
    if let Err(detail) = bootstrap {
        return error(
            StatusCode::BAD_GATEWAY,
            format!("The WireGuard bootstrap failed; retry enrollment: {detail}"),
        );
    }
    (StatusCode::OK, Json(snapshot)).into_response()
}

async fn persist_completed_handoff(
    state: &ServiceState,
    signed: &zorva_core::enrollment::SignedWireGuardBootstrap,
) -> Result<(), &'static str> {
    if let Err(error) = state.persist_state_checked(true).await {
        tracing::warn!(%error, "could not save completed management handoff");
        let mut guard = state.inner.write().await;
        if guard.management_bootstrap.as_ref() == Some(signed) {
            guard.api_url = None;
            guard.pending_bootstrap = Some(signed.clone());
            guard.management_bootstrap = None;
            guard.device.status.facts.insert(
                "wireguard_bootstrap".to_owned(),
                "failed: could not save completed handoff".to_owned(),
            );
        }
        return Err("Could not save the completed handoff; retry enrollment.");
    }
    Ok(())
}

async fn stage_if_needed(
    state: &ServiceState,
    bundle: &EnrollmentCodeBundle,
    enrolled: &CsrEnrollResponse,
) -> Result<(), Response> {
    if enrolled.wireguard_bootstrap.is_some() {
        stage_pending_bootstrap(state, bundle, enrolled)
            .await
            .map_err(|detail| error(StatusCode::INTERNAL_SERVER_ERROR, &detail))?;
        if state.inner.read().await.isolation_active {
            return Err(crate::isolation_configuration_conflict());
        }
    }
    Ok(())
}

/// Saves the consumed enrollment response before a potentially long handoff.
pub(super) async fn stage_pending_bootstrap(
    state: &ServiceState,
    bundle: &EnrollmentCodeBundle,
    enrolled: &CsrEnrollResponse,
) -> Result<(), String> {
    if state.state_path.is_none() || state.identity_store.is_none() {
        return Err("A state path is required to save the pending WireGuard bootstrap.".to_owned());
    }
    if !state
        .identity_store
        .as_ref()
        .is_some_and(|store| store.contains_key(&state.identity_key))
    {
        return Err("The device identity is not safely stored.".to_owned());
    }
    persist_certificate(state, &enrolled.certificate).map_err(str::to_owned)?;
    {
        let mut guard = state.inner.write().await;
        guard.api_url = None;
        guard.last_sync = None;
        guard
            .pending_bootstrap
            .clone_from(&enrolled.wireguard_bootstrap);
        guard.management_bootstrap = None;
        guard
            .code_policy_keys
            .clone_from(&bundle.trusted_policy_keys);
        guard.enrollment_token = None;
        guard.device.enrollment = enrolled.enrollment;
        guard.device.status.facts.insert(
            "wireguard_bootstrap".to_owned(),
            "pending: private management handoff".to_owned(),
        );
        guard.device.status.facts.insert(
            "cert_serial".to_owned(),
            enrolled.certificate.serial_hex.clone(),
        );
        guard.client_cert = Some(enrolled.certificate.clone());
    }
    #[cfg(target_os = "linux")]
    if let Some(runtime) = &state.telemetry_runtime
        && let Err(error) = runtime.refresh(state, false).await
    {
        tracing::warn!(%error, "could not stop telemetry during enrollment handoff");
    }
    state.persist_state_checked(true).await.map_err(|error| {
        tracing::warn!(%error, "could not save pending enrollment bootstrap");
        "Could not save the pending enrollment; retry while the agent is running.".to_owned()
    })
}

/// Verifies the signed bootstrap, brings up the first peer, and probes the
/// private endpoint. Returns the private URL only when every step succeeds.
async fn apply_bootstrap(
    state: &ServiceState,
    bundle: &EnrollmentCodeBundle,
    enrolled: &CsrEnrollResponse,
) -> Result<Option<String>, String> {
    let Some(signed) = &enrolled.wireguard_bootstrap else {
        return Ok(None);
    };
    let ring = PolicyKeyRing::from_keys(&bundle.trusted_policy_keys)
        .map_err(|err| format!("policy keys: {err}"))?;
    zorva_core::enrollment::verify_wireguard_bootstrap(&ring, signed)
        .map_err(|err| format!("signature: {err}"))?;
    private_ready_url(&signed.payload.private_management_url)?;
    apply_signed_bootstrap(state, signed).await?;
    probe_private_endpoint(
        state,
        &enrolled.certificate,
        &signed.payload.private_management_url,
    )
    .await?;
    Ok(Some(
        signed
            .payload
            .private_management_url
            .trim_end_matches('/')
            .to_owned(),
    ))
}

/// Retries a pending bootstrap without redeeming the enrollment code again.
async fn retry_pending_bootstrap(
    state: &ServiceState,
    pending: &zorva_core::enrollment::SignedWireGuardBootstrap,
    keys: &[zorva_core::TrustedPolicyKey],
) -> Response {
    let Ok(ring) = PolicyKeyRing::from_keys(keys) else {
        return error(
            StatusCode::BAD_REQUEST,
            "The enrolled device has no policy keys.",
        );
    };
    if let Err(detail) = zorva_core::enrollment::verify_wireguard_bootstrap(&ring, pending) {
        let message = format!("The pending bootstrap is not valid: {detail}");
        return error(StatusCode::BAD_REQUEST, &message);
    }
    if let Err(detail) = state.persist_state_checked(true).await {
        tracing::warn!(%detail, "could not persist pending enrollment before retry");
        return error(
            StatusCode::INTERNAL_SERVER_ERROR,
            "Could not save the pending enrollment; retry while the agent is running.",
        );
    }
    let certificate = state.inner.read().await.client_cert.clone();
    let result = async {
        let certificate =
            certificate.ok_or_else(|| "the device certificate is unavailable".to_owned())?;
        private_ready_url(&pending.payload.private_management_url)?;
        apply_signed_bootstrap(state, pending).await?;
        probe_private_endpoint(state, &certificate, &pending.payload.private_management_url).await
    }
    .await;
    match result {
        Ok(()) => {
            let mut guard = state.inner.write().await;
            guard.api_url = Some(
                pending
                    .payload
                    .private_management_url
                    .trim_end_matches('/')
                    .to_owned(),
            );
            guard.pending_bootstrap = None;
            guard.management_bootstrap = Some(pending.clone());
            guard.device.status.facts.insert(
                "wireguard_bootstrap".to_owned(),
                format!("ready: {}", pending.payload.private_management_url),
            );
            let snapshot = LocalServiceStatus {
                device: guard.device.clone(),
                api_url: guard.api_url.clone(),
                last_sync: guard.last_sync,
                telemetry_spool_limit_bytes: None,
                deep_scan: None,
            };
            drop(guard);
            if let Err(detail) = persist_completed_handoff(state, pending).await {
                return error(StatusCode::INTERNAL_SERVER_ERROR, detail);
            }
            (StatusCode::OK, Json(snapshot)).into_response()
        }
        Err(detail) => {
            let message = format!("The WireGuard bootstrap still fails: {detail}");
            error(StatusCode::BAD_GATEWAY, &message)
        }
    }
}

/// Recreates a missing management interface before sync without changing an
/// existing interface, route, or firewall. A later sync retries a failed restore.
pub(super) async fn recover_management_bootstrap(
    state: &ServiceState,
    origin: &str,
    certificate: &ClientCertBundle,
) {
    let _recovery = state.bootstrap_recovery_lock.lock().await;
    let (signed, keys, device_id) = {
        let guard = state.inner.read().await;
        let Some(signed) = guard.management_bootstrap.clone() else {
            return;
        };
        if guard.api_url.as_deref() != Some(origin)
            || guard.device.enrollment == zorva_core::EnrollmentState::Revoked
        {
            return;
        }
        (signed, guard.code_policy_keys.clone(), guard.device.id)
    };
    let result = async {
        let ring = PolicyKeyRing::from_keys(&keys).map_err(|err| format!("policy keys: {err}"))?;
        zorva_core::enrollment::verify_wireguard_bootstrap(&ring, &signed)
            .map_err(|err| format!("signature: {err}"))?;
        if signed.payload.device_id != device_id
            || signed.payload.private_management_url.trim_end_matches('/') != origin
        {
            return Err("saved bootstrap identity or origin changed".to_owned());
        }
        private_ready_url(origin)?;
        let key = state
            .state_path
            .as_ref()
            .map(|path| path.with_extension("mesh.key"))
            .ok_or_else(|| "the agent has no state path for the WireGuard key".to_owned())?;
        let key_for_check = key.clone();
        let public = tokio::task::spawn_blocking(move || {
            zorva_mesh::wireguard_existing_public_key(&key_for_check)
        })
        .await
        .map_err(|err| err.to_string())??;
        if public != signed.payload.device_public_key_b64 {
            return Err("saved bootstrap names a different device key".to_owned());
        }
        let current = state.inner.clone().read_owned().await;
        let isolated = current.isolation_active;
        let needs_revalidation = current
            .device
            .status
            .facts
            .get("wireguard_bootstrap")
            .is_none_or(|fact| !fact.starts_with("ready:"));
        if current.api_url.as_deref() != Some(origin)
            || current.device.id != device_id
            || current.device.enrollment == zorva_core::EnrollmentState::Revoked
            || current.management_bootstrap.as_ref() != Some(&signed)
        {
            return Err("enrollment changed before management recovery".to_owned());
        }
        let payload = signed.payload.clone();
        // `restore_bootstrap_peer` never modifies nftables, so active host isolation
        // chains in `table inet zorva` remain intact during management recovery.
        let created = tokio::task::spawn_blocking(move || {
            // Keep the state read lock until the blocking operation has finished,
            // including if its async caller is cancelled.
            let _current = current;
            zorva_mesh::restore_bootstrap_peer(
                &key,
                &payload.address,
                &payload.server_public_key_b64,
                &payload.endpoint,
            )
        })
        .await
        .map_err(|err| err.to_string())??;
        if created {
            probe_private_endpoint(state, certificate, origin).await?;
            Ok(if isolated {
                "ready: restored private management peer (host isolation preserved)".to_owned()
            } else {
                "ready: restored private management peer".to_owned()
            })
        } else if needs_revalidation {
            probe_private_endpoint(state, certificate, origin).await?;
            Ok(format!("ready: {origin}"))
        } else {
            Ok(format!("ready: {origin}"))
        }
    }
    .await;
    let mut guard = state.inner.write().await;
    if guard.api_url.as_deref() == Some(origin)
        && guard.management_bootstrap.as_ref() == Some(&signed)
    {
        let fact = match result {
            Ok(fact) => fact,
            Err(error) => {
                tracing::warn!(%error, "could not restore private management peer");
                format!("failed: {error}")
            }
        };
        guard
            .device
            .status
            .facts
            .insert("wireguard_bootstrap".to_owned(), fact);
    }
}

fn private_ready_url(origin: &str) -> Result<reqwest::Url, String> {
    let mut url =
        reqwest::Url::parse(origin).map_err(|_| "invalid private management origin".to_owned())?;
    if url.scheme() != "https"
        || url.host_str().is_none()
        || !url.username().is_empty()
        || url.password().is_some()
        || url.query().is_some()
        || url.fragment().is_some()
        || url.path() != "/"
    {
        return Err("private management URL must be an HTTPS origin".to_owned());
    }
    url.set_path("/readyz");
    Ok(url)
}

#[cfg(any(target_os = "linux", windows, test))]
pub(super) async fn probe_private_with_client(
    client: &reqwest::Client,
    origin: &str,
) -> Result<(), String> {
    let url = private_ready_url(origin)?;
    let response = client.get(url).send().await.map_err(|_| {
        "private management endpoint is unreachable or its TLS certificate is invalid".to_owned()
    })?;
    if response.status() != StatusCode::OK {
        return Err(format!(
            "private management readiness returned HTTP {}",
            response.status()
        ));
    }
    Ok(())
}

#[cfg(target_os = "linux")]
pub(super) async fn probe_private_endpoint(
    state: &ServiceState,
    certificate: &ClientCertBundle,
    origin: &str,
) -> Result<(), String> {
    let pem = format!(
        "{}\n{}",
        certificate.cert_pem,
        state.identity_key.pkcs8_pem()
    );
    let identity = reqwest::Identity::from_pem(pem.as_bytes())
        .map_err(|_| "invalid device TLS identity".to_owned())?;
    let client = crate::management_http_builder(state.management_ca.as_ref())
        .no_proxy()
        .timeout(std::time::Duration::from_secs(10))
        .identity(identity)
        .interface(zorva_mesh::MESH_INTERFACE_NAME)
        .build()
        .map_err(|_| "could not initialize private management TLS".to_owned())?;
    probe_private_with_client(&client, origin).await
}

#[cfg(windows)]
pub(super) async fn probe_private_endpoint(
    state: &ServiceState,
    certificate: &ClientCertBundle,
    origin: &str,
) -> Result<(), String> {
    let pem = format!(
        "{}\n{}",
        certificate.cert_pem,
        state.identity_key.pkcs8_pem()
    );
    let identity = reqwest::Identity::from_pem(pem.as_bytes())
        .map_err(|_| "invalid device TLS identity".to_owned())?;
    let client = crate::management_http_builder(state.management_ca.as_ref())
        .no_proxy()
        .timeout(std::time::Duration::from_secs(10))
        .identity(identity)
        .build()
        .map_err(|_| "could not initialize private management TLS".to_owned())?;
    probe_private_with_client(&client, origin).await
}

#[cfg(not(any(target_os = "linux", windows)))]
pub(super) async fn probe_private_endpoint(
    _state: &ServiceState,
    _certificate: &ClientCertBundle,
    _origin: &str,
) -> Result<(), String> {
    Err("WireGuard bootstrap probing is only supported on Linux and Windows".to_owned())
}

/// Verifies the signed bootstrap, applies the peer, and returns the private origin.
pub(super) async fn apply_signed_bootstrap(
    state: &ServiceState,
    signed: &zorva_core::enrollment::SignedWireGuardBootstrap,
) -> Result<(), String> {
    let payload = &signed.payload;
    let device_id = state.inner.read().await.device.id;
    if payload.device_id != device_id {
        return Err("bootstrap names a different device".to_owned());
    }
    let Some(public_key) = state.enrollment_wireguard_public_key() else {
        return Err("the agent has no WireGuard key".to_owned());
    };
    if payload.device_public_key_b64 != public_key {
        return Err("bootstrap names a different device key".to_owned());
    }
    let server_key = payload.server_public_key_b64.clone();
    let endpoint = payload.endpoint.clone();
    let address = payload.address.clone();
    let key = state
        .state_path
        .as_ref()
        .map(|path| path.with_extension("mesh.key"))
        .ok_or_else(|| "the agent has no state path for the WireGuard key".to_owned())?;
    tokio::task::spawn_blocking(move || {
        zorva_mesh::apply_bootstrap_peer(&key, &address, &server_key, &endpoint)
    })
    .await
    .map_err(|err| err.to_string())?
}

async fn request_certificate(
    state: &ServiceState,
    api_url: &str,
    bundle: &EnrollmentCodeBundle,
    csr: &CsrEnrollRequest,
    reviewed: Option<&str>,
) -> Result<CsrEnrollResponse, (StatusCode, &'static str)> {
    let unavailable = (
        StatusCode::BAD_GATEWAY,
        "Could not contact the enrollment server.",
    );
    let response = state
        .http
        .get(format!("{api_url}/api/v1/ca.pem"))
        .send()
        .await
        .and_then(reqwest::Response::error_for_status)
        .map_err(|_| unavailable)?;
    let ca = response.text().await.map_err(|_| unavailable)?;
    let mismatch = (
        StatusCode::FORBIDDEN,
        "The enrollment CA fingerprint does not match.",
    );
    if !matches_pin(&ca, &bundle.ca_fingerprint_sha256) {
        return Err(mismatch);
    }
    let mut request = state.http.post(format!("{api_url}/api/v1/enroll/csr"));
    if let Some(fingerprint) = reviewed {
        request = request.header("x-enrollment-policy", fingerprint);
    }
    let response = request
        .header("x-enrollment-ca-pin", &bundle.ca_fingerprint_sha256)
        .header("x-enrollment-token", &bundle.token)
        .json(csr)
        .send()
        .await
        .map_err(|_| unavailable)?;
    if !response.status().is_success() {
        return Err((
            response.status(),
            "The server rejected the enrollment code.",
        ));
    }
    let enrolled = response
        .json::<CsrEnrollResponse>()
        .await
        .map_err(|_| unavailable)?;
    if !matches_pin(
        &enrolled.certificate.ca_cert_pem,
        &bundle.ca_fingerprint_sha256,
    ) {
        return Err(mismatch);
    }
    Ok(enrolled)
}

fn matches_pin(pem: &str, fingerprint: &str) -> bool {
    let pem = pem.trim();
    let Some(encoded) = pem
        .strip_prefix("-----BEGIN CERTIFICATE-----")
        .and_then(|pem| pem.strip_suffix("-----END CERTIFICATE-----"))
    else {
        return false;
    };
    let encoded: String = encoded.split_ascii_whitespace().collect();
    STANDARD
        .decode(encoded)
        .is_ok_and(|der| verify_ca_pin_sha256(&der, fingerprint).is_ok())
}

fn persist_certificate(
    state: &ServiceState,
    certificate: &ClientCertBundle,
) -> Result<(), &'static str> {
    if let Some(store) = &state.identity_store {
        store
            .store_cert(Some(certificate))
            .map_err(|_| "Could not save the enrolled device certificate.")?;
    }
    Ok(())
}

/// Returns the sync origin and the status fact for an enrollment bootstrap.
///
/// A failed bootstrap keeps no sync origin, because the enrollment-only
/// origin answers sync requests with 404 and the device must stay retryable.
fn bootstrap_state(
    outcome: &Result<Option<String>, String>,
    enrollment_url: &str,
) -> (Option<String>, String) {
    match outcome {
        Ok(Some(private_url)) => (Some(private_url.clone()), format!("ready: {private_url}")),
        Ok(None) => (Some(enrollment_url.to_owned()), "not-configured".to_owned()),
        Err(detail) => (None, format!("failed: {detail}")),
    }
}

fn error(status: StatusCode, detail: impl Into<String>) -> Response {
    let problem = ProblemDetails::new(
        "https://openhatos.org/problems/enrollment-code",
        "Enrollment failed",
        status.as_u16(),
        detail,
    );
    (status, Json(problem)).into_response()
}

#[cfg(test)]
mod tests {
    use super::{bootstrap_state, private_ready_url};

    #[test]
    fn private_readiness_accepts_only_https_origins() {
        assert_eq!(
            private_ready_url("https://example.test:8443")
                .unwrap()
                .as_str(),
            "https://example.test:8443/readyz"
        );
        for invalid in [
            "http://example.test",
            "https://user@example.test",
            "https://example.test/path",
            "https://example.test/?q=1",
            "https://example.test/#fragment",
        ] {
            assert!(private_ready_url(invalid).is_err(), "{invalid}");
        }
    }

    #[test]
    fn a_failed_bootstrap_keeps_no_sync_origin() {
        let (url, fact) =
            bootstrap_state(&Err("wg set failed".to_owned()), "https://enrol.example");
        assert_eq!(url, None);
        assert_eq!(fact, "failed: wg set failed");
    }

    #[test]
    fn a_bootstrap_without_transfer_uses_the_enrollment_origin() {
        let (url, fact) = bootstrap_state(&Ok(None), "https://enrol.example");
        assert_eq!(url.as_deref(), Some("https://enrol.example"));
        assert_eq!(fact, "not-configured");
    }

    #[test]
    fn a_ready_bootstrap_switches_to_the_private_origin() {
        let (url, fact) = bootstrap_state(
            &Ok(Some("https://10.9.0.1".to_owned())),
            "https://enrol.example",
        );
        assert_eq!(url.as_deref(), Some("https://10.9.0.1"));
        assert_eq!(fact, "ready: https://10.9.0.1");
    }
}
