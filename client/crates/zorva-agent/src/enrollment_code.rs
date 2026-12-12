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
    let _enrollment = state.enrollment_lock.lock().await;
    let csr = {
        let guard = state.inner.read().await;
        if guard.isolation_active {
            return crate::isolation_configuration_conflict();
        }
        if guard.api_url.is_some() {
            return error(
                StatusCode::CONFLICT,
                "A management server is already configured.",
            );
        }
        CsrEnrollRequest {
            hostname: guard.device.hostname.clone(),
            platform: guard.device.platform,
            form_factor: guard.device.form_factor,
            csr: state.identity_key.sign_csr(guard.device.id),
            wireguard_pubkey_b64: state.enrollment_wireguard_public_key(),
        }
    };
    let Ok(url) = reqwest::Url::parse(bundle.api_url.trim()) else {
        return error(StatusCode::BAD_REQUEST, "Invalid enrollment server URL.");
    };
    if url.scheme() != "https"
        || url.host_str().is_none()
        || !url.username().is_empty()
        || url.password().is_some()
        || url.query().is_some()
        || url.fragment().is_some()
        || url.path() != "/"
    {
        return error(
            StatusCode::BAD_REQUEST,
            "The enrollment code must use an HTTPS server origin.",
        );
    }
    if bundle.trusted_policy_keys.is_empty()
        || PolicyKeyRing::from_keys(&bundle.trusted_policy_keys).is_err()
    {
        return error(
            StatusCode::BAD_REQUEST,
            "The enrollment code must contain valid policy keys.",
        );
    }
    let api_url = url.as_str().trim_end_matches('/');
    let enrolled = match request_certificate(&state, api_url, &bundle, &csr).await {
        Ok(enrolled) => enrolled,
        Err((status, detail)) => return error(status, detail),
    };
    let bootstrap = match apply_bootstrap(&state, &bundle, &enrolled).await {
        Ok(private_url) => private_url,
        Err(detail) => {
            let mut guard = state.inner.write().await;
            guard.device.status.facts.insert(
                "wireguard_bootstrap".to_owned(),
                format!("failed: {detail}"),
            );
            None
        }
    };
    let mut guard = state.inner.write().await;
    if guard.isolation_active {
        return crate::isolation_configuration_conflict();
    }
    if let Err(detail) = persist_certificate(&state, &enrolled.certificate) {
        return error(StatusCode::INTERNAL_SERVER_ERROR, detail);
    }
    guard.api_url = Some(bootstrap.clone().unwrap_or_else(|| api_url.to_owned()));
    guard.device.status.facts.insert(
        "wireguard_bootstrap".to_owned(),
        bootstrap.map_or_else(
            || "not-configured".to_owned(),
            |url| format!("ready: {url}"),
        ),
    );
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
    };
    drop(guard);
    state.persist_current().await;
    (StatusCode::OK, Json(snapshot)).into_response()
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
    .map_err(|err| err.to_string())??;
    Ok(Some(
        payload
            .private_management_url
            .trim_end_matches('/')
            .to_owned(),
    ))
}

async fn request_certificate(
    state: &ServiceState,
    api_url: &str,
    bundle: &EnrollmentCodeBundle,
    csr: &CsrEnrollRequest,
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
    let response = state
        .http
        .post(format!("{api_url}/api/v1/enroll/csr"))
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

fn error(status: StatusCode, detail: &'static str) -> Response {
    let problem = ProblemDetails::new(
        "https://openhatos.org/problems/enrollment-code",
        "Enrollment failed",
        status.as_u16(),
        detail,
    );
    (status, Json(problem)).into_response()
}
