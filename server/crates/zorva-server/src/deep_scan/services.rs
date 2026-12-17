//! Enrolment and identity of sample analysis services.
//!
//! An analysis service enrols once with a one-time code that an Owner creates.
//! It gets its own client certificate from the device CA. The server stores the
//! certificate fingerprint and the age public key that encrypts samples. A
//! device certificate never works as a service identity, and a service
//! certificate never works as a device identity.

use axum::{
    Extension, Json,
    body::Bytes,
    extract::{ConnectInfo, Path, Query, State},
};
use base64::Engine as _;
use chrono::{DateTime, Duration, Utc};
use ring::digest::{SHA256, digest};
use ring::rand::{SecureRandom, SystemRandom};
use serde::{Deserialize, Serialize};
use uuid::Uuid;
use zorva_core::deep_scan::{AnalyzerEnrollRequest, AnalyzerEnrollResponse};
use zorva_core::{AdminRole, AdminSessionInfo, DeviceId};

use super::store::{self, ServiceRecipient, ServiceRecord, ServiceSummary};
use crate::{ApiError, AppState, DeviceStore, admin_auth, require_device_tls_identity, tls};

/// Lifetime of an enrolment code.
const CODE_TTL: Duration = Duration::hours(1);
/// Lifetime of a service certificate in seconds (365 days).
const SERVICE_CERT_SECS: u64 = 365 * 86_400;
const BASE32: &[u8; 32] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";

#[derive(utoipa::ToSchema)]
#[expect(dead_code, reason = "describes the enrolment code response")]
struct EnrollmentCodeSchema {
    /// One-time code. The server keeps only its hash.
    code: String,
    #[schema(format = DateTime)]
    expires_at: String,
}

#[derive(utoipa::ToSchema)]
#[expect(dead_code, reason = "describes an analysis service enrolment")]
struct AnalyzerEnrollRequestSchema {
    code: String,
    name: String,
    /// Ed25519 public key of the service certificate, 32 bytes in Base64.
    public_key_b64: String,
    /// age public key that encrypts samples for this service.
    age_recipient: String,
}

#[derive(utoipa::ToSchema)]
#[expect(dead_code, reason = "describes an analysis service enrolment response")]
struct AnalyzerEnrollResponseSchema {
    #[schema(format = "uuid")]
    service_id: String,
    client_cert_pem: String,
    ca_pem: String,
}

#[derive(utoipa::ToSchema)]
#[expect(dead_code, reason = "describes a reported analysis service status")]
pub(crate) struct AnalysisServiceStatusSchema {
    backend: String,
    backend_version: String,
    cpu_set: Option<String>,
    cpu_set_isolated: bool,
    smt_exposure: Vec<String>,
    dynamic_runs_enabled: bool,
    capacity: u32,
    running: u32,
}

#[derive(utoipa::ToSchema)]
#[expect(dead_code, reason = "describes an analysis service row")]
struct ServiceSummarySchema {
    #[schema(format = "uuid")]
    service_id: String,
    name: String,
    #[schema(format = DateTime)]
    last_seen: Option<String>,
    status: Option<AnalysisServiceStatusSchema>,
    #[schema(format = DateTime)]
    revoked_at: Option<String>,
    #[schema(format = DateTime)]
    created_at: String,
}

#[derive(utoipa::ToSchema)]
#[expect(dead_code, reason = "describes an age recipient")]
struct RecipientSchema {
    #[schema(format = "uuid")]
    service_id: String,
    name: String,
    age_recipient: String,
}

/// Response with a new enrolment code.
#[derive(Debug, Serialize)]
pub(crate) struct EnrollmentCode {
    code: String,
    expires_at: DateTime<Utc>,
}

/// Query of the device recipients route.
#[derive(Debug, Deserialize)]
pub(crate) struct RecipientsQuery {
    device_id: DeviceId,
}

fn base32(bytes: &[u8]) -> String {
    let mut out = String::with_capacity((bytes.len() * 8).div_ceil(5));
    let mut buffer: u32 = 0;
    let mut bits = 0;
    for byte in bytes {
        buffer = (buffer << 8) | u32::from(*byte);
        bits += 8;
        while bits >= 5 {
            bits -= 5;
            out.push(char::from(BASE32[((buffer >> bits) & 31) as usize]));
        }
        buffer &= (1 << bits) - 1;
    }
    if bits > 0 {
        out.push(char::from(BASE32[((buffer << (5 - bits)) & 31) as usize]));
    }
    out
}

/// Creates a code with 128 random bits in Base32.
fn generate_code() -> Result<String, ApiError> {
    let mut bytes = [0_u8; 16];
    SystemRandom::new()
        .fill(&mut bytes)
        .map_err(|_| ApiError::Internal)?;
    Ok(base32(&bytes))
}

/// Hashes a code for storage. The code is case-insensitive.
fn hash_code(code: &str) -> String {
    use std::fmt::Write as _;
    let normalized = code.trim().to_ascii_uppercase();
    digest(&SHA256, normalized.as_bytes()).as_ref().iter().fold(
        String::with_capacity(64),
        |mut out, byte| {
            let _ = write!(out, "{byte:02x}");
            out
        },
    )
}

/// Checks the shape of an age X25519 public key (`age1` and Bech32 characters).
fn valid_age_recipient(value: &str) -> bool {
    value.starts_with("age1")
        && (50..=120).contains(&value.len())
        && value
            .bytes()
            .all(|byte| byte.is_ascii_digit() || byte.is_ascii_lowercase())
}

fn valid_name(value: &str) -> bool {
    !value.trim().is_empty() && value.len() <= 64 && !value.chars().any(char::is_control)
}

#[cfg(test)]
fn fingerprint_of_pem(pem: &str) -> Result<String, ApiError> {
    use std::fmt::Write as _;
    let body: String = pem
        .lines()
        .filter(|line| !line.starts_with("-----"))
        .collect();
    let der = base64::engine::general_purpose::STANDARD
        .decode(body)
        .map_err(|_| ApiError::Internal)?;
    Ok(digest(&SHA256, &der)
        .as_ref()
        .iter()
        .fold(String::with_capacity(64), |mut out, byte| {
            let _ = write!(out, "{byte:02x}");
            out
        }))
}

fn require_owner(session: &AdminSessionInfo) -> Result<(), ApiError> {
    if session.user.role == AdminRole::Owner {
        Ok(())
    } else {
        Err(ApiError::Forbidden(
            "only an Owner can manage analysis services".to_owned(),
        ))
    }
}

/// Returns the identifier of the analysis service that owns the TLS client certificate.
///
/// # Errors
///
/// Returns [`ApiError::Unauthorized`] without a client certificate, and
/// [`ApiError::Forbidden`] when the certificate is not an active analysis service
/// certificate. This includes device certificates and revoked services.
pub(crate) async fn require_analyzer(
    store: &DeviceStore,
    peer: Option<Extension<ConnectInfo<tls::TlsPeer>>>,
) -> Result<Uuid, ApiError> {
    let fingerprint = peer
        .and_then(|Extension(ConnectInfo(peer))| peer.fingerprint)
        .ok_or_else(|| ApiError::Unauthorized("a TLS client certificate is required".to_owned()))?;
    let identity = store::service_by_fingerprint(store, &fingerprint)
        .await?
        .ok_or_else(|| {
            ApiError::Forbidden("the client certificate is not an analysis service".to_owned())
        })?;
    if identity.revoked {
        return Err(ApiError::Forbidden(
            "the analysis service is revoked".to_owned(),
        ));
    }
    Ok(identity.service_id)
}

/// Creates a one-time enrolment code for an analysis service (Owner only).
///
/// # Errors
///
/// Returns [`ApiError`] when the role is not Owner or the store fails.
#[utoipa::path(post, path = "/api/v1/admin/deep-scan/services/codes", security(("admin_session" = [])),
    params(("x-csrf-token" = String, Header, description = "Session CSRF token")),
    responses((status = 200, description = "One-time code, valid for one hour", body = EnrollmentCodeSchema),
              (status = 401, description = "Missing administrator session"),
              (status = 403, description = "Owner role required, or invalid CSRF token"),
              (status = 500, description = "Store failure")))]
pub(crate) async fn create_service_enrollment_code(
    State(state): State<AppState>,
    Extension(session): Extension<AdminSessionInfo>,
) -> Result<Json<EnrollmentCode>, ApiError> {
    require_owner(&session)?;
    let code = generate_code()?;
    let expires_at = Utc::now() + CODE_TTL;
    store::create_code(
        &state.store,
        &hash_code(&code),
        &session.user.email,
        expires_at,
    )
    .await?;
    admin_auth::record_admin_audit(
        &state.store,
        Some(&session.user.email),
        "deep_scan.service.code_create",
        "success",
        "analysis service enrolment code created",
    )
    .await;
    Ok(Json(EnrollmentCode { code, expires_at }))
}

/// Enrols an analysis service with a one-time code and issues its client certificate.
///
/// # Errors
///
/// Returns [`ApiError`] when the request is invalid, the code is not valid, or the store fails.
#[utoipa::path(post, path = "/api/v1/analysis/enroll",
    request_body = AnalyzerEnrollRequestSchema,
    responses((status = 200, description = "Service certificate, valid for 365 days", body = AnalyzerEnrollResponseSchema),
              (status = 400, description = "Invalid name, public key or age recipient"),
              (status = 401, description = "The enrolment code is invalid, expired or used"),
              (status = 413, description = "Request body is larger than 64 KiB"),
              (status = 500, description = "Store failure")))]
pub(crate) async fn enroll_analysis_service(
    State(state): State<AppState>,
    body: Bytes,
) -> Result<Json<AnalyzerEnrollResponse>, ApiError> {
    let request: AnalyzerEnrollRequest = serde_json::from_slice(&body)
        .map_err(|error| ApiError::BadRequest(format!("invalid request body: {error}")))?;
    if !valid_name(&request.name) {
        return Err(ApiError::BadRequest(
            "name must have 1 to 64 characters without control characters".to_owned(),
        ));
    }
    if !valid_age_recipient(&request.age_recipient) {
        return Err(ApiError::BadRequest(
            "age_recipient must be an age public key that starts with age1".to_owned(),
        ));
    }
    let public_key = base64::engine::general_purpose::STANDARD
        .decode(request.public_key_b64.trim())
        .ok()
        .filter(|key| key.len() == 32)
        .ok_or_else(|| {
            ApiError::BadRequest("public_key_b64 must encode 32 bytes in Base64".to_owned())
        })?;

    // Checks that can fail run before the code is used, so a typo does not burn the code.
    let now = Utc::now();
    store::consume_code(&state.store, &hash_code(&request.code), now).await?;
    let service_id = Uuid::new_v4();
    let bundle = state
        .device_ca
        .issue_service_cert(service_id, &public_key, SERVICE_CERT_SECS)
        .map_err(|error| {
            tracing::error!(%error, "failed to issue an analysis service certificate");
            ApiError::Internal
        })?;
    store::add_service(
        &state.store,
        &ServiceRecord {
            service_id,
            name: request.name.trim().to_owned(),
            fingerprint_sha256: bundle.fingerprint_sha256.clone(),
            age_recipient: request.age_recipient.clone(),
            created_at: now,
        },
    )
    .await?;
    admin_auth::record_admin_audit(
        &state.store,
        None,
        "deep_scan.service.enroll",
        "success",
        &format!(
            "analysis service {service_id} ({}) enrolled",
            request.name.trim()
        ),
    )
    .await;
    Ok(Json(AnalyzerEnrollResponse {
        service_id,
        client_cert_pem: bundle.cert_pem,
        ca_pem: bundle.ca_cert_pem,
    }))
}

/// Lists analysis services (any administrator role).
///
/// # Errors
///
/// Returns [`ApiError::Internal`] when the store fails.
#[utoipa::path(get, path = "/api/v1/admin/deep-scan/services", security(("admin_session" = [])),
    responses((status = 200, description = "Analysis services, newest first", body = Vec<ServiceSummarySchema>),
              (status = 401, description = "Missing administrator session"),
              (status = 500, description = "Store failure")))]
pub(crate) async fn list_analysis_services(
    State(state): State<AppState>,
) -> Result<Json<Vec<ServiceSummary>>, ApiError> {
    Ok(Json(store::list_services(&state.store).await?))
}

/// Revokes an analysis service (Owner only). Its certificate stops working at once.
///
/// # Errors
///
/// Returns [`ApiError`] when the role is not Owner, the service is unknown, or the store fails.
#[utoipa::path(post, path = "/api/v1/admin/deep-scan/services/{id}/revoke", security(("admin_session" = [])),
    params(("id" = String, Path, description = "Service UUID"),
           ("x-csrf-token" = String, Header, description = "Session CSRF token")),
    responses((status = 204, description = "Service revoked"),
              (status = 400, description = "Invalid service UUID"),
              (status = 401, description = "Missing administrator session"),
              (status = 403, description = "Owner role required, or invalid CSRF token"),
              (status = 404, description = "Service not found"),
              (status = 500, description = "Store failure")))]
pub(crate) async fn revoke_analysis_service(
    State(state): State<AppState>,
    Extension(session): Extension<AdminSessionInfo>,
    Path(id): Path<String>,
) -> Result<axum::http::StatusCode, ApiError> {
    require_owner(&session)?;
    let service_id =
        Uuid::parse_str(&id).map_err(|_| ApiError::BadRequest("invalid service id".to_owned()))?;
    if !store::revoke_service(&state.store, service_id, Utc::now()).await? {
        return Err(ApiError::NotFound(format!(
            "service {service_id} not found"
        )));
    }
    admin_auth::record_admin_audit(
        &state.store,
        Some(&session.user.email),
        "deep_scan.service.revoke",
        "success",
        &format!("analysis service {service_id} revoked"),
    )
    .await;
    Ok(axum::http::StatusCode::NO_CONTENT)
}

/// Lists the age recipients for sample encryption, for an enrolled device.
///
/// # Errors
///
/// Returns [`ApiError`] when the device identity is not accepted or the store fails.
#[utoipa::path(get, path = "/api/v1/deep-scan/recipients", security(("device_certificate" = [])),
    params(("device_id" = String, Query, description = "Requesting device UUID")),
    responses((status = 200, description = "age public keys of active analysis services", body = Vec<RecipientSchema>),
              (status = 400, description = "Invalid device UUID"),
              (status = 401, description = "Device identity not accepted"),
              (status = 403, description = "Certificate belongs to another device or is revoked"),
              (status = 500, description = "Store failure")))]
pub(crate) async fn recipients_for_device(
    State(state): State<AppState>,
    Query(query): Query<RecipientsQuery>,
    peer: Option<Extension<ConnectInfo<tls::TlsPeer>>>,
) -> Result<Json<Vec<ServiceRecipient>>, ApiError> {
    require_device_tls_identity(&state.store, query.device_id, peer).await?;
    Ok(Json(store::active_recipients(&state.store).await?))
}

/// Lists the age recipients for sample encryption, for an administrator.
///
/// # Errors
///
/// Returns [`ApiError::Internal`] when the store fails.
#[utoipa::path(get, path = "/api/v1/admin/deep-scan/recipients", security(("admin_session" = [])),
    responses((status = 200, description = "age public keys of active analysis services", body = Vec<RecipientSchema>),
              (status = 401, description = "Missing administrator session"),
              (status = 500, description = "Store failure")))]
pub(crate) async fn recipients_for_admin(
    State(state): State<AppState>,
) -> Result<Json<Vec<ServiceRecipient>>, ApiError> {
    Ok(Json(store::active_recipients(&state.store).await?))
}

#[cfg(test)]
mod tests {
    use axum::body::Body;
    use axum::http::{Request, StatusCode, header};
    use axum::response::Response;
    use base64::engine::general_purpose::STANDARD;
    use serde::de::DeserializeOwned;
    use tower::ServiceExt as _;
    use zorva_core::verify_device_csr;

    use super::*;
    use crate::build_router;
    use crate::tests::{create_test_admin_session, enroll_test_peer, post_json_with_peer};

    const AGE_RECIPIENT: &str = "age1ql3z7hjy54pw3hyww5ayyfg7zqgvc7w3j2elw8zmrj2kg5sfn9aqmcac8p";

    async fn body_json<T: DeserializeOwned>(response: Response) -> T {
        let bytes = axum::body::to_bytes(response.into_body(), usize::MAX)
            .await
            .unwrap();
        serde_json::from_slice(&bytes).unwrap_or_else(|error| {
            panic!("{error}: {}", String::from_utf8_lossy(&bytes));
        })
    }

    fn enroll_request(code: &str, age_recipient: &str) -> AnalyzerEnrollRequest {
        let key = zorva_core::DeviceIdentityKey::generate(false).unwrap();
        let public_key = verify_device_csr(&key.sign_csr(DeviceId::new())).unwrap();
        AnalyzerEnrollRequest {
            code: code.to_owned(),
            name: "analyzer-1".to_owned(),
            public_key_b64: STANDARD.encode(public_key),
            age_recipient: age_recipient.to_owned(),
        }
    }

    async fn admin_request(
        app: &axum::Router,
        method: &str,
        uri: &str,
        auth: &(String, String),
    ) -> Response {
        app.clone()
            .oneshot(
                Request::builder()
                    .method(method)
                    .uri(uri)
                    .header(header::COOKIE, &auth.0)
                    .header("x-csrf-token", &auth.1)
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap()
    }

    async fn new_code(app: &axum::Router, owner: &(String, String)) -> String {
        let response =
            admin_request(app, "POST", "/api/v1/admin/deep-scan/services/codes", owner).await;
        assert_eq!(response.status(), StatusCode::OK);
        let created: serde_json::Value = body_json(response).await;
        created["code"].as_str().unwrap().to_owned()
    }

    async fn enroll_with(app: &axum::Router, request: &AnalyzerEnrollRequest) -> Response {
        post_json_with_peer(app, "/api/v1/analysis/enroll", request, None).await
    }

    fn peer_of(response: &AnalyzerEnrollResponse) -> axum::extract::ConnectInfo<tls::TlsPeer> {
        axum::extract::ConnectInfo(tls::TlsPeer {
            fingerprint: Some(fingerprint_of_pem(&response.client_cert_pem).unwrap()),
        })
    }

    #[test]
    fn codes_have_128_bits_in_base32_and_hash_case_insensitively() {
        let code = generate_code().unwrap();
        assert_eq!(code.len(), 26);
        assert!(code.bytes().all(|byte| BASE32.contains(&byte)));
        assert_ne!(code, generate_code().unwrap());
        assert_eq!(
            hash_code(&code),
            hash_code(&format!(" {} ", code.to_lowercase()))
        );
        assert_eq!(base32(&[0xff; 5]), "77777777");
        assert_eq!(base32(b"foobar"), "MZXW6YTBOI");
    }

    #[tokio::test]
    async fn owner_creates_code_and_service_enrolls_once() {
        let state = AppState::default();
        let owner = create_test_admin_session(&state, AdminRole::Owner).await;
        let app = build_router(state.clone(), &[]);
        let code = new_code(&app, &owner).await;
        let request = enroll_request(&code, AGE_RECIPIENT);

        let response = enroll_with(&app, &request).await;
        assert_eq!(response.status(), StatusCode::OK);
        let enrolled: AnalyzerEnrollResponse = body_json(response).await;
        assert!(enrolled.client_cert_pem.contains("BEGIN CERTIFICATE"));
        assert!(enrolled.ca_pem.contains("BEGIN CERTIFICATE"));
        assert_eq!(
            require_analyzer(&state.store, Some(Extension(peer_of(&enrolled))))
                .await
                .unwrap(),
            enrolled.service_id
        );

        let again = enroll_with(&app, &enroll_request(&code, AGE_RECIPIENT)).await;
        assert_eq!(again.status(), StatusCode::UNAUTHORIZED);
    }

    #[tokio::test]
    async fn admin_role_cannot_create_service_code_or_revoke() {
        let state = AppState::default();
        let admin = create_test_admin_session(&state, AdminRole::Admin).await;
        let app = build_router(state, &[]);
        for (method, uri) in [
            ("POST", "/api/v1/admin/deep-scan/services/codes".to_owned()),
            (
                "POST",
                format!("/api/v1/admin/deep-scan/services/{}/revoke", Uuid::new_v4()),
            ),
        ] {
            let response = admin_request(&app, method, &uri, &admin).await;
            assert_eq!(response.status(), StatusCode::FORBIDDEN, "{uri}");
        }
    }

    #[tokio::test]
    async fn expired_code_is_rejected() {
        let state = AppState::default();
        let app = build_router(state.clone(), &[]);
        store::create_code(
            &state.store,
            &hash_code("EXPIREDCODE"),
            "owner@example.org",
            Utc::now() - Duration::minutes(1),
        )
        .await
        .unwrap();
        let response = enroll_with(&app, &enroll_request("EXPIREDCODE", AGE_RECIPIENT)).await;
        assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
    }

    #[tokio::test]
    async fn invalid_input_is_400_and_does_not_use_the_code() {
        let state = AppState::default();
        let owner = create_test_admin_session(&state, AdminRole::Owner).await;
        let app = build_router(state, &[]);
        let code = new_code(&app, &owner).await;
        let bad_recipient = enroll_with(&app, &enroll_request(&code, "not-an-age-key")).await;
        assert_eq!(bad_recipient.status(), StatusCode::BAD_REQUEST);
        let mut bad_key = enroll_request(&code, AGE_RECIPIENT);
        bad_key.public_key_b64 = STANDARD.encode([1_u8; 16]);
        assert_eq!(
            enroll_with(&app, &bad_key).await.status(),
            StatusCode::BAD_REQUEST
        );
        assert_eq!(
            enroll_with(&app, &enroll_request(&code, AGE_RECIPIENT))
                .await
                .status(),
            StatusCode::OK,
            "the code still works after invalid requests"
        );
    }

    #[tokio::test]
    async fn device_certificate_is_not_an_analyzer_identity_and_the_reverse() {
        let state = AppState::default();
        let owner = create_test_admin_session(&state, AdminRole::Owner).await;
        let app = build_router(state.clone(), &[]);
        let device = DeviceId::new();
        let device_peer = enroll_test_peer(&app, device, "analyzer-test-device").await;
        assert!(matches!(
            require_analyzer(&state.store, Some(Extension(device_peer))).await,
            Err(ApiError::Forbidden(_))
        ));
        assert!(matches!(
            require_analyzer(&state.store, None).await,
            Err(ApiError::Unauthorized(_))
        ));

        let code = new_code(&app, &owner).await;
        let enrolled: AnalyzerEnrollResponse =
            body_json(enroll_with(&app, &enroll_request(&code, AGE_RECIPIENT)).await).await;
        let service_peer = peer_of(&enrolled);
        assert!(matches!(
            require_device_tls_identity(&state.store, device, Some(Extension(service_peer))).await,
            Err(ApiError::Unauthorized(_) | ApiError::Forbidden(_))
        ));
    }

    #[tokio::test]
    async fn revoked_service_is_rejected_and_loses_its_recipient() {
        let state = AppState::default();
        let owner = create_test_admin_session(&state, AdminRole::Owner).await;
        let app = build_router(state.clone(), &[]);
        let mut services = Vec::new();
        for name in ["first", "second"] {
            let code = new_code(&app, &owner).await;
            let mut request = enroll_request(&code, AGE_RECIPIENT);
            request.name = name.to_owned();
            let enrolled: AnalyzerEnrollResponse =
                body_json(enroll_with(&app, &request).await).await;
            services.push(enrolled);
        }
        assert_eq!(
            store::active_recipients(&state.store).await.unwrap().len(),
            2
        );

        let revoke = format!(
            "/api/v1/admin/deep-scan/services/{}/revoke",
            services[0].service_id
        );
        assert_eq!(
            admin_request(&app, "POST", &revoke, &owner).await.status(),
            StatusCode::NO_CONTENT
        );
        assert!(matches!(
            require_analyzer(&state.store, Some(Extension(peer_of(&services[0])))).await,
            Err(ApiError::Forbidden(_))
        ));
        assert_eq!(
            require_analyzer(&state.store, Some(Extension(peer_of(&services[1]))))
                .await
                .unwrap(),
            services[1].service_id
        );

        let recipients: Vec<ServiceRecipient> = body_json(
            admin_request(&app, "GET", "/api/v1/admin/deep-scan/recipients", &owner).await,
        )
        .await;
        assert_eq!(
            recipients.iter().map(|r| r.service_id).collect::<Vec<_>>(),
            vec![services[1].service_id]
        );

        let device = DeviceId::new();
        let peer = enroll_test_peer(&app, device, "recipients-device").await;
        let mut request = Request::get(format!("/api/v1/deep-scan/recipients?device_id={device}"))
            .body(Body::empty())
            .unwrap();
        request.extensions_mut().insert(peer);
        let response = app.clone().oneshot(request).await.unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        let for_device: Vec<ServiceRecipient> = body_json(response).await;
        assert_eq!(for_device, recipients);

        let listed: Vec<ServiceSummary> =
            body_json(admin_request(&app, "GET", "/api/v1/admin/deep-scan/services", &owner).await)
                .await;
        assert_eq!(listed.len(), 2);
        assert!(listed.iter().any(|s| s.revoked_at.is_some()));
    }

    #[tokio::test]
    async fn revoking_an_unknown_service_is_404() {
        let state = AppState::default();
        let owner = create_test_admin_session(&state, AdminRole::Owner).await;
        let app = build_router(state, &[]);
        let uri = format!("/api/v1/admin/deep-scan/services/{}/revoke", Uuid::new_v4());
        assert_eq!(
            admin_request(&app, "POST", &uri, &owner).await.status(),
            StatusCode::NOT_FOUND
        );
    }

    #[tokio::test]
    async fn recipients_without_client_certificate_is_401() {
        let app = build_router(AppState::default(), &[]);
        let response = app
            .oneshot(
                Request::get(format!(
                    "/api/v1/deep-scan/recipients?device_id={}",
                    DeviceId::new()
                ))
                .body(Body::empty())
                .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
    }
}
