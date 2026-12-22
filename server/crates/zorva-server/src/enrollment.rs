use crate::{ApiError, AppState, DeviceStore, StoredDevice, api_schema, fleet};
use axum::{
    Extension, Json,
    extract::{Path, State},
    http::{HeaderMap, StatusCode},
};
use base64::{Engine as _, engine::general_purpose::STANDARD};
use chrono::{Duration as ChronoDuration, Utc};
use sqlx::Row;
use std::collections::{BTreeMap, HashMap};
use uuid::Uuid;
use zorva_core::{
    AdminSessionInfo, CodeEnrollRequest, CreateEnrollmentCodeRequest, DeviceAssignment,
    DeviceRecord, DeviceSpec, DeviceState, DeviceStatus, EnrollmentCodeBundle, EnrollmentCodeView,
    EnrollmentState, FormFactor, PackageSummary, Platform, WireGuardBootstrap,
    generate_random_token, hash_token_hex, sha256_fingerprint_hex, sign_wireguard_bootstrap,
    validate_hostname, verify_ca_pin_sha256,
};

// These schema-only types describe the permissively licensed wire types without
// making the client depend on the server's OpenAPI tooling.
#[derive(utoipa::ToSchema)]
#[expect(dead_code, reason = "used to generate the OpenAPI request schema")]
struct CreateEnrollmentCodeSchema {
    /// Maximum redemptions; defaults to one and must be at least one.
    max_uses: Option<u32>,
    /// Validity in hours, from 1 through 720; defaults to 24.
    expires_in_hours: Option<i64>,
    /// Check pack assigned to enrolled devices, if any.
    default_pack_id: Option<String>,
    /// Optional public API URL embedded in the code.
    api_url: Option<String>,
    /// Use the configured public origin when available, with `api_url` as fallback.
    prefer_public_origin: Option<bool>,
}

#[derive(utoipa::ToSchema)]
#[expect(dead_code, reason = "used to generate the OpenAPI response schema")]
struct EnrollmentCodeSchema {
    code_id: String,
    max_uses: u32,
    used_count: u32,
    default_pack_id: Option<String>,
    created_by: String,
    #[schema(format = DateTime)]
    created_at: String,
    #[schema(format = DateTime)]
    expires_at: String,
    #[schema(format = DateTime)]
    revoked_at: Option<String>,
    /// Secret enrollment bundle, returned only when the code is created.
    compact_code: Option<String>,
}

#[derive(utoipa::ToSchema)]
#[expect(dead_code, reason = "used to generate the OpenAPI request schema")]
struct CodeEnrollRequestSchema {
    #[schema(format = "uuid")]
    device_id: String,
    hostname: String,
    /// Secret token extracted from the enrollment bundle.
    token: String,
    /// Optional SHA-256 fingerprint of the server's device CA.
    ca_fingerprint_sha256: Option<String>,
}

#[derive(Debug, Clone)]
pub(crate) struct StoredEnrollmentCode {
    pub code_hash: String,
    pub view: EnrollmentCodeView,
}

#[derive(Debug, Default)]
pub(crate) struct MemoryEnrollmentState {
    pub codes: HashMap<String, StoredEnrollmentCode>,
}

/// Lists admin-issued enrollment codes (admin-only).
///
/// # Errors
///
/// Returns [`ApiError`] if persistence lookup fails.
#[utoipa::path(
    get, path = "/api/v1/enrollment-codes", security(("admin_session" = [])),
    responses(
        (status = 200, description = "Enrollment codes; secret bundles are omitted", body = [EnrollmentCodeSchema]),
        (status = 401, description = "Missing administrator session"),
        (status = 403, description = "Insufficient role"),
        (status = 500, description = "Database failure")
    )
)]
pub(crate) async fn list_enrollment_codes(
    State(state): State<AppState>,
    Extension(_session): Extension<AdminSessionInfo>,
    Extension(tenant): Extension<crate::tenancy::TenantContext>,
) -> Result<Json<Vec<EnrollmentCodeView>>, ApiError> {
    let mut list = load_tenant_codes(&state.store, tenant.tenant_id).await?;
    list.sort_by_key(|a| std::cmp::Reverse(a.view.created_at));
    Ok(Json(list.into_iter().map(|c| c.view).collect()))
}

/// Creates a time-bounded single- or multi-use enrollment code bundling URL, CA fingerprint, and policy keys.
///
/// # Errors
///
/// Returns [`ApiError`] if validation or persistence fails.
#[utoipa::path(
    post, path = "/api/v1/enrollment-codes", security(("admin_session" = [])),
    params(("x-csrf-token" = String, Header, description = "Session CSRF token")),
    request_body = CreateEnrollmentCodeSchema,
    responses(
        (status = 201, description = "Code created; the response contains its secret bundle", body = EnrollmentCodeSchema),
        (status = 400, description = "Invalid request"),
        (status = 401, description = "Missing administrator session"),
        (status = 403, description = "Insufficient role or invalid CSRF token"),
        (status = 500, description = "Database failure")
    )
)]
#[expect(
    clippy::too_many_lines,
    reason = "Validates tenant pack, builds signed enrollment bundle, persists code, and audits"
)]
pub(crate) async fn create_enrollment_code(
    State(state): State<AppState>,
    Extension(session): Extension<AdminSessionInfo>,
    Extension(tenant): Extension<crate::tenancy::TenantContext>,
    Json(req): Json<CreateEnrollmentCodeRequest>,
) -> Result<(StatusCode, Json<EnrollmentCodeView>), ApiError> {
    if let Some(pack_id) = req.default_pack_id.as_deref() {
        let Some((owner, builtin)) =
            crate::tenancy::resolve_pack_tenant(&state.store, pack_id).await?
        else {
            return Err(ApiError::NotFound(format!(
                "check pack '{pack_id}' not found"
            )));
        };
        if !builtin && owner != tenant.tenant_id {
            return Err(crate::tenancy::cross_tenant_forbidden());
        }
    }
    let max_uses = req.max_uses.unwrap_or(1);
    if max_uses == 0 {
        return Err(ApiError::BadRequest(
            "max_uses must be at least 1".to_owned(),
        ));
    }
    let hours = req.expires_in_hours.unwrap_or(24);
    if !(1..=720).contains(&hours) {
        return Err(ApiError::BadRequest(
            "expires_in_hours must be between 1 and 720".to_owned(),
        ));
    }

    let now = Utc::now();
    let expires_at = now + ChronoDuration::hours(hours);
    let raw_token = generate_random_token().map_err(|_| ApiError::Internal)?;
    let code_hash = hash_token_hex(&raw_token);
    let code_id = Uuid::new_v4().to_string();

    let trusted_policy_keys = {
        let guard = state.signing_keys.read().await;
        guard.iter().map(|k| k.public_key()).collect()
    };
    let ca_fingerprint_sha256 = sha256_fingerprint_hex(state.device_ca.ca_cert_der());
    let supplied_url = req.api_url.filter(|u| !u.trim().is_empty());
    let public_url = state.public_enroll().map(|config| config.origin.clone());
    let api_url = if req.prefer_public_origin.unwrap_or(false) {
        public_url.or(supplied_url)
    } else {
        supplied_url.or(public_url)
    }
    .unwrap_or_else(|| "https://mdm.example.com".to_owned());
    let bundle = EnrollmentCodeBundle {
        api_url,
        ca_fingerprint_sha256,
        trusted_policy_keys,
        token: raw_token,
    };
    let compact = bundle.encode_compact().map_err(ApiError::BadRequest)?;

    let view = EnrollmentCodeView {
        code_id: code_id.clone(),
        max_uses,
        used_count: 0,
        default_pack_id: req.default_pack_id,
        created_by: session.user.email.clone(),
        created_at: now,
        expires_at,
        revoked_at: None,
        compact_code: Some(compact),
    };

    match &state.store {
        DeviceStore::Postgres(pool) => {
            sqlx::query(
                "INSERT INTO enrollment_codes (code_id, tenant_id, code_hash, max_uses, used_count, default_pack_id, created_by, created_at, expires_at, revoked_at) VALUES ($1, $2, $3, $4, 0, $5, $6, $7, $8, NULL)",
            )
            .bind(&code_id)
            .bind(tenant.tenant_id)
            .bind(&code_hash)
            .bind(i32::try_from(view.max_uses).unwrap_or(1))
            .bind(&view.default_pack_id)
            .bind(&view.created_by)
            .bind(now)
            .bind(expires_at)
            .execute(pool)
            .await
            .map_err(|_| ApiError::Internal)?;
        }
        DeviceStore::Memory(mem) => {
            let mut guard = mem.write().await;
            let mut stored_view = view.clone();
            stored_view.compact_code = None;
            guard
                .tenancy
                .enrollment_code_tenants
                .insert(code_id.clone(), tenant.tenant_id);
            guard.enrollment.codes.insert(
                code_id,
                StoredEnrollmentCode {
                    code_hash,
                    view: stored_view,
                },
            );
        }
    }

    fleet::record_fleet_audit(
        &state.store,
        None,
        "enrollment_code",
        &session.user.email,
        &format!(
            "issued enrollment code {} (max_uses={}, expires={})",
            view.code_id,
            view.max_uses,
            view.expires_at.to_rfc3339()
        ),
    )
    .await;

    Ok((StatusCode::CREATED, Json(view)))
}

/// Revokes an existing enrollment code immediately (admin-only).
///
/// # Errors
///
/// Returns [`ApiError`] if the code is not found or persistence fails.
#[utoipa::path(
    delete, path = "/api/v1/enrollment-codes/{code_id}", security(("admin_session" = [])),
    params(("code_id" = String, Path, description = "Enrollment code identifier"), ("x-csrf-token" = String, Header, description = "Session CSRF token")),
    responses(
        (status = 204, description = "Code revoked"),
        (status = 401, description = "Missing administrator session"),
        (status = 403, description = "Insufficient role or invalid CSRF token"),
        (status = 404, description = "Code not found"),
        (status = 500, description = "Database failure")
    )
)]
pub(crate) async fn revoke_enrollment_code(
    State(state): State<AppState>,
    Extension(session): Extension<AdminSessionInfo>,
    Path(code_id): Path<String>,
) -> Result<StatusCode, ApiError> {
    let now = Utc::now();
    match &state.store {
        DeviceStore::Postgres(pool) => {
            let res = sqlx::query("UPDATE enrollment_codes SET revoked_at = $2 WHERE code_id = $1")
                .bind(&code_id)
                .bind(now)
                .execute(pool)
                .await
                .map_err(|_| ApiError::Internal)?;
            if res.rows_affected() == 0 {
                return Err(ApiError::NotFound(format!(
                    "enrollment code {code_id} not found"
                )));
            }
        }
        DeviceStore::Memory(mem) => {
            let mut guard = mem.write().await;
            let entry = guard.enrollment.codes.get_mut(&code_id).ok_or_else(|| {
                ApiError::NotFound(format!("enrollment code {code_id} not found"))
            })?;
            entry.view.revoked_at = Some(now);
        }
    }

    fleet::record_fleet_audit(
        &state.store,
        None,
        "enrollment_code",
        &session.user.email,
        &format!("revoked enrollment code {code_id}"),
    )
    .await;

    Ok(StatusCode::NO_CONTENT)
}

/// Redeems an enrollment code to enroll a device, pinning CA fingerprint and applying default pack.
///
/// # Errors
///
/// Returns clear RFC 9457 error messages if the code is unknown, expired, exhausted, revoked, or CA pin mismatches.
#[utoipa::path(
    post, path = "/api/v1/enroll/code",
    request_body = CodeEnrollRequestSchema,
    responses(
        (status = 201, description = "Device enrolled", body = crate::api_schema::DeviceRecordSchema),
        (status = 400, description = "Invalid hostname or request"),
        (status = 401, description = "Unknown enrollment code"),
        (status = 403, description = "Expired, exhausted or revoked code, duplicate device, or CA fingerprint mismatch"),
        (status = 404, description = "The code's assigned check pack was not found"),
        (status = 500, description = "Enrollment store failure")
    )
)]
pub(crate) async fn enroll_with_code(
    State(state): State<AppState>,
    Json(req): Json<CodeEnrollRequest>,
) -> Result<(StatusCode, Json<DeviceRecord>), ApiError> {
    let hostname =
        validate_hostname(&req.hostname).map_err(|e| ApiError::BadRequest(e.to_string()))?;
    if let Some(ref pin) = req.ca_fingerprint_sha256 {
        verify_ca_pin_sha256(state.device_ca.ca_cert_der(), pin).map_err(ApiError::Forbidden)?;
    }
    let record = build_enrolled_device_record(req.device_id, hostname.to_owned(), Utc::now());
    let record = redeem_code(&state.store, &req.token, record, None).await?;
    Ok((StatusCode::CREATED, Json(record)))
}

pub(crate) async fn enroll_code_csr(
    state: &AppState,
    token: &str,
    pin: &str,
    req: zorva_core::CsrEnrollRequest,
) -> Result<(StatusCode, Json<zorva_core::CsrEnrollResponse>), ApiError> {
    enroll_reviewed(state, token, pin, req, None).await
}

pub(crate) async fn enroll_reviewed(
    state: &AppState,
    token: &str,
    pin: &str,
    req: zorva_core::CsrEnrollRequest,
    reviewed: Option<&str>,
) -> Result<(StatusCode, Json<zorva_core::CsrEnrollResponse>), ApiError> {
    verify_ca_pin_sha256(state.device_ca.ca_cert_der(), pin).map_err(ApiError::Forbidden)?;
    let (record, cert) = prepare_csr_enrollment(state, &req)?;
    let identity = csr_identity_sha256(&req.csr)?;
    let issued = IssuedCert {
        cert: &cert,
        tpm_backed: req.csr.tpm_backed,
        identity_sha256: &identity,
        reviewed,
        recovery_response: None,
    };
    if req.platform == Platform::Windows
        && req.wireguard_pubkey_b64.is_none()
        && recover_windows_identity(&state.store, record.id, token, &issued).await?
    {
        return Ok((
            StatusCode::OK,
            Json(zorva_core::CsrEnrollResponse {
                enrollment: EnrollmentState::Enrolled,
                certificate: cert,
                wireguard_bootstrap: None,
            }),
        ));
    }
    ensure_enrollment_allowed(&state.store, token, record.id).await?;
    verify_bootstrap_key_binding(state, &req)?;
    let code_hash = hash_token_hex(token.trim());
    let prepared = allocate_and_sign_bootstrap(
        state,
        record.id,
        req.wireguard_pubkey_b64.as_deref(),
        &identity,
        Some(&code_hash),
    )
    .await?;
    let bootstrap = prepared.as_ref().map(|(signed, _)| signed.clone());
    let response = zorva_core::CsrEnrollResponse {
        enrollment: record.enrollment,
        certificate: cert.clone(),
        wireguard_bootstrap: bootstrap.clone(),
    };
    let issued = IssuedCert {
        recovery_response: prepared.as_ref().map(|_| &response),
        ..issued
    };
    let device_id = record.id;
    let record = match redeem_code(&state.store, token, record, Some(issued)).await {
        Ok(record) => record,
        Err(error) => {
            rollback_bootstrap(state, bootstrap.as_ref(), device_id).await;
            return Err(error);
        }
    };
    let response = zorva_core::CsrEnrollResponse {
        enrollment: record.enrollment,
        certificate: cert,
        wireguard_bootstrap: bootstrap,
    };
    if let Some((_, generation)) = prepared
        && let Some(config) = state.public_enroll()
        && let Err(err) = crate::bootstrap_alloc::provision_fenced_assignment(
            &state.store,
            state.wireguard_host(),
            config,
            device_id,
            generation,
        )
        .await
    {
        tracing::error!(%err, %device_id, "fenced WireGuard peer provisioning failed; assignment remains pending");
        return Err(ApiError::Internal);
    }
    Ok((StatusCode::CREATED, Json(response)))
}

/// Redeems only CA-pinned codes with a usable device `WireGuard` key on the public listener.
pub(crate) async fn public_enroll_csr(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(req): Json<zorva_core::CsrEnrollRequest>,
) -> Result<(StatusCode, Json<zorva_core::CsrEnrollResponse>), ApiError> {
    if state.public_enroll().is_none() {
        return Err(ApiError::Internal);
    }
    let token = headers
        .get("x-enrollment-token")
        .and_then(|v| v.to_str().ok())
        .ok_or_else(|| ApiError::Unauthorized("enrollment code is required".to_owned()))?;
    let pin = headers
        .get("x-enrollment-ca-pin")
        .and_then(|v| v.to_str().ok())
        .ok_or_else(|| {
            ApiError::Unauthorized("enrollment CA fingerprint is required".to_owned())
        })?;
    let key = req.wireguard_pubkey_b64.as_deref().unwrap_or("");
    if !STANDARD
        .decode(key)
        .is_ok_and(|bytes| bytes.len() == 32 && bytes.iter().any(|byte| *byte != 0))
    {
        return Err(ApiError::BadRequest(
            "a valid 32-byte WireGuard public key is required".to_owned(),
        ));
    }
    enroll_code_csr(&state, token, pin, req).await
}

pub(crate) async fn enroll_bootstrap_csr(
    state: &AppState,
    req: zorva_core::CsrEnrollRequest,
) -> Result<(StatusCode, Json<zorva_core::CsrEnrollResponse>), ApiError> {
    let (record, cert) = prepare_csr_enrollment(state, &req)?;
    let identity = csr_identity_sha256(&req.csr)?;
    ensure_enrollment_allowed_for_token(state, record.id).await?;
    verify_bootstrap_key_binding(state, &req)?;
    let prepared = allocate_and_sign_bootstrap(
        state,
        record.id,
        req.wireguard_pubkey_b64.as_deref(),
        &identity,
        None,
    )
    .await?;
    let bootstrap = prepared.as_ref().map(|(signed, _)| signed.clone());
    let device_id = record.id;
    let persist_res: Result<(), ApiError> = async {
        match &state.store {
            DeviceStore::Memory(mem) => {
                let mut guard = mem.write().await;
                if guard.devices.contains_key(&record.id) {
                    return Err(ApiError::Forbidden(
                        "device ID already registered".to_owned(),
                    ));
                }
                guard.certificates.insert(
                    cert.fingerprint_sha256.clone(),
                    crate::StoredDeviceCert {
                        device_id: record.id,
                        fingerprint_sha256: cert.fingerprint_sha256.clone(),
                        not_after: cert.not_after,
                        revoked_at: None,
                        identity_sha256: Some(identity.clone()),
                    },
                );
                guard.devices.insert(
                    record.id,
                    StoredDevice {
                        record,
                        policy_sequence: 0,
                        last_confirmed_check_state: None,
                        packages: None,
                        flatpak: None,
                        firmware: None,
                    },
                );
            }
            DeviceStore::Postgres(pool) => {
                let mut tx = pool.begin().await.map_err(|_| ApiError::Internal)?;
                insert_postgres_device(&mut tx, &record).await?;
                crate::store_postgres_device_cert(
                    &mut tx,
                    record.id,
                    &cert,
                    req.csr.tpm_backed,
                    Some(&identity),
                )
                .await?;
                tx.commit().await.map_err(|_| ApiError::Internal)?;
            }
        }
        Ok(())
    }
    .await;
    if let Err(err) = persist_res {
        rollback_bootstrap(state, bootstrap.as_ref(), device_id).await;
        return Err(err);
    }
    let response = zorva_core::CsrEnrollResponse {
        enrollment: EnrollmentState::Enrolled,
        certificate: cert,
        wireguard_bootstrap: bootstrap,
    };
    if let Some((_, generation)) = prepared
        && let Some(config) = state.public_enroll()
        && let Err(err) = crate::bootstrap_alloc::provision_fenced_assignment(
            &state.store,
            state.wireguard_host(),
            config,
            device_id,
            generation,
        )
        .await
    {
        tracing::error!(%err, %device_id, "fenced WireGuard peer provisioning failed; assignment remains pending");
        return Err(ApiError::Internal);
    }
    Ok((StatusCode::CREATED, Json(response)))
}

fn verify_bootstrap_key_binding(
    state: &AppState,
    req: &zorva_core::CsrEnrollRequest,
) -> Result<(), ApiError> {
    let (Some(_), Some(key)) = (state.public_enroll(), req.wireguard_pubkey_b64.as_deref()) else {
        return Ok(());
    };
    let signature = req.wireguard_key_signature_b64.as_deref().ok_or_else(|| {
        ApiError::BadRequest(
            "device identity signature for the WireGuard key is required".to_owned(),
        )
    })?;
    zorva_core::verify_wireguard_binding(&req.csr, key, signature).map_err(|_| {
        ApiError::BadRequest("invalid device identity signature for the WireGuard key".to_owned())
    })
}

#[cfg(test)]
async fn issue_bootstrap(
    state: &AppState,
    device_id: zorva_core::DeviceId,
    public_key: Option<&str>,
) -> Result<Option<zorva_core::enrollment::SignedWireGuardBootstrap>, ApiError> {
    let Some((signed, generation)) =
        allocate_and_sign_bootstrap(state, device_id, public_key, "test-identity-sha256", None)
            .await?
    else {
        return Ok(None);
    };
    if let Some(config) = state.public_enroll() {
        crate::bootstrap_alloc::provision_fenced_assignment(
            &state.store,
            state.wireguard_host(),
            config,
            device_id,
            generation,
        )
        .await
        .map_err(|_| ApiError::Internal)?;
    }
    Ok(Some(signed))
}

async fn allocate_and_sign_bootstrap(
    state: &AppState,
    device_id: zorva_core::DeviceId,
    public_key: Option<&str>,
    identity_sha256: &str,
    code_hash: Option<&str>,
) -> Result<Option<(zorva_core::enrollment::SignedWireGuardBootstrap, i64)>, ApiError> {
    let (Some(config), Some(public_key)) = (state.public_enroll(), public_key) else {
        return Ok(None);
    };
    let reserved = crate::mesh::management_reservations(Some(config));
    let host_peers = if let Some(interface) = config.wireguard_interface.as_deref() {
        state
            .wireguard_host()
            .list_peers(interface)
            .await
            .map_err(|err| {
                tracing::warn!(%err, interface, "failed to inspect WireGuard peers before bootstrap allocation");
                ApiError::Internal
            })?
    } else {
        Vec::new()
    };
    let assignment = crate::bootstrap_alloc::allocate_bootstrap_assignment(
        &state.store,
        device_id,
        public_key,
        identity_sha256,
        code_hash,
        &reserved,
        &host_peers,
    )
    .await?;
    let payload = WireGuardBootstrap {
        device_id,
        device_public_key_b64: assignment.wireguard_pubkey,
        address: format!("{}/32", assignment.ipv4_cgnat),
        server_public_key_b64: config.server_public_key_b64.clone(),
        endpoint: config.endpoint.clone(),
        private_management_url: config.private_management_url.clone(),
        issued_at: Utc::now(),
    };
    let key = state.active_signing_key().await;
    let signed = sign_wireguard_bootstrap(&key, payload).map_err(|_| ApiError::Internal)?;
    Ok(Some((signed, assignment.generation)))
}

fn prepare_csr_enrollment(
    state: &AppState,
    req: &zorva_core::CsrEnrollRequest,
) -> Result<(DeviceRecord, zorva_core::ClientCertBundle), ApiError> {
    let hostname =
        validate_hostname(&req.hostname).map_err(|e| ApiError::BadRequest(e.to_string()))?;
    let pubkey =
        zorva_core::verify_device_csr(&req.csr).map_err(|e| ApiError::BadRequest(e.to_string()))?;
    let cert = state
        .device_ca
        .issue_client_cert(req.csr.device_id, &pubkey, 86_400)
        .map_err(|_| ApiError::Internal)?;
    let mut record =
        build_enrolled_device_record(req.csr.device_id, hostname.to_owned(), Utc::now());
    record.form_factor = req.form_factor;
    record.platform = req.platform;
    "unknown".clone_into(&mut record.status.os_version);
    record
        .status
        .facts
        .insert("tpm_backed".to_owned(), req.csr.tpm_backed.to_string());
    Ok((record, cert))
}

/// Returns the lowercase hex SHA-256 of the Ed25519 identity key that signed a CSR.
pub(crate) fn csr_identity_sha256(csr: &zorva_core::DeviceCsr) -> Result<String, ApiError> {
    let pubkey =
        zorva_core::verify_device_csr(csr).map_err(|e| ApiError::BadRequest(e.to_string()))?;
    Ok(sha256_fingerprint_hex(&pubkey))
}

/// Recover a Windows identity without replacing the device record or changing its policy.
/// A lost response or expired certificate still requires an available code. Claim the code
/// and replace the previous certificates under the same lock or transaction.
#[expect(
    clippy::too_many_lines,
    reason = "Verifies Windows identity, code tenant ownership, and certificate rotation in both stores"
)]
async fn recover_windows_identity(
    store: &DeviceStore,
    device_id: zorva_core::DeviceId,
    token: &str,
    issued: &IssuedCert<'_>,
) -> Result<bool, ApiError> {
    let hash = hash_token_hex(token.trim());
    let now = Utc::now();
    let pack_conflict = || {
        ApiError::Forbidden(
            "Recovery requires a code without a default pack. The existing policy stays in effect."
                .into(),
        )
    };
    match store {
        DeviceStore::Memory(mem) => {
            let mut guard = mem.write().await;
            let matches = guard.devices.get(&device_id).is_some_and(|device| {
                device.record.enrollment == EnrollmentState::Enrolled
                    && device.record.platform == Platform::Windows
            }) && guard.certificates.values().any(|cert| {
                cert.device_id == device_id
                    && cert.revoked_at.is_none()
                    && cert.identity_sha256.as_deref() == Some(issued.identity_sha256)
            });
            if !matches {
                return Ok(false);
            }
            let device_tenant = guard.tenancy.device_tenant(device_id);
            let code_id = guard
                .enrollment
                .codes
                .values()
                .find(|c| c.code_hash == hash)
                .map(|c| c.view.code_id.clone())
                .ok_or_else(|| ApiError::Unauthorized("invalid enrollment code".to_owned()))?;
            let code_tenant = guard.tenancy.enrollment_code_tenant(&code_id);
            if code_tenant != device_tenant {
                return Err(crate::tenancy::cross_tenant_forbidden());
            }
            let code = guard
                .enrollment
                .codes
                .get_mut(&code_id)
                .ok_or_else(|| ApiError::Unauthorized("invalid enrollment code".to_owned()))?;
            check_code_availability(
                code.view.revoked_at,
                code.view.expires_at,
                code.view.used_count,
                code.view.max_uses,
                now,
            )?;
            if code.view.default_pack_id.is_some() {
                return Err(pack_conflict());
            }
            verify_review(Some(*issued), None)?;
            code.view.used_count += 1;
            for cert in guard
                .certificates
                .values_mut()
                .filter(|c| c.device_id == device_id && c.revoked_at.is_none())
            {
                cert.revoked_at = Some(now);
            }
            guard.certificates.insert(
                issued.cert.fingerprint_sha256.clone(),
                crate::StoredDeviceCert {
                    device_id,
                    fingerprint_sha256: issued.cert.fingerprint_sha256.clone(),
                    not_after: issued.cert.not_after,
                    revoked_at: None,
                    identity_sha256: Some(issued.identity_sha256.to_owned()),
                },
            );
        }
        DeviceStore::Postgres(pool) => {
            let mut tx = pool.begin().await.map_err(|_| ApiError::Internal)?;
            let found: Option<Uuid> = sqlx::query_scalar(
                "SELECT d.tenant_id FROM devices d JOIN device_certificates c ON d.id = c.device_id
                WHERE d.id = $1 AND d.enrollment = $2 AND d.platform = $3 AND c.identity_sha256 = $4
                AND c.revoked_at IS NULL FOR UPDATE OF d, c",
            )
            .bind(device_id.as_uuid())
            .bind(crate::serialize_enum(&EnrollmentState::Enrolled)?)
            .bind(crate::serialize_enum(&Platform::Windows)?)
            .bind(issued.identity_sha256)
            .fetch_optional(&mut *tx)
            .await
            .map_err(|_| ApiError::Internal)?;
            let Some(device_tenant) = found else {
                return Ok(false);
            };
            let (default_pack_id, code_tenant) = claim_postgres_code(&mut tx, &hash, now).await?;
            if code_tenant != device_tenant {
                return Err(crate::tenancy::cross_tenant_forbidden());
            }
            if default_pack_id.is_some() {
                return Err(pack_conflict());
            }
            verify_review(Some(*issued), None)?;
            sqlx::query("UPDATE device_certificates SET revoked_at = $2 WHERE device_id = $1 AND revoked_at IS NULL")
                .bind(device_id.as_uuid()).bind(now).execute(&mut *tx).await.map_err(|_| ApiError::Internal)?;
            crate::store_postgres_device_cert(
                &mut tx,
                device_id,
                issued.cert,
                issued.tpm_backed,
                Some(issued.identity_sha256),
            )
            .await?;
            tx.commit().await.map_err(|_| ApiError::Internal)?;
        }
    }
    Ok(true)
}

/// The parts of an enrollment code that decide whether it can be used.
struct CodeTerms {
    tenant_id: Uuid,
    max_uses: u32,
    used_count: u32,
    expires_at: chrono::DateTime<Utc>,
    revoked_at: Option<chrono::DateTime<Utc>>,
    default_pack_id: Option<String>,
}

async fn load_code_terms(store: &DeviceStore, token: &str) -> Result<CodeTerms, ApiError> {
    let hash = hash_token_hex(token.trim());
    match store {
        DeviceStore::Memory(mem) => {
            let guard = mem.read().await;
            let code = guard
                .enrollment
                .codes
                .values()
                .find(|code| code.code_hash == hash)
                .ok_or_else(|| ApiError::Unauthorized("invalid enrollment code".to_owned()))?;
            let tenant_id = guard.tenancy.enrollment_code_tenant(&code.view.code_id);
            Ok(CodeTerms {
                tenant_id,
                max_uses: code.view.max_uses,
                used_count: code.view.used_count,
                expires_at: code.view.expires_at,
                revoked_at: code.view.revoked_at,
                default_pack_id: code.view.default_pack_id.clone(),
            })
        }
        DeviceStore::Postgres(pool) => {
            let row = sqlx::query(
                "SELECT tenant_id, max_uses, used_count, expires_at, revoked_at, default_pack_id FROM enrollment_codes WHERE code_hash = $1",
            )
            .bind(&hash)
            .fetch_optional(pool)
            .await
            .map_err(|_| ApiError::Internal)?
            .ok_or_else(|| ApiError::Unauthorized("invalid enrollment code".to_owned()))?;
            let max: i32 = row.try_get("max_uses").map_err(|_| ApiError::Internal)?;
            let used: i32 = row.try_get("used_count").map_err(|_| ApiError::Internal)?;
            Ok(CodeTerms {
                tenant_id: row.try_get("tenant_id").map_err(|_| ApiError::Internal)?,
                max_uses: u32::try_from(max).map_err(|_| ApiError::Internal)?,
                used_count: u32::try_from(used).map_err(|_| ApiError::Internal)?,
                expires_at: row.try_get("expires_at").map_err(|_| ApiError::Internal)?,
                revoked_at: row.try_get("revoked_at").map_err(|_| ApiError::Internal)?,
                default_pack_id: row
                    .try_get("default_pack_id")
                    .map_err(|_| ApiError::Internal)?,
            })
        }
    }
}

/// Builds the pack view for a preview. Check titles come from the catalog when it has them.
async fn preview_pack(
    store: &DeviceStore,
    code_tenant_id: Uuid,
    pack_id: &str,
) -> Result<zorva_core::EnrollmentPreviewPack, ApiError> {
    let Some((owner, builtin)) = crate::tenancy::resolve_pack_tenant(store, pack_id).await? else {
        return Err(ApiError::NotFound(format!(
            "check pack '{pack_id}' not found"
        )));
    };
    if !builtin && owner != code_tenant_id {
        return Err(crate::tenancy::cross_tenant_forbidden());
    }
    let (pack, catalog) = match store {
        DeviceStore::Memory(mem) => {
            let guard = mem.read().await;
            let pack = guard
                .packs
                .packs
                .get(pack_id)
                .map(|stored| stored.pack.clone())
                .ok_or_else(|| ApiError::NotFound(format!("check pack '{pack_id}' not found")))?;
            (pack, guard.checks.catalog.clone())
        }
        DeviceStore::Postgres(pool) => {
            let mut connection = pool.acquire().await.map_err(|_| ApiError::Internal)?;
            let stored = crate::packs::load_postgres_pack(&mut connection, pack_id).await?;
            (stored.pack, BTreeMap::new())
        }
    };
    let titles: BTreeMap<String, String> = catalog
        .values()
        .map(|definition| (definition.id.to_string(), definition.title.clone()))
        .collect();
    let resolved = crate::packs::resolve_checks(&pack, &[], &BTreeMap::new())?;
    let fingerprint =
        zorva_core::check_policy_fingerprint(&resolved).map_err(|_| ApiError::Internal)?;
    let check_count = u32::try_from(resolved.len()).map_err(|_| ApiError::Internal)?;
    if resolved.len() > zorva_core::ENROLLMENT_PREVIEW_MAX_CHECKS {
        return Err(ApiError::Unprocessable(
            "The pack is too large to review.".into(),
        ));
    }
    let checks = resolved
        .into_iter()
        .map(|check| {
            let check_id = check.check_id.to_string();
            zorva_core::EnrollmentPreviewCheck {
                title: titles
                    .get(&check_id)
                    .cloned()
                    .unwrap_or_else(|| check_id.clone()),
                check_id,
                mode: check.mode,
                params: check.params,
            }
        })
        .collect();
    Ok(zorva_core::EnrollmentPreviewPack {
        fingerprint,
        pack_id: pack.id,
        pack_version: pack.version,
        check_count,
        checks,
    })
}

/// Describes an enrollment code without redeeming it, so the device can show it first.
#[utoipa::path(
    post, path = "/api/v1/enroll/preview",
    request_body = api_schema::EnrollmentPreviewRequestSchema,
    responses(
        (status = 200, description = "What the enrollment code will do. The code is not used.", body = api_schema::EnrollmentPreviewSchema),
        (status = 401, description = "Invalid enrollment code"),
        (status = 403, description = "CA pin mismatch, or the code is revoked, expired or used up"),
        (status = 404, description = "The code's check pack no longer exists"),
        (status = 422, description = "Pack exceeds the preview limit"),
        (status = 500, description = "Store failure")
    )
)]
pub(crate) async fn enroll_preview(
    State(state): State<AppState>,
    Json(req): Json<zorva_core::EnrollmentPreviewRequest>,
) -> Result<Json<zorva_core::EnrollmentPreview>, ApiError> {
    verify_ca_pin_sha256(state.device_ca.ca_cert_der(), &req.ca_fingerprint_sha256)
        .map_err(ApiError::Forbidden)?;
    let terms = load_code_terms(&state.store, &req.token).await?;
    check_code_availability(
        terms.revoked_at,
        terms.expires_at,
        terms.used_count,
        terms.max_uses,
        Utc::now(),
    )?;
    let default_pack = match terms.default_pack_id.as_deref() {
        Some(pack_id) => Some(preview_pack(&state.store, terms.tenant_id, pack_id).await?),
        None => None,
    };
    Ok(Json(zorva_core::EnrollmentPreview {
        // The device replaces this with the origin from the code it was given.
        manager_origin: state
            .public_enroll()
            .map_or_else(String::new, |config| config.origin.clone()),
        ca_fingerprint_sha256: sha256_fingerprint_hex(state.device_ca.ca_cert_der()),
        policy_key_ids: state
            .policy_keys()
            .await
            .into_iter()
            .map(|key| key.key_id)
            .collect(),
        default_pack,
        expires_at: terms.expires_at,
        uses_remaining: terms.max_uses.saturating_sub(terms.used_count),
    }))
}

fn check_code_availability(
    revoked: Option<chrono::DateTime<Utc>>,
    expires: chrono::DateTime<Utc>,
    used: u32,
    max: u32,
    now: chrono::DateTime<Utc>,
) -> Result<(), ApiError> {
    let detail = if revoked.is_some() {
        "enrollment code has been revoked"
    } else if expires <= now {
        "enrollment code has expired"
    } else if used >= max {
        "enrollment code usage limit exhausted"
    } else {
        return Ok(());
    };
    Err(ApiError::Forbidden(detail.to_owned()))
}

/// Rejects an enrollment before any peer or certificate side effect happens.
async fn ensure_enrollment_allowed(
    store: &DeviceStore,
    token: &str,
    device_id: zorva_core::DeviceId,
) -> Result<(), ApiError> {
    let now = Utc::now();
    let hash = hash_token_hex(token.trim());
    match store {
        DeviceStore::Memory(mem) => {
            let guard = mem.read().await;
            let code = guard
                .enrollment
                .codes
                .values()
                .find(|code| code.code_hash == hash)
                .ok_or_else(|| ApiError::Unauthorized("invalid enrollment code".to_owned()))?;
            check_code_availability(
                code.view.revoked_at,
                code.view.expires_at,
                code.view.used_count,
                code.view.max_uses,
                now,
            )?;
            if guard.devices.contains_key(&device_id) {
                return Err(ApiError::Forbidden(
                    "device ID already registered".to_owned(),
                ));
            }
        }
        DeviceStore::Postgres(pool) => {
            let row = sqlx::query(
                "SELECT max_uses, used_count, expires_at, revoked_at FROM enrollment_codes WHERE code_hash = $1",
            )
            .bind(&hash)
            .fetch_optional(pool)
            .await
            .map_err(|_| ApiError::Internal)?
            .ok_or_else(|| ApiError::Unauthorized("invalid enrollment code".to_owned()))?;
            let used: i32 = row.try_get("used_count").map_err(|_| ApiError::Internal)?;
            let max: i32 = row.try_get("max_uses").map_err(|_| ApiError::Internal)?;
            let expires: chrono::DateTime<Utc> =
                row.try_get("expires_at").map_err(|_| ApiError::Internal)?;
            let revoked: Option<chrono::DateTime<Utc>> =
                row.try_get("revoked_at").map_err(|_| ApiError::Internal)?;
            check_code_availability(
                revoked,
                expires,
                u32::try_from(used).map_err(|_| ApiError::Internal)?,
                u32::try_from(max).map_err(|_| ApiError::Internal)?,
                now,
            )?;
            let exists: bool =
                sqlx::query_scalar("SELECT EXISTS (SELECT 1 FROM devices WHERE id = $1)")
                    .bind(device_id.as_uuid())
                    .fetch_one(pool)
                    .await
                    .map_err(|_| ApiError::Internal)?;
            if exists {
                return Err(ApiError::Forbidden(
                    "device ID already registered".to_owned(),
                ));
            }
        }
    }
    Ok(())
}

/// Rejects a duplicate device for token-based enrollment.
async fn ensure_enrollment_allowed_for_token(
    state: &AppState,
    device_id: zorva_core::DeviceId,
) -> Result<(), ApiError> {
    let registered = match &state.store {
        DeviceStore::Memory(mem) => mem.read().await.devices.contains_key(&device_id),
        DeviceStore::Postgres(pool) => {
            sqlx::query_scalar::<_, bool>("SELECT EXISTS (SELECT 1 FROM devices WHERE id = $1)")
                .bind(device_id.as_uuid())
                .fetch_one(pool)
                .await
                .map_err(|_| ApiError::Internal)?
        }
    };
    if registered {
        return Err(ApiError::Forbidden(
            "device ID already registered".to_owned(),
        ));
    }
    Ok(())
}

async fn device_is_registered(state: &AppState, device_id: zorva_core::DeviceId) -> bool {
    match &state.store {
        DeviceStore::Memory(mem) => mem.read().await.devices.contains_key(&device_id),
        DeviceStore::Postgres(pool) => {
            sqlx::query_scalar::<_, bool>("SELECT EXISTS (SELECT 1 FROM devices WHERE id = $1)")
                .bind(device_id.as_uuid())
                .fetch_one(pool)
                .await
                .unwrap_or(true)
        }
    }
}

/// Removes a provisioned peer when the enrollment commit fails, unless another concurrent
/// enrollment already committed this device.
async fn rollback_bootstrap(
    state: &AppState,
    bootstrap: Option<&zorva_core::enrollment::SignedWireGuardBootstrap>,
    device_id: zorva_core::DeviceId,
) {
    if bootstrap.is_none() || device_is_registered(state, device_id).await {
        return;
    }
    if let Err(error) = crate::bootstrap_alloc::begin_device_unenroll_removal(
        &state.store,
        state.wireguard_host(),
        state.public_enroll(),
        device_id,
    )
    .await
    {
        tracing::warn!(%error, device = %device_id, "bootstrap assignment rollback deferred");
    }
}

/// A certificate issued to an enrolling device, stored with the code redemption.
#[derive(Clone, Copy)]
struct IssuedCert<'a> {
    cert: &'a zorva_core::ClientCertBundle,
    tpm_backed: bool,
    identity_sha256: &'a str,
    reviewed: Option<&'a str>,
    recovery_response: Option<&'a zorva_core::CsrEnrollResponse>,
}

fn verify_review(
    issued: Option<IssuedCert<'_>>,
    checks: Option<&[zorva_core::ResolvedCheck]>,
) -> Result<(), ApiError> {
    if let Some(expected) = issued.and_then(|cert| cert.reviewed) {
        let actual = checks
            .map(zorva_core::check_policy_fingerprint)
            .transpose()
            .map_err(|_| ApiError::Internal)?;
        if expected != actual.as_deref().unwrap_or("none") {
            return Err(ApiError::Forbidden(
                "The policy changed after review. Review it again.".into(),
            ));
        }
    }
    Ok(())
}

async fn redeem_code(
    store: &DeviceStore,
    token: &str,
    mut record: DeviceRecord,
    cert: Option<IssuedCert<'_>>,
) -> Result<DeviceRecord, ApiError> {
    let now = record.status.last_seen;
    let hash = hash_token_hex(token.trim());
    match store {
        DeviceStore::Memory(mem) => {
            let mut guard = mem.write().await;
            let code = guard
                .enrollment
                .codes
                .values()
                .find(|c| c.code_hash == hash)
                .ok_or_else(|| ApiError::Unauthorized("invalid enrollment code".to_owned()))?;
            check_code_availability(
                code.view.revoked_at,
                code.view.expires_at,
                code.view.used_count,
                code.view.max_uses,
                now,
            )?;
            let code_id = code.view.code_id.clone();
            let code_tenant_id = guard.tenancy.enrollment_code_tenant(&code_id);
            if guard.devices.contains_key(&record.id) {
                return Err(ApiError::Forbidden(
                    "device ID already registered".to_owned(),
                ));
            }
            if code.view.default_pack_id.is_none() {
                verify_review(cert, None)?;
            }
            if let Some(pack_id) = &code.view.default_pack_id {
                let pack_entry = guard.packs.packs.get(pack_id).ok_or_else(|| {
                    ApiError::NotFound(format!("check pack '{pack_id}' not found"))
                })?;
                if !pack_entry.builtin && guard.tenancy.pack_tenant(pack_id) != code_tenant_id {
                    return Err(crate::tenancy::cross_tenant_forbidden());
                }
                let pack = &pack_entry.pack;
                let resolved_checks = crate::packs::resolve_checks(pack, &[], &BTreeMap::new())?;
                verify_review(cert, Some(&resolved_checks))?;
                record.spec.checks.clone_from(&resolved_checks);
                let assignment = DeviceAssignment {
                    device_id: record.id,
                    pack_id: pack.id.clone(),
                    pack_version: pack.version.clone(),
                    overrides: Vec::new(),
                    resolved_checks,
                    maintenance_window_utc: None,
                    // Recomputed for each read of the assignment.
                    excluded_checks: Vec::new(),
                    updated_at: now,
                };
                guard.packs.assignments.insert(record.id, assignment);
            }
            guard
                .tenancy
                .device_tenants
                .insert(record.id, code_tenant_id);
            guard.devices.insert(
                record.id,
                StoredDevice {
                    record: record.clone(),
                    policy_sequence: 0,
                    last_confirmed_check_state: None,
                    packages: None,
                    flatpak: None,
                    firmware: None,
                },
            );
            if let Some(issued) = cert {
                guard.certificates.insert(
                    issued.cert.fingerprint_sha256.clone(),
                    crate::StoredDeviceCert {
                        device_id: record.id,
                        fingerprint_sha256: issued.cert.fingerprint_sha256.clone(),
                        not_after: issued.cert.not_after,
                        revoked_at: None,
                        identity_sha256: Some(issued.identity_sha256.to_owned()),
                    },
                );
                if let Some(recovery) = issued.recovery_response
                    && let Some(assignment) = guard.bootstrap.assignments.get_mut(&record.id)
                {
                    assignment.recovery_response = Some(recovery.clone());
                    assignment.updated_at = now;
                }
            }
            if let Some(code) = guard.enrollment.codes.get_mut(&code_id) {
                code.view.used_count += 1;
            }
        }
        DeviceStore::Postgres(pool) => redeem_postgres_code(pool, &hash, &mut record, cert).await?,
    }
    Ok(record)
}

async fn redeem_postgres_code(
    pool: &sqlx::PgPool,
    hash: &str,
    record: &mut DeviceRecord,
    cert: Option<IssuedCert<'_>>,
) -> Result<(), ApiError> {
    let now = record.status.last_seen;
    let mut tx = pool.begin().await.map_err(|_| ApiError::Internal)?;
    let (pack_id, code_tenant_id) = claim_postgres_code(&mut tx, hash, now).await?;
    insert_postgres_device_for_tenant(&mut tx, record, code_tenant_id).await?;
    if let Some(pack_id) = pack_id {
        let assignment = crate::packs::assign_postgres_pack_on(
            &mut tx,
            record.id,
            zorva_core::DeviceAssignmentRequest {
                pack_id,
                overrides: Vec::new(),
                maintenance_window_utc: None,
            },
            now,
        )
        .await?;
        verify_review(cert, Some(&assignment.resolved_checks))?;
        record.spec.checks = assignment.resolved_checks;
    } else {
        verify_review(cert, None)?;
    }
    if let Some(issued) = cert {
        crate::store_postgres_device_cert(
            &mut tx,
            record.id,
            issued.cert,
            issued.tpm_backed,
            Some(issued.identity_sha256),
        )
        .await?;
        if let Some(recovery) = issued.recovery_response {
            sqlx::query(
                "UPDATE bootstrap_address_assignments
                 SET recovery_response_json = $2, updated_at = $3
                 WHERE device_id = $1",
            )
            .bind(record.id.as_uuid())
            .bind(sqlx::types::Json(recovery))
            .bind(now)
            .execute(&mut *tx)
            .await
            .map_err(|_| ApiError::Internal)?;
        }
    }
    tx.commit().await.map_err(|_| ApiError::Internal)?;
    Ok(())
}

async fn insert_postgres_device(
    connection: &mut sqlx::PgConnection,
    record: &DeviceRecord,
) -> Result<(), ApiError> {
    insert_postgres_device_for_tenant(connection, record, crate::tenancy::DEFAULT_TENANT_ID).await
}

async fn insert_postgres_device_for_tenant(
    connection: &mut sqlx::PgConnection,
    record: &DeviceRecord,
    tenant_id: uuid::Uuid,
) -> Result<(), ApiError> {
    let now = record.status.last_seen;
    let inserted = sqlx::query(
        "INSERT INTO devices (id, tenant_id, hostname, platform, form_factor, enrollment, spec, status, updated_at)
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9) ON CONFLICT (id) DO NOTHING",
    )
    .bind(record.id.as_uuid())
    .bind(tenant_id)
    .bind(&record.hostname)
    .bind(crate::serialize_enum(&record.platform)?)
    .bind(crate::serialize_enum(&record.form_factor)?)
    .bind(crate::serialize_enum(&record.enrollment)?)
    .bind(sqlx::types::Json(&record.spec))
    .bind(sqlx::types::Json(&record.status))
    .bind(now)
    .execute(connection)
    .await
    .map_err(|_| ApiError::Internal)?;
    if inserted.rows_affected() == 0 {
        return Err(ApiError::Forbidden(
            "device ID already registered".to_owned(),
        ));
    }
    Ok(())
}

async fn claim_postgres_code(
    connection: &mut sqlx::PgConnection,
    hash: &str,
    now: chrono::DateTime<Utc>,
) -> Result<(Option<String>, uuid::Uuid), ApiError> {
    let row = sqlx::query(
        "SELECT code_id, tenant_id, max_uses, used_count, default_pack_id, expires_at, revoked_at
         FROM enrollment_codes WHERE code_hash = $1 FOR UPDATE",
    )
    .bind(hash)
    .fetch_optional(&mut *connection)
    .await
    .map_err(|_| ApiError::Internal)?
    .ok_or_else(|| ApiError::Unauthorized("invalid enrollment code".to_owned()))?;
    let used: i32 = row.try_get("used_count").map_err(|_| ApiError::Internal)?;
    let max: i32 = row.try_get("max_uses").map_err(|_| ApiError::Internal)?;
    check_code_availability(
        row.try_get("revoked_at").map_err(|_| ApiError::Internal)?,
        row.try_get("expires_at").map_err(|_| ApiError::Internal)?,
        u32::try_from(used).map_err(|_| ApiError::Internal)?,
        u32::try_from(max).map_err(|_| ApiError::Internal)?,
        now,
    )?;
    let id: String = row.try_get("code_id").map_err(|_| ApiError::Internal)?;
    let tenant_id: uuid::Uuid = row.try_get("tenant_id").map_err(|_| ApiError::Internal)?;
    sqlx::query("UPDATE enrollment_codes SET used_count = used_count + 1 WHERE code_id = $1")
        .bind(id)
        .execute(connection)
        .await
        .map_err(|_| ApiError::Internal)?;
    let pack_id: Option<String> = row
        .try_get("default_pack_id")
        .map_err(|_| ApiError::Internal)?;
    Ok((pack_id, tenant_id))
}

fn build_enrolled_device_record(
    device_id: zorva_core::DeviceId,
    hostname: String,
    now: chrono::DateTime<Utc>,
) -> DeviceRecord {
    DeviceRecord {
        id: device_id,
        hostname,
        platform: Platform::Fedora,
        form_factor: FormFactor::Desktop,
        enrollment: EnrollmentState::Enrolled,
        spec: DeviceSpec::default(),
        status: DeviceStatus {
            os_version: "45".to_owned(),
            compliant: false,
            last_seen: now,
            last_contact: None,
            package_summary: PackageSummary::default(),
            facts: BTreeMap::new(),
            policy_statuses: Vec::new(),
            applied_policy_sequence: None,
            tamper_events: Vec::new(),
            reboot_required: false,
            repo_audit: None,
            flatpak_summary: None,
            firmware_summary: None,
            disk_encryption: None,
            check_results: Vec::new(),
            check_results_complete: None,
            check_policy_fingerprint: None,
            protection_state: None,
            protection_summary: None,
            mesh_state: None,
            agent: None,
            telemetry: None,
            state: DeviceState::Stale,
        },
    }
}

async fn load_tenant_codes(
    store: &DeviceStore,
    tenant_id: uuid::Uuid,
) -> Result<Vec<StoredEnrollmentCode>, ApiError> {
    match store {
        DeviceStore::Postgres(pool) => {
            let rows = sqlx::query(
                "SELECT code_id, code_hash, max_uses, used_count, default_pack_id, created_by, created_at, expires_at, revoked_at FROM enrollment_codes WHERE tenant_id = $1",
            )
            .bind(tenant_id)
            .fetch_all(pool)
            .await
            .map_err(|_| ApiError::Internal)?;
            rows.into_iter()
                .map(|r| -> Result<StoredEnrollmentCode, ApiError> {
                    let max_i32: i32 = r.try_get("max_uses").map_err(|_| ApiError::Internal)?;
                    let used_i32: i32 = r.try_get("used_count").map_err(|_| ApiError::Internal)?;
                    Ok(StoredEnrollmentCode {
                        code_hash: r.try_get("code_hash").map_err(|_| ApiError::Internal)?,
                        view: EnrollmentCodeView {
                            code_id: r.try_get("code_id").map_err(|_| ApiError::Internal)?,
                            max_uses: u32::try_from(max_i32).unwrap_or(1),
                            used_count: u32::try_from(used_i32).unwrap_or(0),
                            default_pack_id: r
                                .try_get("default_pack_id")
                                .map_err(|_| ApiError::Internal)?,
                            created_by: r.try_get("created_by").map_err(|_| ApiError::Internal)?,
                            created_at: r.try_get("created_at").map_err(|_| ApiError::Internal)?,
                            expires_at: r.try_get("expires_at").map_err(|_| ApiError::Internal)?,
                            revoked_at: r.try_get("revoked_at").map_err(|_| ApiError::Internal)?,
                            compact_code: None,
                        },
                    })
                })
                .collect::<Result<Vec<_>, _>>()
        }
        DeviceStore::Memory(mem) => {
            let guard = mem.read().await;
            Ok(guard
                .enrollment
                .codes
                .iter()
                .filter(|(id, _)| guard.tenancy.enrollment_code_tenant(id) == tenant_id)
                .map(|(_, c)| c.clone())
                .collect())
        }
    }
}

#[cfg(test)]
#[expect(dead_code, reason = "helper for code inspection tests")]
async fn load_all_codes(store: &DeviceStore) -> Result<Vec<StoredEnrollmentCode>, ApiError> {
    match store {
        DeviceStore::Postgres(pool) => {
            let rows = sqlx::query(
                "SELECT code_id, code_hash, max_uses, used_count, default_pack_id, created_by, created_at, expires_at, revoked_at FROM enrollment_codes",
            )
            .fetch_all(pool)
            .await
            .map_err(|_| ApiError::Internal)?;
            rows.into_iter()
                .map(|r| -> Result<StoredEnrollmentCode, ApiError> {
                    let max_i32: i32 = r.try_get("max_uses").map_err(|_| ApiError::Internal)?;
                    let used_i32: i32 = r.try_get("used_count").map_err(|_| ApiError::Internal)?;
                    Ok(StoredEnrollmentCode {
                        code_hash: r.try_get("code_hash").map_err(|_| ApiError::Internal)?,
                        view: EnrollmentCodeView {
                            code_id: r.try_get("code_id").map_err(|_| ApiError::Internal)?,
                            max_uses: u32::try_from(max_i32).unwrap_or(1),
                            used_count: u32::try_from(used_i32).unwrap_or(0),
                            default_pack_id: r
                                .try_get("default_pack_id")
                                .map_err(|_| ApiError::Internal)?,
                            created_by: r.try_get("created_by").map_err(|_| ApiError::Internal)?,
                            created_at: r.try_get("created_at").map_err(|_| ApiError::Internal)?,
                            expires_at: r.try_get("expires_at").map_err(|_| ApiError::Internal)?,
                            revoked_at: r.try_get("revoked_at").map_err(|_| ApiError::Internal)?,
                            compact_code: None,
                        },
                    })
                })
                .collect::<Result<Vec<_>, _>>()
        }
        DeviceStore::Memory(mem) => {
            let guard = mem.read().await;
            Ok(guard.enrollment.codes.values().cloned().collect())
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::build_router;
    use axum::{
        body::Body,
        http::{Request, header},
    };
    use tower::ServiceExt;
    use zorva_core::{AdminRole, DeviceId};

    #[tokio::test]
    #[ignore = "requires a disposable ZORVA_TEST_DATABASE_URL PostgreSQL database"]
    async fn postgres_csr_enrollment_code_is_redeemed_once() {
        let url = std::env::var("ZORVA_TEST_DATABASE_URL").expect("test database URL");
        let state = AppState::connect_postgres(&url, None, None, None)
            .await
            .expect("test database");
        let DeviceStore::Postgres(pool) = &state.store else {
            panic!("PostgreSQL store")
        };
        let id = Uuid::new_v4().to_string();
        let token = generate_random_token().expect("token");
        sqlx::query(
            "INSERT INTO enrollment_codes (code_id, code_hash, max_uses, used_count, default_pack_id, created_by, created_at, expires_at)
             VALUES ($1, $2, 1, 0, 'essentials', 'fixture', now(), now() + interval '1 hour')",
        ).bind(&id).bind(hash_token_hex(&token)).execute(pool).await.expect("create code");
        let request = || zorva_core::CsrEnrollRequest {
            hostname: "code-enrollment-fixture".to_owned(),
            platform: Platform::Fedora,
            form_factor: FormFactor::Desktop,
            csr: zorva_core::DeviceIdentityKey::generate(false)
                .expect("identity")
                .sign_csr(DeviceId::new()),
            wireguard_pubkey_b64: None,
            wireguard_key_signature_b64: None,
        };
        assert!(matches!(
            enroll_code_csr(&state, &token, "bad-pin", request()).await,
            Err(ApiError::Forbidden(_))
        ));
        let pin = sha256_fingerprint_hex(state.device_ca.ca_cert_der());
        let first = request();
        let second = request();
        let devices = vec![
            first.csr.device_id.as_uuid(),
            second.csr.device_id.as_uuid(),
        ];
        let (left, right) = tokio::join!(
            enroll_code_csr(&state, &token, &pin, first),
            enroll_code_csr(&state, &token, &pin, second),
        );
        match (left, right) {
            (Ok((StatusCode::CREATED, _)), Err(ApiError::Forbidden(_)))
            | (Err(ApiError::Forbidden(_)), Ok((StatusCode::CREATED, _))) => {}
            _ => panic!("one enrollment must succeed and one must be denied"),
        }
        let saved: i64 = sqlx::query_scalar(
            "SELECT count(*) FROM devices d JOIN device_assignments a ON a.device_id = d.id
             JOIN device_certificates c ON c.device_id = d.id
             WHERE d.id = ANY($1) AND a.pack_id = 'essentials'",
        )
        .bind(devices)
        .fetch_one(pool)
        .await
        .expect("read provisioned devices");
        assert_eq!(saved, 1);
        let used: i32 =
            sqlx::query_scalar("SELECT used_count FROM enrollment_codes WHERE code_id = $1")
                .bind(id)
                .fetch_one(pool)
                .await
                .expect("read usage count");
        assert_eq!(used, 1);
    }

    #[tokio::test]
    #[ignore = "requires a disposable ZORVA_TEST_DATABASE_URL PostgreSQL database"]
    async fn postgres_code_retry_preview_and_revocation_follow_the_identity_rules() {
        let url = std::env::var("ZORVA_TEST_DATABASE_URL").expect("test database URL");
        let state = AppState::connect_postgres(&url, None, None, None)
            .await
            .expect("test database");
        let DeviceStore::Postgres(pool) = &state.store else {
            panic!("PostgreSQL store")
        };
        let id = Uuid::new_v4().to_string();
        let token = generate_random_token().expect("token");
        sqlx::query(
            "INSERT INTO enrollment_codes (code_id, code_hash, max_uses, used_count, default_pack_id, created_by, created_at, expires_at)
             VALUES ($1, $2, 1, 0, 'essentials', 'fixture', now(), now() + interval '1 hour')",
        ).bind(&id).bind(hash_token_hex(&token)).execute(pool).await.expect("create code");
        let pin = sha256_fingerprint_hex(state.device_ca.ca_cert_der());
        let device = DeviceId::new();
        let identity = zorva_core::DeviceIdentityKey::generate(false).expect("identity");
        let request = |key: &zorva_core::DeviceIdentityKey| zorva_core::CsrEnrollRequest {
            hostname: "postgres-retry-fixture".to_owned(),
            platform: Platform::Windows,
            form_factor: FormFactor::Desktop,
            csr: key.sign_csr(device),
            wireguard_pubkey_b64: None,
            wireguard_key_signature_b64: None,
        };

        assert!(matches!(
            enroll_reviewed(&state, &token, &pin, request(&identity), Some("changed")).await,
            Err(ApiError::Forbidden(_))
        ));
        let (first, _) = enroll_code_csr(&state, &token, &pin, request(&identity))
            .await
            .expect("first enrollment");
        assert_eq!(first, StatusCode::CREATED);
        assert!(matches!(
            enroll_code_csr(&state, &token, &pin, request(&identity)).await,
            Err(ApiError::Forbidden(_))
        ));
        let recovery = generate_random_token().expect("token");
        sqlx::query("INSERT INTO enrollment_codes (code_id, code_hash, max_uses, used_count, created_by, created_at, expires_at)
             VALUES ($1, $2, 1, 0, 'fixture', now(), now() + interval '1 hour')")
             .bind(Uuid::new_v4().to_string()).bind(hash_token_hex(&recovery)).execute(pool).await.unwrap();
        // A different identity cannot take over the device ID.
        let impostor = zorva_core::DeviceIdentityKey::generate(false).expect("identity");
        assert!(matches!(
            enroll_code_csr(&state, &recovery, &pin, request(&impostor)).await,
            Err(ApiError::Forbidden(_))
        ));

        let (retry, _) = enroll_code_csr(&state, &recovery, &pin, request(&identity))
            .await
            .expect("recovery");
        assert_eq!(retry, StatusCode::OK);
        assert!(matches!(
            enroll_code_csr(&state, &recovery, &pin, request(&identity)).await,
            Err(ApiError::Forbidden(_))
        ));
        let records: i64 = sqlx::query_scalar("SELECT count(*) FROM devices WHERE id = $1")
            .bind(device.as_uuid())
            .fetch_one(pool)
            .await
            .expect("count devices");
        assert_eq!(records, 1, "a retry must not create a second device record");
        let certificates: i64 = sqlx::query_scalar(
            "SELECT count(*) FROM device_certificates WHERE device_id = $1 AND identity_sha256 IS NOT NULL",
        )
        .bind(device.as_uuid())
        .fetch_one(pool)
        .await
        .expect("count certificates");
        assert_eq!(certificates, 2);
        let used: i32 =
            sqlx::query_scalar("SELECT used_count FROM enrollment_codes WHERE code_id = $1")
                .bind(&id)
                .fetch_one(pool)
                .await
                .expect("read usage count");
        assert_eq!(used, 1, "a retry must not redeem the code again");

        assert!(matches!(
            enroll_preview(
                State(state.clone()),
                Json(zorva_core::EnrollmentPreviewRequest {
                    token: token.clone(),
                    ca_fingerprint_sha256: pin.clone(),
                })
            )
            .await,
            Err(ApiError::Forbidden(_))
        ));
        revoke_fixture_device(pool, device).await;
        assert!(matches!(
            enroll_code_csr(&state, &token, &pin, request(&identity)).await,
            Err(ApiError::Forbidden(_))
        ));
    }

    async fn revoke_fixture_device(pool: &sqlx::PgPool, device: DeviceId) {
        // Revocation updates the device and its certificates, as the revoke handler does.
        sqlx::query("UPDATE devices SET enrollment = $1 WHERE id = $2")
            .bind(crate::serialize_enum(&EnrollmentState::Revoked).expect("revoked state"))
            .bind(device.as_uuid())
            .execute(pool)
            .await
            .expect("revoke device");
        sqlx::query(
            "UPDATE device_certificates SET revoked_at = now() WHERE device_id = $1 AND revoked_at IS NULL",
        )
        .bind(device.as_uuid())
        .execute(pool)
        .await
        .expect("revoke certificates");
    }

    fn public_enroll_state() -> AppState {
        let mut state = AppState::default();
        state.set_public_enroll(std::sync::Arc::new(crate::PublicEnrollConfig {
            bind_addr: "127.0.0.1:8443".parse().expect("addr"),
            origin: "https://zorva.example".to_owned(),
            server_public_key_b64: "c2VydmVy".to_owned(),
            endpoint: "203.0.113.5:51820".to_owned(),
            private_management_url: "https://zorva.internal".to_owned(),
            private_management_ips: Vec::new(),
            wireguard_interface: None,
            tls_files: None,
        }));
        state
    }

    #[tokio::test]
    async fn wireguard_bootstrap_binds_the_device_key_and_reuses_the_slot() {
        use zorva_core::enrollment::verify_wireguard_bootstrap;
        let state = public_enroll_state();
        let device = DeviceId::new();
        let first = issue_bootstrap(&state, device, Some("ZGV2aWNlLWtleQ=="))
            .await
            .expect("bootstrap")
            .expect("configured");
        let second = issue_bootstrap(&state, device, Some("ZGV2aWNlLWtleQ=="))
            .await
            .expect("bootstrap")
            .expect("configured");
        assert_eq!(first.payload.address, second.payload.address);
        assert_eq!(first.payload.device_id, device);
        assert_eq!(first.payload.device_public_key_b64, "ZGV2aWNlLWtleQ==");
        assert_eq!(first.payload.server_public_key_b64, "c2VydmVy");
        assert_eq!(first.payload.endpoint, "203.0.113.5:51820");
        assert_eq!(
            first.payload.private_management_url,
            "https://zorva.internal"
        );
        assert!(first.payload.address.ends_with("/32"));

        let ring = zorva_core::PolicyKeyRing::from_keys(&state.policy_keys().await).expect("ring");
        verify_wireguard_bootstrap(&ring, &first).expect("verify");
        let mut tampered = first.clone();
        tampered.payload.address = "100.64.9.9/32".to_owned();
        assert!(verify_wireguard_bootstrap(&ring, &tampered).is_err());

        assert!(
            issue_bootstrap(&state, device, None)
                .await
                .expect("none")
                .is_none()
        );
        assert!(matches!(
            issue_bootstrap(&state, device, Some("   ")).await,
            Err(ApiError::BadRequest(_))
        ));
    }

    #[tokio::test]
    async fn bootstrap_excludes_the_literal_management_address() {
        let mut state = public_enroll_state();
        let device = DeviceId::new();
        let (reserved_ip, _) = zorva_core::mesh::allocate_overlay_ips(0);
        let mut config = state.public_enroll().unwrap().clone();
        config.private_management_url = format!("https://{reserved_ip}:8443");
        state.set_public_enroll(std::sync::Arc::new(config));
        let signed = issue_bootstrap(&state, device, Some("ZGV2aWNlLWtleQ=="))
            .await
            .expect("skips management IP")
            .expect("configured");
        assert_ne!(signed.payload.address, format!("{reserved_ip}/32"));
    }

    #[tokio::test]
    async fn bootstrap_excludes_an_explicit_management_address_for_a_dns_origin() {
        let mut state = public_enroll_state();
        let device = DeviceId::new();
        let (reserved_ip, _) = zorva_core::mesh::allocate_overlay_ips(0);
        let mut config = state.public_enroll().unwrap().clone();
        config.private_management_ips = vec![reserved_ip.into()];
        state.set_public_enroll(std::sync::Arc::new(config));
        let signed = issue_bootstrap(&state, device, Some("ZGV2aWNlLWtleQ=="))
            .await
            .expect("skips explicit management IP")
            .expect("configured");
        assert_ne!(signed.payload.address, format!("{reserved_ip}/32"));
    }

    #[tokio::test]
    async fn bootstrap_excludes_existing_mesh_address_and_rejects_duplicate_pubkey() {
        let state = public_enroll_state();
        let device = DeviceId::new();
        let (ipv4, ipv6) = zorva_core::mesh::allocate_overlay_ips(0);
        let DeviceStore::Memory(memory) = &state.store else {
            panic!("memory store required")
        };
        let owner = DeviceId::new();
        memory.write().await.mesh.nodes.insert(
            owner,
            zorva_core::MeshNodeConfig {
                device_id: owner,
                ipv4_cgnat: ipv4,
                ipv6_ula: Some(ipv6),
                wireguard_pubkey: "b3duZXIta2V5".to_owned(),
                endpoints: Vec::new(),
                advertised_subnets: Vec::new(),
                magic_dns_label: "existing".to_owned(),
            },
        );
        // Allocator skips the existing mesh node IP instead of colliding (RFC-0007-R3).
        let signed = issue_bootstrap(&state, device, Some("ZGV2aWNlLWtleQ=="))
            .await
            .expect("allocates distinct IP")
            .expect("configured");
        assert_ne!(signed.payload.address, format!("{ipv4}/32"));

        // Duplicate public key across different devices is still rejected.
        let other = DeviceId::new();
        assert!(matches!(
            issue_bootstrap(&state, other, Some("b3duZXIta2V5")).await,
            Err(ApiError::BadRequest(message)) if message.contains("public key")
        ));
    }

    #[tokio::test]
    #[ignore = "requires a disposable ZORVA_TEST_DATABASE_URL PostgreSQL database"]
    async fn postgres_bootstrap_excludes_existing_mesh_address_and_rejects_duplicate_key() {
        let url = std::env::var("ZORVA_TEST_DATABASE_URL").unwrap();
        let mut state = AppState::connect_postgres(&url, None, None, None)
            .await
            .unwrap();
        state.set_public_enroll(std::sync::Arc::new(
            public_enroll_state().public_enroll().unwrap().clone(),
        ));
        let device = DeviceId::new();
        let owner = DeviceId::new();
        let (ipv4, _) = zorva_core::mesh::allocate_overlay_ips(0);
        let DeviceStore::Postgres(pool) = &state.store else {
            panic!("PostgreSQL required")
        };
        sqlx::query("INSERT INTO devices (id, hostname, platform, form_factor, enrollment, spec, status) VALUES ($1, 'owner', 'linux', 'desktop', 'enrolled', '{}'::jsonb, '{}'::jsonb)")
            .bind(owner.as_uuid()).execute(pool).await.unwrap();
        sqlx::query("INSERT INTO mesh_nodes (device_id, ipv4_cgnat, wireguard_pubkey, magic_dns_label, config, updated_at) VALUES ($1, $2, 'fixture', 'fixture', '{}'::jsonb, now())")
            .bind(owner.as_uuid()).bind(ipv4.to_string()).execute(pool).await.unwrap();
        let signed = issue_bootstrap(&state, device, Some("ZGV2aWNlLWtleQ=="))
            .await
            .expect("skips existing mesh address")
            .expect("configured");
        assert_ne!(signed.payload.address, format!("{ipv4}/32"));
        assert!(matches!(
            issue_bootstrap(&state, DeviceId::new(), Some("fixture")).await,
            Err(ApiError::BadRequest(message)) if message.contains("public key")
        ));
        // Clean up partial fixture rows before other tests list devices.
        sqlx::query("DELETE FROM bootstrap_address_assignments WHERE device_id = $1")
            .bind(device.as_uuid())
            .execute(pool)
            .await
            .unwrap();
        sqlx::query("DELETE FROM devices WHERE id = $1")
            .bind(owner.as_uuid())
            .execute(pool)
            .await
            .unwrap();
    }

    #[tokio::test]
    async fn rejected_enrollment_never_provisions_a_peer() {
        let mut state = AppState::default();
        state.set_public_enroll(std::sync::Arc::new(crate::PublicEnrollConfig {
            bind_addr: "127.0.0.1:8443".parse().expect("addr"),
            origin: "https://zorva.example".to_owned(),
            server_public_key_b64: "c2VydmVy".to_owned(),
            endpoint: "203.0.113.5:51820".to_owned(),
            private_management_url: "https://zorva.internal".to_owned(),
            private_management_ips: Vec::new(),
            wireguard_interface: Some("zorva-test-missing0".to_owned()),
            tls_files: None,
        }));
        let pin = sha256_fingerprint_hex(state.device_ca.ca_cert_der());
        let request = || zorva_core::CsrEnrollRequest {
            hostname: "preflight-01".to_owned(),
            platform: Platform::Fedora,
            form_factor: FormFactor::Desktop,
            csr: zorva_core::DeviceIdentityKey::generate(false)
                .expect("identity")
                .sign_csr(DeviceId::new()),
            wireguard_pubkey_b64: Some("ZGV2aWNl".to_owned()),
            wireguard_key_signature_b64: None,
        };
        assert!(matches!(
            enroll_code_csr(&state, "unknown-token", &pin, request()).await,
            Err(ApiError::Unauthorized(_))
        ));

        if let DeviceStore::Memory(mem) = &state.store {
            let mut guard = mem.write().await;
            guard.enrollment.codes.insert(
                "expired".to_owned(),
                StoredEnrollmentCode {
                    code_hash: hash_token_hex("expired-token"),
                    view: EnrollmentCodeView {
                        code_id: "expired".to_owned(),
                        max_uses: 1,
                        used_count: 0,
                        default_pack_id: None,
                        created_by: "test".to_owned(),
                        created_at: Utc::now() - ChronoDuration::hours(2),
                        expires_at: Utc::now() - ChronoDuration::hours(1),
                        revoked_at: None,
                        compact_code: None,
                    },
                },
            );
        }
        assert!(matches!(
            enroll_code_csr(&state, "expired-token", &pin, request()).await,
            Err(ApiError::Forbidden(_))
        ));
    }

    #[tokio::test]
    #[cfg(target_os = "linux")]
    #[ignore = "requires a disposable user and network namespace with ip, wg, and WireGuard"]
    #[expect(
        clippy::too_many_lines,
        reason = "tests public enrollment and real peer state together"
    )]
    async fn public_router_rejected_codes_do_not_change_real_wireguard_peers() {
        async fn send(
            app: &axum::Router,
            token: &str,
            pin: &str,
            request: &zorva_core::CsrEnrollRequest,
        ) -> StatusCode {
            app.clone()
                .oneshot(
                    Request::post("/api/v1/enroll/csr")
                        .header(header::CONTENT_TYPE, "application/json")
                        .header("x-enrollment-token", token)
                        .header("x-enrollment-ca-pin", pin)
                        .body(Body::from(serde_json::to_vec(request).unwrap()))
                        .unwrap(),
                )
                .await
                .unwrap()
                .status()
        }
        let parent = std::env::var_os("ZORVA_TEST_PARENT_NETNS").expect("parent netns");
        assert_ne!(
            std::path::PathBuf::from(parent),
            std::fs::read_link("/proc/self/ns/net").unwrap()
        );
        assert!(
            std::process::Command::new("ip")
                .args(["link", "add", "zv-enroll", "type", "wireguard"])
                .status()
                .unwrap()
                .success()
        );
        let peers = || {
            let output = std::process::Command::new("wg")
                .args(["show", "zv-enroll", "peers"])
                .output()
                .unwrap();
            assert!(output.status.success());
            output.stdout
        };
        let mut state = public_enroll_state();
        let mut config = state.public_enroll().unwrap().clone();
        config.wireguard_interface = Some("zv-enroll".to_owned());
        state.set_public_enroll(std::sync::Arc::new(config));
        let app = crate::build_public_enroll_router(state.clone());
        for (method, uri) in [("GET", "/api/v1/devices"), ("POST", "/api/v1/sync")] {
            let response = app
                .clone()
                .oneshot(
                    Request::builder()
                        .method(method)
                        .uri(uri)
                        .body(Body::empty())
                        .unwrap(),
                )
                .await
                .unwrap();
            assert_eq!(response.status(), StatusCode::NOT_FOUND);
        }
        let pin = sha256_fingerprint_hex(state.device_ca.ca_cert_der());
        let make_request = |key_byte| {
            let id = DeviceId::new();
            let identity = zorva_core::DeviceIdentityKey::generate(false).unwrap();
            let key = STANDARD.encode([key_byte; 32]);
            zorva_core::CsrEnrollRequest {
                hostname: "namespace-test".to_owned(),
                platform: Platform::Fedora,
                form_factor: FormFactor::Desktop,
                csr: identity.sign_csr(id),
                wireguard_key_signature_b64: Some(
                    identity.sign_wireguard_binding(id, &key).unwrap(),
                ),
                wireguard_pubkey_b64: Some(key),
            }
        };
        let DeviceStore::Memory(memory) = &state.store else {
            panic!("memory store required")
        };
        for (token, used, expires) in [
            ("expired-token", 0, Utc::now() - ChronoDuration::minutes(1)),
            ("used-token", 1, Utc::now() + ChronoDuration::minutes(5)),
            ("valid-token", 0, Utc::now() + ChronoDuration::minutes(5)),
        ] {
            memory.write().await.enrollment.codes.insert(
                token.to_owned(),
                StoredEnrollmentCode {
                    code_hash: hash_token_hex(token),
                    view: EnrollmentCodeView {
                        code_id: token.to_owned(),
                        max_uses: 1,
                        used_count: used,
                        default_pack_id: None,
                        created_by: "test".to_owned(),
                        created_at: Utc::now() - ChronoDuration::hours(1),
                        expires_at: expires,
                        revoked_at: None,
                        compact_code: None,
                    },
                },
            );
        }
        assert_eq!(
            send(&app, "unknown-token", &pin, &make_request(1)).await,
            StatusCode::UNAUTHORIZED
        );
        for token in ["expired-token", "used-token"] {
            assert_eq!(
                send(&app, token, &pin, &make_request(1)).await,
                StatusCode::FORBIDDEN
            );
        }
        assert_eq!(peers(), Vec::<u8>::new());
        assert_eq!(
            send(&app, "valid-token", &pin, &make_request(1)).await,
            StatusCode::CREATED
        );
        let expected = peers();
        assert_ne!(expected, Vec::<u8>::new());
        assert_eq!(
            send(&app, "valid-token", &pin, &make_request(2)).await,
            StatusCode::FORBIDDEN
        );
        assert_eq!(peers(), expected);
    }

    #[tokio::test]
    async fn provision_skips_without_an_interface_and_builds_wg_arguments() {
        let without = crate::PublicEnrollConfig {
            bind_addr: "127.0.0.1:8443".parse().expect("addr"),
            origin: "https://zorva.example".to_owned(),
            server_public_key_b64: "c2VydmVy".to_owned(),
            endpoint: "203.0.113.5:51820".to_owned(),
            private_management_url: "https://zorva.internal".to_owned(),
            private_management_ips: Vec::new(),
            wireguard_interface: None,
            tls_files: None,
        };
        crate::provision_peer(&without, "ZGV2aWNl", "100.64.0.2/32")
            .await
            .expect("skipped");
        assert_eq!(
            crate::wireguard_peer_args("wg-srv", "ZGV2aWNl", "100.64.0.2/32"),
            vec![
                "set",
                "wg-srv",
                "peer",
                "ZGV2aWNl",
                "allowed-ips",
                "100.64.0.2/32"
            ]
        );
    }

    #[tokio::test]
    async fn public_router_serves_only_enrollment_routes() {
        use crate::build_public_enroll_router;
        let state = AppState::default();
        let app = build_public_enroll_router(state.clone());
        let (cookie, _) =
            crate::tests::create_test_admin_session(&state, zorva_core::AdminRole::Owner).await;
        for uri in [
            "/api/v1/devices",
            "/api/v1/auth/me",
            "/api/v1/admin/audit",
            "/api/v1/fleet/compliance",
        ] {
            let resp = app
                .clone()
                .oneshot(
                    Request::builder()
                        .uri(uri)
                        .header(header::COOKIE, &cookie)
                        .body(Body::empty())
                        .expect("request"),
                )
                .await
                .expect("call");
            assert_eq!(resp.status(), StatusCode::NOT_FOUND, "{uri}");
        }
        let sync = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/api/v1/sync")
                    .body(Body::empty())
                    .expect("request"),
            )
            .await
            .expect("call");
        assert_eq!(sync.status(), StatusCode::NOT_FOUND);

        let health = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/healthz")
                    .body(Body::empty())
                    .expect("request"),
            )
            .await
            .expect("call");
        assert_eq!(health.status(), StatusCode::OK);
        let keys = app
            .oneshot(
                Request::builder()
                    .uri("/api/v1/policy-keys")
                    .body(Body::empty())
                    .expect("request"),
            )
            .await
            .expect("call");
        assert_eq!(keys.status(), StatusCode::OK);
    }

    #[tokio::test]
    async fn code_origin_prefers_public_only_when_requested() {
        async fn create(state: AppState, prefer: Option<bool>) -> EnrollmentCodeBundle {
            let (cookie, csrf) =
                crate::tests::create_test_admin_session(&state, AdminRole::Owner).await;
            let request = CreateEnrollmentCodeRequest {
                max_uses: Some(1),
                expires_in_hours: Some(1),
                default_pack_id: None,
                api_url: Some("https://private.example".to_owned()),
                prefer_public_origin: prefer,
            };
            let response = build_router(state, &[])
                .oneshot(
                    Request::builder()
                        .method("POST")
                        .uri("/api/v1/enrollment-codes")
                        .header(header::CONTENT_TYPE, "application/json")
                        .header(header::COOKIE, cookie)
                        .header("x-csrf-token", csrf)
                        .body(Body::from(serde_json::to_vec(&request).unwrap()))
                        .unwrap(),
                )
                .await
                .unwrap();
            assert_eq!(response.status(), StatusCode::CREATED);
            let body = axum::body::to_bytes(response.into_body(), 64 * 1024)
                .await
                .unwrap();
            let view: EnrollmentCodeView = serde_json::from_slice(&body).unwrap();
            EnrollmentCodeBundle::decode_compact(view.compact_code.as_deref().unwrap()).unwrap()
        }
        assert_eq!(
            create(public_enroll_state(), Some(true)).await.api_url,
            "https://zorva.example"
        );
        assert_eq!(
            create(public_enroll_state(), None).await.api_url,
            "https://private.example"
        );
        assert_eq!(
            create(AppState::default(), Some(true)).await.api_url,
            "https://private.example"
        );
    }

    #[tokio::test]
    #[expect(
        clippy::too_many_lines,
        reason = "Exercises public authentication, key validation, code consumption and route isolation together"
    )]
    async fn public_enrollment_requires_pinned_code_and_wireguard_key() {
        let state = public_enroll_state();
        let app = crate::build_public_enroll_router(state.clone());
        let token = "single-use-token";
        let pin = sha256_fingerprint_hex(state.device_ca.ca_cert_der());
        let id = DeviceId::new();
        if let DeviceStore::Memory(mem) = &state.store {
            mem.write().await.enrollment.codes.insert(
                "test".to_owned(),
                StoredEnrollmentCode {
                    code_hash: hash_token_hex(token),
                    view: EnrollmentCodeView {
                        code_id: "test".to_owned(),
                        max_uses: 1,
                        used_count: 0,
                        default_pack_id: None,
                        created_by: "test".to_owned(),
                        created_at: Utc::now(),
                        expires_at: Utc::now() + ChronoDuration::hours(1),
                        revoked_at: None,
                        compact_code: None,
                    },
                },
            );
        }
        let identity = zorva_core::DeviceIdentityKey::generate(false).unwrap();
        let mut req = zorva_core::CsrEnrollRequest {
            hostname: "test-device".to_owned(),
            platform: Platform::Fedora,
            form_factor: FormFactor::Desktop,
            csr: identity.sign_csr(id),
            wireguard_pubkey_b64: None,
            wireguard_key_signature_b64: None,
        };
        let send = |req: &zorva_core::CsrEnrollRequest, pin_header: Option<&str>| {
            let mut builder = Request::builder()
                .method("POST")
                .uri("/api/v1/enroll/csr")
                .header(header::CONTENT_TYPE, "application/json")
                .header("x-enrollment-token", token);
            if let Some(pin) = pin_header {
                builder = builder.header("x-enrollment-ca-pin", pin);
            }
            builder
                .body(Body::from(serde_json::to_vec(req).unwrap()))
                .unwrap()
        };
        let response = app.clone().oneshot(send(&req, None)).await.unwrap();
        assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
        for key in [
            None,
            Some("not-base64".to_owned()),
            Some(STANDARD.encode([0_u8; 32])),
        ] {
            req.wireguard_pubkey_b64 = key;
            let response = app.clone().oneshot(send(&req, Some(&pin))).await.unwrap();
            assert_eq!(response.status(), StatusCode::BAD_REQUEST);
        }
        if let DeviceStore::Memory(mem) = &state.store {
            let guard = mem.read().await;
            assert_eq!(guard.enrollment.codes["test"].view.used_count, 0);
            assert!(!guard.devices.contains_key(&id));
        }
        req.wireguard_pubkey_b64 = Some(STANDARD.encode([1_u8; 32]));
        let unsigned = app.clone().oneshot(send(&req, Some(&pin))).await.unwrap();
        assert_eq!(unsigned.status(), StatusCode::BAD_REQUEST);
        req.wireguard_key_signature_b64 = Some(
            identity
                .sign_wireguard_binding(id, req.wireguard_pubkey_b64.as_deref().unwrap())
                .unwrap(),
        );
        let original_key = req.wireguard_pubkey_b64.clone();
        req.wireguard_pubkey_b64 = Some(STANDARD.encode([2_u8; 32]));
        let tampered = app.clone().oneshot(send(&req, Some(&pin))).await.unwrap();
        assert_eq!(tampered.status(), StatusCode::BAD_REQUEST);
        if let DeviceStore::Memory(mem) = &state.store {
            let guard = mem.read().await;
            assert_eq!(guard.enrollment.codes["test"].view.used_count, 0);
            assert!(!guard.devices.contains_key(&id));
        }
        req.wireguard_pubkey_b64 = original_key;
        let missing_token = Request::builder()
            .method("POST")
            .uri("/api/v1/enroll/csr")
            .header(header::CONTENT_TYPE, "application/json")
            .header("x-enrollment-ca-pin", &pin)
            .body(Body::from(serde_json::to_vec(&req).unwrap()))
            .unwrap();
        assert_eq!(
            app.clone().oneshot(missing_token).await.unwrap().status(),
            StatusCode::UNAUTHORIZED
        );
        let invalid_token = Request::builder()
            .method("POST")
            .uri("/api/v1/enroll/csr")
            .header(header::CONTENT_TYPE, "application/json")
            .header("x-enrollment-token", "invalid")
            .header("x-enrollment-ca-pin", &pin)
            .body(Body::from(serde_json::to_vec(&req).unwrap()))
            .unwrap();
        assert_eq!(
            app.clone().oneshot(invalid_token).await.unwrap().status(),
            StatusCode::UNAUTHORIZED
        );
        let response = app.clone().oneshot(send(&req, Some(&pin))).await.unwrap();
        assert_eq!(response.status(), StatusCode::CREATED);
        let body = axum::body::to_bytes(response.into_body(), 64 * 1024)
            .await
            .unwrap();
        let enrolled: zorva_core::CsrEnrollResponse = serde_json::from_slice(&body).unwrap();
        assert_eq!(
            enrolled
                .wireguard_bootstrap
                .unwrap()
                .payload
                .device_public_key_b64,
            req.wireguard_pubkey_b64.as_deref().unwrap()
        );
        req.csr = identity.sign_csr(DeviceId::new());
        let reused = app.clone().oneshot(send(&req, Some(&pin))).await.unwrap();
        assert_eq!(reused.status(), StatusCode::FORBIDDEN);
        if let DeviceStore::Memory(mem) = &state.store {
            let guard = mem.read().await;
            assert_eq!(guard.enrollment.codes["test"].view.used_count, 1);
            assert_eq!(guard.devices.len(), 1);
        }
        let legacy = app
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/api/v1/enroll/code")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(legacy.status(), StatusCode::NOT_FOUND);
    }

    #[tokio::test]
    #[expect(
        clippy::too_many_lines,
        reason = "Tests enrollment code lifecycle, CA pin mismatch, usage limits, revocation, and default pack"
    )]
    async fn enrollment_code_enforces_usage_limit_revocation_and_ca_pin() {
        let state = AppState::default();
        let app = build_router(state.clone(), &[]);
        let (cookie, csrf) =
            crate::tests::create_test_admin_session(&state, AdminRole::Owner).await;

        let create_req = CreateEnrollmentCodeRequest {
            max_uses: Some(1),
            expires_in_hours: Some(24),
            default_pack_id: Some("recommended".to_owned()),
            api_url: Some("https://mdm.home.arpa".to_owned()),
            prefer_public_origin: None,
        };
        let resp = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/api/v1/enrollment-codes")
                    .header("content-type", "application/json")
                    .header(header::COOKIE, &cookie)
                    .header("x-csrf-token", &csrf)
                    .body(Body::from(serde_json::to_vec(&create_req).expect("ser")))
                    .expect("req"),
            )
            .await
            .expect("call");
        assert_eq!(resp.status(), StatusCode::CREATED);
        let view: EnrollmentCodeView = serde_json::from_slice(
            &axum::body::to_bytes(resp.into_body(), 16 * 1024)
                .await
                .expect("body"),
        )
        .expect("parse");
        let compact = view.compact_code.expect("compact");
        let bundle = EnrollmentCodeBundle::decode_compact(&compact).expect("decode");

        // Wrong CA fingerprint must fail with 403.
        let bad_pin = CodeEnrollRequest {
            device_id: DeviceId::new(),
            hostname: "enroll-ws-1".to_owned(),
            token: bundle.token.clone(),
            ca_fingerprint_sha256: Some("deadbeef".to_owned()),
        };
        let bad_pin_resp = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/api/v1/enroll/code")
                    .header("content-type", "application/json")
                    .body(Body::from(serde_json::to_vec(&bad_pin).expect("ser")))
                    .expect("req"),
            )
            .await
            .expect("call");
        assert_eq!(bad_pin_resp.status(), StatusCode::FORBIDDEN);

        // Valid enrollment succeeds once and assigns default_pack_id.
        let dev1 = DeviceId::new();
        let ok_req = CodeEnrollRequest {
            device_id: dev1,
            hostname: "enroll-ws-1".to_owned(),
            token: bundle.token.clone(),
            ca_fingerprint_sha256: Some(bundle.ca_fingerprint_sha256.clone()),
        };
        let ok_resp = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/api/v1/enroll/code")
                    .header("content-type", "application/json")
                    .body(Body::from(serde_json::to_vec(&ok_req).expect("ser")))
                    .expect("req"),
            )
            .await
            .expect("call");
        assert_eq!(ok_resp.status(), StatusCode::CREATED);
        let enrolled: DeviceRecord = serde_json::from_slice(
            &axum::body::to_bytes(ok_resp.into_body(), 64 * 1024)
                .await
                .expect("body"),
        )
        .expect("parse enrolled device");
        assert_eq!(enrolled.status.state, DeviceState::Stale);
        assert!(!enrolled.status.compliant);

        if let DeviceStore::Memory(mem) = &state.store {
            let guard = mem.read().await;
            assert_eq!(
                guard
                    .packs
                    .assignments
                    .get(&dev1)
                    .map(|a| a.pack_id.as_str()),
                Some("recommended")
            );
        }

        // Second use of single-use code is rejected cleanly.
        let reuse_req = CodeEnrollRequest {
            device_id: DeviceId::new(),
            hostname: "enroll-ws-2".to_owned(),
            token: bundle.token,
            ca_fingerprint_sha256: Some(bundle.ca_fingerprint_sha256),
        };
        let reuse_resp = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/api/v1/enroll/code")
                    .header("content-type", "application/json")
                    .body(Body::from(serde_json::to_vec(&reuse_req).expect("ser")))
                    .expect("req"),
            )
            .await
            .expect("call");
        assert_eq!(reuse_resp.status(), StatusCode::FORBIDDEN);

        // Revoking code marks it revoked.
        let rev_resp = app
            .oneshot(
                Request::builder()
                    .method("DELETE")
                    .uri(format!("/api/v1/enrollment-codes/{}", view.code_id))
                    .header(header::COOKIE, &cookie)
                    .header("x-csrf-token", &csrf)
                    .body(Body::empty())
                    .expect("req"),
            )
            .await
            .expect("call");
        assert_eq!(rev_resp.status(), StatusCode::NO_CONTENT);
    }
}
