use crate::{ApiError, AppState, DeviceStore, StoredDevice, fleet};
use axum::{
    Extension, Json,
    extract::{Path, State},
    http::StatusCode,
};
use chrono::{Duration as ChronoDuration, Utc};
use mdm_core::{
    AdminSessionInfo, CodeEnrollRequest, CreateEnrollmentCodeRequest, DeviceAssignment,
    DeviceRecord, DeviceSpec, DeviceState, DeviceStatus, EnrollmentCodeBundle, EnrollmentCodeView,
    EnrollmentState, FormFactor, PackageSummary, Platform, generate_random_token, hash_token_hex,
    sha256_fingerprint_hex, validate_hostname, verify_ca_pin_sha256,
};
use sqlx::Row;
use std::collections::{BTreeMap, HashMap};
use uuid::Uuid;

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
pub(crate) async fn list_enrollment_codes(
    State(state): State<AppState>,
    Extension(_session): Extension<AdminSessionInfo>,
) -> Result<Json<Vec<EnrollmentCodeView>>, ApiError> {
    let mut list = load_all_codes(&state.store).await?;
    list.sort_by_key(|a| std::cmp::Reverse(a.view.created_at));
    Ok(Json(list.into_iter().map(|c| c.view).collect()))
}

/// Creates a time-bounded single- or multi-use enrollment code bundling URL, CA fingerprint, and policy keys.
///
/// # Errors
///
/// Returns [`ApiError`] if validation or persistence fails.
pub(crate) async fn create_enrollment_code(
    State(state): State<AppState>,
    Extension(session): Extension<AdminSessionInfo>,
    Json(req): Json<CreateEnrollmentCodeRequest>,
) -> Result<(StatusCode, Json<EnrollmentCodeView>), ApiError> {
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
    let api_url = req
        .api_url
        .filter(|u| !u.trim().is_empty())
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
                "INSERT INTO enrollment_codes (code_id, code_hash, max_uses, used_count, default_pack_id, created_by, created_at, expires_at, revoked_at) VALUES ($1, $2, $3, 0, $4, $5, $6, $7, NULL)",
            )
            .bind(&code_id)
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
#[expect(
    clippy::too_many_lines,
    reason = "Handles both memory and Postgres enrollment-code validation and device provisioning"
)]
pub(crate) async fn enroll_with_code(
    State(state): State<AppState>,
    Json(req): Json<CodeEnrollRequest>,
) -> Result<(StatusCode, Json<DeviceRecord>), ApiError> {
    validate_hostname(&req.hostname).map_err(|e| ApiError::BadRequest(e.to_string()))?;
    if let Some(ref pin) = req.ca_fingerprint_sha256 {
        verify_ca_pin_sha256(state.device_ca.ca_cert_der(), pin).map_err(ApiError::Forbidden)?;
    }

    let now = Utc::now();
    let token_hash = hash_token_hex(req.token.trim());

    match &state.store {
        DeviceStore::Memory(mem) => {
            let mut guard = mem.write().await;
            let matched = guard
                .enrollment
                .codes
                .values_mut()
                .find(|c| c.code_hash == token_hash)
                .ok_or_else(|| ApiError::Unauthorized("invalid enrollment code".to_owned()))?;
            if matched.view.revoked_at.is_some() {
                return Err(ApiError::Forbidden(
                    "enrollment code has been revoked".to_owned(),
                ));
            }
            if matched.view.expires_at <= now {
                return Err(ApiError::Forbidden(
                    "enrollment code has expired".to_owned(),
                ));
            }
            if matched.view.used_count >= matched.view.max_uses {
                return Err(ApiError::Forbidden(
                    "enrollment code usage limit exhausted".to_owned(),
                ));
            }
            matched.view.used_count += 1;
            let default_pack = matched.view.default_pack_id.clone();

            let rec = build_enrolled_device_record(req.device_id, req.hostname, now);
            guard.devices.insert(
                req.device_id,
                StoredDevice {
                    record: rec.clone(),
                    policy_sequence: 0,
                    packages: None,
                    flatpak: None,
                    firmware: None,
                },
            );
            if let Some(pack_id) = default_pack {
                guard.packs.assignments.insert(
                    req.device_id,
                    DeviceAssignment {
                        device_id: req.device_id,
                        pack_id,
                        pack_version: "1".to_owned(),
                        overrides: Vec::new(),
                        resolved_checks: Vec::new(),
                        maintenance_window_utc: None,
                        updated_at: now,
                    },
                );
            }
            Ok((StatusCode::CREATED, Json(rec)))
        }
        DeviceStore::Postgres(pool) => {
            let row = sqlx::query(
                "SELECT code_id, max_uses, used_count, default_pack_id, expires_at, revoked_at FROM enrollment_codes WHERE code_hash = $1",
            )
            .bind(&token_hash)
            .fetch_optional(pool)
            .await
            .map_err(|_| ApiError::Internal)?
            .ok_or_else(|| ApiError::Unauthorized("invalid enrollment code".to_owned()))?;

            let revoked_at: Option<chrono::DateTime<Utc>> =
                row.try_get("revoked_at").map_err(|_| ApiError::Internal)?;
            if revoked_at.is_some() {
                return Err(ApiError::Forbidden(
                    "enrollment code has been revoked".to_owned(),
                ));
            }
            let expires_at: chrono::DateTime<Utc> =
                row.try_get("expires_at").map_err(|_| ApiError::Internal)?;
            if expires_at <= now {
                return Err(ApiError::Forbidden(
                    "enrollment code has expired".to_owned(),
                ));
            }
            let max_uses: i32 = row.try_get("max_uses").map_err(|_| ApiError::Internal)?;
            let used_count: i32 = row.try_get("used_count").map_err(|_| ApiError::Internal)?;
            if used_count >= max_uses {
                return Err(ApiError::Forbidden(
                    "enrollment code usage limit exhausted".to_owned(),
                ));
            }
            let code_id: String = row.try_get("code_id").map_err(|_| ApiError::Internal)?;
            sqlx::query(
                "UPDATE enrollment_codes SET used_count = used_count + 1 WHERE code_id = $1",
            )
            .bind(&code_id)
            .execute(pool)
            .await
            .map_err(|_| ApiError::Internal)?;

            let rec = build_enrolled_device_record(req.device_id, req.hostname, now);
            Ok((StatusCode::CREATED, Json(rec)))
        }
    }
}

fn build_enrolled_device_record(
    device_id: mdm_core::DeviceId,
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
            compliant: true,
            last_seen: now,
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
            state: DeviceState::Compliant,
        },
    }
}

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
    use mdm_core::{AdminRole, DeviceId};
    use tower::ServiceExt;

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
