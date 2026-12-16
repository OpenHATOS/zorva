use crate::{ApiError, AppState, DeviceStore, admin_auth};
use axum::Json;
use axum::extract::{Extension, Path, State};
use chrono::Utc;
use sqlx::Row;
use std::collections::HashMap;
use uuid::Uuid;
use zorva_core::{
    AdminSessionInfo, DeviceId, FirewallIsolationState, HostIsolationAuditEvent,
    HostIsolationRequest,
};

/// In-memory host isolation audit log.
#[derive(Debug, Default)]
pub(crate) struct MemoryIsolationState {
    pub(crate) events: HashMap<DeviceId, Vec<HostIsolationAuditEvent>>,
}

#[derive(utoipa::ToSchema)]
#[expect(dead_code, reason = "used to describe the isolation request")]
struct HostIsolationRequestSchema {
    reason: String,
    control_plane_host: Option<String>,
    control_plane_port: Option<u16>,
}

/// Saves a desired host isolation state (Admin/Owner).
#[utoipa::path(post, path = "/api/v1/devices/{id}/isolate", security(("admin_session" = [])),
    params(("id" = String, Path, description = "Device UUID"),
           ("x-csrf-token" = String, Header, description = "Session CSRF token")),
    request_body = HostIsolationRequestSchema,
    responses((status = 200, description = "Desired isolation state saved; device application is not confirmed", body = crate::api_schema::SyncIsolationSchema),
              (status = 400, description = "Invalid device UUID or empty reason"),
              (status = 401, description = "Missing administrator session"),
              (status = 403, description = "Insufficient role or invalid CSRF token"),
              (status = 404, description = "Device not found"),
              (status = 422, description = "Device does not support host isolation"),
              (status = 500, description = "Store failure")))]
pub(crate) async fn isolate_device(
    State(state): State<AppState>,
    Extension(session): Extension<AdminSessionInfo>,
    Path(raw_id): Path<String>,
    Json(req): Json<HostIsolationRequest>,
) -> Result<Json<FirewallIsolationState>, ApiError> {
    if !session.user.role.can_mutate() {
        return Err(ApiError::Forbidden(
            "admin or owner role required".to_owned(),
        ));
    }
    if req.reason.trim().is_empty() {
        return Err(ApiError::BadRequest(
            "isolation reason is required".to_owned(),
        ));
    }
    let uuid = Uuid::parse_str(&raw_id)
        .map_err(|_| ApiError::BadRequest("device id must be a valid UUID".to_owned()))?;
    let device_id = DeviceId::from_uuid(uuid);
    let capabilities =
        crate::agent_details::effective_capabilities(&state.store, device_id).await?;
    if !capabilities.allows(zorva_core::RemoteCommandKind::IsolateHost.required_capability()) {
        return Err(ApiError::Unprocessable(
            "device does not support host isolation".to_owned(),
        ));
    }
    let now = Utc::now();

    let isolation = FirewallIsolationState {
        isolated: true,
        previous_default_zone: Some("public".to_owned()),
        control_plane_host: req.control_plane_host,
        control_plane_port: req.control_plane_port.or(Some(443)),
        isolated_at: Some(now),
        reason: Some(req.reason.trim().to_owned()),
    };

    let event = HostIsolationAuditEvent {
        event_id: Uuid::new_v4().to_string(),
        device_id,
        action: "isolate".to_owned(),
        actor: session.user.email.clone(),
        reason: req.reason.trim().to_owned(),
        timestamp: now,
    };

    match &state.store {
        DeviceStore::Memory(mem) => {
            let mut guard = mem.write().await;
            let stored = guard
                .devices
                .get_mut(&device_id)
                .ok_or_else(|| ApiError::NotFound(format!("device {device_id} not found")))?;
            stored.record.spec.host_isolation = Some(isolation.clone());
            guard
                .isolation
                .events
                .entry(device_id)
                .or_default()
                .push(event);
        }
        DeviceStore::Postgres(pool) => {
            let row = sqlx::query("SELECT spec FROM devices WHERE id = $1")
                .bind(uuid)
                .fetch_optional(pool)
                .await
                .map_err(|_| ApiError::Internal)?
                .ok_or_else(|| ApiError::NotFound(format!("device {device_id} not found")))?;
            let mut spec: zorva_core::DeviceSpec =
                serde_json::from_value(row.try_get("spec").map_err(|_| ApiError::Internal)?)
                    .map_err(|_| ApiError::Internal)?;
            spec.host_isolation = Some(isolation.clone());
            let spec_json = serde_json::to_value(&spec).map_err(|_| ApiError::Internal)?;
            sqlx::query("UPDATE devices SET spec = $2 WHERE id = $1")
                .bind(uuid)
                .bind(spec_json)
                .execute(pool)
                .await
                .map_err(|_| ApiError::Internal)?;
            sqlx::query(
                "INSERT INTO host_isolation_events (event_id, device_id, action, actor, reason, occurred_at) VALUES ($1, $2, $3, $4, $5, $6)",
            )
            .bind(&event.event_id)
            .bind(uuid)
            .bind(&event.action)
            .bind(&event.actor)
            .bind(&event.reason)
            .bind(event.timestamp)
            .execute(pool)
            .await
            .map_err(|_| ApiError::Internal)?;
        }
    }

    admin_auth::record_admin_audit(
        &state.store,
        Some(&session.user.email),
        "host_isolate",
        "success",
        &format!("isolated device {device_id}"),
    )
    .await;
    Ok(Json(isolation))
}

/// Saves a desired host isolation release state (Admin/Owner).
#[utoipa::path(post, path = "/api/v1/devices/{id}/isolate/release", security(("admin_session" = [])),
    params(("id" = String, Path, description = "Device UUID"),
           ("x-csrf-token" = String, Header, description = "Session CSRF token")),
    request_body = HostIsolationRequestSchema,
    responses((status = 200, description = "Desired release state saved; device application is not confirmed", body = crate::api_schema::SyncIsolationSchema),
              (status = 400, description = "Invalid device UUID"),
              (status = 401, description = "Missing administrator session"),
              (status = 403, description = "Insufficient role or invalid CSRF token"),
              (status = 404, description = "Device not found"),
              (status = 422, description = "Device does not support host isolation"),
              (status = 500, description = "Store failure")))]
pub(crate) async fn release_isolation(
    State(state): State<AppState>,
    Extension(session): Extension<AdminSessionInfo>,
    Path(raw_id): Path<String>,
    Json(req): Json<HostIsolationRequest>,
) -> Result<Json<FirewallIsolationState>, ApiError> {
    if !session.user.role.can_mutate() {
        return Err(ApiError::Forbidden(
            "admin or owner role required".to_owned(),
        ));
    }
    let uuid = Uuid::parse_str(&raw_id)
        .map_err(|_| ApiError::BadRequest("device id must be a valid UUID".to_owned()))?;
    let device_id = DeviceId::from_uuid(uuid);
    let capabilities =
        crate::agent_details::effective_capabilities(&state.store, device_id).await?;
    let now = Utc::now();

    let released = FirewallIsolationState {
        isolated: false,
        previous_default_zone: None,
        control_plane_host: None,
        control_plane_port: None,
        isolated_at: None,
        reason: Some(req.reason.trim().to_owned()),
    };

    let event = HostIsolationAuditEvent {
        event_id: Uuid::new_v4().to_string(),
        device_id,
        action: "release".to_owned(),
        actor: session.user.email.clone(),
        reason: req.reason.trim().to_owned(),
        timestamp: now,
    };

    match &state.store {
        DeviceStore::Memory(mem) => {
            let mut guard = mem.write().await;
            let stored = guard
                .devices
                .get_mut(&device_id)
                .ok_or_else(|| ApiError::NotFound(format!("device {device_id} not found")))?;
            check_release(&stored.record.spec, &capabilities)?;
            stored.record.spec.host_isolation = Some(released.clone());
            guard
                .isolation
                .events
                .entry(device_id)
                .or_default()
                .push(event);
        }
        DeviceStore::Postgres(pool) => {
            let mut tx = pool.begin().await.map_err(|_| ApiError::Internal)?;
            let row = sqlx::query("SELECT spec FROM devices WHERE id = $1 FOR UPDATE")
                .bind(uuid)
                .fetch_optional(&mut *tx)
                .await
                .map_err(|_| ApiError::Internal)?
                .ok_or_else(|| ApiError::NotFound(format!("device {device_id} not found")))?;
            let mut spec: zorva_core::DeviceSpec =
                serde_json::from_value(row.try_get("spec").map_err(|_| ApiError::Internal)?)
                    .map_err(|_| ApiError::Internal)?;
            check_release(&spec, &capabilities)?;
            spec.host_isolation = Some(released.clone());
            let spec_json = serde_json::to_value(&spec).map_err(|_| ApiError::Internal)?;
            sqlx::query("UPDATE devices SET spec = $2 WHERE id = $1")
                .bind(uuid)
                .bind(spec_json)
                .execute(&mut *tx)
                .await
                .map_err(|_| ApiError::Internal)?;
            sqlx::query(
                "INSERT INTO host_isolation_events (event_id, device_id, action, actor, reason, occurred_at) VALUES ($1, $2, $3, $4, $5, $6)",
            )
            .bind(&event.event_id)
            .bind(uuid)
            .bind(&event.action)
            .bind(&event.actor)
            .bind(&event.reason)
            .bind(event.timestamp)
            .execute(&mut *tx)
            .await
            .map_err(|_| ApiError::Internal)?;
            tx.commit().await.map_err(|_| ApiError::Internal)?;
        }
    }

    admin_auth::record_admin_audit(
        &state.store,
        Some(&session.user.email),
        "host_isolate_release",
        "success",
        &format!("released isolation for device {device_id}"),
    )
    .await;
    Ok(Json(released))
}

/// Administrators must be able to clear an existing isolation after a downgrade.
fn check_release(
    spec: &zorva_core::DeviceSpec,
    capabilities: &zorva_core::EffectiveCapabilities,
) -> Result<(), ApiError> {
    if spec
        .host_isolation
        .as_ref()
        .is_some_and(|state| state.isolated)
        || capabilities
            .allows(zorva_core::RemoteCommandKind::ReleaseIsolation.required_capability())
    {
        Ok(())
    } else {
        Err(ApiError::Unprocessable(
            "device does not support host isolation".to_owned(),
        ))
    }
}
