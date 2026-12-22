use crate::{ApiError, AppState, DeviceStore, agent_details, packs};
use axum::{
    Extension, Json,
    extract::{Path, State},
    http::StatusCode,
};
use chrono::Utc;
use sqlx::Row;
use std::collections::{BTreeMap, HashMap};
use uuid::Uuid;
use zorva_core::assignment_compat::{
    DeviceFacts, GroupAssignmentPreview, GroupMemberPreview, review_checks,
};
use zorva_core::{
    AdminSessionInfo, AuditSinkConfig, AuditSinkKind, CheckOverride, CheckResult, CheckStatus,
    CreateAuditSinkRequest, CreateRolloutRequest, DeviceGroup, DeviceId, DeviceSpec,
    EnforcementOutcome, FleetAuditEvent, RolloutRing, RolloutStage, UpsertGroupRequest,
    format_rfc5425_syslog, merge_device_spec, resolve_group_and_device_assignment,
    should_halt_rollout,
};

#[derive(Debug, Default)]
pub(crate) struct MemoryFleetState {
    pub groups: HashMap<String, DeviceGroup>,
    pub rollouts: HashMap<String, RolloutRing>,
    pub audit_events: Vec<FleetAuditEvent>,
    pub audit_sinks: HashMap<String, AuditSinkConfig>,
}

/// Records a fleet audit event and sends best-effort sink notifications.
pub(crate) async fn record_fleet_audit(
    store: &DeviceStore,
    device_id: Option<DeviceId>,
    category: &str,
    actor: &str,
    summary: &str,
) {
    let now = Utc::now();
    let event = FleetAuditEvent {
        event_id: Uuid::new_v4().to_string(),
        device_id,
        category: category.to_owned(),
        actor: actor.to_owned(),
        summary: summary.to_owned(),
        occurred_at: now,
    };
    let rfc5425_line = format_rfc5425_syslog(&event);
    tracing::info!(
        category = %event.category,
        actor = %event.actor,
        syslog = %rfc5425_line,
        "fleet audit event"
    );

    let sinks: Vec<AuditSinkConfig> = match store {
        DeviceStore::Postgres(pool) => {
            if let Err(err) = sqlx::query(
                "INSERT INTO audit_events (event_id, device_id, category, actor, summary, rfc5425_message, occurred_at) VALUES ($1, $2, $3, $4, $5, $6, $7)",
            )
            .bind(&event.event_id)
            .bind(event.device_id.map(DeviceId::as_uuid))
            .bind(&event.category)
            .bind(&event.actor)
            .bind(&event.summary)
            .bind(&rfc5425_line)
            .bind(event.occurred_at)
            .execute(pool)
            .await
            {
                tracing::warn!(%err, "failed to persist audit_events row");
            }
            sqlx::query(
                "SELECT sink_id, kind, target_url, enabled, created_at FROM audit_sinks WHERE enabled = TRUE",
            )
            .fetch_all(pool)
            .await
            .ok()
            .unwrap_or_default()
            .into_iter()
            .filter_map(|r| {
                let kind_str: String = r.try_get("kind").ok()?;
                let kind = if kind_str == "rfc5425_syslog" {
                    AuditSinkKind::Rfc5425Syslog
                } else {
                    AuditSinkKind::Webhook
                };
                Some(AuditSinkConfig {
                    sink_id: r.try_get("sink_id").ok()?,
                    kind,
                    target_url: r.try_get("target_url").ok()?,
                    enabled: r.try_get("enabled").ok()?,
                    created_at: r.try_get("created_at").ok()?,
                })
            })
            .collect()
        }
        DeviceStore::Memory(mem) => {
            let mut guard = mem.write().await;
            guard.fleet.audit_events.push(event.clone());
            guard
                .fleet
                .audit_sinks
                .values()
                .filter(|s| s.enabled)
                .cloned()
                .collect()
        }
    };

    for sink in sinks {
        if sink.kind == AuditSinkKind::Rfc5425Syslog {
            crate::audit_syslog::dispatch(sink.target_url, rfc5425_line.clone());
        } else {
            let ev_clone = event.clone();
            let url = sink.target_url.clone();
            tokio::spawn(async move {
                let client = reqwest::Client::new();
                if let Err(err) = client.post(&url).json(&ev_clone).send().await {
                    tracing::warn!(%err, %url, "audit webhook forwarding failed");
                }
            });
        }
    }
}

/// Resolves deterministic group + device inherited `DeviceSpec` and pack assignment for sync.
///
/// # Errors
///
/// Returns [`ApiError`] if database lookup fails.
pub(crate) async fn apply_group_inheritance(
    store: &DeviceStore,
    device_id: DeviceId,
    device_spec: &DeviceSpec,
) -> Result<DeviceSpec, ApiError> {
    let mut effective_spec =
        effective_policy_without_exceptions(store, device_id, device_spec).await?;
    let excepted_map =
        crate::exceptions::active_excepted_map_for_device(store, device_id, Utc::now()).await?;
    for check in &mut effective_spec.checks {
        check.excepted_until = excepted_map.get(&check.check_id).copied();
    }
    Ok(effective_spec)
}

/// Resolves group policy without loading exception metadata, which does not affect check fingerprints.
pub(crate) async fn effective_policy_without_exceptions(
    store: &DeviceStore,
    device_id: DeviceId,
    device_spec: &DeviceSpec,
) -> Result<DeviceSpec, ApiError> {
    let groups = ordered_groups(list_groups_for_device(store, device_id).await?);
    let refs: Vec<&DeviceGroup> = groups.iter().collect();
    let (pack, overrides) = resolve_group_and_device_assignment(&refs, None, &[]);
    let resolved = if let Some(pack_id) = pack {
        let device_tenant = crate::tenancy::resolve_device_tenant(store, device_id)
            .await?
            .unwrap_or(crate::tenancy::DEFAULT_TENANT_ID);
        if let Some((owner, builtin)) = crate::tenancy::resolve_pack_tenant(store, &pack_id).await?
            && !builtin
            && owner != device_tenant
        {
            return Err(crate::tenancy::cross_tenant_forbidden());
        }
        Some(packs::resolve_pack_checks_for_store(store, &pack_id, &overrides).await?)
    } else {
        None
    };
    let facts = agent_details::device_facts(store, device_id).await?;
    Ok(filter_policy_checks(
        &facts,
        merge_group_policy(device_spec, &groups, resolved),
    ))
}

/// Keeps only the checks that apply to the device, so that the signed policy never carries an
/// excluded check (`#60`). The agent applies the same rules again.
pub(crate) fn filter_policy_checks(facts: &DeviceFacts, mut spec: DeviceSpec) -> DeviceSpec {
    spec.checks = review_checks(facts, &spec.checks).compatible;
    spec
}

fn ordered_groups(mut groups: Vec<DeviceGroup>) -> Vec<DeviceGroup> {
    groups.sort_by(|a, b| {
        a.priority
            .cmp(&b.priority)
            .then_with(|| a.name.cmp(&b.name))
            .then_with(|| a.group_id.cmp(&b.group_id))
    });
    groups
}

fn merge_group_policy(
    device_spec: &DeviceSpec,
    groups: &[DeviceGroup],
    resolved: Option<Vec<zorva_core::ResolvedCheck>>,
) -> DeviceSpec {
    let mut effective = if groups.is_empty() {
        device_spec.clone()
    } else {
        let mut merged = DeviceSpec::default();
        for group in groups {
            merged = merge_device_spec(&merged, &group.spec);
        }
        merge_device_spec(&merged, device_spec)
    };
    if let Some(resolved) = resolved {
        let mut by_id: BTreeMap<String, zorva_core::ResolvedCheck> = resolved
            .into_iter()
            .map(|check| (check.check_id.as_str().to_owned(), check))
            .collect();
        for check in &device_spec.checks {
            by_id.insert(check.check_id.as_str().to_owned(), check.clone());
        }
        effective.checks = by_id.into_values().collect();
    }
    effective
}

/// Resolves check policy from a locked in-memory snapshot.
pub(crate) fn memory_policy_without_exceptions(
    guard: &crate::MemoryStore,
    device_id: DeviceId,
    device_spec: &DeviceSpec,
) -> Result<DeviceSpec, ApiError> {
    let groups = ordered_groups(
        guard
            .fleet
            .groups
            .values()
            .filter(|group| group.device_ids.contains(&device_id))
            .cloned()
            .collect(),
    );
    let refs: Vec<&DeviceGroup> = groups.iter().collect();
    let (pack, overrides) = resolve_group_and_device_assignment(&refs, None, &[]);
    let resolved = if let Some(pack_id) = pack {
        let pack = guard
            .packs
            .packs
            .get(&pack_id)
            .ok_or_else(|| ApiError::NotFound(format!("check pack {pack_id} not found")))?;
        Some(packs::resolve_checks(
            &pack.pack,
            &overrides,
            &guard.checks.catalog,
        )?)
    } else {
        None
    };
    let facts = agent_details::device_facts_in(guard, device_id)?;
    Ok(filter_policy_checks(
        &facts,
        merge_group_policy(device_spec, &groups, resolved),
    ))
}

/// `GET /api/v1/groups/{group_id}/assignment-preview`
#[utoipa::path(get, path = "/api/v1/groups/{group_id}/assignment-preview", security(("admin_session" = [])),
    params(("group_id" = String, Path, description = "Group identifier")), responses(
        (status = 200, description = "Checks each member device would receive from the group pack, with reasons for exclusions. Nothing is saved.", body = crate::api_schema::GroupAssignmentPreviewSchema),
        (status = 401, description = "Missing administrator session"),
        (status = 404, description = "Group or pack not found"),
        (status = 500, description = "Database failure")
    )
)]
pub(crate) async fn preview_group_assignment(
    State(state): State<AppState>,
    Extension(tenant): Extension<crate::tenancy::TenantContext>,
    Path(group_id): Path<String>,
) -> Result<Json<GroupAssignmentPreview>, ApiError> {
    let (pack_id, overrides, members) = load_group_for_preview(&state.store, &group_id).await?;
    let checks = match &pack_id {
        Some(pack_id) => {
            if let Some((owner, builtin)) =
                crate::tenancy::resolve_pack_tenant(&state.store, pack_id).await?
                && !builtin
                && owner != tenant.tenant_id
            {
                return Err(crate::tenancy::cross_tenant_forbidden());
            }
            packs::resolve_pack_checks_for_store(&state.store, pack_id, &overrides).await?
        }
        None => Vec::new(),
    };
    let mut rows = Vec::with_capacity(members.len());
    for device_id in members {
        let facts = agent_details::device_facts(&state.store, device_id).await?;
        let review = review_checks(&facts, &checks);
        rows.push(GroupMemberPreview {
            device_id,
            platform: facts.platform(),
            compatible_check_count: review.compatible.len(),
            excluded_checks: review.excluded,
        });
    }
    rows.sort_by_key(|row| row.device_id.to_string());
    Ok(Json(GroupAssignmentPreview {
        group_id,
        pack_id,
        members: rows,
    }))
}

/// Loads a group's pack, overrides and member devices for a preview.
async fn load_group_for_preview(
    store: &DeviceStore,
    group_id: &str,
) -> Result<(Option<String>, Vec<CheckOverride>, Vec<DeviceId>), ApiError> {
    match store {
        DeviceStore::Memory(mem) => {
            let guard = mem.read().await;
            let group = guard
                .fleet
                .groups
                .get(group_id)
                .ok_or_else(|| ApiError::NotFound(format!("group {group_id} not found")))?;
            Ok((
                group.pack_id.clone(),
                group.check_overrides.clone(),
                group.device_ids.clone(),
            ))
        }
        DeviceStore::Postgres(pool) => {
            let row = sqlx::query(
                "SELECT pack_id, check_overrides FROM device_groups WHERE group_id = $1",
            )
            .bind(group_id)
            .fetch_optional(pool)
            .await
            .map_err(|_| ApiError::Internal)?
            .ok_or_else(|| ApiError::NotFound(format!("group {group_id} not found")))?;
            let pack_id: Option<String> = row.try_get("pack_id").map_err(|_| ApiError::Internal)?;
            let overrides: sqlx::types::Json<Vec<CheckOverride>> =
                row.try_get("check_overrides")
                    .map_err(|_| ApiError::Internal)?;
            let members =
                sqlx::query("SELECT device_id FROM device_group_members WHERE group_id = $1")
                    .bind(group_id)
                    .fetch_all(pool)
                    .await
                    .map_err(|_| ApiError::Internal)?
                    .iter()
                    .map(|row| {
                        row.try_get::<Uuid, _>("device_id")
                            .map(DeviceId::from_uuid)
                            .map_err(|_| ApiError::Internal)
                    })
                    .collect::<Result<Vec<_>, _>>()?;
            Ok((pack_id, overrides.0, members))
        }
    }
}

/// Returns group IDs that `device_id` belongs to.
///
/// # Errors
///
/// Returns [`ApiError`] if database lookup fails.
pub(crate) async fn device_group_ids(
    store: &DeviceStore,
    device_id: DeviceId,
) -> Result<Vec<String>, ApiError> {
    let groups = list_groups_for_device(store, device_id).await?;
    Ok(groups.into_iter().map(|g| g.group_id).collect())
}

/// Creates or updates a device group (admin-only).
///
/// # Errors
///
/// Returns [`ApiError`] on invalid input or persistence failure.
#[utoipa::path(
    post, path = "/api/v1/groups", security(("admin_session" = [])),
    params(("x-csrf-token" = String, Header, description = "Session CSRF token")),
    request_body = crate::api_schema::GroupCreateSchema,
    responses(
        (status = 201, description = "New group created", body = crate::api_schema::DeviceGroupSchema),
        (status = 400, description = "Invalid group data"),
        (status = 401, description = "Missing administrator session"),
        (status = 403, description = "Insufficient role or invalid CSRF token"),
        (status = 500, description = "Device store failure")
    )
)]
pub(crate) async fn upsert_group(
    State(state): State<AppState>,
    Extension(session): Extension<AdminSessionInfo>,
    Extension(tenant): Extension<crate::tenancy::TenantContext>,
    Json(req): Json<UpsertGroupRequest>,
) -> Result<(StatusCode, Json<DeviceGroup>), ApiError> {
    crate::packs::validate_telemetry_policy(&req.spec)?;
    if req.name.trim().is_empty() {
        return Err(ApiError::BadRequest(
            "group name cannot be empty".to_owned(),
        ));
    }
    if let Some(pack_id) = req.pack_id.as_deref() {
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
    for dev_id in &req.device_ids {
        let Some(owner) = crate::tenancy::resolve_device_tenant(&state.store, *dev_id).await?
        else {
            return Err(ApiError::NotFound(format!("device {dev_id} not found")));
        };
        if owner != tenant.tenant_id {
            return Err(crate::tenancy::cross_tenant_forbidden());
        }
    }
    let now = Utc::now();
    let group_id = Uuid::new_v4().to_string();
    let group = DeviceGroup {
        group_id: group_id.clone(),
        name: req.name.trim().to_owned(),
        priority: req
            .priority
            .unwrap_or_else(zorva_core::default_group_priority),
        tags: req.tags,
        spec: req.spec,
        pack_id: req.pack_id,
        pack_version: req.pack_version,
        check_overrides: req.check_overrides,
        device_ids: req.device_ids,
        created_at: now,
    };

    match &state.store {
        DeviceStore::Postgres(pool) => {
            sqlx::query(
                "INSERT INTO device_groups (group_id, tenant_id, name, priority, tags, spec, pack_id, pack_version, check_overrides, created_at) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10)",
            )
            .bind(&group.group_id)
            .bind(tenant.tenant_id)
            .bind(&group.name)
            .bind(group.priority)
            .bind(sqlx::types::Json(&group.tags))
            .bind(sqlx::types::Json(&group.spec))
            .bind(&group.pack_id)
            .bind(group.pack_version.map(i32::try_from).transpose().map_err(|_| ApiError::BadRequest("invalid pack_version".to_owned()))?)
            .bind(sqlx::types::Json(&group.check_overrides))
            .bind(now)
            .execute(pool)
            .await
            .map_err(|_| ApiError::Internal)?;
            for dev_id in &group.device_ids {
                sqlx::query(
                    "INSERT INTO device_group_members (group_id, tenant_id, device_id) VALUES ($1, $2, $3) ON CONFLICT DO NOTHING",
                )
                .bind(&group.group_id)
                .bind(tenant.tenant_id)
                .bind(dev_id.as_uuid())
                .execute(pool)
                .await
                .map_err(|_| ApiError::Internal)?;
            }
        }
        DeviceStore::Memory(mem) => {
            let mut guard = mem.write().await;
            guard
                .tenancy
                .group_tenants
                .insert(group_id.clone(), tenant.tenant_id);
            guard.fleet.groups.insert(group_id, group.clone());
        }
    }

    record_fleet_audit(
        &state.store,
        None,
        "group_update",
        &session.user.email,
        &format!(
            "created group {} ({}) with {} member(s)",
            group.name,
            group.group_id,
            group.device_ids.len()
        ),
    )
    .await;

    Ok((StatusCode::CREATED, Json(group)))
}

/// Lists all device groups (admin-only).
///
/// # Errors
///
/// Returns [`ApiError`] if database lookup fails.
#[utoipa::path(
    get, path = "/api/v1/groups", security(("admin_session" = [])),
    responses(
        (status = 200, description = "Device groups", body = [crate::api_schema::DeviceGroupSchema]),
        (status = 401, description = "Missing administrator session"),
        (status = 403, description = "Insufficient role"),
        (status = 500, description = "Device store failure")
    )
)]
pub(crate) async fn list_groups(
    State(state): State<AppState>,
    Extension(_session): Extension<AdminSessionInfo>,
    Extension(tenant): Extension<crate::tenancy::TenantContext>,
) -> Result<Json<Vec<DeviceGroup>>, ApiError> {
    let mut groups = match &state.store {
        DeviceStore::Postgres(pool) => {
            let rows = sqlx::query(
                "SELECT group_id, name, priority, tags, spec, pack_id, pack_version, check_overrides, created_at FROM device_groups WHERE tenant_id = $1 ORDER BY priority ASC, name ASC",
            )
            .bind(tenant.tenant_id)
            .fetch_all(pool)
            .await
            .map_err(|_| ApiError::Internal)?;
            let mut out = Vec::with_capacity(rows.len());
            for row in rows {
                let gid: String = row.try_get("group_id").map_err(|_| ApiError::Internal)?;
                let member_rows =
                    sqlx::query("SELECT device_id FROM device_group_members WHERE group_id = $1 AND tenant_id = $2")
                        .bind(&gid)
                        .bind(tenant.tenant_id)
                        .fetch_all(pool)
                        .await
                        .map_err(|_| ApiError::Internal)?;
                let device_ids = member_rows
                    .into_iter()
                    .filter_map(|m| {
                        m.try_get::<Uuid, _>("device_id")
                            .ok()
                            .map(DeviceId::from_uuid)
                    })
                    .collect();
                let tags: sqlx::types::Json<Vec<String>> =
                    row.try_get("tags").map_err(|_| ApiError::Internal)?;
                let spec: sqlx::types::Json<DeviceSpec> =
                    row.try_get("spec").map_err(|_| ApiError::Internal)?;
                let check_overrides: sqlx::types::Json<Vec<zorva_core::CheckOverride>> = row
                    .try_get("check_overrides")
                    .map_err(|_| ApiError::Internal)?;
                let pv: Option<i32> = row
                    .try_get("pack_version")
                    .map_err(|_| ApiError::Internal)?;
                out.push(DeviceGroup {
                    group_id: gid,
                    name: row.try_get("name").map_err(|_| ApiError::Internal)?,
                    priority: row.try_get("priority").map_err(|_| ApiError::Internal)?,
                    tags: tags.0,
                    spec: spec.0,
                    pack_id: row.try_get("pack_id").map_err(|_| ApiError::Internal)?,
                    pack_version: pv.and_then(|v| u32::try_from(v).ok()),
                    check_overrides: check_overrides.0,
                    device_ids,
                    created_at: row.try_get("created_at").map_err(|_| ApiError::Internal)?,
                });
            }
            out
        }
        DeviceStore::Memory(mem) => {
            let guard = mem.read().await;
            guard
                .fleet
                .groups
                .iter()
                .filter(|(gid, _)| guard.tenancy.group_tenant(gid) == tenant.tenant_id)
                .map(|(_, g)| g.clone())
                .collect()
        }
    };
    groups.sort_by(|a, b| {
        a.priority
            .cmp(&b.priority)
            .then_with(|| a.name.cmp(&b.name))
    });
    Ok(Json(groups))
}

/// Deletes a device group (admin-only).
///
/// # Errors
///
/// Returns [`ApiError`] if the group does not exist or deletion fails.
#[utoipa::path(
    delete, path = "/api/v1/groups/{group_id}", security(("admin_session" = [])),
    params(("group_id" = String, Path, description = "Group identifier"), ("x-csrf-token" = String, Header, description = "Session CSRF token")),
    responses(
        (status = 204, description = "Group deleted"),
        (status = 401, description = "Missing administrator session"),
        (status = 403, description = "Insufficient role or invalid CSRF token"),
        (status = 404, description = "Group not found"),
        (status = 500, description = "Device store failure")
    )
)]
pub(crate) async fn delete_group(
    State(state): State<AppState>,
    Extension(session): Extension<AdminSessionInfo>,
    Path(group_id): Path<String>,
) -> Result<StatusCode, ApiError> {
    match &state.store {
        DeviceStore::Postgres(pool) => {
            let res = sqlx::query("DELETE FROM device_groups WHERE group_id = $1")
                .bind(&group_id)
                .execute(pool)
                .await
                .map_err(|_| ApiError::Internal)?;
            if res.rows_affected() == 0 {
                return Err(ApiError::NotFound(format!("group {group_id} not found")));
            }
        }
        DeviceStore::Memory(mem) => {
            let mut guard = mem.write().await;
            if guard.fleet.groups.remove(&group_id).is_none() {
                return Err(ApiError::NotFound(format!("group {group_id} not found")));
            }
        }
    }

    record_fleet_audit(
        &state.store,
        None,
        "group_update",
        &session.user.email,
        &format!("deleted group {group_id}"),
    )
    .await;

    Ok(StatusCode::NO_CONTENT)
}

/// Creates a staged rollout ring (canary -> pilot -> broad) supporting pack version transitions.
///
/// # Errors
///
/// Returns [`ApiError`] if validation fails or persistence fails.
#[utoipa::path(
    post, path = "/api/v1/rollouts", security(("admin_session" = [])),
    params(("x-csrf-token" = String, Header, description = "Session CSRF token")),
    request_body = crate::api_schema::RolloutCreateSchema,
    responses(
        (status = 201, description = "Rollout created in the canary stage", body = crate::api_schema::RolloutRingSchema),
        (status = 400, description = "Invalid rollout data"),
        (status = 401, description = "Missing administrator session"),
        (status = 403, description = "Insufficient role or invalid CSRF token"),
        (status = 500, description = "Device store failure")
    )
)]
pub(crate) async fn create_rollout(
    State(state): State<AppState>,
    Extension(session): Extension<AdminSessionInfo>,
    Extension(tenant): Extension<crate::tenancy::TenantContext>,
    Json(req): Json<CreateRolloutRequest>,
) -> Result<(StatusCode, Json<RolloutRing>), ApiError> {
    if req.name.trim().is_empty() {
        return Err(ApiError::BadRequest(
            "rollout name cannot be empty".to_owned(),
        ));
    }
    if let Some(owner) = crate::tenancy::resolve_group_tenant(&state.store, &req.group_id).await?
        && owner != tenant.tenant_id
    {
        return Err(crate::tenancy::cross_tenant_forbidden());
    }
    let threshold = req.failure_threshold_percent.clamp(1, 100);
    let now = Utc::now();
    let ring = RolloutRing {
        rollout_id: Uuid::new_v4().to_string(),
        name: req.name.trim().to_owned(),
        group_id: req.group_id,
        pack_id: req.pack_id,
        from_pack_version: req.from_pack_version,
        to_pack_version: req.to_pack_version,
        stage: RolloutStage::Canary,
        failure_threshold_percent: threshold,
        evaluated_count: 0,
        failed_count: 0,
        updated_at: now,
    };

    match &state.store {
        DeviceStore::Postgres(pool) => {
            sqlx::query(
                "INSERT INTO rollout_rings (rollout_id, tenant_id, name, group_id, pack_id, from_pack_version, to_pack_version, stage, failure_threshold_percent, evaluated_count, failed_count, updated_at) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, 0, 0, $10)",
            )
            .bind(&ring.rollout_id)
            .bind(tenant.tenant_id)
            .bind(&ring.name)
            .bind(&ring.group_id)
            .bind(&ring.pack_id)
            .bind(ring.from_pack_version.and_then(|v| i32::try_from(v).ok()))
            .bind(ring.to_pack_version.and_then(|v| i32::try_from(v).ok()))
            .bind(stage_as_str(ring.stage))
            .bind(i16::from(ring.failure_threshold_percent))
            .bind(now)
            .execute(pool)
            .await
            .map_err(|_| ApiError::Internal)?;
        }
        DeviceStore::Memory(mem) => {
            let mut guard = mem.write().await;
            guard
                .tenancy
                .rollout_tenants
                .insert(ring.rollout_id.clone(), tenant.tenant_id);
            guard
                .fleet
                .rollouts
                .insert(ring.rollout_id.clone(), ring.clone());
        }
    }

    record_fleet_audit(
        &state.store,
        None,
        "rollout",
        &session.user.email,
        &format!("created rollout {} ({})", ring.name, ring.rollout_id),
    )
    .await;

    Ok((StatusCode::CREATED, Json(ring)))
}

/// Lists all staged rollout rings (admin-only).
///
/// # Errors
///
/// Returns [`ApiError`] if database lookup fails.
#[utoipa::path(
    get, path = "/api/v1/rollouts", security(("admin_session" = [])),
    responses(
        (status = 200, description = "Staged rollouts", body = [crate::api_schema::RolloutRingSchema]),
        (status = 401, description = "Missing administrator session"),
        (status = 403, description = "Insufficient role"),
        (status = 500, description = "Device store failure")
    )
)]
pub(crate) async fn list_rollouts(
    State(state): State<AppState>,
    Extension(_session): Extension<AdminSessionInfo>,
    Extension(tenant): Extension<crate::tenancy::TenantContext>,
) -> Result<Json<Vec<RolloutRing>>, ApiError> {
    let list = match &state.store {
        DeviceStore::Postgres(pool) => {
            let rows = sqlx::query(
                "SELECT rollout_id, name, group_id, pack_id, from_pack_version, to_pack_version, stage, failure_threshold_percent, evaluated_count, failed_count, updated_at FROM rollout_rings WHERE tenant_id = $1 ORDER BY updated_at DESC",
            )
            .bind(tenant.tenant_id)
            .fetch_all(pool)
            .await
            .map_err(|_| ApiError::Internal)?;
            rows.iter()
                .map(decode_rollout)
                .collect::<Result<Vec<_>, _>>()?
        }
        DeviceStore::Memory(mem) => {
            let guard = mem.read().await;
            guard
                .fleet
                .rollouts
                .iter()
                .filter(|(rid, _)| guard.tenancy.rollout_tenant(rid) == tenant.tenant_id)
                .map(|(_, r)| r.clone())
                .collect()
        }
    };
    Ok(Json(list))
}

fn decode_rollout(r: &sqlx::postgres::PgRow) -> Result<RolloutRing, ApiError> {
    let stage_str: String = r.try_get("stage").map_err(|_| ApiError::Internal)?;
    let thresh: i16 = r
        .try_get("failure_threshold_percent")
        .map_err(|_| ApiError::Internal)?;
    let eval: i32 = r
        .try_get("evaluated_count")
        .map_err(|_| ApiError::Internal)?;
    let fail: i32 = r.try_get("failed_count").map_err(|_| ApiError::Internal)?;
    let from_v: Option<i32> = r
        .try_get("from_pack_version")
        .map_err(|_| ApiError::Internal)?;
    let to_v: Option<i32> = r
        .try_get("to_pack_version")
        .map_err(|_| ApiError::Internal)?;
    Ok(RolloutRing {
        rollout_id: r.try_get("rollout_id").map_err(|_| ApiError::Internal)?,
        name: r.try_get("name").map_err(|_| ApiError::Internal)?,
        group_id: r.try_get("group_id").map_err(|_| ApiError::Internal)?,
        pack_id: r.try_get("pack_id").map_err(|_| ApiError::Internal)?,
        from_pack_version: from_v.and_then(|v| u32::try_from(v).ok()),
        to_pack_version: to_v.and_then(|v| u32::try_from(v).ok()),
        stage: str_to_stage(&stage_str),
        failure_threshold_percent: u8::try_from(thresh).unwrap_or(10),
        evaluated_count: u32::try_from(eval).unwrap_or(0),
        failed_count: u32::try_from(fail).unwrap_or(0),
        updated_at: r.try_get("updated_at").map_err(|_| ApiError::Internal)?,
    })
}

/// Evaluates group check health (`Error` and `FixFailed` count as errors) and advances or halts a rollout ring.
///
/// # Errors
///
/// Returns [`ApiError`] if the rollout does not exist or persistence fails.
#[utoipa::path(
    post, path = "/api/v1/rollouts/{rollout_id}/advance", security(("admin_session" = [])),
    params(("rollout_id" = String, Path, description = "Rollout identifier"), ("x-csrf-token" = String, Header, description = "Session CSRF token")),
    responses(
        (status = 200, description = "Evaluated rollout; halted or completed stages remain unchanged", body = crate::api_schema::RolloutRingSchema),
        (status = 401, description = "Missing administrator session"),
        (status = 403, description = "Insufficient role or invalid CSRF token"),
        (status = 404, description = "Rollout not found"),
        (status = 422, description = "The rollout group has no reported check results"),
        (status = 500, description = "Device store failure")
    )
)]
pub(crate) async fn advance_rollout(
    State(state): State<AppState>,
    Extension(session): Extension<AdminSessionInfo>,
    Path(rollout_id): Path<String>,
) -> Result<Json<RolloutRing>, ApiError> {
    let now = Utc::now();
    let updated = match &state.store {
        DeviceStore::Memory(mem) => {
            let mut guard = mem.write().await;
            let ring = guard
                .fleet
                .rollouts
                .get(&rollout_id)
                .cloned()
                .ok_or_else(|| ApiError::NotFound(format!("rollout {rollout_id} not found")))?;
            let member_ids: Vec<DeviceId> = guard
                .fleet
                .groups
                .get(&ring.group_id)
                .map_or_default(|g| g.device_ids.clone());

            let mut evaluated = 0_u32;
            let mut failed = 0_u32;
            for dev_id in member_ids {
                let dev_results: Vec<&CheckResult> = guard
                    .checks
                    .latest
                    .iter()
                    .filter(|((d, _), _)| *d == dev_id)
                    .map(|(_, r)| r)
                    .collect();
                if !dev_results.is_empty() {
                    evaluated = evaluated.saturating_add(1);
                    if dev_results.iter().copied().any(is_rollout_error_result) {
                        failed = failed.saturating_add(1);
                    }
                }
            }

            let next_ring = evaluate_rollout(ring, evaluated, failed, now)?;
            guard
                .fleet
                .rollouts
                .insert(rollout_id.clone(), next_ring.clone());
            next_ring
        }
        DeviceStore::Postgres(pool) => advance_postgres_rollout(pool, &rollout_id, now).await?,
    };

    record_fleet_audit(
        &state.store,
        None,
        "rollout",
        &session.user.email,
        &format!(
            "rollout {} ({}) transitioned to {:?}",
            updated.name, updated.rollout_id, updated.stage
        ),
    )
    .await;

    Ok(Json(updated))
}

async fn advance_postgres_rollout(
    pool: &sqlx::PgPool,
    rollout_id: &str,
    now: chrono::DateTime<Utc>,
) -> Result<RolloutRing, ApiError> {
    let mut tx = pool.begin().await.map_err(|_| ApiError::Internal)?;
    let row = sqlx::query("SELECT * FROM rollout_rings WHERE rollout_id = $1 FOR UPDATE")
        .bind(rollout_id)
        .fetch_optional(&mut *tx)
        .await
        .map_err(|_| ApiError::Internal)?
        .ok_or_else(|| ApiError::NotFound(format!("rollout {rollout_id} not found")))?;
    let ring = decode_rollout(&row)?;
    if matches!(ring.stage, RolloutStage::Halted | RolloutStage::Completed) {
        return Ok(ring);
    }
    let (evaluated, failed) = sqlx::query_as::<_, (i64, i64)>(
        "SELECT count(*), count(*) FILTER (WHERE failed)
         FROM (
             SELECT r.device_id, bool_or(r.status = ($2::jsonb #>> '{}') OR r.enforcement_json = $3) AS failed
             FROM device_group_members m JOIN check_results r USING (device_id)
             WHERE m.group_id = $1 GROUP BY r.device_id
         ) AS device_health",
    )
    .bind(&ring.group_id)
    .bind(sqlx::types::Json(CheckStatus::Error))
    .bind(sqlx::types::Json(EnforcementOutcome::Failed))
    .fetch_one(&mut *tx)
    .await
    .map_err(|err| {
        tracing::warn!(%err, "failed to evaluate PostgreSQL rollout health");
        ApiError::Internal
    })?;
    let evaluated = i32::try_from(evaluated).map_err(|_| ApiError::Internal)?;
    let failed = i32::try_from(failed).map_err(|_| ApiError::Internal)?;
    let ring = evaluate_rollout(
        ring,
        u32::try_from(evaluated).map_err(|_| ApiError::Internal)?,
        u32::try_from(failed).map_err(|_| ApiError::Internal)?,
        now,
    )?;
    sqlx::query(
        "UPDATE rollout_rings SET stage = $2, evaluated_count = $3, failed_count = $4,
             updated_at = $5 WHERE rollout_id = $1",
    )
    .bind(rollout_id)
    .bind(stage_as_str(ring.stage))
    .bind(evaluated)
    .bind(failed)
    .bind(now)
    .execute(&mut *tx)
    .await
    .map_err(|_| ApiError::Internal)?;
    tx.commit().await.map_err(|_| ApiError::Internal)?;
    Ok(ring)
}

fn evaluate_rollout(
    mut ring: RolloutRing,
    evaluated: u32,
    failed: u32,
    now: chrono::DateTime<Utc>,
) -> Result<RolloutRing, ApiError> {
    if matches!(ring.stage, RolloutStage::Halted | RolloutStage::Completed) {
        return Ok(ring);
    }
    if evaluated == 0 {
        return Err(ApiError::Unprocessable(
            "the rollout group has no reported check results".to_owned(),
        ));
    }
    ring.evaluated_count = evaluated;
    ring.failed_count = failed;
    ring.updated_at = now;
    ring.stage = if should_halt_rollout(&ring) {
        RolloutStage::Halted
    } else {
        advance_stage(ring.stage)
    };
    Ok(ring)
}

/// Lists append-only fleet audit events (admin-only).
///
/// # Errors
///
/// Returns [`ApiError`] if database lookup fails.
#[utoipa::path(
    get, path = "/api/v1/audit", security(("admin_session" = [])),
    responses(
        (status = 200, description = "Fleet audit events; PostgreSQL returns at most 200, while the in-memory store returns all", body = [crate::api_schema::FleetAuditEventSchema]),
        (status = 401, description = "Missing administrator session"),
        (status = 403, description = "Insufficient role"),
        (status = 500, description = "Device store failure")
    )
)]
pub(crate) async fn list_audit_events(
    State(state): State<AppState>,
    Extension(_session): Extension<AdminSessionInfo>,
    Extension(tenant): Extension<crate::tenancy::TenantContext>,
) -> Result<Json<Vec<FleetAuditEvent>>, ApiError> {
    let list = match &state.store {
        DeviceStore::Postgres(pool) => {
            let rows = sqlx::query(
                "SELECT event_id, device_id, category, actor, summary, occurred_at FROM audit_events WHERE tenant_id = $1 ORDER BY occurred_at DESC LIMIT 200",
            )
            .bind(tenant.tenant_id)
            .fetch_all(pool)
            .await
            .map_err(|_| ApiError::Internal)?;
            rows.into_iter()
                .map(|r| -> Result<FleetAuditEvent, ApiError> {
                    let dev_uuid: Option<Uuid> =
                        r.try_get("device_id").map_err(|_| ApiError::Internal)?;
                    Ok(FleetAuditEvent {
                        event_id: r.try_get("event_id").map_err(|_| ApiError::Internal)?,
                        device_id: dev_uuid.map(DeviceId::from_uuid),
                        category: r.try_get("category").map_err(|_| ApiError::Internal)?,
                        actor: r.try_get("actor").map_err(|_| ApiError::Internal)?,
                        summary: r.try_get("summary").map_err(|_| ApiError::Internal)?,
                        occurred_at: r.try_get("occurred_at").map_err(|_| ApiError::Internal)?,
                    })
                })
                .collect::<Result<Vec<_>, _>>()?
        }
        DeviceStore::Memory(mem) => {
            let guard = mem.read().await;
            let mut events: Vec<FleetAuditEvent> = guard
                .fleet
                .audit_events
                .iter()
                .filter(|ev| guard.tenancy.fleet_audit_tenant(&ev.event_id) == tenant.tenant_id)
                .cloned()
                .collect();
            events.reverse();
            events
        }
    };
    Ok(Json(list))
}

/// Registers an RFC 5425 syslog or webhook audit sink (admin-only).
///
/// # Errors
///
/// Returns [`ApiError`] if the target is empty or persistence fails.
#[utoipa::path(
    post, path = "/api/v1/audit/sinks", security(("admin_session" = [])),
    params(("x-csrf-token" = String, Header, description = "Session CSRF token")),
    request_body = crate::api_schema::FleetAuditSinkCreateSchema,
    responses(
        (status = 201, description = "Sink registered. Audit sink delivery is best-effort", body = crate::api_schema::FleetAuditSinkSchema),
        (status = 400, description = "Empty target URL or invalid syslog target"),
        (status = 401, description = "Missing administrator session"),
        (status = 403, description = "Insufficient role or invalid CSRF token"),
        (status = 500, description = "Device store failure")
    )
)]
pub(crate) async fn create_audit_sink(
    State(state): State<AppState>,
    Extension(session): Extension<AdminSessionInfo>,
    Extension(tenant): Extension<crate::tenancy::TenantContext>,
    Json(req): Json<CreateAuditSinkRequest>,
) -> Result<(StatusCode, Json<AuditSinkConfig>), ApiError> {
    if req.target_url.trim().is_empty() {
        return Err(ApiError::BadRequest(
            "audit sink target_url cannot be empty".to_owned(),
        ));
    }
    if req.kind == AuditSinkKind::Rfc5425Syslog {
        crate::audit_syslog::validate_target(req.target_url.trim())
            .map_err(ApiError::BadRequest)?;
    }
    let sink = AuditSinkConfig {
        sink_id: Uuid::new_v4().to_string(),
        kind: req.kind,
        target_url: req.target_url.trim().to_owned(),
        enabled: true,
        created_at: Utc::now(),
    };
    match &state.store {
        DeviceStore::Postgres(pool) => {
            sqlx::query(
                "INSERT INTO audit_sinks (sink_id, tenant_id, kind, target_url, enabled, created_at) VALUES ($1, $2, $3, $4, $5, $6)",
            )
            .bind(&sink.sink_id)
            .bind(tenant.tenant_id)
            .bind(if sink.kind == AuditSinkKind::Rfc5425Syslog {
                "rfc5425_syslog"
            } else {
                "webhook"
            })
            .bind(&sink.target_url)
            .bind(sink.enabled)
            .bind(sink.created_at)
            .execute(pool)
            .await
            .map_err(|_| ApiError::Internal)?;
        }
        DeviceStore::Memory(mem) => {
            let mut guard = mem.write().await;
            guard
                .tenancy
                .audit_sink_tenants
                .insert(sink.sink_id.clone(), tenant.tenant_id);
            guard
                .fleet
                .audit_sinks
                .insert(sink.sink_id.clone(), sink.clone());
        }
    }

    record_fleet_audit(
        &state.store,
        None,
        "audit_sink",
        &session.user.email,
        &format!("registered audit sink {}", sink.target_url),
    )
    .await;

    Ok((StatusCode::CREATED, Json(sink)))
}

/// Lists configured audit forwarding sinks (admin-only).
///
/// # Errors
///
/// Returns [`ApiError`] if database lookup fails.
#[utoipa::path(
    get, path = "/api/v1/audit/sinks", security(("admin_session" = [])),
    responses(
        (status = 200, description = "Configured audit sinks", body = [crate::api_schema::FleetAuditSinkSchema]),
        (status = 401, description = "Missing administrator session"),
        (status = 403, description = "Insufficient role"),
        (status = 500, description = "Device store failure")
    )
)]
pub(crate) async fn list_audit_sinks(
    State(state): State<AppState>,
    Extension(_session): Extension<AdminSessionInfo>,
    Extension(tenant): Extension<crate::tenancy::TenantContext>,
) -> Result<Json<Vec<AuditSinkConfig>>, ApiError> {
    let list = match &state.store {
        DeviceStore::Postgres(pool) => {
            let rows = sqlx::query(
                "SELECT sink_id, kind, target_url, enabled, created_at FROM audit_sinks WHERE tenant_id = $1 ORDER BY created_at DESC",
            )
            .bind(tenant.tenant_id)
            .fetch_all(pool)
            .await
            .map_err(|_| ApiError::Internal)?;
            rows.into_iter()
                .map(|r| -> Result<AuditSinkConfig, ApiError> {
                    let kind_str: String = r.try_get("kind").map_err(|_| ApiError::Internal)?;
                    Ok(AuditSinkConfig {
                        sink_id: r.try_get("sink_id").map_err(|_| ApiError::Internal)?,
                        kind: if kind_str == "rfc5425_syslog" {
                            AuditSinkKind::Rfc5425Syslog
                        } else {
                            AuditSinkKind::Webhook
                        },
                        target_url: r.try_get("target_url").map_err(|_| ApiError::Internal)?,
                        enabled: r.try_get("enabled").map_err(|_| ApiError::Internal)?,
                        created_at: r.try_get("created_at").map_err(|_| ApiError::Internal)?,
                    })
                })
                .collect::<Result<Vec<_>, _>>()?
        }
        DeviceStore::Memory(mem) => {
            let guard = mem.read().await;
            guard
                .fleet
                .audit_sinks
                .iter()
                .filter(|(sid, _)| guard.tenancy.audit_sink_tenant(sid) == tenant.tenant_id)
                .map(|(_, s)| s.clone())
                .collect()
        }
    };
    Ok(Json(list))
}

pub(crate) async fn list_groups_for_device(
    store: &DeviceStore,
    device_id: DeviceId,
) -> Result<Vec<DeviceGroup>, ApiError> {
    match store {
        DeviceStore::Postgres(pool) => {
            let rows = sqlx::query(
                "SELECT g.group_id, g.name, g.priority, g.tags, g.spec, g.pack_id, g.pack_version, g.check_overrides, g.created_at FROM device_groups g JOIN device_group_members m ON m.group_id = g.group_id WHERE m.device_id = $1",
            )
            .bind(device_id.as_uuid())
            .fetch_all(pool)
            .await
            .map_err(|_| ApiError::Internal)?;
            let mut out = Vec::with_capacity(rows.len());
            for row in rows {
                let tags: sqlx::types::Json<Vec<String>> =
                    row.try_get("tags").map_err(|_| ApiError::Internal)?;
                let spec: sqlx::types::Json<DeviceSpec> =
                    row.try_get("spec").map_err(|_| ApiError::Internal)?;
                let check_overrides: sqlx::types::Json<Vec<zorva_core::CheckOverride>> = row
                    .try_get("check_overrides")
                    .map_err(|_| ApiError::Internal)?;
                let pv: Option<i32> = row
                    .try_get("pack_version")
                    .map_err(|_| ApiError::Internal)?;
                out.push(DeviceGroup {
                    group_id: row.try_get("group_id").map_err(|_| ApiError::Internal)?,
                    name: row.try_get("name").map_err(|_| ApiError::Internal)?,
                    priority: row.try_get("priority").map_err(|_| ApiError::Internal)?,
                    tags: tags.0,
                    spec: spec.0,
                    pack_id: row.try_get("pack_id").map_err(|_| ApiError::Internal)?,
                    pack_version: pv.and_then(|v| u32::try_from(v).ok()),
                    check_overrides: check_overrides.0,
                    device_ids: vec![device_id],
                    created_at: row.try_get("created_at").map_err(|_| ApiError::Internal)?,
                });
            }
            Ok(out)
        }
        DeviceStore::Memory(mem) => {
            let guard = mem.read().await;
            let device_tenant = guard.tenancy.device_tenant(device_id);
            Ok(guard
                .fleet
                .groups
                .values()
                .filter(|g| {
                    guard.tenancy.group_tenant(&g.group_id) == device_tenant
                        && g.device_ids.contains(&device_id)
                })
                .cloned()
                .collect())
        }
    }
}

const fn is_rollout_error_result(res: &CheckResult) -> bool {
    matches!(res.status, CheckStatus::Error)
        || matches!(res.enforcement, EnforcementOutcome::Failed)
}

const fn advance_stage(stage: RolloutStage) -> RolloutStage {
    match stage {
        RolloutStage::Canary => RolloutStage::Pilot,
        RolloutStage::Pilot => RolloutStage::Broad,
        RolloutStage::Broad | RolloutStage::Completed => RolloutStage::Completed,
        RolloutStage::Halted => RolloutStage::Halted,
    }
}

const fn stage_as_str(stage: RolloutStage) -> &'static str {
    match stage {
        RolloutStage::Canary => "canary",
        RolloutStage::Pilot => "pilot",
        RolloutStage::Broad => "broad",
        RolloutStage::Halted => "halted",
        RolloutStage::Completed => "completed",
    }
}

fn str_to_stage(s: &str) -> RolloutStage {
    match s {
        "pilot" => RolloutStage::Pilot,
        "broad" => RolloutStage::Broad,
        "halted" => RolloutStage::Halted,
        "completed" => RolloutStage::Completed,
        _ => RolloutStage::Canary,
    }
}

#[cfg(test)]
mod tests {
    use crate::{AppState, build_router, checks_store::persist_check_results};
    use axum::{
        body::Body,
        http::{Request, StatusCode, header},
    };
    use chrono::Utc;
    use tower::ServiceExt;
    use zorva_core::{
        AdminRole, CheckId, CheckMode, CheckResult, CheckStatus, CreateRolloutRequest, DeviceId,
        DeviceSpec, EnforcementOutcome, FleetAuditEvent, RolloutRing, RolloutStage,
        UpsertGroupRequest,
    };

    #[expect(
        clippy::too_many_lines,
        reason = "covers scoped, expired and removed exceptions in both stores"
    )]
    async fn exercise_ungrouped_check_exceptions(state: &AppState) {
        use zorva_core::{CheckException, ExceptionScope, ResolvedCheck};
        // Policy is filtered by the device facts, so both devices must exist (`#60`).
        let app = crate::build_router(state.clone(), &[]);
        let device = DeviceId::new();
        crate::tests::register_test_device(&app, device, "fixture-device").await;
        let other_device = DeviceId::new();
        crate::tests::register_test_device(&app, other_device, "fixture-other").await;
        let id =
            CheckId::parse(&format!("fixture.check_{}", uuid::Uuid::new_v4().simple())).unwrap();
        let now = chrono::DateTime::from_timestamp_micros(Utc::now().timestamp_micros()).unwrap();
        let expiry = now + chrono::Duration::days(3);
        let spec = DeviceSpec {
            checks: vec![ResolvedCheck {
                check_id: id.clone(),
                mode: CheckMode::Report,
                params: std::collections::BTreeMap::new(),
                auto_confirm: false,
                confirmed: false,
                opt_in_fix: false,
                settings_key: None,
                excepted_until: Some(now + chrono::Duration::days(30)),
            }],
            ..DeviceSpec::default()
        };
        let policy = super::apply_group_inheritance(&state.store, device, &spec)
            .await
            .unwrap();
        assert_eq!(policy.checks[0].excepted_until, None);
        let exception = CheckException {
            exception_id: uuid::Uuid::new_v4().to_string(),
            check_id: id,
            scope_kind: ExceptionScope::Device,
            scope_target_id: Some(device.to_string()),
            reason: "fixture".into(),
            created_by: "fixture".into(),
            created_at: now,
            expires_at: expiry,
        };
        match &state.store {
            crate::DeviceStore::Memory(mem) => {
                mem.write()
                    .await
                    .exceptions
                    .exceptions
                    .insert(exception.exception_id.clone(), exception.clone());
            }
            crate::DeviceStore::Postgres(pool) => {
                sqlx::query("INSERT INTO check_exceptions (exception_id, check_id, scope_kind, scope_target_id, reason, created_by, created_at, expires_at) VALUES ($1, $2, 'device', $3, $4, $5, $6, $7)")
                    .bind(&exception.exception_id).bind(exception.check_id.as_str()).bind(&exception.scope_target_id)
                    .bind(&exception.reason).bind(&exception.created_by).bind(now).bind(expiry).execute(pool).await.unwrap();
            }
        }
        let policy = super::apply_group_inheritance(&state.store, device, &spec)
            .await
            .unwrap();
        assert_eq!(policy.checks[0].excepted_until, Some(expiry));
        let other = super::apply_group_inheritance(&state.store, other_device, &spec)
            .await
            .unwrap();
        assert_eq!(other.checks[0].excepted_until, None);
        match &state.store {
            crate::DeviceStore::Memory(mem) => {
                mem.write()
                    .await
                    .exceptions
                    .exceptions
                    .get_mut(&exception.exception_id)
                    .unwrap()
                    .expires_at = now - chrono::Duration::seconds(1);
            }
            crate::DeviceStore::Postgres(pool) => {
                sqlx::query("UPDATE check_exceptions SET expires_at = $2 WHERE exception_id = $1")
                    .bind(&exception.exception_id)
                    .bind(now - chrono::Duration::seconds(1))
                    .execute(pool)
                    .await
                    .unwrap();
            }
        }
        let expired = super::apply_group_inheritance(&state.store, device, &spec)
            .await
            .unwrap();
        assert_eq!(expired.checks[0].excepted_until, None);
        match &state.store {
            crate::DeviceStore::Memory(mem) => {
                let mut guard = mem.write().await;
                let stored = guard
                    .exceptions
                    .exceptions
                    .get_mut(&exception.exception_id)
                    .unwrap();
                stored.scope_kind = ExceptionScope::Fleet;
                stored.scope_target_id = None;
                stored.expires_at = expiry;
            }
            crate::DeviceStore::Postgres(pool) => {
                sqlx::query("UPDATE check_exceptions SET scope_kind = 'fleet', scope_target_id = NULL, expires_at = $2 WHERE exception_id = $1")
                    .bind(&exception.exception_id).bind(expiry).execute(pool).await.unwrap();
            }
        }
        let fleet = super::apply_group_inheritance(&state.store, other_device, &spec)
            .await
            .unwrap();
        assert_eq!(fleet.checks[0].excepted_until, Some(expiry));
        match &state.store {
            crate::DeviceStore::Memory(mem) => {
                mem.write()
                    .await
                    .exceptions
                    .exceptions
                    .remove(&exception.exception_id);
            }
            crate::DeviceStore::Postgres(pool) => {
                sqlx::query("DELETE FROM check_exceptions WHERE exception_id = $1")
                    .bind(&exception.exception_id)
                    .execute(pool)
                    .await
                    .unwrap();
            }
        }
        let removed = super::apply_group_inheritance(&state.store, device, &spec)
            .await
            .unwrap();
        assert_eq!(removed.checks[0].excepted_until, None);
    }

    #[tokio::test]
    async fn ungrouped_devices_receive_only_active_check_exceptions() {
        exercise_ungrouped_check_exceptions(&AppState::default()).await;
    }

    #[tokio::test]
    #[ignore = "requires a disposable ZORVA_TEST_DATABASE_URL PostgreSQL database"]
    async fn postgres_ungrouped_devices_receive_only_active_check_exceptions() {
        let url = std::env::var("ZORVA_TEST_DATABASE_URL").unwrap();
        let state = AppState::connect_postgres(&url, None, None, None)
            .await
            .unwrap();
        exercise_ungrouped_check_exceptions(&state).await;
    }

    #[tokio::test]
    async fn groups_rollout_auto_halts_on_error_and_records_audit_events() {
        verify_group_rollout(
            AppState::default(),
            CheckStatus::Fail,
            EnforcementOutcome::Failed,
        )
        .await;
    }

    #[tokio::test]
    #[ignore = "requires a disposable ZORVA_TEST_DATABASE_URL PostgreSQL database"]
    async fn postgres_groups_rollout_auto_halts_and_persists_counts() {
        let url = std::env::var("ZORVA_TEST_DATABASE_URL").expect("test database URL");
        let state = AppState::connect_postgres(&url, None, None, None)
            .await
            .expect("migrated test database");
        verify_group_rollout(state.clone(), CheckStatus::Fail, EnforcementOutcome::Failed).await;
        verify_group_rollout(state, CheckStatus::Error, EnforcementOutcome::NotAttempted).await;
    }

    #[expect(
        clippy::too_many_lines,
        reason = "Tests group creation, rollout health, persistence, and the audit trail through HTTP"
    )]
    async fn verify_group_rollout(
        state: AppState,
        failure_status: CheckStatus,
        failure_outcome: EnforcementOutcome,
    ) {
        let app = build_router(state.clone(), &[]);
        let (cookie, csrf) =
            crate::tests::create_test_admin_session(&state, AdminRole::Owner).await;
        let d1 = DeviceId::new();
        let d2 = DeviceId::new();
        crate::tests::register_test_device(&app, d1, "ring-host-1").await;
        crate::tests::register_test_device(&app, d2, "ring-host-2").await;

        let grp_req = UpsertGroupRequest {
            name: "workstations-canary".to_owned(),
            priority: Some(50),
            tags: vec!["canary".to_owned()],
            spec: DeviceSpec::default(),
            pack_id: Some("recommended".to_owned()),
            pack_version: Some(3),
            check_overrides: vec![],
            device_ids: vec![d1, d2],
        };
        let grp_resp = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/api/v1/groups")
                    .header("content-type", "application/json")
                    .header(header::COOKIE, &cookie)
                    .header("x-csrf-token", &csrf)
                    .body(Body::from(serde_json::to_vec(&grp_req).expect("ser")))
                    .expect("req"),
            )
            .await
            .expect("call");
        assert_eq!(grp_resp.status(), StatusCode::CREATED);
        let group: zorva_core::DeviceGroup = serde_json::from_slice(
            &axum::body::to_bytes(grp_resp.into_body(), 64 * 1024)
                .await
                .expect("body"),
        )
        .expect("parse");

        let rollout_req = CreateRolloutRequest {
            name: "Recommended v3 -> v4".to_owned(),
            group_id: group.group_id,
            pack_id: Some("recommended".to_owned()),
            from_pack_version: Some(3),
            to_pack_version: Some(4),
            failure_threshold_percent: 10,
        };
        let r_resp = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/api/v1/rollouts")
                    .header("content-type", "application/json")
                    .header(header::COOKIE, &cookie)
                    .header("x-csrf-token", &csrf)
                    .body(Body::from(serde_json::to_vec(&rollout_req).expect("ser")))
                    .expect("req"),
            )
            .await
            .expect("call");
        assert_eq!(r_resp.status(), StatusCode::CREATED);
        let ring: RolloutRing = serde_json::from_slice(
            &axum::body::to_bytes(r_resp.into_body(), 64 * 1024)
                .await
                .expect("body"),
        )
        .expect("parse");

        let pending = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri(format!("/api/v1/rollouts/{}/advance", ring.rollout_id))
                    .header(header::COOKIE, &cookie)
                    .header("x-csrf-token", &csrf)
                    .body(Body::empty())
                    .expect("request"),
            )
            .await
            .expect("advance without results");
        assert_eq!(pending.status(), StatusCode::UNPROCESSABLE_ENTITY);

        // Either a check error or an unsuccessful automatic fix counts as a failure.
        let check = CheckId::parse("firewall.enabled").expect("id");
        let now = Utc::now();
        for (device, status, enforcement) in [
            (d1, failure_status, failure_outcome),
            (d2, CheckStatus::Pass, EnforcementOutcome::NotAttempted),
        ] {
            persist_check_results(
                &state.store,
                device,
                &[CheckResult {
                    check_id: check.clone(),
                    status,
                    mode: CheckMode::Enforce,
                    enforcement,
                    summary: "rollout fixture".to_owned(),
                    details: None,
                    remediation_hint: None,
                    evaluated_at: now,
                    duration_ms: 0,
                }],
                now,
            )
            .await
            .expect("persist result");
        }

        let adv_resp = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri(format!("/api/v1/rollouts/{}/advance", ring.rollout_id))
                    .header(header::COOKIE, &cookie)
                    .header("x-csrf-token", &csrf)
                    .body(Body::empty())
                    .expect("req"),
            )
            .await
            .expect("call");
        assert_eq!(adv_resp.status(), StatusCode::OK);
        let halted: RolloutRing = serde_json::from_slice(
            &axum::body::to_bytes(adv_resp.into_body(), 64 * 1024)
                .await
                .expect("body"),
        )
        .expect("parse");
        assert_eq!(halted.stage, RolloutStage::Halted);
        assert_eq!(halted.evaluated_count, 2);
        assert_eq!(halted.failed_count, 1);

        let listed = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/api/v1/rollouts")
                    .header(header::COOKIE, &cookie)
                    .body(Body::empty())
                    .expect("request"),
            )
            .await
            .expect("list rollouts");
        assert_eq!(listed.status(), StatusCode::OK);
        let rings: Vec<RolloutRing> = serde_json::from_slice(
            &axum::body::to_bytes(listed.into_body(), 64 * 1024)
                .await
                .expect("body"),
        )
        .expect("parse rings");
        let persisted = rings
            .iter()
            .find(|candidate| candidate.rollout_id == ring.rollout_id)
            .expect("saved rollout");
        assert_eq!(persisted.stage, halted.stage);
        assert_eq!(persisted.evaluated_count, halted.evaluated_count);
        assert_eq!(persisted.failed_count, halted.failed_count);

        let audit_resp = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("GET")
                    .uri("/api/v1/audit")
                    .header(header::COOKIE, &cookie)
                    .body(Body::empty())
                    .expect("req"),
            )
            .await
            .expect("call");
        assert_eq!(audit_resp.status(), StatusCode::OK);
        let events: Vec<FleetAuditEvent> = serde_json::from_slice(
            &axum::body::to_bytes(audit_resp.into_body(), 64 * 1024)
                .await
                .expect("body"),
        )
        .expect("parse");
        assert!(events.iter().any(|event| event.category == "rollout"
            && event.summary.contains(&ring.rollout_id)
            && event.summary.contains("Halted")));
    }
}
