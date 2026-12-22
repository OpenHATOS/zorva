use crate::{ApiError, AppState, DeviceStore, admin_auth, agent_details, checks_store};
use axum::Json;
use axum::extract::{Extension, Path, State};
use axum::http::StatusCode;
use chrono::Utc;
use sqlx::Row;
use std::collections::{BTreeMap, HashMap};
use uuid::Uuid;
use zorva_core::assignment_compat::{AssignmentPreview, review_checks};
use zorva_core::{
    AdminSessionInfo, CheckDefinition, CheckId, CheckMode, CheckOverride, CheckPack,
    ConfirmEnforcementRequest, ConfirmEnforcementResponse, DeviceAssignment,
    DeviceAssignmentRequest, DeviceId, DeviceSpec, ParamValue, ResolvedCheck, StoredCheckPack,
    UpsertCheckPackRequest,
};

/// In-memory check pack and device assignment state.
#[derive(Debug)]
pub(crate) struct MemoryPacksState {
    pub(crate) packs: BTreeMap<String, StoredCheckPack>,
    pub(crate) assignments: HashMap<DeviceId, DeviceAssignment>,
}

impl Default for MemoryPacksState {
    fn default() -> Self {
        let mut packs = BTreeMap::new();
        for pack in builtin_packs() {
            packs.insert(pack.pack.id.clone(), pack);
        }
        Self {
            packs,
            assignments: HashMap::new(),
        }
    }
}

/// Returns the three built-in check packs (`essentials`, `recommended`, `strict`).
#[must_use]
pub(crate) fn builtin_packs() -> Vec<StoredCheckPack> {
    let mut packs = zorva_core::builtin_check_packs();
    // Windows packs are server packs. Each device receives only the checks it qualifies for.
    packs.push(StoredCheckPack {
        pack: zorva_core::windows_baseline::report_pack(),
        builtin: true,
    });
    packs.push(StoredCheckPack {
        pack: zorva_core::windows_baseline::hardening_pack(),
        builtin: true,
    });
    packs
}

pub(crate) async fn seed_postgres_packs(pool: &sqlx::PgPool) -> Result<(), sqlx::Error> {
    let mut tx = pool.begin().await?;
    for StoredCheckPack { pack, .. } in builtin_packs() {
        sqlx::query(
            "INSERT INTO check_packs (id, name, description, version, builtin, entries_json)
             VALUES ($1, $2, $3, $4, TRUE, $5)
             ON CONFLICT (id) DO UPDATE SET name = EXCLUDED.name, description = EXCLUDED.description,
                 version = EXCLUDED.version, entries_json = EXCLUDED.entries_json, updated_at = NOW()
             WHERE check_packs.builtin AND check_packs.version <> EXCLUDED.version",
        )
        .bind(pack.id)
        .bind(pack.name)
        .bind(pack.description)
        .bind(pack.version)
        .bind(sqlx::types::Json(pack.entries))
        .execute(&mut *tx)
        .await?;
    }
    tx.commit().await
}

pub(crate) async fn load_postgres_pack(
    connection: &mut sqlx::PgConnection,
    pack_id: &str,
) -> Result<StoredCheckPack, ApiError> {
    let row = sqlx::query(
        "SELECT id, name, description, version, builtin, entries_json FROM check_packs WHERE id = $1 FOR SHARE",
    )
    .bind(pack_id)
    .fetch_optional(connection)
    .await
    .map_err(|_| ApiError::Internal)?
    .ok_or_else(|| ApiError::NotFound(format!("pack '{pack_id}' not found")))?;
    let entries: sqlx::types::Json<Vec<zorva_core::PackEntry>> = row
        .try_get("entries_json")
        .map_err(|_| ApiError::Internal)?;
    Ok(StoredCheckPack {
        pack: CheckPack {
            id: row.try_get("id").map_err(|_| ApiError::Internal)?,
            name: row.try_get("name").map_err(|_| ApiError::Internal)?,
            description: row.try_get("description").map_err(|_| ApiError::Internal)?,
            version: row.try_get("version").map_err(|_| ApiError::Internal)?,
            entries: entries.0,
        },
        builtin: row.try_get("builtin").map_err(|_| ApiError::Internal)?,
    })
}

/// Validates entries/overrides against the catalog and resolves `Vec<ResolvedCheck>`.
pub(crate) fn resolve_checks(
    pack: &CheckPack,
    overrides: &[CheckOverride],
    catalog: &BTreeMap<CheckId, CheckDefinition>,
) -> Result<Vec<ResolvedCheck>, ApiError> {
    let mut map: BTreeMap<CheckId, (CheckMode, BTreeMap<String, ParamValue>)> = BTreeMap::new();
    for entry in &pack.entries {
        validate_check_params(&entry.check_id, &entry.params, catalog)?;
        map.insert(entry.check_id.clone(), (entry.mode, entry.params.clone()));
    }
    for ov in overrides {
        validate_check_params(&ov.check_id, &ov.params, catalog)?;
        let entry = map
            .entry(ov.check_id.clone())
            .or_insert_with(|| (CheckMode::Report, BTreeMap::new()));
        if let Some(mode) = ov.mode {
            entry.0 = mode;
        }
        for (k, v) in &ov.params {
            entry.1.insert(k.clone(), v.clone());
        }
    }
    Ok(map
        .into_iter()
        .map(|(check_id, (mode, params))| ResolvedCheck {
            check_id,
            mode,
            params,
            auto_confirm: false,
            confirmed: false,
            opt_in_fix: false,
            settings_key: Some(format!("{}:{}", pack.id, pack.version)),
            excepted_until: None,
        })
        .collect())
}

/// Loads a pack by ID from memory or Postgres and resolves its checks with overrides.
pub(crate) async fn resolve_pack_checks_for_store(
    store: &DeviceStore,
    pack_id: &str,
    overrides: &[CheckOverride],
) -> Result<Vec<ResolvedCheck>, ApiError> {
    let (pack, catalog) = match store {
        DeviceStore::Memory(mem) => {
            let guard = mem.read().await;
            let pack = guard
                .packs
                .packs
                .get(pack_id)
                .map(|p| p.pack.clone())
                .ok_or_else(|| ApiError::NotFound(format!("check pack {pack_id} not found")))?;
            (pack, guard.checks.catalog.clone())
        }
        DeviceStore::Postgres(pool) => {
            let mut connection = pool.acquire().await.map_err(|_| ApiError::Internal)?;
            (
                load_postgres_pack(&mut connection, pack_id).await?.pack,
                BTreeMap::new(),
            )
        }
    };
    resolve_checks(&pack, overrides, &catalog)
}

fn validate_check_params(
    check_id: &CheckId,
    params: &BTreeMap<String, ParamValue>,
    catalog: &BTreeMap<CheckId, CheckDefinition>,
) -> Result<(), ApiError> {
    // Windows baseline checks are defined by this server, so a Linux device catalog cannot
    // reject them. They take no parameters.
    if zorva_core::windows_baseline::is_known_windows_check(check_id) {
        return if params.is_empty() {
            Ok(())
        } else {
            Err(ApiError::Unprocessable(format!(
                "params: the Windows baseline check '{check_id}' takes no parameters"
            )))
        };
    }
    if catalog.is_empty() {
        return Ok(());
    }
    let Some(def) = catalog.get(check_id) else {
        return Err(ApiError::Unprocessable(format!(
            "check_id '{check_id}' is not present in the registered check catalog"
        )));
    };
    for (key, value) in params {
        let Some(spec) = def.params.iter().find(|p| &p.name == key) else {
            return Err(ApiError::Unprocessable(format!(
                "params.{key}: unknown parameter for check '{check_id}'"
            )));
        };
        if let Err(err) = spec.validate(value) {
            return Err(ApiError::Unprocessable(format!("params.{key}: {err}")));
        }
    }
    Ok(())
}

/// `GET /api/v1/packs`
#[utoipa::path(get, path = "/api/v1/packs", security(("admin_session" = [])), responses(
    (status = 200, description = "Available check packs", body = [crate::api_schema::StoredCheckPackSchema]),
    (status = 401, description = "Missing administrator session"),
    (status = 403, description = "Insufficient role"),
    (status = 500, description = "Database failure")
))]
pub(crate) async fn list_packs(
    State(state): State<AppState>,
    Extension(tenant): Extension<crate::tenancy::TenantContext>,
) -> Result<Json<Vec<StoredCheckPack>>, ApiError> {
    match &state.store {
        DeviceStore::Memory(mem) => {
            let guard = mem.read().await;
            Ok(Json(
                guard
                    .packs
                    .packs
                    .iter()
                    .filter(|(id, p)| {
                        p.builtin || guard.tenancy.pack_tenant(id) == tenant.tenant_id
                    })
                    .map(|(_, p)| p.clone())
                    .collect(),
            ))
        }
        DeviceStore::Postgres(pool) => {
            let rows = sqlx::query(
                "SELECT id, name, description, version, builtin, entries_json FROM check_packs WHERE builtin = TRUE OR tenant_id = $1 ORDER BY builtin DESC, id ASC",
            )
            .bind(tenant.tenant_id)
            .fetch_all(pool)
            .await
            .map_err(|_| ApiError::Internal)?;
            let mut out = Vec::with_capacity(rows.len());
            for row in rows {
                let entries_val: serde_json::Value = row
                    .try_get("entries_json")
                    .map_err(|_| ApiError::Internal)?;
                out.push(StoredCheckPack {
                    pack: CheckPack {
                        id: row.try_get("id").map_err(|_| ApiError::Internal)?,
                        name: row.try_get("name").map_err(|_| ApiError::Internal)?,
                        description: row.try_get("description").map_err(|_| ApiError::Internal)?,
                        version: row.try_get("version").map_err(|_| ApiError::Internal)?,
                        entries: serde_json::from_value(entries_val)
                            .map_err(|_| ApiError::Internal)?,
                    },
                    builtin: row.try_get("builtin").map_err(|_| ApiError::Internal)?,
                });
            }
            if out.is_empty() {
                return Ok(Json(builtin_packs()));
            }
            Ok(Json(out))
        }
    }
}

/// `GET /api/v1/packs/{id}`
#[utoipa::path(get, path = "/api/v1/packs/{id}", security(("admin_session" = [])),
    params(("id" = String, Path, description = "Check pack identifier")), responses(
    (status = 200, description = "Check pack", body = crate::api_schema::StoredCheckPackSchema),
    (status = 401, description = "Missing administrator session"),
    (status = 403, description = "Insufficient role"),
    (status = 404, description = "Pack not found"),
    (status = 500, description = "Database failure")
))]
pub(crate) async fn get_pack(
    State(state): State<AppState>,
    Path(pack_id): Path<String>,
) -> Result<Json<StoredCheckPack>, ApiError> {
    match &state.store {
        DeviceStore::Memory(mem) => {
            let guard = mem.read().await;
            guard
                .packs
                .packs
                .get(&pack_id)
                .cloned()
                .map(Json)
                .ok_or_else(|| ApiError::NotFound(format!("pack '{pack_id}' not found")))
        }
        DeviceStore::Postgres(pool) => {
            let mut connection = pool.acquire().await.map_err(|_| ApiError::Internal)?;
            load_postgres_pack(&mut connection, &pack_id)
                .await
                .map(Json)
        }
    }
}

/// `POST /api/v1/packs`
#[utoipa::path(post, path = "/api/v1/packs", security(("admin_session" = [])),
    params(("x-csrf-token" = String, Header, description = "Session CSRF token")),
    request_body = crate::api_schema::UpsertCheckPackSchema, responses(
    (status = 201, description = "Custom pack created", body = crate::api_schema::StoredCheckPackSchema),
    (status = 401, description = "Missing administrator session"),
    (status = 403, description = "Insufficient role or invalid CSRF token"),
    (status = 404, description = "Source pack not found"),
    (status = 422, description = "Invalid pack or parameters"),
    (status = 500, description = "Database failure")
))]
pub(crate) async fn create_pack(
    State(state): State<AppState>,
    Extension(session): Extension<AdminSessionInfo>,
    Extension(tenant): Extension<crate::tenancy::TenantContext>,
    Json(req): Json<UpsertCheckPackRequest>,
) -> Result<(StatusCode, Json<StoredCheckPack>), ApiError> {
    if !tenant.role.can_mutate() {
        return Err(ApiError::Forbidden(
            "admin or owner role required".to_owned(),
        ));
    }
    let id = req.id.trim().to_owned();
    if id.is_empty() {
        return Err(ApiError::Unprocessable("id must not be empty".to_owned()));
    }
    if let Some(base_id) = req.copy_from.as_deref()
        && let Some((owner, builtin)) =
            crate::tenancy::resolve_pack_tenant(&state.store, base_id).await?
        && !builtin
        && owner != tenant.tenant_id
    {
        return Err(crate::tenancy::cross_tenant_forbidden());
    }
    let stored = match &state.store {
        DeviceStore::Memory(mem) => {
            let mut guard = mem.write().await;
            if guard.packs.packs.contains_key(&id) {
                return Err(ApiError::Unprocessable(format!(
                    "pack '{id}' already exists"
                )));
            }
            let entries = if req.entries.is_empty()
                && let Some(ref base_id) = req.copy_from
            {
                guard
                    .packs
                    .packs
                    .get(base_id)
                    .ok_or_else(|| {
                        ApiError::NotFound(format!("source pack '{base_id}' not found"))
                    })?
                    .pack
                    .entries
                    .clone()
            } else {
                req.entries
            };
            for entry in &entries {
                validate_check_params(&entry.check_id, &entry.params, &guard.checks.catalog)?;
            }
            let pack = StoredCheckPack {
                pack: CheckPack {
                    id: id.clone(),
                    name: req.name,
                    description: req.description,
                    version: req.version,
                    entries,
                },
                builtin: false,
            };
            guard
                .tenancy
                .pack_tenants
                .insert(id.clone(), tenant.tenant_id);
            guard.packs.packs.insert(id.clone(), pack.clone());
            pack
        }
        DeviceStore::Postgres(pool) => {
            create_postgres_pack(&state, pool, tenant.tenant_id, &id, req).await?
        }
    };

    admin_auth::record_admin_audit(
        &state.store,
        Some(&session.user.email),
        "pack_create",
        "success",
        &format!("created custom pack {id}"),
    )
    .await;
    Ok((StatusCode::CREATED, Json(stored)))
}

async fn create_postgres_pack(
    state: &AppState,
    pool: &sqlx::PgPool,
    tenant_id: uuid::Uuid,
    id: &str,
    req: UpsertCheckPackRequest,
) -> Result<StoredCheckPack, ApiError> {
    let entries = if req.entries.is_empty()
        && let Some(base_id) = &req.copy_from
    {
        let mut connection = pool.acquire().await.map_err(|_| ApiError::Internal)?;
        load_postgres_pack(&mut connection, base_id)
            .await?
            .pack
            .entries
    } else {
        validate_reported_pack_entries(state, &req.entries).await?;
        req.entries
    };
    sqlx::query(
        "INSERT INTO check_packs (id, tenant_id, name, description, version, builtin, entries_json) VALUES ($1, $2, $3, $4, $5, FALSE, $6)",
    )
    .bind(id)
    .bind(tenant_id)
    .bind(&req.name)
    .bind(&req.description)
    .bind(&req.version)
    .bind(sqlx::types::Json(&entries))
    .execute(pool)
    .await
    .map_err(|err| {
        if err.as_database_error().is_some_and(sqlx::error::DatabaseError::is_unique_violation) {
            ApiError::Unprocessable(format!("pack '{id}' already exists"))
        } else {
            tracing::warn!(%err, "failed to create check pack");
            ApiError::Internal
        }
    })?;
    Ok(StoredCheckPack {
        pack: CheckPack {
            id: id.to_owned(),
            name: req.name,
            description: req.description,
            version: req.version,
            entries,
        },
        builtin: false,
    })
}

/// `PUT /api/v1/packs/{id}`
#[utoipa::path(put, path = "/api/v1/packs/{id}", security(("admin_session" = [])),
    params(("id" = String, Path, description = "Check pack identifier"), ("x-csrf-token" = String, Header, description = "Session CSRF token")),
    request_body = crate::api_schema::UpsertCheckPackSchema, responses(
    (status = 200, description = "Custom pack updated", body = crate::api_schema::StoredCheckPackSchema),
    (status = 401, description = "Missing administrator session"),
    (status = 403, description = "Insufficient role, invalid CSRF token, or built-in pack"),
    (status = 404, description = "Pack not found"),
    (status = 422, description = "Invalid parameters"),
    (status = 500, description = "Database failure")
))]
pub(crate) async fn update_pack(
    State(state): State<AppState>,
    Extension(session): Extension<AdminSessionInfo>,
    Path(pack_id): Path<String>,
    Json(req): Json<UpsertCheckPackRequest>,
) -> Result<Json<StoredCheckPack>, ApiError> {
    if !session.user.role.can_mutate() {
        return Err(ApiError::Forbidden(
            "admin or owner role required".to_owned(),
        ));
    }
    let updated = match &state.store {
        DeviceStore::Memory(mem) => {
            let mut guard = mem.write().await;
            let existing = guard
                .packs
                .packs
                .get(&pack_id)
                .ok_or_else(|| ApiError::NotFound(format!("pack '{pack_id}' not found")))?;
            if existing.builtin {
                return Err(ApiError::Forbidden(
                    "built-in packs are read-only; create a custom copy".to_owned(),
                ));
            }
            for entry in &req.entries {
                validate_check_params(&entry.check_id, &entry.params, &guard.checks.catalog)?;
            }
            let pack = StoredCheckPack {
                pack: CheckPack {
                    id: pack_id.clone(),
                    name: req.name,
                    description: req.description,
                    version: req.version,
                    entries: req.entries,
                },
                builtin: false,
            };
            guard.packs.packs.insert(pack_id.clone(), pack.clone());
            pack
        }
        DeviceStore::Postgres(pool) => {
            validate_reported_pack_entries(&state, &req.entries).await?;
            let result = sqlx::query(
                "UPDATE check_packs SET name = $2, description = $3, version = $4,
                     entries_json = $5, updated_at = now()
                 WHERE id = $1 AND NOT builtin",
            )
            .bind(&pack_id)
            .bind(&req.name)
            .bind(&req.description)
            .bind(&req.version)
            .bind(sqlx::types::Json(&req.entries))
            .execute(pool)
            .await
            .map_err(|err| {
                tracing::warn!(%err, "failed to update check pack");
                ApiError::Internal
            })?;
            if result.rows_affected() == 0 {
                let mut connection = pool.acquire().await.map_err(|_| ApiError::Internal)?;
                load_postgres_pack(&mut connection, &pack_id).await?;
                return Err(ApiError::Forbidden(
                    "built-in packs are read-only; create a custom copy".to_owned(),
                ));
            }
            StoredCheckPack {
                pack: CheckPack {
                    id: pack_id.clone(),
                    name: req.name,
                    description: req.description,
                    version: req.version,
                    entries: req.entries,
                },
                builtin: false,
            }
        }
    };

    admin_auth::record_admin_audit(
        &state.store,
        Some(&session.user.email),
        "pack_update",
        "success",
        &format!("updated pack {pack_id}"),
    )
    .await;
    Ok(Json(updated))
}

async fn validate_reported_pack_entries(
    state: &AppState,
    entries: &[zorva_core::PackEntry],
) -> Result<(), ApiError> {
    if entries.is_empty() {
        return Ok(());
    }
    let Json(definitions) = checks_store::list_check_catalog(State(state.clone())).await?;
    let catalog = definitions
        .into_iter()
        .map(|def| (def.id.clone(), def))
        .collect();
    for entry in entries {
        validate_check_params(&entry.check_id, &entry.params, &catalog)?;
    }
    Ok(())
}

/// `DELETE /api/v1/packs/{id}`
#[utoipa::path(delete, path = "/api/v1/packs/{id}", security(("admin_session" = [])),
    params(("id" = String, Path, description = "Check pack identifier"), ("x-csrf-token" = String, Header, description = "Session CSRF token")), responses(
    (status = 204, description = "Custom pack deleted"),
    (status = 401, description = "Missing administrator session"),
    (status = 403, description = "Insufficient role, invalid CSRF token, built-in pack, or pack not found in PostgreSQL"),
    (status = 404, description = "Pack not found in the in-memory store"),
    (status = 500, description = "Database failure")
))]
pub(crate) async fn delete_pack(
    State(state): State<AppState>,
    Extension(session): Extension<AdminSessionInfo>,
    Path(pack_id): Path<String>,
) -> Result<StatusCode, ApiError> {
    if !session.user.role.can_mutate() {
        return Err(ApiError::Forbidden(
            "admin or owner role required".to_owned(),
        ));
    }
    match &state.store {
        DeviceStore::Memory(mem) => {
            let mut guard = mem.write().await;
            let existing = guard
                .packs
                .packs
                .get(&pack_id)
                .ok_or_else(|| ApiError::NotFound(format!("pack '{pack_id}' not found")))?;
            if existing.builtin {
                return Err(ApiError::Forbidden(
                    "built-in packs cannot be deleted".to_owned(),
                ));
            }
            guard.packs.packs.remove(&pack_id);
        }
        DeviceStore::Postgres(pool) => {
            let res = sqlx::query("DELETE FROM check_packs WHERE id = $1 AND builtin = FALSE")
                .bind(&pack_id)
                .execute(pool)
                .await
                .map_err(|_| ApiError::Internal)?;
            if res.rows_affected() == 0 {
                return Err(ApiError::Forbidden(
                    "pack not found or is built-in read-only".to_owned(),
                ));
            }
        }
    }

    admin_auth::record_admin_audit(
        &state.store,
        Some(&session.user.email),
        "pack_delete",
        "success",
        &format!("deleted pack {pack_id}"),
    )
    .await;
    Ok(StatusCode::NO_CONTENT)
}

/// Returns the stored assignment, or null if this device has no assignment.
#[utoipa::path(get, path = "/api/v1/devices/{id}/assignment", security(("admin_session" = [])),
    params(("id" = String, Path, format = "uuid", description = "Device identifier")), responses(
        (status = 200, description = "Current assignment, or null if none exists", body = Option<crate::api_schema::DeviceAssignmentSchema>),
        (status = 400, description = "Invalid device identifier"),
        (status = 401, description = "Missing administrator session"),
        (status = 403, description = "Insufficient role"),
        (status = 404, description = "Device not found"),
        (status = 500, description = "Database failure")
    )
)]
pub(crate) async fn get_device_assignment(
    State(state): State<AppState>,
    Path(raw_id): Path<String>,
) -> Result<Json<Option<DeviceAssignment>>, ApiError> {
    let uuid = Uuid::parse_str(&raw_id)
        .map_err(|_| ApiError::BadRequest("device id must be a valid UUID".to_owned()))?;
    let device_id = DeviceId::from_uuid(uuid);
    let facts = agent_details::device_facts(&state.store, device_id).await?;
    let assignment = match &state.store {
        DeviceStore::Memory(mem) => {
            let guard = mem.read().await;
            let device = guard
                .devices
                .get(&device_id)
                .ok_or_else(|| ApiError::NotFound(format!("device {device_id} not found")))?;
            guard
                .packs
                .assignments
                .get(&device_id)
                .cloned()
                .map(|mut assignment| {
                    assignment
                        .resolved_checks
                        .clone_from(&device.record.spec.checks);
                    assignment
                })
        }
        DeviceStore::Postgres(pool) => {
            let row = sqlx::query("SELECT d.spec, a.pack_id, a.pack_version, a.overrides_json, a.maintenance_window_utc, a.updated_at FROM devices d LEFT JOIN device_assignments a ON a.device_id = d.id WHERE d.id = $1")
                .bind(uuid).fetch_optional(pool).await.map_err(|_| ApiError::Internal)?
                .ok_or_else(|| ApiError::NotFound(format!("device {device_id} not found")))?;
            let pack_id: Option<String> = row.try_get("pack_id").map_err(|_| ApiError::Internal)?;
            if let Some(pack_id) = pack_id {
                let spec: sqlx::types::Json<DeviceSpec> =
                    row.try_get("spec").map_err(|_| ApiError::Internal)?;
                let overrides: sqlx::types::Json<Vec<CheckOverride>> = row
                    .try_get("overrides_json")
                    .map_err(|_| ApiError::Internal)?;
                Some(DeviceAssignment {
                    device_id,
                    pack_id,
                    pack_version: row
                        .try_get("pack_version")
                        .map_err(|_| ApiError::Internal)?,
                    overrides: overrides.0,
                    maintenance_window_utc: row
                        .try_get("maintenance_window_utc")
                        .map_err(|_| ApiError::Internal)?,
                    resolved_checks: spec.0.checks,
                    // Filled in from the device facts by the caller.
                    excluded_checks: Vec::new(),
                    updated_at: row.try_get("updated_at").map_err(|_| ApiError::Internal)?,
                })
            } else {
                None
            }
        }
    };
    let assignment = assignment.map(|mut assignment| {
        assignment.excluded_checks = review_checks(&facts, &assignment.resolved_checks).excluded;
        assignment
    });
    Ok(Json(assignment))
}

// Windows catalogs have no Linux definitions. Keep those entries for exclusion.
// The server validates Windows parameters against its own baseline.
fn resolve_for_device(
    facts: &zorva_core::assignment_compat::DeviceFacts,
    pack: &CheckPack,
    overrides: &[CheckOverride],
    catalog: &BTreeMap<CheckId, CheckDefinition>,
) -> Result<Vec<ResolvedCheck>, ApiError> {
    if facts.platform() == zorva_core::Platform::Windows {
        resolve_checks(pack, overrides, &BTreeMap::new())
    } else {
        resolve_checks(pack, overrides, catalog)
    }
}

/// `POST /api/v1/devices/{id}/assignment/preview`
#[utoipa::path(post, path = "/api/v1/devices/{id}/assignment/preview", security(("admin_session" = [])),
    params(("id" = String, Path, format = "uuid", description = "Device identifier"), ("x-csrf-token" = String, Header, description = "Session CSRF token")),
    request_body = crate::api_schema::DeviceAssignmentRequestSchema, responses(
        (status = 200, description = "Checks the device would receive and the checks it would not, with reasons. Nothing is saved.", body = crate::api_schema::AssignmentPreviewSchema),
        (status = 400, description = "Invalid device identifier"),
        (status = 401, description = "Missing administrator session"),
        (status = 403, description = "Missing or invalid CSRF token or insufficient permissions"),
        (status = 404, description = "Device or pack not found"),
        (status = 422, description = "Invalid override or parameters"),
        (status = 500, description = "Database failure")
    )
)]
pub(crate) async fn preview_device_assignment(
    State(state): State<AppState>,
    Path(raw_id): Path<String>,
    Json(req): Json<DeviceAssignmentRequest>,
) -> Result<Json<AssignmentPreview>, ApiError> {
    let uuid = Uuid::parse_str(&raw_id)
        .map_err(|_| ApiError::BadRequest("device id must be a valid UUID".to_owned()))?;
    let device_id = DeviceId::from_uuid(uuid);
    let facts = agent_details::device_facts(&state.store, device_id).await?;
    let (pack, mut resolved) = match &state.store {
        DeviceStore::Memory(mem) => {
            let guard = mem.read().await;
            if !guard.devices.contains_key(&device_id) {
                return Err(ApiError::NotFound(format!("device {device_id} not found")));
            }
            let pack = guard
                .packs
                .packs
                .get(&req.pack_id)
                .ok_or_else(|| ApiError::NotFound(format!("pack '{}' not found", req.pack_id)))?
                .pack
                .clone();
            let catalog = guard
                .checks
                .device_catalogs
                .get(&device_id)
                .unwrap_or(&guard.checks.catalog);
            let resolved = resolve_for_device(&facts, &pack, &req.overrides, catalog)?;
            (pack, resolved)
        }
        DeviceStore::Postgres(pool) => {
            let mut connection = pool.acquire().await.map_err(|_| ApiError::Internal)?;
            let pack = load_postgres_pack(&mut connection, &req.pack_id)
                .await?
                .pack;
            let catalog = checks_store::postgres_device_catalog(&mut connection, device_id).await?;
            let resolved = resolve_for_device(&facts, &pack, &req.overrides, &catalog)?;
            (pack, resolved)
        }
    };
    let current = crate::raw_device(&state.store, device_id).await?;
    retain_matching_confirmations(&current.spec.checks, &mut resolved);
    let review = review_checks(&facts, &resolved);
    let policy_fingerprint = review.fingerprint().map_err(|_| ApiError::Internal)?;
    Ok(Json(AssignmentPreview {
        device_id,
        platform: facts.platform(),
        pack_id: pack.id,
        pack_version: pack.version,
        compatible_checks: review.compatible,
        excluded_checks: review.excluded,
        policy_fingerprint,
    }))
}

/// `PUT /api/v1/devices/{id}/assignment`
#[utoipa::path(put, path = "/api/v1/devices/{id}/assignment", security(("admin_session" = [])),
    params(("id" = String, Path, format = "uuid", description = "Device identifier"), ("x-csrf-token" = String, Header, description = "Session CSRF token")),
    request_body = crate::api_schema::DeviceAssignmentRequestSchema, responses(
        (status = 200, description = "Saved assignment", body = crate::api_schema::DeviceAssignmentSchema),
        (status = 400, description = "Invalid device identifier"),
        (status = 401, description = "Missing administrator session"),
        (status = 403, description = "Insufficient role or invalid CSRF token"),
        (status = 404, description = "Device or pack not found"),
        (status = 422, description = "Invalid override or parameters"),
        (status = 500, description = "Database failure")
    )
)]
pub(crate) async fn assign_device_pack(
    State(state): State<AppState>,
    Extension(session): Extension<AdminSessionInfo>,
    Path(raw_id): Path<String>,
    Json(req): Json<DeviceAssignmentRequest>,
) -> Result<Json<DeviceAssignment>, ApiError> {
    if !session.user.role.can_mutate() {
        return Err(ApiError::Forbidden(
            "admin or owner role required".to_owned(),
        ));
    }
    let uuid = Uuid::parse_str(&raw_id)
        .map_err(|_| ApiError::BadRequest("device id must be a valid UUID".to_owned()))?;
    let device_id = DeviceId::from_uuid(uuid);
    let now = Utc::now();

    let assignment = match &state.store {
        DeviceStore::Memory(mem) => {
            let mut guard = mem.write().await;
            if !guard.devices.contains_key(&device_id) {
                return Err(ApiError::NotFound(format!("device {device_id} not found")));
            }
            let pack = guard
                .packs
                .packs
                .get(&req.pack_id)
                .ok_or_else(|| ApiError::NotFound(format!("pack '{}' not found", req.pack_id)))?
                .clone();
            let catalog = guard
                .checks
                .device_catalogs
                .get(&device_id)
                .unwrap_or(&guard.checks.catalog);
            let facts = agent_details::device_facts_in(&guard, device_id)?;
            let mut resolved = resolve_for_device(&facts, &pack.pack, &req.overrides, catalog)?;
            let excluded_checks = review_checks(&facts, &resolved).excluded;

            if let Some(stored) = guard.devices.get_mut(&device_id) {
                retain_matching_confirmations(&stored.record.spec.checks, &mut resolved);
                stored.record.spec.checks.clone_from(&resolved);
                set_assignment_window(
                    &mut stored.record.spec,
                    req.maintenance_window_utc.as_deref(),
                );
            }
            let assignment = DeviceAssignment {
                device_id,
                pack_id: pack.pack.id,
                pack_version: pack.pack.version,
                overrides: req.overrides,
                maintenance_window_utc: req.maintenance_window_utc,
                resolved_checks: resolved,
                excluded_checks,
                updated_at: now,
            };
            guard
                .packs
                .assignments
                .insert(device_id, assignment.clone());
            assignment
        }
        DeviceStore::Postgres(pool) => assign_postgres_pack(pool, device_id, req, now).await?,
    };

    admin_auth::record_admin_audit(
        &state.store,
        Some(&session.user.email),
        "device_assignment_update",
        "success",
        &format!(
            "assigned pack {} to device {device_id}; {} check(s) excluded for this device",
            assignment.pack_id,
            assignment.excluded_checks.len()
        ),
    )
    .await;
    Ok(Json(assignment))
}

pub(crate) fn validate_telemetry_policy(spec: &DeviceSpec) -> Result<(), ApiError> {
    if let Some(policy) = &spec.telemetry {
        policy
            .validate()
            .map_err(|error| ApiError::BadRequest(format!("invalid telemetry policy: {error}")))?;
    }
    Ok(())
}

fn retain_matching_confirmations(previous: &[ResolvedCheck], current: &mut [ResolvedCheck]) {
    let previous: BTreeMap<_, _> = previous
        .iter()
        .map(|check| (&check.check_id, check))
        .collect();
    for check in current {
        if let Some(old) = previous.get(&check.check_id)
            && old.settings_key.is_some()
            && old.settings_key == check.settings_key
            && old.mode == check.mode
            && old.params == check.params
            && old.auto_confirm == check.auto_confirm
        {
            check.confirmed = old.confirmed;
            check.opt_in_fix = old.opt_in_fix;
        }
    }
}

fn set_assignment_window(spec: &mut DeviceSpec, window: Option<&str>) {
    const KEY: &str = "patches.maintenance_window_utc";
    if let Some(window) = window {
        spec.policies.insert(KEY.to_owned(), window.to_owned());
    } else {
        spec.policies.remove(KEY);
    }
}

async fn assign_postgres_pack(
    pool: &sqlx::PgPool,
    device_id: DeviceId,
    request: DeviceAssignmentRequest,
    now: chrono::DateTime<Utc>,
) -> Result<DeviceAssignment, ApiError> {
    let mut tx = pool.begin().await.map_err(|_| ApiError::Internal)?;
    let assignment = assign_postgres_pack_on(&mut tx, device_id, request, now).await?;
    tx.commit().await.map_err(|_| ApiError::Internal)?;
    Ok(assignment)
}

pub(crate) async fn assign_postgres_pack_on(
    connection: &mut sqlx::PgConnection,
    device_id: DeviceId,
    request: DeviceAssignmentRequest,
    now: chrono::DateTime<Utc>,
) -> Result<DeviceAssignment, ApiError> {
    let pack = load_postgres_pack(connection, &request.pack_id).await?.pack;
    let mut spec = lock_device_spec(connection, device_id).await?;
    let catalog = checks_store::postgres_device_catalog(&mut *connection, device_id).await?;
    let facts = agent_details::device_facts_pg(&mut *connection, device_id).await?;
    let mut resolved = resolve_for_device(&facts, &pack, &request.overrides, &catalog)?;
    let excluded_checks = review_checks(&facts, &resolved).excluded;
    retain_matching_confirmations(&spec.checks, &mut resolved);
    spec.checks.clone_from(&resolved);
    set_assignment_window(&mut spec, request.maintenance_window_utc.as_deref());
    save_device_spec(connection, device_id, spec).await?;
    sqlx::query(
        "INSERT INTO device_assignments (device_id, tenant_id, pack_id, pack_version, overrides_json, maintenance_window_utc, updated_at)
         VALUES ($1, COALESCE((SELECT tenant_id FROM devices WHERE id = $1), $7), $2, $3, $4, $5, $6)
         ON CONFLICT (device_id) DO UPDATE SET pack_id = EXCLUDED.pack_id,
           pack_version = EXCLUDED.pack_version, overrides_json = EXCLUDED.overrides_json,
           maintenance_window_utc = EXCLUDED.maintenance_window_utc, updated_at = EXCLUDED.updated_at",
    )
    .bind(device_id.as_uuid())
    .bind(&pack.id)
    .bind(&pack.version)
    .bind(sqlx::types::Json(&request.overrides))
    .bind(&request.maintenance_window_utc)
    .bind(now)
    .bind(crate::tenancy::DEFAULT_TENANT_ID)
    .execute(&mut *connection)
    .await
    .map_err(|_| ApiError::Internal)?;
    Ok(DeviceAssignment {
        device_id,
        pack_id: pack.id,
        pack_version: pack.version,
        overrides: request.overrides,
        maintenance_window_utc: request.maintenance_window_utc,
        resolved_checks: resolved,
        excluded_checks,
        updated_at: now,
    })
}

async fn lock_device_spec(
    connection: &mut sqlx::PgConnection,
    device_id: DeviceId,
) -> Result<DeviceSpec, ApiError> {
    sqlx::query_scalar::<_, sqlx::types::Json<DeviceSpec>>(
        "SELECT spec FROM devices WHERE id = $1 FOR UPDATE",
    )
    .bind(device_id.as_uuid())
    .fetch_optional(connection)
    .await
    .map_err(|_| ApiError::Internal)?
    .map(|spec| spec.0)
    .ok_or_else(|| ApiError::NotFound(format!("device {device_id} not found")))
}

async fn save_device_spec(
    connection: &mut sqlx::PgConnection,
    device_id: DeviceId,
    spec: DeviceSpec,
) -> Result<(), ApiError> {
    sqlx::query("UPDATE devices SET spec = $2 WHERE id = $1")
        .bind(device_id.as_uuid())
        .bind(sqlx::types::Json(spec))
        .execute(connection)
        .await
        .map_err(|_| ApiError::Internal)?;
    Ok(())
}

fn preserve_assigned_checks(new_spec: &mut DeviceSpec, existing: &DeviceSpec) {
    if new_spec.checks.is_empty() && !existing.checks.is_empty() {
        new_spec.checks.clone_from(&existing.checks);
    }
}

#[utoipa::path(
    put, path = "/api/v1/devices/{id}/spec", security(("admin_session" = [])),
    params(("id" = String, Path, description = "Device UUID"), ("x-csrf-token" = String, Header, description = "Session CSRF token")),
    request_body = crate::api_schema::SyncDeviceSpecSchema,
    responses(
        (status = 200, description = "Saved desired policy. An empty checks list preserves existing assigned checks; application occurs on device sync", body = crate::api_schema::SyncDeviceSpecSchema),
        (status = 400, description = "Invalid device ID or request"),
        (status = 401, description = "Missing administrator session"),
        (status = 403, description = "Insufficient role or invalid CSRF token"),
        (status = 404, description = "Device not found"),
        (status = 500, description = "Device store failure")
    )
)]
/// `PUT /api/v1/devices/{id}/spec`
pub(crate) async fn update_device_spec(
    State(state): State<AppState>,
    Extension(session): Extension<AdminSessionInfo>,
    Path(raw_id): Path<String>,
    Json(mut new_spec): Json<DeviceSpec>,
) -> Result<Json<DeviceSpec>, ApiError> {
    if !session.user.role.can_mutate() {
        return Err(ApiError::Forbidden(
            "admin or owner role required".to_owned(),
        ));
    }
    validate_telemetry_policy(&new_spec)?;
    crate::deep_scan::policy::validate_policy(new_spec.deep_scan.as_ref())?;
    let uuid = Uuid::parse_str(&raw_id)
        .map_err(|_| ApiError::BadRequest("device id must be a valid UUID".to_owned()))?;
    let device_id = DeviceId::from_uuid(uuid);

    let saved = match &state.store {
        DeviceStore::Memory(mem) => {
            let mut guard = mem.write().await;
            let stored = guard
                .devices
                .get_mut(&device_id)
                .ok_or_else(|| ApiError::NotFound(format!("device {device_id} not found")))?;
            preserve_assigned_checks(&mut new_spec, &stored.record.spec);
            stored.record.spec = new_spec.clone();
            new_spec
        }
        DeviceStore::Postgres(pool) => {
            let mut tx = pool.begin().await.map_err(|_| ApiError::Internal)?;
            let existing = lock_device_spec(&mut tx, device_id).await?;
            preserve_assigned_checks(&mut new_spec, &existing);
            save_device_spec(&mut tx, device_id, new_spec.clone()).await?;
            tx.commit().await.map_err(|_| ApiError::Internal)?;
            new_spec
        }
    };

    admin_auth::record_admin_audit(
        &state.store,
        Some(&session.user.email),
        "device_spec_update",
        "success",
        &format!("updated feature spec for device {device_id}"),
    )
    .await;
    Ok(Json(saved))
}

#[utoipa::path(
    post, path = "/api/v1/devices/{id}/checks/{check}/confirm-enforcement", security(("admin_session" = [])),
    params(("id" = String, Path, description = "Device UUID"), ("check" = String, Path, description = "Assigned check ID"), ("x-csrf-token" = String, Header, description = "Session CSRF token")),
    request_body = crate::api_schema::ConfirmEnforcementRequestSchema,
    responses(
        (status = 200, description = "Confirmation saved for the next sync", body = crate::api_schema::ConfirmEnforcementResponseSchema),
        (status = 400, description = "Invalid device or check ID"),
        (status = 401, description = "Missing administrator session"),
        (status = 403, description = "Insufficient role or invalid CSRF token"),
        (status = 404, description = "Device or assigned check not found"),
        (status = 500, description = "Device store failure")
    )
)]
/// `POST /api/v1/devices/{id}/checks/{check}/confirm-enforcement`
pub(crate) async fn confirm_enforcement(
    State(state): State<AppState>,
    Extension(session): Extension<AdminSessionInfo>,
    Path((raw_id, raw_check)): Path<(String, String)>,
    Json(req): Json<ConfirmEnforcementRequest>,
) -> Result<Json<ConfirmEnforcementResponse>, ApiError> {
    if !session.user.role.can_mutate() {
        return Err(ApiError::Forbidden(
            "admin or owner role required".to_owned(),
        ));
    }
    let uuid = Uuid::parse_str(&raw_id)
        .map_err(|_| ApiError::BadRequest("device id must be a valid UUID".to_owned()))?;
    let device_id = DeviceId::from_uuid(uuid);
    let check_id = CheckId::parse(&raw_check)
        .map_err(|e| ApiError::BadRequest(format!("invalid check id: {e}")))?;

    match &state.store {
        DeviceStore::Memory(mem) => {
            let mut guard = mem.write().await;
            let stored = guard
                .devices
                .get_mut(&device_id)
                .ok_or_else(|| ApiError::NotFound(format!("device {device_id} not found")))?;
            confirm_spec_check(
                &mut stored.record.spec,
                device_id,
                &check_id,
                req.opt_in_fix,
            )?;
        }
        DeviceStore::Postgres(pool) => {
            let mut tx = pool.begin().await.map_err(|_| ApiError::Internal)?;
            let mut spec = lock_device_spec(&mut tx, device_id).await?;
            confirm_spec_check(&mut spec, device_id, &check_id, req.opt_in_fix)?;
            save_device_spec(&mut tx, device_id, spec).await?;
            tx.commit().await.map_err(|_| ApiError::Internal)?;
        }
    }

    admin_auth::record_admin_audit(
        &state.store,
        Some(&session.user.email),
        "confirm_enforcement",
        "success",
        &format!("confirmed enforcement of {check_id} on {device_id}"),
    )
    .await;
    Ok(Json(ConfirmEnforcementResponse {
        device_id,
        check_id,
        confirmed: true,
        opt_in_fix: req.opt_in_fix,
    }))
}

fn confirm_spec_check(
    spec: &mut DeviceSpec,
    device_id: DeviceId,
    check_id: &CheckId,
    opt_in_fix: bool,
) -> Result<(), ApiError> {
    let check = spec
        .checks
        .iter_mut()
        .find(|check| &check.check_id == check_id)
        .ok_or_else(|| {
            ApiError::NotFound(format!(
                "check '{check_id}' is not assigned to device {device_id}"
            ))
        })?;
    check.confirmed = true;
    check.opt_in_fix |= opt_in_fix;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn owner_session(now: chrono::DateTime<Utc>) -> AdminSessionInfo {
        AdminSessionInfo {
            user: zorva_core::AdminUser {
                id: Uuid::new_v4(),
                email: "packs@example.test".to_owned(),
                display_name: "Pack test owner".to_owned(),
                role: zorva_core::AdminRole::Owner,
                created_at: now,
            },
            csrf_token: String::new(),
            expires_at: now + chrono::Duration::minutes(5),
        }
    }

    async fn verify_spec_update_preserves_assigned_checks(state: AppState) {
        let app = crate::build_router(state.clone(), &[]);
        let device = DeviceId::new();
        crate::tests::register_test_device(&app, device, "spec-update-fixture").await;
        let session = owner_session(Utc::now());
        let Json(assignment) = assign_device_pack(
            State(state.clone()),
            Extension(session.clone()),
            Path(device.to_string()),
            Json(DeviceAssignmentRequest {
                pack_id: "recommended".into(),
                overrides: vec![],
                maintenance_window_utc: None,
            }),
        )
        .await
        .unwrap();
        assert!(
            assignment
                .resolved_checks
                .iter()
                .any(|check| check.check_id.as_str() == "firewall.enabled")
        );
        let replacement = DeviceSpec {
            target_os_version: Some("Fedora 45".into()),
            ..DeviceSpec::default()
        };
        let Json(saved) = update_device_spec(
            State(state.clone()),
            Extension(session.clone()),
            Path(device.to_string()),
            Json(replacement),
        )
        .await
        .unwrap();
        assert_eq!(saved.checks, assignment.resolved_checks);
        assert_eq!(saved.target_os_version.as_deref(), Some("Fedora 45"));
        let persisted = match &state.store {
            DeviceStore::Memory(mem) => mem.read().await.devices[&device].record.spec.clone(),
            DeviceStore::Postgres(pool) => {
                let mut tx = pool.begin().await.unwrap();
                let spec = lock_device_spec(&mut tx, device).await.unwrap();
                tx.commit().await.unwrap();
                spec
            }
        };
        assert_eq!(persisted, saved);
        let replacement_checks = vec![saved.checks[0].clone()];
        let replacement = DeviceSpec {
            checks: replacement_checks.clone(),
            ..DeviceSpec::default()
        };
        let Json(saved) = update_device_spec(
            State(state),
            Extension(session),
            Path(device.to_string()),
            Json(replacement),
        )
        .await
        .unwrap();
        assert_eq!(saved.checks, replacement_checks);
    }

    #[tokio::test]
    async fn memory_spec_update_preserves_assigned_checks() {
        verify_spec_update_preserves_assigned_checks(AppState::default()).await;
    }

    #[tokio::test]
    async fn invalid_telemetry_is_rejected_before_device_or_group_save() {
        verify_telemetry_policy_validation(AppState::default()).await;
    }

    async fn verify_telemetry_policy_validation(state: AppState) {
        let app = crate::build_router(state.clone(), &[]);
        let device = DeviceId::new();
        crate::tests::register_test_device(&app, device, "telemetry-fixture").await;
        let session = owner_session(Utc::now());
        let bad = DeviceSpec {
            telemetry: Some(zorva_core::TelemetryPolicy {
                metrics: Some(zorva_core::MetricsPolicy { interval_secs: 14 }),
                logs: None,
            }),
            ..Default::default()
        };
        let result = update_device_spec(
            State(state.clone()),
            Extension(session.clone()),
            Path(device.to_string()),
            Json(bad.clone()),
        )
        .await;
        assert!(matches!(result, Err(ApiError::BadRequest(_))));
        let group = zorva_core::UpsertGroupRequest {
            name: "invalid".into(),
            priority: None,
            tags: vec![],
            spec: bad,
            pack_id: None,
            pack_version: None,
            check_overrides: vec![],
            device_ids: vec![],
        };
        let result = crate::fleet::upsert_group(
            State(state.clone()),
            Extension(session.clone()),
            Extension(crate::tenancy::TenantContext::default()),
            Json(group),
        )
        .await;
        assert!(matches!(result, Err(ApiError::BadRequest(_))));
        match &state.store {
            DeviceStore::Memory(mem) => {
                let guard = mem.read().await;
                assert!(guard.devices[&device].record.spec.telemetry.is_none());
                assert!(guard.fleet.groups.is_empty());
            }
            DeviceStore::Postgres(pool) => {
                let mut tx = pool.begin().await.unwrap();
                assert!(
                    lock_device_spec(&mut tx, device)
                        .await
                        .unwrap()
                        .telemetry
                        .is_none()
                );
                let count: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM device_groups")
                    .fetch_one(&mut *tx)
                    .await
                    .unwrap();
                assert_eq!(count, 0);
                tx.commit().await.unwrap();
            }
        }
        let valid = DeviceSpec {
            telemetry: Some(zorva_core::TelemetryPolicy {
                metrics: Some(zorva_core::MetricsPolicy::default()),
                logs: None,
            }),
            ..Default::default()
        };
        let Json(saved) = update_device_spec(
            State(state),
            Extension(session),
            Path(device.to_string()),
            Json(valid.clone()),
        )
        .await
        .unwrap();
        assert_eq!(saved.telemetry, valid.telemetry);
    }

    #[tokio::test]
    #[ignore = "requires a disposable ZORVA_TEST_DATABASE_URL PostgreSQL database"]
    async fn postgres_telemetry_policy_validation() {
        let url = std::env::var("ZORVA_TEST_DATABASE_URL").unwrap();
        let state = AppState::connect_postgres(&url, None, None, None)
            .await
            .unwrap();
        verify_telemetry_policy_validation(state).await;
    }

    #[tokio::test]
    #[ignore = "requires a disposable ZORVA_TEST_DATABASE_URL PostgreSQL database"]
    async fn postgres_spec_update_preserves_assigned_checks() {
        let url = std::env::var("ZORVA_TEST_DATABASE_URL").expect("test database URL");
        let state = AppState::connect_postgres(&url, None, None, None)
            .await
            .unwrap();
        verify_spec_update_preserves_assigned_checks(state).await;
    }

    #[tokio::test]
    #[ignore = "requires a disposable ZORVA_TEST_DATABASE_URL PostgreSQL database"]
    async fn postgres_custom_pack_can_be_copied_and_updated() {
        let url = std::env::var("ZORVA_TEST_DATABASE_URL").expect("test database URL");
        let state = AppState::connect_postgres(&url, None, None, None)
            .await
            .expect("migrated test database");
        let session = owner_session(Utc::now());
        let id = format!("custom-{}", Uuid::new_v4());
        let mut request = UpsertCheckPackRequest {
            id: id.clone(),
            name: "Custom pack".to_owned(),
            description: String::new(),
            version: "1.0.0".to_owned(),
            copy_from: Some("essentials".to_owned()),
            entries: vec![],
        };
        let (status, Json(created)) = create_pack(
            State(state.clone()),
            Extension(session.clone()),
            Extension(crate::tenancy::TenantContext::default()),
            Json(request.clone()),
        )
        .await
        .expect("copy built-in pack");
        assert_eq!(status, StatusCode::CREATED);
        assert!(!created.builtin);
        assert!(
            created
                .pack
                .entries
                .iter()
                .any(|entry| entry.check_id.as_str() == "firewall.enabled")
        );
        request.copy_from = None;
        request.version = "1.1.0".to_owned();
        assert!(matches!(
            update_pack(
                State(state.clone()),
                Extension(session.clone()),
                Path("essentials".to_owned()),
                Json(request.clone())
            )
            .await,
            Err(ApiError::Forbidden(_))
        ));
        let Json(updated) = update_pack(
            State(state.clone()),
            Extension(session),
            Path(id.clone()),
            Json(request),
        )
        .await
        .expect("update custom pack");
        assert_eq!(updated.pack.version, "1.1.0");
        let DeviceStore::Postgres(pool) = &state.store else {
            panic!("PostgreSQL store required")
        };
        let mut connection = pool.acquire().await.expect("acquire connection");
        let stored = load_postgres_pack(&mut connection, &id)
            .await
            .expect("saved pack");
        assert_eq!(stored.pack, updated.pack);
    }

    #[tokio::test]
    async fn assignment_read_returns_none_then_the_saved_assignment() {
        let state = AppState::default();
        let app = crate::build_router(state.clone(), &[]);
        let device = DeviceId::new();
        crate::tests::register_test_device(&app, device, "assignment-read").await;
        let Json(before) = get_device_assignment(State(state.clone()), Path(device.to_string()))
            .await
            .unwrap();
        assert_eq!(before, None);
        let Json(saved) = assign_device_pack(
            State(state.clone()),
            Extension(owner_session(Utc::now())),
            Path(device.to_string()),
            Json(DeviceAssignmentRequest {
                pack_id: "recommended".into(),
                overrides: vec![CheckOverride {
                    check_id: CheckId::parse("boot.secure_boot").unwrap(),
                    mode: Some(CheckMode::Off),
                    severity: None,
                    params: BTreeMap::new(),
                }],
                maintenance_window_utc: Some("02:00-04:00".into()),
            }),
        )
        .await
        .unwrap();
        let Json(loaded) = get_device_assignment(State(state.clone()), Path(device.to_string()))
            .await
            .unwrap();
        assert_eq!(loaded, Some(saved));
        assert!(matches!(
            get_device_assignment(State(state), Path(DeviceId::new().to_string())).await,
            Err(ApiError::NotFound(_))
        ));
    }

    #[tokio::test]
    async fn assignment_read_route_requires_session_and_exposes_nullable_state() {
        use axum::{
            body::Body,
            http::{Request, header},
        };
        use tower::ServiceExt as _;
        let state = AppState::default();
        let app = crate::build_router(state.clone(), &[]);
        let device = DeviceId::new();
        crate::tests::register_test_device(&app, device, "assignment-route").await;
        let uri = format!("/api/v1/devices/{device}/assignment");
        let response = app
            .clone()
            .oneshot(Request::builder().uri(&uri).body(Body::empty()).unwrap())
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
        let (cookie, _) =
            crate::tests::create_test_admin_session(&state, zorva_core::AdminRole::Viewer).await;
        let response = app
            .oneshot(
                Request::builder()
                    .uri(uri)
                    .header(header::COOKIE, cookie)
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        let body = axum::body::to_bytes(response.into_body(), 1024)
            .await
            .unwrap();
        assert!(
            serde_json::from_slice::<Option<DeviceAssignment>>(&body)
                .unwrap()
                .is_none()
        );
    }

    #[tokio::test]
    async fn reassignment_keeps_confirmation_only_for_unchanged_settings() {
        let state = AppState::default();
        let app = crate::build_router(state.clone(), &[]);
        let device = DeviceId::new();
        crate::tests::register_test_device(&app, device, "confirmation-fixture").await;
        let session = owner_session(Utc::now());
        let make_request = |overrides| DeviceAssignmentRequest {
            pack_id: "recommended".into(),
            overrides,
            maintenance_window_utc: None,
        };
        let Json(_) = assign_device_pack(
            State(state.clone()),
            Extension(session.clone()),
            Path(device.to_string()),
            Json(make_request(vec![])),
        )
        .await
        .unwrap();
        let Json(_) = confirm_enforcement(
            State(state.clone()),
            Extension(session.clone()),
            Path((device.to_string(), "firewall.enabled".into())),
            Json(ConfirmEnforcementRequest { opt_in_fix: true }),
        )
        .await
        .unwrap();
        let Json(unchanged) = assign_device_pack(
            State(state.clone()),
            Extension(session.clone()),
            Path(device.to_string()),
            Json(make_request(vec![])),
        )
        .await
        .unwrap();
        let check = unchanged
            .resolved_checks
            .iter()
            .find(|check| check.check_id.as_str() == "firewall.enabled")
            .unwrap();
        assert!(check.confirmed && check.opt_in_fix);
        let changed = CheckOverride {
            check_id: CheckId::parse("firewall.enabled").unwrap(),
            mode: Some(CheckMode::Report),
            severity: None,
            params: BTreeMap::new(),
        };
        let Json(changed) = assign_device_pack(
            State(state),
            Extension(session),
            Path(device.to_string()),
            Json(make_request(vec![changed])),
        )
        .await
        .unwrap();
        let check = changed
            .resolved_checks
            .iter()
            .find(|check| check.check_id.as_str() == "firewall.enabled")
            .unwrap();
        assert!(!check.confirmed && !check.opt_in_fix);
    }

    #[test]
    fn confirmation_does_not_survive_changed_parameters_or_pack_version() {
        let check = ResolvedCheck {
            check_id: CheckId::parse("firewall.enabled").unwrap(),
            mode: CheckMode::Enforce,
            params: BTreeMap::new(),
            auto_confirm: false,
            confirmed: true,
            opt_in_fix: true,
            settings_key: Some("recommended:1".into()),
            excepted_until: None,
        };
        for change in 0..3 {
            let mut candidate = check.clone();
            candidate.confirmed = false;
            candidate.opt_in_fix = false;
            match change {
                0 => {
                    candidate
                        .params
                        .insert("extra".into(), ParamValue::Bool(true));
                }
                1 => candidate.settings_key = Some("recommended:2".into()),
                _ => candidate.auto_confirm = true,
            }
            retain_matching_confirmations(
                std::slice::from_ref(&check),
                std::slice::from_mut(&mut candidate),
            );
            assert!(!candidate.confirmed && !candidate.opt_in_fix);
        }
    }

    #[tokio::test]
    async fn assignment_clears_the_previous_maintenance_window() {
        let state = AppState::default();
        let app = crate::build_router(state.clone(), &[]);
        let device = DeviceId::new();
        crate::tests::register_test_device(&app, device, "window-fixture").await;
        let session = owner_session(Utc::now());
        for window in [Some("02:00-04:00"), None] {
            let Json(assignment) = assign_device_pack(
                State(state.clone()),
                Extension(session.clone()),
                Path(device.to_string()),
                Json(DeviceAssignmentRequest {
                    pack_id: "recommended".into(),
                    overrides: vec![],
                    maintenance_window_utc: window.map(str::to_owned),
                }),
            )
            .await
            .unwrap();
            assert_eq!(assignment.maintenance_window_utc.as_deref(), window);
            let DeviceStore::Memory(mem) = &state.store else {
                panic!("memory store required")
            };
            let guard = mem.read().await;
            let policies = &guard.devices[&device].record.spec.policies;
            assert_eq!(
                policies
                    .get("patches.maintenance_window_utc")
                    .map(String::as_str),
                window
            );
        }
    }

    #[tokio::test]
    #[ignore = "requires a disposable ZORVA_TEST_DATABASE_URL PostgreSQL database"]
    #[expect(
        clippy::too_many_lines,
        reason = "covers assignment persistence, window changes, and confirmation on PostgreSQL"
    )]
    async fn postgres_pack_assignment_and_confirmation() {
        let url = std::env::var("ZORVA_TEST_DATABASE_URL").expect("test database URL");
        let state = AppState::connect_postgres(&url, None, None, None)
            .await
            .expect("migrated test database");
        let app = crate::build_router(state.clone(), &[]);
        let device = DeviceId::new();
        crate::tests::register_test_device(&app, device, "pack-fixture").await;
        let DeviceStore::Postgres(pool) = &state.store else {
            panic!("PostgreSQL store required");
        };
        let now = Utc::now();
        let session = owner_session(now);

        for pack_id in ["essentials", "recommended", "strict"] {
            let Json(assignment) = assign_device_pack(
                State(state.clone()),
                Extension(session.clone()),
                Path(device.to_string()),
                Json(DeviceAssignmentRequest {
                    pack_id: pack_id.to_owned(),
                    overrides: Vec::new(),
                    maintenance_window_utc: Some("02:00-04:00".to_owned()),
                }),
            )
            .await
            .expect("assign built-in pack");
            assert_eq!(assignment.pack_id, pack_id);
            let Json(loaded) =
                get_device_assignment(State(state.clone()), Path(device.to_string()))
                    .await
                    .expect("load assignment");
            let loaded = loaded.expect("stored assignment");
            assert_eq!(loaded.pack_id, assignment.pack_id);
            assert_eq!(loaded.pack_version, assignment.pack_version);
            assert_eq!(loaded.overrides, assignment.overrides);
            assert_eq!(
                loaded.maintenance_window_utc,
                assignment.maintenance_window_utc
            );
            assert_eq!(loaded.resolved_checks, assignment.resolved_checks);
            let mut tx = pool.begin().await.expect("read transaction");
            let spec = lock_device_spec(&mut tx, device)
                .await
                .expect("device spec");
            assert_eq!(spec.checks, assignment.resolved_checks);
            assert_eq!(
                spec.policies["patches.maintenance_window_utc"],
                "02:00-04:00"
            );
            let stored: String =
                sqlx::query_scalar("SELECT pack_id FROM device_assignments WHERE device_id = $1")
                    .bind(device.as_uuid())
                    .fetch_one(&mut *tx)
                    .await
                    .expect("saved pack assignment");
            assert_eq!(stored, pack_id);
            tx.commit().await.expect("release device lock");
        }

        let Json(cleared) = assign_device_pack(
            State(state.clone()),
            Extension(session.clone()),
            Path(device.to_string()),
            Json(DeviceAssignmentRequest {
                pack_id: "recommended".into(),
                overrides: vec![],
                maintenance_window_utc: None,
            }),
        )
        .await
        .expect("clear maintenance window");
        assert_eq!(cleared.maintenance_window_utc, None);
        let mut tx = pool.begin().await.expect("read transaction");
        let spec = lock_device_spec(&mut tx, device)
            .await
            .expect("device spec");
        assert!(!spec.policies.contains_key("patches.maintenance_window_utc"));
        tx.commit().await.expect("release device lock");

        let check = "firewall.enabled";
        let Json(confirmed) = confirm_enforcement(
            State(state.clone()),
            Extension(session.clone()),
            Path((device.to_string(), check.to_owned())),
            Json(ConfirmEnforcementRequest::default()),
        )
        .await
        .expect("confirm enforcement");
        assert!(confirmed.confirmed);
        let mut tx = pool.begin().await.expect("read transaction");
        let spec = lock_device_spec(&mut tx, device)
            .await
            .expect("confirmed spec");
        assert!(
            spec.checks
                .iter()
                .any(|entry| entry.check_id.as_str() == check && entry.confirmed)
        );
        tx.commit().await.expect("release device lock");
        let Json(reassigned) = assign_device_pack(
            State(state.clone()),
            Extension(session),
            Path(device.to_string()),
            Json(DeviceAssignmentRequest {
                pack_id: "recommended".into(),
                overrides: vec![],
                maintenance_window_utc: None,
            }),
        )
        .await
        .expect("reassign unchanged pack");
        assert!(
            reassigned
                .resolved_checks
                .iter()
                .any(|entry| entry.check_id.as_str() == check && entry.confirmed)
        );
        let Json(loaded) = get_device_assignment(State(state), Path(device.to_string()))
            .await
            .expect("load assignment");
        assert!(
            loaded
                .unwrap()
                .resolved_checks
                .iter()
                .any(|entry| entry.check_id.as_str() == check && entry.confirmed)
        );
    }
}

#[cfg(test)]
mod windows_assignment_tests {
    use super::*;
    use crate::tests::{build_test_sync_req, enroll_test_peer, test_sync};
    use axum::{
        body::Body,
        http::{Request, header},
    };
    use std::collections::BTreeSet;
    use tower::ServiceExt as _;
    use zorva_core::assignment_compat::ExclusionReason;
    use zorva_core::{
        AGENT_PROTOCOL_VERSION, AgentDetails, DeviceGroup, EnqueueCommandRequest, Platform,
        RemoteCommandKind, windows_baseline,
    };

    fn owner_session() -> AdminSessionInfo {
        AdminSessionInfo {
            user: zorva_core::AdminUser {
                id: Uuid::new_v4(),
                email: "windows-pack@example.test".to_owned(),
                display_name: "Windows pack test owner".to_owned(),
                role: zorva_core::AdminRole::Owner,
                created_at: Utc::now(),
            },
            csrf_token: String::new(),
            expires_at: Utc::now() + chrono::Duration::minutes(5),
        }
    }

    fn baseline_request() -> DeviceAssignmentRequest {
        DeviceAssignmentRequest {
            pack_id: windows_baseline::PACK_ID.to_owned(),
            overrides: Vec::new(),
            maintenance_window_utc: None,
        }
    }

    fn windows_details(edition: &str, build: u32) -> AgentDetails {
        AgentDetails {
            protocol_version: AGENT_PROTOCOL_VERSION,
            observed_at: Utc::now(),
            edition: Some(edition.to_owned()),
            build: Some(build),
            revision: Some(1),
            architecture: Some("x64".to_owned()),
            report_capabilities: BTreeSet::from(["checks.evaluate".to_owned()]),
            enforcement_capabilities: BTreeSet::new(),
        }
    }

    async fn register_windows(app: &axum::Router, device: DeviceId, edition: &str, build: u32) {
        let peer = enroll_test_peer(app, device, "windows-fixture").await;
        let mut req = build_test_sync_req(device, "windows-fixture");
        req.platform = Platform::Windows;
        req.status.agent = Some(windows_details(edition, build));
        req.check_catalog = windows_baseline::definitions();
        let response = test_sync(app, peer, &req).await;
        assert_eq!(response.status(), StatusCode::OK);
    }

    fn stored_spec(state: &AppState, device: DeviceId) -> DeviceSpec {
        let DeviceStore::Memory(mem) = &state.store else {
            panic!("memory store expected");
        };
        let guard = mem.try_read().expect("store is not locked");
        guard
            .devices
            .get(&device)
            .expect("device")
            .record
            .spec
            .clone()
    }

    #[tokio::test]
    async fn windows_catalog_allows_mixed_assignment_preview_and_save() {
        let (state, pro, _, _) = mixed_devices().await;
        let mut request = baseline_request();
        request.overrides.push(
            serde_json::from_value(serde_json::json!({"check_id": "firewall.enabled"})).unwrap(),
        );
        let Json(preview) = preview_device_assignment(
            State(state.clone()),
            Path(pro.to_string()),
            Json(request.clone()),
        )
        .await
        .unwrap();
        assert_eq!(preview.compatible_checks.len(), 4);
        assert_eq!(preview.excluded_checks.len(), 1);
        let Json(saved) = assign_device_pack(
            State(state),
            Extension(owner_session()),
            Path(pro.to_string()),
            Json(request),
        )
        .await
        .unwrap();
        assert_eq!(saved.excluded_checks, preview.excluded_checks);
    }

    #[tokio::test]
    async fn windows_baseline_is_previewed_without_saving() {
        let (state, pro, server, linux) = mixed_devices().await;
        let Json(preview) = preview_device_assignment(
            State(state.clone()),
            Path(pro.to_string()),
            Json(baseline_request()),
        )
        .await
        .unwrap();
        assert_eq!(preview.compatible_checks.len(), 4);
        assert_eq!(preview.excluded_checks, []);
        assert_ne!(preview.policy_fingerprint, "");
        let Json(saved) = get_device_assignment(State(state.clone()), Path(pro.to_string()))
            .await
            .unwrap();
        assert!(saved.is_none(), "a preview must not save an assignment");

        let Json(preview) = preview_device_assignment(
            State(state.clone()),
            Path(server.to_string()),
            Json(baseline_request()),
        )
        .await
        .unwrap();
        assert_eq!(preview.compatible_checks, []);
        assert_eq!(preview.excluded_checks.len(), 4);
        assert!(
            preview
                .excluded_checks
                .iter()
                .all(|e| e.reason == ExclusionReason::UnqualifiedEdition)
        );

        let Json(preview) = preview_device_assignment(
            State(state.clone()),
            Path(linux.to_string()),
            Json(baseline_request()),
        )
        .await
        .unwrap();
        assert_eq!(preview.compatible_checks, []);
        assert!(
            preview
                .excluded_checks
                .iter()
                .all(|e| e.reason == ExclusionReason::PlatformMismatch)
        );
    }

    async fn mixed_devices() -> (AppState, DeviceId, DeviceId, DeviceId) {
        let state = AppState::default();
        let app = crate::build_router(state.clone(), &[]);
        let pro = DeviceId::new();
        register_windows(&app, pro, "Professional", 22631).await;
        let server = DeviceId::new();
        register_windows(&app, server, "ServerStandard", 22631).await;
        let linux = DeviceId::new();
        crate::tests::register_test_device(&app, linux, "fedora-windows-pack").await;

        (state, pro, server, linux)
    }

    #[tokio::test]
    async fn windows_baseline_is_signed_only_for_qualified_devices() {
        let (state, pro, server, linux) = mixed_devices().await;
        let Json(assigned) = assign_device_pack(
            State(state.clone()),
            Extension(owner_session()),
            Path(server.to_string()),
            Json(baseline_request()),
        )
        .await
        .unwrap();
        assert_eq!(assigned.excluded_checks.len(), 4);
        let Json(read) = get_device_assignment(State(state.clone()), Path(server.to_string()))
            .await
            .unwrap();
        assert_eq!(read.expect("saved").excluded_checks.len(), 4);

        for device in [pro, server, linux] {
            let _ = assign_device_pack(
                State(state.clone()),
                Extension(owner_session()),
                Path(device.to_string()),
                Json(baseline_request()),
            )
            .await
            .unwrap();
        }
        let spec_for = |device| {
            let state = state.clone();
            async move {
                let record_spec = stored_spec(&state, device);
                crate::fleet::effective_policy_without_exceptions(
                    &state.store,
                    device,
                    &record_spec,
                )
                .await
                .unwrap()
            }
        };
        let pro_spec = spec_for(pro).await;
        assert_eq!(
            pro_spec.checks.len(),
            4,
            "qualified device receives the baseline"
        );
        assert!(pro_spec.checks.iter().all(|c| c.mode == CheckMode::Report));
        assert_eq!(spec_for(server).await.checks, []);
        assert_eq!(spec_for(linux).await.checks, []);

        let DeviceStore::Memory(mem) = &state.store else {
            panic!("memory store expected");
        };
        let audit = mem
            .read()
            .await
            .admin_auth
            .audit_events
            .iter()
            .filter(|event| event.action == "device_assignment_update")
            .map(|event| event.detail.clone())
            .collect::<Vec<_>>();
        assert!(
            audit
                .iter()
                .any(|detail| detail.contains("4 check(s) excluded")),
            "saved exclusions are audited: {audit:?}"
        );
    }

    #[tokio::test]
    async fn linux_assignment_keeps_every_check_and_reports_no_exclusion() {
        let state = AppState::default();
        let app = crate::build_router(state.clone(), &[]);
        let device = DeviceId::new();
        crate::tests::register_test_device(&app, device, "fedora-essentials").await;
        let Json(assigned) = assign_device_pack(
            State(state.clone()),
            Extension(owner_session()),
            Path(device.to_string()),
            Json(DeviceAssignmentRequest {
                pack_id: "essentials".to_owned(),
                overrides: Vec::new(),
                maintenance_window_utc: None,
            }),
        )
        .await
        .unwrap();
        assert_eq!(assigned.excluded_checks, []);
        assert_ne!(assigned.resolved_checks, []);
        let spec = crate::fleet::effective_policy_without_exceptions(
            &state.store,
            device,
            &stored_spec(&state, device),
        )
        .await
        .unwrap();
        assert_eq!(spec.checks.len(), assigned.resolved_checks.len());
    }

    #[tokio::test]
    async fn managed_firewall_approval_requires_current_review_and_admin() {
        use zorva_core::{windows_baseline::FirewallProfile, windows_firewall_change as fw};
        let state = AppState::default();
        let app = crate::build_router(state.clone(), &[]);
        let device = DeviceId::new();
        register_windows(&app, device, "Professional", 22631).await;
        let facts = fw::ProfileFacts {
            profile: FirewallProfile::Public,
            active_enabled: Some(false),
            persistent_enabled: Some(false),
            group_policy_controlled: Some(false),
            other_management: Some(false),
            is_current_profile: Some(true),
            local_policy_modify: Some(fw::LocalPolicyModify::Allowed),
            inbound_allow_rules: Some(3),
        };
        let review = fw::review(device, true, CheckMode::Enforce, facts, Utc::now());
        let code = format!("Public {}", fw::confirmation_code(&review.digest));
        let (cookie, csrf) =
            crate::tests::create_test_admin_session(&state, zorva_core::AdminRole::Admin).await;
        let (viewer, token) =
            crate::tests::create_test_admin_session(&state, zorva_core::AdminRole::Viewer).await;
        let send = |cookie: &str, csrf: &str, review: &fw::EnableReview, confirmation: &str| {
            app.clone().oneshot(
                Request::builder()
                    .method("POST")
                    .uri(format!("/api/v1/devices/{device}/firewall/authorize"))
                    .header(header::COOKIE, cookie)
                    .header("x-csrf-token", csrf)
                    .header(header::CONTENT_TYPE, "application/json")
                    .body(Body::from(
                        serde_json::json!({"review":review,"confirmation":confirmation})
                            .to_string(),
                    ))
                    .unwrap(),
            )
        };
        assert_eq!(
            send(&viewer, &token, &review, &code)
                .await
                .unwrap()
                .status(),
            StatusCode::FORBIDDEN
        );
        assert_eq!(
            send(&cookie, "invalid", &review, &code)
                .await
                .unwrap()
                .status(),
            StatusCode::FORBIDDEN
        );
        assert_eq!(
            send(&cookie, &csrf, &review, "Private")
                .await
                .unwrap()
                .status(),
            StatusCode::UNPROCESSABLE_ENTITY
        );
        let mut invalid_review = review.clone();
        invalid_review.expires_at = Utc::now() - chrono::Duration::seconds(2);
        assert_eq!(
            send(&cookie, &csrf, &invalid_review, &code)
                .await
                .unwrap()
                .status(),
            StatusCode::UNPROCESSABLE_ENTITY
        );
        invalid_review = review.clone();
        invalid_review.facts.other_management = Some(true);
        assert_eq!(
            send(&cookie, &csrf, &invalid_review, &code)
                .await
                .unwrap()
                .status(),
            StatusCode::UNPROCESSABLE_ENTITY
        );
        let response = send(&cookie, &csrf, &review, &code).await.unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        let bytes = axum::body::to_bytes(response.into_body(), 16384)
            .await
            .unwrap();
        let signed: fw::SignedManagedAuthorization = serde_json::from_slice(&bytes).unwrap();
        assert_eq!(signed.payload.review_digest, review.digest);
        assert_eq!(signed.payload.expires_at, review.expires_at);
        let DeviceStore::Memory(mem) = &state.store else {
            unreachable!()
        };
        let guard = mem.read().await;
        for outcome in ["approved", "rejected"] {
            assert!(
                guard
                    .admin_auth
                    .audit_events
                    .iter()
                    .any(|event| event.action == "windows_firewall_authorization"
                        && event.outcome == outcome)
            );
        }
    }

    #[tokio::test]
    async fn preview_route_requires_an_admin_session() {
        let state = AppState::default();
        let app = crate::build_router(state.clone(), &[]);
        let device = DeviceId::new();
        crate::tests::register_test_device(&app, device, "preview-route").await;
        let uri = format!("/api/v1/devices/{device}/assignment/preview");
        let body = serde_json::to_vec(&baseline_request()).unwrap();
        let response = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri(&uri)
                    .header(header::CONTENT_TYPE, "application/json")
                    .body(Body::from(body.clone()))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
        // The preview is a POST because it carries overrides. The admin middleware gives every
        // POST the same role and CSRF rules, so a viewer is refused and an admin needs the token.
        let (viewer_cookie, _) =
            crate::tests::create_test_admin_session(&state, zorva_core::AdminRole::Viewer).await;
        let viewer = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri(&uri)
                    .header(header::COOKIE, viewer_cookie)
                    .header(header::CONTENT_TYPE, "application/json")
                    .body(Body::from(body.clone()))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(viewer.status(), StatusCode::FORBIDDEN);
        let (cookie, csrf) =
            crate::tests::create_test_admin_session(&state, zorva_core::AdminRole::Admin).await;
        let response = app
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri(uri)
                    .header(header::COOKIE, cookie)
                    .header("x-csrf-token", csrf)
                    .header(header::CONTENT_TYPE, "application/json")
                    .body(Body::from(body))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::OK);
    }

    #[tokio::test]
    async fn group_baseline_preview_lists_each_member_and_signs_only_qualified_checks() {
        let state = AppState::default();
        let app = crate::build_router(state.clone(), &[]);
        let pro = DeviceId::new();
        register_windows(&app, pro, "Professional", 22631).await;
        let linux = DeviceId::new();
        crate::tests::register_test_device(&app, linux, "fedora-group").await;
        let group_id = format!("windows-group-{}", Uuid::new_v4());
        let DeviceStore::Memory(mem) = &state.store else {
            panic!("memory store expected");
        };
        mem.write().await.fleet.groups.insert(
            group_id.clone(),
            DeviceGroup {
                group_id: group_id.clone(),
                name: "Mixed fleet".to_owned(),
                priority: 100,
                tags: Vec::new(),
                spec: DeviceSpec::default(),
                pack_id: Some(windows_baseline::PACK_ID.to_owned()),
                pack_version: None,
                check_overrides: Vec::new(),
                device_ids: vec![pro, linux],
                created_at: Utc::now(),
            },
        );

        let Json(preview) = crate::fleet::preview_group_assignment(
            State(state.clone()),
            Extension(crate::tenancy::TenantContext::default()),
            Path(group_id.clone()),
        )
        .await
        .unwrap();
        assert_eq!(preview.members.len(), 2);
        let pro_row = preview
            .members
            .iter()
            .find(|m| m.device_id == pro)
            .expect("windows member");
        assert_eq!(pro_row.compatible_check_count, 4);
        let linux_row = preview
            .members
            .iter()
            .find(|m| m.device_id == linux)
            .expect("linux member");
        assert_eq!(linux_row.compatible_check_count, 0);
        assert_eq!(linux_row.excluded_checks.len(), 4);

        let pro_spec = crate::fleet::effective_policy_without_exceptions(
            &state.store,
            pro,
            &stored_spec(&state, pro),
        )
        .await
        .unwrap();
        assert_eq!(pro_spec.checks.len(), 4);
        let linux_spec = crate::fleet::effective_policy_without_exceptions(
            &state.store,
            linux,
            &stored_spec(&state, linux),
        )
        .await
        .unwrap();
        assert_eq!(linux_spec.checks, []);
    }

    #[tokio::test]
    async fn denied_remote_command_is_refused_and_audited() {
        let state = AppState::default();
        let app = crate::build_router(state.clone(), &[]);
        let device = DeviceId::new();
        register_windows(&app, device, "Professional", 22631).await;
        let result = crate::commands::enqueue_device_command(
            State(state.clone()),
            Extension(owner_session()),
            Extension(crate::tenancy::TenantContext::default()),
            Path(device.to_string()),
            Json(EnqueueCommandRequest {
                kind: RemoteCommandKind::Lock,
                expires_in_secs: None,
                wipe_confirm_hostname: None,
                wipe_target_device: None,
                wipe_passkey_assertion: None,
            }),
        )
        .await;
        assert!(matches!(result, Err(ApiError::Unprocessable(_))));
        let DeviceStore::Memory(mem) = &state.store else {
            panic!("memory store expected");
        };
        let denied = mem
            .read()
            .await
            .admin_auth
            .audit_events
            .iter()
            .any(|event| event.action == "remote_command_denied" && event.outcome == "denied");
        assert!(denied, "the refused command is audited");
    }

    #[tokio::test]
    async fn windows_device_declaring_enforcement_allows_lock_and_refuses_vt_lockdown() {
        let state = AppState::default();
        let app = crate::build_router(state.clone(), &[]);
        let device = DeviceId::new();
        let peer = enroll_test_peer(&app, device, "windows-enforcement").await;
        let mut req = build_test_sync_req(device, "windows-enforcement");
        req.platform = Platform::Windows;
        let mut details = windows_details("Professional", 26300);
        details.enforcement_capabilities = zorva_core::WINDOWS_ENFORCEMENT
            .iter()
            .map(|token| (*token).to_owned())
            .collect();
        req.status.agent = Some(details);
        req.check_catalog = windows_baseline::definitions();
        let sync_res = test_sync(&app, peer, &req).await;
        assert_eq!(sync_res.status(), StatusCode::OK);

        let lock_res = crate::commands::enqueue_device_command(
            State(state.clone()),
            Extension(owner_session()),
            Extension(crate::tenancy::TenantContext::default()),
            Path(device.to_string()),
            Json(EnqueueCommandRequest {
                kind: RemoteCommandKind::Lock,
                expires_in_secs: None,
                wipe_confirm_hostname: None,
                wipe_target_device: None,
                wipe_passkey_assertion: None,
            }),
        )
        .await;
        assert!(
            lock_res.is_ok(),
            "declared Lock must be accepted on Windows"
        );

        let vt_res = crate::commands::enqueue_device_command(
            State(state.clone()),
            Extension(owner_session()),
            Extension(crate::tenancy::TenantContext::default()),
            Path(device.to_string()),
            Json(EnqueueCommandRequest {
                kind: RemoteCommandKind::VtLockdown,
                expires_in_secs: None,
                wipe_confirm_hostname: None,
                wipe_target_device: None,
                wipe_passkey_assertion: None,
            }),
        )
        .await;
        assert!(
            matches!(vt_res, Err(ApiError::Unprocessable(_))),
            "Linux-only VtLockdown must still be refused on Windows"
        );
    }
}
