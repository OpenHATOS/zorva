use crate::{
    ApiError, AppState, DeviceStore, admin_auth, agent_details, parse_device_id,
    require_device_tls_identity, tls::TlsPeer,
};
use axum::{
    Extension, Json,
    body::Body,
    extract::{ConnectInfo, Path, State},
    http::{StatusCode, header},
    response::Response,
};
use chrono::{DateTime, Duration as ChronoDuration, Utc};
use sqlx::Row;
use std::collections::{HashMap, HashSet};
use std::time::Duration;
use tokio::io::{AsyncWriteExt as _, DuplexStream};
use tokio::sync::{RwLock, broadcast};
use uuid::Uuid;
use zorva_core::{
    AdminSessionInfo, CommandExecutionResultRequest, CommandLifecycle, DeviceId,
    EnqueueCommandRequest, RemoteCommandKind, RemoteCommandPayload, SignedRemoteCommand,
    deep_scan::Sha256Hex, sign_remote_command,
};

const COMMAND_STREAM_CHANNEL_CAPACITY: usize = 64;
const COMMAND_STREAM_KEEPALIVE_SECS: u64 = 15;
const COMMAND_STREAM_DUPLEX_BYTES: usize = 64 * 1024;
const COMMAND_STREAM_READ_CHUNK_BYTES: usize = 8 * 1024;

/// Per-device broadcast hub pushing newly enqueued commands to live mTLS stream subscribers.
#[derive(Debug, Default)]
pub(crate) struct CommandStreamHub {
    channels: RwLock<HashMap<DeviceId, broadcast::Sender<SignedRemoteCommand>>>,
}

impl CommandStreamHub {
    /// Subscribes to live commands enqueued for `device_id`.
    pub(crate) async fn subscribe(
        &self,
        device_id: DeviceId,
    ) -> broadcast::Receiver<SignedRemoteCommand> {
        let mut guard = self.channels.write().await;
        guard.retain(|_, sender| sender.receiver_count() > 0);
        let sender = guard
            .entry(device_id)
            .or_insert_with(|| broadcast::channel(COMMAND_STREAM_CHANNEL_CAPACITY).0);
        sender.subscribe()
    }

    /// Pushes a newly persisted command to any connected stream subscribers for `device_id`.
    pub(crate) async fn publish(&self, device_id: DeviceId, command: SignedRemoteCommand) {
        let sender = {
            let guard = self.channels.read().await;
            guard.get(&device_id).cloned()
        };
        if let Some(sender) = sender {
            let _ = sender.send(command);
        }
    }
}

#[derive(utoipa::ToSchema)]
#[expect(dead_code, reason = "used to describe command requests")]
pub(crate) struct PasskeyAssertionSchema {
    challenge_id: String,
    credential_id: String,
    signature_b64: String,
    #[serde(default)]
    sign_count: u32,
}

#[derive(utoipa::ToSchema)]
#[expect(dead_code, reason = "used to describe command requests")]
struct EnqueueCommandSchema {
    kind: crate::api_schema::SyncCommandKindSchema,
    /// Lifetime in seconds, clamped to 30–86400; defaults to 300.
    expires_in_secs: Option<i64>,
    wipe_confirm_hostname: Option<String>,
    wipe_target_device: Option<String>,
    wipe_passkey_assertion: Option<PasskeyAssertionSchema>,
}

#[derive(utoipa::ToSchema)]
#[expect(dead_code, reason = "used to describe device command results")]
#[serde(rename_all = "snake_case")]
enum CommandResultLifecycleSchema {
    Running,
    Succeeded,
    Failed,
    Expired,
}

#[derive(utoipa::ToSchema)]
#[expect(dead_code, reason = "used to describe device command results")]
struct CommandExecutionResultSchema {
    lifecycle: CommandResultLifecycleSchema,
    message: Option<String>,
}

/// Enqueues a signed remote command for a device (admin session required; wipe requires double-confirm + fresh passkey).
///
/// # Errors
///
/// Returns [`ApiError`] if the device does not exist, wipe confirmation/re-auth fails, or persistence fails.
#[utoipa::path(post, path = "/api/v1/devices/{id}/commands", security(("admin_session" = [])),
    params(("id" = String, Path, description = "Device UUID"),
           ("x-csrf-token" = String, Header, description = "Session CSRF token")),
    request_body = EnqueueCommandSchema,
    responses((status = 201, description = "Signed command queued; device execution is not confirmed", body = crate::api_schema::SyncSignedCommandSchema),
              (status = 400, description = "Invalid device UUID, command, or confirmation"),
              (status = 401, description = "Missing administrator session"),
              (status = 403, description = "Insufficient role, invalid CSRF token, or failed re-authentication"),
              (status = 404, description = "Device not found"),
              (status = 422, description = "The device does not declare the capability this command requires"),
              (status = 500, description = "Store failure")))]
pub(crate) async fn enqueue_device_command(
    State(state): State<AppState>,
    Extension(session): Extension<AdminSessionInfo>,
    Extension(tenant): Extension<crate::tenancy::TenantContext>,
    Path(id): Path<String>,
    Json(req): Json<EnqueueCommandRequest>,
) -> Result<(StatusCode, Json<SignedRemoteCommand>), ApiError> {
    if !crate::rbac::role_allows_command(tenant.role, req.kind) {
        return Err(ApiError::Forbidden(format!(
            "role '{}' is not permitted to enqueue {:?} commands",
            tenant.role.as_str(),
            req.kind
        )));
    }
    if req.kind == RemoteCommandKind::RequestSample {
        return Err(ApiError::BadRequest(
            "use /api/v1/admin/deep-scan/requests to ask for a sample".to_owned(),
        ));
    }
    let device_id = parse_device_id(&id)?;
    let hostname = lookup_device_hostname(&state.store, device_id).await?;
    let effective = agent_details::effective_capabilities(&state.store, device_id).await?;
    if !effective.allows(req.kind.required_capability()) {
        admin_auth::record_admin_audit(
            &state.store,
            Some(&session.user.email),
            "remote_command_denied",
            "denied",
            &format!(
                "{:?} for device {device_id} refused: the device does not declare its required capability",
                req.kind
            ),
        )
        .await;
        return Err(ApiError::Unprocessable(format!(
            "device does not declare the capability required for {:?}",
            req.kind
        )));
    }

    if req.kind == RemoteCommandKind::CryptographicWipe {
        if req.wipe_confirm_hostname.as_deref() != Some(hostname.as_str()) {
            return Err(ApiError::BadRequest(
                "cryptographic wipe requires wipe_confirm_hostname matching the target device hostname"
                    .to_owned(),
            ));
        }
        if req
            .wipe_target_device
            .as_deref()
            .is_none_or(|d| d.trim().is_empty())
        {
            return Err(ApiError::BadRequest(
                "cryptographic wipe requires non-empty wipe_target_device".to_owned(),
            ));
        }
        let assertion = req.wipe_passkey_assertion.as_ref().ok_or_else(|| {
            ApiError::Forbidden(
                "cryptographic wipe requires fresh passkey re-authentication".to_owned(),
            )
        })?;
        admin_auth::verify_fresh_passkey_assertion(&state.store, session.user.id, assertion)
            .await?;
    }

    let ttl = req.expires_in_secs.unwrap_or(300).clamp(30, 86_400);
    let (signed, _) = enqueue_command(
        &state,
        device_id,
        &CommandRequest {
            kind: req.kind,
            ttl: ChronoDuration::seconds(ttl),
            wipe_target_device: req.wipe_target_device.clone(),
            sample_sha256: None,
            admin_id: session.user.id.to_string(),
        },
    )
    .await?;
    let cmd_id = &signed.payload.command_id;

    let detail = format!("device={device_id} kind={:?} command_id={cmd_id}", req.kind);
    admin_auth::record_admin_audit(
        &state.store,
        Some(&session.user.email),
        "remote_command_enqueued",
        "success",
        &detail,
    )
    .await;
    tracing::info!(
        admin_email = %session.user.email,
        %device_id,
        command_id = %cmd_id,
        kind = ?req.kind,
        "enqueued signed remote command"
    );

    Ok((StatusCode::CREATED, Json(signed)))
}

/// Content of a new command.
#[derive(Debug)]
pub(crate) struct CommandRequest {
    pub kind: RemoteCommandKind,
    pub ttl: ChronoDuration,
    pub wipe_target_device: Option<String>,
    /// SHA-256 of the file for `RequestSample`. A device has at most one waiting command for
    /// one file.
    pub sample_sha256: Option<Sha256Hex>,
    pub admin_id: String,
}

impl CommandRequest {
    /// Whether a command in the queue does the same work, so that a new one is not necessary.
    fn is_queued_as(&self, command: &SignedRemoteCommand, now: DateTime<Utc>) -> bool {
        self.sample_sha256.is_some()
            && command.payload.kind == self.kind
            && command.payload.sample_sha256 == self.sample_sha256
            && command.payload.expires_at > now
            && matches!(
                command.lifecycle,
                CommandLifecycle::Queued | CommandLifecycle::Delivered | CommandLifecycle::Running
            )
    }
}

/// Signs a command, adds it to the queue of the device and sends it to a connected agent.
///
/// Returns `false` with the waiting command when a command for the same sample is in the queue.
///
/// # Errors
///
/// Returns [`ApiError`] when the device does not exist, or the signature or the store fails.
pub(crate) async fn enqueue_command(
    state: &AppState,
    device_id: DeviceId,
    request: &CommandRequest,
) -> Result<(SignedRemoteCommand, bool), ApiError> {
    let now = Utc::now();
    let command_id = Uuid::new_v4().to_string();
    let active_key = {
        let guard = state.signing_keys.read().await;
        guard.last().cloned().ok_or(ApiError::Internal)?
    };
    let sign = |sequence| {
        let payload = RemoteCommandPayload {
            command_id,
            device_id,
            kind: request.kind,
            sequence,
            issued_at: now,
            expires_at: now + request.ttl,
            wipe_target_device: request.wipe_target_device.clone(),
            sample_sha256: request.sample_sha256.clone(),
            issued_by_admin_id: Some(request.admin_id.clone()),
        };
        sign_remote_command(&active_key, payload)
            .map_err(|err| ApiError::BadRequest(format!("failed to sign remote command: {err}")))
    };
    let same = |command: &SignedRemoteCommand| request.is_queued_as(command, now);
    let (signed, new) = match &state.store {
        DeviceStore::Postgres(pool) => enqueue_postgres(pool, device_id, sign, same).await?,
        DeviceStore::Memory(mem) => {
            let mut guard = mem.write().await;
            let commands = guard.commands.entry(device_id).or_default();
            if let Some(waiting) = commands.iter().find(|command| same(command)) {
                return Ok((waiting.clone(), false));
            }
            let sequence = commands
                .iter()
                .map(|c| c.payload.sequence)
                .max()
                .unwrap_or_default()
                + 1;
            let signed = sign(sequence)?;
            commands.push(signed.clone());
            (signed, true)
        }
    };
    if new {
        state.command_hub.publish(device_id, signed.clone()).await;
    }
    Ok((signed, new))
}

/// Returns the newest `RequestSample` command for each file of the devices. The key has the
/// device and the SHA-256 of the file.
///
/// # Errors
///
/// Returns [`ApiError::Internal`] when the store fails.
pub(crate) async fn sample_commands(
    store: &DeviceStore,
    tenant: Uuid,
    devices: &[Uuid],
) -> Result<HashMap<(Uuid, String), SignedRemoteCommand>, ApiError> {
    let commands: Vec<SignedRemoteCommand> = match store {
        DeviceStore::Postgres(pool) => {
            let rows: Vec<sqlx::types::Json<SignedRemoteCommand>> = sqlx::query_scalar(
                "SELECT envelope FROM device_commands
                 WHERE tenant_id = $1 AND device_id = ANY($2)
                     AND envelope->'payload'->>'sample_sha256' IS NOT NULL
                 ORDER BY sequence",
            )
            .bind(tenant)
            .bind(devices)
            .fetch_all(pool)
            .await
            .map_err(|_| ApiError::Internal)?;
            rows.into_iter().map(|row| row.0).collect()
        }
        DeviceStore::Memory(mem) => {
            let guard = mem.read().await;
            devices
                .iter()
                .filter_map(|device| guard.commands.get(&DeviceId::from_uuid(*device)))
                .flatten()
                .cloned()
                .collect()
        }
    };
    // A later command replaces an earlier one.
    Ok(commands
        .into_iter()
        .filter_map(|command| {
            let sha256 = command.payload.sample_sha256.as_ref()?.as_str().to_owned();
            Some(((command.payload.device_id.as_uuid(), sha256), command))
        })
        .collect())
}

async fn enqueue_postgres(
    pool: &sqlx::PgPool,
    device_id: zorva_core::DeviceId,
    sign: impl FnOnce(u64) -> Result<SignedRemoteCommand, ApiError>,
    same: impl Fn(&SignedRemoteCommand) -> bool,
) -> Result<(SignedRemoteCommand, bool), ApiError> {
    let mut tx = pool.begin().await.map_err(|_| ApiError::Internal)?;
    // Serialize sequence assignment and insertion for this device.
    sqlx::query("SELECT id FROM devices WHERE id = $1 FOR UPDATE")
        .bind(device_id.as_uuid())
        .fetch_optional(&mut *tx)
        .await
        .map_err(|_| ApiError::Internal)?
        .ok_or_else(|| ApiError::NotFound(format!("device {device_id} not found")))?;
    let waiting: Vec<sqlx::types::Json<SignedRemoteCommand>> = sqlx::query_scalar(
        "SELECT envelope FROM device_commands WHERE device_id = $1 AND lifecycle IN ('queued', 'delivered', 'running') ORDER BY sequence",
    )
    .bind(device_id.as_uuid())
    .fetch_all(&mut *tx)
    .await
    .map_err(|_| ApiError::Internal)?;
    if let Some(waiting) = waiting.into_iter().find(|command| same(&command.0)) {
        return Ok((waiting.0, false));
    }
    let max: Option<i64> =
        sqlx::query_scalar("SELECT MAX(sequence) FROM device_commands WHERE device_id = $1")
            .bind(device_id.as_uuid())
            .fetch_one(&mut *tx)
            .await
            .map_err(|_| ApiError::Internal)?;
    let sequence = max
        .unwrap_or_default()
        .checked_add(1)
        .ok_or(ApiError::Internal)?;
    let signed = sign(u64::try_from(sequence).map_err(|_| ApiError::Internal)?)?;
    sqlx::query(
        "INSERT INTO device_commands (command_id, device_id, tenant_id, sequence, envelope, lifecycle, updated_at)
         VALUES ($1, $2, COALESCE((SELECT tenant_id FROM devices WHERE id = $2), $7), $3, $4, $5, $6)",
    )
    .bind(&signed.payload.command_id)
    .bind(device_id.as_uuid())
    .bind(sequence)
    .bind(sqlx::types::Json(&signed))
    .bind(lifecycle_as_str(signed.lifecycle))
    .bind(signed.updated_at)
    .bind(crate::tenancy::DEFAULT_TENANT_ID)
    .execute(&mut *tx)
    .await
    .map_err(|err| {
        tracing::error!(%err, %device_id, "failed to enqueue remote command");
        ApiError::Internal
    })?;
    tx.commit().await.map_err(|_| ApiError::Internal)?;
    Ok((signed, true))
}

/// Lists signed remote commands for a device (admin session required).
///
/// # Errors
///
/// Returns [`ApiError`] if the device is missing or persistence fails.
#[utoipa::path(get, path = "/api/v1/devices/{id}/commands", security(("admin_session" = [])),
    params(("id" = String, Path, description = "Device UUID")),
    responses((status = 200, description = "Signed commands and their lifecycle", body = [crate::api_schema::SyncSignedCommandSchema]),
              (status = 400, description = "Invalid device UUID"),
              (status = 401, description = "Missing administrator session"),
              (status = 404, description = "Device not found"),
              (status = 500, description = "Store failure")))]
pub(crate) async fn list_device_commands(
    State(state): State<AppState>,
    Extension(_session): Extension<AdminSessionInfo>,
    Path(id): Path<String>,
) -> Result<Json<Vec<SignedRemoteCommand>>, ApiError> {
    let device_id = parse_device_id(&id)?;
    let list = match &state.store {
        DeviceStore::Postgres(pool) => {
            let rows = sqlx::query(
                "SELECT c.envelope FROM devices d LEFT JOIN device_commands c ON c.device_id = d.id WHERE d.id = $1 ORDER BY c.sequence DESC",
            )
            .bind(device_id.as_uuid())
            .fetch_all(pool)
            .await
            .map_err(|_| ApiError::Internal)?;
            if rows.is_empty() {
                return Err(ApiError::NotFound(format!("device {device_id} not found")));
            }
            rows.into_iter()
                .map(|row| {
                    row.try_get::<Option<sqlx::types::Json<SignedRemoteCommand>>, _>("envelope")
                        .map_err(|_| ApiError::Internal)
                })
                .collect::<Result<Vec<_>, _>>()?
                .into_iter()
                .flatten()
                .map(|value| value.0)
                .collect()
        }
        DeviceStore::Memory(mem) => {
            let guard = mem.read().await;
            if !guard.devices.contains_key(&device_id) {
                return Err(ApiError::NotFound(format!("device {device_id} not found")));
            }
            guard.commands.get(&device_id).cloned().unwrap_or_default()
        }
    };
    Ok(Json(list))
}

/// Records execution lifecycle outcome reported by `mdm-serviced` for a remote command.
///
/// # Errors
///
/// Returns [`ApiError`] if the command is not found or persistence fails.
#[utoipa::path(post, path = "/api/v1/devices/{id}/commands/{cmd_id}/result", security(("device_certificate" = [])),
    params(("id" = String, Path, description = "Device UUID"),
           ("cmd_id" = String, Path, description = "Command ID")),
    request_body = CommandExecutionResultSchema,
    responses((status = 200, description = "Command lifecycle recorded", body = crate::api_schema::SyncSignedCommandSchema),
              (status = 400, description = "Invalid device UUID or result lifecycle"),
              (status = 401, description = "Missing or invalid device certificate"),
              (status = 403, description = "Device certificate does not match the requested device"),
              (status = 404, description = "Command not found"),
              (status = 500, description = "Store failure")))]
pub(crate) async fn report_command_result(
    State(state): State<AppState>,
    Path((id, cmd_id)): Path<(String, String)>,
    peer: Option<Extension<ConnectInfo<TlsPeer>>>,
    Json(req): Json<CommandExecutionResultRequest>,
) -> Result<Json<SignedRemoteCommand>, ApiError> {
    let device_id = parse_device_id(&id)?;
    require_device_tls_identity(&state.store, device_id, peer).await?;
    if !matches!(
        req.lifecycle,
        CommandLifecycle::Running
            | CommandLifecycle::Succeeded
            | CommandLifecycle::Failed
            | CommandLifecycle::Expired
    ) {
        return Err(ApiError::BadRequest(
            "invalid command result lifecycle".to_owned(),
        ));
    }
    let now = Utc::now();
    let updated = match &state.store {
        DeviceStore::Postgres(pool) => {
            let mut tx = pool.begin().await.map_err(|_| ApiError::Internal)?;
            let row = sqlx::query(
                "SELECT envelope FROM device_commands WHERE command_id = $1 AND device_id = $2 FOR UPDATE",
            )
            .bind(&cmd_id)
            .bind(device_id.as_uuid())
            .fetch_optional(&mut *tx)
            .await
            .map_err(|_| ApiError::Internal)?;
            let Some(row) = row else {
                return Err(ApiError::NotFound(format!("command {cmd_id} not found")));
            };
            let mut env: sqlx::types::Json<SignedRemoteCommand> =
                row.try_get("envelope").map_err(|_| ApiError::Internal)?;
            if is_terminal(env.0.lifecycle) {
                return Ok(Json(env.0));
            }
            apply_result_transition(&mut env.0, req.lifecycle, req.message, now);
            sqlx::query(
                "UPDATE device_commands SET envelope = $3, lifecycle = $4, updated_at = $5 WHERE command_id = $1 AND device_id = $2",
            )
            .bind(&cmd_id)
            .bind(device_id.as_uuid())
            .bind(sqlx::types::Json(&env.0))
            .bind(lifecycle_as_str(env.0.lifecycle))
            .bind(now)
            .execute(&mut *tx)
            .await
            .map_err(|_| ApiError::Internal)?;
            tx.commit().await.map_err(|_| ApiError::Internal)?;
            env.0
        }
        DeviceStore::Memory(mem) => {
            let mut guard = mem.write().await;
            let list = guard
                .commands
                .get_mut(&device_id)
                .ok_or_else(|| ApiError::NotFound(format!("command {cmd_id} not found")))?;
            let item = list
                .iter_mut()
                .find(|c| c.payload.command_id == cmd_id)
                .ok_or_else(|| ApiError::NotFound(format!("command {cmd_id} not found")))?;
            if is_terminal(item.lifecycle) {
                return Ok(Json(item.clone()));
            }
            apply_result_transition(item, req.lifecycle, req.message, now);
            item.clone()
        }
    };

    tracing::info!(
        %device_id,
        command_id = %cmd_id,
        lifecycle = ?updated.lifecycle,
        "recorded remote command execution result"
    );

    Ok(Json(updated))
}

fn apply_result_transition(
    command: &mut SignedRemoteCommand,
    lifecycle: CommandLifecycle,
    message: Option<String>,
    now: DateTime<Utc>,
) {
    command.delivered_at.get_or_insert(now);
    command.accepted_at.get_or_insert(now);
    if is_terminal(lifecycle) {
        command.executed_at = Some(now);
    }
    command.lifecycle = lifecycle;
    command.result_message = message;
    command.updated_at = now;
}

/// Records device acknowledgment that a signed command was accepted for execution.
///
/// # Errors
///
/// Returns [`ApiError`] if device authentication fails, the command does not exist,
/// or persistence fails.
pub(crate) async fn ack_device_command(
    State(state): State<AppState>,
    Path((id, cmd_id)): Path<(String, String)>,
    peer: Option<Extension<ConnectInfo<TlsPeer>>>,
) -> Result<Json<SignedRemoteCommand>, ApiError> {
    let device_id = parse_device_id(&id)?;
    require_device_tls_identity(&state.store, device_id, peer).await?;
    let now = Utc::now();
    let updated = match &state.store {
        DeviceStore::Postgres(pool) => {
            let mut tx = pool.begin().await.map_err(|_| ApiError::Internal)?;
            let row = sqlx::query(
                "SELECT envelope FROM device_commands WHERE command_id = $1 AND device_id = $2 FOR UPDATE",
            )
            .bind(&cmd_id)
            .bind(device_id.as_uuid())
            .fetch_optional(&mut *tx)
            .await
            .map_err(|_| ApiError::Internal)?;
            let Some(row) = row else {
                return Err(ApiError::NotFound(format!("command {cmd_id} not found")));
            };
            let mut env: sqlx::types::Json<SignedRemoteCommand> =
                row.try_get("envelope").map_err(|_| ApiError::Internal)?;
            if apply_ack_transition(&mut env.0, now) {
                sqlx::query(
                    "UPDATE device_commands SET envelope = $3, lifecycle = $4, updated_at = $5 WHERE command_id = $1 AND device_id = $2",
                )
                .bind(&cmd_id)
                .bind(device_id.as_uuid())
                .bind(sqlx::types::Json(&env.0))
                .bind(lifecycle_as_str(env.0.lifecycle))
                .bind(env.0.updated_at)
                .execute(&mut *tx)
                .await
                .map_err(|_| ApiError::Internal)?;
            }
            tx.commit().await.map_err(|_| ApiError::Internal)?;
            env.0
        }
        DeviceStore::Memory(mem) => {
            let mut guard = mem.write().await;
            let list = guard
                .commands
                .get_mut(&device_id)
                .ok_or_else(|| ApiError::NotFound(format!("command {cmd_id} not found")))?;
            let item = list
                .iter_mut()
                .find(|c| c.payload.command_id == cmd_id)
                .ok_or_else(|| ApiError::NotFound(format!("command {cmd_id} not found")))?;
            let _ = apply_ack_transition(item, now);
            item.clone()
        }
    };

    tracing::info!(
        %device_id,
        command_id = %cmd_id,
        lifecycle = ?updated.lifecycle,
        "recorded remote command acceptance"
    );

    Ok(Json(updated))
}

fn apply_ack_transition(command: &mut SignedRemoteCommand, now: DateTime<Utc>) -> bool {
    if is_terminal(command.lifecycle) {
        return false;
    }
    if command.payload.expires_at <= now {
        command.lifecycle = CommandLifecycle::Expired;
        command.executed_at.get_or_insert(now);
        command.updated_at = now;
        return true;
    }
    command.delivered_at.get_or_insert(now);
    command.accepted_at.get_or_insert(now);
    if command.lifecycle == CommandLifecycle::Queued {
        command.lifecycle = CommandLifecycle::Delivered;
    }
    command.updated_at = now;
    true
}

/// Opens a persistent mTLS Server-Sent Events stream delivering replayed and live signed commands.
///
/// Replays all unexpired non-terminal commands stored for the device before streaming
/// newly enqueued commands in real time.
///
/// # Errors
///
/// Returns [`ApiError`] if device mTLS identity verification fails or pending commands
/// cannot be loaded.
pub(crate) async fn stream_device_commands(
    State(state): State<AppState>,
    Path(id): Path<String>,
    peer: Option<Extension<ConnectInfo<TlsPeer>>>,
) -> Result<Response, ApiError> {
    let device_id = parse_device_id(&id)?;
    require_device_tls_identity(&state.store, device_id, peer).await?;

    // Subscribe before reading stored pending commands so a command enqueued in the
    // middle of startup cannot be missed.
    let live_rx = state.command_hub.subscribe(device_id).await;
    let initial = load_deliverable_commands(&state.store, device_id).await?;
    let (writer, reader) = tokio::io::duplex(COMMAND_STREAM_DUPLEX_BYTES);
    let store = state.store.clone();
    tokio::spawn(async move {
        drive_command_stream(store, device_id, initial, live_rx, writer).await;
    });

    let body = Body::new(tower_http::services::fs::AsyncReadBody::with_capacity(
        reader,
        COMMAND_STREAM_READ_CHUNK_BYTES,
    ));
    Response::builder()
        .status(StatusCode::OK)
        .header(header::CONTENT_TYPE, "text/event-stream; charset=utf-8")
        .header(header::CACHE_CONTROL, "no-cache")
        .header("x-accel-buffering", "no")
        .body(body)
        .map_err(|_| ApiError::Internal)
}

async fn drive_command_stream(
    store: DeviceStore,
    device_id: DeviceId,
    initial: Vec<SignedRemoteCommand>,
    mut live_rx: broadcast::Receiver<SignedRemoteCommand>,
    mut writer: DuplexStream,
) {
    let mut seen: HashSet<String> = HashSet::new();
    for command in initial {
        let Some(frame) = format_sse_command_frame(&command) else {
            continue;
        };
        seen.insert(command.payload.command_id.clone());
        if write_sse_frame(&mut writer, frame.as_bytes())
            .await
            .is_err()
        {
            return;
        }
    }

    let mut keepalive = tokio::time::interval(Duration::from_secs(COMMAND_STREAM_KEEPALIVE_SECS));
    keepalive.tick().await;
    loop {
        tokio::select! {
            _ = keepalive.tick() => {
                if write_sse_frame(&mut writer, b":keepalive\n\n").await.is_err() {
                    break;
                }
            }
            received = live_rx.recv() => match received {
                Ok(command) => {
                    if !seen.insert(command.payload.command_id.clone()) {
                        continue;
                    }
                    let delivered = match deliver_or_expire_single_command(
                        &store,
                        device_id,
                        &command.payload.command_id,
                    )
                    .await
                    {
                        Ok(Some(cmd)) => cmd,
                        Ok(None) => continue,
                        Err(err) => {
                            tracing::warn!(%device_id, ?err, "failed to record live command delivery");
                            continue;
                        }
                    };
                    if let Some(frame) = format_sse_command_frame(&delivered)
                        && write_sse_frame(&mut writer, frame.as_bytes()).await.is_err()
                    {
                        break;
                    }
                }
                Err(broadcast::error::RecvError::Lagged(skipped)) => {
                    tracing::warn!(%device_id, skipped, "command stream lagged; replaying pending commands");
                    if let Ok(replayed) = load_deliverable_commands(&store, device_id).await {
                        for command in replayed {
                            if !seen.insert(command.payload.command_id.clone()) {
                                continue;
                            }
                            if let Some(frame) = format_sse_command_frame(&command)
                                && write_sse_frame(&mut writer, frame.as_bytes()).await.is_err()
                            {
                                return;
                            }
                        }
                    }
                }
                Err(broadcast::error::RecvError::Closed) => break,
            }
        }
    }
}

async fn write_sse_frame(writer: &mut DuplexStream, bytes: &[u8]) -> std::io::Result<()> {
    writer.write_all(bytes).await?;
    writer.flush().await
}

fn format_sse_command_frame(command: &SignedRemoteCommand) -> Option<String> {
    let json = serde_json::to_string(command).ok()?;
    Some(format!(
        "event: command\nid: {}\ndata: {json}\n\n",
        command.payload.command_id
    ))
}

async fn load_deliverable_commands(
    store: &DeviceStore,
    device_id: DeviceId,
) -> Result<Vec<SignedRemoteCommand>, ApiError> {
    let effective = agent_details::effective_capabilities(store, device_id).await?;
    let pending = load_pending_commands(store, device_id).await?;
    Ok(pending
        .into_iter()
        .filter(|command| effective.allows(command.payload.kind.required_capability()))
        .collect())
}

async fn deliver_or_expire_single_command(
    store: &DeviceStore,
    device_id: DeviceId,
    command_id: &str,
) -> Result<Option<SignedRemoteCommand>, ApiError> {
    let effective = agent_details::effective_capabilities(store, device_id).await?;
    let now = Utc::now();
    match store {
        DeviceStore::Postgres(pool) => {
            let mut tx = pool.begin().await.map_err(|_| ApiError::Internal)?;
            let row = sqlx::query(
                "SELECT envelope FROM device_commands WHERE command_id = $1 AND device_id = $2 FOR UPDATE",
            )
            .bind(command_id)
            .bind(device_id.as_uuid())
            .fetch_optional(&mut *tx)
            .await
            .map_err(|_| ApiError::Internal)?;
            let Some(row) = row else {
                return Ok(None);
            };
            let mut env: sqlx::types::Json<SignedRemoteCommand> =
                row.try_get("envelope").map_err(|_| ApiError::Internal)?;
            let Some((changed, deliverable)) =
                evaluate_delivery_transition(&mut env.0, now, |kind| {
                    effective.allows(kind.required_capability())
                })
            else {
                return Ok(None);
            };
            if changed {
                sqlx::query(
                    "UPDATE device_commands SET envelope = $3, lifecycle = $4, updated_at = $5 WHERE command_id = $1 AND device_id = $2",
                )
                .bind(command_id)
                .bind(device_id.as_uuid())
                .bind(sqlx::types::Json(&env.0))
                .bind(lifecycle_as_str(env.0.lifecycle))
                .bind(env.0.updated_at)
                .execute(&mut *tx)
                .await
                .map_err(|_| ApiError::Internal)?;
            }
            tx.commit().await.map_err(|_| ApiError::Internal)?;
            Ok(deliverable.then_some(env.0))
        }
        DeviceStore::Memory(mem) => {
            let mut guard = mem.write().await;
            let Some(list) = guard.commands.get_mut(&device_id) else {
                return Ok(None);
            };
            let Some(item) = list.iter_mut().find(|c| c.payload.command_id == command_id) else {
                return Ok(None);
            };
            let Some((_, deliverable)) = evaluate_delivery_transition(item, now, |kind| {
                effective.allows(kind.required_capability())
            }) else {
                return Ok(None);
            };
            Ok(deliverable.then(|| item.clone()))
        }
    }
}

/// Evaluates whether a queued/delivered command should be expired, marked delivered, or skipped.
///
/// Returns `Some((changed, deliverable))`, or `None` when the command is already running/terminal.
fn evaluate_delivery_transition(
    command: &mut SignedRemoteCommand,
    now: DateTime<Utc>,
    allowed: impl FnOnce(RemoteCommandKind) -> bool,
) -> Option<(bool, bool)> {
    if !matches!(
        command.lifecycle,
        CommandLifecycle::Queued | CommandLifecycle::Delivered
    ) {
        return None;
    }
    if command.payload.expires_at <= now {
        command.lifecycle = CommandLifecycle::Expired;
        command.executed_at.get_or_insert(now);
        command.updated_at = now;
        return Some((true, false));
    }
    if !allowed(command.payload.kind) {
        return Some((false, false));
    }
    let mut changed = false;
    if command.delivered_at.is_none() {
        command.delivered_at = Some(now);
        changed = true;
    }
    if command.lifecycle == CommandLifecycle::Queued {
        command.lifecycle = CommandLifecycle::Delivered;
        command.updated_at = now;
        changed = true;
    }
    Some((changed, true))
}

const fn is_terminal(lifecycle: CommandLifecycle) -> bool {
    matches!(
        lifecycle,
        CommandLifecycle::Succeeded | CommandLifecycle::Failed | CommandLifecycle::Expired
    )
}

/// Loads queued/pending non-expired commands for delivery during device `/api/v1/sync` or stream connect.
///
/// Transitions expired commands to [`CommandLifecycle::Expired`] and stamps `delivered_at`
/// and [`CommandLifecycle::Delivered`] on unexpired commands.
///
/// # Errors
///
/// Returns [`ApiError`] if database lookup or update fails.
pub(crate) async fn load_pending_commands(
    store: &DeviceStore,
    device_id: DeviceId,
) -> Result<Vec<SignedRemoteCommand>, ApiError> {
    let now = Utc::now();
    match store {
        DeviceStore::Postgres(pool) => {
            let mut tx = pool.begin().await.map_err(|_| ApiError::Internal)?;
            let rows = sqlx::query(
                "SELECT command_id, envelope FROM device_commands WHERE device_id = $1 AND lifecycle IN ('queued', 'delivered') ORDER BY sequence ASC FOR UPDATE",
            )
            .bind(device_id.as_uuid())
            .fetch_all(&mut *tx)
            .await
            .map_err(|_| ApiError::Internal)?;
            let mut pending = Vec::with_capacity(rows.len());
            for row in rows {
                let command_id: String =
                    row.try_get("command_id").map_err(|_| ApiError::Internal)?;
                let mut env: sqlx::types::Json<SignedRemoteCommand> =
                    row.try_get("envelope").map_err(|_| ApiError::Internal)?;
                if let Some((changed, deliverable)) =
                    evaluate_delivery_transition(&mut env.0, now, |_| true)
                {
                    if changed {
                        sqlx::query(
                            "UPDATE device_commands SET envelope = $3, lifecycle = $4, updated_at = $5 WHERE command_id = $1 AND device_id = $2",
                        )
                        .bind(&command_id)
                        .bind(device_id.as_uuid())
                        .bind(sqlx::types::Json(&env.0))
                        .bind(lifecycle_as_str(env.0.lifecycle))
                        .bind(env.0.updated_at)
                        .execute(&mut *tx)
                        .await
                        .map_err(|_| ApiError::Internal)?;
                    }
                    if deliverable {
                        pending.push(env.0);
                    }
                }
            }
            tx.commit().await.map_err(|_| ApiError::Internal)?;
            Ok(pending)
        }
        DeviceStore::Memory(mem) => {
            let mut guard = mem.write().await;
            let mut pending = Vec::new();
            if let Some(cmds) = guard.commands.get_mut(&device_id) {
                for command in cmds.iter_mut() {
                    if let Some((_, true)) = evaluate_delivery_transition(command, now, |_| true) {
                        pending.push(command.clone());
                    }
                }
            }
            pending.sort_unstable_by_key(|c| c.payload.sequence);
            Ok(pending)
        }
    }
}

async fn lookup_device_hostname(
    store: &DeviceStore,
    device_id: DeviceId,
) -> Result<String, ApiError> {
    match store {
        DeviceStore::Postgres(pool) => {
            let hostname: Option<String> =
                sqlx::query_scalar("SELECT hostname FROM devices WHERE id = $1")
                    .bind(device_id.as_uuid())
                    .fetch_optional(pool)
                    .await
                    .map_err(|_| ApiError::Internal)?;
            hostname.ok_or_else(|| ApiError::NotFound(format!("device {device_id} not found")))
        }
        DeviceStore::Memory(mem) => {
            let guard = mem.read().await;
            guard
                .devices
                .get(&device_id)
                .map(|d| d.record.hostname.clone())
                .ok_or_else(|| ApiError::NotFound(format!("device {device_id} not found")))
        }
    }
}

const fn lifecycle_as_str(lifecycle: CommandLifecycle) -> &'static str {
    match lifecycle {
        CommandLifecycle::Queued => "queued",
        CommandLifecycle::Delivered => "delivered",
        CommandLifecycle::Running => "running",
        CommandLifecycle::Succeeded => "succeeded",
        CommandLifecycle::Failed => "failed",
        CommandLifecycle::Expired => "expired",
    }
}

#[cfg(test)]
mod tests {
    use super::load_pending_commands;
    use crate::{AppState, DeviceStore, admin_auth, build_router};
    use axum::{
        body::Body,
        http::{Request, StatusCode, header},
    };
    use chrono::{Duration as ChronoDuration, Utc};
    use sqlx::Row as _;
    use tower::ServiceExt;
    use uuid::Uuid;
    use zorva_core::{
        AdminRole, CommandExecutionResultRequest, CommandLifecycle, DeviceId, DeviceIdentityKey,
        EnqueueCommandRequest, PasskeyAssertionRequest, PasskeyCredentialRecord, RemoteCommandKind,
        SignedRemoteCommand, SyncResponse, generate_random_b64,
    };

    #[tokio::test]
    #[ignore = "requires a disposable ZORVA_TEST_DATABASE_URL PostgreSQL database"]
    async fn postgres_command_list_distinguishes_missing_and_empty_devices() {
        let url = std::env::var("ZORVA_TEST_DATABASE_URL").expect("test database URL");
        let state = AppState::connect_postgres(&url, None, None, None)
            .await
            .unwrap();
        let app = build_router(state.clone(), &[]);
        let (cookie, csrf) =
            crate::tests::create_test_admin_session(&state, AdminRole::Owner).await;
        let missing = DeviceId::new();
        let existing = DeviceId::new();
        crate::tests::register_test_device(&app, existing, "command-list-postgres").await;
        let list = |id: DeviceId| {
            Request::builder()
                .uri(format!("/api/v1/devices/{id}/commands"))
                .header(header::COOKIE, &cookie)
                .body(Body::empty())
                .unwrap()
        };
        let response = app.clone().oneshot(list(missing)).await.unwrap();
        assert_eq!(response.status(), StatusCode::NOT_FOUND);
        let response = app.clone().oneshot(list(existing)).await.unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        let body = axum::body::to_bytes(response.into_body(), 1_000_000)
            .await
            .unwrap();
        assert_eq!(
            serde_json::from_slice::<Vec<SignedRemoteCommand>>(&body)
                .unwrap()
                .len(),
            0
        );
        let request = EnqueueCommandRequest {
            kind: RemoteCommandKind::Lock,
            expires_in_secs: None,
            wipe_confirm_hostname: None,
            wipe_target_device: None,
            wipe_passkey_assertion: None,
        };
        let response = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri(format!("/api/v1/devices/{existing}/commands"))
                    .header(header::COOKIE, &cookie)
                    .header("x-csrf-token", csrf)
                    .header(header::CONTENT_TYPE, "application/json")
                    .body(Body::from(serde_json::to_vec(&request).unwrap()))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::CREATED);
        let response = app.oneshot(list(existing)).await.unwrap();
        let body = axum::body::to_bytes(response.into_body(), 1_000_000)
            .await
            .unwrap();
        assert_eq!(
            serde_json::from_slice::<Vec<SignedRemoteCommand>>(&body)
                .unwrap()
                .len(),
            1
        );
    }

    #[tokio::test]
    async fn pending_commands_replay_until_terminal_and_expire() {
        let state = AppState::default();
        let app = build_router(state.clone(), &[]);
        let device_id = DeviceId::new();
        let _peer = crate::tests::register_test_device(&app, device_id, "cmd-replay-01").await;
        let (cookie, csrf) =
            crate::tests::create_test_admin_session(&state, AdminRole::Owner).await;
        let request = EnqueueCommandRequest {
            kind: RemoteCommandKind::Lock,
            expires_in_secs: Some(60),
            wipe_confirm_hostname: None,
            wipe_target_device: None,
            wipe_passkey_assertion: None,
        };
        let resp = app
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri(format!("/api/v1/devices/{device_id}/commands"))
                    .header(header::COOKIE, &cookie)
                    .header("x-csrf-token", &csrf)
                    .header(header::CONTENT_TYPE, "application/json")
                    .body(Body::from(
                        serde_json::to_vec(&request).expect("serialize command"),
                    ))
                    .expect("request"),
            )
            .await
            .expect("enqueue");
        assert_eq!(resp.status(), StatusCode::CREATED);

        let first = load_pending_commands(&state.store, device_id)
            .await
            .expect("pending");
        let second = load_pending_commands(&state.store, device_id)
            .await
            .expect("pending");
        assert_eq!(first.len(), 1);
        assert_eq!(second.len(), 1);
        assert_eq!(first[0].payload.command_id, second[0].payload.command_id);

        if let DeviceStore::Memory(mem) = &state.store {
            let mut guard = mem.write().await;
            if let Some(list) = guard.commands.get_mut(&device_id) {
                for command in list {
                    command.payload.expires_at = Utc::now() - ChronoDuration::seconds(1);
                }
            }
        }
        assert_eq!(
            load_pending_commands(&state.store, device_id)
                .await
                .expect("pending")
                .len(),
            0
        );
    }

    #[tokio::test]
    #[expect(
        clippy::too_many_lines,
        reason = "Covers admin auth, wipe double-confirm + passkey re-auth, sync delivery, and result reporting"
    )]
    async fn signed_remote_command_enforces_auth_wipe_reauth_and_delivers_on_sync() {
        let state = AppState::default();
        let app = build_router(state.clone(), &[]);
        let device_id = DeviceId::new();
        let peer = crate::tests::register_test_device(&app, device_id, "cmd-host-01").await;

        // 1. Unauthenticated request must return 401.
        let unauth_req = EnqueueCommandRequest {
            kind: RemoteCommandKind::Lock,
            expires_in_secs: Some(60),
            wipe_confirm_hostname: None,
            wipe_target_device: None,
            wipe_passkey_assertion: None,
        };
        let unauth_resp = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri(format!("/api/v1/devices/{device_id}/commands"))
                    .header("content-type", "application/json")
                    .body(Body::from(serde_json::to_vec(&unauth_req).expect("ser")))
                    .expect("req"),
            )
            .await
            .expect("call");
        assert_eq!(unauth_resp.status(), StatusCode::UNAUTHORIZED);

        // 2. Create authenticated owner admin session + passkey + fresh challenge.
        let (cookie, csrf) =
            crate::tests::create_test_admin_session(&state, AdminRole::Owner).await;
        let passkey_signer = DeviceIdentityKey::generate(false).expect("key");
        let passkey_id = "cred-wipe-reauth".to_owned();
        let challenge_id = Uuid::new_v4().to_string();
        let challenge_b64 = generate_random_b64(32);
        let sig_b64 = passkey_signer.sign_b64(challenge_b64.as_bytes());
        if let DeviceStore::Memory(mem) = &state.store {
            let mut guard = mem.write().await;
            let admin_id = guard
                .admin_auth
                .users
                .keys()
                .next()
                .copied()
                .expect("admin user");
            guard.admin_auth.passkeys.insert(
                passkey_id.clone(),
                admin_auth::StoredPasskey {
                    user_id: admin_id,
                    record: PasskeyCredentialRecord {
                        credential_id: passkey_id.clone(),
                        label: "wipe-key".to_owned(),
                        public_key_b64: passkey_signer.public_key_b64(),
                        sign_count: 1,
                    },
                },
            );
            guard.admin_auth.challenges.insert(
                challenge_id.clone(),
                admin_auth::StoredChallenge {
                    challenge_b64,
                    user_id: Some(admin_id),
                    expires_at: Utc::now() + ChronoDuration::minutes(5),
                    binding_link_id: None,
                },
            );
        }

        // 3. Wipe without matching hostname or passkey re-auth must fail.
        let bad_wipe = EnqueueCommandRequest {
            kind: RemoteCommandKind::CryptographicWipe,
            expires_in_secs: Some(60),
            wipe_confirm_hostname: Some("wrong-host".to_owned()),
            wipe_target_device: Some("/dev/nvme0n1p3".to_owned()),
            wipe_passkey_assertion: None,
        };
        let bad_resp = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri(format!("/api/v1/devices/{device_id}/commands"))
                    .header("content-type", "application/json")
                    .header(header::COOKIE, &cookie)
                    .header("x-csrf-token", &csrf)
                    .body(Body::from(serde_json::to_vec(&bad_wipe).expect("ser")))
                    .expect("req"),
            )
            .await
            .expect("call");
        assert_eq!(bad_resp.status(), StatusCode::BAD_REQUEST);

        let no_reauth_wipe = EnqueueCommandRequest {
            kind: RemoteCommandKind::CryptographicWipe,
            expires_in_secs: Some(60),
            wipe_confirm_hostname: Some("cmd-host-01".to_owned()),
            wipe_target_device: Some("/dev/nvme0n1p3".to_owned()),
            wipe_passkey_assertion: None,
        };
        let no_reauth_resp = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri(format!("/api/v1/devices/{device_id}/commands"))
                    .header("content-type", "application/json")
                    .header(header::COOKIE, &cookie)
                    .header("x-csrf-token", &csrf)
                    .body(Body::from(
                        serde_json::to_vec(&no_reauth_wipe).expect("ser"),
                    ))
                    .expect("req"),
            )
            .await
            .expect("call");
        assert_eq!(no_reauth_resp.status(), StatusCode::FORBIDDEN);

        // 4. Wipe with double-confirm + fresh passkey re-auth succeeds.
        let ok_wipe = EnqueueCommandRequest {
            kind: RemoteCommandKind::CryptographicWipe,
            expires_in_secs: Some(60),
            wipe_confirm_hostname: Some("cmd-host-01".to_owned()),
            wipe_target_device: Some("/dev/nvme0n1p3".to_owned()),
            wipe_passkey_assertion: Some(PasskeyAssertionRequest {
                challenge_id,
                credential_id: passkey_id,
                signature_b64: sig_b64,
                sign_count: 2,
            }),
        };
        let wipe_resp = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri(format!("/api/v1/devices/{device_id}/commands"))
                    .header("content-type", "application/json")
                    .header(header::COOKIE, &cookie)
                    .header("x-csrf-token", &csrf)
                    .body(Body::from(serde_json::to_vec(&ok_wipe).expect("ser")))
                    .expect("req"),
            )
            .await
            .expect("call");
        assert_eq!(wipe_resp.status(), StatusCode::CREATED);

        // 5. Enqueue RerunChecks and verify sync delivers pending_commands + result reporting works.
        let rerun_req = EnqueueCommandRequest {
            kind: RemoteCommandKind::RerunChecks,
            expires_in_secs: Some(120),
            wipe_confirm_hostname: None,
            wipe_target_device: None,
            wipe_passkey_assertion: None,
        };
        let rerun_resp = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri(format!("/api/v1/devices/{device_id}/commands"))
                    .header("content-type", "application/json")
                    .header(header::COOKIE, &cookie)
                    .header("x-csrf-token", &csrf)
                    .body(Body::from(serde_json::to_vec(&rerun_req).expect("ser")))
                    .expect("req"),
            )
            .await
            .expect("call");
        assert_eq!(rerun_resp.status(), StatusCode::CREATED);
        let bytes = axum::body::to_bytes(rerun_resp.into_body(), 64 * 1024)
            .await
            .expect("body");
        let cmd: SignedRemoteCommand = serde_json::from_slice(&bytes).expect("parse");
        assert!(cmd.payload.issued_by_admin_id.is_some());

        let sync_req = crate::tests::build_test_sync_req(device_id, "cmd-host-01");
        let sync_resp = crate::tests::test_sync(&app, peer, &sync_req).await;
        assert_eq!(sync_resp.status(), StatusCode::OK);
        let parsed_sync: SyncResponse = serde_json::from_slice(
            &axum::body::to_bytes(sync_resp.into_body(), 64 * 1024)
                .await
                .expect("body"),
        )
        .expect("sync parse");
        assert_eq!(parsed_sync.pending_commands.len(), 2);

        let res_req = CommandExecutionResultRequest {
            lifecycle: CommandLifecycle::Succeeded,
            message: Some("re-evaluated 22 checks".to_owned()),
        };
        let res_resp = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri(format!(
                        "/api/v1/devices/{device_id}/commands/{}/result",
                        cmd.payload.command_id
                    ))
                    .header("content-type", "application/json")
                    .body(Body::from(serde_json::to_vec(&res_req).expect("ser")))
                    .expect("req"),
            )
            .await
            .expect("call");
        assert_eq!(res_resp.status(), StatusCode::UNAUTHORIZED);
    }

    async fn read_next_sse_command(
        body: &mut axum::body::Body,
        buffer: &mut String,
    ) -> SignedRemoteCommand {
        use axum::body::HttpBody as _;
        loop {
            if let Some(pos) = buffer.find("\n\n") {
                let frame = buffer[..pos].to_owned();
                buffer.drain(..pos + 2);
                let mut data_lines = Vec::new();
                for line in frame.lines() {
                    if let Some(rest) = line.strip_prefix("data:") {
                        data_lines.push(rest.trim_start());
                    }
                }
                if !data_lines.is_empty() {
                    let payload = data_lines.join("\n");
                    return serde_json::from_str(&payload).expect("valid SSE command JSON");
                }
                continue;
            }
            let frame = tokio::time::timeout(
                std::time::Duration::from_secs(5),
                std::future::poll_fn(|cx| std::pin::Pin::new(&mut *body).poll_frame(cx)),
            )
            .await
            .expect("SSE frame arrived before timeout")
            .expect("SSE stream ended unexpectedly")
            .expect("SSE body chunk error");
            if let Ok(bytes) = frame.into_data() {
                buffer.push_str(std::str::from_utf8(&bytes).expect("utf-8 SSE chunk"));
            }
        }
    }

    async fn expire_stored_command(state: &AppState, device_id: DeviceId, command_id: &str) {
        let past = Utc::now() - ChronoDuration::seconds(5);
        match &state.store {
            DeviceStore::Postgres(pool) => {
                let row = sqlx::query(
                    "SELECT envelope FROM device_commands WHERE command_id = $1 AND device_id = $2",
                )
                .bind(command_id)
                .bind(device_id.as_uuid())
                .fetch_one(pool)
                .await
                .expect("load stored command");
                let mut env: sqlx::types::Json<SignedRemoteCommand> =
                    row.try_get("envelope").expect("decode envelope");
                env.0.payload.expires_at = past;
                sqlx::query(
                    "UPDATE device_commands SET envelope = $3 WHERE command_id = $1 AND device_id = $2",
                )
                .bind(command_id)
                .bind(device_id.as_uuid())
                .bind(sqlx::types::Json(&env.0))
                .execute(pool)
                .await
                .expect("expire stored command");
            }
            DeviceStore::Memory(mem) => {
                let mut guard = mem.write().await;
                if let Some(list) = guard.commands.get_mut(&device_id)
                    && let Some(item) = list.iter_mut().find(|c| c.payload.command_id == command_id)
                {
                    item.payload.expires_at = past;
                }
            }
        }
    }

    async fn enqueue_test_command(
        app: &axum::Router,
        device_id: DeviceId,
        cookie: &str,
        csrf: &str,
        kind: RemoteCommandKind,
    ) -> SignedRemoteCommand {
        let req = EnqueueCommandRequest {
            kind,
            expires_in_secs: Some(120),
            wipe_confirm_hostname: None,
            wipe_target_device: None,
            wipe_passkey_assertion: None,
        };
        let resp = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri(format!("/api/v1/devices/{device_id}/commands"))
                    .header(header::COOKIE, cookie)
                    .header("x-csrf-token", csrf)
                    .header(header::CONTENT_TYPE, "application/json")
                    .body(Body::from(serde_json::to_vec(&req).expect("ser")))
                    .expect("req"),
            )
            .await
            .expect("enqueue");
        assert_eq!(resp.status(), StatusCode::CREATED);
        let bytes = axum::body::to_bytes(resp.into_body(), 64 * 1024)
            .await
            .expect("body");
        serde_json::from_slice(&bytes).expect("parse command")
    }

    async fn open_command_stream(
        app: &axum::Router,
        device_id: DeviceId,
        peer: axum::extract::ConnectInfo<crate::tls::TlsPeer>,
    ) -> axum::http::Response<Body> {
        let mut req = Request::builder()
            .method("GET")
            .uri(format!("/api/v1/devices/{device_id}/commands/stream"))
            .body(Body::empty())
            .expect("req");
        req.extensions_mut().insert(peer);
        app.clone().oneshot(req).await.expect("stream")
    }

    #[expect(
        clippy::too_many_lines,
        reason = "Verifies live push, reconnect replay, TTL expiry, and audit timestamps end-to-end"
    )]
    async fn exercise_command_stream_lifecycle(state: AppState) {
        let app = build_router(state.clone(), &[]);
        let device_id = DeviceId::new();
        let other_id = DeviceId::new();
        let peer = crate::tests::register_test_device(&app, device_id, "stream-host-01").await;
        let other_peer = crate::tests::register_test_device(&app, other_id, "stream-host-02").await;
        let (cookie, csrf) =
            crate::tests::create_test_admin_session(&state, AdminRole::Owner).await;

        // 1. Stream rejects missing or mismatched mTLS certificates.
        let no_cert = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri(format!("/api/v1/devices/{device_id}/commands/stream"))
                    .body(Body::empty())
                    .expect("req"),
            )
            .await
            .expect("call");
        assert_eq!(no_cert.status(), StatusCode::UNAUTHORIZED);
        let wrong_cert = open_command_stream(&app, device_id, other_peer).await;
        assert_eq!(wrong_cert.status(), StatusCode::FORBIDDEN);

        // 2. Queue two commands while device is offline and expire the second one.
        let offline_cmd =
            enqueue_test_command(&app, device_id, &cookie, &csrf, RemoteCommandKind::Lock).await;
        assert_eq!(offline_cmd.lifecycle, CommandLifecycle::Queued);
        assert!(offline_cmd.delivered_at.is_none());
        assert!(offline_cmd.accepted_at.is_none());
        assert!(offline_cmd.executed_at.is_none());

        let expired_cmd =
            enqueue_test_command(&app, device_id, &cookie, &csrf, RemoteCommandKind::Reboot).await;
        expire_stored_command(&state, device_id, &expired_cmd.payload.command_id).await;

        // 3. Connect persistent stream: offline command replays with delivered_at stamped,
        //    expired command is skipped and transitioned to Expired.
        let resp = open_command_stream(&app, device_id, peer.clone()).await;
        assert_eq!(resp.status(), StatusCode::OK);
        let mut body = resp.into_body();
        let mut buf = String::new();
        let replayed = read_next_sse_command(&mut body, &mut buf).await;
        assert_eq!(replayed.payload.command_id, offline_cmd.payload.command_id);
        assert_eq!(replayed.lifecycle, CommandLifecycle::Delivered);
        assert!(replayed.delivered_at.is_some());
        assert!(replayed.accepted_at.is_none());
        assert!(replayed.executed_at.is_none());

        // 4. Enqueue a live command while stream is open and verify immediate push delivery.
        let live_cmd = enqueue_test_command(
            &app,
            device_id,
            &cookie,
            &csrf,
            RemoteCommandKind::RerunChecks,
        )
        .await;
        let pushed = read_next_sse_command(&mut body, &mut buf).await;
        assert_eq!(pushed.payload.command_id, live_cmd.payload.command_id);
        assert_eq!(pushed.lifecycle, CommandLifecycle::Delivered);
        assert!(pushed.delivered_at.is_some());

        // 5. Acknowledge live command and verify accepted_at audit timestamp.
        let mut ack_req = Request::builder()
            .method("POST")
            .uri(format!(
                "/api/v1/devices/{device_id}/commands/{}/ack",
                live_cmd.payload.command_id
            ))
            .body(Body::empty())
            .expect("req");
        ack_req.extensions_mut().insert(peer.clone());
        let ack_resp = app.clone().oneshot(ack_req).await.expect("ack");
        assert_eq!(ack_resp.status(), StatusCode::OK);
        let acked: SignedRemoteCommand = serde_json::from_slice(
            &axum::body::to_bytes(ack_resp.into_body(), 64 * 1024)
                .await
                .expect("body"),
        )
        .expect("acked");
        assert_eq!(acked.lifecycle, CommandLifecycle::Delivered);
        assert!(acked.delivered_at.is_some());
        assert!(acked.accepted_at.is_some());
        assert!(acked.executed_at.is_none());

        // 6. Report execution success and verify executed_at audit timestamp.
        let result_body = CommandExecutionResultRequest {
            lifecycle: CommandLifecycle::Succeeded,
            message: Some("checks completed".to_owned()),
        };
        let mut result_req = Request::builder()
            .method("POST")
            .uri(format!(
                "/api/v1/devices/{device_id}/commands/{}/result",
                live_cmd.payload.command_id
            ))
            .header(header::CONTENT_TYPE, "application/json")
            .body(Body::from(serde_json::to_vec(&result_body).expect("ser")))
            .expect("req");
        result_req.extensions_mut().insert(peer.clone());
        let result_resp = app.clone().oneshot(result_req).await.expect("result");
        assert_eq!(result_resp.status(), StatusCode::OK);
        let finished: SignedRemoteCommand = serde_json::from_slice(
            &axum::body::to_bytes(result_resp.into_body(), 64 * 1024)
                .await
                .expect("body"),
        )
        .expect("finished");
        assert_eq!(finished.lifecycle, CommandLifecycle::Succeeded);
        assert!(finished.delivered_at.is_some());
        assert!(finished.accepted_at.is_some());
        assert!(finished.executed_at.is_some());

        // 7. Close and reconnect stream: non-terminal offline_cmd replays, terminal live_cmd
        //    and expired_cmd do not.
        drop(body);
        let reconnect_resp = open_command_stream(&app, device_id, peer).await;
        assert_eq!(reconnect_resp.status(), StatusCode::OK);
        let mut reconnect_body = reconnect_resp.into_body();
        let mut reconnect_buf = String::new();
        let second_replay = read_next_sse_command(&mut reconnect_body, &mut reconnect_buf).await;
        assert_eq!(
            second_replay.payload.command_id,
            offline_cmd.payload.command_id
        );
        drop(reconnect_body);

        // 8. Admin list confirms persisted audit states and timestamps for all three commands.
        let list_resp = app
            .oneshot(
                Request::builder()
                    .uri(format!("/api/v1/devices/{device_id}/commands"))
                    .header(header::COOKIE, &cookie)
                    .body(Body::empty())
                    .expect("req"),
            )
            .await
            .expect("list");
        assert_eq!(list_resp.status(), StatusCode::OK);
        let listed: Vec<SignedRemoteCommand> = serde_json::from_slice(
            &axum::body::to_bytes(list_resp.into_body(), 128 * 1024)
                .await
                .expect("body"),
        )
        .expect("listed");
        let by_id: std::collections::HashMap<_, _> = listed
            .into_iter()
            .map(|c| (c.payload.command_id.clone(), c))
            .collect();
        let expired_record = by_id
            .get(&expired_cmd.payload.command_id)
            .expect("expired command persisted");
        assert_eq!(expired_record.lifecycle, CommandLifecycle::Expired);
        assert!(expired_record.executed_at.is_some());

        let finished_record = by_id
            .get(&live_cmd.payload.command_id)
            .expect("live command persisted");
        assert_eq!(finished_record.lifecycle, CommandLifecycle::Succeeded);
        assert!(finished_record.delivered_at.is_some());
        assert!(finished_record.accepted_at.is_some());
        assert!(finished_record.executed_at.is_some());
    }

    #[tokio::test]
    async fn memory_command_stream_live_delivery_reconnect_replay_ttl_and_timestamps() {
        exercise_command_stream_lifecycle(AppState::default()).await;
    }

    #[tokio::test]
    #[ignore = "requires a disposable ZORVA_TEST_DATABASE_URL PostgreSQL database"]
    async fn postgres_command_stream_live_delivery_reconnect_replay_ttl_and_timestamps() {
        let url = std::env::var("ZORVA_TEST_DATABASE_URL").expect("test database URL");
        let state = AppState::connect_postgres(&url, None, None, None)
            .await
            .expect("connect postgres");
        exercise_command_stream_lifecycle(state).await;
    }
}
