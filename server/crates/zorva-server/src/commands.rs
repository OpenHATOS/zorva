use crate::{
    ApiError, AppState, DeviceStore, admin_auth, agent_details, parse_device_id,
    require_device_tls_identity, tls::TlsPeer,
};
use axum::{
    Extension, Json,
    extract::{ConnectInfo, Path, State},
    http::StatusCode,
};
use chrono::{Duration as ChronoDuration, Utc};
use sqlx::Row;
use uuid::Uuid;
use zorva_core::{
    AdminSessionInfo, CommandExecutionResultRequest, CommandLifecycle, DeviceId,
    EnqueueCommandRequest, RemoteCommandKind, RemoteCommandPayload, SignedRemoteCommand,
    sign_remote_command,
};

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
    Path(id): Path<String>,
    Json(req): Json<EnqueueCommandRequest>,
) -> Result<(StatusCode, Json<SignedRemoteCommand>), ApiError> {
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

    let now = Utc::now();
    let ttl = req.expires_in_secs.unwrap_or(300).clamp(30, 86_400);
    let cmd_id = Uuid::new_v4().to_string();
    let payload = |sequence| RemoteCommandPayload {
        command_id: cmd_id.clone(),
        device_id,
        kind: req.kind,
        sequence,
        issued_at: now,
        expires_at: now + ChronoDuration::seconds(ttl),
        wipe_target_device: req.wipe_target_device.clone(),
        issued_by_admin_id: Some(session.user.id.to_string()),
    };

    let active_key = {
        let guard = state.signing_keys.read().await;
        guard.last().cloned().ok_or(ApiError::Internal)?
    };
    let sign = |sequence| {
        sign_remote_command(&active_key, payload(sequence))
            .map_err(|err| ApiError::BadRequest(format!("failed to sign remote command: {err}")))
    };
    let signed = match &state.store {
        DeviceStore::Postgres(pool) => enqueue_postgres(pool, device_id, sign).await?,
        DeviceStore::Memory(mem) => {
            let mut guard = mem.write().await;
            let commands = guard.commands.entry(device_id).or_default();
            let sequence = commands
                .iter()
                .map(|c| c.payload.sequence)
                .max()
                .unwrap_or_default()
                + 1;
            let signed = sign(sequence)?;
            commands.push(signed.clone());
            signed
        }
    };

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

async fn enqueue_postgres(
    pool: &sqlx::PgPool,
    device_id: zorva_core::DeviceId,
    sign: impl FnOnce(u64) -> Result<SignedRemoteCommand, ApiError>,
) -> Result<SignedRemoteCommand, ApiError> {
    let mut tx = pool.begin().await.map_err(|_| ApiError::Internal)?;
    // Serialize sequence assignment and insertion for this device.
    sqlx::query("SELECT id FROM devices WHERE id = $1 FOR UPDATE")
        .bind(device_id.as_uuid())
        .fetch_optional(&mut *tx)
        .await
        .map_err(|_| ApiError::Internal)?
        .ok_or_else(|| ApiError::NotFound(format!("device {device_id} not found")))?;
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
        "INSERT INTO device_commands (command_id, device_id, sequence, envelope, lifecycle, updated_at) VALUES ($1, $2, $3, $4, $5, $6)",
    )
    .bind(&signed.payload.command_id)
    .bind(device_id.as_uuid())
    .bind(sequence)
    .bind(sqlx::types::Json(&signed))
    .bind(lifecycle_as_str(signed.lifecycle))
    .bind(signed.updated_at)
    .execute(&mut *tx)
    .await
    .map_err(|err| {
        tracing::error!(%err, %device_id, "failed to enqueue remote command");
        ApiError::Internal
    })?;
    tx.commit().await.map_err(|_| ApiError::Internal)?;
    Ok(signed)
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
            env.0.lifecycle = req.lifecycle;
            env.0.result_message = req.message;
            env.0.updated_at = now;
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
            item.lifecycle = req.lifecycle;
            item.result_message = req.message;
            item.updated_at = now;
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

const fn is_terminal(lifecycle: CommandLifecycle) -> bool {
    matches!(
        lifecycle,
        CommandLifecycle::Succeeded | CommandLifecycle::Failed | CommandLifecycle::Expired
    )
}

/// Loads queued/pending non-expired commands for delivery during device `/api/v1/sync`.
///
/// # Errors
///
/// Returns [`ApiError`] if database lookup fails.
pub(crate) async fn load_pending_commands(
    store: &DeviceStore,
    device_id: DeviceId,
) -> Result<Vec<SignedRemoteCommand>, ApiError> {
    let now = Utc::now();
    match store {
        DeviceStore::Postgres(pool) => {
            let rows = sqlx::query(
                "SELECT envelope FROM device_commands WHERE device_id = $1 AND lifecycle IN ('queued', 'delivered') ORDER BY sequence ASC",
            )
            .bind(device_id.as_uuid())
            .fetch_all(pool)
            .await
            .map_err(|_| ApiError::Internal)?;
            let mut pending = Vec::with_capacity(rows.len());
            for row in rows {
                let env: sqlx::types::Json<SignedRemoteCommand> =
                    row.try_get("envelope").map_err(|_| ApiError::Internal)?;
                if env.0.payload.expires_at > now {
                    pending.push(env.0);
                }
            }
            Ok(pending)
        }
        DeviceStore::Memory(mem) => {
            let guard = mem.read().await;
            let list = guard.commands.get(&device_id).map_or_default(|cmds| {
                cmds.iter()
                    .filter(|c| {
                        matches!(
                            c.lifecycle,
                            CommandLifecycle::Queued | CommandLifecycle::Delivered
                        ) && c.payload.expires_at > now
                    })
                    .cloned()
                    .collect()
            });
            Ok(list)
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
}
