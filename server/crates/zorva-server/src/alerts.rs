use crate::{ApiError, AppState, DeviceStore, fleet};
use axum::{
    Extension, Json,
    extract::{Path, State},
    http::StatusCode,
};
use chrono::{DateTime, Timelike, Utc};
use sqlx::Row;
use std::collections::HashMap;
use std::time::Duration;
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::net::TcpStream;
use uuid::Uuid;
use zorva_core::{
    AdminSessionInfo, AlertChannelKind, AlertChannelView, AlertEventKind, AlertPayload,
    CreateAlertChannelRequest, is_in_quiet_hours, open_recovery_key, seal_recovery_key,
    should_deduplicate, sign_webhook_hmac_sha256,
};

#[derive(Debug, Clone)]
pub(crate) struct StoredAlertChannel {
    pub view: AlertChannelView,
    pub sealed_secret: Option<String>,
}

#[derive(Debug, Clone, serde::Serialize, utoipa::ToSchema)]
pub(crate) struct AlertDeliveryRecord {
    pub delivery_id: String,
    pub channel_id: String,
    pub dedup_key: String,
    pub status: String,
    pub attempts: u8,
}

#[derive(Debug, Default)]
pub(crate) struct MemoryAlertsState {
    pub channels: HashMap<String, StoredAlertChannel>,
    pub dedup_cache: HashMap<(String, String), DateTime<Utc>>,
    pub deliveries: Vec<AlertDeliveryRecord>,
    pub digests: Vec<crate::alert_digest::QueuedAlert>,
    pub scheduled: HashMap<String, crate::alert_schedule::ScheduledAlert>,
}

/// Lists recent alert delivery attempts (admin-only).
///
/// # Errors
///
/// Returns [`ApiError`] if persistence lookup fails.
#[utoipa::path(get, path = "/api/v1/alerts/deliveries", security(("admin_session" = [])), responses(
    (status = 200, description = "Up to 1,000 recent event-triggered alert delivery results, newest first", body = [AlertDeliveryRecord]),
    (status = 401, description = "Missing administrator session"),
    (status = 403, description = "Insufficient role"),
    (status = 500, description = "Database failure")
))]
pub(crate) async fn list_deliveries(
    State(state): State<AppState>,
    Extension(_session): Extension<AdminSessionInfo>,
    Extension(tenant): Extension<crate::tenancy::TenantContext>,
) -> Result<Json<Vec<AlertDeliveryRecord>>, ApiError> {
    match &state.store {
        DeviceStore::Memory(mem) => {
            let guard = mem.read().await;
            Ok(Json(
                guard
                    .alerts
                    .deliveries
                    .iter()
                    .rev()
                    .filter(|d| {
                        guard.tenancy.alert_delivery_tenant(&d.delivery_id) == tenant.tenant_id
                    })
                    .take(1000)
                    .cloned()
                    .collect(),
            ))
        }
        DeviceStore::Postgres(pool) => {
            let rows = sqlx::query("SELECT delivery_id, channel_id, dedup_key, status, attempts FROM alert_deliveries WHERE tenant_id = $1 ORDER BY delivered_at DESC, delivery_id DESC LIMIT 1000")
                .bind(tenant.tenant_id)
                .fetch_all(pool).await.map_err(|_| ApiError::Internal)?;
            let deliveries = rows
                .into_iter()
                .map(|row| {
                    let attempts: i16 = row.try_get("attempts").map_err(|_| ApiError::Internal)?;
                    Ok(AlertDeliveryRecord {
                        delivery_id: row.try_get("delivery_id").map_err(|_| ApiError::Internal)?,
                        channel_id: row.try_get("channel_id").map_err(|_| ApiError::Internal)?,
                        dedup_key: row.try_get("dedup_key").map_err(|_| ApiError::Internal)?,
                        status: row.try_get("status").map_err(|_| ApiError::Internal)?,
                        attempts: u8::try_from(attempts).map_err(|_| ApiError::Internal)?,
                    })
                })
                .collect::<Result<Vec<_>, ApiError>>()?;
            Ok(Json(deliveries))
        }
    }
}

/// Lists configured administrator alert channels (admin-only, secrets never returned).
///
/// # Errors
///
/// Returns [`ApiError`] if database lookup fails.
#[utoipa::path(get, path = "/api/v1/alerts/channels", security(("admin_session" = [])), responses(
    (status = 200, description = "Configured channels without secrets", body = [crate::api_schema::AlertChannelSchema]),
    (status = 401, description = "Missing administrator session"),
    (status = 403, description = "Insufficient role"),
    (status = 500, description = "Database failure")
))]
pub(crate) async fn list_channels(
    State(state): State<AppState>,
    Extension(_session): Extension<AdminSessionInfo>,
    Extension(tenant): Extension<crate::tenancy::TenantContext>,
) -> Result<Json<Vec<AlertChannelView>>, ApiError> {
    let channels = load_tenant_channels(&state.store, tenant.tenant_id).await?;
    Ok(Json(channels.into_iter().map(|c| c.view).collect()))
}

/// Registers a new alert channel (`smtp`, `ntfy`, or `webhook`), encrypting any secret at rest.
///
/// # Errors
///
/// Returns [`ApiError`] if input is invalid or persistence fails.
#[utoipa::path(post, path = "/api/v1/alerts/channels", security(("admin_session" = [])),
    params(("x-csrf-token" = String, Header, description = "Session CSRF token")),
    request_body = crate::api_schema::CreateAlertChannelSchema,
    responses(
        (status = 201, description = "Channel created", body = crate::api_schema::AlertChannelSchema),
        (status = 400, description = "Invalid channel"),
        (status = 401, description = "Missing administrator session"),
        (status = 403, description = "Insufficient role or invalid CSRF token"),
        (status = 500, description = "Database failure")
    )
)]
pub(crate) async fn create_channel(
    State(state): State<AppState>,
    Extension(session): Extension<AdminSessionInfo>,
    Extension(tenant): Extension<crate::tenancy::TenantContext>,
    Json(req): Json<CreateAlertChannelRequest>,
) -> Result<(StatusCode, Json<AlertChannelView>), ApiError> {
    if req.name.trim().is_empty() || req.target.trim().is_empty() {
        return Err(ApiError::BadRequest(
            "alert channel name and target must not be empty".to_owned(),
        ));
    }
    if req.kind == AlertChannelKind::Smtp
        && req
            .recipient
            .as_deref()
            .is_none_or(|r| r.trim().is_empty() || !r.contains('@'))
    {
        return Err(ApiError::BadRequest(
            "SMTP alert channel requires a valid recipient email".to_owned(),
        ));
    }

    let sealed_secret = req
        .secret
        .as_deref()
        .filter(|s| !s.is_empty())
        .map(|raw| seal_recovery_key(&state.escrow_master_key, b"alert-channel", raw))
        .transpose()
        .map_err(|_| ApiError::Internal)?;

    let now = Utc::now();
    let view = AlertChannelView {
        channel_id: Uuid::new_v4().to_string(),
        name: req.name.trim().to_owned(),
        kind: req.kind,
        target: req.target.trim().to_owned(),
        recipient: req.recipient.map(|r| r.trim().to_owned()),
        has_secret: sealed_secret.is_some(),
        event_filters: req.event_filters,
        daily_digest: req.daily_digest,
        quiet_start_hour: req.quiet_start_hour.map(|h| h.min(23)),
        quiet_end_hour: req.quiet_end_hour.map(|h| h.min(23)),
        dedup_window_secs: req.dedup_window_secs.unwrap_or(3600).max(0),
        enabled: true,
        created_at: now,
    };

    match &state.store {
        DeviceStore::Postgres(pool) => {
            sqlx::query(
                "INSERT INTO alert_channels (channel_id, tenant_id, name, kind, target, recipient, sealed_secret, event_filters, daily_digest, quiet_start_hour, quiet_end_hour, dedup_window_secs, enabled, created_at) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14)",
            )
            .bind(&view.channel_id)
            .bind(tenant.tenant_id)
            .bind(&view.name)
            .bind(kind_as_str(view.kind))
            .bind(&view.target)
            .bind(&view.recipient)
            .bind(&sealed_secret)
            .bind(sqlx::types::Json(&view.event_filters))
            .bind(view.daily_digest)
            .bind(view.quiet_start_hour.map(i16::from))
            .bind(view.quiet_end_hour.map(i16::from))
            .bind(i32::try_from(view.dedup_window_secs).unwrap_or(3600))
            .bind(view.enabled)
            .bind(view.created_at)
            .execute(pool)
            .await
            .map_err(|_| ApiError::Internal)?;
        }
        DeviceStore::Memory(mem) => {
            let mut guard = mem.write().await;
            guard
                .tenancy
                .alert_channel_tenants
                .insert(view.channel_id.clone(), tenant.tenant_id);
            guard.alerts.channels.insert(
                view.channel_id.clone(),
                StoredAlertChannel {
                    view: view.clone(),
                    sealed_secret,
                },
            );
        }
    }

    fleet::record_fleet_audit(
        &state.store,
        None,
        "alert_channel",
        &session.user.email,
        &format!("created {:?} alert channel {}", view.kind, view.name),
    )
    .await;

    Ok((StatusCode::CREATED, Json(view)))
}

/// Deletes an alert channel (admin-only).
///
/// # Errors
///
/// Returns [`ApiError`] if not found or persistence fails.
#[utoipa::path(delete, path = "/api/v1/alerts/channels/{channel_id}", security(("admin_session" = [])),
    params(("channel_id" = String, Path, description = "Channel identifier"), ("x-csrf-token" = String, Header, description = "Session CSRF token")),
    responses(
        (status = 204, description = "Channel deleted"),
        (status = 401, description = "Missing administrator session"),
        (status = 403, description = "Insufficient role or invalid CSRF token"),
        (status = 404, description = "Channel not found"),
        (status = 500, description = "Database failure")
    )
)]
pub(crate) async fn delete_channel(
    State(state): State<AppState>,
    Extension(session): Extension<AdminSessionInfo>,
    Path(channel_id): Path<String>,
) -> Result<StatusCode, ApiError> {
    match &state.store {
        DeviceStore::Postgres(pool) => {
            let res = sqlx::query("DELETE FROM alert_channels WHERE channel_id = $1")
                .bind(&channel_id)
                .execute(pool)
                .await
                .map_err(|_| ApiError::Internal)?;
            if res.rows_affected() == 0 {
                return Err(ApiError::NotFound(format!(
                    "alert channel {channel_id} not found"
                )));
            }
        }
        DeviceStore::Memory(mem) => {
            let mut guard = mem.write().await;
            if guard.alerts.channels.remove(&channel_id).is_none() {
                return Err(ApiError::NotFound(format!(
                    "alert channel {channel_id} not found"
                )));
            }
            guard
                .alerts
                .digests
                .retain(|item| item.channel_id != channel_id);
        }
    }

    fleet::record_fleet_audit(
        &state.store,
        None,
        "alert_channel",
        &session.user.email,
        &format!("deleted alert channel {channel_id}"),
    )
    .await;

    Ok(StatusCode::NO_CONTENT)
}

/// Sends a test notification immediately through a specific alert channel (admin-only).
///
/// # Errors
///
/// Returns [`ApiError`] if the channel does not exist or delivery fails.
#[utoipa::path(post, path = "/api/v1/alerts/channels/{channel_id}/test", security(("admin_session" = [])),
    params(("channel_id" = String, Path, description = "Channel identifier"), ("x-csrf-token" = String, Header, description = "Session CSRF token")),
    responses(
        (status = 200, description = "Test alert delivered", body = crate::api_schema::AlertTestResultSchema),
        (status = 400, description = "Delivery failed"),
        (status = 401, description = "Missing administrator session"),
        (status = 403, description = "Insufficient role or invalid CSRF token"),
        (status = 404, description = "Channel not found"),
        (status = 500, description = "Database failure")
    )
)]
pub(crate) async fn test_channel(
    State(state): State<AppState>,
    Extension(session): Extension<AdminSessionInfo>,
    Path(channel_id): Path<String>,
) -> Result<Json<serde_json::Value>, ApiError> {
    let channels = load_all_channels(&state.store).await?;
    let ch = channels
        .into_iter()
        .find(|c| c.view.channel_id == channel_id)
        .ok_or_else(|| ApiError::NotFound(format!("alert channel {channel_id} not found")))?;

    let payload = AlertPayload {
        event_id: Uuid::new_v4().to_string(),
        event_kind: AlertEventKind::TestAlert,
        title: "OpenHATOS MDM Test Alert".to_owned(),
        message: format!("Test notification triggered by {}", session.user.email),
        device_id: None,
        dedup_key: format!("test:{}", Uuid::new_v4()),
        occurred_at: Utc::now(),
    };

    deliver_to_channel(&ch, &state.escrow_master_key, &payload)
        .await
        .map_err(|err| ApiError::BadRequest(format!("alert test delivery failed: {err}")))?;

    Ok(Json(serde_json::json!({
        "status": "delivered",
        "channel_id": channel_id,
        "event_id": payload.event_id,
    })))
}

/// Non-blocking background alert dispatcher (never blocks `/api/v1/sync`).
pub(crate) fn dispatch_alert_background(
    store: DeviceStore,
    master_key: [u8; 32],
    payload: AlertPayload,
) {
    tokio::spawn(async move {
        if let Err(err) = dispatch_alert_now(&store, &master_key, &payload).await {
            tracing::warn!(%err, event_id = %payload.event_id, "alert dispatch encountered errors");
        }
    });
}

/// Builds alerts for newly failed high-severity checks and newly suspended enforcement.
fn check_transition_alerts(
    device_id: zorva_core::DeviceId,
    transitions: &[crate::checks_store::CheckTransition],
    catalog: &std::collections::BTreeMap<zorva_core::CheckId, zorva_core::CheckDefinition>,
    excepted: &std::collections::BTreeSet<zorva_core::CheckId>,
    now: DateTime<Utc>,
) -> Vec<AlertPayload> {
    use zorva_core::{CheckMode, CheckStatus, EnforcementOutcome, Severity};
    let mut alerts = Vec::new();
    for transition in transitions {
        let result = &transition.result;
        if result.mode == CheckMode::Off {
            continue;
        }
        let severity = catalog
            .get(&result.check_id)
            .map(|definition| definition.severity);
        if result.status == CheckStatus::Fail
            && transition.previous_status != Some(CheckStatus::Fail)
            && !excepted.contains(&result.check_id)
            && matches!(severity, Some(Severity::Critical | Severity::High))
        {
            alerts.push(AlertPayload {
                event_id: Uuid::new_v4().to_string(),
                event_kind: AlertEventKind::CriticalHighCheckFailed,
                title: "Critical or high security check failed".to_owned(),
                message: format!(
                    "Device {device_id}: {} failed: {}",
                    result.check_id, result.summary
                ),
                device_id: Some(device_id),
                dedup_key: format!("check_failed:{device_id}:{}", result.check_id),
                occurred_at: now,
            });
        }
        if result.enforcement == EnforcementOutcome::Suspended
            && transition.previous_enforcement != Some(EnforcementOutcome::Suspended)
        {
            alerts.push(AlertPayload {
                event_id: Uuid::new_v4().to_string(),
                event_kind: AlertEventKind::EnforcementCircuitBreakerTripped,
                title: "Check enforcement suspended".to_owned(),
                message: format!(
                    "Device {device_id}: enforcement of {} was suspended",
                    result.check_id
                ),
                device_id: Some(device_id),
                dedup_key: format!("check_suspended:{device_id}:{}", result.check_id),
                occurred_at: now,
            });
        }
    }
    alerts
}

pub(crate) fn dispatch_check_transitions(
    store: &DeviceStore,
    master_key: &[u8; 32],
    device_id: zorva_core::DeviceId,
    transitions: &[crate::checks_store::CheckTransition],
    catalog: &std::collections::BTreeMap<zorva_core::CheckId, zorva_core::CheckDefinition>,
    excepted: &std::collections::BTreeSet<zorva_core::CheckId>,
    now: DateTime<Utc>,
) {
    let payloads = check_transition_alerts(device_id, transitions, catalog, excepted, now);
    if payloads.is_empty() {
        return;
    }
    let store = store.clone();
    let master_key = *master_key;
    tokio::spawn(async move {
        for payload in payloads {
            if let Err(error) = dispatch_alert_now(&store, &master_key, &payload).await {
                tracing::warn!(%error, event_id = %payload.event_id, "check alert dispatch encountered errors");
            }
        }
    });
}

/// Dispatches `payload` across matching channels with dedup, quiet-hours, and retry backoff.
///
/// # Errors
///
/// Returns an error if channel configuration or delivery history cannot be read or stored.
/// Failed sends are recorded and excluded from the returned count.
pub(crate) async fn dispatch_alert_now(
    store: &DeviceStore,
    master_key: &[u8; 32],
    payload: &AlertPayload,
) -> Result<usize, String> {
    Ok(dispatch_alert_detailed(store, master_key, payload, false)
        .await?
        .0)
}

/// Returns the delivery count, whether a channel needs a retry, and whether any channel matched.
#[expect(
    clippy::too_many_lines,
    reason = "dispatch applies channel rules and records each delivery"
)]
pub(crate) async fn dispatch_alert_detailed(
    store: &DeviceStore,
    master_key: &[u8; 32],
    payload: &AlertPayload,
    force_individual: bool,
) -> Result<(usize, bool, bool), String> {
    let target_tenant = if let Some(dev_id) = payload.device_id {
        crate::tenancy::resolve_device_tenant(store, dev_id)
            .await
            .map_err(|_| "failed to resolve device tenant".to_owned())?
            .unwrap_or(crate::tenancy::DEFAULT_TENANT_ID)
    } else {
        crate::tenancy::DEFAULT_TENANT_ID
    };
    let channels = load_tenant_channels(store, target_tenant)
        .await
        .map_err(|_| "failed to load alert channels".to_owned())?;
    let now = Utc::now();
    let hour_utc = u8::try_from(now.hour()).unwrap_or(0);
    let mut delivered = 0_usize;
    let mut pending = false;
    let mut matched = false;

    for ch in channels {
        if !ch.view.enabled {
            continue;
        }
        if !ch.view.event_filters.is_empty() && !ch.view.event_filters.contains(&payload.event_kind)
        {
            continue;
        }
        matched = true;
        let digest = !force_individual
            && ch.view.daily_digest
            && matches!(
                payload.event_kind,
                AlertEventKind::DeviceNonCompliantOrStale
                    | AlertEventKind::ExceptionExpiringSoon
                    | AlertEventKind::CertOrTokenExpiring
            );
        if !digest && is_in_quiet_hours(hour_utc, ch.view.quiet_start_hour, ch.view.quiet_end_hour)
        {
            pending = true;
            continue;
        }

        if ch.view.dedup_window_secs > 0 {
            let last_sent = match store {
                DeviceStore::Memory(mem) => mem.read().await.alerts.dedup_cache
                    .get(&(ch.view.channel_id.clone(), payload.dedup_key.clone())).copied(),
                DeviceStore::Postgres(pool) => sqlx::query_scalar::<_, DateTime<Utc>>(
                    "SELECT delivered_at FROM alert_deliveries WHERE channel_id = $1 AND dedup_key = $2 AND status = 'delivered' ORDER BY delivered_at DESC LIMIT 1"
                ).bind(&ch.view.channel_id).bind(&payload.dedup_key).fetch_optional(pool).await
                    .map_err(|_| "failed to read alert delivery history".to_owned())?,
            };
            if should_deduplicate(last_sent, now, ch.view.dedup_window_secs) {
                continue;
            }
        }

        if digest {
            crate::alert_digest::enqueue(
                store,
                &ch.view.channel_id,
                payload,
                now,
                ch.view.dedup_window_secs,
            )
            .await?;
            continue;
        }

        let mut last_err = None;
        let mut ok = false;
        let mut attempts = 0_u8;
        for attempt in 1..=3_u8 {
            attempts = attempt;
            match deliver_to_channel(&ch, master_key, payload).await {
                Ok(()) => {
                    ok = true;
                    break;
                }
                Err(err) => {
                    last_err = Some(err);
                    tokio::time::sleep(Duration::from_millis(20_u64 * u64::from(attempt))).await;
                }
            }
        }

        if ok {
            delivered += 1;
        } else if let Some(ref err) = last_err {
            pending = true;
            tracing::warn!(channel_id = %ch.view.channel_id, %err, "alert delivery failed after retries");
        }

        let recorded_at = Utc::now();
        let status = if ok { "delivered" } else { "failed" };
        let delivery_id = Uuid::new_v4().to_string();
        match store {
            DeviceStore::Memory(mem) => {
                let mut guard = mem.write().await;
                if ok {
                    guard.alerts.dedup_cache.insert(
                        (ch.view.channel_id.clone(), payload.dedup_key.clone()),
                        recorded_at,
                    );
                }
                guard.alerts.deliveries.push(AlertDeliveryRecord {
                    delivery_id: delivery_id.clone(),
                    channel_id: ch.view.channel_id.clone(),
                    dedup_key: payload.dedup_key.clone(),
                    status: status.to_owned(),
                    attempts,
                });
                guard
                    .tenancy
                    .alert_delivery_tenants
                    .insert(delivery_id.clone(), target_tenant);
                let excess = guard.alerts.deliveries.len().saturating_sub(1000);
                let removed_ids: Vec<String> = guard
                    .alerts
                    .deliveries
                    .drain(..excess)
                    .map(|rec| rec.delivery_id)
                    .collect();
                for removed_id in removed_ids {
                    guard.tenancy.alert_delivery_tenants.remove(&removed_id);
                }
            }
            DeviceStore::Postgres(pool) => {
                let event_kind = serde_json::to_value(payload.event_kind)
                    .map_err(|_| "failed to encode alert event kind".to_owned())?;
                let event_kind = event_kind
                    .as_str()
                    .ok_or_else(|| "invalid alert event kind".to_owned())?;
                sqlx::query("INSERT INTO alert_deliveries (delivery_id, tenant_id, channel_id, dedup_key, event_kind, status, attempts, delivered_at) VALUES ($1, $2, $3, $4, $5, $6, $7, $8)")
                    .bind(delivery_id).bind(target_tenant).bind(&ch.view.channel_id).bind(&payload.dedup_key)
                    .bind(event_kind).bind(status).bind(i16::from(attempts)).bind(recorded_at)
                    .execute(pool).await.map_err(|_| "failed to record alert delivery".to_owned())?;
            }
        }
    }

    Ok((delivered, pending, matched))
}

pub(crate) async fn deliver_to_channel(
    ch: &StoredAlertChannel,
    master_key: &[u8; 32],
    payload: &AlertPayload,
) -> Result<(), String> {
    let body = serde_json::to_vec(payload).map_err(|e| e.to_string())?;
    deliver_message(ch, master_key, &payload.title, &payload.message, body).await
}

pub(crate) async fn deliver_message(
    ch: &StoredAlertChannel,
    master_key: &[u8; 32],
    title: &str,
    message: &str,
    body: Vec<u8>,
) -> Result<(), String> {
    let secret = ch
        .sealed_secret
        .as_deref()
        .map(|s| open_recovery_key(master_key, b"alert-channel", s))
        .transpose()
        .map_err(|_| "failed to decrypt channel secret".to_owned())?;

    match ch.view.kind {
        AlertChannelKind::Smtp => {
            let rcpt = ch
                .view
                .recipient
                .as_deref()
                .ok_or_else(|| "missing SMTP recipient".to_owned())?;
            send_smtp_alert(&ch.view.target, rcpt, title, message).await
        }
        AlertChannelKind::Ntfy => {
            let client = reqwest::Client::builder()
                .timeout(Duration::from_secs(10))
                .build()
                .map_err(|e| e.to_string())?;
            let mut req = client
                .post(&ch.view.target)
                .header("Title", title)
                .body(message.to_owned());
            if let Some(tok) = secret {
                req = req.bearer_auth(tok);
            }
            let resp = req.send().await.map_err(|e| e.to_string())?;
            if !resp.status().is_success() {
                return Err(format!("ntfy returned {}", resp.status()));
            }
            Ok(())
        }
        AlertChannelKind::Webhook => {
            let client = reqwest::Client::builder()
                .timeout(Duration::from_secs(10))
                .build()
                .map_err(|e| e.to_string())?;
            let mut req = client
                .post(&ch.view.target)
                .header("content-type", "application/json");
            if let Some(sec) = secret {
                let sig = sign_webhook_hmac_sha256(&sec, &body);
                req = req.header("X-MDM-Signature-256", sig);
            }
            let resp = req.body(body).send().await.map_err(|e| e.to_string())?;
            if !resp.status().is_success() {
                return Err(format!("webhook returned {}", resp.status()));
            }
            Ok(())
        }
    }
}

async fn send_smtp_alert(
    addr: &str,
    recipient: &str,
    subject: &str,
    body: &str,
) -> Result<(), String> {
    let stream = TcpStream::connect(addr)
        .await
        .map_err(|e| format!("SMTP connect failed: {e}"))?;
    let (reader, mut writer) = stream.into_split();
    let mut lines = BufReader::new(reader).lines();

    expect_smtp_code(&mut lines, "220").await?;
    writer
        .write_all(b"EHLO mdm-api.local\r\n")
        .await
        .map_err(|e| e.to_string())?;
    expect_smtp_code(&mut lines, "250").await?;
    writer
        .write_all(b"MAIL FROM:<mdm-alerts@openhatos.local>\r\n")
        .await
        .map_err(|e| e.to_string())?;
    expect_smtp_code(&mut lines, "250").await?;
    writer
        .write_all(format!("RCPT TO:<{recipient}>\r\n").as_bytes())
        .await
        .map_err(|e| e.to_string())?;
    expect_smtp_code(&mut lines, "250").await?;
    writer
        .write_all(b"DATA\r\n")
        .await
        .map_err(|e| e.to_string())?;
    expect_smtp_code(&mut lines, "354").await?;
    let msg = format!("Subject: {subject}\r\nTo: <{recipient}>\r\n\r\n{body}\r\n.\r\n");
    writer
        .write_all(msg.as_bytes())
        .await
        .map_err(|e| e.to_string())?;
    expect_smtp_code(&mut lines, "250").await?;
    let _ = writer.write_all(b"QUIT\r\n").await;
    Ok(())
}

async fn expect_smtp_code(
    lines: &mut tokio::io::Lines<BufReader<tokio::net::tcp::OwnedReadHalf>>,
    prefix: &str,
) -> Result<(), String> {
    while let Some(line) = lines.next_line().await.map_err(|e| e.to_string())? {
        if line.starts_with(prefix) {
            if line.as_bytes().get(3) == Some(&b'-') {
                continue;
            }
            return Ok(());
        }
        return Err(format!("unexpected SMTP reply (expected {prefix}): {line}"));
    }
    Err(format!("SMTP connection closed before {prefix}"))
}

pub(crate) async fn load_tenant_channels(
    store: &DeviceStore,
    tenant_id: Uuid,
) -> Result<Vec<StoredAlertChannel>, ApiError> {
    match store {
        DeviceStore::Postgres(pool) => {
            let rows = sqlx::query(
                "SELECT channel_id, name, kind, target, recipient, sealed_secret, event_filters, daily_digest, quiet_start_hour, quiet_end_hour, dedup_window_secs, enabled, created_at FROM alert_channels WHERE tenant_id = $1 ORDER BY created_at DESC",
            )
            .bind(tenant_id)
            .fetch_all(pool)
            .await
            .map_err(|_| ApiError::Internal)?;
            rows.into_iter()
                .map(|r| -> Result<StoredAlertChannel, ApiError> {
                    let kind_str: String = r.try_get("kind").map_err(|_| ApiError::Internal)?;
                    let sealed_secret: Option<String> =
                        r.try_get("sealed_secret").map_err(|_| ApiError::Internal)?;
                    let filters: sqlx::types::Json<Vec<AlertEventKind>> =
                        r.try_get("event_filters").map_err(|_| ApiError::Internal)?;
                    let qs: Option<i16> = r
                        .try_get("quiet_start_hour")
                        .map_err(|_| ApiError::Internal)?;
                    let qe: Option<i16> = r
                        .try_get("quiet_end_hour")
                        .map_err(|_| ApiError::Internal)?;
                    let dedup_i32: i32 = r
                        .try_get("dedup_window_secs")
                        .map_err(|_| ApiError::Internal)?;
                    Ok(StoredAlertChannel {
                        view: AlertChannelView {
                            channel_id: r.try_get("channel_id").map_err(|_| ApiError::Internal)?,
                            name: r.try_get("name").map_err(|_| ApiError::Internal)?,
                            kind: str_to_kind(&kind_str),
                            target: r.try_get("target").map_err(|_| ApiError::Internal)?,
                            recipient: r.try_get("recipient").map_err(|_| ApiError::Internal)?,
                            has_secret: sealed_secret.is_some(),
                            event_filters: filters.0,
                            daily_digest: r
                                .try_get("daily_digest")
                                .map_err(|_| ApiError::Internal)?,
                            quiet_start_hour: qs.and_then(|v| u8::try_from(v).ok()),
                            quiet_end_hour: qe.and_then(|v| u8::try_from(v).ok()),
                            dedup_window_secs: i64::from(dedup_i32),
                            enabled: r.try_get("enabled").map_err(|_| ApiError::Internal)?,
                            created_at: r.try_get("created_at").map_err(|_| ApiError::Internal)?,
                        },
                        sealed_secret,
                    })
                })
                .collect::<Result<Vec<_>, _>>()
        }
        DeviceStore::Memory(mem) => {
            let guard = mem.read().await;
            Ok(guard
                .alerts
                .channels
                .iter()
                .filter(|(cid, _)| guard.tenancy.alert_channel_tenant(cid) == tenant_id)
                .map(|(_, c)| c.clone())
                .collect())
        }
    }
}

pub(crate) async fn load_all_channels(
    store: &DeviceStore,
) -> Result<Vec<StoredAlertChannel>, ApiError> {
    match store {
        DeviceStore::Postgres(pool) => {
            let rows = sqlx::query(
                "SELECT channel_id, name, kind, target, recipient, sealed_secret, event_filters, daily_digest, quiet_start_hour, quiet_end_hour, dedup_window_secs, enabled, created_at FROM alert_channels ORDER BY created_at DESC",
            )
            .fetch_all(pool)
            .await
            .map_err(|_| ApiError::Internal)?;
            rows.into_iter()
                .map(|r| -> Result<StoredAlertChannel, ApiError> {
                    let kind_str: String = r.try_get("kind").map_err(|_| ApiError::Internal)?;
                    let sealed_secret: Option<String> =
                        r.try_get("sealed_secret").map_err(|_| ApiError::Internal)?;
                    let filters: sqlx::types::Json<Vec<AlertEventKind>> =
                        r.try_get("event_filters").map_err(|_| ApiError::Internal)?;
                    let qs: Option<i16> = r
                        .try_get("quiet_start_hour")
                        .map_err(|_| ApiError::Internal)?;
                    let qe: Option<i16> = r
                        .try_get("quiet_end_hour")
                        .map_err(|_| ApiError::Internal)?;
                    let dedup_i32: i32 = r
                        .try_get("dedup_window_secs")
                        .map_err(|_| ApiError::Internal)?;
                    Ok(StoredAlertChannel {
                        view: AlertChannelView {
                            channel_id: r.try_get("channel_id").map_err(|_| ApiError::Internal)?,
                            name: r.try_get("name").map_err(|_| ApiError::Internal)?,
                            kind: str_to_kind(&kind_str),
                            target: r.try_get("target").map_err(|_| ApiError::Internal)?,
                            recipient: r.try_get("recipient").map_err(|_| ApiError::Internal)?,
                            has_secret: sealed_secret.is_some(),
                            event_filters: filters.0,
                            daily_digest: r
                                .try_get("daily_digest")
                                .map_err(|_| ApiError::Internal)?,
                            quiet_start_hour: qs.and_then(|v| u8::try_from(v).ok()),
                            quiet_end_hour: qe.and_then(|v| u8::try_from(v).ok()),
                            dedup_window_secs: i64::from(dedup_i32),
                            enabled: r.try_get("enabled").map_err(|_| ApiError::Internal)?,
                            created_at: r.try_get("created_at").map_err(|_| ApiError::Internal)?,
                        },
                        sealed_secret,
                    })
                })
                .collect::<Result<Vec<_>, _>>()
        }
        DeviceStore::Memory(mem) => {
            let guard = mem.read().await;
            Ok(guard.alerts.channels.values().cloned().collect())
        }
    }
}

const fn kind_as_str(kind: AlertChannelKind) -> &'static str {
    match kind {
        AlertChannelKind::Smtp => "smtp",
        AlertChannelKind::Ntfy => "ntfy",
        AlertChannelKind::Webhook => "webhook",
    }
}

fn str_to_kind(s: &str) -> AlertChannelKind {
    match s {
        "smtp" => AlertChannelKind::Smtp,
        "ntfy" => AlertChannelKind::Ntfy,
        _ => AlertChannelKind::Webhook,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::build_router;
    use axum::{
        Router,
        body::Body,
        http::{Request, header},
        routing::post,
    };
    use std::sync::{Arc, Mutex};
    use tokio::net::TcpListener;
    use tower::ServiceExt;
    use zorva_core::AdminRole;

    #[test]
    fn check_alerts_only_report_new_relevant_transitions() {
        use crate::checks_store::CheckTransition;
        use zorva_core::{
            CheckDefinition, CheckId, CheckMode, CheckResult, CheckStatus, DeviceId,
            EnforcementOutcome, RemediationKind, Severity,
        };
        let id = CheckId::parse("disk.test").unwrap();
        let definition = CheckDefinition {
            id: id.clone(),
            title: "Test".into(),
            description: String::new(),
            area: "disk".into(),
            severity: Severity::High,
            default_mode: CheckMode::Report,
            remediation_kind: RemediationKind::Manual,
            remediation_hint: String::new(),
            requires_confirmation: false,
            reboot_required: false,
            params: vec![],
            references: vec![],
        };
        let result = CheckResult {
            check_id: id.clone(),
            status: CheckStatus::Fail,
            mode: CheckMode::Report,
            enforcement: EnforcementOutcome::Suspended,
            summary: "failed".into(),
            details: None,
            remediation_hint: None,
            evaluated_at: Utc::now(),
            duration_ms: 0,
        };
        let device = DeviceId::new();
        let mut catalog = std::collections::BTreeMap::from([(id.clone(), definition)]);
        let excepted = std::collections::BTreeSet::new();
        let mut transition = CheckTransition {
            result,
            previous_status: Some(CheckStatus::Pass),
            previous_enforcement: Some(EnforcementOutcome::Failed),
        };
        let events = check_transition_alerts(
            device,
            std::slice::from_ref(&transition),
            &catalog,
            &excepted,
            Utc::now(),
        );
        assert_eq!(
            events
                .iter()
                .map(|event| event.event_kind)
                .collect::<Vec<_>>(),
            vec![
                AlertEventKind::CriticalHighCheckFailed,
                AlertEventKind::EnforcementCircuitBreakerTripped
            ]
        );
        assert_ne!(events[0].dedup_key, events[1].dedup_key);
        transition.previous_status = Some(CheckStatus::Fail);
        transition.previous_enforcement = Some(EnforcementOutcome::Suspended);
        assert_eq!(
            check_transition_alerts(
                device,
                std::slice::from_ref(&transition),
                &catalog,
                &excepted,
                Utc::now()
            ),
            Vec::<AlertPayload>::new()
        );
        transition.previous_status = Some(CheckStatus::Pass);
        catalog.get_mut(&id).unwrap().severity = Severity::Medium;
        assert_eq!(
            check_transition_alerts(
                device,
                std::slice::from_ref(&transition),
                &catalog,
                &excepted,
                Utc::now()
            ),
            Vec::<AlertPayload>::new()
        );
        catalog.get_mut(&id).unwrap().severity = Severity::Critical;
        assert_eq!(
            check_transition_alerts(
                device,
                std::slice::from_ref(&transition),
                &catalog,
                &std::collections::BTreeSet::from([id]),
                Utc::now()
            ),
            Vec::<AlertPayload>::new()
        );
        transition.result.mode = CheckMode::Off;
        transition.previous_enforcement = None;
        assert_eq!(
            check_transition_alerts(device, &[transition], &catalog, &excepted, Utc::now()),
            Vec::<AlertPayload>::new()
        );
    }

    #[tokio::test]
    #[expect(
        clippy::too_many_lines,
        reason = "exercises sync transitions and immediate webhook delivery"
    )]
    async fn sync_sends_check_alerts_once_per_transition() {
        use zorva_core::{
            CheckDefinition, CheckId, CheckMode, CheckResult, CheckStatus, DeviceId,
            EnforcementOutcome, RemediationKind, Severity,
        };
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let (sender, mut receiver) = tokio::sync::mpsc::channel::<AlertPayload>(8);
        let mock = Router::new().route(
            "/",
            post(move |Json(payload): Json<AlertPayload>| {
                let sender = sender.clone();
                async move {
                    sender.send(payload).await.unwrap();
                    StatusCode::OK
                }
            }),
        );
        let task = tokio::spawn(async move {
            axum::serve(listener, mock).await.unwrap();
        });
        let state = AppState::default();
        let DeviceStore::Memory(mem) = &state.store else {
            unreachable!()
        };
        let channel_id = Uuid::new_v4().to_string();
        mem.write().await.alerts.channels.insert(
            channel_id.clone(),
            StoredAlertChannel {
                view: AlertChannelView {
                    channel_id,
                    name: "test".into(),
                    kind: AlertChannelKind::Webhook,
                    target: format!("http://{address}/"),
                    recipient: None,
                    has_secret: false,
                    event_filters: vec![
                        AlertEventKind::CriticalHighCheckFailed,
                        AlertEventKind::EnforcementCircuitBreakerTripped,
                    ],
                    daily_digest: true,
                    quiet_start_hour: None,
                    quiet_end_hour: None,
                    dedup_window_secs: 0,
                    enabled: true,
                    created_at: Utc::now(),
                },
                sealed_secret: None,
            },
        );
        let app = build_router(state.clone(), &[]);
        let device = DeviceId::new();
        let peer = crate::tests::register_test_device(&app, device, "alert-fixture").await;
        let id = CheckId::parse("disk.alert_fixture").unwrap();
        let mut request = crate::tests::build_test_sync_req(device, "alert-fixture");
        request.check_catalog = vec![CheckDefinition {
            id: id.clone(),
            title: "Fixture".into(),
            description: String::new(),
            area: "disk".into(),
            severity: Severity::High,
            default_mode: CheckMode::Enforce,
            remediation_kind: RemediationKind::Manual,
            remediation_hint: String::new(),
            requires_confirmation: false,
            reboot_required: false,
            params: vec![],
            references: vec![],
        }];
        request.status.check_results = vec![CheckResult {
            check_id: id,
            status: CheckStatus::Fail,
            mode: CheckMode::Enforce,
            enforcement: EnforcementOutcome::Suspended,
            summary: "fixture failed".into(),
            details: None,
            remediation_hint: None,
            evaluated_at: Utc::now(),
            duration_ms: 0,
        }];
        crate::tests::assign_test_result_policy(&state, &mut request).await;
        assert_eq!(
            crate::tests::test_sync(&app, peer.clone(), &request)
                .await
                .status(),
            StatusCode::OK
        );
        let first = tokio::time::timeout(Duration::from_secs(3), receiver.recv())
            .await
            .unwrap()
            .unwrap();
        let second = tokio::time::timeout(Duration::from_secs(3), receiver.recv())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(
            [first.event_kind, second.event_kind],
            [
                AlertEventKind::CriticalHighCheckFailed,
                AlertEventKind::EnforcementCircuitBreakerTripped
            ]
        );
        assert_eq!(
            crate::tests::test_sync(&app, peer, &request).await.status(),
            StatusCode::OK
        );
        assert!(
            tokio::time::timeout(Duration::from_millis(200), receiver.recv())
                .await
                .is_err()
        );
        task.abort();
    }

    #[tokio::test]
    #[expect(
        clippy::too_many_lines,
        reason = "covers non-compliance transitions, retries and recovery"
    )]
    async fn sync_schedules_noncompliance_once_per_transition() {
        use zorva_core::{
            CheckDefinition, CheckId, CheckMode, CheckResult, CheckStatus, DeviceId,
            EnforcementOutcome, RemediationKind, Severity,
        };
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let (sender, mut receiver) = tokio::sync::mpsc::channel::<serde_json::Value>(4);
        let mock = Router::new().route(
            "/",
            post(move |Json(payload): Json<serde_json::Value>| {
                let sender = sender.clone();
                async move {
                    sender.send(payload).await.unwrap();
                    StatusCode::OK
                }
            }),
        );
        let task = tokio::spawn(async move {
            axum::serve(listener, mock).await.unwrap();
        });
        let state = AppState::default();
        let DeviceStore::Memory(mem) = &state.store else {
            unreachable!()
        };
        let channel_id = Uuid::new_v4().to_string();
        mem.write().await.alerts.channels.insert(
            channel_id.clone(),
            StoredAlertChannel {
                view: AlertChannelView {
                    channel_id: channel_id.clone(),
                    name: "fixture".into(),
                    kind: AlertChannelKind::Webhook,
                    target: format!("http://{address}/"),
                    recipient: None,
                    has_secret: false,
                    event_filters: vec![AlertEventKind::DeviceNonCompliantOrStale],
                    daily_digest: false,
                    quiet_start_hour: None,
                    quiet_end_hour: None,
                    dedup_window_secs: 0,
                    enabled: true,
                    created_at: Utc::now(),
                },
                sealed_secret: None,
            },
        );
        let app = build_router(state.clone(), &[]);
        let device = DeviceId::new();
        let peer = crate::tests::register_test_device(&app, device, "noncompliant-fixture").await;
        let id = CheckId::parse("disk.noncompliant_fixture").unwrap();
        let mut request = crate::tests::build_test_sync_req(device, "noncompliant-fixture");
        request.check_catalog = vec![CheckDefinition {
            id: id.clone(),
            title: "Fixture".into(),
            description: String::new(),
            area: "disk".into(),
            severity: Severity::High,
            default_mode: CheckMode::Report,
            remediation_kind: RemediationKind::Manual,
            remediation_hint: String::new(),
            requires_confirmation: false,
            reboot_required: false,
            params: vec![],
            references: vec![],
        }];
        request.status.check_results = vec![CheckResult {
            check_id: id,
            status: CheckStatus::Fail,
            mode: CheckMode::Report,
            enforcement: EnforcementOutcome::NotAttempted,
            summary: "fixture".into(),
            details: None,
            remediation_hint: None,
            evaluated_at: Utc::now(),
            duration_ms: 0,
        }];
        crate::tests::assign_test_result_policy(&state, &mut request).await;
        assert_eq!(
            crate::tests::test_sync(&app, peer.clone(), &request)
                .await
                .status(),
            StatusCode::OK
        );
        crate::alert_schedule::run_once(&state.store, &state.escrow_master_key, Utc::now())
            .await
            .unwrap();
        let first = tokio::time::timeout(Duration::from_secs(3), receiver.recv())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(first["dedup_key"], format!("non_compliant:{device}"));
        assert_eq!(
            crate::tests::test_sync(&app, peer.clone(), &request)
                .await
                .status(),
            StatusCode::OK
        );
        crate::alert_schedule::run_once(&state.store, &state.escrow_master_key, Utc::now())
            .await
            .unwrap();
        assert!(
            tokio::time::timeout(Duration::from_millis(100), receiver.recv())
                .await
                .is_err()
        );
        request.status.check_results[0].status = CheckStatus::Pass;
        assert_eq!(
            crate::tests::test_sync(&app, peer.clone(), &request)
                .await
                .status(),
            StatusCode::OK
        );
        request.status.check_results[0].status = CheckStatus::Fail;
        assert_eq!(
            crate::tests::test_sync(&app, peer.clone(), &request)
                .await
                .status(),
            StatusCode::OK
        );
        // Recovery before the scheduler runs cancels the queued warning.
        request.status.check_results[0].status = CheckStatus::Pass;
        assert_eq!(
            crate::tests::test_sync(&app, peer.clone(), &request)
                .await
                .status(),
            StatusCode::OK
        );
        crate::alert_schedule::run_once(&state.store, &state.escrow_master_key, Utc::now())
            .await
            .unwrap();
        assert!(
            tokio::time::timeout(Duration::from_millis(100), receiver.recv())
                .await
                .is_err()
        );
        request.status.check_results[0].status = CheckStatus::Fail;
        assert_eq!(
            crate::tests::test_sync(&app, peer.clone(), &request)
                .await
                .status(),
            StatusCode::OK
        );
        crate::alert_schedule::run_once(&state.store, &state.escrow_master_key, Utc::now())
            .await
            .unwrap();
        let second = tokio::time::timeout(Duration::from_secs(3), receiver.recv())
            .await
            .unwrap()
            .unwrap();
        assert_ne!(first["event_id"], second["event_id"]);
        // Daily digest queues the transition and cancels it on recovery.
        mem.write()
            .await
            .alerts
            .channels
            .get_mut(&channel_id)
            .unwrap()
            .view
            .daily_digest = true;
        request.status.check_results[0].status = CheckStatus::Pass;
        assert_eq!(
            crate::tests::test_sync(&app, peer.clone(), &request)
                .await
                .status(),
            StatusCode::OK
        );
        request.status.check_results[0].status = CheckStatus::Fail;
        assert_eq!(
            crate::tests::test_sync(&app, peer.clone(), &request)
                .await
                .status(),
            StatusCode::OK
        );
        crate::alert_schedule::run_once(&state.store, &state.escrow_master_key, Utc::now())
            .await
            .unwrap();
        assert_eq!(mem.read().await.alerts.digests.len(), 1);
        request.status.check_results[0].status = CheckStatus::Pass;
        assert_eq!(
            crate::tests::test_sync(&app, peer.clone(), &request)
                .await
                .status(),
            StatusCode::OK
        );
        assert_eq!(mem.read().await.alerts.digests.len(), 0);
        // A new failure must not revive the digest from the prior period.
        request.status.check_results[0].status = CheckStatus::Fail;
        assert_eq!(
            crate::tests::test_sync(&app, peer, &request).await.status(),
            StatusCode::OK
        );
        crate::alert_schedule::run_once(&state.store, &state.escrow_master_key, Utc::now())
            .await
            .unwrap();
        assert_eq!(mem.read().await.alerts.digests.len(), 1);
        crate::alert_digest::flush(
            &state.store,
            &state.escrow_master_key,
            Utc::now() + chrono::Duration::days(2),
        )
        .await
        .unwrap();
        assert_eq!(mem.read().await.alerts.digests.len(), 0);
        let digest = tokio::time::timeout(Duration::from_secs(3), receiver.recv())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(digest["kind"], "daily_digest");
        assert_eq!(digest["events"].as_array().unwrap().len(), 1);
        assert!(
            tokio::time::timeout(Duration::from_millis(100), receiver.recv())
                .await
                .is_err()
        );
        task.abort();
    }

    #[tokio::test]
    #[ignore = "requires a disposable ZORVA_TEST_DATABASE_URL PostgreSQL database"]
    #[expect(
        clippy::too_many_lines,
        reason = "covers concurrent syncs, recovery and re-entry with PostgreSQL"
    )]
    async fn postgres_concurrent_syncs_queue_one_noncompliance_transition() {
        use sqlx::Connection as _;
        use zorva_core::{DeviceId, DeviceState};
        let url = std::env::var("ZORVA_TEST_DATABASE_URL").unwrap();
        let mut test_lock = sqlx::PgConnection::connect(&url).await.unwrap();
        sqlx::query("SELECT pg_advisory_lock(784632901)")
            .execute(&mut test_lock)
            .await
            .unwrap();
        let state = AppState::connect_postgres(&url, None, None, None)
            .await
            .unwrap();
        let DeviceStore::Postgres(pool) = &state.store else {
            unreachable!()
        };
        let app = build_router(state.clone(), &[]);
        let device = DeviceId::new();
        crate::tests::register_test_device(&app, device, "noncompliant-pg").await;
        let mut request = crate::tests::build_test_sync_req(device, "noncompliant-pg");
        request.status.state = DeviceState::NonCompliant;
        request.status.compliant = false;
        let now = Utc::now();
        let sync_one = crate::upsert_synced_device(
            &state.store,
            device,
            request.hostname.clone(),
            request.platform,
            request.form_factor,
            request.status.clone(),
            None,
            None,
            None,
            now,
        );
        let sync_two = crate::upsert_synced_device(
            &state.store,
            device,
            request.hostname.clone(),
            request.platform,
            request.form_factor,
            request.status.clone(),
            None,
            None,
            None,
            now,
        );
        let (one, two) = tokio::join!(sync_one, sync_two);
        one.unwrap();
        two.unwrap();
        let pattern = format!("non_compliant:{device}:%");
        let count: i64 =
            sqlx::query_scalar("SELECT count(*) FROM scheduled_alerts WHERE event_key LIKE $1")
                .bind(&pattern)
                .fetch_one(pool)
                .await
                .unwrap();
        assert_eq!(count, 1);
        let channel_id = Uuid::new_v4().to_string();
        sqlx::query("INSERT INTO alert_channels (channel_id, name, kind, target, event_filters, daily_digest, dedup_window_secs, enabled, created_at) VALUES ($1, 'fixture', 'webhook', 'http://127.0.0.1:1', '[\"device_non_compliant_or_stale\"]'::jsonb, true, 0, true, now())")
            .bind(&channel_id).execute(pool).await.unwrap();
        let payload = AlertPayload {
            event_id: Uuid::new_v4().to_string(),
            event_kind: AlertEventKind::DeviceNonCompliantOrStale,
            title: "fixture".into(),
            message: "fixture".into(),
            device_id: Some(device),
            dedup_key: format!("non_compliant:{device}"),
            occurred_at: now,
        };
        crate::alert_digest::enqueue(&state.store, &channel_id, &payload, now, 0)
            .await
            .unwrap();
        request.status.state = DeviceState::Compliant;
        crate::upsert_synced_device(
            &state.store,
            device,
            request.hostname.clone(),
            request.platform,
            request.form_factor,
            request.status.clone(),
            None,
            None,
            None,
            now,
        )
        .await
        .unwrap();
        let queued: i64 =
            sqlx::query_scalar("SELECT count(*) FROM alert_digest_queue WHERE channel_id = $1")
                .bind(&channel_id)
                .fetch_one(pool)
                .await
                .unwrap();
        assert_eq!(queued, 0);
        let current = crate::alert_schedule::scheduled_source_current(
            &state.store,
            &format!("non_compliant:{device}"),
            None,
            now,
        )
        .await
        .unwrap();
        assert_eq!(current, Some(false));
        request.status.state = DeviceState::NonCompliant;
        crate::upsert_synced_device(
            &state.store,
            device,
            request.hostname,
            request.platform,
            request.form_factor,
            request.status,
            None,
            None,
            None,
            now,
        )
        .await
        .unwrap();
        let count: i64 =
            sqlx::query_scalar("SELECT count(*) FROM scheduled_alerts WHERE event_key LIKE $1")
                .bind(&pattern)
                .fetch_one(pool)
                .await
                .unwrap();
        assert_eq!(count, 2);
        sqlx::query("DELETE FROM scheduled_alerts WHERE event_key LIKE $1")
            .bind(pattern)
            .execute(pool)
            .await
            .unwrap();
        sqlx::query("DELETE FROM alert_channels WHERE channel_id = $1")
            .bind(channel_id)
            .execute(pool)
            .await
            .unwrap();
        sqlx::query("DELETE FROM devices WHERE id = $1")
            .bind(device.as_uuid())
            .execute(pool)
            .await
            .unwrap();
    }

    #[tokio::test]
    async fn memory_delivery_history_is_newest_first_and_bounded() {
        let state = AppState::default();
        let app = build_router(state.clone(), &[]);
        let (cookie, _) = crate::tests::create_test_admin_session(&state, AdminRole::Viewer).await;
        if let DeviceStore::Memory(mem) = &state.store {
            let mut guard = mem.write().await;
            for index in 0..1002 {
                guard.alerts.deliveries.push(AlertDeliveryRecord {
                    delivery_id: index.to_string(),
                    channel_id: "test".into(),
                    dedup_key: "key".into(),
                    status: "delivered".into(),
                    attempts: 1,
                });
            }
        }
        let response = app
            .oneshot(
                Request::get("/api/v1/alerts/deliveries")
                    .header(header::COOKIE, cookie)
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        let records: serde_json::Value = serde_json::from_slice(
            &axum::body::to_bytes(response.into_body(), 1_000_000)
                .await
                .unwrap(),
        )
        .unwrap();
        assert_eq!(records.as_array().unwrap().len(), 1000);
        assert_eq!(records[0]["delivery_id"], "1001");
        assert_eq!(records[999]["delivery_id"], "2");
    }

    #[tokio::test]
    #[ignore = "requires a disposable ZORVA_TEST_DATABASE_URL PostgreSQL database"]
    #[expect(
        clippy::too_many_lines,
        reason = "covers delivery, reconnect, deduplication, failure, retry, and history"
    )]
    async fn postgres_alert_history_and_dedup_survive_reconnect() {
        use sqlx::Connection as _;
        use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
        let url = std::env::var("ZORVA_TEST_DATABASE_URL").unwrap();
        // Alert dispatch visits every configured channel, so serialize the two
        // PostgreSQL alert tests that share this disposable database.
        let mut test_lock = sqlx::PgConnection::connect(&url).await.unwrap();
        sqlx::query("SELECT pg_advisory_lock(784632901)")
            .execute(&mut test_lock)
            .await
            .unwrap();
        let state = AppState::connect_postgres(&url, None, None, None)
            .await
            .unwrap();
        let app = build_router(state.clone(), &[]);
        let (cookie, csrf) =
            crate::tests::create_test_admin_session(&state, AdminRole::Owner).await;
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let count = Arc::new(AtomicUsize::new(0));
        let fail = Arc::new(AtomicBool::new(false));
        let count_handler = Arc::clone(&count);
        let fail_handler = Arc::clone(&fail);
        let receiver = Router::new().route(
            "/notify",
            post(move || {
                let count = Arc::clone(&count_handler);
                let fail = Arc::clone(&fail_handler);
                async move {
                    count.fetch_add(1, Ordering::SeqCst);
                    if fail.load(Ordering::SeqCst) {
                        StatusCode::SERVICE_UNAVAILABLE
                    } else {
                        StatusCode::OK
                    }
                }
            }),
        );
        let task = tokio::spawn(async move { axum::serve(listener, receiver).await.unwrap() });
        let request = CreateAlertChannelRequest {
            name: "postgres test".into(),
            kind: AlertChannelKind::Ntfy,
            target: format!("http://{address}/notify"),
            recipient: None,
            secret: None,
            event_filters: vec![AlertEventKind::TestAlert],
            daily_digest: false,
            quiet_start_hour: None,
            quiet_end_hour: None,
            dedup_window_secs: Some(3600),
        };
        let response = app
            .clone()
            .oneshot(
                Request::post("/api/v1/alerts/channels")
                    .header(header::CONTENT_TYPE, "application/json")
                    .header(header::COOKIE, &cookie)
                    .header("x-csrf-token", &csrf)
                    .body(Body::from(serde_json::to_vec(&request).unwrap()))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::CREATED);
        let channel: AlertChannelView = serde_json::from_slice(
            &axum::body::to_bytes(response.into_body(), 8192)
                .await
                .unwrap(),
        )
        .unwrap();
        let mut payload = AlertPayload {
            event_id: Uuid::new_v4().to_string(),
            event_kind: AlertEventKind::TestAlert,
            title: "fixture".into(),
            message: "test".into(),
            device_id: None,
            dedup_key: Uuid::new_v4().to_string(),
            occurred_at: Utc::now(),
        };
        assert_eq!(
            dispatch_alert_now(&state.store, &state.escrow_master_key, &payload)
                .await
                .unwrap(),
            1
        );
        let restarted = AppState::connect_postgres(&url, None, None, None)
            .await
            .unwrap();
        assert_eq!(
            dispatch_alert_now(&restarted.store, &restarted.escrow_master_key, &payload)
                .await
                .unwrap(),
            0
        );
        assert_eq!(count.load(Ordering::SeqCst), 1);
        fail.store(true, Ordering::SeqCst);
        payload.dedup_key = Uuid::new_v4().to_string();
        assert_eq!(
            dispatch_alert_now(&state.store, &state.escrow_master_key, &payload)
                .await
                .unwrap(),
            0
        );
        fail.store(false, Ordering::SeqCst);
        assert_eq!(
            dispatch_alert_now(&state.store, &state.escrow_master_key, &payload)
                .await
                .unwrap(),
            1
        );
        let response = app
            .oneshot(
                Request::get("/api/v1/alerts/deliveries")
                    .header(header::COOKIE, cookie)
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        let records: serde_json::Value = serde_json::from_slice(
            &axum::body::to_bytes(response.into_body(), 65536)
                .await
                .unwrap(),
        )
        .unwrap();
        let records = records.as_array().unwrap();
        assert!(
            records
                .iter()
                .any(|record| record["channel_id"] == channel.channel_id
                    && record["status"] == "failed"
                    && record["attempts"] == 3)
        );
        assert_eq!(
            records
                .iter()
                .filter(|record| record["channel_id"] == channel.channel_id
                    && record["status"] == "delivered")
                .count(),
            2
        );
        task.abort();
    }

    #[tokio::test]
    #[expect(
        clippy::too_many_lines,
        reason = "Integration test for mock SMTP, mock ntfy/webhook, HMAC signing, and dedup"
    )]
    async fn delivers_smtp_ntfy_and_signed_webhook_alerts_and_deduplicates() {
        // 1. Mock SMTP server
        let smtp_listener = TcpListener::bind("127.0.0.1:0").await.expect("smtp bind");
        let smtp_addr = smtp_listener.local_addr().expect("addr").to_string();
        let smtp_received = Arc::new(Mutex::new(Vec::<String>::new()));
        let smtp_rec_clone = Arc::clone(&smtp_received);
        tokio::spawn(async move {
            if let Ok((stream, _)) = smtp_listener.accept().await {
                let (r, mut w) = stream.into_split();
                let mut lines = BufReader::new(r).lines();
                let _ = w.write_all(b"220 mock-smtp ESMTP\r\n").await;
                while let Ok(Some(line)) = lines.next_line().await {
                    smtp_rec_clone.lock().expect("lock").push(line.clone());
                    if line.starts_with("DATA") {
                        let _ = w.write_all(b"354 End data\r\n").await;
                    } else if line == "." {
                        let _ = w.write_all(b"250 Ok\r\n").await;
                    } else if line.starts_with("QUIT") {
                        let _ = w.write_all(b"221 Bye\r\n").await;
                        break;
                    } else if line.starts_with("EHLO")
                        || line.starts_with("MAIL ")
                        || line.starts_with("RCPT ")
                    {
                        let _ = w.write_all(b"250 Ok\r\n").await;
                    }
                }
            }
        });

        // 2. Mock HTTP receiver for ntfy + signed webhook
        let http_listener = TcpListener::bind("127.0.0.1:0").await.expect("http bind");
        let http_addr = http_listener.local_addr().expect("addr");
        let received_sigs = Arc::new(Mutex::new(Vec::<String>::new()));
        let received_ntfy = Arc::new(Mutex::new(0_usize));
        let sigs_clone = Arc::clone(&received_sigs);
        let ntfy_clone = Arc::clone(&received_ntfy);
        let mock_app = Router::new()
            .route(
                "/webhook",
                post(move |headers: axum::http::HeaderMap, _body: String| {
                    let sigs = Arc::clone(&sigs_clone);
                    async move {
                        if let Some(val) = headers.get("x-mdm-signature-256") {
                            sigs.lock()
                                .expect("lock")
                                .push(val.to_str().unwrap_or_default().to_owned());
                        }
                        StatusCode::OK
                    }
                }),
            )
            .route(
                "/ntfy",
                post(move |_body: String| {
                    let n = Arc::clone(&ntfy_clone);
                    async move {
                        *n.lock().expect("lock") += 1;
                        StatusCode::OK
                    }
                }),
            );
        tokio::spawn(async move {
            let _ = axum::serve(http_listener, mock_app).await;
        });

        // 3. Register all 3 channels via API
        let state = AppState::default();
        let app = build_router(state.clone(), &[]);
        let (cookie, csrf) =
            crate::tests::create_test_admin_session(&state, AdminRole::Owner).await;

        let smtp_req = CreateAlertChannelRequest {
            name: "Ops Email".to_owned(),
            kind: AlertChannelKind::Smtp,
            target: smtp_addr,
            recipient: Some("ops@example.com".to_owned()),
            secret: None,
            event_filters: vec![],
            daily_digest: false,
            quiet_start_hour: None,
            quiet_end_hour: None,
            dedup_window_secs: Some(3600),
        };
        let ntfy_req = CreateAlertChannelRequest {
            name: "Ops ntfy".to_owned(),
            kind: AlertChannelKind::Ntfy,
            target: format!("http://{http_addr}/ntfy"),
            recipient: None,
            secret: None,
            event_filters: vec![],
            daily_digest: false,
            quiet_start_hour: None,
            quiet_end_hour: None,
            dedup_window_secs: Some(3600),
        };
        let webhook_req = CreateAlertChannelRequest {
            name: "Ops Webhook".to_owned(),
            kind: AlertChannelKind::Webhook,
            target: format!("http://{http_addr}/webhook"),
            recipient: None,
            secret: Some("hmac-secret-123".to_owned()),
            event_filters: vec![],
            daily_digest: false,
            quiet_start_hour: None,
            quiet_end_hour: None,
            dedup_window_secs: Some(3600),
        };

        let mut smtp_id = String::new();
        for (idx, body) in [
            serde_json::to_vec(&smtp_req).expect("ser"),
            serde_json::to_vec(&ntfy_req).expect("ser"),
            serde_json::to_vec(&webhook_req).expect("ser"),
        ]
        .into_iter()
        .enumerate()
        {
            let resp = app
                .clone()
                .oneshot(
                    Request::builder()
                        .method("POST")
                        .uri("/api/v1/alerts/channels")
                        .header("content-type", "application/json")
                        .header(header::COOKIE, &cookie)
                        .header("x-csrf-token", &csrf)
                        .body(Body::from(body))
                        .expect("req"),
                )
                .await
                .expect("call");
            assert_eq!(resp.status(), StatusCode::CREATED);
            if idx == 0 {
                let view: AlertChannelView = serde_json::from_slice(
                    &axum::body::to_bytes(resp.into_body(), 16 * 1024)
                        .await
                        .expect("body"),
                )
                .expect("view");
                smtp_id = view.channel_id;
            }
        }

        // Test-send endpoint works on SMTP channel.
        let test_resp = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri(format!("/api/v1/alerts/channels/{smtp_id}/test"))
                    .header(header::COOKIE, &cookie)
                    .header("x-csrf-token", &csrf)
                    .body(Body::empty())
                    .expect("req"),
            )
            .await
            .expect("call");
        assert_eq!(test_resp.status(), StatusCode::OK);
        assert!(
            smtp_received
                .lock()
                .expect("lock")
                .iter()
                .any(|l| l.contains("RCPT TO:<ops@example.com>"))
        );

        // Dispatch real event -> delivers to ntfy + HMAC-signed webhook, and deduplicates repeat.
        let payload = AlertPayload {
            event_id: "ev-alert-1".to_owned(),
            event_kind: AlertEventKind::TamperEvent,
            title: "Tamper detected".to_owned(),
            message: "Invalid unenroll token".to_owned(),
            device_id: None,
            dedup_key: "tamper:dev1".to_owned(),
            occurred_at: Utc::now(),
        };
        let first = dispatch_alert_now(&state.store, &state.escrow_master_key, &payload)
            .await
            .expect("dispatch");
        assert!(first >= 2);
        let second = dispatch_alert_now(&state.store, &state.escrow_master_key, &payload)
            .await
            .expect("dedup");
        assert_eq!(second, 0);

        assert_eq!(*received_ntfy.lock().expect("lock"), 1);
        let sigs = received_sigs.lock().expect("lock");
        assert_eq!(sigs.len(), 1);
        assert!(sigs[0].starts_with("sha256="));
    }
}
