//! Durable, bounded batches of administrator alerts.

use chrono::{DateTime, Duration, Timelike, Utc};
use sqlx::Row as _;
use uuid::Uuid;
use zorva_core::{AlertPayload, is_in_quiet_hours};

use crate::{DeviceStore, alerts};

const BATCH_SIZE: usize = 100;

#[derive(Debug, Clone)]
pub(crate) struct QueuedAlert {
    id: Uuid,
    pub channel_id: String,
    payload: AlertPayload,
    due_at: DateTime<Utc>,
    queued_at: DateTime<Utc>,
    lease_id: Option<Uuid>,
    lease_until: Option<DateTime<Utc>>,
}

pub(crate) async fn enqueue(
    store: &DeviceStore,
    channel_id: &str,
    payload: &AlertPayload,
    now: DateTime<Utc>,
    dedup_secs: i64,
) -> Result<(), String> {
    let due_at = now
        .date_naive()
        .succ_opt()
        .and_then(|day| day.and_hms_opt(0, 0, 0))
        .ok_or_else(|| "invalid digest date".to_owned())?
        .and_utc();
    let id = Uuid::new_v4();
    match store {
        DeviceStore::Memory(mem) => {
            let mut guard = mem.write().await;
            if dedup_secs > 0
                && guard.alerts.digests.iter().any(|item| {
                    item.channel_id == channel_id
                        && item.payload.dedup_key == payload.dedup_key
                        && now.signed_duration_since(item.queued_at).num_seconds() < dedup_secs
                })
            {
                return Ok(());
            }
            guard.alerts.digests.push(QueuedAlert {
                id,
                channel_id: channel_id.to_owned(),
                payload: payload.clone(),
                due_at,
                queued_at: now,
                lease_id: None,
                lease_until: None,
            });
        }
        DeviceStore::Postgres(pool) => {
            sqlx::query("INSERT INTO alert_digest_queue (id, tenant_id, channel_id, payload, due_at, queued_at) SELECT $1, COALESCE((SELECT tenant_id FROM alert_channels WHERE channel_id = $2), $8), $2, $3, $4, $5 WHERE $6 <= 0 OR NOT EXISTS (SELECT 1 FROM alert_digest_queue WHERE channel_id = $2 AND payload->>'dedup_key' = $7 AND queued_at > $5 - ($6 * interval '1 second'))")
                .bind(id).bind(channel_id).bind(sqlx::types::Json(payload)).bind(due_at).bind(now).bind(dedup_secs).bind(&payload.dedup_key).bind(crate::tenancy::DEFAULT_TENANT_ID)
                .execute(pool).await.map_err(|e| format!("failed to queue alert digest: {e}"))?;
        }
    }
    Ok(())
}

pub(crate) fn cancel_noncompliant_memory(
    alerts: &mut crate::alerts::MemoryAlertsState,
    device: zorva_core::DeviceId,
) {
    let key = format!("non_compliant:{device}");
    alerts.digests.retain(|item| {
        item.payload.event_kind != zorva_core::AlertEventKind::DeviceNonCompliantOrStale
            || item.payload.dedup_key != key
    });
}

async fn claim(
    store: &DeviceStore,
    channel_id: &str,
    now: DateTime<Utc>,
    lease: Uuid,
) -> Result<Vec<QueuedAlert>, String> {
    let until = now + Duration::seconds(90);
    match store {
        DeviceStore::Memory(mem) => {
            let mut guard = mem.write().await;
            let mut result = Vec::new();
            for item in &mut guard.alerts.digests {
                if item.channel_id == channel_id
                    && item.due_at <= now
                    && item.lease_until.is_none_or(|end| end <= now)
                {
                    item.lease_id = Some(lease);
                    item.lease_until = Some(until);
                    result.push(item.clone());
                    if result.len() == BATCH_SIZE {
                        break;
                    }
                }
            }
            Ok(result)
        }
        DeviceStore::Postgres(pool) => {
            let rows = sqlx::query("WITH candidates AS (SELECT id FROM alert_digest_queue WHERE channel_id = $1 AND due_at <= $2 AND (lease_until IS NULL OR lease_until <= $2) ORDER BY due_at, id FOR UPDATE SKIP LOCKED LIMIT $3) UPDATE alert_digest_queue q SET lease_id = $4, lease_until = $5 FROM candidates WHERE q.id = candidates.id RETURNING q.id, q.payload, q.due_at, q.queued_at")
                .bind(channel_id).bind(now).bind(i64::try_from(BATCH_SIZE).expect("batch size fits in i64")).bind(lease).bind(until)
                .fetch_all(pool).await.map_err(|e| format!("failed to claim alert digest: {e}"))?;
            rows.into_iter()
                .map(|row| {
                    let payload: sqlx::types::Json<AlertPayload> = row
                        .try_get("payload")
                        .map_err(|e| format!("invalid digest payload: {e}"))?;
                    Ok(QueuedAlert {
                        id: row
                            .try_get("id")
                            .map_err(|e| format!("invalid digest id: {e}"))?,
                        channel_id: channel_id.to_owned(),
                        payload: payload.0,
                        due_at: row
                            .try_get("due_at")
                            .map_err(|e| format!("invalid digest date: {e}"))?,
                        queued_at: row
                            .try_get("queued_at")
                            .map_err(|e| format!("invalid digest queued time: {e}"))?,
                        lease_id: Some(lease),
                        lease_until: Some(until),
                    })
                })
                .collect()
        }
    }
}

async fn finish(
    store: &DeviceStore,
    lease: Uuid,
    items: &[QueuedAlert],
    success: bool,
    now: DateTime<Utc>,
) -> Result<(), String> {
    let status = if success { "delivered" } else { "failed" };
    match store {
        DeviceStore::Memory(mem) => {
            let mut guard = mem.write().await;
            for item in items {
                if !guard
                    .alerts
                    .digests
                    .iter()
                    .any(|queued| queued.id == item.id && queued.lease_id == Some(lease))
                {
                    continue;
                }
                if success {
                    guard.alerts.dedup_cache.insert(
                        (item.channel_id.clone(), item.payload.dedup_key.clone()),
                        now,
                    );
                }
                guard.alerts.deliveries.push(alerts::AlertDeliveryRecord {
                    delivery_id: Uuid::new_v4().to_string(),
                    channel_id: item.channel_id.clone(),
                    dedup_key: item.payload.dedup_key.clone(),
                    status: status.to_owned(),
                    attempts: 1,
                });
            }
            let excess = guard.alerts.deliveries.len().saturating_sub(1000);
            guard.alerts.deliveries.drain(..excess);
            if success {
                guard
                    .alerts
                    .digests
                    .retain(|item| item.lease_id != Some(lease));
            } else {
                for item in &mut guard.alerts.digests {
                    if item.lease_id == Some(lease) {
                        item.lease_id = None;
                        item.lease_until = None;
                    }
                }
            }
        }
        DeviceStore::Postgres(pool) => {
            let mut transaction = pool
                .begin()
                .await
                .map_err(|e| format!("failed to begin digest transaction: {e}"))?;
            let query = if success {
                "DELETE FROM alert_digest_queue WHERE id = $1 AND lease_id = $2"
            } else {
                "UPDATE alert_digest_queue SET lease_id = NULL, lease_until = NULL WHERE id = $1 AND lease_id = $2"
            };
            for item in items {
                let updated = sqlx::query(query)
                    .bind(item.id)
                    .bind(lease)
                    .execute(&mut *transaction)
                    .await
                    .map_err(|e| format!("failed to finish alert digest: {e}"))?;
                if updated.rows_affected() == 0 {
                    continue;
                }
                let kind =
                    serde_json::to_value(item.payload.event_kind).map_err(|e| e.to_string())?;
                sqlx::query("INSERT INTO alert_deliveries (delivery_id, channel_id, dedup_key, event_kind, status, attempts, delivered_at) VALUES ($1, $2, $3, $4, $5, 1, $6)")
                    .bind(Uuid::new_v4().to_string()).bind(&item.channel_id).bind(&item.payload.dedup_key)
                    .bind(kind.as_str().ok_or_else(|| "invalid alert event kind".to_owned())?).bind(status).bind(now)
                    .execute(&mut *transaction).await.map_err(|e| format!("failed to record digest delivery: {e}"))?;
            }
            transaction
                .commit()
                .await
                .map_err(|e| format!("failed to commit digest delivery: {e}"))?;
        }
    }
    Ok(())
}

// Discard scheduled warnings that became obsolete before digest delivery.
async fn retain_current_sources(
    store: &DeviceStore,
    items: Vec<QueuedAlert>,
    lease: Uuid,
    now: DateTime<Utc>,
) -> Result<Vec<QueuedAlert>, String> {
    let mut retained = Vec::with_capacity(items.len());
    for item in items {
        let active = if matches!(
            item.payload.event_kind,
            zorva_core::AlertEventKind::ExceptionExpiringSoon
                | zorva_core::AlertEventKind::CertOrTokenExpiring
                | zorva_core::AlertEventKind::DeviceNonCompliantOrStale
        ) {
            crate::alert_schedule::scheduled_source_current(
                store,
                &item.payload.dedup_key,
                None,
                now,
            )
            .await?
            .unwrap_or(true)
        } else {
            true
        };
        if active {
            retained.push(item);
        } else {
            match store {
                DeviceStore::Memory(mem) => mem
                    .write()
                    .await
                    .alerts
                    .digests
                    .retain(|queued| queued.id != item.id || queued.lease_id != Some(lease)),
                DeviceStore::Postgres(pool) => {
                    sqlx::query("DELETE FROM alert_digest_queue WHERE id = $1 AND lease_id = $2")
                        .bind(item.id)
                        .bind(lease)
                        .execute(pool)
                        .await
                        .map_err(|e| format!("failed to discard stale digest event: {e}"))?;
                }
            }
        }
    }
    Ok(retained)
}

pub(crate) async fn flush(
    store: &DeviceStore,
    master_key: &[u8; 32],
    now: DateTime<Utc>,
) -> Result<(), String> {
    let channels = alerts::load_all_channels(store)
        .await
        .map_err(|_| "failed to load alert channels".to_owned())?;
    let hour = u8::try_from(now.hour()).unwrap_or(0);
    // Limit each pass so a large backlog does not monopolize the server.
    let mut batches = 0;
    for channel in channels {
        if !channel.view.enabled
            || is_in_quiet_hours(
                hour,
                channel.view.quiet_start_hour,
                channel.view.quiet_end_hour,
            )
        {
            continue;
        }
        loop {
            if batches == 10 {
                return Ok(());
            }
            let lease = Uuid::new_v4();
            let items = claim(store, &channel.view.channel_id, now, lease).await?;
            if items.is_empty() {
                break;
            }
            batches += 1;
            let items = retain_current_sources(store, items, lease, now).await?;
            if items.is_empty() {
                continue;
            }
            let events: Vec<_> = items.iter().map(|item| &item.payload).collect();
            let title = format!("Zorva daily digest: {} alerts", events.len());
            let message = events
                .iter()
                .map(|event| format!("{}: {}", event.title, event.message))
                .collect::<Vec<_>>()
                .join("\n\n");
            let body = serde_json::to_vec(
                &serde_json::json!({ "kind": "daily_digest", "events": events }),
            )
            .map_err(|e| e.to_string())?;
            let sent = tokio::time::timeout(
                std::time::Duration::from_secs(30),
                alerts::deliver_message(&channel, master_key, &title, &message, body),
            )
            .await;
            let success = matches!(sent, Ok(Ok(())));
            if !success {
                tracing::warn!(channel_id = %channel.view.channel_id, "alert digest delivery failed; will retry");
            }
            finish(store, lease, &items, success, Utc::now()).await?;
            if !success {
                break;
            }
        }
    }
    Ok(())
}

pub(crate) fn start(store: DeviceStore, master_key: [u8; 32]) {
    tokio::spawn(async move {
        let mut timer = tokio::time::interval(std::time::Duration::from_secs(60));
        loop {
            timer.tick().await;
            if let Err(error) = flush(&store, &master_key, Utc::now()).await {
                tracing::warn!(%error, "alert digest worker failed");
            }
        }
    });
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        AppState,
        alerts::{StoredAlertChannel, dispatch_alert_now},
    };
    use axum::{Router, http::StatusCode, routing::post};
    use std::sync::{
        Arc, Mutex,
        atomic::{AtomicBool, Ordering},
    };
    use zorva_core::{AlertChannelKind, AlertChannelView, AlertEventKind};

    #[expect(
        clippy::too_many_lines,
        reason = "exercises scheduling, quiet hours, restart, retry and history together"
    )]
    async fn exercise(state: &AppState) {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let fail = Arc::new(AtomicBool::new(false));
        let received = Arc::new(Mutex::new(Vec::<serde_json::Value>::new()));
        let failure = Arc::clone(&fail);
        let messages = Arc::clone(&received);
        let app = Router::new().route(
            "/",
            post(move |body: String| {
                let failure = Arc::clone(&failure);
                let messages = Arc::clone(&messages);
                async move {
                    messages
                        .lock()
                        .unwrap()
                        .push(serde_json::from_str(&body).unwrap());
                    if failure.load(Ordering::SeqCst) {
                        StatusCode::SERVICE_UNAVAILABLE
                    } else {
                        StatusCode::OK
                    }
                }
            }),
        );
        let server = tokio::spawn(async move {
            axum::serve(listener, app).await.unwrap();
        });
        let channel_id = Uuid::new_v4().to_string();
        let channel = StoredAlertChannel {
            view: AlertChannelView {
                channel_id: channel_id.clone(),
                name: "digest test".into(),
                kind: AlertChannelKind::Webhook,
                target: format!("http://{address}/"),
                recipient: None,
                has_secret: false,
                event_filters: vec![],
                daily_digest: true,
                quiet_start_hour: None,
                quiet_end_hour: None,
                dedup_window_secs: 3600,
                enabled: true,
                created_at: Utc::now(),
            },
            sealed_secret: None,
        };
        match &state.store {
            DeviceStore::Memory(mem) => {
                mem.write()
                    .await
                    .alerts
                    .channels
                    .insert(channel_id.clone(), channel);
            }
            DeviceStore::Postgres(pool) => {
                sqlx::query("INSERT INTO alert_channels (channel_id, name, kind, target, daily_digest, dedup_window_secs, enabled, created_at) VALUES ($1, $2, 'webhook', $3, true, 3600, true, $4)")
                    .bind(&channel_id).bind(&channel.view.name).bind(&channel.view.target).bind(channel.view.created_at).execute(pool).await.unwrap();
            }
        }
        let mut event = AlertPayload {
            event_id: Uuid::new_v4().to_string(),
            event_kind: AlertEventKind::CertOrTokenExpiring,
            title: "Certificate expiring".into(),
            message: "Renew it".into(),
            device_id: None,
            dedup_key: Uuid::new_v4().to_string(),
            occurred_at: Utc::now(),
        };
        assert_eq!(
            dispatch_alert_now(&state.store, &state.escrow_master_key, &event)
                .await
                .unwrap(),
            0
        );
        assert_eq!(
            dispatch_alert_now(&state.store, &state.escrow_master_key, &event)
                .await
                .unwrap(),
            0
        );
        flush(&state.store, &state.escrow_master_key, Utc::now())
            .await
            .unwrap();
        assert!(received.lock().unwrap().is_empty());
        // Urgent events do not wait for the digest.
        event.event_kind = AlertEventKind::TamperEvent;
        event.dedup_key = Uuid::new_v4().to_string();
        assert_eq!(
            dispatch_alert_now(&state.store, &state.escrow_master_key, &event)
                .await
                .unwrap(),
            1
        );
        let due = Utc::now() + Duration::days(2);
        let hour = u8::try_from(due.hour()).unwrap();
        match &state.store {
            DeviceStore::Memory(mem) => {
                let mut guard = mem.write().await;
                let view = &mut guard.alerts.channels.get_mut(&channel_id).unwrap().view;
                view.quiet_start_hour = Some(hour);
                view.quiet_end_hour = Some((hour + 1) % 24);
            }
            DeviceStore::Postgres(pool) => {
                sqlx::query("UPDATE alert_channels SET quiet_start_hour = $1, quiet_end_hour = $2 WHERE channel_id = $3")
                    .bind(i16::from(hour)).bind(i16::from((hour + 1) % 24)).bind(&channel_id).execute(pool).await.unwrap();
            }
        }
        flush(&state.store, &state.escrow_master_key, due)
            .await
            .unwrap();
        assert_eq!(received.lock().unwrap().len(), 1);
        match &state.store {
            DeviceStore::Memory(mem) => {
                let mut guard = mem.write().await;
                let view = &mut guard.alerts.channels.get_mut(&channel_id).unwrap().view;
                view.quiet_start_hour = None;
                view.quiet_end_hour = None;
            }
            DeviceStore::Postgres(pool) => {
                sqlx::query("UPDATE alert_channels SET quiet_start_hour = NULL, quiet_end_hour = NULL WHERE channel_id = $1")
                    .bind(&channel_id).execute(pool).await.unwrap();
            }
        }
        // A fresh connection simulates a server restart with queued events.
        let restarted = if matches!(state.store, DeviceStore::Postgres(_)) {
            Some(
                AppState::connect_postgres(
                    &std::env::var("ZORVA_TEST_DATABASE_URL").unwrap(),
                    None,
                    None,
                    None,
                )
                .await
                .unwrap(),
            )
        } else {
            None
        };
        let state = restarted.as_ref().unwrap_or(state);
        fail.store(true, Ordering::SeqCst);
        flush(&state.store, &state.escrow_master_key, due)
            .await
            .unwrap();
        fail.store(false, Ordering::SeqCst);
        flush(&state.store, &state.escrow_master_key, due)
            .await
            .unwrap();
        flush(&state.store, &state.escrow_master_key, due)
            .await
            .unwrap();
        {
            let messages = received.lock().unwrap();
            assert_eq!(messages.len(), 3);
            assert_eq!(messages[1]["kind"], "daily_digest");
            assert_eq!(messages[2]["events"].as_array().unwrap().len(), 1);
        }
        if let DeviceStore::Postgres(pool) = &state.store {
            let records: i64 =
                sqlx::query_scalar("SELECT count(*) FROM alert_deliveries WHERE channel_id = $1")
                    .bind(&channel_id)
                    .fetch_one(pool)
                    .await
                    .unwrap();
            assert_eq!(records, 3);
            sqlx::query("DELETE FROM alert_channels WHERE channel_id = $1")
                .bind(channel_id)
                .execute(pool)
                .await
                .unwrap();
        }
        server.abort();
    }

    #[tokio::test]
    async fn claims_are_bounded_and_expired_leases_are_recovered() {
        let state = AppState::default();
        let now = Utc::now();
        let payload = AlertPayload {
            event_id: "event".into(),
            event_kind: AlertEventKind::ExceptionExpiringSoon,
            title: "title".into(),
            message: "message".into(),
            device_id: None,
            dedup_key: "key".into(),
            occurred_at: now,
        };
        for _ in 0..101 {
            enqueue(
                &state.store,
                "channel",
                &payload,
                now - Duration::days(2),
                0,
            )
            .await
            .unwrap();
        }
        let first = claim(&state.store, "channel", now, Uuid::new_v4())
            .await
            .unwrap();
        assert_eq!(first.len(), 100);
        let second = claim(&state.store, "channel", now, Uuid::new_v4())
            .await
            .unwrap();
        assert_eq!(second.len(), 1);
        assert!(
            claim(&state.store, "channel", now, Uuid::new_v4())
                .await
                .unwrap()
                .is_empty()
        );
        assert_eq!(
            claim(
                &state.store,
                "channel",
                now + Duration::seconds(91),
                Uuid::new_v4()
            )
            .await
            .unwrap()
            .len(),
            100
        );
    }

    #[tokio::test]
    async fn digest_batches_deduplicates_and_retries() {
        exercise(&AppState::default()).await;
    }

    #[tokio::test]
    #[ignore = "requires a disposable ZORVA_TEST_DATABASE_URL PostgreSQL database"]
    async fn postgres_discards_deleted_exception_digest() {
        let url = std::env::var("ZORVA_TEST_DATABASE_URL").unwrap();
        let state = AppState::connect_postgres(&url, None, None, None)
            .await
            .unwrap();
        let DeviceStore::Postgres(pool) = &state.store else {
            unreachable!()
        };
        let channel = Uuid::new_v4().to_string();
        sqlx::query("INSERT INTO alert_channels (channel_id, name, kind, target, event_filters, daily_digest, dedup_window_secs, enabled, created_at) VALUES ($1, 'fixture', 'webhook', 'http://127.0.0.1:1', '[\"exception_expiring_soon\"]'::jsonb, true, 0, true, now())")
            .bind(&channel).execute(pool).await.unwrap();
        let now = Utc::now();
        let payload = AlertPayload {
            event_id: Uuid::new_v4().to_string(),
            event_kind: AlertEventKind::ExceptionExpiringSoon,
            title: "fixture".into(),
            message: "fixture".into(),
            device_id: None,
            dedup_key: format!("exception:{}", Uuid::new_v4()),
            occurred_at: now,
        };
        enqueue(&state.store, &channel, &payload, now - Duration::days(2), 0)
            .await
            .unwrap();
        let lease = Uuid::new_v4();
        let items = claim(&state.store, &channel, now, lease).await.unwrap();
        assert_eq!(items.len(), 1);
        let retained = retain_current_sources(&state.store, items, lease, now)
            .await
            .unwrap();
        assert_eq!(retained.len(), 0);
        let count: i64 =
            sqlx::query_scalar("SELECT count(*) FROM alert_digest_queue WHERE channel_id = $1")
                .bind(&channel)
                .fetch_one(pool)
                .await
                .unwrap();
        assert_eq!(count, 0);
        sqlx::query("DELETE FROM alert_channels WHERE channel_id = $1")
            .bind(channel)
            .execute(pool)
            .await
            .unwrap();
    }

    #[tokio::test]
    #[ignore = "requires a disposable ZORVA_TEST_DATABASE_URL PostgreSQL database"]
    async fn postgres_digest_batches_deduplicates_and_retries() {
        use sqlx::Connection as _;
        let url = std::env::var("ZORVA_TEST_DATABASE_URL").unwrap();
        // Dispatch visits every configured channel; keep alert tests isolated.
        let mut test_lock = sqlx::PgConnection::connect(&url).await.unwrap();
        sqlx::query("SELECT pg_advisory_lock(784632901)")
            .execute(&mut test_lock)
            .await
            .unwrap();
        let state = AppState::connect_postgres(&url, None, None, None)
            .await
            .unwrap();
        exercise(&state).await;
    }
}
