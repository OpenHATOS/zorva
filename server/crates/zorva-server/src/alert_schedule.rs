//! Restart-safe scheduled administrator warnings.

use chrono::{DateTime, Duration, Utc};
use sqlx::Row as _;
use uuid::Uuid;
use zorva_core::{AlertEventKind, AlertPayload, CheckId};

use crate::{DeviceStore, alerts};

const DISCOVERY_LIMIT: usize = 100;
const DELIVERY_LIMIT: usize = 20;

#[derive(Debug, Clone)]
pub(crate) struct ScheduledAlert {
    event_key: String,
    source_id: String,
    source_expires_at: DateTime<Utc>,
    payload: AlertPayload,
    next_attempt_at: DateTime<Utc>,
    lease_id: Option<Uuid>,
    lease_until: Option<DateTime<Utc>>,
    completed_at: Option<DateTime<Utc>>,
}

fn exception_alert(
    id: String,
    check_id: &CheckId,
    expires: DateTime<Utc>,
    now: DateTime<Utc>,
) -> ScheduledAlert {
    let key = format!("exception:{id}");
    ScheduledAlert {
        event_key: key.clone(),
        source_id: id,
        source_expires_at: expires,
        payload: AlertPayload {
            event_id: Uuid::new_v4().to_string(),
            event_kind: AlertEventKind::ExceptionExpiringSoon,
            title: "Check exception expiring".into(),
            message: format!(
                "Exception for {check_id} expires at {}",
                expires.to_rfc3339()
            ),
            device_id: None,
            dedup_key: key,
            occurred_at: now,
        },
        next_attempt_at: now,
        lease_id: None,
        lease_until: None,
        completed_at: None,
    }
}

async fn discover(store: &DeviceStore, now: DateTime<Utc>) -> Result<(), String> {
    let horizon = now + Duration::days(7);
    match store {
        DeviceStore::Memory(mem) => {
            let mut guard = mem.write().await;
            guard.alerts.scheduled.retain(|_, item| {
                item.completed_at.is_none() || item.source_expires_at > now - Duration::days(30)
            });
            let mut candidates = std::collections::BTreeMap::new();
            for item in guard.exceptions.exceptions.values().filter(|item| {
                item.expires_at > now
                    && item.expires_at <= horizon
                    && !guard
                        .alerts
                        .scheduled
                        .contains_key(&format!("exception:{}", item.exception_id))
            }) {
                candidates.insert(
                    (item.expires_at, item.exception_id.clone()),
                    item.check_id.clone(),
                );
                if candidates.len() > DISCOVERY_LIMIT {
                    candidates.pop_last();
                }
            }
            for ((expires, id), check) in candidates {
                let item = exception_alert(id, &check, expires, now);
                guard.alerts.scheduled.insert(item.event_key.clone(), item);
            }
        }
        DeviceStore::Postgres(pool) => {
            sqlx::query("DELETE FROM scheduled_alerts WHERE event_key IN (SELECT event_key FROM scheduled_alerts WHERE completed_at IS NOT NULL AND source_expires_at <= $1 - interval '30 days' ORDER BY source_expires_at, event_key LIMIT 100)")
                .bind(now).execute(pool).await.map_err(|e| format!("failed to prune scheduled alerts: {e}"))?;
            let rows = sqlx::query("SELECT e.exception_id, e.check_id, e.expires_at FROM check_exceptions e WHERE e.expires_at > $1 AND e.expires_at <= $2 AND NOT EXISTS (SELECT 1 FROM scheduled_alerts s WHERE s.event_key = 'exception:' || e.exception_id) ORDER BY e.expires_at, e.exception_id LIMIT $3")
                .bind(now).bind(horizon).bind(i64::try_from(DISCOVERY_LIMIT).expect("limit fits in i64"))
                .fetch_all(pool).await.map_err(|e| format!("failed to find expiring exceptions: {e}"))?;
            for row in rows {
                let id: String = row.try_get("exception_id").map_err(|e| e.to_string())?;
                let check: String = row.try_get("check_id").map_err(|e| e.to_string())?;
                let check = CheckId::parse(&check).map_err(|e| e.to_string())?;
                let item = exception_alert(
                    id,
                    &check,
                    row.try_get("expires_at").map_err(|e| e.to_string())?,
                    now,
                );
                sqlx::query("INSERT INTO scheduled_alerts (event_key, source_id, source_expires_at, payload, next_attempt_at) VALUES ($1, $2, $3, $4, $5) ON CONFLICT DO NOTHING")
                    .bind(&item.event_key).bind(&item.source_id).bind(item.source_expires_at).bind(sqlx::types::Json(&item.payload)).bind(now)
                    .execute(pool).await.map_err(|e| format!("failed to schedule exception alert: {e}"))?;
            }
        }
    }
    Ok(())
}

async fn claim(
    store: &DeviceStore,
    now: DateTime<Utc>,
    lease: Uuid,
) -> Result<Option<ScheduledAlert>, String> {
    let until = now + Duration::seconds(120);
    match store {
        DeviceStore::Memory(mem) => {
            let mut guard = mem.write().await;
            let item = guard
                .alerts
                .scheduled
                .values_mut()
                .filter(|item| {
                    item.completed_at.is_none()
                        && item.next_attempt_at <= now
                        && item.lease_until.is_none_or(|until| until <= now)
                })
                .min_by(|a, b| {
                    (a.next_attempt_at, &a.event_key).cmp(&(b.next_attempt_at, &b.event_key))
                });
            Ok(item.map(|item| {
                item.lease_id = Some(lease);
                item.lease_until = Some(until);
                item.clone()
            }))
        }
        DeviceStore::Postgres(pool) => {
            let row = sqlx::query("WITH candidate AS (SELECT event_key FROM scheduled_alerts WHERE completed_at IS NULL AND next_attempt_at <= $1 AND (lease_until IS NULL OR lease_until <= $1) ORDER BY next_attempt_at, event_key FOR UPDATE SKIP LOCKED LIMIT 1) UPDATE scheduled_alerts s SET lease_id = $2, lease_until = $3 FROM candidate WHERE s.event_key = candidate.event_key RETURNING s.event_key, s.source_id, s.source_expires_at, s.payload, s.next_attempt_at")
                .bind(now).bind(lease).bind(until).fetch_optional(pool).await.map_err(|e| format!("failed to claim scheduled alert: {e}"))?;
            row.map(|row| {
                let payload: sqlx::types::Json<AlertPayload> = row
                    .try_get("payload")
                    .map_err(|e| format!("invalid alert payload: {e}"))?;
                Ok(ScheduledAlert {
                    event_key: row.try_get("event_key").map_err(|e| e.to_string())?,
                    source_id: row.try_get("source_id").map_err(|e| e.to_string())?,
                    source_expires_at: row
                        .try_get("source_expires_at")
                        .map_err(|e| e.to_string())?,
                    payload: payload.0,
                    next_attempt_at: row.try_get("next_attempt_at").map_err(|e| e.to_string())?,
                    lease_id: Some(lease),
                    lease_until: Some(until),
                    completed_at: None,
                })
            })
            .transpose()
        }
    }
}

async fn source_active(
    store: &DeviceStore,
    item: &ScheduledAlert,
    now: DateTime<Utc>,
) -> Result<bool, String> {
    if item.source_expires_at <= now {
        return Ok(false);
    }
    match store {
        DeviceStore::Memory(mem) => Ok(mem.read().await.exceptions.exceptions.get(&item.source_id).is_some_and(|e| e.expires_at == item.source_expires_at)),
        DeviceStore::Postgres(pool) => sqlx::query_scalar::<_, bool>("SELECT EXISTS (SELECT 1 FROM check_exceptions WHERE exception_id = $1 AND expires_at = $2 AND expires_at > $3)")
            .bind(&item.source_id).bind(item.source_expires_at).bind(now).fetch_one(pool).await.map_err(|e| format!("failed to check exception: {e}")),
    }
}

async fn finish(
    store: &DeviceStore,
    key: &str,
    lease: Uuid,
    now: DateTime<Utc>,
    completed: bool,
) -> Result<(), String> {
    match store {
        DeviceStore::Memory(mem) => {
            if let Some(item) = mem
                .write()
                .await
                .alerts
                .scheduled
                .get_mut(key)
                .filter(|item| item.lease_id == Some(lease))
            {
                item.lease_id = None;
                item.lease_until = None;
                if completed {
                    item.completed_at = Some(now);
                } else {
                    item.next_attempt_at = now + Duration::minutes(5);
                }
            }
        }
        DeviceStore::Postgres(pool) => {
            sqlx::query("UPDATE scheduled_alerts SET lease_id = NULL, lease_until = NULL, completed_at = CASE WHEN $4 THEN $3 ELSE NULL END, next_attempt_at = CASE WHEN $4 THEN next_attempt_at ELSE $3 + interval '5 minutes' END WHERE event_key = $1 AND lease_id = $2")
                .bind(key).bind(lease).bind(now).bind(completed).execute(pool).await.map_err(|e| format!("failed to finish scheduled alert: {e}"))?;
        }
    }
    Ok(())
}

pub(crate) async fn run_once(
    store: &DeviceStore,
    master_key: &[u8; 32],
    now: DateTime<Utc>,
) -> Result<(), String> {
    discover(store, now).await?;
    let started = std::time::Instant::now();
    for _ in 0..DELIVERY_LIMIT {
        let current = now + Duration::from_std(started.elapsed()).map_err(|e| e.to_string())?;
        let lease = Uuid::new_v4();
        let Some(item) = claim(store, current, lease).await? else {
            break;
        };
        let active = source_active(store, &item, current).await?;
        let completed = if active {
            let next_digest = current
                .date_naive()
                .succ_opt()
                .and_then(|day| day.and_hms_opt(0, 0, 0))
                .ok_or_else(|| "invalid digest date".to_owned())?
                .and_utc();
            // Do not defer a warning past its expiry to the next daily digest.
            let force_individual = item.source_expires_at <= next_digest;
            match tokio::time::timeout(
                std::time::Duration::from_secs(30),
                alerts::dispatch_alert_detailed(store, master_key, &item.payload, force_individual),
            )
            .await
            {
                Ok(Ok((_, pending, matched))) => !pending && matched,
                Ok(Err(error)) => {
                    tracing::warn!(%error, event_key = %item.event_key, "scheduled alert dispatch failed");
                    false
                }
                Err(_) => {
                    tracing::warn!(event_key = %item.event_key, "scheduled alert dispatch timed out");
                    false
                }
            }
        } else {
            true
        };
        let finished = now + Duration::from_std(started.elapsed()).map_err(|e| e.to_string())?;
        finish(store, &item.event_key, lease, finished, completed).await?;
    }
    Ok(())
}

pub(crate) fn start(store: DeviceStore, master_key: [u8; 32]) {
    tokio::spawn(async move {
        let mut timer = tokio::time::interval(std::time::Duration::from_secs(60));
        timer.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        loop {
            timer.tick().await;
            if let Err(error) = run_once(&store, &master_key, Utc::now()).await {
                tracing::warn!(%error, "scheduled alert worker failed");
            }
        }
    });
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{AppState, alerts::StoredAlertChannel};
    use axum::{Router, http::StatusCode, routing::post};
    use chrono::Timelike as _;
    use std::sync::{
        Arc,
        atomic::{AtomicBool, AtomicUsize, Ordering},
    };
    use zorva_core::{AlertChannelKind, AlertChannelView, CheckException, ExceptionScope};

    fn exception(id: &str, expires: DateTime<Utc>) -> CheckException {
        CheckException {
            exception_id: id.to_owned(),
            check_id: CheckId::parse("disk.fixture").unwrap(),
            scope_kind: ExceptionScope::Fleet,
            scope_target_id: None,
            reason: "fixture".into(),
            created_by: "fixture".into(),
            created_at: Utc::now(),
            expires_at: expires,
        }
    }

    #[tokio::test]
    #[expect(
        clippy::too_many_lines,
        reason = "exercises discovery, quiet hours, failed delivery, retry and cancellation"
    )]
    async fn exception_warnings_wait_retry_and_do_not_repeat() {
        let state = AppState::default();
        let DeviceStore::Memory(mem) = &state.store else {
            unreachable!()
        };
        let id = Uuid::new_v4().to_string();
        let now = Utc::now();
        mem.write()
            .await
            .exceptions
            .exceptions
            .insert(id.clone(), exception(&id, now + Duration::days(2)));
        run_once(&state.store, &state.escrow_master_key, now)
            .await
            .unwrap();
        let key = format!("exception:{id}");
        assert!(
            mem.read().await.alerts.scheduled[&key]
                .completed_at
                .is_none()
        );
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let fail = Arc::new(AtomicBool::new(true));
        let count = Arc::new(AtomicUsize::new(0));
        let handler_fail = Arc::clone(&fail);
        let handler_count = Arc::clone(&count);
        let mock = Router::new().route(
            "/",
            post(move || {
                let fail = Arc::clone(&handler_fail);
                let count = Arc::clone(&handler_count);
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
        let task = tokio::spawn(async move {
            axum::serve(listener, mock).await.unwrap();
        });
        let channel_id = Uuid::new_v4().to_string();
        let hour = u8::try_from(Utc::now().hour()).unwrap();
        let channel = StoredAlertChannel {
            view: AlertChannelView {
                channel_id: channel_id.clone(),
                name: "test".into(),
                kind: AlertChannelKind::Webhook,
                target: format!("http://{address}/"),
                recipient: None,
                has_secret: false,
                event_filters: vec![AlertEventKind::ExceptionExpiringSoon],
                daily_digest: false,
                quiet_start_hour: Some(hour),
                quiet_end_hour: Some((hour + 1) % 24),
                dedup_window_secs: 0,
                enabled: true,
                created_at: now,
            },
            sealed_secret: None,
        };
        {
            let mut guard = mem.write().await;
            guard.alerts.channels.insert(channel_id.clone(), channel);
            guard
                .alerts
                .scheduled
                .get_mut(&key)
                .unwrap()
                .next_attempt_at = now;
        }
        run_once(&state.store, &state.escrow_master_key, Utc::now())
            .await
            .unwrap();
        assert_eq!(count.load(Ordering::SeqCst), 0);
        {
            let mut guard = mem.write().await;
            let view = &mut guard.alerts.channels.get_mut(&channel_id).unwrap().view;
            view.quiet_start_hour = None;
            view.quiet_end_hour = None;
            guard
                .alerts
                .scheduled
                .get_mut(&key)
                .unwrap()
                .next_attempt_at = now;
        }
        run_once(&state.store, &state.escrow_master_key, Utc::now())
            .await
            .unwrap();
        assert_eq!(count.load(Ordering::SeqCst), 3);
        assert!(
            mem.read().await.alerts.scheduled[&key]
                .completed_at
                .is_none()
        );
        fail.store(false, Ordering::SeqCst);
        mem.write()
            .await
            .alerts
            .scheduled
            .get_mut(&key)
            .unwrap()
            .next_attempt_at = now;
        run_once(&state.store, &state.escrow_master_key, Utc::now())
            .await
            .unwrap();
        run_once(&state.store, &state.escrow_master_key, Utc::now())
            .await
            .unwrap();
        assert_eq!(count.load(Ordering::SeqCst), 4);
        assert!(
            mem.read().await.alerts.scheduled[&key]
                .completed_at
                .is_some()
        );
        let deleted = Uuid::new_v4().to_string();
        mem.write().await.exceptions.exceptions.insert(
            deleted.clone(),
            exception(&deleted, now + Duration::days(3)),
        );
        discover(&state.store, Utc::now()).await.unwrap();
        mem.write().await.exceptions.exceptions.remove(&deleted);
        run_once(&state.store, &state.escrow_master_key, Utc::now())
            .await
            .unwrap();
        assert_eq!(count.load(Ordering::SeqCst), 4);
        task.abort();
    }

    #[tokio::test]
    async fn exception_warning_can_be_queued_for_daily_digest() {
        let state = AppState::default();
        let DeviceStore::Memory(mem) = &state.store else {
            unreachable!()
        };
        let id = Uuid::new_v4().to_string();
        let now = Utc::now();
        let channel_id = Uuid::new_v4().to_string();
        let urgent_id = Uuid::new_v4().to_string();
        let next_midnight = now
            .date_naive()
            .succ_opt()
            .unwrap()
            .and_hms_opt(0, 0, 0)
            .unwrap()
            .and_utc();
        if next_midnight - now < Duration::seconds(2) {
            return;
        }
        let urgent_expiry = std::cmp::min(
            now + Duration::seconds(30),
            next_midnight - Duration::seconds(1),
        );
        {
            let mut guard = mem.write().await;
            guard
                .exceptions
                .exceptions
                .insert(urgent_id.clone(), exception(&urgent_id, urgent_expiry));
            guard
                .exceptions
                .exceptions
                .insert(id.clone(), exception(&id, now + Duration::days(1)));
            guard.alerts.channels.insert(
                channel_id.clone(),
                StoredAlertChannel {
                    view: AlertChannelView {
                        channel_id,
                        name: "digest".into(),
                        kind: AlertChannelKind::Webhook,
                        target: "http://127.0.0.1:1".into(),
                        recipient: None,
                        has_secret: false,
                        event_filters: vec![AlertEventKind::ExceptionExpiringSoon],
                        daily_digest: true,
                        quiet_start_hour: None,
                        quiet_end_hour: None,
                        dedup_window_secs: 0,
                        enabled: true,
                        created_at: now,
                    },
                    sealed_secret: None,
                },
            );
        }
        run_once(&state.store, &state.escrow_master_key, now)
            .await
            .unwrap();
        let guard = mem.read().await;
        assert_eq!(guard.alerts.digests.len(), 1);
        assert!(
            guard.alerts.scheduled[&format!("exception:{id}")]
                .completed_at
                .is_some()
        );
        assert!(
            guard.alerts.scheduled[&format!("exception:{urgent_id}")]
                .completed_at
                .is_none()
        );
        assert_eq!(guard.alerts.deliveries.len(), 1);
        assert_eq!(guard.alerts.deliveries[0].status, "failed");
        drop(guard);
        // A removed exception must not be sent later from a queued digest.
        mem.write().await.exceptions.exceptions.remove(&id);
        crate::alert_digest::flush(
            &state.store,
            &state.escrow_master_key,
            now + Duration::days(2),
        )
        .await
        .unwrap();
        let guard = mem.read().await;
        assert_eq!(guard.alerts.digests.len(), 0);
        assert_eq!(guard.alerts.deliveries.len(), 1);
    }

    #[tokio::test]
    #[ignore = "requires a disposable ZORVA_TEST_DATABASE_URL PostgreSQL database"]
    async fn postgres_scheduled_alert_leases_survive_reconnect() {
        let url = std::env::var("ZORVA_TEST_DATABASE_URL").unwrap();
        let state = AppState::connect_postgres(&url, None, None, None)
            .await
            .unwrap();
        let DeviceStore::Postgres(pool) = &state.store else {
            unreachable!()
        };
        let id = Uuid::new_v4().to_string();
        let now = Utc::now();
        let expires = now + Duration::days(2);
        sqlx::query("INSERT INTO check_exceptions (exception_id, check_id, scope_kind, reason, created_by, created_at, expires_at) VALUES ($1, 'disk.fixture', 'fleet', 'fixture', 'fixture', $2, $3)")
            .bind(&id).bind(now).bind(expires).execute(pool).await.unwrap();
        let item = exception_alert(
            id.clone(),
            &CheckId::parse("disk.fixture").unwrap(),
            expires,
            now,
        );
        sqlx::query("INSERT INTO scheduled_alerts (event_key, source_id, source_expires_at, payload, next_attempt_at) VALUES ($1, $2, $3, $4, $5)")
            .bind(&item.event_key).bind(&id).bind(expires).bind(sqlx::types::Json(&item.payload)).bind(now).execute(pool).await.unwrap();
        let lease = Uuid::new_v4();
        let claimed = claim(&state.store, now, lease).await.unwrap().unwrap();
        assert_eq!(claimed.event_key, item.event_key);
        let restarted = AppState::connect_postgres(&url, None, None, None)
            .await
            .unwrap();
        assert!(
            claim(&restarted.store, now, Uuid::new_v4())
                .await
                .unwrap()
                .is_none()
        );
        let recovered_lease = Uuid::new_v4();
        let recovered = claim(
            &restarted.store,
            now + Duration::seconds(121),
            recovered_lease,
        )
        .await
        .unwrap()
        .unwrap();
        assert!(
            source_active(&restarted.store, &recovered, now)
                .await
                .unwrap()
        );
        finish(&state.store, &item.event_key, lease, now, true)
            .await
            .unwrap();
        assert!(
            claim(&state.store, now + Duration::seconds(121), Uuid::new_v4())
                .await
                .unwrap()
                .is_none()
        );
        finish(
            &restarted.store,
            &item.event_key,
            recovered_lease,
            now,
            true,
        )
        .await
        .unwrap();
        let complete: bool = sqlx::query_scalar(
            "SELECT completed_at IS NOT NULL FROM scheduled_alerts WHERE event_key = $1",
        )
        .bind(&item.event_key)
        .fetch_one(pool)
        .await
        .unwrap();
        assert!(complete);
        sqlx::query("DELETE FROM scheduled_alerts WHERE event_key = $1")
            .bind(&item.event_key)
            .execute(pool)
            .await
            .unwrap();
        // Exercise discovery's PostgreSQL query after the lease test, so other
        // concurrent tests' exceptions cannot change which item is claimed.
        discover(&restarted.store, now).await.unwrap();
        let discovered: bool = sqlx::query_scalar(
            "SELECT EXISTS (SELECT 1 FROM scheduled_alerts WHERE event_key = $1)",
        )
        .bind(&item.event_key)
        .fetch_one(pool)
        .await
        .unwrap();
        assert!(discovered);
        sqlx::query("DELETE FROM scheduled_alerts WHERE event_key = $1")
            .bind(item.event_key)
            .execute(pool)
            .await
            .unwrap();
        sqlx::query("DELETE FROM check_exceptions WHERE exception_id = $1")
            .bind(id)
            .execute(pool)
            .await
            .unwrap();
    }
}
