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

fn enrollment_code_alert(id: String, expires: DateTime<Utc>, now: DateTime<Utc>) -> ScheduledAlert {
    let key = format!("enrollment:{id}");
    let message = format!("Enrollment code {id} expires at {}", expires.to_rfc3339());
    ScheduledAlert {
        event_key: key.clone(),
        source_id: id,
        source_expires_at: expires,
        payload: AlertPayload {
            event_id: Uuid::new_v4().to_string(),
            event_kind: AlertEventKind::CertOrTokenExpiring,
            title: "Enrollment code expiring".into(),
            message,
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
            let mut codes = std::collections::BTreeSet::new();
            for code in guard
                .enrollment
                .codes
                .values()
                .map(|code| &code.view)
                .filter(|code| {
                    code.revoked_at.is_none()
                        && code.used_count < code.max_uses
                        && code.expires_at > now
                        && code.expires_at <= now + Duration::hours(1)
                        && !guard
                            .alerts
                            .scheduled
                            .contains_key(&format!("enrollment:{}", code.code_id))
                })
            {
                codes.insert((code.expires_at, code.code_id.clone()));
                if codes.len() > DISCOVERY_LIMIT {
                    codes.pop_last();
                }
            }
            for (expires, id) in codes {
                let item = enrollment_code_alert(id, expires, now);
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
            let codes = sqlx::query("SELECT c.code_id, c.expires_at FROM enrollment_codes c WHERE c.revoked_at IS NULL AND c.used_count < c.max_uses AND c.expires_at > $1 AND c.expires_at <= $1 + interval '1 hour' AND NOT EXISTS (SELECT 1 FROM scheduled_alerts s WHERE s.event_key = 'enrollment:' || c.code_id) ORDER BY c.expires_at, c.code_id LIMIT $2")
                .bind(now).bind(i64::try_from(DISCOVERY_LIMIT).expect("limit fits in i64"))
                .fetch_all(pool).await.map_err(|e| format!("failed to find expiring enrollment codes: {e}"))?;
            for row in codes {
                let item = enrollment_code_alert(
                    row.try_get("code_id").map_err(|e| e.to_string())?,
                    row.try_get("expires_at").map_err(|e| e.to_string())?,
                    now,
                );
                sqlx::query("INSERT INTO scheduled_alerts (event_key, source_id, source_expires_at, payload, next_attempt_at) VALUES ($1, $2, $3, $4, $5) ON CONFLICT DO NOTHING")
                    .bind(&item.event_key).bind(&item.source_id).bind(item.source_expires_at).bind(sqlx::types::Json(&item.payload)).bind(now)
                    .execute(pool).await.map_err(|e| format!("failed to schedule enrollment alert: {e}"))?;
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

/// Checks whether a recognized scheduled warning still applies. Unknown keys return `None`.
pub(crate) async fn scheduled_source_current(
    store: &DeviceStore,
    key: &str,
    deadline: Option<DateTime<Utc>>,
    now: DateTime<Utc>,
) -> Result<Option<bool>, String> {
    if let Some(id) = key.strip_prefix("exception:") {
        let active = match store {
            DeviceStore::Memory(mem) => mem.read().await.exceptions.exceptions.get(id).is_some_and(|e| e.expires_at > now && deadline.is_none_or(|d| d == e.expires_at)),
            DeviceStore::Postgres(pool) => sqlx::query_scalar::<_, bool>("SELECT EXISTS (SELECT 1 FROM check_exceptions WHERE exception_id = $1 AND expires_at > $2 AND ($3::timestamptz IS NULL OR expires_at = $3))")
                .bind(id).bind(now).bind(deadline).fetch_one(pool).await.map_err(|e| format!("failed to check exception: {e}"))?,
        };
        Ok(Some(active))
    } else if let Some(id) = key.strip_prefix("enrollment:") {
        let active = match store {
            DeviceStore::Memory(mem) => mem.read().await.enrollment.codes.get(id).is_some_and(|code| {
                let view = &code.view;
                view.revoked_at.is_none() && view.used_count < view.max_uses && view.expires_at > now && deadline.is_none_or(|d| d == view.expires_at)
            }),
            DeviceStore::Postgres(pool) => sqlx::query_scalar::<_, bool>("SELECT EXISTS (SELECT 1 FROM enrollment_codes WHERE code_id = $1 AND revoked_at IS NULL AND used_count < max_uses AND expires_at > $2 AND ($3::timestamptz IS NULL OR expires_at = $3))")
                .bind(id).bind(now).bind(deadline).fetch_one(pool).await.map_err(|e| format!("failed to check enrollment code: {e}"))?,
        };
        Ok(Some(active))
    } else {
        Ok(None)
    }
}

async fn source_active(
    store: &DeviceStore,
    item: &ScheduledAlert,
    now: DateTime<Utc>,
) -> Result<bool, String> {
    Ok(
        scheduled_source_current(store, &item.event_key, Some(item.source_expires_at), now)
            .await?
            .unwrap_or(false),
    )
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
    async fn enrollment_warnings_skip_used_revoked_and_expired_codes() {
        use crate::enrollment::StoredEnrollmentCode;
        use zorva_core::EnrollmentCodeView;
        let state = AppState::default();
        let DeviceStore::Memory(mem) = &state.store else {
            unreachable!()
        };
        let now = Utc::now();
        let cases = [
            ("active", now + Duration::minutes(30), None, 0),
            ("used", now + Duration::minutes(30), None, 1),
            ("revoked", now + Duration::minutes(30), Some(now), 0),
            ("expired", now - Duration::minutes(1), None, 0),
            ("later", now + Duration::hours(2), None, 0),
        ];
        {
            let mut guard = mem.write().await;
            for (id, expires, revoked_at, used_count) in cases {
                guard.enrollment.codes.insert(
                    id.to_owned(),
                    StoredEnrollmentCode {
                        code_hash: format!("secret-hash-{id}"),
                        view: EnrollmentCodeView {
                            code_id: id.to_owned(),
                            max_uses: 1,
                            used_count,
                            default_pack_id: None,
                            created_by: "fixture".into(),
                            created_at: now,
                            expires_at: expires,
                            revoked_at,
                            compact_code: None,
                        },
                    },
                );
            }
        }
        discover(&state.store, now).await.unwrap();
        {
            let guard = mem.read().await;
            assert_eq!(guard.alerts.scheduled.len(), 1);
            let item = &guard.alerts.scheduled["enrollment:active"];
            assert_eq!(item.payload.event_kind, AlertEventKind::CertOrTokenExpiring);
            assert!(
                !serde_json::to_string(&item.payload)
                    .unwrap()
                    .contains("secret-hash")
            );
        }
        assert_eq!(
            scheduled_source_current(&state.store, "enrollment:active", None, now)
                .await
                .unwrap(),
            Some(true)
        );
        mem.write()
            .await
            .enrollment
            .codes
            .get_mut("active")
            .unwrap()
            .view
            .revoked_at = Some(now);
        run_once(&state.store, &state.escrow_master_key, now)
            .await
            .unwrap();
        assert!(
            mem.read().await.alerts.scheduled["enrollment:active"]
                .completed_at
                .is_some()
        );
        assert_eq!(
            scheduled_source_current(&state.store, "enrollment:active", None, now)
                .await
                .unwrap(),
            Some(false)
        );
    }

    #[tokio::test]
    async fn expiring_enrollment_code_reaches_matching_webhook_once() {
        use crate::enrollment::StoredEnrollmentCode;
        use zorva_core::EnrollmentCodeView;
        let state = AppState::default();
        let DeviceStore::Memory(mem) = &state.store else {
            unreachable!()
        };
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let (sender, mut receiver) = tokio::sync::mpsc::channel::<AlertPayload>(2);
        let app = Router::new().route(
            "/",
            post(move |axum::Json(payload): axum::Json<AlertPayload>| {
                let sender = sender.clone();
                async move {
                    sender.send(payload).await.unwrap();
                    StatusCode::OK
                }
            }),
        );
        let task = tokio::spawn(async move {
            axum::serve(listener, app).await.unwrap();
        });
        let now = Utc::now();
        let channel_id = Uuid::new_v4().to_string();
        {
            let mut guard = mem.write().await;
            guard.enrollment.codes.insert(
                "fixture".into(),
                StoredEnrollmentCode {
                    code_hash: "private-hash".into(),
                    view: EnrollmentCodeView {
                        code_id: "fixture".into(),
                        max_uses: 1,
                        used_count: 0,
                        default_pack_id: None,
                        created_by: "fixture".into(),
                        created_at: now,
                        expires_at: now + Duration::minutes(30),
                        revoked_at: None,
                        compact_code: None,
                    },
                },
            );
            guard.alerts.channels.insert(
                channel_id.clone(),
                StoredAlertChannel {
                    view: AlertChannelView {
                        channel_id,
                        name: "fixture".into(),
                        kind: AlertChannelKind::Webhook,
                        target: format!("http://{address}/"),
                        recipient: None,
                        has_secret: false,
                        event_filters: vec![AlertEventKind::CertOrTokenExpiring],
                        daily_digest: false,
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
        let payload = tokio::time::timeout(std::time::Duration::from_secs(3), receiver.recv())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(payload.event_kind, AlertEventKind::CertOrTokenExpiring);
        assert_eq!(payload.dedup_key, "enrollment:fixture");
        assert!(
            !serde_json::to_string(&payload)
                .unwrap()
                .contains("private-hash")
        );
        run_once(&state.store, &state.escrow_master_key, Utc::now())
            .await
            .unwrap();
        assert!(
            tokio::time::timeout(std::time::Duration::from_millis(100), receiver.recv())
                .await
                .is_err()
        );
        task.abort();
    }

    #[tokio::test]
    async fn revoked_enrollment_code_is_removed_from_digest() {
        use crate::enrollment::StoredEnrollmentCode;
        use zorva_core::EnrollmentCodeView;
        let state = AppState::default();
        let DeviceStore::Memory(mem) = &state.store else {
            unreachable!()
        };
        let now = Utc::now();
        let channel_id = Uuid::new_v4().to_string();
        {
            let mut guard = mem.write().await;
            guard.enrollment.codes.insert(
                "fixture".into(),
                StoredEnrollmentCode {
                    code_hash: "secret".into(),
                    view: EnrollmentCodeView {
                        code_id: "fixture".into(),
                        max_uses: 1,
                        used_count: 0,
                        default_pack_id: None,
                        created_by: "fixture".into(),
                        created_at: now,
                        expires_at: now + Duration::hours(1),
                        revoked_at: None,
                        compact_code: None,
                    },
                },
            );
            guard.alerts.channels.insert(
                channel_id.clone(),
                StoredAlertChannel {
                    view: AlertChannelView {
                        channel_id: channel_id.clone(),
                        name: "fixture".into(),
                        kind: AlertChannelKind::Webhook,
                        target: "http://127.0.0.1:1".into(),
                        recipient: None,
                        has_secret: false,
                        event_filters: vec![],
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
        let payload =
            enrollment_code_alert("fixture".into(), now + Duration::hours(1), now).payload;
        crate::alert_digest::enqueue(
            &state.store,
            &channel_id,
            &payload,
            now - Duration::days(2),
            0,
        )
        .await
        .unwrap();
        mem.write()
            .await
            .enrollment
            .codes
            .get_mut("fixture")
            .unwrap()
            .view
            .revoked_at = Some(now);
        crate::alert_digest::flush(&state.store, &state.escrow_master_key, now)
            .await
            .unwrap();
        let guard = mem.read().await;
        assert_eq!(guard.alerts.digests.len(), 0);
        assert_eq!(guard.alerts.deliveries.len(), 0);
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
    #[expect(
        clippy::too_many_lines,
        reason = "covers PostgreSQL discovery, leases, reconnect and enrollment code state"
    )]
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
        let code_id = Uuid::new_v4().to_string();
        let code_hash = Uuid::new_v4().to_string();
        let code_expiry = now + Duration::minutes(30);
        sqlx::query("INSERT INTO enrollment_codes (code_id, code_hash, max_uses, used_count, created_by, created_at, expires_at) VALUES ($1, $2, 1, 0, 'fixture', $3, $4)")
            .bind(&code_id).bind(&code_hash).bind(now).bind(code_expiry).execute(pool).await.unwrap();
        discover(&restarted.store, now).await.unwrap();
        let code_key = format!("enrollment:{code_id}");
        let payload: sqlx::types::Json<AlertPayload> =
            sqlx::query_scalar("SELECT payload FROM scheduled_alerts WHERE event_key = $1")
                .bind(&code_key)
                .fetch_one(pool)
                .await
                .unwrap();
        assert_eq!(payload.0.event_kind, AlertEventKind::CertOrTokenExpiring);
        assert!(
            !serde_json::to_string(&payload.0)
                .unwrap()
                .contains(&code_hash)
        );
        assert_eq!(
            scheduled_source_current(&restarted.store, &code_key, Some(code_expiry), now)
                .await
                .unwrap(),
            Some(true)
        );
        sqlx::query("UPDATE enrollment_codes SET used_count = max_uses WHERE code_id = $1")
            .bind(&code_id)
            .execute(pool)
            .await
            .unwrap();
        assert_eq!(
            scheduled_source_current(&restarted.store, &code_key, Some(code_expiry), now)
                .await
                .unwrap(),
            Some(false)
        );
        sqlx::query("DELETE FROM scheduled_alerts WHERE event_key = $1")
            .bind(code_key)
            .execute(pool)
            .await
            .unwrap();
        sqlx::query("DELETE FROM enrollment_codes WHERE code_id = $1")
            .bind(code_id)
            .execute(pool)
            .await
            .unwrap();
    }
}
