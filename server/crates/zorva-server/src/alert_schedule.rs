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
    // Stale warnings use the last-seen revision; non-compliance uses event time.
    source_expires_at: DateTime<Utc>,
    payload: AlertPayload,
    next_attempt_at: DateTime<Utc>,
    lease_id: Option<Uuid>,
    lease_until: Option<DateTime<Utc>>,
    completed_at: Option<DateTime<Utc>>,
}

fn noncompliant_alert(
    device: zorva_core::DeviceId,
    sequence: u64,
    now: DateTime<Utc>,
) -> ScheduledAlert {
    let source_id = device.to_string();
    let dedup_key = format!("non_compliant:{device}");
    ScheduledAlert {
        event_key: format!("{dedup_key}:{sequence}"),
        source_id,
        source_expires_at: now,
        payload: AlertPayload {
            event_id: Uuid::new_v4().to_string(),
            event_kind: AlertEventKind::DeviceNonCompliantOrStale,
            title: "Device non-compliant".into(),
            message: format!("Device {device} transitioned to non_compliant"),
            device_id: Some(device),
            dedup_key,
            occurred_at: now,
        },
        next_attempt_at: now,
        lease_id: None,
        lease_until: None,
        completed_at: None,
    }
}

pub(crate) fn enqueue_noncompliant_memory(
    alerts: &mut alerts::MemoryAlertsState,
    device: zorva_core::DeviceId,
    sequence: u64,
    now: DateTime<Utc>,
) {
    let item = noncompliant_alert(device, sequence, now);
    alerts.scheduled.insert(item.event_key.clone(), item);
}

pub(crate) async fn enqueue_noncompliant_postgres(
    connection: &mut sqlx::PgConnection,
    device: zorva_core::DeviceId,
    sequence: u64,
    now: DateTime<Utc>,
) -> Result<(), crate::ApiError> {
    let item = noncompliant_alert(device, sequence, now);
    sqlx::query("INSERT INTO scheduled_alerts (event_key, source_id, source_expires_at, payload, next_attempt_at) VALUES ($1, $2, $3, $4, $5)
        ON CONFLICT (event_key) DO UPDATE SET source_expires_at = EXCLUDED.source_expires_at,
          payload = EXCLUDED.payload, next_attempt_at = EXCLUDED.next_attempt_at,
          completed_at = NULL, lease_id = NULL, lease_until = NULL
        WHERE scheduled_alerts.completed_at IS NOT NULL")
        .bind(&item.event_key).bind(&item.source_id).bind(item.source_expires_at).bind(sqlx::types::Json(&item.payload)).bind(now)
        .execute(connection).await.map_err(|_| crate::ApiError::Internal)?;
    Ok(())
}

pub(crate) fn cancel_noncompliant_memory(
    alerts: &mut alerts::MemoryAlertsState,
    device: zorva_core::DeviceId,
    now: DateTime<Utc>,
) {
    let prefix = format!("non_compliant:{device}:");
    for item in alerts
        .scheduled
        .values_mut()
        .filter(|item| item.event_key.starts_with(&prefix) && item.completed_at.is_none())
    {
        item.completed_at = Some(now);
        item.lease_id = None;
        item.lease_until = None;
    }
    crate::alert_digest::cancel_noncompliant_memory(alerts, device);
}

pub(crate) async fn cancel_noncompliant_postgres(
    connection: &mut sqlx::PgConnection,
    device: zorva_core::DeviceId,
    now: DateTime<Utc>,
) -> Result<(), crate::ApiError> {
    sqlx::query("UPDATE scheduled_alerts SET completed_at = $2, lease_id = NULL, lease_until = NULL WHERE source_id = $1 AND event_key LIKE 'non_compliant:%' AND completed_at IS NULL")
        .bind(device.to_string()).bind(now).execute(&mut *connection).await.map_err(|_| crate::ApiError::Internal)?;
    sqlx::query("DELETE FROM alert_digest_queue WHERE payload->>'event_kind' = 'device_non_compliant_or_stale' AND payload->>'dedup_key' = $1")
        .bind(format!("non_compliant:{device}")).execute(connection).await.map_err(|_| crate::ApiError::Internal)?;
    Ok(())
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

fn certificate_key(fingerprint: &str, since: DateTime<Utc>) -> String {
    format!("certificate:{fingerprint}:{}", since.timestamp_micros())
}

fn certificate_alert(
    fingerprint: String,
    since: DateTime<Utc>,
    device: zorva_core::DeviceId,
    hostname: &str,
    expires: DateTime<Utc>,
    now: DateTime<Utc>,
) -> ScheduledAlert {
    let key = certificate_key(&fingerprint, since);
    ScheduledAlert {
        event_key: key.clone(),
        source_id: fingerprint,
        source_expires_at: expires,
        payload: AlertPayload {
            event_id: Uuid::new_v4().to_string(),
            event_kind: AlertEventKind::CertOrTokenExpiring,
            title: "Device certificate expiring".into(),
            message: format!(
                "The certificate last used by device {hostname} ({device}) expires at {}",
                expires.to_rfc3339()
            ),
            device_id: Some(device),
            dedup_key: key,
            occurred_at: now,
        },
        next_attempt_at: now,
        lease_id: None,
        lease_until: None,
        completed_at: None,
    }
}

fn stale_key(device_id: zorva_core::DeviceId, last_seen: DateTime<Utc>) -> String {
    format!("stale:{device_id}:{}", last_seen.timestamp_micros())
}

fn stale_alert(
    device_id: zorva_core::DeviceId,
    hostname: &str,
    last_seen: DateTime<Utc>,
    now: DateTime<Utc>,
) -> ScheduledAlert {
    let key = stale_key(device_id, last_seen);
    // PostgreSQL timestamps have microsecond precision; normalize memory the same way.
    let last_seen = DateTime::from_timestamp_micros(last_seen.timestamp_micros())
        .expect("valid last-seen timestamp");
    ScheduledAlert {
        event_key: key.clone(),
        source_id: device_id.to_string(),
        source_expires_at: last_seen,
        payload: AlertPayload {
            event_id: Uuid::new_v4().to_string(),
            event_kind: AlertEventKind::DeviceNonCompliantOrStale,
            title: "Device has stopped checking in".into(),
            message: format!(
                "Device {hostname} ({device_id}) last checked in at {}",
                last_seen.to_rfc3339()
            ),
            device_id: Some(device_id),
            dedup_key: key,
            occurred_at: now,
        },
        next_attempt_at: now,
        lease_id: None,
        lease_until: None,
        completed_at: None,
    }
}

#[expect(
    clippy::too_many_lines,
    reason = "discovers bounded warnings for each source in both stores"
)]
async fn discover(store: &DeviceStore, now: DateTime<Utc>) -> Result<(), String> {
    let horizon = now + Duration::days(7);
    match store {
        DeviceStore::Memory(mem) => {
            let mut guard = mem.write().await;
            let current_stale_keys: std::collections::BTreeSet<_> = guard
                .devices
                .values()
                .filter(|device| device.record.enrollment == zorva_core::EnrollmentState::Enrolled)
                .map(|device| stale_key(device.record.id, device.record.status.last_seen))
                .collect();
            guard.alerts.scheduled.retain(|key, item| {
                item.completed_at.is_none()
                    || if key.starts_with("stale:") {
                        current_stale_keys.contains(key)
                            || item
                                .completed_at
                                .is_some_and(|at| at > now - Duration::days(30))
                    } else {
                        item.source_expires_at > now - Duration::days(30)
                    }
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
            let mut stale = std::collections::BTreeMap::new();
            for device in guard.devices.values().filter(|device| {
                device.record.enrollment == zorva_core::EnrollmentState::Enrolled
                    && device.record.status.last_seen
                        < now - Duration::days(crate::checks_store::DEFAULT_STALE_DEVICE_DAYS)
                    && !guard
                        .alerts
                        .scheduled
                        .contains_key(&stale_key(device.record.id, device.record.status.last_seen))
            }) {
                stale.insert(
                    (device.record.status.last_seen, device.record.id.as_uuid()),
                    device.record.hostname.clone(),
                );
                if stale.len() > DISCOVERY_LIMIT {
                    stale.pop_last();
                }
            }
            for ((seen, id), hostname) in stale {
                let item = stale_alert(zorva_core::DeviceId::from_uuid(id), &hostname, seen, now);
                guard.alerts.scheduled.insert(item.event_key.clone(), item);
            }
            let mut certificates = std::collections::BTreeMap::new();
            for (device_id, (fingerprint, _, since)) in &guard.certificate_usage {
                let Some(device) = guard.devices.get(device_id) else {
                    continue;
                };
                let Some(cert) = guard.certificates.get(fingerprint) else {
                    continue;
                };
                if device.record.enrollment != zorva_core::EnrollmentState::Enrolled
                    || cert.device_id != *device_id
                    || cert.revoked_at.is_some()
                    || cert.not_after <= now
                    || cert.not_after > now + Duration::hours(1)
                    || guard
                        .alerts
                        .scheduled
                        .contains_key(&certificate_key(fingerprint, *since))
                {
                    continue;
                }
                certificates.insert(
                    (cert.not_after, fingerprint.clone()),
                    (*device_id, device.record.hostname.clone(), *since),
                );
                if certificates.len() > DISCOVERY_LIMIT {
                    certificates.pop_last();
                }
            }
            for ((expires, fingerprint), (device, hostname, since)) in certificates {
                let item = certificate_alert(fingerprint, since, device, &hostname, expires, now);
                guard.alerts.scheduled.insert(item.event_key.clone(), item);
            }
        }
        DeviceStore::Postgres(pool) => {
            sqlx::query("DELETE FROM scheduled_alerts WHERE event_key IN (SELECT s.event_key FROM scheduled_alerts s WHERE s.completed_at IS NOT NULL AND ((s.event_key NOT LIKE 'stale:%' AND s.source_expires_at <= $1 - interval '30 days') OR (s.event_key LIKE 'stale:%' AND s.completed_at <= $1 - interval '30 days' AND NOT EXISTS (SELECT 1 FROM devices d WHERE d.id::text = s.source_id AND d.enrollment = $2 AND COALESCE((d.status->>'last_seen')::timestamptz, d.updated_at) = s.source_expires_at))) ORDER BY s.completed_at, s.event_key LIMIT 100)")
                .bind(now).bind(serde_json::to_string(&zorva_core::EnrollmentState::Enrolled).map_err(|e| e.to_string())?).execute(pool).await.map_err(|e| format!("failed to prune scheduled alerts: {e}"))?;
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
            let stale = sqlx::query("SELECT d.id, d.hostname, COALESCE((d.status->>'last_seen')::timestamptz, d.updated_at) AS last_seen FROM devices d WHERE d.enrollment = $2 AND COALESCE((d.status->>'last_seen')::timestamptz, d.updated_at) < $1 AND NOT EXISTS (SELECT 1 FROM scheduled_alerts s WHERE s.event_key LIKE 'stale:%' AND s.source_id = d.id::text AND s.source_expires_at = COALESCE((d.status->>'last_seen')::timestamptz, d.updated_at)) ORDER BY last_seen, d.id LIMIT $3")
                .bind(now - Duration::days(crate::checks_store::DEFAULT_STALE_DEVICE_DAYS)).bind(serde_json::to_string(&zorva_core::EnrollmentState::Enrolled).map_err(|e| e.to_string())?).bind(i64::try_from(DISCOVERY_LIMIT).expect("limit fits in i64"))
                .fetch_all(pool).await.map_err(|e| format!("failed to find stale devices: {e}"))?;
            for row in stale {
                let id: Uuid = row.try_get("id").map_err(|e| e.to_string())?;
                let hostname: String = row.try_get("hostname").map_err(|e| e.to_string())?;
                let item = stale_alert(
                    zorva_core::DeviceId::from_uuid(id),
                    &hostname,
                    row.try_get("last_seen").map_err(|e| e.to_string())?,
                    now,
                );
                sqlx::query("INSERT INTO scheduled_alerts (event_key, source_id, source_expires_at, payload, next_attempt_at) VALUES ($1, $2, $3, $4, $5) ON CONFLICT DO NOTHING")
                    .bind(&item.event_key).bind(&item.source_id).bind(item.source_expires_at).bind(sqlx::types::Json(&item.payload)).bind(now)
                    .execute(pool).await.map_err(|e| format!("failed to schedule stale device alert: {e}"))?;
            }
            let certificates = sqlx::query("SELECT c.fingerprint_sha256, c.device_id, c.not_after, d.hostname, u.fingerprint_since FROM device_certificate_usage u JOIN device_certificates c ON c.device_id = u.device_id AND c.fingerprint_sha256 = u.fingerprint_sha256 JOIN devices d ON d.id = u.device_id WHERE d.enrollment = $2 AND c.revoked_at IS NULL AND c.not_after > $1 AND c.not_after <= $1 + interval '1 hour' AND NOT EXISTS (SELECT 1 FROM scheduled_alerts s WHERE s.event_key = 'certificate:' || c.fingerprint_sha256 || ':' || ((extract(epoch FROM u.fingerprint_since) * 1000000)::bigint)::text) ORDER BY c.not_after, c.fingerprint_sha256 LIMIT $3")
                .bind(now).bind(serde_json::to_string(&zorva_core::EnrollmentState::Enrolled).map_err(|e| e.to_string())?).bind(i64::try_from(DISCOVERY_LIMIT).expect("limit fits in i64"))
                .fetch_all(pool).await.map_err(|e| format!("failed to find expiring device certificates: {e}"))?;
            for row in certificates {
                let id: Uuid = row.try_get("device_id").map_err(|e| e.to_string())?;
                let hostname: String = row.try_get("hostname").map_err(|e| e.to_string())?;
                let item = certificate_alert(
                    row.try_get("fingerprint_sha256")
                        .map_err(|e| e.to_string())?,
                    row.try_get("fingerprint_since")
                        .map_err(|e| e.to_string())?,
                    zorva_core::DeviceId::from_uuid(id),
                    &hostname,
                    row.try_get("not_after").map_err(|e| e.to_string())?,
                    now,
                );
                sqlx::query("INSERT INTO scheduled_alerts (event_key, source_id, source_expires_at, payload, next_attempt_at) VALUES ($1, $2, $3, $4, $5) ON CONFLICT DO NOTHING")
                    .bind(&item.event_key).bind(&item.source_id).bind(item.source_expires_at).bind(sqlx::types::Json(&item.payload)).bind(now)
                    .execute(pool).await.map_err(|e| format!("failed to schedule certificate alert: {e}"))?;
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
    claim_filtered(store, now, lease, None).await
}

async fn claim_filtered(
    store: &DeviceStore,
    now: DateTime<Utc>,
    lease: Uuid,
    only_key: Option<&str>,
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
                    only_key.is_none_or(|key| item.event_key == key)
                        && item.completed_at.is_none()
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
            let query = if only_key.is_some() {
                "WITH candidate AS (SELECT event_key FROM scheduled_alerts WHERE completed_at IS NULL AND next_attempt_at <= $1 AND (lease_until IS NULL OR lease_until <= $1) AND event_key = $4 ORDER BY next_attempt_at, event_key FOR UPDATE SKIP LOCKED LIMIT 1) UPDATE scheduled_alerts s SET lease_id = $2, lease_until = $3 FROM candidate WHERE s.event_key = candidate.event_key RETURNING s.event_key, s.source_id, s.source_expires_at, s.payload, s.next_attempt_at"
            } else {
                "WITH candidate AS (SELECT event_key FROM scheduled_alerts WHERE completed_at IS NULL AND next_attempt_at <= $1 AND (lease_until IS NULL OR lease_until <= $1) ORDER BY next_attempt_at, event_key FOR UPDATE SKIP LOCKED LIMIT 1) UPDATE scheduled_alerts s SET lease_id = $2, lease_until = $3 FROM candidate WHERE s.event_key = candidate.event_key RETURNING s.event_key, s.source_id, s.source_expires_at, s.payload, s.next_attempt_at"
            };
            let mut query = sqlx::query(query).bind(now).bind(lease).bind(until);
            if let Some(key) = only_key {
                query = query.bind(key);
            }
            let row = query
                .fetch_optional(pool)
                .await
                .map_err(|e| format!("failed to claim scheduled alert: {e}"))?;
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
    } else if let Some(raw) = key.strip_prefix("certificate:") {
        let (fingerprint, micros) = raw
            .rsplit_once(':')
            .ok_or_else(|| "invalid certificate alert key".to_owned())?;
        let micros = micros
            .parse::<i64>()
            .map_err(|e| format!("invalid certificate period: {e}"))?;
        let since = DateTime::<Utc>::from_timestamp_micros(micros)
            .ok_or_else(|| "invalid certificate period".to_owned())?;
        let active = match store {
            DeviceStore::Memory(mem) => {
                let guard = mem.read().await;
                guard.certificates.get(fingerprint).is_some_and(|cert| {
                    cert.revoked_at.is_none() && cert.not_after > now && deadline.is_none_or(|d| d == cert.not_after)
                        && guard.certificate_usage.get(&cert.device_id).is_some_and(|(used, _, started)| used == fingerprint && *started == since)
                        && guard.devices.get(&cert.device_id).is_some_and(|device| device.record.enrollment == zorva_core::EnrollmentState::Enrolled)
                })
            }
            DeviceStore::Postgres(pool) => sqlx::query_scalar::<_, bool>("SELECT EXISTS (SELECT 1 FROM device_certificates c JOIN device_certificate_usage u ON u.device_id = c.device_id AND u.fingerprint_sha256 = c.fingerprint_sha256 JOIN devices d ON d.id = c.device_id WHERE c.fingerprint_sha256 = $1 AND c.revoked_at IS NULL AND c.not_after > $2 AND ($3::timestamptz IS NULL OR c.not_after = $3) AND d.enrollment = $4 AND u.fingerprint_since = $5)")
                .bind(fingerprint).bind(now).bind(deadline).bind(serde_json::to_string(&zorva_core::EnrollmentState::Enrolled).map_err(|e| e.to_string())?).bind(since)
                .fetch_one(pool).await.map_err(|e| format!("failed to check device certificate: {e}"))?,
        };
        Ok(Some(active))
    } else if let Some(raw) = key.strip_prefix("non_compliant:") {
        let id = raw
            .split(':')
            .next()
            .and_then(|id| Uuid::parse_str(id).ok())
            .ok_or_else(|| "invalid non-compliant device ID".to_owned())?;
        let active = match store {
            DeviceStore::Memory(mem) => mem.read().await.devices.get(&zorva_core::DeviceId::from_uuid(id)).is_some_and(|device| {
                device.record.enrollment == zorva_core::EnrollmentState::Enrolled && device.last_confirmed_check_state.unwrap_or(device.record.status.state) == zorva_core::DeviceState::NonCompliant
            }),
            DeviceStore::Postgres(pool) => sqlx::query_scalar::<_, bool>("SELECT EXISTS (SELECT 1 FROM devices WHERE id = $1 AND enrollment = $2 AND COALESCE(status->>'_last_confirmed_check_state', status->>'state') = 'non_compliant')")
                .bind(id).bind(serde_json::to_string(&zorva_core::EnrollmentState::Enrolled).map_err(|e| e.to_string())?)
                .fetch_one(pool).await.map_err(|e| format!("failed to check device compliance: {e}"))?,
        };
        Ok(Some(active))
    } else if let Some(raw) = key.strip_prefix("stale:") {
        let (id, micros) = raw
            .rsplit_once(':')
            .ok_or_else(|| "invalid stale alert key".to_owned())?;
        let id = Uuid::parse_str(id).map_err(|e| format!("invalid stale device ID: {e}"))?;
        let micros = micros
            .parse::<i64>()
            .map_err(|e| format!("invalid stale timestamp: {e}"))?;
        let seen = DateTime::<Utc>::from_timestamp_micros(micros)
            .ok_or_else(|| "invalid stale timestamp".to_owned())?;
        if deadline.is_some_and(|value| value != seen) {
            return Ok(Some(false));
        }
        let active = match store {
            DeviceStore::Memory(mem) => mem.read().await.devices.get(&zorva_core::DeviceId::from_uuid(id)).is_some_and(|d| {
                d.record.enrollment == zorva_core::EnrollmentState::Enrolled && d.record.status.last_seen.timestamp_micros() == micros
                    && d.record.status.last_seen < now - Duration::days(crate::checks_store::DEFAULT_STALE_DEVICE_DAYS)
            }),
            DeviceStore::Postgres(pool) => sqlx::query_scalar::<_, bool>("SELECT EXISTS (SELECT 1 FROM devices d WHERE d.id = $1 AND d.enrollment = $2 AND COALESCE((d.status->>'last_seen')::timestamptz, d.updated_at) = $3 AND COALESCE((d.status->>'last_seen')::timestamptz, d.updated_at) < $4)")
                .bind(id).bind(serde_json::to_string(&zorva_core::EnrollmentState::Enrolled).map_err(|e| e.to_string())?).bind(seen).bind(now - Duration::days(crate::checks_store::DEFAULT_STALE_DEVICE_DAYS)).fetch_one(pool).await.map_err(|e| format!("failed to check stale device: {e}"))?,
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
            let force_individual = !item.event_key.starts_with("stale:")
                && !item.event_key.starts_with("non_compliant:")
                && item.source_expires_at <= next_digest;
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
pub(crate) mod tests {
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

    pub(crate) async fn pending_noncompliance_count(
        store: &DeviceStore,
        device: zorva_core::DeviceId,
    ) -> i64 {
        let prefix = format!("non_compliant:{device}:");
        match store {
            DeviceStore::Memory(mem) => i64::try_from(mem.read().await.alerts.scheduled.values()
                .filter(|item| item.event_key.starts_with(&prefix) && item.completed_at.is_none()).count()).unwrap(),
            DeviceStore::Postgres(pool) => sqlx::query_scalar("SELECT COUNT(*) FROM scheduled_alerts WHERE source_id = $1 AND event_key LIKE 'non_compliant:%' AND completed_at IS NULL")
                .bind(device.to_string()).fetch_one(pool).await.unwrap(),
        }
    }

    #[expect(
        clippy::too_many_lines,
        reason = "covers the complete alert and recovery lifecycle"
    )]
    async fn exercise_pending_checks_do_not_cancel_noncompliance(state: &AppState) {
        use zorva_core::{
            CheckDefinition, CheckMode, CheckResult, CheckStatus, EnforcementOutcome,
            RemediationKind, Severity,
        };
        let app = crate::build_router(state.clone(), &[]);
        let device = zorva_core::DeviceId::new();
        let peer = crate::tests::register_test_device(&app, device, "pending-check-fixture").await;
        let id = CheckId::parse("fixture.pending_check").unwrap();
        let mut request = crate::tests::build_test_sync_req(device, "pending-check-fixture");
        request.check_catalog = vec![CheckDefinition {
            id: id.clone(),
            title: "Fixture".into(),
            description: String::new(),
            area: "fixture".into(),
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
            summary: "failed".into(),
            details: None,
            remediation_hint: None,
            evaluated_at: Utc::now(),
            duration_ms: 0,
        }];
        request.status.check_results_complete = Some(true);
        crate::tests::assign_test_result_policy(state, &mut request).await;
        assert_eq!(
            crate::tests::test_sync(&app, peer.clone(), &request)
                .await
                .status(),
            StatusCode::OK
        );
        assert_eq!(pending_noncompliance_count(&state.store, device).await, 1);
        request.status.check_results_complete = Some(false);
        request.status.check_results.clear();
        assert_eq!(
            crate::tests::test_sync(&app, peer.clone(), &request)
                .await
                .status(),
            StatusCode::OK
        );
        assert_eq!(pending_noncompliance_count(&state.store, device).await, 1);
        let key = format!("non_compliant:{device}");
        assert_eq!(
            scheduled_source_current(&state.store, &key, None, Utc::now())
                .await
                .unwrap(),
            Some(true)
        );
        let mut resumed = crate::tests::build_test_sync_req(device, "pending-check-fixture");
        resumed.check_catalog = request.check_catalog;
        resumed.status.check_policy_fingerprint = request.status.check_policy_fingerprint;
        resumed.status.check_results_complete = Some(true);
        resumed.status.check_results = vec![CheckResult {
            check_id: CheckId::parse("fixture.pending_check").unwrap(),
            status: CheckStatus::Fail,
            mode: CheckMode::Report,
            enforcement: EnforcementOutcome::NotAttempted,
            summary: "failed".into(),
            details: None,
            remediation_hint: None,
            evaluated_at: Utc::now(),
            duration_ms: 0,
        }];
        assert_eq!(
            crate::tests::test_sync(&app, peer.clone(), &resumed)
                .await
                .status(),
            StatusCode::OK
        );
        assert_eq!(pending_noncompliance_count(&state.store, device).await, 1);
        resumed.status.check_results[0].status = CheckStatus::Pass;
        assert_eq!(
            crate::tests::test_sync(&app, peer, &resumed).await.status(),
            StatusCode::OK
        );
        assert_eq!(pending_noncompliance_count(&state.store, device).await, 0);
        assert_eq!(
            scheduled_source_current(&state.store, &key, None, Utc::now())
                .await
                .unwrap(),
            Some(false)
        );
        if let DeviceStore::Postgres(pool) = &state.store {
            sqlx::query("DELETE FROM devices WHERE id = $1")
                .bind(device.as_uuid())
                .execute(pool)
                .await
                .unwrap();
        }
    }

    #[tokio::test]
    async fn memory_pending_checks_preserve_noncompliance_alert() {
        exercise_pending_checks_do_not_cancel_noncompliance(&AppState::default()).await;
    }

    #[tokio::test]
    #[ignore = "requires a disposable ZORVA_TEST_DATABASE_URL PostgreSQL database"]
    async fn postgres_pending_checks_preserve_noncompliance_alert() {
        let url = std::env::var("ZORVA_TEST_DATABASE_URL").unwrap();
        let state = AppState::connect_postgres(&url, None, None, None)
            .await
            .unwrap();
        exercise_pending_checks_do_not_cancel_noncompliance(&state).await;
    }

    #[tokio::test]
    #[expect(
        clippy::too_many_lines,
        reason = "covers authenticated certificate use, renewal, reuse and digest cancellation"
    )]
    async fn certificate_warning_follows_last_authenticated_sync() {
        let state = AppState::default();
        let DeviceStore::Memory(mem) = &state.store else {
            unreachable!()
        };
        let app = crate::build_router(state.clone(), &[]);
        let device = zorva_core::DeviceId::new();
        let peer = crate::tests::register_test_device(&app, device, "cert-fixture").await;
        let first = peer.0.fingerprint.unwrap();
        let second = format!("fixture-{}", Uuid::new_v4());
        let now = Utc::now();
        {
            let mut guard = mem.write().await;
            assert_eq!(guard.certificate_usage[&device].0, first);
            guard.certificates.get_mut(&first).unwrap().not_after = now + Duration::minutes(30);
            guard.certificates.insert(
                second.clone(),
                crate::StoredDeviceCert {
                    device_id: device,
                    fingerprint_sha256: second.clone(),
                    not_after: now + Duration::minutes(40),
                    revoked_at: None,
                    identity_sha256: None,
                },
            );
        }
        discover(&state.store, now).await.unwrap();
        let old_since = mem.read().await.certificate_usage[&device].2;
        let old_key = certificate_key(&first, old_since);
        assert!(mem.read().await.alerts.scheduled.contains_key(&old_key));
        assert!(
            !mem.read()
                .await
                .alerts
                .scheduled
                .keys()
                .any(|key| key.starts_with(&format!("certificate:{second}:")))
        );
        let channel_id = Uuid::new_v4().to_string();
        let old_payload = {
            let mut guard = mem.write().await;
            let payload = guard.alerts.scheduled[&old_key].payload.clone();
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
            payload
        };
        crate::alert_digest::enqueue(
            &state.store,
            &channel_id,
            &old_payload,
            now - Duration::days(2),
            0,
        )
        .await
        .unwrap();
        let second_peer = axum::extract::ConnectInfo(crate::tls::TlsPeer {
            fingerprint: Some(second.clone()),
        });
        let request = crate::tests::build_test_sync_req(device, "cert-fixture");
        assert_eq!(
            crate::tests::test_sync(&app, second_peer, &request)
                .await
                .status(),
            StatusCode::OK
        );
        let new_since = mem.read().await.certificate_usage[&device].2;
        let new_key = certificate_key(&second, new_since);
        crate::record_certificate_usage(&state.store, device, &first, now - Duration::seconds(1))
            .await
            .unwrap();
        assert_eq!(mem.read().await.certificate_usage[&device].0, second);
        crate::alert_digest::flush(&state.store, &state.escrow_master_key, now)
            .await
            .unwrap();
        assert_eq!(mem.read().await.alerts.digests.len(), 0);
        assert_eq!(mem.read().await.alerts.deliveries.len(), 0);
        assert_eq!(
            scheduled_source_current(&state.store, &old_key, None, now)
                .await
                .unwrap(),
            Some(false)
        );
        discover(&state.store, now).await.unwrap();
        assert!(mem.read().await.alerts.scheduled.contains_key(&new_key));
        // An old warning that was canceled must not suppress a later reuse.
        mem.write()
            .await
            .alerts
            .scheduled
            .get_mut(&old_key)
            .unwrap()
            .completed_at = Some(now);
        crate::record_certificate_usage(&state.store, device, &first, now + Duration::seconds(3))
            .await
            .unwrap();
        crate::record_certificate_usage(&state.store, device, &first, now + Duration::seconds(4))
            .await
            .unwrap();
        let reused_key = certificate_key(&first, now + Duration::seconds(3));
        discover(&state.store, now).await.unwrap();
        assert!(mem.read().await.alerts.scheduled.contains_key(&reused_key));
        assert_eq!(
            scheduled_source_current(&state.store, &old_key, None, now)
                .await
                .unwrap(),
            Some(false)
        );
        assert_eq!(
            scheduled_source_current(&state.store, &reused_key, None, now)
                .await
                .unwrap(),
            Some(true)
        );
        mem.write()
            .await
            .certificates
            .get_mut(&first)
            .unwrap()
            .revoked_at = Some(now);
        assert_eq!(
            scheduled_source_current(&state.store, &reused_key, None, now)
                .await
                .unwrap(),
            Some(false)
        );
    }

    #[tokio::test]
    async fn expiring_used_certificate_reaches_webhook_once() {
        let state = AppState::default();
        let DeviceStore::Memory(mem) = &state.store else {
            unreachable!()
        };
        let app = crate::build_router(state.clone(), &[]);
        let device = zorva_core::DeviceId::new();
        let peer = crate::tests::register_test_device(&app, device, "cert-alert-fixture").await;
        let fingerprint = peer.0.fingerprint.unwrap();
        let now = Utc::now();
        mem.write()
            .await
            .certificates
            .get_mut(&fingerprint)
            .unwrap()
            .not_after = now + Duration::minutes(30);
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let (sender, mut receiver) = tokio::sync::mpsc::channel::<AlertPayload>(2);
        let mock = Router::new().route(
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
            axum::serve(listener, mock).await.unwrap();
        });
        let channel_id = Uuid::new_v4().to_string();
        mem.write().await.alerts.channels.insert(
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
        run_once(&state.store, &state.escrow_master_key, now)
            .await
            .unwrap();
        let payload = tokio::time::timeout(std::time::Duration::from_secs(3), receiver.recv())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(payload.event_kind, AlertEventKind::CertOrTokenExpiring);
        assert_eq!(payload.device_id, Some(device));
        assert!(
            payload
                .dedup_key
                .starts_with(&format!("certificate:{fingerprint}:"))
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
    #[expect(
        clippy::too_many_lines,
        reason = "covers stale detection, reconnection, retention, and a new stale period"
    )]
    async fn stale_device_alerts_once_per_checkin_and_rearms_after_reconnection() {
        let state = AppState::default();
        let DeviceStore::Memory(mem) = &state.store else {
            unreachable!()
        };
        let app = crate::build_router(state.clone(), &[]);
        let device = zorva_core::DeviceId::new();
        crate::tests::register_test_device(&app, device, "stale-fixture").await;
        let now = Utc::now();
        let seen = now - Duration::days(8);
        mem.write()
            .await
            .devices
            .get_mut(&device)
            .unwrap()
            .record
            .status
            .last_seen = seen;
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let (sender, mut receiver) = tokio::sync::mpsc::channel::<AlertPayload>(4);
        let mock = Router::new().route(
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
            axum::serve(listener, mock).await.unwrap();
        });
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
                    created_at: now,
                },
                sealed_secret: None,
            },
        );
        run_once(&state.store, &state.escrow_master_key, now)
            .await
            .unwrap();
        let first = tokio::time::timeout(std::time::Duration::from_secs(3), receiver.recv())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(first.dedup_key, stale_key(device, seen));
        // More than 30 days offline must not reset the one-warning state.
        let later = now + Duration::days(31);
        run_once(&state.store, &state.escrow_master_key, later)
            .await
            .unwrap();
        assert!(
            tokio::time::timeout(std::time::Duration::from_millis(100), receiver.recv())
                .await
                .is_err()
        );
        assert_eq!(
            scheduled_source_current(&state.store, &first.dedup_key, None, later)
                .await
                .unwrap(),
            Some(true)
        );
        // Reconnection cancels any queued digest for the old stale period.
        crate::alert_digest::enqueue(
            &state.store,
            &channel_id,
            &first,
            now - Duration::days(2),
            0,
        )
        .await
        .unwrap();
        mem.write()
            .await
            .devices
            .get_mut(&device)
            .unwrap()
            .record
            .status
            .last_seen = later;
        assert_eq!(
            scheduled_source_current(&state.store, &first.dedup_key, None, later)
                .await
                .unwrap(),
            Some(false)
        );
        crate::alert_digest::flush(&state.store, &state.escrow_master_key, later)
            .await
            .unwrap();
        assert_eq!(mem.read().await.alerts.digests.len(), 0);
        // A later stale period produces a new warning.
        run_once(
            &state.store,
            &state.escrow_master_key,
            later + Duration::days(8),
        )
        .await
        .unwrap();
        let second = tokio::time::timeout(std::time::Duration::from_secs(3), receiver.recv())
            .await
            .unwrap()
            .unwrap();
        assert_ne!(first.dedup_key, second.dedup_key);
        task.abort();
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
        reason = "covers PostgreSQL certificate observation, rotation, reuse and revocation"
    )]
    async fn postgres_certificate_warning_follows_observed_certificate() {
        use sqlx::Connection as _;
        let url = std::env::var("ZORVA_TEST_DATABASE_URL").unwrap();
        let mut test_lock = sqlx::PgConnection::connect(&url).await.unwrap();
        sqlx::query("SELECT pg_advisory_lock(784632902)")
            .execute(&mut test_lock)
            .await
            .unwrap();
        let state = AppState::connect_postgres(&url, None, None, None)
            .await
            .unwrap();
        let DeviceStore::Postgres(pool) = &state.store else {
            unreachable!()
        };
        let app = crate::build_router(state.clone(), &[]);
        let device = zorva_core::DeviceId::new();
        let peer = crate::tests::register_test_device(&app, device, "cert-pg-fixture").await;
        let first = peer.0.fingerprint.unwrap();
        let second = format!("fixture-{}", Uuid::new_v4());
        let now = Utc::now();
        let observed: String = sqlx::query_scalar(
            "SELECT fingerprint_sha256 FROM device_certificate_usage WHERE device_id = $1",
        )
        .bind(device.as_uuid())
        .fetch_one(pool)
        .await
        .unwrap();
        assert_eq!(observed, first);
        sqlx::query("UPDATE device_certificates SET not_after = $2 WHERE fingerprint_sha256 = $1")
            .bind(&first)
            .bind(now + Duration::minutes(30))
            .execute(pool)
            .await
            .unwrap();
        sqlx::query("INSERT INTO device_certificates (serial_hex, device_id, fingerprint_sha256, not_before, not_after) VALUES ($1, $2, $1, $3, $4)")
            .bind(&second).bind(device.as_uuid()).bind(now).bind(now + Duration::minutes(40)).execute(pool).await.unwrap();
        discover(&state.store, now).await.unwrap();
        let old_since: DateTime<Utc> = sqlx::query_scalar(
            "SELECT fingerprint_since FROM device_certificate_usage WHERE device_id = $1",
        )
        .bind(device.as_uuid())
        .fetch_one(pool)
        .await
        .unwrap();
        let old_key = certificate_key(&first, old_since);
        let new_key = certificate_key(&second, now + Duration::seconds(1));
        let old_exists: bool = sqlx::query_scalar(
            "SELECT EXISTS (SELECT 1 FROM scheduled_alerts WHERE event_key = $1)",
        )
        .bind(&old_key)
        .fetch_one(pool)
        .await
        .unwrap();
        let new_exists: bool = sqlx::query_scalar(
            "SELECT EXISTS (SELECT 1 FROM scheduled_alerts WHERE event_key = $1)",
        )
        .bind(&new_key)
        .fetch_one(pool)
        .await
        .unwrap();
        assert!(old_exists && !new_exists);
        crate::record_certificate_usage(&state.store, device, &second, now + Duration::seconds(1))
            .await
            .unwrap();
        crate::record_certificate_usage(&state.store, device, &first, now)
            .await
            .unwrap();
        assert_eq!(
            scheduled_source_current(&state.store, &old_key, None, now)
                .await
                .unwrap(),
            Some(false)
        );
        discover(&state.store, now).await.unwrap();
        assert_eq!(
            scheduled_source_current(&state.store, &new_key, None, now)
                .await
                .unwrap(),
            Some(true)
        );
        let new_exists: bool = sqlx::query_scalar(
            "SELECT EXISTS (SELECT 1 FROM scheduled_alerts WHERE event_key = $1)",
        )
        .bind(&new_key)
        .fetch_one(pool)
        .await
        .unwrap();
        assert!(new_exists);
        sqlx::query("UPDATE scheduled_alerts SET completed_at = $2 WHERE event_key = $1")
            .bind(&old_key)
            .bind(now)
            .execute(pool)
            .await
            .unwrap();
        crate::record_certificate_usage(&state.store, device, &first, now + Duration::seconds(3))
            .await
            .unwrap();
        crate::record_certificate_usage(&state.store, device, &first, now + Duration::seconds(4))
            .await
            .unwrap();
        let reused_key = certificate_key(&first, now + Duration::seconds(3));
        discover(&state.store, now).await.unwrap();
        assert_eq!(
            scheduled_source_current(&state.store, &old_key, None, now)
                .await
                .unwrap(),
            Some(false)
        );
        assert_eq!(
            scheduled_source_current(&state.store, &reused_key, None, now)
                .await
                .unwrap(),
            Some(true)
        );
        let reused: bool = sqlx::query_scalar(
            "SELECT EXISTS (SELECT 1 FROM scheduled_alerts WHERE event_key = $1)",
        )
        .bind(&reused_key)
        .fetch_one(pool)
        .await
        .unwrap();
        assert!(reused);
        sqlx::query("UPDATE device_certificates SET revoked_at = $2 WHERE fingerprint_sha256 = $1")
            .bind(&first)
            .bind(now)
            .execute(pool)
            .await
            .unwrap();
        assert_eq!(
            scheduled_source_current(&state.store, &reused_key, None, now)
                .await
                .unwrap(),
            Some(false)
        );
        sqlx::query(
            "DELETE FROM scheduled_alerts WHERE event_key = $1 OR event_key = $2 OR event_key = $3",
        )
        .bind(old_key)
        .bind(new_key)
        .bind(reused_key)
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
    #[ignore = "requires a disposable ZORVA_TEST_DATABASE_URL PostgreSQL database"]
    #[expect(
        clippy::too_many_lines,
        reason = "covers PostgreSQL stale discovery, retention, reconnection and rearming"
    )]
    async fn postgres_stale_alert_rearms_after_reconnection() {
        use sqlx::Connection as _;
        let url = std::env::var("ZORVA_TEST_DATABASE_URL").unwrap();
        let mut test_lock = sqlx::PgConnection::connect(&url).await.unwrap();
        sqlx::query("SELECT pg_advisory_lock(784632902)")
            .execute(&mut test_lock)
            .await
            .unwrap();
        let state = AppState::connect_postgres(&url, None, None, None)
            .await
            .unwrap();
        let DeviceStore::Postgres(pool) = &state.store else {
            unreachable!()
        };
        let app = crate::build_router(state.clone(), &[]);
        let device = zorva_core::DeviceId::new();
        crate::tests::register_test_device(&app, device, "stale-pg-fixture").await;
        let now = Utc::now();
        let set_seen = |seen: DateTime<Utc>| {
            sqlx::query("UPDATE devices SET status = jsonb_set(status, '{last_seen}', to_jsonb($2::text)) WHERE id = $1")
            .bind(device.as_uuid()).bind(seen.to_rfc3339())
        };
        set_seen(now - Duration::days(8))
            .execute(pool)
            .await
            .unwrap();
        let actual: DateTime<Utc> = sqlx::query_scalar(
            "SELECT (status->>'last_seen')::timestamptz FROM devices WHERE id = $1",
        )
        .bind(device.as_uuid())
        .fetch_one(pool)
        .await
        .unwrap();
        let key = stale_key(device, actual);
        discover(&state.store, now).await.unwrap();
        let exists: bool = sqlx::query_scalar(
            "SELECT EXISTS (SELECT 1 FROM scheduled_alerts WHERE event_key = $1)",
        )
        .bind(&key)
        .fetch_one(pool)
        .await
        .unwrap();
        assert!(exists);
        sqlx::query("UPDATE scheduled_alerts SET completed_at = $2 WHERE event_key = $1")
            .bind(&key)
            .bind(now)
            .execute(pool)
            .await
            .unwrap();
        discover(&state.store, now + Duration::days(31))
            .await
            .unwrap();
        let retained: bool = sqlx::query_scalar(
            "SELECT EXISTS (SELECT 1 FROM scheduled_alerts WHERE event_key = $1)",
        )
        .bind(&key)
        .fetch_one(pool)
        .await
        .unwrap();
        assert!(
            retained,
            "a continuously stale device must not re-alert after retention cleanup"
        );
        assert_eq!(
            scheduled_source_current(&state.store, &key, Some(actual), now)
                .await
                .unwrap(),
            Some(true)
        );
        set_seen(now).execute(pool).await.unwrap();
        assert_eq!(
            scheduled_source_current(&state.store, &key, None, now)
                .await
                .unwrap(),
            Some(false)
        );
        discover(&state.store, now + Duration::days(8))
            .await
            .unwrap();
        let new_seen: DateTime<Utc> = sqlx::query_scalar(
            "SELECT (status->>'last_seen')::timestamptz FROM devices WHERE id = $1",
        )
        .bind(device.as_uuid())
        .fetch_one(pool)
        .await
        .unwrap();
        let new_key = stale_key(device, new_seen);
        let rearmed: bool = sqlx::query_scalar(
            "SELECT EXISTS (SELECT 1 FROM scheduled_alerts WHERE event_key = $1)",
        )
        .bind(&new_key)
        .fetch_one(pool)
        .await
        .unwrap();
        assert!(rearmed);
        assert_ne!(key, new_key);
        sqlx::query("DELETE FROM scheduled_alerts WHERE event_key = $1 OR event_key = $2")
            .bind(key)
            .bind(new_key)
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
    #[ignore = "requires a disposable ZORVA_TEST_DATABASE_URL PostgreSQL database"]
    #[expect(
        clippy::too_many_lines,
        reason = "covers PostgreSQL discovery, leases, reconnect and enrollment code state"
    )]
    async fn postgres_scheduled_alert_leases_survive_reconnect() {
        use sqlx::Connection as _;
        let url = std::env::var("ZORVA_TEST_DATABASE_URL").unwrap();
        let mut test_lock = sqlx::PgConnection::connect(&url).await.unwrap();
        sqlx::query("SELECT pg_advisory_lock(784632902)")
            .execute(&mut test_lock)
            .await
            .unwrap();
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
        let claimed = claim_filtered(&state.store, now, lease, Some(&item.event_key))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(claimed.event_key, item.event_key);
        let restarted = AppState::connect_postgres(&url, None, None, None)
            .await
            .unwrap();
        assert!(
            claim_filtered(&restarted.store, now, Uuid::new_v4(), Some(&item.event_key))
                .await
                .unwrap()
                .is_none()
        );
        let recovered_lease = Uuid::new_v4();
        let recovered = claim_filtered(
            &restarted.store,
            now + Duration::seconds(121),
            recovered_lease,
            Some(&item.event_key),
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
            claim_filtered(
                &state.store,
                now + Duration::seconds(121),
                Uuid::new_v4(),
                Some(&item.event_key)
            )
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
