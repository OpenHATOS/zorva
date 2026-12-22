//! Durable, at-least-once delivery of protection-event webhooks.

use axum::{
    Extension, Json,
    extract::{Path, Query, State},
    http::StatusCode,
};
use chrono::{DateTime, Duration, Utc};
use serde::{Deserialize, Serialize};
use sqlx::Row as _;
use uuid::Uuid;
use zorva_core::{AdminAuditEvent, DeviceId, ProtectionEvent};

use crate::{ApiError, AppState, DeviceStore, webhooks};

#[derive(Debug, Clone)]
pub(crate) struct MemoryDelivery {
    pub id: Uuid,
    device_id: DeviceId,
    event: ProtectionEvent,
    attempts: i32,
    dead: bool,
    next_attempt_at: DateTime<Utc>,
    lease_id: Option<Uuid>,
    lease_until: Option<DateTime<Utc>>,
    created_at: DateTime<Utc>,
}

impl MemoryDelivery {
    pub(crate) fn new(device_id: DeviceId, event: ProtectionEvent) -> Self {
        let now = Utc::now();
        Self {
            id: Uuid::new_v4(),
            device_id,
            event,
            attempts: 0,
            dead: false,
            next_attempt_at: now,
            lease_id: None,
            lease_until: None,
            created_at: now,
        }
    }
}

struct Claim {
    id: Uuid,
    lease_id: Uuid,
    device_id: Uuid,
    event: Option<ProtectionEvent>,
    attempts: i32,
}

#[derive(Debug, Serialize, utoipa::ToSchema)]
pub(crate) struct DeadDelivery {
    /// Delivery identifier for retry.
    #[schema(value_type = String, format = "uuid")]
    id: Uuid,
    /// Device that reported the event.
    #[schema(value_type = String, format = "uuid")]
    device_id: Uuid,
    /// Original protection event identifier.
    #[schema(value_type = String, format = "uuid")]
    event_id: Uuid,
    /// Attempts made since the last retry.
    attempts: i32,
    /// UTC time at which delivery was queued.
    #[schema(value_type = String, format = DateTime)]
    created_at: DateTime<Utc>,
}

#[derive(Debug, Default, Deserialize)]
pub(crate) struct DeadLetterQuery {
    /// Number of dead deliveries to skip.
    #[serde(default)]
    offset: u32,
}

fn database_error(error: &sqlx::Error) -> ApiError {
    tracing::error!(%error, "webhook outbox database error");
    ApiError::Internal
}

async fn claim(store: &DeviceStore) -> Result<Option<Claim>, ApiError> {
    let lease_id = Uuid::new_v4();
    match store {
        DeviceStore::Memory(mem) => {
            let now = Utc::now();
            let mut guard = mem.write().await;
            let Some(delivery) = guard
                .webhook_outbox
                .values_mut()
                .filter(|item| {
                    !item.dead
                        && item.next_attempt_at <= now
                        && item.lease_until.is_none_or(|until| until <= now)
                })
                .min_by_key(|item| (item.next_attempt_at, item.created_at, item.id))
            else {
                return Ok(None);
            };
            delivery.attempts += 1;
            delivery.lease_id = Some(lease_id);
            delivery.lease_until = Some(now + Duration::seconds(60));
            Ok(Some(Claim {
                id: delivery.id,
                lease_id,
                device_id: delivery.device_id.as_uuid(),
                event: Some(delivery.event.clone()),
                attempts: delivery.attempts,
            }))
        }
        DeviceStore::Postgres(pool) => {
            let row = sqlx::query("WITH candidate AS (SELECT id FROM webhook_outbox WHERE state = 'pending' AND next_attempt_at <= now() AND (lease_until IS NULL OR lease_until <= now()) ORDER BY next_attempt_at, created_at, id FOR UPDATE SKIP LOCKED LIMIT 1) UPDATE webhook_outbox AS o SET attempts = o.attempts + 1, lease_id = $1, lease_until = now() + interval '60 seconds' FROM candidate, protection_events AS p WHERE o.id = candidate.id AND p.device_id = o.device_id AND p.event_id = o.event_id RETURNING o.id, o.device_id, o.attempts, p.event")
                .bind(lease_id).fetch_optional(pool).await.map_err(|error| database_error(&error))?;
            row.map(|row| {
                Ok(Claim {
                    id: row.try_get("id").map_err(|error| database_error(&error))?,
                    lease_id,
                    device_id: row
                        .try_get("device_id")
                        .map_err(|error| database_error(&error))?,
                    event: serde_json::from_value(
                        row.try_get::<sqlx::types::Json<serde_json::Value>, _>("event")
                            .map_err(|error| database_error(&error))?
                            .0,
                    )
                    .ok(),
                    attempts: row
                        .try_get("attempts")
                        .map_err(|error| database_error(&error))?,
                })
            })
            .transpose()
        }
    }
}

async fn finish(store: &DeviceStore, claim: &Claim, success: bool) -> Result<(), ApiError> {
    let dead = claim.attempts >= i32::try_from(webhooks::MAX_ATTEMPTS).unwrap_or(i32::MAX);
    let delay = webhooks::retry_delays()
        .get(usize::try_from(claim.attempts.saturating_sub(1)).unwrap_or(usize::MAX))
        .copied()
        .unwrap_or_default();
    match store {
        DeviceStore::Memory(mem) => {
            let mut guard = mem.write().await;
            let valid = guard
                .webhook_outbox
                .get(&claim.id)
                .is_some_and(|item| item.lease_id == Some(claim.lease_id));
            if valid && success {
                guard.webhook_outbox.remove(&claim.id);
                guard.tenancy.webhook_delivery_tenants.remove(&claim.id);
            } else if valid && let Some(item) = guard.webhook_outbox.get_mut(&claim.id) {
                item.dead = dead;
                item.lease_id = None;
                item.lease_until = None;
                item.next_attempt_at = Utc::now() + Duration::from_std(delay).unwrap_or_default();
            }
        }
        DeviceStore::Postgres(pool) => {
            if success {
                sqlx::query("DELETE FROM webhook_outbox WHERE id = $1 AND lease_id = $2")
                    .bind(claim.id)
                    .bind(claim.lease_id)
                    .execute(pool)
                    .await
                    .map_err(|error| database_error(&error))?;
            } else {
                sqlx::query("UPDATE webhook_outbox SET state = $3, lease_id = NULL, lease_until = NULL, next_attempt_at = now() + ($4 * interval '1 second') WHERE id = $1 AND lease_id = $2")
                    .bind(claim.id).bind(claim.lease_id).bind(if dead { "dead" } else { "pending" }).bind(i64::try_from(delay.as_secs()).unwrap_or(0))
                    .execute(pool).await.map_err(|error| database_error(&error))?;
            }
        }
    }
    Ok(())
}

/// Starts one bounded worker. Expired leases are reclaimed after a restart.
pub(crate) fn start(store: DeviceStore, config: webhooks::WebhookConfig) {
    tokio::spawn(async move {
        loop {
            match claim(&store).await {
                Ok(Some(item)) => {
                    let success = if let Some(event) = &item.event {
                        match webhooks::payload(&config, item.device_id, event) {
                            Ok(body) => webhooks::post_once(&config, &body).await.is_ok(),
                            Err(_) => false,
                        }
                    } else {
                        tracing::error!(delivery_id = %item.id, "stored webhook event cannot be decoded");
                        false
                    };
                    if !success {
                        tracing::warn!(delivery_id = %item.id, attempt = item.attempts, "webhook delivery failed");
                    }
                    if let Err(error) = finish(&store, &item, success).await {
                        tracing::error!(?error, "could not update webhook delivery");
                    }
                }
                Ok(None) => tokio::time::sleep(std::time::Duration::from_secs(1)).await,
                Err(error) => {
                    tracing::error!(?error, "could not claim webhook delivery");
                    tokio::time::sleep(std::time::Duration::from_secs(5)).await;
                }
            }
        }
    });
}

/// Lists dead deliveries without exposing event data or credentials.
#[utoipa::path(
    get,
    path = "/api/v1/protection/webhook-dead-letters",
    security(("admin_session" = [])),
    params(("offset" = Option<u32>, Query, description = "Number of records to skip; page size is 100")),
    responses(
        (status = 200, description = "Dead deliveries, newest first", body = [DeadDelivery]),
        (status = 400, description = "Invalid offset"),
        (status = 401, description = "Missing administrator session"),
        (status = 500, description = "Database failure")
    )
)]
pub(crate) async fn list_dead(
    State(state): State<AppState>,
    Extension(tenant): Extension<crate::tenancy::TenantContext>,
    Query(query): Query<DeadLetterQuery>,
) -> Result<Json<Vec<DeadDelivery>>, ApiError> {
    let mut items = match &state.store {
        DeviceStore::Memory(mem) => {
            let guard = mem.read().await;
            guard
                .webhook_outbox
                .values()
                .filter(|item| {
                    item.dead && guard.tenancy.webhook_delivery_tenant(item.id) == tenant.tenant_id
                })
                .map(|item| DeadDelivery {
                    id: item.id,
                    device_id: item.device_id.as_uuid(),
                    event_id: item.event.id,
                    attempts: item.attempts,
                    created_at: item.created_at,
                })
                .collect::<Vec<_>>()
        }
        DeviceStore::Postgres(pool) => return Ok(Json(sqlx::query("SELECT id, device_id, event_id, attempts, created_at FROM webhook_outbox WHERE state = 'dead' AND tenant_id = $1 ORDER BY created_at DESC, id DESC LIMIT 100 OFFSET $2").bind(tenant.tenant_id).bind(i64::from(query.offset)).fetch_all(pool).await.map_err(|error| database_error(&error))?.into_iter().map(|row| Ok(DeadDelivery { id: row.try_get("id").map_err(|error| database_error(&error))?, device_id: row.try_get("device_id").map_err(|error| database_error(&error))?, event_id: row.try_get("event_id").map_err(|error| database_error(&error))?, attempts: row.try_get("attempts").map_err(|error| database_error(&error))?, created_at: row.try_get("created_at").map_err(|error| database_error(&error))? })).collect::<Result<Vec<_>, ApiError>>()?)),
    };
    items.sort_by_key(|item| std::cmp::Reverse((item.created_at, item.id)));
    Ok(Json(
        items
            .into_iter()
            .skip(usize::try_from(query.offset).unwrap_or(usize::MAX))
            .take(100)
            .collect(),
    ))
}

/// Requeues a dead delivery for a fresh set of attempts.
#[utoipa::path(
    post,
    path = "/api/v1/protection/webhook-dead-letters/{id}/retry",
    security(("admin_session" = [])),
    params(("id" = String, Path, format = "uuid", description = "Dead delivery ID"), ("x-csrf-token" = String, Header, description = "Session CSRF token")),
    responses(
        (status = 204, description = "Delivery requeued"),
        (status = 400, description = "Invalid delivery ID"),
        (status = 401, description = "Missing administrator session"),
        (status = 403, description = "Insufficient role or invalid CSRF token"),
        (status = 404, description = "Dead delivery not found"),
        (status = 500, description = "Database failure")
    )
)]
pub(crate) async fn retry_dead(
    State(state): State<AppState>,
    Extension(session): Extension<zorva_core::AdminSessionInfo>,
    Path(id): Path<Uuid>,
) -> Result<StatusCode, ApiError> {
    if requeue(&state.store, id, &session.user.email).await? {
        Ok(StatusCode::NO_CONTENT)
    } else {
        Err(ApiError::NotFound(
            "dead webhook delivery not found".to_owned(),
        ))
    }
}

async fn requeue(store: &DeviceStore, id: Uuid, actor: &str) -> Result<bool, ApiError> {
    let audit = AdminAuditEvent {
        event_id: Uuid::new_v4().to_string(),
        actor: Some(actor.to_owned()),
        action: "webhook_retry".to_owned(),
        outcome: "success".to_owned(),
        detail: id.to_string(),
        occurred_at: Utc::now(),
    };
    let updated = match store {
        DeviceStore::Memory(mem) => {
            let mut guard = mem.write().await;
            if let Some(item) = guard.webhook_outbox.get_mut(&id).filter(|item| item.dead) {
                item.dead = false;
                item.attempts = 0;
                item.next_attempt_at = Utc::now();
                guard.admin_auth.audit_events.push(audit);
                true
            } else {
                false
            }
        }
        DeviceStore::Postgres(pool) => {
            let mut tx = pool.begin().await.map_err(|error| database_error(&error))?;
            let updated = sqlx::query("UPDATE webhook_outbox SET state = 'pending', attempts = 0, next_attempt_at = now(), lease_id = NULL, lease_until = NULL WHERE id = $1 AND state = 'dead'")
                .bind(id).execute(&mut *tx).await.map_err(|error| database_error(&error))?.rows_affected() == 1;
            if updated {
                sqlx::query("INSERT INTO admin_audit_events (event_id, actor, action, outcome, detail, occurred_at) VALUES ($1, $2, $3, $4, $5, $6)")
                    .bind(&audit.event_id).bind(&audit.actor).bind(&audit.action).bind(&audit.outcome)
                    .bind(&audit.detail).bind(audit.occurred_at).execute(&mut *tx).await.map_err(|error| database_error(&error))?;
            }
            tx.commit().await.map_err(|error| database_error(&error))?;
            updated
        }
    };
    Ok(updated)
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::{
        body::Body,
        http::{Request, header},
    };
    use std::sync::Arc;
    use tokio::sync::RwLock;
    use tower::ServiceExt as _;

    fn event() -> ProtectionEvent {
        serde_json::from_value(serde_json::json!({
            "id": "6c1e5b1a-0000-4000-8000-0000000000aa",
            "kind": "file_quarantined", "severity": "high", "summary": "fixture",
            "target": "/tmp/fixture", "rule_name": null,
            "occurred_at": "2026-12-01T00:00:00Z"
        }))
        .unwrap()
    }

    #[tokio::test]
    async fn memory_queue_leases_retries_and_redrives_dead_delivery() {
        let store = DeviceStore::Memory(Arc::new(RwLock::new(crate::MemoryStore::default())));
        let device = DeviceId::new();
        let page = zorva_core::ProtectionEventPage {
            events: vec![event()],
            next_cursor: 1,
        };
        crate::protection_events::record_page(&store, device, Some(&page), true)
            .await
            .unwrap();
        let mut delivery_id = Uuid::nil();
        for expected in 1..=3 {
            let item = claim(&store).await.unwrap().unwrap();
            delivery_id = item.id;
            assert_eq!(item.attempts, expected);
            assert!(claim(&store).await.unwrap().is_none());
            finish(&store, &item, false).await.unwrap();
            if let DeviceStore::Memory(mem) = &store
                && let Some(delivery) = mem.write().await.webhook_outbox.get_mut(&delivery_id)
            {
                delivery.next_attempt_at = Utc::now();
            }
        }
        assert!(claim(&store).await.unwrap().is_none());
        let state = AppState {
            store: store.clone(),
            ..AppState::default()
        };
        assert_eq!(
            list_dead(
                State(state.clone()),
                Extension(crate::tenancy::TenantContext::default()),
                Query(DeadLetterQuery::default()),
            )
            .await
            .unwrap()
            .0
            .len(),
            1
        );
        assert!(
            requeue(&state.store, delivery_id, "fixture@example.test")
                .await
                .unwrap()
        );
        let item = claim(&store).await.unwrap().unwrap();
        assert_eq!(item.attempts, 1);
        finish(&store, &item, true).await.unwrap();
        assert!(claim(&store).await.unwrap().is_none());
    }

    #[tokio::test]
    async fn dead_letter_pages_are_ordered_and_include_older_entries() {
        let state = AppState::default();
        let DeviceStore::Memory(mem) = &state.store else {
            panic!("expected memory store");
        };
        let now = Utc::now();
        for n in 0..101 {
            let mut item = MemoryDelivery::new(DeviceId::new(), event());
            item.dead = true;
            item.created_at = now + Duration::seconds(n);
            mem.write().await.webhook_outbox.insert(item.id, item);
        }
        let first = list_dead(
            State(state.clone()),
            Extension(crate::tenancy::TenantContext::default()),
            Query(DeadLetterQuery { offset: 0 }),
        )
        .await
        .unwrap()
        .0;
        let second = list_dead(
            State(state.clone()),
            Extension(crate::tenancy::TenantContext::default()),
            Query(DeadLetterQuery { offset: 100 }),
        )
        .await
        .unwrap()
        .0;
        assert_eq!(first.len(), 100);
        assert_eq!(second.len(), 1);
        assert!(
            first
                .windows(2)
                .all(|pair| pair[0].created_at > pair[1].created_at)
        );
        assert!(first.last().unwrap().created_at > second[0].created_at);
        assert_eq!(
            list_dead(
                State(state),
                Extension(crate::tenancy::TenantContext::default()),
                Query(DeadLetterQuery { offset: u32::MAX }),
            )
            .await
            .unwrap()
            .0
            .len(),
            0
        );
    }

    #[tokio::test]
    async fn expired_lease_cannot_complete_a_new_claim() {
        let store = DeviceStore::Memory(Arc::new(RwLock::new(crate::MemoryStore::default())));
        let delivery = MemoryDelivery::new(DeviceId::new(), event());
        let id = delivery.id;
        if let DeviceStore::Memory(mem) = &store {
            mem.write().await.webhook_outbox.insert(id, delivery);
        }
        let old = claim(&store).await.unwrap().unwrap();
        if let DeviceStore::Memory(mem) = &store {
            mem.write()
                .await
                .webhook_outbox
                .get_mut(&id)
                .unwrap()
                .lease_until = Some(Utc::now() - Duration::seconds(1));
        }
        let new = claim(&store).await.unwrap().unwrap();
        finish(&store, &old, true).await.unwrap();
        if let DeviceStore::Memory(mem) = &store {
            assert!(mem.read().await.webhook_outbox.contains_key(&id));
        }
        finish(&store, &new, true).await.unwrap();
        if let DeviceStore::Memory(mem) = &store {
            assert!(!mem.read().await.webhook_outbox.contains_key(&id));
        }
    }

    #[tokio::test]
    async fn dead_letter_api_requires_admin_and_audits_retries() {
        let state = AppState::default();
        let mut item = MemoryDelivery::new(DeviceId::new(), event());
        item.dead = true;
        let id = item.id;
        if let DeviceStore::Memory(mem) = &state.store {
            mem.write().await.webhook_outbox.insert(id, item);
        }
        let app = crate::build_router(state.clone(), &[]);
        let list = "/api/v1/protection/webhook-dead-letters";
        let retry = format!("{list}/{id}/retry");
        let response = app
            .clone()
            .oneshot(Request::builder().uri(list).body(Body::empty()).unwrap())
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
        let (viewer_cookie, viewer_csrf) =
            crate::tests::create_test_admin_session(&state, zorva_core::AdminRole::Viewer).await;
        let response = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri(list)
                    .header(header::COOKIE, &viewer_cookie)
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        let response = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri(&retry)
                    .header(header::COOKIE, &viewer_cookie)
                    .header("x-csrf-token", viewer_csrf)
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::FORBIDDEN);
        let (owner_cookie, owner_csrf) =
            crate::tests::create_test_admin_session(&state, zorva_core::AdminRole::Owner).await;
        let response = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri(&retry)
                    .header(header::COOKIE, &owner_cookie)
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::FORBIDDEN);
        let response = app
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri(&retry)
                    .header(header::COOKIE, owner_cookie)
                    .header("x-csrf-token", owner_csrf)
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::NO_CONTENT);
        if let DeviceStore::Memory(mem) = &state.store {
            assert!(
                mem.read()
                    .await
                    .admin_auth
                    .audit_events
                    .iter()
                    .any(|event| event.action == "webhook_retry" && event.detail == id.to_string())
            );
        }
    }

    #[tokio::test]
    async fn worker_retries_the_same_signed_event_until_receiver_accepts_it() {
        use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let receiver = tokio::spawn(async move {
            let mut bodies = Vec::new();
            for status in ["500 Internal Server Error", "200 OK"] {
                let (mut stream, _) = listener.accept().await.unwrap();
                let mut buffer = Vec::new();
                let mut chunk = [0_u8; 1024];
                loop {
                    let count = stream.read(&mut chunk).await.unwrap();
                    assert_ne!(count, 0);
                    buffer.extend_from_slice(&chunk[..count]);
                    if let Some(end) = buffer.windows(4).position(|window| window == b"\r\n\r\n") {
                        let headers = String::from_utf8_lossy(&buffer[..end]);
                        let length = headers
                            .lines()
                            .find_map(|line| line.strip_prefix("content-length: "))
                            .unwrap()
                            .parse::<usize>()
                            .unwrap();
                        if buffer.len() >= end + 4 + length {
                            let body = buffer[end + 4..end + 4 + length].to_vec();
                            let signature = webhooks::signature_header("secret", &body);
                            assert!(
                                headers
                                    .lines()
                                    .any(|line| line == format!("x-zorva-signature: {signature}"))
                            );
                            bodies.push(body);
                            break;
                        }
                    }
                }
                stream
                    .write_all(
                        format!(
                            "HTTP/1.1 {status}\r\ncontent-length: 0\r\nconnection: close\r\n\r\n"
                        )
                        .as_bytes(),
                    )
                    .await
                    .unwrap();
            }
            bodies
        });
        let store = DeviceStore::Memory(Arc::new(RwLock::new(crate::MemoryStore::default())));
        let page = zorva_core::ProtectionEventPage {
            events: vec![event()],
            next_cursor: 1,
        };
        crate::protection_events::record_page(&store, DeviceId::new(), Some(&page), true)
            .await
            .unwrap();
        start(
            store.clone(),
            webhooks::WebhookConfig::new(format!("http://{address}/hook"), "secret".to_owned(), 2),
        );
        let bodies = tokio::time::timeout(std::time::Duration::from_secs(5), receiver)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(bodies[0], bodies[1]);
        tokio::time::timeout(std::time::Duration::from_secs(2), async {
            loop {
                if let DeviceStore::Memory(mem) = &store
                    && mem.read().await.webhook_outbox.is_empty()
                {
                    break;
                }
                tokio::time::sleep(std::time::Duration::from_millis(10)).await;
            }
        })
        .await
        .unwrap();
    }

    #[tokio::test]
    #[ignore = "requires a disposable ZORVA_TEST_DATABASE_URL PostgreSQL database"]
    async fn postgres_worker_dead_letters_bad_event_and_delivers_next() {
        use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
        let url = std::env::var("ZORVA_TEST_DATABASE_URL").unwrap();
        let state = AppState::connect_postgres(&url, None, None, None)
            .await
            .unwrap();
        let DeviceStore::Postgres(pool) = &state.store else {
            panic!("expected PostgreSQL")
        };
        let device = DeviceId::new();
        sqlx::query("INSERT INTO devices (id, hostname, platform, form_factor, enrollment, spec, status) VALUES ($1, 'webhook-test', 'linux', 'desktop', 'enrolled', '{}'::jsonb, '{}'::jsonb)")
            .bind(device.as_uuid()).execute(pool).await.unwrap();
        let malformed_event = Uuid::new_v4();
        let malformed_delivery = Uuid::new_v4();
        sqlx::query("INSERT INTO protection_events (device_id, event_id, event) VALUES ($1, $2, '{}'::jsonb)")
            .bind(device.as_uuid()).bind(malformed_event).execute(pool).await.unwrap();
        sqlx::query("INSERT INTO webhook_outbox (id, device_id, event_id, next_attempt_at) VALUES ($1, $2, $3, now() - interval '1 second')")
            .bind(malformed_delivery).bind(device.as_uuid()).bind(malformed_event).execute(pool).await.unwrap();
        let page = zorva_core::ProtectionEventPage {
            events: vec![event()],
            next_cursor: 1,
        };
        crate::protection_events::record_page(&state.store, device, Some(&page), true)
            .await
            .unwrap();
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let receiver = tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.unwrap();
            let mut bytes = Vec::new();
            let mut chunk = [0_u8; 1024];
            loop {
                let count = stream.read(&mut chunk).await.unwrap();
                assert_ne!(count, 0);
                bytes.extend_from_slice(&chunk[..count]);
                if let Some(end) = bytes.windows(4).position(|window| window == b"\r\n\r\n") {
                    let headers = String::from_utf8_lossy(&bytes[..end]);
                    let length: usize = headers
                        .lines()
                        .find_map(|line| line.strip_prefix("content-length: "))
                        .unwrap()
                        .parse()
                        .unwrap();
                    if bytes.len() >= end + 4 + length {
                        let body: serde_json::Value =
                            serde_json::from_slice(&bytes[end + 4..end + 4 + length]).unwrap();
                        assert_eq!(body["event"]["id"], "6c1e5b1a-0000-4000-8000-0000000000aa");
                        break;
                    }
                }
            }
            stream
                .write_all(b"HTTP/1.1 200 OK\r\ncontent-length: 0\r\nconnection: close\r\n\r\n")
                .await
                .unwrap();
        });
        start(
            state.store.clone(),
            webhooks::WebhookConfig::new(format!("http://{address}/hook"), "secret".to_owned(), 2),
        );
        tokio::time::timeout(std::time::Duration::from_secs(10), receiver)
            .await
            .unwrap()
            .unwrap();
        tokio::time::timeout(std::time::Duration::from_secs(10), async {
            loop {
                let state: Option<String> =
                    sqlx::query_scalar("SELECT state FROM webhook_outbox WHERE id = $1")
                        .bind(malformed_delivery)
                        .fetch_optional(pool)
                        .await
                        .unwrap();
                let count: i64 =
                    sqlx::query_scalar("SELECT count(*) FROM webhook_outbox WHERE device_id = $1")
                        .bind(device.as_uuid())
                        .fetch_one(pool)
                        .await
                        .unwrap();
                if state.as_deref() == Some("dead") && count == 1 {
                    break;
                }
                tokio::time::sleep(std::time::Duration::from_millis(100)).await;
            }
        })
        .await
        .expect("worker must deliver the valid event and retain the invalid one");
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
        reason = "covers queue recovery and dead letters together"
    )]
    async fn postgres_webhook_queue_survives_reconnect_and_redrives() {
        let url = std::env::var("ZORVA_TEST_DATABASE_URL").unwrap();
        let state = AppState::connect_postgres(&url, None, None, None)
            .await
            .unwrap();
        let DeviceStore::Postgres(pool) = &state.store else {
            panic!("expected PostgreSQL");
        };
        let device = DeviceId::new();
        sqlx::query("INSERT INTO devices (id, hostname, platform, form_factor, enrollment, spec, status) VALUES ($1, 'webhook-test', 'linux', 'desktop', 'enrolled', '{}'::jsonb, '{}'::jsonb)")
            .bind(device.as_uuid()).execute(pool).await.unwrap();
        let page = zorva_core::ProtectionEventPage {
            events: vec![event()],
            next_cursor: 1,
        };
        crate::protection_events::record_page(&state.store, device, Some(&page), true)
            .await
            .unwrap();
        crate::protection_events::record_page(&state.store, device, Some(&page), true)
            .await
            .unwrap();
        let count: i64 =
            sqlx::query_scalar("SELECT count(*) FROM webhook_outbox WHERE device_id = $1")
                .bind(device.as_uuid())
                .fetch_one(pool)
                .await
                .unwrap();
        assert_eq!(count, 1);
        let reconnected = AppState::connect_postgres(&url, None, None, None)
            .await
            .unwrap();
        let mut delivery_id = Uuid::nil();
        for expected in 1..=3 {
            let item = claim(&reconnected.store).await.unwrap().unwrap();
            delivery_id = item.id;
            assert_eq!(item.attempts, expected);
            assert!(claim(&state.store).await.unwrap().is_none());
            finish(&reconnected.store, &item, false).await.unwrap();
            sqlx::query("UPDATE webhook_outbox SET next_attempt_at = now() WHERE id = $1")
                .bind(item.id)
                .execute(pool)
                .await
                .unwrap();
        }
        assert_eq!(
            list_dead(
                State(state.clone()),
                Extension(crate::tenancy::TenantContext::default()),
                Query(DeadLetterQuery::default()),
            )
            .await
            .unwrap()
            .0
            .len(),
            1
        );
        sqlx::query("CREATE FUNCTION reject_webhook_retry_audit() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN IF NEW.action = 'webhook_retry' THEN RAISE EXCEPTION 'fixture'; END IF; RETURN NEW; END $$").execute(pool).await.unwrap();
        sqlx::query("CREATE TRIGGER reject_webhook_retry_audit BEFORE INSERT ON admin_audit_events FOR EACH ROW EXECUTE FUNCTION reject_webhook_retry_audit()")
            .execute(pool).await.unwrap();
        assert!(
            requeue(&state.store, delivery_id, "fixture@example.test")
                .await
                .is_err()
        );
        let status: (String, i32) =
            sqlx::query_as("SELECT state, attempts FROM webhook_outbox WHERE id = $1")
                .bind(delivery_id)
                .fetch_one(pool)
                .await
                .unwrap();
        assert_eq!(status, ("dead".to_owned(), 3));
        sqlx::query("DROP TRIGGER reject_webhook_retry_audit ON admin_audit_events")
            .execute(pool)
            .await
            .unwrap();
        sqlx::query("DROP FUNCTION reject_webhook_retry_audit()")
            .execute(pool)
            .await
            .unwrap();
        assert!(
            requeue(&state.store, delivery_id, "fixture@example.test")
                .await
                .unwrap()
        );
        let audit_count: i64 = sqlx::query_scalar("SELECT count(*) FROM admin_audit_events WHERE action = 'webhook_retry' AND detail = $1")
            .bind(delivery_id.to_string()).fetch_one(pool).await.unwrap();
        assert_eq!(audit_count, 1);
        let item = claim(&reconnected.store).await.unwrap().unwrap();
        assert_eq!(item.attempts, 1);
        finish(&reconnected.store, &item, true).await.unwrap();
        assert!(claim(&state.store).await.unwrap().is_none());
        let malformed_event = Uuid::new_v4();
        let malformed_delivery = Uuid::new_v4();
        sqlx::query("INSERT INTO protection_events (device_id, event_id, event) VALUES ($1, $2, '{}'::jsonb)")
            .bind(device.as_uuid()).bind(malformed_event).execute(pool).await.unwrap();
        sqlx::query("INSERT INTO webhook_outbox (id, device_id, event_id) VALUES ($1, $2, $3)")
            .bind(malformed_delivery)
            .bind(device.as_uuid())
            .bind(malformed_event)
            .execute(pool)
            .await
            .unwrap();
        for expected in 1..=3 {
            let item = claim(&state.store).await.unwrap().unwrap();
            assert_eq!(item.id, malformed_delivery);
            assert_eq!(item.attempts, expected);
            assert!(item.event.is_none());
            finish(&state.store, &item, false).await.unwrap();
            sqlx::query("UPDATE webhook_outbox SET next_attempt_at = now() WHERE id = $1")
                .bind(malformed_delivery)
                .execute(pool)
                .await
                .unwrap();
        }
        let dead: bool =
            sqlx::query_scalar("SELECT state = 'dead' FROM webhook_outbox WHERE id = $1")
                .bind(malformed_delivery)
                .fetch_one(pool)
                .await
                .unwrap();
        assert!(dead);
        assert!(claim(&state.store).await.unwrap().is_none());
        sqlx::query("DELETE FROM protection_events WHERE device_id = $1 AND event_id = $2")
            .bind(device.as_uuid())
            .bind(malformed_event)
            .execute(pool)
            .await
            .unwrap();
        sqlx::query("WITH events AS (INSERT INTO protection_events (device_id, event_id, event) SELECT $1, gen_random_uuid(), '{}'::jsonb FROM generate_series(1, 101) RETURNING event_id) INSERT INTO webhook_outbox (id, device_id, event_id, state) SELECT gen_random_uuid(), $1, event_id, 'dead' FROM events")
            .bind(device.as_uuid()).execute(pool).await.unwrap();
        let first = list_dead(
            State(state.clone()),
            Extension(crate::tenancy::TenantContext::default()),
            Query(DeadLetterQuery { offset: 0 }),
        )
        .await
        .unwrap()
        .0;
        let second = list_dead(
            State(state.clone()),
            Extension(crate::tenancy::TenantContext::default()),
            Query(DeadLetterQuery { offset: 100 }),
        )
        .await
        .unwrap()
        .0;
        assert_eq!(first.len(), 100);
        assert_eq!(second.len(), 1);
        assert!(first.iter().all(|item| item.id != second[0].id));
        sqlx::query("DELETE FROM devices WHERE id = $1")
            .bind(device.as_uuid())
            .execute(pool)
            .await
            .unwrap();
    }
}
