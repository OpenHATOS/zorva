//! Storage for endpoint protection events received through authenticated sync.

use axum::Json;
use axum::extract::{Path, Query, State};
use axum::http::header;
use axum::response::{IntoResponse, Response};
use sqlx::types::Json as SqlJson;
use zorva_core::{DeviceId, MAX_SYNC_PROTECTION_EVENTS, ProtectionEvent, ProtectionEventPage};

use crate::{ApiError, AppState, DeviceStore, get_device};

const RECENT_EVENT_LIMIT: u16 = 100;

pub(crate) fn validate_page(page: Option<&ProtectionEventPage>) -> Result<(), ApiError> {
    if page.is_some_and(|page| {
        page.events.is_empty()
            || page.events.len() > MAX_SYNC_PROTECTION_EVENTS
            || page.next_cursor == 0
    }) {
        return Err(ApiError::BadRequest(
            "invalid protection event page".to_owned(),
        ));
    }
    Ok(())
}

pub(crate) async fn record_page(
    store: &DeviceStore,
    device_id: DeviceId,
    page: Option<&ProtectionEventPage>,
    queue_webhooks: bool,
) -> Result<(Option<u64>, Vec<ProtectionEvent>), ApiError> {
    let Some(page) = page else {
        return Ok((None, Vec::new()));
    };
    let mut inserted = Vec::new();
    match store {
        DeviceStore::Memory(mem) => {
            let mut guard = mem.write().await;
            let events = guard.protection_events.entry(device_id).or_default();
            for event in &page.events {
                if !events.iter().any(|old| old.id == event.id) {
                    events.push(event.clone());
                    inserted.push(event.clone());
                }
            }
            if queue_webhooks {
                let device_tenant = guard.tenancy.device_tenant(device_id);
                for event in &inserted {
                    let delivery =
                        crate::webhook_outbox::MemoryDelivery::new(device_id, event.clone());
                    guard
                        .tenancy
                        .webhook_delivery_tenants
                        .insert(delivery.id, device_tenant);
                    guard.webhook_outbox.insert(delivery.id, delivery);
                }
            }
        }
        DeviceStore::Postgres(pool) => {
            let mut tx = pool.begin().await.map_err(|err| store_error(&err))?;
            let device_tenant: uuid::Uuid = sqlx::query_scalar(
                "SELECT COALESCE((SELECT tenant_id FROM devices WHERE id = $1), $2)",
            )
            .bind(device_id.as_uuid())
            .bind(crate::tenancy::DEFAULT_TENANT_ID)
            .fetch_one(&mut *tx)
            .await
            .map_err(|err| store_error(&err))?;
            for event in &page.events {
                let rows = sqlx::query(
                    "INSERT INTO protection_events (device_id, tenant_id, event_id, event)
                     VALUES ($1, $2, $3, $4) ON CONFLICT (device_id, event_id) DO NOTHING",
                )
                .bind(device_id.as_uuid())
                .bind(device_tenant)
                .bind(event.id)
                .bind(SqlJson(event.clone()))
                .execute(&mut *tx)
                .await
                .map_err(|err| store_error(&err))?;
                if rows.rows_affected() == 1 {
                    if queue_webhooks {
                        sqlx::query("INSERT INTO webhook_outbox (id, tenant_id, device_id, event_id) VALUES ($1, $2, $3, $4)")
                            .bind(uuid::Uuid::new_v4()).bind(device_tenant).bind(device_id.as_uuid()).bind(event.id)
                            .execute(&mut *tx).await.map_err(|err| store_error(&err))?;
                    }
                    inserted.push(event.clone());
                }
            }
            tx.commit().await.map_err(|err| store_error(&err))?;
        }
    }
    Ok((Some(page.next_cursor), inserted))
}

/// Returns up to 100 recent protection events for a device, newest first.
#[utoipa::path(
    get, path = "/api/v1/devices/{id}/protection/events", security(("admin_session" = [])),
    params(("id" = String, Path, format = "uuid", description = "Device identifier")),
    responses(
        (status = 200, description = "Recent protection events in reverse receipt order", body = [crate::api_schema::ProtectionEventSchema]),
        (status = 400, description = "Invalid device identifier"),
        (status = 401, description = "Missing administrator session"),
        (status = 403, description = "Insufficient role"),
        (status = 404, description = "Device not found"),
        (status = 500, description = "Storage failure")
    )
)]
pub(crate) async fn list_recent(
    State(state): State<AppState>,
    Path(raw_id): Path<String>,
) -> Result<Json<Vec<ProtectionEvent>>, ApiError> {
    let Json(device) = get_device(State(state.clone()), Path(raw_id)).await?;
    let id = device.id;
    let events = match &state.store {
        DeviceStore::Memory(mem) => {
            mem.read()
                .await
                .protection_events
                .get(&id)
                .map_or_else(Vec::new, |events| {
                    events
                        .iter()
                        .rev()
                        .take(usize::from(RECENT_EVENT_LIMIT))
                        .cloned()
                        .collect()
                })
        }
        DeviceStore::Postgres(pool) => sqlx::query_scalar::<_, SqlJson<ProtectionEvent>>(
            "SELECT event FROM protection_events WHERE device_id = $1
             ORDER BY received_seq DESC LIMIT $2",
        )
        .bind(id.as_uuid())
        .bind(i64::from(RECENT_EVENT_LIMIT))
        .fetch_all(pool)
        .await
        .map_err(|err| store_error(&err))?
        .into_iter()
        .map(|SqlJson(event)| event)
        .collect(),
    };
    Ok(Json(events))
}

fn store_error(err: &sqlx::Error) -> ApiError {
    tracing::error!(%err, "protection event storage failed");
    ApiError::Internal
}

#[cfg(test)]
mod tests {
    use super::ocsf_lines;
    use zorva_core::{DeviceId, ProtectionEvent};

    fn sample_event() -> ProtectionEvent {
        serde_json::from_value(serde_json::json!({
            "id": "6c1e5b1a-0000-4000-8000-000000000001",
            "kind": "file_quarantined",
            "severity": "high",
            "summary": "Quarantined test fixture",
            "target": "/var/lib/zorva/synthetic-test.txt",
            "rule_name": null,
            "occurred_at": "2026-12-01T00:00:00Z"
        }))
        .expect("sample event")
    }

    #[test]
    fn exports_one_ocsf_line_per_event_with_the_device_id() {
        let device = DeviceId::new();
        let body = ocsf_lines(&[(device, sample_event())]).expect("render");

        assert!(body.ends_with('\n'));
        let value: serde_json::Value = serde_json::from_str(body.trim()).expect("json line");
        assert_eq!(
            value["unmapped"]["device_id"],
            serde_json::json!(device.as_uuid().to_string())
        );
        assert_eq!(value["device"]["uid"], device.as_uuid().to_string());
        assert_eq!(value["device"]["type_id"], 0);
        assert!(value.get("device_id").is_none());
        assert!(value.get("class_uid").is_some());
        assert_eq!(
            value["metadata"]["uid"],
            "6c1e5b1a-0000-4000-8000-000000000001"
        );
        assert!(value.get("finding_info").is_none());
    }

    #[test]
    fn device_identity_uses_only_attributes_defined_for_each_class() {
        use super::ocsf_event;
        use zorva_core::protection::EventKind;
        let device = uuid::Uuid::new_v4();
        for (kind, has_device) in [
            (EventKind::FileQuarantined, true),
            (EventKind::SuspiciousProcessChain, true),
            (EventKind::ExecutionBlocked, true),
            (EventKind::NetworkFqdnBlocked, false),
            (EventKind::FeedUpdated, false),
        ] {
            let mut event = sample_event();
            event.kind = kind;
            let value = ocsf_event(device, &event).expect("project event");
            assert_eq!(value["unmapped"]["device_id"], device.to_string());
            assert_eq!(value.get("device").is_some(), has_device);
            assert!(value.get("device_id").is_none());
        }
    }

    /// This test sends synthetic events to the public OCSF schema service.
    #[tokio::test]
    #[ignore = "requires network access to the public OCSF validator"]
    async fn synthetic_fleet_events_pass_official_ocsf_validation() {
        let cases = [
            ("network_ip_blocked", "203.0.113.10", None),
            ("network_ip_blocked", "203.0.113.0/24", None),
            (
                "network_fqdn_blocked",
                "example.invalid",
                Some("192.0.2.20"),
            ),
            (
                "network_fqdn_blocked",
                "example.invalid",
                Some("2001:db8::20"),
            ),
            ("network_fqdn_blocked", "example.invalid", None),
            ("file_malicious", "/tmp/synthetic", None),
            ("file_quarantined", "/tmp/synthetic", None),
            ("file_restored", "/tmp/synthetic", None),
            ("file_restored", "", None),
            ("feed_updated", "threat_feeds", None),
            ("feed_rollback", "threat_feeds", None),
            ("suspicious_process_chain", "/tmp/synthetic", None),
            ("ransomware_canary_tripped", "/tmp/synthetic", None),
            ("ransomware_entropy_burst", "/tmp/synthetic", None),
            ("persistence_changed", "/tmp/synthetic", None),
            ("integrity_changed", "/tmp/synthetic", None),
            ("usb_device_attached", "synthetic-usb", None),
            ("execution_blocked", "/tmp/synthetic", None),
            ("execution_blocked", "/tmp/audited", None),
            ("execution_blocked", "/tmp/unconfirmed", None),
        ];
        let client = reqwest::Client::builder()
            .timeout(std::time::Duration::from_secs(10))
            .build()
            .unwrap();
        let device = uuid::Uuid::from_u128(123);
        for (kind, target, source) in cases {
            let mut wire = serde_json::json!({
                "id": "00000000-0000-0000-0000-000000000007",
                "kind": kind,
                "severity": "high",
                "summary": "synthetic event",
                "target": target,
                "rule_name": "synthetic",
                "occurred_at": "2026-01-01T00:00:00Z",
                "network_src_ip": source
            });
            if matches!(
                kind,
                "file_malicious" | "file_quarantined" | "file_restored"
            ) {
                wire["file_sha256"] = serde_json::json!("ab".repeat(32));
            }
            if kind == "suspicious_process_chain" {
                wire["process"] = serde_json::json!({
                    "process": {"pid": 42, "ppid": 1, "comm": "synthetic",
                        "exe": "/usr/bin/synthetic", "started_at": "2026-01-01T00:00:00Z"},
                    "ancestors": [], "lineage": "synthetic"
                });
            }
            if kind == "execution_blocked" {
                wire["execution_outcome"] = serde_json::json!(match target {
                    "/tmp/audited" => "audited",
                    "/tmp/unconfirmed" => "unconfirmed",
                    _ => "blocked",
                });
            }
            let event: ProtectionEvent = serde_json::from_value(wire).unwrap();
            let value = super::ocsf_event(device, &event).unwrap();
            let result: serde_json::Value = client
                .post("https://schema.ocsf.io/api/1.4.0/v2/validate")
                .json(&value)
                .send()
                .await
                .expect("contact OCSF validator")
                .error_for_status()
                .expect("OCSF validator HTTP response")
                .json()
                .await
                .expect("OCSF validator JSON response");
            assert_eq!(result["error_count"], 0, "{kind} ({target}): {result}");
            assert_eq!(result["warning_count"], 0, "{kind} ({target}): {result}");
        }
    }
}

#[derive(Debug, serde::Deserialize, utoipa::ToSchema)]
pub(crate) struct FleetExportQuery {
    /// Maximum number of events to return, 1-5000.
    limit: Option<u16>,
}

/// Returns recent protection events for every device as OCSF JSON lines.
#[utoipa::path(
    get,
    path = "/api/v1/protection/events/ocsf",
    security(("admin_session" = [])),
    params(("limit" = Option<u16>, Query, description = "Maximum events, 1-5000")),
    responses(
        (status = 200, description = "Newline-delimited OCSF JSON", body = String, content_type = "application/x-ndjson"),
        (status = 401, description = "Missing an administrator session")
    )
)]
pub(crate) async fn export_ocsf(
    State(state): State<AppState>,
    axum::Extension(tenant): axum::Extension<crate::tenancy::TenantContext>,
    Query(params): Query<FleetExportQuery>,
) -> Result<Response, ApiError> {
    let limit = params.limit.unwrap_or(1000).clamp(1, 5000);
    let rows: Vec<(DeviceId, ProtectionEvent)> = match &state.store {
        DeviceStore::Memory(mem) => {
            let guard = mem.read().await;
            let mut rows: Vec<(DeviceId, ProtectionEvent)> = guard
                .protection_events
                .iter()
                .filter(|(id, _)| guard.tenancy.device_tenant(**id) == tenant.tenant_id)
                .flat_map(|(id, events)| events.iter().map(move |event| (*id, event.clone())))
                .collect();
            rows.sort_by_key(|row| std::cmp::Reverse(row.1.occurred_at));
            rows.truncate(usize::from(limit));
            rows
        }
        DeviceStore::Postgres(pool) => {
            let rows = sqlx::query_as::<_, (sqlx::types::Uuid, SqlJson<ProtectionEvent>)>(
                "SELECT device_id, event FROM protection_events
                 WHERE tenant_id = $1
                 ORDER BY received_seq DESC LIMIT $2",
            )
            .bind(tenant.tenant_id)
            .bind(i64::from(limit))
            .fetch_all(pool)
            .await
            .map_err(|err| store_error(&err))?;
            rows.into_iter()
                .map(|(id, SqlJson(event))| (DeviceId::from_uuid(id), event))
                .collect()
        }
    };
    let body = ocsf_lines(&rows)?;
    Ok(([(header::CONTENT_TYPE, "application/x-ndjson")], body).into_response())
}

fn ocsf_lines(rows: &[(DeviceId, ProtectionEvent)]) -> Result<String, ApiError> {
    let mut body = String::new();
    for (device_id, event) in rows {
        let value = ocsf_event(device_id.as_uuid(), event).map_err(|err| {
            tracing::error!(%err, "serialize an OCSF protection event");
            ApiError::Internal
        })?;
        body.push_str(&value.to_string());
        body.push('\n');
    }
    Ok(body)
}

/// Projects a protection event into the same format used by the fleet export.
pub(crate) fn ocsf_event(
    device_id: uuid::Uuid,
    event: &ProtectionEvent,
) -> Result<serde_json::Value, serde_json::Error> {
    let mut value = serde_json::to_value(zorva_core::protection::ocsf::project(event))?;
    let uid = device_id.to_string();
    value["unmapped"]["device_id"] = serde_json::Value::String(uid.clone());
    if matches!(value["class_uid"].as_u64(), Some(1001 | 1007 | 2004)) {
        value["device"] = serde_json::json!({"uid": uid, "type_id": 0});
    }
    Ok(value)
}

#[cfg(test)]
mod replay_tests {
    use super::record_page;
    use crate::DeviceStore;
    use std::sync::Arc;
    use tokio::sync::RwLock;
    use zorva_core::{DeviceId, ProtectionEvent, ProtectionEventPage};

    fn event() -> ProtectionEvent {
        serde_json::from_value(serde_json::json!({
            "id": "6c1e5b1a-0000-4000-8000-0000000000aa",
            "kind": "file_quarantined",
            "severity": "high",
            "summary": "fixture",
            "target": "/tmp/fixture",
            "rule_name": null,
            "occurred_at": "2026-12-01T00:00:00Z"
        }))
        .expect("sample event")
    }

    #[tokio::test]
    async fn synced_dns_source_survives_storage_and_ocsf_export() {
        let store = DeviceStore::Memory(Arc::new(RwLock::new(crate::MemoryStore::default())));
        let device = DeviceId::new();
        let mut wire = serde_json::to_value(event()).unwrap();
        wire["kind"] = serde_json::json!("network_fqdn_blocked");
        wire["target"] = serde_json::json!("example.invalid");
        wire["network_src_ip"] = serde_json::json!("2001:db8::20");
        let page = ProtectionEventPage {
            events: vec![serde_json::from_value(wire).unwrap()],
            next_cursor: 1,
        };
        let (_, inserted) = record_page(&store, device, Some(&page), true)
            .await
            .unwrap();
        let exported = super::ocsf_event(device.as_uuid(), &inserted[0]).unwrap();
        assert_eq!(exported["src_endpoint"]["ip"], "2001:db8::20");
        assert_eq!(exported["query"]["hostname"], "example.invalid");
        if let DeviceStore::Memory(memory) = &store {
            let guard = memory.read().await;
            assert_eq!(
                guard.protection_events[&device][0].network_src_ip,
                page.events[0].network_src_ip
            );
            assert_eq!(guard.webhook_outbox.len(), 1);
        }
    }

    #[tokio::test]
    async fn synced_execution_outcomes_drive_ocsf_control_fields() {
        let store = DeviceStore::Memory(Arc::new(RwLock::new(crate::MemoryStore::default())));
        let device = DeviceId::new();
        for (outcome, expected_action, expected_disposition) in [
            ("audited", Some(3), None),
            ("unconfirmed", None, None),
            ("blocked", Some(2), Some(2)),
        ] {
            let mut wire = serde_json::to_value(event()).unwrap();
            wire["id"] = serde_json::json!(uuid::Uuid::new_v4());
            wire["kind"] = serde_json::json!("execution_blocked");
            wire["execution_outcome"] = serde_json::json!(outcome);
            let page = ProtectionEventPage {
                events: vec![serde_json::from_value(wire).unwrap()],
                next_cursor: 1,
            };
            let (_, inserted) = record_page(&store, device, Some(&page), true)
                .await
                .unwrap();
            let exported = super::ocsf_event(device.as_uuid(), &inserted[0]).unwrap();
            assert!(exported.get("status_id").is_none());
            assert_eq!(
                exported
                    .get("action_id")
                    .and_then(serde_json::Value::as_u64),
                expected_action
            );
            assert_eq!(
                exported
                    .get("disposition_id")
                    .and_then(serde_json::Value::as_u64),
                expected_disposition
            );
        }
    }

    #[tokio::test]
    async fn replaying_a_page_inserts_and_reports_nothing() {
        let store = DeviceStore::Memory(Arc::new(RwLock::new(crate::MemoryStore::default())));
        let device = DeviceId::new();
        let page = ProtectionEventPage {
            events: vec![event()],
            next_cursor: 7,
        };

        let (ack, inserted) = record_page(&store, device, Some(&page), true)
            .await
            .expect("first page");
        assert_eq!(ack, Some(7));
        assert_eq!(inserted.len(), 1);

        let (ack, inserted) = record_page(&store, device, Some(&page), true)
            .await
            .expect("replay");
        assert_eq!(ack, Some(7));
        assert!(inserted.is_empty(), "a replay must not notify again");
        if let DeviceStore::Memory(mem) = &store {
            assert_eq!(mem.read().await.webhook_outbox.len(), 1);
        }
    }
}
