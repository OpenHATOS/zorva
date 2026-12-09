//! Storage for endpoint protection events received through authenticated sync.

use axum::Json;
use axum::extract::{Path, State};
use mdm_core::{DeviceId, MAX_SYNC_PROTECTION_EVENTS, ProtectionEvent, ProtectionEventPage};
use sqlx::types::Json as SqlJson;

use crate::{ApiError, AppState, DeviceStore, get_device};

const RECENT_EVENT_LIMIT: u16 = 100;

pub(crate) fn validate_page(
    page: Option<&ProtectionEventPage>,
    has_tls_identity: bool,
) -> Result<(), ApiError> {
    if let Some(page) = page {
        if !has_tls_identity {
            return Err(ApiError::Unauthorized(
                "protection event reporting requires a TLS client certificate".to_owned(),
            ));
        }
        if page.events.is_empty()
            || page.events.len() > MAX_SYNC_PROTECTION_EVENTS
            || page.next_cursor == 0
        {
            return Err(ApiError::BadRequest(
                "invalid protection event page".to_owned(),
            ));
        }
    }
    Ok(())
}

pub(crate) async fn record_page(
    store: &DeviceStore,
    device_id: DeviceId,
    page: Option<ProtectionEventPage>,
) -> Result<Option<u64>, ApiError> {
    let Some(page) = page else {
        return Ok(None);
    };
    match store {
        DeviceStore::Memory(mem) => {
            let mut guard = mem.write().await;
            let events = guard.protection_events.entry(device_id).or_default();
            for event in page.events {
                if !events.iter().any(|old| old.id == event.id) {
                    events.push(event);
                }
            }
        }
        DeviceStore::Postgres(pool) => {
            let mut tx = pool.begin().await.map_err(|err| store_error(&err))?;
            for event in page.events {
                sqlx::query(
                    "INSERT INTO protection_events (device_id, event_id, event)
                     VALUES ($1, $2, $3) ON CONFLICT (device_id, event_id) DO NOTHING",
                )
                .bind(device_id.as_uuid())
                .bind(event.id)
                .bind(SqlJson(event))
                .execute(&mut *tx)
                .await
                .map_err(|err| store_error(&err))?;
            }
            tx.commit().await.map_err(|err| store_error(&err))?;
        }
    }
    Ok(Some(page.next_cursor))
}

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
