//! Analysis service records and one-time enrolment codes.

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use sqlx::Row as _;
use sqlx::types::Json;
use uuid::Uuid;
use zorva_core::deep_scan::AnalysisServiceStatus;

use crate::{ApiError, DeviceStore};

/// A stored analysis service.
#[derive(Debug, Clone)]
pub(crate) struct ServiceRecord {
    pub service_id: Uuid,
    pub name: String,
    pub fingerprint_sha256: String,
    pub age_recipient: String,
    pub created_at: DateTime<Utc>,
}

/// Row in the administrator service list.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct ServiceSummary {
    /// Service identifier.
    pub service_id: Uuid,
    /// Name chosen at enrolment.
    pub name: String,
    /// Last status report or job request.
    pub last_seen: Option<DateTime<Utc>>,
    /// Last status the service reported.
    pub status: Option<AnalysisServiceStatus>,
    /// Revocation time, when the service is revoked.
    pub revoked_at: Option<DateTime<Utc>>,
    /// Enrolment time.
    pub created_at: DateTime<Utc>,
}

/// An active service that can decrypt samples.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct ServiceRecipient {
    /// Service identifier.
    pub service_id: Uuid,
    /// Name chosen at enrolment.
    pub name: String,
    /// age public key that encrypts samples for this service.
    pub age_recipient: String,
}

/// Result of looking up a service by certificate fingerprint.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct ServiceIdentity {
    pub service_id: Uuid,
    pub revoked: bool,
}

#[derive(Debug, Clone)]
struct MemoryService {
    record: ServiceRecord,
    status: Option<AnalysisServiceStatus>,
    last_seen: Option<DateTime<Utc>>,
    revoked_at: Option<DateTime<Utc>>,
}

#[derive(Debug, Clone)]
struct MemoryCode {
    expires_at: DateTime<Utc>,
    used_at: Option<DateTime<Utc>>,
}

/// Services and codes held in memory.
#[derive(Debug, Default)]
pub(crate) struct ServicesMemory {
    services: Vec<MemoryService>,
    codes: std::collections::HashMap<String, MemoryCode>,
}

fn db(error: &sqlx::Error) -> ApiError {
    tracing::error!(%error, "deep scan service database error");
    ApiError::Internal
}

fn invalid_code() -> ApiError {
    ApiError::Unauthorized("the enrolment code is invalid, expired or already used".to_owned())
}

impl ServicesMemory {
    fn summary(service: &MemoryService) -> ServiceSummary {
        ServiceSummary {
            service_id: service.record.service_id,
            name: service.record.name.clone(),
            last_seen: service.last_seen,
            status: service.status.clone(),
            revoked_at: service.revoked_at,
            created_at: service.record.created_at,
        }
    }
}

/// Stores the hash of a new one-time enrolment code.
///
/// # Errors
///
/// Returns [`ApiError::Internal`] when the store fails.
pub(crate) async fn create_code(
    store: &DeviceStore,
    code_hash: &str,
    created_by: &str,
    expires_at: DateTime<Utc>,
) -> Result<(), ApiError> {
    match store {
        DeviceStore::Postgres(pool) => {
            sqlx::query(
                "INSERT INTO analysis_enrollment_codes (code_hash, created_by, expires_at) VALUES ($1, $2, $3)",
            )
            .bind(code_hash)
            .bind(created_by)
            .bind(expires_at)
            .execute(pool)
            .await
            .map_err(|e| db(&e))?;
        }
        DeviceStore::Memory(mem) => {
            mem.write().await.deep_scan.services.codes.insert(
                code_hash.to_owned(),
                MemoryCode {
                    expires_at,
                    used_at: None,
                },
            );
        }
    }
    Ok(())
}

/// Uses an enrolment code. A code works once, and only before it expires.
///
/// # Errors
///
/// Returns [`ApiError::Unauthorized`] for an unknown, expired or used code.
pub(crate) async fn consume_code(
    store: &DeviceStore,
    code_hash: &str,
    now: DateTime<Utc>,
) -> Result<(), ApiError> {
    match store {
        DeviceStore::Postgres(pool) => {
            let used = sqlx::query(
                "UPDATE analysis_enrollment_codes SET used_at = $2 WHERE code_hash = $1 AND used_at IS NULL AND expires_at > $2",
            )
            .bind(code_hash)
            .bind(now)
            .execute(pool)
            .await
            .map_err(|e| db(&e))?
            .rows_affected();
            if used == 1 {
                Ok(())
            } else {
                Err(invalid_code())
            }
        }
        DeviceStore::Memory(mem) => {
            let mut guard = mem.write().await;
            let code = guard
                .deep_scan
                .services
                .codes
                .get_mut(code_hash)
                .filter(|code| code.used_at.is_none() && code.expires_at > now)
                .ok_or_else(invalid_code)?;
            code.used_at = Some(now);
            Ok(())
        }
    }
}

/// Stores an enrolled service.
///
/// # Errors
///
/// Returns [`ApiError::Internal`] when the store fails.
pub(crate) async fn add_service(
    store: &DeviceStore,
    record: &ServiceRecord,
) -> Result<(), ApiError> {
    match store {
        DeviceStore::Postgres(pool) => {
            sqlx::query(
                "INSERT INTO analysis_services (service_id, name, fingerprint_sha256, age_recipient, created_at) VALUES ($1, $2, $3, $4, $5)",
            )
            .bind(record.service_id)
            .bind(&record.name)
            .bind(&record.fingerprint_sha256)
            .bind(&record.age_recipient)
            .bind(record.created_at)
            .execute(pool)
            .await
            .map_err(|e| db(&e))?;
        }
        DeviceStore::Memory(mem) => {
            mem.write()
                .await
                .deep_scan
                .services
                .services
                .push(MemoryService {
                    record: record.clone(),
                    status: None,
                    last_seen: None,
                    revoked_at: None,
                });
        }
    }
    Ok(())
}

/// Finds a service by the SHA-256 fingerprint of its client certificate.
///
/// # Errors
///
/// Returns [`ApiError::Internal`] when the store fails.
pub(crate) async fn service_by_fingerprint(
    store: &DeviceStore,
    fingerprint: &str,
) -> Result<Option<ServiceIdentity>, ApiError> {
    match store {
        DeviceStore::Postgres(pool) => {
            let row = sqlx::query(
                "SELECT service_id, revoked_at FROM analysis_services WHERE fingerprint_sha256 = $1",
            )
            .bind(fingerprint)
            .fetch_optional(pool)
            .await
            .map_err(|e| db(&e))?;
            row.map(|row| {
                let revoked_at: Option<DateTime<Utc>> =
                    row.try_get("revoked_at").map_err(|e| db(&e))?;
                Ok(ServiceIdentity {
                    service_id: row.try_get("service_id").map_err(|e| db(&e))?,
                    revoked: revoked_at.is_some(),
                })
            })
            .transpose()
        }
        DeviceStore::Memory(mem) => Ok(mem
            .read()
            .await
            .deep_scan
            .services
            .services
            .iter()
            .find(|service| service.record.fingerprint_sha256 == fingerprint)
            .map(|service| ServiceIdentity {
                service_id: service.record.service_id,
                revoked: service.revoked_at.is_some(),
            })),
    }
}

/// Lists all services, newest first.
///
/// # Errors
///
/// Returns [`ApiError::Internal`] when the store fails.
pub(crate) async fn list_services(store: &DeviceStore) -> Result<Vec<ServiceSummary>, ApiError> {
    match store {
        DeviceStore::Postgres(pool) => {
            let rows = sqlx::query(
                "SELECT service_id, name, last_seen, status, revoked_at, created_at FROM analysis_services ORDER BY created_at DESC",
            )
            .fetch_all(pool)
            .await
            .map_err(|e| db(&e))?;
            rows.iter()
                .map(|row| {
                    let status: Option<Json<AnalysisServiceStatus>> =
                        row.try_get("status").map_err(|e| db(&e))?;
                    Ok(ServiceSummary {
                        service_id: row.try_get("service_id").map_err(|e| db(&e))?,
                        name: row.try_get("name").map_err(|e| db(&e))?,
                        last_seen: row.try_get("last_seen").map_err(|e| db(&e))?,
                        status: status.map(|status| status.0),
                        revoked_at: row.try_get("revoked_at").map_err(|e| db(&e))?,
                        created_at: row.try_get("created_at").map_err(|e| db(&e))?,
                    })
                })
                .collect()
        }
        DeviceStore::Memory(mem) => Ok(mem
            .read()
            .await
            .deep_scan
            .services
            .services
            .iter()
            .rev()
            .map(ServicesMemory::summary)
            .collect()),
    }
}

/// Revokes a service. Returns false when the service does not exist.
///
/// # Errors
///
/// Returns [`ApiError::Internal`] when the store fails.
pub(crate) async fn revoke_service(
    store: &DeviceStore,
    service_id: Uuid,
    now: DateTime<Utc>,
) -> Result<bool, ApiError> {
    match store {
        DeviceStore::Postgres(pool) => Ok(sqlx::query(
            "UPDATE analysis_services SET revoked_at = COALESCE(revoked_at, $2) WHERE service_id = $1",
        )
        .bind(service_id)
        .bind(now)
        .execute(pool)
        .await
        .map_err(|e| db(&e))?
        .rows_affected()
            == 1),
        DeviceStore::Memory(mem) => {
            let mut guard = mem.write().await;
            let Some(service) = guard
                .deep_scan
                .services
                .services
                .iter_mut()
                .find(|service| service.record.service_id == service_id)
            else {
                return Ok(false);
            };
            service.revoked_at.get_or_insert(now);
            Ok(true)
        }
    }
}

/// Lists the age recipients of services that are not revoked.
///
/// # Errors
///
/// Returns [`ApiError::Internal`] when the store fails.
pub(crate) async fn active_recipients(
    store: &DeviceStore,
) -> Result<Vec<ServiceRecipient>, ApiError> {
    match store {
        DeviceStore::Postgres(pool) => {
            let rows = sqlx::query(
                "SELECT service_id, name, age_recipient FROM analysis_services WHERE revoked_at IS NULL ORDER BY created_at",
            )
            .fetch_all(pool)
            .await
            .map_err(|e| db(&e))?;
            rows.iter()
                .map(|row| {
                    Ok(ServiceRecipient {
                        service_id: row.try_get("service_id").map_err(|e| db(&e))?,
                        name: row.try_get("name").map_err(|e| db(&e))?,
                        age_recipient: row.try_get("age_recipient").map_err(|e| db(&e))?,
                    })
                })
                .collect()
        }
        DeviceStore::Memory(mem) => Ok(mem
            .read()
            .await
            .deep_scan
            .services
            .services
            .iter()
            .filter(|service| service.revoked_at.is_none())
            .map(|service| ServiceRecipient {
                service_id: service.record.service_id,
                name: service.record.name.clone(),
                age_recipient: service.record.age_recipient.clone(),
            })
            .collect()),
    }
}

/// Stores the status a service reported and marks it as seen.
///
/// # Errors
///
/// Returns [`ApiError::Internal`] when the store fails.
pub(crate) async fn update_status(
    store: &DeviceStore,
    service_id: Uuid,
    status: &AnalysisServiceStatus,
    now: DateTime<Utc>,
) -> Result<(), ApiError> {
    match store {
        DeviceStore::Postgres(pool) => {
            sqlx::query(
                "UPDATE analysis_services SET status = $2, last_seen = $3 WHERE service_id = $1",
            )
            .bind(service_id)
            .bind(Json(status))
            .bind(now)
            .execute(pool)
            .await
            .map_err(|e| db(&e))?;
        }
        DeviceStore::Memory(mem) => {
            let mut guard = mem.write().await;
            if let Some(service) = guard
                .deep_scan
                .services
                .services
                .iter_mut()
                .find(|service| service.record.service_id == service_id)
            {
                service.status = Some(status.clone());
                service.last_seen = Some(now);
            }
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use sqlx::PgPool;

    /// Runs the code, enrolment and revocation rules on PostgreSQL.
    #[tokio::test]
    #[ignore = "requires a disposable ZORVA_TEST_DATABASE_URL PostgreSQL database"]
    async fn codes_services_and_revocation_on_postgres() {
        let url = std::env::var("ZORVA_TEST_DATABASE_URL").expect("ZORVA_TEST_DATABASE_URL");
        let pool = PgPool::connect(&url).await.unwrap();
        sqlx::migrate!("./migrations").run(&pool).await.unwrap();
        let store = DeviceStore::Postgres(pool);
        let now = Utc::now();
        let unique = Uuid::new_v4().to_string();

        let code = format!("code-{unique}");
        create_code(
            &store,
            &code,
            "owner@example.org",
            now + chrono::Duration::hours(1),
        )
        .await
        .unwrap();
        consume_code(&store, &code, now).await.unwrap();
        assert!(matches!(
            consume_code(&store, &code, now).await,
            Err(ApiError::Unauthorized(_))
        ));
        let expired = format!("expired-{unique}");
        create_code(
            &store,
            &expired,
            "owner@example.org",
            now - chrono::Duration::minutes(1),
        )
        .await
        .unwrap();
        assert!(matches!(
            consume_code(&store, &expired, now).await,
            Err(ApiError::Unauthorized(_))
        ));

        let record = ServiceRecord {
            service_id: Uuid::new_v4(),
            name: "pg-service".into(),
            fingerprint_sha256: format!("fp-{unique}"),
            age_recipient: "age1pgtest".into(),
            created_at: now,
        };
        add_service(&store, &record).await.unwrap();
        let identity = service_by_fingerprint(&store, &record.fingerprint_sha256)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(identity.service_id, record.service_id);
        assert!(!identity.revoked);
        let status = AnalysisServiceStatus {
            backend: "firecracker".into(),
            backend_version: "1.0".into(),
            cpu_set: None,
            cpu_set_isolated: false,
            smt_exposure: vec![],
            dynamic_runs_enabled: true,
            capacity: 1,
            running: 0,
            ai_models: vec!["a".into()],
        };
        update_status(&store, record.service_id, &status, now)
            .await
            .unwrap();
        let listed = list_services(&store).await.unwrap();
        let row = listed
            .iter()
            .find(|service| service.service_id == record.service_id)
            .unwrap();
        assert_eq!(row.status.as_ref(), Some(&status));
        assert!(
            active_recipients(&store)
                .await
                .unwrap()
                .iter()
                .any(|r| r.service_id == record.service_id)
        );

        assert!(
            revoke_service(&store, record.service_id, now)
                .await
                .unwrap()
        );
        assert!(!revoke_service(&store, Uuid::new_v4(), now).await.unwrap());
        assert!(
            service_by_fingerprint(&store, &record.fingerprint_sha256)
                .await
                .unwrap()
                .unwrap()
                .revoked
        );
        assert!(
            !active_recipients(&store)
                .await
                .unwrap()
                .iter()
                .any(|r| r.service_id == record.service_id)
        );
    }
}
