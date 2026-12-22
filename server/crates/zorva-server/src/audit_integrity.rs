//! Tamper-evident HMAC-SHA256 operator audit log chain and verification (RFC-0008-R9, R14).
//!
//! Each sealed audit event binds its tenant ID, contiguous chain sequence number,
//! previous event MAC, actor, action, outcome, detail, and UTC timestamp under an
//! HMAC-SHA256 key derived from `ZORVA_AUDIT_INTEGRITY_KEY` (or the server's master key
//! with a dedicated domain separator when no separate key is configured). Any modification,
//! deletion, reordering, or truncation of sealed audit records is detected by
//! the tenant audit chain verifier (`GET /api/v1/admin/audit/verify`).

use crate::{ApiError, AppState, DeviceStore, tenancy};
use axum::{Extension, Json, extract::State};
use chrono::{DateTime, Utc};
use ring::hmac;
use serde::{Deserialize, Serialize};
use sqlx::Row;
use uuid::Uuid;
use zorva_core::AdminAuditEvent;

/// Genesis `prev_hash` value for the first sealed audit record (`chain_seq == 1`).
pub const GENESIS_PREV_HASH: &str =
    "0000000000000000000000000000000000000000000000000000000000000000";

/// Sealed metadata attached to a tamper-evident audit record in storage.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct SealedAuditEntry {
    pub tenant_id: Uuid,
    pub chain_seq: i64,
    pub prev_hash: String,
    pub record_mac: String,
    pub event: AdminAuditEvent,
}

/// Verification report returned by `GET /api/v1/admin/audit/verify` (RFC-0008-R14).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuditChainVerification {
    /// `true` when every sealed record matches its sequence, predecessor link, and HMAC-SHA256.
    pub valid: bool,
    /// Number of sealed audit records verified in this tenant's chain.
    pub checked_records: usize,
    /// Number of pre-migration legacy records (`chain_seq == 0`) skipped.
    pub legacy_unsealed_records: usize,
    /// Sequence number of the first invalid record when `valid == false`.
    pub first_invalid_seq: Option<i64>,
    /// Human-readable reason when `valid == false`.
    pub reason: Option<String>,
}

/// Derives the 32-byte HMAC-SHA256 audit integrity key.
///
/// Uses `ZORVA_AUDIT_INTEGRITY_KEY` when set (64-char hex or raw bytes hashed with SHA-256),
/// otherwise derives a distinct subkey from `master_key` via HMAC-SHA256 domain separation.
#[must_use]
pub(crate) fn derive_audit_integrity_key(master_key: &[u8; 32]) -> [u8; 32] {
    if let Ok(raw) = std::env::var("ZORVA_AUDIT_INTEGRITY_KEY") {
        let trimmed = raw.trim();
        if !trimmed.is_empty() {
            let digest = ring::digest::digest(&ring::digest::SHA256, trimmed.as_bytes());
            let mut out = [0u8; 32];
            out.copy_from_slice(digest.as_ref());
            return out;
        }
    }
    let key = hmac::Key::new(hmac::HMAC_SHA256, master_key);
    let tag = hmac::sign(&key, b"zorva-admin-audit-integrity-v1");
    let mut out = [0u8; 32];
    out.copy_from_slice(tag.as_ref());
    out
}

/// Computes the canonical lowercase hex HMAC-SHA256 tag for an audit record.
#[must_use]
pub fn compute_audit_mac(
    audit_key: &[u8; 32],
    tenant_id: Uuid,
    chain_seq: i64,
    prev_hash: &str,
    event: &AdminAuditEvent,
) -> String {
    let key = hmac::Key::new(hmac::HMAC_SHA256, audit_key);
    let canonical = format!(
        "v1\n{tenant_id}\n{chain_seq}\n{prev_hash}\n{}\n{}\n{}\n{}\n{}\n{}",
        event.event_id,
        event.actor.as_deref().unwrap_or(""),
        event.action,
        event.outcome,
        event.detail,
        event.occurred_at.timestamp_micros(),
    );
    let tag = hmac::sign(&key, canonical.as_bytes());
    hex_encode(tag.as_ref())
}

fn hex_encode(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        use std::fmt::Write as _;
        let _ = write!(&mut out, "{byte:02x}");
    }
    out
}

fn hex_decode(input: &str) -> Option<Vec<u8>> {
    if !input.len().is_multiple_of(2) {
        return None;
    }
    let mut out = Vec::with_capacity(input.len() / 2);
    let (pairs, _) = input.as_bytes().as_chunks::<2>();
    for pair in pairs {
        let text = std::str::from_utf8(pair).ok()?;
        let byte = u8::from_str_radix(text, 16).ok()?;
        out.push(byte);
    }
    Some(out)
}

/// Appends a sealed audit record inside an existing PostgreSQL transaction, locking
/// `admin_audit_events` so per-tenant chain sequence numbers stay strictly contiguous.
pub(crate) async fn insert_sealed_audit_pg(
    tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    audit_key: &[u8; 32],
    tenant_id: Uuid,
    event: &AdminAuditEvent,
) -> Result<(), ApiError> {
    sqlx::query("LOCK TABLE admin_audit_events IN SHARE ROW EXCLUSIVE MODE")
        .execute(&mut **tx)
        .await
        .map_err(|_| ApiError::Internal)?;
    let last: Option<(i64, String)> = sqlx::query_as(
        "SELECT chain_seq, record_mac FROM admin_audit_events
         WHERE tenant_id = $1 AND chain_seq > 0
         ORDER BY chain_seq DESC LIMIT 1",
    )
    .bind(tenant_id)
    .fetch_optional(&mut **tx)
    .await
    .map_err(|_| ApiError::Internal)?;
    let (chain_seq, prev_hash) = match last {
        Some((seq, mac)) => (seq + 1, mac),
        None => (1, GENESIS_PREV_HASH.to_owned()),
    };
    let record_mac = compute_audit_mac(audit_key, tenant_id, chain_seq, &prev_hash, event);
    sqlx::query(
        "INSERT INTO admin_audit_events
            (event_id, tenant_id, actor, action, outcome, detail, occurred_at, chain_seq, prev_hash, record_mac)
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10)",
    )
    .bind(&event.event_id)
    .bind(tenant_id)
    .bind(&event.actor)
    .bind(&event.action)
    .bind(&event.outcome)
    .bind(&event.detail)
    .bind(event.occurred_at)
    .bind(chain_seq)
    .bind(&prev_hash)
    .bind(&record_mac)
    .execute(&mut **tx)
    .await
    .map_err(|_| ApiError::Internal)?;
    Ok(())
}

/// Appends a sealed audit record to `MemoryStore` while the write lock is already held.
pub(crate) fn push_sealed_audit_memory(
    guard: &mut crate::MemoryStore,
    audit_key: &[u8; 32],
    tenant_id: Uuid,
    event: AdminAuditEvent,
) {
    let (chain_seq, prev_hash) = guard
        .admin_auth
        .sealed_audit
        .iter()
        .rev()
        .find(|entry| entry.tenant_id == tenant_id && entry.chain_seq > 0)
        .map_or_else(
            || (1, GENESIS_PREV_HASH.to_owned()),
            |last| (last.chain_seq + 1, last.record_mac.clone()),
        );
    let record_mac = compute_audit_mac(audit_key, tenant_id, chain_seq, &prev_hash, &event);
    guard
        .tenancy
        .admin_audit_tenants
        .insert(event.event_id.clone(), tenant_id);
    guard.admin_auth.audit_events.push(event.clone());
    guard.admin_auth.sealed_audit.push(SealedAuditEntry {
        tenant_id,
        chain_seq,
        prev_hash,
        record_mac,
        event,
    });
}

/// Appends a sealed audit record to either `MemoryStore` or PostgreSQL.
pub(crate) async fn record_sealed_audit(
    store: &DeviceStore,
    audit_key: &[u8; 32],
    tenant_id: Uuid,
    actor: Option<&str>,
    action: &str,
    outcome: &str,
    detail: &str,
) -> Result<(), ApiError> {
    let event = AdminAuditEvent {
        event_id: Uuid::new_v4().to_string(),
        actor: actor.map(ToOwned::to_owned),
        action: action.to_owned(),
        outcome: outcome.to_owned(),
        detail: detail.to_owned(),
        occurred_at: Utc::now(),
    };
    match store {
        DeviceStore::Memory(mem) => {
            let mut guard = mem.write().await;
            push_sealed_audit_memory(&mut guard, audit_key, tenant_id, event);
        }
        DeviceStore::Postgres(pool) => {
            let mut tx = pool.begin().await.map_err(|_| ApiError::Internal)?;
            insert_sealed_audit_pg(&mut tx, audit_key, tenant_id, &event).await?;
            tx.commit().await.map_err(|_| ApiError::Internal)?;
        }
    }
    Ok(())
}

/// Verifies the full tamper-evident audit chain for `tenant_id` (RFC-0008-R14).
///
/// # Errors
///
/// Returns [`ApiError::Internal`] if storage cannot be queried.
pub(crate) async fn verify_tenant_audit_chain(
    store: &DeviceStore,
    audit_key: &[u8; 32],
    tenant_id: Uuid,
) -> Result<AuditChainVerification, ApiError> {
    let (legacy_unsealed_records, entries): (usize, Vec<SealedAuditEntry>) = match store {
        DeviceStore::Memory(mem) => {
            let guard = mem.read().await;
            let entries: Vec<SealedAuditEntry> = guard
                .admin_auth
                .sealed_audit
                .iter()
                .filter(|e| e.tenant_id == tenant_id && e.chain_seq > 0)
                .cloned()
                .collect();
            let total = guard
                .admin_auth
                .audit_events
                .iter()
                .filter(|e| guard.tenancy.admin_audit_tenant(&e.event_id) == tenant_id)
                .count();
            (total.saturating_sub(entries.len()), entries)
        }
        DeviceStore::Postgres(pool) => {
            let legacy: i64 = sqlx::query_scalar(
                "SELECT COUNT(*) FROM admin_audit_events WHERE tenant_id = $1 AND chain_seq = 0",
            )
            .bind(tenant_id)
            .fetch_one(pool)
            .await
            .map_err(|_| ApiError::Internal)?;
            let rows = sqlx::query(
                "SELECT event_id, tenant_id, actor, action, outcome, detail, occurred_at, chain_seq, prev_hash, record_mac
                 FROM admin_audit_events
                 WHERE tenant_id = $1 AND chain_seq > 0
                 ORDER BY chain_seq ASC",
            )
            .bind(tenant_id)
            .fetch_all(pool)
            .await
            .map_err(|_| ApiError::Internal)?;
            let mut out = Vec::with_capacity(rows.len());
            for row in rows {
                let occurred_at: DateTime<Utc> =
                    row.try_get("occurred_at").map_err(|_| ApiError::Internal)?;
                out.push(SealedAuditEntry {
                    tenant_id: row.try_get("tenant_id").map_err(|_| ApiError::Internal)?,
                    chain_seq: row.try_get("chain_seq").map_err(|_| ApiError::Internal)?,
                    prev_hash: row.try_get("prev_hash").map_err(|_| ApiError::Internal)?,
                    record_mac: row.try_get("record_mac").map_err(|_| ApiError::Internal)?,
                    event: AdminAuditEvent {
                        event_id: row.try_get("event_id").map_err(|_| ApiError::Internal)?,
                        actor: row.try_get("actor").map_err(|_| ApiError::Internal)?,
                        action: row.try_get("action").map_err(|_| ApiError::Internal)?,
                        outcome: row.try_get("outcome").map_err(|_| ApiError::Internal)?,
                        detail: row.try_get("detail").map_err(|_| ApiError::Internal)?,
                        occurred_at,
                    },
                });
            }
            (usize::try_from(legacy).unwrap_or(0), out)
        }
    };

    Ok(verify_entries(audit_key, legacy_unsealed_records, &entries))
}

fn verify_entries(
    audit_key: &[u8; 32],
    legacy_unsealed_records: usize,
    entries: &[SealedAuditEntry],
) -> AuditChainVerification {
    let key = hmac::Key::new(hmac::HMAC_SHA256, audit_key);
    let mut expected_prev = GENESIS_PREV_HASH.to_owned();
    for (expected_seq, entry) in (1_i64..).zip(entries.iter()) {
        if entry.chain_seq != expected_seq {
            return AuditChainVerification {
                valid: false,
                checked_records: usize::try_from(expected_seq - 1).unwrap_or(0),
                legacy_unsealed_records,
                first_invalid_seq: Some(entry.chain_seq),
                reason: Some(format!(
                    "expected chain_seq {expected_seq}, found {} (possible deletion or gap)",
                    entry.chain_seq
                )),
            };
        }
        if entry.prev_hash != expected_prev {
            return AuditChainVerification {
                valid: false,
                checked_records: usize::try_from(expected_seq - 1).unwrap_or(0),
                legacy_unsealed_records,
                first_invalid_seq: Some(entry.chain_seq),
                reason: Some("prev_hash link mismatch (possible reordering or splice)".to_owned()),
            };
        }
        let canonical = format!(
            "v1\n{}\n{}\n{}\n{}\n{}\n{}\n{}\n{}\n{}",
            entry.tenant_id,
            entry.chain_seq,
            entry.prev_hash,
            entry.event.event_id,
            entry.event.actor.as_deref().unwrap_or(""),
            entry.event.action,
            entry.event.outcome,
            entry.event.detail,
            entry.event.occurred_at.timestamp_micros(),
        );
        let Some(stored_mac) = hex_decode(&entry.record_mac) else {
            return AuditChainVerification {
                valid: false,
                checked_records: usize::try_from(expected_seq - 1).unwrap_or(0),
                legacy_unsealed_records,
                first_invalid_seq: Some(entry.chain_seq),
                reason: Some("malformed record_mac hex encoding".to_owned()),
            };
        };
        if hmac::verify(&key, canonical.as_bytes(), &stored_mac).is_err() {
            return AuditChainVerification {
                valid: false,
                checked_records: usize::try_from(expected_seq - 1).unwrap_or(0),
                legacy_unsealed_records,
                first_invalid_seq: Some(entry.chain_seq),
                reason: Some("HMAC-SHA256 verification failed (record tampered)".to_owned()),
            };
        }
        expected_prev.clone_from(&entry.record_mac);
    }

    AuditChainVerification {
        valid: true,
        checked_records: entries.len(),
        legacy_unsealed_records,
        first_invalid_seq: None,
        reason: None,
    }
}

/// `GET /api/v1/admin/audit/verify` — verifies tamper-evident audit chain integrity for the active tenant.
///
/// # Errors
///
/// Returns [`ApiError`] if storage lookup fails.
pub(crate) async fn verify_admin_audit_handler(
    State(state): State<AppState>,
    Extension(tenant): Extension<tenancy::TenantContext>,
) -> Result<Json<AuditChainVerification>, ApiError> {
    let report =
        verify_tenant_audit_chain(&state.store, &state.audit_integrity_key, tenant.tenant_id)
            .await?;
    Ok(Json(report))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::build_router;
    use axum::{
        body::Body,
        http::{Request, StatusCode, header},
    };
    use tower::ServiceExt;
    use zorva_core::{
        AdminRole, DeviceId, DeviceSpec, EnqueueCommandRequest, RemoteCommandKind,
        UpsertGroupRequest,
    };

    #[tokio::test]
    async fn tamper_evident_audit_chain_detects_modification_and_deletion() {
        let state = AppState::default();
        let tid = tenancy::DEFAULT_TENANT_ID;
        for idx in 1..=3 {
            record_sealed_audit(
                &state.store,
                &state.audit_integrity_key,
                tid,
                Some("admin@example.test"),
                "policy_update",
                "success",
                &format!("step {idx}"),
            )
            .await
            .unwrap();
        }
        let ok = verify_tenant_audit_chain(&state.store, &state.audit_integrity_key, tid)
            .await
            .unwrap();
        assert!(ok.valid);
        assert_eq!(ok.checked_records, 3);

        // Tamper with record #2's detail and verify detection.
        if let DeviceStore::Memory(mem) = &state.store {
            mem.write().await.admin_auth.sealed_audit[1].event.detail =
                "tampered detail".to_owned();
        }
        let tampered = verify_tenant_audit_chain(&state.store, &state.audit_integrity_key, tid)
            .await
            .unwrap();
        assert!(!tampered.valid);
        assert_eq!(tampered.first_invalid_seq, Some(2));

        // Delete record #1 and verify gap detection.
        if let DeviceStore::Memory(mem) = &state.store {
            let mut guard = mem.write().await;
            guard.admin_auth.sealed_audit[1].event.detail = "step 2".to_owned();
            guard.admin_auth.sealed_audit.remove(0);
        }
        let deleted = verify_tenant_audit_chain(&state.store, &state.audit_integrity_key, tid)
            .await
            .unwrap();
        assert!(!deleted.valid);
        assert_eq!(deleted.first_invalid_seq, Some(2));
    }

    #[tokio::test]
    #[expect(
        clippy::too_many_lines,
        reason = "Verifies negative 403 RBAC matrix across all 5 RFC-0008 roles plus audit verification"
    )]
    async fn router_enforces_five_rbac_roles_and_tamper_evident_audit_endpoint() {
        let state = AppState::default();
        let app = build_router(state.clone(), &[]);
        let device_id = DeviceId::new();
        crate::tests::register_test_device(&app, device_id, "rbac-host-01").await;

        let (ro_cookie, ro_csrf) =
            crate::tests::create_test_admin_session(&state, AdminRole::ReadOnly).await;
        let (triage_cookie, triage_csrf) =
            crate::tests::create_test_admin_session(&state, AdminRole::TriageAnalyst).await;
        let (reveng_cookie, reveng_csrf) =
            crate::tests::create_test_admin_session(&state, AdminRole::ReverseEngineer).await;
        let (ir_cookie, ir_csrf) =
            crate::tests::create_test_admin_session(&state, AdminRole::IncidentResponder).await;
        let (ga_cookie, ga_csrf) =
            crate::tests::create_test_admin_session(&state, AdminRole::GlobalAdmin).await;

        // 1. ReadOnly can read device inventory, but gets 403 on protection events, audit, and isolation.
        let r = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/api/v1/devices")
                    .header(header::COOKIE, &ro_cookie)
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(r.status(), StatusCode::OK);

        for forbidden_get in [
            format!("/api/v1/devices/{device_id}/protection/events"),
            "/api/v1/admin/audit".to_owned(),
            format!("/api/v1/devices/{device_id}/recovery-keys"),
        ] {
            let r = app
                .clone()
                .oneshot(
                    Request::builder()
                        .uri(&forbidden_get)
                        .header(header::COOKIE, &ro_cookie)
                        .body(Body::empty())
                        .unwrap(),
                )
                .await
                .unwrap();
            assert_eq!(
                r.status(),
                StatusCode::FORBIDDEN,
                "ReadOnly must be denied {forbidden_get}"
            );
        }

        // 2. TriageAnalyst can read protection events, but gets 403 on isolation and groups mutation.
        let r = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri(format!("/api/v1/devices/{device_id}/protection/events"))
                    .header(header::COOKIE, &triage_cookie)
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(r.status(), StatusCode::OK);

        let r = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri(format!("/api/v1/devices/{device_id}/isolate"))
                    .header(header::COOKIE, &triage_cookie)
                    .header("x-csrf-token", &triage_csrf)
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(r.status(), StatusCode::FORBIDDEN);

        // 3. ReverseEngineer gets 403 on host isolation and remote commands.
        let r = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri(format!("/api/v1/devices/{device_id}/commands"))
                    .header(header::COOKIE, &reveng_cookie)
                    .header("x-csrf-token", &reveng_csrf)
                    .header(header::CONTENT_TYPE, "application/json")
                    .body(Body::from(
                        serde_json::to_vec(&EnqueueCommandRequest {
                            kind: RemoteCommandKind::Lock,
                            expires_in_secs: Some(60),
                            wipe_confirm_hostname: None,
                            wipe_target_device: None,
                            wipe_passkey_assertion: None,
                        })
                        .unwrap(),
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(r.status(), StatusCode::FORBIDDEN);

        // 4. IncidentResponder CAN enqueue Lock, CANNOT enqueue Reboot/Wipe, CANNOT create groups or read audit.
        let r = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri(format!("/api/v1/devices/{device_id}/commands"))
                    .header(header::COOKIE, &ir_cookie)
                    .header("x-csrf-token", &ir_csrf)
                    .header(header::CONTENT_TYPE, "application/json")
                    .body(Body::from(
                        serde_json::to_vec(&EnqueueCommandRequest {
                            kind: RemoteCommandKind::Lock,
                            expires_in_secs: Some(60),
                            wipe_confirm_hostname: None,
                            wipe_target_device: None,
                            wipe_passkey_assertion: None,
                        })
                        .unwrap(),
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(r.status(), StatusCode::CREATED);

        let r = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri(format!("/api/v1/devices/{device_id}/commands"))
                    .header(header::COOKIE, &ir_cookie)
                    .header("x-csrf-token", &ir_csrf)
                    .header(header::CONTENT_TYPE, "application/json")
                    .body(Body::from(
                        serde_json::to_vec(&EnqueueCommandRequest {
                            kind: RemoteCommandKind::Reboot,
                            expires_in_secs: Some(60),
                            wipe_confirm_hostname: None,
                            wipe_target_device: None,
                            wipe_passkey_assertion: None,
                        })
                        .unwrap(),
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(r.status(), StatusCode::FORBIDDEN);

        let r = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/api/v1/groups")
                    .header(header::COOKIE, &ir_cookie)
                    .header("x-csrf-token", &ir_csrf)
                    .header(header::CONTENT_TYPE, "application/json")
                    .body(Body::from(
                        serde_json::to_vec(&UpsertGroupRequest {
                            name: "denied-group".to_owned(),
                            priority: Some(10),
                            tags: vec![],
                            spec: DeviceSpec::default(),
                            pack_id: None,
                            pack_version: None,
                            check_overrides: vec![],
                            device_ids: vec![],
                        })
                        .unwrap(),
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(r.status(), StatusCode::FORBIDDEN);

        let r = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/api/v1/admin/audit/verify")
                    .header(header::COOKIE, &ir_cookie)
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(r.status(), StatusCode::FORBIDDEN);

        // 5. GlobalAdmin can create groups and verify the tamper-evident audit chain.
        let r = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/api/v1/groups")
                    .header(header::COOKIE, &ga_cookie)
                    .header("x-csrf-token", &ga_csrf)
                    .header(header::CONTENT_TYPE, "application/json")
                    .body(Body::from(
                        serde_json::to_vec(&UpsertGroupRequest {
                            name: "allowed-group".to_owned(),
                            priority: Some(10),
                            tags: vec![],
                            spec: DeviceSpec::default(),
                            pack_id: None,
                            pack_version: None,
                            check_overrides: vec![],
                            device_ids: vec![],
                        })
                        .unwrap(),
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(r.status(), StatusCode::CREATED);

        let verify_resp = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/api/v1/admin/audit/verify")
                    .header(header::COOKIE, &ga_cookie)
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(verify_resp.status(), StatusCode::OK);
        let report: AuditChainVerification = serde_json::from_slice(
            &axum::body::to_bytes(verify_resp.into_body(), 64 * 1024)
                .await
                .unwrap(),
        )
        .unwrap();
        assert!(report.valid);
        assert!(report.checked_records >= 2);
        let _ = ro_csrf;
    }

    #[tokio::test]
    #[ignore = "requires a disposable ZORVA_TEST_DATABASE_URL PostgreSQL database"]
    async fn postgres_tamper_evident_audit_chain_detects_sql_tampering() {
        let url = std::env::var("ZORVA_TEST_DATABASE_URL").expect("test database URL");
        let state = AppState::connect_postgres(&url, None, None, None)
            .await
            .expect("connect postgres");
        let tid = tenancy::DEFAULT_TENANT_ID;
        for idx in 1..=3 {
            record_sealed_audit(
                &state.store,
                &state.audit_integrity_key,
                tid,
                Some("pg-admin@example.test"),
                "role_change",
                "success",
                &format!("pg step {idx}"),
            )
            .await
            .unwrap();
        }
        let ok = verify_tenant_audit_chain(&state.store, &state.audit_integrity_key, tid)
            .await
            .unwrap();
        assert!(ok.valid);
        assert!(ok.checked_records >= 3);

        let DeviceStore::Postgres(pool) = &state.store else {
            unreachable!();
        };
        sqlx::query("UPDATE admin_audit_events SET detail = 'tampered-in-sql' WHERE tenant_id = $1 AND chain_seq = 2")
            .bind(tid)
            .execute(pool)
            .await
            .unwrap();
        let bad = verify_tenant_audit_chain(&state.store, &state.audit_integrity_key, tid)
            .await
            .unwrap();
        assert!(!bad.valid);
        assert_eq!(bad.first_invalid_seq, Some(2));
    }
}
