//! Explicit session-bound OIDC `(issuer, subject)` account linking and lookup (RFC-0008, #146).
//!
//! Enforces OIDC Core identity rules:
//! - Existing administrator accounts are NEVER auto-linked from an email claim alone.
//! - Linking an existing account requires an authenticated session, CSRF token, cross-site
//!   OIDC callback bound by single-use state (compatible with `SameSite=Strict` admin cookies),
//!   and a fresh sign-in-key assertion cryptographically bound to that exact pending link.
//! - Each binding write and its tamper-evident audit record commit in one atomic transaction.

use crate::{ApiError, AppState, DeviceStore, admin_auth, audit_integrity, tenancy};
use axum::{
    Extension, Json,
    extract::State,
    http::{HeaderMap, StatusCode},
    response::Response,
};
use chrono::{DateTime, Duration as ChronoDuration, Utc};
use serde::{Deserialize, Serialize};
use sqlx::Row;
use uuid::Uuid;
use zorva_core::{
    AdminAuditEvent, AdminRole, AdminSessionInfo, AdminUser, PasskeyAssertionRequest,
    PasskeyChallengeResponse, generate_random_token, hash_token_hex, verify_ed25519_b64,
};

const PENDING_LINK_TTL_MINUTES: i64 = 10;

/// Single-use OIDC authorization state stored across the authorization redirect.
#[derive(Debug, Clone)]
pub(crate) struct StoredOidcState {
    pub expires_at: DateTime<Utc>,
    pub code_verifier: String,
    pub nonce: String,
    /// Present when this OIDC flow was initiated from an authenticated admin session to link
    /// an OIDC identity to an existing administrator account.
    pub link_session_hash: Option<String>,
    pub link_user_id: Option<Uuid>,
}

/// Verified `(issuer, subject)` identity bound to an administrator account.
#[derive(Debug, Clone)]
pub(crate) struct StoredOidcIdentity {
    pub issuer: String,
    pub subject: String,
    pub user_id: Uuid,
    pub email_at_link: Option<String>,
    pub created_at: DateTime<Utc>,
}

/// Short-lived pending OIDC link awaiting same-origin session + CSRF + passkey confirmation.
#[derive(Debug, Clone)]
pub(crate) struct PendingOidcLink {
    pub link_id: String,
    pub session_token_hash: String,
    pub user_id: Uuid,
    pub issuer: String,
    pub subject: String,
    pub email: Option<String>,
    pub expires_at: DateTime<Utc>,
    pub created_at: DateTime<Utc>,
}

/// Public view of a pending OIDC account link returned to the initiating session.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PendingOidcLinkView {
    /// Single-use pending link identifier.
    pub link_id: String,
    /// Verified OIDC issuer URL.
    pub issuer: String,
    /// Verified OIDC subject identifier.
    pub subject: String,
    /// Optional email claim returned by the provider for operator review.
    pub email: Option<String>,
    /// Expiration timestamp of the pending link.
    pub expires_at: DateTime<Utc>,
}

/// Public view of a linked OIDC identity on an administrator account.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct OidcIdentityView {
    /// Verified OIDC issuer URL.
    pub issuer: String,
    /// Verified OIDC subject identifier.
    pub subject: String,
    /// Email observed at link time (informational only; never used for lookup).
    pub email_at_link: Option<String>,
    /// Timestamp when the binding was saved.
    pub created_at: DateTime<Utc>,
}

/// Request body for `POST /api/v1/auth/oidc/link/challenge`.
#[derive(Debug, Deserialize)]
pub struct OidcLinkChallengeRequest {
    /// Identifier of the pending OIDC link to bind the passkey challenge to.
    pub link_id: String,
}

/// Request body for `POST /api/v1/auth/oidc/link/confirm`.
#[derive(Debug, Deserialize)]
pub struct OidcLinkConfirmRequest {
    /// Identifier of the pending OIDC link being confirmed.
    pub link_id: String,
    /// Fresh passkey assertion signed against the challenge bound to `link_id`.
    pub assertion: PasskeyAssertionRequest,
}

/// Request body for `DELETE /api/v1/auth/oidc/identities`.
#[derive(Debug, Deserialize)]
pub struct UnlinkOidcIdentityRequest {
    /// OIDC issuer URL of the binding to remove.
    pub issuer: String,
    /// OIDC subject identifier of the binding to remove.
    pub subject: String,
}

/// Request body for `POST /api/v1/admin/users/{id}/oidc-identities` (Owner/GlobalAdmin recovery).
#[derive(Debug, Deserialize)]
pub struct AdminBindOidcIdentityRequest {
    /// Verified OIDC issuer URL.
    pub issuer: String,
    /// Verified OIDC subject identifier.
    pub subject: String,
    /// Optional informational email recorded at link time.
    #[serde(default)]
    pub email_at_link: Option<String>,
}

/// Resolves an administrator account by verified `(issuer, subject)`, or provisions a brand-new
/// Viewer account when no existing account uses that email (RFC-0008).
///
/// NEVER links an existing unlinked account by email address alone. Existing bindings remain
/// usable even if the provider omits `email_verified`; new-account provisioning requires a
/// verified non-empty email and seals an `oidc_identity_provisioned` audit record atomically.
#[expect(
    clippy::too_many_lines,
    reason = "Handles identical (issuer, subject) lookup, collision rejection, and atomic provisioning + audit in both stores"
)]
pub(crate) async fn resolve_or_provision_oidc_user(
    store: &DeviceStore,
    audit_key: &[u8; 32],
    issuer: &str,
    subject: &str,
    email: &str,
    email_verified: bool,
    display_name: &str,
) -> Result<AdminUser, ApiError> {
    let now = Utc::now();
    match store {
        DeviceStore::Memory(mem) => {
            let mut guard = mem.write().await;
            if let Some(binding) = guard
                .admin_auth
                .oidc_identities
                .get(&(issuer.to_owned(), subject.to_owned()))
                .cloned()
            {
                return guard
                    .admin_auth
                    .users
                    .get(&binding.user_id)
                    .cloned()
                    .ok_or_else(|| {
                        ApiError::Unauthorized("bound administrator missing".to_owned())
                    });
            }
            if !email_verified || email.is_empty() {
                return Err(ApiError::Unauthorized(
                    "OIDC provider must verify the email address".to_owned(),
                ));
            }
            if !guard
                .admin_auth
                .users
                .values()
                .any(|user| user.role.is_global_admin())
            {
                return Err(ApiError::Forbidden(
                    "complete Owner setup before OIDC sign-in".to_owned(),
                ));
            }
            if guard.admin_auth.users_by_email.contains_key(email) {
                return Err(ApiError::Forbidden(
                    "an administrator account with this email already exists; sign in with your sign-in key and explicitly link your OIDC identity".to_owned(),
                ));
            }
            let user = AdminUser {
                id: Uuid::new_v4(),
                email: email.to_owned(),
                display_name: display_name.to_owned(),
                role: AdminRole::Viewer,
                created_at: now,
            };
            guard.admin_auth.users.insert(user.id, user.clone());
            guard
                .admin_auth
                .users_by_email
                .insert(email.to_owned(), user.id);
            guard
                .tenancy
                .memberships
                .insert((tenancy::DEFAULT_TENANT_ID, user.id), user.role);
            guard.admin_auth.oidc_identities.insert(
                (issuer.to_owned(), subject.to_owned()),
                StoredOidcIdentity {
                    issuer: issuer.to_owned(),
                    subject: subject.to_owned(),
                    user_id: user.id,
                    email_at_link: Some(email.to_owned()),
                    created_at: now,
                },
            );
            let audit = AdminAuditEvent {
                event_id: Uuid::new_v4().to_string(),
                actor: Some(user.email.clone()),
                action: "oidc_identity_provisioned".to_owned(),
                outcome: "success".to_owned(),
                detail: format!("issuer={issuer} subject={subject}"),
                occurred_at: now,
            };
            audit_integrity::push_sealed_audit_memory(
                &mut guard,
                audit_key,
                tenancy::DEFAULT_TENANT_ID,
                audit,
            );
            Ok(user)
        }
        DeviceStore::Postgres(pool) => {
            let mut tx = pool.begin().await.map_err(|_| ApiError::Internal)?;
            if let Some(row) = sqlx::query(
                "SELECT u.id, u.email, u.display_name, u.role, u.created_at
                 FROM admin_oidc_identities i
                 JOIN admin_users u ON u.id = i.user_id
                 WHERE i.issuer = $1 AND i.subject = $2",
            )
            .bind(issuer)
            .bind(subject)
            .fetch_optional(&mut *tx)
            .await
            .map_err(|_| ApiError::Internal)?
            {
                let role_str: String = row.try_get("role").map_err(|_| ApiError::Internal)?;
                let role = AdminRole::from_str_name(&role_str).ok_or_else(|| {
                    ApiError::Forbidden("unrecognized administrator role".to_owned())
                })?;
                let user = AdminUser {
                    id: row.try_get("id").map_err(|_| ApiError::Internal)?,
                    email: row.try_get("email").map_err(|_| ApiError::Internal)?,
                    display_name: row
                        .try_get("display_name")
                        .map_err(|_| ApiError::Internal)?,
                    role,
                    created_at: row.try_get("created_at").map_err(|_| ApiError::Internal)?,
                };
                tx.commit().await.map_err(|_| ApiError::Internal)?;
                return Ok(user);
            }

            if !email_verified || email.is_empty() {
                return Err(ApiError::Unauthorized(
                    "OIDC provider must verify the email address".to_owned(),
                ));
            }

            let owner_exists: bool = sqlx::query_scalar(
                "SELECT EXISTS (SELECT 1 FROM admin_users WHERE role IN ('owner', 'global_admin'))",
            )
            .fetch_one(&mut *tx)
            .await
            .map_err(|_| ApiError::Internal)?;
            if !owner_exists {
                return Err(ApiError::Forbidden(
                    "complete Owner setup before OIDC sign-in".to_owned(),
                ));
            }

            let email_taken: bool =
                sqlx::query_scalar("SELECT EXISTS (SELECT 1 FROM admin_users WHERE email = $1)")
                    .bind(email)
                    .fetch_one(&mut *tx)
                    .await
                    .map_err(|_| ApiError::Internal)?;
            if email_taken {
                return Err(ApiError::Forbidden(
                    "an administrator account with this email already exists; sign in with your sign-in key and explicitly link your OIDC identity".to_owned(),
                ));
            }

            let user = AdminUser {
                id: Uuid::new_v4(),
                email: email.to_owned(),
                display_name: display_name.to_owned(),
                role: AdminRole::Viewer,
                created_at: now,
            };
            sqlx::query(
                "INSERT INTO admin_users (id, email, display_name, role, created_at) VALUES ($1, $2, $3, $4, $5)",
            )
            .bind(user.id)
            .bind(&user.email)
            .bind(&user.display_name)
            .bind(user.role.as_str())
            .bind(user.created_at)
            .execute(&mut *tx)
            .await
            .map_err(|_| ApiError::Internal)?;
            sqlx::query(
                "INSERT INTO tenant_memberships (tenant_id, user_id, role, created_at)
                 VALUES ($1, $2, $3, $4)
                 ON CONFLICT (tenant_id, user_id) DO NOTHING",
            )
            .bind(tenancy::DEFAULT_TENANT_ID)
            .bind(user.id)
            .bind(user.role.as_str())
            .bind(user.created_at)
            .execute(&mut *tx)
            .await
            .map_err(|_| ApiError::Internal)?;
            sqlx::query(
                "INSERT INTO admin_oidc_identities (issuer, subject, user_id, email_at_link, created_at)
                 VALUES ($1, $2, $3, $4, $5)",
            )
            .bind(issuer)
            .bind(subject)
            .bind(user.id)
            .bind(email)
            .bind(now)
            .execute(&mut *tx)
            .await
            .map_err(|_| ApiError::Conflict("OIDC identity is already linked".to_owned()))?;
            let audit = AdminAuditEvent {
                event_id: Uuid::new_v4().to_string(),
                actor: Some(user.email.clone()),
                action: "oidc_identity_provisioned".to_owned(),
                outcome: "success".to_owned(),
                detail: format!("issuer={issuer} subject={subject}"),
                occurred_at: now,
            };
            audit_integrity::insert_sealed_audit_pg(
                &mut tx,
                audit_key,
                tenancy::DEFAULT_TENANT_ID,
                &audit,
            )
            .await?;
            tx.commit().await.map_err(|_| ApiError::Internal)?;
            Ok(user)
        }
    }
}

/// Persists a short-lived pending OIDC link created by the cross-site OIDC callback without
/// mutating any bindings or issuing a new session (RFC-0008 `SameSite=Strict` callback boundary).
pub(crate) async fn store_pending_oidc_link(
    store: &DeviceStore,
    session_token_hash: String,
    user_id: Uuid,
    issuer: String,
    subject: String,
    email: Option<String>,
) -> Result<PendingOidcLinkView, ApiError> {
    let now = Utc::now();
    let expires_at = now + ChronoDuration::minutes(PENDING_LINK_TTL_MINUTES);
    let link_id = generate_random_token().map_err(|_| ApiError::Internal)?;
    let link = PendingOidcLink {
        link_id: link_id.clone(),
        session_token_hash,
        user_id,
        issuer: issuer.clone(),
        subject: subject.clone(),
        email: email.clone(),
        expires_at,
        created_at: now,
    };
    match store {
        DeviceStore::Memory(mem) => {
            let mut guard = mem.write().await;
            guard
                .admin_auth
                .oidc_pending_links
                .retain(|_, item| item.expires_at > now);
            guard
                .admin_auth
                .oidc_pending_links
                .insert(link_id.clone(), link);
        }
        DeviceStore::Postgres(pool) => {
            sqlx::query("DELETE FROM admin_oidc_pending_links WHERE expires_at <= now()")
                .execute(pool)
                .await
                .map_err(|_| ApiError::Internal)?;
            sqlx::query(
                "INSERT INTO admin_oidc_pending_links
                    (link_id, session_token_hash, user_id, issuer, subject, email, expires_at, created_at)
                 VALUES ($1, $2, $3, $4, $5, $6, $7, $8)",
            )
            .bind(&link.link_id)
            .bind(&link.session_token_hash)
            .bind(link.user_id)
            .bind(&link.issuer)
            .bind(&link.subject)
            .bind(&link.email)
            .bind(link.expires_at)
            .bind(link.created_at)
            .execute(pool)
            .await
            .map_err(|_| ApiError::Internal)?;
        }
    }
    Ok(PendingOidcLinkView {
        link_id,
        issuer,
        subject,
        email,
        expires_at,
    })
}

/// `POST /api/v1/auth/oidc/link/start` — initiates a session-bound OIDC linking authorization flow.
pub(crate) async fn oidc_link_start(
    State(state): State<AppState>,
    headers: HeaderMap,
    Extension(session): Extension<AdminSessionInfo>,
) -> Result<Response, ApiError> {
    let raw_token = admin_auth::extract_session_token_header(&headers)
        .ok_or_else(|| ApiError::Unauthorized("missing admin session cookie".to_owned()))?;
    let session_hash = hash_token_hex(&raw_token);
    admin_auth::start_oidc_authorization(&state, Some((session_hash, session.user.id))).await
}

/// `GET /api/v1/auth/oidc/link/pending` — returns unexpired pending OIDC links for the current session.
pub(crate) async fn list_pending_oidc_links(
    State(state): State<AppState>,
    headers: HeaderMap,
    Extension(session): Extension<AdminSessionInfo>,
) -> Result<Json<Vec<PendingOidcLinkView>>, ApiError> {
    let raw_token = admin_auth::extract_session_token_header(&headers)
        .ok_or_else(|| ApiError::Unauthorized("missing admin session cookie".to_owned()))?;
    let session_hash = hash_token_hex(&raw_token);
    let now = Utc::now();
    let links = match &state.store {
        DeviceStore::Memory(mem) => {
            let guard = mem.read().await;
            guard
                .admin_auth
                .oidc_pending_links
                .values()
                .filter(|item| {
                    item.session_token_hash == session_hash
                        && item.user_id == session.user.id
                        && item.expires_at > now
                })
                .map(|item| PendingOidcLinkView {
                    link_id: item.link_id.clone(),
                    issuer: item.issuer.clone(),
                    subject: item.subject.clone(),
                    email: item.email.clone(),
                    expires_at: item.expires_at,
                })
                .collect()
        }
        DeviceStore::Postgres(pool) => {
            let rows = sqlx::query(
                "SELECT link_id, issuer, subject, email, expires_at
                 FROM admin_oidc_pending_links
                 WHERE session_token_hash = $1 AND user_id = $2 AND expires_at > $3
                 ORDER BY created_at DESC",
            )
            .bind(&session_hash)
            .bind(session.user.id)
            .bind(now)
            .fetch_all(pool)
            .await
            .map_err(|_| ApiError::Internal)?;
            rows.into_iter()
                .map(|row| -> Result<PendingOidcLinkView, ApiError> {
                    Ok(PendingOidcLinkView {
                        link_id: row.try_get("link_id").map_err(|_| ApiError::Internal)?,
                        issuer: row.try_get("issuer").map_err(|_| ApiError::Internal)?,
                        subject: row.try_get("subject").map_err(|_| ApiError::Internal)?,
                        email: row.try_get("email").map_err(|_| ApiError::Internal)?,
                        expires_at: row.try_get("expires_at").map_err(|_| ApiError::Internal)?,
                    })
                })
                .collect::<Result<Vec<_>, _>>()?
        }
    };
    Ok(Json(links))
}

/// `POST /api/v1/auth/oidc/link/challenge` — issues a single-use passkey challenge bound to one
/// specific pending OIDC link in the initiating session.
pub(crate) async fn oidc_link_challenge(
    State(state): State<AppState>,
    headers: HeaderMap,
    Extension(session): Extension<AdminSessionInfo>,
    Json(req): Json<OidcLinkChallengeRequest>,
) -> Result<Json<PasskeyChallengeResponse>, ApiError> {
    let raw_token = admin_auth::extract_session_token_header(&headers)
        .ok_or_else(|| ApiError::Unauthorized("missing admin session cookie".to_owned()))?;
    let session_hash = hash_token_hex(&raw_token);
    let now = Utc::now();
    let valid_link = match &state.store {
        DeviceStore::Memory(mem) => mem
            .read()
            .await
            .admin_auth
            .oidc_pending_links
            .get(&req.link_id)
            .is_some_and(|item| {
                item.session_token_hash == session_hash
                    && item.user_id == session.user.id
                    && item.expires_at > now
            }),
        DeviceStore::Postgres(pool) => sqlx::query_scalar::<_, bool>(
            "SELECT EXISTS (
                SELECT 1 FROM admin_oidc_pending_links
                WHERE link_id = $1 AND session_token_hash = $2 AND user_id = $3 AND expires_at > $4
            )",
        )
        .bind(&req.link_id)
        .bind(&session_hash)
        .bind(session.user.id)
        .bind(now)
        .fetch_one(pool)
        .await
        .map_err(|_| ApiError::Internal)?,
    };
    if !valid_link {
        return Err(ApiError::Forbidden(
            "pending OIDC link not found for this session or expired".to_owned(),
        ));
    }
    admin_auth::create_bound_challenge(&state, Some(session.user.id), Some(req.link_id))
        .await
        .map(Json)
}

/// `POST /api/v1/auth/oidc/link/confirm` — confirms a pending OIDC link in the initiating session
/// using a fresh passkey assertion bound to `req.link_id`, committing the binding and its
/// tamper-evident audit event in one atomic transaction.
#[expect(
    clippy::too_many_lines,
    reason = "Atomically consumes bound challenge, verifies passkey, inserts (issuer, subject), and seals audit event in both stores"
)]
pub(crate) async fn oidc_link_confirm(
    State(state): State<AppState>,
    headers: HeaderMap,
    Extension(session): Extension<AdminSessionInfo>,
    Extension(tenant): Extension<tenancy::TenantContext>,
    Json(req): Json<OidcLinkConfirmRequest>,
) -> Result<(StatusCode, Json<OidcIdentityView>), ApiError> {
    let raw_token = admin_auth::extract_session_token_header(&headers)
        .ok_or_else(|| ApiError::Unauthorized("missing admin session cookie".to_owned()))?;
    let session_hash = hash_token_hex(&raw_token);
    let now = Utc::now();

    let challenge = admin_auth::take_valid_bound_challenge(
        &state.store,
        &req.assertion.challenge_id,
        session.user.id,
        &req.link_id,
    )
    .await?;

    let view = match &state.store {
        DeviceStore::Memory(mem) => {
            let mut guard = mem.write().await;
            let Some(pending) = guard
                .admin_auth
                .oidc_pending_links
                .get(&req.link_id)
                .cloned()
            else {
                return Err(ApiError::Forbidden(
                    "pending OIDC link not found or already consumed".to_owned(),
                ));
            };
            if pending.session_token_hash != session_hash
                || pending.user_id != session.user.id
                || pending.expires_at <= now
            {
                return Err(ApiError::Forbidden(
                    "pending OIDC link does not belong to this session or has expired".to_owned(),
                ));
            }
            let Some(passkey) = guard
                .admin_auth
                .passkeys
                .get_mut(&req.assertion.credential_id)
            else {
                return Err(ApiError::Forbidden(
                    "unknown passkey credential for OIDC link confirmation".to_owned(),
                ));
            };
            if passkey.user_id != session.user.id {
                return Err(ApiError::Forbidden(
                    "passkey credential does not belong to current admin".to_owned(),
                ));
            }
            if verify_ed25519_b64(
                &passkey.record.public_key_b64,
                challenge.challenge_b64.as_bytes(),
                &req.assertion.signature_b64,
            )
            .is_err()
            {
                return Err(ApiError::Forbidden(
                    "invalid passkey signature for OIDC link confirmation".to_owned(),
                ));
            }
            if req.assertion.sign_count > 0 && req.assertion.sign_count <= passkey.record.sign_count
            {
                return Err(ApiError::Forbidden(
                    "replayed passkey authenticator counter".to_owned(),
                ));
            }
            if req.assertion.sign_count > 0 {
                passkey.record.sign_count = req.assertion.sign_count;
            }
            let key = (pending.issuer.clone(), pending.subject.clone());
            if guard.admin_auth.oidc_identities.contains_key(&key) {
                return Err(ApiError::Conflict(
                    "this OIDC identity is already bound to an administrator account".to_owned(),
                ));
            }
            guard.admin_auth.oidc_pending_links.remove(&req.link_id);
            let stored = StoredOidcIdentity {
                issuer: pending.issuer.clone(),
                subject: pending.subject.clone(),
                user_id: session.user.id,
                email_at_link: pending.email.clone(),
                created_at: now,
            };
            guard.admin_auth.oidc_identities.insert(key, stored.clone());
            let audit = AdminAuditEvent {
                event_id: Uuid::new_v4().to_string(),
                actor: Some(session.user.email.clone()),
                action: "oidc_identity_linked".to_owned(),
                outcome: "success".to_owned(),
                detail: format!("issuer={} subject={}", stored.issuer, stored.subject),
                occurred_at: now,
            };
            audit_integrity::push_sealed_audit_memory(
                &mut guard,
                &state.audit_integrity_key,
                tenant.tenant_id,
                audit,
            );
            OidcIdentityView {
                issuer: stored.issuer,
                subject: stored.subject,
                email_at_link: stored.email_at_link,
                created_at: stored.created_at,
            }
        }
        DeviceStore::Postgres(pool) => {
            let mut tx = pool.begin().await.map_err(|_| ApiError::Internal)?;
            let pending_row = sqlx::query(
                "DELETE FROM admin_oidc_pending_links
                 WHERE link_id = $1 AND session_token_hash = $2 AND user_id = $3 AND expires_at > $4
                 RETURNING issuer, subject, email",
            )
            .bind(&req.link_id)
            .bind(&session_hash)
            .bind(session.user.id)
            .bind(now)
            .fetch_optional(&mut *tx)
            .await
            .map_err(|_| ApiError::Internal)?
            .ok_or_else(|| {
                ApiError::Forbidden(
                    "pending OIDC link does not belong to this session or has expired".to_owned(),
                )
            })?;
            let issuer: String = pending_row
                .try_get("issuer")
                .map_err(|_| ApiError::Internal)?;
            let subject: String = pending_row
                .try_get("subject")
                .map_err(|_| ApiError::Internal)?;
            let email: Option<String> = pending_row
                .try_get("email")
                .map_err(|_| ApiError::Internal)?;

            let pk_row = sqlx::query(
                "SELECT user_id, public_key_b64, sign_count FROM admin_passkeys WHERE credential_id = $1 FOR UPDATE",
            )
            .bind(&req.assertion.credential_id)
            .fetch_optional(&mut *tx)
            .await
            .map_err(|_| ApiError::Internal)?
            .ok_or_else(|| {
                ApiError::Forbidden(
                    "unknown passkey credential for OIDC link confirmation".to_owned(),
                )
            })?;
            let pk_uid: Uuid = pk_row.try_get("user_id").map_err(|_| ApiError::Internal)?;
            if pk_uid != session.user.id {
                return Err(ApiError::Forbidden(
                    "passkey credential does not belong to current admin".to_owned(),
                ));
            }
            let pk_b64: String = pk_row
                .try_get("public_key_b64")
                .map_err(|_| ApiError::Internal)?;
            let prev_count: i32 = pk_row
                .try_get("sign_count")
                .map_err(|_| ApiError::Internal)?;
            if verify_ed25519_b64(
                &pk_b64,
                challenge.challenge_b64.as_bytes(),
                &req.assertion.signature_b64,
            )
            .is_err()
            {
                return Err(ApiError::Forbidden(
                    "invalid passkey signature for OIDC link confirmation".to_owned(),
                ));
            }
            if req.assertion.sign_count > 0
                && i64::from(req.assertion.sign_count) <= i64::from(prev_count)
            {
                return Err(ApiError::Forbidden(
                    "replayed passkey authenticator counter".to_owned(),
                ));
            }
            if req.assertion.sign_count > 0 {
                let next_count = i32::try_from(req.assertion.sign_count).map_err(|_| {
                    ApiError::Unauthorized("invalid authenticator counter".to_owned())
                })?;
                sqlx::query("UPDATE admin_passkeys SET sign_count = $2 WHERE credential_id = $1")
                    .bind(&req.assertion.credential_id)
                    .bind(next_count)
                    .execute(&mut *tx)
                    .await
                    .map_err(|_| ApiError::Internal)?;
            }

            let inserted = sqlx::query(
                "INSERT INTO admin_oidc_identities (issuer, subject, user_id, email_at_link, created_at)
                 VALUES ($1, $2, $3, $4, $5)
                 ON CONFLICT (issuer, subject) DO NOTHING",
            )
            .bind(&issuer)
            .bind(&subject)
            .bind(session.user.id)
            .bind(&email)
            .bind(now)
            .execute(&mut *tx)
            .await
            .map_err(|_| ApiError::Internal)?;
            if inserted.rows_affected() == 0 {
                return Err(ApiError::Conflict(
                    "this OIDC identity is already bound to an administrator account".to_owned(),
                ));
            }

            let audit = AdminAuditEvent {
                event_id: Uuid::new_v4().to_string(),
                actor: Some(session.user.email.clone()),
                action: "oidc_identity_linked".to_owned(),
                outcome: "success".to_owned(),
                detail: format!("issuer={issuer} subject={subject}"),
                occurred_at: now,
            };
            audit_integrity::insert_sealed_audit_pg(
                &mut tx,
                &state.audit_integrity_key,
                tenant.tenant_id,
                &audit,
            )
            .await?;
            tx.commit().await.map_err(|_| ApiError::Internal)?;

            OidcIdentityView {
                issuer,
                subject,
                email_at_link: email,
                created_at: now,
            }
        }
    };

    Ok((StatusCode::CREATED, Json(view)))
}

/// `GET /api/v1/auth/oidc/identities` — lists verified OIDC identities linked to the current user.
pub(crate) async fn list_oidc_identities(
    State(state): State<AppState>,
    Extension(session): Extension<AdminSessionInfo>,
) -> Result<Json<Vec<OidcIdentityView>>, ApiError> {
    let identities = match &state.store {
        DeviceStore::Memory(mem) => {
            let guard = mem.read().await;
            guard
                .admin_auth
                .oidc_identities
                .values()
                .filter(|item| item.user_id == session.user.id)
                .map(|item| OidcIdentityView {
                    issuer: item.issuer.clone(),
                    subject: item.subject.clone(),
                    email_at_link: item.email_at_link.clone(),
                    created_at: item.created_at,
                })
                .collect()
        }
        DeviceStore::Postgres(pool) => {
            let rows = sqlx::query(
                "SELECT issuer, subject, email_at_link, created_at
                 FROM admin_oidc_identities
                 WHERE user_id = $1
                 ORDER BY created_at ASC",
            )
            .bind(session.user.id)
            .fetch_all(pool)
            .await
            .map_err(|_| ApiError::Internal)?;
            rows.into_iter()
                .map(|row| -> Result<OidcIdentityView, ApiError> {
                    Ok(OidcIdentityView {
                        issuer: row.try_get("issuer").map_err(|_| ApiError::Internal)?,
                        subject: row.try_get("subject").map_err(|_| ApiError::Internal)?,
                        email_at_link: row
                            .try_get("email_at_link")
                            .map_err(|_| ApiError::Internal)?,
                        created_at: row.try_get("created_at").map_err(|_| ApiError::Internal)?,
                    })
                })
                .collect::<Result<Vec<_>, _>>()?
        }
    };
    Ok(Json(identities))
}

/// `DELETE /api/v1/auth/oidc/identities` — unlinks an OIDC identity from the current user while
/// preserving sign-in-key recovery (requires at least one registered passkey on the account).
pub(crate) async fn unlink_oidc_identity(
    State(state): State<AppState>,
    Extension(session): Extension<AdminSessionInfo>,
    Extension(tenant): Extension<tenancy::TenantContext>,
    Json(req): Json<UnlinkOidcIdentityRequest>,
) -> Result<StatusCode, ApiError> {
    let now = Utc::now();
    match &state.store {
        DeviceStore::Memory(mem) => {
            let mut guard = mem.write().await;
            let has_passkey = guard
                .admin_auth
                .passkeys
                .values()
                .any(|pk| pk.user_id == session.user.id);
            if !has_passkey {
                return Err(ApiError::Forbidden(
                    "register a sign-in key before removing your OIDC identity binding".to_owned(),
                ));
            }
            let key = (req.issuer.clone(), req.subject.clone());
            let owned = guard
                .admin_auth
                .oidc_identities
                .get(&key)
                .is_some_and(|item| item.user_id == session.user.id);
            if !owned {
                return Err(ApiError::NotFound(
                    "OIDC identity binding not found".to_owned(),
                ));
            }
            guard.admin_auth.oidc_identities.remove(&key);
            let audit = AdminAuditEvent {
                event_id: Uuid::new_v4().to_string(),
                actor: Some(session.user.email.clone()),
                action: "oidc_identity_unlinked".to_owned(),
                outcome: "success".to_owned(),
                detail: format!("issuer={} subject={}", req.issuer, req.subject),
                occurred_at: now,
            };
            audit_integrity::push_sealed_audit_memory(
                &mut guard,
                &state.audit_integrity_key,
                tenant.tenant_id,
                audit,
            );
        }
        DeviceStore::Postgres(pool) => {
            let mut tx = pool.begin().await.map_err(|_| ApiError::Internal)?;
            let has_passkey: bool = sqlx::query_scalar(
                "SELECT EXISTS (SELECT 1 FROM admin_passkeys WHERE user_id = $1)",
            )
            .bind(session.user.id)
            .fetch_one(&mut *tx)
            .await
            .map_err(|_| ApiError::Internal)?;
            if !has_passkey {
                return Err(ApiError::Forbidden(
                    "register a sign-in key before removing your OIDC identity binding".to_owned(),
                ));
            }
            let deleted = sqlx::query(
                "DELETE FROM admin_oidc_identities WHERE issuer = $1 AND subject = $2 AND user_id = $3",
            )
            .bind(&req.issuer)
            .bind(&req.subject)
            .bind(session.user.id)
            .execute(&mut *tx)
            .await
            .map_err(|_| ApiError::Internal)?;
            if deleted.rows_affected() == 0 {
                return Err(ApiError::NotFound(
                    "OIDC identity binding not found".to_owned(),
                ));
            }
            let audit = AdminAuditEvent {
                event_id: Uuid::new_v4().to_string(),
                actor: Some(session.user.email.clone()),
                action: "oidc_identity_unlinked".to_owned(),
                outcome: "success".to_owned(),
                detail: format!("issuer={} subject={}", req.issuer, req.subject),
                occurred_at: now,
            };
            audit_integrity::insert_sealed_audit_pg(
                &mut tx,
                &state.audit_integrity_key,
                tenant.tenant_id,
                &audit,
            )
            .await?;
            tx.commit().await.map_err(|_| ApiError::Internal)?;
        }
    }
    Ok(StatusCode::NO_CONTENT)
}

/// `POST /api/v1/admin/users/{id}/oidc-identities` — Owner/GlobalAdmin-mediated explicit binding
/// for migrating or recovering existing OIDC-only administrator accounts without passkeys.
#[expect(
    clippy::too_many_lines,
    reason = "Atomically inserts explicit admin-mediated OIDC identity binding and sealed audit event in both stores"
)]
pub(crate) async fn admin_bind_oidc_identity(
    State(state): State<AppState>,
    Extension(session): Extension<AdminSessionInfo>,
    Extension(tenant): Extension<tenancy::TenantContext>,
    axum::extract::Path(id): axum::extract::Path<String>,
    Json(req): Json<AdminBindOidcIdentityRequest>,
) -> Result<(StatusCode, Json<OidcIdentityView>), ApiError> {
    if !tenant.role.is_global_admin() {
        return Err(ApiError::Forbidden(
            "only an Owner or Global Admin may bind another operator's OIDC identity".to_owned(),
        ));
    }
    let target_id = Uuid::parse_str(&id)
        .map_err(|_| ApiError::BadRequest(format!("invalid admin UUID: {id}")))?;
    let issuer = req.issuer.trim().to_owned();
    let subject = req.subject.trim().to_owned();
    if issuer.is_empty() || subject.is_empty() {
        return Err(ApiError::BadRequest(
            "issuer and subject must not be empty".to_owned(),
        ));
    }
    let now = Utc::now();
    let email_at_link = req
        .email_at_link
        .map(|v| v.trim().to_ascii_lowercase())
        .filter(|v| !v.is_empty());

    let view = match &state.store {
        DeviceStore::Memory(mem) => {
            let mut guard = mem.write().await;
            if !guard.admin_auth.users.contains_key(&target_id) {
                return Err(ApiError::NotFound(format!("admin {target_id} not found")));
            }
            let key = (issuer.clone(), subject.clone());
            if guard.admin_auth.oidc_identities.contains_key(&key) {
                return Err(ApiError::Conflict(
                    "this OIDC identity is already bound to an administrator account".to_owned(),
                ));
            }
            let stored = StoredOidcIdentity {
                issuer: issuer.clone(),
                subject: subject.clone(),
                user_id: target_id,
                email_at_link: email_at_link.clone(),
                created_at: now,
            };
            guard.admin_auth.oidc_identities.insert(key, stored);
            let audit = AdminAuditEvent {
                event_id: Uuid::new_v4().to_string(),
                actor: Some(session.user.email.clone()),
                action: "oidc_identity_admin_linked".to_owned(),
                outcome: "success".to_owned(),
                detail: format!("target={target_id} issuer={issuer} subject={subject}"),
                occurred_at: now,
            };
            audit_integrity::push_sealed_audit_memory(
                &mut guard,
                &state.audit_integrity_key,
                tenant.tenant_id,
                audit,
            );
            OidcIdentityView {
                issuer,
                subject,
                email_at_link,
                created_at: now,
            }
        }
        DeviceStore::Postgres(pool) => {
            let mut tx = pool.begin().await.map_err(|_| ApiError::Internal)?;
            let exists: bool =
                sqlx::query_scalar("SELECT EXISTS (SELECT 1 FROM admin_users WHERE id = $1)")
                    .bind(target_id)
                    .fetch_one(&mut *tx)
                    .await
                    .map_err(|_| ApiError::Internal)?;
            if !exists {
                return Err(ApiError::NotFound(format!("admin {target_id} not found")));
            }
            let inserted = sqlx::query(
                "INSERT INTO admin_oidc_identities (issuer, subject, user_id, email_at_link, created_at)
                 VALUES ($1, $2, $3, $4, $5)
                 ON CONFLICT (issuer, subject) DO NOTHING",
            )
            .bind(&issuer)
            .bind(&subject)
            .bind(target_id)
            .bind(&email_at_link)
            .bind(now)
            .execute(&mut *tx)
            .await
            .map_err(|_| ApiError::Internal)?;
            if inserted.rows_affected() == 0 {
                return Err(ApiError::Conflict(
                    "this OIDC identity is already bound to an administrator account".to_owned(),
                ));
            }
            let audit = AdminAuditEvent {
                event_id: Uuid::new_v4().to_string(),
                actor: Some(session.user.email.clone()),
                action: "oidc_identity_admin_linked".to_owned(),
                outcome: "success".to_owned(),
                detail: format!("target={target_id} issuer={issuer} subject={subject}"),
                occurred_at: now,
            };
            audit_integrity::insert_sealed_audit_pg(
                &mut tx,
                &state.audit_integrity_key,
                tenant.tenant_id,
                &audit,
            )
            .await?;
            tx.commit().await.map_err(|_| ApiError::Internal)?;
            OidcIdentityView {
                issuer,
                subject,
                email_at_link,
                created_at: now,
            }
        }
    };
    Ok((StatusCode::CREATED, Json(view)))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::oidc_verify::test_support::TestEd25519OidcKey;
    use crate::{OidcConfig, build_router};
    use axum::{
        Router,
        body::Body,
        http::{Request, header},
        routing::{get, post},
    };
    use base64::Engine as _;
    use ring::signature::{Ed25519KeyPair, KeyPair as _};
    use std::sync::{Arc, Mutex};
    use tower::ServiceExt;
    use zorva_core::BootstrapCompleteRequest;

    #[derive(Clone)]
    struct MockOidcState {
        issuer: String,
        nonce: String,
        id_sub: String,
        userinfo_sub: String,
        email: String,
    }

    async fn spawn_mock_provider(
        key: Arc<TestEd25519OidcKey>,
        shared: Arc<Mutex<MockOidcState>>,
    ) -> (std::net::SocketAddr, tokio::task::JoinHandle<()>) {
        let k_jwks = Arc::clone(&key);
        let k_tok = Arc::clone(&key);
        let s_tok = Arc::clone(&shared);
        let s_ui = Arc::clone(&shared);
        let app = Router::new()
            .route(
                "/jwks",
                get(move || {
                    let k_jwks = Arc::clone(&k_jwks);
                    async move { Json(k_jwks.jwks()) }
                }),
            )
            .route(
                "/token",
                post(move || {
                    let k_tok = Arc::clone(&k_tok);
                    let s_tok = Arc::clone(&s_tok);
                    async move {
                        let st = s_tok.lock().unwrap().clone();
                        let now = Utc::now().timestamp();
                        let id_token = k_tok.sign_jwt(&serde_json::json!({
                            "iss": st.issuer,
                            "sub": st.id_sub,
                            "aud": "zorva-test-client",
                            "exp": now + 300,
                            "iat": now,
                            "nonce": st.nonce,
                            "email": st.email,
                            "email_verified": true,
                        }));
                        Json(serde_json::json!({
                            "access_token": "mock-access",
                            "id_token": id_token
                        }))
                    }
                }),
            )
            .route(
                "/userinfo",
                get(move || {
                    let s_ui = Arc::clone(&s_ui);
                    async move {
                        let st = s_ui.lock().unwrap().clone();
                        Json(serde_json::json!({
                            "sub": st.userinfo_sub,
                            "email": st.email,
                            "email_verified": true,
                            "name": "OIDC Operator"
                        }))
                    }
                }),
            );
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        shared.lock().unwrap().issuer = format!("http://{addr}");
        let handle = tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });
        (addr, handle)
    }

    fn extract_cookie_and_csrf(resp: &Response) -> (String, String, Uuid) {
        let cookie = resp.headers()[header::SET_COOKIE]
            .to_str()
            .unwrap()
            .split(';')
            .next()
            .unwrap()
            .to_owned();
        (cookie, String::new(), Uuid::nil())
    }

    fn parse_oidc_start(resp_headers: &HeaderMap, body: &[u8]) -> (String, String, String) {
        let cookie = resp_headers[header::SET_COOKIE]
            .to_str()
            .unwrap()
            .split(';')
            .next()
            .unwrap()
            .to_owned();
        let val: serde_json::Value = serde_json::from_slice(body).unwrap();
        let state = val["state"].as_str().unwrap().to_owned();
        let url = reqwest::Url::parse(val["authorize_url"].as_str().unwrap()).unwrap();
        let nonce = url
            .query_pairs()
            .find(|(k, _)| k == "nonce")
            .map(|(_, v)| v.into_owned())
            .unwrap();
        (cookie, state, nonce)
    }

    #[expect(
        clippy::too_many_lines,
        reason = "End-to-end verification of OIDC ID-token checks, email collision rejection, SameSite=Strict binding, cross-session rejection, duplicate conflict, and unlinking"
    )]
    async fn exercise_oidc_verification_and_binding(mut state: AppState) {
        let key = Arc::new(TestEd25519OidcKey::generate("binding-k1"));
        let shared = Arc::new(Mutex::new(MockOidcState {
            issuer: String::new(),
            nonce: String::new(),
            id_sub: "idp-owner-sub-1".to_owned(),
            userinfo_sub: "idp-owner-sub-1".to_owned(),
            email: "owner-oidc@example.test".to_owned(),
        }));
        let (addr, mock_task) = spawn_mock_provider(Arc::clone(&key), Arc::clone(&shared)).await;
        let issuer = format!("http://{addr}");
        state.oidc = Some(OidcConfig {
            client_id: "zorva-test-client".to_owned(),
            client_secret: "secret".to_owned(),
            auth_url: format!("http://{addr}/auth"),
            token_url: format!("http://{addr}/token"),
            userinfo_url: format!("http://{addr}/userinfo"),
            redirect_uri: "https://console.example.test/api/v1/auth/oidc/callback".to_owned(),
            issuer: Some(issuer.clone()),
            jwks_url: Some(format!("http://{addr}/jwks")),
        });
        let app = build_router(state.clone(), &[]);

        // 1. Bootstrap an Owner with a real Ed25519 sign-in key.
        let bootstrap_token = crate::ensure_bootstrap_token(&state)
            .await
            .unwrap()
            .expect("bootstrap token");
        let owner_sk = Ed25519KeyPair::from_seed_unchecked(&[7u8; 32]).unwrap();
        let owner_pk_b64 =
            base64::engine::general_purpose::STANDARD.encode(owner_sk.public_key().as_ref());
        let boot_resp = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/api/v1/auth/bootstrap")
                    .header(header::CONTENT_TYPE, "application/json")
                    .body(Body::from(
                        serde_json::to_vec(&BootstrapCompleteRequest {
                            token: bootstrap_token,
                            email: "owner-oidc@example.test".to_owned(),
                            display_name: "Primary Owner".to_owned(),
                            credential_id: "owner-cred-1".to_owned(),
                            public_key_b64: owner_pk_b64,
                            label: Some("Owner Key".to_owned()),
                        })
                        .unwrap(),
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(boot_resp.status(), StatusCode::CREATED);
        let (owner_cookie, _, _) = extract_cookie_and_csrf(&boot_resp);
        let owner_session: AdminSessionInfo = serde_json::from_slice(
            &axum::body::to_bytes(boot_resp.into_body(), 16 * 1024)
                .await
                .unwrap(),
        )
        .unwrap();
        let owner_csrf = owner_session.csrf_token.clone();

        // 2. UserInfo subject mismatch MUST be rejected with 401.
        {
            let start = app
                .clone()
                .oneshot(
                    Request::builder()
                        .uri("/api/v1/auth/oidc/login")
                        .body(Body::empty())
                        .unwrap(),
                )
                .await
                .unwrap();
            let headers = start.headers().clone();
            let body = axum::body::to_bytes(start.into_body(), 16 * 1024)
                .await
                .unwrap();
            let (st_cookie, st_val, nonce) = parse_oidc_start(&headers, &body);
            {
                let mut g = shared.lock().unwrap();
                g.nonce = nonce;
                g.userinfo_sub = "different-sub".to_owned();
            }
            let cb = app
                .clone()
                .oneshot(
                    Request::builder()
                        .uri(format!("/api/v1/auth/oidc/callback?code=c&state={st_val}"))
                        .header(header::COOKIE, st_cookie)
                        .body(Body::empty())
                        .unwrap(),
                )
                .await
                .unwrap();
            assert_eq!(cb.status(), StatusCode::UNAUTHORIZED);
            shared.lock().unwrap().userinfo_sub = "idp-owner-sub-1".to_owned();
        }

        // 3. Email collision with existing unlinked Owner MUST be rejected with 403 (never auto-links!).
        {
            let start = app
                .clone()
                .oneshot(
                    Request::builder()
                        .uri("/api/v1/auth/oidc/login")
                        .body(Body::empty())
                        .unwrap(),
                )
                .await
                .unwrap();
            let headers = start.headers().clone();
            let body = axum::body::to_bytes(start.into_body(), 16 * 1024)
                .await
                .unwrap();
            let (st_cookie, st_val, nonce) = parse_oidc_start(&headers, &body);
            shared.lock().unwrap().nonce = nonce;
            let cb = app
                .clone()
                .oneshot(
                    Request::builder()
                        .uri(format!("/api/v1/auth/oidc/callback?code=c&state={st_val}"))
                        .header(header::COOKIE, st_cookie)
                        .body(Body::empty())
                        .unwrap(),
                )
                .await
                .unwrap();
            assert_eq!(cb.status(), StatusCode::FORBIDDEN);
        }

        // 4. Explicit session-bound linking across SameSite=Strict callback boundary.
        let link_start = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/api/v1/auth/oidc/link/start")
                    .header(header::COOKIE, &owner_cookie)
                    .header("x-csrf-token", &owner_csrf)
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(link_start.status(), StatusCode::OK);
        let link_headers = link_start.headers().clone();
        let link_body = axum::body::to_bytes(link_start.into_body(), 16 * 1024)
            .await
            .unwrap();
        let (st_cookie, st_val, nonce) = parse_oidc_start(&link_headers, &link_body);
        shared.lock().unwrap().nonce = nonce;

        // Cross-site callback sends ONLY the SameSite=Lax OIDC state cookie (NO mdm_session!).
        let link_cb = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri(format!("/api/v1/auth/oidc/callback?code=c&state={st_val}"))
                    .header(header::COOKIE, st_cookie)
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(link_cb.status(), StatusCode::OK);
        // Must NOT issue a new mdm_session cookie on link callback.
        assert!(
            link_cb
                .headers()
                .get_all(header::SET_COOKIE)
                .iter()
                .all(|v| !v.to_str().unwrap_or_default().starts_with("mdm_session="))
        );
        let pending: PendingOidcLinkView = serde_json::from_slice(
            &axum::body::to_bytes(link_cb.into_body(), 16 * 1024)
                .await
                .unwrap(),
        )
        .unwrap();
        assert_eq!(pending.subject, "idp-owner-sub-1");

        // 5. A different admin session MUST NOT see or confirm Owner's pending link (403).
        let (other_cookie, other_csrf) =
            crate::tests::create_test_admin_session(&state, AdminRole::Admin).await;
        let other_pending = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/api/v1/auth/oidc/link/pending")
                    .header(header::COOKIE, &other_cookie)
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        let other_list: Vec<PendingOidcLinkView> = serde_json::from_slice(
            &axum::body::to_bytes(other_pending.into_body(), 16 * 1024)
                .await
                .unwrap(),
        )
        .unwrap();
        assert!(other_list.is_empty());

        let other_challenge = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/api/v1/auth/oidc/link/challenge")
                    .header(header::COOKIE, &other_cookie)
                    .header("x-csrf-token", &other_csrf)
                    .header(header::CONTENT_TYPE, "application/json")
                    .body(Body::from(
                        serde_json::json!({ "link_id": pending.link_id }).to_string(),
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(other_challenge.status(), StatusCode::FORBIDDEN);

        // 6. Initiating session retrieves pending link, mints a link-bound passkey challenge,
        //    and confirms with a fresh Ed25519 sign-in-key assertion.
        let owner_pending_resp = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/api/v1/auth/oidc/link/pending")
                    .header(header::COOKIE, &owner_cookie)
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        let owner_pending: Vec<PendingOidcLinkView> = serde_json::from_slice(
            &axum::body::to_bytes(owner_pending_resp.into_body(), 16 * 1024)
                .await
                .unwrap(),
        )
        .unwrap();
        assert_eq!(owner_pending.len(), 1);
        assert_eq!(owner_pending[0].link_id, pending.link_id);

        let ch_resp = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/api/v1/auth/oidc/link/challenge")
                    .header(header::COOKIE, &owner_cookie)
                    .header("x-csrf-token", &owner_csrf)
                    .header(header::CONTENT_TYPE, "application/json")
                    .body(Body::from(
                        serde_json::json!({ "link_id": pending.link_id }).to_string(),
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(ch_resp.status(), StatusCode::OK);
        let challenge: PasskeyChallengeResponse = serde_json::from_slice(
            &axum::body::to_bytes(ch_resp.into_body(), 16 * 1024)
                .await
                .unwrap(),
        )
        .unwrap();
        let sig = owner_sk.sign(challenge.challenge_b64.as_bytes());
        let sig_b64 = base64::engine::general_purpose::STANDARD.encode(sig.as_ref());

        let confirm_resp = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/api/v1/auth/oidc/link/confirm")
                    .header(header::COOKIE, &owner_cookie)
                    .header("x-csrf-token", &owner_csrf)
                    .header(header::CONTENT_TYPE, "application/json")
                    .body(Body::from(
                        serde_json::json!({
                            "link_id": pending.link_id,
                            "assertion": {
                                "challenge_id": challenge.challenge_id,
                                "credential_id": "owner-cred-1",
                                "signature_b64": sig_b64,
                                "sign_count": 1,
                            }
                        })
                        .to_string(),
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(confirm_resp.status(), StatusCode::CREATED);

        // 7. Subsequent OIDC login resolves the bound Owner EVEN IF the provider changed email!
        {
            let start = app
                .clone()
                .oneshot(
                    Request::builder()
                        .uri("/api/v1/auth/oidc/login")
                        .body(Body::empty())
                        .unwrap(),
                )
                .await
                .unwrap();
            let headers = start.headers().clone();
            let body = axum::body::to_bytes(start.into_body(), 16 * 1024)
                .await
                .unwrap();
            let (st_cookie, st_val, nonce) = parse_oidc_start(&headers, &body);
            {
                let mut g = shared.lock().unwrap();
                g.nonce = nonce;
                g.email = "renamed-owner@example.test".to_owned();
            }
            let cb = app
                .clone()
                .oneshot(
                    Request::builder()
                        .uri(format!("/api/v1/auth/oidc/callback?code=c&state={st_val}"))
                        .header(header::COOKIE, st_cookie)
                        .body(Body::empty())
                        .unwrap(),
                )
                .await
                .unwrap();
            assert_eq!(cb.status(), StatusCode::OK);
            let logged_in: AdminSessionInfo = serde_json::from_slice(
                &axum::body::to_bytes(cb.into_body(), 16 * 1024)
                    .await
                    .unwrap(),
            )
            .unwrap();
            assert_eq!(logged_in.user.id, owner_session.user.id);
            assert_eq!(logged_in.user.role, AdminRole::Owner);
        }

        // 8. List and unlink OIDC identity (succeeds because Owner has a registered passkey).
        let list_resp = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/api/v1/auth/oidc/identities")
                    .header(header::COOKIE, &owner_cookie)
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(list_resp.status(), StatusCode::OK);
        let idents: Vec<OidcIdentityView> = serde_json::from_slice(
            &axum::body::to_bytes(list_resp.into_body(), 16 * 1024)
                .await
                .unwrap(),
        )
        .unwrap();
        assert_eq!(idents.len(), 1);

        let unlink_resp = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("DELETE")
                    .uri("/api/v1/auth/oidc/identities")
                    .header(header::COOKIE, &owner_cookie)
                    .header("x-csrf-token", &owner_csrf)
                    .header(header::CONTENT_TYPE, "application/json")
                    .body(Body::from(
                        serde_json::json!({
                            "issuer": issuer,
                            "subject": "idp-owner-sub-1"
                        })
                        .to_string(),
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(unlink_resp.status(), StatusCode::NO_CONTENT);

        // 9. Owner-mediated recovery for an existing OIDC-only account without a passkey.
        let other_me_resp = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/api/v1/auth/me")
                    .header(header::COOKIE, &other_cookie)
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        let other_session: AdminSessionInfo = serde_json::from_slice(
            &axum::body::to_bytes(other_me_resp.into_body(), 16 * 1024)
                .await
                .unwrap(),
        )
        .unwrap();
        let recover_resp = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri(format!(
                        "/api/v1/admin/users/{}/oidc-identities",
                        other_session.user.id
                    ))
                    .header(header::COOKIE, &owner_cookie)
                    .header("x-csrf-token", &owner_csrf)
                    .header(header::CONTENT_TYPE, "application/json")
                    .body(Body::from(
                        serde_json::json!({
                            "issuer": issuer,
                            "subject": "idp-legacy-oidc-only-sub",
                            "email_at_link": other_session.user.email,
                        })
                        .to_string(),
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(recover_resp.status(), StatusCode::CREATED);

        // Verify the recovered OIDC-only operator can now sign in via OIDC and retains their role.
        {
            let start = app
                .clone()
                .oneshot(
                    Request::builder()
                        .uri("/api/v1/auth/oidc/login")
                        .body(Body::empty())
                        .unwrap(),
                )
                .await
                .unwrap();
            let headers = start.headers().clone();
            let body = axum::body::to_bytes(start.into_body(), 16 * 1024)
                .await
                .unwrap();
            let (st_cookie, st_val, nonce) = parse_oidc_start(&headers, &body);
            {
                let mut g = shared.lock().unwrap();
                g.nonce = nonce;
                g.id_sub = "idp-legacy-oidc-only-sub".to_owned();
                g.userinfo_sub = "idp-legacy-oidc-only-sub".to_owned();
                g.email = other_session.user.email.clone();
            }
            let cb = app
                .clone()
                .oneshot(
                    Request::builder()
                        .uri(format!("/api/v1/auth/oidc/callback?code=c&state={st_val}"))
                        .header(header::COOKIE, st_cookie)
                        .body(Body::empty())
                        .unwrap(),
                )
                .await
                .unwrap();
            assert_eq!(cb.status(), StatusCode::OK);
            let recovered_session: AdminSessionInfo = serde_json::from_slice(
                &axum::body::to_bytes(cb.into_body(), 16 * 1024)
                    .await
                    .unwrap(),
            )
            .unwrap();
            assert_eq!(recovered_session.user.id, other_session.user.id);
            assert_eq!(recovered_session.user.role, AdminRole::Admin);
        }

        mock_task.abort();
    }

    #[tokio::test]
    async fn memory_oidc_verification_and_explicit_account_binding() {
        exercise_oidc_verification_and_binding(AppState::default()).await;
    }

    #[tokio::test]
    #[ignore = "requires a disposable ZORVA_TEST_DATABASE_URL PostgreSQL database"]
    async fn postgres_oidc_verification_and_explicit_account_binding() {
        let url = std::env::var("ZORVA_TEST_DATABASE_URL").expect("test database URL");
        let state = AppState::connect_postgres(&url, None, None, None)
            .await
            .expect("connect postgres");
        exercise_oidc_verification_and_binding(state.clone()).await;

        // Verify atomic rollback when audit trigger rejects `oidc_identity_linked`.
        let DeviceStore::Postgres(pool) = &state.store else {
            unreachable!();
        };
        let uid: Uuid =
            sqlx::query_scalar("SELECT id FROM admin_users WHERE role = 'owner' LIMIT 1")
                .fetch_one(pool)
                .await
                .unwrap();
        let owner_sk = Ed25519KeyPair::from_seed_unchecked(&[7u8; 32]).unwrap();
        let (cookie_raw, csrf) = (
            generate_random_token().unwrap(),
            generate_random_token().unwrap(),
        );
        let session_hash = hash_token_hex(&cookie_raw);
        sqlx::query(
            "INSERT INTO admin_sessions (session_token_hash, user_id, tenant_id, csrf_token, expires_at, created_at)
             VALUES ($1, $2, $3, $4, now() + interval '30 minutes', now())",
        )
        .bind(&session_hash)
        .bind(uid)
        .bind(tenancy::DEFAULT_TENANT_ID)
        .bind(&csrf)
        .execute(pool)
        .await
        .unwrap();
        let pending = store_pending_oidc_link(
            &state.store,
            session_hash,
            uid,
            "https://rollback-idp.example.test".to_owned(),
            "rollback-sub-1".to_owned(),
            Some("owner-oidc@example.test".to_owned()),
        )
        .await
        .unwrap();
        let ch =
            admin_auth::create_bound_challenge(&state, Some(uid), Some(pending.link_id.clone()))
                .await
                .unwrap();
        let sig_b64 = base64::engine::general_purpose::STANDARD
            .encode(owner_sk.sign(ch.challenge_b64.as_bytes()).as_ref());

        sqlx::query("CREATE FUNCTION test_reject_oidc_link_audit() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN IF NEW.action = 'oidc_identity_linked' THEN RAISE EXCEPTION 'fixture'; END IF; RETURN NEW; END $$")
            .execute(pool)
            .await
            .unwrap();
        sqlx::query("CREATE TRIGGER test_reject_oidc_link_audit BEFORE INSERT ON admin_audit_events FOR EACH ROW EXECUTE FUNCTION test_reject_oidc_link_audit()")
            .execute(pool)
            .await
            .unwrap();

        let app = build_router(state.clone(), &[]);
        let failed = app
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/api/v1/auth/oidc/link/confirm")
                    .header(header::COOKIE, format!("mdm_session={cookie_raw}"))
                    .header("x-csrf-token", &csrf)
                    .header(header::CONTENT_TYPE, "application/json")
                    .body(Body::from(
                        serde_json::json!({
                            "link_id": pending.link_id,
                            "assertion": {
                                "challenge_id": ch.challenge_id,
                                "credential_id": "owner-cred-1",
                                "signature_b64": sig_b64,
                                "sign_count": 2,
                            }
                        })
                        .to_string(),
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(failed.status(), StatusCode::INTERNAL_SERVER_ERROR);
        let bound_count: i64 = sqlx::query_scalar(
            "SELECT COUNT(*) FROM admin_oidc_identities WHERE issuer = 'https://rollback-idp.example.test'",
        )
        .fetch_one(pool)
        .await
        .unwrap();
        assert_eq!(
            bound_count, 0,
            "failed audit write must roll back OIDC binding"
        );

        sqlx::query("DROP TRIGGER test_reject_oidc_link_audit ON admin_audit_events")
            .execute(pool)
            .await
            .unwrap();
        sqlx::query("DROP FUNCTION test_reject_oidc_link_audit()")
            .execute(pool)
            .await
            .unwrap();
    }
}
