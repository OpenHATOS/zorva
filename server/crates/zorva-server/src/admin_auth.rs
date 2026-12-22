use crate::{ApiError, AppState, DeviceStore};
use axum::{
    Extension, Json,
    extract::{Path, Query, Request, State},
    http::{HeaderMap, HeaderValue, Method, StatusCode, header},
    middleware::Next,
    response::{IntoResponse, Response},
};
use base64::Engine as _;
use chrono::{DateTime, Duration as ChronoDuration, Utc};
use serde::{Deserialize, Serialize};
use sqlx::Row;
use std::collections::HashMap;
use uuid::Uuid;
use zorva_core::{
    AdminAuditEvent, AdminRole, AdminRoleUpdateRequest, AdminSessionInfo, AdminUser,
    BootstrapCompleteRequest, OidcCallbackQuery, PasskeyAssertionRequest, PasskeyChallengeResponse,
    PasskeyCredentialRecord, PasskeyRegisterFinishRequest, generate_random_b64,
    generate_random_token, hash_token_hex, verify_ed25519_b64,
};

/// Cookie name holding the opaque admin session token.
pub const SESSION_COOKIE_NAME: &str = "mdm_session";
const OIDC_STATE_COOKIE_NAME: &str = "__Host-zorva_oidc_state";
const OIDC_RESPONSE_LIMIT: usize = 1024 * 1024;
const OIDC_REQUEST_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(10);
/// Idle timeout for admin sessions (30 minutes).
const SESSION_IDLE_MINUTES: i64 = 30;
/// Bootstrap setup token lifetime (1 hour).
const BOOTSTRAP_TTL_HOURS: i64 = 1;

// Server-only schema copies describe shared wire types without a client dependency on utoipa.
#[derive(utoipa::ToSchema)]
#[expect(dead_code, reason = "used for OpenAPI")]
#[serde(rename_all = "snake_case")]
enum AdminRoleSchema {
    Owner,
    Admin,
    Viewer,
}

#[derive(utoipa::ToSchema)]
#[expect(dead_code, reason = "used for OpenAPI")]
struct AdminUserSchema {
    #[schema(format = "uuid")]
    id: String,
    email: String,
    display_name: String,
    role: AdminRoleSchema,
    #[schema(format = DateTime)]
    created_at: String,
}

#[derive(utoipa::ToSchema)]
#[expect(dead_code, reason = "used for OpenAPI")]
struct AdminSessionSchema {
    user: AdminUserSchema,
    csrf_token: String,
    #[schema(format = DateTime)]
    expires_at: String,
}

#[derive(utoipa::ToSchema)]
#[expect(dead_code, reason = "used for OpenAPI")]
struct AdminRoleUpdateSchema {
    role: AdminRoleSchema,
}

#[derive(utoipa::ToSchema)]
#[expect(dead_code, reason = "used for OpenAPI")]
struct AdminAuditEventSchema {
    event_id: String,
    actor: Option<String>,
    action: String,
    outcome: String,
    detail: String,
    #[schema(format = DateTime)]
    occurred_at: String,
}

#[derive(utoipa::ToSchema)]
#[expect(dead_code, reason = "used to describe administrator bootstrap")]
struct BootstrapCompleteSchema {
    #[schema(format = Password)]
    token: String,
    email: String,
    display_name: String,
    credential_id: String,
    public_key_b64: String,
    label: Option<String>,
}

#[derive(utoipa::ToSchema)]
#[expect(dead_code, reason = "used to describe sign-in challenges")]
struct PasskeyChallengeSchema {
    challenge_id: String,
    challenge_b64: String,
    rp_id: String,
    #[schema(format = DateTime)]
    expires_at: String,
}

#[derive(utoipa::ToSchema)]
#[expect(dead_code, reason = "used to describe passkey registration")]
struct PasskeyRegisterFinishSchema {
    challenge_id: String,
    credential_id: String,
    public_key_b64: String,
    label: String,
    signature_b64: String,
}

#[derive(utoipa::ToSchema)]
#[expect(dead_code, reason = "used to describe OIDC login")]
struct OidcLoginStartSchema {
    authorize_url: String,
    state: String,
}

/// Classification of every route in `zorva-server` for deny-by-default router auditing.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RouteZone {
    /// Health, public CA/keys, or device-credential routes (mTLS / enrollment token).
    Device,
    /// Authentication, bootstrap, and OIDC handshake routes.
    Auth,
    /// Privileged console routes protected by `require_admin_session`.
    Admin,
    /// The path has both device and administrator methods; consult each method.
    Mixed,
}

/// Optional OIDC provider configuration for enterprise SSO (`Authentik`, `Keycloak`, `Entra`, `Google`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OidcConfig {
    /// OIDC client identifier.
    pub client_id: String,
    /// OIDC client secret.
    pub client_secret: String,
    /// Authorization endpoint URL.
    pub auth_url: String,
    /// Token exchange endpoint URL.
    pub token_url: String,
    /// `UserInfo` endpoint URL.
    pub userinfo_url: String,
    /// Registered callback URI.
    pub redirect_uri: String,
    /// Expected ID-token `iss` claim (defaults to the origin of `auth_url` when `None`).
    pub issuer: Option<String>,
    /// Optional explicit JWKS URL (discovered via `/.well-known/openid-configuration` when `None`).
    pub jwks_url: Option<String>,
}

impl OidcConfig {
    /// Loads optional OIDC configuration from `MDM_OIDC_*` environment variables.
    #[must_use]
    pub fn from_env() -> Option<Self> {
        Some(Self {
            client_id: std::env::var("MDM_OIDC_CLIENT_ID").ok()?,
            client_secret: std::env::var("MDM_OIDC_CLIENT_SECRET").ok()?,
            auth_url: std::env::var("MDM_OIDC_AUTH_URL").ok()?,
            token_url: std::env::var("MDM_OIDC_TOKEN_URL").ok()?,
            userinfo_url: std::env::var("MDM_OIDC_USERINFO_URL").ok()?,
            redirect_uri: std::env::var("MDM_OIDC_REDIRECT_URI").ok()?,
            issuer: std::env::var("MDM_OIDC_ISSUER")
                .ok()
                .filter(|v| !v.trim().is_empty()),
            jwks_url: std::env::var("MDM_OIDC_JWKS_URL")
                .ok()
                .filter(|v| !v.trim().is_empty()),
        })
    }

    /// Returns the configured issuer URL (or the scheme+authority origin of `auth_url`).
    pub(crate) fn effective_issuer(&self) -> Result<String, ApiError> {
        if let Some(ref iss) = self.issuer {
            let trimmed = iss.trim();
            if trimmed.is_empty() {
                return Err(ApiError::BadRequest(
                    "OIDC issuer must not be empty".to_owned(),
                ));
            }
            return Ok(trimmed.to_owned());
        }
        let parsed = reqwest::Url::parse(&self.auth_url)
            .map_err(|_| ApiError::BadRequest("invalid OIDC authorization URL".to_owned()))?;
        Ok(parsed.origin().ascii_serialization())
    }

    fn validate_endpoints(&self) -> Result<(), ApiError> {
        let mut endpoints: Vec<&str> = vec![
            &self.auth_url,
            &self.token_url,
            &self.userinfo_url,
            &self.redirect_uri,
        ];
        if let Some(ref issuer) = self.issuer {
            endpoints.push(issuer);
        }
        if let Some(ref jwks) = self.jwks_url {
            endpoints.push(jwks);
        }
        for endpoint in endpoints {
            let url = reqwest::Url::parse(endpoint)
                .map_err(|_| ApiError::BadRequest("invalid OIDC endpoint URL".to_owned()))?;
            let loopback = url.host_str().is_some_and(|host| {
                host.trim_matches(['[', ']'])
                    .parse::<std::net::IpAddr>()
                    .is_ok_and(|ip| ip.is_loopback())
            });
            if url.host().is_none()
                || !url.username().is_empty()
                || url.password().is_some()
                || url.fragment().is_some()
                || !(url.scheme() == "https" || (url.scheme() == "http" && loopback))
            {
                return Err(ApiError::BadRequest(
                    "OIDC endpoints require HTTPS except on loopback".to_owned(),
                ));
            }
        }
        Ok(())
    }
}

#[derive(Debug, Clone)]
pub(crate) struct StoredPasskey {
    pub user_id: Uuid,
    pub record: PasskeyCredentialRecord,
}

#[derive(Debug, Clone)]
pub(crate) struct StoredSession {
    pub user_id: Uuid,
    pub tenant_id: Uuid,
    pub csrf_token: String,
    pub expires_at: DateTime<Utc>,
}

#[derive(Debug, Clone)]
pub(crate) struct StoredBootstrapToken {
    pub expires_at: DateTime<Utc>,
    pub used_at: Option<DateTime<Utc>>,
}

#[derive(Debug, Clone)]
pub(crate) struct StoredChallenge {
    pub challenge_b64: String,
    pub user_id: Option<Uuid>,
    pub expires_at: DateTime<Utc>,
    pub binding_link_id: Option<String>,
}

#[derive(Debug, Default)]
pub(crate) struct AdminAuthMemory {
    pub users: HashMap<Uuid, AdminUser>,
    pub users_by_email: HashMap<String, Uuid>,
    pub passkeys: HashMap<String, StoredPasskey>,
    pub sessions: HashMap<String, StoredSession>,
    pub bootstrap_tokens: HashMap<String, StoredBootstrapToken>,
    pub challenges: HashMap<String, StoredChallenge>,
    pub oidc_states: HashMap<String, crate::oidc_binding::StoredOidcState>,
    pub oidc_identities: HashMap<(String, String), crate::oidc_binding::StoredOidcIdentity>,
    pub oidc_pending_links: HashMap<String, crate::oidc_binding::PendingOidcLink>,
    pub audit_events: Vec<AdminAuditEvent>,
    pub sealed_audit: Vec<crate::audit_integrity::SealedAuditEntry>,
}

/// Inserts a single-use bootstrap token (1h TTL) when zero admins exist, returning the raw token.
///
/// # Errors
///
/// Returns [`sqlx::Error`] if PostgreSQL persistence fails.
pub async fn ensure_bootstrap_token(state: &AppState) -> Result<Option<String>, sqlx::Error> {
    let has_admin = match &state.store {
        DeviceStore::Postgres(pool) => {
            let count: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM admin_users")
                .fetch_one(pool)
                .await?;
            count > 0
        }
        DeviceStore::Memory(mem) => !mem.read().await.admin_auth.users.is_empty(),
    };
    if has_admin {
        return Ok(None);
    }

    let raw_token = generate_random_token().unwrap_or_else(|_| Uuid::new_v4().to_string());
    let token_hash = hash_token_hex(&raw_token);
    let expires_at = Utc::now() + ChronoDuration::hours(BOOTSTRAP_TTL_HOURS);

    match &state.store {
        DeviceStore::Postgres(pool) => {
            sqlx::query(
                "INSERT INTO admin_bootstrap_tokens (token_hash, expires_at) VALUES ($1, $2)",
            )
            .bind(&token_hash)
            .bind(expires_at)
            .execute(pool)
            .await?;
        }
        DeviceStore::Memory(mem) => {
            mem.write().await.admin_auth.bootstrap_tokens.insert(
                token_hash,
                StoredBootstrapToken {
                    expires_at,
                    used_at: None,
                },
            );
        }
    }

    tracing::warn!(
        setup_url = format!("/setup?token={raw_token}"),
        "No MDM admins exist; use this single-use 1h bootstrap setup URL to create the Owner account"
    );
    Ok(Some(raw_token))
}

/// Completes first-admin bootstrap atomically using the single-use setup token.
#[utoipa::path(post, path = "/api/v1/auth/bootstrap",
    request_body = BootstrapCompleteSchema,
    responses((status = 201, description = "First administrator created and session issued", body = AdminSessionSchema,
               headers(("Set-Cookie" = String, description = "Secure administrator session cookie"))),
              (status = 400, description = "Missing required administrator details"),
              (status = 401, description = "Invalid or expired setup token, or bootstrap is closed"),
              (status = 500, description = "Store or session failure")))]
#[expect(
    clippy::too_many_lines,
    reason = "Handles atomic bootstrap verification and persistence across Memory and Postgres stores"
)]
pub(crate) async fn complete_bootstrap(
    State(state): State<AppState>,
    Json(req): Json<BootstrapCompleteRequest>,
) -> Result<Response, ApiError> {
    let email = req.email.trim().to_ascii_lowercase();
    if email.is_empty() || req.display_name.trim().is_empty() || req.credential_id.trim().is_empty()
    {
        return Err(ApiError::BadRequest(
            "email, display_name, and credential_id are required".to_owned(),
        ));
    }

    let now = Utc::now();
    let token_hash = hash_token_hex(req.token.trim());
    let user = AdminUser {
        id: Uuid::new_v4(),
        email: email.clone(),
        display_name: req.display_name.trim().to_owned(),
        role: AdminRole::Owner,
        created_at: now,
    };
    let passkey = PasskeyCredentialRecord {
        credential_id: req.credential_id,
        public_key_b64: req.public_key_b64,
        sign_count: 0,
        label: req.label.unwrap_or_else(|| "Owner Passkey".to_owned()),
    };
    let audit = AdminAuditEvent {
        event_id: Uuid::new_v4().to_string(),
        actor: Some(email.clone()),
        action: "bootstrap".to_owned(),
        outcome: "success".to_owned(),
        detail: "created owner admin".to_owned(),
        occurred_at: now,
    };

    match &state.store {
        DeviceStore::Memory(mem) => {
            let mut guard = mem.write().await;
            if !guard.admin_auth.users.is_empty() {
                return Err(ApiError::Unauthorized(
                    "administrator bootstrap is closed".to_owned(),
                ));
            }
            let Some(tok) = guard.admin_auth.bootstrap_tokens.get_mut(&token_hash) else {
                drop(guard);
                record_admin_audit(
                    &state.store,
                    Some(&email),
                    "bootstrap",
                    "failure",
                    "invalid token",
                )
                .await;
                return Err(ApiError::Unauthorized("invalid bootstrap token".to_owned()));
            };
            if tok.used_at.is_some() || tok.expires_at <= now {
                drop(guard);
                record_admin_audit(
                    &state.store,
                    Some(&email),
                    "bootstrap",
                    "failure",
                    "expired or reused token",
                )
                .await;
                return Err(ApiError::Unauthorized(
                    "bootstrap token expired or already used".to_owned(),
                ));
            }
            tok.used_at = Some(now);
            guard.admin_auth.users.insert(user.id, user.clone());
            guard
                .tenancy
                .memberships
                .insert((crate::tenancy::DEFAULT_TENANT_ID, user.id), user.role);
            guard
                .admin_auth
                .users_by_email
                .insert(email.clone(), user.id);
            guard.admin_auth.passkeys.insert(
                passkey.credential_id.clone(),
                StoredPasskey {
                    user_id: user.id,
                    record: passkey,
                },
            );
            crate::audit_integrity::push_sealed_audit_memory(
                &mut guard,
                &state.audit_integrity_key,
                crate::tenancy::DEFAULT_TENANT_ID,
                audit,
            );
        }
        DeviceStore::Postgres(pool) => {
            let mut tx = pool.begin().await.map_err(|_| ApiError::Internal)?;
            // Serialize first-admin creation with other admin inserts and concurrent bootstraps.
            sqlx::query("LOCK TABLE admin_users IN SHARE ROW EXCLUSIVE MODE")
                .execute(&mut *tx)
                .await
                .map_err(|_| ApiError::Internal)?;
            let has_admin: bool = sqlx::query_scalar("SELECT EXISTS (SELECT 1 FROM admin_users)")
                .fetch_one(&mut *tx)
                .await
                .map_err(|_| ApiError::Internal)?;
            if has_admin {
                return Err(ApiError::Unauthorized(
                    "administrator bootstrap is closed".to_owned(),
                ));
            }
            let updated = sqlx::query(
                "UPDATE admin_bootstrap_tokens SET used_at = $2 WHERE token_hash = $1 AND used_at IS NULL AND expires_at > $2",
            )
            .bind(&token_hash)
            .bind(now)
            .execute(&mut *tx)
            .await
            .map_err(|_| ApiError::Internal)?;
            if updated.rows_affected() == 0 {
                return Err(ApiError::Unauthorized(
                    "invalid or expired bootstrap token".to_owned(),
                ));
            }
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
                "INSERT INTO tenant_memberships (tenant_id, user_id, role, created_at) VALUES ($1, $2, $3, $4) ON CONFLICT (tenant_id, user_id) DO NOTHING",
            )
            .bind(crate::tenancy::DEFAULT_TENANT_ID)
            .bind(user.id)
            .bind(user.role.as_str())
            .bind(user.created_at)
            .execute(&mut *tx)
            .await
            .map_err(|_| ApiError::Internal)?;
            sqlx::query(
                "INSERT INTO admin_passkeys (credential_id, user_id, public_key_b64, sign_count, label, created_at) VALUES ($1, $2, $3, 0, $4, $5)",
            )
            .bind(&passkey.credential_id)
            .bind(user.id)
            .bind(&passkey.public_key_b64)
            .bind(&passkey.label)
            .bind(now)
            .execute(&mut *tx)
            .await
            .map_err(|_| ApiError::Internal)?;
            crate::audit_integrity::insert_sealed_audit_pg(
                &mut tx,
                &state.audit_integrity_key,
                crate::tenancy::DEFAULT_TENANT_ID,
                &audit,
            )
            .await?;
            tx.commit().await.map_err(|_| ApiError::Internal)?;
        }
    }

    issue_session_response(
        &state.store,
        &state.audit_integrity_key,
        user,
        StatusCode::CREATED,
        None,
    )
    .await
}

#[utoipa::path(post, path = "/api/v1/auth/passkey/login/start",
    responses((status = 200, description = "Single-use sign-in challenge", body = PasskeyChallengeSchema),
              (status = 500, description = "Store failure")))]
pub(crate) async fn passkey_login_start(
    State(state): State<AppState>,
) -> Result<Json<PasskeyChallengeResponse>, ApiError> {
    create_challenge(&state, None).await.map(Json)
}

#[utoipa::path(post, path = "/api/v1/auth/passkey/register/start", security(("admin_session" = [])),
    params(("x-csrf-token" = String, Header, description = "Session CSRF token")),
    responses((status = 200, description = "Single-use registration challenge", body = PasskeyChallengeSchema),
              (status = 401, description = "Missing administrator session"),
              (status = 403, description = "Invalid CSRF token"),
              (status = 500, description = "Store failure")))]
pub(crate) async fn passkey_register_start(
    State(state): State<AppState>,
    Extension(session): Extension<AdminSessionInfo>,
) -> Result<Json<PasskeyChallengeResponse>, ApiError> {
    create_challenge(&state, Some(session.user.id))
        .await
        .map(Json)
}

async fn create_challenge(
    state: &AppState,
    user_id: Option<Uuid>,
) -> Result<PasskeyChallengeResponse, ApiError> {
    create_bound_challenge(state, user_id, None).await
}

pub(crate) async fn create_bound_challenge(
    state: &AppState,
    user_id: Option<Uuid>,
    binding_link_id: Option<String>,
) -> Result<PasskeyChallengeResponse, ApiError> {
    let challenge_id = Uuid::new_v4().to_string();
    let challenge_b64 = generate_random_b64(32);
    let expires_at = Utc::now() + ChronoDuration::minutes(5);

    match &state.store {
        DeviceStore::Memory(mem) => {
            let mut guard = mem.write().await;
            guard
                .admin_auth
                .challenges
                .retain(|_, challenge| challenge.expires_at > Utc::now());
            guard.admin_auth.challenges.insert(
                challenge_id.clone(),
                StoredChallenge {
                    challenge_b64: challenge_b64.clone(),
                    user_id,
                    expires_at,
                    binding_link_id,
                },
            );
        }
        DeviceStore::Postgres(pool) => {
            sqlx::query("DELETE FROM admin_auth_challenges WHERE expires_at <= now()")
                .execute(pool)
                .await
                .map_err(|_| ApiError::Internal)?;
            sqlx::query("INSERT INTO admin_auth_challenges (challenge_id, challenge_b64, user_id, expires_at, binding_link_id) VALUES ($1, $2, $3, $4, $5)")
                .bind(&challenge_id).bind(&challenge_b64).bind(user_id).bind(expires_at).bind(binding_link_id)
                .execute(pool).await.map_err(|_| ApiError::Internal)?;
        }
    }

    Ok(PasskeyChallengeResponse {
        challenge_id,
        challenge_b64,
        rp_id: "openhatos-mdm".to_owned(),
        expires_at,
    })
}

#[utoipa::path(post, path = "/api/v1/auth/passkey/register/finish", security(("admin_session" = [])),
    params(("x-csrf-token" = String, Header, description = "Session CSRF token")),
    request_body = PasskeyRegisterFinishSchema,
    responses((status = 201, description = "Sign-in key registered"),
              (status = 400, description = "Sign-in key could not be registered"),
              (status = 401, description = "Missing session, invalid challenge or signature"),
              (status = 403, description = "Invalid CSRF token"),
              (status = 500, description = "Store failure")))]
pub(crate) async fn passkey_register_finish(
    State(state): State<AppState>,
    Extension(session): Extension<AdminSessionInfo>,
    Extension(tenant): Extension<crate::tenancy::TenantContext>,
    Json(req): Json<PasskeyRegisterFinishRequest>,
) -> Result<StatusCode, ApiError> {
    let challenge =
        take_valid_challenge(&state.store, &req.challenge_id, Some(session.user.id)).await?;
    verify_ed25519_b64(
        &req.public_key_b64,
        challenge.challenge_b64.as_bytes(),
        &req.signature_b64,
    )
    .map_err(|_| ApiError::Unauthorized("invalid passkey registration signature".to_owned()))?;

    let audit = AdminAuditEvent {
        event_id: Uuid::new_v4().to_string(),
        actor: Some(session.user.email.clone()),
        action: "passkey_register".to_owned(),
        outcome: "success".to_owned(),
        detail: "registered a sign-in key".to_owned(),
        occurred_at: Utc::now(),
    };

    match &state.store {
        DeviceStore::Memory(mem) => {
            let mut store = mem.write().await;
            if store.admin_auth.passkeys.contains_key(&req.credential_id) {
                return Err(ApiError::BadRequest(
                    "sign-in key could not be registered".to_owned(),
                ));
            }
            store.admin_auth.passkeys.insert(
                req.credential_id.clone(),
                StoredPasskey {
                    user_id: session.user.id,
                    record: PasskeyCredentialRecord {
                        credential_id: req.credential_id,
                        public_key_b64: req.public_key_b64,
                        sign_count: 0,
                        label: req.label,
                    },
                },
            );
            crate::audit_integrity::push_sealed_audit_memory(
                &mut store,
                &state.audit_integrity_key,
                tenant.tenant_id,
                audit,
            );
        }
        DeviceStore::Postgres(pool) => {
            let mut tx = pool.begin().await.map_err(|_| ApiError::Internal)?;
            let result = sqlx::query(
                "INSERT INTO admin_passkeys (credential_id, user_id, public_key_b64, sign_count, label, created_at) VALUES ($1, $2, $3, 0, $4, $5) ON CONFLICT (credential_id) DO NOTHING",
            )
            .bind(&req.credential_id)
            .bind(session.user.id)
            .bind(&req.public_key_b64)
            .bind(&req.label)
            .bind(Utc::now())
            .execute(&mut *tx)
            .await
            .map_err(|_| ApiError::Internal)?;
            if result.rows_affected() == 0 {
                return Err(ApiError::BadRequest(
                    "sign-in key could not be registered".to_owned(),
                ));
            }
            crate::audit_integrity::insert_sealed_audit_pg(
                &mut tx,
                &state.audit_integrity_key,
                tenant.tenant_id,
                &audit,
            )
            .await?;
            tx.commit().await.map_err(|_| ApiError::Internal)?;
        }
    }
    Ok(StatusCode::CREATED)
}

#[expect(
    clippy::too_many_lines,
    reason = "Verifies Ed25519 signature, monotonic sign_count, and loads admin across Memory and Postgres stores"
)]
#[utoipa::path(post, path = "/api/v1/auth/passkey/login/finish",
    request_body = crate::commands::PasskeyAssertionSchema,
    responses((status = 200, description = "Administrator session issued", body = AdminSessionSchema,
               headers(("Set-Cookie" = String, description = "Secure administrator session cookie"))),
              (status = 401, description = "Invalid challenge, credential, signature or counter"),
              (status = 500, description = "Store or session failure")))]
pub(crate) async fn passkey_login_finish(
    State(state): State<AppState>,
    Json(req): Json<PasskeyAssertionRequest>,
) -> Result<Response, ApiError> {
    let challenge = take_valid_challenge(&state.store, &req.challenge_id, None).await?;
    let user = match &state.store {
        DeviceStore::Memory(mem) => {
            let mut guard = mem.write().await;
            let Some(stored) = guard.admin_auth.passkeys.get_mut(&req.credential_id) else {
                drop(guard);
                record_admin_audit(
                    &state.store,
                    None,
                    "passkey_login",
                    "failure",
                    "unknown credential",
                )
                .await;
                return Err(ApiError::Unauthorized(
                    "unknown passkey credential".to_owned(),
                ));
            };
            if verify_ed25519_b64(
                &stored.record.public_key_b64,
                challenge.challenge_b64.as_bytes(),
                &req.signature_b64,
            )
            .is_err()
            {
                drop(guard);
                record_admin_audit(
                    &state.store,
                    None,
                    "passkey_login",
                    "failure",
                    "invalid signature",
                )
                .await;
                return Err(ApiError::Unauthorized(
                    "invalid passkey signature".to_owned(),
                ));
            }
            if req.sign_count > 0 && req.sign_count <= stored.record.sign_count {
                drop(guard);
                record_admin_audit(
                    &state.store,
                    None,
                    "passkey_login",
                    "failure",
                    "stale sign_count",
                )
                .await;
                return Err(ApiError::Unauthorized(
                    "replayed authenticator counter".to_owned(),
                ));
            }
            if req.sign_count > 0 {
                stored.record.sign_count = req.sign_count;
            }
            let uid = stored.user_id;
            guard
                .admin_auth
                .users
                .get(&uid)
                .cloned()
                .ok_or(ApiError::Internal)?
        }
        DeviceStore::Postgres(pool) => {
            let row = sqlx::query(
                "SELECT u.id, u.email, u.display_name, u.role, u.created_at, p.public_key_b64, p.sign_count FROM admin_passkeys p JOIN admin_users u ON u.id = p.user_id WHERE p.credential_id = $1",
            )
            .bind(&req.credential_id)
            .fetch_optional(pool)
            .await
            .map_err(|_| ApiError::Internal)?;
            let Some(row) = row else {
                record_admin_audit(
                    &state.store,
                    None,
                    "passkey_login",
                    "failure",
                    "unknown credential",
                )
                .await;
                return Err(ApiError::Unauthorized(
                    "unknown passkey credential".to_owned(),
                ));
            };
            let pk: String = row
                .try_get("public_key_b64")
                .map_err(|_| ApiError::Internal)?;
            let prev_count: i32 = row.try_get("sign_count").map_err(|_| ApiError::Internal)?;
            if verify_ed25519_b64(&pk, challenge.challenge_b64.as_bytes(), &req.signature_b64)
                .is_err()
            {
                record_admin_audit(
                    &state.store,
                    None,
                    "passkey_login",
                    "failure",
                    "invalid signature",
                )
                .await;
                return Err(ApiError::Unauthorized(
                    "invalid passkey signature".to_owned(),
                ));
            }
            if req.sign_count > 0 && i64::from(req.sign_count) <= i64::from(prev_count) {
                return Err(ApiError::Unauthorized(
                    "replayed authenticator counter".to_owned(),
                ));
            }
            advance_postgres_counter(pool, &req.credential_id, req.sign_count).await?;
            let role_str: String = row.try_get("role").map_err(|_| ApiError::Internal)?;
            let role = AdminRole::from_str_name(&role_str)
                .ok_or_else(|| ApiError::Forbidden("unrecognized administrator role".to_owned()))?;
            AdminUser {
                id: row.try_get("id").map_err(|_| ApiError::Internal)?,
                email: row.try_get("email").map_err(|_| ApiError::Internal)?,
                display_name: row
                    .try_get("display_name")
                    .map_err(|_| ApiError::Internal)?,
                role,
                created_at: row.try_get("created_at").map_err(|_| ApiError::Internal)?,
            }
        }
    };

    issue_session_response(
        &state.store,
        &state.audit_integrity_key,
        user,
        StatusCode::OK,
        Some(("passkey_login", "passkey sign-in")),
    )
    .await
}

#[derive(Debug, Serialize)]
pub(crate) struct OidcLoginStartResponse {
    authorize_url: String,
    state: String,
}

#[utoipa::path(get, path = "/api/v1/auth/oidc/login",
    responses((status = 200, description = "Authorization URL and single-use state", body = OidcLoginStartSchema,
               headers(("Set-Cookie" = String, description = "Short-lived browser-bound login state"))),
              (status = 400, description = "OIDC provider not configured or authorization URL invalid"),
              (status = 500, description = "State or random generation failure")))]
pub(crate) async fn oidc_login_start(State(state): State<AppState>) -> Result<Response, ApiError> {
    start_oidc_authorization(&state, None).await
}

pub(crate) async fn start_oidc_authorization(
    state: &AppState,
    link_context: Option<(String, Uuid)>,
) -> Result<Response, ApiError> {
    let Some(ref oidc) = state.oidc else {
        return Err(ApiError::BadRequest(
            "OIDC provider not configured".to_owned(),
        ));
    };
    oidc.validate_endpoints()?;
    let mut url = reqwest::Url::parse(&oidc.auth_url)
        .map_err(|_| ApiError::BadRequest("invalid OIDC authorization URL".to_owned()))?;
    if !matches!(url.scheme(), "http" | "https") || url.host().is_none() {
        return Err(ApiError::BadRequest(
            "invalid OIDC authorization URL".to_owned(),
        ));
    }
    let state_token = generate_random_token().map_err(|_| ApiError::Internal)?;
    let id_token_nonce = generate_random_token().map_err(|_| ApiError::Internal)?;
    let verifier = generate_random_token().map_err(|_| ApiError::Internal)?;
    let challenge = base64::engine::general_purpose::URL_SAFE_NO_PAD
        .encode(ring::digest::digest(&ring::digest::SHA256, verifier.as_bytes()).as_ref());
    let expires_at = Utc::now() + ChronoDuration::minutes(10);
    let (link_session_hash, link_user_id) = match link_context {
        Some((session_hash, user_id)) => (Some(session_hash), Some(user_id)),
        None => (None, None),
    };
    match &state.store {
        DeviceStore::Memory(mem) => {
            let mut guard = mem.write().await;
            guard
                .admin_auth
                .oidc_states
                .retain(|_, stored| stored.expires_at > Utc::now());
            guard.admin_auth.oidc_states.insert(
                state_token.clone(),
                crate::oidc_binding::StoredOidcState {
                    expires_at,
                    code_verifier: verifier.clone(),
                    nonce: id_token_nonce.clone(),
                    link_session_hash,
                    link_user_id,
                },
            );
        }
        DeviceStore::Postgres(pool) => {
            sqlx::query("DELETE FROM admin_oidc_states WHERE expires_at <= now()")
                .execute(pool)
                .await
                .map_err(|_| ApiError::Internal)?;
            sqlx::query(
                "INSERT INTO admin_oidc_states (state_hash, expires_at, code_verifier, nonce, link_session_hash, link_user_id)
                 VALUES ($1, $2, $3, $4, $5, $6)",
            )
            .bind(hash_token_hex(&state_token))
            .bind(expires_at)
            .bind(&verifier)
            .bind(&id_token_nonce)
            .bind(&link_session_hash)
            .bind(link_user_id)
            .execute(pool)
            .await
            .map_err(|_| ApiError::Internal)?;
        }
    }
    url.query_pairs_mut()
        .append_pair("response_type", "code")
        .append_pair("client_id", &oidc.client_id)
        .append_pair("redirect_uri", &oidc.redirect_uri)
        .append_pair("scope", "openid email profile")
        .append_pair("state", &state_token)
        .append_pair("nonce", &id_token_nonce)
        .append_pair("code_challenge", &challenge)
        .append_pair("code_challenge_method", "S256");
    let cookie = HeaderValue::from_str(&format!(
        "{OIDC_STATE_COOKIE_NAME}={state_token}; HttpOnly; Secure; SameSite=Lax; Path=/; Max-Age=600"
    ))
    .map_err(|_| ApiError::Internal)?;
    let mut response = Json(OidcLoginStartResponse {
        authorize_url: url.into(),
        state: state_token,
    })
    .into_response();
    response.headers_mut().insert(header::SET_COOKIE, cookie);
    response
        .headers_mut()
        .insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    Ok(response)
}

#[derive(Debug, Deserialize)]
struct OidcTokenResponse {
    access_token: String,
    id_token: String,
}

#[derive(Debug, Deserialize)]
struct OidcUserInfoResponse {
    sub: String,
    #[serde(default)]
    email: String,
    #[serde(default)]
    email_verified: bool,
    #[serde(default)]
    name: Option<String>,
}

async fn oidc_json<T: serde::de::DeserializeOwned>(
    mut response: reqwest::Response,
) -> Result<T, ApiError> {
    if response
        .content_length()
        .is_some_and(|length| length > OIDC_RESPONSE_LIMIT as u64)
    {
        return Err(ApiError::Unauthorized(
            "OIDC response is too large".to_owned(),
        ));
    }
    let mut body = Vec::new();
    while let Some(chunk) = response
        .chunk()
        .await
        .map_err(|_| ApiError::Unauthorized("OIDC response failed".to_owned()))?
    {
        if chunk.len() > OIDC_RESPONSE_LIMIT.saturating_sub(body.len()) {
            return Err(ApiError::Unauthorized(
                "OIDC response is too large".to_owned(),
            ));
        }
        body.extend_from_slice(&chunk);
    }
    serde_json::from_slice(&body)
        .map_err(|_| ApiError::Unauthorized("invalid OIDC response".to_owned()))
}

fn oidc_state_matches_browser(headers: &HeaderMap, state: &str) -> bool {
    let mut cookies = headers
        .get_all(header::COOKIE)
        .iter()
        .filter_map(|value| value.to_str().ok())
        .flat_map(|value| value.split(';'))
        .filter_map(|part| part.trim().split_once('='))
        .filter(|(name, _)| name.trim() == OIDC_STATE_COOKIE_NAME)
        .map(|(_, value)| value.trim());
    cookies.next() == Some(state) && cookies.next().is_none()
}

fn oidc_browser_response(headers: &HeaderMap, mut response: Response) -> Response {
    response
        .headers_mut()
        .insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    response.headers_mut().append(
        header::SET_COOKIE,
        HeaderValue::from_static(
            "__Host-zorva_oidc_state=; HttpOnly; Secure; SameSite=Lax; Path=/; Max-Age=0",
        ),
    );
    if headers
        .get(header::ACCEPT)
        .and_then(|value| value.to_str().ok())
        .is_some_and(|value| {
            value
                .split(',')
                .any(|item| item.trim().split(';').next() == Some("text/html"))
        })
    {
        *response.status_mut() = StatusCode::SEE_OTHER;
        response
            .headers_mut()
            .insert(header::LOCATION, HeaderValue::from_static("/"));
    }
    response
}

#[utoipa::path(get, path = "/api/v1/auth/oidc/callback",
    params(("code" = String, Query, description = "Provider authorization code"),
           ("state" = String, Query, description = "Single-use login state"),
           ("__Host-zorva_oidc_state" = String, Cookie, description = "Browser-bound OIDC state cookie")),
    responses((status = 200, description = "Administrator session issued", body = AdminSessionSchema,
               headers(("Set-Cookie" = String, description = "Secure administrator session cookie"))),
              (status = 303, description = "Browser sign-in completed; redirect to console"),
              (status = 400, description = "OIDC provider not configured"),
              (status = 401, description = "Invalid state, token exchange or user information"),
              (status = 403, description = "Initial Owner setup is not complete"),
              (status = 500, description = "Store or session failure")))]
#[expect(
    clippy::too_many_lines,
    reason = "Verifies OIDC state, PKCE, ID-token signature/claims, UserInfo subject, and handles login vs session-bound link"
)]
pub(crate) async fn oidc_callback(
    State(state): State<AppState>,
    headers: HeaderMap,
    Query(query): Query<OidcCallbackQuery>,
) -> Result<Response, ApiError> {
    let Some(ref oidc) = state.oidc else {
        return Err(ApiError::BadRequest(
            "OIDC provider not configured".to_owned(),
        ));
    };
    oidc.validate_endpoints()?;
    let configured_issuer = oidc.effective_issuer()?;
    if !oidc_state_matches_browser(&headers, &query.state) {
        return Err(ApiError::Unauthorized(
            "OIDC state does not match browser".to_owned(),
        ));
    }
    let stored_state = match &state.store {
        DeviceStore::Memory(mem) => mem
            .write()
            .await
            .admin_auth
            .oidc_states
            .remove(&query.state),
        DeviceStore::Postgres(pool) => sqlx::query(
            "DELETE FROM admin_oidc_states WHERE state_hash = $1
             RETURNING expires_at, code_verifier, nonce, link_session_hash, link_user_id",
        )
        .bind(hash_token_hex(&query.state))
        .fetch_optional(pool)
        .await
        .map_err(|_| ApiError::Internal)?
        .and_then(|row| {
            let expires_at: DateTime<Utc> = row.try_get("expires_at").ok()?;
            let code_verifier: Option<String> = row.try_get("code_verifier").ok()?;
            let nonce: Option<String> = row.try_get("nonce").ok()?;
            let link_session_hash: Option<String> = row.try_get("link_session_hash").ok()?;
            let link_user_id: Option<Uuid> = row.try_get("link_user_id").ok()?;
            Some(crate::oidc_binding::StoredOidcState {
                expires_at,
                code_verifier: code_verifier?,
                nonce: nonce?,
                link_session_hash,
                link_user_id,
            })
        }),
    };
    let Some(stored_state) = stored_state.filter(|st| st.expires_at > Utc::now()) else {
        return Err(ApiError::Unauthorized(
            "invalid or expired OIDC state".to_owned(),
        ));
    };

    let client = reqwest::Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .timeout(OIDC_REQUEST_TIMEOUT)
        .build()
        .map_err(|_| ApiError::Internal)?;
    let token_res = client
        .post(&oidc.token_url)
        .form(&[
            ("grant_type", "authorization_code"),
            ("code", query.code.as_str()),
            ("redirect_uri", oidc.redirect_uri.as_str()),
            ("client_id", oidc.client_id.as_str()),
            ("client_secret", oidc.client_secret.as_str()),
            ("code_verifier", stored_state.code_verifier.as_str()),
        ])
        .send()
        .await
        .map_err(|_| ApiError::Unauthorized("OIDC token exchange failed".to_owned()))?;
    if !token_res.status().is_success() {
        return Err(ApiError::Unauthorized("OIDC token rejected".to_owned()));
    }
    let token_body: OidcTokenResponse = oidc_json(token_res).await?;

    let verified_id = crate::oidc_verify::verify_id_token_with_jwks(
        &client,
        &state.oidc_jwks_cache,
        &configured_issuer,
        oidc.jwks_url.as_deref(),
        &token_body.id_token,
        &crate::oidc_verify::IdTokenValidation {
            expected_issuer: &configured_issuer,
            expected_client_id: &oidc.client_id,
            expected_nonce: &stored_state.nonce,
            now: Utc::now(),
        },
    )
    .await?;

    let info_res = client
        .get(&oidc.userinfo_url)
        .bearer_auth(&token_body.access_token)
        .send()
        .await
        .map_err(|_| ApiError::Unauthorized("OIDC userinfo request failed".to_owned()))?;
    if !info_res.status().is_success() {
        return Err(ApiError::Unauthorized("OIDC userinfo rejected".to_owned()));
    }
    let info: OidcUserInfoResponse = oidc_json(info_res).await?;

    if info.sub != verified_id.subject {
        return Err(ApiError::Unauthorized(
            "OIDC userinfo subject does not match verified ID token".to_owned(),
        ));
    }

    // Session-bound link flow across SameSite=Strict boundary: store a short-lived pending link
    // without saving the binding or issuing a new session.
    if let (Some(link_session_hash), Some(link_user_id)) =
        (stored_state.link_session_hash, stored_state.link_user_id)
    {
        let email_hint = (!info.email.trim().is_empty())
            .then(|| info.email.trim().to_ascii_lowercase())
            .or_else(|| verified_id.email.clone());
        let pending = crate::oidc_binding::store_pending_oidc_link(
            &state.store,
            link_session_hash,
            link_user_id,
            verified_id.issuer,
            verified_id.subject,
            email_hint,
        )
        .await?;
        let mut response = Json(&pending).into_response();
        response
            .headers_mut()
            .insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
        response.headers_mut().append(
            header::SET_COOKIE,
            HeaderValue::from_static(
                "__Host-zorva_oidc_state=; HttpOnly; Secure; SameSite=Lax; Path=/; Max-Age=0",
            ),
        );
        if headers
            .get(header::ACCEPT)
            .and_then(|value| value.to_str().ok())
            .is_some_and(|value| {
                value
                    .split(',')
                    .any(|item| item.trim().split(';').next() == Some("text/html"))
            })
        {
            *response.status_mut() = StatusCode::SEE_OTHER;
            if let Ok(loc) =
                HeaderValue::from_str(&format!("/settings?oidc_link={}", pending.link_id))
            {
                response.headers_mut().insert(header::LOCATION, loc);
            }
        }
        return Ok(response);
    }

    let email = info.email.trim().to_ascii_lowercase();
    let display_name = info
        .name
        .or(verified_id.name)
        .unwrap_or_else(|| email.clone());
    let user = crate::oidc_binding::resolve_or_provision_oidc_user(
        &state.store,
        &state.audit_integrity_key,
        &verified_id.issuer,
        &verified_id.subject,
        &email,
        info.email_verified,
        &display_name,
    )
    .await?;
    let response = issue_session_response(
        &state.store,
        &state.audit_integrity_key,
        user,
        StatusCode::OK,
        Some(("oidc_login", "OIDC sign-in")),
    )
    .await?;
    Ok(oidc_browser_response(&headers, response))
}

#[cfg(test)]
mod oidc_bootstrap_tests {
    use super::*;

    #[tokio::test]
    async fn oidc_cannot_claim_first_owner_or_close_bootstrap() {
        let state = AppState::default();
        assert!(matches!(
            crate::oidc_binding::resolve_or_provision_oidc_user(
                &state.store,
                &state.audit_integrity_key,
                "https://idp.example.test",
                "sub-first",
                "first@example.test",
                true,
                "First",
            )
            .await,
            Err(ApiError::Forbidden(_))
        ));
        let DeviceStore::Memory(mem) = &state.store else {
            panic!("expected memory store")
        };
        assert!(mem.read().await.admin_auth.users.is_empty());
        assert!(ensure_bootstrap_token(&state).await.unwrap().is_some());
        let owner = AdminUser {
            id: Uuid::new_v4(),
            email: "owner@example.test".to_owned(),
            display_name: "Owner".to_owned(),
            role: AdminRole::Owner,
            created_at: Utc::now(),
        };
        mem.write().await.admin_auth.users.insert(owner.id, owner);
        let user = crate::oidc_binding::resolve_or_provision_oidc_user(
            &state.store,
            &state.audit_integrity_key,
            "https://idp.example.test",
            "sub-new",
            "new@example.test",
            true,
            "New",
        )
        .await
        .unwrap();
        assert_eq!(user.role, AdminRole::Viewer);
    }

    #[tokio::test]
    #[ignore = "requires a disposable ZORVA_TEST_DATABASE_URL PostgreSQL database"]
    async fn postgres_oidc_cannot_close_owner_bootstrap() {
        let url = std::env::var("ZORVA_TEST_DATABASE_URL").unwrap();
        let state = AppState::connect_postgres(&url, None, None, None)
            .await
            .unwrap();
        assert!(matches!(
            crate::oidc_binding::resolve_or_provision_oidc_user(
                &state.store,
                &state.audit_integrity_key,
                "https://idp.example.test",
                "sub-first",
                "first@example.test",
                true,
                "First",
            )
            .await,
            Err(ApiError::Forbidden(_))
        ));
        assert!(ensure_bootstrap_token(&state).await.unwrap().is_some());
    }
}

#[utoipa::path(get, path = "/api/v1/auth/me", security(("admin_session" = [])),
    responses((status = 200, description = "Current administrator session", body = AdminSessionSchema),
              (status = 401, description = "Missing administrator session")))]
pub(crate) async fn get_me(
    Extension(session): Extension<AdminSessionInfo>,
) -> Json<AdminSessionInfo> {
    Json(session)
}

#[utoipa::path(post, path = "/api/v1/auth/logout", security(("admin_session" = [])),
    params(("x-csrf-token" = String, Header, description = "Session CSRF token")),
    responses((status = 204, description = "Session ended; session cookie cleared"),
              (status = 401, description = "Missing administrator session"),
              (status = 403, description = "Invalid CSRF token"),
              (status = 500, description = "Session storage failure")))]
pub(crate) async fn logout(
    State(state): State<AppState>,
    headers: HeaderMap,
    Extension(session): Extension<AdminSessionInfo>,
) -> Result<Response, ApiError> {
    if let Some(raw_token) = extract_session_token(&headers) {
        let token_hash = hash_token_hex(&raw_token);
        match &state.store {
            DeviceStore::Memory(mem) => {
                mem.write().await.admin_auth.sessions.remove(&token_hash);
            }
            DeviceStore::Postgres(pool) => {
                sqlx::query("DELETE FROM admin_sessions WHERE session_token_hash = $1")
                    .bind(&token_hash)
                    .execute(pool)
                    .await
                    .map_err(|_| ApiError::Internal)?;
            }
        }
    }
    record_admin_audit(
        &state.store,
        Some(&session.user.email),
        "logout",
        "success",
        "admin signed out",
    )
    .await;
    let mut resp = StatusCode::NO_CONTENT.into_response();
    if let Ok(cookie) = HeaderValue::from_str(&format!(
        "{SESSION_COOKIE_NAME}=; HttpOnly; Secure; SameSite=Strict; Path=/; Max-Age=0"
    )) {
        resp.headers_mut().insert(header::SET_COOKIE, cookie);
    }
    Ok(resp)
}

#[utoipa::path(get, path = "/api/v1/admin/users", security(("admin_session" = [])),
    responses((status = 200, description = "Administrator users", body = [AdminUserSchema]),
              (status = 401, description = "Missing administrator session"),
              (status = 500, description = "Store failure")))]
pub(crate) async fn list_admin_users(
    State(state): State<AppState>,
) -> Result<Json<Vec<AdminUser>>, ApiError> {
    let users = match &state.store {
        DeviceStore::Memory(mem) => mem
            .read()
            .await
            .admin_auth
            .users
            .values()
            .cloned()
            .collect(),
        DeviceStore::Postgres(pool) => {
            let rows = sqlx::query(
                "SELECT id, email, display_name, role, created_at FROM admin_users ORDER BY created_at ASC",
            )
            .fetch_all(pool)
            .await
            .map_err(|_| ApiError::Internal)?;
            rows.into_iter()
                .map(|r| -> Result<AdminUser, ApiError> {
                    let role_str: String = r.try_get("role").map_err(|_| ApiError::Internal)?;
                    let role = AdminRole::from_str_name(&role_str).ok_or_else(|| {
                        ApiError::Forbidden("unrecognized administrator role".to_owned())
                    })?;
                    Ok(AdminUser {
                        id: r.try_get("id").map_err(|_| ApiError::Internal)?,
                        email: r.try_get("email").map_err(|_| ApiError::Internal)?,
                        display_name: r.try_get("display_name").map_err(|_| ApiError::Internal)?,
                        role,
                        created_at: r.try_get("created_at").map_err(|_| ApiError::Internal)?,
                    })
                })
                .collect::<Result<Vec<_>, _>>()?
        }
    };
    Ok(Json(users))
}

#[utoipa::path(post, path = "/api/v1/admin/users/{id}/role", security(("admin_session" = [])),
    params(("id" = String, Path, description = "Administrator UUID"),
           ("x-csrf-token" = String, Header, description = "Session CSRF token")),
    request_body = AdminRoleUpdateSchema,
    responses((status = 200, description = "Updated administrator", body = AdminUserSchema),
              (status = 400, description = "Invalid administrator UUID"),
              (status = 401, description = "Missing administrator session"),
              (status = 403, description = "Owner role required, last Owner protected, or invalid CSRF token"),
              (status = 404, description = "Administrator not found"),
              (status = 500, description = "Store failure")))]
#[expect(
    clippy::too_many_lines,
    reason = "enforces the same atomic owner checks for both stores"
)]
pub(crate) async fn update_admin_role(
    State(state): State<AppState>,
    Extension(session): Extension<AdminSessionInfo>,
    Extension(tenant): Extension<crate::tenancy::TenantContext>,
    Path(id): Path<String>,
    Json(req): Json<AdminRoleUpdateRequest>,
) -> Result<Json<AdminUser>, ApiError> {
    if !tenant.role.is_global_admin() {
        return Err(ApiError::Forbidden(
            "only an Owner or Global Admin may modify administrator roles".to_owned(),
        ));
    }
    let target_id = Uuid::parse_str(&id)
        .map_err(|_| ApiError::BadRequest(format!("invalid admin UUID: {id}")))?;
    let updated = match &state.store {
        DeviceStore::Memory(mem) => {
            let mut guard = mem.write().await;
            if !guard
                .admin_auth
                .users
                .get(&session.user.id)
                .is_some_and(|user| user.role.is_global_admin())
            {
                return Err(ApiError::Forbidden(
                    "only a current Owner or Global Admin may modify administrator roles"
                        .to_owned(),
                ));
            }
            let current = guard
                .admin_auth
                .users
                .get(&target_id)
                .ok_or_else(|| ApiError::NotFound(format!("admin {target_id} not found")))?;
            if current.role.is_global_admin()
                && !req.role.is_global_admin()
                && guard
                    .admin_auth
                    .users
                    .values()
                    .filter(|user| user.role.is_global_admin())
                    .count()
                    <= 1
            {
                return Err(ApiError::Forbidden(
                    "the last Owner or Global Admin cannot be demoted".to_owned(),
                ));
            }
            let user = guard
                .admin_auth
                .users
                .get_mut(&target_id)
                .ok_or_else(|| ApiError::NotFound(format!("admin {target_id} not found")))?;
            user.role = req.role;
            let updated = user.clone();
            guard
                .tenancy
                .memberships
                .insert((tenant.tenant_id, target_id), req.role);
            let event = role_change_audit(&session.user.email, &updated);
            crate::audit_integrity::push_sealed_audit_memory(
                &mut guard,
                &state.audit_integrity_key,
                tenant.tenant_id,
                event,
            );
            updated
        }
        DeviceStore::Postgres(pool) => {
            let mut tx = pool.begin().await.map_err(|_| ApiError::Internal)?;
            sqlx::query("LOCK TABLE admin_users IN SHARE ROW EXCLUSIVE MODE")
                .execute(&mut *tx)
                .await
                .map_err(|_| ApiError::Internal)?;
            let actor_role: Option<String> =
                sqlx::query_scalar("SELECT role FROM admin_users WHERE id = $1")
                    .bind(session.user.id)
                    .fetch_optional(&mut *tx)
                    .await
                    .map_err(|_| ApiError::Internal)?;
            if !actor_role
                .as_deref()
                .and_then(AdminRole::from_str_name)
                .is_some_and(AdminRole::is_global_admin)
            {
                return Err(ApiError::Forbidden(
                    "only a current Owner or Global Admin may modify administrator roles"
                        .to_owned(),
                ));
            }
            let current: String = sqlx::query_scalar("SELECT role FROM admin_users WHERE id = $1")
                .bind(target_id)
                .fetch_optional(&mut *tx)
                .await
                .map_err(|_| ApiError::Internal)?
                .ok_or_else(|| ApiError::NotFound(format!("admin {target_id} not found")))?;
            let current_is_global =
                AdminRole::from_str_name(&current).is_some_and(AdminRole::is_global_admin);
            if current_is_global && !req.role.is_global_admin() {
                let owners: i64 = sqlx::query_scalar(
                    "SELECT COUNT(*) FROM admin_users WHERE role IN ('owner', 'global_admin')",
                )
                .fetch_one(&mut *tx)
                .await
                .map_err(|_| ApiError::Internal)?;
                if owners <= 1 {
                    return Err(ApiError::Forbidden(
                        "the last Owner or Global Admin cannot be demoted".to_owned(),
                    ));
                }
            }
            let row = sqlx::query(
                "UPDATE admin_users SET role = $2 WHERE id = $1 RETURNING id, email, display_name, role, created_at",
            )
            .bind(target_id)
            .bind(req.role.as_str())
            .fetch_optional(&mut *tx)
            .await
            .map_err(|_| ApiError::Internal)?
            .ok_or_else(|| ApiError::NotFound(format!("admin {target_id} not found")))?;
            sqlx::query(
                "INSERT INTO tenant_memberships (tenant_id, user_id, role, created_at)
                 VALUES ($1, $2, $3, now())
                 ON CONFLICT (tenant_id, user_id) DO UPDATE SET role = EXCLUDED.role",
            )
            .bind(tenant.tenant_id)
            .bind(target_id)
            .bind(req.role.as_str())
            .execute(&mut *tx)
            .await
            .map_err(|_| ApiError::Internal)?;
            let updated = AdminUser {
                id: row.try_get("id").map_err(|_| ApiError::Internal)?,
                email: row.try_get("email").map_err(|_| ApiError::Internal)?,
                display_name: row
                    .try_get("display_name")
                    .map_err(|_| ApiError::Internal)?,
                role: req.role,
                created_at: row.try_get("created_at").map_err(|_| ApiError::Internal)?,
            };
            let event = role_change_audit(&session.user.email, &updated);
            crate::audit_integrity::insert_sealed_audit_pg(
                &mut tx,
                &state.audit_integrity_key,
                tenant.tenant_id,
                &event,
            )
            .await?;
            tx.commit().await.map_err(|_| ApiError::Internal)?;
            updated
        }
    };
    Ok(Json(updated))
}

fn role_change_audit(actor: &str, updated: &AdminUser) -> AdminAuditEvent {
    AdminAuditEvent {
        event_id: Uuid::new_v4().to_string(),
        actor: Some(actor.to_owned()),
        action: "role_change".to_owned(),
        outcome: "success".to_owned(),
        detail: format!("set {} role to {}", updated.email, updated.role.as_str()),
        occurred_at: Utc::now(),
    }
}

#[utoipa::path(get, path = "/api/v1/admin/audit", security(("admin_session" = [])),
    responses((status = 200, description = "Administrator audit events", body = [AdminAuditEventSchema]),
              (status = 401, description = "Missing administrator session"),
              (status = 500, description = "Store failure")))]
pub(crate) async fn list_admin_audit(
    State(state): State<AppState>,
    Extension(tenant): Extension<crate::tenancy::TenantContext>,
) -> Result<Json<Vec<AdminAuditEvent>>, ApiError> {
    let events = match &state.store {
        DeviceStore::Memory(mem) => {
            let guard = mem.read().await;
            guard
                .admin_auth
                .audit_events
                .iter()
                .filter(|ev| guard.tenancy.admin_audit_tenant(&ev.event_id) == tenant.tenant_id)
                .cloned()
                .collect()
        }
        DeviceStore::Postgres(pool) => {
            let rows = sqlx::query(
                "SELECT event_id, actor, action, outcome, detail, occurred_at FROM admin_audit_events WHERE tenant_id = $1 ORDER BY occurred_at DESC LIMIT 200",
            )
            .bind(tenant.tenant_id)
            .fetch_all(pool)
            .await
            .map_err(|_| ApiError::Internal)?;
            rows.into_iter()
                .map(|r| -> Result<AdminAuditEvent, ApiError> {
                    Ok(AdminAuditEvent {
                        event_id: r.try_get("event_id").map_err(|_| ApiError::Internal)?,
                        actor: r.try_get("actor").map_err(|_| ApiError::Internal)?,
                        action: r.try_get("action").map_err(|_| ApiError::Internal)?,
                        outcome: r.try_get("outcome").map_err(|_| ApiError::Internal)?,
                        detail: r.try_get("detail").map_err(|_| ApiError::Internal)?,
                        occurred_at: r.try_get("occurred_at").map_err(|_| ApiError::Internal)?,
                    })
                })
                .collect::<Result<Vec<_>, _>>()?
        }
    };
    Ok(Json(events))
}

/// Verifies a fresh passkey assertion for destructive admin actions (e.g., cryptographic wipe).
pub(crate) async fn verify_fresh_passkey_assertion(
    store: &DeviceStore,
    expected_user: Uuid,
    req: &PasskeyAssertionRequest,
) -> Result<(), ApiError> {
    let challenge = take_valid_challenge(store, &req.challenge_id, Some(expected_user)).await?;
    match store {
        DeviceStore::Memory(mem) => {
            let mut guard = mem.write().await;
            let Some(stored) = guard.admin_auth.passkeys.get_mut(&req.credential_id) else {
                return Err(ApiError::Forbidden(
                    "unknown passkey credential for re-authentication".to_owned(),
                ));
            };
            if stored.user_id != expected_user {
                return Err(ApiError::Forbidden(
                    "passkey credential does not belong to current admin".to_owned(),
                ));
            }
            if verify_ed25519_b64(
                &stored.record.public_key_b64,
                challenge.challenge_b64.as_bytes(),
                &req.signature_b64,
            )
            .is_err()
            {
                return Err(ApiError::Forbidden(
                    "invalid passkey re-authentication signature".to_owned(),
                ));
            }
            if req.sign_count > 0 && req.sign_count <= stored.record.sign_count {
                return Err(ApiError::Forbidden(
                    "replayed passkey authenticator counter".to_owned(),
                ));
            }
            if req.sign_count > 0 {
                stored.record.sign_count = req.sign_count;
            }
            Ok(())
        }
        DeviceStore::Postgres(pool) => {
            let row = sqlx::query(
                "SELECT user_id, public_key_b64, sign_count FROM admin_passkeys WHERE credential_id = $1",
            )
            .bind(&req.credential_id)
            .fetch_optional(pool)
            .await
            .map_err(|_| ApiError::Internal)?;
            let Some(row) = row else {
                return Err(ApiError::Forbidden(
                    "unknown passkey credential for re-authentication".to_owned(),
                ));
            };
            let uid: Uuid = row.try_get("user_id").map_err(|_| ApiError::Internal)?;
            if uid != expected_user {
                return Err(ApiError::Forbidden(
                    "passkey credential does not belong to current admin".to_owned(),
                ));
            }
            let pk: String = row
                .try_get("public_key_b64")
                .map_err(|_| ApiError::Internal)?;
            let prev_count: i32 = row.try_get("sign_count").map_err(|_| ApiError::Internal)?;
            if verify_ed25519_b64(&pk, challenge.challenge_b64.as_bytes(), &req.signature_b64)
                .is_err()
            {
                return Err(ApiError::Forbidden(
                    "invalid passkey re-authentication signature".to_owned(),
                ));
            }
            if req.sign_count > 0 && i64::from(req.sign_count) <= i64::from(prev_count) {
                return Err(ApiError::Forbidden(
                    "replayed passkey authenticator counter".to_owned(),
                ));
            }
            advance_postgres_counter(pool, &req.credential_id, req.sign_count).await?;
            Ok(())
        }
    }
}

async fn advance_postgres_counter(
    pool: &sqlx::PgPool,
    credential_id: &str,
    count: u32,
) -> Result<(), ApiError> {
    let count = i32::try_from(count)
        .map_err(|_| ApiError::Unauthorized("invalid authenticator counter".to_owned()))?;
    let updated = sqlx::query("UPDATE admin_passkeys SET sign_count = CASE WHEN $2 = 0 THEN sign_count ELSE $2 END WHERE credential_id = $1 AND ($2 = 0 OR sign_count < $2)")
        .bind(credential_id).bind(count).execute(pool).await.map_err(|_| ApiError::Internal)?;
    if updated.rows_affected() == 0 {
        return Err(ApiError::Unauthorized(
            "replayed authenticator counter".to_owned(),
        ));
    }
    Ok(())
}

/// Axum middleware enforcing an authenticated admin session, tenant isolation, RBAC role check, and CSRF header.
pub(crate) async fn require_admin_session(
    State(state): State<AppState>,
    mut req: Request,
    next: Next,
) -> Result<Response, ApiError> {
    let raw_token = extract_session_token(req.headers())
        .ok_or_else(|| ApiError::Unauthorized("missing admin session cookie".to_owned()))?;
    let token_hash = hash_token_hex(&raw_token);
    let (session, session_tenant_id) = load_and_extend_session(&state.store, &token_hash)
        .await?
        .ok_or_else(|| ApiError::Unauthorized("invalid or expired admin session".to_owned()))?;

    let tenant_ctx = crate::tenancy::resolve_operator_tenant_context(
        &state.store,
        &session.user,
        session_tenant_id,
        req.headers(),
    )
    .await?;

    crate::tenancy::enforce_path_tenant_boundary(
        &state.store,
        tenant_ctx.tenant_id,
        req.method(),
        req.uri().path(),
    )
    .await?;

    if *req.method() == Method::TRACE {
        let response = next.run(req).await;
        if response.status() == StatusCode::METHOD_NOT_ALLOWED {
            return Ok(response);
        }
        return Err(ApiError::Forbidden(
            "TRACE method is denied by fail-closed RBAC policy".to_owned(),
        ));
    }

    let action =
        crate::rbac::authorize_admin_request(tenant_ctx.role, req.method(), req.uri().path())?;

    let is_mutation = !matches!(*req.method(), Method::GET | Method::HEAD | Method::OPTIONS);
    if is_mutation {
        let csrf_hdr = req
            .headers()
            .get("x-csrf-token")
            .and_then(|v| v.to_str().ok())
            .map(str::trim);
        if csrf_hdr != Some(session.csrf_token.as_str()) {
            return Err(ApiError::Forbidden(
                "missing or invalid X-CSRF-Token".to_owned(),
            ));
        }
    }

    let actor_email = session.user.email.clone();
    let method_str = req.method().as_str().to_owned();
    let path_str = req.uri().path().to_owned();
    let active_tenant_id = tenant_ctx.tenant_id;

    req.extensions_mut().insert(session);
    req.extensions_mut().insert(tenant_ctx);
    let response = next.run(req).await;

    if is_mutation
        && response.status().is_success()
        && path_str != "/api/v1/telemetry/browser"
        && !path_str.ends_with("/logs/search")
    {
        let action_name = format!("rbac.{action:?}").to_ascii_lowercase();
        let detail = format!("{method_str} {path_str}");
        if crate::audit_integrity::record_sealed_audit(
            &state.store,
            &state.audit_integrity_key,
            active_tenant_id,
            Some(&actor_email),
            &action_name,
            "success",
            &detail,
        )
        .await
        .is_err()
        {
            tracing::error!(action = %action_name, "failed to seal administrator audit event");
        }
    }

    Ok(response)
}

async fn take_valid_challenge(
    store: &DeviceStore,
    challenge_id: &str,
    expected_user: Option<Uuid>,
) -> Result<StoredChallenge, ApiError> {
    let ch = consume_challenge(store, challenge_id).await?;
    if ch.expires_at <= Utc::now()
        || ch.binding_link_id.is_some()
        || (expected_user.is_some() && ch.user_id != expected_user)
    {
        return Err(ApiError::Unauthorized(
            "challenge expired or mismatched".to_owned(),
        ));
    }
    Ok(ch)
}

pub(crate) async fn take_valid_bound_challenge(
    store: &DeviceStore,
    challenge_id: &str,
    expected_user: Uuid,
    expected_link_id: &str,
) -> Result<StoredChallenge, ApiError> {
    let ch = consume_challenge(store, challenge_id).await?;
    if ch.expires_at <= Utc::now()
        || ch.user_id != Some(expected_user)
        || ch.binding_link_id.as_deref() != Some(expected_link_id)
    {
        return Err(ApiError::Forbidden(
            "passkey challenge is expired or not bound to this pending OIDC link".to_owned(),
        ));
    }
    Ok(ch)
}

async fn consume_challenge(
    store: &DeviceStore,
    challenge_id: &str,
) -> Result<StoredChallenge, ApiError> {
    match store {
        DeviceStore::Memory(mem) => mem
            .write()
            .await
            .admin_auth
            .challenges
            .remove(challenge_id)
            .ok_or_else(|| ApiError::Unauthorized("invalid or expired challenge".to_owned())),
        DeviceStore::Postgres(pool) => {
            let row = sqlx::query(
                "DELETE FROM admin_auth_challenges WHERE challenge_id = $1
                 RETURNING challenge_b64, user_id, expires_at, binding_link_id",
            )
            .bind(challenge_id)
            .fetch_optional(pool)
            .await
            .map_err(|_| ApiError::Internal)?
            .ok_or_else(|| ApiError::Unauthorized("invalid or expired challenge".to_owned()))?;
            Ok(StoredChallenge {
                challenge_b64: row
                    .try_get("challenge_b64")
                    .map_err(|_| ApiError::Internal)?,
                user_id: row.try_get("user_id").map_err(|_| ApiError::Internal)?,
                expires_at: row.try_get("expires_at").map_err(|_| ApiError::Internal)?,
                binding_link_id: row
                    .try_get("binding_link_id")
                    .map_err(|_| ApiError::Internal)?,
            })
        }
    }
}

async fn issue_session_response(
    store: &DeviceStore,
    audit_key: &[u8; 32],
    user: AdminUser,
    status: StatusCode,
    login_audit: Option<(&str, &str)>,
) -> Result<Response, ApiError> {
    let raw_token = generate_random_token().map_err(|_| ApiError::Internal)?;
    let token_hash = hash_token_hex(&raw_token);
    let csrf_token = generate_random_token().map_err(|_| ApiError::Internal)?;
    let expires_at = Utc::now() + ChronoDuration::minutes(SESSION_IDLE_MINUTES);
    let audit = login_audit.map(|(action, detail)| AdminAuditEvent {
        event_id: Uuid::new_v4().to_string(),
        actor: Some(user.email.clone()),
        action: action.to_owned(),
        outcome: "success".to_owned(),
        detail: detail.to_owned(),
        occurred_at: Utc::now(),
    });

    match store {
        DeviceStore::Memory(mem) => {
            let mut guard = mem.write().await;
            let initial_tenant = guard
                .tenancy
                .memberships
                .keys()
                .find(|(tid, uid)| *uid == user.id && *tid == crate::tenancy::DEFAULT_TENANT_ID)
                .or_else(|| {
                    guard
                        .tenancy
                        .memberships
                        .keys()
                        .find(|(_, uid)| *uid == user.id)
                })
                .map_or(crate::tenancy::DEFAULT_TENANT_ID, |(tid, _)| *tid);
            guard.admin_auth.sessions.insert(
                token_hash,
                StoredSession {
                    user_id: user.id,
                    tenant_id: initial_tenant,
                    csrf_token: csrf_token.clone(),
                    expires_at,
                },
            );
            if let Some(event) = audit {
                crate::audit_integrity::push_sealed_audit_memory(
                    &mut guard,
                    audit_key,
                    initial_tenant,
                    event,
                );
            }
        }
        DeviceStore::Postgres(pool) => {
            let mut tx = pool.begin().await.map_err(|_| ApiError::Internal)?;
            let initial_tenant: Uuid = sqlx::query_scalar(
                "SELECT tenant_id FROM tenant_memberships WHERE user_id = $1 ORDER BY (tenant_id = $2) DESC, created_at ASC LIMIT 1",
            )
            .bind(user.id)
            .bind(crate::tenancy::DEFAULT_TENANT_ID)
            .fetch_optional(&mut *tx)
            .await
            .map_err(|_| ApiError::Internal)?
            .unwrap_or(crate::tenancy::DEFAULT_TENANT_ID);
            sqlx::query(
                "INSERT INTO admin_sessions (session_token_hash, user_id, tenant_id, csrf_token, expires_at, created_at) VALUES ($1, $2, $3, $4, $5, $6)",
            )
            .bind(&token_hash)
            .bind(user.id)
            .bind(initial_tenant)
            .bind(&csrf_token)
            .bind(expires_at)
            .bind(Utc::now())
            .execute(&mut *tx)
            .await
            .map_err(|_| ApiError::Internal)?;
            if let Some(event) = audit {
                crate::audit_integrity::insert_sealed_audit_pg(
                    &mut tx,
                    audit_key,
                    initial_tenant,
                    &event,
                )
                .await?;
            }
            tx.commit().await.map_err(|_| ApiError::Internal)?;
        }
    }

    let info = AdminSessionInfo {
        user,
        csrf_token,
        expires_at,
    };
    let mut resp = (status, Json(info)).into_response();
    let cookie = format!(
        "{SESSION_COOKIE_NAME}={raw_token}; HttpOnly; Secure; SameSite=Strict; Path=/; Max-Age={}",
        SESSION_IDLE_MINUTES * 60
    );
    if let Ok(val) = HeaderValue::from_str(&cookie) {
        resp.headers_mut().insert(header::SET_COOKIE, val);
    }
    Ok(resp)
}

#[cfg(test)]
mod login_audit_tests {
    use super::*;

    #[tokio::test]
    async fn best_effort_audit_failure_is_logged_without_sensitive_details() {
        use std::sync::{Arc, Mutex};
        use std::time::Duration;

        struct Capture(Arc<Mutex<Vec<u8>>>);
        impl std::io::Write for Capture {
            fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
                self.0.lock().unwrap().write(bytes)
            }
            fn flush(&mut self) -> std::io::Result<()> {
                Ok(())
            }
        }

        // Keep the port occupied without accepting PostgreSQL connections.
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap();
        let pool = sqlx::postgres::PgPoolOptions::new()
            .acquire_timeout(Duration::from_millis(100))
            .connect_lazy(&format!("postgres://postgres@{address}/postgres"))
            .unwrap();
        let captured = Arc::new(Mutex::new(Vec::new()));
        let writer = Arc::clone(&captured);
        let subscriber = tracing_subscriber::fmt()
            .without_time()
            .with_ansi(false)
            .with_writer(move || Capture(Arc::clone(&writer)))
            .finish();
        let _guard = tracing::subscriber::set_default(subscriber);
        record_admin_audit(
            &DeviceStore::Postgres(pool),
            Some("private@example.test"),
            "logout",
            "success",
            "private detail",
        )
        .await;
        let output = String::from_utf8(captured.lock().unwrap().clone()).unwrap();
        assert!(output.contains("failed to record administrator audit event"));
        assert!(output.contains("logout"));
        assert!(!output.contains("private@example.test"));
        assert!(!output.contains("private detail"));
    }

    fn user() -> AdminUser {
        AdminUser {
            id: Uuid::new_v4(),
            email: "login@example.test".to_owned(),
            display_name: "Fixture".to_owned(),
            role: AdminRole::Viewer,
            created_at: Utc::now(),
        }
    }

    #[tokio::test]
    async fn memory_sessions_record_their_success_audit() {
        let state = AppState::default();
        let account = user();
        for action in ["passkey_login", "oidc_login"] {
            let response = issue_session_response(
                &state.store,
                &state.audit_integrity_key,
                account.clone(),
                StatusCode::OK,
                Some((action, "fixture")),
            )
            .await
            .unwrap();
            assert_eq!(response.status(), StatusCode::OK);
        }
        let DeviceStore::Memory(mem) = &state.store else {
            panic!("expected memory store")
        };
        let guard = mem.read().await;
        assert_eq!(guard.admin_auth.sessions.len(), 2);
        assert_eq!(
            guard
                .admin_auth
                .audit_events
                .iter()
                .filter(|event| event.outcome == "success"
                    && (event.action == "passkey_login" || event.action == "oidc_login"))
                .count(),
            2
        );
    }

    #[tokio::test]
    #[ignore = "requires a disposable ZORVA_TEST_DATABASE_URL PostgreSQL database"]
    async fn postgres_login_audit_failure_rolls_back_sessions() {
        let url = std::env::var("ZORVA_TEST_DATABASE_URL").unwrap();
        let state = AppState::connect_postgres(&url, None, None, None)
            .await
            .unwrap();
        let DeviceStore::Postgres(pool) = &state.store else {
            panic!("expected PostgreSQL")
        };
        let account = user();
        sqlx::query("INSERT INTO admin_users (id, email, display_name, role, created_at) VALUES ($1, $2, $3, 'viewer', $4)")
            .bind(account.id).bind(&account.email).bind(&account.display_name).bind(account.created_at).execute(pool).await.unwrap();
        sqlx::query("CREATE FUNCTION test_reject_login_audit() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN IF NEW.action IN ('passkey_login', 'oidc_login') THEN RAISE EXCEPTION 'fixture'; END IF; RETURN NEW; END $$").execute(pool).await.unwrap();
        sqlx::query("CREATE TRIGGER test_reject_login_audit BEFORE INSERT ON admin_audit_events FOR EACH ROW EXECUTE FUNCTION test_reject_login_audit()")
            .execute(pool).await.unwrap();
        for action in ["passkey_login", "oidc_login"] {
            assert!(matches!(
                issue_session_response(
                    &state.store,
                    &state.audit_integrity_key,
                    account.clone(),
                    StatusCode::OK,
                    Some((action, "fixture"))
                )
                .await,
                Err(ApiError::Internal)
            ));
        }
        let sessions: i64 =
            sqlx::query_scalar("SELECT count(*) FROM admin_sessions WHERE user_id = $1")
                .bind(account.id)
                .fetch_one(pool)
                .await
                .unwrap();
        assert_eq!(sessions, 0);
        sqlx::query("DROP TRIGGER test_reject_login_audit ON admin_audit_events")
            .execute(pool)
            .await
            .unwrap();
        sqlx::query("DROP FUNCTION test_reject_login_audit()")
            .execute(pool)
            .await
            .unwrap();
        for action in ["passkey_login", "oidc_login"] {
            assert_eq!(
                issue_session_response(
                    &state.store,
                    &state.audit_integrity_key,
                    account.clone(),
                    StatusCode::OK,
                    Some((action, "fixture"))
                )
                .await
                .unwrap()
                .status(),
                StatusCode::OK
            );
        }
        let sessions: i64 =
            sqlx::query_scalar("SELECT count(*) FROM admin_sessions WHERE user_id = $1")
                .bind(account.id)
                .fetch_one(pool)
                .await
                .unwrap();
        let audits: i64 = sqlx::query_scalar("SELECT count(*) FROM admin_audit_events WHERE action IN ('passkey_login', 'oidc_login') AND outcome = 'success'").fetch_one(pool).await.unwrap();
        assert_eq!((sessions, audits), (2, 2));
    }
}

async fn load_and_extend_session(
    store: &DeviceStore,
    token_hash: &str,
) -> Result<Option<(AdminSessionInfo, Uuid)>, ApiError> {
    let now = Utc::now();
    let new_expiry = now + ChronoDuration::minutes(SESSION_IDLE_MINUTES);
    match store {
        DeviceStore::Memory(mem) => {
            let mut guard = mem.write().await;
            let Some(sess) = guard.admin_auth.sessions.get_mut(token_hash) else {
                return Ok(None);
            };
            if sess.expires_at <= now {
                guard.admin_auth.sessions.remove(token_hash);
                return Ok(None);
            }
            sess.expires_at = new_expiry;
            let uid = sess.user_id;
            let tenant_id = sess.tenant_id;
            let csrf = sess.csrf_token.clone();
            let Some(user) = guard.admin_auth.users.get(&uid).cloned() else {
                return Ok(None);
            };
            Ok(Some((
                AdminSessionInfo {
                    user,
                    csrf_token: csrf,
                    expires_at: new_expiry,
                },
                tenant_id,
            )))
        }
        DeviceStore::Postgres(pool) => {
            let row = sqlx::query(
                "UPDATE admin_sessions AS s SET expires_at = $3 FROM admin_users AS u WHERE s.user_id = u.id AND s.session_token_hash = $1 AND s.expires_at > $2 RETURNING s.csrf_token, s.tenant_id, u.id, u.email, u.display_name, u.role, u.created_at",
            )
            .bind(token_hash)
            .bind(now)
            .bind(new_expiry)
            .fetch_optional(pool)
            .await
            .map_err(|_| ApiError::Internal)?;
            let Some(row) = row else {
                return Ok(None);
            };
            let role_str: String = row.try_get("role").map_err(|_| ApiError::Internal)?;
            let role = AdminRole::from_str_name(&role_str)
                .ok_or_else(|| ApiError::Forbidden("unrecognized administrator role".to_owned()))?;
            let tenant_id: Uuid = row.try_get("tenant_id").map_err(|_| ApiError::Internal)?;
            Ok(Some((
                AdminSessionInfo {
                    user: AdminUser {
                        id: row.try_get("id").map_err(|_| ApiError::Internal)?,
                        email: row.try_get("email").map_err(|_| ApiError::Internal)?,
                        display_name: row
                            .try_get("display_name")
                            .map_err(|_| ApiError::Internal)?,
                        role,
                        created_at: row.try_get("created_at").map_err(|_| ApiError::Internal)?,
                    },
                    csrf_token: row.try_get("csrf_token").map_err(|_| ApiError::Internal)?,
                    expires_at: new_expiry,
                },
                tenant_id,
            )))
        }
    }
}

pub(crate) fn extract_session_token_header(headers: &HeaderMap) -> Option<String> {
    extract_session_token(headers)
}

fn extract_session_token(headers: &HeaderMap) -> Option<String> {
    let cookie_hdr = headers.get(header::COOKIE)?.to_str().ok()?;
    for part in cookie_hdr.split(';') {
        if let Some((k, v)) = part.trim().split_once('=')
            && k.trim() == SESSION_COOKIE_NAME
            && !v.trim().is_empty()
        {
            return Some(v.trim().to_owned());
        }
    }
    None
}

pub(crate) async fn record_admin_audit(
    store: &DeviceStore,
    actor: Option<&str>,
    action: &str,
    outcome: &str,
    detail: &str,
) {
    record_admin_audit_for_tenant(
        store,
        crate::tenancy::DEFAULT_TENANT_ID,
        actor,
        action,
        outcome,
        detail,
    )
    .await;
}

pub(crate) async fn record_admin_audit_for_tenant(
    store: &DeviceStore,
    tenant_id: Uuid,
    actor: Option<&str>,
    action: &str,
    outcome: &str,
    detail: &str,
) {
    if require_admin_audit_for_tenant(store, tenant_id, actor, action, outcome, detail)
        .await
        .is_err()
    {
        tracing::error!(%action, "failed to record administrator audit event");
    }
}

pub(crate) async fn require_admin_audit(
    store: &DeviceStore,
    actor: Option<&str>,
    action: &str,
    outcome: &str,
    detail: &str,
) -> Result<(), ApiError> {
    require_admin_audit_for_tenant(
        store,
        crate::tenancy::DEFAULT_TENANT_ID,
        actor,
        action,
        outcome,
        detail,
    )
    .await
}

pub(crate) async fn require_admin_audit_for_tenant(
    store: &DeviceStore,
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
            guard
                .tenancy
                .admin_audit_tenants
                .insert(event.event_id.clone(), tenant_id);
            guard.admin_auth.audit_events.push(event);
        }
        DeviceStore::Postgres(pool) => {
            if sqlx::query(
                "INSERT INTO admin_audit_events (event_id, tenant_id, actor, action, outcome, detail, occurred_at) VALUES ($1, $2, $3, $4, $5, $6, $7)",
            )
            .bind(&event.event_id)
            .bind(tenant_id)
            .bind(&event.actor)
            .bind(&event.action)
            .bind(&event.outcome)
            .bind(&event.detail)
            .bind(event.occurred_at)
            .execute(pool)
            .await
            .is_err()
            {
                return Err(ApiError::Internal);
            }
        }
    }
    Ok(())
}

/// Returns the explicit route classification table for every HTTP route in `zorva-server`.
#[must_use]
pub fn route_classification() -> &'static [(&'static str, RouteZone)] {
    ROUTES
}

const ROUTES: &[(&str, RouteZone)] = &[
    ("/healthz", RouteZone::Device),
    ("/readyz", RouteZone::Device),
    ("/api/v1/openapi.json", RouteZone::Device),
    ("/api/v1/ca.pem", RouteZone::Device),
    ("/api/v1/policy-keys", RouteZone::Device),
    ("/api/v1/enroll/csr", RouteZone::Device),
    ("/api/v1/enroll/preview", RouteZone::Device),
    ("/api/v1/enroll/code", RouteZone::Device),
    ("/api/v1/mesh/register", RouteZone::Device),
    ("/api/v1/mesh/map/{id}", RouteZone::Device),
    ("/api/v1/mesh/relay-ticket/{id}", RouteZone::Device),
    ("/api/v1/mesh/certs", RouteZone::Mixed),
    ("/api/v1/enroll/renew", RouteZone::Device),
    ("/api/v1/devices/{id}/unenroll", RouteZone::Device),
    (
        "/api/v1/devices/{id}/commands/{cmd_id}/result",
        RouteZone::Device,
    ),
    ("/api/v1/sync", RouteZone::Device),
    ("/api/v1/telemetry/metrics", RouteZone::Device),
    ("/api/v1/telemetry/logs", RouteZone::Device),
    ("/api/v1/reports", RouteZone::Device),
    ("/api/v1/deep-scan/submissions", RouteZone::Device),
    (
        "/api/v1/deep-scan/submissions/{id}/uploaded",
        RouteZone::Device,
    ),
    ("/api/v1/deep-scan/verdicts/{sha256}", RouteZone::Device),
    ("/api/v1/deep-scan/recipients", RouteZone::Device),
    ("/api/v1/analysis/enroll", RouteZone::Device),
    ("/api/v1/analysis/jobs/lease", RouteZone::Device),
    ("/api/v1/analysis/jobs/{id}/extend", RouteZone::Device),
    ("/api/v1/analysis/jobs/{id}/sample-url", RouteZone::Device),
    (
        "/api/v1/analysis/jobs/{id}/artifact-urls",
        RouteZone::Device,
    ),
    ("/api/v1/analysis/jobs/{id}/report", RouteZone::Device),
    ("/api/v1/analysis/jobs/{id}/fail", RouteZone::Device),
    (
        "/api/v1/analysis/jobs/{id}/reject-sample",
        RouteZone::Device,
    ),
    ("/api/v1/analysis/status", RouteZone::Device),
    ("/api/v1/admin/deep-scan/recipients", RouteZone::Admin),
    ("/api/v1/admin/deep-scan/services", RouteZone::Admin),
    ("/api/v1/admin/deep-scan/jobs", RouteZone::Admin),
    ("/api/v1/admin/deep-scan/jobs/{id}", RouteZone::Admin),
    ("/api/v1/admin/deep-scan/services/codes", RouteZone::Admin),
    (
        "/api/v1/admin/deep-scan/services/{id}/revoke",
        RouteZone::Admin,
    ),
    ("/api/v1/admin/deep-scan/submissions", RouteZone::Admin),
    ("/api/v1/admin/deep-scan/requests", RouteZone::Admin),
    ("/api/v1/admin/deep-scan/settings", RouteZone::Admin),
    ("/api/v1/admin/deep-scan/settings/lookups", RouteZone::Admin),
    ("/api/v1/admin/deep-scan/status", RouteZone::Admin),
    (
        "/api/v1/admin/deep-scan/settings/bucket-rules",
        RouteZone::Admin,
    ),
    ("/api/v1/admin/deep-scan/lists", RouteZone::Admin),
    ("/api/v1/admin/deep-scan/lists/{sha256}", RouteZone::Admin),
    (
        "/api/v1/admin/deep-scan/verdicts/{sha256}",
        RouteZone::Admin,
    ),
    (
        "/api/v1/admin/deep-scan/submissions/{id}/uploaded",
        RouteZone::Admin,
    ),
    ("/api/v1/auth/bootstrap", RouteZone::Auth),
    ("/api/v1/auth/passkey/login/start", RouteZone::Auth),
    ("/api/v1/auth/passkey/login/finish", RouteZone::Auth),
    ("/api/v1/auth/oidc/login", RouteZone::Auth),
    ("/api/v1/auth/oidc/callback", RouteZone::Auth),
    ("/api/v1/auth/me", RouteZone::Admin),
    ("/api/v1/telemetry/status", RouteZone::Admin),
    ("/api/v1/telemetry/browser", RouteZone::Admin),
    ("/api/v1/telemetry/browser/settings", RouteZone::Admin),
    ("/api/v1/telemetry/browser/events", RouteZone::Admin),
    ("/api/v1/auth/logout", RouteZone::Admin),
    ("/api/v1/auth/passkey/register/start", RouteZone::Admin),
    ("/api/v1/auth/passkey/register/finish", RouteZone::Admin),
    ("/api/v1/admin/users", RouteZone::Admin),
    ("/api/v1/admin/users/{id}/role", RouteZone::Admin),
    ("/api/v1/admin/audit", RouteZone::Admin),
    ("/api/v1/checks", RouteZone::Admin),
    ("/api/v1/fleet/compliance", RouteZone::Admin),
    ("/api/v1/packs", RouteZone::Admin),
    ("/api/v1/packs/{id}", RouteZone::Admin),
    ("/api/v1/protection/events/ocsf", RouteZone::Admin),
    ("/api/v1/protection/webhook-dead-letters", RouteZone::Admin),
    (
        "/api/v1/protection/webhook-dead-letters/{id}/retry",
        RouteZone::Admin,
    ),
    ("/api/v1/devices", RouteZone::Admin),
    ("/api/v1/devices/{id}", RouteZone::Admin),
    ("/api/v1/devices/{id}/telemetry/summary", RouteZone::Admin),
    ("/api/v1/devices/{id}/telemetry/metrics", RouteZone::Admin),
    ("/api/v1/devices/{id}/logs/search", RouteZone::Admin),
    ("/api/v1/devices/{id}/telemetry-policy", RouteZone::Admin),
    ("/api/v1/devices/{id}/deep-scan-policy", RouteZone::Admin),
    ("/api/v1/devices/{id}/protection/events", RouteZone::Admin),
    ("/api/v1/devices/{id}/packages", RouteZone::Admin),
    ("/api/v1/devices/{id}/assignment", RouteZone::Admin),
    ("/api/v1/devices/{id}/assignment/preview", RouteZone::Admin),
    ("/api/v1/devices/{id}/firewall/authorize", RouteZone::Admin),
    ("/api/v1/devices/{id}/spec", RouteZone::Admin),
    ("/api/v1/devices/{id}/checks", RouteZone::Admin),
    (
        "/api/v1/devices/{id}/checks/{check}/history",
        RouteZone::Admin,
    ),
    (
        "/api/v1/devices/{id}/checks/{check}/confirm-enforcement",
        RouteZone::Admin,
    ),
    ("/api/v1/devices/{id}/isolate", RouteZone::Admin),
    ("/api/v1/devices/{id}/isolate/release", RouteZone::Admin),
    ("/api/v1/devices/{id}/flatpaks", RouteZone::Admin),
    ("/api/v1/devices/{id}/firmware", RouteZone::Admin),
    ("/api/v1/devices/{id}/unenroll-token", RouteZone::Admin),
    ("/api/v1/devices/{id}/revoke", RouteZone::Admin),
    ("/api/v1/devices/{id}/tamper-events", RouteZone::Admin),
    ("/api/v1/devices/{id}/reports", RouteZone::Admin),
    ("/api/v1/devices/{id}/recovery-keys", RouteZone::Admin),
    (
        "/api/v1/devices/{id}/recovery-keys/{escrow_id}/reveal",
        RouteZone::Admin,
    ),
    ("/api/v1/devices/{id}/recovery-keys/audit", RouteZone::Admin),
    ("/api/v1/devices/{id}/commands", RouteZone::Admin),
    ("/api/v1/groups", RouteZone::Admin),
    ("/api/v1/groups/{group_id}", RouteZone::Admin),
    (
        "/api/v1/groups/{group_id}/assignment-preview",
        RouteZone::Admin,
    ),
    ("/api/v1/rollouts", RouteZone::Admin),
    ("/api/v1/rollouts/{rollout_id}/advance", RouteZone::Admin),
    ("/api/v1/audit", RouteZone::Admin),
    ("/api/v1/audit/sinks", RouteZone::Admin),
    ("/api/v1/exceptions", RouteZone::Admin),
    ("/api/v1/exceptions/expiring", RouteZone::Admin),
    ("/api/v1/exceptions/{exception_id}", RouteZone::Admin),
    ("/api/v1/alerts/channels", RouteZone::Admin),
    ("/api/v1/alerts/channels/{channel_id}", RouteZone::Admin),
    (
        "/api/v1/alerts/channels/{channel_id}/test",
        RouteZone::Admin,
    ),
    ("/api/v1/alerts/deliveries", RouteZone::Admin),
    ("/api/v1/reports/compliance", RouteZone::Admin),
    ("/api/v1/reports/questionnaire", RouteZone::Admin),
    ("/api/v1/enrollment-codes", RouteZone::Admin),
    ("/api/v1/enrollment-codes/{code_id}", RouteZone::Admin),
    ("/api/v1/mesh/nodes", RouteZone::Admin),
    ("/api/v1/mesh/nodes/{id}/approve-routes", RouteZone::Admin),
    ("/api/v1/mesh/resources", RouteZone::Admin),
    ("/api/v1/mesh/resources/{id}", RouteZone::Admin),
    ("/api/v1/mesh/grants", RouteZone::Admin),
    ("/api/v1/mesh/grants/{id}", RouteZone::Admin),
];
