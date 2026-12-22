//! Deep scan settings in the console.
//!
//! The settings are for the full server, not for one tenant. Thus only an Owner of the default
//! tenant can see or change them. Environment variables come before stored settings.

use std::sync::Arc;

use axum::{
    Extension, Json,
    body::Bytes,
    extract::{Query, State},
    http::StatusCode,
};
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sqlx::Row as _;
use zorva_core::deep_scan::DEFAULT_MAX_UPLOAD_BYTES;
use zorva_core::{AdminRole, AdminSessionInfo, open_recovery_key, seal_recovery_key};

use super::MIB;
use super::config::{DeepScanConfig, parse_endpoint};
use super::presign::{Addressing, S3Target};
use super::submissions::parse_body;
use crate::tenancy::{DEFAULT_TENANT_ID, TenantContext};
use crate::{ApiError, AppState, DeviceStore, admin_auth};

const MAX_UPLOAD_MIB: u64 = 4096;
const DEFAULT_SAMPLE_DAYS: u32 = 30;
const DEFAULT_ARTIFACT_DAYS: u32 = 90;
const MAX_DAYS: u32 = 3650;
const MAX_VALUE_CHARS: usize = 512;
/// Binds the sealed secret to this use, as for the secrets of alert channels.
const SECRET_CONTEXT: &[u8] = b"deep-scan-s3";

/// Stored settings.
#[derive(Debug, Clone)]
pub(crate) struct StoredSettings {
    endpoint: String,
    region: String,
    bucket: String,
    addressing: Addressing,
    access_key_id: String,
    sealed_secret: String,
    max_upload_mib: u64,
    sample_retention_days: u32,
    artifact_retention_days: u32,
    updated_by: String,
    updated_at: DateTime<Utc>,
}

#[derive(utoipa::ToSchema)]
#[expect(dead_code, reason = "describes the bucket address style")]
#[serde(rename_all = "kebab-case")]
enum AddressingSchema {
    Path,
    VirtualHost,
}

#[derive(utoipa::ToSchema)]
#[expect(dead_code, reason = "describes the deep scan settings")]
pub(crate) struct DeepScanSettingsSchema {
    /// Whether deep scan is on.
    configured: bool,
    /// Whether environment variables of the server set the values. Then they are read-only.
    managed_by_environment: bool,
    endpoint: Option<String>,
    region: Option<String>,
    bucket: Option<String>,
    addressing: AddressingSchema,
    access_key_id: Option<String>,
    /// Whether a secret is stored. The server never returns the secret.
    has_secret: bool,
    max_upload_mib: u64,
    sample_retention_days: u32,
    artifact_retention_days: u32,
    updated_by: Option<String>,
    #[schema(format = DateTime)]
    updated_at: Option<String>,
}

/// Settings without the secret.
#[derive(Debug, Serialize)]
pub(crate) struct DeepScanSettings {
    configured: bool,
    managed_by_environment: bool,
    endpoint: Option<String>,
    region: Option<String>,
    bucket: Option<String>,
    addressing: Addressing,
    access_key_id: Option<String>,
    has_secret: bool,
    max_upload_mib: u64,
    sample_retention_days: u32,
    artifact_retention_days: u32,
    updated_by: Option<String>,
    updated_at: Option<DateTime<Utc>>,
}

#[derive(utoipa::ToSchema)]
#[expect(dead_code, reason = "describes new deep scan settings")]
pub(crate) struct PutSettingsSchema {
    /// Origin of the object store. `http://` is possible only for a loopback address.
    endpoint: String,
    /// Default `auto`.
    region: Option<String>,
    bucket: String,
    /// Default `path`.
    addressing: Option<AddressingSchema>,
    access_key_id: String,
    /// New secret. Without a value, or with an empty value, the stored secret stays.
    secret_access_key: Option<String>,
    /// Default 200, maximum 4096.
    max_upload_mib: Option<u64>,
    /// Default 30, maximum 3650.
    sample_retention_days: Option<u32>,
    /// Default 90, maximum 3650.
    artifact_retention_days: Option<u32>,
}

/// New settings. It has no `Debug`, because it can hold the secret.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct PutSettings {
    endpoint: String,
    region: Option<String>,
    bucket: String,
    addressing: Option<Addressing>,
    access_key_id: String,
    secret_access_key: Option<String>,
    max_upload_mib: Option<u64>,
    sample_retention_days: Option<u32>,
    artifact_retention_days: Option<u32>,
}

/// Query of the bucket rules.
#[derive(Debug, Deserialize)]
pub(crate) struct RulesQuery {
    origin: String,
}

#[derive(utoipa::ToSchema)]
#[expect(dead_code, reason = "describes the bucket rules")]
pub(crate) struct BucketRulesSchema {
    /// Lifecycle configuration for the S3 API.
    lifecycle: Value,
    /// CORS configuration for the S3 API.
    cors: Value,
}

/// Rules that the administrator sets on the bucket.
#[derive(Debug, Serialize)]
pub(crate) struct BucketRules {
    lifecycle: Value,
    cors: Value,
}

fn db(error: &sqlx::Error) -> ApiError {
    tracing::error!(%error, "deep scan settings database error");
    ApiError::Internal
}

fn bad(message: &str) -> ApiError {
    ApiError::BadRequest(message.to_owned())
}

/// Refuses all callers that are not an Owner of the default tenant.
///
/// Settings and analysis services are common to all tenants. An Owner of another tenant could
/// send the samples of all tenants to its own bucket or its own analysis service.
pub(super) fn require_server_owner(tenant: &TenantContext) -> Result<(), ApiError> {
    if tenant.role == AdminRole::Owner && tenant.tenant_id == DEFAULT_TENANT_ID {
        Ok(())
    } else {
        Err(ApiError::Forbidden(
            "only an Owner of the default organization can manage deep scan for this server"
                .to_owned(),
        ))
    }
}

fn required(name: &str, value: &str) -> Result<String, ApiError> {
    let value = value.trim();
    if value.is_empty()
        || value.chars().count() > MAX_VALUE_CHARS
        || value.chars().any(|c| c.is_control() || c.is_whitespace())
    {
        return Err(ApiError::BadRequest(format!(
            "{name} must have 1 to {MAX_VALUE_CHARS} characters without spaces"
        )));
    }
    Ok(value.to_owned())
}

fn in_range(name: &str, value: u64, max: u64) -> Result<(), ApiError> {
    if (1..=max).contains(&value) {
        Ok(())
    } else {
        Err(ApiError::BadRequest(format!(
            "{name} must be from 1 to {max}"
        )))
    }
}

/// Checks an origin and refuses `http://` for a host that is not this computer.
fn secure_origin(name: &str, value: &str) -> Result<String, ApiError> {
    let endpoint =
        parse_endpoint(value).map_err(|error| ApiError::BadRequest(format!("{name} {error}")))?;
    let url = reqwest::Url::parse(&endpoint).map_err(|_| bad("invalid origin"))?;
    let loopback = match url.host_str() {
        Some("localhost") => true,
        Some(host) => host
            .trim_start_matches('[')
            .trim_end_matches(']')
            .parse::<std::net::IpAddr>()
            .is_ok_and(|ip| ip.is_loopback()),
        None => false,
    };
    if url.scheme() != "https" && !loopback {
        return Err(ApiError::BadRequest(format!("{name} must use https://")));
    }
    Ok(endpoint)
}

impl StoredSettings {
    fn from_request(
        request: &PutSettings,
        old: Option<&Self>,
        key: &[u8; 32],
        admin: &str,
    ) -> Result<Self, ApiError> {
        let secret = request
            .secret_access_key
            .as_deref()
            .map(str::trim)
            .filter(|secret| !secret.is_empty());
        let sealed_secret = match (secret, old) {
            (Some(secret), _) => {
                seal_recovery_key(key, SECRET_CONTEXT, &required("secret_access_key", secret)?)
                    .map_err(|_| ApiError::Internal)?
            }
            (None, Some(old)) => old.sealed_secret.clone(),
            (None, None) => return Err(bad("secret_access_key is necessary")),
        };
        let max_upload_mib = request
            .max_upload_mib
            .unwrap_or(DEFAULT_MAX_UPLOAD_BYTES / MIB);
        let sample_retention_days = request.sample_retention_days.unwrap_or(DEFAULT_SAMPLE_DAYS);
        let artifact_retention_days = request
            .artifact_retention_days
            .unwrap_or(DEFAULT_ARTIFACT_DAYS);
        in_range("max_upload_mib", max_upload_mib, MAX_UPLOAD_MIB)?;
        for (name, days) in [
            ("sample_retention_days", sample_retention_days),
            ("artifact_retention_days", artifact_retention_days),
        ] {
            in_range(name, days.into(), MAX_DAYS.into())?;
        }
        Ok(Self {
            endpoint: secure_origin("endpoint", &request.endpoint)?,
            region: required("region", request.region.as_deref().unwrap_or("auto"))?,
            bucket: required("bucket", &request.bucket)?,
            addressing: request.addressing.unwrap_or(Addressing::Path),
            access_key_id: required("access_key_id", &request.access_key_id)?,
            sealed_secret,
            max_upload_mib,
            sample_retention_days,
            artifact_retention_days,
            updated_by: admin.to_owned(),
            updated_at: Utc::now(),
        })
    }

    fn config(&self, key: &[u8; 32]) -> Result<DeepScanConfig, ApiError> {
        let secret_access_key = open_recovery_key(key, SECRET_CONTEXT, &self.sealed_secret)
            .map_err(|_| {
                tracing::error!("cannot decrypt the deep scan secret: was the escrow key changed?");
                ApiError::Internal
            })?;
        Ok(DeepScanConfig {
            target: S3Target {
                endpoint: self.endpoint.clone(),
                region: self.region.clone(),
                bucket: self.bucket.clone(),
                addressing: self.addressing,
                access_key_id: self.access_key_id.clone(),
                secret_access_key,
            },
            max_upload_bytes: self.max_upload_mib.saturating_mul(MIB),
        })
    }

    /// Values for the audit log. The secret is not one of them.
    fn audit_text(&self) -> String {
        format!(
            "endpoint {}, bucket {}, region {}, access key {}, maximum {} MiB, samples {} days, artifacts {} days",
            self.endpoint,
            self.bucket,
            self.region,
            self.access_key_id,
            self.max_upload_mib,
            self.sample_retention_days,
            self.artifact_retention_days
        )
    }
}

fn addressing_text(addressing: Addressing) -> &'static str {
    match addressing {
        Addressing::Path => "path",
        Addressing::VirtualHost => "virtual-host",
    }
}

async fn load(store: &DeviceStore) -> Result<Option<StoredSettings>, ApiError> {
    let pool = match store {
        DeviceStore::Memory(mem) => return Ok(mem.read().await.deep_scan.settings.clone()),
        DeviceStore::Postgres(pool) => pool,
    };
    let Some(row) = sqlx::query(
        "SELECT endpoint, region, bucket, addressing, access_key_id, sealed_secret, max_upload_mib,
                sample_retention_days, artifact_retention_days, updated_by, updated_at
         FROM deep_scan_settings",
    )
    .fetch_optional(pool)
    .await
    .map_err(|e| db(&e))?
    else {
        return Ok(None);
    };
    let text = |name: &str| row.try_get::<String, _>(name).map_err(|e| db(&e));
    let number = |name: &str| {
        row.try_get::<i32, _>(name)
            .map_err(|e| db(&e))
            .and_then(|value| u32::try_from(value).map_err(|_| ApiError::Internal))
    };
    Ok(Some(StoredSettings {
        endpoint: text("endpoint")?,
        region: text("region")?,
        bucket: text("bucket")?,
        addressing: match text("addressing")?.as_str() {
            "virtual-host" => Addressing::VirtualHost,
            _ => Addressing::Path,
        },
        access_key_id: text("access_key_id")?,
        sealed_secret: text("sealed_secret")?,
        max_upload_mib: number("max_upload_mib")?.into(),
        sample_retention_days: number("sample_retention_days")?,
        artifact_retention_days: number("artifact_retention_days")?,
        updated_by: text("updated_by")?,
        updated_at: row.try_get("updated_at").map_err(|e| db(&e))?,
    }))
}

async fn save(store: &DeviceStore, settings: &StoredSettings) -> Result<(), ApiError> {
    let pool = match store {
        DeviceStore::Memory(mem) => {
            mem.write().await.deep_scan.settings = Some(settings.clone());
            return Ok(());
        }
        DeviceStore::Postgres(pool) => pool,
    };
    let number = |value: u64| i32::try_from(value).map_err(|_| ApiError::Internal);
    sqlx::query(
        "INSERT INTO deep_scan_settings (only_row, endpoint, region, bucket, addressing, access_key_id, sealed_secret,
             max_upload_mib, sample_retention_days, artifact_retention_days, updated_by, updated_at)
         VALUES (TRUE, $1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11)
         ON CONFLICT (only_row) DO UPDATE SET endpoint = EXCLUDED.endpoint, region = EXCLUDED.region,
             bucket = EXCLUDED.bucket, addressing = EXCLUDED.addressing, access_key_id = EXCLUDED.access_key_id,
             sealed_secret = EXCLUDED.sealed_secret, max_upload_mib = EXCLUDED.max_upload_mib,
             sample_retention_days = EXCLUDED.sample_retention_days,
             artifact_retention_days = EXCLUDED.artifact_retention_days,
             updated_by = EXCLUDED.updated_by, updated_at = EXCLUDED.updated_at",
    )
    .bind(&settings.endpoint)
    .bind(&settings.region)
    .bind(&settings.bucket)
    .bind(addressing_text(settings.addressing))
    .bind(&settings.access_key_id)
    .bind(&settings.sealed_secret)
    .bind(number(settings.max_upload_mib)?)
    .bind(number(settings.sample_retention_days.into())?)
    .bind(number(settings.artifact_retention_days.into())?)
    .bind(&settings.updated_by)
    .bind(settings.updated_at)
    .execute(pool)
    .await
    .map_err(|e| db(&e))?;
    Ok(())
}

async fn remove(store: &DeviceStore) -> Result<bool, ApiError> {
    match store {
        DeviceStore::Memory(mem) => Ok(mem.write().await.deep_scan.settings.take().is_some()),
        DeviceStore::Postgres(pool) => Ok(sqlx::query("DELETE FROM deep_scan_settings")
            .execute(pool)
            .await
            .map_err(|e| db(&e))?
            .rows_affected()
            > 0),
    }
}

impl AppState {
    /// Returns the object store settings, or `None` when deep scan is off.
    ///
    /// The stored settings are read each time. Thus a change is in effect at once on each
    /// server process.
    ///
    /// # Errors
    ///
    /// Returns [`ApiError::Internal`] when the store fails or the secret cannot be decrypted.
    pub(crate) async fn deep_scan_config(&self) -> Result<Option<Arc<DeepScanConfig>>, ApiError> {
        if let Some(config) = &self.deep_scan {
            return Ok(Some(Arc::clone(config)));
        }
        load(&self.store)
            .await?
            .map(|settings| settings.config(&self.escrow_master_key).map(Arc::new))
            .transpose()
    }
}

fn refuse_environment(state: &AppState) -> Result<(), ApiError> {
    if state.deep_scan.is_some() {
        return Err(ApiError::Conflict(
            "environment variables of the server set deep scan, so change them there".to_owned(),
        ));
    }
    Ok(())
}

async fn view(state: &AppState) -> Result<DeepScanSettings, ApiError> {
    if let Some(config) = &state.deep_scan {
        return Ok(DeepScanSettings {
            configured: true,
            managed_by_environment: true,
            endpoint: Some(config.target.endpoint.clone()),
            region: Some(config.target.region.clone()),
            bucket: Some(config.target.bucket.clone()),
            addressing: config.target.addressing,
            access_key_id: Some(config.target.access_key_id.clone()),
            has_secret: true,
            max_upload_mib: config.max_upload_bytes / MIB,
            sample_retention_days: DEFAULT_SAMPLE_DAYS,
            artifact_retention_days: DEFAULT_ARTIFACT_DAYS,
            updated_by: None,
            updated_at: None,
        });
    }
    let stored = load(&state.store).await?;
    let text = |get: fn(&StoredSettings) -> &String| stored.as_ref().map(|s| get(s).clone());
    Ok(DeepScanSettings {
        configured: stored.is_some(),
        managed_by_environment: false,
        endpoint: text(|s| &s.endpoint),
        region: text(|s| &s.region),
        bucket: text(|s| &s.bucket),
        addressing: stored.as_ref().map_or(Addressing::Path, |s| s.addressing),
        access_key_id: text(|s| &s.access_key_id),
        has_secret: stored.is_some(),
        max_upload_mib: stored
            .as_ref()
            .map_or(DEFAULT_MAX_UPLOAD_BYTES / MIB, |s| s.max_upload_mib),
        sample_retention_days: stored
            .as_ref()
            .map_or(DEFAULT_SAMPLE_DAYS, |s| s.sample_retention_days),
        artifact_retention_days: stored
            .as_ref()
            .map_or(DEFAULT_ARTIFACT_DAYS, |s| s.artifact_retention_days),
        updated_by: text(|s| &s.updated_by),
        updated_at: stored.as_ref().map(|s| s.updated_at),
    })
}

async fn audit(
    state: &AppState,
    session: &AdminSessionInfo,
    action: &str,
    detail: &str,
) -> Result<(), ApiError> {
    admin_auth::require_admin_audit(
        &state.store,
        Some(&session.user.email),
        action,
        "success",
        detail,
    )
    .await
}

/// Returns the deep scan settings without the secret (Owner of the default organization).
///
/// # Errors
///
/// Returns [`ApiError`] when the role is not sufficient or the store fails.
#[utoipa::path(get, path = "/api/v1/admin/deep-scan/settings", security(("admin_session" = [])),
    responses((status = 200, description = "Settings. The secret is never in the answer", body = DeepScanSettingsSchema),
              (status = 401, description = "Missing administrator session"),
              (status = 403, description = "Insufficient role"),
              (status = 500, description = "Store failure")))]
pub(crate) async fn get_deep_scan_settings(
    State(state): State<AppState>,
    Extension(tenant): Extension<TenantContext>,
) -> Result<Json<DeepScanSettings>, ApiError> {
    require_server_owner(&tenant)?;
    Ok(Json(view(&state).await?))
}

/// Stores the deep scan settings (Owner of the default organization).
///
/// The settings are in effect at once. The server encrypts the secret.
///
/// # Errors
///
/// Returns [`ApiError::BadRequest`] for an invalid value and [`ApiError::Conflict`] when
/// environment variables set deep scan.
#[utoipa::path(put, path = "/api/v1/admin/deep-scan/settings", security(("admin_session" = [])),
    params(("x-csrf-token" = String, Header, description = "Session CSRF token")),
    request_body = PutSettingsSchema,
    responses((status = 200, description = "Settings stored", body = DeepScanSettingsSchema),
              (status = 400, description = "Invalid value"),
              (status = 401, description = "Missing administrator session"),
              (status = 403, description = "Insufficient role or invalid CSRF token"),
              (status = 409, description = "Environment variables set deep scan"),
              (status = 500, description = "Store failure")))]
pub(crate) async fn put_deep_scan_settings(
    State(state): State<AppState>,
    Extension(session): Extension<AdminSessionInfo>,
    Extension(tenant): Extension<TenantContext>,
    body: Bytes,
) -> Result<Json<DeepScanSettings>, ApiError> {
    require_server_owner(&tenant)?;
    refuse_environment(&state)?;
    let request: PutSettings = parse_body(&body)?;
    let old = load(&state.store).await?;
    let new = StoredSettings::from_request(
        &request,
        old.as_ref(),
        &state.escrow_master_key,
        &session.user.email,
    )?;
    save(&state.store, &new).await?;
    let secret_changed = old
        .as_ref()
        .is_none_or(|old| old.sealed_secret != new.sealed_secret);
    let detail = format!(
        "{} -> {}; secret changed: {secret_changed}",
        old.map_or_else(|| "off".to_owned(), |old| old.audit_text()),
        new.audit_text()
    );
    audit(&state, &session, "deep_scan.settings.change", &detail).await?;
    Ok(Json(view(&state).await?))
}

/// Removes the settings and turns deep scan off (Owner of the default organization).
///
/// # Errors
///
/// Returns [`ApiError::NotFound`] when there are no settings and [`ApiError::Conflict`] when
/// environment variables set deep scan.
#[utoipa::path(delete, path = "/api/v1/admin/deep-scan/settings", security(("admin_session" = [])),
    params(("x-csrf-token" = String, Header, description = "Session CSRF token")),
    responses((status = 204, description = "Deep scan is off"),
              (status = 401, description = "Missing administrator session"),
              (status = 403, description = "Insufficient role or invalid CSRF token"),
              (status = 404, description = "There are no settings"),
              (status = 409, description = "Environment variables set deep scan"),
              (status = 500, description = "Store failure")))]
pub(crate) async fn delete_deep_scan_settings(
    State(state): State<AppState>,
    Extension(session): Extension<AdminSessionInfo>,
    Extension(tenant): Extension<TenantContext>,
) -> Result<StatusCode, ApiError> {
    require_server_owner(&tenant)?;
    refuse_environment(&state)?;
    if !remove(&state.store).await? {
        return Err(ApiError::NotFound("deep scan is off already".to_owned()));
    }
    audit(
        &state,
        &session,
        "deep_scan.settings.delete",
        "deep scan is off",
    )
    .await?;
    Ok(StatusCode::NO_CONTENT)
}

/// Returns the lifecycle and CORS rules to set on the bucket (Owner of the default organization).
///
/// The server does not change the bucket.
///
/// # Errors
///
/// Returns [`ApiError::BadRequest`] for an invalid origin.
#[utoipa::path(get, path = "/api/v1/admin/deep-scan/settings/bucket-rules", security(("admin_session" = [])),
    params(("origin" = String, Query, description = "Origin of the console, for example https://zorva.example.org")),
    responses((status = 200, description = "Rules for the S3 API", body = BucketRulesSchema),
              (status = 400, description = "Invalid origin"),
              (status = 401, description = "Missing administrator session"),
              (status = 403, description = "Insufficient role"),
              (status = 500, description = "Store failure")))]
pub(crate) async fn bucket_rules(
    State(state): State<AppState>,
    Extension(tenant): Extension<TenantContext>,
    Query(query): Query<RulesQuery>,
) -> Result<Json<BucketRules>, ApiError> {
    require_server_owner(&tenant)?;
    let origin = secure_origin("origin", &query.origin)?;
    let settings = view(&state).await?;
    let rule = |name: &str, days: u32| {
        json!({
            "ID": format!("{name}-{days}-days"),
            "Status": "Enabled",
            "Filter": { "Prefix": format!("{name}/") },
            "Expiration": { "Days": days },
        })
    };
    Ok(Json(BucketRules {
        lifecycle: json!({ "Rules": [
            rule("samples", settings.sample_retention_days),
            rule("artifacts", settings.artifact_retention_days),
        ]}),
        cors: json!({ "CORSRules": [{
            "AllowedOrigins": [origin],
            "AllowedMethods": ["PUT"],
            "AllowedHeaders": ["*"],
            "MaxAgeSeconds": 3600,
        }]}),
    }))
}
