//! Settings of the public hash sources in the console.
//!
//! The settings are for the full server, not for one tenant. They do not depend on the object
//! store settings, so they also apply when environment variables set the object store.

use axum::{Extension, Json, body::Bytes, extract::State};
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use sqlx::Row as _;
use zorva_core::{AdminSessionInfo, open_recovery_key, seal_recovery_key};

use super::lookup::LookupConfig;
use super::settings::require_server_owner;
use super::submissions::parse_body;
use crate::tenancy::TenantContext;
use crate::{ApiError, AppState, DeviceStore, admin_auth};

/// Binds the sealed key to this use.
const KEY_CONTEXT: &[u8] = b"deep-scan-malware-bazaar";
const MAX_KEY_CHARS: usize = 512;

/// Stored settings.
#[derive(Debug, Clone, Default)]
pub(crate) struct StoredLookups {
    circl: bool,
    malware_bazaar: bool,
    sealed_key: Option<String>,
    updated_by: Option<String>,
    updated_at: Option<DateTime<Utc>>,
}

#[derive(utoipa::ToSchema)]
#[expect(
    dead_code,
    reason = "describes the settings of the public hash sources"
)]
pub(crate) struct LookupSettingsSchema {
    /// Whether the server asks CIRCL hashlookup.
    circl: bool,
    /// Whether the server asks `MalwareBazaar`.
    malware_bazaar: bool,
    /// Whether a key for `MalwareBazaar` is stored. The server never returns the key.
    has_key: bool,
    updated_by: Option<String>,
    #[schema(format = DateTime)]
    updated_at: Option<String>,
}

/// Settings without the key.
#[derive(Debug, Serialize)]
pub(crate) struct LookupSettings {
    circl: bool,
    malware_bazaar: bool,
    has_key: bool,
    updated_by: Option<String>,
    updated_at: Option<DateTime<Utc>>,
}

impl From<StoredLookups> for LookupSettings {
    fn from(stored: StoredLookups) -> Self {
        Self {
            circl: stored.circl,
            malware_bazaar: stored.malware_bazaar,
            has_key: stored.sealed_key.is_some(),
            updated_by: stored.updated_by,
            updated_at: stored.updated_at,
        }
    }
}

#[derive(utoipa::ToSchema)]
#[expect(
    dead_code,
    reason = "describes new settings of the public hash sources"
)]
pub(crate) struct PutLookupSettingsSchema {
    circl: bool,
    /// Needs a key.
    malware_bazaar: bool,
    /// New key. Without a value, or with an empty value, the stored key stays. When the source
    /// is off, the server removes the key.
    malware_bazaar_key: Option<String>,
}

/// New settings. It has no `Debug`, because it can hold the key.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct PutLookupSettings {
    circl: bool,
    malware_bazaar: bool,
    malware_bazaar_key: Option<String>,
}

fn db(error: &sqlx::Error) -> ApiError {
    tracing::error!(%error, "deep scan lookup settings store failed");
    ApiError::Internal
}

async fn load(store: &DeviceStore) -> Result<StoredLookups, ApiError> {
    let pool = match store {
        DeviceStore::Memory(mem) => return Ok(mem.read().await.deep_scan.lookups.clone()),
        DeviceStore::Postgres(pool) => pool,
    };
    let row = sqlx::query(
        "SELECT circl, malware_bazaar, sealed_key, updated_by, updated_at FROM deep_scan_lookups",
    )
    .fetch_optional(pool)
    .await
    .map_err(|e| db(&e))?;
    let Some(row) = row else {
        return Ok(StoredLookups::default());
    };
    Ok(StoredLookups {
        circl: row.try_get("circl").map_err(|e| db(&e))?,
        malware_bazaar: row.try_get("malware_bazaar").map_err(|e| db(&e))?,
        sealed_key: row.try_get("sealed_key").map_err(|e| db(&e))?,
        updated_by: row.try_get("updated_by").map_err(|e| db(&e))?,
        updated_at: row.try_get("updated_at").map_err(|e| db(&e))?,
    })
}

async fn save(store: &DeviceStore, settings: &StoredLookups) -> Result<(), ApiError> {
    let pool = match store {
        DeviceStore::Memory(mem) => {
            mem.write().await.deep_scan.lookups = settings.clone();
            return Ok(());
        }
        DeviceStore::Postgres(pool) => pool,
    };
    sqlx::query(
        "INSERT INTO deep_scan_lookups (only_row, circl, malware_bazaar, sealed_key, updated_by, updated_at)
         VALUES (TRUE, $1, $2, $3, $4, $5)
         ON CONFLICT (only_row) DO UPDATE SET circl = EXCLUDED.circl,
             malware_bazaar = EXCLUDED.malware_bazaar, sealed_key = EXCLUDED.sealed_key,
             updated_by = EXCLUDED.updated_by, updated_at = EXCLUDED.updated_at",
    )
    .bind(settings.circl)
    .bind(settings.malware_bazaar)
    .bind(&settings.sealed_key)
    .bind(&settings.updated_by)
    .bind(settings.updated_at)
    .execute(pool)
    .await
    .map_err(|e| db(&e))?;
    Ok(())
}

impl AppState {
    /// Returns the public sources that are on. The stored settings are read each time.
    ///
    /// If the key cannot be decrypted, all sources are off. The files then go to the analysis,
    /// and CIRCL alone does not allow a file.
    ///
    /// # Errors
    ///
    /// Returns [`ApiError::Internal`] when the store fails.
    pub(super) async fn lookup_config(&self) -> Result<LookupConfig, ApiError> {
        let stored = load(&self.store).await?;
        let sealed = stored.sealed_key.filter(|_| stored.malware_bazaar);
        let Ok(bazaar_key) = sealed
            .map(|sealed| open_recovery_key(&self.escrow_master_key, KEY_CONTEXT, &sealed))
            .transpose()
        else {
            tracing::error!(
                "cannot decrypt the MalwareBazaar key, so the server asks no public source: was the escrow key changed?"
            );
            return Ok(LookupConfig::default());
        };
        Ok(LookupConfig {
            circl: stored.circl,
            bazaar_key,
        })
    }
}

/// Returns the settings of the public hash sources (Owner of the default organization).
///
/// # Errors
///
/// Returns [`ApiError`] when the role is not sufficient or the store fails.
#[utoipa::path(get, path = "/api/v1/admin/deep-scan/settings/lookups", security(("admin_session" = [])),
    responses((status = 200, description = "Settings. The key is never in the answer", body = LookupSettingsSchema),
              (status = 401, description = "Missing administrator session"),
              (status = 403, description = "Insufficient role"),
              (status = 500, description = "Store failure")))]
pub(crate) async fn get_lookup_settings(
    State(state): State<AppState>,
    Extension(tenant): Extension<TenantContext>,
) -> Result<Json<LookupSettings>, ApiError> {
    require_server_owner(&tenant)?;
    Ok(Json(load(&state.store).await?.into()))
}

/// Stores the settings of the public hash sources (Owner of the default organization).
///
/// When a source is on, the server sends it the hash of each file that a device submits and
/// that has no result. The server encrypts the key.
///
/// # Errors
///
/// Returns [`ApiError::BadRequest`] for an invalid key, or without a key for `MalwareBazaar`.
#[utoipa::path(put, path = "/api/v1/admin/deep-scan/settings/lookups", security(("admin_session" = [])),
    params(("x-csrf-token" = String, Header, description = "Session CSRF token")),
    request_body = PutLookupSettingsSchema,
    responses((status = 200, description = "Settings stored", body = LookupSettingsSchema),
              (status = 400, description = "Invalid key, or no key for MalwareBazaar"),
              (status = 401, description = "Missing administrator session"),
              (status = 403, description = "Insufficient role or invalid CSRF token"),
              (status = 500, description = "Store failure")))]
pub(crate) async fn put_lookup_settings(
    State(state): State<AppState>,
    Extension(session): Extension<AdminSessionInfo>,
    Extension(tenant): Extension<TenantContext>,
    body: Bytes,
) -> Result<Json<LookupSettings>, ApiError> {
    require_server_owner(&tenant)?;
    let request: PutLookupSettings = parse_body(&body)?;
    let old = load(&state.store).await?;
    let new_key = request
        .malware_bazaar_key
        .as_deref()
        .map(str::trim)
        .filter(|key| !key.is_empty());
    let sealed_key = match new_key {
        Some(key) if key.len() > MAX_KEY_CHARS || !key.bytes().all(|b| b.is_ascii_graphic()) => {
            return Err(ApiError::BadRequest(
                "malware_bazaar_key is not valid".to_owned(),
            ));
        }
        Some(key) => Some(
            seal_recovery_key(&state.escrow_master_key, KEY_CONTEXT, key)
                .map_err(|_| ApiError::Internal)?,
        ),
        None => old.sealed_key.clone(),
    };
    if request.malware_bazaar && sealed_key.is_none() {
        return Err(ApiError::BadRequest(
            "malware_bazaar_key is necessary for MalwareBazaar".to_owned(),
        ));
    }
    let new = StoredLookups {
        circl: request.circl,
        malware_bazaar: request.malware_bazaar,
        sealed_key: sealed_key.filter(|_| request.malware_bazaar),
        updated_by: Some(session.user.email.clone()),
        updated_at: Some(Utc::now()),
    };
    save(&state.store, &new).await?;
    let text = |on: bool| if on { "on" } else { "off" };
    let detail = format!(
        "CIRCL hashlookup: {} -> {}; MalwareBazaar: {} -> {}; key changed: {}",
        text(old.circl),
        text(new.circl),
        text(old.malware_bazaar),
        text(new.malware_bazaar),
        new.sealed_key != old.sealed_key
    );
    admin_auth::require_admin_audit(
        &state.store,
        Some(&session.user.email),
        "deep_scan.lookups.change",
        "success",
        &detail,
    )
    .await?;
    Ok(Json(new.into()))
}
