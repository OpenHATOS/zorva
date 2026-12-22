//! Hash lists and verdict changes: administrator routes and the document for the agents.

use axum::{
    Extension, Json,
    body::Bytes,
    extract::{Path, State},
    http::StatusCode,
};
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use zorva_core::deep_scan::{
    HashListEntry, ListKind, ListSource, Sha256Hex, SignedHashList, Verdict, sign_hash_list,
};
use zorva_core::{AdminSessionInfo, DeviceId};

use super::store::{self, ListedEntry, VerdictChange};
use super::submissions::{VerdictSchema, device_tenant, parse_body};
use crate::tenancy::TenantContext;
use crate::{ApiError, AppState, admin_auth};

/// Maximum length of a note or a reason in characters.
const MAX_TEXT_CHARS: usize = 500;

#[derive(utoipa::ToSchema)]
#[expect(dead_code, reason = "describes the effect of a list entry")]
#[serde(rename_all = "snake_case")]
enum ListKindSchema {
    Allow,
    Deny,
}

#[derive(utoipa::ToSchema)]
#[expect(dead_code, reason = "describes the origin of a list entry")]
#[serde(rename_all = "snake_case")]
enum ListSourceSchema {
    Admin,
    Analysis,
    Lookup,
    Local,
}

#[derive(utoipa::ToSchema)]
#[expect(dead_code, reason = "describes a list entry")]
struct ListedEntrySchema {
    #[schema(pattern = "^[0-9a-f]{64}$")]
    sha256: String,
    kind: ListKindSchema,
    source: ListSourceSchema,
    /// The entry has no effect after this time. Without a value, the entry does not expire.
    #[schema(format = DateTime)]
    expires_at: Option<String>,
    note: Option<String>,
    /// Administrator that made the entry. Empty for an entry from an analysis.
    created_by: Option<String>,
    #[schema(format = DateTime)]
    created_at: String,
}

#[derive(utoipa::ToSchema)]
#[expect(dead_code, reason = "describes the hash lists of a tenant")]
pub(crate) struct HashListsSchema {
    /// Increases with each change.
    version: u64,
    entries: Vec<ListedEntrySchema>,
}

/// Hash lists of a tenant.
#[derive(Debug, Serialize)]
pub(crate) struct HashLists {
    version: u64,
    entries: Vec<ListedEntry>,
}

#[derive(utoipa::ToSchema)]
#[expect(dead_code, reason = "describes a new list entry")]
pub(crate) struct PutEntrySchema {
    kind: ListKindSchema,
    /// End of the entry. Without a value, the entry does not expire.
    #[schema(format = DateTime)]
    expires_at: Option<String>,
    /// Note with a maximum of 500 characters.
    note: Option<String>,
}

/// New list entry of an administrator.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct PutEntry {
    kind: ListKind,
    #[serde(default)]
    expires_at: Option<DateTime<Utc>>,
    #[serde(default)]
    note: Option<String>,
}

#[derive(utoipa::ToSchema)]
#[expect(dead_code, reason = "describes a verdict change")]
pub(crate) struct PutVerdictSchema {
    verdict: VerdictSchema,
    /// Reason with 1 to 500 characters.
    reason: String,
}

/// Verdict of an administrator.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct PutVerdict {
    verdict: Verdict,
    reason: String,
}

#[derive(utoipa::ToSchema)]
#[expect(dead_code, reason = "describes the result of a verdict change")]
pub(crate) struct VerdictChangedSchema {
    verdict: VerdictSchema,
    previous_verdict: VerdictSchema,
}

/// Result of a verdict change.
#[derive(Debug, Serialize)]
pub(crate) struct VerdictChanged {
    verdict: Verdict,
    previous_verdict: Verdict,
}

fn parse_hash(value: &str) -> Result<Sha256Hex, ApiError> {
    value
        .parse()
        .map_err(|error: zorva_core::deep_scan::DeepScanError| {
            ApiError::BadRequest(error.to_string())
        })
}

fn check_text(name: &str, value: &str) -> Result<(), ApiError> {
    if value.trim().is_empty()
        || value.chars().count() > MAX_TEXT_CHARS
        || value.chars().any(char::is_control)
    {
        return Err(ApiError::BadRequest(format!(
            "{name} must have 1 to {MAX_TEXT_CHARS} characters without control characters"
        )));
    }
    Ok(())
}

/// Gives the text of an entry for the audit log.
fn entry_text(entry: &HashListEntry) -> String {
    let end = entry
        .expires_at
        .map_or_else(|| "never".to_owned(), |end| end.to_rfc3339());
    let note = entry.note.as_deref().unwrap_or("");
    format!(
        "{:?} from {:?}, expires {end}, note {note:?}",
        entry.kind, entry.source
    )
}

fn entries_text(entries: &[HashListEntry]) -> String {
    if entries.is_empty() {
        return "no entry".to_owned();
    }
    entries
        .iter()
        .map(entry_text)
        .collect::<Vec<_>>()
        .join("; ")
}

async fn audit(
    state: &AppState,
    session: &AdminSessionInfo,
    tenant: &TenantContext,
    action: &str,
    detail: &str,
) -> Result<(), ApiError> {
    admin_auth::require_admin_audit_for_tenant(
        &state.store,
        tenant.tenant_id,
        Some(&session.user.email),
        action,
        "success",
        detail,
    )
    .await
}

/// Lists the hash list entries of the tenant, newest first (any administrator role).
///
/// # Errors
///
/// Returns [`ApiError`] when the store fails.
#[utoipa::path(get, path = "/api/v1/admin/deep-scan/lists", security(("admin_session" = [])),
    responses((status = 200, description = "Version and entries. Expired entries are included", body = HashListsSchema),
              (status = 401, description = "Missing administrator session"),
              (status = 403, description = "Insufficient role"),
              (status = 500, description = "Store failure")))]
pub(crate) async fn get_lists(
    State(state): State<AppState>,
    Extension(tenant): Extension<TenantContext>,
) -> Result<Json<HashLists>, ApiError> {
    Ok(Json(HashLists {
        version: store::list_version(&state.store, tenant.tenant_id).await?,
        entries: store::list_entries(&state.store, tenant.tenant_id).await?,
    }))
}

/// Allows or blocks a file hash on all devices of the tenant (Admin or Owner).
///
/// # Errors
///
/// Returns [`ApiError::BadRequest`] for an invalid entry and [`ApiError::Conflict`] when the
/// list is full.
#[utoipa::path(put, path = "/api/v1/admin/deep-scan/lists/{sha256}", security(("admin_session" = [])),
    params(("sha256" = String, Path, description = "SHA-256 of the file"),
           ("x-csrf-token" = String, Header, description = "Session CSRF token")),
    request_body = PutEntrySchema,
    responses((status = 204, description = "Entry stored. Devices get the list at the next sync"),
              (status = 400, description = "Invalid hash, end time or note"),
              (status = 401, description = "Missing administrator session"),
              (status = 403, description = "Insufficient role or invalid CSRF token"),
              (status = 409, description = "The list is full"),
              (status = 500, description = "Store failure")))]
pub(crate) async fn put_list_entry(
    State(state): State<AppState>,
    Extension(session): Extension<AdminSessionInfo>,
    Extension(tenant): Extension<TenantContext>,
    Path(sha256): Path<String>,
    body: Bytes,
) -> Result<StatusCode, ApiError> {
    let sha256 = parse_hash(&sha256)?;
    let request: PutEntry = parse_body(&body)?;
    let now = Utc::now();
    if request.expires_at.is_some_and(|end| end <= now) {
        return Err(ApiError::BadRequest(
            "expires_at must be in the future".to_owned(),
        ));
    }
    if let Some(note) = &request.note {
        check_text("note", note)?;
    }
    let entry = HashListEntry {
        sha256,
        kind: request.kind,
        source: ListSource::Admin,
        expires_at: request.expires_at,
        note: request.note,
    };
    let old = store::put_entry(
        &state.store,
        tenant.tenant_id,
        &entry,
        &session.user.email,
        now,
    )
    .await?;
    let detail = format!(
        "hash {}: {} -> {}",
        entry.sha256,
        entries_text(old.as_slice()),
        entry_text(&entry)
    );
    audit(&state, &session, &tenant, "deep_scan.list.put", &detail).await?;
    Ok(StatusCode::NO_CONTENT)
}

/// Removes a file hash from the lists of the tenant (Admin or Owner).
///
/// The change also removes an entry that an analysis made.
///
/// # Errors
///
/// Returns [`ApiError::NotFound`] when the lists do not have the hash.
#[utoipa::path(delete, path = "/api/v1/admin/deep-scan/lists/{sha256}", security(("admin_session" = [])),
    params(("sha256" = String, Path, description = "SHA-256 of the file"),
           ("x-csrf-token" = String, Header, description = "Session CSRF token")),
    responses((status = 204, description = "Entries removed. Devices get the list at the next sync"),
              (status = 400, description = "Invalid hash"),
              (status = 401, description = "Missing administrator session"),
              (status = 403, description = "Insufficient role or invalid CSRF token"),
              (status = 404, description = "The lists do not have the hash"),
              (status = 500, description = "Store failure")))]
pub(crate) async fn delete_list_entry(
    State(state): State<AppState>,
    Extension(session): Extension<AdminSessionInfo>,
    Extension(tenant): Extension<TenantContext>,
    Path(sha256): Path<String>,
) -> Result<StatusCode, ApiError> {
    let sha256 = parse_hash(&sha256)?;
    let removed = store::delete_entry(&state.store, tenant.tenant_id, &sha256).await?;
    if removed.is_empty() {
        return Err(ApiError::NotFound(format!("no list entry for {sha256}")));
    }
    let detail = format!("hash {sha256}: {} -> no entry", entries_text(&removed));
    audit(&state, &session, &tenant, "deep_scan.list.delete", &detail).await?;
    Ok(StatusCode::NO_CONTENT)
}

/// Changes the verdict of a hash for the tenant (Admin or Owner).
///
/// # Errors
///
/// Returns [`ApiError::NotFound`] when the tenant has no report for the hash.
#[utoipa::path(put, path = "/api/v1/admin/deep-scan/verdicts/{sha256}", security(("admin_session" = [])),
    params(("sha256" = String, Path, description = "SHA-256 of the file"),
           ("x-csrf-token" = String, Header, description = "Session CSRF token")),
    request_body = PutVerdictSchema,
    responses((status = 200, description = "Verdict changed for this tenant", body = VerdictChangedSchema),
              (status = 400, description = "Invalid hash, verdict or reason"),
              (status = 401, description = "Missing administrator session"),
              (status = 403, description = "Insufficient role or invalid CSRF token"),
              (status = 404, description = "No report for this hash"),
              (status = 409, description = "The hash list is full"),
              (status = 500, description = "Store failure")))]
pub(crate) async fn put_verdict(
    State(state): State<AppState>,
    Extension(session): Extension<AdminSessionInfo>,
    Extension(tenant): Extension<TenantContext>,
    Path(sha256): Path<String>,
    body: Bytes,
) -> Result<Json<VerdictChanged>, ApiError> {
    let sha256 = parse_hash(&sha256)?;
    let request: PutVerdict = parse_body(&body)?;
    check_text("reason", &request.reason)?;
    let change = VerdictChange {
        sha256: &sha256,
        verdict: request.verdict,
        reason: &request.reason,
        admin: &session.user.email,
    };
    let previous_verdict =
        store::override_verdict(&state.store, tenant.tenant_id, change, Utc::now()).await?;
    let detail = format!(
        "hash {sha256}: {previous_verdict:?} -> {:?}, reason {:?}",
        request.verdict, request.reason
    );
    audit(
        &state,
        &session,
        &tenant,
        "deep_scan.verdict.change",
        &detail,
    )
    .await?;
    Ok(Json(VerdictChanged {
        verdict: request.verdict,
        previous_verdict,
    }))
}

/// Returns the signed list for a sync, when the agent has a different version.
///
/// An agent that sends no version does not know hash lists.
pub(crate) async fn list_for_sync(
    state: &AppState,
    device_id: DeviceId,
    agent_version: Option<u64>,
    now: DateTime<Utc>,
) -> Result<Option<SignedHashList>, ApiError> {
    let Some(agent_version) = agent_version else {
        return Ok(None);
    };
    let tenant = device_tenant(state, device_id).await?;
    if store::list_version(&state.store, tenant).await? == agent_version {
        return Ok(None);
    }
    let document = store::list_document(&state.store, tenant, now).await?;
    let key = {
        let guard = state.signing_keys.read().await;
        guard.last().cloned().ok_or(ApiError::Internal)?
    };
    sign_hash_list(&key, &document).map(Some).map_err(|error| {
        tracing::error!(%error, "failed to sign the hash list");
        ApiError::Internal
    })
}
