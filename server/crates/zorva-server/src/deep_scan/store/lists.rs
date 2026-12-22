//! Hash lists and verdict changes of each tenant.
//!
//! Each change of the entries of a tenant adds 1 to the version of its list, in the same
//! transaction. An agent gets the list when its version is different.

use std::collections::HashMap;

use chrono::{DateTime, Duration, Utc};
use serde::Serialize;
use sqlx::postgres::PgRow;
use sqlx::{PgPool, Postgres, Row as _, Transaction};
use uuid::Uuid;
use zorva_core::deep_scan::{
    HASH_LIST_SCHEMA_VERSION, HashListEntry, HashListPayload, ListKind, ListSource,
    MAX_HASH_LIST_ENTRIES, Sha256Hex, Verdict,
};

use super::postgres::{db, latest_verdict_in, parse, sha, text, to_u64};
use crate::deep_scan::lookup::Hit;
use crate::{ApiError, DeviceStore};

/// Days that an `allow` entry from an analysis is valid (RFC-0010 section 6.7).
const ANALYSIS_ALLOW_DAYS: i64 = 7;
/// Days that an entry from a public source is valid.
const LOOKUP_DAYS: i64 = 30;
/// Limit for the entries from public sources. The devices cause them, so the other entries need
/// their own space in the list.
const MAX_LOOKUP_ENTRIES: usize = 10_000;

/// A list entry with its origin, for administrators.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub(crate) struct ListedEntry {
    /// The entry.
    #[serde(flatten)]
    pub entry: HashListEntry,
    /// Administrator that made the entry. Empty for an entry from an analysis.
    pub created_by: Option<String>,
    /// Time of the last change of the entry.
    pub created_at: DateTime<Utc>,
}

/// A verdict that an administrator set for one tenant.
#[derive(Debug, Clone, Copy)]
pub(crate) struct VerdictChange<'a> {
    pub sha256: &'a Sha256Hex,
    pub verdict: Verdict,
    pub reason: &'a str,
    pub admin: &'a str,
}

/// A stored verdict of an administrator.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub(crate) struct VerdictOverride {
    /// Verdict in effect for the tenant.
    pub verdict: Verdict,
    /// Reason that the administrator gave.
    pub reason: String,
    /// Administrator that changed the verdict.
    pub changed_by: String,
    /// Time of the change.
    pub changed_at: DateTime<Utc>,
}

#[derive(Debug, Default)]
struct TenantLists {
    version: u64,
    entries: HashMap<(String, ListSource), ListedEntry>,
    overrides: HashMap<String, VerdictOverride>,
}

/// Hash lists and verdict changes held in memory.
#[derive(Debug, Default)]
pub(crate) struct ListsMemory {
    tenants: HashMap<Uuid, TenantLists>,
}

/// Effect of a verdict on the analysis entry of a hash.
#[derive(Debug, PartialEq, Eq)]
enum ListEffect {
    Set(HashListEntry),
    Remove,
    Keep,
}

fn analysis_entry(
    sha256: &Sha256Hex,
    kind: ListKind,
    expires_at: Option<DateTime<Utc>>,
) -> ListEffect {
    ListEffect::Set(HashListEntry {
        sha256: sha256.clone(),
        kind,
        source: ListSource::Analysis,
        expires_at,
        note: None,
    })
}

/// Effect of a report. `suspicious` and `unknown` say nothing that can change a list.
fn report_effect(sha256: &Sha256Hex, verdict: Verdict, now: DateTime<Utc>) -> ListEffect {
    match verdict {
        Verdict::Malicious => analysis_entry(sha256, ListKind::Deny, None),
        Verdict::Clean => analysis_entry(
            sha256,
            ListKind::Allow,
            Some(now + Duration::days(ANALYSIS_ALLOW_DAYS)),
        ),
        Verdict::Suspicious | Verdict::Unknown => ListEffect::Keep,
    }
}

/// Effect of a verdict of an administrator. It replaces the result of the analysis, and an
/// `allow` entry does not expire.
fn override_effect(sha256: &Sha256Hex, verdict: Verdict) -> ListEffect {
    match verdict {
        Verdict::Malicious => analysis_entry(sha256, ListKind::Deny, None),
        Verdict::Clean => analysis_entry(sha256, ListKind::Allow, None),
        Verdict::Suspicious | Verdict::Unknown => ListEffect::Remove,
    }
}

/// Tells whether a report replaces what a public source said. On a device, `deny` wins between
/// the two. Thus an old `deny` would hide a clean result.
fn replaces_lookup(verdict: Verdict, lookup: ListKind) -> bool {
    match verdict {
        Verdict::Clean | Verdict::Malicious => true,
        Verdict::Suspicious => lookup == ListKind::Allow,
        Verdict::Unknown => false,
    }
}

fn is_live(entry: &HashListEntry, now: DateTime<Utc>) -> bool {
    entry.expires_at.is_none_or(|end| end > now)
}

fn list_full() -> ApiError {
    ApiError::Conflict(format!(
        "the hash list is full: it can have {MAX_HASH_LIST_ENTRIES} entries"
    ))
}

fn no_verdict(sha256: &Sha256Hex) -> ApiError {
    ApiError::NotFound(format!("no verdict for {sha256}"))
}

/// Gives the live entries of all sources, in a fixed order. The agent selects the entry that
/// applies. It needs all entries, because an entry can expire while the version stays the same.
fn live(entries: impl Iterator<Item = HashListEntry>, now: DateTime<Utc>) -> Vec<HashListEntry> {
    let mut entries: Vec<_> = entries.filter(|entry| is_live(entry, now)).collect();
    entries.sort_by(|a, b| {
        let key = |entry: &HashListEntry| entry.source != ListSource::Admin;
        (a.sha256.as_str(), key(a)).cmp(&(b.sha256.as_str(), key(b)))
    });
    entries
}

fn payload(
    tenant: Uuid,
    version: u64,
    entries: Vec<HashListEntry>,
    now: DateTime<Utc>,
) -> HashListPayload {
    HashListPayload {
        schema_version: HASH_LIST_SCHEMA_VERSION,
        tenant_id: tenant.to_string(),
        version,
        issued_at: now,
        entries,
    }
}

fn warn_full(tenant: Uuid, sha256: &Sha256Hex) {
    tracing::error!(%tenant, %sha256, "the hash list is full, so the verdict added no entry");
}

impl TenantLists {
    /// Stores an entry and returns the entry that it replaces.
    fn put(
        &mut self,
        entry: &HashListEntry,
        created_by: Option<&str>,
        now: DateTime<Utc>,
    ) -> Result<Option<HashListEntry>, ApiError> {
        let key = (entry.sha256.as_str().to_owned(), entry.source);
        let old = self.entries.get(&key).map(|listed| listed.entry.clone());
        if old.as_ref() == Some(entry) {
            return Ok(old);
        }
        if old.is_none() && self.entries.len() >= MAX_HASH_LIST_ENTRIES {
            self.entries.retain(|_, listed| is_live(&listed.entry, now));
            if self.entries.len() >= MAX_HASH_LIST_ENTRIES {
                return Err(list_full());
            }
        }
        self.entries.insert(
            key,
            ListedEntry {
                entry: entry.clone(),
                created_by: created_by.map(ToOwned::to_owned),
                created_at: now,
            },
        );
        self.version += 1;
        Ok(old)
    }

    fn remove(&mut self, sha256: &Sha256Hex, sources: &[ListSource]) -> Vec<HashListEntry> {
        let removed: Vec<HashListEntry> = sources
            .iter()
            .filter_map(|source| {
                self.entries
                    .remove(&(sha256.as_str().to_owned(), *source))
                    .map(|listed| listed.entry)
            })
            .collect();
        if !removed.is_empty() {
            self.version += 1;
        }
        removed
    }

    fn apply(
        &mut self,
        sha256: &Sha256Hex,
        effect: &ListEffect,
        created_by: Option<&str>,
        now: DateTime<Utc>,
    ) -> Result<(), ApiError> {
        match effect {
            ListEffect::Set(entry) => {
                self.put(entry, created_by, now)?;
            }
            ListEffect::Remove => {
                self.remove(sha256, &[ListSource::Analysis]);
            }
            ListEffect::Keep => {}
        }
        Ok(())
    }
}

impl ListsMemory {
    pub(super) fn verdict_change(&self, tenant: Uuid, sha256: &str) -> Option<VerdictOverride> {
        self.tenants
            .get(&tenant)
            .and_then(|lists| lists.overrides.get(sha256).cloned())
    }

    /// Changes the list after a report. A verdict of an administrator stays in effect.
    pub(super) fn apply_report(
        &mut self,
        tenant: Uuid,
        sha256: &Sha256Hex,
        verdict: Verdict,
        now: DateTime<Utc>,
    ) {
        let lists = self.tenants.entry(tenant).or_default();
        if lists.overrides.contains_key(sha256.as_str()) {
            return;
        }
        let key = (sha256.as_str().to_owned(), ListSource::Lookup);
        if lists
            .entries
            .get(&key)
            .is_some_and(|listed| replaces_lookup(verdict, listed.entry.kind))
        {
            lists.remove(sha256, &[ListSource::Lookup]);
        }
        if lists
            .apply(sha256, &report_effect(sha256, verdict, now), None, now)
            .is_err()
        {
            warn_full(tenant, sha256);
        }
    }

    fn override_verdict(
        &mut self,
        tenant: Uuid,
        change: VerdictChange<'_>,
        now: DateTime<Utc>,
    ) -> Result<(), ApiError> {
        let lists = self.tenants.entry(tenant).or_default();
        lists.apply(
            change.sha256,
            &override_effect(change.sha256, change.verdict),
            Some(change.admin),
            now,
        )?;
        lists.remove(change.sha256, &[ListSource::Lookup]);
        lists.overrides.insert(
            change.sha256.as_str().to_owned(),
            VerdictOverride {
                verdict: change.verdict,
                reason: change.reason.to_owned(),
                changed_by: change.admin.to_owned(),
                changed_at: now,
            },
        );
        Ok(())
    }
}

fn lookups_full() -> ApiError {
    ApiError::Conflict(format!(
        "the hash list has {MAX_LOOKUP_ENTRIES} entries from public sources"
    ))
}

/// Refuses a new entry above the limit for public sources. The caller has the lock.
async fn require_lookup_space(
    tx: &mut Transaction<'_, Postgres>,
    tenant: Uuid,
    sha256: &Sha256Hex,
    now: DateTime<Utc>,
) -> Result<(), ApiError> {
    let others: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM hash_list_entries
         WHERE tenant_id = $1 AND source = $2 AND sha256 <> $3 AND expires_at > $4",
    )
    .bind(tenant)
    .bind(text(&ListSource::Lookup)?)
    .bind(sha256.as_str())
    .bind(now)
    .fetch_one(&mut **tx)
    .await
    .map_err(|e| db(&e))?;
    if usize::try_from(others).unwrap_or(usize::MAX) >= MAX_LOOKUP_ENTRIES {
        return Err(lookups_full());
    }
    Ok(())
}

/// Locks the list of a tenant until the end of the transaction.
async fn lock_list(tx: &mut Transaction<'_, Postgres>, tenant: Uuid) -> Result<(), ApiError> {
    sqlx::query(
        "INSERT INTO hash_list_versions (tenant_id, version) VALUES ($1, 0) ON CONFLICT DO NOTHING",
    )
    .bind(tenant)
    .execute(&mut **tx)
    .await
    .map_err(|e| db(&e))?;
    sqlx::query("SELECT 1 FROM hash_list_versions WHERE tenant_id = $1 FOR UPDATE")
        .bind(tenant)
        .execute(&mut **tx)
        .await
        .map_err(|e| db(&e))?;
    Ok(())
}

async fn add_version(tx: &mut Transaction<'_, Postgres>, tenant: Uuid) -> Result<(), ApiError> {
    sqlx::query("UPDATE hash_list_versions SET version = version + 1 WHERE tenant_id = $1")
        .bind(tenant)
        .execute(&mut **tx)
        .await
        .map_err(|e| db(&e))?;
    Ok(())
}

fn entry_from_row(row: &PgRow) -> Result<HashListEntry, ApiError> {
    Ok(HashListEntry {
        sha256: sha(&row.try_get::<String, _>("sha256").map_err(|e| db(&e))?)?,
        kind: parse(&row.try_get::<String, _>("kind").map_err(|e| db(&e))?)?,
        source: parse(&row.try_get::<String, _>("source").map_err(|e| db(&e))?)?,
        expires_at: row.try_get("expires_at").map_err(|e| db(&e))?,
        note: row.try_get("note").map_err(|e| db(&e))?,
    })
}

async fn count_entries(
    tx: &mut Transaction<'_, Postgres>,
    tenant: Uuid,
) -> Result<usize, ApiError> {
    let count: i64 =
        sqlx::query_scalar("SELECT COUNT(*) FROM hash_list_entries WHERE tenant_id = $1")
            .bind(tenant)
            .fetch_one(&mut **tx)
            .await
            .map_err(|e| db(&e))?;
    Ok(usize::try_from(count).unwrap_or(usize::MAX))
}

/// Stores an entry and returns the entry that it replaces. The caller has the lock.
async fn put_in(
    tx: &mut Transaction<'_, Postgres>,
    tenant: Uuid,
    entry: &HashListEntry,
    created_by: Option<&str>,
    now: DateTime<Utc>,
) -> Result<Option<HashListEntry>, ApiError> {
    let source = text(&entry.source)?;
    let old = sqlx::query(
        "SELECT sha256, kind, source, expires_at, note FROM hash_list_entries
         WHERE tenant_id = $1 AND sha256 = $2 AND source = $3",
    )
    .bind(tenant)
    .bind(entry.sha256.as_str())
    .bind(&source)
    .fetch_optional(&mut **tx)
    .await
    .map_err(|e| db(&e))?
    .map(|row| entry_from_row(&row))
    .transpose()?;
    if old.as_ref() == Some(entry) {
        return Ok(old);
    }
    if old.is_none() && count_entries(tx, tenant).await? >= MAX_HASH_LIST_ENTRIES {
        sqlx::query("DELETE FROM hash_list_entries WHERE tenant_id = $1 AND expires_at <= $2")
            .bind(tenant)
            .bind(now)
            .execute(&mut **tx)
            .await
            .map_err(|e| db(&e))?;
        if count_entries(tx, tenant).await? >= MAX_HASH_LIST_ENTRIES {
            return Err(list_full());
        }
    }
    sqlx::query(
        "INSERT INTO hash_list_entries (tenant_id, sha256, source, kind, expires_at, note, created_by, created_at)
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8)
         ON CONFLICT (tenant_id, sha256, source) DO UPDATE SET kind = EXCLUDED.kind,
             expires_at = EXCLUDED.expires_at, note = EXCLUDED.note,
             created_by = EXCLUDED.created_by, created_at = EXCLUDED.created_at",
    )
    .bind(tenant)
    .bind(entry.sha256.as_str())
    .bind(source)
    .bind(text(&entry.kind)?)
    .bind(entry.expires_at)
    .bind(&entry.note)
    .bind(created_by)
    .bind(now)
    .execute(&mut **tx)
    .await
    .map_err(|e| db(&e))?;
    add_version(tx, tenant).await?;
    Ok(old)
}

/// Removes the entries of a hash. `source` limits the change to one source.
async fn remove_in(
    tx: &mut Transaction<'_, Postgres>,
    tenant: Uuid,
    sha256: &Sha256Hex,
    source: Option<ListSource>,
) -> Result<Vec<HashListEntry>, ApiError> {
    let removed = sqlx::query(
        "DELETE FROM hash_list_entries WHERE tenant_id = $1 AND sha256 = $2 AND ($3::text IS NULL OR source = $3)
         RETURNING sha256, kind, source, expires_at, note",
    )
    .bind(tenant)
    .bind(sha256.as_str())
    .bind(source.as_ref().map(text).transpose()?)
    .fetch_all(&mut **tx)
    .await
    .map_err(|e| db(&e))?
    .iter()
    .map(entry_from_row)
    .collect::<Result<Vec<_>, _>>()?;
    if !removed.is_empty() {
        add_version(tx, tenant).await?;
    }
    Ok(removed)
}

async fn apply_in(
    tx: &mut Transaction<'_, Postgres>,
    tenant: Uuid,
    sha256: &Sha256Hex,
    effect: &ListEffect,
    created_by: Option<&str>,
    now: DateTime<Utc>,
) -> Result<(), ApiError> {
    match effect {
        ListEffect::Set(entry) => {
            put_in(tx, tenant, entry, created_by, now).await?;
        }
        ListEffect::Remove => {
            remove_in(tx, tenant, sha256, Some(ListSource::Analysis)).await?;
        }
        ListEffect::Keep => {}
    }
    Ok(())
}

/// Changes the list after a report. A verdict of an administrator stays in effect.
pub(super) async fn apply_report_in(
    tx: &mut Transaction<'_, Postgres>,
    tenant: Uuid,
    sha256: &Sha256Hex,
    verdict: Verdict,
    now: DateTime<Utc>,
) -> Result<(), ApiError> {
    lock_list(tx, tenant).await?;
    let changed =
        sqlx::query("SELECT 1 FROM verdict_overrides WHERE tenant_id = $1 AND sha256 = $2")
            .bind(tenant)
            .bind(sha256.as_str())
            .fetch_optional(&mut **tx)
            .await
            .map_err(|e| db(&e))?
            .is_some();
    if changed {
        return Ok(());
    }
    let lookup: Option<String> = sqlx::query_scalar(
        "SELECT kind FROM hash_list_entries WHERE tenant_id = $1 AND sha256 = $2 AND source = $3",
    )
    .bind(tenant)
    .bind(sha256.as_str())
    .bind(text(&ListSource::Lookup)?)
    .fetch_optional(&mut **tx)
    .await
    .map_err(|e| db(&e))?;
    if let Some(kind) = lookup
        && replaces_lookup(verdict, parse(&kind)?)
    {
        remove_in(tx, tenant, sha256, Some(ListSource::Lookup)).await?;
    }
    let effect = report_effect(sha256, verdict, now);
    match apply_in(tx, tenant, sha256, &effect, None, now).await {
        // The report is more important than the entry, so a full list does not refuse it.
        Err(ApiError::Conflict(_)) => {
            warn_full(tenant, sha256);
            Ok(())
        }
        result => result,
    }
}

pub(super) async fn verdict_change_in(
    pool: &PgPool,
    tenant: Uuid,
    sha256: &Sha256Hex,
) -> Result<Option<VerdictOverride>, ApiError> {
    sqlx::query(
        "SELECT verdict, reason, changed_by, changed_at FROM verdict_overrides
         WHERE tenant_id = $1 AND sha256 = $2",
    )
    .bind(tenant)
    .bind(sha256.as_str())
    .fetch_optional(pool)
    .await
    .map_err(|e| db(&e))?
    .map(|row| {
        Ok(VerdictOverride {
            verdict: parse(&row.try_get::<String, _>("verdict").map_err(|e| db(&e))?)?,
            reason: row.try_get("reason").map_err(|e| db(&e))?,
            changed_by: row.try_get("changed_by").map_err(|e| db(&e))?,
            changed_at: row.try_get("changed_at").map_err(|e| db(&e))?,
        })
    })
    .transpose()
}

async fn override_in_postgres(
    pool: &PgPool,
    tenant: Uuid,
    change: VerdictChange<'_>,
    now: DateTime<Utc>,
) -> Result<Verdict, ApiError> {
    let mut tx = pool.begin().await.map_err(|e| db(&e))?;
    lock_list(&mut tx, tenant).await?;
    let (_, old) = latest_verdict_in(&mut *tx, tenant, change.sha256.as_str())
        .await?
        .ok_or_else(|| no_verdict(change.sha256))?;
    sqlx::query(
        "INSERT INTO verdict_overrides (tenant_id, sha256, verdict, reason, changed_by, changed_at)
         VALUES ($1, $2, $3, $4, $5, $6)
         ON CONFLICT (tenant_id, sha256) DO UPDATE SET verdict = EXCLUDED.verdict,
             reason = EXCLUDED.reason, changed_by = EXCLUDED.changed_by, changed_at = EXCLUDED.changed_at",
    )
    .bind(tenant)
    .bind(change.sha256.as_str())
    .bind(text(&change.verdict)?)
    .bind(change.reason)
    .bind(change.admin)
    .bind(now)
    .execute(&mut *tx)
    .await
    .map_err(|e| db(&e))?;
    let effect = override_effect(change.sha256, change.verdict);
    apply_in(
        &mut tx,
        tenant,
        change.sha256,
        &effect,
        Some(change.admin),
        now,
    )
    .await?;
    remove_in(&mut tx, tenant, change.sha256, Some(ListSource::Lookup)).await?;
    tx.commit().await.map_err(|e| db(&e))?;
    Ok(old)
}

/// Stores an entry of an administrator. Returns the administrator entry that it replaces.
///
/// # Errors
///
/// Returns [`ApiError::Conflict`] when the list is full and [`ApiError::Internal`] when the
/// store fails.
pub(crate) async fn put_entry(
    store: &DeviceStore,
    tenant: Uuid,
    entry: &HashListEntry,
    admin: &str,
    now: DateTime<Utc>,
) -> Result<Option<HashListEntry>, ApiError> {
    match store {
        DeviceStore::Postgres(pool) => {
            let mut tx = pool.begin().await.map_err(|e| db(&e))?;
            lock_list(&mut tx, tenant).await?;
            let old = put_in(&mut tx, tenant, entry, Some(admin), now).await?;
            tx.commit().await.map_err(|e| db(&e))?;
            Ok(old)
        }
        DeviceStore::Memory(mem) => {
            let mut guard = mem.write().await;
            let lists = guard.deep_scan.lists.tenants.entry(tenant).or_default();
            lists.put(entry, Some(admin), now)
        }
    }
}

/// Removes all entries of a hash, also the entry from an analysis. Returns the removed entries.
///
/// # Errors
///
/// Returns [`ApiError::Internal`] when the store fails.
pub(crate) async fn delete_entry(
    store: &DeviceStore,
    tenant: Uuid,
    sha256: &Sha256Hex,
) -> Result<Vec<HashListEntry>, ApiError> {
    match store {
        DeviceStore::Postgres(pool) => {
            let mut tx = pool.begin().await.map_err(|e| db(&e))?;
            lock_list(&mut tx, tenant).await?;
            let removed = remove_in(&mut tx, tenant, sha256, None).await?;
            tx.commit().await.map_err(|e| db(&e))?;
            Ok(removed)
        }
        DeviceStore::Memory(mem) => {
            let mut guard = mem.write().await;
            let lists = guard.deep_scan.lists.tenants.entry(tenant).or_default();
            Ok(lists.remove(
                sha256,
                &[ListSource::Admin, ListSource::Analysis, ListSource::Lookup],
            ))
        }
    }
}

/// Lists all entries of a tenant, newest first. The list has expired entries too.
///
/// # Errors
///
/// Returns [`ApiError::Internal`] when the store fails.
pub(crate) async fn list_entries(
    store: &DeviceStore,
    tenant: Uuid,
) -> Result<Vec<ListedEntry>, ApiError> {
    match store {
        DeviceStore::Postgres(pool) => sqlx::query(
            "SELECT sha256, kind, source, expires_at, note, created_by, created_at FROM hash_list_entries
             WHERE tenant_id = $1 ORDER BY created_at DESC, sha256, source",
        )
        .bind(tenant)
        .fetch_all(pool)
        .await
        .map_err(|e| db(&e))?
        .iter()
        .map(|row| {
            Ok(ListedEntry {
                entry: entry_from_row(row)?,
                created_by: row.try_get("created_by").map_err(|e| db(&e))?,
                created_at: row.try_get("created_at").map_err(|e| db(&e))?,
            })
        })
        .collect(),
        DeviceStore::Memory(mem) => {
            let guard = mem.read().await;
            let mut entries: Vec<ListedEntry> = guard
                .deep_scan
                .lists
                .tenants
                .get(&tenant)
                .map_or_else(Vec::new, |lists| lists.entries.values().cloned().collect());
            entries.sort_by(|a, b| {
                b.created_at
                    .cmp(&a.created_at)
                    .then_with(|| a.entry.sha256.as_str().cmp(b.entry.sha256.as_str()))
            });
            Ok(entries)
        }
    }
}

/// Returns the version of the list of a tenant. A tenant that never had an entry has version 0.
///
/// # Errors
///
/// Returns [`ApiError::Internal`] when the store fails.
pub(crate) async fn list_version(store: &DeviceStore, tenant: Uuid) -> Result<u64, ApiError> {
    match store {
        DeviceStore::Postgres(pool) => {
            let version: Option<i64> =
                sqlx::query_scalar("SELECT version FROM hash_list_versions WHERE tenant_id = $1")
                    .bind(tenant)
                    .fetch_optional(pool)
                    .await
                    .map_err(|e| db(&e))?;
            Ok(version.map_or(0, to_u64))
        }
        DeviceStore::Memory(mem) => Ok(mem
            .read()
            .await
            .deep_scan
            .lists
            .tenants
            .get(&tenant)
            .map_or(0, |lists| lists.version)),
    }
}

/// Makes the list document for the agents of a tenant.
///
/// # Errors
///
/// Returns [`ApiError::Internal`] when the store fails.
pub(crate) async fn list_document(
    store: &DeviceStore,
    tenant: Uuid,
    now: DateTime<Utc>,
) -> Result<HashListPayload, ApiError> {
    match store {
        DeviceStore::Postgres(pool) => {
            let mut tx = pool.begin().await.map_err(|e| db(&e))?;
            // The lock keeps the version and the entries together.
            let version: Option<i64> = sqlx::query_scalar(
                "SELECT version FROM hash_list_versions WHERE tenant_id = $1 FOR SHARE",
            )
            .bind(tenant)
            .fetch_optional(&mut *tx)
            .await
            .map_err(|e| db(&e))?;
            let entries = sqlx::query(
                "SELECT sha256, kind, source, expires_at, note FROM hash_list_entries WHERE tenant_id = $1",
            )
            .bind(tenant)
            .fetch_all(&mut *tx)
            .await
            .map_err(|e| db(&e))?
            .iter()
            .map(entry_from_row)
            .collect::<Result<Vec<_>, _>>()?;
            tx.commit().await.map_err(|e| db(&e))?;
            Ok(payload(
                tenant,
                version.map_or(0, to_u64),
                live(entries.into_iter(), now),
                now,
            ))
        }
        DeviceStore::Memory(mem) => {
            let guard = mem.read().await;
            let Some(lists) = guard.deep_scan.lists.tenants.get(&tenant) else {
                return Ok(payload(tenant, 0, Vec::new(), now));
            };
            let entries = lists.entries.values().map(|listed| listed.entry.clone());
            Ok(payload(tenant, lists.version, live(entries, now), now))
        }
    }
}

/// Changes the verdict of a hash for one tenant and returns the verdict before the change.
///
/// # Errors
///
/// Returns [`ApiError::NotFound`] when the tenant has no report for the hash,
/// [`ApiError::Conflict`] when the list is full and [`ApiError::Internal`] when the store fails.
pub(crate) async fn override_verdict(
    store: &DeviceStore,
    tenant: Uuid,
    change: VerdictChange<'_>,
    now: DateTime<Utc>,
) -> Result<Verdict, ApiError> {
    match store {
        DeviceStore::Postgres(pool) => override_in_postgres(pool, tenant, change, now).await,
        DeviceStore::Memory(mem) => {
            let mut guard = mem.write().await;
            let (_, old) = guard
                .deep_scan
                .latest_verdict(tenant, change.sha256)
                .ok_or_else(|| no_verdict(change.sha256))?;
            guard
                .deep_scan
                .lists
                .override_verdict(tenant, change, now)?;
            Ok(old)
        }
    }
}

/// Stores what a public source knows about a hash. Returns `false` when the tenant has a result
/// of an analysis, because that result comes first.
///
/// # Errors
///
/// Returns [`ApiError::Conflict`] when there is no space for the entry and [`ApiError::Internal`] when the
/// store fails.
pub(crate) async fn add_lookup_entry(
    store: &DeviceStore,
    tenant: Uuid,
    sha256: &Sha256Hex,
    hit: &Hit,
    now: DateTime<Utc>,
) -> Result<bool, ApiError> {
    let entry = HashListEntry {
        sha256: sha256.clone(),
        kind: hit.kind,
        source: ListSource::Lookup,
        expires_at: Some(now + Duration::days(LOOKUP_DAYS)),
        note: Some(hit.note.clone()),
    };
    match store {
        DeviceStore::Postgres(pool) => {
            let mut tx = pool.begin().await.map_err(|e| db(&e))?;
            lock_list(&mut tx, tenant).await?;
            if latest_verdict_in(&mut *tx, tenant, sha256.as_str())
                .await?
                .is_some()
            {
                return Ok(false);
            }
            require_lookup_space(&mut tx, tenant, sha256, now).await?;
            put_in(&mut tx, tenant, &entry, None, now).await?;
            tx.commit().await.map_err(|e| db(&e))?;
        }
        DeviceStore::Memory(mem) => {
            let mut guard = mem.write().await;
            if guard.deep_scan.latest_verdict(tenant, sha256).is_some() {
                return Ok(false);
            }
            let lists = guard.deep_scan.lists.tenants.entry(tenant).or_default();
            let others = lists.entries.iter().filter(|((hash, source), listed)| {
                *source == ListSource::Lookup
                    && hash != sha256.as_str()
                    && is_live(&listed.entry, now)
            });
            if others.count() >= MAX_LOOKUP_ENTRIES {
                return Err(lookups_full());
            }
            lists.put(&entry, None, now)?;
        }
    }
    Ok(true)
}

/// Returns the effect of the live entry of a hash from one source.
///
/// # Errors
///
/// Returns [`ApiError::Internal`] when the store fails.
pub(crate) async fn entry_kind(
    store: &DeviceStore,
    tenant: Uuid,
    sha256: &Sha256Hex,
    source: ListSource,
    now: DateTime<Utc>,
) -> Result<Option<ListKind>, ApiError> {
    let entry = match store {
        DeviceStore::Postgres(pool) => sqlx::query(
            "SELECT sha256, kind, source, expires_at, note FROM hash_list_entries
             WHERE tenant_id = $1 AND sha256 = $2 AND source = $3",
        )
        .bind(tenant)
        .bind(sha256.as_str())
        .bind(text(&source)?)
        .fetch_optional(pool)
        .await
        .map_err(|e| db(&e))?
        .map(|row| entry_from_row(&row))
        .transpose()?,
        DeviceStore::Memory(mem) => {
            let key = (sha256.as_str().to_owned(), source);
            let guard = mem.read().await;
            let lists = guard.deep_scan.lists.tenants.get(&tenant);
            lists
                .and_then(|lists| lists.entries.get(&key))
                .map(|listed| listed.entry.clone())
        }
    };
    Ok(entry
        .filter(|entry| is_live(entry, now))
        .map(|entry| entry.kind))
}
