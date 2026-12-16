//! Durable queue for device reports that a sync attempt could not deliver (`#61`).
//!
//! The queue is used on Windows only. When the management server is unreachable, the
//! agent keeps a compact copy of the state it observed. The queue lives in
//! `report-queue.json` next to the agent state file and is separate from the verified
//! policy state.
//!
//! The queue belongs to one device and one manager. Reports for another device or
//! manager are never sent: they are dropped and counted as lost when the scope changes.
//!
//! The queue keeps at most [`MAX_QUEUED_REPORTS`] reports and [`MAX_QUEUE_BYTES`]
//! bytes, and it drops reports older than [`MAX_REPORT_AGE`]. Age is enforced before
//! every delivery attempt. Every loss is counted, and the count is sent with each new
//! report and shown in the status view. Delivery retries with exponential backoff. The
//! queue accepts only acknowledgements for reports that were sent in the same batch.

use std::future::Future;
use std::io::Write as _;
use std::path::{Path, PathBuf};

use chrono::{DateTime, Duration, Utc};
use serde::{Deserialize, Serialize};
use uuid::Uuid;
use zorva_core::device_report::{
    DeviceReport, DeviceReportAck, DeviceReportBatch, MAX_REPORT_BATCH, ReportAck,
};
use zorva_core::{DeviceId, DeviceStatus, Platform};
use zorva_ipc::windows_status::ReportQueueStatus;

use crate::{ClientCertBundle, ServiceState, device_http_client};

/// File name of the queue, placed beside the agent state file.
pub(crate) const QUEUE_FILE_NAME: &str = "report-queue.json";
/// Schema version written by this build. Files without a version are version 1.
pub(crate) const QUEUE_SCHEMA_VERSION: u32 = 1;
/// Maximum number of queued reports.
pub(crate) const MAX_QUEUED_REPORTS: usize = 96;
/// Maximum encoded size of the queued reports.
pub(crate) const MAX_QUEUE_BYTES: usize = 512 * 1024;
/// Reports observed longer ago than this are dropped.
pub(crate) const MAX_REPORT_AGE: Duration = Duration::days(7);
const BACKOFF_BASE: Duration = Duration::seconds(60);
const BACKOFF_CAP: Duration = Duration::seconds(3600);

/// Serializes queue access within this process.
static QUEUE_LOCK: tokio::sync::Mutex<PendingLosses> =
    tokio::sync::Mutex::const_new(PendingLosses(std::collections::BTreeMap::new()));

/// Counts enqueue failures while the data directory is unavailable. Successful writes
/// fold this count into the durable total without counting the old queue a second time.
struct PendingLosses(std::collections::BTreeMap<PathBuf, u64>);

impl PendingLosses {
    fn count(&self, path: &Path) -> u64 {
        self.0.get(path).copied().unwrap_or_default()
    }

    fn save(&mut self, path: &Path, queue: &mut ReportQueue) -> Result<(), QueueError> {
        queue.dropped_total = queue.dropped_total.saturating_add(self.count(path));
        queue.save(path)?;
        self.0.remove(path);
        Ok(())
    }
}

/// Errors that stop a queue operation. The file is never overwritten after one of these.
#[derive(Debug, thiserror::Error)]
pub(crate) enum QueueError {
    /// Reading or writing the queue file failed.
    #[error("report queue I/O failed: {0}")]
    Io(#[from] std::io::Error),
    /// The file was written by a newer agent. This build does not change it.
    #[error("report queue schema {found} is newer than supported schema {QUEUE_SCHEMA_VERSION}")]
    UnsupportedVersion {
        /// Version stored in the file.
        found: u32,
    },
}

/// Why a batch was not acknowledged.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum DeliveryError {
    /// The network, the server or the device identity is not accepted right now. The
    /// reports stay queued and the next attempt waits longer. An older server that lacks
    /// the endpoint (404) also keeps the reports.
    Retry,
    /// The server rejected the batch as invalid. Retrying cannot help, so the reports are
    /// dropped and counted.
    Rejected,
}

/// Result of one delivery attempt.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub(crate) struct DeliveryReport {
    /// Reports the server acknowledged.
    pub(crate) delivered: usize,
    /// Reports dropped because the server rejected them.
    pub(crate) discarded: usize,
}

/// The device and manager that a queue belongs to.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct QueueScope {
    device_id: DeviceId,
    manager: String,
}

impl QueueScope {
    /// Scope for one device and one manager URL. A trailing slash does not change the scope.
    pub(crate) fn new(device_id: DeviceId, manager: &str) -> Self {
        Self {
            device_id,
            manager: manager.trim_end_matches('/').to_owned(),
        }
    }
}

/// Queue contents as stored in `report-queue.json`.
#[derive(Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct ReportQueue {
    #[serde(default)]
    version: u32,
    /// Device and manager that the queued reports belong to. Missing in older files.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    scope: Option<QueueScope>,
    /// Queued reports, oldest device observation first.
    #[serde(default)]
    reports: Vec<DeviceReport>,
    /// Reports dropped by the bounds, by a scope change, or rejected by the server.
    #[serde(default)]
    dropped_total: u64,
    #[serde(default)]
    failed_attempts: u32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    next_attempt_at: Option<DateTime<Utc>>,
}

/// Path of the queue for an agent state file.
pub(crate) fn queue_path(state_path: &Path) -> PathBuf {
    state_path.with_file_name(QUEUE_FILE_NAME)
}

/// Whether the report queue is used for this platform. Only Windows devices queue reports.
pub(crate) fn queues_for(platform: Platform) -> bool {
    platform == Platform::Windows
}

/// Maps an HTTP status from the report endpoint to a delivery outcome.
///
/// Unauthorized, forbidden, not found (an older server without the endpoint), timeouts,
/// rate limits and server errors keep the reports. Other client errors reject the batch.
pub(crate) fn delivery_error_for_status(code: u16) -> DeliveryError {
    match code {
        401 | 403 | 404 | 408 | 429 => DeliveryError::Retry,
        400..=499 => DeliveryError::Rejected,
        _ => DeliveryError::Retry,
    }
}

impl ReportQueue {
    /// Number of queued reports.
    #[cfg(test)]
    pub(crate) fn len(&self) -> usize {
        self.reports.len()
    }

    /// Whether no report is queued.
    pub(crate) fn is_empty(&self) -> bool {
        self.reports.is_empty()
    }

    /// Reports dropped since the queue was created.
    #[cfg(test)]
    pub(crate) fn dropped_total(&self) -> u64 {
        self.dropped_total
    }

    /// Binds the queue to a scope. Reports from another device or manager are dropped and
    /// counted, so they can never be sent to the new scope.
    pub(crate) fn bind(&mut self, scope: &QueueScope) {
        if self.scope.as_ref() == Some(scope) {
            return;
        }
        self.lose(self.reports.len());
        self.reports.clear();
        self.scope = Some(scope.clone());
        self.failed_attempts = 0;
        self.next_attempt_at = None;
    }

    /// Queues a report for the scope unless the same report ID is already queued.
    ///
    /// The report records how many reports the queue had already dropped. The bounds run
    /// after insertion, so the newest reports are kept.
    pub(crate) fn push(
        &mut self,
        scope: &QueueScope,
        mut report: DeviceReport,
        now: DateTime<Utc>,
    ) -> bool {
        self.bind(scope);
        if self
            .reports
            .iter()
            .any(|queued| queued.report_id == report.report_id)
        {
            return false;
        }
        report.dropped_before = report.dropped_before.saturating_add(self.dropped_total);
        let position = self
            .reports
            .partition_point(|queued| queued.observed_at <= report.observed_at);
        self.reports.insert(position, report);
        self.enforce_bounds(now);
        true
    }

    /// Drops every report older than [`MAX_REPORT_AGE`]. Runs before every delivery attempt,
    /// so an old report is not sent even when nothing new was queued.
    pub(crate) fn prune_expired(&mut self, now: DateTime<Utc>) {
        let cutoff = now - MAX_REPORT_AGE;
        let before = self.reports.len();
        self.reports.retain(|report| report.observed_at >= cutoff);
        self.lose(before - self.reports.len());
    }

    fn enforce_bounds(&mut self, now: DateTime<Utc>) {
        self.prune_expired(now);
        while !self.reports.is_empty()
            && (self.reports.len() > MAX_QUEUED_REPORTS || self.encoded_bytes() > MAX_QUEUE_BYTES)
        {
            self.reports.remove(0);
            self.lose(1);
        }
    }

    fn lose(&mut self, count: usize) {
        let count = u64::try_from(count).unwrap_or(u64::MAX);
        self.dropped_total = self.dropped_total.saturating_add(count);
    }

    fn encoded_bytes(&self) -> usize {
        serde_json::to_vec(self).map_or(usize::MAX, |bytes| bytes.len())
    }

    /// Whether a delivery attempt may run now.
    pub(crate) fn is_due(&self, now: DateTime<Utc>) -> bool {
        self.next_attempt_at.is_none_or(|next| next <= now)
    }

    /// The oldest reports, at most one batch.
    pub(crate) fn next_batch(&self) -> Vec<DeviceReport> {
        self.reports
            .iter()
            .take(MAX_REPORT_BATCH)
            .cloned()
            .collect()
    }

    /// Removes the reports that were sent in the batch and that the server acknowledged.
    ///
    /// An acknowledgement for a report that was not in the batch is ignored. Every
    /// outcome (applied, recorded or duplicate) removes the report. Returns the number of
    /// reports removed.
    pub(crate) fn acknowledge(&mut self, sent: &[Uuid], acks: &[ReportAck]) -> usize {
        let before = self.reports.len();
        self.reports.retain(|report| {
            !(sent.contains(&report.report_id)
                && acks.iter().any(|ack| ack.report_id == report.report_id))
        });
        let removed = before - self.reports.len();
        if removed > 0 {
            self.failed_attempts = 0;
            self.next_attempt_at = None;
        }
        removed
    }

    /// Records a failed attempt. The next attempt waits 60 seconds, then doubles, up to one hour.
    pub(crate) fn record_failure(&mut self, now: DateTime<Utc>) {
        self.failed_attempts = self.failed_attempts.saturating_add(1);
        let exponent = (self.failed_attempts - 1).min(16);
        let delay = BACKOFF_BASE * 2_i32.pow(exponent);
        self.next_attempt_at = Some(now + delay.min(BACKOFF_CAP));
    }

    /// Drops the given reports after the server rejected them, and counts the loss.
    pub(crate) fn discard(&mut self, ids: &[Uuid]) -> usize {
        let before = self.reports.len();
        self.reports
            .retain(|report| !ids.contains(&report.report_id));
        let removed = before - self.reports.len();
        self.lose(removed);
        self.failed_attempts = 0;
        self.next_attempt_at = None;
        removed
    }

    /// Status for the local status view.
    pub(crate) fn status(&self) -> ReportQueueStatus {
        ReportQueueStatus {
            queued: u64::try_from(self.reports.len()).unwrap_or(u64::MAX),
            dropped_total: self.dropped_total,
            oldest_observed_at: self.reports.first().map(|report| report.observed_at),
            next_attempt_at: self.next_attempt_at,
        }
    }

    /// Reads the queue. A missing file is an empty queue. A file that cannot be parsed is
    /// moved to `report-queue.corrupt` and the queue starts empty.
    ///
    /// # Errors
    ///
    /// Returns [`QueueError::UnsupportedVersion`] for a newer schema, and [`QueueError::Io`]
    /// when the file cannot be read or moved.
    pub(crate) fn load(path: &Path) -> Result<Self, QueueError> {
        let raw = match std::fs::read(path) {
            Ok(raw) => raw,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                return Ok(Self::default());
            }
            Err(error) => return Err(error.into()),
        };
        let queue: Self = match serde_json::from_slice(&raw) {
            Ok(queue) => queue,
            Err(error) => {
                tracing::warn!(%error, "report queue is unreadable; keeping it as a .corrupt file");
                std::fs::rename(path, path.with_extension("corrupt"))?;
                return Ok(Self::default());
            }
        };
        if queue.version > QUEUE_SCHEMA_VERSION {
            return Err(QueueError::UnsupportedVersion {
                found: queue.version,
            });
        }
        Ok(queue)
    }

    /// Writes the queue atomically: a temporary file is synced and renamed over the old file.
    ///
    /// # Errors
    ///
    /// Returns [`QueueError::Io`] when the directory, the temporary file or the rename fails.
    pub(crate) fn save(&mut self, path: &Path) -> Result<(), QueueError> {
        self.version = QUEUE_SCHEMA_VERSION;
        let parent = path
            .parent()
            .filter(|parent| !parent.as_os_str().is_empty())
            .unwrap_or_else(|| Path::new("."));
        std::fs::create_dir_all(parent)?;
        // Include metadata and backoff fields in the file budget as well.
        while !self.reports.is_empty() && self.encoded_bytes() > MAX_QUEUE_BYTES {
            self.reports.remove(0);
            self.lose(1);
        }
        let bytes = serde_json::to_vec(self).map_err(std::io::Error::other)?;
        let mut temp = tempfile::NamedTempFile::new_in(parent)?;
        temp.write_all(&bytes)?;
        temp.as_file().sync_all()?;
        temp.persist(path).map_err(|error| error.error)?;
        Ok(())
    }
}

/// Builds a compact report from an undelivered status and queues it for the scope.
///
/// # Errors
///
/// Returns [`QueueError`] when the queue file cannot be read or written.
pub(crate) async fn enqueue_status(
    path: &Path,
    scope: &QueueScope,
    status: &DeviceStatus,
    now: DateTime<Utc>,
) -> Result<(), QueueError> {
    let mut pending = QUEUE_LOCK.lock().await;
    let outcome = ReportQueue::load(path).and_then(|mut queue| {
        queue.push(
            scope,
            DeviceReport::from_status(Uuid::new_v4(), status, pending.count(path)),
            now,
        );
        pending.save(path, &mut queue)
    });
    if outcome.is_err() {
        let count = pending.0.entry(path.to_owned()).or_default();
        *count = count.saturating_add(1);
    }
    outcome
}

/// Sends the oldest queued reports once, if the backoff allows it.
///
/// The queue is first bound to `scope`, and expired reports are dropped. `send` receives
/// one batch and returns the server acknowledgement. Only acknowledgements for the sent
/// reports remove reports. A retryable failure extends the backoff, and a rejected batch
/// is dropped and counted.
///
/// # Errors
///
/// Returns [`QueueError`] when the queue file cannot be read or written.
pub(crate) async fn deliver_batch<F, Fut>(
    path: &Path,
    scope: &QueueScope,
    now: DateTime<Utc>,
    send: F,
) -> Result<DeliveryReport, QueueError>
where
    F: FnOnce(DeviceReportBatch) -> Fut,
    Fut: Future<Output = Result<DeviceReportAck, DeliveryError>>,
{
    // A slow or unreachable server must not block the local status pipe or new observations.
    static DELIVERY: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());
    let _delivery = DELIVERY.lock().await;
    let reports = {
        let mut pending = QUEUE_LOCK.lock().await;
        if !path.exists() {
            return Ok(DeliveryReport::default());
        }
        let mut queue = ReportQueue::load(path)?;
        queue.bind(scope);
        queue.prune_expired(now);
        pending.save(path, &mut queue)?;
        if queue.is_empty() || !queue.is_due(now) {
            return Ok(DeliveryReport::default());
        }
        queue.next_batch()
    };
    let batch_ids: Vec<Uuid> = reports.iter().map(|report| report.report_id).collect();
    let reply = send(DeviceReportBatch {
        device_id: scope.device_id,
        reports,
    })
    .await;
    let mut pending = QUEUE_LOCK.lock().await;
    let mut queue = ReportQueue::load(path)?;
    if queue.scope.as_ref() != Some(scope) {
        return Ok(DeliveryReport::default());
    }
    let result = match reply {
        Ok(ack) => {
            let delivered = queue.acknowledge(&batch_ids, &ack.acks);
            if delivered == 0 {
                queue.record_failure(now);
            }
            DeliveryReport {
                delivered,
                discarded: 0,
            }
        }
        Err(DeliveryError::Retry) => {
            queue.record_failure(now);
            DeliveryReport::default()
        }
        Err(DeliveryError::Rejected) => {
            tracing::warn!("server rejected a queued report batch; dropping it");
            DeliveryReport {
                delivered: 0,
                discarded: queue.discard(&batch_ids),
            }
        }
    };

    pending.save(path, &mut queue)?;
    Ok(result)
}

/// Queues the state of a failed sync attempt for Windows devices.
///
/// Does nothing on other platforms and when no state file is configured.
pub(crate) async fn record_undelivered(
    state_path: Option<&Path>,
    platform: Platform,
    manager: &str,
    device_id: DeviceId,
    status: &DeviceStatus,
) {
    let Some(state_path) = state_path.filter(|_| queues_for(platform)) else {
        return;
    };
    let scope = QueueScope::new(device_id, manager);
    if let Err(error) = enqueue_status(&queue_path(state_path), &scope, status, Utc::now()).await {
        tracing::warn!(%error, "could not queue an undelivered device report");
    }
}

/// Status of the queue for the local status view. A missing queue reports nothing queued.
/// An unreadable queue is logged and reported as empty.
pub(crate) async fn status_for(state_path: Option<&Path>) -> ReportQueueStatus {
    let Some(state_path) = state_path else {
        return ReportQueueStatus::default();
    };
    let pending = QUEUE_LOCK.lock().await;
    let mut status = match ReportQueue::load(&queue_path(state_path)) {
        Ok(queue) => queue.status(),
        Err(error) => {
            tracing::warn!(%error, "could not read the device report queue");
            ReportQueueStatus::default()
        }
    };
    status.dropped_total = status
        .dropped_total
        .saturating_add(pending.count(&queue_path(state_path)));
    status
}

/// Delivers queued reports for the device and manager, if any are due.
pub(crate) async fn deliver_pending_reports(
    state: &ServiceState,
    api_url: &str,
    device_id: DeviceId,
    platform: Platform,
    certificate: &ClientCertBundle,
) {
    let Some(state_path) = state.state_path.as_deref().filter(|_| queues_for(platform)) else {
        return;
    };
    let path = queue_path(state_path);
    let scope = QueueScope::new(device_id, api_url);
    let result = deliver_batch(&path, &scope, Utc::now(), |batch| {
        send_batch(state, api_url, certificate, batch)
    })
    .await;
    match result {
        Ok(report) if report.discarded > 0 => {
            tracing::warn!(
                discarded = report.discarded,
                "dropped rejected device reports"
            );
        }
        Ok(_) => {}
        Err(error) => tracing::warn!(%error, "could not deliver queued device reports"),
    }
}

async fn send_batch(
    state: &ServiceState,
    api_url: &str,
    certificate: &ClientCertBundle,
    batch: DeviceReportBatch,
) -> Result<DeviceReportAck, DeliveryError> {
    let http = device_http_client(state, Some(certificate))
        .await
        .map_err(|_| DeliveryError::Retry)?;
    let response = http
        .post(format!("{api_url}/api/v1/reports"))
        .json(&batch)
        .send()
        .await
        .map_err(|_| DeliveryError::Retry)?;
    let status = response.status();
    if status.is_success() {
        return response
            .json::<DeviceReportAck>()
            .await
            .map_err(|_| DeliveryError::Retry);
    }
    Err(delivery_error_for_status(status.as_u16()))
}

#[cfg(test)]
mod tests {
    use super::*;
    use chrono::TimeZone as _;
    use zorva_core::DeviceState;
    use zorva_core::device_report::ReportOutcome;

    fn now() -> DateTime<Utc> {
        Utc.with_ymd_and_hms(2026, 12, 16, 12, 0, 0).unwrap()
    }

    fn device(seed: u128) -> DeviceId {
        DeviceId::from_uuid(Uuid::from_u128(seed))
    }

    fn scope() -> QueueScope {
        QueueScope::new(device(900), "https://manager.example")
    }

    fn report(seed: u128, observed: DateTime<Utc>) -> DeviceReport {
        DeviceReport {
            report_id: Uuid::from_u128(seed),
            observed_at: observed,
            state: DeviceState::AtRisk,
            compliant: false,
            applied_policy_sequence: Some(3),
            check_results_complete: Some(true),
            check_policy_fingerprint: Some("sha256:test".to_owned()),
            check_results: Vec::new(),
            dropped_before: 0,
        }
    }

    fn ack(id: u128, outcome: ReportOutcome) -> ReportAck {
        ReportAck {
            report_id: Uuid::from_u128(id),
            outcome,
        }
    }

    fn ids(queue: &ReportQueue) -> Vec<u128> {
        queue
            .reports
            .iter()
            .map(|r| r.report_id.as_u128())
            .collect()
    }

    fn sent(seeds: &[u128]) -> Vec<Uuid> {
        seeds.iter().map(|seed| Uuid::from_u128(*seed)).collect()
    }

    /// Runs one future on a small runtime, for the synchronous tests below.
    fn block_on<T>(future: impl Future<Output = T>) -> T {
        tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap()
            .block_on(future)
    }

    #[test]
    fn queued_reports_survive_a_restart() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join(QUEUE_FILE_NAME);
        let mut queue = ReportQueue::default();
        queue.push(&scope(), report(1, now() - Duration::hours(2)), now());
        queue.push(&scope(), report(2, now() - Duration::hours(1)), now());
        queue.save(&path).unwrap();

        // A new process reads the file after a reboot.
        let reloaded = ReportQueue::load(&path).unwrap();
        assert_eq!(ids(&reloaded), vec![1, 2]);
        assert_eq!(reloaded.dropped_total(), 0);
        assert_eq!(reloaded.scope, Some(scope()));
    }

    #[test]
    fn duplicate_report_ids_are_queued_once() {
        let mut queue = ReportQueue::default();
        assert!(queue.push(&scope(), report(7, now()), now()));
        assert!(!queue.push(&scope(), report(7, now()), now()));
        assert_eq!(queue.len(), 1);
    }

    #[test]
    fn out_of_order_observations_are_kept_oldest_first() {
        let mut queue = ReportQueue::default();
        queue.push(&scope(), report(3, now() - Duration::hours(1)), now());
        queue.push(&scope(), report(1, now() - Duration::hours(3)), now());
        queue.push(&scope(), report(2, now() - Duration::hours(2)), now());
        assert_eq!(ids(&queue), vec![1, 2, 3]);
    }

    #[test]
    fn reports_older_than_seven_days_are_dropped_on_enqueue_and_counted() {
        let mut queue = ReportQueue::default();
        queue.push(&scope(), report(1, now() - Duration::days(8)), now());
        queue.push(&scope(), report(2, now() - Duration::days(1)), now());
        assert_eq!(ids(&queue), vec![2]);
        assert_eq!(queue.dropped_total(), 1);
    }

    #[test]
    fn expired_reports_are_dropped_before_delivery_even_without_a_new_report() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join(QUEUE_FILE_NAME);
        let mut queue = ReportQueue::default();
        queue.push(&scope(), report(1, now() - Duration::hours(1)), now());
        queue.save(&path).unwrap();

        // Eight days later the device attempts delivery. Nothing new was queued.
        let later = now() + Duration::days(8);
        let mut calls = 0;
        let result = block_on(deliver_batch(&path, &scope(), later, |_| {
            calls += 1;
            async { Ok(DeviceReportAck { acks: Vec::new() }) }
        }))
        .unwrap();
        assert_eq!(calls, 0, "an expired report is never sent");
        assert_eq!(result, DeliveryReport::default());
        let stored = ReportQueue::load(&path).unwrap();
        assert!(stored.is_empty());
        assert_eq!(stored.dropped_total(), 1);
    }

    #[test]
    fn count_bound_drops_the_oldest_reports_and_counts_each_loss() {
        let mut queue = ReportQueue::default();
        let total = MAX_QUEUED_REPORTS + 5;
        for seed in 0..total {
            let observed = now() - Duration::minutes(i64::try_from(total - seed).unwrap());
            queue.push(
                &scope(),
                report(u128::try_from(seed).unwrap() + 1, observed),
                now(),
            );
        }
        assert_eq!(queue.len(), MAX_QUEUED_REPORTS);
        assert_eq!(queue.dropped_total(), 5);
        // The five oldest observations were dropped, so the first remaining one is report 6.
        assert_eq!(ids(&queue)[0], 6);
    }

    #[test]
    fn size_bound_drops_the_oldest_reports_until_the_queue_fits() {
        let mut queue = ReportQueue::default();
        let mut large = report(0, now());
        large.check_results = vec![zorva_core::CheckResult {
            check_id: zorva_core::CheckId::parse("windows.firewall.enabled").unwrap(),
            status: zorva_core::CheckStatus::Fail,
            mode: zorva_core::CheckMode::Report,
            enforcement: zorva_core::EnforcementOutcome::NotAttempted,
            summary: "x".repeat(16 * 1024),
            details: None,
            remediation_hint: None,
            evaluated_at: now(),
            duration_ms: 1,
        }];
        for seed in 1..=60_u128 {
            let mut item = large.clone();
            item.report_id = Uuid::from_u128(seed);
            item.observed_at = now() - Duration::minutes(i64::try_from(61 - seed).unwrap());
            queue.push(&scope(), item, now());
        }
        assert!(queue.encoded_bytes() <= MAX_QUEUE_BYTES);
        assert!(queue.dropped_total() > 0);
        assert_eq!(
            queue.len() as u64 + queue.dropped_total(),
            60,
            "every report is either queued or counted as lost"
        );
    }

    #[test]
    fn each_new_report_records_the_losses_before_it() {
        let mut queue = ReportQueue::default();
        queue.push(&scope(), report(1, now() - Duration::days(9)), now());
        queue.push(&scope(), report(2, now() - Duration::hours(1)), now());
        assert_eq!(queue.reports[0].dropped_before, 1);
    }

    #[test]
    fn batches_are_capped_and_oldest_first() {
        let mut queue = ReportQueue::default();
        for seed in 1..=40_u128 {
            queue.push(
                &scope(),
                report(
                    seed,
                    now() - Duration::minutes(i64::try_from(41 - seed).unwrap()),
                ),
                now(),
            );
        }
        let batch = queue.next_batch();
        assert_eq!(batch.len(), MAX_REPORT_BATCH);
        assert_eq!(batch[0].report_id.as_u128(), 1);
    }

    #[test]
    fn only_acknowledgements_for_sent_reports_remove_reports() {
        let mut queue = ReportQueue::default();
        for seed in 1..=3_u128 {
            queue.push(
                &scope(),
                report(
                    seed,
                    now() - Duration::minutes(i64::try_from(4 - seed).unwrap()),
                ),
                now(),
            );
        }
        // Reports 1 and 2 were sent. The server acknowledges 1, and it also names 9, which
        // was never sent. Report 2 stays queued.
        let removed = queue.acknowledge(
            &sent(&[1, 2]),
            &[
                ack(1, ReportOutcome::Applied),
                ack(9, ReportOutcome::Applied),
            ],
        );
        assert_eq!(removed, 1);
        assert_eq!(ids(&queue), vec![2, 3]);
    }

    #[test]
    fn every_acknowledged_outcome_removes_its_report() {
        let mut queue = ReportQueue::default();
        for seed in 1..=4_u128 {
            queue.push(
                &scope(),
                report(
                    seed,
                    now() - Duration::minutes(i64::try_from(seed).unwrap()),
                ),
                now(),
            );
        }
        let removed = queue.acknowledge(
            &sent(&[1, 2, 3]),
            &[
                ack(1, ReportOutcome::Applied),
                ack(2, ReportOutcome::Recorded),
                ack(3, ReportOutcome::Duplicate),
            ],
        );
        assert_eq!(removed, 3);
        assert_eq!(ids(&queue), vec![4]);
    }

    #[test]
    fn failures_back_off_exponentially_up_to_one_hour_and_success_resets_it() {
        let mut queue = ReportQueue::default();
        queue.push(&scope(), report(1, now()), now());
        let mut at = now();
        let expected = [60, 120, 240, 480, 960, 1920, 3600, 3600];
        for seconds in expected {
            queue.record_failure(at);
            assert!(!queue.is_due(at + Duration::seconds(seconds - 1)));
            assert!(queue.is_due(at + Duration::seconds(seconds)));
            at += Duration::seconds(seconds);
        }
        queue.acknowledge(&sent(&[1]), &[ack(1, ReportOutcome::Applied)]);
        assert!(queue.is_due(at));
        queue.push(&scope(), report(2, at), at);
        queue.record_failure(at);
        assert!(!queue.is_due(at + Duration::seconds(59)));
    }

    #[test]
    fn retryable_and_rejected_statuses_are_classified() {
        for code in [401, 403, 404, 408, 429, 500, 503] {
            assert_eq!(
                delivery_error_for_status(code),
                DeliveryError::Retry,
                "status {code} keeps the reports"
            );
        }
        for code in [400, 409, 422] {
            assert_eq!(
                delivery_error_for_status(code),
                DeliveryError::Rejected,
                "status {code} rejects the batch"
            );
        }
    }

    #[test]
    fn queueing_is_limited_to_windows() {
        assert!(queues_for(Platform::Windows));
        assert!(!queues_for(Platform::Fedora));
    }

    #[test]
    fn a_missing_file_is_an_empty_queue() {
        let dir = tempfile::tempdir().unwrap();
        let queue = ReportQueue::load(&dir.path().join(QUEUE_FILE_NAME)).unwrap();
        assert_eq!(queue, ReportQueue::default());
    }

    #[test]
    fn a_file_without_a_version_or_scope_loads_as_schema_one() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join(QUEUE_FILE_NAME);
        std::fs::write(&path, br#"{"reports":[]}"#).unwrap();
        let queue = ReportQueue::load(&path).unwrap();
        assert_eq!(queue.len(), 0);
        assert_eq!(queue.dropped_total(), 0);
        assert_eq!(queue.scope, None);
    }

    #[test]
    fn a_corrupt_file_is_kept_aside_and_the_queue_starts_empty() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join(QUEUE_FILE_NAME);
        std::fs::write(&path, b"{not json").unwrap();
        let queue = ReportQueue::load(&path).unwrap();
        assert_eq!(queue.len(), 0);
        assert!(!path.exists());
        assert!(dir.path().join("report-queue.corrupt").exists());
    }

    #[test]
    fn a_newer_schema_is_refused_and_left_unchanged() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join(QUEUE_FILE_NAME);
        let newer = br#"{"version":2,"reports":[]}"#;
        std::fs::write(&path, newer).unwrap();
        let error = ReportQueue::load(&path).unwrap_err();
        assert!(matches!(error, QueueError::UnsupportedVersion { found: 2 }));
        assert_eq!(std::fs::read(&path).unwrap(), newer);
    }

    #[test]
    fn save_replaces_the_previous_file_atomically() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join(QUEUE_FILE_NAME);
        let mut queue = ReportQueue::default();
        queue.push(&scope(), report(1, now()), now());
        queue.save(&path).unwrap();
        queue.acknowledge(&sent(&[1]), &[ack(1, ReportOutcome::Applied)]);
        queue.save(&path).unwrap();
        assert_eq!(ReportQueue::load(&path).unwrap().len(), 0);
        let leftovers: Vec<_> = std::fs::read_dir(dir.path())
            .unwrap()
            .filter_map(Result::ok)
            .map(|entry| entry.file_name())
            .collect();
        assert_eq!(
            leftovers.len(),
            1,
            "no temporary file remains: {leftovers:?}"
        );
    }

    #[test]
    fn queue_file_is_beside_the_state_file() {
        assert_eq!(
            queue_path(Path::new("/var/lib/zorva/state.json")),
            PathBuf::from("/var/lib/zorva/report-queue.json")
        );
    }

    #[test]
    fn reports_never_reach_another_manager_or_device() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join(QUEUE_FILE_NAME);
        let first = QueueScope::new(device(1), "https://old.example");
        let mut queue = ReportQueue::default();
        queue.push(&first, report(1, now()), now());
        queue.save(&path).unwrap();

        // The device now reports to another manager. The old report must not be sent.
        let second = QueueScope::new(device(1), "https://new.example/");
        let mut calls = 0;
        block_on(deliver_batch(&path, &second, now(), |_| {
            calls += 1;
            async { Ok(DeviceReportAck { acks: Vec::new() }) }
        }))
        .unwrap();
        assert_eq!(calls, 0);
        let stored = ReportQueue::load(&path).unwrap();
        assert!(stored.is_empty());
        assert_eq!(stored.dropped_total(), 1);

        // A different device under the same manager is a different scope.
        let other_device = QueueScope::new(device(2), "https://new.example");
        let mut queued = ReportQueue::default();
        queued.push(&second, report(2, now()), now());
        queued.save(&path).unwrap();
        block_on(deliver_batch(&path, &other_device, now(), |_| {
            calls += 1;
            async { Ok(DeviceReportAck { acks: Vec::new() }) }
        }))
        .unwrap();
        assert_eq!(calls, 0);
        assert!(ReportQueue::load(&path).unwrap().is_empty());
    }

    #[test]
    fn a_trailing_slash_does_not_change_the_manager_scope() {
        assert_eq!(
            QueueScope::new(device(3), "https://m.example/"),
            QueueScope::new(device(3), "https://m.example")
        );
    }

    #[test]
    fn status_reports_depth_losses_and_the_oldest_observation() {
        let mut queue = ReportQueue::default();
        queue.push(&scope(), report(1, now() - Duration::days(8)), now());
        queue.push(&scope(), report(2, now() - Duration::hours(3)), now());
        queue.record_failure(now());
        let status = queue.status();
        assert_eq!(status.queued, 1);
        assert_eq!(status.dropped_total, 1);
        assert_eq!(status.oldest_observed_at, Some(now() - Duration::hours(3)));
        assert_eq!(status.next_attempt_at, Some(now() + Duration::seconds(60)));
    }

    #[test]
    fn a_non_windows_device_never_writes_a_queue_file() {
        let dir = tempfile::tempdir().unwrap();
        let state = dir.path().join("state.json");
        let status: DeviceStatus = serde_json::from_value(serde_json::json!({
            "os_version": "Fedora 45",
            "compliant": false,
            "last_seen": "2026-12-16T11:30:00Z"
        }))
        .unwrap();
        block_on(record_undelivered(
            Some(&state),
            Platform::Fedora,
            "https://m.example",
            device(4),
            &status,
        ));
        assert!(!queue_path(&state).exists());
    }

    #[tokio::test]
    async fn failed_enqueue_loss_is_visible_and_saved_on_recovery() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("blocked").join(QUEUE_FILE_NAME);
        let state = path.with_file_name("state.json");
        let status: DeviceStatus = serde_json::from_value(serde_json::json!({
            "os_version": "Windows", "compliant": false, "last_seen": now()
        }))
        .unwrap();
        let parent = path.parent().unwrap();
        std::fs::write(parent, "occupied").unwrap();
        assert!(
            enqueue_status(&path, &scope(), &status, now())
                .await
                .is_err()
        );
        assert_eq!(status_for(Some(&state)).await.dropped_total, 1);
        std::fs::remove_file(parent).unwrap();
        enqueue_status(&path, &scope(), &status, now())
            .await
            .unwrap();
        assert_eq!(ReportQueue::load(&path).unwrap().dropped_total(), 1);
        assert_eq!(status_for(Some(&state)).await.dropped_total, 1);
    }

    #[test]
    fn a_windows_device_queues_a_compact_report_and_shows_it_in_status() {
        let dir = tempfile::tempdir().unwrap();
        let state = dir.path().join("state.json");
        let status: DeviceStatus = serde_json::from_value(serde_json::json!({
            "os_version": "Windows 11",
            "compliant": false,
            "last_seen": Utc::now(),
            "facts": {"profile_path": "C:/Users/example/Documents"},
            "check_results_complete": true,
            "check_policy_fingerprint": "sha256:queued",
            "state": "at_risk"
        }))
        .unwrap();
        block_on(record_undelivered(
            Some(&state),
            Platform::Windows,
            "https://m.example",
            device(5),
            &status,
        ));
        let stored = ReportQueue::load(&queue_path(&state)).unwrap();
        assert_eq!(stored.len(), 1);
        let wire = serde_json::to_string(&stored.reports[0]).unwrap();
        assert!(wire.contains("sha256:queued"));
        assert!(!wire.contains("Documents"));
        assert_eq!(stored.reports[0].observed_at, status.last_seen);
        assert_eq!(block_on(status_for(Some(&state))).queued, 1);
    }

    #[tokio::test]
    async fn local_queue_remains_available_during_delivery() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join(QUEUE_FILE_NAME);
        let mut queue = ReportQueue::default();
        queue.push(&scope(), report(1, now()), now());
        queue.save(&path).unwrap();
        let read_path = &path;
        deliver_batch(&path, &scope(), now(), |_| async move {
            let _guard = tokio::time::timeout(std::time::Duration::from_secs(3), QUEUE_LOCK.lock())
                .await
                .unwrap();
            let mut during = ReportQueue::load(read_path).unwrap();
            during.push(&scope(), report(2, now()), now());
            during.save(read_path).unwrap();
            Ok(DeviceReportAck {
                acks: vec![ack(1, ReportOutcome::Recorded)],
            })
        })
        .await
        .unwrap();
        assert_eq!(ids(&ReportQueue::load(&path).unwrap()), [2]);
    }

    #[tokio::test]
    async fn delivery_removes_acknowledged_reports_and_keeps_the_rest() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join(QUEUE_FILE_NAME);
        let mut queue = ReportQueue::default();
        for seed in 1..=3_u128 {
            queue.push(
                &scope(),
                report(
                    seed,
                    now() - Duration::minutes(i64::try_from(4 - seed).unwrap()),
                ),
                now(),
            );
        }
        queue.save(&path).unwrap();

        // The server stores reports 1 and 3, but its acknowledgement for report 2 is lost.
        let first = deliver_batch(&path, &scope(), now(), |batch| async move {
            assert_eq!(batch.reports.len(), 3);
            Ok(DeviceReportAck {
                acks: vec![
                    ack(1, ReportOutcome::Applied),
                    ack(3, ReportOutcome::Recorded),
                ],
            })
        })
        .await
        .unwrap();
        assert_eq!(first.delivered, 2);
        assert_eq!(ids(&ReportQueue::load(&path).unwrap()), vec![2]);

        // The next attempt resends report 2. The server answers with a duplicate.
        let second = deliver_batch(&path, &scope(), now(), |batch| async move {
            assert_eq!(batch.reports.len(), 1);
            Ok(DeviceReportAck {
                acks: vec![ack(2, ReportOutcome::Duplicate)],
            })
        })
        .await
        .unwrap();
        assert_eq!(second.delivered, 1);
        assert_eq!(ReportQueue::load(&path).unwrap().len(), 0);
    }

    #[tokio::test]
    async fn a_retryable_failure_keeps_reports_and_waits_before_the_next_attempt() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join(QUEUE_FILE_NAME);
        let mut queue = ReportQueue::default();
        queue.push(&scope(), report(1, now()), now());
        queue.save(&path).unwrap();

        let result = deliver_batch(&path, &scope(), now(), |_| async {
            Err(DeliveryError::Retry)
        })
        .await
        .unwrap();
        assert_eq!(result, DeliveryReport::default());
        let stored = ReportQueue::load(&path).unwrap();
        assert_eq!(stored.len(), 1);
        assert!(!stored.is_due(now() + Duration::seconds(59)));

        let mut calls = 0;
        deliver_batch(&path, &scope(), now() + Duration::seconds(30), |_| {
            calls += 1;
            async { Err(DeliveryError::Retry) }
        })
        .await
        .unwrap();
        assert_eq!(calls, 0, "no request is sent while the backoff runs");
    }

    #[tokio::test]
    async fn a_rejected_batch_is_dropped_and_its_loss_is_counted() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join(QUEUE_FILE_NAME);
        let mut queue = ReportQueue::default();
        queue.push(&scope(), report(1, now()), now());
        queue.save(&path).unwrap();

        let result = deliver_batch(&path, &scope(), now(), |_| async {
            Err(DeliveryError::Rejected)
        })
        .await
        .unwrap();
        assert_eq!(result.discarded, 1);
        let stored = ReportQueue::load(&path).unwrap();
        assert_eq!(stored.len(), 0);
        assert_eq!(stored.dropped_total(), 1);
    }

    #[tokio::test]
    async fn an_acknowledgement_missing_every_report_is_treated_as_a_failure() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join(QUEUE_FILE_NAME);
        let mut queue = ReportQueue::default();
        queue.push(&scope(), report(1, now()), now());
        queue.save(&path).unwrap();

        let result = deliver_batch(&path, &scope(), now(), |_| async {
            Ok(DeviceReportAck { acks: Vec::new() })
        })
        .await
        .unwrap();
        assert_eq!(result.delivered, 0);
        assert!(
            !ReportQueue::load(&path)
                .unwrap()
                .is_due(now() + Duration::seconds(59))
        );
    }
}
