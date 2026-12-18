//! One-at-a-time delivery and retry state. This module starts no background tasks.

use super::{
    exporter::{self, RejectReason, UploadOutcome},
    spool::{RetryDeadline, Spool, SpoolEntry},
};
use crate::ServiceState;
use chrono::{DateTime, Utc};
use std::{
    future::Future,
    io,
    time::{Duration, Instant},
};
use tokio::sync::{oneshot, watch};

const BACKOFF_BASE_SECS: u64 = 5;
const BACKOFF_MAX_SECS: u64 = 600;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Deadline {
    Ready,
    At(Instant),
    Unrepresentable,
}

/// Result of one delivery attempt or a scheduling decision.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DeliveryStep {
    /// Nothing is queued.
    Empty,
    /// The retry deadline has not yet been reached.
    Waiting(Duration),
    /// Delivery is stopped until a successful management sync.
    Paused,
    /// The server acknowledged and the oldest batch was removed.
    Delivered,
    /// The oldest batch was rejected, removed, and counted as dropped.
    Discarded(RejectReason),
    /// The oldest batch remains queued and a retry has been scheduled.
    RetryScheduled(Duration),
    /// The server delay cannot be represented by the local monotonic clock.
    RetryDeadlineOutOfRange,
    /// The attempt was cancelled before its outcome was committed.
    Cancelled,
}

/// Mutable state for one serial exporter. It does not own or start a worker.
#[derive(Debug)]
pub struct DeliveryDriver {
    failures: u32,
    deadline: Deadline,
    paused: bool,
    last_upload_at: Option<DateTime<Utc>>,
    last_error: Option<&'static str>,
}
impl Default for DeliveryDriver {
    fn default() -> Self {
        Self {
            failures: 0,
            deadline: Deadline::Ready,
            paused: false,
            last_upload_at: None,
            last_error: None,
        }
    }
}
impl DeliveryDriver {
    /// The last time this driver observed a successful upload.
    #[must_use]
    pub const fn last_upload_at(&self) -> Option<DateTime<Utc>> {
        self.last_upload_at
    }
    /// A non-sensitive description of the most recent error, if any.
    #[must_use]
    pub const fn last_error(&self) -> Option<&'static str> {
        self.last_error
    }

    /// Resume a driver paused by a 403 or a failed device-policy gate.
    /// A rate-limit deadline is not shortened by sync.
    pub fn on_successful_sync(&mut self) {
        if self.paused {
            self.paused = false;
            self.failures = 0;
            self.deadline = Deadline::Ready;
        }
    }
    fn readiness(&self, now: Instant) -> Option<DeliveryStep> {
        if self.paused {
            return Some(DeliveryStep::Paused);
        }
        match self.deadline {
            Deadline::Ready => None,
            Deadline::At(deadline) if now >= deadline => None,
            Deadline::At(deadline) => Some(DeliveryStep::Waiting(
                deadline.saturating_duration_since(now),
            )),
            Deadline::Unrepresentable => Some(DeliveryStep::RetryDeadlineOutOfRange),
        }
    }
    fn fallback_delay(&self) -> Duration {
        let shift = self.failures.min(7);
        Duration::from_secs((BACKOFF_BASE_SECS << shift).min(BACKOFF_MAX_SECS))
    }
    fn record_outcome(
        &mut self,
        spool: &Spool,
        entry: &SpoolEntry,
        outcome: UploadOutcome,
        now: Instant,
        wall: DateTime<Utc>,
    ) -> io::Result<DeliveryStep> {
        match outcome {
            UploadOutcome::Sent => {
                spool.remove(entry)?;
                self.failures = 0;
                self.deadline = Deadline::Ready;
                self.last_upload_at = Some(wall);
                self.last_error = None;
                Ok(DeliveryStep::Delivered)
            }
            UploadOutcome::PartiallySent(rejected) => {
                spool.acknowledge_partial(entry, rejected)?;
                self.failures = 0;
                self.deadline = Deadline::Ready;
                self.last_upload_at = Some(wall);
                self.last_error = Some("some telemetry records were rejected");
                Ok(DeliveryStep::Delivered)
            }
            UploadOutcome::Drop(reason) => {
                spool.discard(entry)?;
                self.failures = 0;
                self.deadline = Deadline::Ready;
                self.last_error = Some(match reason {
                    RejectReason::InvalidBatch => "telemetry batch rejected as invalid",
                    RejectReason::TooLarge => "telemetry batch rejected as too large",
                });
                Ok(DeliveryStep::Discarded(reason))
            }
            UploadOutcome::Stop => {
                self.paused = true;
                self.last_error = Some("telemetry export paused until management sync");
                Ok(DeliveryStep::Paused)
            }
            UploadOutcome::RetryAfter(requested) => {
                // Zero and past Retry-After values use backoff to avoid a busy loop.
                let delay = requested
                    .filter(|delay| !delay.is_zero())
                    .unwrap_or_else(|| self.fallback_delay());
                let persisted = chrono::Duration::from_std(delay)
                    .ok()
                    .and_then(|duration| wall.checked_add_signed(duration))
                    .map_or(RetryDeadline::Unrepresentable, RetryDeadline::At);
                spool.set_retry_deadline(entry, persisted)?;
                self.failures = self.failures.saturating_add(1);
                self.last_error = Some("telemetry upload will be retried");
                if let Some(deadline) = now.checked_add(delay) {
                    self.deadline = Deadline::At(deadline);
                    Ok(DeliveryStep::RetryScheduled(delay))
                } else {
                    self.deadline = Deadline::Unrepresentable;
                    Ok(DeliveryStep::RetryDeadlineOutOfRange)
                }
            }
        }
    }
    /// Send at most the oldest batch, using the device's verified management session.
    /// This does not start a scheduler. Sending or dropping `cancel` cancels the
    /// local request future. A server may already have received the request.
    ///
    /// # Errors
    /// Returns an error if the spool cannot be read or the outcome cannot be committed.
    pub async fn attempt(
        &mut self,
        spool: &Spool,
        state: &ServiceState,
        cancel: &mut oneshot::Receiver<()>,
    ) -> io::Result<DeliveryStep> {
        self.attempt_for_policy(spool, state, cancel, None).await
    }

    async fn attempt_for_policy(
        &mut self,
        spool: &Spool,
        state: &ServiceState,
        cancel: &mut oneshot::Receiver<()>,
        expected_logs: Option<&zorva_core::LogsPolicy>,
    ) -> io::Result<DeliveryStep> {
        if cancellation_requested(cancel) {
            return Ok(DeliveryStep::Cancelled);
        }
        if let Some(decision) = self.readiness(Instant::now()) {
            return Ok(decision);
        }
        let Some(entry) = spool.oldest()? else {
            return Ok(DeliveryStep::Empty);
        };
        self.deliver_with(
            spool,
            &entry,
            cancel,
            exporter::upload_for_policy(state, &entry, expected_logs),
        )
        .await
    }

    async fn deliver_with<F: Future<Output = UploadOutcome>>(
        &mut self,
        spool: &Spool,
        entry: &SpoolEntry,
        cancel: &mut oneshot::Receiver<()>,
        upload: F,
    ) -> io::Result<DeliveryStep> {
        if cancellation_requested(cancel) {
            return Ok(DeliveryStep::Cancelled);
        }
        let outcome = tokio::select! {
            biased;
            _ = &mut *cancel => return Ok(DeliveryStep::Cancelled),
            result = upload => result,
        };
        if cancellation_requested(cancel) {
            return Ok(DeliveryStep::Cancelled);
        }
        self.record_outcome(spool, entry, outcome, Instant::now(), Utc::now())
    }
}

fn cancellation_requested(cancel: &mut oneshot::Receiver<()>) -> bool {
    !matches!(cancel.try_recv(), Err(oneshot::error::TryRecvError::Empty))
}

/// Drive ordered delivery until cancelled. The caller must notify `syncs` after
/// each successful verified management sync and await this future on shutdown.
/// A closed sync channel does not resume a paused exporter or cause a busy loop.
/// This function does not start a task or manage the collector lifecycle.
///
/// # Errors
/// Returns an error if reading or updating the spool fails.
pub async fn run_delivery(
    spool: &Spool,
    state: &ServiceState,
    cancel: oneshot::Receiver<()>,
    syncs: watch::Receiver<u64>,
) -> io::Result<()> {
    let observations = super::status::Observations::default();
    run_delivery_observed(spool, state, cancel, syncs, &observations).await
}

pub(super) async fn run_delivery_observed(
    spool: &Spool,
    state: &ServiceState,
    cancel: oneshot::Receiver<()>,
    syncs: watch::Receiver<u64>,
    observations: &super::status::Observations,
) -> io::Result<()> {
    run_delivery_for_policy(spool, state, cancel, syncs, observations, None).await
}

pub(super) async fn run_delivery_for_policy(
    spool: &Spool,
    state: &ServiceState,
    mut cancel: oneshot::Receiver<()>,
    mut syncs: watch::Receiver<u64>,
    observations: &super::status::Observations,
    expected_logs: Option<&zorva_core::LogsPolicy>,
) -> io::Result<()> {
    let mut driver = observations.driver.lock().await;
    if matches!(driver.deadline, Deadline::Ready) {
        driver.deadline = match spool.retry_deadline()? {
            None => Deadline::Ready,
            Some(RetryDeadline::Unrepresentable) => Deadline::Unrepresentable,
            Some(RetryDeadline::At(wall)) => {
                let delay = (wall - Utc::now()).to_std().unwrap_or_default();
                Instant::now()
                    .checked_add(delay)
                    .map_or(Deadline::Unrepresentable, Deadline::At)
            }
        };
    }
    let mut sync_open = true;
    syncs.borrow_and_update();
    loop {
        let result = driver
            .attempt_for_policy(spool, state, &mut cancel, expected_logs)
            .await?;
        {
            let mut status = observations
                .delivery
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            status.last_upload_at = driver.last_upload_at();
            status.last_error = driver.last_error().map(str::to_owned);
        }
        let delay = match result {
            DeliveryStep::Cancelled => return Ok(()),
            DeliveryStep::Delivered | DeliveryStep::Discarded(_) => Some(Duration::ZERO),
            DeliveryStep::Empty => Some(Duration::from_secs(5)),
            DeliveryStep::Waiting(delay) | DeliveryStep::RetryScheduled(delay) => Some(delay),
            DeliveryStep::Paused | DeliveryStep::RetryDeadlineOutOfRange => None,
        };
        let wait = async {
            if let Some(delay) = delay {
                tokio::time::sleep(delay).await;
            } else {
                std::future::pending::<()>().await;
            }
        };
        tokio::select! {
            biased;
            _ = &mut cancel => return Ok(()),
            changed = syncs.changed(), if sync_open => {
                if changed.is_ok() {
                    driver.on_successful_sync();
                } else {
                    sync_open = false;
                }
            }
            () = wait => {}
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::telemetry::spool::{Signal, SpoolScope};
    use base64::{Engine as _, engine::general_purpose::STANDARD};
    use std::os::unix::fs::PermissionsExt;

    #[tokio::test]
    async fn retry_deadline_survives_spool_and_driver_reopen() {
        let (dir, spool) = fixture();
        spool.push(Signal::Metrics, 1, b"queued").unwrap();
        let entry = spool.oldest().unwrap().unwrap();
        let mut driver = DeliveryDriver::default();
        driver
            .record_outcome(
                &spool,
                &entry,
                UploadOutcome::RetryAfter(Some(Duration::from_secs(60))),
                Instant::now(),
                Utc::now(),
            )
            .unwrap();
        drop(spool);
        let scope = SpoolScope::new(
            zorva_core::DeviceId::from_uuid(uuid::Uuid::from_u128(1)),
            "https://manager.example",
            "-----BEGIN CERTIFICATE-----\nAQ==\n-----END CERTIFICATE-----",
            &STANDARD.encode([7_u8; 32]),
        )
        .unwrap();
        let spool = Spool::open(dir.path(), 100, &scope).unwrap();
        let observations = super::super::status::Observations::default();
        let state = ServiceState::new(&crate::ServiceConfig::default());
        let (tx, rx) = oneshot::channel();
        let (_sync_tx, sync_rx) = watch::channel(0);
        tx.send(()).unwrap();
        run_delivery_observed(&spool, &state, rx, sync_rx, &observations)
            .await
            .unwrap();
        assert!(matches!(
            observations.driver.lock().await.readiness(Instant::now()),
            Some(DeliveryStep::Waiting(_))
        ));
        spool.remove(&spool.oldest().unwrap().unwrap()).unwrap();
        assert!(spool.retry_deadline().unwrap().is_none());
    }

    #[tokio::test]
    async fn restarting_delivery_preserves_server_retry_deadline() {
        let (_dir, spool) = fixture();
        spool.push(Signal::Metrics, 1, b"queued").unwrap();
        let entry = spool.oldest().unwrap().unwrap();
        let state = ServiceState::new(&crate::ServiceConfig::default());
        let observations = super::super::status::Observations::default();
        {
            let mut driver = observations.driver.lock().await;
            driver
                .record_outcome(
                    &spool,
                    &entry,
                    UploadOutcome::RetryAfter(Some(Duration::from_secs(60))),
                    Instant::now(),
                    Utc::now(),
                )
                .unwrap();
        }
        for _ in 0..2 {
            let (tx, rx) = oneshot::channel();
            let (_sync_tx, sync_rx) = watch::channel(0);
            tx.send(()).unwrap();
            run_delivery_observed(&spool, &state, rx, sync_rx, &observations)
                .await
                .unwrap();
            let mut driver = observations.driver.lock().await;
            driver.on_successful_sync();
            assert!(matches!(
                driver.readiness(Instant::now()),
                Some(DeliveryStep::Waiting(_))
            ));
        }
        assert!(spool.oldest().unwrap().is_some());
    }

    #[tokio::test]
    async fn delivery_loop_stops_when_cancelled_even_if_sync_sender_is_gone() {
        let (_dir, spool) = fixture();
        let state = ServiceState::new(&crate::ServiceConfig::default());
        let (cancel_tx, cancel_rx) = oneshot::channel();
        let (sync_tx, sync_rx) = watch::channel(0);
        drop(sync_tx);
        let worker =
            tokio::spawn(async move { run_delivery(&spool, &state, cancel_rx, sync_rx).await });
        tokio::task::yield_now().await;
        cancel_tx.send(()).unwrap();
        tokio::time::timeout(Duration::from_secs(1), worker)
            .await
            .expect("worker must stop")
            .unwrap()
            .unwrap();
    }

    fn fixture() -> (tempfile::TempDir, Spool) {
        let dir = tempfile::tempdir().unwrap();
        std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o700)).unwrap();
        let scope = SpoolScope::new(
            zorva_core::DeviceId::from_uuid(uuid::Uuid::from_u128(1)),
            "https://manager.example",
            "-----BEGIN CERTIFICATE-----\nAQ==\n-----END CERTIFICATE-----",
            &STANDARD.encode([7_u8; 32]),
        )
        .unwrap();
        let spool = Spool::open(dir.path(), 100, &scope).unwrap();
        (dir, spool)
    }
    #[test]
    fn ack_and_rejection_remove_only_oldest_and_count_only_rejection() {
        let (_dir, spool) = fixture();
        spool.push(Signal::Metrics, 2, b"first").unwrap();
        spool.push(Signal::Logs, 3, b"second").unwrap();
        let mut driver = DeliveryDriver::default();
        let now = Instant::now();
        let wall = Utc::now();
        let entry = spool.oldest().unwrap().unwrap();
        assert_eq!(
            driver
                .record_outcome(&spool, &entry, UploadOutcome::Sent, now, wall)
                .unwrap(),
            DeliveryStep::Delivered
        );
        assert_eq!(driver.last_upload_at(), Some(wall));
        assert_eq!(spool.dropped_records(), 0);
        let entry = spool.oldest().unwrap().unwrap();
        assert_eq!(entry.body.as_ref(), b"second");
        assert_eq!(
            driver
                .record_outcome(
                    &spool,
                    &entry,
                    UploadOutcome::Drop(RejectReason::InvalidBatch),
                    now,
                    wall
                )
                .unwrap(),
            DeliveryStep::Discarded(RejectReason::InvalidBatch)
        );
        assert_eq!(spool.dropped_records(), 3);
        assert_eq!(
            driver.last_error(),
            Some("telemetry batch rejected as invalid")
        );
        assert!(spool.oldest().unwrap().is_none());
    }
    #[test]
    fn fallback_doubles_and_caps_without_removing_batch() {
        let (_dir, spool) = fixture();
        spool.push(Signal::Metrics, 1, b"batch").unwrap();
        let entry = spool.oldest().unwrap().unwrap();
        let mut driver = DeliveryDriver::default();
        let mut now = Instant::now();
        for seconds in [5, 10, 20, 40, 80, 160, 320, 600, 600] {
            let delay = Duration::from_secs(seconds);
            assert_eq!(
                driver
                    .record_outcome(
                        &spool,
                        &entry,
                        UploadOutcome::RetryAfter(None),
                        now,
                        Utc::now()
                    )
                    .unwrap(),
                DeliveryStep::RetryScheduled(delay)
            );
            assert_eq!(driver.readiness(now), Some(DeliveryStep::Waiting(delay)));
            now += delay;
            assert_eq!(driver.readiness(now), None);
        }
        assert_eq!(spool.oldest().unwrap().unwrap().body.as_ref(), b"batch");
    }
    #[test]
    fn server_delay_survives_sync_and_forbidden_waits_for_sync() {
        let (_dir, spool) = fixture();
        spool.push(Signal::Logs, 1, b"batch").unwrap();
        let entry = spool.oldest().unwrap().unwrap();
        let mut driver = DeliveryDriver::default();
        let now = Instant::now();
        let delay = Duration::from_mins(15);
        assert_eq!(
            driver
                .record_outcome(
                    &spool,
                    &entry,
                    UploadOutcome::RetryAfter(Some(delay)),
                    now,
                    Utc::now()
                )
                .unwrap(),
            DeliveryStep::RetryScheduled(delay)
        );
        driver.on_successful_sync();
        assert_eq!(
            driver.readiness(now + Duration::from_secs(899)),
            Some(DeliveryStep::Waiting(Duration::from_secs(1)))
        );
        assert_eq!(driver.readiness(now + delay), None);
        assert_eq!(
            driver
                .record_outcome(&spool, &entry, UploadOutcome::Stop, now + delay, Utc::now())
                .unwrap(),
            DeliveryStep::Paused
        );
        assert_eq!(
            driver.readiness(now + delay + Duration::from_secs(100_000)),
            Some(DeliveryStep::Paused)
        );
        driver.on_successful_sync();
        assert_eq!(driver.readiness(now + delay), None);
        assert_eq!(spool.oldest().unwrap().unwrap().body.as_ref(), b"batch");
    }
    #[test]
    fn zero_delay_backs_off_and_unrepresentable_delay_never_retries_early() {
        let (_dir, spool) = fixture();
        spool.push(Signal::Metrics, 1, b"batch").unwrap();
        let entry = spool.oldest().unwrap().unwrap();
        let mut driver = DeliveryDriver::default();
        let now = Instant::now();
        assert_eq!(
            driver
                .record_outcome(
                    &spool,
                    &entry,
                    UploadOutcome::RetryAfter(Some(Duration::ZERO)),
                    now,
                    Utc::now()
                )
                .unwrap(),
            DeliveryStep::RetryScheduled(Duration::from_secs(5))
        );
        assert_eq!(
            driver
                .record_outcome(
                    &spool,
                    &entry,
                    UploadOutcome::RetryAfter(Some(Duration::MAX)),
                    now,
                    Utc::now()
                )
                .unwrap(),
            DeliveryStep::RetryDeadlineOutOfRange
        );
        driver.on_successful_sync();
        assert_eq!(
            driver.readiness(now),
            Some(DeliveryStep::RetryDeadlineOutOfRange)
        );
    }
    #[tokio::test]
    async fn standalone_attempt_never_sends_or_removes_data() {
        let (_dir, spool) = fixture();
        spool.push(Signal::Metrics, 2, b"batch").unwrap();
        let state = ServiceState::new(&crate::ServiceConfig::default());
        let mut driver = DeliveryDriver::default();
        let (_keep_sender, mut cancel) = oneshot::channel();
        assert_eq!(
            driver.attempt(&spool, &state, &mut cancel).await.unwrap(),
            DeliveryStep::Paused
        );
        assert_eq!(
            driver.attempt(&spool, &state, &mut cancel).await.unwrap(),
            DeliveryStep::Paused
        );
        assert_eq!(spool.oldest().unwrap().unwrap().body.as_ref(), b"batch");
    }

    #[tokio::test]
    async fn cancellation_drops_in_flight_future_and_preserves_batch() {
        use std::sync::{
            Arc,
            atomic::{AtomicBool, Ordering},
        };
        struct DropFlag(Arc<AtomicBool>);
        impl Drop for DropFlag {
            fn drop(&mut self) {
                self.0.store(true, Ordering::SeqCst);
            }
        }
        let (_dir, spool) = fixture();
        spool.push(Signal::Metrics, 1, b"batch").unwrap();
        let spool = Arc::new(spool);
        let entry = spool.oldest().unwrap().unwrap();
        let (cancel_tx, mut cancel_rx) = oneshot::channel();
        let (started_tx, started_rx) = oneshot::channel();
        let dropped = Arc::new(AtomicBool::new(false));
        let flag = Arc::clone(&dropped);
        let worker_spool = Arc::clone(&spool);
        let worker = tokio::spawn(async move {
            let mut driver = DeliveryDriver::default();
            let upload = async move {
                let _drop_flag = DropFlag(flag);
                let _ = started_tx.send(());
                std::future::pending::<UploadOutcome>().await
            };
            driver
                .deliver_with(&worker_spool, &entry, &mut cancel_rx, upload)
                .await
                .unwrap()
        });
        started_rx.await.unwrap();
        cancel_tx.send(()).unwrap();
        assert_eq!(worker.await.unwrap(), DeliveryStep::Cancelled);
        assert!(dropped.load(Ordering::SeqCst));
        assert_eq!(spool.oldest().unwrap().unwrap().body.as_ref(), b"batch");
    }

    #[tokio::test]
    async fn cancellation_before_attempt_and_closed_channel_do_not_poll_upload() {
        use std::sync::{
            Arc,
            atomic::{AtomicBool, Ordering},
        };
        let (_dir, spool) = fixture();
        spool.push(Signal::Metrics, 1, b"batch").unwrap();
        let entry = spool.oldest().unwrap().unwrap();
        for close in [false, true] {
            let (cancel_tx, mut cancel_rx) = oneshot::channel();
            if close {
                drop(cancel_tx);
            } else {
                cancel_tx.send(()).unwrap();
            }
            let polled = Arc::new(AtomicBool::new(false));
            let flag = Arc::clone(&polled);
            let upload = async move {
                flag.store(true, Ordering::SeqCst);
                UploadOutcome::Sent
            };
            let mut driver = DeliveryDriver::default();
            assert_eq!(
                driver
                    .deliver_with(&spool, &entry, &mut cancel_rx, upload)
                    .await
                    .unwrap(),
                DeliveryStep::Cancelled
            );
            assert!(!polled.load(Ordering::SeqCst));
        }
        assert_eq!(spool.oldest().unwrap().unwrap().body.as_ref(), b"batch");
    }
}
