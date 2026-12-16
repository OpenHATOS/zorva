//! Supervision for explicitly started collection and delivery.

use super::{
    capture::{self, CollectorExit},
    driver,
    metrics::HostSource,
    spool::Spool,
};
use crate::ServiceState;
use std::{
    io,
    sync::{Arc, atomic::Ordering},
};
use tokio::sync::{oneshot, watch};

/// Run collection and delivery together without spawning detached tasks.
/// A policy change or failure stops the other half before this returns. The
/// caller must await this future before purging the spool. A request received
/// by the server before cancellation cannot be recalled.
///
/// # Errors
/// Returns an error when either collection or delivery fails.
pub async fn run<S: HostSource, F: FnOnce() -> S>(
    state: &ServiceState,
    spool: &Spool,
    cancel: oneshot::Receiver<()>,
    syncs: watch::Receiver<u64>,
    source: F,
) -> io::Result<CollectorExit> {
    run_observed(state, spool, cancel, syncs, source, Arc::default()).await
}

struct Running(Arc<super::status::Observations>);
impl Drop for Running {
    fn drop(&mut self) {
        self.0.metrics_running.store(false, Ordering::Release);
    }
}

pub(super) async fn run_observed<S: HostSource, F: FnOnce() -> S>(
    state: &ServiceState,
    spool: &Spool,
    mut cancel: oneshot::Receiver<()>,
    syncs: watch::Receiver<u64>,
    source: F,
    observations: Arc<super::status::Observations>,
) -> io::Result<CollectorExit> {
    let _running = Running(Arc::clone(&observations));
    let (collector_tx, collector_rx) = oneshot::channel();
    let (delivery_tx, delivery_rx) = oneshot::channel();
    let collector = capture::run_metrics(state, spool, collector_rx, || {
        let source = source();
        observations.metrics_running.store(true, Ordering::Release);
        source
    });
    let delivery = driver::run_delivery_observed(spool, state, delivery_rx, syncs, &observations);
    tokio::pin!(collector, delivery);
    tokio::select! {
        biased;
        _ = &mut cancel => {
            let _ = collector_tx.send(());
            let _ = delivery_tx.send(());
            collector.await?;
            delivery.await?;
            Ok(CollectorExit::Cancelled)
        }
        result = &mut collector => {
            let _ = delivery_tx.send(());
            delivery.await?;
            result
        }
        result = &mut delivery => {
            let _ = collector_tx.send(());
            collector.await?;
            result?;
            Err(io::Error::other("telemetry delivery stopped unexpectedly"))
        }
    }
}
