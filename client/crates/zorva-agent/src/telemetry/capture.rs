//! Policy-gated capture and an explicitly started metrics collector loop.

use super::{
    metrics::{HostSource, agent_resource, to_resource_metrics},
    spool::{Signal, Spool, SpoolScope},
};
use crate::{InnerState, ServiceState};
use flate2::{Compression, write::GzEncoder};
use opentelemetry_proto::tonic::{
    collector::metrics::v1::ExportMetricsServiceRequest, metrics::v1::metric,
};
use prost::Message;
use std::{
    io::{self, Write},
    time::Duration,
};
use tokio::sync::oneshot;
use zorva_core::{EnrollmentState, MetricsPolicy, Platform};

const MAX_UNCOMPRESSED_BYTES: usize = 1024 * 1024;

/// Result of one attempted capture.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CaptureResult {
    /// The active policy, device identity, or spool scope does not permit capture.
    Disabled,
    /// A sample was encoded and submitted to the bounded spool.
    /// The spool may itself count a batch as dropped if it exceeds its limit.
    Captured { records: u64 },
    /// The encoded sample exceeded the uncompressed limit and was counted as dropped.
    Oversized { records: u64 },
}

pub(super) fn current_metrics(
    state: &ServiceState,
    guard: &InnerState,
) -> Option<(SpoolScope, MetricsPolicy)> {
    if guard.device.enrollment != EnrollmentState::Enrolled
        || guard.active_bundle.is_none()
        || guard.last_sync.is_none()
        || !matches!(
            guard.device.platform,
            Platform::Fedora | Platform::Hatos | Platform::Windows
        )
    {
        return None;
    }
    let Some(policy) = &guard.device.spec.telemetry else {
        return None;
    };
    if policy.validate().is_err() {
        return None;
    }
    let Some(metrics) = &policy.metrics else {
        return None;
    };
    let (Some(origin), Some(cert)) = (&guard.api_url, &guard.client_cert) else {
        return None;
    };
    let Ok(scope) = SpoolScope::new(
        guard.device.id,
        origin,
        &cert.ca_cert_pem,
        &state.identity_key.public_key_b64(),
    ) else {
        return None;
    };
    Some((scope, metrics.clone()))
}

fn authorized_metrics(
    state: &ServiceState,
    guard: &InnerState,
    spool: &Spool,
) -> io::Result<Option<MetricsPolicy>> {
    let Some((scope, metrics)) = current_metrics(state, guard) else {
        return Ok(None);
    };
    Ok(spool.belongs_to(&scope)?.then_some(metrics))
}

/// Capture one sample only while the current verified policy permits metrics.
/// The state read lock is held through sampling and the spool commit, so a
/// policy change cannot take effect midway. Callers must coordinate cancellation
/// and await this operation before deleting the spool.
///
/// # Errors
/// Returns an error if encoding, compression, or spool persistence fails.
pub async fn capture_metrics<S: HostSource>(
    state: &ServiceState,
    spool: &Spool,
    source: &mut S,
) -> io::Result<CaptureResult> {
    capture_with_policy(state, spool, source, None).await
}

async fn capture_with_policy<S: HostSource>(
    state: &ServiceState,
    spool: &Spool,
    source: &mut S,
    expected: Option<&MetricsPolicy>,
) -> io::Result<CaptureResult> {
    let guard = state.inner.read().await;
    let Some(policy) = authorized_metrics(state, &guard, spool)? else {
        return Ok(CaptureResult::Disabled);
    };
    if expected.is_some_and(|wanted| wanted != &policy) {
        return Ok(CaptureResult::Disabled);
    }

    let sample = source.sample();
    let os_type = if guard.device.platform == Platform::Windows {
        "windows"
    } else {
        "linux"
    };
    let resource = agent_resource(
        &guard.device.hostname,
        os_type,
        &guard.device.status.os_version,
        env!("CARGO_PKG_VERSION"),
    );
    let metrics = to_resource_metrics(&sample, &resource);
    let records = metrics
        .scope_metrics
        .iter()
        .flat_map(|scope| &scope.metrics)
        .map(|metric| match &metric.data {
            Some(metric::Data::Gauge(gauge)) => gauge.data_points.len(),
            Some(metric::Data::Sum(sum)) => sum.data_points.len(),
            _ => 0,
        })
        .fold(0_u64, |total, count| {
            total.saturating_add(u64::try_from(count).unwrap_or(u64::MAX))
        });
    let request = ExportMetricsServiceRequest {
        resource_metrics: vec![metrics],
    };
    if request.encoded_len() > MAX_UNCOMPRESSED_BYTES {
        spool.record_dropped(records)?;
        return Ok(CaptureResult::Oversized { records });
    }
    let mut encoder = GzEncoder::new(Vec::new(), Compression::fast());
    encoder.write_all(&request.encode_to_vec())?;
    let compressed = encoder.finish()?;
    spool.push(Signal::Metrics, records, &compressed)?;
    Ok(CaptureResult::Captured { records })
}

/// Reason the explicitly started collector stopped.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CollectorExit {
    /// No valid current policy authorized collection at startup.
    Disabled,
    /// Cancellation was requested or its sender was dropped.
    Cancelled,
    /// The policy, enrollment, identity, or manager scope changed.
    PolicyChanged,
}

fn cancellation_requested(cancel: &mut oneshot::Receiver<()>) -> bool {
    !matches!(cancel.try_recv(), Err(oneshot::error::TryRecvError::Empty))
}

/// Run a collector until cancellation or a policy/scope change. The caller owns
/// the task and must await it before purging the spool. This starts no exporter.
/// Source construction happens only after authorization and while the policy
/// read lock is held. A batch already being written may finish before cancellation.
///
/// # Errors
/// Returns an error if the spool or an encoding operation fails.
pub async fn run_metrics<S: HostSource, F: FnOnce() -> S>(
    state: &ServiceState,
    spool: &Spool,
    mut cancel: oneshot::Receiver<()>,
    factory: F,
) -> io::Result<CollectorExit> {
    if cancellation_requested(&mut cancel) {
        return Ok(CollectorExit::Cancelled);
    }
    let guard = tokio::select! {
        biased;
        _ = &mut cancel => return Ok(CollectorExit::Cancelled),
        guard = state.inner.read() => guard,
    };
    let Some(policy) = authorized_metrics(state, &guard, spool)? else {
        return Ok(CollectorExit::Disabled);
    };
    if cancellation_requested(&mut cancel) {
        return Ok(CollectorExit::Cancelled);
    }
    let mut source = factory();
    drop(guard);
    let interval = Duration::from_secs(u64::from(policy.interval_secs));
    let mut ticker = tokio::time::interval_at(tokio::time::Instant::now() + interval, interval);
    ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    loop {
        tokio::select! {
            biased;
            _ = &mut cancel => return Ok(CollectorExit::Cancelled),
            _ = ticker.tick() => {
                let outcome = tokio::select! {
                    biased;
                    _ = &mut cancel => return Ok(CollectorExit::Cancelled),
                    outcome = capture_with_policy(state, spool, &mut source, Some(&policy)) => outcome?,
                };
                if outcome == CaptureResult::Disabled { return Ok(CollectorExit::PolicyChanged); }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::telemetry::fs_private;
    use crate::telemetry::metrics::{HostSample, NetSample};
    use base64::{Engine as _, engine::general_purpose::STANDARD};
    use std::{
        sync::{
            Arc,
            atomic::{AtomicUsize, Ordering},
        },
        time::SystemTime,
    };
    use zorva_core::{
        DeviceCa, MetricsPolicy, POLICY_BUNDLE_SCHEMA_VERSION, PolicyBundlePayload,
        PolicySigningKey, TelemetryPolicy,
    };

    struct Probe {
        calls: Arc<AtomicUsize>,
        sample: HostSample,
    }
    impl HostSource for Probe {
        fn sample(&mut self) -> HostSample {
            self.calls.fetch_add(1, Ordering::SeqCst);
            self.sample.clone()
        }
    }
    fn sample() -> HostSample {
        HostSample {
            cpu_utilization: Some(0.25),
            memory_total: 100,
            memory_used: 30,
            swap_total: 0,
            swap_used: 0,
            filesystems: vec![],
            load: [0.1, 0.2, 0.3],
            network: vec![],
            uptime_secs: 100,
            at: SystemTime::now(),
        }
    }
    async fn fixture() -> (tempfile::TempDir, ServiceState, Arc<Spool>, SpoolScope) {
        let ca = DeviceCa::generate().unwrap();
        let signing = PolicySigningKey::generate("metrics-policy").unwrap();
        let state = ServiceState::new(&crate::ServiceConfig {
            api_url: Some("https://manager.example".into()),
            platform: Platform::Fedora,
            trusted_policy_keys: vec![signing.public_key()],
            ..Default::default()
        });
        let public = STANDARD
            .decode(state.identity_key.public_key_b64())
            .unwrap();
        let scope = {
            let mut guard = state.inner.write().await;
            guard.device.enrollment = EnrollmentState::Enrolled;
            guard.device.spec.telemetry = Some(TelemetryPolicy {
                metrics: Some(MetricsPolicy::default()),
                logs: None,
            });
            guard.client_cert = Some(
                ca.issue_client_cert(guard.device.id, &public, 3600)
                    .unwrap(),
            );
            let payload = PolicyBundlePayload {
                version: POLICY_BUNDLE_SCHEMA_VERSION,
                device_id: guard.device.id,
                sequence: 1,
                issued_at: chrono::Utc::now(),
                expires_at: None,
                spec: guard.device.spec.clone(),
            };
            let bundle = signing.sign(&payload).unwrap();
            assert!(
                state
                    .policy_keyring
                    .verify(&bundle, guard.device.id, 0, chrono::Utc::now())
                    .is_ok()
            );
            guard.active_bundle = Some(bundle);
            guard.last_sync = Some(chrono::Utc::now());
            SpoolScope::new(
                guard.device.id,
                guard.api_url.as_deref().unwrap(),
                &guard.client_cert.as_ref().unwrap().ca_cert_pem,
                &state.identity_key.public_key_b64(),
            )
            .unwrap()
        };
        let dir = tempfile::tempdir().unwrap();
        fs_private::make_test_dir_private(dir.path());
        let spool = Arc::new(Spool::open(dir.path(), 64 * 1024 * 1024, &scope).unwrap());
        (dir, state, spool, scope)
    }
    #[tokio::test]
    async fn collector_never_constructs_source_when_disabled_or_cancelled() {
        let (_dir, state, spool, _) = fixture().await;
        state.inner.write().await.active_bundle = None;
        let constructed = Arc::new(AtomicUsize::new(0));
        let (_tx, rx) = oneshot::channel();
        let make = || {
            constructed.fetch_add(1, Ordering::SeqCst);
            Probe {
                calls: Arc::new(AtomicUsize::new(0)),
                sample: sample(),
            }
        };
        assert_eq!(
            run_metrics(&state, &spool, rx, make).await.unwrap(),
            CollectorExit::Disabled
        );
        let (tx, rx) = oneshot::channel();
        tx.send(()).unwrap();
        let make = || {
            constructed.fetch_add(1, Ordering::SeqCst);
            Probe {
                calls: Arc::new(AtomicUsize::new(0)),
                sample: sample(),
            }
        };
        assert_eq!(
            run_metrics(&state, &spool, rx, make).await.unwrap(),
            CollectorExit::Cancelled
        );
        assert_eq!(constructed.load(Ordering::SeqCst), 0);
        assert!(spool.oldest().unwrap().is_none());
    }

    #[tokio::test(start_paused = true)]
    async fn collector_waits_for_interval_and_preserves_batch_on_cancel() {
        let (_dir, state, spool, _) = fixture().await;
        let calls = Arc::new(AtomicUsize::new(0));
        let worker_calls = Arc::clone(&calls);
        let worker_spool = Arc::clone(&spool);
        let (tx, rx) = oneshot::channel();
        let worker = tokio::spawn(async move {
            run_metrics(&state, &worker_spool, rx, || Probe {
                calls: worker_calls,
                sample: sample(),
            })
            .await
            .unwrap()
        });
        tokio::task::yield_now().await;
        tokio::time::advance(Duration::from_secs(59)).await;
        tokio::task::yield_now().await;
        assert_eq!(calls.load(Ordering::SeqCst), 0);
        tokio::time::advance(Duration::from_secs(1)).await;
        tokio::task::yield_now().await;
        assert_eq!(calls.load(Ordering::SeqCst), 1);
        assert!(spool.oldest().unwrap().is_some());
        tx.send(()).unwrap();
        assert_eq!(worker.await.unwrap(), CollectorExit::Cancelled);
        assert!(spool.oldest().unwrap().is_some());
    }

    #[tokio::test(start_paused = true)]
    async fn collector_stops_before_sampling_after_policy_change() {
        let (_dir, state, spool, _) = fixture().await;
        let calls = Arc::new(AtomicUsize::new(0));
        let worker_calls = Arc::clone(&calls);
        let worker_state = state.clone();
        let worker_spool = Arc::clone(&spool);
        let (_tx, rx) = oneshot::channel();
        let worker = tokio::spawn(async move {
            run_metrics(&worker_state, &worker_spool, rx, || Probe {
                calls: worker_calls,
                sample: sample(),
            })
            .await
            .unwrap()
        });
        tokio::task::yield_now().await;
        state
            .inner
            .write()
            .await
            .device
            .spec
            .telemetry
            .as_mut()
            .unwrap()
            .metrics
            .as_mut()
            .unwrap()
            .interval_secs = 15;
        tokio::time::advance(Duration::from_secs(60)).await;
        assert_eq!(worker.await.unwrap(), CollectorExit::PolicyChanged);
        assert_eq!(calls.load(Ordering::SeqCst), 0);
        assert!(spool.oldest().unwrap().is_none());
    }
    #[tokio::test(start_paused = true)]
    async fn lifecycle_joins_real_collector_before_purging_its_batch() {
        use crate::telemetry::lifecycle::Lifecycle;

        let (dir, state, spool, scope) = fixture().await;
        drop(spool);
        let controller = Lifecycle::new(dir.path(), 64 * 1024 * 1024);
        let calls = Arc::new(AtomicUsize::new(0));
        let worker_calls = Arc::clone(&calls);
        let (started_tx, started_rx) = oneshot::channel();
        let (stopped_tx, stopped_rx) = oneshot::channel();
        let (_sync_tx, sync_rx) = tokio::sync::watch::channel(0);
        controller
            .start(
                controller.epoch().await,
                &scope,
                move |spool, cancel| async move {
                    let outcome =
                        crate::telemetry::worker::run(&state, &spool, cancel, sync_rx, || {
                            started_tx.send(()).unwrap();
                            Probe {
                                calls: worker_calls,
                                sample: sample(),
                            }
                        })
                        .await
                        .unwrap();
                    stopped_tx.send(outcome).unwrap();
                },
            )
            .await
            .unwrap();
        started_rx.await.unwrap();
        tokio::time::advance(Duration::from_secs(60)).await;
        tokio::task::yield_now().await;
        assert_eq!(calls.load(Ordering::SeqCst), 1);
        assert!(
            dir.path()
                .join("00000000000000000001-metrics.pb.gz")
                .exists()
        );

        controller.disable().await.unwrap();
        assert_eq!(stopped_rx.await.unwrap(), CollectorExit::Cancelled);
        assert!(!dir.path().join("manifest.json").exists());
        assert!(
            !dir.path()
                .join("00000000000000000001-metrics.pb.gz")
                .exists()
        );
        tokio::time::advance(Duration::from_secs(120)).await;
        assert_eq!(calls.load(Ordering::SeqCst), 1);
    }

    #[tokio::test]
    async fn runtime_reconciles_verified_policy_and_purges_when_disabled() {
        use crate::telemetry::runtime::TelemetryRuntime;

        let (dir, state, spool, _) = fixture().await;
        drop(spool);
        let runtime = TelemetryRuntime::new(dir.path(), 64 * 1024 * 1024);
        runtime.refresh(&state, false).await.unwrap();
        assert!(dir.path().join("manifest.json").exists());
        runtime.stop().await.unwrap();
        assert!(dir.path().join("manifest.json").exists());
        runtime.refresh(&state, false).await.unwrap();
        state.inner.write().await.device.spec.telemetry = None;
        runtime.refresh(&state, true).await.unwrap();
        assert!(!dir.path().join("manifest.json").exists());
    }

    #[tokio::test]
    async fn runtime_preserves_queue_while_certificate_is_unavailable() {
        let (dir, state, spool, scope) = fixture().await;
        spool.push(Signal::Metrics, 3, b"saved batch").unwrap();
        drop(spool);
        state.inner.write().await.client_cert = None;
        let runtime = crate::telemetry::runtime::TelemetryRuntime::new(dir.path(), 1024 * 1024);
        runtime.refresh(&state, false).await.unwrap();
        runtime.shutdown().await.unwrap();
        let reopened = Spool::open(dir.path(), 1024 * 1024, &scope).unwrap();
        assert_eq!(
            reopened.oldest().unwrap().unwrap().body.as_ref(),
            b"saved batch"
        );
    }

    #[tokio::test]
    async fn restart_restores_verified_linux_policy_and_preserves_queued_telemetry() {
        let dir = tempfile::tempdir().unwrap();
        fs_private::make_test_dir_private(dir.path());
        let signing = PolicySigningKey::generate("restart-policy").unwrap();
        let config = crate::ServiceConfig {
            state_path: Some(dir.path().join("state.json")),
            api_url: Some("https://127.0.0.1:9".into()),
            platform: Platform::Fedora,
            trusted_policy_keys: vec![signing.public_key()],
            ..Default::default()
        };
        let state = ServiceState::new(&config);
        let ca = DeviceCa::generate().unwrap();
        let public = STANDARD
            .decode(state.identity_key.public_key_b64())
            .unwrap();
        let scope = {
            let mut guard = state.inner.write().await;
            let cert = ca
                .issue_client_cert(guard.device.id, &public, 3600)
                .unwrap();
            state
                .identity_store
                .as_ref()
                .unwrap()
                .store_cert(Some(&cert))
                .unwrap();
            guard.client_cert = Some(cert);
            guard.device.enrollment = EnrollmentState::Enrolled;
            guard.device.spec.telemetry = Some(TelemetryPolicy {
                metrics: Some(MetricsPolicy::default()),
                logs: None,
            });
            guard.active_bundle = Some(
                signing
                    .sign(&PolicyBundlePayload {
                        version: POLICY_BUNDLE_SCHEMA_VERSION,
                        device_id: guard.device.id,
                        sequence: 1,
                        issued_at: chrono::Utc::now(),
                        expires_at: None,
                        spec: guard.device.spec.clone(),
                    })
                    .unwrap(),
            );
            guard.last_policy_sequence = 1;
            guard.last_sync = Some(chrono::Utc::now());
            SpoolScope::new(
                guard.device.id,
                guard.api_url.as_deref().unwrap(),
                &guard.client_cert.as_ref().unwrap().ca_cert_pem,
                &state.identity_key.public_key_b64(),
            )
            .unwrap()
        };
        state.persist_state_checked(false).await.unwrap();
        crate::prepare_telemetry_directory(dir.path()).unwrap();
        let queue = dir.path().join("telemetry/spool");
        let spool = Spool::open(&queue, 1024 * 1024, &scope).unwrap();
        spool.push(Signal::Metrics, 3, b"saved batch").unwrap();
        drop(spool);
        drop(state);
        let mut restored = ServiceState::new(&config);
        assert_eq!(
            restored.inner.read().await.device.enrollment,
            EnrollmentState::Enrolled
        );
        crate::initialize_telemetry(&mut restored, &config).await;
        let runtime = restored.telemetry_runtime.as_ref().unwrap();
        runtime.shutdown().await.unwrap();
        let reopened = Spool::open(&queue, 1024 * 1024, &scope).unwrap();
        assert_eq!(
            reopened.oldest().unwrap().unwrap().body.as_ref(),
            b"saved batch"
        );
    }

    #[tokio::test]
    async fn agent_initialization_applies_configured_spool_limit() {
        let (dir, mut state, spool, scope) = fixture().await;
        drop(spool);
        let queue = dir.path().join("telemetry").join("spool");
        let queued = Spool::open(&queue, 1024, &scope).unwrap();
        queued.push(Signal::Metrics, 3, b"ninebytes").unwrap();
        drop(queued);
        let config = crate::ServiceConfig {
            state_path: Some(dir.path().join("state.json")),
            telemetry_spool_max_bytes: std::num::NonZeroU64::new(8).unwrap(),
            ..Default::default()
        };
        crate::initialize_telemetry(&mut state, &config).await;
        let runtime = state.telemetry_runtime.as_ref().unwrap();
        let status = runtime.status().await;
        assert_eq!(status.spool_bytes, 0);
        assert_eq!(status.dropped_records, 3);
        runtime.shutdown().await.unwrap();
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn agent_rejects_symlinked_telemetry_parent_without_touching_target() {
        let root = tempfile::tempdir().unwrap();
        let target = tempfile::tempdir().unwrap();
        let target_spool = target.path().join("spool");
        std::fs::create_dir(&target_spool).unwrap();
        let victim = target_spool.join("manifest.json");
        std::fs::write(&victim, b"leave this file alone").unwrap();
        std::os::unix::fs::symlink(target.path(), root.path().join("telemetry")).unwrap();
        let config = crate::ServiceConfig {
            state_path: Some(root.path().join("state.json")),
            ..Default::default()
        };
        let mut state = crate::ServiceState::new(&crate::ServiceConfig::default());
        crate::initialize_telemetry(&mut state, &config).await;
        assert!(state.telemetry_runtime.is_none());
        assert!(state.telemetry_init_error.is_some());
        let (_, outcome) = crate::complete_local_unenroll(&state).await;
        assert!(outcome.0.unenrolled);
        assert!(outcome.0.message.contains("could not be deleted"));
        assert_eq!(std::fs::read(&victim).unwrap(), b"leave this file alone");
        assert!(!target_spool.join(".lock").exists());
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn agent_rejects_a_state_directory_writable_by_other_users() {
        use std::os::unix::fs::PermissionsExt as _;
        let root = tempfile::tempdir().unwrap();
        std::fs::set_permissions(root.path(), std::fs::Permissions::from_mode(0o777)).unwrap();
        let config = crate::ServiceConfig {
            state_path: Some(root.path().join("state.json")),
            ..Default::default()
        };
        let mut state = crate::ServiceState::new(&crate::ServiceConfig::default());
        crate::initialize_telemetry(&mut state, &config).await;
        assert!(state.telemetry_runtime.is_none());
        assert!(!root.path().join("telemetry").exists());
        std::fs::set_permissions(root.path(), std::fs::Permissions::from_mode(0o700)).unwrap();
    }

    #[tokio::test]
    async fn agent_unenrollment_purges_queue_and_shutdown_prevents_restart() {
        use crate::telemetry::runtime::TelemetryRuntime;

        let (dir, mut state, spool, _) = fixture().await;
        drop(spool);
        let runtime = Arc::new(TelemetryRuntime::new(dir.path(), 64 * 1024 * 1024));
        state.telemetry_runtime = Some(Arc::clone(&runtime));
        runtime.refresh(&state, false).await.unwrap();
        assert!(dir.path().join("manifest.json").exists());
        let _ = crate::complete_local_unenroll(&state).await;
        assert!(!dir.path().join("manifest.json").exists());
        runtime.shutdown().await.unwrap();
        runtime.refresh(&state, true).await.unwrap();
        assert!(!dir.path().join("manifest.json").exists());
    }

    #[tokio::test]
    async fn unenrollment_reports_cleanup_failure_and_retries_after_lock_release() {
        use crate::telemetry::runtime::TelemetryRuntime;

        let (dir, mut state, spool, _) = fixture().await;
        spool.push(Signal::Metrics, 1, b"queued").unwrap();
        let runtime = Arc::new(TelemetryRuntime::new(dir.path(), 64 * 1024 * 1024));
        state.telemetry_runtime = Some(Arc::clone(&runtime));
        let (status, outcome) = crate::complete_local_unenroll(&state).await;
        assert_eq!(status, axum::http::StatusCode::OK);
        assert!(outcome.0.unenrolled);
        assert!(outcome.0.message.contains("could not be deleted"));
        assert!(dir.path().join("manifest.json").exists());
        drop(spool);
        runtime.refresh(&state, false).await.unwrap();
        assert!(!dir.path().join("manifest.json").exists());
    }

    #[tokio::test]
    async fn sync_reports_runtime_queue_and_omits_status_after_policy_off() {
        use crate::telemetry::runtime::TelemetryRuntime;

        let (dir, mut state, spool, _) = fixture().await;
        spool.push(Signal::Metrics, 2, b"queued").unwrap();
        drop(spool);
        let runtime = Arc::new(TelemetryRuntime::new(dir.path(), 64 * 1024 * 1024));
        state.telemetry_runtime = Some(Arc::clone(&runtime));
        runtime.refresh(&state, false).await.unwrap();
        let (payload, _, _) = crate::build_sync_payload(&state).await;
        let status = payload.status.telemetry.unwrap();
        assert_eq!(status.spool_bytes, 6);
        assert_eq!(status.dropped_records, 0);
        assert!(!status.logs_on);
        let local = crate::get_status(axum::extract::State(state.clone()))
            .await
            .0;
        assert!(local.device.spec.telemetry.is_some());
        assert_eq!(local.device.status.telemetry.unwrap().spool_bytes, 6);
        state.inner.write().await.device.spec.telemetry = None;
        runtime.refresh(&state, false).await.unwrap();
        let (payload, _, _) = crate::build_sync_payload(&state).await;
        assert!(payload.status.telemetry.is_none());
    }

    #[tokio::test]
    async fn sync_reports_spool_open_failure_and_clears_it_after_retry() {
        use crate::telemetry::runtime::TelemetryRuntime;

        let (dir, mut state, spool, _) = fixture().await;
        let runtime = Arc::new(TelemetryRuntime::new(dir.path(), 64 * 1024 * 1024));
        state.telemetry_runtime = Some(Arc::clone(&runtime));
        assert!(runtime.refresh(&state, false).await.is_err());
        let (payload, _, _) = crate::build_sync_payload(&state).await;
        let status = payload.status.telemetry.unwrap();
        assert!(!status.metrics_on);
        assert_eq!(
            status.last_error.as_deref(),
            Some("telemetry setup or cleanup failed; see agent log")
        );
        drop(spool);
        runtime.refresh(&state, false).await.unwrap();
        let (payload, _, _) = crate::build_sync_payload(&state).await;
        assert!(payload.status.telemetry.unwrap().last_error.is_none());
        runtime.shutdown().await.unwrap();
    }

    #[tokio::test]
    async fn matching_management_revocation_purges_but_stale_response_does_not() {
        use crate::telemetry::runtime::TelemetryRuntime;

        let (dir, mut state, spool, _) = fixture().await;
        spool.push(Signal::Metrics, 1, b"queued").unwrap();
        drop(spool);
        let runtime = Arc::new(TelemetryRuntime::new(dir.path(), 64 * 1024 * 1024));
        state.telemetry_runtime = Some(Arc::clone(&runtime));
        runtime.refresh(&state, false).await.unwrap();
        let serial = state
            .inner
            .read()
            .await
            .client_cert
            .as_ref()
            .unwrap()
            .serial_hex
            .clone();
        crate::revoke_current_connection(&state, "https://old-manager.example", None).await;
        assert!(dir.path().join("manifest.json").exists());
        assert_eq!(
            state.inner.read().await.device.enrollment,
            EnrollmentState::Enrolled
        );
        crate::revoke_current_connection(&state, "https://manager.example", Some(&serial)).await;
        assert_eq!(
            state.inner.read().await.device.enrollment,
            EnrollmentState::Revoked
        );
        assert!(!dir.path().join("manifest.json").exists());
    }
    #[tokio::test]
    async fn disabled_or_wrong_scope_never_samples() {
        let (_dir, state, spool, _scope) = fixture().await;
        let calls = Arc::new(AtomicUsize::new(0));
        let mut source = Probe {
            calls: Arc::clone(&calls),
            sample: sample(),
        };
        let original = {
            let mut guard = state.inner.write().await;
            let bundle = guard.active_bundle.take();
            assert!(bundle.is_some());
            bundle
        };
        assert_eq!(
            capture_metrics(&state, &spool, &mut source).await.unwrap(),
            CaptureResult::Disabled
        );
        {
            let mut guard = state.inner.write().await;
            guard.active_bundle = original;
            guard.device.spec.telemetry = None;
        }
        assert_eq!(
            capture_metrics(&state, &spool, &mut source).await.unwrap(),
            CaptureResult::Disabled
        );
        state.inner.write().await.device.spec.telemetry = Some(TelemetryPolicy {
            metrics: Some(MetricsPolicy { interval_secs: 14 }),
            logs: None,
        });
        assert_eq!(
            capture_metrics(&state, &spool, &mut source).await.unwrap(),
            CaptureResult::Disabled
        );
        state.inner.write().await.device.spec.telemetry = Some(TelemetryPolicy {
            metrics: Some(MetricsPolicy::default()),
            logs: None,
        });
        let last_sync = state.inner.write().await.last_sync.take();
        assert_eq!(
            capture_metrics(&state, &spool, &mut source).await.unwrap(),
            CaptureResult::Disabled
        );
        state.inner.write().await.last_sync = last_sync;
        state.inner.write().await.device.id = zorva_core::DeviceId::new();
        assert_eq!(
            capture_metrics(&state, &spool, &mut source).await.unwrap(),
            CaptureResult::Disabled
        );
        assert_eq!(calls.load(Ordering::SeqCst), 0);
        assert_eq!(spool.bytes(), 0);
    }
    #[tokio::test]
    async fn authorized_capture_stores_gzip_otlp_without_server_identity_attributes() {
        let (_dir, state, spool, _scope) = fixture().await;
        let calls = Arc::new(AtomicUsize::new(0));
        let mut source = Probe {
            calls: Arc::clone(&calls),
            sample: sample(),
        };
        let CaptureResult::Captured { records } =
            capture_metrics(&state, &spool, &mut source).await.unwrap()
        else {
            panic!("expected capture")
        };
        assert!(records > 0);
        assert_eq!(calls.load(Ordering::SeqCst), 1);
        let entry = spool.oldest().unwrap().unwrap();
        assert_eq!(entry.records, records);
        let mut decoded = Vec::new();
        std::io::Read::read_to_end(
            &mut flate2::read::GzDecoder::new(entry.body.as_ref()),
            &mut decoded,
        )
        .unwrap();
        let request = ExportMetricsServiceRequest::decode(decoded.as_slice()).unwrap();
        let resource = &request.resource_metrics[0];
        assert!(
            resource
                .resource
                .as_ref()
                .unwrap()
                .attributes
                .iter()
                .all(|attribute| !attribute.key.starts_with("zorva."))
        );
        assert_eq!(
            resource.scope_metrics[0].metrics.len(),
            zorva_core::METRIC_NAMES.len()
        );
    }
    #[tokio::test]
    async fn oversized_sample_is_counted_without_a_spooled_batch() {
        let (_dir, state, spool, _scope) = fixture().await;
        let calls = Arc::new(AtomicUsize::new(0));
        let mut host = sample();
        host.network = (0..10_000)
            .map(|n| NetSample {
                name: format!("interface-{n:06}-{}", "x".repeat(100)),
                received: 1,
                transmitted: 2,
            })
            .collect();
        let mut source = Probe {
            calls,
            sample: host,
        };
        let CaptureResult::Oversized { records } =
            capture_metrics(&state, &spool, &mut source).await.unwrap()
        else {
            panic!("expected oversize")
        };
        assert!(records > 0);
        assert_eq!(spool.dropped_records(), records);
        assert!(spool.oldest().unwrap().is_none());
    }
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn policy_change_waits_for_active_capture_before_taking_effect() {
        struct Blocking {
            started: Option<tokio::sync::oneshot::Sender<()>>,
            release: std::sync::mpsc::Receiver<()>,
        }
        impl HostSource for Blocking {
            fn sample(&mut self) -> HostSample {
                self.started.take().unwrap().send(()).unwrap();
                self.release
                    .recv_timeout(std::time::Duration::from_secs(3))
                    .unwrap();
                sample()
            }
        }
        let (_dir, state, spool, _scope) = fixture().await;
        let (started_tx, started_rx) = tokio::sync::oneshot::channel();
        let (release_tx, release_rx) = std::sync::mpsc::channel();
        let capturing_state = state.clone();
        let capturing_spool = Arc::clone(&spool);
        let capturing = tokio::spawn(async move {
            let mut source = Blocking {
                started: Some(started_tx),
                release: release_rx,
            };
            capture_metrics(&capturing_state, &capturing_spool, &mut source)
                .await
                .unwrap()
        });
        started_rx.await.unwrap();
        let changing_state = state.clone();
        let mut changing = tokio::spawn(async move {
            changing_state.inner.write().await.device.spec.telemetry = None;
        });
        assert!(
            tokio::time::timeout(std::time::Duration::from_millis(80), &mut changing)
                .await
                .is_err()
        );
        release_tx.send(()).unwrap();
        assert!(matches!(
            capturing.await.unwrap(),
            CaptureResult::Captured { .. }
        ));
        changing.await.unwrap();
        let calls = Arc::new(AtomicUsize::new(0));
        let mut source = Probe {
            calls: Arc::clone(&calls),
            sample: sample(),
        };
        assert_eq!(
            capture_metrics(&state, &spool, &mut source).await.unwrap(),
            CaptureResult::Disabled
        );
        assert_eq!(calls.load(Ordering::SeqCst), 0);
    }
}
