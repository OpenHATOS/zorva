//! Inactive telemetry exporter; scheduling and cancellation belong to the runtime.

use super::spool::{Signal, SpoolEntry, SpoolScope};
use crate::ServiceState;
use chrono::{DateTime, Utc};
use prost::Message as _;
use reqwest::{StatusCode, Url, header};
use std::time::Duration;
use zorva_core::EnrollmentState;

/// A result for the spool worker to apply after an upload attempt.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum UploadOutcome {
    /// The server acknowledged the batch with HTTP 200.
    Sent,
    /// The server accepted the batch but rejected some records.
    PartiallySent(u64),
    /// Retry after the given server delay, or use the runtime's backoff if absent.
    RetryAfter(Option<Duration>),
    /// The server rejected a batch as invalid or too large.
    Drop(RejectReason),
    /// Stop until a fresh successful management sync.
    Stop,
}

fn partial_response(signal: Signal, body: &[u8], records: u64) -> Option<UploadOutcome> {
    use opentelemetry_proto::tonic::collector::{
        logs::v1::ExportLogsServiceResponse, metrics::v1::ExportMetricsServiceResponse,
    };
    let rejected = match signal {
        Signal::Metrics => ExportMetricsServiceResponse::decode(body)
            .ok()?
            .partial_success
            .map_or(0, |p| p.rejected_data_points),
        Signal::Logs => ExportLogsServiceResponse::decode(body)
            .ok()?
            .partial_success
            .map_or(0, |p| p.rejected_log_records),
    };
    let rejected = u64::try_from(rejected).ok()?;
    if rejected > records {
        return None;
    }
    Some(if rejected == 0 {
        UploadOutcome::Sent
    } else {
        UploadOutcome::PartiallySent(rejected)
    })
}
/// Rejections that permit a batch to be discarded.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RejectReason {
    InvalidBatch,
    TooLarge,
}

pub(super) fn endpoint(base: &str, signal: Signal) -> Option<Url> {
    if !crate::is_https_management_url(base) {
        return None;
    }
    let mut url = Url::parse(base).ok()?;
    url.path_segments_mut().ok()?.pop_if_empty().extend([
        "api",
        "v1",
        "telemetry",
        match signal {
            Signal::Metrics => "metrics",
            Signal::Logs => "logs",
        },
    ]);
    Some(url)
}

fn retry_after(value: Option<&header::HeaderValue>, now: DateTime<Utc>) -> Option<Duration> {
    let text = value?.to_str().ok()?.trim();
    if !text.is_empty() && text.bytes().all(|b| b.is_ascii_digit()) {
        return text.parse::<u64>().ok().map(Duration::from_secs);
    }
    let deadline = DateTime::parse_from_rfc2822(text).ok()?.with_timezone(&Utc);
    Some((deadline - now).to_std().unwrap_or_default())
}

fn classify(
    status: StatusCode,
    retry: Option<&header::HeaderValue>,
    now: DateTime<Utc>,
) -> UploadOutcome {
    match status {
        StatusCode::OK => UploadOutcome::Sent,
        StatusCode::BAD_REQUEST => UploadOutcome::Drop(RejectReason::InvalidBatch),
        StatusCode::PAYLOAD_TOO_LARGE => UploadOutcome::Drop(RejectReason::TooLarge),
        StatusCode::FORBIDDEN => UploadOutcome::Stop,
        StatusCode::TOO_MANY_REQUESTS | StatusCode::SERVICE_UNAVAILABLE => {
            UploadOutcome::RetryAfter(retry_after(retry, now))
        }
        _ => UploadOutcome::RetryAfter(None),
    }
}

fn signal_enabled(spec: &zorva_core::DeviceSpec, signal: Signal) -> bool {
    spec.telemetry.as_ref().is_some_and(|policy| {
        policy.validate().is_ok()
            && match signal {
                Signal::Metrics => policy.metrics.is_some(),
                Signal::Logs => policy.logs.is_some(),
            }
    })
}

/// Attempt an upload using the enrolled device's management TLS identity.
/// This does not remove or discard the entry; a runtime must act on the outcome
/// and cancel in-flight work before disabling or changing the management policy.
pub async fn upload(state: &ServiceState, entry: &SpoolEntry) -> UploadOutcome {
    upload_for_policy(state, entry, None).await
}

pub(super) async fn upload_for_policy(
    state: &ServiceState,
    entry: &SpoolEntry,
    expected_logs: Option<&zorva_core::LogsPolicy>,
) -> UploadOutcome {
    let policy_matches = |spec: &zorva_core::DeviceSpec| {
        entry.signal != Signal::Logs
            || expected_logs.is_some_and(|expected| {
                spec.telemetry
                    .as_ref()
                    .and_then(|policy| policy.logs.as_ref())
                    == Some(expected)
            })
    };
    let (origin, certificate) = {
        let guard = state.inner.read().await;
        if guard.device.enrollment != EnrollmentState::Enrolled
            || guard.active_bundle.is_none()
            || guard.last_sync.is_none()
            || !signal_enabled(&guard.device.spec, entry.signal)
            || !policy_matches(&guard.device.spec)
        {
            return UploadOutcome::Stop;
        }
        let (Some(origin), Some(certificate)) = (&guard.api_url, &guard.client_cert) else {
            return UploadOutcome::Stop;
        };
        if !SpoolScope::new(
            guard.device.id,
            origin,
            &certificate.ca_cert_pem,
            &state.identity_key.public_key_b64(),
        )
        .is_ok_and(|scope| scope == entry.scope)
        {
            return UploadOutcome::Stop;
        }
        (origin.clone(), certificate.clone())
    };
    let Some(url) = endpoint(&origin, entry.signal) else {
        return UploadOutcome::Stop;
    };
    let Ok(http) = crate::device_http_client(state, Some(&certificate)).await else {
        return UploadOutcome::RetryAfter(None);
    };
    let guard = state.inner.read().await;
    if guard.device.enrollment != EnrollmentState::Enrolled
        || guard.active_bundle.is_none()
        || guard.last_sync.is_none()
        || !signal_enabled(&guard.device.spec, entry.signal)
        || !policy_matches(&guard.device.spec)
        || guard.api_url.as_deref() != Some(origin.as_str())
        || guard
            .client_cert
            .as_ref()
            .map(|cert| cert.fingerprint_sha256.as_str())
            != Some(certificate.fingerprint_sha256.as_str())
        || !SpoolScope::new(
            guard.device.id,
            &origin,
            &certificate.ca_cert_pem,
            &state.identity_key.public_key_b64(),
        )
        .is_ok_and(|scope| scope == entry.scope)
    {
        return UploadOutcome::Stop;
    }
    let response = http
        .post(url)
        .header(header::CONTENT_TYPE, "application/x-protobuf")
        .header(header::CONTENT_ENCODING, "gzip")
        .body(entry.body.clone())
        .send()
        .await;
    drop(guard);
    match response {
        Ok(mut response) if response.status() == StatusCode::OK => {
            // Bound the response independently of the server's advertised length.
            let mut body = Vec::new();
            loop {
                match response.chunk().await {
                    Ok(Some(chunk)) if body.len().saturating_add(chunk.len()) <= 64 * 1024 => {
                        body.extend_from_slice(&chunk);
                    }
                    Ok(None) => {
                        return partial_response(entry.signal, &body, entry.records)
                            .unwrap_or(UploadOutcome::RetryAfter(None));
                    }
                    _ => return UploadOutcome::RetryAfter(None),
                }
            }
        }
        Ok(response) => classify(
            response.status(),
            response.headers().get(header::RETRY_AFTER),
            Utc::now(),
        ),
        Err(_) => UploadOutcome::RetryAfter(None),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn partial_acceptance_is_bounded_by_the_batch() {
        use opentelemetry_proto::tonic::collector::{
            logs::v1::{ExportLogsPartialSuccess, ExportLogsServiceResponse},
            metrics::v1::{ExportMetricsPartialSuccess, ExportMetricsServiceResponse},
        };
        let metrics = ExportMetricsServiceResponse {
            partial_success: Some(ExportMetricsPartialSuccess {
                rejected_data_points: 2,
                error_message: String::new(),
            }),
        }
        .encode_to_vec();
        assert_eq!(
            partial_response(Signal::Metrics, &metrics, 3),
            Some(UploadOutcome::PartiallySent(2))
        );
        assert_eq!(partial_response(Signal::Metrics, &metrics, 1), None);
        let logs = ExportLogsServiceResponse {
            partial_success: Some(ExportLogsPartialSuccess {
                rejected_log_records: -1,
                error_message: String::new(),
            }),
        }
        .encode_to_vec();
        assert_eq!(partial_response(Signal::Logs, &logs, 3), None);
        assert_eq!(partial_response(Signal::Metrics, &[0xff], 3), None);
        assert_eq!(
            partial_response(Signal::Metrics, &[], 3),
            Some(UploadOutcome::Sent)
        );
    }
    use axum::{
        Router,
        body::Bytes,
        extract::OriginalUri,
        http::HeaderMap,
        routing::{any, post},
    };
    use base64::{Engine as _, engine::general_purpose::STANDARD};
    use std::os::unix::fs::PermissionsExt as _;
    use std::{
        net::SocketAddr,
        sync::{
            Arc,
            atomic::{AtomicU16, AtomicUsize, Ordering},
        },
    };
    use tokio_rustls::rustls::{
        self,
        pki_types::{CertificateDer, PrivateKeyDer, pem::PemObject},
    };
    use zorva_core::{DeviceCa, DeviceIdentityKey};

    struct Sample;
    impl crate::telemetry::metrics::HostSource for Sample {
        fn sample(&mut self) -> crate::telemetry::metrics::HostSample {
            crate::telemetry::metrics::HostSample {
                cpu_utilization: Some(0.25),
                memory_total: 100,
                memory_used: 30,
                swap_total: 0,
                swap_used: 0,
                filesystems: vec![],
                load: [0.1, 0.2, 0.3],
                network: vec![],
                uptime_secs: 100,
                at: std::time::SystemTime::now(),
            }
        }
    }

    #[test]
    fn classifies_http_status_and_retry_after_without_reading_response_body() {
        let now = DateTime::parse_from_rfc3339("2026-01-01T00:00:00Z")
            .unwrap()
            .with_timezone(&Utc);
        let seconds = header::HeaderValue::from_static("7");
        for (status, outcome) in [
            (StatusCode::OK, UploadOutcome::Sent),
            (
                StatusCode::BAD_REQUEST,
                UploadOutcome::Drop(RejectReason::InvalidBatch),
            ),
            (
                StatusCode::PAYLOAD_TOO_LARGE,
                UploadOutcome::Drop(RejectReason::TooLarge),
            ),
            (StatusCode::FORBIDDEN, UploadOutcome::Stop),
            (
                StatusCode::TOO_MANY_REQUESTS,
                UploadOutcome::RetryAfter(Some(Duration::from_secs(7))),
            ),
            (
                StatusCode::SERVICE_UNAVAILABLE,
                UploadOutcome::RetryAfter(Some(Duration::from_secs(7))),
            ),
            (StatusCode::FOUND, UploadOutcome::RetryAfter(None)),
            (StatusCode::UNAUTHORIZED, UploadOutcome::RetryAfter(None)),
        ] {
            assert_eq!(classify(status, Some(&seconds), now), outcome);
        }
        let date = header::HeaderValue::from_static("Thu, 01 Jan 2026 00:00:09 GMT");
        assert_eq!(retry_after(Some(&date), now), Some(Duration::from_secs(9)));
        assert_eq!(
            retry_after(Some(&header::HeaderValue::from_static("invalid")), now),
            None
        );
    }

    #[test]
    fn endpoints_preserve_management_prefix_and_require_https() {
        assert_eq!(
            endpoint("https://manager.example/base/", Signal::Metrics)
                .unwrap()
                .as_str(),
            "https://manager.example/base/api/v1/telemetry/metrics"
        );
        assert_eq!(
            endpoint("https://manager.example", Signal::Logs)
                .unwrap()
                .as_str(),
            "https://manager.example/api/v1/telemetry/logs"
        );
        for bad in [
            "http://manager.example",
            "https://user@manager.example",
            "https://manager.example/?secret=x",
            "https://manager.example/#fragment",
        ] {
            assert!(endpoint(bad, Signal::Metrics).is_none());
        }
    }

    struct TlsListener {
        tcp: tokio::net::TcpListener,
        acceptor: tokio_rustls::TlsAcceptor,
    }
    impl axum::serve::Listener for TlsListener {
        type Io = tokio_rustls::server::TlsStream<tokio::net::TcpStream>;
        type Addr = SocketAddr;
        async fn accept(&mut self) -> (Self::Io, Self::Addr) {
            loop {
                let (stream, addr) = axum::serve::Listener::accept(&mut self.tcp).await;
                if let Ok(stream) = self.acceptor.accept(stream).await {
                    return (stream, addr);
                }
            }
        }
        fn local_addr(&self) -> std::io::Result<Self::Addr> {
            self.tcp.local_addr()
        }
    }

    #[tokio::test]
    #[expect(
        clippy::too_many_lines,
        reason = "exercises policy gates and HTTP outcomes against one client-authenticated TLS server"
    )]
    async fn upload_requires_device_certificate_and_uses_mtls() {
        let ca = DeviceCa::generate().unwrap();
        let server_key = DeviceIdentityKey::generate(false).unwrap();
        let public = STANDARD.decode(server_key.public_key_b64()).unwrap();
        let server_cert = ca.issue_localhost_server_cert(&public).unwrap();
        let mut roots = rustls::RootCertStore::empty();
        roots
            .add(CertificateDer::from(ca.ca_cert_der().to_vec()))
            .unwrap();
        let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
        let verifier = rustls::server::WebPkiClientVerifier::builder_with_provider(
            Arc::new(roots),
            Arc::clone(&provider),
        )
        .build()
        .unwrap();
        let config = rustls::ServerConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_client_cert_verifier(verifier)
            .with_single_cert(
                vec![CertificateDer::from_pem_slice(server_cert.as_bytes()).unwrap()],
                PrivateKeyDer::from_pem_slice(server_key.pkcs8_pem().as_bytes()).unwrap(),
            )
            .unwrap();
        let tcp = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = tcp.local_addr().unwrap().port();
        let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel();
        let status = Arc::new(AtomicU16::new(StatusCode::OK.as_u16()));
        let reply = Arc::clone(&status);
        let release = Arc::new(tokio::sync::Notify::new());
        let handler_release = Arc::clone(&release);
        let redirect_calls = Arc::new(AtomicUsize::new(0));
        let target_calls = Arc::clone(&redirect_calls);
        let app = Router::new()
            .route(
                "/api/v1/telemetry/metrics",
                post(
                    move |OriginalUri(uri): OriginalUri, headers: HeaderMap, body: Bytes| {
                        let tx = tx.clone();
                        let reply = Arc::clone(&reply);
                        let handler_release = Arc::clone(&handler_release);
                        async move {
                            tx.send((uri, headers, body)).unwrap();
                            if reply.load(Ordering::Relaxed) == 599 {
                                handler_release.notified().await;
                            }
                            (
                                StatusCode::from_u16(reply.load(Ordering::Relaxed)).unwrap(),
                                [
                                    (header::RETRY_AFTER, "7"),
                                    (header::LOCATION, "/redirect-target"),
                                ],
                            )
                        }
                    },
                ),
            )
            .route(
                "/redirect-target",
                any(move || {
                    let target_calls = Arc::clone(&target_calls);
                    async move {
                        target_calls.fetch_add(1, Ordering::Relaxed);
                        StatusCode::OK
                    }
                }),
            );
        let task = tokio::spawn(async move {
            axum::serve(
                TlsListener {
                    tcp,
                    acceptor: tokio_rustls::TlsAcceptor::from(Arc::new(config)),
                },
                app,
            )
            .await
            .unwrap();
        });
        let signing_key = zorva_core::PolicySigningKey::generate("test-policy").unwrap();
        let state = ServiceState::new(&crate::ServiceConfig {
            api_url: Some(format!("https://127.0.0.1:{port}")),
            platform: zorva_core::Platform::Fedora,
            trusted_policy_keys: vec![signing_key.public_key()],
            management_ca: Some(
                reqwest::Certificate::from_pem(ca.ca_cert_pem().as_bytes()).unwrap(),
            ),
            ..Default::default()
        });
        let entry = SpoolEntry {
            generation: uuid::Uuid::new_v4(),
            scope: SpoolScope::new(
                state.inner.read().await.device.id,
                &format!("https://127.0.0.1:{port}"),
                ca.ca_cert_pem(),
                &state.identity_key.public_key_b64(),
            )
            .unwrap(),
            sequence: 1,
            signal: Signal::Metrics,
            records: 1,
            body: Bytes::from_static(b"fixture"),
        };
        assert_eq!(upload(&state, &entry).await, UploadOutcome::Stop);
        let public = STANDARD
            .decode(state.identity_key.public_key_b64())
            .unwrap();
        {
            let mut guard = state.inner.write().await;
            let cert = ca
                .issue_client_cert(guard.device.id, &public, 3600)
                .unwrap();
            guard.client_cert = Some(cert);
            guard.device.enrollment = EnrollmentState::Enrolled;
        }
        // An enrolled device with a certificate and local opt-in still needs a verified bundle.
        state.inner.write().await.device.spec.telemetry = Some(zorva_core::TelemetryPolicy {
            metrics: Some(zorva_core::MetricsPolicy::default()),
            logs: None,
        });
        assert_eq!(upload(&state, &entry).await, UploadOutcome::Stop);
        assert!(rx.try_recv().is_err());
        {
            let mut guard = state.inner.write().await;
            let payload = zorva_core::PolicyBundlePayload {
                version: zorva_core::POLICY_BUNDLE_SCHEMA_VERSION,
                device_id: guard.device.id,
                sequence: 1,
                issued_at: Utc::now(),
                expires_at: None,
                spec: guard.device.spec.clone(),
            };
            let bundle = signing_key.sign(&payload).unwrap();
            assert!(
                state
                    .policy_keyring
                    .verify(&bundle, guard.device.id, 0, Utc::now())
                    .is_ok()
            );
            guard.active_bundle = Some(bundle);
            guard.last_sync = Some(Utc::now());
            guard.device.spec.telemetry = None;
        }
        assert_eq!(upload(&state, &entry).await, UploadOutcome::Stop);
        assert!(rx.try_recv().is_err());
        {
            let mut guard = state.inner.write().await;
            guard.device.spec.telemetry = Some(zorva_core::TelemetryPolicy {
                metrics: Some(zorva_core::MetricsPolicy { interval_secs: 14 }),
                logs: None,
            });
        }
        assert_eq!(upload(&state, &entry).await, UploadOutcome::Stop);
        assert!(rx.try_recv().is_err());
        state.inner.write().await.device.spec.telemetry = Some(zorva_core::TelemetryPolicy {
            metrics: None,
            logs: Some(zorva_core::LogsPolicy::default()),
        });
        assert_eq!(upload(&state, &entry).await, UploadOutcome::Stop);
        assert!(rx.try_recv().is_err());
        let mut log_entry = entry.clone();
        log_entry.signal = Signal::Logs;
        let old_policy = zorva_core::LogsPolicy {
            include_user_sessions: true,
            ..Default::default()
        };
        assert_eq!(
            upload_for_policy(&state, &log_entry, Some(&old_policy)).await,
            UploadOutcome::Stop
        );
        assert_eq!(upload(&state, &log_entry).await, UploadOutcome::Stop);
        assert!(rx.try_recv().is_err());
        state.inner.write().await.device.spec.telemetry = Some(zorva_core::TelemetryPolicy {
            metrics: Some(zorva_core::MetricsPolicy::default()),
            logs: None,
        });
        let last_sync = state.inner.write().await.last_sync.take();
        assert_eq!(upload(&state, &entry).await, UploadOutcome::Stop);
        assert!(rx.try_recv().is_err());
        state.inner.write().await.last_sync = last_sync;
        let mut foreign = entry.clone();
        foreign.scope = SpoolScope::new(
            state.inner.read().await.device.id,
            "https://another-manager.example",
            ca.ca_cert_pem(),
            &state.identity_key.public_key_b64(),
        )
        .unwrap();
        assert_eq!(upload(&state, &foreign).await, UploadOutcome::Stop);
        assert!(rx.try_recv().is_err());

        // Exercise capture, durable spool, mTLS delivery, and acknowledgement
        // together against the client-authenticated loopback server.
        let dir = tempfile::tempdir().unwrap();
        std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o700)).unwrap();
        let spool =
            crate::telemetry::spool::Spool::open(dir.path(), 1_000_000, &entry.scope).unwrap();
        let captured = crate::telemetry::capture::capture_metrics(&state, &spool, &mut Sample)
            .await
            .unwrap();
        assert!(matches!(
            captured,
            crate::telemetry::capture::CaptureResult::Captured { .. }
        ));
        let queued = spool.oldest().unwrap().unwrap();
        let (_cancel_tx, mut cancel) = tokio::sync::oneshot::channel();
        let mut driver = crate::telemetry::driver::DeliveryDriver::default();
        assert_eq!(
            driver.attempt(&spool, &state, &mut cancel).await.unwrap(),
            crate::telemetry::driver::DeliveryStep::Delivered
        );
        let (_, received_headers, received_body) =
            tokio::time::timeout(Duration::from_secs(2), rx.recv())
                .await
                .unwrap()
                .unwrap();
        assert_eq!(received_headers[header::CONTENT_ENCODING], "gzip");
        assert_eq!(received_body, queued.body);
        let mut decoded = Vec::new();
        std::io::Read::read_to_end(
            &mut flate2::read::GzDecoder::new(received_body.as_ref()),
            &mut decoded,
        )
        .unwrap();
        let request = <opentelemetry_proto::tonic::collector::metrics::v1::ExportMetricsServiceRequest as prost::Message>::decode(decoded.as_slice()).unwrap();
        assert_eq!(
            request.resource_metrics[0].scope_metrics[0].metrics.len(),
            zorva_core::METRIC_NAMES.len()
        );
        let names: std::collections::BTreeSet<_> = request.resource_metrics[0].scope_metrics[0]
            .metrics
            .iter()
            .map(|metric| metric.name.as_str())
            .collect();
        assert_eq!(names, zorva_core::METRIC_NAMES.iter().copied().collect());
        assert!(spool.oldest().unwrap().is_none());
        assert!(driver.last_upload_at().is_some());

        assert_eq!(upload(&state, &entry).await, UploadOutcome::Sent);
        let (uri, headers, body) = tokio::time::timeout(Duration::from_secs(2), rx.recv())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(uri.path(), "/api/v1/telemetry/metrics");
        assert_eq!(headers[header::CONTENT_TYPE], "application/x-protobuf");
        assert_eq!(headers[header::CONTENT_ENCODING], "gzip");
        assert_eq!(body.as_ref(), b"fixture");
        for (code, expected) in [
            (
                StatusCode::BAD_REQUEST,
                UploadOutcome::Drop(RejectReason::InvalidBatch),
            ),
            (
                StatusCode::PAYLOAD_TOO_LARGE,
                UploadOutcome::Drop(RejectReason::TooLarge),
            ),
            (StatusCode::FORBIDDEN, UploadOutcome::Stop),
            (
                StatusCode::TOO_MANY_REQUESTS,
                UploadOutcome::RetryAfter(Some(Duration::from_secs(7))),
            ),
            (
                StatusCode::SERVICE_UNAVAILABLE,
                UploadOutcome::RetryAfter(Some(Duration::from_secs(7))),
            ),
            (StatusCode::FOUND, UploadOutcome::RetryAfter(None)),
        ] {
            status.store(code.as_u16(), Ordering::Relaxed);
            assert_eq!(upload(&state, &entry).await, expected, "{code}");
            tokio::time::timeout(Duration::from_secs(2), rx.recv())
                .await
                .unwrap()
                .unwrap();
        }
        assert_eq!(redirect_calls.load(Ordering::Relaxed), 0);
        // The server has received the request, but cancellation must drop the
        // pending response future and leave the batch in the local spool.
        let directory = tempfile::tempdir().unwrap();
        std::fs::set_permissions(directory.path(), std::fs::Permissions::from_mode(0o700)).unwrap();
        let spool = Arc::new(
            super::super::spool::Spool::open(directory.path(), 100, &entry.scope).unwrap(),
        );
        spool.push(Signal::Metrics, 1, b"fixture").unwrap();
        status.store(599, Ordering::Relaxed);
        let (cancel_tx, mut cancel_rx) = tokio::sync::oneshot::channel();
        let worker_spool = Arc::clone(&spool);
        let worker_state = state.clone();
        let worker = tokio::spawn(async move {
            super::super::driver::DeliveryDriver::default()
                .attempt(&worker_spool, &worker_state, &mut cancel_rx)
                .await
                .unwrap()
        });
        tokio::time::timeout(Duration::from_secs(2), rx.recv())
            .await
            .unwrap()
            .unwrap();
        cancel_tx.send(()).unwrap();
        assert_eq!(
            tokio::time::timeout(Duration::from_secs(2), worker)
                .await
                .unwrap()
                .unwrap(),
            super::super::driver::DeliveryStep::Cancelled
        );
        assert_eq!(spool.oldest().unwrap().unwrap().body.as_ref(), b"fixture");
        release.notify_waiters();
        task.abort();
    }
}
