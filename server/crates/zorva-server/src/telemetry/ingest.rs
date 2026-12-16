//! Bounded decoding and trusted resource attribution for OTLP batches.

use axum::{
    Extension, Json,
    body::{Body, to_bytes},
    extract::{Request, State, connect_info::ConnectInfo},
    http::{HeaderMap, HeaderValue, StatusCode, header},
    response::{IntoResponse, Response},
};
use flate2::read::MultiGzDecoder;
use opentelemetry_proto::tonic::{
    collector::{
        logs::v1::{ExportLogsServiceRequest, ExportLogsServiceResponse},
        metrics::v1::{ExportMetricsServiceRequest, ExportMetricsServiceResponse},
    },
    common::v1::{AnyValue, KeyValue, any_value},
    metrics::v1::{Exemplar, metric},
    resource::v1::Resource,
};
use prost::Message;
use sqlx::Row;
use std::{
    collections::{HashMap, VecDeque},
    io::Read,
    sync::{Arc, Mutex},
    time::{Duration, Instant},
};

const MAX_COMPRESSED: usize = 4 * 1024 * 1024;
const MAX_DECOMPRESSED: u64 = 16 * 1024 * 1024;
const REQUESTS_PER_MINUTE: usize = 120;
const WINDOW: Duration = Duration::from_secs(60);
const MAX_RATE_DEVICES: usize = 16_384;

#[derive(Debug, PartialEq, Eq)]
pub(super) enum LimitError {
    Limited(Duration),
    Unavailable,
}

/// An in-process rolling window. Active devices are never evicted to make
/// room, so an attacker cannot reset another device's limit by churning IDs.
#[derive(Debug)]
pub(super) struct RateLimiter {
    windows: Mutex<HashMap<zorva_core::DeviceId, VecDeque<Instant>>>,
    max_devices: usize,
}

#[derive(Debug)]
pub(crate) struct IngestState {
    limiter: RateLimiter,
    slots: Arc<tokio::sync::Semaphore>,
    last_data: Mutex<HashMap<zorva_core::DeviceId, chrono::DateTime<chrono::Utc>>>,
}

impl Default for IngestState {
    fn default() -> Self {
        Self {
            limiter: RateLimiter::default(),
            slots: Arc::new(tokio::sync::Semaphore::new(4)),
            last_data: Mutex::new(HashMap::new()),
        }
    }
}

pub(super) async fn last_data_at(
    state: &crate::AppState,
    id: zorva_core::DeviceId,
) -> Result<Option<chrono::DateTime<chrono::Utc>>, crate::ApiError> {
    match &state.store {
        crate::DeviceStore::Memory(_) => state
            .telemetry_ingest
            .last_data
            .lock()
            .map(|last| last.get(&id).copied())
            .map_err(|_| crate::ApiError::Internal),
        crate::DeviceStore::Postgres(pool) => {
            let value: Option<Option<chrono::DateTime<chrono::Utc>>> = sqlx::query_scalar(
                "SELECT last_data_at FROM device_telemetry_ingest_state WHERE device_id = $1",
            )
            .bind(id.as_uuid())
            .fetch_optional(pool)
            .await
            .map_err(|_| crate::ApiError::Internal)?;
            Ok(value.flatten())
        }
    }
}

impl Default for RateLimiter {
    fn default() -> Self {
        Self {
            windows: Mutex::new(HashMap::new()),
            max_devices: MAX_RATE_DEVICES,
        }
    }
}

fn expire(window: &mut VecDeque<Instant>, now: Instant) {
    while window
        .front()
        .is_some_and(|time| now.saturating_duration_since(*time) >= WINDOW)
    {
        window.pop_front();
    }
}

impl RateLimiter {
    pub(super) fn check(&self, id: zorva_core::DeviceId, now: Instant) -> Result<(), LimitError> {
        let mut windows = self.windows.lock().map_err(|_| LimitError::Unavailable)?;
        if !windows.contains_key(&id) && windows.len() >= self.max_devices {
            windows.retain(|_, entries| {
                expire(entries, now);
                !entries.is_empty()
            });
            if windows.len() >= self.max_devices {
                return Err(LimitError::Unavailable);
            }
        }
        let entries = windows.entry(id).or_default();
        expire(entries, now);
        if entries.len() >= REQUESTS_PER_MINUTE {
            let elapsed =
                now.saturating_duration_since(*entries.front().expect("nonempty rate window"));
            return Err(LimitError::Limited(WINDOW.saturating_sub(elapsed)));
        }
        entries.push_back(now);
        Ok(())
    }
}

/// Use the database clock and a row lock so multiple server replicas share
/// one rolling request window for each enrolled device.
async fn check_postgres_limit(
    pool: &sqlx::PgPool,
    id: zorva_core::DeviceId,
) -> Result<(), LimitError> {
    let mut tx = pool.begin().await.map_err(|_| LimitError::Unavailable)?;
    sqlx::query("INSERT INTO device_telemetry_ingest_state (device_id) VALUES ($1) ON CONFLICT (device_id) DO NOTHING")
        .bind(id.as_uuid()).execute(&mut *tx).await.map_err(|_| LimitError::Unavailable)?;
    let row = sqlx::query(
        "SELECT request_times FROM device_telemetry_ingest_state WHERE device_id = $1 FOR UPDATE",
    )
    .bind(id.as_uuid())
    .fetch_one(&mut *tx)
    .await
    .map_err(|_| LimitError::Unavailable)?;
    let mut requests: Vec<chrono::DateTime<chrono::Utc>> = row
        .try_get("request_times")
        .map_err(|_| LimitError::Unavailable)?;
    let now: chrono::DateTime<chrono::Utc> = sqlx::query_scalar("SELECT clock_timestamp()")
        .fetch_one(&mut *tx)
        .await
        .map_err(|_| LimitError::Unavailable)?;
    requests.retain(|at| *at > now - chrono::Duration::seconds(60));
    if requests.len() >= REQUESTS_PER_MINUTE {
        let earliest = requests.iter().min().ok_or(LimitError::Unavailable)?;
        let remaining = (*earliest + chrono::Duration::seconds(60) - now)
            .to_std()
            .unwrap_or_default();
        return Err(LimitError::Limited(remaining));
    }
    requests.push(now);
    sqlx::query("UPDATE device_telemetry_ingest_state SET request_times = $2 WHERE device_id = $1")
        .bind(id.as_uuid())
        .bind(&requests)
        .execute(&mut *tx)
        .await
        .map_err(|_| LimitError::Unavailable)?;
    tx.commit().await.map_err(|_| LimitError::Unavailable)?;
    Ok(())
}

pub(super) async fn check_limit(
    store: &crate::DeviceStore,
    limiter: &RateLimiter,
    id: zorva_core::DeviceId,
) -> Result<(), LimitError> {
    match store {
        crate::DeviceStore::Memory(_) => limiter.check(id, Instant::now()),
        crate::DeviceStore::Postgres(pool) => check_postgres_limit(pool, id).await,
    }
}

async fn record_receipt(state: &crate::AppState, id: zorva_core::DeviceId) -> Result<(), ()> {
    match &state.store {
        crate::DeviceStore::Memory(_) => {
            let mut last = state.telemetry_ingest.last_data.lock().map_err(|_| ())?;
            if !last.contains_key(&id)
                && last.len() >= MAX_RATE_DEVICES
                && let Some(oldest) = last.iter().min_by_key(|(_, at)| *at).map(|(id, _)| *id)
            {
                last.remove(&oldest);
            }
            last.insert(id, chrono::Utc::now());
        }
        crate::DeviceStore::Postgres(pool) => {
            let result = sqlx::query("UPDATE device_telemetry_ingest_state SET last_data_at = GREATEST(last_data_at, clock_timestamp()) WHERE device_id = $1")
                .bind(id.as_uuid()).execute(pool).await.map_err(|_| ())?;
            if result.rows_affected() != 1 {
                return Err(());
            }
        }
    }
    Ok(())
}

fn problem(status: StatusCode, kind: &'static str, detail: &'static str) -> Response {
    let body = zorva_core::ProblemDetails::new(
        format!("https://openhatos.org/problems/{kind}"),
        status.canonical_reason().unwrap_or("Error"),
        status.as_u16(),
        detail,
    );
    (
        status,
        [(
            header::CONTENT_TYPE,
            HeaderValue::from_static("application/problem+json"),
        )],
        Json(body),
    )
        .into_response()
}

fn valid_encoding(headers: &HeaderMap) -> bool {
    let content_type = headers
        .get(header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.split(';').next())
        .is_some_and(|v| v.trim().eq_ignore_ascii_case("application/x-protobuf"));
    let gzip = headers
        .get(header::CONTENT_ENCODING)
        .and_then(|v| v.to_str().ok())
        .is_some_and(|v| v.trim().eq_ignore_ascii_case("gzip"));
    content_type && gzip
}

fn sanitized_acknowledgement(signal: Signal, bytes: &[u8]) -> Result<Vec<u8>, ()> {
    match signal {
        Signal::Metrics => {
            let mut response = ExportMetricsServiceResponse::decode(bytes).map_err(|_| ())?;
            if let Some(partial) = &mut response.partial_success {
                if partial.rejected_data_points < 0 {
                    return Err(());
                }
                if !partial.error_message.is_empty() {
                    "Telemetry store reported partial acceptance."
                        .clone_into(&mut partial.error_message);
                }
            }
            Ok(response.encode_to_vec())
        }
        Signal::Logs => {
            let mut response = ExportLogsServiceResponse::decode(bytes).map_err(|_| ())?;
            if let Some(partial) = &mut response.partial_success {
                if partial.rejected_log_records < 0 {
                    return Err(());
                }
                if !partial.error_message.is_empty() {
                    "Telemetry store reported partial acceptance."
                        .clone_into(&mut partial.error_message);
                }
            }
            Ok(response.encode_to_vec())
        }
    }
}

#[utoipa::path(post, path = "/api/v1/telemetry/metrics", security(("device_certificate" = [])),
    request_body(content = Vec<u8>, content_type = "application/x-protobuf"),
    responses((status = 200, description = "Metrics accepted"), (status = 403, description = "Device or policy denied"), (status = 413, description = "Batch too large"), (status = 429, description = "Rate limit exceeded"), (status = 503, description = "Telemetry store unavailable")))]
pub(crate) async fn ingest_metrics(
    State(state): State<crate::AppState>,
    peer: Option<Extension<ConnectInfo<crate::tls::TlsPeer>>>,
    request: Request,
) -> Response {
    ingest(state, peer, request, Signal::Metrics).await
}

#[utoipa::path(post, path = "/api/v1/telemetry/logs", security(("device_certificate" = [])),
    request_body(content = Vec<u8>, content_type = "application/x-protobuf"),
    responses((status = 200, description = "Logs accepted"), (status = 403, description = "Device or policy denied"), (status = 413, description = "Batch too large"), (status = 429, description = "Rate limit exceeded"), (status = 503, description = "Telemetry store unavailable")))]
pub(crate) async fn ingest_logs(
    State(state): State<crate::AppState>,
    peer: Option<Extension<ConnectInfo<crate::tls::TlsPeer>>>,
    request: Request,
) -> Response {
    ingest(state, peer, request, Signal::Logs).await
}

#[expect(
    clippy::too_many_lines,
    reason = "keeps authorization, limits, attribution, and forwarding in order"
)]
async fn ingest(
    state: crate::AppState,
    peer: Option<Extension<ConnectInfo<crate::tls::TlsPeer>>>,
    request: Request,
    signal: Signal,
) -> Response {
    let record = match authorize(&state.store, peer.clone(), signal).await {
        Ok(record) => record,
        Err(crate::ApiError::Forbidden(reason)) if reason == "telemetry-disabled" => {
            return problem(
                StatusCode::FORBIDDEN,
                "telemetry-disabled",
                "The signal is disabled by policy.",
            );
        }
        Err(crate::ApiError::Internal) => return crate::ApiError::Internal.into_response(),
        Err(_) => {
            return problem(
                StatusCode::FORBIDDEN,
                "forbidden",
                "Telemetry is not authorized.",
            );
        }
    };
    match check_limit(&state.store, &state.telemetry_ingest.limiter, record.id).await {
        Ok(()) => {}
        Err(LimitError::Limited(delay)) => {
            let seconds = delay
                .as_secs()
                .saturating_add(u64::from(delay.subsec_nanos() != 0))
                .max(1);
            let mut response = problem(
                StatusCode::TOO_MANY_REQUESTS,
                "rate-limited",
                "Telemetry request rate exceeded.",
            );
            if let Ok(value) = HeaderValue::from_str(&seconds.to_string()) {
                response.headers_mut().insert(header::RETRY_AFTER, value);
            }
            return response;
        }
        Err(LimitError::Unavailable) => {
            return problem(
                StatusCode::SERVICE_UNAVAILABLE,
                "telemetry-unavailable",
                "Telemetry is temporarily unavailable.",
            );
        }
    }
    let Some(client) = &state.telemetry else {
        return problem(
            StatusCode::SERVICE_UNAVAILABLE,
            "telemetry-unavailable",
            "Telemetry is not configured.",
        );
    };
    if !valid_encoding(request.headers()) {
        return problem(
            StatusCode::UNSUPPORTED_MEDIA_TYPE,
            "unsupported-media-type",
            "Telemetry requires gzip-encoded OTLP Protobuf.",
        );
    }
    let Ok(permit) = state.telemetry_ingest.slots.clone().try_acquire_owned() else {
        return problem(
            StatusCode::SERVICE_UNAVAILABLE,
            "telemetry-unavailable",
            "Telemetry is temporarily busy.",
        );
    };
    let permit = Arc::new(permit);
    let Ok(body) = to_bytes(request.into_body(), MAX_COMPRESSED).await else {
        return problem(
            StatusCode::PAYLOAD_TOO_LARGE,
            "payload-too-large",
            "Compressed telemetry exceeds the size limit.",
        );
    };
    let id = record.id.to_string();
    let hostname = record.hostname.clone();
    let task_permit = Arc::clone(&permit);
    let prepared = tokio::task::spawn_blocking(move || {
        let _permit = task_permit;
        match signal {
            Signal::Metrics => prepare_metrics(&body, &id, &hostname),
            Signal::Logs => prepare_logs(&body, &id, &hostname),
        }
    })
    .await;
    let body = match prepared {
        Ok(Ok(body)) => body,
        Ok(Err(DecodeError::TooLarge)) => {
            return problem(
                StatusCode::PAYLOAD_TOO_LARGE,
                "payload-too-large",
                "Telemetry exceeds the decompressed size limit.",
            );
        }
        Ok(Err(DecodeError::Invalid)) => {
            return problem(
                StatusCode::BAD_REQUEST,
                "bad-request",
                "Telemetry is not valid gzip OTLP Protobuf.",
            );
        }
        Err(_) => return crate::ApiError::Internal.into_response(),
    };
    let _permit = permit;
    match authorize(&state.store, peer, signal).await {
        Ok(current) if current.id == record.id && current.hostname == record.hostname => {}
        Err(crate::ApiError::Internal) => return crate::ApiError::Internal.into_response(),
        _ => {
            return problem(
                StatusCode::FORBIDDEN,
                "telemetry-disabled",
                "Telemetry authorization changed.",
            );
        }
    }
    let signal_name = match signal {
        Signal::Metrics => "metrics",
        Signal::Logs => "logs",
    };
    let Ok(response) = client.ingest(signal_name, body).await else {
        return problem(
            StatusCode::SERVICE_UNAVAILABLE,
            "telemetry-unavailable",
            "Telemetry store is unavailable.",
        );
    };
    let Ok(response) = sanitized_acknowledgement(signal, &response) else {
        return problem(
            StatusCode::SERVICE_UNAVAILABLE,
            "telemetry-unavailable",
            "Telemetry store returned an invalid response.",
        );
    };
    if record_receipt(&state, record.id).await.is_err() {
        return problem(
            StatusCode::SERVICE_UNAVAILABLE,
            "telemetry-unavailable",
            "Telemetry receipt could not be recorded.",
        );
    }
    (
        StatusCode::OK,
        [(
            header::CONTENT_TYPE,
            HeaderValue::from_static("application/x-protobuf"),
        )],
        Body::from(response),
    )
        .into_response()
}

#[derive(Clone, Copy)]
pub(super) enum Signal {
    Metrics,
    Logs,
}

/// Derive the device exclusively from the verified TLS fingerprint, then
/// check the same inherited policy used for signed device synchronization.
pub(super) async fn authorize(
    store: &crate::DeviceStore,
    peer: Option<Extension<ConnectInfo<crate::tls::TlsPeer>>>,
    signal: Signal,
) -> Result<zorva_core::DeviceRecord, crate::ApiError> {
    let forbidden = || crate::ApiError::Forbidden("telemetry is not authorized".to_owned());
    let fingerprint = peer
        .as_ref()
        .and_then(|Extension(ConnectInfo(peer))| peer.fingerprint.as_deref())
        .ok_or_else(forbidden)?;
    let id = match store {
        crate::DeviceStore::Memory(memory) => memory
            .read()
            .await
            .certificates
            .get(fingerprint)
            .map(|cert| cert.device_id),
        crate::DeviceStore::Postgres(pool) => {
            let rows = sqlx::query(
                "SELECT device_id FROM device_certificates WHERE fingerprint_sha256 = $1 LIMIT 2",
            )
            .bind(fingerprint)
            .fetch_all(pool)
            .await
            .map_err(|_| crate::ApiError::Internal)?;
            if rows.len() != 1 {
                return Err(forbidden());
            }
            Some(zorva_core::DeviceId::from_uuid(
                rows[0]
                    .try_get::<uuid::Uuid, _>("device_id")
                    .map_err(|_| crate::ApiError::Internal)?,
            ))
        }
    }
    .ok_or_else(forbidden)?;
    crate::require_device_tls_identity(store, id, peer)
        .await
        .map_err(|error| match error {
            crate::ApiError::Internal => crate::ApiError::Internal,
            _ => forbidden(),
        })?;
    let record = crate::raw_device(store, id)
        .await
        .map_err(|error| match error {
            crate::ApiError::NotFound(_) => forbidden(),
            other => other,
        })?;
    if record.enrollment != zorva_core::EnrollmentState::Enrolled {
        return Err(forbidden());
    }
    let effective =
        crate::fleet::effective_policy_without_exceptions(store, id, &record.spec).await?;
    let enabled = effective.telemetry.as_ref().is_some_and(|policy| {
        policy.validate().is_ok()
            && match signal {
                Signal::Metrics => policy.metrics.is_some(),
                Signal::Logs => policy.logs.is_some(),
            }
    });
    if !enabled {
        return Err(crate::ApiError::Forbidden("telemetry-disabled".to_owned()));
    }
    Ok(record)
}

#[derive(Debug, PartialEq, Eq)]
pub(super) enum DecodeError {
    TooLarge,
    Invalid,
}

fn decode_gzip(body: &[u8]) -> Result<Vec<u8>, DecodeError> {
    if body.len() > MAX_COMPRESSED {
        return Err(DecodeError::TooLarge);
    }
    let mut output = Vec::new();
    MultiGzDecoder::new(body)
        .take(MAX_DECOMPRESSED + 1)
        .read_to_end(&mut output)
        .map_err(|_| DecodeError::Invalid)?;
    if output.len() as u64 > MAX_DECOMPRESSED {
        return Err(DecodeError::TooLarge);
    }
    Ok(output)
}

fn attribute(key: &str, value: &str) -> KeyValue {
    KeyValue {
        key: key.to_owned(),
        value: Some(AnyValue {
            value: Some(any_value::Value::StringValue(value.to_owned())),
        }),
        ..Default::default()
    }
}

fn is_reserved(key: &str) -> bool {
    // OpenObserve normalizes uppercase to lowercase and punctuation to `_`.
    // Reserve the whole namespace, including `zorva` as a nested-value key.
    let normalized: String = key
        .chars()
        .map(|c| {
            if c.is_lowercase() || c.is_numeric() {
                c
            } else if c.is_uppercase() {
                c.to_lowercase().next().unwrap_or(c)
            } else {
                '_'
            }
        })
        .collect();
    normalized == "zorva" || normalized.starts_with("zorva_")
}

fn sanitize(attributes: &mut Vec<KeyValue>) -> Result<(), DecodeError> {
    if attributes.iter().any(|item| item.key_strindex != 0) {
        return Err(DecodeError::Invalid);
    }
    attributes.retain(|item| !is_reserved(&item.key));
    Ok(())
}

fn sanitize_exemplars(exemplars: &mut [Exemplar]) -> Result<(), DecodeError> {
    for exemplar in exemplars {
        sanitize(&mut exemplar.filtered_attributes)?;
    }
    Ok(())
}

fn stamp(
    resource: &mut Option<Resource>,
    device_id: &str,
    hostname: &str,
) -> Result<(), DecodeError> {
    let resource = resource.get_or_insert_with(Resource::default);
    // String-table key references belong to OTLP profiles, not logs or metrics.
    // Reject them so an upstream decoder cannot reinterpret an unchecked key.
    sanitize(&mut resource.attributes)?;
    resource
        .attributes
        .push(attribute("zorva.device.id", device_id));
    resource
        .attributes
        .push(attribute("zorva.device.hostname", hostname));
    Ok(())
}

pub(super) fn prepare_metrics(
    body: &[u8],
    device_id: &str,
    hostname: &str,
) -> Result<Vec<u8>, DecodeError> {
    let decoded = decode_gzip(body)?;
    let mut request = ExportMetricsServiceRequest::decode(decoded.as_slice())
        .map_err(|_| DecodeError::Invalid)?;
    for resource in &mut request.resource_metrics {
        stamp(&mut resource.resource, device_id, hostname)?;
        for scope in &mut resource.scope_metrics {
            if let Some(scope) = &mut scope.scope {
                sanitize(&mut scope.attributes)?;
            }
            for metric in &mut scope.metrics {
                match &mut metric.data {
                    Some(metric::Data::Gauge(data)) => {
                        for point in &mut data.data_points {
                            sanitize(&mut point.attributes)?;
                            sanitize_exemplars(&mut point.exemplars)?;
                        }
                    }
                    Some(metric::Data::Sum(data)) => {
                        for point in &mut data.data_points {
                            sanitize(&mut point.attributes)?;
                            sanitize_exemplars(&mut point.exemplars)?;
                        }
                    }
                    Some(metric::Data::Histogram(data)) => {
                        for point in &mut data.data_points {
                            sanitize(&mut point.attributes)?;
                            sanitize_exemplars(&mut point.exemplars)?;
                        }
                    }
                    Some(metric::Data::ExponentialHistogram(data)) => {
                        for point in &mut data.data_points {
                            sanitize(&mut point.attributes)?;
                            sanitize_exemplars(&mut point.exemplars)?;
                        }
                    }
                    Some(metric::Data::Summary(data)) => {
                        for point in &mut data.data_points {
                            sanitize(&mut point.attributes)?;
                        }
                    }
                    None => {}
                }
            }
        }
    }
    Ok(request.encode_to_vec())
}

pub(super) fn prepare_logs(
    body: &[u8],
    device_id: &str,
    hostname: &str,
) -> Result<Vec<u8>, DecodeError> {
    let decoded = decode_gzip(body)?;
    let mut request =
        ExportLogsServiceRequest::decode(decoded.as_slice()).map_err(|_| DecodeError::Invalid)?;
    for resource in &mut request.resource_logs {
        stamp(&mut resource.resource, device_id, hostname)?;
        for scope in &mut resource.scope_logs {
            if let Some(scope) = &mut scope.scope {
                sanitize(&mut scope.attributes)?;
            }
            for record in &mut scope.log_records {
                sanitize(&mut record.attributes)?;
            }
        }
    }
    Ok(request.encode_to_vec())
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::{Router, body::Body, http::Request, routing::post};
    use flate2::{Compression, write::GzEncoder};
    use opentelemetry_proto::tonic::{
        logs::v1::{LogRecord, ResourceLogs, ScopeLogs},
        metrics::v1::{Gauge, Metric, NumberDataPoint, ResourceMetrics, ScopeMetrics},
    };
    use std::io::Write;
    use tower::ServiceExt;

    type Captured = Arc<Mutex<Vec<(String, HeaderMap, Vec<u8>)>>>;

    async fn fake_store() -> (
        crate::telemetry::o2::O2Client,
        Captured,
        tokio::task::JoinHandle<()>,
    ) {
        async fn capture(
            State(seen): State<Captured>,
            uri: axum::extract::OriginalUri,
            headers: HeaderMap,
            body: axum::body::Bytes,
        ) -> (StatusCode, Vec<u8>) {
            let metrics = uri.0.path().ends_with("/metrics");
            seen.lock()
                .unwrap()
                .push((uri.0.path().to_owned(), headers, body.to_vec()));
            let body = if metrics {
                ExportMetricsServiceResponse {
                    partial_success: Some(opentelemetry_proto::tonic::collector::metrics::v1::ExportMetricsPartialSuccess {
                        rejected_data_points: 1,
                        error_message: "synthetic partial result".into(),
                    }),
                }.encode_to_vec()
            } else {
                Vec::new()
            };
            (StatusCode::OK, body)
        }
        let seen = Captured::default();
        let app = Router::new()
            .route("/api/default/v1/metrics", post(capture))
            .route("/api/default/v1/logs", post(capture))
            .with_state(seen.clone());
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let server = tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
        let config = crate::telemetry::o2::O2Config::from_values(
            Some(&format!("http://{address}")),
            Some("user"),
            Some("password"),
            None,
        )
        .unwrap()
        .unwrap();
        (
            crate::telemetry::o2::O2Client::new(config).unwrap(),
            seen,
            server,
        )
    }

    fn request(
        path: &str,
        body: Vec<u8>,
        peer: Option<ConnectInfo<crate::tls::TlsPeer>>,
    ) -> Request<Body> {
        let mut builder = Request::builder()
            .method("POST")
            .uri(path)
            .header(header::CONTENT_TYPE, "application/x-protobuf")
            .header(header::CONTENT_ENCODING, "gzip");
        if let Some(peer) = peer {
            builder = builder.extension(peer);
        }
        builder.body(Body::from(body)).unwrap()
    }

    #[test]
    fn rate_limit_is_per_device_and_uses_a_rolling_minute() {
        let limiter = RateLimiter::default();
        let first = zorva_core::DeviceId::new();
        let second = zorva_core::DeviceId::new();
        let start = Instant::now();
        for _ in 0..REQUESTS_PER_MINUTE {
            assert_eq!(limiter.check(first, start), Ok(()));
        }
        assert_eq!(
            limiter.check(first, start),
            Err(LimitError::Limited(WINDOW))
        );
        assert_eq!(
            limiter.check(first, start + Duration::from_secs(59)),
            Err(LimitError::Limited(Duration::from_secs(1)))
        );
        assert_eq!(limiter.check(second, start), Ok(()));
        assert_eq!(limiter.check(first, start + WINDOW), Ok(()));
    }

    #[test]
    fn rate_limit_does_not_evict_active_devices_and_expires_old_entries() {
        let limiter = RateLimiter {
            windows: Mutex::new(HashMap::new()),
            max_devices: 1,
        };
        let first = zorva_core::DeviceId::new();
        let second = zorva_core::DeviceId::new();
        let start = Instant::now();
        assert_eq!(limiter.check(first, start), Ok(()));
        assert_eq!(limiter.check(second, start), Err(LimitError::Unavailable));
        assert_eq!(limiter.check(second, start + WINDOW), Ok(()));
    }

    #[test]
    fn concurrent_requests_cannot_exceed_the_limit() {
        let limiter = RateLimiter::default();
        let id = zorva_core::DeviceId::new();
        let now = Instant::now();
        let accepted = std::sync::atomic::AtomicUsize::new(0);
        std::thread::scope(|scope| {
            for _ in 0..4 {
                scope.spawn(|| {
                    for _ in 0..40 {
                        if limiter.check(id, now).is_ok() {
                            accepted.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                        }
                    }
                });
            }
        });
        assert_eq!(
            accepted.load(std::sync::atomic::Ordering::Relaxed),
            REQUESTS_PER_MINUTE
        );
    }

    async fn authorized_fixture() -> (
        crate::AppState,
        zorva_core::DeviceId,
        ConnectInfo<crate::tls::TlsPeer>,
    ) {
        let state = crate::AppState::default();
        let app = crate::build_router(state.clone(), &[]);
        let id = zorva_core::DeviceId::new();
        let peer = crate::tests::register_test_device(&app, id, "trusted-host").await;
        (state, id, peer)
    }

    #[tokio::test]
    async fn routes_require_a_certificate_and_report_unconfigured_store() {
        let (state, id, peer) = authorized_fixture().await;
        let crate::DeviceStore::Memory(memory) = &state.store else {
            panic!("memory store")
        };
        memory
            .write()
            .await
            .devices
            .get_mut(&id)
            .unwrap()
            .record
            .spec
            .telemetry = Some(zorva_core::TelemetryPolicy {
            metrics: Some(zorva_core::MetricsPolicy::default()),
            logs: None,
        });
        let app = crate::build_router(state, &[]);
        let no_peer = app
            .clone()
            .oneshot(request("/api/v1/telemetry/metrics", vec![], None))
            .await
            .unwrap();
        assert_eq!(no_peer.status(), StatusCode::FORBIDDEN);
        let no_store = app
            .clone()
            .oneshot(request(
                "/api/v1/telemetry/metrics",
                vec![],
                Some(peer.clone()),
            ))
            .await
            .unwrap();
        assert_eq!(no_store.status(), StatusCode::SERVICE_UNAVAILABLE);
        let disabled = app
            .oneshot(request("/api/v1/telemetry/logs", vec![], Some(peer)))
            .await
            .unwrap();
        assert_eq!(disabled.status(), StatusCode::FORBIDDEN);
        let bytes = axum::body::to_bytes(disabled.into_body(), 4096)
            .await
            .unwrap();
        let problem: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
        assert_eq!(
            problem["type"],
            "https://openhatos.org/problems/telemetry-disabled"
        );
    }

    #[tokio::test]
    #[expect(
        clippy::too_many_lines,
        reason = "exercises actual TLS identity, forwarding, and revocation"
    )]
    async fn real_tls_ingest_requires_a_live_device_certificate() {
        let (mut state, id, _) = authorized_fixture().await;
        let crate::DeviceStore::Memory(memory) = &state.store else {
            panic!("memory store")
        };
        memory
            .write()
            .await
            .devices
            .get_mut(&id)
            .unwrap()
            .record
            .spec
            .telemetry = Some(zorva_core::TelemetryPolicy {
            metrics: Some(zorva_core::MetricsPolicy::default()),
            logs: None,
        });
        let device_key = zorva_core::DeviceIdentityKey::generate(false).unwrap();
        let public = zorva_core::verify_device_csr(&device_key.sign_csr(id)).unwrap();
        let certificate = state
            .device_ca
            .issue_client_cert(id, &public, 3600)
            .unwrap();
        crate::store_device_cert(&state.store, id, &certificate, false, None)
            .await
            .unwrap();
        let identity = reqwest::Identity::from_pem(
            format!("{}\n{}", certificate.cert_pem, device_key.pkcs8_pem()).as_bytes(),
        )
        .unwrap();
        let server_key = zorva_core::DeviceIdentityKey::generate(false).unwrap();
        let public =
            zorva_core::verify_device_csr(&server_key.sign_csr(zorva_core::DeviceId::new()))
                .unwrap();
        let server_cert = state
            .device_ca
            .issue_localhost_server_cert(&public)
            .unwrap();
        let tls = crate::build_tls_server_config(
            &state.device_ca,
            &server_cert,
            &server_key.pkcs8_pem(),
            false,
        )
        .unwrap();
        let root =
            reqwest::Certificate::from_pem(state.device_ca.ca_cert_pem().as_bytes()).unwrap();
        let (client, seen, upstream) = fake_store().await;
        state.telemetry = Some(Arc::new(client));
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let app = crate::build_router(state.clone(), &[]);
        let server = tokio::spawn(async move {
            axum::serve(
                crate::tls::TlsListener::new(listener, tls),
                app.into_make_service_with_connect_info::<crate::tls::TlsPeer>(),
            )
            .await
            .unwrap();
        });
        let http = || {
            reqwest::Client::builder()
                .use_rustls_tls()
                .no_proxy()
                .add_root_certificate(root.clone())
                .timeout(Duration::from_secs(5))
        };
        let url = format!("https://localhost:{port}/api/v1/telemetry/metrics");
        let batch = ExportMetricsServiceRequest {
            resource_metrics: vec![ResourceMetrics {
                resource: Some(forged()),
                ..Default::default()
            }],
        };
        let body = gzip(&batch.encode_to_vec());
        let anonymous = http().build().unwrap();
        let response = anonymous
            .post(&url)
            .header(header::CONTENT_TYPE, "application/x-protobuf")
            .header(header::CONTENT_ENCODING, "gzip")
            .body(body.clone())
            .send()
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::FORBIDDEN);
        let device = http().identity(identity).build().unwrap();
        let send = || {
            device
                .post(&url)
                .header(header::CONTENT_TYPE, "application/x-protobuf")
                .header(header::CONTENT_ENCODING, "gzip")
                .body(body.clone())
        };
        assert_eq!(send().send().await.unwrap().status(), StatusCode::OK);
        let forwarded = {
            let seen = seen.lock().unwrap();
            ExportMetricsServiceRequest::decode(seen[0].2.as_slice()).unwrap()
        };
        assert!(
            forwarded.resource_metrics[0]
                .resource
                .as_ref()
                .unwrap()
                .attributes
                .contains(&attribute("zorva.device.id", &id.to_string()))
        );
        memory
            .write()
            .await
            .certificates
            .get_mut(&certificate.fingerprint_sha256)
            .unwrap()
            .revoked_at = Some(chrono::Utc::now());
        assert_eq!(send().send().await.unwrap().status(), StatusCode::FORBIDDEN);
        server.abort();
        upstream.abort();
    }

    #[tokio::test]
    #[expect(
        clippy::too_many_lines,
        reason = "checks both signal routes and their safety limits"
    )]
    async fn routes_stamp_forward_bound_and_record_server_time() {
        let (mut state, id, peer) = authorized_fixture().await;
        let crate::DeviceStore::Memory(memory) = &state.store else {
            panic!("memory store")
        };
        memory
            .write()
            .await
            .devices
            .get_mut(&id)
            .unwrap()
            .record
            .spec
            .telemetry = Some(zorva_core::TelemetryPolicy {
            metrics: Some(zorva_core::MetricsPolicy::default()),
            logs: Some(zorva_core::LogsPolicy::default()),
        });
        let (client, seen, server) = fake_store().await;
        state.telemetry = Some(Arc::new(client));
        let app = crate::build_router(state.clone(), &[]);
        let before = chrono::Utc::now();
        let metrics = ExportMetricsServiceRequest {
            resource_metrics: vec![ResourceMetrics {
                resource: Some(forged()),
                scope_metrics: vec![ScopeMetrics {
                    metrics: vec![Metric {
                        data: Some(metric::Data::Gauge(Gauge {
                            data_points: vec![NumberDataPoint {
                                time_unix_nano: 1,
                                ..Default::default()
                            }],
                        })),
                        ..Default::default()
                    }],
                    ..Default::default()
                }],
                ..Default::default()
            }],
        };
        let response = app
            .clone()
            .oneshot(request(
                "/api/v1/telemetry/metrics",
                gzip(&metrics.encode_to_vec()),
                Some(peer.clone()),
            ))
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        assert_eq!(
            response.headers()[header::CONTENT_TYPE],
            "application/x-protobuf"
        );
        let response_body = axum::body::to_bytes(response.into_body(), 4096)
            .await
            .unwrap();
        let acknowledgement = ExportMetricsServiceResponse::decode(response_body).unwrap();
        let partial = acknowledgement.partial_success.unwrap();
        assert_eq!(partial.rejected_data_points, 1);
        assert_eq!(
            partial.error_message,
            "Telemetry store reported partial acceptance."
        );
        let logs = ExportLogsServiceRequest {
            resource_logs: vec![ResourceLogs {
                resource: Some(forged()),
                ..Default::default()
            }],
        };
        let response = app
            .clone()
            .oneshot(request(
                "/api/v1/telemetry/logs",
                gzip(&logs.encode_to_vec()),
                Some(peer.clone()),
            ))
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        {
            let seen = seen.lock().unwrap();
            assert_eq!(seen.len(), 2);
            assert_eq!(seen[0].0, "/api/default/v1/metrics");
            let forwarded = ExportMetricsServiceRequest::decode(seen[0].2.as_slice()).unwrap();
            let attrs = &forwarded.resource_metrics[0]
                .resource
                .as_ref()
                .unwrap()
                .attributes;
            assert!(attrs.contains(&attribute("zorva.device.id", &id.to_string())));
            assert!(attrs.contains(&attribute("zorva.device.hostname", "trusted-host")));
            assert!(!attrs.iter().any(|item| item.key == "zorva.other"));
            assert_eq!(seen[1].0, "/api/default/v1/logs");
            assert_eq!(seen[1].1["stream-name"], "device_logs");
            let forwarded = ExportLogsServiceRequest::decode(seen[1].2.as_slice()).unwrap();
            assert!(
                forwarded.resource_logs[0]
                    .resource
                    .as_ref()
                    .unwrap()
                    .attributes
                    .contains(&attribute("zorva.device.hostname", "trusted-host"))
            );
        }
        let recorded = *state
            .telemetry_ingest
            .last_data
            .lock()
            .unwrap()
            .get(&id)
            .unwrap();
        assert!(recorded >= before && recorded <= chrono::Utc::now());
        let too_big = app
            .clone()
            .oneshot(request(
                "/api/v1/telemetry/metrics",
                vec![0; MAX_COMPRESSED + 1],
                Some(peer.clone()),
            ))
            .await
            .unwrap();
        assert_eq!(too_big.status(), StatusCode::PAYLOAD_TOO_LARGE);
        let bomb = gzip(&vec![0; usize::try_from(MAX_DECOMPRESSED).unwrap() + 1]);
        let too_big = app
            .clone()
            .oneshot(request("/api/v1/telemetry/logs", bomb, Some(peer.clone())))
            .await
            .unwrap();
        assert_eq!(too_big.status(), StatusCode::PAYLOAD_TOO_LARGE);
        let invalid = app
            .clone()
            .oneshot(request(
                "/api/v1/telemetry/logs",
                b"invalid".to_vec(),
                Some(peer.clone()),
            ))
            .await
            .unwrap();
        assert_eq!(invalid.status(), StatusCode::BAD_REQUEST);
        while state
            .telemetry_ingest
            .limiter
            .check(id, Instant::now())
            .is_ok()
        {}
        let limited = app
            .oneshot(request("/api/v1/telemetry/metrics", vec![], Some(peer)))
            .await
            .unwrap();
        assert_eq!(limited.status(), StatusCode::TOO_MANY_REQUESTS);
        assert!(limited.headers().contains_key(header::RETRY_AFTER));
        server.abort();
    }

    #[tokio::test]
    async fn authorizes_only_enabled_signal_from_effective_group_policy() {
        let (state, id, peer) = authorized_fixture().await;
        assert!(matches!(
            authorize(&state.store, None, Signal::Metrics).await,
            Err(crate::ApiError::Forbidden(_))
        ));
        assert!(matches!(
            authorize(&state.store, Some(Extension(peer.clone())), Signal::Metrics).await,
            Err(crate::ApiError::Forbidden(_))
        ));
        let crate::DeviceStore::Memory(memory) = &state.store else {
            panic!("memory store")
        };
        let group = zorva_core::DeviceGroup {
            group_id: "test-group".into(),
            name: "test-group".into(),
            priority: 100,
            tags: vec![],
            spec: zorva_core::DeviceSpec {
                telemetry: Some(zorva_core::TelemetryPolicy {
                    metrics: Some(zorva_core::MetricsPolicy::default()),
                    logs: None,
                }),
                ..Default::default()
            },
            pack_id: None,
            pack_version: None,
            check_overrides: vec![],
            device_ids: vec![id],
            created_at: chrono::Utc::now(),
        };
        memory
            .write()
            .await
            .fleet
            .groups
            .insert(group.group_id.clone(), group);
        let record = authorize(&state.store, Some(Extension(peer.clone())), Signal::Metrics)
            .await
            .unwrap();
        assert_eq!(record.id, id);
        assert_eq!(record.hostname, "trusted-host");
        assert!(matches!(
            authorize(&state.store, Some(Extension(peer.clone())), Signal::Logs).await,
            Err(crate::ApiError::Forbidden(_))
        ));
        memory
            .write()
            .await
            .devices
            .get_mut(&id)
            .unwrap()
            .record
            .spec
            .telemetry = Some(zorva_core::TelemetryPolicy::default());
        assert!(matches!(
            authorize(&state.store, Some(Extension(peer)), Signal::Metrics).await,
            Err(crate::ApiError::Forbidden(_))
        ));
    }

    #[tokio::test]
    async fn rejects_unknown_expired_revoked_and_unenrolled_certificates() {
        let (state, id, peer) = authorized_fixture().await;
        let crate::DeviceStore::Memory(memory) = &state.store else {
            panic!("memory store")
        };
        let fingerprint = peer.0.fingerprint.clone().unwrap();
        memory
            .write()
            .await
            .devices
            .get_mut(&id)
            .unwrap()
            .record
            .spec
            .telemetry = Some(zorva_core::TelemetryPolicy {
            metrics: Some(zorva_core::MetricsPolicy::default()),
            logs: None,
        });
        let unknown = ConnectInfo(crate::tls::TlsPeer {
            fingerprint: Some("unrecognized".into()),
        });
        assert!(matches!(
            authorize(&state.store, Some(Extension(unknown)), Signal::Metrics).await,
            Err(crate::ApiError::Forbidden(_))
        ));
        memory
            .write()
            .await
            .certificates
            .get_mut(&fingerprint)
            .unwrap()
            .not_after = chrono::Utc::now() - chrono::Duration::seconds(1);
        assert!(matches!(
            authorize(&state.store, Some(Extension(peer.clone())), Signal::Metrics).await,
            Err(crate::ApiError::Forbidden(_))
        ));
        {
            let mut store = memory.write().await;
            let cert = store.certificates.get_mut(&fingerprint).unwrap();
            cert.not_after = chrono::Utc::now() + chrono::Duration::hours(1);
            cert.revoked_at = Some(chrono::Utc::now());
        }
        assert!(matches!(
            authorize(&state.store, Some(Extension(peer.clone())), Signal::Metrics).await,
            Err(crate::ApiError::Forbidden(_))
        ));
        {
            let mut store = memory.write().await;
            store.certificates.get_mut(&fingerprint).unwrap().revoked_at = None;
            store.devices.get_mut(&id).unwrap().record.enrollment =
                zorva_core::EnrollmentState::Revoked;
        }
        assert!(matches!(
            authorize(&state.store, Some(Extension(peer)), Signal::Metrics).await,
            Err(crate::ApiError::Forbidden(_))
        ));
    }

    #[tokio::test]
    #[ignore = "requires a disposable ZORVA_TEST_DATABASE_URL PostgreSQL database"]
    async fn postgres_authorization_checks_groups_revocation_and_ambiguous_fingerprints() {
        let url = std::env::var("ZORVA_TEST_DATABASE_URL").unwrap();
        let state = crate::AppState::connect_postgres(&url, None, None, None)
            .await
            .unwrap();
        let app = crate::build_router(state.clone(), &[]);
        let id = zorva_core::DeviceId::new();
        let peer = crate::tests::register_test_device(&app, id, "trusted-host").await;
        let fingerprint = peer.0.fingerprint.clone().unwrap();
        let crate::DeviceStore::Postgres(pool) = &state.store else {
            panic!("postgres store")
        };
        let spec = zorva_core::DeviceSpec {
            telemetry: Some(zorva_core::TelemetryPolicy {
                metrics: Some(zorva_core::MetricsPolicy::default()),
                logs: None,
            }),
            ..Default::default()
        };
        sqlx::query("INSERT INTO device_groups (group_id, name, spec, created_at) VALUES ($1, $2, $3, NOW())")
            .bind("telemetry-auth-test").bind("telemetry-auth-test").bind(sqlx::types::Json(spec))
            .execute(pool).await.unwrap();
        sqlx::query("INSERT INTO device_group_members (group_id, device_id) VALUES ($1, $2)")
            .bind("telemetry-auth-test")
            .bind(id.as_uuid())
            .execute(pool)
            .await
            .unwrap();
        let record = authorize(&state.store, Some(Extension(peer.clone())), Signal::Metrics)
            .await
            .unwrap();
        assert_eq!(record.id, id);
        assert!(matches!(
            authorize(&state.store, Some(Extension(peer.clone())), Signal::Logs).await,
            Err(crate::ApiError::Forbidden(_))
        ));
        sqlx::query("INSERT INTO device_certificates (serial_hex, device_id, fingerprint_sha256, not_before, not_after) SELECT 'duplicate-test', device_id, fingerprint_sha256, not_before, not_after FROM device_certificates WHERE fingerprint_sha256 = $1")
            .bind(&fingerprint).execute(pool).await.unwrap();
        assert!(matches!(
            authorize(&state.store, Some(Extension(peer.clone())), Signal::Metrics).await,
            Err(crate::ApiError::Forbidden(_))
        ));
        sqlx::query("DELETE FROM device_certificates WHERE serial_hex = 'duplicate-test'")
            .execute(pool)
            .await
            .unwrap();
        sqlx::query(
            "UPDATE device_certificates SET revoked_at = NOW() WHERE fingerprint_sha256 = $1",
        )
        .bind(&fingerprint)
        .execute(pool)
        .await
        .unwrap();
        assert!(matches!(
            authorize(&state.store, Some(Extension(peer)), Signal::Metrics).await,
            Err(crate::ApiError::Forbidden(_))
        ));
    }

    #[tokio::test]
    #[ignore = "requires a disposable ZORVA_TEST_DATABASE_URL PostgreSQL database"]
    async fn postgres_rate_limit_is_shared_across_concurrent_server_instances() {
        let url = std::env::var("ZORVA_TEST_DATABASE_URL").unwrap();
        let state = crate::AppState::connect_postgres(&url, None, None, None)
            .await
            .unwrap();
        let app = crate::build_router(state.clone(), &[]);
        let id = zorva_core::DeviceId::new();
        crate::tests::register_test_device(&app, id, "rate-test").await;
        let crate::DeviceStore::Postgres(pool) = &state.store else {
            panic!("postgres store")
        };
        let mut tasks = tokio::task::JoinSet::new();
        for _ in 0..4 {
            let store = state.store.clone();
            tasks.spawn(async move {
                let limiter = RateLimiter::default();
                let mut accepted = 0;
                for _ in 0..40 {
                    match check_limit(&store, &limiter, id).await {
                        Ok(()) => accepted += 1,
                        Err(LimitError::Limited(_)) => {}
                        Err(LimitError::Unavailable) => panic!("database rate limiter unavailable"),
                    }
                }
                accepted
            });
        }
        let mut accepted = 0;
        while let Some(result) = tasks.join_next().await {
            accepted += result.unwrap();
        }
        assert_eq!(accepted, REQUESTS_PER_MINUTE);
        let another_instance = RateLimiter::default();
        assert!(matches!(
            check_limit(&state.store, &another_instance, id).await,
            Err(LimitError::Limited(_))
        ));
        sqlx::query("UPDATE device_telemetry_ingest_state SET request_times = ARRAY[clock_timestamp() - INTERVAL '61 seconds'] WHERE device_id = $1")
            .bind(id.as_uuid()).execute(pool).await.unwrap();
        assert_eq!(
            check_limit(&state.store, &another_instance, id).await,
            Ok(())
        );
    }

    #[tokio::test]
    #[ignore = "requires a disposable ZORVA_TEST_DATABASE_URL PostgreSQL database"]
    async fn postgres_route_forwards_and_records_server_receipt_time() {
        let url = std::env::var("ZORVA_TEST_DATABASE_URL").unwrap();
        let mut state = crate::AppState::connect_postgres(&url, None, None, None)
            .await
            .unwrap();
        let app = crate::build_router(state.clone(), &[]);
        let id = zorva_core::DeviceId::new();
        let peer = crate::tests::register_test_device(&app, id, "pg-host").await;
        let crate::DeviceStore::Postgres(pool) = &state.store else {
            panic!("postgres store")
        };
        let spec = zorva_core::DeviceSpec {
            telemetry: Some(zorva_core::TelemetryPolicy {
                metrics: Some(zorva_core::MetricsPolicy::default()),
                logs: None,
            }),
            ..Default::default()
        };
        sqlx::query("UPDATE devices SET spec = $2 WHERE id = $1")
            .bind(id.as_uuid())
            .bind(sqlx::types::Json(spec))
            .execute(pool)
            .await
            .unwrap();
        let (client, seen, server) = fake_store().await;
        state.telemetry = Some(Arc::new(client));
        let app = crate::build_router(state.clone(), &[]);
        let input = ExportMetricsServiceRequest {
            resource_metrics: vec![ResourceMetrics {
                resource: Some(forged()),
                ..Default::default()
            }],
        };
        let before = chrono::Utc::now() - chrono::Duration::seconds(2);
        let response = app
            .oneshot(request(
                "/api/v1/telemetry/metrics",
                gzip(&input.encode_to_vec()),
                Some(peer),
            ))
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        let observed: Option<chrono::DateTime<chrono::Utc>> = sqlx::query_scalar(
            "SELECT last_data_at FROM device_telemetry_ingest_state WHERE device_id = $1",
        )
        .bind(id.as_uuid())
        .fetch_one(pool)
        .await
        .unwrap();
        let observed = observed.unwrap();
        assert!(
            observed >= before && observed <= chrono::Utc::now() + chrono::Duration::seconds(2)
        );
        let seen = seen.lock().unwrap();
        let forwarded = ExportMetricsServiceRequest::decode(seen[0].2.as_slice()).unwrap();
        assert!(
            forwarded.resource_metrics[0]
                .resource
                .as_ref()
                .unwrap()
                .attributes
                .contains(&attribute("zorva.device.id", &id.to_string()))
        );
        drop(seen);
        server.abort();
    }

    fn gzip(data: &[u8]) -> Vec<u8> {
        let mut encoder = GzEncoder::new(Vec::new(), Compression::fast());
        encoder.write_all(data).unwrap();
        encoder.finish().unwrap()
    }

    fn forged() -> Resource {
        Resource {
            attributes: vec![
                attribute("zorva.device.id", "forged"),
                attribute("zorva.other", "forged"),
                attribute("service.name", "agent"),
            ],
            ..Default::default()
        }
    }

    fn assert_stamped(resource: &Resource) {
        assert_eq!(
            resource.attributes,
            vec![
                attribute("service.name", "agent"),
                attribute("zorva.device.id", "trusted-id"),
                attribute("zorva.device.hostname", "trusted-host")
            ]
        );
    }

    #[test]
    fn stamps_every_metrics_and_logs_resource() {
        let metrics = ExportMetricsServiceRequest {
            resource_metrics: vec![
                ResourceMetrics {
                    resource: Some(forged()),
                    ..Default::default()
                },
                ResourceMetrics {
                    resource: None,
                    ..Default::default()
                },
            ],
        };
        let metrics = ExportMetricsServiceRequest::decode(
            prepare_metrics(
                &gzip(&metrics.encode_to_vec()),
                "trusted-id",
                "trusted-host",
            )
            .unwrap()
            .as_slice(),
        )
        .unwrap();
        assert_stamped(metrics.resource_metrics[0].resource.as_ref().unwrap());
        assert_eq!(
            metrics.resource_metrics[1]
                .resource
                .as_ref()
                .unwrap()
                .attributes
                .len(),
            2
        );
        let logs = ExportLogsServiceRequest {
            resource_logs: vec![ResourceLogs {
                resource: Some(forged()),
                ..Default::default()
            }],
        };
        let logs = ExportLogsServiceRequest::decode(
            prepare_logs(&gzip(&logs.encode_to_vec()), "trusted-id", "trusted-host")
                .unwrap()
                .as_slice(),
        )
        .unwrap();
        assert_stamped(logs.resource_logs[0].resource.as_ref().unwrap());
    }

    #[test]
    fn removes_normalized_identity_collisions_from_points_and_logs() {
        let attrs = || {
            vec![
                attribute("ZORVA_Device_ID", "forged"),
                attribute("zorva.device.hostname", "forged"),
                attribute("zorva", "nested"),
                attribute("cpu", "total"),
            ]
        };
        let request = ExportMetricsServiceRequest {
            resource_metrics: vec![ResourceMetrics {
                resource: Some(forged()),
                scope_metrics: vec![ScopeMetrics {
                    metrics: vec![Metric {
                        data: Some(metric::Data::Gauge(Gauge {
                            data_points: vec![NumberDataPoint {
                                attributes: attrs(),
                                ..Default::default()
                            }],
                        })),
                        ..Default::default()
                    }],
                    ..Default::default()
                }],
                ..Default::default()
            }],
        };
        let decoded = ExportMetricsServiceRequest::decode(
            prepare_metrics(
                &gzip(&request.encode_to_vec()),
                "trusted-id",
                "trusted-host",
            )
            .unwrap()
            .as_slice(),
        )
        .unwrap();
        let Some(metric::Data::Gauge(data)) =
            &decoded.resource_metrics[0].scope_metrics[0].metrics[0].data
        else {
            panic!("expected gauge")
        };
        assert_eq!(
            data.data_points[0].attributes,
            vec![attribute("cpu", "total")]
        );
        let request = ExportLogsServiceRequest {
            resource_logs: vec![ResourceLogs {
                resource: Some(forged()),
                scope_logs: vec![ScopeLogs {
                    log_records: vec![LogRecord {
                        attributes: attrs(),
                        ..Default::default()
                    }],
                    ..Default::default()
                }],
                ..Default::default()
            }],
        };
        let decoded = ExportLogsServiceRequest::decode(
            prepare_logs(
                &gzip(&request.encode_to_vec()),
                "trusted-id",
                "trusted-host",
            )
            .unwrap()
            .as_slice(),
        )
        .unwrap();
        assert_eq!(
            decoded.resource_logs[0].scope_logs[0].log_records[0].attributes,
            vec![attribute("cpu", "total")]
        );
    }

    #[test]
    fn rejects_oversize_and_invalid_bodies() {
        assert_eq!(
            prepare_metrics(&vec![0; MAX_COMPRESSED + 1], "id", "host"),
            Err(DecodeError::TooLarge)
        );
        assert_eq!(
            prepare_metrics(
                &gzip(&vec![0; usize::try_from(MAX_DECOMPRESSED).unwrap() + 1]),
                "id",
                "host"
            ),
            Err(DecodeError::TooLarge)
        );
        assert_eq!(
            prepare_logs(b"not gzip", "id", "host"),
            Err(DecodeError::Invalid)
        );
        assert_eq!(
            prepare_logs(&gzip(&[0xff]), "id", "host"),
            Err(DecodeError::Invalid)
        );
        let mut unsupported = attribute("", "value");
        unsupported.key_strindex = 1;
        let request = ExportLogsServiceRequest {
            resource_logs: vec![ResourceLogs {
                resource: Some(Resource {
                    attributes: vec![unsupported],
                    ..Default::default()
                }),
                ..Default::default()
            }],
        };
        assert_eq!(
            prepare_logs(&gzip(&request.encode_to_vec()), "id", "host"),
            Err(DecodeError::Invalid)
        );
    }
}
