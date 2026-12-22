//! Opt-in administrator console browser telemetry.
//!
//! Browser events are validated, bounded, and stored in the private
//! `browser_telemetry` `OpenObserve` stream. The setting is off by default.

use axum::{
    Extension, Json,
    body::to_bytes,
    extract::{Query, Request, State, rejection::JsonRejection},
    http::{HeaderValue, StatusCode, header},
    response::{IntoResponse, Response},
};
use chrono::{DateTime, Duration, Utc};
use opentelemetry_proto::tonic::{
    collector::logs::v1::ExportLogsServiceRequest,
    common::v1::{AnyValue, InstrumentationScope, KeyValue, any_value},
    logs::v1::{LogRecord, ResourceLogs, ScopeLogs, SeverityNumber},
    resource::v1::Resource,
};
use prost::Message as _;
use serde::{Deserialize, Serialize};
use sqlx::Row as _;
use std::{
    collections::{HashMap, VecDeque},
    sync::Mutex,
    time::{Duration as StdDuration, Instant},
};
use utoipa::ToSchema;
use uuid::Uuid;
use zorva_core::{AdminSessionInfo, ProblemDetails};

const MAX_BODY_BYTES: usize = 32 * 1024;
const MAX_BATCH_EVENTS: usize = 20;
const MAX_MESSAGE_CHARS: usize = 500;
const MAX_ROUTE_CHARS: usize = 160;
const MAX_STACK_FRAMES: usize = 12;
const MAX_FRAME_CHARS: usize = 240;
const REQUESTS_PER_MINUTE: usize = 30;
const EVENTS_PER_MINUTE: usize = 200;
const WINDOW: StdDuration = StdDuration::from_secs(60);
const MAX_ADMINS: usize = 16_384;
const BROWSER_STREAM: &str = "browser_telemetry";

#[derive(Debug, Default, Clone)]
pub(crate) struct BrowserTelemetryMemory {
    pub enabled: bool,
    pub updated_at: Option<DateTime<Utc>>,
    pub updated_by: Option<String>,
}

#[derive(Debug, Default)]
pub(crate) struct BrowserTelemetryState {
    limiter: BrowserRateLimiter,
}

#[derive(Debug, PartialEq, Eq)]
enum LimitError {
    Limited(StdDuration),
    Unavailable,
}

#[derive(Debug, Default)]
struct AdminRateWindow {
    requests: VecDeque<Instant>,
    events: VecDeque<Instant>,
}

#[derive(Debug)]
struct BrowserRateLimiter {
    windows: Mutex<HashMap<Uuid, AdminRateWindow>>,
    max_admins: usize,
}

impl Default for BrowserRateLimiter {
    fn default() -> Self {
        Self {
            windows: Mutex::new(HashMap::new()),
            max_admins: MAX_ADMINS,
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

impl BrowserRateLimiter {
    fn check(&self, id: Uuid, events: usize, now: Instant) -> Result<(), LimitError> {
        let mut windows = self.windows.lock().map_err(|_| LimitError::Unavailable)?;
        if !windows.contains_key(&id) && windows.len() >= self.max_admins {
            windows.retain(|_, window| {
                expire(&mut window.requests, now);
                expire(&mut window.events, now);
                !window.requests.is_empty() || !window.events.is_empty()
            });
            if windows.len() >= self.max_admins {
                return Err(LimitError::Unavailable);
            }
        }
        let window = windows.entry(id).or_default();
        expire(&mut window.requests, now);
        expire(&mut window.events, now);
        if window.requests.len() >= REQUESTS_PER_MINUTE
            || window.events.len() + events > EVENTS_PER_MINUTE
        {
            let earliest = window
                .requests
                .front()
                .copied()
                .into_iter()
                .chain(window.events.front().copied())
                .min()
                .unwrap_or(now);
            return Err(LimitError::Limited(
                WINDOW.saturating_sub(now.saturating_duration_since(earliest)),
            ));
        }
        window.requests.push_back(now);
        for _ in 0..events {
            window.events.push_back(now);
        }
        Ok(())
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub(crate) struct BrowserTelemetrySettings {
    enabled: bool,
    updated_at: Option<String>,
    updated_by: Option<String>,
}

#[derive(Debug, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub(crate) struct BrowserTelemetrySettingsUpdate {
    enabled: bool,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq, ToSchema)]
#[serde(rename_all = "snake_case")]
pub(crate) enum BrowserTelemetryKind {
    Exception,
    UnhandledRejection,
    ConsoleError,
    FailedRequest,
    AssetError,
    Rum,
}

impl BrowserTelemetryKind {
    const fn as_str(self) -> &'static str {
        match self {
            Self::Exception => "exception",
            Self::UnhandledRejection => "unhandled_rejection",
            Self::ConsoleError => "console_error",
            Self::FailedRequest => "failed_request",
            Self::AssetError => "asset_error",
            Self::Rum => "rum",
        }
    }

    const fn severity(self) -> (i32, &'static str) {
        match self {
            Self::Rum => (SeverityNumber::Info as i32, "INFO"),
            _ => (SeverityNumber::Error as i32, "ERROR"),
        }
    }
}

#[derive(Debug, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub(crate) struct BrowserTelemetryBatch {
    events: Vec<BrowserTelemetryEvent>,
}

#[derive(Debug, Deserialize, Serialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub(crate) struct BrowserTelemetryEvent {
    kind: BrowserTelemetryKind,
    #[serde(default)]
    message: Option<String>,
    #[serde(default)]
    route: Option<String>,
    #[serde(default)]
    method: Option<String>,
    #[serde(default)]
    status: Option<u16>,
    #[serde(default)]
    duration_ms: Option<u64>,
    #[serde(default)]
    request_id: Option<String>,
    #[serde(default)]
    name: Option<String>,
    #[serde(default)]
    value: Option<f64>,
    #[serde(default)]
    unit: Option<String>,
    #[serde(default)]
    stack: Option<Vec<String>>,
    #[serde(default)]
    build: Option<String>,
}

#[derive(Debug, Serialize, ToSchema)]
pub(crate) struct BrowserTelemetryIngestResponse {
    accepted: usize,
}

#[derive(Debug, Default, Deserialize)]
pub(crate) struct BrowserEventsQuery {
    limit: Option<u32>,
}

#[derive(Debug, Serialize, Deserialize, ToSchema)]
pub(crate) struct BrowserTelemetryEventView {
    time: String,
    kind: String,
    message: Option<String>,
    route: Option<String>,
    method: Option<String>,
    status: Option<u16>,
    duration_ms: Option<u64>,
    request_id: Option<String>,
    name: Option<String>,
    value: Option<f64>,
    unit: Option<String>,
    stack: Option<String>,
    build: Option<String>,
}

#[derive(Debug, Serialize, Deserialize, ToSchema)]
pub(crate) struct BrowserTelemetryEventsResponse {
    events: Vec<BrowserTelemetryEventView>,
}

fn settings_view(memory: &BrowserTelemetryMemory) -> BrowserTelemetrySettings {
    BrowserTelemetrySettings {
        enabled: memory.enabled,
        updated_at: memory.updated_at.as_ref().map(chrono::DateTime::to_rfc3339),
        updated_by: memory.updated_by.clone(),
    }
}

async fn load_settings(
    store: &crate::DeviceStore,
) -> Result<BrowserTelemetryMemory, crate::ApiError> {
    match store {
        crate::DeviceStore::Memory(memory) => Ok(memory.read().await.browser_telemetry.clone()),
        crate::DeviceStore::Postgres(pool) => {
            let row = sqlx::query(
                "SELECT enabled, updated_at, updated_by FROM browser_telemetry_settings WHERE id = 1",
            )
            .fetch_optional(pool)
            .await
            .map_err(|_| crate::ApiError::Internal)?;
            let Some(row) = row else {
                return Ok(BrowserTelemetryMemory::default());
            };
            Ok(BrowserTelemetryMemory {
                enabled: row
                    .try_get("enabled")
                    .map_err(|_| crate::ApiError::Internal)?,
                updated_at: row
                    .try_get("updated_at")
                    .map_err(|_| crate::ApiError::Internal)?,
                updated_by: row
                    .try_get("updated_by")
                    .map_err(|_| crate::ApiError::Internal)?,
            })
        }
    }
}

async fn save_settings(
    store: &crate::DeviceStore,
    enabled: bool,
    actor: &str,
) -> Result<BrowserTelemetryMemory, crate::ApiError> {
    let updated_at = Utc::now();
    let updated = BrowserTelemetryMemory {
        enabled,
        updated_at: Some(updated_at),
        updated_by: Some(actor.to_owned()),
    };
    match store {
        crate::DeviceStore::Memory(memory) => {
            memory.write().await.browser_telemetry = updated.clone();
        }
        crate::DeviceStore::Postgres(pool) => {
            sqlx::query(
                "INSERT INTO browser_telemetry_settings (id, enabled, updated_by, updated_at) VALUES (1, $1, $2, $3)
                 ON CONFLICT (id) DO UPDATE SET enabled = EXCLUDED.enabled, updated_by = EXCLUDED.updated_by, updated_at = EXCLUDED.updated_at",
            )
            .bind(enabled)
            .bind(actor)
            .bind(updated_at)
            .execute(pool)
            .await
            .map_err(|_| crate::ApiError::Internal)?;
        }
    }
    Ok(updated)
}

async fn is_enabled(store: &crate::DeviceStore) -> Result<bool, crate::ApiError> {
    Ok(load_settings(store).await?.enabled)
}

#[utoipa::path(get, path = "/api/v1/telemetry/browser/settings", security(("admin_session" = [])),
    responses((status = 200, description = "Browser telemetry setting", body = BrowserTelemetrySettings),
              (status = 401, description = "Administrator session required"),
              (status = 500, description = "Store failure")))]
pub(crate) async fn get_settings(
    State(state): State<crate::AppState>,
) -> Result<Json<BrowserTelemetrySettings>, crate::ApiError> {
    Ok(Json(settings_view(&load_settings(&state.store).await?)))
}

#[utoipa::path(put, path = "/api/v1/telemetry/browser/settings", security(("admin_session" = [])),
    params(("x-csrf-token" = String, Header, description = "Session CSRF token")),
    request_body = BrowserTelemetrySettingsUpdate,
    responses((status = 200, description = "Saved browser telemetry setting", body = BrowserTelemetrySettings),
              (status = 400, description = "Invalid request"),
              (status = 401, description = "Administrator session required"),
              (status = 403, description = "Insufficient role or invalid CSRF token"),
              (status = 500, description = "Store or audit failure")))]
pub(crate) async fn update_settings(
    State(state): State<crate::AppState>,
    Extension(session): Extension<AdminSessionInfo>,
    payload: Result<Json<BrowserTelemetrySettingsUpdate>, JsonRejection>,
) -> Result<Json<BrowserTelemetrySettings>, crate::ApiError> {
    if !session.user.role.can_mutate() {
        return Err(crate::ApiError::Forbidden(
            "admin or owner role required".to_owned(),
        ));
    }
    let Json(input) = payload
        .map_err(|_| crate::ApiError::BadRequest("invalid browser telemetry setting".into()))?;
    let saved = save_settings(&state.store, input.enabled, &session.user.email).await?;
    let detail = format!(
        "browser telemetry {}",
        if input.enabled { "enabled" } else { "disabled" }
    );
    crate::admin_auth::require_admin_audit(
        &state.store,
        Some(&session.user.email),
        "telemetry.browser.settings.update",
        "success",
        &detail,
    )
    .await?;
    Ok(Json(settings_view(&saved)))
}

fn problem_response(
    status: StatusCode,
    kind: &'static str,
    detail: &str,
    retry_after: Option<u64>,
) -> Response {
    let body = ProblemDetails::new(
        format!("https://openhatos.org/problems/{kind}"),
        status.canonical_reason().unwrap_or("Error"),
        status.as_u16(),
        detail.to_owned(),
    );
    let mut response = (
        status,
        [(
            header::CONTENT_TYPE,
            HeaderValue::from_static("application/problem+json"),
        )],
        Json(body),
    )
        .into_response();
    if let Some(seconds) = retry_after
        && let Ok(value) = HeaderValue::from_str(&seconds.to_string())
    {
        response.headers_mut().insert(header::RETRY_AFTER, value);
    }
    response
}

fn safe_token(value: &str, max_len: usize) -> bool {
    !value.is_empty()
        && value.len() <= max_len
        && value
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || b"._:-".contains(&byte))
}

fn valid_route(route: &str) -> bool {
    route.starts_with('/')
        && route.chars().count() <= MAX_ROUTE_CHARS
        && !route.contains('?')
        && !route.contains('#')
        && !route.chars().any(char::is_whitespace)
        && route.split('/').all(|segment| {
            segment.is_empty()
                || segment.starts_with(':')
                || (segment.parse::<Uuid>().is_err()
                    && !segment.chars().all(|character| character.is_ascii_digit()))
        })
}

fn scrub_message(message: &str) -> String {
    let cleaned: String = message
        .chars()
        .map(|character| {
            if character.is_control() {
                ' '
            } else {
                character
            }
        })
        .collect();
    let mut output = Vec::new();
    let mut redact_bearer = false;
    for part in cleaned.split_whitespace() {
        let lower = part.to_ascii_lowercase();
        if redact_bearer {
            output.push("[redacted]".to_owned());
            redact_bearer = false;
            continue;
        }
        if lower == "bearer" {
            output.push("Bearer".to_owned());
            redact_bearer = true;
        } else if part.starts_with("http://") || part.starts_with("https://") {
            output.push("[url]".to_owned());
        } else if let Some((prefix, _)) = part.split_once('?') {
            output.push(format!("{prefix}?[redacted]"));
        } else if [
            "cookie=",
            "csrf",
            "token=",
            "password=",
            "passkey=",
            "authorization:",
        ]
        .iter()
        .any(|prefix| lower.starts_with(prefix))
        {
            output.push("[redacted]".to_owned());
        } else {
            output.push(part.to_owned());
        }
    }
    let result = output.join(" ");
    result.chars().take(MAX_MESSAGE_CHARS).collect()
}

fn sanitize_frame(frame: &str) -> Result<String, &'static str> {
    let frame = frame.split(['?', '#']).next().unwrap_or_default().trim();
    if frame.is_empty()
        || frame.chars().count() > MAX_FRAME_CHARS
        || frame.chars().any(char::is_control)
    {
        return Err("invalid browser telemetry stack frame");
    }
    let frame = frame.rsplit_once('/').map_or(frame, |(_, tail)| tail);
    Ok(frame.to_owned())
}

fn validate_event(mut event: BrowserTelemetryEvent) -> Result<BrowserTelemetryEvent, &'static str> {
    let message = event
        .message
        .as_deref()
        .map(scrub_message)
        .filter(|value| !value.is_empty());
    event.message = message;
    if let Some(route) = &event.route
        && !valid_route(route)
    {
        return Err("invalid browser telemetry route");
    }
    if let Some(method) = event.method.take() {
        let method = method.trim().to_ascii_uppercase();
        if method.is_empty()
            || method.len() > 16
            || !method.bytes().all(|byte| byte.is_ascii_uppercase())
        {
            return Err("invalid browser telemetry method");
        }
        event.method = Some(method);
    }
    if event
        .status
        .is_some_and(|status| !(100..=599).contains(&status))
    {
        return Err("invalid browser telemetry status");
    }
    if event
        .duration_ms
        .is_some_and(|duration| duration > 3_600_000)
    {
        return Err("invalid browser telemetry duration");
    }
    if let Some(request_id) = event.request_id.take() {
        let request_id = request_id.trim();
        if !request_id.is_empty() {
            if !safe_token(request_id, 128) {
                return Err("invalid browser telemetry request id");
            }
            event.request_id = Some(request_id.to_owned());
        }
    }
    if let Some(name) = event.name.take() {
        let name = name.trim();
        if !safe_token(name, 64) {
            return Err("invalid browser telemetry name");
        }
        event.name = Some(name.to_owned());
    }
    if event
        .value
        .is_some_and(|value| !value.is_finite() || !(-1.0e12..=1.0e12).contains(&value))
    {
        return Err("invalid browser telemetry value");
    }
    if let Some(unit) = event.unit.take() {
        let unit = unit.trim();
        if !safe_token(unit, 16) {
            return Err("invalid browser telemetry unit");
        }
        event.unit = Some(unit.to_owned());
    }
    if let Some(build) = event.build.take() {
        let build = build.trim();
        if !build.is_empty() {
            if !safe_token(build, 64) {
                return Err("invalid browser telemetry build");
            }
            event.build = Some(build.to_owned());
        }
    }
    if let Some(stack) = event.stack.take() {
        if stack.len() > MAX_STACK_FRAMES {
            return Err("browser telemetry stack is too long");
        }
        event.stack = Some(
            stack
                .iter()
                .map(|frame| sanitize_frame(frame))
                .collect::<Result<Vec<_>, _>>()?,
        );
    }
    if event.kind == BrowserTelemetryKind::Rum && (event.name.is_none() || event.value.is_none()) {
        return Err("browser RUM events require a name and value");
    }
    Ok(event)
}

fn key_value_string(key: &str, value: &str) -> KeyValue {
    KeyValue {
        key: key.to_owned(),
        value: Some(AnyValue {
            value: Some(any_value::Value::StringValue(value.to_owned())),
        }),
        ..Default::default()
    }
}

fn key_value_int(key: &str, value: i64) -> KeyValue {
    KeyValue {
        key: key.to_owned(),
        value: Some(AnyValue {
            value: Some(any_value::Value::IntValue(value)),
        }),
        ..Default::default()
    }
}

fn key_value_double(key: &str, value: f64) -> KeyValue {
    KeyValue {
        key: key.to_owned(),
        value: Some(AnyValue {
            value: Some(any_value::Value::DoubleValue(value)),
        }),
        ..Default::default()
    }
}

fn encode_batch(events: &[BrowserTelemetryEvent], now: DateTime<Utc>) -> Vec<u8> {
    let timestamp = u64::try_from(now.timestamp_nanos_opt().unwrap_or_default()).unwrap_or(0);
    let log_records = events
        .iter()
        .map(|event| {
            let (severity_number, severity_text) = event.kind.severity();
            let body_text = event
                .message
                .clone()
                .or_else(|| event.name.clone())
                .unwrap_or_else(|| event.kind.as_str().to_owned());
            let mut attributes = vec![key_value_string("browser_kind", event.kind.as_str())];
            if let Some(message) = &event.message {
                attributes.push(key_value_string("browser_message", message));
            }
            if let Some(route) = &event.route {
                attributes.push(key_value_string("browser_route", route));
            }
            if let Some(method) = &event.method {
                attributes.push(key_value_string("browser_method", method));
            }
            if let Some(status) = event.status {
                attributes.push(key_value_int("browser_status", i64::from(status)));
            }
            if let Some(duration) = event.duration_ms {
                attributes.push(key_value_int(
                    "browser_duration_ms",
                    i64::try_from(duration).unwrap_or(i64::MAX),
                ));
            }
            if let Some(request_id) = &event.request_id {
                attributes.push(key_value_string("browser_request_id", request_id));
            }
            if let Some(name) = &event.name {
                attributes.push(key_value_string("browser_name", name));
            }
            if let Some(value) = event.value {
                attributes.push(key_value_double("browser_value", value));
            }
            if let Some(unit) = &event.unit {
                attributes.push(key_value_string("browser_unit", unit));
            }
            if let Some(stack) = &event.stack {
                attributes.push(key_value_string("browser_stack", &stack.join("\n")));
            }
            if let Some(build) = &event.build {
                attributes.push(key_value_string("browser_build", build));
            }
            LogRecord {
                time_unix_nano: timestamp,
                observed_time_unix_nano: timestamp,
                severity_number,
                severity_text: severity_text.to_owned(),
                body: Some(AnyValue {
                    value: Some(any_value::Value::StringValue(body_text)),
                }),
                attributes,
                ..Default::default()
            }
        })
        .collect();
    ExportLogsServiceRequest {
        resource_logs: vec![ResourceLogs {
            resource: Some(Resource {
                attributes: vec![
                    key_value_string("service.name", "zorva-console"),
                    key_value_string("telemetry.source", "browser"),
                ],
                ..Default::default()
            }),
            scope_logs: vec![ScopeLogs {
                scope: Some(InstrumentationScope {
                    name: "zorva-console-browser".to_owned(),
                    ..Default::default()
                }),
                log_records,
                ..Default::default()
            }],
            ..Default::default()
        }],
    }
    .encode_to_vec()
}

#[utoipa::path(post, path = "/api/v1/telemetry/browser", security(("admin_session" = [])),
    params(("x-csrf-token" = String, Header, description = "Session CSRF token")),
    request_body = BrowserTelemetryBatch,
    responses((status = 202, description = "Browser telemetry accepted", body = BrowserTelemetryIngestResponse),
              (status = 400, description = "Invalid telemetry payload"),
              (status = 401, description = "Administrator session required"),
              (status = 403, description = "Browser telemetry is disabled or invalid CSRF token"),
              (status = 413, description = "Batch too large"),
              (status = 429, description = "Rate limit exceeded"),
              (status = 503, description = "Telemetry store unavailable")))]
pub(crate) async fn ingest(
    State(state): State<crate::AppState>,
    Extension(session): Extension<AdminSessionInfo>,
    request: Request,
) -> Response {
    match is_enabled(&state.store).await {
        Ok(true) => {}
        Ok(false) => {
            return problem_response(
                StatusCode::FORBIDDEN,
                "browser-telemetry-disabled",
                "Browser telemetry is disabled by the server setting.",
                None,
            );
        }
        Err(_) => return crate::ApiError::Internal.into_response(),
    }
    let Ok(body) = to_bytes(request.into_body(), MAX_BODY_BYTES).await else {
        return problem_response(
            StatusCode::PAYLOAD_TOO_LARGE,
            "payload-too-large",
            "Browser telemetry batch exceeds the size limit.",
            None,
        );
    };
    let batch: BrowserTelemetryBatch = match serde_json::from_slice(&body) {
        Ok(batch) => batch,
        Err(_) => {
            return problem_response(
                StatusCode::BAD_REQUEST,
                "bad-request",
                "Browser telemetry payload is not valid JSON.",
                None,
            );
        }
    };
    if batch.events.is_empty() || batch.events.len() > MAX_BATCH_EVENTS {
        return problem_response(
            StatusCode::BAD_REQUEST,
            "bad-request",
            "Browser telemetry batch size is outside the limit.",
            None,
        );
    }
    let events = match batch
        .events
        .into_iter()
        .map(validate_event)
        .collect::<Result<Vec<_>, _>>()
    {
        Ok(events) => events,
        Err(message) => {
            return problem_response(StatusCode::BAD_REQUEST, "bad-request", message, None);
        }
    };
    match state
        .browser_telemetry
        .limiter
        .check(session.user.id, events.len(), Instant::now())
    {
        Ok(()) => {}
        Err(LimitError::Limited(delay)) => {
            let seconds = delay
                .as_secs()
                .saturating_add(u64::from(delay.subsec_nanos() != 0))
                .max(1);
            return problem_response(
                StatusCode::TOO_MANY_REQUESTS,
                "rate-limited",
                "Browser telemetry request rate exceeded.",
                Some(seconds),
            );
        }
        Err(LimitError::Unavailable) => {
            return problem_response(
                StatusCode::SERVICE_UNAVAILABLE,
                "telemetry-unavailable",
                "Browser telemetry is temporarily unavailable.",
                None,
            );
        }
    }
    let Some(client) = &state.telemetry else {
        return crate::ApiError::TelemetryUnavailable.into_response();
    };
    let encoded = encode_batch(&events, Utc::now());
    if client.ingest_browser(encoded).await.is_err() {
        return crate::ApiError::TelemetryUnavailable.into_response();
    }
    (
        StatusCode::ACCEPTED,
        Json(BrowserTelemetryIngestResponse {
            accepted: events.len(),
        }),
    )
        .into_response()
}

fn timestamp_text(value: &serde_json::Value) -> Result<String, crate::ApiError> {
    if let Some(micros) = value.as_i64() {
        return DateTime::from_timestamp_micros(micros)
            .map(|time| time.to_rfc3339())
            .ok_or(crate::ApiError::TelemetryUnavailable);
    }
    if let Some(text) = value.as_str() {
        if let Ok(date) = DateTime::parse_from_rfc3339(text) {
            return Ok(date.with_timezone(&Utc).to_rfc3339());
        }
        if let Ok(date) = chrono::NaiveDateTime::parse_from_str(text, "%Y-%m-%dT%H:%M:%S%.f") {
            return Ok(date.and_utc().to_rfc3339());
        }
    }
    Err(crate::ApiError::TelemetryUnavailable)
}

fn optional_string(
    row: &serde_json::Map<String, serde_json::Value>,
    field: &str,
) -> Result<Option<String>, crate::ApiError> {
    match row.get(field) {
        None | Some(serde_json::Value::Null) => Ok(None),
        Some(serde_json::Value::String(value)) => Ok(Some(value.clone())),
        Some(_) => Err(crate::ApiError::TelemetryUnavailable),
    }
}

fn optional_u64(
    row: &serde_json::Map<String, serde_json::Value>,
    field: &str,
) -> Result<Option<u64>, crate::ApiError> {
    match row.get(field) {
        None | Some(serde_json::Value::Null) => Ok(None),
        Some(serde_json::Value::Number(value)) => value
            .as_u64()
            .map(Some)
            .ok_or(crate::ApiError::TelemetryUnavailable),
        Some(serde_json::Value::String(value)) => value
            .parse()
            .map(Some)
            .map_err(|_| crate::ApiError::TelemetryUnavailable),
        Some(_) => Err(crate::ApiError::TelemetryUnavailable),
    }
}

fn optional_f64(
    row: &serde_json::Map<String, serde_json::Value>,
    field: &str,
) -> Result<Option<f64>, crate::ApiError> {
    match row.get(field) {
        None | Some(serde_json::Value::Null) => Ok(None),
        Some(serde_json::Value::Number(value)) => value
            .as_f64()
            .filter(|number| number.is_finite())
            .map(Some)
            .ok_or(crate::ApiError::TelemetryUnavailable),
        Some(serde_json::Value::String(value)) => value
            .parse::<f64>()
            .ok()
            .filter(|number| number.is_finite())
            .map(Some)
            .ok_or(crate::ApiError::TelemetryUnavailable),
        Some(_) => Err(crate::ApiError::TelemetryUnavailable),
    }
}

fn parse_row(
    row: &serde_json::Map<String, serde_json::Value>,
) -> Result<BrowserTelemetryEventView, crate::ApiError> {
    let time = timestamp_text(
        row.get("_timestamp")
            .ok_or(crate::ApiError::TelemetryUnavailable)?,
    )?;
    let kind =
        optional_string(row, "browser_kind")?.ok_or(crate::ApiError::TelemetryUnavailable)?;
    let status = optional_u64(row, "browser_status")?
        .map(|value| u16::try_from(value).map_err(|_| crate::ApiError::TelemetryUnavailable))
        .transpose()?;
    Ok(BrowserTelemetryEventView {
        time,
        kind,
        message: optional_string(row, "body")?.or(optional_string(row, "browser_message")?),
        route: optional_string(row, "browser_route")?,
        method: optional_string(row, "browser_method")?,
        status,
        duration_ms: optional_u64(row, "browser_duration_ms")?,
        request_id: optional_string(row, "browser_request_id")?,
        name: optional_string(row, "browser_name")?,
        value: optional_f64(row, "browser_value")?,
        unit: optional_string(row, "browser_unit")?,
        stack: optional_string(row, "browser_stack")?,
        build: optional_string(row, "browser_build")?,
    })
}

#[utoipa::path(get, path = "/api/v1/telemetry/browser/events", security(("admin_session" = [])),
    params(("limit" = Option<u32>, Query, description = "Maximum events, 1 to 100")),
    responses((status = 200, description = "Recent browser telemetry events", body = BrowserTelemetryEventsResponse),
              (status = 400, description = "Invalid limit"),
              (status = 401, description = "Administrator session required"),
              (status = 403, description = "Owner or Admin role required"),
              (status = 503, description = "Telemetry store unavailable")))]
pub(crate) async fn list_events(
    State(state): State<crate::AppState>,
    Extension(session): Extension<AdminSessionInfo>,
    Query(query): Query<BrowserEventsQuery>,
) -> Result<Json<BrowserTelemetryEventsResponse>, crate::ApiError> {
    if !session.user.role.can_mutate() {
        return Err(crate::ApiError::Forbidden(
            "admin or owner role required".to_owned(),
        ));
    }
    let limit = query.limit.unwrap_or(50);
    if !(1..=100).contains(&limit) {
        return Err(crate::ApiError::BadRequest(
            "limit must be between 1 and 100".to_owned(),
        ));
    }
    let Some(client) = &state.telemetry else {
        return Err(crate::ApiError::TelemetryUnavailable);
    };
    let end = Utc::now();
    let start = end - Duration::days(7);
    let sql =
        format!("SELECT * FROM \"{BROWSER_STREAM}\" ORDER BY \"_timestamp\" DESC LIMIT {limit}");
    let request = super::o2::SearchRequest {
        sql,
        start_us: start.timestamp_micros(),
        end_us: end.timestamp_micros(),
        from: 0,
        size: limit,
    };
    let response = tokio::time::timeout(StdDuration::from_secs(6), client.search("logs", &request))
        .await
        .map_err(|_| crate::ApiError::TelemetryUnavailable)?;
    let response = match response {
        Ok(response)
            if !response.is_partial
                && response.hits.len() <= usize::try_from(limit).unwrap_or(usize::MAX) =>
        {
            response
        }
        Err(super::o2::O2Error::StreamNotFound) => {
            return Ok(Json(BrowserTelemetryEventsResponse { events: Vec::new() }));
        }
        _ => return Err(crate::ApiError::TelemetryUnavailable),
    };
    let events = response
        .hits
        .iter()
        .map(parse_row)
        .collect::<Result<Vec<_>, _>>()?;
    Ok(Json(BrowserTelemetryEventsResponse { events }))
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::{
        Router,
        body::Body,
        http::{HeaderMap, Request as AxumRequest, header},
        routing::post,
    };
    use std::sync::{Arc, Mutex as StdMutex};
    use tower::ServiceExt as _;
    use zorva_core::AdminRole;

    type Captured = Arc<StdMutex<Vec<(String, HeaderMap, Vec<u8>)>>>;

    async fn fake_o2() -> (
        Arc<super::super::o2::O2Client>,
        Captured,
        tokio::task::JoinHandle<()>,
    ) {
        async fn capture(
            State(seen): State<Captured>,
            uri: axum::extract::OriginalUri,
            headers: HeaderMap,
            body: axum::body::Bytes,
        ) -> impl axum::response::IntoResponse {
            seen.lock()
                .unwrap()
                .push((uri.0.path().to_owned(), headers, body.to_vec()));
            if uri.0.path().ends_with("/_search") {
                (
                    StatusCode::OK,
                    axum::Json(serde_json::json!({
                        "hits": [{
                            "_timestamp": 1_797_444_359_080_715_i64,
                            "body": "render failed",
                            "browser_kind": "exception",
                            "browser_route": "/devices/:id",
                            "browser_stack": "load@app.js:1:2"
                        }],
                        "total": 1,
                        "is_partial": false
                    })),
                )
                    .into_response()
            } else {
                (StatusCode::OK, "").into_response()
            }
        }
        let seen = Captured::default();
        let app = Router::new()
            .route("/api/default/v1/logs", post(capture))
            .route("/api/default/_search", post(capture))
            .with_state(seen.clone());
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let server = tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
        let config = super::super::o2::O2Config::from_values(
            Some(&format!("http://{address}")),
            Some("user"),
            Some("password"),
            None,
        )
        .unwrap()
        .unwrap();
        (
            Arc::new(super::super::o2::O2Client::new(config).unwrap()),
            seen,
            server,
        )
    }

    fn request(
        method: &str,
        path: &str,
        cookie: Option<&str>,
        csrf: Option<&str>,
        body: &str,
    ) -> AxumRequest<Body> {
        let mut builder = AxumRequest::builder()
            .method(method)
            .uri(path)
            .header(header::CONTENT_TYPE, "application/json");
        if let Some(cookie) = cookie {
            builder = builder.header(header::COOKIE, cookie);
        }
        if let Some(csrf) = csrf {
            builder = builder.header("x-csrf-token", csrf);
        }
        builder.body(Body::from(body.to_owned())).unwrap()
    }

    #[tokio::test]
    async fn settings_are_opt_in_and_require_admin_for_changes() {
        let state = crate::AppState::default();
        let app = crate::build_router(state.clone(), &[]);
        let (owner, owner_csrf) =
            crate::tests::create_test_admin_session(&state, AdminRole::Owner).await;
        let (viewer, viewer_csrf) =
            crate::tests::create_test_admin_session(&state, AdminRole::Viewer).await;
        let response = app
            .clone()
            .oneshot(request(
                "GET",
                "/api/v1/telemetry/browser/settings",
                Some(&owner),
                None,
                "",
            ))
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        let body: BrowserTelemetrySettings = serde_json::from_slice(
            &axum::body::to_bytes(response.into_body(), 65536)
                .await
                .unwrap(),
        )
        .unwrap();
        assert!(!body.enabled);
        let response = app
            .clone()
            .oneshot(request(
                "PUT",
                "/api/v1/telemetry/browser/settings",
                Some(&viewer),
                Some(&viewer_csrf),
                r#"{"enabled":true}"#,
            ))
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::FORBIDDEN);
        let response = app
            .clone()
            .oneshot(request(
                "PUT",
                "/api/v1/telemetry/browser/settings",
                Some(&owner),
                Some(&owner_csrf),
                r#"{"enabled":true}"#,
            ))
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        let body: BrowserTelemetrySettings = serde_json::from_slice(
            &axum::body::to_bytes(response.into_body(), 65536)
                .await
                .unwrap(),
        )
        .unwrap();
        assert!(body.enabled);
        let crate::DeviceStore::Memory(memory) = &state.store else {
            panic!("memory store");
        };
        assert!(memory.read().await.browser_telemetry.enabled);
    }

    #[tokio::test]
    #[expect(
        clippy::too_many_lines,
        reason = "covers all ingest rejection boundaries"
    )]
    async fn ingest_rejects_unauthenticated_disabled_malformed_and_oversized_requests() {
        let state = crate::AppState::default();
        let app = crate::build_router(state.clone(), &[]);
        let (owner, owner_csrf) =
            crate::tests::create_test_admin_session(&state, AdminRole::Owner).await;
        let valid = r#"{"events":[{"kind":"exception","message":"boom","route":"/devices/:id"}]}"#;
        assert_eq!(
            app.clone()
                .oneshot(request(
                    "POST",
                    "/api/v1/telemetry/browser",
                    None,
                    None,
                    valid
                ))
                .await
                .unwrap()
                .status(),
            StatusCode::UNAUTHORIZED
        );
        assert_eq!(
            app.clone()
                .oneshot(request(
                    "POST",
                    "/api/v1/telemetry/browser",
                    Some(&owner),
                    Some(&owner_csrf),
                    valid
                ))
                .await
                .unwrap()
                .status(),
            StatusCode::FORBIDDEN
        );
        let crate::DeviceStore::Memory(memory) = &state.store else {
            panic!("memory store");
        };
        memory.write().await.browser_telemetry.enabled = true;
        assert_eq!(
            app.clone()
                .oneshot(request(
                    "POST",
                    "/api/v1/telemetry/browser",
                    Some(&owner),
                    Some(&owner_csrf),
                    "{"
                ))
                .await
                .unwrap()
                .status(),
            StatusCode::BAD_REQUEST
        );
        let with_id = r#"{"events":[{"kind":"failed_request","route":"/devices/12345?token=x"}]}"#;
        assert_eq!(
            app.clone()
                .oneshot(request(
                    "POST",
                    "/api/v1/telemetry/browser",
                    Some(&owner),
                    Some(&owner_csrf),
                    with_id
                ))
                .await
                .unwrap()
                .status(),
            StatusCode::BAD_REQUEST
        );
        let unknown = r#"{"events":[{"kind":"exception","cookie":"secret"}]}"#;
        assert_eq!(
            app.clone()
                .oneshot(request(
                    "POST",
                    "/api/v1/telemetry/browser",
                    Some(&owner),
                    Some(&owner_csrf),
                    unknown
                ))
                .await
                .unwrap()
                .status(),
            StatusCode::BAD_REQUEST
        );
        let too_many = format!(
            r#"{{"events":[{}]}}"#,
            (0..=MAX_BATCH_EVENTS)
                .map(|_| r#"{"kind":"exception"}"#)
                .collect::<Vec<_>>()
                .join(",")
        );
        assert_eq!(
            app.clone()
                .oneshot(request(
                    "POST",
                    "/api/v1/telemetry/browser",
                    Some(&owner),
                    Some(&owner_csrf),
                    &too_many
                ))
                .await
                .unwrap()
                .status(),
            StatusCode::BAD_REQUEST
        );
        let oversized = "x".repeat(MAX_BODY_BYTES + 1);
        assert_eq!(
            app.clone()
                .oneshot(request(
                    "POST",
                    "/api/v1/telemetry/browser",
                    Some(&owner),
                    Some(&owner_csrf),
                    &oversized
                ))
                .await
                .unwrap()
                .status(),
            StatusCode::PAYLOAD_TOO_LARGE
        );
        assert_eq!(
            app.oneshot(request(
                "POST",
                "/api/v1/telemetry/browser",
                Some(&owner),
                Some(&owner_csrf),
                valid
            ))
            .await
            .unwrap()
            .status(),
            StatusCode::SERVICE_UNAVAILABLE
        );
    }

    #[tokio::test]
    async fn ingest_scrubs_and_forwards_to_private_browser_stream() {
        let mut state = crate::AppState::default();
        let crate::DeviceStore::Memory(memory) = &state.store else {
            panic!("memory store");
        };
        memory.write().await.browser_telemetry.enabled = true;
        let (client, seen, server) = fake_o2().await;
        state.telemetry = Some(client);
        let app = crate::build_router(state.clone(), &[]);
        let (owner, owner_csrf) =
            crate::tests::create_test_admin_session(&state, AdminRole::Owner).await;
        let body = r#"{"events":[{"kind":"exception","message":"failed https://example.test/x?token=secret Bearer abc","route":"/devices/:id","stack":["load@https://example.test/app.js:1:2?token=x"]}]}"#;
        let response = app
            .clone()
            .oneshot(request(
                "POST",
                "/api/v1/telemetry/browser",
                Some(&owner),
                Some(&owner_csrf),
                body,
            ))
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::ACCEPTED);
        {
            let seen = seen.lock().unwrap();
            assert_eq!(seen.len(), 1);
            assert_eq!(seen[0].0, "/api/default/v1/logs");
            assert_eq!(seen[0].1["stream-name"], BROWSER_STREAM);
            let forwarded = ExportLogsServiceRequest::decode(seen[0].2.as_slice()).unwrap();
            let record = &forwarded.resource_logs[0].scope_logs[0].log_records[0];
            let attrs = &record.attributes;
            assert!(attrs.iter().any(|item| item.key == "browser_message"
                && item.value.as_ref().and_then(|v| v.value.as_ref()).is_some_and(|v| matches!(v, any_value::Value::StringValue(text) if !text.contains("secret")))));
            assert!(attrs.iter().any(|item| item.key == "browser_stack"
                && item.value.as_ref().and_then(|v| v.value.as_ref()).is_some_and(|v| matches!(v, any_value::Value::StringValue(text) if text == "app.js:1:2"))));
        }
        let (viewer, _) = crate::tests::create_test_admin_session(&state, AdminRole::Viewer).await;
        assert_eq!(
            app.clone()
                .oneshot(request(
                    "GET",
                    "/api/v1/telemetry/browser/events",
                    Some(&viewer),
                    None,
                    ""
                ))
                .await
                .unwrap()
                .status(),
            StatusCode::FORBIDDEN
        );
        let response = app
            .oneshot(request(
                "GET",
                "/api/v1/telemetry/browser/events",
                Some(&owner),
                None,
                "",
            ))
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        let events: BrowserTelemetryEventsResponse = serde_json::from_slice(
            &axum::body::to_bytes(response.into_body(), 65536)
                .await
                .unwrap(),
        )
        .unwrap();
        assert_eq!(events.events.len(), 1);
        assert_eq!(events.events[0].kind, "exception");
        assert_eq!(events.events[0].route.as_deref(), Some("/devices/:id"));
        server.abort();
    }

    #[test]
    fn rate_limit_is_per_admin_and_bounded() {
        let limiter = BrowserRateLimiter::default();
        let owner = Uuid::new_v4();
        let other = Uuid::new_v4();
        let start = Instant::now();
        for _ in 0..REQUESTS_PER_MINUTE {
            assert_eq!(limiter.check(owner, 1, start), Ok(()));
        }
        assert!(matches!(
            limiter.check(owner, 1, start),
            Err(LimitError::Limited(_))
        ));
        assert_eq!(limiter.check(other, 1, start), Ok(()));
        assert_eq!(limiter.check(owner, 1, start + WINDOW), Ok(()));
    }
}
