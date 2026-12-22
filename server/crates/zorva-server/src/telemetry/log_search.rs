//! Audited, device-scoped log search.

use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
use chrono::{DateTime, Duration, Utc};
use serde::{Deserialize, Serialize};
use std::fmt::Write as _;
use zorva_core::{DeviceId, JournalPriority};

#[derive(Debug, Default, Deserialize, utoipa::ToSchema)]
#[serde(deny_unknown_fields)]
pub(crate) struct LogSearch {
    #[schema(max_length = 200)]
    text: Option<String>,
    #[schema(value_type = Option<String>, format = DateTime)]
    from: Option<DateTime<Utc>>,
    #[schema(value_type = Option<String>, format = DateTime)]
    to: Option<DateTime<Utc>>,
    #[schema(value_type = Option<crate::api_schema::SyncJournalPrioritySchema>)]
    min_priority: Option<JournalPriority>,
    #[schema(max_length = 256)]
    unit: Option<String>,
    #[schema(minimum = 1, maximum = 500)]
    limit: Option<u32>,
    #[schema(max_length = 384)]
    cursor: Option<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Cursor {
    before_us: i64,
    skip: u32,
    sort_mask: u8,
    from_us: i64,
    to_us: i64,
    binding: [u8; 16],
}

impl Cursor {
    fn parse(value: &str) -> Result<Self, &'static str> {
        if value.len() > 384 {
            return Err("invalid search cursor");
        }
        let bytes = URL_SAFE_NO_PAD
            .decode(value)
            .map_err(|_| "invalid search cursor")?;
        let cursor: Self = serde_json::from_slice(&bytes).map_err(|_| "invalid search cursor")?;
        if cursor.from_us >= cursor.to_us
            || cursor.to_us.saturating_sub(cursor.from_us)
                > Duration::days(7)
                    .num_microseconds()
                    .expect("seven days fit in microseconds")
            || cursor.before_us < cursor.from_us
            || cursor.before_us > cursor.to_us
            || !valid_sort_mask(cursor.sort_mask)
        {
            return Err("invalid search cursor");
        }
        Ok(cursor)
    }

    fn encode(self) -> String {
        URL_SAFE_NO_PAD.encode(serde_json::to_vec(&self).expect("cursor is serializable"))
    }
}

#[derive(Debug)]
struct ValidatedLogSearch {
    text: Option<String>,
    from: DateTime<Utc>,
    to: DateTime<Utc>,
    min_priority: Option<JournalPriority>,
    unit: Option<String>,
    limit: u32,
    cursor: Option<Cursor>,
}

impl ValidatedLogSearch {
    // This detects accidental reuse with different filters. It is not an
    // authorization token; every query still applies its device filter.
    fn binding(&self, device: DeviceId) -> [u8; 16] {
        let input = serde_json::to_vec(&(
            device.to_string(),
            &self.text,
            &self.unit,
            self.min_priority,
        ))
        .expect("search filters are serializable");
        let digest = ring::digest::digest(&ring::digest::SHA256, &input);
        let mut binding = [0; 16];
        binding.copy_from_slice(&digest.as_ref()[..16]);
        binding
    }

    fn validate_binding(&self, device: DeviceId) -> Result<[u8; 16], &'static str> {
        let binding = self.binding(device);
        if self.cursor.is_some_and(|cursor| cursor.binding != binding) {
            return Err("invalid search cursor");
        }
        Ok(binding)
    }
}

impl LogSearch {
    fn validate(self, now: DateTime<Utc>) -> Result<ValidatedLogSearch, &'static str> {
        if self
            .text
            .as_ref()
            .is_some_and(|text| text.chars().count() > 200 || text.chars().any(char::is_control))
        {
            return Err("invalid search text");
        }
        if self.unit.as_ref().is_some_and(|unit| {
            unit.is_empty()
                || unit.len() > 256
                || !unit
                    .bytes()
                    .all(|byte| byte.is_ascii_alphanumeric() || b"@._:-".contains(&byte))
        }) {
            return Err("invalid system unit");
        }
        let cursor = self.cursor.as_deref().map(Cursor::parse).transpose()?;
        let to = match (self.to, cursor) {
            (Some(to), Some(cursor)) if to.timestamp_micros() != cursor.to_us => {
                return Err("invalid search cursor");
            }
            (Some(to), _) => to,
            (None, Some(cursor)) => {
                DateTime::from_timestamp_micros(cursor.to_us).ok_or("invalid search cursor")?
            }
            (None, None) => now,
        };
        let from = match (self.from, cursor) {
            (Some(from), Some(cursor)) if from.timestamp_micros() != cursor.from_us => {
                return Err("invalid search cursor");
            }
            (Some(from), _) => from,
            (None, Some(cursor)) => {
                DateTime::from_timestamp_micros(cursor.from_us).ok_or("invalid search cursor")?
            }
            (None, None) => to
                .checked_sub_signed(Duration::hours(24))
                .ok_or("invalid search time range")?,
        };
        if from.timestamp_micros() >= to.timestamp_micros()
            || to.signed_duration_since(from) > Duration::days(7)
        {
            return Err("invalid search time range");
        }
        let limit = self.limit.unwrap_or(100);
        if !(1..=500).contains(&limit) {
            return Err("invalid page limit");
        }
        Ok(ValidatedLogSearch {
            text: self.text,
            from,
            to,
            min_priority: self.min_priority,
            unit: self.unit,
            limit,
            cursor,
        })
    }
}

// The input has already passed validation. Text is expressed as character
// codes so SQL metacharacters never become syntax or wildcard patterns.
const SORT_FIELDS: &[&str] = &[
    "body",
    "severity_number",
    "severity",
    "systemd_unit",
    "syslog_identifier",
    "process_pid",
];

fn valid_sort_mask(mask: u8) -> bool {
    mask & 1 != 0 && mask & !0b11_1111 == 0
}

fn resolve_sort_mask(schema: &[String], cursor: Option<Cursor>) -> Result<u8, &'static str> {
    let mut available = 0_u8;
    for (index, field) in SORT_FIELDS.iter().enumerate() {
        if schema.iter().any(|name| name == field) {
            available |= 1_u8 << index;
        }
    }
    let selected = cursor.map_or(available, |value| value.sort_mask);
    if !valid_sort_mask(selected) || selected & !available != 0 {
        return Err("invalid search cursor or stream schema");
    }
    Ok(selected)
}

fn log_search_sql(device: DeviceId, search: &ValidatedLogSearch, sort_mask: u8) -> String {
    let mut sql = format!("SELECT * FROM \"device_logs\" WHERE \"zorva_device_id\" = '{device}'");
    if let Some(text) = search.text.as_deref().filter(|text| !text.is_empty()) {
        let chars = text
            .chars()
            .map(|character| format!("chr({})", u32::from(character)))
            .collect::<Vec<_>>()
            .join(", ");
        let _ = write!(sql, " AND strpos(\"body\", concat({chars})) > 0");
    }
    if let Some(unit) = &search.unit {
        // Validation permits only ASCII letters, digits and @._:-.
        let _ = write!(sql, " AND \"systemd_unit\" = '{unit}'");
    }
    if let Some(priority) = search.min_priority {
        let severity = match priority {
            JournalPriority::Emerg => 24,
            JournalPriority::Alert => 23,
            JournalPriority::Crit => 21,
            JournalPriority::Err => 17,
            JournalPriority::Warning => 13,
            JournalPriority::Notice => 10,
            JournalPriority::Info => 9,
            JournalPriority::Debug => 5,
        };
        let _ = write!(sql, " AND \"severity_number\" >= {severity}");
    }
    if let Some(cursor) = search.cursor {
        let _ = write!(sql, " AND \"_timestamp\" <= {}", cursor.before_us);
    }
    sql.push_str(" ORDER BY \"_timestamp\" DESC");
    for (index, field) in SORT_FIELDS.iter().enumerate() {
        if sort_mask & (1_u8 << index) != 0 {
            let _ = write!(sql, ", \"{field}\" ASC");
        }
    }
    sql
}

enum QueryPlan {
    Empty,
    Search {
        request: super::o2::SearchRequest,
        sort_mask: u8,
        binding: [u8; 16],
    },
}

fn plan_query(
    device: DeviceId,
    search: &ValidatedLogSearch,
    schema: &[String],
) -> Result<QueryPlan, &'static str> {
    let binding = search.validate_binding(device)?;
    let has_field = |name: &str| schema.iter().any(|field| field == name);
    if !has_field("_timestamp") || !has_field("zorva_device_id") {
        return Err("invalid telemetry stream schema");
    }
    let sort_mask = resolve_sort_mask(schema, search.cursor)?;
    if (search.unit.is_some() && !has_field("systemd_unit"))
        || (search.min_priority.is_some() && !has_field("severity_number"))
    {
        return Ok(QueryPlan::Empty);
    }
    Ok(QueryPlan::Search {
        request: super::o2::SearchRequest {
            sql: log_search_sql(device, search, sort_mask),
            start_us: search.from.timestamp_micros(),
            end_us: search.to.timestamp_micros(),
            from: search.cursor.map_or(0, |cursor| cursor.skip),
            size: search.limit,
        },
        sort_mask,
        binding,
    })
}

fn next_cursor(
    rows: &[serde_json::Map<String, serde_json::Value>],
    limit: u32,
    previous: Option<Cursor>,
    sort_mask: u8,
    from: DateTime<Utc>,
    to: DateTime<Utc>,
    binding: [u8; 16],
) -> Result<Option<Cursor>, &'static str> {
    if !valid_sort_mask(sort_mask)
        || previous.is_some_and(|cursor| {
            cursor.sort_mask != sort_mask
                || cursor.from_us != from.timestamp_micros()
                || cursor.to_us != to.timestamp_micros()
                || cursor.binding != binding
        })
        || rows.len() > limit as usize
    {
        return Err("invalid telemetry response");
    }
    let timestamps = rows
        .iter()
        .map(|row| {
            row.get("_timestamp")
                .and_then(serde_json::Value::as_i64)
                .ok_or("invalid telemetry response")
        })
        .collect::<Result<Vec<_>, _>>()?;
    if timestamps
        .iter()
        .any(|timestamp| *timestamp < from.timestamp_micros() || *timestamp > to.timestamp_micros())
        || timestamps.windows(2).any(|pair| pair[0] < pair[1])
        || previous.is_some_and(|cursor| {
            timestamps
                .first()
                .is_some_and(|timestamp| *timestamp > cursor.before_us)
        })
    {
        return Err("invalid telemetry response");
    }
    if rows.len() < limit as usize {
        return Ok(None);
    }
    let last = *timestamps.last().ok_or("invalid telemetry response")?;
    let count = u32::try_from(
        timestamps
            .iter()
            .rev()
            .take_while(|timestamp| **timestamp == last)
            .count(),
    )
    .map_err(|_| "invalid telemetry response")?;
    let prior = previous
        .filter(|cursor| cursor.before_us == last)
        .map_or(0, |cursor| cursor.skip);
    Ok(Some(Cursor {
        before_us: last,
        skip: prior
            .checked_add(count)
            .ok_or("invalid telemetry response")?,
        sort_mask,
        from_us: from.timestamp_micros(),
        to_us: to.timestamp_micros(),
        binding,
    }))
}

#[derive(Debug, PartialEq, Eq, Serialize, utoipa::ToSchema)]
pub(crate) struct LogRecord {
    #[schema(value_type = String, format = DateTime)]
    time: DateTime<Utc>,
    priority: Option<String>,
    unit: Option<String>,
    identifier: Option<String>,
    pid: Option<String>,
    message: String,
}

#[derive(Debug, Serialize, utoipa::ToSchema)]
pub(crate) struct LogPage {
    records: Vec<LogRecord>,
    next_cursor: Option<String>,
}

impl LogPage {
    fn empty() -> Self {
        Self {
            records: Vec::new(),
            next_cursor: None,
        }
    }
}

async fn query_page(
    client: &super::o2::O2Client,
    device: DeviceId,
    search: &ValidatedLogSearch,
) -> Result<LogPage, crate::ApiError> {
    use super::o2::O2Error;

    search
        .validate_binding(device)
        .map_err(|message| crate::ApiError::BadRequest(message.into()))?;
    tokio::time::timeout(std::time::Duration::from_secs(6), async {
        let schema = match client.log_schema().await {
            Ok(schema) => schema,
            Err(O2Error::StreamNotFound) => return Ok(LogPage::empty()),
            Err(_) => return Err(crate::ApiError::TelemetryUnavailable),
        };
        let plan = plan_query(device, search, &schema)
            .map_err(|_| crate::ApiError::TelemetryUnavailable)?;
        let QueryPlan::Search {
            request,
            sort_mask,
            binding,
        } = plan
        else {
            return Ok(LogPage::empty());
        };
        let response = match client.search("logs", &request).await {
            Ok(response)
                if !response.is_partial
                    && u64::try_from(response.hits.len()).unwrap_or(u64::MAX) <= response.total =>
            {
                response
            }
            Err(O2Error::StreamNotFound) => return Ok(LogPage::empty()),
            _ => return Err(crate::ApiError::TelemetryUnavailable),
        };
        let cursor = next_cursor(
            &response.hits,
            search.limit,
            search.cursor,
            sort_mask,
            search.from,
            search.to,
            binding,
        )
        .map_err(|_| crate::ApiError::TelemetryUnavailable)?;
        let records = response
            .hits
            .iter()
            .map(|row| parse_record(row, device))
            .collect::<Result<_, _>>()
            .map_err(|_| crate::ApiError::TelemetryUnavailable)?;
        Ok(LogPage {
            records,
            next_cursor: cursor.map(Cursor::encode),
        })
    })
    .await
    .map_err(|_| crate::ApiError::TelemetryUnavailable)?
}

#[utoipa::path(post, path = "/api/v1/devices/{id}/logs/search", security(("admin_session" = [])),
    params(("id" = String, Path, description = "Device UUID"), ("x-csrf-token" = String, Header, description = "Session CSRF token")),
    request_body = LogSearch,
    responses((status = 200, description = "Audited device log page", body = LogPage),
        (status = 400, description = "Invalid search"), (status = 401, description = "Administrator session required"),
        (status = 403, description = "Insufficient role or invalid CSRF token"),
        (status = 404, description = "Device not found"), (status = 500, description = "Audit or device store failure"),
        (status = 503, description = "Telemetry store unavailable")))]
pub(crate) async fn search_logs(
    axum::extract::State(state): axum::extract::State<crate::AppState>,
    axum::Extension(session): axum::Extension<zorva_core::AdminSessionInfo>,
    axum::extract::Path(id): axum::extract::Path<String>,
    payload: Result<axum::Json<LogSearch>, axum::extract::rejection::JsonRejection>,
) -> Result<axum::Json<LogPage>, crate::ApiError> {
    if session.user.role == zorva_core::AdminRole::Viewer
        || !crate::rbac::role_allows(session.user.role, crate::rbac::ActionGroup::ReadTriageData)
    {
        return Err(crate::ApiError::Forbidden(
            "triage analyst or administrator role required".into(),
        ));
    }
    let axum::Json(input) =
        payload.map_err(|_| crate::ApiError::BadRequest("invalid log search".into()))?;
    let search = input
        .validate(Utc::now())
        .map_err(|message| crate::ApiError::BadRequest(message.into()))?;
    let device = crate::parse_device_id(&id)?;
    search
        .validate_binding(device)
        .map_err(|message| crate::ApiError::BadRequest(message.into()))?;
    crate::raw_device(&state.store, device).await?;
    let detail = serde_json::json!({
        "device": device.to_string(),
        "text": &search.text,
        "unit": &search.unit,
        "from": search.from,
        "to": search.to,
    })
    .to_string();
    crate::admin_auth::require_admin_audit(
        &state.store,
        Some(&session.user.email),
        "telemetry.logs.search",
        "requested",
        &detail,
    )
    .await?;
    let client = state
        .telemetry
        .as_ref()
        .ok_or(crate::ApiError::TelemetryUnavailable)?;
    Ok(axum::Json(query_page(client, device, &search).await?))
}

fn optional_string(
    row: &serde_json::Map<String, serde_json::Value>,
    field: &str,
) -> Result<Option<String>, &'static str> {
    match row.get(field) {
        None | Some(serde_json::Value::Null) => Ok(None),
        Some(serde_json::Value::String(value)) => Ok(Some(value.clone())),
        Some(_) => Err("invalid telemetry response"),
    }
}

fn parse_record(
    row: &serde_json::Map<String, serde_json::Value>,
    device: DeviceId,
) -> Result<LogRecord, &'static str> {
    if row
        .get("zorva_device_id")
        .and_then(serde_json::Value::as_str)
        != Some(device.to_string().as_str())
    {
        return Err("invalid telemetry response");
    }
    let timestamp = row
        .get("_timestamp")
        .and_then(serde_json::Value::as_i64)
        .and_then(DateTime::from_timestamp_micros)
        .ok_or("invalid telemetry response")?;
    Ok(LogRecord {
        time: timestamp,
        priority: optional_string(row, "severity")?,
        unit: optional_string(row, "systemd_unit")?,
        identifier: optional_string(row, "syslog_identifier")?,
        pid: optional_string(row, "process_pid")?,
        message: optional_string(row, "body")?.ok_or("invalid telemetry response")?,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn defaults_and_allowed_filters_are_preserved() {
        let now = DateTime::parse_from_rfc3339("2026-12-16T12:00:00Z")
            .unwrap()
            .to_utc();
        let request: LogSearch = serde_json::from_value(serde_json::json!({
            "text": "it's \\ 100%",
            "unit": "dnf-makecache.service",
            "min_priority": "warning"
        }))
        .unwrap();
        let valid = request.validate(now).unwrap();
        assert_eq!(valid.text.as_deref(), Some("it's \\ 100%"));
        assert_eq!(valid.unit.as_deref(), Some("dnf-makecache.service"));
        assert_eq!(valid.min_priority, Some(JournalPriority::Warning));
        assert_eq!(valid.to, now);
        assert_eq!(valid.from, now - Duration::hours(24));
        assert_eq!(valid.limit, 100);
        assert_eq!(valid.cursor, None);
    }

    #[test]
    fn rejects_unsafe_or_unbounded_inputs() {
        let now = Utc::now();
        for text in ["x".repeat(201), "bad\ntext".to_owned()] {
            assert!(
                LogSearch {
                    text: Some(text),
                    ..Default::default()
                }
                .validate(now)
                .is_err()
            );
        }
        for unit in [
            String::new(),
            "bad unit.service".to_owned(),
            "x".repeat(257),
        ] {
            assert!(
                LogSearch {
                    unit: Some(unit),
                    ..Default::default()
                }
                .validate(now)
                .is_err()
            );
        }
        for limit in [0, 501] {
            assert!(
                LogSearch {
                    limit: Some(limit),
                    ..Default::default()
                }
                .validate(now)
                .is_err()
            );
        }
        assert!(
            LogSearch {
                from: Some(now - Duration::days(8)),
                ..Default::default()
            }
            .validate(now)
            .is_err()
        );
        assert!(
            LogSearch {
                from: Some(now),
                ..Default::default()
            }
            .validate(now)
            .is_err()
        );
        assert!(serde_json::from_str::<LogSearch>(r#"{"sql":"SELECT 1"}"#).is_err());
    }

    #[test]
    fn cursor_round_trips_and_rejects_malformed_or_out_of_range_values() {
        let now = Utc::now();
        let cursor = Cursor {
            before_us: now.timestamp_micros(),
            skip: 12,
            sort_mask: 1,
            from_us: (now - Duration::hours(24)).timestamp_micros(),
            to_us: now.timestamp_micros(),
            binding: [0; 16],
        };
        let encoded = cursor.encode();
        let valid = LogSearch {
            cursor: Some(encoded),
            ..Default::default()
        }
        .validate(now)
        .unwrap();
        assert_eq!(valid.cursor, Some(cursor));
        let later = LogSearch {
            cursor: Some(cursor.encode()),
            ..Default::default()
        }
        .validate(now + Duration::hours(1))
        .unwrap();
        assert_eq!(later.from.timestamp_micros(), cursor.from_us);
        assert_eq!(later.to.timestamp_micros(), cursor.to_us);
        assert!(
            LogSearch {
                cursor: Some(cursor.encode()),
                to: Some(now + Duration::seconds(1)),
                ..Default::default()
            }
            .validate(now)
            .is_err()
        );
        for invalid in [
            "x".repeat(385),
            "not+base64".to_owned(),
            URL_SAFE_NO_PAD.encode(br#"{"before_us":0,"skip":0,"sql":"x"}"#),
        ] {
            assert!(
                LogSearch {
                    cursor: Some(invalid),
                    ..Default::default()
                }
                .validate(now)
                .is_err()
            );
        }
        let too_old = Cursor {
            before_us: (now - Duration::days(2)).timestamp_micros(),
            skip: 0,
            sort_mask: 1,
            from_us: (now - Duration::days(3)).timestamp_micros(),
            to_us: now.timestamp_micros(),
            binding: [0; 16],
        }
        .encode();
        assert!(
            LogSearch {
                cursor: Some(too_old),
                from: Some(now - Duration::days(1)),
                ..Default::default()
            }
            .validate(now)
            .is_err()
        );
    }

    #[test]
    fn query_is_device_scoped_and_treats_search_text_as_literal_data() {
        let now = Utc::now();
        let request = LogSearch {
            text: Some("it's \\ 100%_☃".into()),
            unit: Some("fixture.service".into()),
            min_priority: Some(JournalPriority::Err),
            ..Default::default()
        }
        .validate(now)
        .unwrap();
        let device = DeviceId::new();
        let schema = vec![
            "body".to_owned(),
            "process_pid".to_owned(),
            "malicious\";".to_owned(),
        ];
        let mask = resolve_sort_mask(&schema, None).unwrap();
        let sql = log_search_sql(device, &request, mask);
        assert!(sql.contains(&format!("\"zorva_device_id\" = '{device}'")));
        assert!(sql.contains("\"systemd_unit\" = 'fixture.service'"));
        assert!(sql.contains("\"severity_number\" >= 17"));
        assert!(sql.contains("chr(39)"));
        assert!(sql.contains("chr(92)"));
        assert!(sql.contains("chr(37)"));
        assert!(sql.contains("chr(95)"));
        assert!(sql.contains("chr(9731)"));
        assert!(!sql.contains("it's"));
        assert!(sql.ends_with("ORDER BY \"_timestamp\" DESC, \"body\" ASC, \"process_pid\" ASC"));
        assert!(!sql.contains("malicious"));
    }

    #[test]
    fn cursor_counts_timestamp_ties_across_pages_and_resets_at_a_new_timestamp() {
        fn rows(timestamps: &[i64]) -> Vec<serde_json::Map<String, serde_json::Value>> {
            timestamps
                .iter()
                .map(|timestamp| {
                    serde_json::json!({"_timestamp": timestamp})
                        .as_object()
                        .unwrap()
                        .clone()
                })
                .collect()
        }
        let from = DateTime::from_timestamp_micros(0).unwrap();
        let to = DateTime::from_timestamp_micros(100).unwrap();
        let first = next_cursor(&rows(&[30, 20, 20]), 3, None, 1, from, to, [0; 16])
            .unwrap()
            .unwrap();
        assert_eq!(
            first,
            Cursor {
                before_us: 20,
                skip: 2,
                sort_mask: 1,
                from_us: 0,
                to_us: 100,
                binding: [0; 16],
            }
        );
        let second = next_cursor(&rows(&[20, 20, 20]), 3, Some(first), 1, from, to, [0; 16])
            .unwrap()
            .unwrap();
        assert_eq!(
            second,
            Cursor {
                before_us: 20,
                skip: 5,
                sort_mask: 1,
                from_us: 0,
                to_us: 100,
                binding: [0; 16],
            }
        );
        let third = next_cursor(&rows(&[20, 10, 10]), 3, Some(second), 1, from, to, [0; 16])
            .unwrap()
            .unwrap();
        assert_eq!(
            third,
            Cursor {
                before_us: 10,
                skip: 2,
                sort_mask: 1,
                from_us: 0,
                to_us: 100,
                binding: [0; 16],
            }
        );
        assert_eq!(
            next_cursor(&rows(&[10]), 3, Some(third), 1, from, to, [0; 16]).unwrap(),
            None
        );
        assert!(next_cursor(&rows(&[10, 20]), 2, None, 1, from, to, [0; 16]).is_err());
        assert!(next_cursor(&rows(&[101]), 1, None, 1, from, to, [0; 16]).is_err());
        assert!(next_cursor(&[serde_json::Map::new()], 1, None, 1, from, to, [0; 16]).is_err());
        assert!(next_cursor(&rows(&[10]), 1, Some(third), 3, from, to, [0; 16]).is_err());
    }

    #[test]
    fn cursor_keeps_original_sort_fields_when_schema_changes() {
        let original = vec!["body".to_owned(), "process_pid".to_owned()];
        let mask = resolve_sort_mask(&original, None).unwrap();
        let cursor = Cursor {
            before_us: 20,
            skip: 1,
            sort_mask: mask,
            from_us: 0,
            to_us: 100,
            binding: [0; 16],
        };
        let mut expanded = original;
        expanded.push("systemd_unit".to_owned());
        assert_eq!(resolve_sort_mask(&expanded, Some(cursor)).unwrap(), mask);
        assert!(resolve_sort_mask(&["body".to_owned()], Some(cursor)).is_err());
        assert!(resolve_sort_mask(&["process_pid".to_owned()], None).is_err());
        assert!(!valid_sort_mask(0));
        assert!(!valid_sort_mask(0b100_0001));
    }

    #[test]
    fn cursor_rejects_a_different_device_or_search_filter() {
        let now = Utc::now();
        let device = DeviceId::new();
        let make_search = |text: &str, unit: &str, priority| {
            LogSearch {
                text: Some(text.to_owned()),
                unit: Some(unit.to_owned()),
                min_priority: Some(priority),
                ..Default::default()
            }
            .validate(now)
            .unwrap()
        };
        let mut original = make_search("failed", "fixture.service", JournalPriority::Err);
        let binding = original.validate_binding(device).unwrap();
        let cursor = Cursor {
            before_us: now.timestamp_micros(),
            skip: 1,
            sort_mask: 1,
            from_us: original.from.timestamp_micros(),
            to_us: original.to.timestamp_micros(),
            binding,
        };
        original.cursor = Some(cursor);
        assert!(original.validate_binding(device).is_ok());
        assert!(original.validate_binding(DeviceId::new()).is_err());
        for mut changed in [
            make_search("other", "fixture.service", JournalPriority::Err),
            make_search("failed", "other.service", JournalPriority::Err),
            make_search("failed", "fixture.service", JournalPriority::Warning),
        ] {
            changed.cursor = Some(cursor);
            assert!(changed.validate_binding(device).is_err());
        }
    }

    #[test]
    fn records_expose_only_expected_fields_for_the_requested_device() {
        let device = DeviceId::new();
        let mut row = serde_json::json!({
            "_timestamp": 1_234_567,
            "zorva_device_id": device.to_string(),
            "body": "test message",
            "severity": "err",
            "process_pid": "42",
            "unrelated_private_attribute": "must not be returned"
        })
        .as_object()
        .unwrap()
        .clone();
        let record = parse_record(&row, device).unwrap();
        assert_eq!(record.time.timestamp_micros(), 1_234_567);
        assert_eq!(record.priority.as_deref(), Some("err"));
        assert_eq!(record.pid.as_deref(), Some("42"));
        assert_eq!(record.unit, None);
        assert!(
            !serde_json::to_string(&record)
                .unwrap()
                .contains("must not be returned")
        );
        assert!(parse_record(&row, DeviceId::new()).is_err());
        row.insert("process_pid".into(), serde_json::json!([42]));
        assert!(parse_record(&row, device).is_err());
    }

    #[test]
    fn query_plan_rejects_bad_schema_and_handles_missing_optional_fields() {
        let device = DeviceId::new();
        let now = Utc::now();
        let search = LogSearch {
            text: Some("fixture".into()),
            unit: Some("fixture.service".into()),
            min_priority: Some(JournalPriority::Warning),
            limit: Some(20),
            ..Default::default()
        }
        .validate(now)
        .unwrap();
        let fields = |names: &[&str]| {
            names
                .iter()
                .map(|name| (*name).to_owned())
                .collect::<Vec<_>>()
        };
        assert!(plan_query(device, &search, &fields(&["body"])).is_err());
        let mut schema = fields(&["_timestamp", "zorva_device_id", "body"]);
        assert!(matches!(
            plan_query(device, &search, &schema),
            Ok(QueryPlan::Empty)
        ));
        schema.extend(fields(&["systemd_unit", "severity_number"]));
        let QueryPlan::Search {
            request,
            sort_mask,
            binding,
        } = plan_query(device, &search, &schema).unwrap()
        else {
            panic!("expected a search");
        };
        assert_eq!(request.size, 20);
        assert_eq!(request.from, 0);
        assert_eq!(request.start_us, search.from.timestamp_micros());
        assert_eq!(request.end_us, search.to.timestamp_micros());
        assert_eq!(binding, search.binding(device));
        assert!(
            request
                .sql
                .contains(&format!("\"zorva_device_id\" = '{device}'"))
        );
        let mut page = search;
        page.cursor = Some(Cursor {
            before_us: now.timestamp_micros(),
            skip: 3,
            sort_mask,
            from_us: page.from.timestamp_micros(),
            to_us: page.to.timestamp_micros(),
            binding,
        });
        let QueryPlan::Search { request, .. } = plan_query(device, &page, &schema).unwrap() else {
            panic!("expected a search");
        };
        assert_eq!(request.from, 3);
        assert!(
            request
                .sql
                .contains(&format!("\"_timestamp\" <= {}", now.timestamp_micros()))
        );
        assert!(plan_query(DeviceId::new(), &page, &schema).is_err());
    }

    #[tokio::test]
    async fn query_page_uses_scoped_plan_and_returns_only_public_fields() {
        use axum::{
            Json, Router,
            extract::State,
            routing::{get, post},
        };
        use std::sync::{Arc, Mutex};

        let device = DeviceId::new();
        let now = Utc::now();
        let seen = Arc::new(Mutex::new(Vec::<serde_json::Value>::new()));
        let captured = Arc::clone(&seen);
        let app = Router::new()
            .route(
                "/api/default/streams/device_logs/schema",
                get(|| async {
                    Json(serde_json::json!({
                        "name": "device_logs", "stream_type": "logs",
                        "schema": [{"name":"_timestamp"}, {"name":"zorva_device_id"}, {"name":"body"}]
                    }))
                }),
            )
            .route(
                "/api/default/_search",
                post(move |State(seen): State<Arc<Mutex<Vec<serde_json::Value>>>>, Json(body): Json<serde_json::Value>| async move {
                    let count = {
                        let mut requests = seen.lock().unwrap();
                        requests.push(body);
                        requests.len()
                    };
                    Json(serde_json::json!({
                        "hits": [{"_timestamp": now.timestamp_micros(), "zorva_device_id": device.to_string(), "body":"message", "secret":"hidden"}],
                        "total": 1, "is_partial": count == 3
                    }))
                }),
            )
            .with_state(captured);
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let server = tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
        let config = super::super::o2::O2Config::from_values(
            Some(&format!("http://{address}")),
            Some("fixture"),
            Some("fixture"),
            None,
        )
        .unwrap()
        .unwrap();
        let client = super::super::o2::O2Client::new(config).unwrap();
        let mut search = LogSearch {
            text: Some("message".into()),
            limit: Some(1),
            ..Default::default()
        }
        .validate(now)
        .unwrap();
        let page = query_page(&client, device, &search).await.unwrap();
        assert_eq!(page.records.len(), 1);
        assert!(!serde_json::to_string(&page).unwrap().contains("hidden"));
        search.cursor = Some(Cursor::parse(page.next_cursor.as_deref().unwrap()).unwrap());
        query_page(&client, device, &search).await.unwrap();
        assert!(matches!(
            query_page(&client, device, &search).await,
            Err(crate::ApiError::TelemetryUnavailable)
        ));
        let requests = seen.lock().unwrap();
        assert_eq!(requests.len(), 3);
        assert_eq!(requests[1]["query"]["from"], 1);
        assert!(
            requests[0]["query"]["sql"]
                .as_str()
                .unwrap()
                .contains(&device.to_string())
        );
        drop(requests);
        server.abort();
    }

    #[tokio::test]
    async fn handler_denies_viewers_and_audits_admin_search_before_store_access() {
        use axum::{
            Extension, Json,
            extract::{Path, State},
        };
        use zorva_core::{AdminRole, AdminSessionInfo, AdminUser};

        let state = crate::AppState::default();
        let app = crate::build_router(state.clone(), &[]);
        let device = DeviceId::new();
        crate::tests::register_test_device(&app, device, "log-search-test").await;
        let session = |role| {
            let now = Utc::now();
            AdminSessionInfo {
                user: AdminUser {
                    id: uuid::Uuid::new_v4(),
                    email: "admin@example.invalid".into(),
                    display_name: "Test".into(),
                    role,
                    created_at: now,
                },
                csrf_token: "test".into(),
                expires_at: now,
            }
        };
        let payload = || {
            Ok(Json(LogSearch {
                text: Some("literal search".into()),
                unit: Some("fixture.service".into()),
                ..Default::default()
            }))
        };
        let crate::DeviceStore::Memory(memory) = &state.store else {
            panic!("expected memory store");
        };
        let before = memory.read().await.admin_auth.audit_events.len();
        let viewer = search_logs(
            State(state.clone()),
            Extension(session(AdminRole::Viewer)),
            Path(device.to_string()),
            payload(),
        )
        .await;
        assert!(matches!(viewer, Err(crate::ApiError::Forbidden(_))));
        assert_eq!(memory.read().await.admin_auth.audit_events.len(), before);
        let admin = search_logs(
            State(state.clone()),
            Extension(session(AdminRole::Admin)),
            Path(device.to_string()),
            payload(),
        )
        .await;
        assert!(matches!(admin, Err(crate::ApiError::TelemetryUnavailable)));
        let guard = memory.read().await;
        let events = &guard.admin_auth.audit_events;
        assert_eq!(events.len(), before + 1);
        let event = events.last().unwrap();
        assert_eq!(event.action, "telemetry.logs.search");
        assert_eq!(event.actor.as_deref(), Some("admin@example.invalid"));
        let detail: serde_json::Value = serde_json::from_str(&event.detail).unwrap();
        assert_eq!(detail["device"], device.to_string());
        assert_eq!(detail["text"], "literal search");
        assert_eq!(detail["unit"], "fixture.service");
        assert!(detail["from"].is_string() && detail["to"].is_string());
    }

    #[tokio::test]
    async fn route_requires_admin_session_and_csrf() {
        use axum::{
            body::Body,
            http::{Request, StatusCode},
        };
        use tower::ServiceExt as _;
        use zorva_core::AdminRole;

        let state = crate::AppState::default();
        let app = crate::build_router(state.clone(), &[]);
        let device = DeviceId::new();
        crate::tests::register_test_device(&app, device, "logs-route").await;
        let (viewer, viewer_csrf) =
            crate::tests::create_test_admin_session(&state, AdminRole::Viewer).await;
        let (admin, admin_csrf) =
            crate::tests::create_test_admin_session(&state, AdminRole::Admin).await;
        let request = |cookie: &str, csrf: &str| {
            Request::builder()
                .method("POST")
                .uri(format!("/api/v1/devices/{device}/logs/search"))
                .header("cookie", cookie)
                .header("x-csrf-token", csrf)
                .header("content-type", "application/json")
                .body(Body::from(r#"{"text":"fixture"}"#))
                .unwrap()
        };
        let response = app
            .clone()
            .oneshot(request(&viewer, &viewer_csrf))
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::FORBIDDEN);
        let response = app
            .clone()
            .oneshot(request(&admin, "invalid"))
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::FORBIDDEN);
        let response = app.oneshot(request(&admin, &admin_csrf)).await.unwrap();
        assert_eq!(response.status(), StatusCode::SERVICE_UNAVAILABLE);
    }
}
