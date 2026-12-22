//! Device-scoped metric query construction and response parsing.

use super::o2::{O2Client, O2Error, SearchRequest, SearchResponse};
use axum::{
    Json,
    extract::{Path, Query, State},
};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use zorva_core::DeviceId;

const MAX_ROWS: u32 = 10_000;

const MEMORY_LABEL: &[&str] = &["system_memory_state"];
const PAGING_LABEL: &[&str] = &["system_paging_state"];
const FILESYSTEM_LABELS: &[&str] = &["system_device", "system_filesystem_mountpoint"];
const FILESYSTEM_USAGE_LABELS: &[&str] = &[
    "system_device",
    "system_filesystem_mountpoint",
    "system_filesystem_state",
];
const NETWORK_LABELS: &[&str] = &["network_interface_name", "network_io_direction"];

#[derive(Debug, Clone, Copy)]
struct Metric {
    name: &'static str,
    stream: &'static str,
    unit: &'static str,
    labels: &'static [&'static str],
}

const METRICS: &[Metric] = &[
    Metric {
        name: "system.cpu.utilization",
        stream: "system_cpu_utilization",
        unit: "1",
        labels: &[],
    },
    Metric {
        name: "system.memory.usage",
        stream: "system_memory_usage",
        unit: "By",
        labels: MEMORY_LABEL,
    },
    Metric {
        name: "system.memory.utilization",
        stream: "system_memory_utilization",
        unit: "1",
        labels: MEMORY_LABEL,
    },
    Metric {
        name: "system.paging.usage",
        stream: "system_paging_usage",
        unit: "By",
        labels: PAGING_LABEL,
    },
    Metric {
        name: "system.filesystem.usage",
        stream: "system_filesystem_usage",
        unit: "By",
        labels: FILESYSTEM_USAGE_LABELS,
    },
    Metric {
        name: "system.filesystem.utilization",
        stream: "system_filesystem_utilization",
        unit: "1",
        labels: FILESYSTEM_LABELS,
    },
    Metric {
        name: "system.cpu.load_average.1m",
        stream: "system_cpu_load_average_1m",
        unit: "1",
        labels: &[],
    },
    Metric {
        name: "system.cpu.load_average.5m",
        stream: "system_cpu_load_average_5m",
        unit: "1",
        labels: &[],
    },
    Metric {
        name: "system.cpu.load_average.15m",
        stream: "system_cpu_load_average_15m",
        unit: "1",
        labels: &[],
    },
    Metric {
        name: "system.network.io",
        stream: "system_network_io",
        unit: "By",
        labels: NETWORK_LABELS,
    },
    Metric {
        name: "system.uptime",
        stream: "system_uptime",
        unit: "s",
        labels: &[],
    },
];

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Range {
    H1,
    H24,
    D7,
}
impl Range {
    fn parse(value: &str) -> Result<Self, crate::ApiError> {
        match value {
            "1h" => Ok(Self::H1),
            "24h" => Ok(Self::H24),
            "7d" => Ok(Self::D7),
            _ => Err(crate::ApiError::BadRequest(
                "range must be 1h, 24h, or 7d".into(),
            )),
        }
    }
    const fn step(self) -> (u32, &'static str) {
        match self {
            Self::H1 => (60, "1 minute"),
            Self::H24 => (300, "5 minutes"),
            Self::D7 => (3600, "1 hour"),
        }
    }
    const fn seconds(self) -> i64 {
        match self {
            Self::H1 => 3600,
            Self::H24 => 86_400,
            Self::D7 => 604_800,
        }
    }
}

fn metric(name: &str) -> Result<&'static Metric, crate::ApiError> {
    METRICS
        .iter()
        .find(|item| item.name == name)
        .ok_or_else(|| crate::ApiError::BadRequest("unknown metric".into()))
}

fn labels_sql(metric: &Metric) -> String {
    let mut result = String::new();
    for name in metric.labels {
        result.push_str(", \"");
        result.push_str(name);
        result.push('"');
    }
    result
}

fn series_sql(metric: &Metric, device: DeviceId, range: Range) -> String {
    let labels = labels_sql(metric);
    format!(
        "SELECT histogram(_timestamp, '{}') AS ts{labels}, avg(value) AS value FROM \"{}\" WHERE zorva_device_id = '{}' GROUP BY ts{labels} ORDER BY ts ASC",
        range.step().1,
        metric.stream,
        device.as_uuid()
    )
}

fn summary_sql(metric: &Metric, device: DeviceId) -> String {
    let labels = labels_sql(metric);
    let filter = match metric.name {
        "system.memory.usage" | "system.memory.utilization" => {
            " AND \"system_memory_state\" = 'used'"
        }
        "system.paging.usage" => " AND \"system_paging_state\" = 'used'",
        "system.filesystem.usage" => {
            " AND (\"system_filesystem_mountpoint\" = '/' OR \"system_filesystem_mountpoint\" = 'C:\\') AND \"system_filesystem_state\" = 'used'"
        }
        "system.filesystem.utilization" => {
            " AND (\"system_filesystem_mountpoint\" = '/' OR \"system_filesystem_mountpoint\" = 'C:\\')"
        }
        _ => "",
    };
    format!(
        "SELECT _timestamp{labels}, value FROM \"{}\" WHERE zorva_device_id = '{}'{filter} ORDER BY _timestamp DESC{labels} LIMIT 1",
        metric.stream,
        device.as_uuid()
    )
}

fn row_labels(
    metric: &Metric,
    row: &serde_json::Map<String, serde_json::Value>,
) -> Result<BTreeMap<String, String>, crate::ApiError> {
    metric
        .labels
        .iter()
        .map(|name| {
            let value = row
                .get(*name)
                .and_then(serde_json::Value::as_str)
                .ok_or(crate::ApiError::TelemetryUnavailable)?;
            Ok(((*name).to_owned(), value.to_owned()))
        })
        .collect()
}

#[derive(Debug, Serialize, utoipa::ToSchema)]
pub(crate) struct SummaryValue {
    value: f64,
    labels: BTreeMap<String, String>,
}

#[derive(Debug, Serialize, utoipa::ToSchema)]
pub(crate) struct MetricSummary {
    #[schema(value_type = Option<String>, format = DateTime)]
    last_data_at: Option<chrono::DateTime<chrono::Utc>>,
    values: BTreeMap<String, SummaryValue>,
}

#[derive(Debug, Serialize, utoipa::ToSchema)]
pub(crate) struct MetricSeries {
    labels: BTreeMap<String, String>,
    points: Vec<(i64, f64)>,
}

#[derive(Debug, Serialize, utoipa::ToSchema)]
pub(crate) struct SeriesResponse {
    metric: String,
    unit: String,
    step_secs: u32,
    series: Vec<MetricSeries>,
}

#[derive(Deserialize)]
pub(crate) struct SeriesQuery {
    metric: String,
    range: String,
}

async fn search(
    client: &O2Client,
    sql: String,
    start_us: i64,
    end_us: i64,
    size: u32,
) -> Result<Option<SearchResponse>, crate::ApiError> {
    let request = SearchRequest {
        sql,
        start_us,
        end_us,
        from: 0,
        size,
    };
    let result = tokio::time::timeout(
        std::time::Duration::from_secs(6),
        client.search("metrics", &request),
    )
    .await
    .map_err(|_| crate::ApiError::TelemetryUnavailable)?;
    match result {
        Ok(response)
            if !response.is_partial
                && u64::try_from(response.hits.len()).unwrap_or(u64::MAX) <= u64::from(size)
                && (size == 1 || response.total <= u64::from(size)) =>
        {
            Ok(Some(response))
        }
        Err(O2Error::StreamNotFound) => Ok(None),
        _ => Err(crate::ApiError::TelemetryUnavailable),
    }
}

fn numeric_value(row: &serde_json::Map<String, serde_json::Value>) -> Result<f64, crate::ApiError> {
    row.get("value")
        .and_then(serde_json::Value::as_f64)
        .filter(|value| value.is_finite())
        .ok_or(crate::ApiError::TelemetryUnavailable)
}

fn timestamp_ms(value: &serde_json::Value) -> Result<i64, crate::ApiError> {
    if let Some(micros) = value.as_i64() {
        return Ok(micros.div_euclid(1000));
    }
    let text = value
        .as_str()
        .ok_or(crate::ApiError::TelemetryUnavailable)?;
    if let Ok(date) = chrono::DateTime::parse_from_rfc3339(text) {
        return Ok(date.timestamp_millis());
    }
    chrono::NaiveDateTime::parse_from_str(text, "%Y-%m-%dT%H:%M:%S%.f")
        .map(|date| date.and_utc().timestamp_millis())
        .map_err(|_| crate::ApiError::TelemetryUnavailable)
}

fn parse_series(
    metric: &Metric,
    rows: Vec<serde_json::Map<String, serde_json::Value>>,
) -> Result<Vec<MetricSeries>, crate::ApiError> {
    let mut grouped: BTreeMap<BTreeMap<String, String>, Vec<(i64, f64)>> = BTreeMap::new();
    for row in rows {
        let labels = row_labels(metric, &row)?;
        let timestamp = timestamp_ms(row.get("ts").ok_or(crate::ApiError::TelemetryUnavailable)?)?;
        grouped
            .entry(labels)
            .or_default()
            .push((timestamp, numeric_value(&row)?));
    }
    Ok(grouped
        .into_iter()
        .map(|(labels, mut points)| {
            points.sort_unstable_by_key(|point| point.0);
            MetricSeries { labels, points }
        })
        .collect())
}

#[utoipa::path(get, path = "/api/v1/devices/{id}/telemetry/metrics", security(("admin_session" = [])),
    params(("id" = String, Path, description = "Device UUID"), ("metric" = String, Query, description = "Recognized metric name"), ("range" = String, Query, description = "1h, 24h, or 7d")),
    responses((status = 200, description = "Device metric series", body = SeriesResponse),
        (status = 400, description = "Invalid device, metric, or range"), (status = 401, description = "Administrator session required"),
        (status = 404, description = "Device not found"), (status = 500, description = "Device store failure"),
        (status = 503, description = "Telemetry store unavailable")))]
pub(crate) async fn metric_series(
    State(state): State<crate::AppState>,
    Path(id): Path<String>,
    Query(query): Query<SeriesQuery>,
) -> Result<Json<SeriesResponse>, crate::ApiError> {
    let id = crate::parse_device_id(&id)?;
    let metric = metric(&query.metric)?;
    let range = Range::parse(&query.range)?;
    crate::raw_device(&state.store, id).await?;
    let client = state
        .telemetry
        .as_ref()
        .ok_or(crate::ApiError::TelemetryUnavailable)?;
    let end = chrono::Utc::now();
    let start = end - chrono::Duration::seconds(range.seconds());
    let response = search(
        client,
        series_sql(metric, id, range),
        start.timestamp_micros(),
        end.timestamp_micros(),
        MAX_ROWS,
    )
    .await?;
    let series = parse_series(metric, response.map_or_else(Vec::new, |value| value.hits))?;
    Ok(Json(SeriesResponse {
        metric: metric.name.to_owned(),
        unit: metric.unit.to_owned(),
        step_secs: range.step().0,
        series,
    }))
}

#[utoipa::path(get, path = "/api/v1/devices/{id}/telemetry/summary", security(("admin_session" = [])),
    params(("id" = String, Path, description = "Device UUID")),
    responses((status = 200, description = "Latest device metrics", body = MetricSummary),
        (status = 400, description = "Invalid device UUID"), (status = 401, description = "Administrator session required"),
        (status = 404, description = "Device not found"), (status = 500, description = "Device store failure"),
        (status = 503, description = "Telemetry store unavailable")))]
pub(crate) async fn metric_summary(
    State(state): State<crate::AppState>,
    Path(id): Path<String>,
) -> Result<Json<MetricSummary>, crate::ApiError> {
    let id = crate::parse_device_id(&id)?;
    crate::raw_device(&state.store, id).await?;
    let client = state
        .telemetry
        .as_ref()
        .ok_or(crate::ApiError::TelemetryUnavailable)?;
    let last_data_at = super::ingest::last_data_at(&state, id).await?;
    let end = chrono::Utc::now().timestamp_micros();
    let retention = client.retention_days();
    let start = if retention == 0 {
        0
    } else {
        end.saturating_sub(i64::from(retention).saturating_mul(86_400_000_000))
            .max(0)
    };
    let mut values = BTreeMap::new();
    let mut tasks = tokio::task::JoinSet::new();
    for metric in METRICS {
        let client = client.clone();
        tasks.spawn(async move {
            let response = search(&client, summary_sql(metric, id), start, end, 1).await?;
            let value = response
                .and_then(|response| response.hits.into_iter().next())
                .map(|row| {
                    Ok(SummaryValue {
                        value: numeric_value(&row)?,
                        labels: row_labels(metric, &row)?,
                    })
                })
                .transpose()?;
            Ok::<_, crate::ApiError>((metric.name, value))
        });
        if tasks.len() >= 3 {
            let (name, value) = tasks
                .join_next()
                .await
                .ok_or(crate::ApiError::Internal)?
                .map_err(|_| crate::ApiError::Internal)??;
            if let Some(value) = value {
                values.insert(name.to_owned(), value);
            }
        }
    }
    while let Some(result) = tasks.join_next().await {
        let (name, value) = result.map_err(|_| crate::ApiError::Internal)??;
        if let Some(value) = value {
            values.insert(name.to_owned(), value);
        }
    }
    Ok(Json(MetricSummary {
        last_data_at,
        values,
    }))
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::{
        Router,
        body::Body,
        http::{Request, StatusCode},
        routing::post,
    };
    use std::sync::{
        Arc, Mutex,
        atomic::{AtomicBool, Ordering},
    };
    use tower::ServiceExt as _;
    #[test]
    fn metric_mapping_is_complete_and_never_accepts_sql() {
        assert_eq!(
            METRICS.iter().map(|m| m.name).collect::<Vec<_>>(),
            zorva_core::METRIC_NAMES
        );
        assert!(metric("system.cpu.utilization\"; DROP TABLE x").is_err());
        let device = DeviceId::new();
        for m in METRICS {
            for r in [Range::H1, Range::H24, Range::D7] {
                let sql = series_sql(m, device, r);
                assert!(sql.contains(&format!("zorva_device_id = '{}'", device.as_uuid())));
                assert!(sql.contains(&format!("\"{}\"", m.stream)));
            }
            assert!(
                summary_sql(m, device)
                    .contains(&format!("zorva_device_id = '{}'", device.as_uuid()))
            );
        }
        assert!(
            summary_sql(metric("system.memory.utilization").unwrap(), device)
                .contains("\"system_memory_state\" = 'used'")
        );
        assert!(
            summary_sql(metric("system.filesystem.utilization").unwrap(), device)
                .contains("\"system_filesystem_mountpoint\" = '/'")
        );
        assert_eq!(
            [Range::H1.step().0, Range::H24.step().0, Range::D7.step().0],
            [60, 300, 3600]
        );
        assert!(Range::parse("1h OR TRUE").is_err());
    }

    #[test]
    fn parses_openobserve_histogram_timestamps_and_groups_labels() {
        let fixture: SearchResponse = serde_json::from_str(include_str!(
            "../../tests/fixtures/o2/search_metric_histogram.json"
        ))
        .unwrap();
        let series = parse_series(metric("system.cpu.utilization").unwrap(), fixture.hits).unwrap();
        assert_eq!(series.len(), 1);
        assert_eq!(series[0].points, vec![(1_797_450_600_000, 0.42)]);
        let rows = vec![
            serde_json::json!({"ts":"2026-12-16T19:50:00", "value":10, "system_memory_state":"used"}).as_object().unwrap().clone(),
            serde_json::json!({"ts":"2026-12-16T19:49:00Z", "value":5, "system_memory_state":"used"}).as_object().unwrap().clone(),
            serde_json::json!({"ts":1_797_450_600_000_000_i64, "value":20, "system_memory_state":"free"}).as_object().unwrap().clone(),
        ];
        let series = parse_series(metric("system.memory.usage").unwrap(), rows).unwrap();
        assert_eq!(series.len(), 2);
        assert!(
            series
                .iter()
                .find(|s| s.labels["system_memory_state"] == "used")
                .unwrap()
                .points
                .windows(2)
                .all(|w| w[0].0 < w[1].0)
        );
        assert!(
            parse_series(
                metric("system.memory.usage").unwrap(),
                vec![
                    serde_json::json!({"ts":"bad", "value":1})
                        .as_object()
                        .unwrap()
                        .clone()
                ]
            )
            .is_err()
        );
    }

    #[tokio::test]
    #[expect(
        clippy::too_many_lines,
        reason = "exercises authorization, empty streams and device scoping through the HTTP routes"
    )]
    async fn viewer_queries_are_device_scoped_and_handle_missing_streams() {
        let queries = Arc::new(Mutex::new(Vec::<String>::new()));
        let captured = Arc::clone(&queries);
        let partial = Arc::new(AtomicBool::new(false));
        let reply_partial = Arc::clone(&partial);
        let store = Router::new().route(
            "/api/default/_search",
            post(move |Json(body): Json<serde_json::Value>| {
                let captured = Arc::clone(&captured);
                let reply_partial = Arc::clone(&reply_partial);
                async move {
                    let sql = body["query"]["sql"].as_str().unwrap().to_owned();
                    captured.lock().unwrap().push(sql.clone());
                    if reply_partial.load(Ordering::Relaxed) {
                        return (
                            StatusCode::OK,
                            Json(serde_json::json!({"hits":[],"total":0,"is_partial":true})),
                        );
                    }
                    if !sql.contains("\"system_cpu_utilization\"") {
                        return (
                            StatusCode::BAD_REQUEST,
                            Json(serde_json::json!({"code":20002})),
                        );
                    }
                    let row = if sql.contains("histogram(") {
                        serde_json::json!({"ts":"2026-12-16T19:50:00","value":0.42})
                    } else {
                        serde_json::json!({"_timestamp":1_797_450_600_000_000_i64,"value":0.42})
                    };
                    (
                        StatusCode::OK,
                        Json(serde_json::json!({"hits":[row],"total":1,"is_partial":false})),
                    )
                }
            }),
        );
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            axum::serve(listener, store).await.unwrap();
        });
        let config = super::super::o2::O2Config::from_values(
            Some(&format!("http://{address}")),
            Some("user"),
            Some("pass"),
            None,
        )
        .unwrap()
        .unwrap();
        let state = crate::AppState {
            telemetry: Some(Arc::new(O2Client::new(config).unwrap())),
            ..Default::default()
        };
        let app = crate::build_router(state.clone(), &[]);
        let id = DeviceId::new();
        crate::tests::register_test_device(&app, id, "query-test").await;
        let (cookie, _) =
            crate::tests::create_test_admin_session(&state, zorva_core::AdminRole::Viewer).await;
        let path = format!(
            "/api/v1/devices/{id}/telemetry/metrics?metric=system.cpu.utilization&range=1h"
        );
        let request = |uri: &str, authenticated: bool| {
            let mut builder = Request::builder().uri(uri);
            if authenticated {
                builder = builder.header("cookie", &cookie);
            }
            builder.body(Body::empty()).unwrap()
        };
        assert_eq!(
            app.clone()
                .oneshot(request(&path, false))
                .await
                .unwrap()
                .status(),
            StatusCode::UNAUTHORIZED
        );
        let response = app.clone().oneshot(request(&path, true)).await.unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        let body: serde_json::Value = serde_json::from_slice(
            &axum::body::to_bytes(response.into_body(), 65536)
                .await
                .unwrap(),
        )
        .unwrap();
        assert_eq!(body["step_secs"], 60);
        assert_eq!(
            body["series"][0]["points"][0],
            serde_json::json!([1_797_450_600_000_i64, 0.42])
        );
        let summary = format!("/api/v1/devices/{id}/telemetry/summary");
        let response = app.clone().oneshot(request(&summary, true)).await.unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        let body: serde_json::Value = serde_json::from_slice(
            &axum::body::to_bytes(response.into_body(), 65536)
                .await
                .unwrap(),
        )
        .unwrap();
        assert_eq!(body["values"]["system.cpu.utilization"]["value"], 0.42);
        assert_eq!(body["values"].as_object().unwrap().len(), 1);
        let mut unavailable = state.clone();
        unavailable.telemetry = None;
        assert_eq!(
            crate::build_router(unavailable, &[])
                .oneshot(request(&path, true))
                .await
                .unwrap()
                .status(),
            StatusCode::SERVICE_UNAVAILABLE
        );
        partial.store(true, Ordering::Relaxed);
        assert_eq!(
            app.clone()
                .oneshot(request(&path, true))
                .await
                .unwrap()
                .status(),
            StatusCode::SERVICE_UNAVAILABLE
        );
        let bad = format!("/api/v1/devices/{id}/telemetry/metrics?metric=not-valid&range=1h");
        assert_eq!(
            app.oneshot(request(&bad, true)).await.unwrap().status(),
            StatusCode::BAD_REQUEST
        );
        assert!(
            queries
                .lock()
                .unwrap()
                .iter()
                .all(|sql| sql.contains(&format!("zorva_device_id = '{}'", id.as_uuid())))
        );
        server.abort();
    }

    #[tokio::test]
    #[ignore = "requires a disposable ZORVA_TEST_DATABASE_URL PostgreSQL database"]
    async fn postgres_receipt_time_is_scoped_to_the_requested_device() {
        let url = std::env::var("ZORVA_TEST_DATABASE_URL").unwrap();
        let state = crate::AppState::connect_postgres(&url, None, None, None)
            .await
            .unwrap();
        let app = crate::build_router(state.clone(), &[]);
        let first = DeviceId::new();
        let second = DeviceId::new();
        crate::tests::register_test_device(&app, first, "receipt-a").await;
        crate::tests::register_test_device(&app, second, "receipt-b").await;
        let crate::DeviceStore::Postgres(pool) = &state.store else {
            panic!("postgres store")
        };
        let at = chrono::DateTime::parse_from_rfc3339("2026-12-16T19:50:00Z")
            .unwrap()
            .with_timezone(&chrono::Utc);
        sqlx::query(
            "INSERT INTO device_telemetry_ingest_state (device_id, last_data_at) VALUES ($1, $2)",
        )
        .bind(first.as_uuid())
        .bind(at)
        .execute(pool)
        .await
        .unwrap();
        assert_eq!(
            super::super::ingest::last_data_at(&state, first)
                .await
                .unwrap(),
            Some(at)
        );
        assert_eq!(
            super::super::ingest::last_data_at(&state, second)
                .await
                .unwrap(),
            None
        );
    }
}
