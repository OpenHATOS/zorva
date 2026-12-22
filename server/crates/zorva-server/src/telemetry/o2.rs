//! `OpenObserve` HTTP client. Credentials never appear in errors or debug output.

use reqwest::{Client, Url, header};
use serde::{Deserialize, Serialize};
use std::time::Duration;

const MAX_RESPONSE_BYTES: usize = 8 * 1024 * 1024;

#[derive(Clone)]
pub(crate) struct O2Config {
    base_url: Url,
    user: String,
    password: String,
    pub(crate) retention_days: u32,
}

impl std::fmt::Debug for O2Config {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("O2Config")
            .field("base_url", &self.base_url)
            .field("user", &"[redacted]")
            .field("password", &"[redacted]")
            .field("retention_days", &self.retention_days)
            .finish()
    }
}

impl O2Config {
    pub(crate) fn from_values(
        url: Option<&str>,
        user: Option<&str>,
        password: Option<&str>,
        retention: Option<&str>,
    ) -> Result<Option<Self>, &'static str> {
        let Some(url) = url else { return Ok(None) };
        let base_url = Url::parse(url).map_err(|_| "invalid ZORVA_O2_URL")?;
        if !matches!(base_url.scheme(), "http" | "https")
            || base_url.host().is_none()
            || !base_url.username().is_empty()
            || base_url.password().is_some()
            || base_url.query().is_some()
            || base_url.fragment().is_some()
        {
            return Err("invalid ZORVA_O2_URL");
        }
        let user = user
            .filter(|s| !s.trim().is_empty())
            .ok_or("ZORVA_O2_USER is required")?;
        let password = password
            .filter(|s| !s.is_empty())
            .ok_or("ZORVA_O2_PASSWORD is required")?;
        let retention_days = retention.map_or(Ok(14), |s| {
            s.parse::<u32>()
                .map_err(|_| "invalid ZORVA_TELEMETRY_RETENTION_DAYS")
        })?;
        if retention_days != 0 && retention_days < 3 {
            return Err("invalid ZORVA_TELEMETRY_RETENTION_DAYS");
        }
        Ok(Some(Self {
            base_url,
            user: user.into(),
            password: password.into(),
            retention_days,
        }))
    }

    pub(crate) fn from_env() -> Result<Option<Self>, &'static str> {
        let read = |name| match std::env::var(name) {
            Ok(value) => Ok(Some(value)),
            Err(std::env::VarError::NotPresent) => Ok(None),
            Err(std::env::VarError::NotUnicode(_)) => Err("telemetry configuration must be UTF-8"),
        };
        let url = read("ZORVA_O2_URL")?;
        if url.is_none() {
            return Ok(None);
        }
        let user = read("ZORVA_O2_USER")?;
        let password = read("ZORVA_O2_PASSWORD")?;
        let retention = read("ZORVA_TELEMETRY_RETENTION_DAYS")?;
        Self::from_values(
            url.as_deref(),
            user.as_deref(),
            password.as_deref(),
            retention.as_deref(),
        )
    }
}

#[derive(Debug, thiserror::Error)]
pub(crate) enum O2Error {
    #[error("telemetry store request failed")]
    Request,
    #[error("telemetry store returned an error")]
    Upstream,
    #[error("telemetry stream does not exist")]
    StreamNotFound,
    #[error("telemetry store response is invalid or too large")]
    InvalidResponse,
}

#[derive(Debug, Serialize)]
pub(crate) struct SearchRequest {
    pub(crate) sql: String,
    pub(crate) start_us: i64,
    pub(crate) end_us: i64,
    pub(crate) from: u32,
    pub(crate) size: u32,
}
#[derive(Debug, Deserialize)]
pub(crate) struct SearchResponse {
    pub(crate) hits: Vec<serde_json::Map<String, serde_json::Value>>,
    pub(crate) total: u64,
    #[serde(default)]
    pub(crate) is_partial: bool,
}

#[derive(Deserialize)]
struct StreamSchema {
    name: String,
    stream_type: String,
    schema: Vec<StreamField>,
}

#[derive(Deserialize)]
struct StreamField {
    name: String,
}

#[derive(Debug, Clone)]
pub(crate) struct O2Client {
    config: O2Config,
    http: Client,
}

impl O2Client {
    pub(crate) fn new(config: O2Config) -> Result<Self, O2Error> {
        let http = Client::builder()
            .timeout(Duration::from_secs(10))
            .redirect(reqwest::redirect::Policy::none())
            .no_proxy()
            .build()
            .map_err(|_| O2Error::Request)?;
        Ok(Self { config, http })
    }
    fn url(&self, parts: &[&str]) -> Result<Url, O2Error> {
        let mut url = self.config.base_url.clone();
        url.path_segments_mut()
            .map_err(|()| O2Error::Request)?
            .pop_if_empty()
            .extend(parts.iter().copied());
        Ok(url)
    }
    async fn response_body(&self, mut response: reqwest::Response) -> Result<Vec<u8>, O2Error> {
        if response
            .content_length()
            .is_some_and(|n| n > MAX_RESPONSE_BYTES as u64)
        {
            return Err(O2Error::InvalidResponse);
        }
        let mut bytes = Vec::new();
        while let Some(chunk) = response.chunk().await.map_err(|_| O2Error::Request)? {
            if bytes.len().saturating_add(chunk.len()) > MAX_RESPONSE_BYTES {
                return Err(O2Error::InvalidResponse);
            }
            bytes.extend_from_slice(&chunk);
        }
        Ok(bytes)
    }
    async fn response(&self, response: reqwest::Response) -> Result<Vec<u8>, O2Error> {
        if !response.status().is_success() {
            return Err(O2Error::Upstream);
        }
        self.response_body(response).await
    }
    pub(crate) async fn healthy(&self) -> bool {
        let Ok(url) = self.url(&["healthz"]) else {
            return false;
        };
        match self.http.get(url).send().await {
            Ok(response) => response.status().is_success(),
            Err(_) => false,
        }
    }
    pub(crate) async fn ingest(
        &self,
        signal: &'static str,
        body: Vec<u8>,
    ) -> Result<Vec<u8>, O2Error> {
        if !matches!(signal, "metrics" | "logs") {
            return Err(O2Error::Request);
        }
        let url = self.url(&["api", "default", "v1", signal])?;
        let mut req = self
            .http
            .post(url)
            .basic_auth(&self.config.user, Some(&self.config.password))
            .header(header::CONTENT_TYPE, "application/x-protobuf");
        if signal == "logs" {
            req = req.header("stream-name", "device_logs");
        }
        let response = req.body(body).send().await.map_err(|_| O2Error::Request)?;
        self.response(response).await
    }
    pub(crate) async fn ingest_browser(&self, body: Vec<u8>) -> Result<(), O2Error> {
        let url = self.url(&["api", "default", "v1", "logs"])?;
        let response = self
            .http
            .post(url)
            .basic_auth(&self.config.user, Some(&self.config.password))
            .header(header::CONTENT_TYPE, "application/x-protobuf")
            .header("stream-name", "browser_telemetry")
            .body(body)
            .send()
            .await
            .map_err(|_| O2Error::Request)?;
        self.response(response).await.map(|_| ())
    }

    pub(crate) async fn search(
        &self,
        signal: &'static str,
        request: &SearchRequest,
    ) -> Result<SearchResponse, O2Error> {
        if !matches!(signal, "metrics" | "logs") {
            return Err(O2Error::Request);
        }
        let mut url = self.url(&["api", "default", "_search"])?;
        url.query_pairs_mut().append_pair("type", signal);
        let body = serde_json::json!({"query":{"sql":request.sql,"start_time":request.start_us,"end_time":request.end_us,"from":request.from,"size":request.size}});
        let response = self
            .http
            .post(url)
            .basic_auth(&self.config.user, Some(&self.config.password))
            .json(&body)
            .send()
            .await
            .map_err(|_| O2Error::Request)?;
        if response.status() == reqwest::StatusCode::BAD_REQUEST {
            let body = self.response_body(response).await?;
            let value: serde_json::Value =
                serde_json::from_slice(&body).map_err(|_| O2Error::Upstream)?;
            return Err(
                if value.get("code").and_then(serde_json::Value::as_u64) == Some(20002) {
                    O2Error::StreamNotFound
                } else {
                    O2Error::Upstream
                },
            );
        }
        serde_json::from_slice(&self.response(response).await?)
            .map_err(|_| O2Error::InvalidResponse)
    }

    pub(crate) async fn log_schema(&self) -> Result<Vec<String>, O2Error> {
        let mut url = self.url(&["api", "default", "streams", "device_logs", "schema"])?;
        url.query_pairs_mut().append_pair("type", "logs");
        let response = self
            .http
            .get(url)
            .basic_auth(&self.config.user, Some(&self.config.password))
            .send()
            .await
            .map_err(|_| O2Error::Request)?;
        if response.status() == reqwest::StatusCode::NOT_FOUND {
            return Err(O2Error::StreamNotFound);
        }
        let schema: StreamSchema = serde_json::from_slice(&self.response(response).await?)
            .map_err(|_| O2Error::InvalidResponse)?;
        if schema.name != "device_logs" || schema.stream_type != "logs" {
            return Err(O2Error::InvalidResponse);
        }
        Ok(schema.schema.into_iter().map(|field| field.name).collect())
    }
    pub(crate) const fn retention_days(&self) -> u32 {
        self.config.retention_days
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::{
        Router,
        extract::{OriginalUri, State},
        http::{HeaderMap, StatusCode},
        routing::{get, post},
    };
    use std::sync::{Arc, Mutex};

    #[test]
    fn configuration_is_opt_in_and_does_not_expose_password() {
        assert!(
            O2Config::from_values(None, None, None, None)
                .unwrap()
                .is_none()
        );
        assert!(O2Config::from_values(Some("http://host"), None, None, None).is_err());
        for url in [
            "ftp://host",
            "http://user:secret@host",
            "http://host/?password=secret",
        ] {
            assert!(O2Config::from_values(Some(url), Some("user"), Some("secret"), None).is_err());
        }
        let config = O2Config::from_values(
            Some("http://localhost:5080"),
            Some("user"),
            Some("secret"),
            None,
        )
        .unwrap()
        .unwrap();
        assert!(!format!("{config:?}").contains("secret"));
        assert_eq!(config.retention_days, 14);
    }

    type Captured = Arc<Mutex<Vec<(String, HeaderMap, serde_json::Value)>>>;
    async fn capture(
        State(seen): State<Captured>,
        OriginalUri(uri): OriginalUri,
        headers: HeaderMap,
        body: axum::body::Bytes,
    ) -> (StatusCode, String) {
        let json = serde_json::from_slice(&body).unwrap_or(serde_json::Value::Null);
        seen.lock().unwrap().push((uri.to_string(), headers, json));
        if uri.path().ends_with("_search") {
            let fixture = if uri.query() == Some("type=logs") {
                include_str!("../../tests/fixtures/o2/search_logs.json")
            } else {
                include_str!("../../tests/fixtures/o2/search_metrics.json")
            };
            (StatusCode::OK, fixture.to_owned())
        } else if uri.path().ends_with("/schema") {
            (StatusCode::OK, r#"{"name":"device_logs","stream_type":"logs","schema":[{"name":"body"},{"name":"severity_number"}]}"#.to_owned())
        } else {
            (StatusCode::OK, String::new())
        }
    }

    #[tokio::test]
    async fn client_uses_basic_auth_and_captured_search_fixtures() {
        let seen = Captured::default();
        let app = Router::new()
            .route("/prefix/healthz", get(|| async { "ok" }))
            .route("/prefix/api/default/_search", post(capture))
            .route(
                "/prefix/api/default/streams/device_logs/schema",
                get(capture),
            )
            .route("/prefix/api/default/v1/logs", post(capture))
            .route(
                "/prefix/api/default/v1/metrics",
                post(|| async { (StatusCode::FOUND, [(header::LOCATION, "/stolen")]) }),
            )
            .route("/stolen", get(capture).post(capture))
            .with_state(seen.clone());
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let server = tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
        let config = O2Config::from_values(
            Some(&format!("http://{address}/prefix")),
            Some("user"),
            Some("pass"),
            Some("14"),
        )
        .unwrap()
        .unwrap();
        let client = O2Client::new(config).unwrap();
        assert!(client.healthy().await);
        client.ingest("logs", vec![1, 2]).await.unwrap();
        assert!(matches!(
            client.ingest("metrics", vec![1]).await,
            Err(O2Error::Upstream)
        ));
        let result = client
            .search(
                "metrics",
                &SearchRequest {
                    sql: "SELECT * FROM x".into(),
                    start_us: 123,
                    end_us: 456,
                    from: 0,
                    size: 10,
                },
            )
            .await
            .unwrap();
        assert!(result.total > 0 && !result.hits.is_empty());
        let logs = client
            .search(
                "logs",
                &SearchRequest {
                    sql: "SELECT * FROM device_logs".into(),
                    start_us: 123,
                    end_us: 456,
                    from: 0,
                    size: 10,
                },
            )
            .await
            .unwrap();
        assert_eq!(logs.hits[0]["zorva_device_id"], "spike-device-001");
        assert_eq!(
            client.log_schema().await.unwrap(),
            ["body", "severity_number"]
        );
        let seen = seen.lock().unwrap();
        assert_eq!(
            seen.len(),
            4,
            "redirect target must not receive credentials"
        );
        assert_eq!(seen[0].1["stream-name"], "device_logs");
        assert_eq!(seen[0].1["authorization"], "Basic dXNlcjpwYXNz");
        assert_eq!(seen[1].0, "/prefix/api/default/_search?type=metrics");
        assert_eq!(seen[1].2["query"]["start_time"], 123);
        assert_eq!(
            seen[3].0,
            "/prefix/api/default/streams/device_logs/schema?type=logs"
        );
        assert_eq!(seen[3].1["authorization"], "Basic dXNlcjpwYXNz");
        drop(seen);
        server.abort();
    }

    #[tokio::test]
    async fn log_schema_rejects_missing_and_wrong_streams() {
        let count = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let app = Router::new().route(
            "/api/default/streams/device_logs/schema",
            get({
                let count = Arc::clone(&count);
                move || {
                    let count = Arc::clone(&count);
                    async move {
                        if count.fetch_add(1, std::sync::atomic::Ordering::Relaxed) == 0 {
                            (StatusCode::NOT_FOUND, "{}")
                        } else {
                            (
                                StatusCode::OK,
                                r#"{"name":"other","stream_type":"logs","schema":[]}"#,
                            )
                        }
                    }
                }
            }),
        );
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let server = tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
        let config = O2Config::from_values(
            Some(&format!("http://{address}")),
            Some("u"),
            Some("p"),
            None,
        )
        .unwrap()
        .unwrap();
        let client = O2Client::new(config).unwrap();
        assert!(matches!(
            client.log_schema().await,
            Err(O2Error::StreamNotFound)
        ));
        assert!(matches!(
            client.log_schema().await,
            Err(O2Error::InvalidResponse)
        ));
        server.abort();
    }
}
