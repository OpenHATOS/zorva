//! Signed webhook delivery for protection events.
//!
//! Each event is posted as JSON with an `X-Zorva-Signature` header that holds
//! `sha256=<hex HMAC>` over the exact request body, so a receiver can verify
//! authenticity. The webhook outbox manages retries and dead letters.

use std::sync::LazyLock;
use std::time::Duration;

use ring::hmac;

/// Default request timeout in seconds.
pub(crate) const DEFAULT_TIMEOUT_SECS: u64 = 5;
/// Maximum accepted timeout in seconds.
pub(crate) const MAX_TIMEOUT_SECS: u64 = 30;
/// Total delivery attempts.
pub(crate) const MAX_ATTEMPTS: u32 = 3;

/// JSON payload format for a webhook delivery.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum WebhookFormat {
    Native,
    Ocsf,
}

impl WebhookFormat {
    fn parse(value: &str) -> Option<Self> {
        match value {
            "native" => Some(Self::Native),
            "ocsf" => Some(Self::Ocsf),
            _ => None,
        }
    }
}

/// Webhook endpoint and signing secret.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct WebhookConfig {
    /// Destination URL.
    pub url: String,
    /// Shared secret used for the HMAC signature.
    pub secret: String,
    /// Per-attempt request timeout.
    pub timeout: Duration,
    format: WebhookFormat,
}

impl WebhookConfig {
    /// Builds a configuration from explicit values.
    #[must_use]
    pub(crate) fn new(url: String, secret: String, timeout_secs: u64) -> Self {
        Self {
            url,
            secret,
            timeout: Duration::from_secs(timeout_secs.clamp(1, MAX_TIMEOUT_SECS)),
            format: WebhookFormat::Native,
        }
    }

    /// Reads the configuration from the environment.
    ///
    /// Both `ZORVA_WEBHOOK_URL` and `ZORVA_WEBHOOK_SECRET` must be set. The
    /// timeout comes from `ZORVA_WEBHOOK_TIMEOUT_SECS`.
    #[must_use]
    pub(crate) fn from_env() -> Option<Self> {
        let url = std::env::var("ZORVA_WEBHOOK_URL").ok()?;
        let secret = std::env::var("ZORVA_WEBHOOK_SECRET").ok()?;
        if !valid_destination_and_secret(&url, &secret) {
            tracing::warn!(
                "webhook requires a valid HTTP or HTTPS URL and a non-empty signing secret; delivery disabled"
            );
            return None;
        }
        let timeout = std::env::var("ZORVA_WEBHOOK_TIMEOUT_SECS")
            .ok()
            .and_then(|value| value.parse().ok())
            .unwrap_or(DEFAULT_TIMEOUT_SECS);
        let format = std::env::var("ZORVA_WEBHOOK_FORMAT").unwrap_or_else(|_| "native".to_owned());
        let Some(format) = WebhookFormat::parse(&format) else {
            tracing::warn!("invalid webhook format; expected native or ocsf; delivery disabled");
            return None;
        };
        let mut config = Self::new(url, secret, timeout);
        config.format = format;
        Some(config)
    }
}

fn valid_destination_and_secret(url: &str, secret: &str) -> bool {
    !secret.is_empty()
        && reqwest::Url::parse(url).is_ok_and(|parsed| {
            matches!(parsed.scheme(), "http" | "https") && parsed.host().is_some()
        })
}

/// Delay schedule between attempts.
#[must_use]
pub(crate) fn retry_delays() -> [Duration; 2] {
    [Duration::from_secs(1), Duration::from_secs(2)]
}

/// HMAC-SHA256 signature header value for a body.
#[must_use]
pub(crate) fn signature_header(secret: &str, body: &[u8]) -> String {
    let key = hmac::Key::new(hmac::HMAC_SHA256, secret.as_bytes());
    let tag = hmac::sign(&key, body);
    let mut hex = String::with_capacity(tag.as_ref().len() * 2);
    for byte in tag.as_ref() {
        use std::fmt::Write as _;
        let _ = write!(hex, "{byte:02x}");
    }
    format!("sha256={hex}")
}

pub(crate) async fn post_once(config: &WebhookConfig, body: &[u8]) -> Result<(), String> {
    let client = reqwest::Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .timeout(config.timeout)
        .build()
        .map_err(|error| error.to_string())?;
    let response = client
        .post(&config.url)
        .header("content-type", "application/json")
        .header("x-zorva-signature", signature_header(&config.secret, body))
        .body(body.to_vec())
        .send()
        .await
        .map_err(|error| error.to_string())?;
    if !response.status().is_success() {
        return Err(format!("HTTP {}", response.status()));
    }
    Ok(())
}

/// Delivers one payload, retrying with the configured backoff.
#[cfg(test)]
pub(crate) async fn deliver(config: WebhookConfig, body: Vec<u8>) {
    for attempt in 0..MAX_ATTEMPTS {
        match post_once(&config, &body).await {
            Ok(()) => return,
            Err(reason) => {
                tracing::warn!(
                    url = %config.url,
                    attempt = attempt + 1,
                    %reason,
                    "webhook delivery failed"
                );
                if let Some(delay) = retry_delays().get(attempt as usize) {
                    tokio::time::sleep(*delay).await;
                }
            }
        }
    }
    tracing::error!(
        url = %config.url,
        bytes = body.len(),
        "webhook dead letter after the final attempt"
    );
}

static CONFIG: LazyLock<Option<WebhookConfig>> = LazyLock::new(WebhookConfig::from_env);

pub(crate) fn configured() -> bool {
    CONFIG.is_some()
}

pub(crate) fn config() -> Option<WebhookConfig> {
    CONFIG.clone()
}

pub(crate) fn payload(
    config: &WebhookConfig,
    device_id: uuid::Uuid,
    event: &zorva_core::protection::SecurityEvent,
) -> Result<Vec<u8>, serde_json::Error> {
    webhook_payload(config.format, device_id, event)
}

fn webhook_payload(
    format: WebhookFormat,
    device_id: uuid::Uuid,
    event: &zorva_core::protection::SecurityEvent,
) -> Result<Vec<u8>, serde_json::Error> {
    let payload = match format {
        WebhookFormat::Native => serde_json::json!({"device_id": device_id, "event": event}),
        WebhookFormat::Ocsf => crate::protection_events::ocsf_event(device_id, event)?,
    };
    serde_json::to_vec(&payload)
}

#[cfg(test)]
mod tests {
    use super::{
        MAX_TIMEOUT_SECS, WebhookConfig, WebhookFormat, retry_delays, signature_header,
        webhook_payload,
    };
    use std::time::Duration;
    use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};

    #[test]
    fn signature_is_an_hmac_sha256_header() {
        let header = signature_header("secret", b"{\"a\":1}");
        assert_eq!(
            header,
            "sha256=aa9e2e3575f5d7098b6caccd790888c36d5fdb63342a73bada2d6a51747a8494"
        );
        assert!(header.starts_with("sha256="));
        assert_eq!(header.len(), "sha256=".len() + 64);
        assert_ne!(header, signature_header("other", b"{\"a\":1}"));
        assert_ne!(header, signature_header("secret", b"{\"a\":2}"));
    }

    #[test]
    fn rejects_empty_secrets_and_invalid_destinations() {
        assert!(super::valid_destination_and_secret(
            "https://example.test/hook",
            "secret"
        ));
        assert!(super::valid_destination_and_secret(
            "http://localhost:8080/hook",
            "secret"
        ));
        assert!(!super::valid_destination_and_secret(
            "https://example.test/hook",
            ""
        ));
        assert!(!super::valid_destination_and_secret("https://", "secret"));
        assert!(!super::valid_destination_and_secret(
            "file:///tmp/hook",
            "secret"
        ));
    }

    #[test]
    fn timeout_is_bounded_and_delays_are_short() {
        assert_eq!(
            WebhookConfig::new("http://x".into(), "s".into(), 0).timeout,
            Duration::from_secs(1)
        );
        assert_eq!(
            WebhookConfig::new("http://x".into(), "s".into(), 999).timeout,
            Duration::from_secs(MAX_TIMEOUT_SECS)
        );
        assert_eq!(retry_delays()[0], Duration::from_secs(1));
        assert_eq!(retry_delays()[1], Duration::from_secs(2));
    }

    #[test]
    fn ocsf_payload_matches_fleet_projection_and_native_remains_compatible() {
        let device_id = uuid::Uuid::new_v4();
        let event: zorva_core::protection::SecurityEvent =
            serde_json::from_value(serde_json::json!({
                "id": "6c1e5b1a-0000-4000-8000-0000000000aa",
                "kind": "file_quarantined",
                "severity": "high",
                "summary": "fixture",
                "target": "/tmp/fixture",
                "rule_name": null,
                "file_sha256": "ab".repeat(32),
                "occurred_at": "2026-12-01T00:00:00Z"
            }))
            .unwrap();
        let ocsf: serde_json::Value = serde_json::from_slice(
            &webhook_payload(WebhookFormat::Ocsf, device_id, &event).unwrap(),
        )
        .unwrap();
        assert_eq!(
            ocsf,
            crate::protection_events::ocsf_event(device_id, &event).unwrap()
        );
        assert_eq!(ocsf["unmapped"]["device_id"], device_id.to_string());
        assert_eq!(ocsf["device"]["uid"], device_id.to_string());
        assert!(ocsf.get("class_uid").is_some());
        assert_eq!(ocsf["observables"][0]["type_id"], 99);
        assert_eq!(ocsf["observables"][0]["name"], "file.path");
        assert_eq!(ocsf["unmapped"]["target"], "/tmp/fixture");
        assert_eq!(ocsf["unmapped"]["file_sha256"], "ab".repeat(32));
        assert_eq!(ocsf["observables"][1]["type_id"], 8);
        assert_eq!(ocsf["observables"][1]["name"], "file.hashes[0].value");
        let native: serde_json::Value = serde_json::from_slice(
            &webhook_payload(WebhookFormat::Native, device_id, &event).unwrap(),
        )
        .unwrap();
        assert_eq!(native["device_id"], device_id.to_string());
        assert_eq!(native["event"]["summary"], "fixture");
        assert_eq!(native["event"]["file_sha256"], "ab".repeat(32));
        assert_eq!(WebhookFormat::parse("ocsf"), Some(WebhookFormat::Ocsf));
        assert_eq!(WebhookFormat::parse("invalid"), None);
    }

    #[tokio::test]
    #[expect(
        clippy::too_many_lines,
        reason = "exercises the full outbox and HTTP delivery path"
    )]
    async fn ingested_hashed_detection_reaches_signed_ocsf_webhook_once() {
        use axum::{Router, body::Bytes, extract::State, http::HeaderMap, routing::post};
        use std::sync::{Arc, Mutex};
        use tokio::sync::{RwLock, oneshot};
        type ReceiverSender = Arc<Mutex<Option<oneshot::Sender<(HeaderMap, Bytes)>>>>;

        let (sender, receiver) = oneshot::channel();
        let sender = Arc::new(Mutex::new(Some(sender)));
        let app = Router::new()
            .route(
                "/hook",
                post(
                    |State(sender): State<ReceiverSender>,
                     headers: HeaderMap,
                     body: Bytes| async move {
                        if let Some(sender) = sender.lock().unwrap().take() {
                            let _ = sender.send((headers, body));
                        }
                    },
                ),
            )
            .with_state(sender);
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let server = tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });

        let device = zorva_core::DeviceId::new();
        let event: zorva_core::ProtectionEvent = serde_json::from_value(serde_json::json!({
            "id": "6c1e5b1a-0000-4000-8000-0000000000aa", "kind": "file_malicious",
            "severity": "high", "summary": "detected", "target": "/tmp/sample",
            "rule_name": "sample-rule", "file_sha256": "ab".repeat(32),
            "occurred_at": "2026-12-01T00:00:00Z"
        }))
        .unwrap();
        let page = zorva_core::ProtectionEventPage {
            events: vec![event],
            next_cursor: 1,
        };
        let store =
            crate::DeviceStore::Memory(Arc::new(RwLock::new(crate::MemoryStore::default())));
        assert_eq!(
            crate::protection_events::record_page(&store, device, Some(&page), true)
                .await
                .unwrap()
                .1
                .len(),
            1
        );
        assert_eq!(
            crate::protection_events::record_page(&store, device, Some(&page), true)
                .await
                .unwrap()
                .1,
            Vec::<zorva_core::ProtectionEvent>::new()
        );
        if let crate::DeviceStore::Memory(memory) = &store {
            assert_eq!(memory.read().await.webhook_outbox.len(), 1);
        }
        let mut config = WebhookConfig::new(format!("http://{address}/hook"), "secret".into(), 2);
        config.format = WebhookFormat::Ocsf;
        crate::webhook_outbox::start(store.clone(), config);
        let (headers, body) = tokio::time::timeout(Duration::from_secs(5), receiver)
            .await
            .unwrap()
            .unwrap();
        let signature = headers["x-zorva-signature"]
            .to_str()
            .unwrap()
            .strip_prefix("sha256=")
            .unwrap();
        assert_eq!(signature.len(), 64);
        let tag: Vec<u8> = signature
            .as_bytes()
            .as_chunks::<2>()
            .0
            .iter()
            .map(|pair| u8::from_str_radix(std::str::from_utf8(pair).unwrap(), 16).unwrap())
            .collect();
        ring::hmac::verify(
            &ring::hmac::Key::new(ring::hmac::HMAC_SHA256, b"secret"),
            &body,
            &tag,
        )
        .unwrap();
        let payload: serde_json::Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(
            payload["unmapped"]["device_id"],
            device.as_uuid().to_string()
        );
        assert_eq!(payload["device"]["uid"], device.as_uuid().to_string());
        assert_eq!(payload["class_uid"], 2004);
        assert_eq!(payload["unmapped"]["file_sha256"], "ab".repeat(32));
        assert!(payload.get("observables").is_none());
        tokio::time::timeout(Duration::from_secs(2), async {
            loop {
                if let crate::DeviceStore::Memory(memory) = &store
                    && memory.read().await.webhook_outbox.is_empty()
                {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .unwrap();
        server.abort();
    }

    #[tokio::test]
    async fn posts_the_body_and_the_signature_header() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind");
        let address = listener.local_addr().expect("address");
        let server = tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.expect("accept");
            let mut buffer = Vec::new();
            let mut chunk = [0_u8; 1024];
            loop {
                let count = stream.read(&mut chunk).await.expect("read");
                if count == 0 {
                    break;
                }
                buffer.extend_from_slice(&chunk[..count]);
                if let Some(header_end) = buffer.windows(4).position(|w| w == b"\r\n\r\n") {
                    let text = String::from_utf8_lossy(&buffer[..header_end]).to_string();
                    let length = text
                        .lines()
                        .find_map(|line| line.strip_prefix("content-length: "))
                        .and_then(|value| value.trim().parse::<usize>().ok())
                        .unwrap_or(0);
                    if buffer.len() - (header_end + 4) >= length {
                        break;
                    }
                }
            }
            let text = String::from_utf8_lossy(&buffer).to_string();
            assert!(text.lines().any(|line| line.eq_ignore_ascii_case(
                "x-zorva-signature: sha256=07f40978bdde4818e0e0c39142a83fd143b5f7de3687008fcebe76a9502a7d7f"
            )), "signature header did not authenticate the body: {text}");
            assert!(text.contains("{\"event\":1}"), "body missing: {text}");
            stream
                .write_all(b"HTTP/1.1 200 OK\r\ncontent-length: 0\r\n\r\n")
                .await
                .expect("respond");
        });
        let config = WebhookConfig::new(format!("http://{address}/hook"), "secret".to_owned(), 2);
        super::deliver(config, b"{\"event\":1}".to_vec()).await;
        server.await.expect("server");
    }

    #[tokio::test]
    async fn redirects_fail_without_sending_to_the_redirect_target() {
        for status in ["302 Found", "307 Temporary Redirect"] {
            let source = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let target = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let source_address = source.local_addr().unwrap();
            let target_address = target.local_addr().unwrap();
            let server = tokio::spawn(async move {
                let (mut stream, _) = source.accept().await.unwrap();
                let mut request = [0_u8; 4096];
                let _ = stream.read(&mut request).await.unwrap();
                let response = format!(
                    "HTTP/1.1 {status}\r\nlocation: http://{target_address}/other\r\ncontent-length: 0\r\n\r\n"
                );
                stream.write_all(response.as_bytes()).await.unwrap();
            });
            let config =
                WebhookConfig::new(format!("http://{source_address}/hook"), "secret".into(), 2);
            let error = super::post_once(&config, b"{\"event\":1}")
                .await
                .unwrap_err();
            assert!(error.starts_with("HTTP 30"), "{error}");
            server.await.unwrap();
            assert!(
                tokio::time::timeout(Duration::from_millis(150), target.accept())
                    .await
                    .is_err()
            );
        }
    }

    #[tokio::test]
    async fn delivery_attempt_times_out_if_receiver_does_not_respond() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            let (_stream, _) = listener.accept().await.unwrap();
            tokio::time::sleep(Duration::from_secs(3)).await;
        });
        let config = WebhookConfig::new(format!("http://{address}/hook"), "secret".to_owned(), 1);
        let result = tokio::time::timeout(Duration::from_secs(3), super::post_once(&config, b"{}"))
            .await
            .expect("request exceeded its timeout bound");
        assert!(result.is_err());
        server.abort();
    }
}
