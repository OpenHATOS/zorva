use crate::DeviceId;
use chrono::{DateTime, Duration as ChronoDuration, Utc};
use ring::hmac;
use serde::{Deserialize, Serialize};

/// Supported administrator notification channels.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AlertChannelKind {
    /// SMTP email relay (`host:port`).
    Smtp,
    /// ntfy topic URL (`https://ntfy.sh/topic` or self-hosted).
    Ntfy,
    /// JSON HTTPS webhook signed with `X-MDM-Signature-256` HMAC-SHA256.
    Webhook,
}

/// Fleet events that can trigger admin alerts.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AlertEventKind {
    /// A Critical or High severity check newly failed.
    CriticalHighCheckFailed,
    /// A device transitioned to `non_compliant` or `stale`.
    DeviceNonCompliantOrStale,
    /// Agent reported a tamper attempt.
    TamperEvent,
    /// Enforcement circuit breaker suspended a check.
    EnforcementCircuitBreakerTripped,
    /// A check exception is expiring within 7 days.
    ExceptionExpiringSoon,
    /// A device certificate or enrollment token is about to expire.
    CertOrTokenExpiring,
    /// Manual test notification from console.
    TestAlert,
}

/// Public view of an alert channel (never exposes decrypted secret).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AlertChannelView {
    /// Unique channel identifier.
    pub channel_id: String,
    /// Human-readable label.
    pub name: String,
    /// Channel transport kind.
    pub kind: AlertChannelKind,
    /// SMTP `host:port`, ntfy URL, or webhook URL.
    pub target: String,
    /// Optional email recipient (for SMTP).
    #[serde(default)]
    pub recipient: Option<String>,
    /// Whether a secret/bearer/HMAC key is stored encrypted.
    pub has_secret: bool,
    /// Event filter list (empty = all events).
    #[serde(default)]
    pub event_filters: Vec<AlertEventKind>,
    /// Batch non-critical notifications into a daily digest.
    #[serde(default)]
    pub daily_digest: bool,
    /// Optional UTC quiet hours start (`0..=23`).
    #[serde(default)]
    pub quiet_start_hour: Option<u8>,
    /// Optional UTC quiet hours end (`0..=23`).
    #[serde(default)]
    pub quiet_end_hour: Option<u8>,
    /// Deduplication window in seconds.
    pub dedup_window_secs: i64,
    /// Whether this channel is active.
    pub enabled: bool,
    /// Creation timestamp.
    pub created_at: DateTime<Utc>,
}

/// Request to create an administrator alert channel.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CreateAlertChannelRequest {
    /// Human-readable label.
    pub name: String,
    /// Channel transport kind.
    pub kind: AlertChannelKind,
    /// SMTP `host:port`, ntfy URL, or webhook URL.
    pub target: String,
    /// Optional email recipient (`smtp` only).
    #[serde(default)]
    pub recipient: Option<String>,
    /// Optional secret (webhook HMAC key or ntfy bearer token), stored encrypted.
    #[serde(default)]
    pub secret: Option<String>,
    /// Event filter list (empty = receive all events).
    #[serde(default)]
    pub event_filters: Vec<AlertEventKind>,
    /// Batch into daily digest when `true`.
    #[serde(default)]
    pub daily_digest: bool,
    /// Optional UTC quiet hours start (`0..=23`).
    #[serde(default)]
    pub quiet_start_hour: Option<u8>,
    /// Optional UTC quiet hours end (`0..=23`).
    #[serde(default)]
    pub quiet_end_hour: Option<u8>,
    /// Deduplication window in seconds (`default = 3600`).
    #[serde(default)]
    pub dedup_window_secs: Option<i64>,
}

/// Notification payload dispatched to alert channels.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AlertPayload {
    /// Unique event identifier.
    pub event_id: String,
    /// Event classification.
    pub event_kind: AlertEventKind,
    /// Short alert title.
    pub title: String,
    /// Detailed alert body.
    pub message: String,
    /// Optional related device ID.
    #[serde(default)]
    pub device_id: Option<DeviceId>,
    /// Deduplication key.
    pub dedup_key: String,
    /// Occurrence timestamp (UTC).
    pub occurred_at: DateTime<Utc>,
}

/// Computes `sha256=<hex>` HMAC-SHA256 signature for webhook payloads.
#[must_use]
pub fn sign_webhook_hmac_sha256(secret: &str, body: &[u8]) -> String {
    use std::fmt::Write as _;
    let key = hmac::Key::new(hmac::HMAC_SHA256, secret.as_bytes());
    let tag = hmac::sign(&key, body);
    let mut hex = String::with_capacity(tag.as_ref().len() * 2);
    for b in tag.as_ref() {
        let _ = write!(hex, "{b:02x}");
    }
    format!("sha256={hex}")
}

/// Returns `true` when `hour_utc` falls inside `[start, end)` quiet hours (supports midnight wraparound).
#[must_use]
pub const fn is_in_quiet_hours(hour_utc: u8, start: Option<u8>, end: Option<u8>) -> bool {
    let (Some(s), Some(e)) = (start, end) else {
        return false;
    };
    if s == e {
        return false;
    }
    if s < e {
        hour_utc >= s && hour_utc < e
    } else {
        hour_utc >= s || hour_utc < e
    }
}

/// Returns `true` if an identical alert was already sent within `window_secs`.
#[must_use]
pub fn should_deduplicate(
    last_sent_at: Option<DateTime<Utc>>,
    now: DateTime<Utc>,
    window_secs: i64,
) -> bool {
    if window_secs <= 0 {
        return false;
    }
    last_sent_at.is_some_and(|prev| (now - prev) < ChronoDuration::seconds(window_secs))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn computes_deterministic_hmac_sha256_signature() {
        let sig = sign_webhook_hmac_sha256("top-secret", br#"{"ok":true}"#);
        assert!(sig.starts_with("sha256="));
        assert_eq!(sig.len(), 7 + 64);
        assert_eq!(
            sig,
            sign_webhook_hmac_sha256("top-secret", br#"{"ok":true}"#)
        );
        assert_ne!(sig, sign_webhook_hmac_sha256("other", br#"{"ok":true}"#));
    }

    #[test]
    fn evaluates_quiet_hours_and_dedup_window() {
        assert!(is_in_quiet_hours(23, Some(22), Some(6)));
        assert!(is_in_quiet_hours(3, Some(22), Some(6)));
        assert!(!is_in_quiet_hours(12, Some(22), Some(6)));

        let now = Utc::now();
        assert!(should_deduplicate(
            Some(now - ChronoDuration::seconds(30)),
            now,
            60
        ));
        assert!(!should_deduplicate(
            Some(now - ChronoDuration::seconds(90)),
            now,
            60
        ));
    }
}
