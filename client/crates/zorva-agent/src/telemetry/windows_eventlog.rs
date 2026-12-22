//! Windows Event Log policy filtering, OTLP mapping, and cursor helpers.
//!
//! Pure parsing and filtering helpers compile on every platform so unit tests
//! verify level mapping, privacy filters, exclusions, and truncation on Linux
//! as well as Windows.

use opentelemetry_proto::tonic::{
    common::v1::{AnyValue, KeyValue, any_value::Value},
    logs::v1::{LogRecord, SeverityNumber},
};
use serde_json::Value as JsonValue;
use std::collections::BTreeMap;
use std::time::{SystemTime, UNIX_EPOCH};
use zorva_core::{JournalPriority, LogsPolicy};

const MAX_BODY_BYTES: usize = 8192;
const TRUNCATED: &str = "…[truncated]";
const MAX_ATTRIBUTE_BYTES: usize = 512;

/// Approved system Event Log channels collected by default on Windows.
/// The `Security` channel is never queried by default.
pub const DEFAULT_CHANNELS: &[&str] = &["System", "Application"];

/// Map a Zorva log priority threshold to the maximum Windows Event Log level.
///
/// Windows levels: 1 = Critical, 2 = Error, 3 = Warning, 4 = Information, 5 = Verbose.
#[must_use]
pub const fn max_event_level(priority: JournalPriority) -> u8 {
    match priority {
        JournalPriority::Emerg | JournalPriority::Alert | JournalPriority::Crit => 1,
        JournalPriority::Err => 2,
        JournalPriority::Warning => 3,
        JournalPriority::Notice | JournalPriority::Info => 4,
        JournalPriority::Debug => 5,
    }
}

/// Map a Windows Event Log numeric level to OTLP severity and text label.
#[must_use]
pub const fn severity_for_level(level: u8) -> Option<(SeverityNumber, &'static str)> {
    match level {
        1 => Some((SeverityNumber::Fatal, "crit")),
        2 => Some((SeverityNumber::Error, "err")),
        3 => Some((SeverityNumber::Warn, "warning")),
        0 | 4 => Some((SeverityNumber::Info, "info")),
        5 => Some((SeverityNumber::Debug, "debug")),
        _ => None,
    }
}

/// Parse a persisted Windows Event Log cursor (`Application=12,System=34`).
#[must_use]
pub fn parse_cursor(cursor: &str) -> BTreeMap<String, u64> {
    let mut positions = BTreeMap::new();
    for part in cursor.split(',') {
        let Some((channel, id_text)) = part.split_once('=') else {
            continue;
        };
        if !DEFAULT_CHANNELS.contains(&channel) {
            continue;
        }
        if let Ok(record_id) = id_text.parse::<u64>() {
            positions.insert(channel.to_owned(), record_id);
        }
    }
    positions
}

/// Format per-channel record IDs into a deterministic cursor string.
#[must_use]
pub fn format_cursor(positions: &BTreeMap<String, u64>) -> String {
    positions
        .iter()
        .filter(|(channel, _)| DEFAULT_CHANNELS.contains(&channel.as_str()))
        .map(|(channel, id)| format!("{channel}={id}"))
        .collect::<Vec<_>>()
        .join(",")
}

/// Return true if a Windows SID belongs to a non-interactive system or service account.
#[must_use]
pub fn is_system_sid(sid: &str) -> bool {
    matches!(sid, "S-1-5-18" | "S-1-5-19" | "S-1-5-20") || sid.starts_with("S-1-5-80-")
}

fn is_zorva_provider(provider: &str) -> bool {
    let lower = provider.to_ascii_lowercase();
    matches!(
        lower.as_str(),
        "zorvad" | "zorva-agent" | "zorvaagent" | "mdm-serviced"
    )
}

fn capped(mut text: String, max: usize, suffix: &str) -> String {
    if text.len() <= max {
        return text;
    }
    let mut end = max.saturating_sub(suffix.len());
    while !text.is_char_boundary(end) {
        end -= 1;
    }
    text.truncate(end);
    text.push_str(suffix);
    text
}

fn parse_timestamp_nanos(raw: &JsonValue) -> u64 {
    if let Some(millis) = raw.get("TimeCreatedUtcMs").and_then(JsonValue::as_u64)
        && let Some(nanos) = millis.checked_mul(1_000_000)
    {
        return nanos;
    }
    if let Some(text) = raw.get("TimeCreated").and_then(JsonValue::as_str)
        && let Ok(parsed) = chrono::DateTime::parse_from_rfc3339(text)
        && let Some(nanos) = parsed.timestamp_nanos_opt()
        && let Ok(nanos) = u64::try_from(nanos)
    {
        return nanos;
    }
    0
}

fn attr(key: &str, value: String) -> KeyValue {
    KeyValue {
        key: key.to_owned(),
        value: Some(AnyValue {
            value: Some(Value::StringValue(capped(value, MAX_ATTRIBUTE_BYTES, ""))),
        }),
        ..Default::default()
    }
}

/// Parse one Windows Event Log JSON object and apply Zorva privacy, priority,
/// and unit-exclusion policy filters.
///
/// Returns `(channel, record_id, LogRecord)` when the record is permitted.
#[must_use]
pub fn parse_event_record(
    raw: &JsonValue,
    policy: &LogsPolicy,
) -> Option<(String, u64, LogRecord)> {
    let channel = raw.get("LogName")?.as_str()?;
    if !DEFAULT_CHANNELS.contains(&channel) {
        return None;
    }
    let record_id = raw.get("RecordId")?.as_u64()?;
    let level_u64 = raw.get("Level")?.as_u64()?;
    let level = u8::try_from(level_u64).ok()?;
    let max_level = max_event_level(policy.min_priority);
    // Level 0 (LogAlways) is treated as Information (level 4) for threshold filtering.
    let effective_level = if level == 0 { 4 } else { level };
    if effective_level > max_level {
        return None;
    }
    let (severity, severity_text) = severity_for_level(level)?;

    if !policy.include_user_sessions
        && let Some(sid) = raw
            .get("UserId")
            .and_then(JsonValue::as_str)
            .filter(|s| !s.is_empty())
        && !is_system_sid(sid)
    {
        return None;
    }

    let provider = raw
        .get("ProviderName")
        .and_then(JsonValue::as_str)
        .unwrap_or("");
    if is_zorva_provider(provider) {
        return None;
    }
    if policy.exclude_units.iter().any(|excluded| {
        excluded.eq_ignore_ascii_case(provider) || excluded.eq_ignore_ascii_case(channel)
    }) {
        return None;
    }

    let message = raw.get("Message")?.as_str()?;
    if message.is_empty() {
        return None;
    }

    let mut attributes = Vec::with_capacity(4);
    if !provider.is_empty() {
        attributes.push(attr("systemd.unit", provider.to_owned()));
    }
    let identifier = match raw.get("Id").and_then(JsonValue::as_u64) {
        Some(event_id) => format!("{channel}/{event_id}"),
        None => channel.to_owned(),
    };
    attributes.push(attr("syslog.identifier", identifier));
    if let Some(pid) = raw.get("ProcessId").and_then(JsonValue::as_u64) {
        attributes.push(attr("process.pid", pid.to_string()));
    }
    attributes.push(attr("journal.transport", "windows-eventlog".to_owned()));

    let time_unix_nano = parse_timestamp_nanos(raw);
    let observed_time_unix_nano = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .ok()
        .and_then(|duration| u64::try_from(duration.as_nanos()).ok())
        .unwrap_or_default();

    let record = LogRecord {
        time_unix_nano,
        observed_time_unix_nano,
        severity_number: severity as i32,
        severity_text: severity_text.to_owned(),
        body: Some(AnyValue {
            value: Some(Value::StringValue(capped(
                message.to_owned(),
                MAX_BODY_BYTES,
                TRUNCATED,
            ))),
        }),
        attributes,
        ..Default::default()
    };

    Some((channel.to_owned(), record_id, record))
}

/// Build a fixed, shell-injection-free PowerShell script that polls approved
/// Windows Event Log channels newer than the persisted per-channel record IDs
/// and writes one compact JSON object per line.
///
/// Only constant channel names and numeric `u8`/`u64` values are interpolated.
#[must_use]
pub fn build_powershell_query(
    policy: &LogsPolicy,
    positions: &BTreeMap<String, u64>,
    max_events_per_channel: u32,
) -> String {
    let max_level = max_event_level(policy.min_priority);
    let mut selects = Vec::with_capacity(DEFAULT_CHANNELS.len());
    for channel in DEFAULT_CHANNELS {
        let level_filter = if max_level >= 4 {
            format!("(Level=0 or (Level>=1 and Level<={max_level}))")
        } else {
            format!("(Level>=1 and Level<={max_level})")
        };
        let predicate = if let Some(after_id) = positions.get(*channel) {
            format!("EventRecordID>{after_id} and {level_filter}")
        } else {
            // On first start without a cursor, read only recent records from the last 60s
            // so startup does not backfill historical logs.
            format!("TimeCreated[timediff(@SystemTime) <= 60000] and {level_filter}")
        };
        selects.push(format!(
            "<Select Path=\"{channel}\">*[System[{predicate}]]</Select>"
        ));
    }
    let query_xml = format!(
        "<QueryList><Query Id=\"0\">{}</Query></QueryList>",
        selects.join("")
    );
    let max_total = max_events_per_channel.saturating_mul(2).max(1);
    format!(
        "$ErrorActionPreference='SilentlyContinue'; \
         $xml = '{query_xml}'; \
         $events = Get-WinEvent -FilterXml $xml -Oldest -MaxEvents {max_total} 2>$null; \
         foreach ($e in $events) {{ \
           if ($null -eq $e -or $null -eq $e.TimeCreated) {{ continue }}; \
           $ts = [int64][DateTimeOffset]::new($e.TimeCreated.ToUniversalTime()).ToUnixTimeMilliseconds(); \
           $uid = if ($null -ne $e.UserId) {{ $e.UserId.Value }} else {{ $null }}; \
           $obj = [ordered]@{{ \
             LogName = $e.LogName; \
             RecordId = [int64]$e.RecordId; \
             Level = if ($null -ne $e.Level) {{ [int]$e.Level }} else {{ 4 }}; \
             ProviderName = $e.ProviderName; \
             Id = [int]$e.Id; \
             ProcessId = $e.ProcessId; \
             UserId = $uid; \
             TimeCreatedUtcMs = $ts; \
             Message = $e.Message \
           }}; \
           $obj | ConvertTo-Json -Compress \
         }}"
    )
}

#[cfg(target_os = "windows")]
fn parse_powershell_output(
    stdout: &[u8],
    policy: &LogsPolicy,
    positions: &BTreeMap<String, u64>,
) -> (Vec<LogRecord>, BTreeMap<String, u64>) {
    let mut records = Vec::new();
    let mut next_positions = positions.clone();
    let text = String::from_utf8_lossy(stdout);
    for line in text.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let Ok(value) = serde_json::from_str::<JsonValue>(trimmed) else {
            continue;
        };
        if let Some((channel, record_id, record)) = parse_event_record(&value, policy) {
            let entry = next_positions.entry(channel).or_insert(0);
            if record_id > *entry {
                *entry = record_id;
            }
            records.push(record);
        } else if let (Some(ch), Some(rid)) = (
            value.get("LogName").and_then(JsonValue::as_str),
            value.get("RecordId").and_then(JsonValue::as_u64),
        ) && DEFAULT_CHANNELS.contains(&ch)
        {
            let entry = next_positions.entry(ch.to_owned()).or_insert(0);
            if rid > *entry {
                *entry = rid;
            }
        }
    }
    (records, next_positions)
}

#[cfg(target_os = "windows")]
async fn poll_eventlog_once(
    policy: &LogsPolicy,
    positions: &BTreeMap<String, u64>,
    cancel: &mut tokio::sync::oneshot::Receiver<()>,
    observations: &super::status::Observations,
) -> Option<Vec<u8>> {
    use std::time::Duration;
    const MAX_EVENTS_PER_CHANNEL: u32 = 256;
    const COMMAND_TIMEOUT: Duration = Duration::from_secs(20);
    const POWERSHELL: &str = r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe";

    let script = build_powershell_query(policy, positions, MAX_EVENTS_PER_CHANNEL);
    let mut cmd = tokio::process::Command::new(POWERSHELL);
    cmd.args(["-NoProfile", "-NonInteractive", "-Command", &script]);
    cmd.kill_on_drop(true);
    let output = tokio::select! {
        biased;
        _ = cancel => return None,
        res = tokio::time::timeout(COMMAND_TIMEOUT, cmd.output()) => res,
    };
    let Ok(Ok(output)) = output else {
        *observations
            .journal_error
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner) =
            Some("Windows Event Log collector timed out or failed".to_owned());
        return Some(Vec::new());
    };
    if !output.status.success() {
        *observations
            .journal_error
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner) =
            Some("Windows Event Log query returned an error".to_owned());
        return Some(Vec::new());
    }
    *observations
        .journal_error
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner) = None;
    Some(output.stdout)
}

#[cfg(target_os = "windows")]
pub(super) async fn run_eventlog_observed(
    state: &crate::ServiceState,
    spool: &super::spool::Spool,
    cursor_dir: &std::path::Path,
    mut cancel: tokio::sync::oneshot::Receiver<()>,
    observations: &super::status::Observations,
) -> std::io::Result<super::journal_stream::StreamExit> {
    use super::{
        journal::{JournalCursor, encode_batch},
        journal_stream::{StreamExit, current_logs},
    };
    use std::sync::atomic::Ordering;
    use std::time::Duration;

    const POLL_INTERVAL: Duration = Duration::from_secs(15);

    if !matches!(
        cancel.try_recv(),
        Err(tokio::sync::oneshot::error::TryRecvError::Empty)
    ) {
        return Ok(StreamExit::Cancelled);
    }

    let (scope, expected) = {
        let guard = state.inner.read().await;
        let Some((scope, policy)) = current_logs(state, &guard) else {
            return Ok(StreamExit::PolicyChanged);
        };
        if !spool.belongs_to(&scope)? {
            return Ok(StreamExit::PolicyChanged);
        }
        (scope, policy)
    };

    let cursor_file = JournalCursor::new(cursor_dir, scope.clone())?;
    if cursor_file.policy_matches(&expected)? != Some(true) {
        return Err(std::io::Error::new(
            std::io::ErrorKind::PermissionDenied,
            "event log policy marker is not prepared",
        ));
    }
    let mut positions = cursor_file
        .load()?
        .map(|raw| parse_cursor(&raw))
        .unwrap_or_default();

    struct Running<'a>(&'a std::sync::atomic::AtomicBool);
    impl Drop for Running<'_> {
        fn drop(&mut self) {
            self.0.store(false, Ordering::Release);
        }
    }
    observations.logs_running.store(true, Ordering::Release);
    let _running = Running(&observations.logs_running);
    let mut ticker = tokio::time::interval(POLL_INTERVAL);
    ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);

    loop {
        tokio::select! {
            biased;
            _ = &mut cancel => return Ok(StreamExit::Cancelled),
            _ = ticker.tick() => {
                let Some(stdout) = poll_eventlog_once(&expected, &positions, &mut cancel, observations).await else {
                    return Ok(StreamExit::Cancelled);
                };
                let (records, next_positions) = parse_powershell_output(&stdout, &expected, &positions);
                let guard = state.inner.read().await;
                let Some((actual_scope, actual_policy)) = current_logs(state, &guard) else {
                    return Ok(StreamExit::PolicyChanged);
                };
                if actual_scope != scope || actual_policy != expected || !spool.belongs_to(&scope)? {
                    return Ok(StreamExit::PolicyChanged);
                }
                if !records.is_empty() {
                    let resource = super::metrics::agent_resource(
                        &guard.device.hostname,
                        "windows",
                        &guard.device.status.os_version,
                        env!("CARGO_PKG_VERSION"),
                    );
                    let count = u64::try_from(records.len()).map_err(std::io::Error::other)?;
                    let body = encode_batch(resource, records)?;
                    let cursor_str = format_cursor(&next_positions);
                    if !cursor_str.is_empty() {
                        cursor_file.queue_batch(spool, count, &body, &cursor_str)?;
                    }
                }
                positions = next_positions;
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn maps_priorities_and_levels_consistently() {
        assert_eq!(max_event_level(JournalPriority::Crit), 1);
        assert_eq!(max_event_level(JournalPriority::Err), 2);
        assert_eq!(max_event_level(JournalPriority::Warning), 3);
        assert_eq!(max_event_level(JournalPriority::Info), 4);
        assert_eq!(max_event_level(JournalPriority::Debug), 5);
        assert_eq!(severity_for_level(2), Some((SeverityNumber::Error, "err")));
        assert_eq!(severity_for_level(4), Some((SeverityNumber::Info, "info")));
        assert_eq!(severity_for_level(99), None);
    }

    #[test]
    fn cursor_round_trips_and_ignores_unapproved_channels() {
        let parsed = parse_cursor("System=42,Security=999,Application=17,bad");
        assert_eq!(parsed.get("System"), Some(&42));
        assert_eq!(parsed.get("Application"), Some(&17));
        assert!(!parsed.contains_key("Security"));
        assert_eq!(format_cursor(&parsed), "Application=17,System=42");
    }

    #[test]
    fn filters_user_session_sids_unless_policy_allows_them() {
        let raw = json!({
            "LogName": "Application",
            "RecordId": 100,
            "Level": 2,
            "ProviderName": "MyApp",
            "Id": 1000,
            "ProcessId": 4321,
            "UserId": "S-1-5-21-123456-7890-1001",
            "TimeCreatedUtcMs": 1_700_000_000_000_u64,
            "Message": "interactive crash"
        });
        let restricted = LogsPolicy {
            min_priority: JournalPriority::Warning,
            include_user_sessions: false,
            exclude_units: vec![],
        };
        assert!(parse_event_record(&raw, &restricted).is_none());

        let allowed = LogsPolicy {
            include_user_sessions: true,
            ..restricted
        };
        let (channel, record_id, record) = parse_event_record(&raw, &allowed).unwrap();
        assert_eq!(channel, "Application");
        assert_eq!(record_id, 100);
        assert_eq!(record.severity_text, "err");
        assert_eq!(record.time_unix_nano, 1_700_000_000_000_000_000);
    }

    #[test]
    fn allows_system_sids_and_excludes_zorva_and_policy_units() {
        let policy = LogsPolicy {
            min_priority: JournalPriority::Warning,
            include_user_sessions: false,
            exclude_units: vec!["NoisyService".to_owned()],
        };
        let system_event = json!({
            "LogName": "System",
            "RecordId": 55,
            "Level": 3,
            "ProviderName": "Service Control Manager",
            "Id": 7036,
            "ProcessId": 800,
            "UserId": "S-1-5-18",
            "TimeCreatedUtcMs": 1_700_000_000_000_u64,
            "Message": "Service entered running state."
        });
        assert!(parse_event_record(&system_event, &policy).is_some());

        let zorva_event = json!({
            "LogName": "Application",
            "RecordId": 56,
            "Level": 2,
            "ProviderName": "ZorvaAgent",
            "Id": 1,
            "UserId": "S-1-5-19",
            "Message": "self log"
        });
        assert!(parse_event_record(&zorva_event, &policy).is_none());

        let excluded_event = json!({
            "LogName": "System",
            "RecordId": 57,
            "Level": 2,
            "ProviderName": "noisyservice",
            "Id": 2,
            "UserId": "S-1-5-18",
            "Message": "excluded"
        });
        assert!(parse_event_record(&excluded_event, &policy).is_none());
    }

    #[test]
    fn truncates_long_messages_and_rejects_unapproved_channel() {
        let policy = LogsPolicy {
            min_priority: JournalPriority::Info,
            include_user_sessions: false,
            exclude_units: vec![],
        };
        let security_event = json!({
            "LogName": "Security",
            "RecordId": 1,
            "Level": 2,
            "ProviderName": "Microsoft-Windows-Security-Auditing",
            "Message": "secret audit"
        });
        assert!(parse_event_record(&security_event, &policy).is_none());

        let long_msg = "x".repeat(MAX_BODY_BYTES + 500);
        let big_event = json!({
            "LogName": "System",
            "RecordId": 2,
            "Level": 2,
            "ProviderName": "Kernel-Power",
            "Message": long_msg
        });
        let (_, _, record) = parse_event_record(&big_event, &policy).unwrap();
        let Some(AnyValue {
            value: Some(Value::StringValue(text)),
        }) = record.body
        else {
            panic!("missing body");
        };
        assert!(text.len() <= MAX_BODY_BYTES);
        assert!(text.ends_with(TRUNCATED));
    }

    #[test]
    fn builds_safe_powershell_query_with_and_without_cursor() {
        let policy = LogsPolicy {
            min_priority: JournalPriority::Err,
            include_user_sessions: false,
            exclude_units: vec![],
        };
        let initial = build_powershell_query(&policy, &BTreeMap::new(), 128);
        assert!(initial.contains("Path=\"System\""));
        assert!(initial.contains("Path=\"Application\""));
        assert!(!initial.contains("Security"));
        assert!(initial.contains("Level<=2"));
        assert!(initial.contains("timediff(@SystemTime) <= 60000"));

        let mut pos = BTreeMap::new();
        pos.insert("System".to_owned(), 99);
        let resumed = build_powershell_query(&policy, &pos, 128);
        assert!(resumed.contains("EventRecordID>99"));
    }
}
