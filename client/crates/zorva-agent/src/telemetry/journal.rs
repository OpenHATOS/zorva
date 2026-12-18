//! Policy-aware journal argument and record conversion helpers.
//!
//! This module does not start a collector. The caller must authorize the
//! current signed policy and persist the cursor only after the batch commits.

use opentelemetry_proto::tonic::{
    common::v1::{AnyValue, KeyValue, any_value::Value},
    logs::v1::{LogRecord, SeverityNumber},
};
use serde_json::Value as JsonValue;
use std::time::{SystemTime, UNIX_EPOCH};
use zorva_core::LogsPolicy;

const MAX_BODY_BYTES: usize = 8192;
const TRUNCATED: &str = "…[truncated]";
const MAX_ATTRIBUTE_BYTES: usize = 512;

/// Build fixed journal arguments without using a shell.
#[must_use]
pub fn journalctl_args(policy: &LogsPolicy, cursor: Option<&str>) -> Vec<String> {
    let mut args = vec![
        "--output=json".to_owned(),
        // Without this, journalctl emits null for fields over 4096 bytes.
        "--all".to_owned(),
        "--follow".to_owned(),
        "--no-tail".to_owned(),
        format!("--priority=0..{}", policy.min_priority.as_u8()),
    ];
    if let Some(cursor) = cursor {
        args.push(format!("--after-cursor={cursor}"));
    } else {
        args.push("--since=now".to_owned());
    }
    args
}

fn unsigned(value: &JsonValue) -> Option<u64> {
    value.as_u64().or_else(|| value.as_str()?.parse().ok())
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

fn body(value: &JsonValue) -> Option<String> {
    if let Some(text) = value.as_str() {
        return Some(capped(text.to_owned(), MAX_BODY_BYTES, TRUNCATED));
    }
    let bytes: Option<Vec<u8>> = value
        .as_array()?
        .iter()
        .map(|byte| u8::try_from(byte.as_u64()?).ok())
        .collect();
    Some(capped(
        String::from_utf8_lossy(&bytes?).into_owned(),
        MAX_BODY_BYTES,
        TRUNCATED,
    ))
}

/// Convert one journal JSON object after applying the policy privacy filters.
/// Malformed priorities, messages, and ambiguous user attribution are dropped.
#[must_use]
pub fn map_record(raw: &JsonValue, policy: &LogsPolicy) -> Option<LogRecord> {
    let priority = u8::try_from(unsigned(raw.get("PRIORITY")?)?).ok()?;
    if priority > 7 || priority > policy.min_priority.as_u8() {
        return None;
    }
    if !policy.include_user_sessions {
        if raw.get("_SYSTEMD_USER_UNIT").is_some() || raw.get("_SYSTEMD_OWNER_UID").is_some() {
            return None;
        }
        match raw.get("_UID") {
            Some(uid) if unsigned(uid).is_some_and(|uid| uid < 1000) => {}
            None if raw.get("_TRANSPORT").and_then(JsonValue::as_str) == Some("kernel") => {}
            _ => return None,
        }
    }
    if let Some(unit) = raw.get("_SYSTEMD_UNIT") {
        let unit = unit.as_str()?;
        if matches!(
            unit,
            "zorvad.service" | "zorva-agent.service" | "mdm-serviced.service"
        ) || policy.exclude_units.iter().any(|excluded| excluded == unit)
        {
            return None;
        }
    }
    let (severity, severity_text) = match priority {
        0 => (SeverityNumber::Fatal4, "emerg"),
        1 => (SeverityNumber::Fatal3, "alert"),
        2 => (SeverityNumber::Fatal, "crit"),
        3 => (SeverityNumber::Error, "err"),
        4 => (SeverityNumber::Warn, "warning"),
        5 => (SeverityNumber::Info2, "notice"),
        6 => (SeverityNumber::Info, "info"),
        7 => (SeverityNumber::Debug, "debug"),
        _ => return None,
    };
    let attributes = [
        ("_SYSTEMD_UNIT", "systemd.unit"),
        ("SYSLOG_IDENTIFIER", "syslog.identifier"),
        ("_PID", "process.pid"),
        ("_TRANSPORT", "journal.transport"),
    ]
    .into_iter()
    .filter_map(|(source, target)| {
        let value = raw.get(source)?.as_str()?;
        Some(KeyValue {
            key: target.to_owned(),
            value: Some(AnyValue {
                value: Some(Value::StringValue(capped(
                    value.to_owned(),
                    MAX_ATTRIBUTE_BYTES,
                    "",
                ))),
            }),
            ..Default::default()
        })
    })
    .collect();
    let time_unix_nano = raw
        .get("__REALTIME_TIMESTAMP")
        .and_then(unsigned)
        .and_then(|micros| micros.checked_mul(1000))
        .unwrap_or_default();
    let observed_time_unix_nano = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .ok()
        .and_then(|duration| u64::try_from(duration.as_nanos()).ok())
        .unwrap_or_default();
    Some(LogRecord {
        time_unix_nano,
        observed_time_unix_nano,
        severity_number: severity as i32,
        severity_text: severity_text.to_owned(),
        body: Some(AnyValue {
            value: Some(Value::StringValue(body(raw.get("MESSAGE")?)?)),
        }),
        attributes,
        ..Default::default()
    })
}

/// Encode and compress one bounded OTLP log batch for the telemetry spool.
///
/// # Errors
/// Returns an error for an empty or oversized batch, or a compression failure.
pub fn encode_batch(
    resource: opentelemetry_proto::tonic::resource::v1::Resource,
    records: Vec<LogRecord>,
) -> std::io::Result<Vec<u8>> {
    use opentelemetry_proto::tonic::{
        collector::logs::v1::ExportLogsServiceRequest,
        logs::v1::{ResourceLogs, ScopeLogs},
    };
    use prost::Message as _;
    use std::io::Write as _;
    if records.is_empty() {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "empty log batch",
        ));
    }
    let request = ExportLogsServiceRequest {
        resource_logs: vec![ResourceLogs {
            resource: Some(resource),
            scope_logs: vec![ScopeLogs {
                log_records: records,
                ..Default::default()
            }],
            ..Default::default()
        }],
    };
    if request.encoded_len() > 1024 * 1024 {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "log batch exceeds uncompressed limit",
        ));
    }
    let mut encoder = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::fast());
    encoder.write_all(&request.encode_to_vec())?;
    encoder.finish()
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;
    use zorva_core::JournalPriority;

    fn record(uid: &str) -> JsonValue {
        json!({"PRIORITY":"3", "_UID":uid, "MESSAGE":"test", "__REALTIME_TIMESTAMP":"1234"})
    }
    fn text(record: &LogRecord) -> &str {
        match record.body.as_ref().and_then(|body| body.value.as_ref()) {
            Some(Value::StringValue(text)) => text,
            _ => panic!("expected text body"),
        }
    }
    #[test]
    fn arguments_start_now_or_resume_without_shell_interpretation() {
        let policy = LogsPolicy::default();
        let first = journalctl_args(&policy, None);
        assert!(first.contains(&"--all".to_owned()));
        assert!(first.contains(&"--since=now".to_owned()));
        assert!(first.contains(&"--priority=0..6".to_owned()));
        let resumed = journalctl_args(&policy, Some("cursor;literal"));
        assert!(resumed.contains(&"--after-cursor=cursor;literal".to_owned()));
        assert!(!resumed.contains(&"--since=now".to_owned()));
    }
    #[test]
    fn filters_user_sessions_units_and_priority() {
        let mut policy = LogsPolicy::default();
        assert!(map_record(&record("1000"), &policy).is_none());
        assert!(map_record(&record("0"), &policy).is_some());
        assert!(map_record(&record("unknown"), &policy).is_none());
        let mut unattributed = record("0");
        unattributed.as_object_mut().unwrap().remove("_UID");
        assert!(map_record(&unattributed, &policy).is_none());
        unattributed["_TRANSPORT"] = json!("kernel");
        assert!(map_record(&unattributed, &policy).is_some());
        let mut event = record("0");
        event["_SYSTEMD_OWNER_UID"] = json!(1000);
        assert!(map_record(&event, &policy).is_none());
        event.as_object_mut().unwrap().remove("_SYSTEMD_OWNER_UID");
        for unit in [
            "zorvad.service",
            "zorva-agent.service",
            "mdm-serviced.service",
            "excluded.service",
        ] {
            policy.exclude_units = vec!["excluded.service".to_owned()];
            event["_SYSTEMD_UNIT"] = json!(unit);
            assert!(map_record(&event, &policy).is_none());
        }
        event["_SYSTEMD_UNIT"] = json!("allowed.service");
        event["PRIORITY"] = json!("7");
        assert!(map_record(&event, &policy).is_none());
        policy.min_priority = JournalPriority::Debug;
        assert!(map_record(&event, &policy).is_some());
        policy.include_user_sessions = true;
        assert!(map_record(&record("1000"), &policy).is_some());
    }
    #[test]
    fn converts_severity_timestamp_and_binary_messages_without_exceeding_limit() {
        let mut event = record("0");
        event["MESSAGE"] = json!([65, 255, 66]);
        let result = map_record(&event, &LogsPolicy::default()).unwrap();
        assert_eq!(text(&result), "A�B");
        assert_eq!(result.severity_number, SeverityNumber::Error as i32);
        assert_eq!(result.severity_text, "err");
        assert_eq!(result.time_unix_nano, 1_234_000);
        event["MESSAGE"] = json!("é".repeat(5000));
        let result = map_record(&event, &LogsPolicy::default()).unwrap();
        assert!(text(&result).len() <= MAX_BODY_BYTES);
        assert!(text(&result).ends_with(TRUNCATED));
        event["MESSAGE"] = json!([256]);
        assert!(map_record(&event, &LogsPolicy::default()).is_none());
    }

    #[test]
    fn maps_all_priorities_and_only_the_documented_attributes() {
        let policy = LogsPolicy {
            min_priority: JournalPriority::Debug,
            ..LogsPolicy::default()
        };
        let expected = [
            SeverityNumber::Fatal4,
            SeverityNumber::Fatal3,
            SeverityNumber::Fatal,
            SeverityNumber::Error,
            SeverityNumber::Warn,
            SeverityNumber::Info2,
            SeverityNumber::Info,
            SeverityNumber::Debug,
        ];
        let mut event = record("0");
        event["_SYSTEMD_UNIT"] = json!("sample.service");
        event["SYSLOG_IDENTIFIER"] = json!("sample");
        event["_PID"] = json!("42");
        event["_TRANSPORT"] = json!("journal");
        event["SECRET"] = json!("must not become an attribute");
        for (priority, expected) in expected.into_iter().enumerate() {
            event["PRIORITY"] = json!(priority.to_string());
            let result = map_record(&event, &policy).unwrap();
            assert_eq!(result.severity_number, expected as i32);
            let keys: Vec<_> = result
                .attributes
                .iter()
                .map(|item| item.key.as_str())
                .collect();
            assert_eq!(
                keys,
                [
                    "systemd.unit",
                    "syslog.identifier",
                    "process.pid",
                    "journal.transport"
                ]
            );
        }
        event["PRIORITY"] = json!("8");
        assert!(map_record(&event, &policy).is_none());
    }

    #[test]
    fn batch_round_trips_as_gzip_otlp_with_the_agent_resource() {
        use opentelemetry_proto::tonic::collector::logs::v1::ExportLogsServiceRequest;
        use prost::Message as _;
        use std::io::Read as _;
        let resource = super::super::metrics::agent_resource("host", "linux", "45", "1");
        let item = map_record(&record("0"), &LogsPolicy::default()).unwrap();
        let compressed = encode_batch(resource.clone(), vec![item.clone()]).unwrap();
        let mut decoded = Vec::new();
        flate2::read::GzDecoder::new(compressed.as_slice())
            .read_to_end(&mut decoded)
            .unwrap();
        let request = ExportLogsServiceRequest::decode(decoded.as_slice()).unwrap();
        assert_eq!(request.resource_logs[0].resource.as_ref(), Some(&resource));
        assert_eq!(request.resource_logs[0].scope_logs[0].log_records, [item]);
        assert!(encode_batch(resource, Vec::new()).is_err());
    }
}

const CURSOR_FILE: &str = "journal.cursor";
const POLICY_FILE: &str = "journal.policy";
const MAX_CURSOR_BYTES: usize = 4096;
const MAX_CURSOR_FILE_BYTES: u64 = 64 * 1024;

#[derive(serde::Serialize, serde::Deserialize)]
struct CursorRecord {
    scope: super::spool::SpoolScope,
    cursor: String,
}

#[derive(serde::Serialize, serde::Deserialize)]
struct PolicyRecord {
    scope: super::spool::SpoolScope,
    policy: LogsPolicy,
}

/// A scoped cursor in the private telemetry state directory.
///
/// The caller must serialize access with the spool lifecycle, and delete the
/// cursor when logging is disabled, the device unenrols, or the scope changes.
pub struct JournalCursor {
    directory: std::path::PathBuf,
    scope: super::spool::SpoolScope,
}

fn valid_cursor(cursor: &str) -> bool {
    !cursor.is_empty() && cursor.len() <= MAX_CURSOR_BYTES && !cursor.chars().any(char::is_control)
}

fn check_directory(directory: &std::path::Path) -> std::io::Result<()> {
    use std::os::unix::fs::MetadataExt as _;
    let metadata = std::fs::symlink_metadata(directory)?;
    if !metadata.file_type().is_dir()
        || metadata.uid() != nix::unistd::geteuid().as_raw()
        || metadata.mode() & 0o077 != 0
    {
        return Err(std::io::Error::new(
            std::io::ErrorKind::PermissionDenied,
            "unsafe telemetry cursor directory",
        ));
    }
    Ok(())
}

impl JournalCursor {
    /// Open a cursor in an existing, private directory owned by this user.
    ///
    /// # Errors
    /// Returns an error if the directory is not private and safely owned.
    pub fn new(
        directory: &std::path::Path,
        scope: super::spool::SpoolScope,
    ) -> std::io::Result<Self> {
        check_directory(directory)?;
        Ok(Self {
            directory: directory.to_owned(),
            scope,
        })
    }

    /// Read a cursor only if it belongs to this device and management scope.
    ///
    /// # Errors
    /// Returns an error for unsafe, malformed, oversized, or mismatched data.
    pub fn load(&self) -> std::io::Result<Option<String>> {
        use std::{
            io::Read as _,
            os::unix::fs::{MetadataExt as _, OpenOptionsExt as _},
        };
        let file = match std::fs::OpenOptions::new()
            .read(true)
            .custom_flags(nix::libc::O_NOFOLLOW)
            .open(self.directory.join(CURSOR_FILE))
        {
            Ok(file) => file,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
            Err(error) => return Err(error),
        };
        let metadata = file.metadata()?;
        if !metadata.is_file()
            || metadata.uid() != nix::unistd::geteuid().as_raw()
            || metadata.mode() & 0o077 != 0
        {
            return Err(std::io::Error::new(
                std::io::ErrorKind::PermissionDenied,
                "unsafe telemetry cursor file",
            ));
        }
        let mut bytes = Vec::new();
        file.take(MAX_CURSOR_FILE_BYTES + 1)
            .read_to_end(&mut bytes)?;
        if bytes.len() as u64 > MAX_CURSOR_FILE_BYTES {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                "telemetry cursor file is too large",
            ));
        }
        let record: CursorRecord = serde_json::from_slice(&bytes)
            .map_err(|error| std::io::Error::new(std::io::ErrorKind::InvalidData, error))?;
        if record.scope != self.scope || !valid_cursor(&record.cursor) {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                "telemetry cursor does not match scope",
            ));
        }
        Ok(Some(record.cursor))
    }

    /// Check which log policy owns queued data from the previous run.
    /// A missing marker must be treated conservatively if log batches exist.
    ///
    /// # Errors
    /// Returns an error for unsafe, malformed, oversized, or mismatched data.
    pub fn policy_matches(&self, policy: &LogsPolicy) -> std::io::Result<Option<bool>> {
        use std::{
            io::Read as _,
            os::unix::fs::{MetadataExt as _, OpenOptionsExt as _},
        };
        let file = match std::fs::OpenOptions::new()
            .read(true)
            .custom_flags(nix::libc::O_NOFOLLOW)
            .open(self.directory.join(POLICY_FILE))
        {
            Ok(file) => file,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
            Err(error) => return Err(error),
        };
        let metadata = file.metadata()?;
        if !metadata.is_file()
            || metadata.uid() != nix::unistd::geteuid().as_raw()
            || metadata.mode() & 0o077 != 0
        {
            return Err(std::io::Error::new(
                std::io::ErrorKind::PermissionDenied,
                "unsafe telemetry policy marker",
            ));
        }
        let mut bytes = Vec::new();
        file.take(MAX_CURSOR_FILE_BYTES + 1)
            .read_to_end(&mut bytes)?;
        if bytes.len() as u64 > MAX_CURSOR_FILE_BYTES {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                "telemetry policy marker is too large",
            ));
        }
        let record: PolicyRecord = serde_json::from_slice(&bytes)
            .map_err(|error| std::io::Error::new(std::io::ErrorKind::InvalidData, error))?;
        if record.scope != self.scope {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                "telemetry policy marker does not match scope",
            ));
        }
        Ok(Some(&record.policy == policy))
    }

    /// Record a log policy before its collector starts.
    /// The caller must first stop collection and purge data owned by any
    /// different policy, and must serialize this with the spool lifecycle.
    ///
    /// # Errors
    /// Returns an error if the policy marker cannot be persisted safely.
    fn save_policy(&self, policy: &LogsPolicy) -> std::io::Result<()> {
        use std::io::Write as _;
        zorva_core::TelemetryPolicy {
            metrics: None,
            logs: Some(policy.clone()),
        }
        .validate()
        .map_err(|error| std::io::Error::new(std::io::ErrorKind::InvalidInput, error))?;
        let data = serde_json::to_vec(&PolicyRecord {
            scope: self.scope.clone(),
            policy: policy.clone(),
        })
        .map_err(std::io::Error::other)?;
        if data.len() as u64 > MAX_CURSOR_FILE_BYTES {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                "telemetry policy marker is too large",
            ));
        }
        let mut temporary = tempfile::Builder::new()
            .prefix(".journal-cursor-")
            .tempfile_in(&self.directory)?;
        temporary.write_all(&data)?;
        temporary.as_file().sync_all()?;
        temporary
            .persist(self.directory.join(POLICY_FILE))
            .map_err(|error| error.error)?;
        std::fs::File::open(&self.directory)?.sync_all()
    }

    /// Prepare a policy before starting a collector or exporter.
    ///
    /// A missing or different marker is accepted only when no committed log
    /// batches exist. The caller must stop workers and serialize this operation
    /// with the spool lifecycle. Existing metric batches are not removed.
    ///
    /// # Errors
    /// Returns an error for a scope mismatch, inaccessible state, or queued
    /// logs owned by a missing or different policy. The caller must resolve
    /// those logs before starting collection or delivery.
    pub fn prepare_policy(
        &self,
        spool: &super::spool::Spool,
        policy: &LogsPolicy,
    ) -> std::io::Result<()> {
        if !spool.belongs_to(&self.scope)? {
            return Err(std::io::Error::new(
                std::io::ErrorKind::PermissionDenied,
                "telemetry spool scope does not match",
            ));
        }
        if self.policy_matches(policy)? == Some(true) {
            return Ok(());
        }
        if spool.contains_signal(super::spool::Signal::Logs)? {
            return Err(std::io::Error::new(
                std::io::ErrorKind::PermissionDenied,
                "queued logs require policy cleanup",
            ));
        }
        self.clear()?;
        self.save_policy(policy)
    }

    fn save(&self, cursor: &str) -> std::io::Result<()> {
        use std::io::Write as _;
        if !valid_cursor(cursor) {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                "invalid journal cursor",
            ));
        }
        let record = CursorRecord {
            scope: self.scope.clone(),
            cursor: cursor.to_owned(),
        };
        let data = serde_json::to_vec(&record).map_err(std::io::Error::other)?;
        if data.len() as u64 > MAX_CURSOR_FILE_BYTES {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                "telemetry cursor file is too large",
            ));
        }
        let mut temporary = tempfile::Builder::new()
            .prefix(".journal-cursor-")
            .tempfile_in(&self.directory)?;
        temporary.write_all(&data)?;
        temporary.flush()?;
        temporary.as_file().sync_all()?;
        temporary
            .persist(self.directory.join(CURSOR_FILE))
            .map_err(|error| error.error)?;
        std::fs::File::open(&self.directory)?.sync_all()
    }

    /// Remove the cursor, policy marker, and abandoned cursor temporary files
    /// without following symbolic links. Call only after workers have stopped.
    ///
    /// # Errors
    /// Returns an error if the cursor cannot be removed or the directory synced.
    pub fn clear(&self) -> std::io::Result<()> {
        Self::clear_directory(&self.directory)
    }

    /// Remove the journal state from a private directory after all workers stop.
    /// A missing directory is already clear.
    ///
    /// # Errors
    /// Returns an error if the directory is unsafe or its state cannot be removed.
    pub fn clear_directory(directory: &std::path::Path) -> std::io::Result<()> {
        match check_directory(directory) {
            Ok(()) => {}
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(()),
            Err(error) => return Err(error),
        }
        let mut changed = false;
        for entry in std::fs::read_dir(directory)? {
            let entry = entry?;
            let name = entry.file_name();
            let Some(name) = name.to_str() else { continue };
            if name == CURSOR_FILE || name == POLICY_FILE || name.starts_with(".journal-cursor-") {
                let kind = entry.file_type()?;
                if !kind.is_file() && !kind.is_symlink() {
                    return Err(std::io::Error::new(
                        std::io::ErrorKind::InvalidData,
                        "unexpected cursor entry type",
                    ));
                }
                std::fs::remove_file(entry.path())?;
                changed = true;
            }
        }
        if changed {
            std::fs::File::open(directory)?.sync_all()?;
        }
        Ok(())
    }

    /// Queue a gzip log batch before advancing its cursor.
    /// A crash after queue commit can replay records. It cannot skip an unqueued batch.
    ///
    /// # Errors
    /// Returns an error if the scope, cursor, spool commit, or cursor write fails.
    pub fn queue_batch(
        &self,
        spool: &super::spool::Spool,
        records: u64,
        body: &[u8],
        cursor: &str,
    ) -> std::io::Result<super::spool::PushOutcome> {
        use super::spool::{PushOutcome, Signal};
        if records == 0 || !valid_cursor(cursor) || !spool.belongs_to(&self.scope)? {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                "invalid cursor or spool scope",
            ));
        }
        let outcome = spool.push_with_outcome(Signal::Logs, records, body)?;
        if outcome == PushOutcome::Stored {
            self.save(cursor)?;
        }
        Ok(outcome)
    }
}

#[cfg(test)]
mod cursor_tests {
    use super::super::spool::{PushOutcome, Spool, SpoolScope};
    use super::*;
    use base64::{Engine as _, engine::general_purpose::STANDARD};
    use std::{
        fs,
        os::unix::fs::{PermissionsExt as _, symlink},
    };

    fn scope(id: u128) -> SpoolScope {
        SpoolScope::new(
            zorva_core::DeviceId::from_uuid(uuid::Uuid::from_u128(id)),
            "https://manager.example",
            "-----BEGIN CERTIFICATE-----\nAQ==\n-----END CERTIFICATE-----",
            &STANDARD.encode([7_u8; 32]),
        )
        .unwrap()
    }
    fn directory() -> tempfile::TempDir {
        let dir = tempfile::tempdir().unwrap();
        fs::set_permissions(dir.path(), fs::Permissions::from_mode(0o700)).unwrap();
        dir
    }
    #[test]
    fn cursor_advances_only_for_committed_batch_and_survives_reopen() {
        let dir = directory();
        let scope = scope(1);
        let spool = Spool::open(&dir.path().join("spool"), 8, &scope).unwrap();
        let cursor = JournalCursor::new(dir.path(), scope.clone()).unwrap();
        assert_eq!(cursor.load().unwrap(), None);
        assert_eq!(
            cursor.queue_batch(&spool, 1, b"batch", "s=one").unwrap(),
            PushOutcome::Stored
        );
        assert_eq!(cursor.load().unwrap().as_deref(), Some("s=one"));
        assert_eq!(
            cursor
                .queue_batch(&spool, 2, b"too large", "s=two")
                .unwrap(),
            PushOutcome::Dropped
        );
        assert_eq!(cursor.load().unwrap().as_deref(), Some("s=one"));
        assert!(cursor.queue_batch(&spool, 1, b"ok", "bad\ncursor").is_err());
        assert!(cursor.queue_batch(&spool, 0, b"ok", "s=three").is_err());
        drop(cursor);
        assert_eq!(
            JournalCursor::new(dir.path(), scope)
                .unwrap()
                .load()
                .unwrap()
                .as_deref(),
            Some("s=one")
        );
    }
    #[test]
    fn spool_write_failure_does_not_advance_cursor() {
        let dir = directory();
        let scope = scope(1);
        let spool_path = dir.path().join("spool");
        let spool = Spool::open(&spool_path, 100, &scope).unwrap();
        let cursor = JournalCursor::new(dir.path(), scope).unwrap();
        cursor.queue_batch(&spool, 1, b"batch", "s=one").unwrap();
        fs::rename(&spool_path, dir.path().join("moved-spool")).unwrap();
        fs::write(&spool_path, b"not a directory").unwrap();
        assert!(cursor.queue_batch(&spool, 1, b"next", "s=two").is_err());
        assert_eq!(cursor.load().unwrap().as_deref(), Some("s=one"));
    }
    #[test]
    fn cursor_write_failure_keeps_the_committed_batch_for_retry() {
        let dir = directory();
        let scope = scope(1);
        let spool = Spool::open(&dir.path().join("spool"), 100, &scope).unwrap();
        let cursor = JournalCursor::new(dir.path(), scope).unwrap();
        cursor.queue_batch(&spool, 1, b"first", "s=one").unwrap();
        fs::rename(
            dir.path().join(CURSOR_FILE),
            dir.path().join("saved-cursor"),
        )
        .unwrap();
        fs::create_dir(dir.path().join(CURSOR_FILE)).unwrap();
        assert!(cursor.queue_batch(&spool, 1, b"second", "s=two").is_err());
        fs::remove_dir(dir.path().join(CURSOR_FILE)).unwrap();
        fs::rename(
            dir.path().join("saved-cursor"),
            dir.path().join(CURSOR_FILE),
        )
        .unwrap();
        assert_eq!(cursor.load().unwrap().as_deref(), Some("s=one"));
        let first = spool.oldest().unwrap().unwrap();
        spool.remove(&first).unwrap();
        assert_eq!(spool.oldest().unwrap().unwrap().body.as_ref(), b"second");
    }
    #[test]
    fn cursor_rejects_other_scopes_and_never_follows_links() {
        let dir = directory();
        let scope = scope(1);
        let spool = Spool::open(&dir.path().join("spool"), 100, &scope).unwrap();
        let cursor = JournalCursor::new(dir.path(), scope).unwrap();
        cursor.queue_batch(&spool, 1, b"batch", "one").unwrap();
        assert!(
            JournalCursor::new(dir.path(), self::scope(2))
                .unwrap()
                .load()
                .is_err()
        );
        cursor.clear().unwrap();
        let other = dir.path().join("other");
        fs::write(&other, b"unchanged").unwrap();
        fs::write(dir.path().join(".journal-cursor-orphan"), b"old").unwrap();
        symlink(&other, dir.path().join(CURSOR_FILE)).unwrap();
        assert!(cursor.load().is_err());
        cursor.clear().unwrap();
        assert!(!dir.path().join(".journal-cursor-orphan").exists());
        assert_eq!(fs::read(other).unwrap(), b"unchanged");
    }

    #[test]
    fn policy_marker_distinguishes_restart_and_policy_change() {
        let dir = directory();
        let scope = scope(1);
        let cursor = JournalCursor::new(dir.path(), scope.clone()).unwrap();
        let initial = LogsPolicy::default();
        assert_eq!(cursor.policy_matches(&initial).unwrap(), None);
        cursor.save_policy(&initial).unwrap();
        assert_eq!(cursor.policy_matches(&initial).unwrap(), Some(true));
        let changed = LogsPolicy {
            include_user_sessions: true,
            ..initial.clone()
        };
        assert_eq!(cursor.policy_matches(&changed).unwrap(), Some(false));
        drop(cursor);
        let reopened = JournalCursor::new(dir.path(), scope).unwrap();
        assert_eq!(reopened.policy_matches(&initial).unwrap(), Some(true));
        assert!(
            JournalCursor::new(dir.path(), self::scope(2))
                .unwrap()
                .policy_matches(&initial)
                .is_err()
        );
        reopened.clear().unwrap();
        assert_eq!(reopened.policy_matches(&initial).unwrap(), None);
    }

    #[test]
    fn policy_preparation_never_reuses_logs_from_another_policy() {
        let dir = directory();
        let scope = scope(1);
        let spool = Spool::open(&dir.path().join("spool"), 100, &scope).unwrap();
        let cursor = JournalCursor::new(dir.path(), scope).unwrap();
        let old = LogsPolicy::default();
        let new = LogsPolicy {
            include_user_sessions: true,
            ..old.clone()
        };
        cursor.prepare_policy(&spool, &old).unwrap();
        cursor.queue_batch(&spool, 1, b"batch", "s=one").unwrap();
        assert!(cursor.prepare_policy(&spool, &new).is_err());
        assert_eq!(cursor.policy_matches(&old).unwrap(), Some(true));
        assert_eq!(cursor.load().unwrap().as_deref(), Some("s=one"));
        spool
            .discard_signal(super::super::spool::Signal::Logs)
            .unwrap();
        cursor.prepare_policy(&spool, &new).unwrap();
        assert_eq!(cursor.policy_matches(&new).unwrap(), Some(true));
        assert!(cursor.load().unwrap().is_none());
    }

    #[test]
    fn policy_preparation_rejects_queued_logs_without_a_marker() {
        let dir = directory();
        let scope = scope(1);
        let spool = Spool::open(&dir.path().join("spool"), 100, &scope).unwrap();
        let cursor = JournalCursor::new(dir.path(), scope).unwrap();
        spool
            .push(super::super::spool::Signal::Logs, 1, b"old")
            .unwrap();
        assert!(
            cursor
                .prepare_policy(&spool, &LogsPolicy::default())
                .is_err()
        );
        assert_eq!(spool.oldest().unwrap().unwrap().body.as_ref(), b"old");
        assert_eq!(cursor.policy_matches(&LogsPolicy::default()).unwrap(), None);
    }
}

const MAX_JOURNAL_LINE_BYTES: usize = 1024 * 1024;

/// One complete journal line, an oversized line, or a closed stream.
#[derive(Debug, PartialEq, Eq)]
pub enum JournalLine {
    /// A complete line without its newline.
    Complete(Vec<u8>),
    /// A line exceeded the input limit and was discarded.
    Oversized,
    /// The stream ended. Any incomplete trailing line was discarded.
    End,
}

/// Bounded, cancellation-safe line reader for journal JSON output.
pub struct JournalLines<R> {
    input: tokio::io::BufReader<R>,
    buffer: Vec<u8>,
    oversized: bool,
}
impl<R: tokio::io::AsyncRead + Unpin> JournalLines<R> {
    /// Wrap an asynchronous journal output stream.
    pub fn new(input: R) -> Self {
        Self {
            input: tokio::io::BufReader::new(input),
            buffer: Vec::new(),
            oversized: false,
        }
    }

    /// Read one complete line while limiting memory use.
    /// A cancelled call can be retried without losing a partial line.
    ///
    /// # Errors
    /// Returns an error if reading the stream fails.
    pub async fn next_line(&mut self) -> std::io::Result<JournalLine> {
        use tokio::io::AsyncBufReadExt as _;
        loop {
            let available = self.input.fill_buf().await?;
            if available.is_empty() {
                self.buffer.clear();
                self.oversized = false;
                return Ok(JournalLine::End);
            }
            let newline = available.iter().position(|byte| *byte == b'\n');
            let consumed = newline.map_or(available.len(), |index| index + 1);
            let length = newline.unwrap_or(consumed);
            if !self.oversized {
                if self.buffer.len().saturating_add(length) > MAX_JOURNAL_LINE_BYTES {
                    self.buffer.clear();
                    self.oversized = true;
                } else {
                    self.buffer.extend_from_slice(&available[..length]);
                }
            }
            self.input.consume(consumed);
            if newline.is_some() {
                if std::mem::take(&mut self.oversized) {
                    return Ok(JournalLine::Oversized);
                }
                return Ok(JournalLine::Complete(std::mem::take(&mut self.buffer)));
            }
        }
    }
}

/// Decode one complete JSON line and apply policy before returning a cursor.
/// Invalid UTF-8 in string fields is replaced. Malformed or filtered records
/// are ignored, and a record without a usable cursor is not returned.
#[must_use]
pub fn parse_line(line: &[u8], policy: &LogsPolicy) -> Option<(String, LogRecord)> {
    if line.len() > MAX_JOURNAL_LINE_BYTES {
        return None;
    }
    let text = String::from_utf8_lossy(line);
    let value: JsonValue = serde_json::from_str(&text).ok()?;
    let cursor = value.get("__CURSOR")?.as_str()?;
    if !valid_cursor(cursor) {
        return None;
    }
    Some((cursor.to_owned(), map_record(&value, policy)?))
}

#[cfg(test)]
mod line_tests {
    use super::*;
    use tokio::io::{AsyncWriteExt as _, duplex};

    #[tokio::test]
    async fn reads_partial_lines_and_discards_incomplete_tail() {
        let (mut writer, reader) = duplex(64);
        let task = tokio::spawn(async move {
            writer.write_all(b"one\ntwo\nunfinished").await.unwrap();
        });
        let mut lines = JournalLines::new(reader);
        assert_eq!(
            lines.next_line().await.unwrap(),
            JournalLine::Complete(b"one".to_vec())
        );
        assert_eq!(
            lines.next_line().await.unwrap(),
            JournalLine::Complete(b"two".to_vec())
        );
        assert_eq!(lines.next_line().await.unwrap(), JournalLine::End);
        task.await.unwrap();
    }
    #[tokio::test]
    async fn drains_oversized_lines_and_continues() {
        let (mut writer, reader) = duplex(8192);
        let task = tokio::spawn(async move {
            writer
                .write_all(&vec![b'x'; MAX_JOURNAL_LINE_BYTES + 1])
                .await
                .unwrap();
            writer.write_all(b"\nvalid\n").await.unwrap();
        });
        let mut lines = JournalLines::new(reader);
        assert_eq!(lines.next_line().await.unwrap(), JournalLine::Oversized);
        assert_eq!(
            lines.next_line().await.unwrap(),
            JournalLine::Complete(b"valid".to_vec())
        );
        task.await.unwrap();
    }
    #[tokio::test]
    async fn cancellation_preserves_the_partial_line() {
        let (mut writer, reader) = duplex(64);
        let mut lines = JournalLines::new(reader);
        writer.write_all(b"partial").await.unwrap();
        assert!(
            tokio::time::timeout(std::time::Duration::from_millis(10), lines.next_line())
                .await
                .is_err()
        );
        writer.write_all(b"-end\n").await.unwrap();
        assert_eq!(
            lines.next_line().await.unwrap(),
            JournalLine::Complete(b"partial-end".to_vec())
        );
    }
    #[test]
    fn parses_binary_invalid_utf8_and_rejects_unusable_cursor() {
        let policy = LogsPolicy::default();
        let mut line =
            b"{\"PRIORITY\":\"3\",\"_UID\":\"0\",\"__CURSOR\":\"s=1\",\"MESSAGE\":\"x".to_vec();
        line.push(255);
        line.extend_from_slice(b"y\"}");
        let (cursor, record) = parse_line(&line, &policy).unwrap();
        assert_eq!(cursor, "s=1");
        assert_eq!(
            record.body.unwrap().value,
            Some(Value::StringValue("x�y".to_owned()))
        );
        assert!(parse_line(br#"{"PRIORITY":"3","MESSAGE":"x"}"#, &policy).is_none());
        assert!(parse_line(b"not json", &policy).is_none());
    }
}
