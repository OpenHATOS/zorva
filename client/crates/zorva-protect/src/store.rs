//! Local SQLite persistence for security events, quarantine entries, and custom policy rules.

use std::path::Path;
use std::sync::{Arc, Mutex};

use jiff::Timestamp;
use rusqlite::{Connection, OptionalExtension as _, params};
use thiserror::Error;
use uuid::Uuid;
use zorva_core::deep_scan::HashListPayload;
use zorva_core::protection::{
    AlertSeverity, EventKind, EventPage, PersistenceEntry, PersistenceVector, PolicyRule,
    ProcessContext, QuarantineEntry, RuleAction, RuleKind, SecurityEvent,
};

/// Errors returned by the local SQLite store.
#[derive(Debug, Error)]
pub enum StoreError {
    /// Underlying SQLite error.
    #[error("database error: {0}")]
    Sql(#[from] rusqlite::Error),
    /// Invalid persisted enum or timestamp value.
    #[error("corrupted database record: {0}")]
    CorruptRecord(String),
    /// Internal mutex poisoning error.
    #[error("database lock poisoned")]
    LockPoisoned,
}

/// Thread-safe handle to the local SQLite database.
#[derive(Debug, Clone)]
pub struct Store {
    pub(crate) conn: Arc<Mutex<Connection>>,
}

impl Store {
    /// Loads the locally configured USB reporting policy, if one was saved.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError`] if the database or stored policy cannot be read.
    pub fn load_usb_policy(
        &self,
    ) -> Result<Option<zorva_core::protection::UsbPolicyUpdate>, StoreError> {
        let conn = self.conn.lock().map_err(|_| StoreError::LockPoisoned)?;
        let raw: Option<String> = conn
            .query_row(
                "SELECT config_json FROM usb_policy_config WHERE singleton = 1",
                [],
                |row| row.get(0),
            )
            .optional()?;
        raw.map(|text| {
            serde_json::from_str(&text)
                .map_err(|error| StoreError::CorruptRecord(error.to_string()))
        })
        .transpose()
    }

    /// Saves the local USB reporting policy atomically.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError`] if the policy cannot be serialized or saved.
    pub fn save_usb_policy(
        &self,
        policy: &zorva_core::protection::UsbPolicyUpdate,
    ) -> Result<(), StoreError> {
        let raw = serde_json::to_string(policy)
            .map_err(|error| StoreError::CorruptRecord(error.to_string()))?;
        let conn = self.conn.lock().map_err(|_| StoreError::LockPoisoned)?;
        conn.execute("INSERT INTO usb_policy_config (singleton, config_json) VALUES (1, ?1) ON CONFLICT(singleton) DO UPDATE SET config_json = excluded.config_json", [raw])?;
        Ok(())
    }
    /// Opens or creates the SQLite database at `path` and runs schema initialization.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError`] if the database cannot be opened or migrated.
    pub fn open(path: &Path) -> Result<Self, StoreError> {
        if let Some(parent) = path.parent() {
            let _ = std::fs::create_dir_all(parent);
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                let _ = std::fs::set_permissions(parent, std::fs::Permissions::from_mode(0o700));
            }
        }
        let conn = Connection::open(path)?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600));
        }
        let store = Self {
            conn: Arc::new(Mutex::new(conn)),
        };
        store.init_schema()?;
        Ok(store)
    }

    /// Opens an ephemeral in-memory SQLite database (for unit tests).
    ///
    /// # Errors
    ///
    /// Returns [`StoreError`] if SQLite initialization fails.
    pub fn open_in_memory() -> Result<Self, StoreError> {
        let conn = Connection::open_in_memory()?;
        let store = Self {
            conn: Arc::new(Mutex::new(conn)),
        };
        store.init_schema()?;
        Ok(store)
    }

    /// Reads the embedded agent snapshot, if it has been initialized.
    ///
    /// # Errors
    /// Returns an error if the snapshot cannot be read.
    pub fn agent_snapshot(&self) -> Result<Option<String>, StoreError> {
        let conn = self.conn.lock().map_err(|_| StoreError::LockPoisoned)?;
        Ok(conn
            .query_row(
                "SELECT snapshot FROM agent_state WHERE singleton = 1",
                [],
                |row| row.get(0),
            )
            .optional()?)
    }

    /// Saves the first agent snapshot without replacing an existing device identity.
    ///
    /// # Errors
    /// Returns an error if the snapshot cannot be saved.
    pub fn initialize_agent_snapshot(&self, snapshot: &str) -> Result<(), StoreError> {
        let conn = self.conn.lock().map_err(|_| StoreError::LockPoisoned)?;
        conn.execute(
            "INSERT INTO agent_state (singleton, snapshot) VALUES (1, ?1)
             ON CONFLICT(singleton) DO NOTHING",
            params![snapshot],
        )?;
        Ok(())
    }

    /// Updates the embedded agent snapshot.
    ///
    /// # Errors
    /// Returns an error if the snapshot cannot be saved.
    pub fn save_agent_snapshot(&self, snapshot: &str) -> Result<(), StoreError> {
        let conn = self.conn.lock().map_err(|_| StoreError::LockPoisoned)?;
        let count = conn.execute(
            "UPDATE agent_state SET snapshot = ?1 WHERE singleton = 1",
            params![snapshot],
        )?;
        if count != 1 {
            return Err(StoreError::CorruptRecord(
                "missing agent snapshot".to_owned(),
            ));
        }
        Ok(())
    }

    /// Saves the verified hash list of a server and replaces the last one.
    ///
    /// # Errors
    /// Returns an error if the list cannot be saved.
    pub fn save_signed_hash_list(
        &self,
        server: &str,
        list: &HashListPayload,
    ) -> Result<(), StoreError> {
        let payload = serde_json::to_string(list)
            .map_err(|error| StoreError::CorruptRecord(error.to_string()))?;
        let version = i64::try_from(list.version)
            .map_err(|_| StoreError::CorruptRecord("hash list version".to_owned()))?;
        let conn = self.conn.lock().map_err(|_| StoreError::LockPoisoned)?;
        conn.execute(
            "INSERT INTO signed_hash_list (singleton, server, tenant_id, version, payload)
             VALUES (1, ?1, ?2, ?3, ?4)
             ON CONFLICT(singleton) DO UPDATE SET server = ?1, tenant_id = ?2, version = ?3,
             payload = ?4",
            params![server, list.tenant_id, version, payload],
        )?;
        Ok(())
    }

    /// Returns the tenant and the version of the saved hash list of a server.
    ///
    /// # Errors
    /// Returns an error if the database cannot be read.
    pub fn signed_hash_list_version(
        &self,
        server: &str,
    ) -> Result<Option<(String, u64)>, StoreError> {
        let conn = self.conn.lock().map_err(|_| StoreError::LockPoisoned)?;
        let row: Option<(String, i64)> = conn
            .query_row(
                "SELECT tenant_id, version FROM signed_hash_list WHERE server = ?1",
                params![server],
                |row| Ok((row.get(0)?, row.get(1)?)),
            )
            .optional()?;
        Ok(row.map(|(tenant, version)| (tenant, u64::try_from(version).unwrap_or(0))))
    }

    /// Returns the saved hash list.
    ///
    /// # Errors
    /// Returns an error if the list cannot be read.
    pub fn signed_hash_list(&self) -> Result<Option<HashListPayload>, StoreError> {
        let conn = self.conn.lock().map_err(|_| StoreError::LockPoisoned)?;
        let payload: Option<String> = conn
            .query_row("SELECT payload FROM signed_hash_list", [], |row| row.get(0))
            .optional()?;
        payload
            .map(|json| {
                serde_json::from_str(&json)
                    .map_err(|error| StoreError::CorruptRecord(error.to_string()))
            })
            .transpose()
    }

    /// Deletes the saved hash list.
    ///
    /// # Errors
    /// Returns an error if the database cannot be changed.
    pub fn delete_signed_hash_list(&self) -> Result<(), StoreError> {
        let conn = self.conn.lock().map_err(|_| StoreError::LockPoisoned)?;
        conn.execute("DELETE FROM signed_hash_list", [])?;
        Ok(())
    }

    fn init_schema(&self) -> Result<(), StoreError> {
        let conn = self.conn.lock().map_err(|_| StoreError::LockPoisoned)?;
        conn.execute_batch(crate::deep_scan::SCHEMA)?;
        conn.execute_batch(
            "
            PRAGMA journal_mode = WAL;
            PRAGMA foreign_keys = ON;

            CREATE TABLE IF NOT EXISTS agent_state (
                singleton INTEGER PRIMARY KEY CHECK (singleton = 1),
                snapshot TEXT NOT NULL
            );

            CREATE TABLE IF NOT EXISTS signed_hash_list (
                singleton INTEGER PRIMARY KEY CHECK (singleton = 1), server TEXT NOT NULL,
                tenant_id TEXT NOT NULL, version INTEGER NOT NULL, payload TEXT NOT NULL
            );

            CREATE TABLE IF NOT EXISTS usb_policy_config (
                singleton INTEGER PRIMARY KEY CHECK (singleton = 1), config_json TEXT NOT NULL
            );

            CREATE TABLE IF NOT EXISTS events (
                id TEXT PRIMARY KEY,
                kind TEXT NOT NULL,
                severity TEXT NOT NULL,
                summary TEXT NOT NULL,
                target TEXT NOT NULL,
                rule_name TEXT,
                occurred_at TEXT NOT NULL,
                process_json TEXT,
                mitre_techniques TEXT NOT NULL DEFAULT '[]',
                execution_outcome TEXT,
                file_sha256 TEXT,
                network_src_ip TEXT
            );
            CREATE INDEX IF NOT EXISTS idx_events_occurred_at ON events(occurred_at DESC);

            CREATE TABLE IF NOT EXISTS event_sync_cursors (
                destination TEXT PRIMARY KEY,
                cursor INTEGER NOT NULL CHECK(cursor >= 0)
            );

            CREATE TABLE IF NOT EXISTS quarantine (
                id TEXT PRIMARY KEY,
                original_path TEXT NOT NULL,
                quarantine_path TEXT NOT NULL,
                sha256 TEXT NOT NULL,
                rule_name TEXT NOT NULL,
                file_size INTEGER NOT NULL,
                quarantined_at TEXT NOT NULL
            );

            CREATE TABLE IF NOT EXISTS rules (
                id TEXT PRIMARY KEY,
                kind TEXT NOT NULL,
                value TEXT NOT NULL,
                action TEXT NOT NULL,
                reason TEXT,
                created_at TEXT NOT NULL
            );

            CREATE TABLE IF NOT EXISTS fim_baseline (
                path TEXT PRIMARY KEY,
                sha256 TEXT NOT NULL,
                mode INTEGER NOT NULL,
                uid INTEGER NOT NULL,
                gid INTEGER NOT NULL,
                unhashed_fingerprint TEXT,
                is_directory INTEGER NOT NULL DEFAULT 0
            );

            CREATE TABLE IF NOT EXISTS fim_state (
                singleton INTEGER PRIMARY KEY CHECK (singleton = 1)
            );

            CREATE TABLE IF NOT EXISTS fim_rpm_evidence (
                evidence_id TEXT PRIMARY KEY,
                transaction_id TEXT NOT NULL,
                path_key TEXT NOT NULL,
                record_json TEXT NOT NULL,
                expires_at_unix INTEGER NOT NULL,
                consumed_at TEXT
            );
            CREATE INDEX IF NOT EXISTS idx_fim_rpm_evidence_active
                ON fim_rpm_evidence(consumed_at, expires_at_unix);

            CREATE TABLE IF NOT EXISTS fim_accepted_changes (
                id TEXT PRIMARY KEY,
                transaction_id TEXT NOT NULL,
                package_nevra TEXT NOT NULL,
                path_key TEXT NOT NULL,
                change_kind TEXT NOT NULL,
                evidence_id TEXT NOT NULL,
                accepted_at TEXT NOT NULL
            );
            CREATE INDEX IF NOT EXISTS idx_fim_accepted_changes_at
                ON fim_accepted_changes(accepted_at DESC);

            INSERT OR IGNORE INTO fim_state (singleton)
                SELECT 1 WHERE EXISTS (SELECT 1 FROM fim_baseline);

            CREATE TABLE IF NOT EXISTS persistence_baseline (
                path TEXT PRIMARY KEY,
                vector TEXT NOT NULL,
                sha256 TEXT NOT NULL,
                summary TEXT NOT NULL,
                detected_at TEXT NOT NULL
            );
            ",
        )?;
        Self::migrate_event_schema(&conn)?;
        Self::migrate_fim_schema(&conn)?;
        Ok(())
    }

    fn migrate_event_schema(conn: &Connection) -> Result<(), StoreError> {
        let mut stmt = conn.prepare("PRAGMA table_info(events)")?;
        let has_process_json = stmt
            .query_map([], |row| row.get::<_, String>(1))?
            .collect::<Result<Vec<_>, _>>()?
            .iter()
            .any(|name| name == "process_json");
        if !has_process_json {
            conn.execute("ALTER TABLE events ADD COLUMN process_json TEXT", [])?;
        }
        let has_techniques = stmt
            .query_map([], |row| row.get::<_, String>(1))?
            .collect::<Result<Vec<_>, _>>()?
            .iter()
            .any(|name| name == "mitre_techniques");
        if !has_techniques {
            conn.execute(
                "ALTER TABLE events ADD COLUMN mitre_techniques TEXT NOT NULL DEFAULT '[]'",
                [],
            )?;
        }
        let has_execution_outcome = stmt
            .query_map([], |row| row.get::<_, String>(1))?
            .collect::<Result<Vec<_>, _>>()?
            .iter()
            .any(|name| name == "execution_outcome");
        if !has_execution_outcome {
            conn.execute("ALTER TABLE events ADD COLUMN execution_outcome TEXT", [])?;
        }
        let has_file_sha256 = stmt
            .query_map([], |row| row.get::<_, String>(1))?
            .collect::<Result<Vec<_>, _>>()?
            .iter()
            .any(|name| name == "file_sha256");
        if !has_file_sha256 {
            conn.execute("ALTER TABLE events ADD COLUMN file_sha256 TEXT", [])?;
        }
        let has_network_src_ip = stmt
            .query_map([], |row| row.get::<_, String>(1))?
            .collect::<Result<Vec<_>, _>>()?
            .iter()
            .any(|name| name == "network_src_ip");
        if !has_network_src_ip {
            conn.execute("ALTER TABLE events ADD COLUMN network_src_ip TEXT", [])?;
        }
        Ok(())
    }

    fn migrate_fim_schema(conn: &Connection) -> Result<(), StoreError> {
        let mut fim_columns = conn.prepare("PRAGMA table_info(fim_baseline)")?;
        let columns = fim_columns
            .query_map([], |row| row.get::<_, String>(1))?
            .collect::<Result<Vec<_>, _>>()?;
        if !columns.iter().any(|name| name == "unhashed_fingerprint") {
            conn.execute(
                "ALTER TABLE fim_baseline ADD COLUMN unhashed_fingerprint TEXT",
                [],
            )?;
        }
        if !columns.iter().any(|name| name == "is_directory") {
            conn.execute(
                "ALTER TABLE fim_baseline ADD COLUMN is_directory INTEGER NOT NULL DEFAULT 0",
                [],
            )?;
        }
        Ok(())
    }

    /// Persists a [`SecurityEvent`].
    ///
    /// # Errors
    ///
    /// Returns [`StoreError`] if the insert fails.
    pub fn insert_event(&self, event: &SecurityEvent) -> Result<(), StoreError> {
        let conn = self.conn.lock().map_err(|_| StoreError::LockPoisoned)?;
        insert_event_conn(&conn, event)
    }

    #[expect(
        clippy::too_many_arguments,
        reason = "maps SQLite event columns directly into SecurityEvent"
    )]
    fn decode_event_row(
        id_str: &str,
        kind_str: &str,
        sev_str: &str,
        summary: String,
        target: String,
        rule_name: Option<String>,
        ts_str: &str,
        process_json: Option<&str>,
        techniques_json: Option<&str>,
        outcome_json: Option<&str>,
        file_sha256: Option<String>,
        network_src_ip: Option<String>,
    ) -> Result<SecurityEvent, StoreError> {
        let id = Uuid::parse_str(id_str).map_err(|e| StoreError::CorruptRecord(e.to_string()))?;
        let kind: EventKind =
            serde_json::from_str(kind_str).map_err(|e| StoreError::CorruptRecord(e.to_string()))?;
        let severity: AlertSeverity =
            serde_json::from_str(sev_str).map_err(|e| StoreError::CorruptRecord(e.to_string()))?;
        let occurred_at: Timestamp = ts_str
            .parse()
            .map_err(|e: jiff::Error| StoreError::CorruptRecord(e.to_string()))?;
        let process: Option<ProcessContext> = process_json
            .map(serde_json::from_str)
            .transpose()
            .map_err(|e| StoreError::CorruptRecord(e.to_string()))?;
        let mitre_techniques: Vec<String> = techniques_json
            .map(serde_json::from_str)
            .transpose()
            .map_err(|e| StoreError::CorruptRecord(e.to_string()))?
            .unwrap_or_default();
        let execution_outcome = outcome_json
            .map(serde_json::from_str)
            .transpose()
            .map_err(|e| StoreError::CorruptRecord(e.to_string()))?;
        Ok(SecurityEvent {
            network_src_ip: network_src_ip
                .map(|ip| ip.parse())
                .transpose()
                .map_err(|e: std::net::AddrParseError| StoreError::CorruptRecord(e.to_string()))?,
            execution_outcome,
            file_sha256,
            id,
            kind,
            severity,
            summary,
            target,
            rule_name,
            occurred_at,
            process,
            mitre_techniques,
        })
    }

    /// Returns the most recent security events up to `limit`.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError`] if querying or decoding fails.
    pub fn list_events(&self, limit: usize) -> Result<Vec<SecurityEvent>, StoreError> {
        let conn = self.conn.lock().map_err(|_| StoreError::LockPoisoned)?;
        let limit_i64 = i64::try_from(limit.clamp(1, 1000)).unwrap_or(100);
        let mut stmt = conn.prepare(
            "SELECT id, kind, severity, summary, target, rule_name, occurred_at, process_json, mitre_techniques, execution_outcome, file_sha256, network_src_ip
             FROM events
             ORDER BY occurred_at DESC
             LIMIT ?1",
        )?;
        let rows = stmt.query_map(params![limit_i64], |row| {
            let id_str: String = row.get(0)?;
            let kind_str: String = row.get(1)?;
            let sev_str: String = row.get(2)?;
            let summary: String = row.get(3)?;
            let target: String = row.get(4)?;
            let rule_name: Option<String> = row.get(5)?;
            let ts_str: String = row.get(6)?;
            let process_json: Option<String> = row.get(7)?;
            let techniques_json: Option<String> = row.get(8)?;
            let outcome_json: Option<String> = row.get(9)?;
            let file_sha256: Option<String> = row.get(10)?;
            let network_src_ip: Option<String> = row.get(11)?;
            Ok((
                id_str,
                kind_str,
                sev_str,
                summary,
                target,
                rule_name,
                ts_str,
                process_json,
                techniques_json,
                outcome_json,
                file_sha256,
                network_src_ip,
            ))
        })?;

        let mut out = Vec::new();
        for row in rows {
            let (
                id_str,
                kind_str,
                sev_str,
                summary,
                target,
                rule_name,
                ts_str,
                process_json,
                techniques_json,
                outcome_json,
                file_sha256,
                network_src_ip,
            ) = row?;
            out.push(Self::decode_event_row(
                &id_str,
                &kind_str,
                &sev_str,
                summary,
                target,
                rule_name,
                &ts_str,
                process_json.as_deref(),
                techniques_json.as_deref(),
                outcome_json.as_deref(),
                file_sha256,
                network_src_ip,
            )?);
        }
        Ok(out)
    }

    /// Returns the current maximum insertion sequence (`rowid`) in the `events` table, or `0` if empty.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError`] if querying fails.
    pub fn latest_event_cursor(&self) -> Result<u64, StoreError> {
        let conn = self.conn.lock().map_err(|_| StoreError::LockPoisoned)?;
        let max_rowid: i64 =
            conn.query_row("SELECT COALESCE(MAX(rowid), 0) FROM events", [], |row| {
                row.get(0)
            })?;
        Ok(u64::try_from(max_rowid).unwrap_or(0))
    }

    pub(crate) fn event_sync_cursor(&self, destination: &str) -> Result<u64, StoreError> {
        let conn = self.conn.lock().map_err(|_| StoreError::LockPoisoned)?;
        let cursor = conn
            .query_row(
                "SELECT cursor FROM event_sync_cursors WHERE destination = ?1",
                [destination],
                |row| row.get::<_, i64>(0),
            )
            .optional()?;
        u64::try_from(cursor.unwrap_or(0))
            .map_err(|_| StoreError::CorruptRecord("negative protection cursor".to_owned()))
    }

    pub(crate) fn acknowledge_events(
        &self,
        destination: &str,
        cursor: u64,
    ) -> Result<(), StoreError> {
        let conn = self.conn.lock().map_err(|_| StoreError::LockPoisoned)?;
        let cursor = i64::try_from(cursor)
            .map_err(|_| StoreError::CorruptRecord("protection cursor exceeds range".to_owned()))?;
        conn.execute(
            "INSERT INTO event_sync_cursors (destination, cursor) VALUES (?1, ?2)
             ON CONFLICT(destination) DO UPDATE SET cursor = max(cursor, excluded.cursor)",
            params![destination, cursor],
        )?;
        Ok(())
    }

    /// Returns security events inserted strictly after `after_seq`, ordered by insertion (`rowid ASC`).
    ///
    /// # Errors
    ///
    /// Returns [`StoreError`] if querying or decoding fails.
    pub fn list_events_after(&self, after_seq: u64, limit: usize) -> Result<EventPage, StoreError> {
        let conn = self.conn.lock().map_err(|_| StoreError::LockPoisoned)?;
        let after_i64 = i64::try_from(after_seq).unwrap_or(i64::MAX);
        let limit_i64 = i64::try_from(limit.clamp(1, 1000)).unwrap_or(100);
        let mut stmt = conn.prepare(
            "SELECT rowid, id, kind, severity, summary, target, rule_name, occurred_at, process_json, mitre_techniques, execution_outcome, file_sha256, network_src_ip
             FROM events
             WHERE rowid > ?1
             ORDER BY rowid ASC
             LIMIT ?2",
        )?;
        let rows = stmt.query_map(params![after_i64, limit_i64], |row| {
            let seq: i64 = row.get(0)?;
            let id_str: String = row.get(1)?;
            let kind_str: String = row.get(2)?;
            let sev_str: String = row.get(3)?;
            let summary: String = row.get(4)?;
            let target: String = row.get(5)?;
            let rule_name: Option<String> = row.get(6)?;
            let ts_str: String = row.get(7)?;
            let process_json: Option<String> = row.get(8)?;
            let techniques_json: Option<String> = row.get(9)?;
            let outcome_json: Option<String> = row.get(10)?;
            let file_sha256: Option<String> = row.get(11)?;
            let network_src_ip: Option<String> = row.get(12)?;
            Ok((
                seq,
                id_str,
                kind_str,
                sev_str,
                summary,
                target,
                rule_name,
                ts_str,
                process_json,
                techniques_json,
                outcome_json,
                file_sha256,
                network_src_ip,
            ))
        })?;

        let mut events = Vec::new();
        let mut next_cursor = after_seq;
        for row in rows {
            let (
                seq,
                id_str,
                kind_str,
                sev_str,
                summary,
                target,
                rule_name,
                ts_str,
                process_json,
                techniques_json,
                outcome_json,
                file_sha256,
                network_src_ip,
            ) = row?;
            let seq_u64 = u64::try_from(seq).unwrap_or(next_cursor);
            next_cursor = next_cursor.max(seq_u64);
            events.push(Self::decode_event_row(
                &id_str,
                &kind_str,
                &sev_str,
                summary,
                target,
                rule_name,
                &ts_str,
                process_json.as_deref(),
                techniques_json.as_deref(),
                outcome_json.as_deref(),
                file_sha256,
                network_src_ip,
            )?);
        }
        Ok(EventPage {
            events,
            next_cursor,
        })
    }

    /// Persists a [`QuarantineEntry`].
    ///
    /// # Errors
    ///
    /// Returns [`StoreError`] if the insert fails.
    pub fn insert_quarantine(&self, entry: &QuarantineEntry) -> Result<(), StoreError> {
        let conn = self.conn.lock().map_err(|_| StoreError::LockPoisoned)?;
        let size_i64 = i64::try_from(entry.file_size).unwrap_or(i64::MAX);
        conn.execute(
            "INSERT INTO quarantine (id, original_path, quarantine_path, sha256, rule_name, file_size, quarantined_at)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
            params![
                entry.id.to_string(),
                entry.original_path,
                entry.quarantine_path,
                entry.sha256,
                entry.rule_name,
                size_i64,
                entry.quarantined_at.to_string(),
            ],
        )?;
        crate::deep_scan::queue_quarantined(&conn, entry)?;
        Ok(())
    }

    /// Counts files held in quarantine without loading their paths or other metadata.
    ///
    /// # Errors
    /// Returns an error if the count cannot be read.
    pub fn quarantined_count(&self) -> Result<usize, StoreError> {
        let conn = self.conn.lock().map_err(|_| StoreError::LockPoisoned)?;
        let count: i64 = conn.query_row("SELECT COUNT(*) FROM quarantine", [], |row| row.get(0))?;
        usize::try_from(count).map_err(|error| StoreError::CorruptRecord(error.to_string()))
    }

    /// Lists all quarantine records ordered newest first.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError`] if querying fails.
    pub fn list_quarantine(&self) -> Result<Vec<QuarantineEntry>, StoreError> {
        let conn = self.conn.lock().map_err(|_| StoreError::LockPoisoned)?;
        let mut stmt = conn.prepare(
            "SELECT id, original_path, quarantine_path, sha256, rule_name, file_size, quarantined_at
             FROM quarantine
             ORDER BY quarantined_at DESC",
        )?;
        let rows = stmt.query_map([], |row| {
            let id_str: String = row.get(0)?;
            let original_path: String = row.get(1)?;
            let quarantine_path: String = row.get(2)?;
            let sha256: String = row.get(3)?;
            let rule_name: String = row.get(4)?;
            let file_size: i64 = row.get(5)?;
            let ts_str: String = row.get(6)?;
            Ok((
                id_str,
                original_path,
                quarantine_path,
                sha256,
                rule_name,
                file_size,
                ts_str,
            ))
        })?;

        let mut out = Vec::new();
        for row in rows {
            let (id_str, original_path, quarantine_path, sha256, rule_name, file_size, ts_str) =
                row?;
            let id =
                Uuid::parse_str(&id_str).map_err(|e| StoreError::CorruptRecord(e.to_string()))?;
            let quarantined_at: Timestamp = ts_str
                .parse()
                .map_err(|e: jiff::Error| StoreError::CorruptRecord(e.to_string()))?;
            out.push(QuarantineEntry {
                id,
                original_path,
                quarantine_path,
                sha256,
                rule_name,
                file_size: u64::try_from(file_size).unwrap_or(0),
                quarantined_at,
            });
        }
        Ok(out)
    }

    /// Retrieves a single quarantine entry by ID.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError`] if querying fails.
    pub fn get_quarantine(&self, id: Uuid) -> Result<Option<QuarantineEntry>, StoreError> {
        let entries = self.list_quarantine()?;
        Ok(entries.into_iter().find(|e| e.id == id))
    }

    /// Deletes a quarantine record by ID. Returns `true` if a row was removed.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError`] if deletion fails.
    pub fn delete_quarantine(&self, id: Uuid) -> Result<bool, StoreError> {
        let conn = self.conn.lock().map_err(|_| StoreError::LockPoisoned)?;
        let affected = conn.execute(
            "DELETE FROM quarantine WHERE id = ?1",
            params![id.to_string()],
        )?;
        Ok(affected > 0)
    }

    /// Persists a custom [`PolicyRule`].
    ///
    /// # Errors
    ///
    /// Returns [`StoreError`] if insertion fails.
    pub fn insert_rule(&self, rule: &PolicyRule) -> Result<(), StoreError> {
        let conn = self.conn.lock().map_err(|_| StoreError::LockPoisoned)?;
        let kind = serde_json::to_string(&rule.kind)
            .map_err(|e| StoreError::CorruptRecord(e.to_string()))?;
        let action = serde_json::to_string(&rule.action)
            .map_err(|e| StoreError::CorruptRecord(e.to_string()))?;
        conn.execute(
            "INSERT INTO rules (id, kind, value, action, reason, created_at)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
            params![
                rule.id.to_string(),
                kind,
                rule.value,
                action,
                rule.reason,
                rule.created_at.to_string(),
            ],
        )?;
        Ok(())
    }

    /// Lists all custom policy rules ordered newest first.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError`] if querying fails.
    pub fn list_rules(&self) -> Result<Vec<PolicyRule>, StoreError> {
        let conn = self.conn.lock().map_err(|_| StoreError::LockPoisoned)?;
        let mut stmt = conn.prepare(
            "SELECT id, kind, value, action, reason, created_at
             FROM rules
             ORDER BY created_at DESC",
        )?;
        let rows = stmt.query_map([], |row| {
            let id_str: String = row.get(0)?;
            let kind_str: String = row.get(1)?;
            let value: String = row.get(2)?;
            let action_str: String = row.get(3)?;
            let reason: Option<String> = row.get(4)?;
            let ts_str: String = row.get(5)?;
            Ok((id_str, kind_str, value, action_str, reason, ts_str))
        })?;

        let mut out = Vec::new();
        for row in rows {
            let (id_str, kind_str, value, action_str, reason, ts_str) = row?;
            let id =
                Uuid::parse_str(&id_str).map_err(|e| StoreError::CorruptRecord(e.to_string()))?;
            let kind: RuleKind = serde_json::from_str(&kind_str)
                .map_err(|e| StoreError::CorruptRecord(e.to_string()))?;
            let action: RuleAction = serde_json::from_str(&action_str)
                .map_err(|e| StoreError::CorruptRecord(e.to_string()))?;
            let created_at: Timestamp = ts_str
                .parse()
                .map_err(|e: jiff::Error| StoreError::CorruptRecord(e.to_string()))?;
            out.push(PolicyRule {
                id,
                kind,
                value,
                action,
                reason,
                created_at,
            });
        }
        Ok(out)
    }

    /// Deletes a custom policy rule by ID. Returns `true` if removed.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError`] if deletion fails.
    pub fn delete_rule(&self, id: Uuid) -> Result<bool, StoreError> {
        let conn = self.conn.lock().map_err(|_| StoreError::LockPoisoned)?;
        let affected = conn.execute("DELETE FROM rules WHERE id = ?1", params![id.to_string()])?;
        Ok(affected > 0)
    }

    /// Lists all persisted Linux persistence baseline entries ordered by path.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError`] if querying or decoding fails.
    pub fn list_persistence_baseline(&self) -> Result<Vec<PersistenceEntry>, StoreError> {
        let conn = self.conn.lock().map_err(|_| StoreError::LockPoisoned)?;
        let mut stmt = conn.prepare(
            "SELECT vector, path, sha256, summary, detected_at
             FROM persistence_baseline
             ORDER BY path ASC",
        )?;
        let rows = stmt.query_map([], |row| {
            let vector_raw: String = row.get(0)?;
            let path: String = row.get(1)?;
            let sha256: String = row.get(2)?;
            let summary: String = row.get(3)?;
            let detected_at_raw: String = row.get(4)?;
            Ok((vector_raw, path, sha256, summary, detected_at_raw))
        })?;

        let mut entries = Vec::new();
        for row in rows {
            let (vector_raw, path, sha256, summary, detected_at_raw) = row?;
            let vector = parse_persistence_vector(&vector_raw)?;
            let detected_at = detected_at_raw
                .parse()
                .map_err(|err| StoreError::CorruptRecord(format!("detected_at: {err}")))?;
            entries.push(PersistenceEntry {
                vector,
                path,
                sha256,
                summary,
                detected_at,
            });
        }
        Ok(entries)
    }

    /// Loads the file integrity baseline.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError`] if the query fails.
    pub fn load_fim_baseline(&self) -> Result<crate::fim::FimBaseline, StoreError> {
        let conn = self.conn.lock().map_err(|_| StoreError::LockPoisoned)?;
        let mut stmt = conn.prepare(
            "SELECT path, sha256, mode, uid, gid, unhashed_fingerprint, is_directory
             FROM fim_baseline
             ORDER BY path ASC",
        )?;
        let rows = stmt.query_map([], |row| {
            Ok((
                row.get::<_, String>(0)?,
                crate::fim::FimMetadata {
                    sha256: row.get(1)?,
                    is_directory: row.get(6)?,
                    unhashed_fingerprint: row.get(5)?,
                    mode: u32::try_from(row.get::<_, i64>(2)?).unwrap_or(0),
                    uid: u32::try_from(row.get::<_, i64>(3)?).unwrap_or(0),
                    gid: u32::try_from(row.get::<_, i64>(4)?).unwrap_or(0),
                },
            ))
        })?;
        let mut baseline = crate::fim::FimBaseline::new();
        for row in rows {
            let (path, metadata) = row?;
            baseline.insert(path, metadata);
        }
        Ok(baseline)
    }

    /// Returns whether a file integrity baseline has been recorded, including an empty one.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError`] if the query fails.
    pub fn fim_baseline_initialized(&self) -> Result<bool, StoreError> {
        let conn = self.conn.lock().map_err(|_| StoreError::LockPoisoned)?;
        Ok(conn.query_row(
            "SELECT EXISTS (SELECT 1 FROM fim_state WHERE singleton = 1)",
            [],
            |row| row.get(0),
        )?)
    }

    /// Replaces the file integrity baseline in one transaction.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError`] if the update fails.
    pub fn replace_fim_baseline(
        &self,
        baseline: &crate::fim::FimBaseline,
    ) -> Result<(), StoreError> {
        self.commit_fim_audit(&[], baseline)
    }

    /// Atomically records file integrity events and the baseline they describe.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError`] if any event or baseline update fails.
    pub fn commit_fim_audit(
        &self,
        events: &[SecurityEvent],
        baseline: &crate::fim::FimBaseline,
    ) -> Result<(), StoreError> {
        self.commit_fim_audit_with_evidence(events, &[], &[], baseline)
    }

    /// Inserts per-file RPM transaction evidence records, ignoring duplicate `evidence_id` values.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError`] if encoding or SQLite insertion fails.
    pub fn insert_rpm_evidence(
        &self,
        records: &[crate::fim_rpm::RpmFileEvidence],
    ) -> Result<usize, StoreError> {
        let mut conn = self.conn.lock().map_err(|_| StoreError::LockPoisoned)?;
        let tx = conn.transaction()?;
        let mut inserted = 0_usize;
        {
            let mut stmt = tx.prepare(
                "INSERT OR IGNORE INTO fim_rpm_evidence
                    (evidence_id, transaction_id, path_key, record_json, expires_at_unix, consumed_at)
                 VALUES (?1, ?2, ?3, ?4, ?5, NULL)",
            )?;
            for record in records {
                let raw = serde_json::to_string(record)
                    .map_err(|e| StoreError::CorruptRecord(e.to_string()))?;
                inserted += stmt.execute((
                    &record.evidence_id,
                    &record.transaction_id,
                    &record.path_key,
                    &raw,
                    record.expires_at_unix,
                ))?;
            }
        }
        tx.commit()?;
        Ok(inserted)
    }

    /// Loads unconsumed, unexpired RPM transaction evidence records in deterministic order.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError`] if querying or decoding stored records fails.
    pub fn load_active_rpm_evidence(
        &self,
        now_unix: i64,
    ) -> Result<Vec<crate::fim_rpm::RpmFileEvidence>, StoreError> {
        let conn = self.conn.lock().map_err(|_| StoreError::LockPoisoned)?;
        let mut stmt = conn.prepare(
            "SELECT record_json FROM fim_rpm_evidence
             WHERE consumed_at IS NULL AND expires_at_unix > ?1
             ORDER BY rowid ASC",
        )?;
        let mut records = Vec::new();
        let rows = stmt.query_map([now_unix], |row| row.get::<_, String>(0))?;
        for row in rows {
            records.push(
                serde_json::from_str(&row?)
                    .map_err(|e| StoreError::CorruptRecord(e.to_string()))?,
            );
        }
        Ok(records)
    }

    /// Deletes expired unconsumed RPM transaction evidence records.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError`] if cleanup fails.
    pub fn purge_expired_rpm_evidence(&self, now_unix: i64) -> Result<usize, StoreError> {
        let conn = self.conn.lock().map_err(|_| StoreError::LockPoisoned)?;
        Ok(conn.execute(
            "DELETE FROM fim_rpm_evidence WHERE consumed_at IS NULL AND expires_at_unix <= ?1",
            [now_unix],
        )?)
    }

    /// Lists accepted RPM file changes retained for local audit (newest first).
    ///
    /// # Errors
    ///
    /// Returns [`StoreError`] if querying or decoding records fails.
    pub fn list_fim_accepted_changes(
        &self,
        limit: usize,
    ) -> Result<Vec<crate::fim_rpm::FimAcceptedChange>, StoreError> {
        let conn = self.conn.lock().map_err(|_| StoreError::LockPoisoned)?;
        let limit_i64 = i64::try_from(limit).unwrap_or(i64::MAX);
        let mut stmt = conn.prepare(
            "SELECT id, transaction_id, package_nevra, path_key, change_kind, evidence_id, accepted_at
             FROM fim_accepted_changes
             ORDER BY accepted_at DESC, rowid DESC
             LIMIT ?1",
        )?;
        let rows = stmt.query_map([limit_i64], |row| {
            let kind_str: String = row.get(4)?;
            let change_kind: crate::fim::FimChangeKind =
                serde_json::from_str(&kind_str).map_err(|err| {
                    rusqlite::Error::FromSqlConversionFailure(
                        4,
                        rusqlite::types::Type::Text,
                        Box::new(err),
                    )
                })?;
            Ok(crate::fim_rpm::FimAcceptedChange {
                id: row.get(0)?,
                transaction_id: row.get(1)?,
                package_nevra: row.get(2)?,
                path_key: row.get(3)?,
                change_kind,
                evidence_id: row.get(5)?,
                accepted_at: row.get(6)?,
            })
        })?;
        rows.collect::<Result<Vec<_>, _>>()
            .map_err(StoreError::from)
    }

    /// Atomically commits FIM alerts, accepted-change audit rows, single-use evidence
    /// consumption, and the next baseline in one SQLite transaction (RFC-0006-R7, R12).
    ///
    /// # Errors
    ///
    /// Returns [`StoreError`] if any insert, evidence consumption, or baseline write fails,
    /// rolling back the entire transaction.
    pub fn commit_fim_audit_with_evidence(
        &self,
        events: &[SecurityEvent],
        accepted: &[crate::fim_rpm::FimAcceptedChange],
        consumed_evidence_ids: &[String],
        baseline: &crate::fim::FimBaseline,
    ) -> Result<(), StoreError> {
        let mut conn = self.conn.lock().map_err(|_| StoreError::LockPoisoned)?;
        let tx = conn.transaction()?;
        for event in events {
            insert_event_conn(&tx, event)?;
        }
        let consumed_at = Timestamp::now().to_string();
        for evidence_id in consumed_evidence_ids {
            let updated = tx.execute(
                "UPDATE fim_rpm_evidence SET consumed_at = ?1 WHERE evidence_id = ?2 AND consumed_at IS NULL",
                (&consumed_at, evidence_id),
            )?;
            if updated != 1 {
                return Err(StoreError::Sql(rusqlite::Error::StatementChangedRows(
                    updated,
                )));
            }
        }
        {
            let mut accepted_stmt = tx.prepare(
                "INSERT INTO fim_accepted_changes
                    (id, transaction_id, package_nevra, path_key, change_kind, evidence_id, accepted_at)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
            )?;
            for row in accepted {
                let kind_json = serde_json::to_string(&row.change_kind)
                    .map_err(|e| StoreError::CorruptRecord(e.to_string()))?;
                accepted_stmt.execute((
                    &row.id,
                    &row.transaction_id,
                    &row.package_nevra,
                    &row.path_key,
                    &kind_json,
                    &row.evidence_id,
                    &row.accepted_at,
                ))?;
            }
        }
        tx.execute("DELETE FROM fim_baseline", [])?;
        tx.execute("INSERT OR IGNORE INTO fim_state (singleton) VALUES (1)", [])?;
        {
            let mut stmt = tx.prepare(
                "INSERT INTO fim_baseline (path, sha256, mode, uid, gid, unhashed_fingerprint, is_directory)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
            )?;
            for (path, metadata) in baseline {
                stmt.execute((
                    path,
                    &metadata.sha256,
                    i64::from(metadata.mode),
                    i64::from(metadata.uid),
                    i64::from(metadata.gid),
                    &metadata.unhashed_fingerprint,
                    metadata.is_directory,
                ))?;
            }
        }
        tx.commit()?;
        Ok(())
    }

    /// Atomically replaces the stored Linux persistence baseline with `entries`.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError`] if the SQLite transaction fails.
    pub fn replace_persistence_baseline(
        &self,
        entries: &[PersistenceEntry],
    ) -> Result<(), StoreError> {
        let mut conn = self.conn.lock().map_err(|_| StoreError::LockPoisoned)?;
        let tx = conn.transaction()?;
        replace_persistence_baseline_conn(&tx, entries)?;
        tx.commit()?;
        Ok(())
    }

    /// Atomically persists persistence `events` and updates the `persistence_baseline` table
    /// in a single SQLite transaction so a failed event insert never advances the baseline.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError`] if inserting any event or updating the baseline fails.
    pub fn commit_persistence_audit(
        &self,
        events: &[SecurityEvent],
        baseline: &[PersistenceEntry],
    ) -> Result<(), StoreError> {
        let mut conn = self.conn.lock().map_err(|_| StoreError::LockPoisoned)?;
        let tx = conn.transaction()?;
        for event in events {
            insert_event_conn(&tx, event)?;
        }
        replace_persistence_baseline_conn(&tx, baseline)?;
        tx.commit()?;
        Ok(())
    }
}

fn insert_event_conn(conn: &Connection, event: &SecurityEvent) -> Result<(), StoreError> {
    let kind =
        serde_json::to_string(&event.kind).map_err(|e| StoreError::CorruptRecord(e.to_string()))?;
    let severity = serde_json::to_string(&event.severity)
        .map_err(|e| StoreError::CorruptRecord(e.to_string()))?;
    let process_json = event
        .process
        .as_ref()
        .map(serde_json::to_string)
        .transpose()
        .map_err(|e| StoreError::CorruptRecord(e.to_string()))?;
    let techniques_json = serde_json::to_string(&event.mitre_techniques)
        .map_err(|e| StoreError::CorruptRecord(e.to_string()))?;
    let outcome_json = event
        .execution_outcome
        .as_ref()
        .map(serde_json::to_string)
        .transpose()
        .map_err(|e| StoreError::CorruptRecord(e.to_string()))?;
    conn.execute(
        "INSERT INTO events (id, kind, severity, summary, target, rule_name, occurred_at, process_json, mitre_techniques, execution_outcome, file_sha256, network_src_ip)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12)",
        params![
            event.id.to_string(),
            kind,
            severity,
            event.summary,
            event.target,
            event.rule_name,
            event.occurred_at.to_string(),
            process_json,
            techniques_json,
            outcome_json,
            event.file_sha256,
            event.network_src_ip.map(|ip| ip.to_string()),
        ],
    )?;
    Ok(())
}

fn replace_persistence_baseline_conn(
    conn: &Connection,
    entries: &[PersistenceEntry],
) -> Result<(), StoreError> {
    conn.execute("DELETE FROM persistence_baseline", [])?;
    let mut stmt = conn.prepare(
        "INSERT INTO persistence_baseline (path, vector, sha256, summary, detected_at)
         VALUES (?1, ?2, ?3, ?4, ?5)",
    )?;
    for entry in entries {
        stmt.execute(params![
            entry.path,
            entry.vector.to_string(),
            entry.sha256,
            entry.summary,
            entry.detected_at.to_string(),
        ])?;
    }
    Ok(())
}

fn parse_persistence_vector(raw: &str) -> Result<PersistenceVector, StoreError> {
    match raw {
        "systemd_unit" => Ok(PersistenceVector::SystemdUnit),
        "user_autostart" => Ok(PersistenceVector::UserAutostart),
        "cron_job" => Ok(PersistenceVector::CronJob),
        "ld_preload" => Ok(PersistenceVector::LdPreload),
        "ssh_authorized_key" => Ok(PersistenceVector::SshAuthorizedKey),
        "shell_profile" => Ok(PersistenceVector::ShellProfile),
        other => Err(StoreError::CorruptRecord(format!(
            "unknown persistence vector: {other}"
        ))),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn usb_policy_survives_database_reopen() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("state.db");
        let policy = zorva_core::protection::UsbPolicyUpdate {
            mode: "allowlist".into(),
            allowlist: vec!["1234:5678".into()],
            ..Default::default()
        };
        let store = Store::open(&path).unwrap();
        store.save_usb_policy(&policy).unwrap();
        drop(store);
        let reopened = Store::open(&path).unwrap();
        assert_eq!(reopened.load_usb_policy().unwrap(), Some(policy));
    }

    #[test]
    fn fim_baseline_round_trips_and_replaces() {
        let store = Store::open_in_memory().expect("in-memory sqlite");
        assert!(!store.fim_baseline_initialized().unwrap());
        store
            .replace_fim_baseline(&crate::fim::FimBaseline::new())
            .unwrap();
        assert!(store.fim_baseline_initialized().unwrap());
        let mut baseline = crate::fim::FimBaseline::new();
        baseline.insert(
            "/etc/sudoers.d/example".to_owned(),
            crate::fim::FimMetadata {
                sha256: "aa".repeat(32),
                is_directory: false,
                unhashed_fingerprint: Some("8388609:1:2:3:4".into()),
                mode: 0o440,
                uid: 0,
                gid: 0,
            },
        );
        baseline.insert(
            "/etc/sudoers.d".to_owned(),
            crate::fim::FimMetadata {
                sha256: String::new(),
                is_directory: true,
                unhashed_fingerprint: None,
                mode: 0o750,
                uid: 0,
                gid: 0,
            },
        );
        store
            .replace_fim_baseline(&baseline)
            .expect("save baseline");
        assert_eq!(store.load_fim_baseline().expect("load"), baseline);

        let empty = crate::fim::FimBaseline::new();
        store.replace_fim_baseline(&empty).expect("clear baseline");
        assert_eq!(store.load_fim_baseline().expect("load").len(), 0);
    }

    #[test]
    fn fim_audit_rolls_back_events_and_baseline_on_insert_failure() {
        let store = Store::open_in_memory().unwrap();
        let initial = crate::fim::FimBaseline::new();
        store.replace_fim_baseline(&initial).unwrap();
        let mut updated = initial.clone();
        updated.insert(
            "/etc/example".into(),
            crate::fim::FimMetadata {
                sha256: "abc".into(),
                is_directory: false,
                unhashed_fingerprint: None,
                mode: 0o644,
                uid: 0,
                gid: 0,
            },
        );
        let event = SecurityEvent {
            network_src_ip: None,
            file_sha256: None,
            execution_outcome: None,
            id: Uuid::new_v4(),
            kind: EventKind::IntegrityChanged,
            mitre_techniques: vec![],
            severity: AlertSeverity::High,
            summary: "Added /etc/example".into(),
            target: "/etc/example".into(),
            rule_name: Some("fim".into()),
            occurred_at: Timestamp::now(),
            process: None,
        };
        assert!(
            store
                .commit_fim_audit(&[event.clone(), event.clone()], &updated)
                .is_err()
        );
        assert_eq!(store.load_fim_baseline().unwrap(), initial);
        assert_eq!(store.list_events(10).unwrap().len(), 0);
        store.commit_fim_audit(&[event], &updated).unwrap();
        assert_eq!(store.load_fim_baseline().unwrap(), updated);
        assert_eq!(store.list_events(10).unwrap().len(), 1);
    }

    #[test]
    fn existing_fim_baseline_is_marked_initialized_on_upgrade() {
        let dir = std::env::temp_dir().join(format!("zorva-fim-upgrade-{}", Uuid::new_v4()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("state.db");
        let conn = Connection::open(&path).unwrap();
        conn.execute_batch("CREATE TABLE fim_baseline (path TEXT PRIMARY KEY, sha256 TEXT NOT NULL, mode INTEGER NOT NULL, uid INTEGER NOT NULL, gid INTEGER NOT NULL); INSERT INTO fim_baseline VALUES ('/etc/example', 'abc', 420, 0, 0);").unwrap();
        drop(conn);
        let store = Store::open(&path).unwrap();
        assert!(store.fim_baseline_initialized().unwrap());
        assert!(
            store
                .load_fim_baseline()
                .unwrap()
                .contains_key("/etc/example")
        );
        assert_eq!(
            store.load_fim_baseline().unwrap()["/etc/example"].unhashed_fingerprint,
            None
        );
        assert!(!store.load_fim_baseline().unwrap()["/etc/example"].is_directory);
        drop(store);
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn opens_a_pre_techniques_database_and_migrates_the_column() {
        let path = std::env::temp_dir().join(format!(
            "zorva-store-migrate-{}-{}.db",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map_or(0, |d| d.as_nanos())
        ));
        let _ = std::fs::remove_file(&path);
        {
            let conn = rusqlite::Connection::open(&path).expect("old database");
            conn.execute_batch(
                "CREATE TABLE events (
                    id TEXT PRIMARY KEY,
                    kind TEXT NOT NULL,
                    severity TEXT NOT NULL,
                    summary TEXT NOT NULL,
                    target TEXT NOT NULL,
                    rule_name TEXT,
                    occurred_at TEXT NOT NULL,
                    process_json TEXT
                );",
            )
            .expect("old schema");
            conn.execute(
                "INSERT INTO events (id, kind, severity, summary, target, rule_name, occurred_at, process_json)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)",
                params![
                    Uuid::new_v4().to_string(),
                    "\"network_fqdn_blocked\"",
                    "\"high\"",
                    "old row",
                    "/tmp/old",
                    Option::<String>::None,
                    "2026-12-01T00:00:00Z",
                    Option::<String>::None,
                ],
            )
            .expect("old row");
        }

        let store = Store::open(&path).expect("open and migrate");
        let events = store.list_events(10).expect("list");
        assert_eq!(events.len(), 1);
        assert_eq!(events[0].target, "/tmp/old");
        assert_eq!(events[0].mitre_techniques.len(), 0);
        assert_eq!(events[0].execution_outcome, None);
        assert_eq!(events[0].file_sha256, None);
        assert_eq!(events[0].network_src_ip, None);
        drop(store);
        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn event_details_survive_database_reopen_and_paging() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("state.db");
        let store = Store::open(&path).unwrap();
        let event = SecurityEvent {
            network_src_ip: None,
            file_sha256: Some("ab".repeat(32)),
            execution_outcome: None,
            id: Uuid::new_v4(),
            kind: EventKind::FileMalicious,
            severity: AlertSeverity::High,
            summary: "detected".into(),
            target: "/tmp/sample".into(),
            rule_name: Some("test".into()),
            occurred_at: Timestamp::now(),
            process: None,
            mitre_techniques: vec![],
        };
        store.insert_event(&event).unwrap();
        let mut dns = event.clone();
        dns.id = Uuid::new_v4();
        dns.kind = EventKind::NetworkFqdnBlocked;
        dns.target = "example.invalid".into();
        dns.file_sha256 = None;
        dns.network_src_ip = Some("2001:db8::20".parse().unwrap());
        store.insert_event(&dns).unwrap();
        drop(store);
        let reopened = Store::open(&path).unwrap();
        let recent = reopened.list_events(10).unwrap();
        assert!(recent.contains(&event));
        assert!(recent.contains(&dns));
        let page = reopened.list_events_after(0, 10).unwrap();
        assert_eq!(page.events, vec![event, dns]);
    }

    #[test]
    fn execution_outcome_survives_event_storage_and_pagination() {
        let store = Store::open_in_memory().unwrap();
        for outcome in [
            zorva_core::protection::ExecutionOutcome::Blocked,
            zorva_core::protection::ExecutionOutcome::Audited,
            zorva_core::protection::ExecutionOutcome::Unconfirmed,
        ] {
            let event = SecurityEvent {
                network_src_ip: None,
                file_sha256: None,
                execution_outcome: Some(outcome),
                id: Uuid::new_v4(),
                kind: EventKind::ExecutionBlocked,
                severity: AlertSeverity::High,
                summary: "execution policy".into(),
                target: "/tmp/test".into(),
                rule_name: None,
                occurred_at: Timestamp::now(),
                process: None,
                mitre_techniques: vec![],
            };
            store.insert_event(&event).unwrap();
        }
        let events = store.list_events(10).unwrap();
        let page = store.list_events_after(0, 10).unwrap();
        for outcome in [
            zorva_core::protection::ExecutionOutcome::Blocked,
            zorva_core::protection::ExecutionOutcome::Audited,
            zorva_core::protection::ExecutionOutcome::Unconfirmed,
        ] {
            assert!(
                events
                    .iter()
                    .any(|event| event.execution_outcome == Some(outcome))
            );
            assert!(
                page.events
                    .iter()
                    .any(|event| event.execution_outcome == Some(outcome))
            );
        }
    }

    #[test]
    fn events_quarantine_and_rules_round_trip() {
        let store = Store::open_in_memory().expect("in-memory sqlite");

        let event = SecurityEvent {
            network_src_ip: None,
            file_sha256: None,
            execution_outcome: None,
            id: Uuid::new_v4(),
            kind: EventKind::NetworkFqdnBlocked,
            mitre_techniques: zorva_core::protection::event_techniques(
                EventKind::NetworkFqdnBlocked,
            ),
            severity: AlertSeverity::High,
            summary: "Blocked malicious domain".to_owned(),
            target: "malware.test.invalid".to_owned(),
            rule_name: Some("baseline_feed".to_owned()),
            occurred_at: Timestamp::now(),
            process: None,
        };
        store.insert_event(&event).expect("insert event");
        let events = store.list_events(10).expect("list events");
        assert_eq!(events.len(), 1);
        assert_eq!(events[0].target, "malware.test.invalid");
        assert_eq!(events[0].mitre_techniques, event.mitre_techniques);
        assert_ne!(events[0].mitre_techniques.len(), 0);

        let rule = PolicyRule {
            id: Uuid::new_v4(),
            kind: RuleKind::Fqdn,
            value: "bad.example".to_owned(),
            action: RuleAction::Block,
            reason: Some("test".to_owned()),
            created_at: Timestamp::now(),
        };
        store.insert_rule(&rule).expect("insert rule");
        assert_eq!(store.list_rules().expect("list rules").len(), 1);
        assert!(store.delete_rule(rule.id).expect("delete rule"));
        assert_eq!(store.list_rules().expect("list rules").len(), 0);
    }

    #[test]
    fn list_events_after_drains_by_insertion_order() {
        let store = Store::open_in_memory().expect("in-memory sqlite");
        assert_eq!(store.latest_event_cursor().expect("empty cursor"), 0);

        let ts_same: Timestamp = "2026-12-08T12:00:05Z".parse().expect("timestamp");
        let ts_earlier: Timestamp = "2026-12-08T12:00:01Z".parse().expect("timestamp");

        // Insert 3 events with identical timestamps and 1 inserted later with an earlier occurred_at.
        let timestamps = [ts_same, ts_same, ts_same, ts_earlier];
        for (idx, occurred_at) in timestamps.into_iter().enumerate() {
            let event = SecurityEvent {
                network_src_ip: None,
                file_sha256: None,
                execution_outcome: None,
                id: Uuid::new_v4(),
                kind: EventKind::NetworkFqdnBlocked,
                mitre_techniques: zorva_core::protection::event_techniques(
                    EventKind::NetworkFqdnBlocked,
                ),
                severity: AlertSeverity::High,
                summary: format!("event {idx}"),
                target: format!("host-{idx}.invalid"),
                rule_name: None,
                occurred_at,
                process: None,
            };
            store.insert_event(&event).expect("insert event");
        }

        assert_eq!(store.latest_event_cursor().expect("populated cursor"), 4);

        let page1 = store.list_events_after(0, 2).expect("page 1");
        assert_eq!(page1.events.len(), 2);
        assert_eq!(page1.events[0].summary, "event 0");
        assert_eq!(page1.events[1].summary, "event 1");
        assert_eq!(page1.next_cursor, 2);

        let page2 = store
            .list_events_after(page1.next_cursor, 2)
            .expect("page 2");
        assert_eq!(page2.events.len(), 2);
        assert_eq!(page2.events[0].summary, "event 2");
        assert_eq!(page2.events[1].summary, "event 3");
        assert_eq!(page2.next_cursor, 4);

        let page3 = store
            .list_events_after(page2.next_cursor, 2)
            .expect("page 3");
        assert_eq!(page3.events.len(), 0);
        assert_eq!(page3.next_cursor, 4);
    }

    #[test]
    fn events_process_context_round_trip() {
        let store = Store::open_in_memory().expect("in-memory sqlite");
        let now = Timestamp::now();
        let node = zorva_core::protection::ProcessNode {
            pid: 4242,
            ppid: 1000,
            uid: Some(1000),
            comm: "bash".to_owned(),
            exe: Some("/usr/bin/bash".to_owned()),
            executable_unlinked: Some(true),
            cmdline: Some("bash -i".to_owned()),
            sha256: Some("deadbeef".to_owned()),
            started_at: now,
        };
        let parent = zorva_core::protection::ProcessNode {
            pid: 1000,
            ppid: 1,
            uid: Some(1000),
            comm: "firefox".to_owned(),
            exe: Some("/usr/lib64/firefox/firefox".to_owned()),
            executable_unlinked: None,
            cmdline: None,
            sha256: None,
            started_at: now,
        };
        let ctx = ProcessContext {
            process: node,
            ancestors: vec![parent],
            lineage: "firefox (1000) -> bash (4242)".to_owned(),
            lineage_complete: None,
        };
        let event = SecurityEvent {
            network_src_ip: None,
            file_sha256: None,
            execution_outcome: None,
            id: Uuid::new_v4(),
            kind: EventKind::SuspiciousProcessChain,
            mitre_techniques: zorva_core::protection::event_techniques(
                EventKind::SuspiciousProcessChain,
            ),
            severity: AlertSeverity::Critical,
            summary: "Browser spawned interactive shell".to_owned(),
            target: "/usr/bin/bash".to_owned(),
            rule_name: Some("browser_spawns_shell".to_owned()),
            occurred_at: now,
            process: Some(ctx.clone()),
        };
        store.insert_event(&event).expect("insert process event");

        let listed = store.list_events(10).expect("list events");
        assert_eq!(listed.len(), 1);
        assert_eq!(listed[0].process, Some(ctx.clone()));

        let feed = store.list_events_after(0, 10).expect("list feed");
        assert_eq!(feed.events.len(), 1);
        assert_eq!(feed.events[0].process, Some(ctx));
    }

    #[test]
    fn persistence_baseline_round_trips_and_replaces() {
        let store = Store::open_in_memory().expect("in-memory sqlite");
        let now = Timestamp::now();
        let initial = vec![PersistenceEntry {
            vector: PersistenceVector::UserAutostart,
            path: "/home/alice/.config/autostart/evil.desktop".to_owned(),
            sha256: "abc123".to_owned(),
            summary: "Exec=/tmp/evil".to_owned(),
            detected_at: now,
        }];
        store
            .replace_persistence_baseline(&initial)
            .expect("insert baseline");
        let loaded = store
            .list_persistence_baseline()
            .expect("list persistence baseline");
        assert_eq!(loaded, initial);

        let updated = vec![PersistenceEntry {
            vector: PersistenceVector::LdPreload,
            path: "/etc/ld.so.preload".to_owned(),
            sha256: "def456".to_owned(),
            summary: "/tmp/libhook.so".to_owned(),
            detected_at: now,
        }];
        store
            .replace_persistence_baseline(&updated)
            .expect("replace baseline");
        let reloaded = store
            .list_persistence_baseline()
            .expect("reload persistence baseline");
        assert_eq!(reloaded, updated);

        let audit_event = SecurityEvent {
            network_src_ip: None,
            file_sha256: None,
            execution_outcome: None,
            id: Uuid::new_v4(),
            kind: EventKind::PersistenceChanged,
            mitre_techniques: zorva_core::protection::event_techniques(
                EventKind::PersistenceChanged,
            ),
            severity: AlertSeverity::Critical,
            summary: "Modified ld.so.preload".to_owned(),
            target: "/etc/ld.so.preload".to_owned(),
            rule_name: Some("persistence_ld_preload".to_owned()),
            occurred_at: now,
            process: None,
        };
        let next_baseline = vec![PersistenceEntry {
            vector: PersistenceVector::LdPreload,
            path: "/etc/ld.so.preload".to_owned(),
            sha256: "ghi789".to_owned(),
            summary: "/tmp/libhook2.so".to_owned(),
            detected_at: now,
        }];
        store
            .commit_persistence_audit(&[audit_event], &next_baseline)
            .expect("atomic audit commit");
        assert_eq!(store.list_events(10).expect("events").len(), 1);
        assert_eq!(
            store.list_persistence_baseline().expect("baseline"),
            next_baseline
        );
    }

    #[test]
    fn fim_audit_with_evidence_is_atomic_and_single_use() {
        use crate::fim::{FimBaseline, FimChangeKind, FimMetadata};
        use crate::fim_rpm::{
            FimAcceptedChange, RpmFileAction, RpmFileEvidence, RpmTransactionResult,
        };

        let store = Store::open_in_memory().expect("in-memory sqlite");
        let now = Timestamp::now().as_second();
        let meta = |hex_byte: &str| FimMetadata {
            sha256: hex_byte.repeat(32),
            is_directory: false,
            unhashed_fingerprint: None,
            mode: 0o644,
            uid: 0,
            gid: 0,
        };
        let path = "/etc/ssh/sshd_config";
        store
            .replace_fim_baseline(&FimBaseline::from([(path.to_owned(), meta("11"))]))
            .unwrap();

        let evidence = RpmFileEvidence {
            evidence_id: "ev-atomic-1".to_owned(),
            transaction_id: "tx-atomic-1".to_owned(),
            transaction_result: RpmTransactionResult::Succeeded,
            package_nevra: "openssh-server-9.9p1-1.fc45.x86_64".to_owned(),
            path_key: path.to_owned(),
            action: RpmFileAction::Upgrade,
            before: Some(meta("11")),
            after: Some(meta("22")),
            recorded_at_unix: now - 5,
            expires_at_unix: now + 300,
        };
        assert_eq!(
            store
                .insert_rpm_evidence(std::slice::from_ref(&evidence))
                .unwrap(),
            1
        );
        assert_eq!(store.load_active_rpm_evidence(now).unwrap().len(), 1);

        let accepted = FimAcceptedChange {
            id: Uuid::new_v4().to_string(),
            transaction_id: evidence.transaction_id.clone(),
            package_nevra: evidence.package_nevra.clone(),
            path_key: evidence.path_key.clone(),
            change_kind: FimChangeKind::Modified,
            evidence_id: evidence.evidence_id.clone(),
            accepted_at: Timestamp::now().to_string(),
        };
        let next_baseline = FimBaseline::from([(path.to_owned(), meta("22"))]);
        store
            .commit_fim_audit_with_evidence(
                &[],
                std::slice::from_ref(&accepted),
                std::slice::from_ref(&evidence.evidence_id),
                &next_baseline,
            )
            .unwrap();
        assert_eq!(store.load_active_rpm_evidence(now).unwrap(), Vec::new());
        assert_eq!(
            store.list_fim_accepted_changes(10).unwrap(),
            vec![accepted.clone()]
        );
        assert_eq!(store.load_fim_baseline().unwrap(), next_baseline);

        // Reusing an already-consumed evidence_id must fail and roll back everything.
        let rollback_event = SecurityEvent {
            network_src_ip: None,
            file_sha256: None,
            execution_outcome: None,
            id: Uuid::new_v4(),
            kind: EventKind::IntegrityChanged,
            mitre_techniques: zorva_core::protection::event_techniques(EventKind::IntegrityChanged),
            severity: AlertSeverity::High,
            summary: "Should be rolled back".to_owned(),
            target: path.to_owned(),
            rule_name: Some("fim".to_owned()),
            occurred_at: Timestamp::now(),
            process: None,
        };
        let err = store.commit_fim_audit_with_evidence(
            &[rollback_event],
            &[FimAcceptedChange {
                id: Uuid::new_v4().to_string(),
                ..accepted
            }],
            std::slice::from_ref(&evidence.evidence_id),
            &FimBaseline::from([(path.to_owned(), meta("33"))]),
        );
        assert!(err.is_err(), "re-consuming evidence must fail");
        assert_eq!(store.list_events(10).unwrap(), Vec::new());
        assert_eq!(store.list_fim_accepted_changes(10).unwrap().len(), 1);
        assert_eq!(store.load_fim_baseline().unwrap(), next_baseline);
    }
}
