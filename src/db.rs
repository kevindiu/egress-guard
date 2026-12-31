use crate::allowlist::{AllowlistRule, ImportEntry, RuleAction};
use chrono::Utc;
use rusqlite::{Connection, OptionalExtension, params};
use serde::{Deserialize, Serialize};
use std::path::Path;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use tokio::task::spawn_blocking;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SourceLabel {
    pub id: i64,
    pub cidr: String,
    pub label: String,
    pub note: String,
    pub created_at: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TrafficLog {
    pub id: i64,
    pub timestamp: String,
    pub source_ip: String,
    pub source_name: String,
    pub method: String,
    pub target_host: String,
    pub target_port: i64,
    pub decision: String,
    pub reason: String,
    pub status_code: Option<i64>,
    pub bytes_sent: i64,
    pub bytes_received: i64,
    pub duration_ms: i64,
}

#[derive(Debug, Clone)]
pub struct NewTrafficLog {
    pub source_ip: String,
    pub source_name: String,
    pub method: String,
    pub target_host: String,
    pub target_port: u16,
    pub decision: String,
    pub reason: String,
    pub status_code: Option<u16>,
    pub bytes_sent: u64,
    pub bytes_received: u64,
    pub duration_ms: u64,
}

#[derive(Debug, Clone, Default)]
pub struct LogFilter {
    pub decision: Option<String>,
    pub source: Option<String>,
    pub search: Option<String>,
    pub limit: usize,
    pub before_id: Option<i64>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LogsPage {
    pub items: Vec<TrafficLog>,
    pub total: i64,
    pub has_more: bool,
    pub sources: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Stats {
    pub total_allowed: i64,
    pub total_denied: i64,
    pub total_would_deny: i64,
    pub active_rules: i64,
    pub total_rules: i64,
    pub distinct_sources: i64,
}

#[derive(Debug, Clone)]
pub struct RequestMetricRow {
    pub decision: String,
    pub reason: String,
    pub count: i64,
}

#[derive(Debug, Clone)]
pub struct MetricsSnapshot {
    pub requests: Vec<RequestMetricRow>,
    pub total_bytes_sent: i64,
    pub total_bytes_received: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ImportSummary {
    pub inserted: usize,
    pub skipped: usize,
}

#[derive(Debug)]
pub enum DbError {
    NotFound,
    Conflict(String),
    Sqlite(String),
    Closed,
}

impl std::fmt::Display for DbError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            DbError::NotFound => write!(f, "record not found"),
            DbError::Conflict(msg) => write!(f, "conflict: {msg}"),
            DbError::Sqlite(msg) => write!(f, "database error: {msg}"),
            DbError::Closed => write!(f, "database is closed"),
        }
    }
}

impl std::error::Error for DbError {}

impl From<rusqlite::Error> for DbError {
    fn from(err: rusqlite::Error) -> Self {
        match &err {
            rusqlite::Error::SqliteFailure(f, _)
                if f.code == rusqlite::ErrorCode::ConstraintViolation =>
            {
                DbError::Conflict(err.to_string())
            }
            _ => DbError::Sqlite(err.to_string()),
        }
    }
}

#[derive(Clone)]
pub struct Database {
    conn: Arc<Mutex<Option<Connection>>>,
    retention_rows: usize,
    insert_counter: Arc<AtomicU64>,
}

impl Database {
    pub fn open(path: &Path, retention_rows: usize) -> Result<Self, DbError> {
        if path != Path::new(":memory:")
            && let Some(parent) = path.parent()
            && !parent.as_os_str().is_empty()
            && !parent.exists()
        {
            let _ = std::fs::create_dir_all(parent);
        }

        let mut conn = if path == Path::new(":memory:") {
            Connection::open_in_memory()?
        } else {
            Connection::open(path)?
        };

        // OrbStack / macOS virtiofs safety: avoid WAL (-shm) corruption.
        conn.execute_batch(
            "PRAGMA journal_mode=DELETE;
             PRAGMA busy_timeout=5000;
             PRAGMA foreign_keys=ON;
             PRAGMA synchronous=NORMAL;",
        )?;

        conn.execute_batch(
            "CREATE TABLE IF NOT EXISTS allowlist_rules (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                pattern TEXT NOT NULL,
                client TEXT NOT NULL DEFAULT '*',
                action TEXT NOT NULL DEFAULT 'ALLOW',
                note TEXT NOT NULL DEFAULT '',
                enabled INTEGER NOT NULL DEFAULT 1,
                created_at TEXT NOT NULL,
                updated_at TEXT NOT NULL,
                UNIQUE(client, pattern)
            );

            CREATE TABLE IF NOT EXISTS settings (
                key TEXT PRIMARY KEY,
                value TEXT NOT NULL
            );

            CREATE TABLE IF NOT EXISTS source_labels (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                cidr TEXT NOT NULL UNIQUE,
                label TEXT NOT NULL,
                note TEXT NOT NULL DEFAULT '',
                created_at TEXT NOT NULL
            );

            CREATE TABLE IF NOT EXISTS traffic_logs (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                timestamp TEXT NOT NULL,
                source_ip TEXT NOT NULL,
                source_name TEXT NOT NULL,
                method TEXT NOT NULL,
                target_host TEXT NOT NULL,
                target_port INTEGER NOT NULL,
                decision TEXT NOT NULL,
                reason TEXT NOT NULL,
                status_code INTEGER,
                bytes_sent INTEGER NOT NULL DEFAULT 0,
                bytes_received INTEGER NOT NULL DEFAULT 0,
                duration_ms INTEGER NOT NULL DEFAULT 0
            );

            CREATE INDEX IF NOT EXISTS idx_traffic_logs_decision ON traffic_logs(decision);
            CREATE INDEX IF NOT EXISTS idx_traffic_logs_source ON traffic_logs(source_name);
            CREATE INDEX IF NOT EXISTS idx_traffic_logs_host ON traffic_logs(target_host);",
        )?;

        migrate_allowlist_rules(&mut conn)?;

        Ok(Self {
            conn: Arc::new(Mutex::new(Some(conn))),
            retention_rows,
            insert_counter: Arc::new(AtomicU64::new(0)),
        })
    }

    async fn with_conn<T, F>(&self, f: F) -> Result<T, DbError>
    where
        T: Send + 'static,
        F: FnOnce(&mut Connection) -> Result<T, DbError> + Send + 'static,
    {
        let conn = self.conn.clone();
        spawn_blocking(move || {
            let mut guard = conn
                .lock()
                .map_err(|_| DbError::Sqlite("database mutex poisoned".to_string()))?;
            let c = guard.as_mut().ok_or(DbError::Closed)?;
            f(c)
        })
        .await
        .map_err(|e| DbError::Sqlite(format!("blocking task failed: {e}")))?
    }

    pub async fn health_check(&self) -> Result<(), DbError> {
        self.with_conn(|conn| {
            let _: i64 = conn.query_row("SELECT 1", [], |row| row.get(0))?;
            Ok(())
        })
        .await
    }

    pub async fn journal_mode(&self) -> Result<String, DbError> {
        self.with_conn(|conn| {
            let mode: String = conn.query_row("PRAGMA journal_mode;", [], |row| row.get(0))?;
            Ok(mode)
        })
        .await
    }

    pub async fn list_allowlist(&self) -> Result<Vec<AllowlistRule>, DbError> {
        self.with_conn(|conn| {
            let mut stmt = conn.prepare(
                "SELECT id, pattern, client, action, note, enabled, created_at, updated_at
                 FROM allowlist_rules
                 ORDER BY pattern ASC, client ASC",
            )?;
            let rows = stmt
                .query_map([], row_to_allowlist_rule)?
                .collect::<Result<Vec<_>, _>>()?;
            Ok(rows)
        })
        .await
    }

    pub async fn insert_allowlist(
        &self,
        pattern: String,
        client: String,
        note: String,
        enabled: bool,
    ) -> Result<AllowlistRule, DbError> {
        self.insert_rule(pattern, client, RuleAction::Allow, note, enabled)
            .await
    }

    pub async fn insert_rule(
        &self,
        pattern: String,
        client: String,
        action: RuleAction,
        note: String,
        enabled: bool,
    ) -> Result<AllowlistRule, DbError> {
        let client = canonical_client(&client);
        self.with_conn(move |conn| {
            let now = Utc::now().to_rfc3339();
            conn.execute(
                "INSERT INTO allowlist_rules (pattern, client, action, note, enabled, created_at, updated_at)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
                params![pattern, client, action.as_str(), note, enabled as i64, now, now],
            )?;
            let id = conn.last_insert_rowid();
            let rule = conn.query_row(
                "SELECT id, pattern, client, action, note, enabled, created_at, updated_at
                 FROM allowlist_rules WHERE id = ?1",
                params![id],
                row_to_allowlist_rule,
            )?;
            Ok(rule)
        })
        .await
    }

    pub async fn upsert_allowlist(
        &self,
        pattern: String,
        client: String,
        action: RuleAction,
        note: String,
        enabled: bool,
    ) -> Result<AllowlistRule, DbError> {
        let client = canonical_client(&client);
        self.with_conn(move |conn| {
            let now = Utc::now().to_rfc3339();
            conn.execute(
                "INSERT INTO allowlist_rules (pattern, client, action, note, enabled, created_at, updated_at)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)
                 ON CONFLICT(client, pattern) DO UPDATE SET
                   action = excluded.action,
                   note = CASE WHEN excluded.note != '' THEN excluded.note ELSE allowlist_rules.note END,
                   enabled = excluded.enabled,
                   updated_at = excluded.updated_at",
                params![pattern, client, action.as_str(), note, enabled as i64, now, now],
            )?;
            let rule = conn.query_row(
                "SELECT id, pattern, client, action, note, enabled, created_at, updated_at
                 FROM allowlist_rules WHERE client = ?1 AND pattern = ?2",
                params![client, pattern],
                row_to_allowlist_rule,
            )?;
            Ok(rule)
        })
        .await
    }

    pub async fn record_discovered_domain(
        &self,
        pattern: String,
        note: String,
    ) -> Result<bool, DbError> {
        self.with_conn(move |conn| {
            let now = Utc::now().to_rfc3339();
            let changed = conn.execute(
                "INSERT OR IGNORE INTO allowlist_rules
                 (pattern, client, action, note, enabled, created_at, updated_at)
                 VALUES (?1, '*', 'ALLOW', ?2, 1, ?3, ?4)",
                params![pattern, note, now, now],
            )?;
            Ok(changed > 0)
        })
        .await
    }

    pub async fn update_allowlist(
        &self,
        id: i64,
        pattern: Option<String>,
        client: Option<String>,
        action: Option<RuleAction>,
        note: Option<String>,
        enabled: Option<bool>,
    ) -> Result<AllowlistRule, DbError> {
        let client = client.map(|c| canonical_client(&c));
        self.with_conn(move |conn| {
            let existing: AllowlistRule = conn
                .query_row(
                    "SELECT id, pattern, client, action, note, enabled, created_at, updated_at
                     FROM allowlist_rules WHERE id = ?1",
                    params![id],
                    row_to_allowlist_rule,
                )
                .optional()?
                .ok_or(DbError::NotFound)?;

            let new_pattern = pattern.unwrap_or(existing.pattern);
            let new_client = client.unwrap_or(existing.client);
            let new_action = action.unwrap_or(existing.action);
            let new_note = note.unwrap_or(existing.note);
            let new_enabled = enabled.unwrap_or(existing.enabled);
            let now = Utc::now().to_rfc3339();

            conn.execute(
                "UPDATE allowlist_rules
                 SET pattern = ?1, client = ?2, action = ?3, note = ?4, enabled = ?5, updated_at = ?6
                 WHERE id = ?7",
                params![
                    new_pattern,
                    new_client,
                    new_action.as_str(),
                    new_note,
                    new_enabled as i64,
                    now,
                    id
                ],
            )?;

            let updated = conn.query_row(
                "SELECT id, pattern, client, action, note, enabled, created_at, updated_at
                 FROM allowlist_rules WHERE id = ?1",
                params![id],
                row_to_allowlist_rule,
            )?;
            Ok(updated)
        })
        .await
    }

    pub async fn get_setting(&self, key: String) -> Result<Option<String>, DbError> {
        self.with_conn(move |conn| {
            let val = conn
                .query_row(
                    "SELECT value FROM settings WHERE key = ?1",
                    params![key],
                    |row| row.get::<_, String>(0),
                )
                .optional()?;
            Ok(val)
        })
        .await
    }

    pub async fn set_setting(&self, key: String, value: String) -> Result<(), DbError> {
        self.with_conn(move |conn| {
            conn.execute(
                "INSERT INTO settings (key, value) VALUES (?1, ?2)
                 ON CONFLICT(key) DO UPDATE SET value = excluded.value",
                params![key, value],
            )?;
            Ok(())
        })
        .await
    }

    pub async fn delete_allowlist(&self, id: i64) -> Result<(), DbError> {
        self.with_conn(move |conn| {
            let changed = conn.execute("DELETE FROM allowlist_rules WHERE id = ?1", params![id])?;
            if changed == 0 {
                return Err(DbError::NotFound);
            }
            Ok(())
        })
        .await
    }

    pub async fn import_allowlist(
        &self,
        entries: Vec<ImportEntry>,
    ) -> Result<ImportSummary, DbError> {
        self.with_conn(move |conn| {
            let tx = conn.transaction()?;
            let now = Utc::now().to_rfc3339();
            let mut inserted = 0usize;
            let mut skipped = 0usize;

            for entry in entries {
                let client = canonical_client(&entry.client);
                let changed = tx.execute(
                    "INSERT OR IGNORE INTO allowlist_rules
                     (pattern, client, action, note, enabled, created_at, updated_at)
                     VALUES (?1, ?2, ?3, ?4, 1, ?5, ?6)",
                    params![
                        entry.pattern,
                        client,
                        entry.action.as_str(),
                        entry.note,
                        now,
                        now
                    ],
                )?;
                if changed > 0 {
                    inserted += 1;
                } else {
                    skipped += 1;
                }
            }
            tx.commit()?;
            Ok(ImportSummary { inserted, skipped })
        })
        .await
    }

    pub async fn seed_if_empty(&self, entries: Vec<ImportEntry>) -> Result<usize, DbError> {
        self.with_conn(move |conn| {
            let count: i64 =
                conn.query_row("SELECT COUNT(*) FROM allowlist_rules", [], |row| row.get(0))?;
            if count > 0 {
                return Ok(0);
            }

            let tx = conn.transaction()?;
            let now = Utc::now().to_rfc3339();
            let mut inserted = 0usize;
            for entry in entries {
                let client = canonical_client(&entry.client);
                let changed = tx.execute(
                    "INSERT OR IGNORE INTO allowlist_rules
                     (pattern, client, action, note, enabled, created_at, updated_at)
                     VALUES (?1, ?2, ?3, ?4, 1, ?5, ?6)",
                    params![
                        entry.pattern,
                        client,
                        entry.action.as_str(),
                        entry.note,
                        now,
                        now
                    ],
                )?;
                inserted += changed;
            }
            tx.commit()?;
            Ok(inserted)
        })
        .await
    }

    pub async fn list_source_labels(&self) -> Result<Vec<SourceLabel>, DbError> {
        self.with_conn(|conn| {
            let mut stmt = conn.prepare(
                "SELECT id, cidr, label, note, created_at
                 FROM source_labels
                 ORDER BY label ASC, cidr ASC",
            )?;
            let rows = stmt
                .query_map([], row_to_source_label)?
                .collect::<Result<Vec<_>, _>>()?;
            Ok(rows)
        })
        .await
    }

    pub async fn insert_source_label(
        &self,
        cidr: String,
        label: String,
        note: String,
    ) -> Result<SourceLabel, DbError> {
        self.with_conn(move |conn| {
            let now = Utc::now().to_rfc3339();
            conn.execute(
                "INSERT INTO source_labels (cidr, label, note, created_at)
                 VALUES (?1, ?2, ?3, ?4)",
                params![cidr, label, note, now],
            )?;
            let id = conn.last_insert_rowid();
            let row = conn.query_row(
                "SELECT id, cidr, label, note, created_at
                 FROM source_labels WHERE id = ?1",
                params![id],
                row_to_source_label,
            )?;
            Ok(row)
        })
        .await
    }

    pub async fn delete_source_label(&self, id: i64) -> Result<(), DbError> {
        self.with_conn(move |conn| {
            let changed = conn.execute("DELETE FROM source_labels WHERE id = ?1", params![id])?;
            if changed == 0 {
                return Err(DbError::NotFound);
            }
            Ok(())
        })
        .await
    }

    pub async fn insert_log(&self, entry: NewTrafficLog) -> Result<TrafficLog, DbError> {
        let should_prune = self.retention_rows > 0
            && (self.insert_counter.fetch_add(1, Ordering::Relaxed) + 1).is_multiple_of(100);
        let retention = self.retention_rows;

        self.with_conn(move |conn| {
            let ts = Utc::now().to_rfc3339();
            conn.execute(
                "INSERT INTO traffic_logs
                 (timestamp, source_ip, source_name, method, target_host, target_port,
                  decision, reason, status_code, bytes_sent, bytes_received, duration_ms)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12)",
                params![
                    ts,
                    entry.source_ip,
                    entry.source_name,
                    entry.method,
                    entry.target_host,
                    entry.target_port as i64,
                    entry.decision,
                    entry.reason,
                    entry.status_code.map(|c| c as i64),
                    entry.bytes_sent as i64,
                    entry.bytes_received as i64,
                    entry.duration_ms as i64,
                ],
            )?;
            let id = conn.last_insert_rowid();

            if should_prune {
                let _ = prune_logs_sync(conn, retention);
            }

            let log = TrafficLog {
                id,
                timestamp: ts,
                source_ip: entry.source_ip,
                source_name: entry.source_name,
                method: entry.method,
                target_host: entry.target_host,
                target_port: entry.target_port as i64,
                decision: entry.decision,
                reason: entry.reason,
                status_code: entry.status_code.map(|c| c as i64),
                bytes_sent: entry.bytes_sent as i64,
                bytes_received: entry.bytes_received as i64,
                duration_ms: entry.duration_ms as i64,
            };
            Ok(log)
        })
        .await
    }

    pub async fn update_log_metrics(
        &self,
        id: i64,
        bytes_sent: u64,
        bytes_received: u64,
        duration_ms: u64,
    ) -> Result<Option<TrafficLog>, DbError> {
        self.with_conn(move |conn| {
            conn.execute(
                "UPDATE traffic_logs
                 SET bytes_sent = ?1, bytes_received = ?2, duration_ms = ?3
                 WHERE id = ?4",
                params![
                    bytes_sent as i64,
                    bytes_received as i64,
                    duration_ms as i64,
                    id
                ],
            )?;
            let row = conn
                .query_row(
                    "SELECT id, timestamp, source_ip, source_name, method, target_host,
                            target_port, decision, reason, status_code, bytes_sent,
                            bytes_received, duration_ms
                     FROM traffic_logs WHERE id = ?1",
                    params![id],
                    row_to_traffic_log,
                )
                .optional()?;
            Ok(row)
        })
        .await
    }

    pub async fn query_logs(&self, filter: LogFilter) -> Result<LogsPage, DbError> {
        self.with_conn(move |conn| {
            let limit = filter.limit.clamp(1, 500);

            let mut conditions: Vec<String> = Vec::new();
            let mut values: Vec<rusqlite::types::Value> = Vec::new();

            if let Some(decision) = filter.decision.as_deref() {
                let d = decision.trim().to_ascii_uppercase();
                if d == "ALLOWED" || d == "DENIED" || d == "WOULD_DENY" {
                    conditions.push("decision = ?".to_string());
                    values.push(rusqlite::types::Value::Text(d));
                }
            }

            if let Some(source) = filter.source.as_deref() {
                let s = source.trim();
                if !s.is_empty() {
                    conditions.push("(source_name = ? OR source_ip = ?)".to_string());
                    values.push(rusqlite::types::Value::Text(s.to_string()));
                    values.push(rusqlite::types::Value::Text(s.to_string()));
                }
            }

            if let Some(search) = filter.search.as_deref() {
                let q = search.trim();
                if !q.is_empty() {
                    let pattern = format!("%{}%", q.to_ascii_lowercase());
                    conditions.push(
                        "(LOWER(target_host) LIKE ? OR LOWER(source_name) LIKE ? OR LOWER(reason) LIKE ?)"
                            .to_string(),
                    );
                    values.push(rusqlite::types::Value::Text(pattern.clone()));
                    values.push(rusqlite::types::Value::Text(pattern.clone()));
                    values.push(rusqlite::types::Value::Text(pattern));
                }
            }

            let where_total = if conditions.is_empty() {
                String::new()
            } else {
                format!("WHERE {}", conditions.join(" AND "))
            };

            let count_sql = format!("SELECT COUNT(*) FROM traffic_logs {where_total}");
            let total: i64 = conn.query_row(
                &count_sql,
                rusqlite::params_from_iter(values.iter().cloned()),
                |row| row.get(0),
            )?;

            if let Some(before_id) = filter.before_id {
                conditions.push("id < ?".to_string());
                values.push(rusqlite::types::Value::Integer(before_id));
            }

            let where_page = if conditions.is_empty() {
                String::new()
            } else {
                format!("WHERE {}", conditions.join(" AND "))
            };

            let mut page_values = values;
            page_values.push(rusqlite::types::Value::Integer((limit + 1) as i64));

            let sql = format!(
                "SELECT id, timestamp, source_ip, source_name, method, target_host,
                        target_port, decision, reason, status_code, bytes_sent,
                        bytes_received, duration_ms
                 FROM traffic_logs
                 {where_page}
                 ORDER BY id DESC
                 LIMIT ?"
            );

            let mut stmt = conn.prepare(&sql)?;
            let mut items = stmt
                .query_map(
                    rusqlite::params_from_iter(page_values),
                    row_to_traffic_log,
                )?
                .collect::<Result<Vec<_>, _>>()?;

            let has_more = items.len() > limit;
            if has_more {
                items.truncate(limit);
            }

            let mut src_stmt = conn.prepare(
                "SELECT DISTINCT source_name FROM traffic_logs
                 WHERE source_name != ''
                 ORDER BY source_name ASC
                 LIMIT 200",
            )?;
            let sources = src_stmt
                .query_map([], |row| row.get::<_, String>(0))?
                .collect::<Result<Vec<_>, _>>()?;

            Ok(LogsPage {
                items,
                total,
                has_more,
                sources,
            })
        })
        .await
    }

    pub async fn export_logs(
        &self,
        filter: LogFilter,
        max_rows: usize,
    ) -> Result<Vec<TrafficLog>, DbError> {
        self.with_conn(move |conn| {
            let limit = max_rows.clamp(1, 50_000);
            let mut conditions: Vec<String> = Vec::new();
            let mut values: Vec<rusqlite::types::Value> = Vec::new();

            if let Some(decision) = filter.decision.as_deref() {
                let d = decision.trim().to_ascii_uppercase();
                if d == "ALLOWED" || d == "DENIED" || d == "WOULD_DENY" {
                    conditions.push("decision = ?".to_string());
                    values.push(rusqlite::types::Value::Text(d));
                }
            }

            if let Some(source) = filter.source.as_deref() {
                let s = source.trim();
                if !s.is_empty() {
                    conditions.push("(source_name = ? OR source_ip = ?)".to_string());
                    values.push(rusqlite::types::Value::Text(s.to_string()));
                    values.push(rusqlite::types::Value::Text(s.to_string()));
                }
            }

            if let Some(search) = filter.search.as_deref() {
                let q = search.trim();
                if !q.is_empty() {
                    let pattern = format!("%{}%", q.to_ascii_lowercase());
                    conditions.push(
                        "(LOWER(target_host) LIKE ? OR LOWER(source_name) LIKE ? OR LOWER(reason) LIKE ?)"
                            .to_string(),
                    );
                    values.push(rusqlite::types::Value::Text(pattern.clone()));
                    values.push(rusqlite::types::Value::Text(pattern.clone()));
                    values.push(rusqlite::types::Value::Text(pattern));
                }
            }

            let where_clause = if conditions.is_empty() {
                String::new()
            } else {
                format!("WHERE {}", conditions.join(" AND "))
            };
            values.push(rusqlite::types::Value::Integer(limit as i64));

            let sql = format!(
                "SELECT id, timestamp, source_ip, source_name, method, target_host,
                        target_port, decision, reason, status_code, bytes_sent,
                        bytes_received, duration_ms
                 FROM traffic_logs
                 {where_clause}
                 ORDER BY id DESC
                 LIMIT ?"
            );

            let mut stmt = conn.prepare(&sql)?;
            let rows = stmt
                .query_map(rusqlite::params_from_iter(values), row_to_traffic_log)?
                .collect::<Result<Vec<_>, _>>()?;
            Ok(rows)
        })
        .await
    }

    pub async fn clear_logs(&self) -> Result<usize, DbError> {
        self.with_conn(|conn| {
            let deleted = conn.execute("DELETE FROM traffic_logs", [])?;
            Ok(deleted)
        })
        .await
    }

    pub async fn metrics_snapshot(&self) -> Result<MetricsSnapshot, DbError> {
        self.with_conn(|conn| {
            let mut stmt = conn.prepare(
                "SELECT decision, reason, COUNT(*)
                 FROM traffic_logs
                 GROUP BY decision, reason
                 ORDER BY decision ASC, reason ASC",
            )?;
            let requests = stmt
                .query_map([], |row| {
                    Ok(RequestMetricRow {
                        decision: row.get(0)?,
                        reason: row.get(1)?,
                        count: row.get(2)?,
                    })
                })?
                .collect::<Result<Vec<_>, _>>()?;

            let (total_bytes_sent, total_bytes_received): (i64, i64) = conn.query_row(
                "SELECT COALESCE(SUM(bytes_sent), 0), COALESCE(SUM(bytes_received), 0)
                 FROM traffic_logs",
                [],
                |row| Ok((row.get(0)?, row.get(1)?)),
            )?;

            Ok(MetricsSnapshot {
                requests,
                total_bytes_sent,
                total_bytes_received,
            })
        })
        .await
    }

    pub async fn get_stats(&self) -> Result<Stats, DbError> {
        self.with_conn(|conn| {
            let total_allowed: i64 = conn.query_row(
                "SELECT COUNT(*) FROM traffic_logs WHERE decision = 'ALLOWED'",
                [],
                |row| row.get(0),
            )?;
            let total_denied: i64 = conn.query_row(
                "SELECT COUNT(*) FROM traffic_logs WHERE decision = 'DENIED'",
                [],
                |row| row.get(0),
            )?;
            let total_would_deny: i64 = conn.query_row(
                "SELECT COUNT(*) FROM traffic_logs WHERE decision = 'WOULD_DENY'",
                [],
                |row| row.get(0),
            )?;
            let active_rules: i64 = conn.query_row(
                "SELECT COUNT(*) FROM allowlist_rules WHERE enabled = 1",
                [],
                |row| row.get(0),
            )?;
            let total_rules: i64 =
                conn.query_row("SELECT COUNT(*) FROM allowlist_rules", [], |row| row.get(0))?;
            let distinct_sources: i64 = conn.query_row(
                "SELECT COUNT(DISTINCT source_name) FROM traffic_logs",
                [],
                |row| row.get(0),
            )?;

            Ok(Stats {
                total_allowed,
                total_denied,
                total_would_deny,
                active_rules,
                total_rules,
                distinct_sources,
            })
        })
        .await
    }

    pub async fn prune_logs(&self, max_rows: usize) -> Result<usize, DbError> {
        self.with_conn(move |conn| Ok(prune_logs_sync(conn, max_rows)?))
            .await
    }

    pub async fn close(&self) -> Result<(), DbError> {
        let conn = self.conn.clone();
        spawn_blocking(move || {
            let mut guard = conn
                .lock()
                .map_err(|_| DbError::Sqlite("database mutex poisoned".to_string()))?;
            if let Some(c) = guard.take() {
                c.close().map_err(|(_, e)| DbError::Sqlite(e.to_string()))?;
            }
            Ok(())
        })
        .await
        .map_err(|e| DbError::Sqlite(format!("blocking task failed: {e}")))?
    }
}

fn canonical_client(raw: &str) -> String {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed == "*" || trimmed.eq_ignore_ascii_case("global") {
        "*".to_string()
    } else {
        trimmed.to_ascii_lowercase()
    }
}

/// Idempotent SQLite migration for `allowlist_rules`:
/// - Legacy DBs without `client` or `scope` (and `UNIQUE(pattern)`) migrate existing rows to `client = '*'`.
/// - Legacy v0.1.x DBs with `scope` migrate `'global'` -> `'*'` and preserve service/CIDR scopes.
/// - Ensures `action` column exists and uniqueness constraint is `UNIQUE(client, pattern)`.
fn migrate_allowlist_rules(conn: &mut Connection) -> Result<(), rusqlite::Error> {
    let cols: Vec<String> = {
        let mut stmt = conn.prepare("PRAGMA table_info(allowlist_rules)")?;
        let rows = stmt.query_map([], |row| row.get::<_, String>(1))?;
        rows.collect::<Result<Vec<_>, _>>()?
    };

    let has_col = |name: &str| cols.iter().any(|c| c == name);
    let has_client = has_col("client");
    let has_scope = has_col("scope");
    let has_action = has_col("action");
    let has_note = has_col("note");
    let has_enabled = has_col("enabled");
    let has_created_at = has_col("created_at");
    let has_updated_at = has_col("updated_at");

    let mut has_client_pattern_unique = false;
    let mut has_pattern_only_unique = false;
    {
        let mut idx_stmt = conn.prepare("PRAGMA index_list(allowlist_rules)")?;
        let indexes = idx_stmt
            .query_map([], |row| {
                Ok((row.get::<_, String>(1)?, row.get::<_, i64>(2)?))
            })?
            .collect::<Result<Vec<_>, _>>()?;

        for (idx_name, is_unique) in indexes {
            if is_unique == 0 {
                continue;
            }
            let escaped = idx_name.replace('"', "\"\"");
            let mut info_stmt = conn.prepare(&format!("PRAGMA index_info(\"{escaped}\")"))?;
            let idx_cols = info_stmt
                .query_map([], |row| row.get::<_, String>(2))?
                .collect::<Result<Vec<_>, _>>()?;

            if idx_cols.len() == 1 && idx_cols[0] == "pattern" {
                has_pattern_only_unique = true;
            }
            if idx_cols.len() == 2
                && idx_cols.iter().any(|c| c == "client")
                && idx_cols.iter().any(|c| c == "pattern")
            {
                has_client_pattern_unique = true;
            }
        }
    }

    if !has_client || has_scope || !has_client_pattern_unique || has_pattern_only_unique {
        let client_expr = if has_client {
            "CASE WHEN TRIM(client) = '' OR LOWER(TRIM(client)) = 'global' THEN '*' ELSE LOWER(TRIM(client)) END"
        } else if has_scope {
            "CASE WHEN TRIM(scope) = '' OR LOWER(TRIM(scope)) = 'global' THEN '*' ELSE LOWER(TRIM(scope)) END"
        } else {
            "'*'"
        };
        let action_expr = if has_action { "action" } else { "'ALLOW'" };
        let note_expr = if has_note { "note" } else { "''" };
        let enabled_expr = if has_enabled { "enabled" } else { "1" };
        let created_expr = if has_created_at { "created_at" } else { "''" };
        let updated_expr = if has_updated_at { "updated_at" } else { "''" };

        let tx = conn.transaction()?;
        tx.execute_batch(
            "CREATE TABLE allowlist_rules_migrated (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                pattern TEXT NOT NULL,
                client TEXT NOT NULL DEFAULT '*',
                action TEXT NOT NULL DEFAULT 'ALLOW',
                note TEXT NOT NULL DEFAULT '',
                enabled INTEGER NOT NULL DEFAULT 1,
                created_at TEXT NOT NULL,
                updated_at TEXT NOT NULL,
                UNIQUE(client, pattern)
            );",
        )?;
        let copy_sql = format!(
            "INSERT OR IGNORE INTO allowlist_rules_migrated
             (id, pattern, client, action, note, enabled, created_at, updated_at)
             SELECT id, pattern, {client_expr}, {action_expr}, {note_expr}, {enabled_expr}, {created_expr}, {updated_expr}
             FROM allowlist_rules"
        );
        tx.execute_batch(&copy_sql)?;
        tx.execute_batch(
            "DROP TABLE allowlist_rules;
             ALTER TABLE allowlist_rules_migrated RENAME TO allowlist_rules;",
        )?;
        tx.commit()?;
    } else if !has_action {
        conn.execute(
            "ALTER TABLE allowlist_rules ADD COLUMN action TEXT NOT NULL DEFAULT 'ALLOW'",
            [],
        )?;
    }

    Ok(())
}

fn prune_logs_sync(conn: &mut Connection, max_rows: usize) -> Result<usize, rusqlite::Error> {
    if max_rows == 0 {
        return Ok(0);
    }
    let deleted = conn.execute(
        "DELETE FROM traffic_logs
         WHERE id NOT IN (
             SELECT id FROM traffic_logs ORDER BY id DESC LIMIT ?1
         )",
        params![max_rows as i64],
    )?;
    Ok(deleted)
}

fn row_to_allowlist_rule(row: &rusqlite::Row<'_>) -> Result<AllowlistRule, rusqlite::Error> {
    let action_str: String = row.get(3)?;
    let action = RuleAction::parse(&action_str).unwrap_or(RuleAction::Allow);
    let enabled: i64 = row.get(5)?;
    Ok(AllowlistRule {
        id: row.get(0)?,
        pattern: row.get(1)?,
        client: row.get(2)?,
        action,
        note: row.get(4)?,
        enabled: enabled != 0,
        created_at: row.get(6)?,
        updated_at: row.get(7)?,
    })
}

fn row_to_source_label(row: &rusqlite::Row<'_>) -> Result<SourceLabel, rusqlite::Error> {
    Ok(SourceLabel {
        id: row.get(0)?,
        cidr: row.get(1)?,
        label: row.get(2)?,
        note: row.get(3)?,
        created_at: row.get(4)?,
    })
}

fn row_to_traffic_log(row: &rusqlite::Row<'_>) -> Result<TrafficLog, rusqlite::Error> {
    Ok(TrafficLog {
        id: row.get(0)?,
        timestamp: row.get(1)?,
        source_ip: row.get(2)?,
        source_name: row.get(3)?,
        method: row.get(4)?,
        target_host: row.get(5)?,
        target_port: row.get(6)?,
        decision: row.get(7)?,
        reason: row.get(8)?,
        status_code: row.get(9)?,
        bytes_sent: row.get(10)?,
        bytes_received: row.get(11)?,
        duration_ms: row.get(12)?,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn sqlite_uses_delete_journal_mode_and_prunes_logs() {
        let dir = tempfile::tempdir().unwrap();
        let db_path = dir.path().join("test.db");
        let db = Database::open(&db_path, 50).unwrap();

        assert_eq!(db.journal_mode().await.unwrap().to_lowercase(), "delete");

        for i in 0..10 {
            db.insert_log(NewTrafficLog {
                source_ip: "172.20.0.2".to_string(),
                source_name: "hermes".to_string(),
                method: "CONNECT".to_string(),
                target_host: format!("host-{i}.example.com"),
                target_port: 443,
                decision: "DENIED".to_string(),
                reason: "not_in_allowlist".to_string(),
                status_code: Some(403),
                bytes_sent: 0,
                bytes_received: 0,
                duration_ms: 1,
            })
            .await
            .unwrap();
        }

        let deleted = db.prune_logs(4).await.unwrap();
        assert_eq!(deleted, 6);

        let page = db
            .query_logs(LogFilter {
                limit: 20,
                ..Default::default()
            })
            .await
            .unwrap();
        assert_eq!(page.total, 4);
        assert_eq!(page.items[0].target_host, "host-9.example.com");

        db.close().await.unwrap();
    }

    #[tokio::test]
    async fn seed_runs_only_when_allowlist_is_empty() {
        let db = Database::open(Path::new(":memory:"), 100).unwrap();
        let seed = vec![ImportEntry {
            pattern: "api.telegram.org".to_string(),
            client: "*".to_string(),
            action: RuleAction::Allow,
            note: "seeded".to_string(),
        }];
        assert_eq!(db.seed_if_empty(seed.clone()).await.unwrap(), 1);
        assert_eq!(db.seed_if_empty(seed).await.unwrap(), 0);
        assert_eq!(db.list_allowlist().await.unwrap().len(), 1);
    }

    #[tokio::test]
    async fn migrates_pre_client_db_without_client_or_scope_column() {
        let dir = tempfile::tempdir().unwrap();
        let db_path = dir.path().join("pre_client.db");
        {
            let conn = Connection::open(&db_path).unwrap();
            conn.execute_batch(
                "CREATE TABLE allowlist_rules (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    pattern TEXT NOT NULL UNIQUE,
                    note TEXT NOT NULL DEFAULT '',
                    enabled INTEGER NOT NULL DEFAULT 1,
                    created_at TEXT NOT NULL,
                    updated_at TEXT NOT NULL
                );
                INSERT INTO allowlist_rules (pattern, note, enabled, created_at, updated_at)
                VALUES ('.openai.com', 'existing', 1, 't1', 't1');",
            )
            .unwrap();
        }

        let db = Database::open(&db_path, 100).unwrap();
        assert_eq!(db.journal_mode().await.unwrap().to_lowercase(), "delete");
        let rules = db.list_allowlist().await.unwrap();
        assert_eq!(rules.len(), 1);
        assert_eq!(rules[0].pattern, ".openai.com");
        assert_eq!(rules[0].client, "*");
        assert_eq!(rules[0].action, RuleAction::Allow);
        assert_eq!(rules[0].note, "existing");

        // Duplicate domain across different clients must now succeed
        db.insert_allowlist(
            ".openai.com".to_string(),
            "hermes".to_string(),
            "h".to_string(),
            true,
        )
        .await
        .unwrap();
        db.insert_allowlist(
            ".openai.com".to_string(),
            "moneyeasy".to_string(),
            "m".to_string(),
            true,
        )
        .await
        .unwrap();

        // Duplicate (client, pattern) must still fail with Conflict
        let dup = db
            .insert_allowlist(
                ".openai.com".to_string(),
                "hermes".to_string(),
                "dup".to_string(),
                true,
            )
            .await;
        assert!(matches!(dup, Err(DbError::Conflict(_))));
        db.close().await.unwrap();

        // Re-opening must be idempotent and preserve all 3 rows
        let db2 = Database::open(&db_path, 100).unwrap();
        assert_eq!(db2.list_allowlist().await.unwrap().len(), 3);
        db2.close().await.unwrap();
    }

    #[tokio::test]
    async fn migrates_legacy_schema_and_persists_settings() {
        let dir = tempfile::tempdir().unwrap();
        let db_path = dir.path().join("legacy.db");
        {
            let conn = Connection::open(&db_path).unwrap();
            conn.execute_batch(
                "CREATE TABLE allowlist_rules (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    pattern TEXT NOT NULL,
                    scope TEXT NOT NULL DEFAULT 'global',
                    note TEXT NOT NULL DEFAULT '',
                    enabled INTEGER NOT NULL DEFAULT 1,
                    created_at TEXT NOT NULL,
                    updated_at TEXT NOT NULL,
                    UNIQUE(pattern, scope)
                );
                INSERT INTO allowlist_rules (pattern, scope, note, enabled, created_at, updated_at)
                VALUES ('old.example.com', 'global', 'legacy', 1, 't', 't');
                INSERT INTO allowlist_rules (pattern, scope, note, enabled, created_at, updated_at)
                VALUES ('.hf.co', 'Immich-ML', 'ml', 1, 't', 't');",
            )
            .unwrap();
        }

        let db = Database::open(&db_path, 100).unwrap();
        let rules = db.list_allowlist().await.unwrap();
        assert_eq!(rules.len(), 2);
        let old = rules
            .iter()
            .find(|r| r.pattern == "old.example.com")
            .unwrap();
        assert_eq!(old.client, "*");
        assert_eq!(old.action, RuleAction::Allow);
        let hf = rules.iter().find(|r| r.pattern == ".hf.co").unwrap();
        assert_eq!(hf.client, "immich-ml");
        assert_eq!(hf.action, RuleAction::Allow);

        let upserted = db
            .upsert_allowlist(
                "old.example.com".to_string(),
                "*".to_string(),
                RuleAction::Deny,
                String::new(),
                true,
            )
            .await
            .unwrap();
        assert_eq!(upserted.action, RuleAction::Deny);
        assert_eq!(upserted.note, "legacy");
        assert_eq!(upserted.client, "*");

        assert!(
            db.record_discovered_domain("new.example.com".to_string(), "auto".to_string())
                .await
                .unwrap()
        );
        assert!(
            !db.record_discovered_domain("new.example.com".to_string(), "auto".to_string())
                .await
                .unwrap()
        );

        db.set_setting("default_action".to_string(), "allow".to_string())
            .await
            .unwrap();
        assert_eq!(
            db.get_setting("default_action".to_string())
                .await
                .unwrap()
                .as_deref(),
            Some("allow")
        );
        db.close().await.unwrap();

        // Re-opening is idempotent
        let db2 = Database::open(&db_path, 100).unwrap();
        assert_eq!(db2.list_allowlist().await.unwrap().len(), 3);
    }
}
