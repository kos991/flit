use std::fs;
use std::path::Path;
use std::sync::{Arc, Mutex};

use anyhow::{Context, Result, bail};
use rusqlite::{Connection, ErrorCode, OptionalExtension, Row, params};
use serde::{Deserialize, Serialize};
use serde_json::Value;

const SCHEMA_SQL: &str = r#"
CREATE TABLE IF NOT EXISTS generations (
    generation INTEGER PRIMARY KEY AUTOINCREMENT,
    source TEXT NOT NULL,
    config_hash TEXT NOT NULL,
    status TEXT NOT NULL,
    error TEXT,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS jobs (
    id TEXT PRIMARY KEY,
    kind TEXT NOT NULL,
    state TEXT NOT NULL,
    progress INTEGER NOT NULL DEFAULT 0,
    payload_json TEXT NOT NULL,
    result_json TEXT,
    error TEXT,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
);

CREATE UNIQUE INDEX IF NOT EXISTS idx_jobs_single_flight
    ON jobs(kind)
    WHERE state IN ('queued', 'running');

CREATE INDEX IF NOT EXISTS idx_jobs_created_at
    ON jobs(created_at DESC);

CREATE TABLE IF NOT EXISTS job_events (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    job_id TEXT NOT NULL REFERENCES jobs(id) ON DELETE CASCADE,
    message TEXT NOT NULL,
    progress INTEGER NOT NULL,
    created_at TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_job_events_job_id
    ON job_events(job_id, id);

CREATE TABLE IF NOT EXISTS reconcile_audit (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    generation INTEGER NOT NULL,
    diff_summary TEXT NOT NULL,
    subsystems TEXT NOT NULL,
    elapsed_ms INTEGER NOT NULL,
    ok INTEGER NOT NULL,
    detail TEXT NOT NULL,
    created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS observed_snapshots (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    snapshot_json TEXT NOT NULL,
    created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS pending_network_confirm (
    id INTEGER PRIMARY KEY CHECK (id = 1),
    record_json TEXT NOT NULL,
    updated_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS pending_topology_confirm (
    id INTEGER PRIMARY KEY CHECK (id = 1),
    payload_json TEXT NOT NULL,
    updated_at INTEGER NOT NULL
);
"#;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum JobState {
    Queued,
    Running,
    Succeeded,
    Failed,
    Cancelled,
}

impl JobState {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Queued => "queued",
            Self::Running => "running",
            Self::Succeeded => "succeeded",
            Self::Failed => "failed",
            Self::Cancelled => "cancelled",
        }
    }

    fn parse(raw: &str) -> std::result::Result<Self, String> {
        match raw {
            "queued" => Ok(Self::Queued),
            "running" => Ok(Self::Running),
            "succeeded" => Ok(Self::Succeeded),
            "failed" => Ok(Self::Failed),
            "cancelled" => Ok(Self::Cancelled),
            other => Err(format!("unknown job state: {other}")),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct JobRecord {
    pub id: String,
    pub kind: String,
    pub state: JobState,
    pub progress: u8,
    pub payload: Value,
    pub result: Option<Value>,
    pub error: Option<String>,
    pub created_at: String,
    pub updated_at: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct JobEvent {
    pub id: i64,
    pub job_id: String,
    pub message: String,
    pub progress: u8,
    pub created_at: String,
}

#[derive(Clone)]
pub struct ControlStore {
    conn: Arc<Mutex<Connection>>,
}

impl ControlStore {
    pub fn open(path: &Path) -> Result<Self> {
        if let Some(parent) = path.parent()
            && !parent.as_os_str().is_empty()
        {
            fs::create_dir_all(parent)
                .with_context(|| format!("create control store dir {}", parent.display()))?;
        }

        let conn = Connection::open(path)
            .with_context(|| format!("open control store {}", path.display()))?;

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(path, fs::Permissions::from_mode(0o600))
                .with_context(|| format!("chmod 0600 {}", path.display()))?;
        }

        conn.execute_batch(
            "PRAGMA journal_mode = WAL;
             PRAGMA synchronous = NORMAL;
             PRAGMA foreign_keys = ON;
             PRAGMA busy_timeout = 5000;",
        )
        .context("configure SQLite WAL pragmas")?;

        conn.execute_batch(SCHEMA_SQL)
            .context("initialize control store schema")?;

        Ok(Self {
            conn: Arc::new(Mutex::new(conn)),
        })
    }

    pub fn next_generation(&self, source: &str, config_hash: &str) -> Result<u64> {
        let conn = self.conn.lock().expect("control store mutex poisoned");
        conn.execute(
            "INSERT INTO generations (source, config_hash, status, error, created_at, updated_at)
             VALUES (?1, ?2, 'staged', NULL, strftime('%Y-%m-%dT%H:%M:%fZ', 'now'), strftime('%Y-%m-%dT%H:%M:%fZ', 'now'))",
            params![source, config_hash],
        )
        .context("insert next generation")?;
        let id = conn.last_insert_rowid();
        u64::try_from(id).context("invalid generation rowid")
    }

    pub fn set_generation_status(
        &self,
        generation: u64,
        status: &str,
        error: Option<&str>,
    ) -> Result<()> {
        let gen_i64 = i64::try_from(generation).context("generation exceeds i64 range")?;
        let conn = self.conn.lock().expect("control store mutex poisoned");
        let updated = conn
            .execute(
                "UPDATE generations
                 SET status = ?1, error = ?2, updated_at = strftime('%Y-%m-%dT%H:%M:%fZ', 'now')
                 WHERE generation = ?3",
                params![status, error, gen_i64],
            )
            .with_context(|| format!("update generation {generation} status"))?;
        if updated == 0 {
            bail!("generation {generation} not found");
        }
        Ok(())
    }

    pub fn last_good_generation(&self) -> Result<Option<u64>> {
        let conn = self.conn.lock().expect("control store mutex poisoned");
        let found: Option<i64> = conn
            .query_row(
                "SELECT generation FROM generations
                 WHERE status = 'last_good'
                 ORDER BY generation DESC
                 LIMIT 1",
                [],
                |row| row.get(0),
            )
            .optional()
            .context("query last_good generation")?;
        found
            .map(|v| u64::try_from(v).context("invalid negative generation id"))
            .transpose()
    }

    pub fn create_job(&self, kind: &str, payload: &Value) -> Result<JobRecord> {
        let id = uuid::Uuid::new_v4().to_string();
        let payload_json = serde_json::to_string(payload).context("serialize job payload")?;
        let conn = self.conn.lock().expect("control store mutex poisoned");

        let insert_res: rusqlite::Result<(String, String)> = conn.query_row(
            "INSERT INTO jobs (id, kind, state, progress, payload_json, result_json, error, created_at, updated_at)
             VALUES (?1, ?2, 'queued', 0, ?3, NULL, NULL, strftime('%Y-%m-%dT%H:%M:%fZ', 'now'), strftime('%Y-%m-%dT%H:%M:%fZ', 'now'))
             RETURNING created_at, updated_at",
            params![id, kind, payload_json],
            |row| Ok((row.get(0)?, row.get(1)?)),
        );

        let (created_at, updated_at) = match insert_res {
            Ok(ts) => ts,
            Err(rusqlite::Error::SqliteFailure(err, _))
                if err.code == ErrorCode::ConstraintViolation =>
            {
                bail!("job of kind '{kind}' is already running");
            }
            Err(err) => {
                return Err(err).with_context(|| format!("create job of kind '{kind}'"));
            }
        };

        Ok(JobRecord {
            id,
            kind: kind.to_owned(),
            state: JobState::Queued,
            progress: 0,
            payload: payload.clone(),
            result: None,
            error: None,
            created_at,
            updated_at,
        })
    }

    pub fn update_job(
        &self,
        id: &str,
        state: JobState,
        progress: u8,
        result: Option<&Value>,
        error: Option<&str>,
    ) -> Result<()> {
        let result_json = result
            .map(serde_json::to_string)
            .transpose()
            .context("serialize job result")?;
        let clamped_progress = i64::from(progress.min(100));
        let conn = self.conn.lock().expect("control store mutex poisoned");
        let updated = conn
            .execute(
                "UPDATE jobs
                 SET state = ?1,
                     progress = ?2,
                     result_json = ?3,
                     error = ?4,
                     updated_at = strftime('%Y-%m-%dT%H:%M:%fZ', 'now')
                 WHERE id = ?5",
                params![state.as_str(), clamped_progress, result_json, error, id],
            )
            .with_context(|| format!("update job {id}"))?;
        if updated == 0 {
            bail!("job {id} not found");
        }
        Ok(())
    }

    pub fn append_job_event(&self, job_id: &str, message: &str, progress: u8) -> Result<i64> {
        let clamped_progress = i64::from(progress.min(100));
        let conn = self.conn.lock().expect("control store mutex poisoned");
        conn.execute(
            "INSERT INTO job_events (job_id, message, progress, created_at)
             VALUES (?1, ?2, ?3, strftime('%Y-%m-%dT%H:%M:%fZ', 'now'))",
            params![job_id, message, clamped_progress],
        )
        .with_context(|| format!("append job event for {job_id}"))?;
        Ok(conn.last_insert_rowid())
    }

    pub fn get_job(
        &self,
        id: &str,
        since_event_id: i64,
    ) -> Result<Option<(JobRecord, Vec<JobEvent>)>> {
        let conn = self.conn.lock().expect("control store mutex poisoned");
        let job = conn
            .query_row(
                "SELECT id, kind, state, progress, payload_json, result_json, error, created_at, updated_at
                 FROM jobs
                 WHERE id = ?1",
                params![id],
                row_to_job,
            )
            .optional()
            .with_context(|| format!("query job {id}"))?;

        let Some(job) = job else {
            return Ok(None);
        };

        let mut stmt = conn
            .prepare(
                "SELECT id, job_id, message, progress, created_at
                 FROM job_events
                 WHERE job_id = ?1 AND id > ?2
                 ORDER BY id ASC",
            )
            .context("prepare job events query")?;
        let rows = stmt
            .query_map(params![id, since_event_id], row_to_event)
            .with_context(|| format!("query events for job {id}"))?;
        let mut events = Vec::new();
        for row in rows {
            events.push(row?);
        }

        Ok(Some((job, events)))
    }

    pub fn job_age_secs(&self, id: &str) -> Result<Option<i64>> {
        let conn = self.conn.lock().expect("control store mutex poisoned");
        let age: Option<i64> = conn
            .query_row(
                "SELECT CAST((julianday('now') - julianday(updated_at)) * 86400.0 AS INTEGER)
                 FROM jobs
                 WHERE id = ?1",
                params![id],
                |row| row.get(0),
            )
            .optional()
            .with_context(|| format!("query age for job {id}"))?;
        Ok(age)
    }

    pub fn list_jobs(&self, limit: usize) -> Result<Vec<JobRecord>> {
        let limit_i64 = i64::try_from(limit).unwrap_or(i64::MAX);
        let conn = self.conn.lock().expect("control store mutex poisoned");
        let mut stmt = conn
            .prepare(
                "SELECT id, kind, state, progress, payload_json, result_json, error, created_at, updated_at
                 FROM jobs
                 ORDER BY created_at DESC, rowid DESC
                 LIMIT ?1",
            )
            .context("prepare list_jobs query")?;
        let rows = stmt
            .query_map(params![limit_i64], row_to_job)
            .context("execute list_jobs query")?;
        let mut jobs = Vec::new();
        for row in rows {
            jobs.push(row?);
        }
        Ok(jobs)
    }

    pub fn list_running_jobs(&self) -> Result<Vec<JobRecord>> {
        let conn = self.conn.lock().expect("control store mutex poisoned");
        let mut stmt = conn
            .prepare(
                "SELECT id, kind, state, progress, payload_json, result_json, error, created_at, updated_at
                 FROM jobs
                 WHERE state IN ('queued', 'running')
                 ORDER BY created_at ASC, rowid ASC",
            )
            .context("prepare list_running_jobs query")?;
        let rows = stmt
            .query_map([], row_to_job)
            .context("execute list_running_jobs query")?;
        let mut jobs = Vec::new();
        for row in rows {
            jobs.push(row?);
        }
        Ok(jobs)
    }

    pub fn record_audit(
        &self,
        generation: u64,
        diff_summary: &str,
        subsystems: &str,
        elapsed_ms: u64,
        ok: bool,
        detail: &str,
    ) -> Result<()> {
        let gen_i64 = i64::try_from(generation).context("generation exceeds i64 range")?;
        let elapsed_i64 = i64::try_from(elapsed_ms).unwrap_or(i64::MAX);
        let conn = self.conn.lock().expect("control store mutex poisoned");
        conn.execute(
            "INSERT INTO reconcile_audit (generation, diff_summary, subsystems, elapsed_ms, ok, detail, created_at)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, strftime('%Y-%m-%dT%H:%M:%fZ', 'now'))",
            params![
                gen_i64,
                diff_summary,
                subsystems,
                elapsed_i64,
                i64::from(ok),
                detail
            ],
        )
        .context("insert reconcile audit")?;
        Ok(())
    }

    pub fn save_observed(&self, snapshot: &Value) -> Result<()> {
        let snapshot_json =
            serde_json::to_string(snapshot).context("serialize observed snapshot")?;
        let conn = self.conn.lock().expect("control store mutex poisoned");
        conn.execute(
            "INSERT INTO observed_snapshots (snapshot_json, created_at)
             VALUES (?1, strftime('%Y-%m-%dT%H:%M:%fZ', 'now'))",
            params![snapshot_json],
        )
        .context("save observed snapshot")?;
        Ok(())
    }

    pub fn latest_observed(&self) -> Result<Option<Value>> {
        let conn = self.conn.lock().expect("control store mutex poisoned");
        let raw: Option<String> = conn
            .query_row(
                "SELECT snapshot_json FROM observed_snapshots ORDER BY id DESC LIMIT 1",
                [],
                |row| row.get(0),
            )
            .optional()
            .context("query latest observed snapshot")?;
        raw.map(|s| serde_json::from_str(&s).context("parse observed snapshot JSON"))
            .transpose()
    }

    pub fn save_pending_network(&self, record: &Value) -> Result<()> {
        let record_json =
            serde_json::to_string(record).context("serialize pending network record")?;
        let conn = self.conn.lock().expect("control store mutex poisoned");
        conn.execute(
            "INSERT OR REPLACE INTO pending_network_confirm (id, record_json, updated_at)
             VALUES (1, ?1, strftime('%Y-%m-%dT%H:%M:%fZ', 'now'))",
            params![record_json],
        )
        .context("save pending network confirm")?;
        Ok(())
    }

    pub fn load_pending_network(&self) -> Result<Option<Value>> {
        let conn = self.conn.lock().expect("control store mutex poisoned");
        let raw: Option<String> = conn
            .query_row(
                "SELECT record_json FROM pending_network_confirm WHERE id = 1",
                [],
                |row| row.get(0),
            )
            .optional()
            .context("load pending network confirm")?;
        raw.map(|s| serde_json::from_str(&s).context("parse pending network confirm JSON"))
            .transpose()
    }

    pub fn clear_pending_network(&self) -> Result<()> {
        let conn = self.conn.lock().expect("control store mutex poisoned");
        conn.execute("DELETE FROM pending_network_confirm", [])
            .context("clear pending network confirm")?;
        Ok(())
    }

    pub fn update_pending_network_atomic<F, T>(&self, f: F) -> Result<T>
    where
        F: FnOnce(Option<Value>) -> Result<(Option<Option<Value>>, T)>,
    {
        let conn = self.conn.lock().expect("control store mutex poisoned");
        let tx = conn
            .unchecked_transaction()
            .context("begin pending network transaction")?;
        let raw: Option<String> = tx
            .query_row(
                "SELECT record_json FROM pending_network_confirm WHERE id = 1",
                [],
                |row| row.get(0),
            )
            .optional()
            .context("load pending network confirm")?;
        let current = raw
            .map(|s| serde_json::from_str(&s).context("parse pending network confirm JSON"))
            .transpose()?;
        let (mutation, output) = f(current)?;
        match mutation {
            None => {}
            Some(None) => {
                tx.execute("DELETE FROM pending_network_confirm", [])
                    .context("clear pending network confirm")?;
            }
            Some(Some(next)) => {
                let record_json =
                    serde_json::to_string(&next).context("serialize pending network record")?;
                tx.execute(
                    "INSERT OR REPLACE INTO pending_network_confirm (id, record_json, updated_at)
                     VALUES (1, ?1, strftime('%Y-%m-%dT%H:%M:%fZ', 'now'))",
                    params![record_json],
                )
                .context("save pending network confirm")?;
            }
        }
        tx.commit().context("commit pending network transaction")?;
        Ok(output)
    }

    pub fn set_pending_topology(&self, payload: &Value) -> Result<()> {
        let payload_json =
            serde_json::to_string(payload).context("serialize pending topology record")?;
        let conn = self.conn.lock().expect("control store mutex poisoned");
        conn.execute(
            "INSERT OR REPLACE INTO pending_topology_confirm (id, payload_json, updated_at)
             VALUES (1, ?1, CAST(strftime('%s', 'now') AS INTEGER))",
            params![payload_json],
        )
        .context("save pending topology confirm")?;
        Ok(())
    }

    pub fn get_pending_topology(&self) -> Result<Option<Value>> {
        let conn = self.conn.lock().expect("control store mutex poisoned");
        let raw: Option<String> = conn
            .query_row(
                "SELECT payload_json FROM pending_topology_confirm WHERE id = 1",
                [],
                |row| row.get(0),
            )
            .optional()
            .context("load pending topology confirm")?;
        raw.map(|s| serde_json::from_str(&s).context("parse pending topology confirm JSON"))
            .transpose()
    }

    pub fn clear_pending_topology(&self) -> Result<()> {
        let conn = self.conn.lock().expect("control store mutex poisoned");
        conn.execute("DELETE FROM pending_topology_confirm", [])
            .context("clear pending topology confirm")?;
        Ok(())
    }

    pub fn update_pending_topology_atomic<F, T>(&self, f: F) -> Result<T>
    where
        F: FnOnce(Option<Value>) -> Result<(Option<Option<Value>>, T)>,
    {
        let conn = self.conn.lock().expect("control store mutex poisoned");
        let tx = conn
            .unchecked_transaction()
            .context("begin pending topology transaction")?;
        let raw: Option<String> = tx
            .query_row(
                "SELECT payload_json FROM pending_topology_confirm WHERE id = 1",
                [],
                |row| row.get(0),
            )
            .optional()
            .context("load pending topology confirm")?;
        let current = raw
            .map(|s| serde_json::from_str(&s).context("parse pending topology confirm JSON"))
            .transpose()?;
        let (mutation, output) = f(current)?;
        match mutation {
            None => {}
            Some(None) => {
                tx.execute("DELETE FROM pending_topology_confirm", [])
                    .context("clear pending topology confirm")?;
            }
            Some(Some(next)) => {
                let payload_json =
                    serde_json::to_string(&next).context("serialize pending topology record")?;
                tx.execute(
                    "INSERT OR REPLACE INTO pending_topology_confirm (id, payload_json, updated_at)
                     VALUES (1, ?1, CAST(strftime('%s', 'now') AS INTEGER))",
                    params![payload_json],
                )
                .context("save pending topology confirm")?;
            }
        }
        tx.commit().context("commit pending topology transaction")?;
        Ok(output)
    }
}

fn json_from_sql_error(col: usize, err: serde_json::Error) -> rusqlite::Error {
    rusqlite::Error::FromSqlConversionFailure(col, rusqlite::types::Type::Text, Box::new(err))
}

fn row_to_job(row: &Row<'_>) -> rusqlite::Result<JobRecord> {
    let state_raw: String = row.get(2)?;
    let state = JobState::parse(&state_raw).map_err(|msg| {
        rusqlite::Error::FromSqlConversionFailure(
            2,
            rusqlite::types::Type::Text,
            Box::new(std::io::Error::new(std::io::ErrorKind::InvalidData, msg)),
        )
    })?;
    let progress_i64: i64 = row.get(3)?;
    let progress = u8::try_from(progress_i64.clamp(0, 100)).unwrap_or(100);
    let payload_raw: String = row.get(4)?;
    let payload: Value =
        serde_json::from_str(&payload_raw).map_err(|err| json_from_sql_error(4, err))?;
    let result_raw: Option<String> = row.get(5)?;
    let result = result_raw
        .map(|s| serde_json::from_str(&s).map_err(|err| json_from_sql_error(5, err)))
        .transpose()?;

    Ok(JobRecord {
        id: row.get(0)?,
        kind: row.get(1)?,
        state,
        progress,
        payload,
        result,
        error: row.get(6)?,
        created_at: row.get(7)?,
        updated_at: row.get(8)?,
    })
}

fn row_to_event(row: &Row<'_>) -> rusqlite::Result<JobEvent> {
    let progress_i64: i64 = row.get(3)?;
    let progress = u8::try_from(progress_i64.clamp(0, 100)).unwrap_or(100);
    Ok(JobEvent {
        id: row.get(0)?,
        job_id: row.get(1)?,
        message: row.get(2)?,
        progress,
        created_at: row.get(4)?,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;
    use tempfile::tempdir;

    #[test]
    fn opens_wal_0600_and_persists_generations_across_reopen() {
        let dir = tempdir().unwrap();
        let db_path = dir.path().join("control.db");

        {
            let store = ControlStore::open(&db_path).unwrap();

            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                let mode = std::fs::metadata(&db_path).unwrap().permissions().mode() & 0o777;
                assert_eq!(mode, 0o600);
            }

            let mode: String = store
                .conn
                .lock()
                .unwrap()
                .query_row("PRAGMA journal_mode;", [], |row| row.get(0))
                .unwrap();
            assert_eq!(mode.to_ascii_lowercase(), "wal");

            let g1 = store.next_generation("panel", "hash-1").unwrap();
            assert_eq!(g1, 1);
            store.set_generation_status(g1, "active", None).unwrap();
            store.set_generation_status(g1, "last_good", None).unwrap();

            let g2 = store.next_generation("panel", "hash-2").unwrap();
            assert_eq!(g2, 2);
            store
                .set_generation_status(g2, "failed", Some("validation failed"))
                .unwrap();
        }

        let reopened = ControlStore::open(&db_path).unwrap();
        assert_eq!(reopened.last_good_generation().unwrap(), Some(1));
        let g3 = reopened.next_generation("panel", "hash-3").unwrap();
        assert_eq!(g3, 3);
    }

    #[test]
    fn job_events_cursor_and_single_flight_unique_constraint() {
        let dir = tempdir().unwrap();
        let store = ControlStore::open(&dir.path().join("control.db")).unwrap();

        let job = store
            .create_job("kernel.upgrade", &json!({"target_kernel": "7.3.10"}))
            .unwrap();
        store
            .update_job(&job.id, JobState::Running, 10, None, None)
            .unwrap();

        let dup_err = store
            .create_job("kernel.upgrade", &json!({"target_kernel": "7.3.11"}))
            .unwrap_err();
        assert!(
            dup_err.to_string().contains("already running"),
            "unexpected error: {dup_err:#}"
        );

        let e1 = store.append_job_event(&job.id, "downloading", 20).unwrap();
        let e2 = store.append_job_event(&job.id, "verifying", 50).unwrap();
        let e3 = store.append_job_event(&job.id, "installing", 80).unwrap();

        let (fetched, events) = store.get_job(&job.id, e1).unwrap().unwrap();
        assert_eq!(fetched.id, job.id);
        assert_eq!(fetched.state, JobState::Running);
        assert_eq!(events.len(), 2);
        assert_eq!(events[0].id, e2);
        assert_eq!(events[0].message, "verifying");
        assert_eq!(events[1].id, e3);
        assert_eq!(events[1].message, "installing");
    }

    #[test]
    fn pending_network_roundtrip_and_clear() {
        let dir = tempdir().unwrap();
        let db_path = dir.path().join("control.db");
        let record = json!({
            "token": "abc-123",
            "deadline_epoch": 1798000000u64,
            "mode": "transit_pbr"
        });

        {
            let store = ControlStore::open(&db_path).unwrap();
            assert_eq!(store.load_pending_network().unwrap(), None);
            store.save_pending_network(&record).unwrap();
        }

        let reopened = ControlStore::open(&db_path).unwrap();
        assert_eq!(reopened.load_pending_network().unwrap(), Some(record));
        reopened.clear_pending_network().unwrap();
        assert_eq!(reopened.load_pending_network().unwrap(), None);
    }

    #[test]
    fn pending_topology_isolated_from_pending_network() {
        let dir = tempdir().unwrap();
        let db_path = dir.path().join("control.db");
        let net_rec = json!({"id": "net-1", "nonce": "n-net", "token": "t-net", "deadline_epoch": 1798000100u64});
        let topo_rec = json!({"kind": "topology_switch", "id": "topo-1", "nonce": "n-topo", "token": "t-topo", "deadline_epoch": 1798000200u64});

        {
            let store = ControlStore::open(&db_path).unwrap();
            assert_eq!(store.get_pending_topology().unwrap(), None);
            store.save_pending_network(&net_rec).unwrap();
            store.set_pending_topology(&topo_rec).unwrap();
        }

        let reopened = ControlStore::open(&db_path).unwrap();
        assert_eq!(reopened.load_pending_network().unwrap(), Some(net_rec.clone()));
        assert_eq!(reopened.get_pending_topology().unwrap(), Some(topo_rec.clone()));

        reopened.clear_pending_network().unwrap();
        assert_eq!(reopened.load_pending_network().unwrap(), None);
        assert_eq!(reopened.get_pending_topology().unwrap(), Some(topo_rec));

        reopened.clear_pending_topology().unwrap();
        assert_eq!(reopened.get_pending_topology().unwrap(), None);
    }

    #[test]
    fn list_jobs_running_audit_and_observed_snapshots() {
        let dir = tempdir().unwrap();
        let store = ControlStore::open(&dir.path().join("control.db")).unwrap();

        let j1 = store.create_job("dns.update_cn_ip", &json!({})).unwrap();
        store
            .update_job(
                &j1.id,
                JobState::Succeeded,
                100,
                Some(&json!({"entries": 42})),
                None,
            )
            .unwrap();

        let j2 = store
            .create_job("dns.refresh_adblock", &json!({}))
            .unwrap();
        store
            .update_job(&j2.id, JobState::Running, 35, None, None)
            .unwrap();

        let j3 = store
            .create_job("dns.update_cn_ip", &json!({"retry": true}))
            .unwrap();

        let running = store.list_running_jobs().unwrap();
        let running_ids: Vec<&str> = running.iter().map(|j| j.id.as_str()).collect();
        assert_eq!(running_ids, vec![j2.id.as_str(), j3.id.as_str()]);

        let listed = store.list_jobs(2).unwrap();
        assert_eq!(listed.len(), 2);
        assert_eq!(listed[0].id, j3.id);
        assert_eq!(listed[1].id, j2.id);

        assert_eq!(store.latest_observed().unwrap(), None);
        let snap1 = json!({"control_generation": 1});
        let snap2 = json!({"control_generation": 2, "qdisc_mode": "cake"});
        store.save_observed(&snap1).unwrap();
        store.save_observed(&snap2).unwrap();
        assert_eq!(store.latest_observed().unwrap(), Some(snap2));

        let g1 = store.next_generation("test", "abc").unwrap();
        store
            .record_audit(g1, "updated extras", "core,oxidns", 120, true, "ok")
            .unwrap();
        let audit_count: i64 = store
            .conn
            .lock()
            .unwrap()
            .query_row("SELECT COUNT(*) FROM reconcile_audit", [], |row| row.get(0))
            .unwrap();
        assert_eq!(audit_count, 1);
    }
}
