use anyhow::Result;
use omni_proto::{AuditRecord, RiskLevel};
use rusqlite::{params, Connection};
use std::path::Path;
use std::sync::Mutex;

pub struct AuditStore {
    conn: Mutex<Connection>,
}

impl AuditStore {
    pub fn open(path: &Path) -> Result<Self> {
        let conn = Connection::open(path)?;
        Self::init(conn)
    }

    pub fn in_memory() -> Result<Self> {
        let conn = Connection::open_in_memory()?;
        Self::init(conn)
    }

    fn init(conn: Connection) -> Result<Self> {
        conn.execute_batch(
            "CREATE TABLE IF NOT EXISTS audit_log (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                ts INTEGER NOT NULL,
                node_id TEXT NOT NULL,
                tool TEXT NOT NULL,
                risk_level TEXT NOT NULL,
                summary TEXT NOT NULL,
                params_json TEXT NOT NULL,
                status TEXT NOT NULL,
                latency_ms INTEGER NOT NULL,
                result_summary TEXT NOT NULL
            );
            CREATE INDEX IF NOT EXISTS idx_audit_ts ON audit_log(ts DESC);
            CREATE INDEX IF NOT EXISTS idx_audit_node ON audit_log(node_id);",
        )?;
        Ok(Self {
            conn: Mutex::new(conn),
        })
    }

    #[allow(clippy::too_many_arguments)]
    pub fn record(
        &self,
        node_id: &str,
        tool: &str,
        risk_level: RiskLevel,
        summary: &str,
        params_json: &str,
        status: &str,
        latency_ms: i64,
        result_summary: &str,
    ) -> Result<AuditRecord> {
        let ts = chrono::Utc::now().timestamp_millis();
        let risk_str = serde_json::to_string(&risk_level)?
            .trim_matches('"')
            .to_string();
        let conn = self.conn.lock().unwrap();
        conn.execute(
            "INSERT INTO audit_log (ts, node_id, tool, risk_level, summary, params_json, status, latency_ms, result_summary) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)",
            params![ts, node_id, tool, risk_str, summary, params_json, status, latency_ms, result_summary],
        )?;
        let id = conn.last_insert_rowid();
        Ok(AuditRecord {
            id,
            ts,
            node_id: node_id.into(),
            tool: tool.into(),
            risk_level,
            summary: summary.into(),
            params_json: params_json.into(),
            status: status.into(),
            latency_ms,
            result_summary: result_summary.into(),
        })
    }

    pub fn list_recent(&self, limit: usize, node_filter: Option<&str>) -> Result<Vec<AuditRecord>> {
        let conn = self.conn.lock().unwrap();
        let mut out = Vec::new();
        if let Some(node) = node_filter {
            let mut stmt = conn.prepare("SELECT id, ts, node_id, tool, risk_level, summary, params_json, status, latency_ms, result_summary FROM audit_log WHERE node_id = ?1 ORDER BY id DESC LIMIT ?2")?;
            let rows = stmt.query_map(params![node, limit as i64], map_row)?;
            for r in rows {
                out.push(r?);
            }
        } else {
            let mut stmt = conn.prepare("SELECT id, ts, node_id, tool, risk_level, summary, params_json, status, latency_ms, result_summary FROM audit_log ORDER BY id DESC LIMIT ?1")?;
            let rows = stmt.query_map(params![limit as i64], map_row)?;
            for r in rows {
                out.push(r?);
            }
        }
        Ok(out)
    }
}

fn map_row(row: &rusqlite::Row<'_>) -> rusqlite::Result<AuditRecord> {
    let risk_raw: String = row.get(4)?;
    let risk_level: RiskLevel =
        serde_json::from_str(&format!("\"{}\"", risk_raw)).unwrap_or(RiskLevel::L1Write);
    Ok(AuditRecord {
        id: row.get(0)?,
        ts: row.get(1)?,
        node_id: row.get(2)?,
        tool: row.get(3)?,
        risk_level,
        summary: row.get(5)?,
        params_json: row.get(6)?,
        status: row.get(7)?,
        latency_ms: row.get(8)?,
        result_summary: row.get(9)?,
    })
}
