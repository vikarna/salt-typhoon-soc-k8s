import json
import os
import sqlite3
from pathlib import Path
from typing import List, Optional, Dict, Any
from app.models import ScanResponse, AgentAdvisory, utc_now_iso


class AdvisoryStore:
    """Durable SQLite store for Salt Typhoon scans, advisories, and analyst triage state."""

    def __init__(self, db_path: Optional[str] = None):
        path = db_path or os.getenv("SALT_TYPHOON_DB_PATH", "/var/lib/salt-typhoon/advisories.sqlite")
        self.db_path = Path(path)
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self._init_schema()

    def _conn(self) -> sqlite3.Connection:
        conn = sqlite3.connect(str(self.db_path), timeout=15)
        conn.row_factory = sqlite3.Row
        return conn

    def _init_schema(self) -> None:
        with self._conn() as conn:
            conn.execute("PRAGMA journal_mode=WAL;")
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS scans (
                    scan_id TEXT PRIMARY KEY,
                    started_at TEXT NOT NULL,
                    completed_at TEXT NOT NULL,
                    duration_ms INTEGER NOT NULL,
                    environment TEXT NOT NULL,
                    splunk_mode TEXT NOT NULL,
                    llm_model TEXT NOT NULL,
                    total_agents_run INTEGER NOT NULL,
                    alerts_detected INTEGER NOT NULL,
                    payload_json TEXT NOT NULL
                )
                """
            )
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS advisories (
                    advisory_id TEXT PRIMARY KEY,
                    scan_id TEXT NOT NULL,
                    detected_at TEXT NOT NULL,
                    ttp_id TEXT NOT NULL,
                    agent_name TEXT NOT NULL,
                    severity TEXT NOT NULL,
                    confidence REAL NOT NULL,
                    is_false_positive INTEGER NOT NULL,
                    status TEXT NOT NULL DEFAULT 'open',
                    analyst_note TEXT DEFAULT '',
                    updated_at TEXT NOT NULL,
                    payload_json TEXT NOT NULL
                )
                """
            )

    def save_scan(self, scan: ScanResponse) -> None:
        now = utc_now_iso()
        with self._conn() as conn:
            conn.execute(
                """
                INSERT OR REPLACE INTO scans
                (scan_id, started_at, completed_at, duration_ms, environment, splunk_mode, llm_model, total_agents_run, alerts_detected, payload_json)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    scan.scan_id,
                    scan.started_at,
                    scan.completed_at,
                    scan.duration_ms,
                    scan.environment,
                    scan.splunk_mode,
                    scan.llm_model,
                    scan.total_agents_run,
                    scan.alerts_detected,
                    scan.model_dump_json(),
                ),
            )
            for adv in scan.advisories:
                conn.execute(
                    """
                    INSERT OR REPLACE INTO advisories
                    (advisory_id, scan_id, detected_at, ttp_id, agent_name, severity, confidence, is_false_positive, status, analyst_note, updated_at, payload_json)
                    VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, '', ?, ?)
                    """,
                    (
                        adv.advisory_id,
                        scan.scan_id,
                        adv.detected_at,
                        adv.ttp_id,
                        adv.agent_name,
                        adv.severity,
                        adv.confidence,
                        1 if adv.is_false_positive else 0,
                        adv.status,
                        now,
                        adv.model_dump_json(),
                    ),
                )

    def list_scans(self, limit: int = 20) -> List[Dict[str, Any]]:
        with self._conn() as conn:
            rows = conn.execute(
                "SELECT scan_id, started_at, completed_at, duration_ms, splunk_mode, llm_model, total_agents_run, alerts_detected FROM scans ORDER BY started_at DESC LIMIT ?",
                (limit,),
            ).fetchall()
            return [dict(r) for r in rows]

    def list_advisories(self, limit: int = 50, status: Optional[str] = None) -> List[Dict[str, Any]]:
        with self._conn() as conn:
            if status:
                rows = conn.execute(
                    "SELECT payload_json, status, analyst_note FROM advisories WHERE status = ? ORDER BY detected_at DESC LIMIT ?",
                    (status, limit),
                ).fetchall()
            else:
                rows = conn.execute(
                    "SELECT payload_json, status, analyst_note FROM advisories ORDER BY detected_at DESC LIMIT ?",
                    (limit,),
                ).fetchall()
            out = []
            for r in rows:
                item = json.loads(r["payload_json"])
                item["status"] = r["status"]
                item["analyst_note"] = r["analyst_note"]
                out.append(item)
            return out

    def update_advisory_status(self, advisory_id: str, status: str, note: str = "") -> bool:
        with self._conn() as conn:
            cur = conn.execute(
                "UPDATE advisories SET status = ?, analyst_note = ?, updated_at = ? WHERE advisory_id = ?",
                (status, note, utc_now_iso(), advisory_id),
            )
            return cur.rowcount > 0

    def counts(self) -> Dict[str, int]:
        with self._conn() as conn:
            scans = conn.execute("SELECT COUNT(*) FROM scans").fetchone()[0]
            advisories = conn.execute("SELECT COUNT(*) FROM advisories").fetchone()[0]
            open_adv = conn.execute("SELECT COUNT(*) FROM advisories WHERE status = 'open'").fetchone()[0]
            return {"scans": scans, "advisories": advisories, "open_advisories": open_adv}
