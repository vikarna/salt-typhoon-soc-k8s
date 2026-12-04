import hashlib
import json
import os
import sqlite3
import time
from pathlib import Path
from typing import List, Optional, Dict, Any
from app.models import ScanResponse, AgentAdvisory, utc_now_iso


class AdvisoryStore:
    """Durable SQLite store for scans, advisories, webhook receipts, and deduplication."""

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
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS webhook_events (
                    event_id TEXT PRIMARY KEY,
                    received_at TEXT NOT NULL,
                    received_ts REAL NOT NULL,
                    ttp_id TEXT NOT NULL,
                    splunk_sid TEXT NOT NULL,
                    search_name TEXT NOT NULL,
                    dedup_key TEXT NOT NULL,
                    state TEXT NOT NULL,
                    advisory_id TEXT DEFAULT '',
                    error TEXT DEFAULT ''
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
                self._insert_advisory(conn, scan.scan_id, adv, now)

    def save_advisory(self, source_id: str, adv: AgentAdvisory) -> None:
        with self._conn() as conn:
            self._insert_advisory(conn, source_id, adv, utc_now_iso())

    def _insert_advisory(self, conn: sqlite3.Connection, source_id: str, adv: AgentAdvisory, now: str) -> None:
        conn.execute(
            """
            INSERT OR REPLACE INTO advisories
            (advisory_id, scan_id, detected_at, ttp_id, agent_name, severity, confidence, is_false_positive, status, analyst_note, updated_at, payload_json)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, '', ?, ?)
            """,
            (
                adv.advisory_id,
                source_id,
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

    def compute_dedup_key(self, ttp_id: str, sid: str, result: Dict[str, Any]) -> str:
        raw = f"{ttp_id}|{sid}" if sid else f"{ttp_id}|{json.dumps(result, sort_keys=True, default=str)}"
        return hashlib.sha256(raw.encode("utf-8")).hexdigest()[:24]

    def is_duplicate_webhook(self, dedup_key: str, window_seconds: int = 300) -> bool:
        if window_seconds <= 0:
            return False
        cutoff = time.time() - window_seconds
        with self._conn() as conn:
            row = conn.execute(
                "SELECT event_id FROM webhook_events WHERE dedup_key = ? AND received_ts >= ? AND state != 'error' LIMIT 1",
                (dedup_key, cutoff),
            ).fetchone()
            return row is not None

    def record_webhook(self, event_id: str, ttp_id: str, sid: str, search_name: str, dedup_key: str, state: str = "accepted") -> None:
        with self._conn() as conn:
            conn.execute(
                """
                INSERT OR REPLACE INTO webhook_events
                (event_id, received_at, received_ts, ttp_id, splunk_sid, search_name, dedup_key, state, advisory_id, error)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, '', '')
                """,
                (event_id, utc_now_iso(), time.time(), ttp_id, sid, search_name, dedup_key, state),
            )

    def update_webhook(self, event_id: str, state: str, advisory_id: str = "", error: str = "") -> None:
        with self._conn() as conn:
            conn.execute(
                "UPDATE webhook_events SET state = ?, advisory_id = ?, error = ? WHERE event_id = ?",
                (state, advisory_id, error, event_id),
            )

    def list_webhooks(self, limit: int = 50) -> List[Dict[str, Any]]:
        with self._conn() as conn:
            rows = conn.execute(
                "SELECT event_id, received_at, ttp_id, splunk_sid, search_name, state, advisory_id, error FROM webhook_events ORDER BY received_ts DESC LIMIT ?",
                (limit,),
            ).fetchall()
            return [dict(r) for r in rows]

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
            webhooks = conn.execute("SELECT COUNT(*) FROM webhook_events").fetchone()[0]
            return {"scans": scans, "advisories": advisories, "open_advisories": open_adv, "webhooks": webhooks}
