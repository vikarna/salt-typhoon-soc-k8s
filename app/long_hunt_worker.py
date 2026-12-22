"""
Long-Running Asynchronous Multi-Device Threat-Hunting Engine (Built for 1x On-Prem H100 GPU).

Designed to sweep hours or days of multi-device Splunk logs sequentially across
UC-27 (External Perimeter & Offline TI), UC-28 (Multi-Device Behavioral Signatures),
and UC-29 (Cross-Device Kill-Chain) without overwhelming a single-GPU vLLM server
or hitting HTTP request timeouts.

Features:
  - Slices large time windows (e.g., 24h / 72h / 168h) into compact chunks (e.g., 2h).
  - Strictly sequential execution (1 LLM inference at a time) + configurable pacing
    pause so live SOC webhooks retain responsive latency on the H100.
  - Durable SQLite checkpointing (hunt_jobs + hunt_findings + hunt_schedule) so progress,
    findings, and the daily schedule survive pod restarts.
  - Built-in DailyHuntScheduler (runs once per day at configurable IST time, default 02:00 IST)
    plus on-demand Start / Stop controls exposed on the Orchestrator UI.
  - Works both via FastAPI background threads (POST /hunt/start) and as a standalone
    continuous K8s worker:
      python3 -m app.long_hunt_worker --agents UC-27,UC-28,UC-29 --lookback-hours 24 --slice-hours 2 --continuous
"""
import argparse
import json
import os
import sqlite3
import tempfile
import threading
import time
import uuid
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional, Tuple

from app.agents import ALL_AGENTS
from app.llm_client import BedrockLLMClient, VLLMClient
from app.splunk_client import SplunkMCPClient
from app.threat_intel import get_offline_threat_intel

IST_TZ = timezone(timedelta(hours=5, minutes=30))


def _utc_now() -> str:
    return datetime.now(timezone.utc).isoformat()


def _default_db_path() -> str:
    env_path = os.getenv("HUNT_DB_PATH", "").strip()
    if env_path:
        return env_path
    if os.path.isdir("/data") and os.access("/data", os.W_OK):
        return "/data/hunt_jobs.sqlite"
    return str(Path(tempfile.gettempdir()) / "ai_netsecops_hunt_jobs.sqlite")


class HuntStore:
    """SQLite persistence for long-running hunt jobs, findings, and daily schedule."""

    def __init__(self, db_path: Optional[str] = None):
        self.db_path = db_path or _default_db_path()
        Path(self.db_path).parent.mkdir(parents=True, exist_ok=True)
        self._lock = threading.Lock()
        self._init_schema()

    def _conn(self) -> sqlite3.Connection:
        conn = sqlite3.connect(self.db_path, timeout=30)
        conn.row_factory = sqlite3.Row
        return conn

    def _init_schema(self) -> None:
        with self._lock, self._conn() as conn:
            conn.executescript(
                """
                CREATE TABLE IF NOT EXISTS hunt_jobs (
                    job_id TEXT PRIMARY KEY,
                    status TEXT NOT NULL,
                    agents_json TEXT NOT NULL,
                    lookback_hours INTEGER NOT NULL,
                    slice_hours INTEGER NOT NULL,
                    total_slices INTEGER NOT NULL,
                    completed_slices INTEGER NOT NULL DEFAULT 0,
                    findings_count INTEGER NOT NULL DEFAULT 0,
                    alerts_count INTEGER NOT NULL DEFAULT 0,
                    errors_count INTEGER NOT NULL DEFAULT 0,
                    current_step TEXT DEFAULT '',
                    created_at TEXT NOT NULL,
                    updated_at TEXT NOT NULL,
                    finished_at TEXT DEFAULT ''
                );
                CREATE TABLE IF NOT EXISTS hunt_findings (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    job_id TEXT NOT NULL,
                    ttp_id TEXT NOT NULL,
                    agent_name TEXT NOT NULL,
                    slice_earliest TEXT NOT NULL,
                    slice_latest TEXT NOT NULL,
                    outcome TEXT NOT NULL,
                    matched_events INTEGER NOT NULL DEFAULT 0,
                    duration_ms INTEGER NOT NULL DEFAULT 0,
                    severity TEXT DEFAULT '',
                    title TEXT DEFAULT '',
                    advisory_json TEXT DEFAULT '',
                    error TEXT DEFAULT '',
                    created_at TEXT NOT NULL
                );
                CREATE TABLE IF NOT EXISTS hunt_schedule (
                    id INTEGER PRIMARY KEY CHECK (id = 1),
                    enabled INTEGER NOT NULL DEFAULT 1,
                    hour_ist INTEGER NOT NULL DEFAULT 2,
                    minute_ist INTEGER NOT NULL DEFAULT 0,
                    lookback_hours INTEGER NOT NULL DEFAULT 24,
                    slice_hours INTEGER NOT NULL DEFAULT 2,
                    agents_json TEXT NOT NULL DEFAULT '["UC-27","UC-28","UC-29"]',
                    last_run_date_ist TEXT DEFAULT '',
                    last_job_id TEXT DEFAULT '',
                    updated_at TEXT NOT NULL
                );
                """
            )
            row = conn.execute("SELECT id FROM hunt_schedule WHERE id = 1").fetchone()
            if not row:
                conn.execute(
                    """
                    INSERT INTO hunt_schedule (
                        id, enabled, hour_ist, minute_ist, lookback_hours,
                        slice_hours, agents_json, last_run_date_ist, last_job_id, updated_at
                    ) VALUES (1, 1, 2, 0, 24, 2, ?, '', '', ?)
                    """,
                    (json.dumps(["UC-27", "UC-28", "UC-29"]), _utc_now()),
                )

    def create_job(
        self, job_id: str, agents: List[str], lookback_hours: int, slice_hours: int, total_slices: int
    ) -> Dict[str, Any]:
        now = _utc_now()
        with self._lock, self._conn() as conn:
            conn.execute(
                """
                INSERT INTO hunt_jobs (
                    job_id, status, agents_json, lookback_hours, slice_hours,
                    total_slices, created_at, updated_at
                ) VALUES (?, 'running', ?, ?, ?, ?, ?, ?)
                """,
                (job_id, json.dumps(agents), lookback_hours, slice_hours, total_slices, now, now),
            )
        return self.get_job(job_id) or {}

    def update_progress(
        self,
        job_id: str,
        completed_slices: int,
        current_step: str,
        findings_delta: int = 0,
        alerts_delta: int = 0,
        errors_delta: int = 0,
    ) -> None:
        with self._lock, self._conn() as conn:
            conn.execute(
                """
                UPDATE hunt_jobs
                SET completed_slices = ?,
                    current_step = ?,
                    findings_count = findings_count + ?,
                    alerts_count = alerts_count + ?,
                    errors_count = errors_count + ?,
                    updated_at = ?
                WHERE job_id = ?
                """,
                (completed_slices, current_step, findings_delta, alerts_delta, errors_delta, _utc_now(), job_id),
            )

    def finish_job(self, job_id: str, status: str, current_step: str = "completed") -> None:
        now = _utc_now()
        with self._lock, self._conn() as conn:
            conn.execute(
                """
                UPDATE hunt_jobs
                SET status = ?, current_step = ?, updated_at = ?, finished_at = ?
                WHERE job_id = ?
                """,
                (status, current_step, now, now, job_id),
            )

    def mark_interrupted_jobs(self) -> int:
        now = _utc_now()
        with self._lock, self._conn() as conn:
            cur = conn.execute(
                """
                UPDATE hunt_jobs
                SET status = 'stopped', current_step = 'Interrupted by pod restart', updated_at = ?, finished_at = ?
                WHERE status = 'running'
                """,
                (now, now),
            )
            return cur.rowcount

    def record_finding(
        self,
        job_id: str,
        ttp_id: str,
        agent_name: str,
        slice_earliest: str,
        slice_latest: str,
        outcome: str,
        matched_events: int,
        duration_ms: int,
        advisory_dict: Optional[Dict[str, Any]] = None,
        error: str = "",
    ) -> None:
        severity = (advisory_dict or {}).get("severity", "")
        title = (advisory_dict or {}).get("summary", "") or (advisory_dict or {}).get("title", "")
        with self._lock, self._conn() as conn:
            conn.execute(
                """
                INSERT INTO hunt_findings (
                    job_id, ttp_id, agent_name, slice_earliest, slice_latest,
                    outcome, matched_events, duration_ms, severity, title,
                    advisory_json, error, created_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    job_id,
                    ttp_id,
                    agent_name,
                    slice_earliest,
                    slice_latest,
                    outcome,
                    matched_events,
                    duration_ms,
                    severity,
                    title,
                    json.dumps(advisory_dict) if advisory_dict else "",
                    error,
                    _utc_now(),
                ),
            )

    def get_job(self, job_id: str, include_findings: bool = True) -> Optional[Dict[str, Any]]:
        with self._lock, self._conn() as conn:
            row = conn.execute("SELECT * FROM hunt_jobs WHERE job_id = ?", (job_id,)).fetchone()
            if not row:
                return None
            data = dict(row)
            data["agents"] = json.loads(data.pop("agents_json", "[]"))
            data["progress_pct"] = (
                round((data["completed_slices"] / data["total_slices"]) * 100, 1)
                if data["total_slices"] > 0
                else 100.0
            )
            if include_findings:
                frows = conn.execute(
                    "SELECT * FROM hunt_findings WHERE job_id = ? ORDER BY id DESC LIMIT 100",
                    (job_id,),
                ).fetchall()
                findings = []
                for fr in frows:
                    fd = dict(fr)
                    if fd.get("advisory_json"):
                        try:
                            fd["advisory"] = json.loads(fd["advisory_json"])
                        except Exception:
                            fd["advisory"] = None
                    fd.pop("advisory_json", None)
                    findings.append(fd)
                data["findings"] = findings
            return data

    def list_jobs(self, limit: int = 20) -> List[Dict[str, Any]]:
        with self._lock, self._conn() as conn:
            rows = conn.execute(
                "SELECT * FROM hunt_jobs ORDER BY created_at DESC LIMIT ?", (limit,)
            ).fetchall()
            out = []
            for row in rows:
                d = dict(row)
                d["agents"] = json.loads(d.pop("agents_json", "[]"))
                d["progress_pct"] = (
                    round((d["completed_slices"] / d["total_slices"]) * 100, 1)
                    if d["total_slices"] > 0
                    else 100.0
                )
                out.append(d)
            return out

    def get_schedule(self) -> Dict[str, Any]:
        with self._lock, self._conn() as conn:
            row = conn.execute("SELECT * FROM hunt_schedule WHERE id = 1").fetchone()
            if not row:
                return {
                    "enabled": True,
                    "hour_ist": 2,
                    "minute_ist": 0,
                    "lookback_hours": 24,
                    "slice_hours": 2,
                    "agents": ["UC-27", "UC-28", "UC-29"],
                    "last_run_date_ist": "",
                    "last_job_id": "",
                    "updated_at": _utc_now(),
                }
            d = dict(row)
            d["enabled"] = bool(d["enabled"])
            d["agents"] = json.loads(d.pop("agents_json", '["UC-27","UC-28","UC-29"]'))
            return d

    def update_schedule(
        self,
        enabled: Optional[bool] = None,
        hour_ist: Optional[int] = None,
        minute_ist: Optional[int] = None,
        lookback_hours: Optional[int] = None,
        slice_hours: Optional[int] = None,
        agents: Optional[List[str]] = None,
    ) -> Dict[str, Any]:
        cur = self.get_schedule()
        new_enabled = cur["enabled"] if enabled is None else bool(enabled)
        new_hour = cur["hour_ist"] if hour_ist is None else max(0, min(23, int(hour_ist)))
        new_minute = cur["minute_ist"] if minute_ist is None else max(0, min(59, int(minute_ist)))
        new_lookback = cur["lookback_hours"] if lookback_hours is None else max(1, min(720, int(lookback_hours)))
        new_slice = cur["slice_hours"] if slice_hours is None else max(1, min(24, int(slice_hours)))
        new_agents = cur["agents"] if not agents else [a.strip().upper() for a in agents if a.strip()]
        with self._lock, self._conn() as conn:
            conn.execute(
                """
                UPDATE hunt_schedule
                SET enabled = ?, hour_ist = ?, minute_ist = ?, lookback_hours = ?,
                    slice_hours = ?, agents_json = ?, updated_at = ?
                WHERE id = 1
                """,
                (
                    1 if new_enabled else 0,
                    new_hour,
                    new_minute,
                    new_lookback,
                    new_slice,
                    json.dumps(new_agents),
                    _utc_now(),
                ),
            )
        return self.get_schedule()

    def mark_schedule_run(self, date_ist: str, job_id: str) -> None:
        with self._lock, self._conn() as conn:
            conn.execute(
                "UPDATE hunt_schedule SET last_run_date_ist = ?, last_job_id = ?, updated_at = ? WHERE id = 1",
                (date_ist, job_id, _utc_now()),
            )


def build_time_slices(lookback_hours: int, slice_hours: int) -> List[Tuple[str, str]]:
    """Build Splunk relative time-slice pairs from most recent backward."""
    slices: List[Tuple[str, str]] = []
    step = max(1, slice_hours)
    total = max(step, lookback_hours)
    cursor = 0
    while cursor < total:
        end_h = cursor
        start_h = min(total, cursor + step)
        earliest = f"-{start_h}h"
        latest = "now" if end_h == 0 else f"-{end_h}h"
        slices.append((earliest, latest))
        cursor = start_h
    return slices


class LongRunningThreatHunter:
    """Manages sequential, paced, multi-hour threat-hunting jobs on a single GPU."""

    def __init__(
        self,
        splunk_client: Any,
        llm_client: Any,
        store: Optional[HuntStore] = None,
        slice_sleep_seconds: float = 5.0,
        on_advisory: Optional[Callable[[str, Any], None]] = None,
    ):
        self.splunk = splunk_client
        self.llm = llm_client
        self.store = store or HuntStore()
        self.store.mark_interrupted_jobs()
        self.slice_sleep_seconds = slice_sleep_seconds
        self.on_advisory = on_advisory
        self._agent_map = {cls.ttp_id: cls for cls in ALL_AGENTS}
        self._gpu_lock = threading.Lock()
        self._state_lock = threading.Lock()
        self._stop_flags: Dict[str, threading.Event] = {}

    def active_job_id(self) -> Optional[str]:
        with self._state_lock:
            for jid, evt in self._stop_flags.items():
                if not evt.is_set():
                    return jid
            return next(iter(self._stop_flags.keys()), None)

    def start_job(
        self,
        agent_ids: Optional[List[str]] = None,
        lookback_hours: int = 24,
        slice_hours: int = 2,
    ) -> Dict[str, Any]:
        selected = [a.upper() for a in (agent_ids or ["UC-27", "UC-28", "UC-29"]) if a.upper() in self._agent_map]
        if not selected:
            raise ValueError(f"No valid hunting agents selected. Available: {sorted(self._agent_map)}")

        with self._state_lock:
            if self._stop_flags:
                running_id = next(iter(self._stop_flags.keys()))
                raise RuntimeError(
                    f"Threat hunt job {running_id} is already running. Stop it before starting a new one."
                )
            slices = build_time_slices(lookback_hours, slice_hours)
            total_units = len(selected) * len(slices)
            job_id = f"HUNT-{uuid.uuid4().hex[:10]}"
            stop_evt = threading.Event()
            self._stop_flags[job_id] = stop_evt

        job = self.store.create_job(job_id, selected, lookback_hours, slice_hours, total_units)
        t = threading.Thread(
            target=self._run_job_thread,
            args=(job_id, selected, slices, stop_evt),
            daemon=True,
            name=f"threat-hunt-{job_id}",
        )
        t.start()
        return job

    def stop_job(self, job_id: str) -> bool:
        with self._state_lock:
            evt = self._stop_flags.get(job_id)
        if evt:
            evt.set()
            cur = self.store.get_job(job_id, include_findings=False) or {}
            self.store.update_progress(
                job_id,
                cur.get("completed_slices", 0),
                "Stop requested — finishing current GPU slice...",
            )
            return True
        existing = self.store.get_job(job_id, include_findings=False)
        if existing and existing.get("status") == "running":
            self.store.finish_job(job_id, "stopped", "Stopped by operator")
            return True
        return False

    def _run_job_thread(
        self,
        job_id: str,
        agent_ids: List[str],
        slices: List[Tuple[str, str]],
        stop_evt: threading.Event,
    ) -> None:
        completed = 0
        try:
            for earliest, latest in slices:
                for ttp_id in agent_ids:
                    if stop_evt.is_set():
                        self.store.finish_job(
                            job_id, "stopped", f"Stopped at {completed}/{len(slices) * len(agent_ids)}"
                        )
                        return

                    agent_cls = self._agent_map[ttp_id]
                    agent = agent_cls(self.splunk, self.llm)
                    step_label = f"{ttp_id} ({earliest} -> {latest})"
                    self.store.update_progress(job_id, completed, f"Running {step_label}")

                    # Strict single-GPU serialization so H100 never queues/OOMs
                    with self._gpu_lock:
                        status, advisory = agent.run(earliest=earliest, latest=latest)

                    completed += 1
                    adv_dict = advisory.model_dump() if advisory else None
                    is_alert = status.outcome == "alert"
                    is_err = status.outcome == "error"
                    has_finding = status.outcome in ("alert", "false_positive", "error")

                    if has_finding:
                        self.store.record_finding(
                            job_id=job_id,
                            ttp_id=ttp_id,
                            agent_name=agent.agent_name,
                            slice_earliest=earliest,
                            slice_latest=latest,
                            outcome=status.outcome,
                            matched_events=status.matched_events,
                            duration_ms=status.duration_ms,
                            advisory_dict=adv_dict,
                            error=status.error or "",
                        )

                    if is_alert and advisory is not None and self.on_advisory is not None:
                        try:
                            self.on_advisory(job_id, advisory)
                        except Exception:
                            pass

                    self.store.update_progress(
                        job_id,
                        completed,
                        f"Done {step_label} -> {status.outcome}",
                        findings_delta=1 if has_finding else 0,
                        alerts_delta=1 if is_alert else 0,
                        errors_delta=1 if is_err else 0,
                    )

                    if self.slice_sleep_seconds > 0 and not stop_evt.is_set():
                        stop_evt.wait(timeout=self.slice_sleep_seconds)

            self.store.finish_job(job_id, "completed", "All time slices completed")
        except Exception as exc:
            self.store.finish_job(job_id, "failed", f"Unhandled error: {exc}")
        finally:
            with self._state_lock:
                self._stop_flags.pop(job_id, None)


class DailyHuntScheduler:
    """Runs the multi-device threat hunt automatically once per day at the configured IST time."""

    def __init__(self, hunter: LongRunningThreatHunter, poll_seconds: float = 30.0):
        self.hunter = hunter
        self.poll_seconds = poll_seconds
        self._stop = threading.Event()
        self._thread: Optional[threading.Thread] = None

    def start(self) -> None:
        if self._thread and self._thread.is_alive():
            return
        self._thread = threading.Thread(target=self._loop, daemon=True, name="daily-hunt-scheduler")
        self._thread.start()

    def stop(self) -> None:
        self._stop.set()

    def next_run_label(self, now_ist: Optional[datetime] = None) -> str:
        sched = self.hunter.store.get_schedule()
        if not sched.get("enabled"):
            return "Paused"
        now = now_ist or datetime.now(IST_TZ)
        today_str = now.strftime("%Y-%m-%d")
        target = now.replace(
            hour=int(sched.get("hour_ist", 2)),
            minute=int(sched.get("minute_ist", 0)),
            second=0,
            microsecond=0,
        )
        if sched.get("last_run_date_ist") == today_str or now >= target:
            target = target + timedelta(days=1)
        return target.strftime("%Y-%m-%d %H:%M IST")

    def _loop(self) -> None:
        while not self._stop.is_set():
            try:
                sched = self.hunter.store.get_schedule()
                if sched.get("enabled") and not self.hunter.active_job_id():
                    now = datetime.now(IST_TZ)
                    today_str = now.strftime("%Y-%m-%d")
                    target_hour = int(sched.get("hour_ist", 2))
                    target_min = int(sched.get("minute_ist", 0))
                    if (
                        sched.get("last_run_date_ist") != today_str
                        and (now.hour, now.minute) >= (target_hour, target_min)
                    ):
                        job = self.hunter.start_job(
                            agent_ids=sched.get("agents") or ["UC-27", "UC-28", "UC-29"],
                            lookback_hours=int(sched.get("lookback_hours", 24)),
                            slice_hours=int(sched.get("slice_hours", 2)),
                        )
                        self.hunter.store.mark_schedule_run(today_str, job["job_id"])
            except Exception:
                pass
            self._stop.wait(timeout=self.poll_seconds)


def _cli_main() -> int:
    parser = argparse.ArgumentParser(
        description="Run long-running air-gapped multi-device threat-hunting agents against Splunk + local Foundation-Sec H100."
    )
    parser.add_argument("--agents", default="UC-27,UC-28,UC-29", help="Comma-separated agent TTP IDs.")
    parser.add_argument("--lookback-hours", type=int, default=24, help="Total hours to sweep per cycle (default: 24).")
    parser.add_argument("--slice-hours", type=int, default=2, help="Window size per chunk in hours (default: 2).")
    parser.add_argument("--sleep-seconds", type=float, default=5.0, help="GPU pacing pause between slices (default: 5).")
    parser.add_argument("--continuous", action="store_true", help="Loop indefinitely for continuous multi-hour hunting.")
    parser.add_argument("--interval-minutes", type=int, default=60, help="Pause between continuous cycles (default: 60).")
    args = parser.parse_args()

    ti = get_offline_threat_intel()
    print("[ThreatHunter] Offline Threat Intel loaded:", json.dumps(ti.summary(), indent=2))

    splunk_client = SplunkMCPClient(
        base_url=os.getenv("SPLUNK_MCP_URL", "http://localhost:8090/mcp"),
        token=os.getenv("SPLUNK_TOKEN", "") or os.getenv("SPLUNK_MCP_TOKEN", ""),
        timeout=int(os.getenv("SPLUNK_TIMEOUT_SECONDS", "120")),
        verify_ssl=os.getenv("SPLUNK_MCP_VERIFY_SSL", "false").lower() == "true",
    )

    provider = os.getenv("LLM_PROVIDER", "vllm").lower()
    if provider == "bedrock":
        llm_client = BedrockLLMClient(
            model=os.getenv("LLM_MODEL", "amazon.nova-lite-v1:0"),
            region=os.getenv("BEDROCK_REGION", "us-east-1"),
            temperature=float(os.getenv("LLM_TEMPERATURE", "0.1")),
            max_tokens=int(os.getenv("LLM_MAX_TOKENS", "1400")),
            retries=int(os.getenv("LLM_RETRIES", "2")),
        )
    else:
        llm_client = VLLMClient(
            base_url=os.getenv("LLM_BASE_URL", "http://vllm-service.ai-netsecops.svc.cluster.local:8000/v1"),
            api_key=os.getenv("LLM_API_KEY", "EMPTY"),
            model=os.getenv("LLM_MODEL", "fdtn-ai/Foundation-Sec-8B-Instruct"),
            temperature=float(os.getenv("LLM_TEMPERATURE", "0.1")),
            max_tokens=int(os.getenv("LLM_MAX_TOKENS", "1400")),
            retries=int(os.getenv("LLM_RETRIES", "3")),
            timeout=float(os.getenv("LLM_TIMEOUT_SECONDS", "600")),
        )

    hunter = LongRunningThreatHunter(
        splunk_client=splunk_client,
        llm_client=llm_client,
        slice_sleep_seconds=args.sleep_seconds,
    )
    agent_ids = [a.strip().upper() for a in args.agents.split(",") if a.strip()]

    while True:
        job = hunter.start_job(
            agent_ids=agent_ids,
            lookback_hours=args.lookback_hours,
            slice_hours=args.slice_hours,
        )
        job_id = job["job_id"]
        print(f"[ThreatHunter] Started job {job_id} ({agent_ids}, {args.lookback_hours}h in {args.slice_hours}h slices)")
        while True:
            state = hunter.store.get_job(job_id, include_findings=False)
            if not state or state["status"] in ("completed", "failed", "stopped"):
                print(f"[ThreatHunter] Finished job {job_id}: {json.dumps(state)}")
                break
            print(
                f"[ThreatHunter] {job_id}: {state['completed_slices']}/{state['total_slices']} "
                f"({state['progress_pct']}%) | alerts={state['alerts_count']} | {state['current_step']}"
            )
            time.sleep(15)

        if not args.continuous:
            break
        print(f"[ThreatHunter] Sleeping {args.interval_minutes} minutes before next sweep...")
        time.sleep(args.interval_minutes * 60)

    return 0


if __name__ == "__main__":
    raise SystemExit(_cli_main())
