import os
import threading
import time
from pathlib import Path
from typing import Optional
from fastapi import FastAPI, HTTPException, Query
from fastapi.responses import HTMLResponse
from pydantic import BaseModel
from app.config_loader import load_config
from app.orchestrator import AgentOrchestrator
from app.models import ScanResponse
from app.store import AdvisoryStore
from app.simulator import emit_ttp_events

config = load_config()
store = AdvisoryStore()
orchestrator = AgentOrchestrator(config, store=store)

_sched_state = {
    "enabled": False,
    "interval_seconds": int(os.getenv("SCAN_INTERVAL_SECONDS", "300")),
    "last_scan_id": None,
    "last_run_at": None,
    "last_error": "",
}
_sched_lock = threading.Lock()


def _scheduler_loop() -> None:
    while True:
        time.sleep(5)
        with _sched_lock:
            enabled = _sched_state["enabled"]
            interval = max(30, int(_sched_state["interval_seconds"]))
            last_run = _sched_state["last_run_at"] or 0
        if not enabled:
            continue
        if time.time() - last_run >= interval:
            try:
                res = orchestrator.run_scan()
                with _sched_lock:
                    _sched_state["last_scan_id"] = res.scan_id
                    _sched_state["last_run_at"] = time.time()
                    _sched_state["last_error"] = ""
            except Exception as exc:
                with _sched_lock:
                    _sched_state["last_run_at"] = time.time()
                    _sched_state["last_error"] = str(exc)


threading.Thread(target=_scheduler_loop, daemon=True).start()

app = FastAPI(
    title="AI-NetSecOps Salt Typhoon 7-Agent SOC (Production)",
    version="2.0.0",
    root_path=os.getenv("ROOT_PATH", ""),
    description="Production Phase 1 Detection & Advisory 7-Agent SOC backed by live Splunk MCP and Amazon Bedrock / vLLM.",
)

STATIC_INDEX = Path(__file__).resolve().parent / "static" / "index.html"


class StatusUpdate(BaseModel):
    status: str  # open | approved | dismissed
    note: str = ""


class SchedulerControl(BaseModel):
    enabled: bool
    interval_seconds: Optional[int] = None


@app.get("/", response_class=HTMLResponse)
def dashboard():
    return STATIC_INDEX.read_text(encoding="utf-8")


@app.get("/health")
def health():
    return {
        "status": "ok",
        "version": "2.0.0",
        "environment": config["environment"]["name"],
        "phase": config["environment"]["phase"],
        "splunk_mode": "live_mcp",
        "splunk_mcp_url": config["splunk"]["mcp_url"],
        "llm_provider": orchestrator.llm.provider_name,
        "llm_model": orchestrator.llm.model,
        "agents_loaded": len(orchestrator.agents),
        "db_counts": store.counts(),
        "scheduler": _sched_state,
    }


@app.post("/simulate/{ttp_id}")
def simulate_telemetry(ttp_id: str):
    ttp = ttp_id.upper()
    valid = {"ALL", "ST-TTP-1", "ST-TTP-2", "ST-TTP-3", "ST-TTP-4", "ST-TTP-5", "ST-TTP-6", "ST-TTP-7"}
    if ttp not in valid:
        raise HTTPException(status_code=400, detail=f"Invalid ttp_id: {ttp_id}")
    counts = emit_ttp_events(ttp)
    return {"status": "emitted_to_splunk_monitor", "ttp_id": ttp, "events_written": counts}


@app.post("/scan", response_model=ScanResponse)
def run_all_agents(
    earliest: Optional[str] = Query(default=None, description="Splunk earliest time, e.g. -15m, -24h"),
    latest: Optional[str] = Query(default=None, description="Splunk latest time, e.g. now"),
):
    return orchestrator.run_scan(earliest=earliest, latest=latest)


@app.post("/scan/{ttp_id}", response_model=ScanResponse)
def run_single_agent(
    ttp_id: str,
    earliest: Optional[str] = Query(default=None),
    latest: Optional[str] = Query(default=None),
):
    res = orchestrator.run_scan(ttp_filter=ttp_id.upper(), earliest=earliest, latest=latest)
    if res.total_agents_run == 0:
        raise HTTPException(status_code=404, detail=f"TTP {ttp_id} not found or disabled.")
    return res


@app.get("/scans")
def list_scans(limit: int = Query(default=20, ge=1, le=100)):
    return store.list_scans(limit=limit)


@app.get("/advisories")
def list_advisories(
    limit: int = Query(default=50, ge=1, le=200),
    status: Optional[str] = Query(default=None),
):
    return store.list_advisories(limit=limit, status=status)


@app.post("/advisories/{advisory_id}/status")
def update_advisory(advisory_id: str, body: StatusUpdate):
    if body.status not in {"open", "approved", "dismissed"}:
        raise HTTPException(status_code=400, detail="status must be open, approved, or dismissed")
    ok = store.update_advisory_status(advisory_id, body.status, body.note)
    if not ok:
        raise HTTPException(status_code=404, detail=f"Advisory {advisory_id} not found")
    return {"advisory_id": advisory_id, "status": body.status}


@app.get("/scheduler")
def get_scheduler():
    return _sched_state


@app.post("/scheduler/control")
def control_scheduler(body: SchedulerControl):
    with _sched_lock:
        _sched_state["enabled"] = body.enabled
        if body.interval_seconds is not None:
            _sched_state["interval_seconds"] = max(30, body.interval_seconds)
    return _sched_state
