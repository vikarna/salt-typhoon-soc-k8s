"""Event-Driven + On-Demand Orchestrator, Dynamic Agent Factory & Executive SOC Dashboard.
- Event-Driven: POST /webhook/splunk & POST /webhook/splunk/{ttp_id} (202 Accepted, dedup, auth)
- Approach 1 Sync: POST /alerts/sync (upserts Splunk Alert Webhooks via Splunk REST API)
- On-the-Fly Agent Factory: POST /agents/synthesize & POST /agents/dynamic/{ttp_id}/activate
  (creates validated declarative agents from new TTPs or Cisco Talos/MISP feeds with zero rebuilds)"""
import hmac
import os
import re
import time
import uuid
from concurrent.futures import ThreadPoolExecutor, as_completed
from pathlib import Path
from typing import Dict, List, Optional, Tuple
import httpx
from fastapi import BackgroundTasks, FastAPI, Header, HTTPException, Query
from fastapi.responses import HTMLResponse, JSONResponse, PlainTextResponse
from pydantic import BaseModel
from app.agents import ALL_AGENTS
from app.agent_factory import AgentFactory, DynamicAgentSpec, DynamicRuntimeAgent
from app.llm_client import BedrockLLMClient, VLLMClient
from app.long_hunt_worker import DailyHuntScheduler, LongRunningThreatHunter
from app.models import AgentAdvisory, AgentRunStatus, ScanResponse, SplunkWebhookPayload, utc_now_iso
from app.splunk_alerts_sync import SplunkAlertSyncer
from app.splunk_client import SplunkMCPClient
from app.store import AdvisoryStore
from app.threat_intel import get_offline_threat_intel

ENVIRONMENT_NAME = os.getenv("ENVIRONMENT_NAME", "aws-eks-poc")
DEPLOYMENT_PHASE = os.getenv("DEPLOYMENT_PHASE", "PHASE_1_ADVISORY_ONLY")
LLM_PROVIDER = os.getenv("LLM_PROVIDER", "bedrock").lower()
LLM_BASE_URL = os.getenv("LLM_BASE_URL", "http://vllm-service.ai-netsecops.svc.cluster.local:8000/v1")
LLM_MODEL = os.getenv("LLM_MODEL", "amazon.nova-lite-v1:0")
LLM_API_KEY = os.getenv("LLM_API_KEY", "EMPTY")
BEDROCK_REGION = os.getenv("BEDROCK_REGION", "us-east-1")
SPLUNK_MCP_URL = os.getenv("SPLUNK_MCP_URL", "http://localhost:8090/mcp")
SPLUNK_TOKEN = os.getenv("SPLUNK_TOKEN", "") or os.getenv("SPLUNK_MCP_TOKEN", "") or os.getenv("SPLUNK_REST_TOKEN", "")
SPLUNK_VERIFY_SSL = os.getenv("SPLUNK_MCP_VERIFY_SSL", "false").lower() == "true"
AGENT_TIMEOUT = float(os.getenv("AGENT_TIMEOUT_SECONDS", "90"))
MAX_WORKERS = int(os.getenv("ORCHESTRATOR_MAX_WORKERS", "6"))
DEFAULT_EARLIEST = os.getenv("SPLUNK_DEFAULT_EARLIEST", "-24h")
DEFAULT_LATEST = os.getenv("SPLUNK_DEFAULT_LATEST", "now")
SIMULATOR_URL = os.getenv("SIMULATOR_URL", "").rstrip("/")
WEBHOOK_SECRET = os.getenv("WEBHOOK_SECRET", "")
WEBHOOK_DEDUP_SECONDS = int(os.getenv("WEBHOOK_DEDUP_SECONDS", "300"))
WEBHOOK_BASE_URL = os.getenv("WEBHOOK_BASE_URL", "http://orchestrator-ui.ai-netsecops.svc.cluster.local").rstrip("/")

DEFAULT_AGENTS = [
    ("ST-TTP-1", "CLI Intent Agent", "http://agent-st-ttp-1:8080"),
    ("ST-TTP-2", "Defense Evasion Agent", "http://agent-st-ttp-2:8080"),
    ("ST-TTP-3", "Config Diff & Network Agent", "http://agent-st-ttp-3:8080"),
    ("ST-TTP-4", "Lateral Movement Agent", "http://agent-st-ttp-4:8080"),
    ("ST-TTP-5", "Telemetry Integrity Agent", "http://agent-st-ttp-5:8080"),
    ("ST-TTP-6", "IAM & Integrity Agent", "http://agent-st-ttp-6:8080"),
    ("ST-TTP-7", "Protocol & Config Integrity Agent", "http://agent-st-ttp-7:8080"),
    ("UC-08", "IP/MPLS Config & Data Exfiltration Agent", "http://agent-uc-08:8080"),
    ("UC-10", "IP/MPLS Lateral & Mgmt Access Agent", "http://agent-uc-10:8080"),
    ("UC-11", "ACI / NX-OS Contract & ACL Security Agent", "http://agent-uc-11:8080"),
    ("UC-12", "ACI Unauthorized APIC API Agent", "http://agent-uc-12:8080"),
    ("UC-13", "NX-OS Guest Shell Misuse Agent", "http://agent-uc-13:8080"),
    ("UC-18", "FTD / FMC & Threat Intel C2 Agent", "http://agent-uc-18:8080"),
    ("UC-19", "Authentication Anomaly Agent", "http://agent-uc-19:8080"),
    ("UC-20", "FTD / FMC Firewall Resilience Agent", "http://agent-uc-20:8080"),
    ("UC-26", "Identity & Access Multi-Account Auth Agent", "http://agent-uc-26:8080"),
    ("AEGIS", "Aegis Cisco Talos -> Jio MISP Threat Intel Agent", "http://agent-aegis:8080"),
]

AGENT_ENDPOINTS: Dict[str, Tuple[str, str]] = {}
for ttp_id, name, default_url in DEFAULT_AGENTS:
    env_key = f"AGENT_{ttp_id.replace('-', '_')}_URL"
    AGENT_ENDPOINTS[ttp_id] = (name, os.getenv(env_key, default_url).rstrip("/"))

store = AdvisoryStore(db_path=os.getenv("SALT_TYPHOON_DB_PATH", "/data/advisories.sqlite"))
splunk_client = SplunkMCPClient(base_url=SPLUNK_MCP_URL, token=SPLUNK_TOKEN, timeout=45, verify_ssl=SPLUNK_VERIFY_SSL)
llm_client = (
    BedrockLLMClient(model=LLM_MODEL, region=BEDROCK_REGION)
    if LLM_PROVIDER == "bedrock"
    else VLLMClient(base_url=LLM_BASE_URL, api_key=LLM_API_KEY, model=LLM_MODEL)
)
agent_factory = AgentFactory(llm_client=llm_client, splunk_client=splunk_client)
alert_syncer = SplunkAlertSyncer()

# Dedicated long-timeout clients for multi-hour single-H100 autonomous threat hunting
HUNT_LLM_TIMEOUT = float(os.getenv("HUNT_LLM_TIMEOUT_SECONDS", "600"))
HUNT_SPLUNK_TIMEOUT = int(os.getenv("HUNT_SPLUNK_TIMEOUT_SECONDS", "120"))
HUNT_SLICE_SLEEP = float(os.getenv("HUNT_SLICE_SLEEP_SECONDS", "5"))
hunt_splunk_client = SplunkMCPClient(base_url=SPLUNK_MCP_URL, token=SPLUNK_TOKEN, timeout=HUNT_SPLUNK_TIMEOUT, verify_ssl=SPLUNK_VERIFY_SSL)
hunt_llm_client = (
    BedrockLLMClient(model=LLM_MODEL, region=BEDROCK_REGION)
    if LLM_PROVIDER == "bedrock"
    else VLLMClient(base_url=LLM_BASE_URL, api_key=LLM_API_KEY, model=LLM_MODEL, timeout=HUNT_LLM_TIMEOUT, retries=3)
)
long_hunter = LongRunningThreatHunter(
    splunk_client=hunt_splunk_client,
    llm_client=hunt_llm_client,
    slice_sleep_seconds=HUNT_SLICE_SLEEP,
    on_advisory=store.save_advisory,
)
daily_hunt_scheduler = DailyHuntScheduler(long_hunter)
daily_hunt_scheduler.start()

STATIC_INDEX = Path(__file__).resolve().parent / "static" / "index.html"
_metrics = {"webhooks_received": 0, "webhooks_deduped": 0, "webhooks_completed": 0, "webhooks_failed": 0}

app = FastAPI(
    title="AI-NetSecOps Event-Driven SOC & Dynamic Agent Factory (v2.4.0)",
    version="2.4.0",
)


class StatusUpdate(BaseModel):
    status: str
    note: str = ""


class SynthesizeAgentRequest(BaseModel):
    ttp_id: str
    advisory_text: str
    domain: str = "Cisco Talos / Custom TTP"


def _check_webhook_secret(header_val: Optional[str]) -> None:
    if WEBHOOK_SECRET and not hmac.compare_digest(header_val or "", WEBHOOK_SECRET):
        raise HTTPException(status_code=401, detail="Invalid X-Webhook-Secret")


def _resolve_ttp_from_search_name(search_name: str) -> Optional[str]:
    upper = (search_name or "").upper().replace("_", "-")
    for tid in AGENT_ENDPOINTS:
        if tid in upper:
            return tid
    for d in store.list_dynamic_agents(status="active"):
        if d["ttp_id"] in upper:
            return d["ttp_id"]
    m = re.search(r"(ST-TTP-[1-7]|UC-\d{2}|AEGIS|DYN-[A-Z0-9-]+)", upper)
    return m.group(1) if m else None


def _dispatch_webhook_to_agent(event_id: str, ttp_id: str, payload: SplunkWebhookPayload) -> None:
    try:
        if ttp_id in AGENT_ENDPOINTS:
            _, url = AGENT_ENDPOINTS[ttp_id]
            headers = {"Content-Type": "application/json"}
            if WEBHOOK_SECRET:
                headers["X-Webhook-Secret"] = WEBHOOK_SECRET
            with httpx.Client(timeout=AGENT_TIMEOUT) as client:
                r = client.post(f"{url}/webhook/splunk", json=payload.model_dump(), headers=headers)
                r.raise_for_status()
                data = r.json()
            adv_data = data.get("advisory")
            st_data = data.get("status") or {}
            adv = AgentAdvisory.model_validate(adv_data) if adv_data else None
        else:
            dyn_dict = store.get_dynamic_agent(ttp_id)
            if not dyn_dict or dyn_dict.get("status") != "active":
                raise RuntimeError(f"Dynamic agent {ttp_id} is not active")
            dyn_agent = DynamicRuntimeAgent(DynamicAgentSpec.model_validate(dyn_dict), splunk_client, llm_client)
            st, adv = dyn_agent.analyze_webhook(payload)
            st_data = st.model_dump()

        if adv is not None:
            store.save_advisory(event_id, adv)
            store.update_webhook(event_id, "completed", advisory_id=adv.advisory_id)
        else:
            store.update_webhook(event_id, st_data.get("outcome", "clean"), error=st_data.get("error") or "")
        _metrics["webhooks_completed"] += 1
    except Exception as exc:
        store.update_webhook(event_id, "error", error=str(exc))
        _metrics["webhooks_failed"] += 1


def _call_agent(ttp_id: str, name: str, url: str, earliest: str, latest: str) -> Tuple[AgentRunStatus, Optional[AgentAdvisory]]:
    t0 = time.monotonic()
    try:
        with httpx.Client(timeout=AGENT_TIMEOUT) as client:
            r = client.post(f"{url}/analyze", params={"earliest": earliest, "latest": latest})
            r.raise_for_status()
            data = r.json()
        return AgentRunStatus.model_validate(data["status"]), (AgentAdvisory.model_validate(data["advisory"]) if data.get("advisory") else None)
    except Exception as exc:
        return AgentRunStatus(ttp_id=ttp_id, agent_name=name, outcome="error", duration_ms=int((time.monotonic() - t0) * 1000), error=str(exc)), None


def _run_distributed_scan(ttp_filter: Optional[str], earliest: Optional[str], latest: Optional[str]) -> ScanResponse:
    eff_earliest = earliest or DEFAULT_EARLIEST
    eff_latest = latest or DEFAULT_LATEST
    targets = [(k, v[0], v[1]) for k, v in AGENT_ENDPOINTS.items() if not ttp_filter or k == ttp_filter]
    dyn_targets = [
        DynamicAgentSpec.model_validate(d)
        for d in store.list_dynamic_agents(status="active")
        if not ttp_filter or d["ttp_id"] == ttp_filter
    ]

    started_at = utc_now_iso()
    t0 = time.monotonic()
    statuses: List[AgentRunStatus] = []
    advisories: List[AgentAdvisory] = []

    with ThreadPoolExecutor(max_workers=min(MAX_WORKERS, max(1, len(targets) + len(dyn_targets)))) as pool:
        futs = [pool.submit(_call_agent, tid, name, url, eff_earliest, eff_latest) for tid, name, url in targets]
        for spec in dyn_targets:
            dyn_agent = DynamicRuntimeAgent(spec, splunk_client, llm_client)
            futs.append(pool.submit(dyn_agent.run, eff_earliest, eff_latest))
        for fut in as_completed(futs):
            st, adv = fut.result()
            statuses.append(st)
            if adv is not None:
                advisories.append(adv)

    order = {tid: idx for idx, (tid, _, _) in enumerate(DEFAULT_AGENTS)}
    statuses.sort(key=lambda x: order.get(x.ttp_id, 999))
    advisories.sort(key=lambda x: order.get(x.ttp_id, 999))
    scan = ScanResponse(
        scan_id=f"SCAN-{uuid.uuid4().hex[:10]}",
        started_at=started_at,
        completed_at=utc_now_iso(),
        duration_ms=int((time.monotonic() - t0) * 1000),
        environment=ENVIRONMENT_NAME,
        phase=DEPLOYMENT_PHASE,
        splunk_mode="live_mcp",
        llm_provider=LLM_PROVIDER,
        llm_model=LLM_MODEL,
        total_agents_run=len(targets) + len(dyn_targets),
        alerts_detected=sum(1 for a in advisories if not a.is_false_positive),
        agent_statuses=statuses,
        advisories=advisories,
    )
    store.save_scan(scan)
    return scan


@app.get("/", response_class=HTMLResponse)
def dashboard():
    return STATIC_INDEX.read_text(encoding="utf-8")


@app.get("/livez")
def livez():
    return {"status": "alive"}


@app.get("/readyz")
@app.get("/health")
def health():
    c = store.counts()
    return {
        "status": "ok",
        "version": "2.4.0",
        "mode": "event_driven_webhook_and_dynamic_factory",
        "topology": "kubernetes_17_microservices_plus_dynamic_agents",
        "environment": ENVIRONMENT_NAME,
        "phase": DEPLOYMENT_PHASE,
        "splunk_mode": "live_mcp",
        "llm_provider": LLM_PROVIDER,
        "llm_model": LLM_MODEL,
        "agents_loaded": len(AGENT_ENDPOINTS) + c.get("dynamic_agents_active", 0),
        "webhook_auth_enabled": bool(WEBHOOK_SECRET),
        "splunk_rest_sync_configured": alert_syncer.is_configured(),
        "db_counts": c,
    }


@app.get("/metrics", response_class=PlainTextResponse)
def metrics():
    c = store.counts()
    return (
        f'ai_netsecops_webhooks_received_total {_metrics["webhooks_received"]}\n'
        f'ai_netsecops_webhooks_deduped_total {_metrics["webhooks_deduped"]}\n'
        f'ai_netsecops_webhooks_completed_total {_metrics["webhooks_completed"]}\n'
        f'ai_netsecops_webhooks_failed_total {_metrics["webhooks_failed"]}\n'
        f'ai_netsecops_advisories_stored_total {c["advisories"]}\n'
        f'ai_netsecops_dynamic_agents_active_total {c.get("dynamic_agents_active", 0)}\n'
    )


# --- Approach 1: Dynamic Splunk Alert Webhook Auto-Sync ---
@app.post("/alerts/sync")
def sync_splunk_alerts(
    dry_run: bool = Query(default=True, description="Set dry_run=false to upsert alerts into live Splunk via REST API"),
    webhook_base_url: Optional[str] = Query(default=None),
    cron_schedule: str = Query(default="*/5 * * * *"),
):
    if not dry_run and not alert_syncer.is_configured():
        raise HTTPException(status_code=400, detail="SPLUNK_MGMT_URL and SPLUNK_REST_TOKEN must be configured for live sync (use dry_run=true to preview).")
    specs = [{"ttp_id": cls.ttp_id, "spl_query": cls.spl_query} for cls in ALL_AGENTS]
    for d in store.list_dynamic_agents(status="active"):
        specs.append({"ttp_id": d["ttp_id"], "spl_query": d["spl_query"]})
    results = alert_syncer.sync_all(specs, webhook_base_url=webhook_base_url or WEBHOOK_BASE_URL, cron_schedule=cron_schedule, dry_run=dry_run)
    return {"synced_count": len(results), "dry_run": dry_run, "results": results}


# --- On-the-Fly Dynamic Agent Factory (New TTPs / Cisco Talos / MISP Feeds) ---
@app.post("/agents/synthesize")
def synthesize_agent(req: SynthesizeAgentRequest):
    """Synthesize a new read-only declarative agent + SPL query from a Talos/CISA advisory or new TTP.
    Starts in 'draft' status for human review; call POST /agents/dynamic/{ttp_id}/activate to go live."""
    try:
        spec = agent_factory.synthesize(ttp_id=req.ttp_id, advisory_text=req.advisory_text, domain=req.domain)
    except Exception as exc:
        raise HTTPException(status_code=400, detail=str(exc))
    store.save_dynamic_agent(spec.model_dump())
    return spec.model_dump()


@app.get("/agents/dynamic")
def list_dynamic_agents(status: Optional[str] = Query(default=None)):
    return store.list_dynamic_agents(status=status)


@app.post("/agents/dynamic/{ttp_id}/activate")
def activate_dynamic_agent(ttp_id: str, sync_to_splunk: bool = Query(default=True)):
    """Human-in-the-loop approval: activates a synthesized agent immediately (no Docker rebuild)
    and optionally auto-registers its Splunk Alert Webhook via Approach 1 REST sync."""
    tid = ttp_id.upper()
    d = store.get_dynamic_agent(tid)
    if not d:
        raise HTTPException(status_code=404, detail=f"Dynamic agent {tid} not found")
    store.update_dynamic_agent_status(tid, "active")
    sync_result = None
    if sync_to_splunk:
        sync_result = alert_syncer.upsert_alert(
            ttp_id=tid,
            spl_query=d["spl_query"],
            webhook_base_url=WEBHOOK_BASE_URL,
            dry_run=not alert_syncer.is_configured(),
        )
    return {"ttp_id": tid, "status": "active", "splunk_alert_sync": sync_result}


# --- Event-Driven Splunk Alert Webhooks ---
def _accept_webhook(ttp_id: str, payload: SplunkWebhookPayload, background_tasks: BackgroundTasks) -> JSONResponse:
    _metrics["webhooks_received"] += 1
    dedup_key = store.compute_dedup_key(ttp_id, payload.sid, payload.result)
    if store.is_duplicate_webhook(dedup_key, window_seconds=WEBHOOK_DEDUP_SECONDS):
        _metrics["webhooks_deduped"] += 1
        return JSONResponse(status_code=202, content={"status": "deduplicated", "ttp_id": ttp_id, "sid": payload.sid})
    event_id = f"WH-{uuid.uuid4().hex[:10]}"
    store.record_webhook(event_id, ttp_id, payload.sid, payload.search_name, dedup_key, state="accepted")
    background_tasks.add_task(_dispatch_webhook_to_agent, event_id, ttp_id, payload)
    return JSONResponse(status_code=202, content={"status": "accepted", "event_id": event_id, "ttp_id": ttp_id, "sid": payload.sid})


@app.post("/webhook/splunk")
def webhook_splunk_auto(payload: SplunkWebhookPayload, background_tasks: BackgroundTasks, x_webhook_secret: Optional[str] = Header(default=None)):
    _check_webhook_secret(x_webhook_secret)
    ttp_id = _resolve_ttp_from_search_name(payload.search_name)
    if not ttp_id:
        raise HTTPException(status_code=400, detail=f"Could not route search_name='{payload.search_name}'.")
    return _accept_webhook(ttp_id, payload, background_tasks)


@app.post("/webhook/splunk/{ttp_id}")
def webhook_splunk_explicit(ttp_id: str, payload: SplunkWebhookPayload, background_tasks: BackgroundTasks, x_webhook_secret: Optional[str] = Header(default=None)):
    _check_webhook_secret(x_webhook_secret)
    tid = ttp_id.upper()
    if tid not in AGENT_ENDPOINTS and not store.get_dynamic_agent(tid):
        raise HTTPException(status_code=404, detail=f"Unknown agent id: {ttp_id}")
    return _accept_webhook(tid, payload, background_tasks)


@app.get("/webhooks")
def list_webhooks(limit: int = Query(default=50, ge=1, le=200)):
    return store.list_webhooks(limit=limit)


@app.post("/simulate/{ttp_id}")
def simulate_proxy(ttp_id: str):
    if not SIMULATOR_URL:
        raise HTTPException(status_code=501, detail="SIMULATOR_URL not configured in this cluster")
    with httpx.Client(timeout=30) as client:
        r = client.post(f"{SIMULATOR_URL}/simulate/{ttp_id.upper()}")
        r.raise_for_status()
        return r.json()


@app.post("/scan", response_model=ScanResponse)
def scan_all(earliest: Optional[str] = Query(default=None), latest: Optional[str] = Query(default=None)):
    return _run_distributed_scan(None, earliest, latest)


@app.post("/scan/{ttp_id}", response_model=ScanResponse)
def scan_one(ttp_id: str, earliest: Optional[str] = Query(default=None), latest: Optional[str] = Query(default=None)):
    res = _run_distributed_scan(ttp_id.upper(), earliest, latest)
    if res.total_agents_run == 0:
        raise HTTPException(status_code=404, detail=f"Use case {ttp_id} not found")
    return res


@app.get("/scans")
def list_scans(limit: int = Query(default=20, ge=1, le=100)):
    return store.list_scans(limit=limit)


@app.get("/advisories")
def list_advisories(limit: int = Query(default=200, ge=1, le=1000), status: Optional[str] = Query(default=None)):
    return store.list_advisories(limit=limit, status=status)


@app.post("/advisories/{advisory_id}/status")
def update_advisory(advisory_id: str, body: StatusUpdate):
    if body.status not in {"open", "approved", "dismissed"}:
        raise HTTPException(status_code=400, detail="status must be open, approved, or dismissed")
    if not store.update_advisory_status(advisory_id, body.status, body.note):
        raise HTTPException(status_code=404, detail=f"Advisory {advisory_id} not found")
    return {"advisory_id": advisory_id, "status": body.status}


class HuntScheduleUpdate(BaseModel):
    enabled: Optional[bool] = None
    hour_ist: Optional[int] = None
    minute_ist: Optional[int] = None
    lookback_hours: Optional[int] = None
    slice_hours: Optional[int] = None
    agents: Optional[List[str]] = None


@app.get("/threat-intel/status")
def orchestrator_threat_intel_status():
    return get_offline_threat_intel().summary()


@app.get("/hunt/overview")
def hunt_overview(limit: int = Query(default=15, ge=1, le=50)):
    jobs = long_hunter.store.list_jobs(limit=limit)
    active_id = long_hunter.active_job_id()
    active_job = long_hunter.store.get_job(active_id, include_findings=True) if active_id else None
    latest_job = (
        active_job
        if active_job
        else (long_hunter.store.get_job(jobs[0]["job_id"], include_findings=True) if jobs else None)
    )
    sched = long_hunter.store.get_schedule()
    sched["next_run_ist"] = daily_hunt_scheduler.next_run_label()
    return {
        "active_job_id": active_id,
        "active_job": active_job,
        "latest_job": latest_job,
        "jobs": jobs,
        "schedule": sched,
        "threat_intel": get_offline_threat_intel().summary(),
    }


@app.post("/hunt/start")
def orchestrator_hunt_start(
    agents: str = Query(default="UC-27,UC-28,UC-29"),
    lookback_hours: int = Query(default=24, ge=1, le=720),
    slice_hours: int = Query(default=2, ge=1, le=24),
):
    agent_list = [a.strip().upper() for a in agents.split(",") if a.strip()]
    try:
        job = long_hunter.start_job(
            agent_ids=agent_list,
            lookback_hours=lookback_hours,
            slice_hours=slice_hours,
        )
        return {"started": True, "job": job}
    except RuntimeError as exc:
        raise HTTPException(status_code=409, detail=str(exc))
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc))


@app.post("/hunt/stop/{job_id}")
def orchestrator_hunt_stop(job_id: str):
    stopped = long_hunter.stop_job(job_id)
    return {"job_id": job_id, "stop_requested": stopped}


@app.get("/hunt/status/{job_id}")
def orchestrator_hunt_status(job_id: str, include_findings: bool = Query(default=True)):
    job = long_hunter.store.get_job(job_id, include_findings=include_findings)
    if not job:
        raise HTTPException(status_code=404, detail=f"Hunt job {job_id} not found")
    return job


@app.post("/hunt/schedule")
def orchestrator_hunt_schedule(body: HuntScheduleUpdate):
    sched = long_hunter.store.update_schedule(
        enabled=body.enabled,
        hour_ist=body.hour_ist,
        minute_ist=body.minute_ist,
        lookback_hours=body.lookback_hours,
        slice_hours=body.slice_hours,
        agents=body.agents,
    )
    sched["next_run_ist"] = daily_hunt_scheduler.next_run_label()
    return sched
