"""Orchestrator & Executive SOC Dashboard microservice for Kubernetes/EKS.
Fans out concurrent /analyze HTTP requests to all 17 independent AI-NetSecOps
agent Services (7 Salt Typhoon + 9 RJIL Customer Use Cases + Aegis Talos/MISP),
aggregates results into SQLite, and serves the live SOC UI."""
import os
import time
import uuid
from concurrent.futures import ThreadPoolExecutor, as_completed
from pathlib import Path
from typing import Dict, List, Optional, Tuple
import httpx
from fastapi import FastAPI, HTTPException, Query
from fastapi.responses import HTMLResponse
from pydantic import BaseModel
from app.models import AgentAdvisory, AgentRunStatus, ScanResponse, utc_now_iso
from app.store import AdvisoryStore

ENVIRONMENT_NAME = os.getenv("ENVIRONMENT_NAME", "aws-eks-poc")
DEPLOYMENT_PHASE = os.getenv("DEPLOYMENT_PHASE", "PHASE_1_ADVISORY_ONLY")
LLM_PROVIDER = os.getenv("LLM_PROVIDER", "bedrock")
LLM_MODEL = os.getenv("LLM_MODEL", "amazon.nova-lite-v1:0")
AGENT_TIMEOUT = float(os.getenv("AGENT_TIMEOUT_SECONDS", "90"))
MAX_WORKERS = int(os.getenv("ORCHESTRATOR_MAX_WORKERS", "6"))
DEFAULT_EARLIEST = os.getenv("SPLUNK_DEFAULT_EARLIEST", "-24h")
DEFAULT_LATEST = os.getenv("SPLUNK_DEFAULT_LATEST", "now")
SIMULATOR_URL = os.getenv("SIMULATOR_URL", "").rstrip("/")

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
    ("UC-19", "FTD / FMC VPN Credential Abuse Agent", "http://agent-uc-19:8080"),
    ("UC-20", "FTD / FMC Firewall Resilience Agent", "http://agent-uc-20:8080"),
    ("UC-26", "Identity & Access Password Spraying Agent", "http://agent-uc-26:8080"),
    ("AEGIS", "Aegis Cisco Talos -> Jio MISP Threat Intel Agent", "http://agent-aegis:8080"),
]

AGENT_ENDPOINTS: Dict[str, Tuple[str, str]] = {}
for ttp_id, name, default_url in DEFAULT_AGENTS:
    env_key = f"AGENT_{ttp_id.replace('-', '_')}_URL"
    AGENT_ENDPOINTS[ttp_id] = (name, os.getenv(env_key, default_url).rstrip("/"))

store = AdvisoryStore(db_path=os.getenv("SALT_TYPHOON_DB_PATH", "/data/advisories.sqlite"))
STATIC_INDEX = Path(__file__).resolve().parent / "static" / "index.html"

app = FastAPI(
    title="AI-NetSecOps 17-Agent SOC Orchestrator & UI (EKS / On-Prem K8s)",
    version="2.2.0",
)


class StatusUpdate(BaseModel):
    status: str
    note: str = ""


def _call_agent(ttp_id: str, name: str, url: str, earliest: str, latest: str) -> Tuple[AgentRunStatus, Optional[AgentAdvisory]]:
    t0 = time.monotonic()
    try:
        with httpx.Client(timeout=AGENT_TIMEOUT) as client:
            r = client.post(f"{url}/analyze", params={"earliest": earliest, "latest": latest})
            r.raise_for_status()
            data = r.json()
        status = AgentRunStatus.model_validate(data["status"])
        advisory = AgentAdvisory.model_validate(data["advisory"]) if data.get("advisory") else None
        return status, advisory
    except Exception as exc:
        return (
            AgentRunStatus(
                ttp_id=ttp_id,
                agent_name=name,
                outcome="error",
                matched_events=0,
                duration_ms=int((time.monotonic() - t0) * 1000),
                error=str(exc),
            ),
            None,
        )


def _run_distributed_scan(ttp_filter: Optional[str], earliest: Optional[str], latest: Optional[str]) -> ScanResponse:
    eff_earliest = earliest or DEFAULT_EARLIEST
    eff_latest = latest or DEFAULT_LATEST
    targets = [(k, v[0], v[1]) for k, v in AGENT_ENDPOINTS.items() if not ttp_filter or k == ttp_filter]
    started_at = utc_now_iso()
    t0 = time.monotonic()
    statuses: List[AgentRunStatus] = []
    advisories: List[AgentAdvisory] = []

    with ThreadPoolExecutor(max_workers=min(MAX_WORKERS, len(targets) or 1)) as pool:
        futs = [pool.submit(_call_agent, tid, name, url, eff_earliest, eff_latest) for tid, name, url in targets]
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
        total_agents_run=len(targets),
        alerts_detected=sum(1 for a in advisories if not a.is_false_positive),
        agent_statuses=statuses,
        advisories=advisories,
    )
    store.save_scan(scan)
    return scan


@app.get("/", response_class=HTMLResponse)
def dashboard():
    return STATIC_INDEX.read_text(encoding="utf-8")


@app.get("/health")
def health():
    return {
        "status": "ok",
        "version": "2.2.0",
        "topology": "kubernetes_17_microservices",
        "environment": ENVIRONMENT_NAME,
        "phase": DEPLOYMENT_PHASE,
        "splunk_mode": "live_mcp",
        "llm_provider": LLM_PROVIDER,
        "llm_model": LLM_MODEL,
        "agents_loaded": len(AGENT_ENDPOINTS),
        "agent_endpoints": {k: v[1] for k, v in AGENT_ENDPOINTS.items()},
        "db_counts": store.counts(),
    }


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
def list_advisories(limit: int = Query(default=50, ge=1, le=200), status: Optional[str] = Query(default=None)):
    return store.list_advisories(limit=limit, status=status)


@app.post("/advisories/{advisory_id}/status")
def update_advisory(advisory_id: str, body: StatusUpdate):
    if body.status not in {"open", "approved", "dismissed"}:
        raise HTTPException(status_code=400, detail="status must be open, approved, or dismissed")
    ok = store.update_advisory_status(advisory_id, body.status, body.note)
    if not ok:
        raise HTTPException(status_code=404, detail=f"Advisory {advisory_id} not found")
    return {"advisory_id": advisory_id, "status": body.status}
