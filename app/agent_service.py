"""Standalone Event-Driven + On-Demand FastAPI microservice for any single AI-NetSecOps Agent
(ST-TTP-1..7, UC-08, UC-10, UC-11, UC-12, UC-13, UC-18, UC-19, UC-20, UC-26, AEGIS).
Supports both:
  - Event-Driven Push: POST /webhook/splunk (receives Splunk Alert Webhook payload directly)
  - On-Demand Pull:    POST /analyze (executes trigger SPL + enrichment via Splunk MCP)"""
import hmac
import os
from typing import Optional
from fastapi import FastAPI, Header, HTTPException, Query
from fastapi.responses import PlainTextResponse
from app.agents import ALL_AGENTS
from app.long_hunt_worker import LongRunningThreatHunter
from app.models import SplunkWebhookPayload
from app.splunk_client import SplunkMCPClient
from app.llm_client import BedrockLLMClient, VLLMClient
from app.threat_intel import get_offline_threat_intel

AGENT_TTP_ID = os.getenv("AGENT_TTP_ID", "ST-TTP-1").upper()
AGENT_MAP = {cls.ttp_id: cls for cls in ALL_AGENTS}
if AGENT_TTP_ID not in AGENT_MAP:
    raise RuntimeError(f"Unsupported AGENT_TTP_ID={AGENT_TTP_ID}. Valid: {sorted(AGENT_MAP)}")

ENVIRONMENT_NAME = os.getenv("ENVIRONMENT_NAME", "aws-eks-poc")
DEPLOYMENT_PHASE = os.getenv("DEPLOYMENT_PHASE", "PHASE_1_ADVISORY_ONLY")
SPLUNK_MCP_URL = os.getenv("SPLUNK_MCP_URL", "http://localhost:8090/mcp")
SPLUNK_TOKEN = os.getenv("SPLUNK_TOKEN", "") or os.getenv("SPLUNK_MCP_TOKEN", "")
SPLUNK_VERIFY_SSL = os.getenv("SPLUNK_MCP_VERIFY_SSL", "false").lower() == "true"
SPLUNK_TIMEOUT = int(os.getenv("SPLUNK_TIMEOUT_SECONDS", "45"))
DEFAULT_EARLIEST = os.getenv("SPLUNK_DEFAULT_EARLIEST", "-24h")
DEFAULT_LATEST = os.getenv("SPLUNK_DEFAULT_LATEST", "now")
WEBHOOK_EARLIEST = os.getenv("WEBHOOK_ENRICH_EARLIEST", "-30m")
WEBHOOK_SECRET = os.getenv("WEBHOOK_SECRET", "")

LLM_PROVIDER = os.getenv("LLM_PROVIDER", "bedrock").lower()
LLM_BASE_URL = os.getenv("LLM_BASE_URL", "http://vllm-service.ai-netsecops.svc.cluster.local:8000/v1")
LLM_MODEL = os.getenv("LLM_MODEL", "amazon.nova-lite-v1:0")
LLM_API_KEY = os.getenv("LLM_API_KEY", "EMPTY")
BEDROCK_REGION = os.getenv("BEDROCK_REGION", "us-east-1")
LLM_TEMPERATURE = float(os.getenv("LLM_TEMPERATURE", "0.1"))
LLM_MAX_TOKENS = int(os.getenv("LLM_MAX_TOKENS", "1400"))
LLM_RETRIES = int(os.getenv("LLM_RETRIES", "2"))
LLM_TIMEOUT_SECONDS = float(os.getenv("LLM_TIMEOUT_SECONDS", "600"))
HUNT_SLICE_SLEEP_SECONDS = float(os.getenv("HUNT_SLICE_SLEEP_SECONDS", "5"))

splunk_client = SplunkMCPClient(
    base_url=SPLUNK_MCP_URL,
    token=SPLUNK_TOKEN,
    timeout=SPLUNK_TIMEOUT,
    verify_ssl=SPLUNK_VERIFY_SSL,
)

if LLM_PROVIDER == "bedrock":
    llm_client = BedrockLLMClient(
        model=LLM_MODEL,
        region=BEDROCK_REGION,
        temperature=LLM_TEMPERATURE,
        max_tokens=LLM_MAX_TOKENS,
        retries=LLM_RETRIES,
    )
else:
    llm_client = VLLMClient(
        base_url=LLM_BASE_URL,
        api_key=LLM_API_KEY,
        model=LLM_MODEL,
        temperature=LLM_TEMPERATURE,
        max_tokens=LLM_MAX_TOKENS,
        retries=LLM_RETRIES,
        timeout=LLM_TIMEOUT_SECONDS,
    )

agent_cls = AGENT_MAP[AGENT_TTP_ID]
agent = agent_cls(splunk_client, llm_client)
long_hunter = LongRunningThreatHunter(
    splunk_client=splunk_client,
    llm_client=llm_client,
    slice_sleep_seconds=HUNT_SLICE_SLEEP_SECONDS,
)

INDEX_OVERRIDES = {
    "index=network": ("SPLUNK_INDEX_NETWORK", "network"),
    "index=netflow": ("SPLUNK_INDEX_NETFLOW", "netflow"),
    "index=aci": ("SPLUNK_INDEX_ACI", "aci"),
    "index=firewall": ("SPLUNK_INDEX_FIREWALL", "firewall"),
    "index=dns": ("SPLUNK_INDEX_DNS", "dns"),
    "index=threat_activity": ("SPLUNK_INDEX_THREAT_ACTIVITY", "threat_activity"),
}
for token_str, (env_var, default_val) in INDEX_OVERRIDES.items():
    custom_val = os.getenv(env_var, default_val)
    if custom_val != default_val:
        agent.spl_query = agent.spl_query.replace(token_str, f"index={custom_val}")

_metrics = {"webhooks_total": 0, "scans_total": 0, "alerts_total": 0, "errors_total": 0}

app = FastAPI(
    title=f"AI-NetSecOps Agent — {agent.ttp_id} ({agent.agent_name})",
    version="2.3.0",
)


def _check_webhook_secret(header_val: Optional[str]) -> None:
    if WEBHOOK_SECRET and not hmac.compare_digest(header_val or "", WEBHOOK_SECRET):
        raise HTTPException(status_code=401, detail="Invalid X-Webhook-Secret")


@app.get("/livez")
def livez():
    return {"status": "alive", "ttp_id": agent.ttp_id}


@app.get("/readyz")
@app.get("/health")
def health():
    return {
        "status": "ok",
        "version": "2.3.0",
        "mode": "event_driven_and_on_demand",
        "ttp_id": agent.ttp_id,
        "agent_name": agent.agent_name,
        "mitre_techniques": agent.mitre_techniques,
        "environment": ENVIRONMENT_NAME,
        "phase": DEPLOYMENT_PHASE,
        "splunk_mcp_url": SPLUNK_MCP_URL,
        "llm_provider": LLM_PROVIDER,
        "llm_model": LLM_MODEL,
        "llm_base_url": "bedrock" if LLM_PROVIDER == "bedrock" else LLM_BASE_URL,
        "webhook_auth_enabled": bool(WEBHOOK_SECRET),
    }


@app.get("/metrics", response_class=PlainTextResponse)
def metrics():
    tid = agent.ttp_id
    return (
        f'ai_netsecops_agent_webhooks_total{{ttp_id="{tid}"}} {_metrics["webhooks_total"]}\n'
        f'ai_netsecops_agent_scans_total{{ttp_id="{tid}"}} {_metrics["scans_total"]}\n'
        f'ai_netsecops_agent_alerts_total{{ttp_id="{tid}"}} {_metrics["alerts_total"]}\n'
        f'ai_netsecops_agent_errors_total{{ttp_id="{tid}"}} {_metrics["errors_total"]}\n'
    )


@app.post("/analyze")
def analyze(
    earliest: Optional[str] = Query(default=None),
    latest: Optional[str] = Query(default=None),
):
    _metrics["scans_total"] += 1
    status, advisory = agent.run(
        earliest=earliest or DEFAULT_EARLIEST,
        latest=latest or DEFAULT_LATEST,
    )
    if status.outcome == "alert":
        _metrics["alerts_total"] += 1
    elif status.outcome == "error":
        _metrics["errors_total"] += 1
    return {
        "status": status.model_dump(),
        "advisory": advisory.model_dump() if advisory else None,
    }


@app.post("/webhook/splunk")
def receive_splunk_webhook(
    payload: SplunkWebhookPayload,
    earliest: Optional[str] = Query(default=None),
    x_webhook_secret: Optional[str] = Header(default=None),
):
    """Event-driven Splunk Alert Webhook endpoint on the individual agent microservice."""
    _check_webhook_secret(x_webhook_secret)
    _metrics["webhooks_total"] += 1
    status, advisory = agent.analyze_webhook(
        webhook=payload,
        earliest=earliest or WEBHOOK_EARLIEST,
        latest=DEFAULT_LATEST,
    )
    if status.outcome == "alert":
        _metrics["alerts_total"] += 1
    elif status.outcome == "error":
        _metrics["errors_total"] += 1
    return {
        "status": status.model_dump(),
        "advisory": advisory.model_dump() if advisory else None,
    }


@app.get("/threat-intel/status")
def threat_intel_status():
    """Return loaded offline air-gapped open-source threat intelligence feed counts."""
    return get_offline_threat_intel().summary()


@app.post("/hunt/start")
def start_long_hunt(
    agents: str = Query(default="UC-27,UC-28,UC-29", description="Comma-separated agent TTP IDs"),
    lookback_hours: int = Query(default=24, ge=1, le=720),
    slice_hours: int = Query(default=2, ge=1, le=24),
):
    """Start a non-blocking, multi-hour background threat hunt paced for a single H100 GPU."""
    agent_list = [a.strip().upper() for a in agents.split(",") if a.strip()]
    try:
        job = long_hunter.start_job(
            agent_ids=agent_list,
            lookback_hours=lookback_hours,
            slice_hours=slice_hours,
        )
        return {"started": True, "job": job}
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc))


@app.get("/hunt/jobs")
def list_hunt_jobs(limit: int = Query(default=20, ge=1, le=100)):
    return {"jobs": long_hunter.store.list_jobs(limit=limit)}


@app.get("/hunt/status/{job_id}")
def get_hunt_status(job_id: str, include_findings: bool = Query(default=True)):
    job = long_hunter.store.get_job(job_id, include_findings=include_findings)
    if not job:
        raise HTTPException(status_code=404, detail=f"Hunt job {job_id} not found")
    return job


@app.post("/hunt/stop/{job_id}")
def stop_hunt_job(job_id: str):
    stopped = long_hunter.stop_job(job_id)
    return {"job_id": job_id, "stop_requested": stopped}
