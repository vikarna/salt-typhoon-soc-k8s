"""Standalone FastAPI microservice for any single AI-NetSecOps Agent
(ST-TTP-1..7, UC-08, UC-10, UC-11, UC-12, UC-13, UC-18, UC-19, UC-20, UC-26, AEGIS).
Selects its specialist agent via AGENT_TTP_ID.
All Splunk MCP, index names, and LLM settings are injected purely via environment variables
so the exact same Docker image runs on AWS EKS (Bedrock) or On-Prem K8s (vLLM)."""
import os
from typing import Optional
from fastapi import FastAPI, Query
from app.agents import ALL_AGENTS
from app.splunk_client import SplunkMCPClient
from app.llm_client import BedrockLLMClient, VLLMClient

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

LLM_PROVIDER = os.getenv("LLM_PROVIDER", "bedrock").lower()
LLM_BASE_URL = os.getenv("LLM_BASE_URL", "http://vllm-service.ai-netsecops.svc.cluster.local:8000/v1")
LLM_MODEL = os.getenv("LLM_MODEL", "amazon.nova-lite-v1:0")
LLM_API_KEY = os.getenv("LLM_API_KEY", "EMPTY")
BEDROCK_REGION = os.getenv("BEDROCK_REGION", "us-east-1")
LLM_TEMPERATURE = float(os.getenv("LLM_TEMPERATURE", "0.1"))
LLM_MAX_TOKENS = int(os.getenv("LLM_MAX_TOKENS", "1400"))
LLM_RETRIES = int(os.getenv("LLM_RETRIES", "2"))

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
    )

agent_cls = AGENT_MAP[AGENT_TTP_ID]
agent = agent_cls(splunk_client, llm_client)

# Allow customer-specific Splunk index overrides without rebuilding Docker images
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

app = FastAPI(
    title=f"AI-NetSecOps Agent — {agent.ttp_id} ({agent.agent_name})",
    version="2.2.0",
)


@app.get("/health")
def health():
    return {
        "status": "ok",
        "version": "2.2.0",
        "ttp_id": agent.ttp_id,
        "agent_name": agent.agent_name,
        "mitre_techniques": agent.mitre_techniques,
        "environment": ENVIRONMENT_NAME,
        "phase": DEPLOYMENT_PHASE,
        "splunk_mcp_url": SPLUNK_MCP_URL,
        "llm_provider": LLM_PROVIDER,
        "llm_model": LLM_MODEL,
        "llm_base_url": "bedrock" if LLM_PROVIDER == "bedrock" else LLM_BASE_URL,
    }


@app.post("/analyze")
def analyze(
    earliest: Optional[str] = Query(default=None),
    latest: Optional[str] = Query(default=None),
):
    status, advisory = agent.run(
        earliest=earliest or DEFAULT_EARLIEST,
        latest=latest or DEFAULT_LATEST,
    )
    return {
        "status": status.model_dump(),
        "advisory": advisory.model_dump() if advisory else None,
    }
