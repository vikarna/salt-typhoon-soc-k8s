import os
import time
import uuid
from concurrent.futures import ThreadPoolExecutor, as_completed
from typing import Dict, Any, List, Optional
from app.splunk_client import SplunkMCPClient
from app.llm_client import BedrockLLMClient, VLLMClient
from app.agents import ALL_AGENTS
from app.models import AgentAdvisory, AgentRunStatus, ScanResponse, utc_now_iso
from app.store import AdvisoryStore


class AgentOrchestrator:
    def __init__(self, config: Dict[str, Any], store: Optional[AdvisoryStore] = None):
        self.config = config
        self.store = store or AdvisoryStore()
        splunk_cfg = config["splunk"]
        llm_cfg = config["llm"]

        token_var = splunk_cfg.get("token_env_var", "SPLUNK_TOKEN")
        token = os.getenv(token_var, "") or os.getenv("SPLUNK_MCP_TOKEN", "")
        verify_ssl = os.getenv("SPLUNK_MCP_VERIFY_SSL", "false").lower() == "true"
        self.splunk = SplunkMCPClient(
            base_url=splunk_cfg["mcp_url"],
            token=token,
            timeout=splunk_cfg.get("timeout_seconds", 45),
            verify_ssl=verify_ssl,
        )

        if str(llm_cfg.get("base_url", "")).lower().startswith("bedrock") or os.getenv("LLM_PROVIDER", "").lower() == "bedrock":
            self.llm = BedrockLLMClient(
                model=llm_cfg["model_name"],
                region=os.getenv("BEDROCK_REGION", "us-east-1"),
                temperature=llm_cfg.get("temperature", 0.1),
                max_tokens=llm_cfg.get("max_tokens", 1200),
            )
        else:
            api_key = os.getenv(llm_cfg.get("api_key_env_var", "LLM_API_KEY"), "EMPTY")
            self.llm = VLLMClient(
                base_url=llm_cfg["base_url"],
                api_key=api_key,
                model=llm_cfg["model_name"],
                temperature=llm_cfg.get("temperature", 0.1),
                max_tokens=llm_cfg.get("max_tokens", 1200),
            )

        enabled = set(config["orchestrator"].get("enabled_ttps", []))
        self.agents = [
            cls(self.splunk, self.llm)
            for cls in ALL_AGENTS
            if not enabled or cls.ttp_id in enabled
        ]

    def run_scan(
        self,
        ttp_filter: Optional[str] = None,
        earliest: Optional[str] = None,
        latest: Optional[str] = None,
    ) -> ScanResponse:
        target_agents = [a for a in self.agents if not ttp_filter or a.ttp_id == ttp_filter]
        eff_earliest = earliest or self.config["splunk"].get("default_earliest", "-24h")
        eff_latest = latest or self.config["splunk"].get("default_latest", "now")
        max_workers = self.config["orchestrator"].get("max_workers", 4)

        started_at = utc_now_iso()
        t0 = time.monotonic()
        statuses: List[AgentRunStatus] = []
        advisories: List[AgentAdvisory] = []

        with ThreadPoolExecutor(max_workers=max_workers) as pool:
            futures = {pool.submit(a.run, eff_earliest, eff_latest): a.ttp_id for a in target_agents}
            for fut in as_completed(futures):
                status, adv = fut.result()
                statuses.append(status)
                if adv is not None:
                    advisories.append(adv)

        statuses.sort(key=lambda s: s.ttp_id)
        advisories.sort(key=lambda x: x.ttp_id)
        scan = ScanResponse(
            scan_id=f"SCAN-{uuid.uuid4().hex[:10]}",
            started_at=started_at,
            completed_at=utc_now_iso(),
            duration_ms=int((time.monotonic() - t0) * 1000),
            environment=self.config["environment"]["name"],
            phase=self.config["environment"]["phase"],
            splunk_mode="live_mcp",
            llm_provider=self.llm.provider_name,
            llm_model=self.llm.model,
            total_agents_run=len(target_agents),
            alerts_detected=sum(1 for a in advisories if not a.is_false_positive),
            agent_statuses=statuses,
            advisories=advisories,
        )
        self.store.save_scan(scan)
        return scan
