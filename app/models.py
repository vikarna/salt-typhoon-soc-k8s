from datetime import datetime, timezone
from typing import List, Optional, Dict, Any
from pydantic import BaseModel, Field


def utc_now_iso() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


class SplunkWebhookPayload(BaseModel):
    """Standard JSON payload sent by Splunk Enterprise / ES Alert Webhook action."""
    sid: str = ""
    search_name: str = ""
    app: str = "search"
    owner: str = "admin"
    results_link: str = ""
    result: Dict[str, Any] = Field(default_factory=dict)
    results: List[Dict[str, Any]] = Field(default_factory=list)


class Phase2Action(BaseModel):
    target_device: str
    action_type: str = Field(
        description="CLI_ROLLBACK, ISE_REVOKE, ACI_QUARANTINE, ACL_BLOCK, or LOGGING_RESTORE"
    )
    payload_or_cli: List[str] = Field(
        description="Exact Cisco IOS/IOS-XR CLI commands or ISE/SOAR API payload for Phase 2 human-approved execution"
    )
    requires_human_approval: bool = True


class EvidenceSummary(BaseModel):
    spl_query: str
    enrichment_queries: List[str] = Field(default_factory=list)
    earliest: str
    latest: str
    matched_events: int
    query_duration_ms: int
    sample_events: List[Dict[str, Any]] = Field(default_factory=list)
    enrichment_data: Dict[str, Any] = Field(default_factory=dict)
    trigger_source: str = "on_demand_scan"  # on_demand_scan | splunk_webhook
    splunk_sid: str = ""
    splunk_results_link: str = ""


class AgentAdvisory(BaseModel):
    advisory_id: str = ""
    detected_at: str = Field(default_factory=utc_now_iso)
    ttp_id: str
    agent_name: str
    severity: str = Field(description="CRITICAL, HIGH, MEDIUM, or LOW")
    confidence: float = Field(ge=0.0, le=1.0)
    is_false_positive: bool = False
    false_positive_reason: Optional[str] = None
    summary: str
    attacker_activity: str = ""
    business_impact: str = ""
    detection_narrative: str = ""
    containment_summary: str = ""
    mitre_techniques: List[str]
    affected_devices: List[str]
    invoking_users: List[str]
    recommended_phase2_actions: List[Phase2Action]
    evidence: Optional[EvidenceSummary] = None
    llm_model: str = ""
    llm_latency_ms: int = 0
    status: str = "open"  # open | approved | dismissed


class AgentRunStatus(BaseModel):
    ttp_id: str
    agent_name: str
    outcome: str  # alert | false_positive | clean | error
    matched_events: int = 0
    duration_ms: int = 0
    error: Optional[str] = None


class ScanResponse(BaseModel):
    scan_id: str
    started_at: str
    completed_at: str
    duration_ms: int
    environment: str
    phase: str
    splunk_mode: str
    llm_provider: str
    llm_model: str
    total_agents_run: int
    alerts_detected: int
    agent_statuses: List[AgentRunStatus]
    advisories: List[AgentAdvisory]
