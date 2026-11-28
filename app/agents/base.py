import json
import time
import uuid
from typing import List, Dict, Any, Optional, Tuple
from app.models import AgentAdvisory, AgentRunStatus, EvidenceSummary, utc_now_iso


class BaseSaltTyphoonAgent:
    ttp_id: str = ""
    agent_name: str = ""
    mitre_techniques: List[str] = []
    spl_query: str = ""
    system_prompt: str = ""

    def __init__(self, splunk_client: Any, llm_client: Any):
        self.splunk = splunk_client
        self.llm = llm_client

    def enrich(self, candidate_events: List[Dict[str, Any]], earliest: str, latest: str) -> Tuple[Dict[str, Any], List[str]]:
        return {}, []

    def run(self, earliest: str = "-24h", latest: str = "now") -> Tuple[AgentRunStatus, Optional[AgentAdvisory]]:
        t0 = time.monotonic()
        try:
            events = self.splunk.run_spl(self.spl_query, earliest=earliest, latest=latest)
            if not events:
                return (
                    AgentRunStatus(
                        ttp_id=self.ttp_id,
                        agent_name=self.agent_name,
                        outcome="clean",
                        matched_events=0,
                        duration_ms=int((time.monotonic() - t0) * 1000),
                    ),
                    None,
                )

            enrichment: Dict[str, Any] = {}
            enrichment_queries: List[str] = []
            try:
                enrichment, enrichment_queries = self.enrich(events, earliest, latest)
            except Exception as exc:
                enrichment = {"enrichment_warning": str(exc)}

            query_ms = int((time.monotonic() - t0) * 1000)
            payload = json.dumps(
                {"candidate_events": events[:20], "enrichment": enrichment},
                indent=2,
                default=str,
            )
            advisory, _ = self.llm.analyze(
                system_prompt=self.system_prompt,
                user_payload=payload,
                ttp_id=self.ttp_id,
                agent_name=self.agent_name,
                mitre=self.mitre_techniques,
            )
            advisory.advisory_id = f"{self.ttp_id}-{uuid.uuid4().hex[:10]}"
            advisory.detected_at = utc_now_iso()
            advisory.evidence = EvidenceSummary(
                spl_query=self.spl_query,
                enrichment_queries=enrichment_queries,
                earliest=earliest,
                latest=latest,
                matched_events=len(events),
                query_duration_ms=query_ms,
                sample_events=events[:5],
                enrichment_data=enrichment,
            )
            outcome = "false_positive" if advisory.is_false_positive else "alert"
            return (
                AgentRunStatus(
                    ttp_id=self.ttp_id,
                    agent_name=self.agent_name,
                    outcome=outcome,
                    matched_events=len(events),
                    duration_ms=int((time.monotonic() - t0) * 1000),
                ),
                advisory,
            )
        except Exception as exc:
            return (
                AgentRunStatus(
                    ttp_id=self.ttp_id,
                    agent_name=self.agent_name,
                    outcome="error",
                    matched_events=0,
                    duration_ms=int((time.monotonic() - t0) * 1000),
                    error=str(exc),
                ),
                None,
            )
