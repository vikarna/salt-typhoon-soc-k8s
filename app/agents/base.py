import json
import time
import uuid
from typing import List, Dict, Any, Optional, Tuple
from app.models import AgentAdvisory, AgentRunStatus, EvidenceSummary, SplunkWebhookPayload, utc_now_iso


def _compact_for_llm(obj: Any, max_list_items: int = 6, max_str_len: int = 380) -> Any:
    """Compact large Splunk rows/arrays (e.g. values(_raw) with 200+ lines) so vLLM context is never exceeded."""
    if isinstance(obj, str):
        return obj if len(obj) <= max_str_len else obj[:max_str_len] + "... [truncated]"
    if isinstance(obj, list):
        compacted = [_compact_for_llm(item, max_list_items, max_str_len) for item in obj[:max_list_items]]
        if len(obj) > max_list_items:
            compacted.append(f"... (+{len(obj) - max_list_items} more items)")
        return compacted
    if isinstance(obj, dict):
        return {k: _compact_for_llm(v, max_list_items, max_str_len) for k, v in list(obj.items())[:25]}
    return obj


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

    def _analyze_events(
        self,
        events: List[Dict[str, Any]],
        earliest: str,
        latest: str,
        t0: float,
        trigger_source: str = "on_demand_scan",
        splunk_sid: str = "",
        splunk_results_link: str = "",
        executed_spl: Optional[str] = None,
    ) -> Tuple[AgentRunStatus, AgentAdvisory]:
        enrichment: Dict[str, Any] = {}
        enrichment_queries: List[str] = []
        try:
            enrichment, enrichment_queries = self.enrich(events, earliest, latest)
        except Exception as exc:
            enrichment = {"enrichment_warning": str(exc)}

        query_ms = int((time.monotonic() - t0) * 1000)
        compacted_events = _compact_for_llm(events[:10])
        compacted_enrichment = _compact_for_llm(enrichment)
        payload = json.dumps(
            {
                "trigger_source": trigger_source,
                "splunk_sid": splunk_sid,
                "matched_event_count": len(events),
                "candidate_events": compacted_events,
                "enrichment": compacted_enrichment,
            },
            indent=2,
            default=str,
        )
        if len(payload) > 7500:
            payload = payload[:7500] + "\n... [truncated to fit LLM context window]"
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
            spl_query=executed_spl or self.spl_query,
            enrichment_queries=enrichment_queries,
            earliest=earliest,
            latest=latest,
            matched_events=len(events),
            query_duration_ms=query_ms,
            sample_events=events[:5],
            enrichment_data=enrichment,
            trigger_source=trigger_source,
            splunk_sid=splunk_sid,
            splunk_results_link=splunk_results_link,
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

    def run(self, earliest: str = "-24h", latest: str = "now") -> Tuple[AgentRunStatus, Optional[AgentAdvisory]]:
        """Pull / on-demand mode: runs trigger SPL via Splunk MCP, then enriches and analyzes."""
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
            return self._analyze_events(events, earliest, latest, t0, trigger_source="on_demand_scan")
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

    def analyze_webhook(
        self,
        webhook: SplunkWebhookPayload,
        earliest: str = "-30m",
        latest: str = "now",
    ) -> Tuple[AgentRunStatus, Optional[AgentAdvisory]]:
        """Event-driven push mode: ingests Splunk Alert Webhook trigger directly,
        collects correlated traces via Splunk MCP, and generates AI advisory."""
        t0 = time.monotonic()
        try:
            trigger_events: List[Dict[str, Any]] = []
            if webhook.results:
                trigger_events.extend(webhook.results)
            elif webhook.result:
                trigger_events.append(webhook.result)

            # Pull fresh correlated events via MCP to collect full multi-event traces
            mcp_events: List[Dict[str, Any]] = []
            try:
                mcp_events = self.splunk.run_spl(self.spl_query, earliest=earliest, latest=latest)
            except Exception:
                mcp_events = []

            combined = trigger_events + [e for e in mcp_events if e not in trigger_events]
            if not combined:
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

            return self._analyze_events(
                events=combined,
                earliest=earliest,
                latest=latest,
                t0=t0,
                trigger_source="splunk_webhook",
                splunk_sid=webhook.sid,
                splunk_results_link=webhook.results_link,
                executed_spl=f"[Webhook: {webhook.search_name or self.ttp_id}] {self.spl_query}",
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
