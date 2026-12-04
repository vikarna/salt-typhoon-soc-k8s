"""Dynamic Agent Factory (On-the-Fly TTP & Cisco Talos / MISP Agent Synthesis).
Safely converts a new threat advisory, TTP description, or Talos/MISP feed into a
validated declarative DynamicAgentSpec (read-only SPL + enrichment SPL + LLM prompt)
without executing arbitrary code or rebuilding Docker images."""
import json
import re
from typing import List, Optional, Dict, Any, Tuple
from pydantic import BaseModel, Field
from app.agents.base import BaseSaltTyphoonAgent
from app.llm_client import _extract_json_object

FORBIDDEN_SPL_PATTERNS = [
    r"\|\s*delete\b",
    r"\|\s*collect\b",
    r"\|\s*outputlookup\b",
    r"\|\s*outputcsv\b",
    r"\|\s*sendemail\b",
    r"\|\s*script\b",
    r"\|\s*runshellscript\b",
    r"\|\s*dump\b",
]


class DynamicAgentSpec(BaseModel):
    ttp_id: str = Field(description="Short uppercase ID, e.g. DYN-TALOS-01 or UC-27")
    agent_name: str
    domain: str = "Threat Intel / Custom TTP"
    mitre_techniques: List[str] = Field(default_factory=list)
    spl_query: str = Field(description="Read-only Splunk SPL detection query")
    enrichment_spl: str = ""
    system_prompt: str
    source_advisory: str = ""
    status: str = "draft"  # draft | active | disabled
    spl_validated: bool = False
    spl_validation_note: str = ""


def validate_readonly_spl(spl: str) -> Tuple[bool, str]:
    q = (spl or "").strip()
    if not q:
        return False, "SPL query is empty"
    for pat in FORBIDDEN_SPL_PATTERNS:
        if re.search(pat, q, re.IGNORECASE):
            return False, f"Blocked non-read-only SPL command matching pattern: {pat}"
    if "index" not in q.lower() and not q.startswith("|"):
        return False, "SPL query must scope an explicit index (e.g. index=network, index=firewall, index=threat_activity)"
    return True, "ok"


class DynamicRuntimeAgent(BaseSaltTyphoonAgent):
    """Instantiates any declarative DynamicAgentSpec as a full BaseSaltTyphoonAgent."""

    def __init__(self, spec: DynamicAgentSpec, splunk_client: Any, llm_client: Any):
        super().__init__(splunk_client, llm_client)
        self.spec = spec
        self.ttp_id = spec.ttp_id
        self.agent_name = spec.agent_name
        self.mitre_techniques = spec.mitre_techniques
        self.spl_query = spec.spl_query
        self.system_prompt = spec.system_prompt

    def enrich(self, candidate_events: List[Dict[str, Any]], earliest: str, latest: str) -> Tuple[Dict[str, Any], List[str]]:
        if not self.spec.enrichment_spl:
            return {}, []
        ok, _ = validate_readonly_spl(self.spec.enrichment_spl)
        if not ok:
            return {}, []
        return {"dynamic_enrichment": self.splunk.run_spl(self.spec.enrichment_spl, earliest=earliest, latest=latest)}, [self.spec.enrichment_spl]


class AgentFactory:
    """Synthesizes validated declarative DynamicAgentSpec objects from threat intel or TTP text."""

    SCHEMA_CONTEXT = (
        "Available Splunk indexes & sourcetypes in this environment:\n"
        "- index=network: sourcetype=cisco:ios, cisco:ise:syslog, cisco:nxos\n"
        "- index=netflow: sourcetype=netflow (fields: src_ip, dest_ip, dest_port, protocol, bytes)\n"
        "- index=aci: sourcetype=cisco:apic:audit (fields: user, src_ip, action, affected)\n"
        "- index=firewall: sourcetype=cisco:firepower:syslog, cisco:asa (fields: host, src_ip, dest_ip, user)\n"
        "- index=dns: sourcetype=stream:dns (fields: src_ip, dest_ip, query, qtype)\n"
        "- index=threat_activity: sourcetype=threat_intel:misp (fields: threat_collection, threat_key, src, dest, threat_match_value)\n"
        "Available CSV lookups (IMPORTANT: in Splunk lookup syntax, put the CSV column name FIRST, then AS <event_field>):\n"
        "- lookup network_devices.csv ip AS src_ip OUTPUT device_role\n"
        "- lookup approved_infra.csv ip AS src_ip OUTPUT role\n"
        "- lookup ip_intel.csv ip AS dest_ip OUTPUT description\n"
        "- lookup domain_intel.csv domain AS query OUTPUT description"
    )

    def __init__(self, llm_client: Any, splunk_client: Optional[Any] = None):
        self.llm = llm_client
        self.splunk = splunk_client

    def synthesize(self, ttp_id: str, advisory_text: str, domain: str = "Talos / Custom TTP") -> DynamicAgentSpec:
        schema_hint = {
            "ttp_id": ttp_id.upper(),
            "agent_name": "Descriptive defensive specialist agent name",
            "domain": domain,
            "mitre_techniques": ["T1071"],
            "spl_query": "Single-line valid read-only Splunk SPL query using only available indexes/lookups ending with | stats ...",
            "enrichment_spl": "Optional secondary read-only Splunk SPL enrichment query or empty string",
            "system_prompt": "Defensive SOC analyst system prompt explaining how to analyze the correlated telemetry and draft Phase 2 human-approved CLI/ACL containment",
        }
        system_prompt = (
            "You are a senior Splunk Detection Engineering and Cisco NetSecOps architect. "
            "Convert the provided threat advisory / Talos IoC / new TTP into a strictly read-only Splunk SPL detection query "
            "and a declarative SOC agent specification. Never use mutating SPL commands (delete, collect, outputlookup, script)."
        )
        user_prompt = (
            f"{self.SCHEMA_CONTEXT}\n\n"
            f"NEW TTP / TALOS ADVISORY INPUT:\n{advisory_text}\n\n"
            f"Return ONLY valid JSON matching this structure (no markdown fences):\n"
            f"{json.dumps(schema_hint, indent=2)}"
        )

        # Call underlying Bedrock or OpenAI-compatible vLLM client directly
        if getattr(self.llm, "provider_name", "") == "bedrock":
            resp = self.llm.client.converse(
                modelId=self.llm.model,
                system=[{"text": system_prompt}],
                messages=[{"role": "user", "content": [{"text": user_prompt}]}],
                inferenceConfig={"temperature": 0.1, "maxTokens": 1200},
            )
            raw = resp["output"]["message"]["content"][0]["text"]
        else:
            resp = self.llm.client.chat.completions.create(
                model=self.llm.model,
                messages=[
                    {"role": "system", "content": system_prompt},
                    {"role": "user", "content": user_prompt},
                ],
                temperature=0.1,
                max_tokens=1200,
            )
            raw = resp.choices[0].message.content or ""

        spec = DynamicAgentSpec.model_validate_json(_extract_json_object(raw))
        spec.ttp_id = ttp_id.upper()
        spec.source_advisory = advisory_text[:2000]
        spec.status = "draft"

        ok, reason = validate_readonly_spl(spec.spl_query)
        if not ok:
            raise ValueError(f"Synthesized SPL failed safety guardrail: {reason}")
        if spec.enrichment_spl:
            ok_e, reason_e = validate_readonly_spl(spec.enrichment_spl)
            if not ok_e:
                spec.enrichment_spl = ""

        # Dry-run validate SPL syntax against live Splunk MCP if available
        if self.splunk is not None:
            try:
                self.splunk.run_spl(spec.spl_query, earliest="-15m", latest="now")
                spec.spl_validated = True
                spec.spl_validation_note = "SPL syntax verified live against Splunk MCP"
            except Exception as exc:
                spec.spl_validated = False
                spec.spl_validation_note = f"Splunk MCP validation warning: {exc}"

        return spec
