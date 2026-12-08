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


def normalize_spl_syntax(spl: str) -> str:
    """Fix common LLM Splunk SPL syntax mistakes deterministically before MCP validation.
    - Converts invalid `field=(a OR b OR c)` into valid `(field=a OR field=b OR field=c)`."""
    q = (spl or "").strip()

    def _expand_field_or(match: re.Match) -> str:
        field = match.group(1)
        inner = match.group(2)
        parts = [p.strip() for p in re.split(r"\s+OR\s+", inner, flags=re.IGNORECASE) if p.strip()]
        if len(parts) <= 1:
            return match.group(0)
        expanded = []
        for p in parts:
            if "=" in p:
                expanded.append(p)
            else:
                expanded.append(f"{field}={p}")
        return "(" + " OR ".join(expanded) + ")"

    q = re.sub(r"\b([A-Za-z_][A-Za-z0-9_]*)\s*=\s*\(([^()]+)\)", _expand_field_or, q)
    return q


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

    def _call_llm(self, system_prompt: str, user_prompt: str, max_tokens: int = 1200) -> str:
        if getattr(self.llm, "provider_name", "") == "bedrock":
            resp = self.llm.client.converse(
                modelId=self.llm.model,
                system=[{"text": system_prompt}],
                messages=[{"role": "user", "content": [{"text": user_prompt}]}],
                inferenceConfig={"temperature": 0.1, "maxTokens": max_tokens},
            )
            return resp["output"]["message"]["content"][0]["text"]
        resp = self.llm.client.chat.completions.create(
            model=self.llm.model,
            messages=[
                {"role": "system", "content": system_prompt},
                {"role": "user", "content": user_prompt},
            ],
            temperature=0.1,
            max_tokens=max_tokens,
        )
        return resp.choices[0].message.content or ""

    def _repair_spl(self, broken_spl: str, splunk_error: str, advisory_text: str) -> str:
        repair_system = (
            "You are a senior Splunk SPL expert. Fix the syntax error in the provided Splunk SPL query "
            "using the exact Splunk error message. Keep the query strictly read-only (no delete, collect, "
            "outputlookup, outputcsv, sendemail, script). Return ONLY valid JSON: {\"spl_query\": \"...\"}."
        )
        repair_user = (
            f"{self.SCHEMA_CONTEXT}\n\n"
            f"ORIGINAL ADVISORY:\n{advisory_text[:1000]}\n\n"
            f"BROKEN SPL QUERY:\n{broken_spl}\n\n"
            f"SPLUNK MCP ERROR:\n{splunk_error[:600]}\n\n"
            "SPL SYNTAX RULES:\n"
            "1. Never place `lookup` or `where` inside `NOT (...)` or a boolean search expression.\n"
            "2. Always chain lookups and filters with pipes: `index=... | lookup <csv> <csv_col> AS <field> OUTPUT <out> | where ... | stats ...`.\n"
            "3. Never write `field=(a OR b)`; always write `(field=a OR field=b)` or `field IN (a, b)`.\n"
            "4. Wrap multi-word phrases in double quotes (e.g. \"router bgp\") and parenthesize OR clauses properly.\n"
            "5. Return ONLY valid single-line JSON: {\"spl_query\": \"<fixed single-line SPL>\"}"
        )
        raw = self._call_llm(repair_system, repair_user, max_tokens=500)
        parsed = json.loads(_extract_json_object(raw))
        return normalize_spl_syntax(parsed.get("spl_query") or "")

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
            "and a declarative SOC agent specification. Never use mutating SPL commands (delete, collect, outputlookup, script). "
            "Always chain `| lookup ... | where ... | stats ...` with pipes (never put `lookup` or `where` inside `NOT (...)`), "
            "and never write `field=(a OR b)`—write `(field=a OR field=b)`."
        )
        user_prompt = (
            f"{self.SCHEMA_CONTEXT}\n\n"
            f"NEW TTP / TALOS ADVISORY INPUT:\n{advisory_text}\n\n"
            f"Return ONLY valid JSON matching this structure (no markdown fences):\n"
            f"{json.dumps(schema_hint, indent=2)}"
        )

        raw = self._call_llm(system_prompt, user_prompt, max_tokens=1200)

        spec = DynamicAgentSpec.model_validate_json(_extract_json_object(raw))
        spec.ttp_id = ttp_id.upper()
        spec.spl_query = normalize_spl_syntax(spec.spl_query)
        spec.source_advisory = advisory_text[:2000]
        spec.status = "draft"

        ok, reason = validate_readonly_spl(spec.spl_query)
        if not ok:
            raise ValueError(f"Synthesized SPL failed safety guardrail: {reason}")
        if spec.enrichment_spl:
            spec.enrichment_spl = normalize_spl_syntax(spec.enrichment_spl)
            ok_e, reason_e = validate_readonly_spl(spec.enrichment_spl)
            if not ok_e:
                spec.enrichment_spl = ""

        # Dry-run validate SPL syntax against live Splunk MCP, with 1-step automatic self-repair on error
        if self.splunk is not None:
            try:
                self.splunk.run_spl(spec.spl_query, earliest="-15m", latest="now")
                spec.spl_validated = True
                spec.spl_validation_note = "SPL syntax verified live against Splunk MCP"
            except Exception as exc:
                initial_err = str(exc)
                try:
                    repaired = self._repair_spl(spec.spl_query, initial_err, advisory_text)
                    ok_r, reason_r = validate_readonly_spl(repaired)
                    if not ok_r:
                        raise ValueError(f"Repaired SPL failed safety guardrail: {reason_r}")
                    self.splunk.run_spl(repaired, earliest="-15m", latest="now")
                    spec.spl_query = repaired
                    spec.spl_validated = True
                    spec.spl_validation_note = "SPL syntax verified live against Splunk MCP (auto-repaired after initial syntax feedback)"
                except Exception as repair_exc:
                    spec.spl_validated = False
                    spec.spl_validation_note = (
                        f"Splunk MCP validation failed after auto-repair. "
                        f"Initial: {initial_err[:180]} | Repair: {str(repair_exc)[:180]}"
                    )

        return spec
