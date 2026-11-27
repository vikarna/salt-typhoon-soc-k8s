import json
import re
import time
from typing import List, Tuple
import boto3
from openai import OpenAI
from app.models import AgentAdvisory


def _extract_json_object(raw: str) -> str:
    s = raw.strip()
    if s.startswith("```"):
        parts = s.split("```")
        if len(parts) >= 2:
            s = parts[1].strip()
            if s.lower().startswith("json"):
                s = s[4:].strip()
    m = re.search(r"\{.*\}", s, re.S)
    return m.group(0) if m else s


def _build_prompt(user_payload: str, ttp_id: str, agent_name: str, mitre: List[str]) -> str:
    schema_hint = {
        "ttp_id": ttp_id,
        "agent_name": agent_name,
        "severity": "CRITICAL | HIGH | MEDIUM | LOW",
        "confidence": 0.96,
        "is_false_positive": False,
        "false_positive_reason": None,
        "summary": "1-sentence headline summary grounded strictly in observed Splunk logs",
        "attacker_activity": "2-sentence clear description of what the attacker executed based on observed logs",
        "business_impact": "1-2 sentence network/carrier risk and operational impact",
        "detection_narrative": "1-2 sentence explanation of how the agent correlated the Splunk trigger and enrichment traces",
        "containment_summary": "1-2 sentence plain-English remediation plan for Phase 2 human approval",
        "mitre_techniques": mitre,
        "affected_devices": ["exact host/device names observed in Splunk telemetry"],
        "invoking_users": ["exact usernames observed in Splunk telemetry"],
        "recommended_phase2_actions": [
            {
                "target_device": "exact device name",
                "action_type": "CLI_ROLLBACK | ISE_REVOKE | ACL_BLOCK | LOGGING_RESTORE",
                "payload_or_cli": ["exact Cisco IOS/IOS-XR CLI or Cisco ISE API commands"],
                "requires_human_approval": True,
            }
        ],
    }
    return (
        f"You are analyzing LIVE Splunk telemetry retrieved via Splunk MCP for Salt Typhoon {ttp_id} ({agent_name}, MITRE {mitre}).\n"
        f"Rules:\n"
        f"1. Ground every host, IP, port, command, and user strictly in the telemetry below.\n"
        f"2. If telemetry indicates authorized maintenance, set is_false_positive=true and explain.\n"
        f"3. Every recommended_phase2_actions item MUST have requires_human_approval=true (Phase 1 is strictly read-only advisory).\n"
        f"4. Return ONLY valid JSON matching this schema (no markdown fences, no commentary):\n"
        f"{json.dumps(schema_hint, indent=2)}\n\n"
        f"LIVE SPLUNK TELEMETRY & CORRELATED TRACES:\n{user_payload}"
    )


class BedrockLLMClient:
    provider_name = "bedrock"

    def __init__(self, model: str = "amazon.nova-lite-v1:0", region: str = "us-east-1", temperature: float = 0.1, max_tokens: int = 1400, retries: int = 2):
        self.client = boto3.client("bedrock-runtime", region_name=region)
        self.model = model
        self.region = region
        self.temperature = temperature
        self.max_tokens = max_tokens
        self.retries = retries

    def analyze(self, system_prompt: str, user_payload: str, ttp_id: str, agent_name: str, mitre: List[str]) -> Tuple[AgentAdvisory, int]:
        prompt = _build_prompt(user_payload, ttp_id, agent_name, mitre)
        last_exc = None
        for attempt in range(self.retries + 1):
            t0 = time.monotonic()
            try:
                resp = self.client.converse(
                    modelId=self.model,
                    system=[{"text": system_prompt}],
                    messages=[{"role": "user", "content": [{"text": prompt}]}],
                    inferenceConfig={"temperature": self.temperature, "maxTokens": self.max_tokens},
                )
                latency_ms = int((time.monotonic() - t0) * 1000)
                raw = resp["output"]["message"]["content"][0]["text"]
                adv = AgentAdvisory.model_validate_json(_extract_json_object(raw))
                adv.ttp_id = ttp_id
                adv.agent_name = agent_name
                adv.mitre_techniques = mitre
                adv.llm_model = self.model
                adv.llm_latency_ms = latency_ms
                for act in adv.recommended_phase2_actions:
                    act.requires_human_approval = True
                return adv, latency_ms
            except Exception as exc:
                last_exc = exc
                if attempt < self.retries:
                    time.sleep(1.5 * (attempt + 1))
        raise RuntimeError(f"Bedrock analysis failed for {ttp_id}: {last_exc}")


class VLLMClient:
    provider_name = "vllm"

    def __init__(self, base_url: str, api_key: str, model: str, temperature: float = 0.1, max_tokens: int = 1400, retries: int = 2):
        self.client = OpenAI(base_url=base_url, api_key=api_key)
        self.model = model
        self.temperature = temperature
        self.max_tokens = max_tokens
        self.retries = retries

    def analyze(self, system_prompt: str, user_payload: str, ttp_id: str, agent_name: str, mitre: List[str]) -> Tuple[AgentAdvisory, int]:
        prompt = _build_prompt(user_payload, ttp_id, agent_name, mitre)
        last_exc = None
        for attempt in range(self.retries + 1):
            t0 = time.monotonic()
            try:
                resp = self.client.chat.completions.create(
                    model=self.model,
                    messages=[
                        {"role": "system", "content": system_prompt},
                        {"role": "user", "content": prompt},
                    ],
                    temperature=self.temperature,
                    max_tokens=self.max_tokens,
                )
                latency_ms = int((time.monotonic() - t0) * 1000)
                raw = resp.choices[0].message.content or ""
                adv = AgentAdvisory.model_validate_json(_extract_json_object(raw))
                adv.ttp_id = ttp_id
                adv.agent_name = agent_name
                adv.mitre_techniques = mitre
                adv.llm_model = self.model
                adv.llm_latency_ms = latency_ms
                for act in adv.recommended_phase2_actions:
                    act.requires_human_approval = True
                return adv, latency_ms
            except Exception as exc:
                last_exc = exc
                if attempt < self.retries:
                    time.sleep(1.5 * (attempt + 1))
        raise RuntimeError(f"vLLM analysis failed for {ttp_id}: {last_exc}")
