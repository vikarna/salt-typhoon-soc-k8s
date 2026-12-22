import json
import re
import time
from typing import Any, Dict, List, Optional, Tuple
import boto3
from openai import OpenAI
from app.models import AgentAdvisory, Phase2Action


_PLACEHOLDER_PATTERNS = (
    "exact cisco ios",
    "exact device",
    "cli_rollback | ise_revoke",
    "exact host/device names",
    "exact usernames observed",
    "cisco ise api commands",
    "placeholder",
    "<device>",
    "<target_device>",
    "example.com",
    "ops_tmp",
    "198.51.100.",
    "no monitor capture cap1",
)

_VALID_SEVERITIES = {"CRITICAL", "HIGH", "MEDIUM", "LOW"}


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


def _coerce_str(val: Any, default: str = "") -> str:
    if val is None:
        return default
    if isinstance(val, str):
        return val.strip() or default
    if isinstance(val, list):
        parts = [_coerce_str(x) for x in val]
        joined = "; ".join(p for p in parts if p)
        return joined or default
    if isinstance(val, dict):
        return json.dumps(val, ensure_ascii=False)
    return str(val).strip() or default


def _coerce_str_list(val: Any, split_lines: bool = False) -> List[str]:
    if val is None:
        return []
    out: List[str] = []
    if isinstance(val, str):
        if split_lines:
            chunks = val.splitlines()
        else:
            chunks = val.splitlines() if "\n" in val else [p for p in val.split(",")]
        for c in chunks:
            s = c.strip()
            if s:
                out.append(s)
        return out
    if isinstance(val, dict):
        for key in ("command", "cmd", "cli", "payload"):
            if key in val and val[key]:
                return _coerce_str_list(val[key], split_lines=split_lines)
        return [json.dumps(val, ensure_ascii=False)]
    if isinstance(val, list):
        for item in val:
            if item is None:
                continue
            if isinstance(item, str):
                if split_lines and "\n" in item:
                    out.extend(line.strip() for line in item.splitlines() if line.strip())
                elif item.strip():
                    out.append(item.strip())
            elif isinstance(item, dict):
                out.extend(_coerce_str_list(item, split_lines=split_lines))
            else:
                s = str(item).strip()
                if s:
                    out.append(s)
        return out
    s = str(val).strip()
    return [s] if s else []


def _coerce_confidence(val: Any) -> float:
    if isinstance(val, (int, float)):
        num = float(val)
    elif isinstance(val, str):
        s = val.strip().rstrip("%").strip().upper()
        word_map = {"CRITICAL": 0.95, "HIGH": 0.85, "MEDIUM": 0.65, "LOW": 0.40}
        if s in word_map:
            return word_map[s]
        try:
            num = float(s)
        except ValueError:
            return 0.75
    else:
        return 0.75
    if 1.0 < num <= 100.0:
        num = num / 100.0
    return max(0.0, min(1.0, num))


def _coerce_bool(val: Any) -> bool:
    if isinstance(val, bool):
        return val
    if isinstance(val, str):
        return val.strip().lower() in ("true", "yes", "1")
    return bool(val)


def _coerce_phase2_actions(val: Any) -> List[Dict[str, Any]]:
    if val is None:
        return []
    items = [val] if isinstance(val, (dict, str)) else (val if isinstance(val, list) else [])
    normalized: List[Dict[str, Any]] = []
    for item in items:
        if isinstance(item, dict):
            target = _coerce_str(
                item.get("target_device") or item.get("device") or item.get("host"),
                "affected-device",
            )
            action_type = _coerce_str(
                item.get("action_type") or item.get("type") or item.get("action"),
                "ACL_BLOCK",
            )
            raw_payload = (
                item.get("payload_or_cli")
                if item.get("payload_or_cli") is not None
                else (
                    item.get("commands")
                    or item.get("cli")
                    or item.get("payload")
                    or item.get("command")
                    or []
                )
            )
            cmds = _coerce_str_list(raw_payload, split_lines=True)
            normalized.append(
                {
                    "target_device": target,
                    "action_type": action_type,
                    "payload_or_cli": cmds,
                    "requires_human_approval": True,
                }
            )
        elif isinstance(item, str) and item.strip():
            normalized.append(
                {
                    "target_device": "affected-device",
                    "action_type": "ACL_BLOCK",
                    "payload_or_cli": _coerce_str_list(item, split_lines=True),
                    "requires_human_approval": True,
                }
            )
    return normalized


def _normalize_advisory_dict(
    raw_json: str,
    ttp_id: str,
    agent_name: str,
    mitre: List[str],
) -> Dict[str, Any]:
    try:
        parsed = json.loads(raw_json)
    except json.JSONDecodeError:
        cleaned = re.sub(r",\s*([}\]])", r"\1", raw_json)
        parsed = json.loads(cleaned)

    if isinstance(parsed, list):
        parsed = next((x for x in parsed if isinstance(x, dict)), {})
    if not isinstance(parsed, dict):
        parsed = {}

    sev = _coerce_str(parsed.get("severity"), "MEDIUM").upper()
    if sev not in _VALID_SEVERITIES:
        sev = "MEDIUM"

    attacker_activity = _coerce_str(parsed.get("attacker_activity"))
    detection_narrative = _coerce_str(parsed.get("detection_narrative"))
    summary = _coerce_str(
        parsed.get("summary"),
        attacker_activity or detection_narrative or f"{ttp_id} ({agent_name}) telemetry analysis",
    )

    fp_reason_raw = parsed.get("false_positive_reason")
    fp_reason: Optional[str] = None if fp_reason_raw in (None, "", "null", "None") else _coerce_str(fp_reason_raw)

    return {
        "ttp_id": ttp_id,
        "agent_name": agent_name,
        "severity": sev,
        "confidence": _coerce_confidence(parsed.get("confidence")),
        "is_false_positive": _coerce_bool(parsed.get("is_false_positive", False)),
        "false_positive_reason": fp_reason,
        "summary": summary,
        "attacker_activity": attacker_activity,
        "business_impact": _coerce_str(parsed.get("business_impact")),
        "detection_narrative": detection_narrative,
        "containment_summary": _coerce_str(parsed.get("containment_summary")),
        "mitre_techniques": _coerce_str_list(parsed.get("mitre_techniques")) or list(mitre),
        "affected_devices": _coerce_str_list(parsed.get("affected_devices")),
        "invoking_users": _coerce_str_list(parsed.get("invoking_users")),
        "recommended_phase2_actions": _coerce_phase2_actions(parsed.get("recommended_phase2_actions")),
    }


def _is_placeholder(text: str) -> bool:
    low = (text or "").strip().lower()
    if not low or len(low) < 2:
        return True
    if "|" in low and ("cli_rollback" in low or "ise_revoke" in low or "acl_block" in low):
        return True
    return any(p in low for p in _PLACEHOLDER_PATTERNS)


def _add_entity(bucket: List[str], val: Any, skip_unknown: bool = False) -> None:
    if isinstance(val, list):
        for item in val:
            _add_entity(bucket, item, skip_unknown=skip_unknown)
    elif isinstance(val, str):
        for part in val.split(","):
            p = part.strip()
            if not p or p.startswith("..."):
                continue
            if skip_unknown and p.lower() in ("unknown", "none", "null", "n/a"):
                continue
            if p not in bucket:
                bucket.append(p)


def _extract_telemetry_entities(user_payload: str) -> Tuple[List[str], List[str]]:
    hosts: List[str] = []
    users: List[str] = []
    try:
        data = json.loads(user_payload)
        events = data.get("candidate_events") or []
        for ev in events:
            if not isinstance(ev, dict):
                continue
            for k in ("target_device", "targets", "sample_devices", "host", "dest", "dvc", "NetworkDeviceName", "device", "actor_ip", "src_ip"):
                _add_entity(hosts, ev.get(k), skip_unknown=True)
            for k in ("actor_user", "user", "users", "src_user", "UserName", "acct", "username"):
                _add_entity(users, ev.get(k), skip_unknown=True)
    except Exception:
        pass
    return hosts[:5], users[:5]


def _default_remediation_actions(ttp_id: str, devices: List[str], users: List[str]) -> List[Phase2Action]:
    dev = devices[0] if devices else "affected-router"
    usr = users[0] if users else "suspect_user"
    tid = (ttp_id or "").upper()

    templates: Dict[str, List[Phase2Action]] = {
        "ST-TTP-1": [
            Phase2Action(
                target_device=dev,
                action_type="CLI_ROLLBACK",
                payload_or_cli=[
                    "configure terminal",
                    "no monitor capture TAC_CAP",
                    "no monitor session 1",
                    "end",
                    "write memory",
                ],
                requires_human_approval=True,
            ),
            Phase2Action(
                target_device="cisco-ise-pan",
                action_type="ISE_REVOKE",
                payload_or_cli=[
                    f"! Cisco ISE ERS: Suspend user '{usr}' & terminate active TACACS+ sessions",
                    f"PUT /ers/config/internaluser/name/{usr}  {{\"InternalUser\": {{\"enabled\": false}}}}",
                ],
                requires_human_approval=True,
            ),
        ],
        "ST-TTP-2": [
            Phase2Action(
                target_device=dev,
                action_type="CLI_ROLLBACK",
                payload_or_cli=[
                    "guestshell disable",
                    "guestshell destroy",
                    "configure terminal",
                    "no iox",
                    "end",
                    "write memory",
                ],
                requires_human_approval=True,
            ),
        ],
        "ST-TTP-3": [
            Phase2Action(
                target_device=dev,
                action_type="CLI_ROLLBACK",
                payload_or_cli=[
                    "configure terminal",
                    "no interface Tunnel100",
                    "ip access-list extended VTY-MGMT-ACL",
                    " deny ip any any log",
                    "end",
                    "write memory",
                ],
                requires_human_approval=True,
            ),
        ],
        "ST-TTP-4": [
            Phase2Action(
                target_device=dev,
                action_type="ACL_BLOCK",
                payload_or_cli=[
                    "configure terminal",
                    "line vty 0 15",
                    " access-class NMS_JUMPHOST_ONLY in",
                    "end",
                    f"clear line vty all  ! Terminate lateral SSH sessions for {usr}",
                ],
                requires_human_approval=True,
            ),
        ],
        "ST-TTP-5": [
            Phase2Action(
                target_device=dev,
                action_type="LOGGING_RESTORE",
                payload_or_cli=[
                    "configure terminal",
                    "logging buffered 65536 informational",
                    "logging host <SIEM_SYSLOG_IP> transport udp port 1514",
                    "archive",
                    " log config",
                    "  logging enable",
                    "  notify syslog contenttype plaintext",
                    "end",
                    "write memory",
                ],
                requires_human_approval=True,
            ),
        ],
        "ST-TTP-6": [
            Phase2Action(
                target_device=dev,
                action_type="CLI_ROLLBACK",
                payload_or_cli=[
                    "configure terminal",
                    f"no username {usr}",
                    "aaa authentication login default group tacacs+ local",
                    "end",
                    "write memory",
                ],
                requires_human_approval=True,
            ),
        ],
        "ST-TTP-7": [
            Phase2Action(
                target_device=dev,
                action_type="CLI_ROLLBACK",
                payload_or_cli=[
                    "configure terminal",
                    "no snmp-server community public",
                    "no snmp-server community private",
                    "aaa group server tacacs+ ISE_TACACS",
                    " server name ISE_PRIMARY",
                    "end",
                    "write memory",
                ],
                requires_human_approval=True,
            ),
        ],
        "UC-08": [
            Phase2Action(
                target_device=dev,
                action_type="ACL_BLOCK",
                payload_or_cli=[
                    "configure terminal",
                    "ip access-list extended MGMT_EGRESS_GUARD",
                    " deny udp any any eq 69 log  ! Block unauthorized TFTP config exfil",
                    " deny tcp any any eq 830 log ! Restrict NETCONF to approved NMS only",
                    " permit ip any any",
                    "end",
                    "delete /force flash:running-config-dump.txt",
                ],
                requires_human_approval=True,
            ),
            Phase2Action(
                target_device="cisco-ise-pan",
                action_type="ISE_REVOKE",
                payload_or_cli=[
                    f"! Cisco ISE ERS: Restrict '{usr}' command set (remove copy/show running-config)",
                    f"PUT /ers/config/internaluser/name/{usr}  {{\"InternalUser\": {{\"enabled\": false}}}}",
                ],
                requires_human_approval=True,
            ),
        ],
        "UC-10": [
            Phase2Action(
                target_device=dev,
                action_type="ACL_BLOCK",
                payload_or_cli=[
                    "configure terminal",
                    "ip access-list standard VTY_JUMPHOST_ONLY",
                    " permit <APPROVED_NMS_SUBNET>",
                    " deny any log",
                    "line vty 0 15",
                    " access-class VTY_JUMPHOST_ONLY in",
                    "end",
                ],
                requires_human_approval=True,
            ),
        ],
        "UC-11": [
            Phase2Action(
                target_device=dev,
                action_type="CLI_ROLLBACK",
                payload_or_cli=[
                    "configure terminal",
                    "no ip access-list extended PERMIT_ANY_TEMP",
                    "! Rollback weakened NX-OS ACL / ACI contract via APIC snapshot",
                    "end",
                    "copy running-config startup-config",
                ],
                requires_human_approval=True,
            ),
        ],
        "UC-12": [
            Phase2Action(
                target_device=dev,
                action_type="ISE_REVOKE",
                payload_or_cli=[
                    f"! Cisco APIC: Revoke REST API token/account for '{usr}' and rollback MO config",
                    "POST /api/node/mo/uni/fabric/configimp-rollback.json",
                ],
                requires_human_approval=True,
            ),
        ],
        "UC-13": [
            Phase2Action(
                target_device=dev,
                action_type="CLI_ROLLBACK",
                payload_or_cli=[
                    "configure terminal",
                    "no feature bash-shell",
                    "guestshell disable",
                    "guestshell destroy",
                    "end",
                    "copy running-config startup-config",
                ],
                requires_human_approval=True,
            ),
        ],
        "UC-18": [
            Phase2Action(
                target_device=dev,
                action_type="ACL_BLOCK",
                payload_or_cli=[
                    "! Cisco FMC / FTD: Add C2 IOC IP/Domain to Security Intelligence Block List",
                    "POST /api/fmc_config/v1/domain/default/object/networkgroups/C2_BLOCKLIST",
                ],
                requires_human_approval=True,
            ),
        ],
        "UC-19": [
            Phase2Action(
                target_device="cisco-ise-pan",
                action_type="ISE_REVOKE",
                payload_or_cli=[
                    f"! Suspend account '{usr}' in Cisco ISE & terminate active TACACS+ / router VTY sessions",
                    f"PUT /ers/config/internaluser/name/{usr}  {{\"InternalUser\": {{\"enabled\": false}}}}",
                ],
                requires_human_approval=True,
            ),
            Phase2Action(
                target_device=dev,
                action_type="CLI_ROLLBACK",
                payload_or_cli=[
                    f"! Review and terminate active VTY sessions for '{usr}' on {dev}",
                    "show users",
                    "clear line vty all",
                ],
                requires_human_approval=True,
            ),
        ],
        "UC-20": [
            Phase2Action(
                target_device=dev,
                action_type="ACL_BLOCK",
                payload_or_cli=[
                    "configure terminal",
                    "policy-map global_policy",
                    " class inspection_default",
                    "  set connection conn-max 5000 embryonic-conn-max 500",
                    "end",
                ],
                requires_human_approval=True,
            ),
        ],
        "UC-26": [
            Phase2Action(
                target_device="cisco-ise-pan",
                action_type="ISE_REVOKE",
                payload_or_cli=[
                    f"! Quarantine offending source via Cisco ISE ANC & lock targeted account '{usr}'",
                    "PUT /ers/config/ancendpoint/apply  {\"OperationAdditionalData\": {\"additionalData\": [{\"name\": \"policyName\", \"value\": \"Quarantine\"}]}}",
                ],
                requires_human_approval=True,
            ),
        ],
        "UC-27": [
            Phase2Action(
                target_device=dev,
                action_type="ACL_BLOCK",
                payload_or_cli=[
                    f"! Block offending external source IP(s) targeting {dev} on perimeter firewall / edge ACL",
                    "! For IPv4: deny ip host <OFFENDING_SRC_IP> any log",
                    "! For IPv6: ipv6 access-list PERIMETER_BLOCK -> deny ipv6 host <OFFENDING_SRC_IPV6> any log",
                    f"! Review active sessions and auth logs for account '{usr}'",
                ],
                requires_human_approval=True,
            ),
        ],
        "UC-28": [
            Phase2Action(
                target_device=dev,
                action_type="CLI_ROLLBACK",
                payload_or_cli=[
                    f"! Inspect and roll back unauthorized privileged/persistence activity by '{usr}' on {dev}",
                    "! Network device: verify guestshell, EEM applets, monitor sessions, and logging host config",
                    "! Linux/K8s host: audit /etc/shadow, authorized_keys, running shells, and kubectl RBAC bindings",
                ],
                requires_human_approval=True,
            ),
        ],
        "UC-29": [
            Phase2Action(
                target_device=dev,
                action_type="ACL_BLOCK",
                payload_or_cli=[
                    f"! Isolate lateral-movement actor touching {dev} and terminate active sessions for '{usr}'",
                    "! Restrict management VTY/SSH access to approved jump hosts and revoke compromised credentials in ISE/PAM",
                    f"! Audit full cross-device timeline in Splunk for affected hosts: {', '.join(devices[:3]) or dev}",
                ],
                requires_human_approval=True,
            ),
        ],
    }

    if tid in templates:
        return templates[tid]

    return [
        Phase2Action(
            target_device=dev,
            action_type="ACL_BLOCK",
            payload_or_cli=[
                f"! Isolate affected device '{dev}' and review active sessions for '{usr}'",
                "show users",
                "show logging last 50",
                "show archive config differences",
            ],
            requires_human_approval=True,
        ),
    ]


def _has_ungrounded_leak(text: str, user_payload: str) -> bool:
    low = (text or "").lower()
    payload_low = (user_payload or "").lower()
    for token in ("ops_tmp", "198.51.100.10", "no monitor capture cap1", "tftp://198.51.100."):
        if token in low and token not in payload_low:
            return True
    return False


def _sanitize_advisory(adv: AgentAdvisory, ttp_id: str, user_payload: str) -> AgentAdvisory:
    tel_hosts, tel_users = _extract_telemetry_entities(user_payload)
    payload_low = (user_payload or "").lower()

    clean_devices = [
        d for d in (adv.affected_devices or [])
        if not _is_placeholder(d) and not (d.strip() == "10.58.3.57" and "10.58.3.57" not in payload_low)
    ]
    if not clean_devices and tel_hosts:
        clean_devices = tel_hosts
    adv.affected_devices = clean_devices

    clean_users = [u for u in (adv.invoking_users or []) if not _is_placeholder(u)]
    if not clean_users and tel_users:
        clean_users = tel_users
    adv.invoking_users = clean_users

    if _has_ungrounded_leak(adv.attacker_activity, user_payload):
        dev_str = ", ".join(clean_devices[:3]) or "observed devices"
        usr_str = ", ".join(clean_users[:3]) or "observed accounts"
        adv.attacker_activity = (
            f"{ttp_id} ({adv.agent_name}) detected suspicious activity involving {dev_str} "
            f"(accounts: {usr_str}). Inspect the raw Splunk evidence below for full event details."
        )
    if _has_ungrounded_leak(adv.summary, user_payload):
        dev_str = ", ".join(clean_devices[:2]) or "observed devices"
        adv.summary = f"{ttp_id}: Suspicious activity detected on {dev_str}."

    valid_actions: List[Phase2Action] = []
    for act in adv.recommended_phase2_actions or []:
        act_type = (act.action_type or "").strip()
        target = (act.target_device or "").strip()
        if target == "10.58.3.57" and "10.58.3.57" not in payload_low:
            target = ""
        cmds = [c.strip() for c in (act.payload_or_cli or []) if isinstance(c, str) and not _is_placeholder(c)]
        if _is_placeholder(act_type) or not cmds:
            continue
        if _is_placeholder(target):
            target = clean_devices[0] if clean_devices else "affected-device"
        valid_actions.append(
            Phase2Action(
                target_device=target,
                action_type=act_type.split("|")[0].strip(),
                payload_or_cli=cmds,
                requires_human_approval=True,
            )
        )

    if not valid_actions:
        valid_actions = _default_remediation_actions(ttp_id, clean_devices, clean_users)

    adv.recommended_phase2_actions = valid_actions
    return adv


def _build_prompt(user_payload: str, ttp_id: str, agent_name: str, mitre: List[str]) -> str:
    schema_template = {
        "ttp_id": ttp_id,
        "agent_name": agent_name,
        "severity": "CRITICAL | HIGH | MEDIUM | LOW",
        "confidence": 0.85,
        "is_false_positive": False,
        "false_positive_reason": None,
        "summary": "One-sentence summary grounded strictly in the observed Splunk events below.",
        "attacker_activity": "Exact source IPs, target devices, accounts, and commands/events observed in the telemetry below.",
        "business_impact": "Operational and security impact specific to the affected devices.",
        "detection_narrative": "How the observed events and offline threat intelligence correlate.",
        "containment_summary": "Concise recommended containment steps for the observed devices and accounts.",
        "mitre_techniques": mitre,
        "affected_devices": ["<real host, target_device, or IP from telemetry>"],
        "invoking_users": ["<real username from telemetry, or empty list if none>"],
        "recommended_phase2_actions": [
            {
                "target_device": "<real device from telemetry>",
                "action_type": "ACL_BLOCK",
                "payload_or_cli": [
                    "<concrete command 1 tailored to the observed device/IP/user>",
                    "<concrete command 2>"
                ],
                "requires_human_approval": True,
            }
        ],
    }
    return (
        f"You are analyzing LIVE Splunk telemetry retrieved via Splunk MCP for {ttp_id} ({agent_name}, MITRE {mitre}).\n"
        f"Strict Rules:\n"
        f"1. Base EVERY field strictly on the LIVE SPLUNK TELEMETRY below. NEVER invent IPs, usernames, domains (no example.com), or commands not supported by the telemetry.\n"
        f"2. For action_type, pick ONE single value from: CLI_ROLLBACK, ISE_REVOKE, ACL_BLOCK, LOGGING_RESTORE.\n"
        f"3. payload_or_cli MUST be a JSON array of strings (List[str]), with concrete device-appropriate CLI or API commands tailored to the observed hosts/IPs/users.\n"
        f"4. Every recommended_phase2_actions item MUST have requires_human_approval=true (Phase 1 is strictly read-only advisory).\n"
        f"5. If telemetry indicates benign scanner noise or authorized NMS/maintenance automation, set is_false_positive=true and explain why.\n"
        f"6. Return ONLY valid JSON matching this schema (no markdown fences, no commentary):\n"
        f"{json.dumps(schema_template, indent=2)}\n\n"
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
                adv_dict = _normalize_advisory_dict(_extract_json_object(raw), ttp_id, agent_name, mitre)
                adv = AgentAdvisory.model_validate(adv_dict)
                adv.ttp_id = ttp_id
                adv.agent_name = agent_name
                adv.mitre_techniques = mitre
                adv.llm_model = self.model
                adv.llm_latency_ms = latency_ms
                adv = _sanitize_advisory(adv, ttp_id, user_payload)
                return adv, latency_ms
            except Exception as exc:
                last_exc = exc
                if attempt < self.retries:
                    time.sleep(1.5 * (attempt + 1))
        raise RuntimeError(f"Bedrock analysis failed for {ttp_id}: {last_exc}")


class VLLMClient:
    provider_name = "vllm"

    def __init__(
        self,
        base_url: str,
        api_key: str,
        model: str,
        temperature: float = 0.1,
        max_tokens: int = 1400,
        retries: int = 2,
        timeout: float = 600.0,
    ):
        self.client = OpenAI(base_url=base_url, api_key=api_key, timeout=timeout)
        self.model = model
        self.temperature = temperature
        self.max_tokens = max_tokens
        self.retries = retries
        self.timeout = timeout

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
                adv_dict = _normalize_advisory_dict(_extract_json_object(raw), ttp_id, agent_name, mitre)
                adv = AgentAdvisory.model_validate(adv_dict)
                adv.ttp_id = ttp_id
                adv.agent_name = agent_name
                adv.mitre_techniques = mitre
                adv.llm_model = self.model
                adv.llm_latency_ms = latency_ms
                adv = _sanitize_advisory(adv, ttp_id, user_payload)
                return adv, latency_ms
            except Exception as exc:
                last_exc = exc
                if attempt < self.retries:
                    time.sleep(1.5 * (attempt + 1))
        raise RuntimeError(f"vLLM analysis failed for {ttp_id}: {last_exc}")
