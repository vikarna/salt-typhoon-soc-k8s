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


class CLIIntentAgent(BaseSaltTyphoonAgent):
    ttp_id = "ST-TTP-1"
    agent_name = "CLI Intent Agent"
    mitre_techniques = ["T1040", "T1557"]
    spl_query = (
        'index=network sourcetype IN ("cisco:ios", "cisco:ise:syslog") '
        '("monitor capture" OR "monitor session" OR "tac.pcap") '
        '| stats count values(user) as users values(_raw) as events by device'
    )
    system_prompt = (
        "You are the CLI Intent Agent detecting Salt Typhoon (CISA AA25-239A) on-box packet capture (EPC/SPAN) "
        "eavesdropping targeting TCP/49 (TACACS+). Draft exact Cisco IOS-XE teardown commands and ISE ANC quarantine payload."
    )

    def enrich(self, candidate_events: List[Dict[str, Any]], earliest: str, latest: str) -> Tuple[Dict[str, Any], List[str]]:
        q = 'index=network sourcetype="cisco:ise:syslog" | stats count values(user) as users values(src_ip) as src_ips by dest'
        return {"ise_session_context": self.splunk.run_spl(q, earliest=earliest, latest=latest)}, [q]


class DefenseEvasionAgent(BaseSaltTyphoonAgent):
    ttp_id = "ST-TTP-2"
    agent_name = "Defense Evasion Agent"
    mitre_techniques = ["T1610", "T1059.004"]
    spl_query = (
        'index=network sourcetype="cisco:ios" '
        '("guestshell enable" OR "guestshell run" OR "IOX SERVICE guestshell") '
        '| stats count values(user) as users values(_raw) as details by device'
    )
    system_prompt = (
        "You are the Defense Evasion Agent detecting unauthorized Cisco IOx / Guest Shell Linux container activation "
        "on carrier PE routers. Draft exact 'guestshell destroy' and 'no iox' rollback CLI."
    )


class ConfigDiffAgent(BaseSaltTyphoonAgent):
    ttp_id = "ST-TTP-3"
    agent_name = "Config Diff & Network Agent"
    mitre_techniques = ["T1572", "T1562.004"]
    spl_query = (
        'index=network sourcetype IN ("cisco:ios", "cisco:ise:syslog") '
        '("interface Tunnel" OR "tunnel mode gre" OR "access-list 20") '
        '| stats count values(user) as users values(_raw) as cmd_history by device'
    )
    system_prompt = (
        "You are the Config Diff & Network Agent identifying unauthorized GRE tunnels and relaxed ACLs. "
        "Correlate with active NetFlow protocol=47 traffic and draft exact minimal Cisco IOS rollback CLI."
    )

    def enrich(self, candidate_events: List[Dict[str, Any]], earliest: str, latest: str) -> Tuple[Dict[str, Any], List[str]]:
        q = "index=netflow protocol=47 | stats count sum(bytes) as total_bytes by src_ip, dest_ip"
        return {"active_gre_flows": self.splunk.run_spl(q, earliest=earliest, latest=latest)}, [q]


class LateralMovementAgent(BaseSaltTyphoonAgent):
    ttp_id = "ST-TTP-4"
    agent_name = "Lateral Movement Agent"
    mitre_techniques = ["T1021.004", "T1078"]
    spl_query = (
        'index=network sourcetype="cisco:ise:syslog" action=success '
        '| lookup network_devices.csv ip AS src_ip OUTPUT device_role AS src_role '
        '| where isnotnull(src_role) '
        '| stats count values(dest) as targets values(user) as users by src_ip, src_role'
    )
    system_prompt = (
        "You are the Lateral Movement Agent detecting router-to-router SSH hopping where a network device "
        "authenticates directly to another router. Recommend Cisco ISE user suspension and VTY session termination."
    )


class TelemetryIntegrityAgent(BaseSaltTyphoonAgent):
    ttp_id = "ST-TTP-5"
    agent_name = "Telemetry Integrity Agent"
    mitre_techniques = ["T1070.001", "T1562.001"]
    spl_query = (
        'index=network sourcetype IN ("cisco:ios", "cisco:ise:syslog") '
        '("clear logging" OR "no logging host" OR "%SYS-5-LOG_CLEAR") '
        '| stats count latest(_time) as last_seen values(user) as users values(_raw) as evidence by device'
    )
    system_prompt = (
        "You are the Telemetry Integrity Agent detecting log clearing and syslog suppression. "
        "Pivot to preceding Cisco ISE sessions to attribute the actor and recommend restoring remote syslog forwarding."
    )

    def enrich(self, candidate_events: List[Dict[str, Any]], earliest: str, latest: str) -> Tuple[Dict[str, Any], List[str]]:
        q = 'index=network sourcetype="cisco:ise:syslog" | stats values(user) as last_users values(src_ip) as src_ips by dest'
        return {"preceding_ise_sessions": self.splunk.run_spl(q, earliest=earliest, latest=latest)}, [q]


class IAMIntegrityAgent(BaseSaltTyphoonAgent):
    ttp_id = "ST-TTP-6"
    agent_name = "IAM & Integrity Agent"
    mitre_techniques = ["T1136.001", "T1098.004"]
    spl_query = (
        '(index=network ("privilege 15" OR "sshd_operns")) OR (index=netflow dest_port=57722) '
        '| stats count values(user) as users values(src_ip) as sources values(_raw) as details by device'
    )
    system_prompt = (
        "You are the IAM & Integrity Agent flagging rogue local privilege-15 accounts and IOS-XR host Linux SSH "
        "(TCP/57722). Draft exact account deletion and host-OS SSH hardening CLI."
    )


class ProtocolIntegrityAgent(BaseSaltTyphoonAgent):
    ttp_id = "ST-TTP-7"
    agent_name = "Protocol & Config Integrity Agent"
    mitre_techniques = ["T1016", "T1556"]
    spl_query = (
        'index=netflow (dest_port=161 OR dest_port=49) '
        '| lookup approved_infra.csv ip AS src_ip OUTPUT role AS src_role '
        '| lookup approved_infra.csv ip AS dest_ip OUTPUT role AS dest_role '
        '| fillnull value="UNAPPROVED" src_role dest_role '
        '| where (dest_port=161 AND src_role!="NMS") OR (dest_port=49 AND dest_role!="ISE") '
        '| stats count sum(bytes) as total_bytes by src_ip, src_role, dest_ip, dest_role, dest_port'
    )
    system_prompt = (
        "You are the Protocol & Config Integrity Agent catching unauthorized non-NMS SNMP SET changes (UDP/161) "
        "and TACACS+ redirection (TCP/49 to non-ISE IPs). Correlate with %SYS-5-CONFIG_I syslog and draft SNMPv3/TACACS rollback CLI."
    )

    def enrich(self, candidate_events: List[Dict[str, Any]], earliest: str, latest: str) -> Tuple[Dict[str, Any], List[str]]:
        q = 'index=network "%SYS-5-CONFIG_I" | stats count values(_raw) as msgs by device'
        return {"recent_config_changes": self.splunk.run_spl(q, earliest=earliest, latest=latest)}, [q]


ALL_AGENTS = [
    CLIIntentAgent,
    DefenseEvasionAgent,
    ConfigDiffAgent,
    LateralMovementAgent,
    TelemetryIntegrityAgent,
    IAMIntegrityAgent,
    ProtocolIntegrityAgent,
]
