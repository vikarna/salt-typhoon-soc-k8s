"""UC-29: Cross-Device Kill-Chain & Lateral Movement Hunter Agent."""
from typing import Any, Dict, List, Tuple
from app.agents.base import BaseSaltTyphoonAgent
from app.threat_intel import get_offline_threat_intel


class CrossDeviceKillChainHunterAgent(BaseSaltTyphoonAgent):
    ttp_id = "UC-29"
    agent_name = "Cross-Device Kill-Chain & Lateral Movement Hunter"
    mitre_techniques = ["T1021", "T1078", "T1046", "T1595"]
    spl_query = (
        'index=* '
        '| rex field=_raw "(?:Remote-Address|src_ip|src|ClientIP)=(?<rex_ip>[0-9a-fA-F:\\.]+)" '
        '| eval actor_ip=trim(mvindex(coalesce(rex_ip, Remote_Address, src_ip, src, ClientIP), 0)) '
        '| rex field=_raw "(?:UserName|User|user)=(?<actor_user>[^,\\s]+)" '
        '| rex field=_raw "NetworkDeviceName=(?<target_device>[^,\\s]+)" '
        '| eval target_device=coalesce(target_device, host) '
        '| where isnotnull(actor_ip) AND match(actor_ip, "^(\\d{1,3}\\.){3}\\d{1,3}$|^[0-9a-fA-F:]+:[0-9a-fA-F:]+$") '
        '| eval is_fail=if(match(_raw, "(?i)Failed|denied|blocked|drop|unauthorized|invalid|401|403"), 1, 0) '
        '| eval is_success=if(match(_raw, "(?i)Passed-Authentication|succeeded|Accepted|session opened"), 1, 0) '
        '| eval is_priv=if(match(_raw, "(?i)privilege 15|sudo|guestshell|event manager|monitor session|kubectl exec") '
        '  AND NOT match(_raw, "(?i)CmdAV=show|show running-config|show monitor"), 1, 0) '
        '| stats count AS total_events, dc(target_device) AS device_count, dc(sourcetype) AS sourcetype_count, '
        '  sum(is_fail) AS fail_count, sum(is_success) AS success_count, sum(is_priv) AS priv_count, '
        '  values(sourcetype) AS sourcetypes, values(actor_user) AS users, '
        '  values(target_device) AS sample_devices, earliest(_time) AS first_seen, latest(_time) AS last_seen '
        '  BY actor_ip '
        '| where (device_count >= 3 AND fail_count >= 5) '
        '  OR (sourcetype_count >= 2 AND (fail_count >= 3 OR priv_count > 0)) '
        '  OR (priv_count > 0 AND device_count >= 2) '
        '| sort - priv_count, - sourcetype_count, - fail_count, - device_count '
        '| head 20'
    )
    system_prompt = (
        "You are an autonomous cross-device kill-chain & lateral movement hunting agent (UC-29) running on Cisco Foundation-Sec "
        "in an air-gapped environment. You inspect actors (source IPs and accounts) that touch multiple devices or multiple "
        "device families/sourcetypes (e.g., Firewall -> ISE -> Core Router -> Linux/K8s) with failures, lateral logins, or "
        "privileged commands—characteristic of ARTEX-like autonomous attacks or Salt Typhoon lateral movement. "
        "Use the attached offline threat intelligence (Jio ASN zones, Feodo C2, Spamhaus DROP, Emerging Threats, Tor, CISA KEV, "
        "MITRE signatures) to distinguish authorized NMS/PAM automation (like read-only polling with 0 failures) from genuine "
        "multi-stage intrusions. Reconstruct the observed kill chain and provide exact containment steps."
    )

    def enrich(
        self, candidate_events: List[Dict[str, Any]], earliest: str, latest: str
    ) -> Tuple[Dict[str, Any], List[str]]:
        ti = get_offline_threat_intel()
        enriched = ti.enrich_events(candidate_events)
        enrichment_queries: List[str] = []

        # Pull a compact chronological timeline for the #1 highest-risk actor IP
        if candidate_events:
            top_ip = str(candidate_events[0].get("actor_ip") or "").strip()
            if top_ip:
                timeline_spl = (
                    f'index=* "{top_ip}" '
                    '| table _time host sourcetype _raw '
                    '| sort _time | head 12'
                )
                enrichment_queries.append(timeline_spl)
                try:
                    enriched["top_actor_timeline"] = self.splunk.run_spl(
                        timeline_spl, earliest=earliest, latest=latest
                    )
                except Exception as exc:
                    enriched["timeline_warning"] = str(exc)

        return enriched, enrichment_queries
