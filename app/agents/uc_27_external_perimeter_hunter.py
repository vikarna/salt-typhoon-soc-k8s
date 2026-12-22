"""UC-27: Multi-Device External Perimeter & Offline Threat-Intel Hunter Agent."""
from typing import Any, Dict, List, Tuple
from app.agents.base import BaseSaltTyphoonAgent
from app.threat_intel import get_offline_threat_intel


class ExternalPerimeterHunterAgent(BaseSaltTyphoonAgent):
    ttp_id = "UC-27"
    agent_name = "External Perimeter & Threat-Intel Hunter"
    mitre_techniques = ["T1190", "T1110", "T1078", "T1071"]
    spl_query = (
        'index=* '
        '| rex field=_raw "(?:Remote-Address|src_ip|src|ClientIP|from)=(?<rex_ip>[0-9a-fA-F:\\.]+)" '
        '| eval src_ip=trim(mvindex(coalesce(rex_ip, Remote_Address, src_ip, src, ClientIP), 0)) '
        '| where isnotnull(src_ip) AND match(src_ip, "^(\\d{1,3}\\.){3}\\d{1,3}$|^[0-9a-fA-F:]+:[0-9a-fA-F:]+$") '
        '| where NOT match(src_ip, "^(10\\.|127\\.|169\\.254\\.|192\\.168\\.|172\\.(1[6-9]|2[0-9]|3[0-1])\\.|100\\.(6[4-9]|[7-9][0-9]|1[0-1][0-9]|12[0-7])\\.)") '
        '| where NOT match(src_ip, "(?i)^(fe80:|fc[0-9a-f]{2}:|fd[0-9a-f]{2}:|::1$)") '
        '| eval is_fail=if(match(_raw, "(?i)CISE_Failed_Attempts|Authentication failed|Failed password|LOGIN_FAILED|deny|blocked|drop|401|403"), 1, 0) '
        '| eval is_success=if(match(_raw, "(?i)CISE_Passed_Authentications|Authentication succeeded|Accepted password|LOGIN_SUCCESS"), 1, 0) '
        '| eval is_priv=if(match(_raw, "(?i)privilege 15|guestshell|event manager|no logging host|monitor session|username .* secret|/etc/shadow|kubectl exec") '
        '  AND NOT match(_raw, "(?i)CmdAV=show|show running-config|show monitor"), 1, 0) '
        '| rex field=_raw "(?:UserName|User|user)=(?<actor_user>[^,\\s]+)" '
        '| rex field=_raw "NetworkDeviceName=(?<target_device>[^,\\s]+)" '
        '| eval target_device=coalesce(target_device, host) '
        '| stats count AS total_events, sum(is_fail) AS failed_auths, sum(is_success) AS success_auths, '
        '  sum(is_priv) AS priv_cmds, dc(target_device) AS target_count, dc(actor_user) AS distinct_users, '
        '  values(target_device) AS targets, values(sourcetype) AS sourcetypes, '
        '  latest(_raw) AS sample_raw BY src_ip '
        '| where priv_cmds > 0 OR (failed_auths >= 5 AND success_auths > 0) OR failed_auths >= 10 OR (target_count >= 3 AND failed_auths >= 3) '
        '| sort - priv_cmds, - success_auths, - failed_auths, - target_count '
        '| head 25'
    )
    system_prompt = (
        "You are an autonomous air-gapped Tier-3 SOC Threat-Hunting Agent (UC-27) running on Cisco Foundation-Sec. "
        "You inspect Splunk telemetry aggregated across ALL device types (Cisco IOS/IOS-XR, Cisco ISE, Firewalls, "
        "Linux/Windows servers, Kubernetes, Web/WAF) along with pre-computed OFFLINE open-source threat intelligence "
        "(Feodo Tracker C2, Spamhaus DROP, Emerging Threats Compromised IPs, Tor Exit Nodes, CISA KEV, and Reliance Jio AS55836/AS64049 prefixes). "
        "Determine whether any external IP is conducting credential spraying, compromise (Fail->Success), C2 communication, "
        "multi-device recon, or privileged tampering. Explicitly cite any offline threat-intel matches in your reasoning, "
        "distinguish external internet IPs from Jio public subscriber IPs, mark benign scanner noise as false_positive only when "
        "clearly justified, and provide exact device-appropriate containment commands (Cisco IOS/XR ACL or ipv6 access-list, "
        "ISE CoA/account lock, firewall block, or Linux/K8s isolation) with zero placeholders."
    )

    def enrich(
        self, candidate_events: List[Dict[str, Any]], earliest: str, latest: str
    ) -> Tuple[Dict[str, Any], List[str]]:
        ti = get_offline_threat_intel()
        enriched = ti.enrich_events(candidate_events)
        # Filter out pure Jio-owned IPs unless they have malicious TI hits, priv_cmds, or Fail->Success
        filtered_note = []
        for ev in candidate_events:
            ip_s = str(ev.get("src_ip") or "").strip()
            ip_info = ti.enrich_ip(ip_s)
            ev["offline_ip_zone"] = ip_info.get("zone", "EXTERNAL_INTERNET")
            ev["offline_ti_hits"] = ip_info.get("intel_sources", [])
            if ip_info.get("is_known_malicious"):
                filtered_note.append(f"{ip_s} matched {', '.join(ip_info['intel_sources'])}")
        enriched["high_priority_ti_alerts"] = filtered_note
        return enriched, []
