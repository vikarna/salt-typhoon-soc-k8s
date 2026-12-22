"""UC-28: Multi-Device Behavioral & Signature Anomaly Hunter Agent (All Splunk Device Types)."""
from typing import Any, Dict, List, Tuple
from app.agents.base import BaseSaltTyphoonAgent
from app.threat_intel import get_offline_threat_intel


class MultiDeviceAnomalyHunterAgent(BaseSaltTyphoonAgent):
    ttp_id = "UC-28"
    agent_name = "Multi-Device Behavioral & Signature Hunter"
    mitre_techniques = ["T1059", "T1136", "T1562", "T1040", "T1611", "T1190"]
    spl_query = (
        'index=* ('
        '  ("privilege 15" OR "guestshell" OR "event manager" OR "no logging host" OR "no logging on" '
        '   OR "monitor session" OR "monitor capture" OR "erspan" OR "run bash" OR "app-hosting") '
        '  OR ("/dev/tcp/" OR "bash -i" OR "nc -e" OR "curl" "sh" OR "/etc/shadow" OR "authorized_keys" '
        '      OR "encodedcommand" OR "-enc " OR "certutil" OR "vssadmin delete" '
        '      OR "kubectl exec" OR "cluster-admin" OR "PHP_SESSION_UPLOAD_PROGRESS" '
        '      OR "169.254.169.254" OR "jndi:" OR "CVE-202")'
        ') '
        'NOT ("CmdAV=show" OR "show running-config" OR "show startup-config" OR "show monitor" '
        '     OR "show interface" OR "ASR920_config_lost_recovery" OR "dualrate_eem_policy" OR "no logging monitor") '
        '| rex field=_raw "(?:UserName|User|user)=(?<actor_user>[^,\\s]+)" '
        '| rex field=_raw "(?:Remote-Address|src_ip|src)=(?<src_ip>[0-9a-fA-F:\\.]+)" '
        '| rex field=_raw "NetworkDeviceName=(?<target_device>[^,\\s]+)" '
        '| eval target_device=coalesce(target_device, host) '
        '| eval actor_user=coalesce(actor_user, "unknown") '
        '| stats count AS hit_count, dc(src_ip) AS src_ip_count, values(src_ip) AS src_ips, '
        '  values(sourcetype) AS sourcetypes, latest(_raw) AS latest_raw, '
        '  earliest(_time) AS first_seen, latest(_time) AS last_seen '
        '  BY target_device, actor_user '
        '| sort - hit_count '
        '| head 25'
    )
    system_prompt = (
        "You are an autonomous multi-device threat-hunting SOC agent (UC-28) running on Cisco Foundation-Sec in an air-gapped environment. "
        "You receive suspicious behavioral/signature matches from ALL device types in Splunk (Cisco IOS/IOS-XR/NX-OS routers, "
        "Cisco ISE, Firewalls, Linux/Windows servers, Kubernetes clusters, Web/WAF, DNS), pre-enriched with offline MITRE ATT&CK "
        "signatures, CISA KEV CVE matches, and open-source IP blocklists. "
        "Analyze the exact log evidence, identify the device family, separate true threats (backdoor accounts, Guest Shell/EEM persistence, "
        "traffic interception, reverse shells, K8s privilege escalation, RCE/SSRF probes) from approved operational maintenance, "
        "propose a tight Splunk SPL detection signature for any novel pattern found, and output exact device-specific containment steps."
    )

    def enrich(
        self, candidate_events: List[Dict[str, Any]], earliest: str, latest: str
    ) -> Tuple[Dict[str, Any], List[str]]:
        ti = get_offline_threat_intel()
        return ti.enrich_events(candidate_events), []
