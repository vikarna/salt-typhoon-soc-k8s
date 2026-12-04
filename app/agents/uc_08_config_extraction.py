from typing import List, Dict, Any, Tuple
from app.agents.base import BaseSaltTyphoonAgent


class ConfigExtractionAgent(BaseSaltTyphoonAgent):
    ttp_id = "UC-08"
    agent_name = "IP/MPLS Config & Data Exfiltration Agent"
    mitre_techniques = ["T1602.002"]
    spl_query = (
        'index=network sourcetype IN ("cisco:ise:syslog", "cisco:ios") '
        '("show running-config" OR "copy running-config" OR "netconf") '
        '| stats count values(user) as users values(_raw) as cmds by host'
    )
    system_prompt = (
        "You are the IP/MPLS Config & Data Exfiltration Agent (UC-08, MITRE T1602.002). "
        "Correlate bulk router configuration reads ('show running-config', 'copy running-config', NETCONF) "
        "with off-box transfers over TFTP/SCP/NETCONF (ports 69, 22, 830) to non-NMS destinations. "
        "Recommend preserving forensic evidence, restricting the invoking account in ISE, and removing dumped config files."
    )

    def enrich(self, candidate_events: List[Dict[str, Any]], earliest: str, latest: str) -> Tuple[Dict[str, Any], List[str]]:
        q = (
            'index=netflow dest_port IN (69, 22, 830) '
            '| lookup approved_infra.csv ip AS dest_ip OUTPUT role '
            '| where isnull(role) OR role!="NMS" '
            '| stats count sum(bytes) as bytes by src_ip, dest_ip, dest_port'
        )
        return {"offbox_config_transfers": self.splunk.run_spl(q, earliest=earliest, latest=latest)}, [q]
