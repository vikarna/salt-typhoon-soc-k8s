from typing import List, Dict, Any, Tuple
from app.agents.base import BaseSaltTyphoonAgent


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
