from typing import List, Dict, Any, Tuple
from app.agents.base import BaseSaltTyphoonAgent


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
