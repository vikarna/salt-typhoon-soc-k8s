from typing import List, Dict, Any, Tuple
from app.agents.base import BaseSaltTyphoonAgent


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
