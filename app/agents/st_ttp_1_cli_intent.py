from typing import List, Dict, Any, Tuple
from app.agents.base import BaseSaltTyphoonAgent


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
