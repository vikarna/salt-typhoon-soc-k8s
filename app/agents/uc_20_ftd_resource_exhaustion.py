from app.agents.base import BaseSaltTyphoonAgent


class FTDResourceExhaustionAgent(BaseSaltTyphoonAgent):
    ttp_id = "UC-20"
    agent_name = "FTD / FMC Firewall Resilience Agent"
    mitre_techniques = ["T1499.002"]
    spl_query = (
        'index=firewall sourcetype="cisco:firepower:syslog" '
        '("201011" OR "733100" OR "Health" OR "CPU" OR "connection limit") '
        '| stats count latest(_raw) as latest_alert by host, src_ip'
    )
    system_prompt = (
        "You are the FTD / FMC Firewall Resilience Agent (UC-20, MITRE T1499.002). "
        "Differentiate malicious connection-table or CPU/Snort resource exhaustion (%FTD-3-201011, %FTD-4-733100) from normal traffic spikes, "
        "verify HA health impact, and recommend scoped rate-limiting or shunning the offending source IP."
    )
