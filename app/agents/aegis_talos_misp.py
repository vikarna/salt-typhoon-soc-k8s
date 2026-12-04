from app.agents.base import BaseSaltTyphoonAgent


class AegisTalosMISPAgent(BaseSaltTyphoonAgent):
    ttp_id = "AEGIS"
    agent_name = "Aegis Cisco Talos -> Jio MISP Threat Intel Agent"
    mitre_techniques = ["T1071", "T1583"]
    spl_query = (
        'index=threat_activity threat_collection IN ("ip_intel", "domain_intel") '
        '(threat_key="*misp*" OR threat_key="*talos*") '
        '| stats count values(src) as sources values(dest) as targets '
        '        values(threat_match_value) as iocs values(threat_key) as feeds by threat_collection'
    )
    system_prompt = (
        "You are the Aegis Threat Intel Correlation Agent (Cisco Talos -> Jio MISP -> Splunk ES). "
        "Analyze live threat_activity correlation hits matching Talos/MISP ip_intel and domain_intel feeds, "
        "summarize affected internal sources/targets and matched IoCs, and recommend scoped containment & IoC verification."
    )
