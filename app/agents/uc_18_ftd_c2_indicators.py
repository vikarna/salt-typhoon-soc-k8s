from app.agents.base import BaseSaltTyphoonAgent


class FTDC2IndicatorsAgent(BaseSaltTyphoonAgent):
    ttp_id = "UC-18"
    agent_name = "FTD / FMC & Threat Intel C2 Agent"
    mitre_techniques = ["T1071"]
    spl_query = (
        '(index=firewall sourcetype="cisco:firepower:syslog") OR (index=dns) '
        '| lookup ip_intel.csv ip AS dest_ip OUTPUT description AS ip_ctx '
        '| lookup domain_intel.csv domain AS query OUTPUT description AS dom_ctx '
        '| eval talos_misp_context=coalesce(ip_ctx, dom_ctx) '
        '| where isnotnull(talos_misp_context) '
        '| stats count values(query) as dns_queries values(talos_misp_context) as intel by src_ip, dest_ip'
    )
    system_prompt = (
        "You are the FTD / FMC & Threat Intel C2 Correlation Agent (UC-18, MITRE T1071). "
        "Correlate Cisco Secure Firewall (FTD) connection/Security Intelligence logs and DNS queries against "
        "Cisco Talos / Jio MISP threat indicators (ip_intel, domain_intel). Recommend a time-limited FMC blocklist entry and host investigation."
    )
