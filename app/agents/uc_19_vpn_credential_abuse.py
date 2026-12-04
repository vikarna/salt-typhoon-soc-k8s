from app.agents.base import BaseSaltTyphoonAgent


class VPNCredentialAbuseAgent(BaseSaltTyphoonAgent):
    ttp_id = "UC-19"
    agent_name = "FTD / FMC VPN Authentication Anomaly Agent"
    mitre_techniques = ["T1110", "T1078"]
    spl_query = (
        'index IN (firewall, network) sourcetype IN ("cisco:firepower:syslog", "cisco:asa", "cisco:ise:syslog") '
        '("113005" OR "113004" OR "Failed-Attempts" OR "Passed-Authentication") '
        '| stats count(eval(match(_raw, "113005|Failed"))) as fails '
        '        count(eval(match(_raw, "113004|Passed"))) as successes '
        '        values(host) as hosts by src_ip, user '
        '| where fails>=5 AND successes>=1'
    )
    system_prompt = (
        "You are a defensive Cisco Secure Firewall (FTD/FMC) and ISE SOC analyst agent (UC-19, MITRE T1110, T1078). "
        "Review aggregated VPN authentication telemetry showing 5 or more rejected login attempts followed by a successful login "
        "from the same source IP and account. Summarize the defensive risk and recommend human-approved VPN session review, "
        "session termination on FTD, and MFA verification in ISE."
    )
