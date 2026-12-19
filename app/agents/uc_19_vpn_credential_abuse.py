from app.agents.base import BaseSaltTyphoonAgent


class VPNCredentialAbuseAgent(BaseSaltTyphoonAgent):
    ttp_id = "UC-19"
    agent_name = "Authentication Anomaly Agent"
    mitre_techniques = ["T1110", "T1078"]
    spl_query = (
        'index IN (firewall, network) sourcetype IN ("cisco:firepower:syslog", "cisco:asa", "cisco:ise:syslog") '
        '("113005" OR "113004" OR "Failed-Attempts" OR "Passed-Authentication") '
        '| stats count(eval(match(_raw, "113005|Failed"))) as fails '
        '        count(eval(match(_raw, "113004|Passed"))) as successes '
        '        values(host) as hosts by src_ip, user '
        '| where fails>=5 AND successes>=1 AND (fails / (fails + successes)) >= 0.05'
    )
    system_prompt = (
        "You are a defensive Cisco ISE, IOS/IOS-XR, and Secure Firewall SOC analyst agent (UC-19, MITRE T1110, T1078). "
        "Review aggregated authentication telemetry showing 5 or more failed login attempts followed by a successful login "
        "from the same source IP and account. Base your narrative strictly on the observed log source: if the logs are "
        "Cisco ISE TACACS+/RADIUS router device-admin logins, refer to them as router/AAA authentication (do NOT invent VPN or FTD "
        "references unless cisco:asa or cisco:firepower VPN events are present). For IPv6 source addresses, always use Cisco "
        "'ipv6 access-list' syntax (never IPv4 'access-list 101'). Recommend human-approved ISE account review/suspension, "
        "VTY/TACACS+ session termination, and MFA/credential rotation."
    )
