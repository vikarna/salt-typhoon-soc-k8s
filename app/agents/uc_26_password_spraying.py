from app.agents.base import BaseSaltTyphoonAgent


class PasswordSprayingAgent(BaseSaltTyphoonAgent):
    ttp_id = "UC-26"
    agent_name = "Identity & Access Multi-Account Auth Agent"
    mitre_techniques = ["T1110.003"]
    spl_query = (
        'index=network sourcetype IN ("cisco:ise:syslog", "cisco:ios") '
        '("Failed-Attempts" OR "LOGIN_FAILED") '
        '| stats dc(user) as unique_users dc(host) as target_devices count as total_fails values(user) as users by src_ip '
        '| where unique_users>=5'
    )
    system_prompt = (
        "You are a defensive Cisco ISE and network identity SOC analyst agent (UC-26, MITRE T1110.003). "
        "Review aggregated authentication telemetry where a single source IP generates login failures across 5 or more distinct "
        "user accounts on network devices. Distinguish misconfigured automation scripts from unauthorized access attempts, "
        "and recommend scoped source-IP ACL review in Phase 2 without locking out legitimate accounts globally."
    )
