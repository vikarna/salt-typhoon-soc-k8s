from app.agents.base import BaseSaltTyphoonAgent


class UnauthorizedMgmtAccessAgent(BaseSaltTyphoonAgent):
    ttp_id = "UC-10"
    agent_name = "IP/MPLS Lateral & Mgmt Access Agent"
    mitre_techniques = ["T1021.004"]
    spl_query = (
        'index=network sourcetype IN ("cisco:ios", "cisco:ise:syslog") '
        '("LOGIN_SUCCESS" OR "Passed-Authentication") '
        '| lookup approved_infra.csv ip AS src_ip OUTPUT role '
        '| where isnull(role) OR (role!="JUMPHOST" AND role!="NMS") '
        '| stats count values(user) as users values(_raw) as events by src_ip, host'
    )
    system_prompt = (
        "You are the IP/MPLS Unauthorized Management Access Agent (UC-10, MITRE T1021.004). "
        "Identify SSH/management logins originating from unapproved source IPs not listed as JUMPHOST or NMS in approved_infra.csv. "
        "Recommend narrowly scoped VTY access-class ACL restrictions preserving approved jump hosts and terminating the unauthorized session."
    )
