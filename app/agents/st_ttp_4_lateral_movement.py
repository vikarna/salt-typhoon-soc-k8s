from app.agents.base import BaseSaltTyphoonAgent


class LateralMovementAgent(BaseSaltTyphoonAgent):
    ttp_id = "ST-TTP-4"
    agent_name = "Lateral Movement Agent"
    mitre_techniques = ["T1021.004", "T1078"]
    spl_query = (
        'index=network sourcetype="cisco:ise:syslog" action=success '
        '| lookup network_devices.csv ip AS src_ip OUTPUT device_role AS src_role '
        '| where isnotnull(src_role) '
        '| stats count values(dest) as targets values(user) as users by src_ip, src_role'
    )
    system_prompt = (
        "You are the Lateral Movement Agent detecting router-to-router SSH hopping where a network device "
        "authenticates directly to another router. Recommend Cisco ISE user suspension and VTY session termination."
    )
