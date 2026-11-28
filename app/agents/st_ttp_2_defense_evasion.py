from app.agents.base import BaseSaltTyphoonAgent


class DefenseEvasionAgent(BaseSaltTyphoonAgent):
    ttp_id = "ST-TTP-2"
    agent_name = "Defense Evasion Agent"
    mitre_techniques = ["T1610", "T1059.004"]
    spl_query = (
        'index=network sourcetype="cisco:ios" '
        '("guestshell enable" OR "guestshell run" OR "IOX SERVICE guestshell") '
        '| stats count values(user) as users values(_raw) as details by device'
    )
    system_prompt = (
        "You are the Defense Evasion Agent detecting unauthorized Cisco IOx / Guest Shell Linux container activation "
        "on carrier PE routers. Draft exact 'guestshell destroy' and 'no iox' rollback CLI."
    )
