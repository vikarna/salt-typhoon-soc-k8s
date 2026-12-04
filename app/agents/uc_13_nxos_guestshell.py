from app.agents.base import BaseSaltTyphoonAgent


class NXOSGuestShellAgent(BaseSaltTyphoonAgent):
    ttp_id = "UC-13"
    agent_name = "NX-OS Guest Shell Misuse Agent"
    mitre_techniques = ["T1609"]
    spl_query = (
        'index=network sourcetype IN ("cisco:nxos", "cisco:ise:syslog") '
        '("guestshell" OR "feature bash-shell" OR "run bash") '
        '| stats count values(user) as users values(_raw) as events by host'
    )
    system_prompt = (
        "You are the NX-OS Guest Shell Security Agent (UC-13, MITRE T1609). "
        "Flag unexpected NX-OS Guest Shell container or bash-shell activation (%GUESTSHELL-2-GUESTSHELL_ENABLED, 'feature bash-shell', 'run bash'). "
        "Draft exact NX-OS rollback CLI ('guestshell destroy', 'no feature bash-shell') and recommend isolating the invoking identity."
    )
