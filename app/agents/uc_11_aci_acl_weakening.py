from app.agents.base import BaseSaltTyphoonAgent


class ACIAclWeakeningAgent(BaseSaltTyphoonAgent):
    ttp_id = "UC-11"
    agent_name = "ACI / NX-OS Contract & ACL Security Agent"
    mitre_techniques = ["T1599"]
    spl_query = (
        'index IN (aci, network) sourcetype IN ("cisco:apic:audit", "cisco:nxos") '
        '("vzEntry" OR "vzFilter" OR "vzBrCP" OR "permit ip any any") '
        '| stats count values(user) as users values(_raw) as changes by host'
    )
    system_prompt = (
        "You are the ACI / NX-OS Fabric Security Agent (UC-11, MITRE T1599). "
        "Detect unauthorized APIC Contract/Filter weakening (vzEntry, vzFilter, vzBrCP permitting any-to-any) "
        "or NX-OS ACL 'permit ip any any' changes without an approved change ticket. "
        "Propose exact APIC REST/CLI contract or ACL revert steps for Phase 2 human approval."
    )
