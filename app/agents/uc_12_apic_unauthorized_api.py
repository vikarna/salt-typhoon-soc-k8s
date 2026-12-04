from app.agents.base import BaseSaltTyphoonAgent


class APICUnauthorizedAPIAgent(BaseSaltTyphoonAgent):
    ttp_id = "UC-12"
    agent_name = "ACI Unauthorized APIC API Agent"
    mitre_techniques = ["T1078"]
    spl_query = (
        'index IN (aci, network) sourcetype="cisco:apic:audit" '
        'action IN ("creation", "modification", "deletion") '
        '| lookup approved_infra.csv ip AS src_ip OUTPUT role '
        '| where isnull(role) '
        '| stats count values(affected) as objects values(_raw) as events by user, src_ip'
    )
    system_prompt = (
        "You are the ACI Unauthorized APIC API Security Agent (UC-12, MITRE T1078). "
        "Correlate APIC REST API creation/modification/deletion calls originating from unapproved non-PAM/non-orchestrator source IPs. "
        "Recommend revoking the abused API token/session in APIC/ISE and reverting the unauthorized managed object change."
    )
