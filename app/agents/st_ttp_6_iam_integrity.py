from app.agents.base import BaseSaltTyphoonAgent


class IAMIntegrityAgent(BaseSaltTyphoonAgent):
    ttp_id = "ST-TTP-6"
    agent_name = "IAM & Integrity Agent"
    mitre_techniques = ["T1136.001", "T1098.004"]
    spl_query = (
        '(index=network ("privilege 15" OR "sshd_operns")) OR (index=netflow dest_port=57722) '
        '| stats count values(user) as users values(src_ip) as sources values(_raw) as details by device'
    )
    system_prompt = (
        "You are the IAM & Integrity Agent flagging rogue local privilege-15 accounts and IOS-XR host Linux SSH "
        "(TCP/57722). Draft exact account deletion and host-OS SSH hardening CLI."
    )
