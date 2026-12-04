"""Live telemetry emitter writing realistic Runbook v2 logs for all 17 use cases
(7 Salt Typhoon TTPs + 9 RJIL Customer Use Cases + Aegis Talos/MISP) into
/var/log/salt-typhoon/ monitored natively by Splunk Enterprise."""
from datetime import datetime, timezone
from pathlib import Path
from typing import Dict, List

LOG_DIR = Path("/var/log/salt-typhoon")

VALID_SCENARIOS = {
    "ALL",
    "ST-TTP-1", "ST-TTP-2", "ST-TTP-3", "ST-TTP-4", "ST-TTP-5", "ST-TTP-6", "ST-TTP-7",
    "UC-08", "UC-10", "UC-11", "UC-12", "UC-13", "UC-18", "UC-19", "UC-20", "UC-26",
    "AEGIS",
}


def emit_ttp_events(ttp_id: str = "ALL") -> Dict[str, int]:
    LOG_DIR.mkdir(parents=True, exist_ok=True)
    now = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    ttp = ttp_id.upper()

    buckets: Dict[str, List[str]] = {
        "cisco_ios.log": [],
        "cisco_ise.log": [],
        "netflow.log": [],
        "cisco_apic.log": [],
        "cisco_nxos.log": [],
        "cisco_firepower.log": [],
        "dns.log": [],
        "threat_activity.log": [],
    }

    # --- 7 Salt Typhoon TTPs ---
    if ttp in ("ALL", "ST-TTP-1"):
        buckets["cisco_ios.log"].extend([
            f"{now} device=pe-router-mum-01 host=pe-router-mum-01 user=poc_sim_admin %BUFCAP-6-ENABLE monitor capture tac_cap interface Gi0/0/0 both match ipv4 any any eq 49",
            f"{now} device=pe-router-mum-01 host=pe-router-mum-01 user=poc_sim_admin monitor capture tac_cap file location flash:tac.pcap start",
        ])
        buckets["cisco_ise.log"].append(
            f"{now} device=ise-mum-01 host=ise-mum-01 action=success Passed-Authentication src_ip=10.58.250.95 dest=pe-router-mum-01 user=poc_sim_admin"
        )

    if ttp in ("ALL", "ST-TTP-2"):
        buckets["cisco_ios.log"].extend([
            f"{now} device=pe-router-mum-01 host=pe-router-mum-01 user=poc_sim_admin %IOX-6-SERVICE: IOX SERVICE guestshell enabled ; guestshell enable",
            f"{now} device=pe-router-mum-01 host=pe-router-mum-01 user=poc_sim_admin guestshell run bash -c whoami",
        ])

    if ttp in ("ALL", "ST-TTP-3"):
        buckets["cisco_ios.log"].append(
            f"{now} device=ibr-chn-02 host=ibr-chn-02 user=poc_sim_admin interface Tunnel99 ; tunnel mode gre ip ; tunnel destination 10.58.250.95 ; access-list 20 permit tcp host 10.58.250.95 any eq 22222"
        )
        buckets["netflow.log"].append(
            f"{now} device=ibr-chn-02 host=ibr-chn-02 src_ip=10.10.2.1 dest_ip=10.58.250.95 protocol=47 bytes=4829100"
        )

    if ttp in ("ALL", "ST-TTP-4"):
        buckets["cisco_ise.log"].extend([
            f"{now} device=ise-mum-01 host=ise-mum-01 action=success Passed-Authentication src_ip=10.10.1.1 dest=ibr-chn-02 user=poc_sim_admin",
            f"{now} device=ise-mum-01 host=ise-mum-01 action=success Passed-Authentication src_ip=10.10.1.1 dest=core-xr-01 user=poc_sim_admin",
        ])

    if ttp in ("ALL", "ST-TTP-5"):
        buckets["cisco_ios.log"].append(
            f"{now} device=pe-router-mum-01 host=pe-router-mum-01 user=poc_sim_admin no logging host 10.58.250.94 ; clear logging ; %SYS-5-LOG_CLEAR"
        )
        buckets["cisco_ise.log"].append(
            f"{now} device=ise-mum-01 host=ise-mum-01 action=success Passed-Authentication src_ip=10.10.1.1 dest=pe-router-mum-01 user=poc_sim_admin"
        )

    if ttp in ("ALL", "ST-TTP-6"):
        buckets["cisco_ios.log"].append(
            f"{now} device=core-xr-01 host=core-xr-01 user=poc_sim_admin username svc_backup_poc group root-lr privilege 15 ; sshd_operns session started"
        )
        buckets["netflow.log"].append(
            f"{now} device=core-xr-01 host=core-xr-01 src_ip=10.58.250.95 dest_ip=10.10.2.1 dest_port=57722 bytes=91200"
        )

    if ttp in ("ALL", "ST-TTP-7"):
        buckets["netflow.log"].extend([
            f"{now} device=ibr-chn-02 host=ibr-chn-02 src_ip=10.58.250.95 dest_ip=10.10.2.1 dest_port=161 bytes=12400",
            f"{now} device=ibr-chn-02 host=ibr-chn-02 src_ip=10.10.2.1 dest_ip=10.58.250.95 dest_port=49 bytes=8900",
        ])
        buckets["cisco_ios.log"].append(
            f"{now} device=ibr-chn-02 host=ibr-chn-02 %SYS-5-CONFIG_I: Configured from snmp by 10.58.250.95"
        )

    # --- 9 RJIL Customer Use Cases + Aegis Talos/MISP ---
    if ttp in ("ALL", "UC-08"):
        buckets["cisco_ios.log"].extend([
            f"{now} device=pe-router-mum-01 host=pe-router-mum-01 user=poc_sim_admin show running-config | redirect tftp://10.58.250.95/router_dump.cfg",
            f"{now} device=ibr-chn-02 host=ibr-chn-02 user=poc_sim_admin netconf get-config running datastore",
        ])
        buckets["netflow.log"].extend([
            f"{now} device=pe-router-mum-01 host=pe-router-mum-01 src_ip=10.10.1.1 dest_ip=10.58.250.95 dest_port=69 bytes=542800",
            f"{now} device=ibr-chn-02 host=ibr-chn-02 src_ip=10.10.2.1 dest_ip=10.58.250.95 dest_port=830 bytes=312400",
        ])

    if ttp in ("ALL", "UC-10"):
        buckets["cisco_ios.log"].append(
            f"{now} device=pe-router-mum-01 host=pe-router-mum-01 %SEC_LOGIN-5-LOGIN_SUCCESS user=poc_sim_admin src_ip=10.58.250.95 proto=ssh"
        )
        buckets["cisco_ise.log"].append(
            f"{now} device=ise-mum-01 host=pe-router-mum-01 action=success Passed-Authentication user=poc_sim_admin src_ip=10.58.250.95"
        )

    if ttp in ("ALL", "UC-11"):
        buckets["cisco_apic.log"].append(
            f"{now} host=apic-mum-01 user=poc_sim_admin action=modification affected=uni/tn-TN_POC_SECOPS/flt-poc_flt/e-any vzEntry vzFilter etherT=unspecified permit_any"
        )
        buckets["cisco_nxos.log"].append(
            f"{now} host=nxos-leaf-01 user=poc_sim_admin %VSHD-5-VSHD_SYSLOG_CONFIG_I: ip access-list POC_TEST_ACL 10 permit ip any any"
        )

    if ttp in ("ALL", "UC-12"):
        buckets["cisco_apic.log"].append(
            f"{now} host=apic-mum-01 user=poc_api_user src_ip=10.58.250.95 action=modification affected=uni/tn-TN_POC_SECOPS descr=unapproved_api_write"
        )

    if ttp in ("ALL", "UC-13"):
        buckets["cisco_nxos.log"].extend([
            f"{now} host=nxos-leaf-01 user=poc_sim_admin %GUESTSHELL-2-GUESTSHELL_ENABLED: guestshell enable ; guestshell run whoami",
            f"{now} host=nxos-leaf-01 user=poc_sim_admin %VSHD-5-VSHD_SYSLOG_CONFIG_I: feature bash-shell ; run bash",
        ])

    if ttp in ("ALL", "UC-18"):
        buckets["cisco_firepower.log"].append(
            f"{now} host=ftd-edge-01 %FTD-6-302013: Built outbound TCP connection src_ip=10.58.250.96 dest_ip=198.51.100.77 dest_port=80 category=Talos_C2"
        )
        buckets["dns.log"].append(
            f"{now} host=dns-core-01 src_ip=10.58.250.96 dest_ip=198.51.100.77 query=test-c2-ioc.jio-poc.local qtype=A"
        )

    if ttp in ("ALL", "UC-19"):
        for attempt in range(1, 6):
            buckets["cisco_firepower.log"].append(
                f"{now} host=ftd-vpn-01 %FTD-6-113005: AAA user authentication Rejected reason=InvalidPassword src_ip=10.58.250.95 user=poc_vpn_user attempt={attempt}"
            )
        buckets["cisco_firepower.log"].append(
            f"{now} host=ftd-vpn-01 %FTD-6-113004: AAA user authentication Successful src_ip=10.58.250.95 user=poc_vpn_user"
        )

    if ttp in ("ALL", "UC-20"):
        buckets["cisco_firepower.log"].extend([
            f"{now} host=ftd-edge-01 %FTD-3-201011: Connection limit exceeded 15000/15000 for input packet from src_ip=10.58.250.95",
            f"{now} host=ftd-edge-01 %FTD-4-733100: [Scanning] drop rate-1 exceeded Snort CPU=92% src_ip=10.58.250.95",
        ])

    if ttp in ("ALL", "UC-26"):
        for u in ("poc_u1", "poc_u2", "poc_u3", "poc_u4", "poc_u5"):
            buckets["cisco_ise.log"].append(
                f"{now} host=pe-router-mum-01 Failed-Attempts TACACS_Auth_Fail src_ip=10.58.250.95 user={u}"
            )
            buckets["cisco_ios.log"].append(
                f"{now} host=ibr-chn-02 %SEC_LOGIN-4-LOGIN_FAILED src_ip=10.58.250.95 user={u}"
            )

    if ttp in ("ALL", "AEGIS"):
        buckets["threat_activity.log"].extend([
            f"{now} host=splunk-es-01 threat_collection=ip_intel threat_key=talos_jio_misp_c2 src=10.58.250.96 dest=198.51.100.77 threat_match_value=198.51.100.77",
            f"{now} host=splunk-es-01 threat_collection=domain_intel threat_key=talos_jio_misp_dns src=10.58.250.96 dest=198.51.100.77 threat_match_value=test-c2-ioc.jio-poc.local",
        ])

    counts: Dict[str, int] = {}
    for fname, lines in buckets.items():
        if lines:
            with (LOG_DIR / fname).open("a", encoding="utf-8") as f:
                f.write("\n".join(lines) + "\n")
            counts[fname] = len(lines)
    return counts
