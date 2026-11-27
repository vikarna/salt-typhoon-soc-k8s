"""Live telemetry emitter writing realistic Salt Typhoon (CISA AA25-239A) logs
into /var/log/salt-typhoon/ monitored natively by Splunk Enterprise."""
from datetime import datetime, timezone
from pathlib import Path
from typing import Dict, List

LOG_DIR = Path("/var/log/salt-typhoon")


def emit_ttp_events(ttp_id: str = "ALL") -> Dict[str, int]:
    LOG_DIR.mkdir(parents=True, exist_ok=True)
    now = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    ttp = ttp_id.upper()

    ios_lines: List[str] = []
    ise_lines: List[str] = []
    netflow_lines: List[str] = []

    if ttp in ("ALL", "ST-TTP-1"):
        ios_lines.extend([
            f"{now} device=pe-router-mum-01 user=netadmin_temp monitor capture tac_cap interface Gi0/0/0 both match ipv4 any any eq 49",
            f"{now} device=pe-router-mum-01 user=netadmin_temp monitor capture tac_cap file location flash:tac.pcap start",
        ])
        ise_lines.append(
            f"{now} device=ise-mum-01 action=success Passed-Authentication src_ip=10.58.250.95 dest=pe-router-mum-01 user=netadmin_temp"
        )

    if ttp in ("ALL", "ST-TTP-2"):
        ios_lines.extend([
            f"{now} device=pe-router-mum-01 user=netadmin_temp %IOX-6-SERVICE: IOX SERVICE guestshell enabled ; guestshell enable",
            f"{now} device=pe-router-mum-01 user=netadmin_temp guestshell run /bootflash/poc_probe.sh",
        ])

    if ttp in ("ALL", "ST-TTP-3"):
        ios_lines.append(
            f"{now} device=ibr-chn-02 user=netadmin_temp interface Tunnel99 ; tunnel mode gre ip ; tunnel destination 198.51.100.77 ; access-list 20 permit tcp host 198.51.100.77 any eq 22222"
        )
        netflow_lines.append(
            f"{now} device=ibr-chn-02 src_ip=10.10.2.1 dest_ip=198.51.100.77 protocol=47 bytes=4829100"
        )

    if ttp in ("ALL", "ST-TTP-4"):
        ise_lines.extend([
            f"{now} device=ise-mum-01 action=success Passed-Authentication src_ip=10.10.1.1 dest=ibr-chn-02 user=netadmin_temp",
            f"{now} device=ise-mum-01 action=success Passed-Authentication src_ip=10.10.1.1 dest=core-xr-01 user=netadmin_temp",
        ])

    if ttp in ("ALL", "ST-TTP-5"):
        ios_lines.append(
            f"{now} device=pe-router-mum-01 user=netadmin_temp no logging host 10.20.0.50 ; clear logging ; %SYS-5-LOG_CLEAR"
        )
        ise_lines.append(
            f"{now} device=ise-mum-01 action=success Passed-Authentication src_ip=10.10.1.1 dest=pe-router-mum-01 user=netadmin_temp"
        )

    if ttp in ("ALL", "ST-TTP-6"):
        ios_lines.append(
            f"{now} device=core-xr-01 user=netadmin_temp username svc_backup privilege 15 ; sshd_operns session started"
        )
        netflow_lines.append(
            f"{now} device=core-xr-01 src_ip=10.10.1.1 dest_ip=10.10.3.5 dest_port=57722 bytes=91200"
        )

    if ttp in ("ALL", "ST-TTP-7"):
        netflow_lines.extend([
            f"{now} device=ibr-chn-02 src_ip=10.58.250.95 dest_ip=10.10.2.1 dest_port=161 bytes=12400",
            f"{now} device=ibr-chn-02 src_ip=10.10.2.1 dest_ip=198.51.100.77 dest_port=49 bytes=8900",
        ])
        ios_lines.append(
            f"{now} device=ibr-chn-02 %SYS-5-CONFIG_I: Configured from snmp by 10.58.250.95"
        )

    if ios_lines:
        with (LOG_DIR / "cisco_ios.log").open("a", encoding="utf-8") as f:
            f.write("\n".join(ios_lines) + "\n")
    if ise_lines:
        with (LOG_DIR / "cisco_ise.log").open("a", encoding="utf-8") as f:
            f.write("\n".join(ise_lines) + "\n")
    if netflow_lines:
        with (LOG_DIR / "netflow.log").open("a", encoding="utf-8") as f:
            f.write("\n".join(netflow_lines) + "\n")

    return {"ios": len(ios_lines), "ise": len(ise_lines), "netflow": len(netflow_lines)}
