"""Configure Splunk indexes (network, netflow, aci, firewall, dns, threat_activity),
lookups (network_devices.csv, approved_infra.csv, ip_intel.csv, domain_intel.csv),
and monitor inputs for /var/log/salt-typhoon/."""
from pathlib import Path
import sys

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from app.simulator import emit_ttp_events

SPLUNK_LOCAL = Path("/opt/splunk/etc/apps/search/local")
SPLUNK_LOOKUPS = Path("/opt/splunk/etc/apps/search/lookups")
LOG_DIR = Path("/var/log/salt-typhoon")

SPLUNK_LOCAL.mkdir(parents=True, exist_ok=True)
SPLUNK_LOOKUPS.mkdir(parents=True, exist_ok=True)
LOG_DIR.mkdir(parents=True, exist_ok=True)

# 1. Ensure all 6 Runbook v2 indexes exist
idx_file = SPLUNK_LOCAL / "indexes.conf"
existing_idx = idx_file.read_text(encoding="utf-8") if idx_file.exists() else ""
added_idx = []
for name in ("network", "netflow", "aci", "firewall", "dns", "threat_activity"):
    if f"[{name}]" not in existing_idx:
        existing_idx += (
            f"\n[{name}]\n"
            f"homePath = $SPLUNK_DB/{name}/db\n"
            f"coldPath = $SPLUNK_DB/{name}/colddb\n"
            f"thawedPath = $SPLUNK_DB/{name}/thaweddb\n"
        )
        added_idx.append(name)
idx_file.write_text(existing_idx, encoding="utf-8")
print("INDEXES_ADDED:", added_idx)

# 2. Write all 4 lookup CSVs
(SPLUNK_LOOKUPS / "network_devices.csv").write_text(
    "ip,hostname,device_role,site\n"
    "10.10.1.1,pe-router-mum-01,PE-Router,Mumbai-Lab\n"
    "10.10.2.1,ibr-chn-02,Core-IBR,Chennai-Lab\n"
    "10.10.3.5,core-xr-01,Core-XR,Mumbai-Lab\n",
    encoding="utf-8",
)
(SPLUNK_LOOKUPS / "approved_infra.csv").write_text(
    "ip,hostname,role\n"
    "10.58.250.94,jio-splunk-hf01,SPLUNK\n"
    "10.20.0.10,jio-ise-01,ISE\n"
    "10.20.0.20,jio-nms-01,NMS\n"
    "10.20.0.30,jio-jump-01,JUMPHOST\n",
    encoding="utf-8",
)
(SPLUNK_LOOKUPS / "ip_intel.csv").write_text(
    "ip,threat_key,description\n"
    "198.51.100.77,talos_jio_misp_c2,Cisco Talos / Jio MISP Synthetic PoC C2 IP\n",
    encoding="utf-8",
)
(SPLUNK_LOOKUPS / "domain_intel.csv").write_text(
    "domain,threat_key,description\n"
    "test-c2-ioc.jio-poc.local,talos_jio_misp_dns,Cisco Talos / Jio MISP Synthetic PoC C2 Domain\n",
    encoding="utf-8",
)

# 3. Configure Splunk monitor inputs for all 8 log files
MONITORS = [
    ("cisco_ios.log", "network", "cisco:ios"),
    ("cisco_ise.log", "network", "cisco:ise:syslog"),
    ("netflow.log", "netflow", "netflow"),
    ("cisco_apic.log", "aci", "cisco:apic:audit"),
    ("cisco_nxos.log", "network", "cisco:nxos"),
    ("cisco_firepower.log", "firewall", "cisco:firepower:syslog"),
    ("dns.log", "dns", "stream:dns"),
    ("threat_activity.log", "threat_activity", "threat_intel:misp"),
]
inputs_file = SPLUNK_LOCAL / "inputs.conf"
existing_inputs = inputs_file.read_text(encoding="utf-8") if inputs_file.exists() else ""
added_mon = []
for fname, idx, st in MONITORS:
    path = f"/var/log/salt-typhoon/{fname}"
    if path not in existing_inputs:
        existing_inputs += (
            f"\n[monitor://{path}]\n"
            f"index = {idx}\nsourcetype = {st}\ndisabled = false\n"
        )
        added_mon.append(fname)
inputs_file.write_text(existing_inputs, encoding="utf-8")
print("MONITORS_ADDED:", added_mon)

# 4. Emit initial batch of Runbook v2 telemetry for all 17 use cases
counts = emit_ttp_events("ALL")
print("EMITTED_ALL_17_EVENTS:", counts)
