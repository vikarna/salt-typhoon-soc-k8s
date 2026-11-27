"""Configure Splunk indexes (network, netflow), lookups (network_devices.csv,
approved_infra.csv), and monitor inputs for /var/log/salt-typhoon/."""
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

# 1. Ensure network and netflow indexes exist
idx_file = SPLUNK_LOCAL / "indexes.conf"
existing_idx = idx_file.read_text(encoding="utf-8") if idx_file.exists() else ""
additions = []
for name in ("network", "netflow"):
    if f"[{name}]" not in existing_idx:
        additions.append(
            f"\n[{name}]\n"
            f"homePath = $SPLUNK_DB/{name}/db\n"
            f"coldPath = $SPLUNK_DB/{name}/colddb\n"
            f"thawedPath = $SPLUNK_DB/{name}/thaweddb\n"
        )
if additions:
    idx_file.write_text(existing_idx + "".join(additions), encoding="utf-8")
    print("ADDED_INDEXES")
else:
    print("INDEXES_ALREADY_PRESENT")

# 2. Write network_devices.csv (ST-TTP-4) and approved_infra.csv (ST-TTP-7)
(SPLUNK_LOOKUPS / "network_devices.csv").write_text(
    "ip,device_role\n10.10.1.1,PE-Router\n10.10.2.1,IBR-Router\n10.10.3.5,Core-XR\n",
    encoding="utf-8",
)
(SPLUNK_LOOKUPS / "approved_infra.csv").write_text(
    "ip,role\n10.20.0.10,ISE\n10.20.0.20,NMS\n10.58.250.90,SPLUNK_ES\n",
    encoding="utf-8",
)

# 3. Configure Splunk monitor inputs for /var/log/salt-typhoon/
inputs_file = SPLUNK_LOCAL / "inputs.conf"
existing_inputs = inputs_file.read_text(encoding="utf-8") if inputs_file.exists() else ""
stanzas = (
    "\n[monitor:///var/log/salt-typhoon/cisco_ios.log]\n"
    "index = network\nsourcetype = cisco:ios\ndisabled = false\n\n"
    "[monitor:///var/log/salt-typhoon/cisco_ise.log]\n"
    "index = network\nsourcetype = cisco:ise:syslog\ndisabled = false\n\n"
    "[monitor:///var/log/salt-typhoon/netflow.log]\n"
    "index = netflow\nsourcetype = netflow\ndisabled = false\n"
)
if "/var/log/salt-typhoon/cisco_ios.log" not in existing_inputs:
    inputs_file.write_text(existing_inputs + stanzas, encoding="utf-8")
    print("ADDED_MONITOR_INPUTS")

# 4. Emit initial batch of Salt Typhoon PoC telemetry for all 7 TTPs
counts = emit_ttp_events("ALL")
print("EMITTED_INITIAL_EVENTS:", counts)
