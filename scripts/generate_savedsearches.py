"""Generate Splunk Enterprise / ES savedsearches.conf with Alert Webhooks
for all 17 AI-NetSecOps agents (zero third-party dependencies — parses app/agents/*.py via AST)."""
import ast
import os
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
AGENTS_DIR = ROOT / "app" / "agents"
BASE_URL = os.getenv("WEBHOOK_BASE_URL", "http://ORCHESTRATOR_HOST").rstrip("/")
CRON = os.getenv("SPLUNK_ALERT_CRON", "*/5 * * * *")
OUT_PATH = Path(os.getenv("SAVEDSEARCHES_OUT", str(ROOT / "splunk" / "savedsearches.conf")))
OUT_PATH.parent.mkdir(parents=True, exist_ok=True)


def extract_agents():
    found = []
    for py_file in sorted(AGENTS_DIR.glob("*.py")):
        if py_file.name in ("__init__.py", "base.py"):
            continue
        tree = ast.parse(py_file.read_text(encoding="utf-8"))
        for node in tree.body:
            if isinstance(node, ast.ClassDef):
                vals = {}
                for stmt in node.body:
                    if isinstance(stmt, ast.Assign) and len(stmt.targets) == 1 and isinstance(stmt.targets[0], ast.Name):
                        k = stmt.targets[0].id
                        if k in ("ttp_id", "agent_name", "spl_query"):
                            try:
                                vals[k] = ast.literal_eval(stmt.value)
                            except Exception:
                                pass
                if "ttp_id" in vals and "spl_query" in vals:
                    found.append(vals)
    return found


agents = extract_agents()
lines = [
    "# Auto-generated Splunk Alert Webhooks for all 17 AI-NetSecOps Agents",
    f"# Target Webhook Base: {BASE_URL}",
    "# Place in $SPLUNK_HOME/etc/apps/search/local/savedsearches.conf (or SplunkEnterpriseSecuritySuite/local/)",
    "",
]
for a in agents:
    lines.extend([
        f"[AI_NetSecOps_{a['ttp_id']}]",
        "enableSched = 1",
        f"cron_schedule = {CRON}",
        "dispatch.earliest_time = -15m",
        "dispatch.latest_time = now",
        "counttype = number of events",
        "relation = greater than",
        "quantity = 0",
        "alert.suppress = 1",
        "alert.suppress.period = 5m",
        "action.webhook = 1",
        f"action.webhook.param.url = {BASE_URL}/webhook/splunk/{a['ttp_id']}",
        f"search = {a['spl_query']}",
        "",
    ])

OUT_PATH.write_text("\n".join(lines), encoding="utf-8")
print(f"GENERATED_SAVEDSEARCHES={OUT_PATH} count={len(agents)}")
