"""CLI / Kubernetes Job entrypoint for Approach 1:
Dynamically creates or updates all 17 AI-NetSecOps Alert Webhooks in Splunk via REST API."""
import argparse
import json
import os
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from app.agents import ALL_AGENTS
from app.splunk_alerts_sync import SplunkAlertSyncer


def main() -> None:
    parser = argparse.ArgumentParser(description="Auto-sync AI-NetSecOps Alert Webhooks to Splunk via REST API")
    parser.add_argument("--webhook-base-url", default=os.getenv("WEBHOOK_BASE_URL", "http://orchestrator-ui.ai-netsecops.svc.cluster.local"))
    parser.add_argument("--cron", default=os.getenv("SPLUNK_ALERT_CRON", "*/5 * * * *"))
    parser.add_argument("--dry-run", action="store_true", help="Print planned upserts without mutating Splunk")
    args = parser.parse_args()

    syncer = SplunkAlertSyncer()
    if not args.dry_run and not syncer.is_configured():
        raise SystemExit("Set SPLUNK_MGMT_URL and SPLUNK_REST_TOKEN (or SPLUNK_REST_USER + SPLUNK_REST_PASSWORD) or pass --dry-run")

    specs = [{"ttp_id": cls.ttp_id, "spl_query": cls.spl_query} for cls in ALL_AGENTS]
    results = syncer.sync_all(specs, webhook_base_url=args.webhook_base_url, cron_schedule=args.cron, dry_run=args.dry_run)
    print(json.dumps({"synced_count": len(results), "dry_run": args.dry_run, "results": results}, indent=2))


if __name__ == "__main__":
    main()
