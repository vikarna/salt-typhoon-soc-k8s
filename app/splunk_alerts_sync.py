"""Dynamic Splunk Alert Webhook Auto-Sync (Approach 1).
Idempotently creates or updates Splunk Saved Searches with Alert Webhooks
via Splunk Management REST API (:8089) using a scoped Bearer JWT (SPLUNK_REST_TOKEN)."""
import os
from typing import Dict, Any, List, Optional
import httpx


class SplunkAlertSyncer:
    """Upserts Splunk Alert Webhooks via /servicesNS/nobody/<app>/saved/searches."""

    def __init__(
        self,
        mgmt_url: Optional[str] = None,
        bearer_token: Optional[str] = None,
        app: str = "search",
        verify_ssl: bool = False,
        timeout: float = 30.0,
    ):
        self.mgmt_url = (mgmt_url or os.getenv("SPLUNK_MGMT_URL", "https://localhost:8089")).rstrip("/")
        self.bearer_token = bearer_token if bearer_token is not None else os.getenv("SPLUNK_REST_TOKEN", "")
        self.app = os.getenv("SPLUNK_APP", app)
        self.verify_ssl = verify_ssl
        self.timeout = timeout

    def is_configured(self) -> bool:
        return bool(self.mgmt_url and self.bearer_token)

    def _headers(self) -> Dict[str, str]:
        return {"Authorization": f"Bearer {self.bearer_token}"} if self.bearer_token else {}

    def upsert_alert(
        self,
        ttp_id: str,
        spl_query: str,
        webhook_base_url: str,
        cron_schedule: str = "*/5 * * * *",
        earliest: str = "-15m",
        latest: str = "now",
        suppress_period: str = "5m",
        dry_run: bool = False,
    ) -> Dict[str, Any]:
        stanza = f"AI_NetSecOps_{ttp_id}"
        webhook_url = f"{webhook_base_url.rstrip('/')}/webhook/splunk/{ttp_id}"
        form = {
            "search": spl_query,
            "is_scheduled": "1",
            "cron_schedule": cron_schedule,
            "dispatch.earliest_time": earliest,
            "dispatch.latest_time": latest,
            "alert_type": "number of events",
            "alert_comparator": "greater than",
            "alert_threshold": "0",
            "alert.suppress": "1",
            "alert.suppress.period": suppress_period,
            "actions": "webhook",
            "action.webhook": "1",
            "action.webhook.param.url": webhook_url,
            "output_mode": "json",
        }
        if dry_run:
            return {"stanza": stanza, "action": "dry_run", "webhook_url": webhook_url}

        base_ns = f"{self.mgmt_url}/servicesNS/nobody/{self.app}/saved/searches"
        with httpx.Client(verify=self.verify_ssl, timeout=self.timeout, headers=self._headers()) as client:
            check = client.get(f"{base_ns}/{stanza}", params={"output_mode": "json"})
            if check.status_code == 200:
                r = client.post(f"{base_ns}/{stanza}", data=form)
                r.raise_for_status()
                return {"stanza": stanza, "action": "updated", "webhook_url": webhook_url}
            create_form = dict(form)
            create_form["name"] = stanza
            r = client.post(base_ns, data=create_form)
            r.raise_for_status()
            return {"stanza": stanza, "action": "created", "webhook_url": webhook_url}

    def sync_all(
        self,
        agent_specs: List[Dict[str, str]],
        webhook_base_url: str,
        cron_schedule: str = "*/5 * * * *",
        dry_run: bool = False,
    ) -> List[Dict[str, Any]]:
        return [
            self.upsert_alert(
                ttp_id=spec["ttp_id"],
                spl_query=spec["spl_query"],
                webhook_base_url=webhook_base_url,
                cron_schedule=cron_schedule,
                dry_run=dry_run,
            )
            for spec in agent_specs
        ]
