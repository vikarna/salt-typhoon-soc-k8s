import json
import logging
import time
import uuid
import httpx
from typing import List, Dict, Any, Optional

log = logging.getLogger("salt_typhoon.splunk")


def _parse_sse(body: str) -> Optional[Dict[str, Any]]:
    for raw in body.splitlines():
        if not raw.startswith("data:"):
            continue
        payload = raw[5:].strip()
        if not payload:
            continue
        try:
            obj = json.loads(payload)
        except json.JSONDecodeError:
            continue
        if isinstance(obj, dict) and ("result" in obj or "error" in obj):
            return obj
    return None


class SplunkMCPClient:
    """Production Splunk MCP client supporting Official Splunk MCP (/services/mcp),
    SOC Unified MCP Router (/mcp), and custom /mcp/call proxies with retry logic."""

    def __init__(self, base_url: str, token: str = "", timeout: int = 45, verify_ssl: bool = False, retries: int = 2):
        self.base_url = base_url.rstrip("/")
        self.token = token
        self.timeout = timeout
        self.verify_ssl = verify_ssl
        self.retries = retries
        self.headers = {
            "Content-Type": "application/json",
            "Accept": "application/json, text/event-stream",
        }
        if token:
            self.headers["Authorization"] = f"Bearer {token}"

    def _run_jsonrpc_mcp(self, spl: str, earliest: str, latest: str) -> List[Dict[str, Any]]:
        query = spl.strip()
        if not query.startswith(("|", "search ")):
            query = f"search {query}"
        url = self.base_url + "/"
        with httpx.Client(timeout=self.timeout, follow_redirects=True, verify=self.verify_ssl) as client:
            init_resp = client.post(
                url,
                json={
                    "jsonrpc": "2.0",
                    "id": str(uuid.uuid4()),
                    "method": "initialize",
                    "params": {
                        "protocolVersion": "2024-11-05",
                        "capabilities": {},
                        "clientInfo": {"name": "ai-netsecops-salt-typhoon-prod", "version": "2.0"},
                    },
                },
                headers=self.headers,
            )
            init_resp.raise_for_status()
            sid = init_resp.headers.get("mcp-session-id") or init_resp.headers.get("Mcp-Session-Id")
            h2 = dict(self.headers)
            if sid:
                h2["Mcp-Session-Id"] = sid
            try:
                client.post(url, json={"jsonrpc": "2.0", "method": "notifications/initialized"}, headers=h2)
            except Exception:
                pass
            resp = client.post(
                url,
                json={
                    "jsonrpc": "2.0",
                    "id": str(uuid.uuid4()),
                    "method": "tools/call",
                    "params": {
                        "name": "splunk_run_query",
                        "arguments": {
                            "query": query,
                            "earliest_time": earliest,
                            "latest_time": latest,
                            "app": "search",
                        },
                    },
                },
                headers=h2,
            )
            resp.raise_for_status()
            ct = resp.headers.get("content-type", "")
            obj = (_parse_sse(resp.text) or {}) if "text/event-stream" in ct else (resp.json() or {})
            if "error" in obj:
                raise RuntimeError(f"Splunk MCP error: {obj['error']}")
            result = obj.get("result") or {}
            if result.get("isError"):
                content = result.get("content") or []
                msg = " ".join(str(c.get("text", "")) for c in content if isinstance(c, dict))
                raise RuntimeError(f"Splunk MCP tool error: {msg}")
            if isinstance(result.get("structuredContent"), dict):
                return result["structuredContent"].get("results", [])
            content = result.get("content") or []
            if content and isinstance(content[0], dict) and "text" in content[0]:
                text = content[0]["text"]
                parsed = json.loads(text)
                if isinstance(parsed, dict):
                    if "_error" in parsed:
                        raise RuntimeError(f"Splunk MCP upstream error: {parsed['_error']}")
                    return parsed.get("results", [])
                if isinstance(parsed, list):
                    return parsed
            return []

    def run_spl(self, spl: str, earliest: str = "-15m", latest: str = "now") -> List[Dict[str, Any]]:
        last_exc: Optional[Exception] = None
        for attempt in range(self.retries + 1):
            try:
                if "/services/mcp" in self.base_url or self.base_url.endswith("/mcp"):
                    return self._run_jsonrpc_mcp(spl, earliest, latest)
                payload = {"tool": "splunk_search", "arguments": {"query": spl, "earliest": earliest, "latest": latest}}
                resp = httpx.post(
                    f"{self.base_url}/mcp/call",
                    headers=self.headers,
                    json=payload,
                    timeout=self.timeout,
                    verify=self.verify_ssl,
                )
                resp.raise_for_status()
                return resp.json().get("results", [])
            except Exception as exc:
                last_exc = exc
                if attempt < self.retries:
                    time.sleep(1.5 * (attempt + 1))
        raise RuntimeError(f"Splunk query failed after {self.retries + 1} attempts: {last_exc}")
