import json
import logging
import os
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


def _parse_mcp_response_body(resp: httpx.Response) -> Dict[str, Any]:
    """Parse JSON or SSE MCP response body safely without opaque JSONDecodeError."""
    text = (resp.text or "").strip()
    if not text:
        raise RuntimeError(f"Empty HTTP {resp.status_code} response from {resp.url}")
    ct = (resp.headers.get("content-type") or "").lower()
    if "text/event-stream" in ct or text.startswith("data:") or "\ndata:" in text:
        obj = _parse_sse(text)
        if obj is not None:
            return obj
    try:
        parsed = json.loads(text)
        if isinstance(parsed, dict):
            return parsed
        raise RuntimeError(f"Unexpected JSON type ({type(parsed).__name__}) from {resp.url}")
    except json.JSONDecodeError as exc:
        preview = text[:220].replace("\n", " ")
        raise RuntimeError(f"Non-JSON HTTP {resp.status_code} response from {resp.url}: {preview}") from exc


def _parse_splunk_export_ndjson(body: str) -> List[Dict[str, Any]]:
    """Parse Splunk /services/search/jobs/export?output_mode=json NDJSON stream."""
    results: List[Dict[str, Any]] = []
    for line in (body or "").splitlines():
        line = line.strip()
        if not line:
            continue
        try:
            obj = json.loads(line)
        except json.JSONDecodeError:
            continue
        if not isinstance(obj, dict):
            continue
        # Skip preview rows if a final row is present; keep final rows or rows without preview flag
        if obj.get("preview") is True:
            continue
        row = obj.get("result")
        if isinstance(row, dict):
            results.append(row)
    return results


class SplunkMCPClient:
    """Production Splunk MCP client supporting Official Splunk MCP (/services/mcp),
    SOC Unified MCP Router (/mcp), custom /mcp/call proxies, and automatic fallback
    to native read-only Splunk REST API (/services/search/jobs/export)."""

    def __init__(
        self,
        base_url: str,
        token: str = "",
        timeout: int = 45,
        verify_ssl: bool = False,
        retries: int = 2,
        mgmt_url: Optional[str] = None,
        rest_token: Optional[str] = None,
    ):
        self.base_url = (base_url or "").rstrip("/")
        self.token = token or os.getenv("SPLUNK_TOKEN", "") or os.getenv("SPLUNK_MCP_TOKEN", "") or os.getenv("SPLUNK_REST_TOKEN", "")
        self.mgmt_url = (mgmt_url or os.getenv("SPLUNK_MGMT_URL", "")).rstrip("/")
        self.rest_token = rest_token or os.getenv("SPLUNK_REST_TOKEN", "") or self.token
        self.timeout = timeout
        self.verify_ssl = verify_ssl
        self.retries = retries
        self.headers = {
            "Content-Type": "application/json",
            "Accept": "application/json, text/event-stream",
        }
        if self.token:
            self.headers["Authorization"] = f"Bearer {self.token}"

    def _mcp_endpoint_url(self) -> str:
        # Official Splunk MCP (/services/mcp) rejects trailing slashes with XML/404.
        # FastMCP /mcp routers accept /mcp/ or redirect.
        if "/services/mcp" in self.base_url:
            return self.base_url
        return self.base_url + "/"

    def _run_jsonrpc_mcp(self, spl: str, earliest: str, latest: str) -> List[Dict[str, Any]]:
        query = spl.strip()
        if not query.startswith(("|", "search ")):
            query = f"search {query}"
        url = self._mcp_endpoint_url()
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
            obj = _parse_mcp_response_body(resp)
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
                text = str(content[0]["text"] or "").strip()
                if not text or text.lower().startswith("no results"):
                    return []
                try:
                    parsed = json.loads(text)
                except json.JSONDecodeError as exc:
                    raise RuntimeError(f"Non-JSON MCP tool text: {text[:220]}") from exc
                if isinstance(parsed, dict):
                    if "_error" in parsed:
                        raise RuntimeError(f"Splunk MCP upstream error: {parsed['_error']}")
                    return parsed.get("results", [])
                if isinstance(parsed, list):
                    return parsed
            return []

    def _run_splunk_rest_export(self, spl: str, earliest: str, latest: str) -> List[Dict[str, Any]]:
        """Read-only native Splunk REST API fallback (/services/search/jobs/export)."""
        mgmt = self.mgmt_url
        if not mgmt and "/services/mcp" in self.base_url:
            mgmt = self.base_url.split("/services/mcp")[0].rstrip("/")
        if not mgmt:
            raise RuntimeError("SPLUNK_MGMT_URL not configured for REST fallback")
        query = spl.strip()
        if not query.startswith(("|", "search ")):
            query = f"search {query}"
        headers = {"Accept": "application/json"}
        if self.rest_token:
            headers["Authorization"] = f"Bearer {self.rest_token}"
        form = {
            "search": query,
            "earliest_time": earliest,
            "latest_time": latest,
            "output_mode": "json",
            "exec_mode": "oneshot",
        }
        url = f"{mgmt}/services/search/jobs/export"
        with httpx.Client(timeout=self.timeout, follow_redirects=True, verify=self.verify_ssl) as client:
            resp = client.post(url, data=form, headers=headers)
            resp.raise_for_status()
            return _parse_splunk_export_ndjson(resp.text)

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
                # If MCP endpoint fails (e.g. non-JSON/XML/404/empty), try native read-only Splunk REST export
                if self.mgmt_url or "/services/mcp" in self.base_url:
                    try:
                        log.warning("Splunk MCP failed (%s); falling back to Splunk REST /services/search/jobs/export", exc)
                        return self._run_splunk_rest_export(spl, earliest, latest)
                    except Exception as rest_exc:
                        last_exc = RuntimeError(f"MCP error: {exc} | REST fallback error: {rest_exc}")
                if attempt < self.retries:
                    time.sleep(1.5 * (attempt + 1))
        raise RuntimeError(f"Splunk query failed after {self.retries + 1} attempts: {last_exc}")
