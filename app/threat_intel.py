"""
Air-Gapped Offline Open-Source Threat Intelligence Engine.
Loads bundled local feeds from app/threat_intel_data/ (or THREAT_INTEL_DIR env var)
with ZERO outbound internet calls at runtime.
"""
import csv
import ipaddress
import json
import os
import re
from functools import lru_cache
from pathlib import Path
from typing import Any, Dict, List, Set, Tuple

_IP_RE = re.compile(
    r"\b(?:(?:\d{1,3}\.){3}\d{1,3}|(?:[0-9a-fA-F]{1,4}:){2,7}[0-9a-fA-F]{0,4})\b"
)
_CVE_RE = re.compile(r"\bCVE-\d{4}-\d{4,7}\b", re.IGNORECASE)


def _default_data_dir() -> Path:
    env_dir = os.getenv("THREAT_INTEL_DIR", "").strip()
    if env_dir:
        return Path(env_dir)
    return Path(__file__).resolve().parent / "threat_intel_data"


class OfflineThreatIntel:
    """In-memory air-gapped threat intelligence & multi-device signature matcher."""

    def __init__(self, data_dir: Path | None = None):
        self.data_dir = data_dir or _default_data_dir()
        self.manifest: Dict[str, Any] = {}
        self.feodo_ips: Set[str] = set()
        self.et_ips: Set[str] = set()
        self.tor_ips: Set[str] = set()
        self.spamhaus_v4: List[ipaddress.IPv4Network] = []
        self.spamhaus_v6: List[ipaddress.IPv6Network] = []
        self.jio_v4: List[Tuple[ipaddress.IPv4Network, str, str, str]] = []
        self.jio_v6: List[Tuple[ipaddress.IPv6Network, str, str, str]] = []
        self.cisa_kev: Dict[str, Dict[str, Any]] = {}
        self.signatures: List[Dict[str, Any]] = []
        self._load_all()

    def _read_lines(self, filename: str) -> List[str]:
        path = self.data_dir / filename
        if not path.exists():
            return []
        return [
            line.strip()
            for line in path.read_text(encoding="utf-8", errors="replace").splitlines()
            if line.strip() and not line.strip().startswith("#")
        ]

    def _load_all(self) -> None:
        manifest_path = self.data_dir / "manifest.json"
        if manifest_path.exists():
            try:
                self.manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
            except Exception:
                self.manifest = {}

        self.feodo_ips = set(self._read_lines("feodo_c2_ips.txt"))
        self.et_ips = set(self._read_lines("emerging_threats_compromised_ips.txt"))
        self.tor_ips = set(self._read_lines("tor_exit_nodes.txt"))

        for cidr in self._read_lines("spamhaus_drop.txt"):
            try:
                net = ipaddress.ip_network(cidr, strict=False)
                if net.version == 4:
                    self.spamhaus_v4.append(net)
                else:
                    self.spamhaus_v6.append(net)
            except ValueError:
                continue

        jio_csv = self.data_dir / "jio_owned_prefixes.csv"
        if jio_csv.exists():
            with jio_csv.open("r", encoding="utf-8", newline="") as f:
                for row in csv.DictReader(f):
                    cidr = (row.get("cidr") or "").strip()
                    if not cidr:
                        continue
                    try:
                        net = ipaddress.ip_network(cidr, strict=False)
                        entry = (
                            net,
                            (row.get("zone") or "JIO_PUBLIC").strip(),
                            (row.get("asn") or "").strip(),
                            (row.get("owner") or "").strip(),
                        )
                        if net.version == 4:
                            self.jio_v4.append(entry)
                        else:
                            self.jio_v6.append(entry)
                    except ValueError:
                        continue

        kev_path = self.data_dir / "cisa_kev_summary.json"
        if kev_path.exists():
            try:
                self.cisa_kev = json.loads(kev_path.read_text(encoding="utf-8"))
            except Exception:
                self.cisa_kev = {}

        sig_path = self.data_dir / "mitre_multi_device_signatures.json"
        if sig_path.exists():
            try:
                raw_sigs = json.loads(sig_path.read_text(encoding="utf-8"))
                for s in raw_sigs:
                    compiled = dict(s)
                    compiled["_re"] = re.compile(s["regex"])
                    compiled["_ex"] = re.compile(s["exclude_regex"]) if s.get("exclude_regex") else None
                    self.signatures.append(compiled)
            except Exception:
                self.signatures = []

    def summary(self) -> Dict[str, Any]:
        return {
            "offline_mode": True,
            "data_dir": str(self.data_dir),
            "generated_at_utc": self.manifest.get("generated_at_utc", "local"),
            "feeds": {
                "feodo_c2_ips": len(self.feodo_ips),
                "spamhaus_drop_cidrs": len(self.spamhaus_v4) + len(self.spamhaus_v6),
                "emerging_threats_ips": len(self.et_ips),
                "tor_exit_nodes": len(self.tor_ips),
                "cisa_kev_cves": len(self.cisa_kev),
                "jio_and_internal_cidrs": len(self.jio_v4) + len(self.jio_v6),
                "mitre_signatures": len(self.signatures),
            },
        }

    def enrich_ip(self, ip_str: str) -> Dict[str, Any]:
        clean = (ip_str or "").strip()
        try:
            ip_obj = ipaddress.ip_address(clean)
        except ValueError:
            return {"ip": clean, "valid": False}

        zone = "EXTERNAL_INTERNET"
        asn = ""
        owner = ""

        # Check private / link-local / loopback first
        if (
            ip_obj.is_private
            or ip_obj.is_loopback
            or ip_obj.is_link_local
            or ip_obj.is_multicast
            or ip_obj.is_reserved
        ):
            zone = "INTERNAL"
            owner = "Private / Internal Space"
        else:
            table = self.jio_v4 if ip_obj.version == 4 else self.jio_v6
            for net, z, a, o in table:
                if ip_obj in net:
                    zone, asn, owner = z, a, o
                    break

        intel_hits: List[str] = []
        if clean in self.feodo_ips:
            intel_hits.append("abuse.ch Feodo Tracker Botnet C2")
        if clean in self.et_ips:
            intel_hits.append("Emerging Threats Compromised IP")
        if clean in self.tor_ips:
            intel_hits.append("Tor Project Exit Node")

        drop_list = self.spamhaus_v4 if ip_obj.version == 4 else self.spamhaus_v6
        for net in drop_list:
            if ip_obj in net:
                intel_hits.append(f"Spamhaus DROP ({net})")
                break

        return {
            "ip": clean,
            "valid": True,
            "zone": zone,
            "asn": asn,
            "owner": owner,
            "is_known_malicious": len(intel_hits) > 0,
            "intel_sources": intel_hits,
        }

    def match_signatures(self, text: str) -> List[Dict[str, str]]:
        if not text:
            return []
        hits: List[Dict[str, str]] = []
        for sig in self.signatures:
            if sig["_ex"] and sig["_ex"].search(text):
                continue
            if sig["_re"].search(text):
                hits.append(
                    {
                        "id": sig["id"],
                        "name": sig["name"],
                        "device_type": sig["device_type"],
                        "mitre": sig["mitre"],
                        "severity": sig["severity"],
                    }
                )
        return hits

    def match_cves(self, text: str) -> List[Dict[str, Any]]:
        if not text or not self.cisa_kev:
            return []
        hits: List[Dict[str, Any]] = []
        seen: Set[str] = set()
        for m in _CVE_RE.findall(text):
            cve = m.upper()
            if cve in seen:
                continue
            seen.add(cve)
            if cve in self.cisa_kev:
                info = self.cisa_kev[cve]
                hits.append({"cve": cve, **info})
        return hits

    def enrich_events(self, events: List[Dict[str, Any]], max_ips: int = 40) -> Dict[str, Any]:
        """Scan a batch of Splunk events (any device/sourcetype) against all offline feeds."""
        seen_ips: Set[str] = set()
        malicious_ips: List[Dict[str, Any]] = []
        external_ips: List[str] = []
        jio_public_ips: List[str] = []
        sig_hits: Dict[str, Dict[str, Any]] = {}
        kev_hits: Dict[str, Dict[str, Any]] = {}

        for ev in events:
            blob = json.dumps(ev, default=str)

            # Extract explicit IP fields first, then regex from raw text
            candidate_ips: List[str] = []
            for key in ("src_ip", "src", "dest_ip", "dest", "Remote_Address", "ClientIP", "ip"):
                val = ev.get(key)
                if isinstance(val, str) and val.strip():
                    candidate_ips.append(val.strip())
                elif isinstance(val, list):
                    candidate_ips.extend(str(x).strip() for x in val if x)
            candidate_ips.extend(_IP_RE.findall(blob))

            for ip_s in candidate_ips:
                if ip_s in seen_ips or len(seen_ips) >= max_ips:
                    continue
                info = self.enrich_ip(ip_s)
                if not info.get("valid"):
                    continue
                seen_ips.add(ip_s)
                if info["is_known_malicious"]:
                    malicious_ips.append(info)
                if info["zone"] == "EXTERNAL_INTERNET":
                    external_ips.append(ip_s)
                elif info["zone"].startswith("JIO_PUBLIC"):
                    jio_public_ips.append(ip_s)

            for hit in self.match_signatures(blob):
                sid = hit["id"]
                if sid not in sig_hits:
                    sig_hits[sid] = {**hit, "occurrences": 1}
                else:
                    sig_hits[sid]["occurrences"] += 1

            for kev in self.match_cves(blob):
                kev_hits[kev["cve"]] = kev

        risk_boost = min(
            100,
            len(malicious_ips) * 40
            + sum(25 if s["severity"] == "CRITICAL" else 12 for s in sig_hits.values())
            + len(kev_hits) * 35,
        )

        return {
            "offline_ti_bundle": self.summary(),
            "malicious_ip_matches": malicious_ips[:15],
            "external_internet_ips": external_ips[:20],
            "jio_public_ips": jio_public_ips[:10],
            "matched_mitre_signatures": list(sig_hits.values())[:15],
            "matched_cisa_kevs": list(kev_hits.values())[:10],
            "deterministic_ti_risk_boost": risk_boost,
        }


@lru_cache(maxsize=1)
def get_offline_threat_intel() -> OfflineThreatIntel:
    return OfflineThreatIntel()
