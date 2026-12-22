#!/usr/bin/env python3
"""
Download open-source threat intelligence feeds into app/threat_intel_data/
for 100% air-gapped on-premises operation (zero internet required at runtime).

Feeds bundled:
  1. abuse.ch Feodo Tracker IP Blocklist (Botnet C2)
  2. Spamhaus DROP (Don't Route Or Peer malicious netblocks)
  3. Proofpoint Emerging Threats Compromised IPs
  4. Tor Project Bulk Exit Node List
  5. CISA Known Exploited Vulnerabilities (KEV) Catalog (compact JSON)
  6. Reliance Jio Owned Prefixes (AS55836 + AS64049 + RFC1918/CGNAT)
  7. Multi-Device MITRE ATT&CK Behavioral Signatures (Network, ISE, Firewall, Linux, Windows, K8s, DNS)
"""
import csv
import datetime
import ipaddress
import json
import os
import shutil
import sys
import urllib.request
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
OUT_DIR = REPO_ROOT / "app" / "threat_intel_data"
OUT_DIR.mkdir(parents=True, exist_ok=True)

HEADERS = {"User-Agent": "AI-NetSecOps-Offline-TI-Builder/1.0"}


def _fetch_text(url: str, timeout: int = 30) -> str:
    req = urllib.request.Request(url, headers=HEADERS)
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        return resp.read().decode("utf-8", errors="replace")


def download_ip_list(name: str, url: str, out_file: Path, cidr_mode: bool = False) -> int:
    try:
        raw = _fetch_text(url)
    except Exception as exc:
        print(f"[WARN] Failed to fetch {name} ({url}): {exc}")
        if not out_file.exists():
            out_file.write_text("", encoding="utf-8")
        return 0

    cleaned = []
    for line in raw.splitlines():
        s = line.strip()
        if not s or s.startswith("#") or s.startswith(";"):
            continue
        token = s.split(";")[0].split()[0].strip()
        try:
            if cidr_mode:
                net = ipaddress.ip_network(token, strict=False)
                cleaned.append(str(net))
            else:
                ip = ipaddress.ip_address(token)
                cleaned.append(str(ip))
        except ValueError:
            continue

    unique = sorted(set(cleaned))
    out_file.write_text("\n".join(unique) + ("\n" if unique else ""), encoding="utf-8")
    print(f"[OK] {name}: {len(unique)} entries -> {out_file.name}")
    return len(unique)


def download_cisa_kev(out_file: Path) -> int:
    url = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
    try:
        raw = json.loads(_fetch_text(url, timeout=45))
        vulns = raw.get("vulnerabilities", [])
        compact = {}
        for v in vulns:
            cve = (v.get("cveID") or "").strip().upper()
            if not cve:
                continue
            compact[cve] = {
                "vendor": v.get("vendorProject", ""),
                "product": v.get("product", ""),
                "name": v.get("vulnerabilityName", ""),
                "ransomware": v.get("knownRansomwareCampaignUse", "Unknown"),
                "date_added": v.get("dateAdded", ""),
            }
        out_file.write_text(json.dumps(compact, indent=2), encoding="utf-8")
        print(f"[OK] CISA KEV: {len(compact)} CVEs -> {out_file.name}")
        return len(compact)
    except Exception as exc:
        print(f"[WARN] Failed to fetch CISA KEV: {exc}")
        if not out_file.exists():
            out_file.write_text("{}", encoding="utf-8")
        return 0


def sync_jio_prefixes(out_file: Path) -> int:
    local_csv = Path("/Users/vtathe/Downloads/jio_owned_prefixes.csv")
    if local_csv.exists():
        shutil.copyfile(local_csv, out_file)
        lines = [l for l in out_file.read_text(encoding="utf-8").splitlines() if l.strip()]
        print(f"[OK] Jio Prefixes (copied local): {max(0, len(lines) - 1)} CIDRs -> {out_file.name}")
        return max(0, len(lines) - 1)
    print("[WARN] Local jio_owned_prefixes.csv not found; skipping copy.")
    return 0


def write_mitre_signatures(out_file: Path) -> int:
    signatures = [
        {
            "id": "SIG-NET-PRIV15",
            "device_type": "network_router_switch",
            "mitre": "T1136.001",
            "severity": "CRITICAL",
            "name": "Local Privilege-15 / Backdoor Account Creation",
            "regex": r"(?i)username\s+\S+\s+.*(privilege\s+15|secret\s+\d|role\s+network-admin)",
            "exclude_regex": r"(?i)CmdAV=show|show\s+running-config|show\s+startup-config",
        },
        {
            "id": "SIG-NET-PERSIST",
            "device_type": "network_router_switch",
            "mitre": "T1059.004",
            "severity": "CRITICAL",
            "name": "On-Box Persistence (Guest Shell, IOx, Bash, EEM Applet)",
            "regex": r"(?i)(guestshell\s+enable|iox\b|run\s+bash|event\s+manager\s+(applet|policy)|app-hosting)",
            "exclude_regex": r"(?i)ASR920_config_lost_recovery|dualrate_eem_policy|CmdAV=show",
        },
        {
            "id": "SIG-NET-INTERCEPT",
            "device_type": "network_router_switch",
            "mitre": "T1040",
            "severity": "CRITICAL",
            "name": "Traffic Interception (SPAN/ERSPAN/Embedded Packet Capture)",
            "regex": r"(?i)(monitor\s+session\s+\d+|monitor\s+capture\b|erspan-source|lawful-intercept)",
            "exclude_regex": r"(?i)CmdAV=show|show\s+monitor",
        },
        {
            "id": "SIG-NET-LOGBLIND",
            "device_type": "network_router_switch",
            "mitre": "T1562.001",
            "severity": "HIGH",
            "name": "Telemetry / Syslog Blinding or Suppression",
            "regex": r"(?i)(no\s+logging\s+(host|on|buffered|trap)|clear\s+logging|no\s+aaa\s+accounting|no\s+netflow)",
            "exclude_regex": r"(?i)no\s+logging\s+monitor|CmdAV=show",
        },
        {
            "id": "SIG-NET-BGP-TAMPER",
            "device_type": "network_router_switch",
            "mitre": "T1565",
            "severity": "HIGH",
            "name": "BGP / Routing Policy or Tunnel Modification",
            "regex": r"(?i)(interface\s+tunnel\d+|tunnel\s+mode\s+gre|neighbor\s+\S+\s+route-map|no\s+bgp\s+rpki)",
            "exclude_regex": r"(?i)CmdAV=show|show\s+ip\s+bgp|show\s+interface",
        },
        {
            "id": "SIG-LINUX-REVSHELL",
            "device_type": "linux_server",
            "mitre": "T1059.004",
            "severity": "CRITICAL",
            "name": "Linux Reverse Shell or Remote Script Execution",
            "regex": r"(?i)(/dev/tcp/|bash\s+-i\s+>&|nc\s+-e\s+/bin/|python3?\s+-c\s+.*socket|curl\s+.*\|\s*(ba)?sh|wget\s+.*\|\s*(ba)?sh)",
            "exclude_regex": "",
        },
        {
            "id": "SIG-LINUX-CREDDUMP",
            "device_type": "linux_server",
            "mitre": "T1003.008",
            "severity": "CRITICAL",
            "name": "Linux Credential / SSH Key Access or Shadow Dump",
            "regex": r"(?i)(/etc/shadow|authorized_keys.*>>|mimikatz|linpeas|chpasswd|usermod\s+-aG\s+(sudo|wheel))",
            "exclude_regex": "",
        },
        {
            "id": "SIG-WIN-ENCODED-PS",
            "device_type": "windows_server",
            "mitre": "T1059.001",
            "severity": "HIGH",
            "name": "Encoded PowerShell / Suspicious LOLBin Execution",
            "regex": r"(?i)(powershell.*(-enc|-encodedcommand|-nop|-w\s+hidden)|certutil\s+-urlcache|mshta\s+http|rundll32.*javascript|vssadmin\s+delete\s+shadows)",
            "exclude_regex": "",
        },
        {
            "id": "SIG-K8S-ESCAPE",
            "device_type": "kubernetes",
            "mitre": "T1611",
            "severity": "CRITICAL",
            "name": "Kubernetes Privileged Container / HostPath / Secret Exfil",
            "regex": r"(?i)(privileged[\"']?\s*:\s*true|hostPID[\"']?\s*:\s*true|kubectl\s+exec|get\s+secrets\s+--all-namespaces|cluster-admin)",
            "exclude_regex": "",
        },
        {
            "id": "SIG-WEB-EXPLOIT",
            "device_type": "web_waf_app",
            "mitre": "T1190",
            "severity": "CRITICAL",
            "name": "Web / Pre-Auth RCE / SSRF / ARTEX-Style Exploit Probe",
            "regex": r"(?i)(PHP_SESSION_UPLOAD_PROGRESS|\.\./\.\./etc/passwd|169\.254\.169\.254/latest/meta-data|\$\{jndi:|union\s+select\s+|cmd=|xp_cmdshell)",
            "exclude_regex": "",
        },
        {
            "id": "SIG-FW-EVASION",
            "device_type": "firewall",
            "mitre": "T1562.004",
            "severity": "HIGH",
            "name": "Firewall ACL Weakening or Permit-Any Injection",
            "regex": r"(?i)(permit\s+ip\s+any\s+any|access-list.*permit\s+any|disable\s+ips|no\s+threat-detection)",
            "exclude_regex": r"(?i)CmdAV=show|show\s+access-list",
        },
        {
            "id": "SIG-DNS-TUNNEL",
            "device_type": "dns",
            "mitre": "T1071.004",
            "severity": "HIGH",
            "name": "High-Entropy / Long Subdomain DNS Tunneling Indicator",
            "regex": r"(?i)([a-z0-9]{42,}\.[a-z0-9\-]+\.[a-z]{2,})",
            "exclude_regex": r"(?i)(in-addr\.arpa|ip6\.arpa|amazonaws\.com|cloudfront\.net|akamai)",
        },
    ]
    out_file.write_text(json.dumps(signatures, indent=2), encoding="utf-8")
    print(f"[OK] Multi-Device MITRE Signatures: {len(signatures)} rules -> {out_file.name}")
    return len(signatures)


def main() -> int:
    print(f"Building offline Open-Source Threat Intel bundle in: {OUT_DIR}")
    stats = {
        "generated_at_utc": datetime.datetime.now(datetime.timezone.utc).isoformat(),
        "feeds": {
            "feodo_c2_ips": download_ip_list(
                "abuse.ch Feodo Tracker C2 IPs",
                "https://feodotracker.abuse.ch/downloads/ipblocklist.txt",
                OUT_DIR / "feodo_c2_ips.txt",
                cidr_mode=False,
            ),
            "spamhaus_drop_cidrs": download_ip_list(
                "Spamhaus DROP CIDRs",
                "https://www.spamhaus.org/drop/drop.txt",
                OUT_DIR / "spamhaus_drop.txt",
                cidr_mode=True,
            ),
            "emerging_threats_ips": download_ip_list(
                "Emerging Threats Compromised IPs",
                "https://rules.emergingthreats.net/blockrules/compromised-ips.txt",
                OUT_DIR / "emerging_threats_compromised_ips.txt",
                cidr_mode=False,
            ),
            "tor_exit_nodes": download_ip_list(
                "Tor Project Exit Nodes",
                "https://check.torproject.org/torbulkexitlist",
                OUT_DIR / "tor_exit_nodes.txt",
                cidr_mode=False,
            ),
            "cisa_kev_cves": download_cisa_kev(OUT_DIR / "cisa_kev_summary.json"),
            "jio_owned_prefixes": sync_jio_prefixes(OUT_DIR / "jio_owned_prefixes.csv"),
            "mitre_signatures": write_mitre_signatures(OUT_DIR / "mitre_multi_device_signatures.json"),
        },
    }
    manifest = OUT_DIR / "manifest.json"
    manifest.write_text(json.dumps(stats, indent=2), encoding="utf-8")
    print(f"\n[DONE] Manifest saved to {manifest}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
