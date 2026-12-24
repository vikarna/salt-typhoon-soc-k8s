# AI-NetSecOps Event-Driven SOC, Autonomous Threat Hunter & Dynamic Agent Factory

An air-gapped, cloud-to-on-prem portable **20-agent AI-NetSecOps SOC** built for Kubernetes, Splunk Enterprise / ES (Official Splunk MCP Server `2.0.0` + native Splunk REST fallback), and interchangeable LLM backends (**local vLLM / `Foundation-Sec-8B-Instruct` on 1x H100 GPU** on-prem, or **Amazon Bedrock** on AWS EKS).

Covers **7 Salt Typhoon TTPs**, **9 Telecom Customer Use Cases**, **Aegis (Cisco Talos → MISP)**, and **3 Autonomous Multi-Device Threat Hunters (`UC-27`, `UC-28`, `UC-29`)** with bundled offline threat intelligence—plus an **On-the-Fly Dynamic Agent Factory** that synthesizes, live-validates, and activates new read-only SPL agents from advisories with zero Docker rebuilds.

---

## Architecture: 2 Universal Container Images → Full SOC

All agents share a single universal runtime image (`netsecops-agent`), while the orchestrator serves the API, webhooks, scheduler, SQLite stores, and UI.

| Docker Image | Dockerfile | Current Tag | Role |
| :--- | :--- | :--- | :--- |
| `netsecops-agent` | `Dockerfile.agent` | `2.5.3` | Universal agent runtime. Runs as **17 independent pods** (`AGENT_TTP_ID=ST-TTP-1..7, UC-08..26, AEGIS`) behind ClusterIP Services, and also powers the optional standalone continuous `long_hunt_worker` pod (`k8s/agent-threat-hunter.yaml`). |
| `orchestrator-ui-onprem` | `Dockerfile.orchestrator.onprem` | `2.7.4` | **Production on-prem Orchestrator + 5-tab dark SOC UI** (`index_onprem.html` copied over `index.html`). Hosts Splunk webhooks, distributed scans, Approach 1 Alert Auto-Sync, Dynamic Agent Factory, embedded `LongRunningThreatHunter` + `DailyHuntScheduler`, and SQLite persistence (`/data`). |
| `orchestrator-ui` | `Dockerfile.orchestrator` | — | AWS EKS / demo variant serving `app/static/index.html` (light UI with synthetic simulator controls). **Do not use for on-prem production**—always build on-prem images with `Dockerfile.orchestrator.onprem`. |

**Why 2 images instead of 21?**
- **Air-gapped mirroring simplicity:** On-prem teams only mirror and vulnerability-scan **2 container images** into Harbor, Nexus, or Artifactory.
- **Full microservice isolation:** All 17 real-time agents still run as independent Deployments, Pods, and Services.
- **Zero-rebuild portability:** Switching between AWS EKS (Bedrock) and on-prem K8s (vLLM + Splunk) requires only swapping the ConfigMap and Secret.

---

## Key Capabilities

### 1. Event-Driven Real-Time SOC (17 Agents)
- **Splunk Alert Webhooks (`POST /webhook/splunk` & `/webhook/splunk/{ttp_id}`):** Asynchronous `202 Accepted` ingestion with HMAC `X-Webhook-Secret` authentication, SQLite deduplication (`WEBHOOK_DEDUP_SECONDS`), and Prometheus metrics (`/metrics`).
- **Approach 1 Splunk Alert Auto-Sync (`POST /alerts/sync`):** Automatically creates/updates Splunk Saved Search Alert Webhooks via Splunk's REST API (`/servicesNS/nobody/<app>/saved/searches`), or exports static `splunk/savedsearches.conf` via `scripts/generate_savedsearches.py`.
- **Phase 1 Read-Only Guardrails:** Strictly advisory (`DEPLOYMENT_PHASE=PHASE_1_ADVISORY_ONLY`). Zero automated write-backs to network devices; every recommended remediation action enforces `requires_human_approval=true`.

### 2. Autonomous Multi-Device Threat Hunter (`UC-27`, `UC-28`, `UC-29`)
Built for **single-H100 on-prem GPUs** and **100% air-gapped networks** (`app/long_hunt_worker.py`):
- **All-Device Splunk Sweeps (`index=*`):** Aggregates logs across Cisco IOS/IOS-XR/NX-OS, ISE, Firewalls, Linux/Windows servers, Kubernetes, and Web/WAF.
- **Time-Sliced Sequential Execution:** Splits long lookback windows (`6h`–`168h`) into slices (`1h`–`6h`, default `24h` in `2h` slices) serialized under a global `_gpu_lock` with a `600s` LLM timeout and `5s` inter-slice pacing so the H100 never saturates or times out.
- **Daily Schedule + On-Demand Controls:** `DailyHuntScheduler` runs automatically once every day at a configurable IST time (default `02:00 IST`), alongside **Start Hunt** / **Stop Hunt** buttons in the **Threat Hunter** UI tab.
- **Bundled Offline Threat Intelligence (`app/threat_intel.py` + `app/threat_intel_data/`):** Loaded in memory with zero internet access:
  - Feodo Tracker C2 IPs (`feodo_c2_ips.txt`)
  - Spamhaus DROP CIDRs (`spamhaus_drop.txt`)
  - Emerging Threats Compromised IPs (`emerging_threats_compromised_ips.txt`)
  - Tor Exit Nodes (`tor_exit_nodes.txt`)
  - CISA Known Exploited Vulnerabilities (`cisa_kev_summary.json`)
  - Organization/ISP Owned Prefixes (`jio_owned_prefixes.csv`)
  - Cross-Device MITRE ATT&CK Signature Rules (`mitre_multi_device_signatures.json`)

### 3. Resilient Splunk & 8B-LLM Pipeline
- **Dual Splunk Query Engine (`app/splunk_client.py`):** Queries Official Splunk MCP Server `2.0.0` (`/services/mcp`, supporting JSON and SSE responses) and automatically falls back to read-only Splunk REST `/services/search/jobs/export?output_mode=json` if MCP returns empty/malformed responses.
- **8B-Model JSON Normalization & Grounding (`app/llm_client.py`):** Pre-validation `_normalize_advisory_dict()` coerces common small-model JSON quirks (e.g., `payload_or_cli` returned as a newline string or dict instead of `List[str]`, percentage confidence strings, trailing commas), and `_sanitize_advisory()` strips placeholder domains/values and recovers real host/IP/user entities from telemetry.

### 4. On-the-Fly Dynamic Agent Factory (`POST /agents/synthesize`)
Paste a Cisco Talos advisory, CVE, or custom TTP in the **Agent Factory** tab. The LLM synthesizes a read-only SPL query (blocking destructive commands like `delete`, `outputlookup`, `collect`), live-validates it against Splunk MCP, and activates it with zero image rebuilds.

### 5. 100% Air-Gapped Production SOC UI (`app/static/index_onprem.html`)
Zero external CDN dependencies, featuring **5 tabs**:
1. **Incidents** — Active triage queue, observed evidence, remediation CLI, Raw Splunk Events & SPL drawer, Acknowledge/Dismiss controls.
2. **Incident History** — Searchable, filterable durable SQLite audit trail (`/data/advisories.sqlite`).
3. **Agent Coverage** — Domain alert donut chart, 20-agent status matrix, Splunk Alert Sync, and webhook delivery log.
4. **Agent Factory** — Dynamic TTP synthesizer and registry.
5. **Threat Hunter** — On-demand Start/Stop, Daily IST Schedule, live slice progress bar, offline TI feed counts, and expandable findings/remediation drawer.

---

## 20 Built-in Agents

### Real-Time Event-Driven Agents (17 Microservices)

| Agent ID | Domain | Agent Name | MITRE ATT&CK | K8s Service |
| :--- | :--- | :--- | :--- | :--- |
| `ST-TTP-1` | Salt Typhoon | On-Box Packet Capture & SPAN Eavesdropping | `T1040, T1557` | `http://agent-st-ttp-1:8080` |
| `ST-TTP-2` | Salt Typhoon | Cisco Guest Shell Container Abuse | `T1610, T1059.004` | `http://agent-st-ttp-2:8080` |
| `ST-TTP-3` | Salt Typhoon | Unauthorized GRE Tunneling & ACL Drift | `T1572, T1562.004` | `http://agent-st-ttp-3:8080` |
| `ST-TTP-4` | Salt Typhoon | Router-to-Router Lateral Hopping | `T1021.004, T1078` | `http://agent-st-ttp-4:8080` |
| `ST-TTP-5` | Salt Typhoon | Log Clearing & Telemetry Suppression | `T1070.001, T1562.001` | `http://agent-st-ttp-5:8080` |
| `ST-TTP-6` | Salt Typhoon | Rogue Local Accounts & IOS-XR Linux SSH | `T1136.001, T1098.004` | `http://agent-st-ttp-6:8080` |
| `ST-TTP-7` | Salt Typhoon | SNMP Abuse & TACACS+ Redirection | `T1016, T1556` | `http://agent-st-ttp-7:8080` |
| `UC-08` | IP / MPLS | Bulk Configuration Extraction & Off-Box Transfer | `T1602.002` | `http://agent-uc-08:8080` |
| `UC-10` | IP / MPLS | Unauthorized Management Access (Non-JumpHost) | `T1021.004` | `http://agent-uc-10:8080` |
| `UC-11` | ACI / NX-OS | ACI Contract or NX-OS ACL Weakening | `T1599` | `http://agent-uc-11:8080` |
| `UC-12` | ACI / NX-OS | Unauthorized APIC REST API Modification | `T1078` | `http://agent-uc-12:8080` |
| `UC-13` | ACI / NX-OS | Guest Shell / Bash-Shell Misuse on NX-OS | `T1609` | `http://agent-uc-13:8080` |
| `UC-18` | FTD / FMC | FTD / DNS Command-and-Control (C2) Indicators | `T1071` | `http://agent-uc-18:8080` |
| `UC-19` | Identity / ISE | Authentication Anomaly (Fail → Success) | `T1110, T1078` | `http://agent-uc-19:8080` |
| `UC-20` | FTD / FMC | Firewall Connection Limit & CPU Exhaustion | `T1499.002` | `http://agent-uc-20:8080` |
| `UC-26` | Identity / ISE | Multi-Account Auth Anomaly Across ISE/Routers | `T1110.003` | `http://agent-uc-26:8080` |
| `AEGIS` | Threat Intel | Cisco Talos → MISP Threat Feed Detection | `T1071, T1583` | `http://agent-aegis:8080` |

### Autonomous Multi-Device Threat Hunters (3 Scheduled / On-Demand Agents)

| Agent ID | Agent Name | MITRE ATT&CK | Detection Scope |
| :--- | :--- | :--- | :--- |
| `UC-27` | External Perimeter & Threat-Intel Hunter | `T1190, T1110, T1078, T1071` | Non-RFC1918 public IPs across `index=*` showing brute force (`>=10` fails), Fail→Success, multi-device spraying, or privileged commands, enriched with offline C2/DROP/ET/Tor/ASN feeds. |
| `UC-28` | Multi-Device Behavioral & Signature Hunter | `T1059, T1136, T1562, T1040, T1611, T1190` | Explicit post-exploitation & persistence signatures across Cisco IOS/XR/NX-OS, Linux, Windows, K8s, and Web/WAF, enriched with offline MITRE rules and CISA KEV CVEs. |
| `UC-29` | Cross-Device Kill-Chain & Lateral Movement Hunter | `T1021, T1078, T1046, T1595` | Actors touching multiple devices or sourcetypes with failures or privileged commands; runs a follow-up chronological Splunk timeline query for the #1 highest-risk actor IP. |

---

## Repository Structure

```text
.
├── Dockerfile.agent                        # Universal agent & threat-hunter worker image (netsecops-agent)
├── Dockerfile.orchestrator.onprem          # Production on-prem Orchestrator + dark 5-tab UI (orchestrator-ui-onprem)
├── Dockerfile.orchestrator                 # AWS EKS / demo Orchestrator + light UI (orchestrator-ui)
├── ONPREM_DEPLOYMENT.md                    # Step-by-step air-gapped on-prem deployment & rollout runbook
├── README.md                               # This file
├── config.yaml                             # Base local/dev configuration
├── eks-cluster.yaml                        # eksctl cluster definition for AWS EKS
├── requirements.txt                        # Python dependencies
├── app/
│   ├── agent_service.py                    # Universal FastAPI microservice (loads agent by AGENT_TTP_ID)
│   ├── orchestrator_service.py             # Orchestrator API, webhooks, alert sync, Agent Factory, Threat Hunter & UI
│   ├── long_hunt_worker.py                 # LongRunningThreatHunter, HuntStore (SQLite), DailyHuntScheduler & CLI
│   ├── threat_intel.py                     # Air-gapped offline threat-intel engine (CIDR/IP/CVE/MITRE lookup)
│   ├── threat_intel_data/                  # Bundled offline TI feeds (Feodo, Spamhaus, ET, Tor, CISA KEV, Jio, MITRE)
│   ├── agent_factory.py                    # Dynamic TTP/Talos agent synthesizer + read-only SPL validator
│   ├── splunk_alerts_sync.py               # Approach 1 Splunk REST API alert webhook syncer
│   ├── splunk_client.py                    # Splunk MCP Server 2.0.0 client + read-only REST export fallback
│   ├── llm_client.py                       # Bedrock & vLLM client + 8B JSON normalizer & grounding sanitizer
│   ├── store.py                            # SQLite store (/data/advisories.sqlite: scans, advisories, webhooks, dynamic_agents)
│   ├── models.py                           # Pydantic schemas (AgentAdvisory, Phase2Action, EvidenceSummary, etc.)
│   ├── simulator.py                        # Synthetic event generator for AWS/lab validation
│   ├── agents/                             # BaseSaltTyphoonAgent + 20 individual agent modules (uc_27..29 included)
│   └── static/
│       ├── index_onprem.html               # Production 5-tab dark air-gapped SOC UI (baked into orchestrator-ui-onprem)
│       └── index.html                      # AWS/demo light UI (baked into orchestrator-ui)
├── k8s/
│   ├── namespace.yaml                      # ai-netsecops namespace
│   ├── configmap-onprem-jio.yaml           # On-prem ConfigMap (vLLM + Splunk MCP/REST)
│   ├── configmap-aws-eks.yaml              # AWS EKS ConfigMap (Bedrock + AWS Splunk)
│   ├── secret-template.yaml                # Secret template (SPLUNK_TOKEN, SPLUNK_REST_TOKEN, LLM_API_KEY, WEBHOOK_SECRET)
│   ├── ecr-pull-secret-template.yaml       # Registry pull secret template
│   ├── agents-deployments.yaml             # 17 real-time agent Deployments & Services
│   ├── agent-threat-hunter.yaml            # Optional standalone continuous Threat Hunter worker Deployment
│   ├── orchestrator-onprem-nodeport.yaml   # On-prem Orchestrator + persistent /data storage + NodePort Service
│   └── orchestrator-deployment.yaml        # AWS EKS Orchestrator Deployment & LoadBalancer Service
├── scripts/
│   ├── build_push_ecr.sh                   # Build & push universal images to AWS ECR
│   ├── refresh_offline_threat_intel.py     # Refresh app/threat_intel_data/ feeds from internet before air-gapped build
│   ├── generate_savedsearches.py           # Generate splunk/savedsearches.conf from agent definitions
│   ├── setup_splunk_inputs.py              # Configure Splunk indexes, lookups, and monitor inputs
│   └── sync_splunk_alerts.py               # CLI wrapper for Approach 1 Splunk REST alert sync
└── splunk/
    └── savedsearches.conf                  # Pre-generated Splunk Alert Webhook stanzas
```

---

## Developer Guide

### 1. Building Container Images (Important Dockerfile Distinction)
Always build for `linux/amd64` when targeting x86_64 Kubernetes nodes, and **always use `Dockerfile.orchestrator.onprem`** for the on-prem production UI:

```bash
# Production On-Prem Orchestrator + Dark 5-Tab UI
docker build --platform linux/amd64 \
  -f Dockerfile.orchestrator.onprem \
  -t <REGISTRY>/orchestrator-ui-onprem:<TAG> .

# Universal Agent + Threat Hunter Worker
docker build --platform linux/amd64 \
  -f Dockerfile.agent \
  -t <REGISTRY>/netsecops-agent:<TAG> .
```

### 2. Refreshing Offline Threat Intel (Before Air-Gapped Builds)
Run on an internet-connected build host before `docker build` to refresh Feodo C2, Spamhaus DROP, Emerging Threats, Tor Exits, and CISA KEV in `app/threat_intel_data/`:
```bash
python3 scripts/refresh_offline_threat_intel.py
```

### 3. Adding a New Built-In Agent
1. Create a subclass of `BaseSaltTyphoonAgent` in `app/agents/` defining `ttp_id`, `agent_name`, `mitre_techniques`, `spl_query`, `system_prompt`, and optional `enrich()`.
2. Register the class in `app/agents/__init__.py` (`ALL_AGENTS`).
3. Add a fallback remediation template in `app/llm_client.py` (`_default_remediation_actions`) and UI metadata in `app/static/index_onprem.html` (`BUILTIN_AGENTS`).
4. For real-time webhook agents, add a Deployment + Service in `k8s/agents-deployments.yaml` with `AGENT_TTP_ID=<NEW_ID>`.

### 4. Local Persistence (`/data`)
The orchestrator stores all durable state under `/data` (mounted via PVC or `hostPath` in `k8s/orchestrator-onprem-nodeport.yaml`):
- `/data/advisories.sqlite` — advisories, scans, webhook audit trail, and dynamic agents.
- `/data/hunt_jobs.sqlite` — threat hunt jobs, per-slice findings, and the daily IST schedule.

---

## Required Configuration (ConfigMap & Secret)

- **Splunk (Required):**
  - `SPLUNK_MCP_URL`: `https://<SPLUNK_SH_IP>:8089/services/mcp` *(use management port `8089`, no trailing slash)*
  - `SPLUNK_MGMT_URL`: `https://<SPLUNK_SH_IP>:8089` *(used for REST export fallback and Alert Auto-Sync)*
  - `SPLUNK_MCP_VERIFY_SSL`: `"false"` (or `"true"` with trusted CA)
  - `SPLUNK_TOKEN` (Secret): Splunk MCP/REST Bearer JWT
  - `SPLUNK_REST_TOKEN` (Secret, optional): falls back to `SPLUNK_TOKEN` if unset
- **LLM Backend (Required):**
  - `LLM_PROVIDER`: `"openai_compatible"` (for vLLM) or `"bedrock"`
  - `LLM_BASE_URL`: `http://<GPU_NODE_IP>:<PORT>/v1`
  - `LLM_MODEL`: `fdtn-ai/Foundation-Sec-8B-Instruct`
  - `LLM_API_KEY` (Secret): `"EMPTY"` for local vLLM
- **Webhooks & Governance:**
  - `DEPLOYMENT_PHASE`: `"PHASE_1_ADVISORY_ONLY"`
  - `WEBHOOK_BASE_URL`: `http://<K8S_NODE_IP>:<NODEPORT>`
  - `WEBHOOK_SECRET` (Secret): shared secret verified via `X-Webhook-Secret`

---

## Quick Start

- **On-Premises / Air-Gapped Kubernetes (vLLM + Single H100 + Splunk):** Follow **[ONPREM_DEPLOYMENT.md](ONPREM_DEPLOYMENT.md)**.
- **AWS EKS (Amazon Bedrock):**
  ```bash
  kubectl apply -f k8s/namespace.yaml
  kubectl apply -f k8s/configmap-aws-eks.yaml
  # Create ai-netsecops-secrets from k8s/secret-template.yaml
  kubectl apply -f k8s/agents-deployments.yaml
  kubectl apply -f k8s/orchestrator-deployment.yaml
  kubectl -n ai-netsecops get pods,svc
  ```

---

## Key Orchestrator Endpoints

| Method & Path | Description |
| :--- | :--- |
| `GET /` | Air-gapped 5-tab Production SOC UI (`Incidents`, `Incident History`, `Agent Coverage`, `Agent Factory`, `Threat Hunter`) |
| `GET /docs` | Interactive OpenAPI / Swagger UI |
| `GET /livez`, `GET /readyz`, `GET /health` | Liveness, readiness, and backend health probes |
| `GET /metrics` | Prometheus metrics (`ai_netsecops_webhooks_*`, advisories, dynamic agents) |
| `GET /advisories` | Stored advisories from `/data/advisories.sqlite` |
| `POST /advisories/{id}/status` | Acknowledge (`approved`) or dismiss (`dismissed`) an advisory |
| `POST /webhook/splunk` / `/webhook/splunk/{ttp_id}` | Event-driven Splunk Alert Webhook receiver (`202 Accepted`, HMAC-authenticated) |
| `POST /alerts/sync?dry_run=true` | Preview or execute Approach 1 Splunk REST API alert webhook sync |
| `POST /agents/synthesize` | Synthesize and live-validate a new read-only agent from a Talos/TTP advisory |
| `POST /agents/dynamic/{ttp_id}/activate` | Approve and activate a dynamic agent without rebuilding images |
| `GET /hunt/overview` | Threat Hunter state, active/recent jobs, daily schedule, and offline TI feed counts |
| `POST /hunt/start` | Start an on-demand time-sliced hunt (`?agents=UC-27,UC-28,UC-29&lookback_hours=24&slice_hours=2`) |
| `POST /hunt/stop/{job_id}` | Gracefully stop an active hunt after the current GPU slice |
| `GET /hunt/status/{job_id}` | Fetch detailed job progress and per-slice findings |
| `GET / POST /hunt/schedule` | Read or update the daily automated IST hunt schedule |
| `GET /threat-intel/status` | Inspect loaded air-gapped offline threat intelligence feed counts |
