# AI-NetSecOps Event-Driven SOC & Dynamic Agent Factory

An event-driven, cloud-to-on-prem portable **17-agent AI-NetSecOps SOC** built for Kubernetes, Splunk Enterprise / ES (Official Splunk MCP Server `2.0.0`), and interchangeable LLM backends (**Amazon Bedrock** on AWS EKS or **local vLLM** on-prem).

Covers **7 Salt Typhoon TTPs**, **9 Telecom Customer Use Cases**, and **Aegis (Cisco Talos → MISP)** out of the box—plus an **On-the-Fly Dynamic Agent Factory** that synthesizes, validates, and activates new read-only SPL detection agents from Cisco Talos / CISA advisories with zero Docker rebuilds.

---

## Architecture: 2 Universal Docker Images → 18 Kubernetes Pods

A common question when inspecting `k8s/agents-deployments.yaml` is why every agent Deployment references the same container image. This is intentional:

| Docker Image | Kubernetes Deployments / Pods | Role |
| :--- | :--- | :--- |
| `netsecops-agent:2.4.2` | **17 pods** (`agent-st-ttp-1`..`7`, `agent-uc-08`..`26`, `agent-aegis`) | Universal agent runtime. Each Deployment injects a unique `AGENT_TTP_ID` env var; `app/agent_service.py` dynamically loads only that agent's SPL query, MITRE mapping, and LLM system prompt behind its own Kubernetes Service. |
| `orchestrator-ui:2.4.2` | **1 pod** (`orchestrator-ui`) | Event-driven Splunk webhook receiver, distributed scan coordinator, Approach 1 Splunk Alert Auto-Sync, Dynamic Agent Factory, SQLite advisory store (`/data`), and air-gapped Executive UI. |

**Why 2 images instead of 18?**
- **Air-gapped mirroring simplicity:** On-prem teams only mirror and vulnerability-scan **2 container images** into Harbor, Nexus, or Artifactory instead of 18.
- **Full microservice isolation:** All 17 agents still run as independent Deployments, Pods, and Services so each agent can be scaled, restarted, or monitored independently.
- **Zero-rebuild portability:** Switching between AWS EKS (Bedrock) and on-prem K8s (vLLM + Splunk Heavy Forwarder) requires only swapping the ConfigMap and Secret—never rebuilding images.

---

## Key Capabilities

- **Event-Driven Splunk Alert Webhooks (`POST /webhook/splunk` & `/webhook/splunk/{ttp_id}`):**
  - Asynchronous `202 Accepted` ingestion with HMAC `X-Webhook-Secret` authentication, SQLite deduplication window (`WEBHOOK_DEDUP_SECONDS`), and Prometheus metrics (`/metrics`).
  - Also supports on-demand distributed scans (`POST /scan` and `POST /scan/{ttp_id}`).
- **Approach 1 Dynamic Splunk Alert Auto-Sync (`POST /alerts/sync`):**
  - Automatically creates and updates Splunk Saved Search Alert Webhooks via Splunk's Management REST API (`/servicesNS/nobody/<app>/saved/searches`)—or export static `splunk/savedsearches.conf` via `scripts/generate_savedsearches.py`.
- **On-the-Fly Dynamic Agent Factory (`POST /agents/synthesize`):**
  - Paste a new TTP or Cisco Talos advisory into the UI (**Agent Factory** tab).
  - The LLM synthesizes a read-only SPL query and agent specification, enforces read-only SPL guardrails (blocking `delete`, `outputlookup`, `collect`, etc.), and live-validates the SPL syntax against Splunk MCP before human-in-the-loop **Approve & Activate**.
- **100% Air-Gapped Executive Dashboard (`app/static/index.html`):**
  - Bundled local CSS with **zero** external CDN links (`http://`/`https://`), featuring 3 tabs: **Live SOC**, **Agent Factory**, and **Webhooks & Sync**.
- **Phase 1 Read-Only Guardrails:**
  - Strictly advisory-only (`DEPLOYMENT_PHASE=PHASE_1_ADVISORY_ONLY`). No automated network device write-backs; every remediation recommendation requires explicit human approval.

---

## 17 Built-in Agents

| Agent ID | Category | Agent Name | Kubernetes Service |
| :--- | :--- | :--- | :--- |
| `ST-TTP-1` | Salt Typhoon | CLI Intent Agent | `http://agent-st-ttp-1:8080` |
| `ST-TTP-2` | Salt Typhoon | Defense Evasion Agent | `http://agent-st-ttp-2:8080` |
| `ST-TTP-3` | Salt Typhoon | Config Diff & Network Agent | `http://agent-st-ttp-3:8080` |
| `ST-TTP-4` | Salt Typhoon | Lateral Movement Agent | `http://agent-st-ttp-4:8080` |
| `ST-TTP-5` | Salt Typhoon | Telemetry Integrity Agent | `http://agent-st-ttp-5:8080` |
| `ST-TTP-6` | Salt Typhoon | IAM & Integrity Agent | `http://agent-st-ttp-6:8080` |
| `ST-TTP-7` | Salt Typhoon | Protocol & Config Integrity Agent | `http://agent-st-ttp-7:8080` |
| `UC-08` | Customer UC | IP/MPLS Config & Data Exfiltration Agent | `http://agent-uc-08:8080` |
| `UC-10` | Customer UC | IP/MPLS Lateral & Mgmt Access Agent | `http://agent-uc-10:8080` |
| `UC-11` | Customer UC | ACI / NX-OS Contract & ACL Security Agent | `http://agent-uc-11:8080` |
| `UC-12` | Customer UC | ACI Unauthorized APIC API Agent | `http://agent-uc-12:8080` |
| `UC-13` | Customer UC | NX-OS Guest Shell Misuse Agent | `http://agent-uc-13:8080` |
| `UC-18` | Customer UC | FTD / FMC & Threat Intel C2 Agent | `http://agent-uc-18:8080` |
| `UC-19` | Customer UC | FTD / FMC VPN Authentication Anomaly Agent | `http://agent-uc-19:8080` |
| `UC-20` | Customer UC | FTD / FMC Firewall Resilience Agent | `http://agent-uc-20:8080` |
| `UC-26` | Customer UC | Identity & Access Multi-Account Auth Agent | `http://agent-uc-26:8080` |
| `AEGIS` | Threat Intel | Aegis Cisco Talos → Jio MISP Threat Intel Agent | `http://agent-aegis:8080` |

---

## Repository Structure

```text
.
├── Dockerfile.agent                        # Universal agent image (netsecops-agent)
├── Dockerfile.orchestrator                 # Orchestrator + UI image (orchestrator-ui)
├── ONPREM_DEPLOYMENT.md                    # Step-by-step air-gapped on-prem deployment guide
├── README.md                               # This file
├── config.yaml                             # Base local/dev configuration
├── eks-cluster.yaml                        # eksctl cluster definition for AWS EKS
├── requirements.txt                        # Python dependencies
├── app/
│   ├── agent_service.py                    # Universal FastAPI agent microservice (reads AGENT_TTP_ID)
│   ├── orchestrator_service.py             # Orchestrator, webhooks, alert sync, Agent Factory & UI
│   ├── agent_factory.py                    # Dynamic TTP/Talos agent synthesizer + SPL validator
│   ├── splunk_alerts_sync.py               # Approach 1 Splunk REST API alert webhook syncer
│   ├── splunk_client.py                    # Official Splunk MCP Server 2.0.0 client
│   ├── llm_client.py                       # Interchangeable Bedrock & OpenAI-compatible vLLM client
│   ├── store.py                            # SQLite store (scans, advisories, webhooks, dynamic_agents)
│   ├── models.py                           # Pydantic schemas
│   ├── simulator.py                        # Synthetic event generator for PoC validation
│   ├── agents/                             # BaseAgent + 17 individual TTP/UC agent modules
│   └── static/index.html                   # 100% air-gapped 3-tab Executive SOC UI
├── k8s/
│   ├── namespace.yaml                      # ai-netsecops namespace
│   ├── configmap-aws-eks.yaml              # AWS EKS ConfigMap (Bedrock + AWS Splunk)
│   ├── configmap-onprem-jio.yaml           # On-prem ConfigMap (local vLLM + Splunk HF)
│   ├── secret-template.yaml                # Secret template (SPLUNK_TOKEN, WEBHOOK_SECRET, etc.)
│   ├── agents-deployments.yaml             # 17 agent Deployments & Services (netsecops-agent:2.4.2)
│   ├── orchestrator-deployment.yaml        # AWS EKS Orchestrator Deployment & LoadBalancer Service
│   └── orchestrator-onprem-nodeport.yaml   # On-prem Orchestrator + 2Gi PVC (/data) + NodePort Service
├── scripts/
│   ├── build_push_ecr.sh                   # Build & push both universal images to AWS ECR
│   ├── generate_savedsearches.py           # Generate splunk/savedsearches.conf from agent definitions
│   ├── setup_splunk_inputs.py              # Configure Splunk indexes, lookups, and monitor inputs
│   └── sync_splunk_alerts.py               # CLI wrapper for Approach 1 Splunk REST alert sync
└── splunk/
    └── savedsearches.conf                  # Pre-generated Splunk Alert Webhook stanzas (17 agents)
```

---

## Required Splunk Inputs

Configure these in your environment ConfigMap (`k8s/configmap-*.yaml`) and Kubernetes Secret (`ai-netsecops-secrets`):

- **Core MCP (Required):** `SPLUNK_MCP_URL`, `SPLUNK_TOKEN` (Secret), `SPLUNK_MCP_VERIFY_SSL`, `SPLUNK_TIMEOUT_SECONDS`, `SPLUNK_DEFAULT_EARLIEST`, `SPLUNK_DEFAULT_LATEST`
- **Approach 1 Auto-Sync (Optional):** `SPLUNK_MGMT_URL`, `SPLUNK_REST_TOKEN` (Secret), `SPLUNK_APP`, `WEBHOOK_BASE_URL`, `WEBHOOK_SECRET` (Secret)
- **Index Overrides (Optional):** `SPLUNK_INDEX_NETWORK`, `SPLUNK_INDEX_NETFLOW`, `SPLUNK_INDEX_ACI`, `SPLUNK_INDEX_FIREWALL`, `SPLUNK_INDEX_DNS`, `SPLUNK_INDEX_THREAT_ACTIVITY`
- **Splunk Lookups:** `network_devices.csv`, `approved_infra.csv`, `ip_intel.csv`, `domain_intel.csv`

---

## Quick Start

### On-Premises / Air-Gapped Kubernetes (vLLM + Local Registry + PVC)
Follow the complete step-by-step runbook in **[ONPREM_DEPLOYMENT.md](ONPREM_DEPLOYMENT.md)** (covers mirroring the 2 images into Harbor/Nexus, configuring `k8s/configmap-onprem-jio.yaml`, deploying the `2Gi` PVC + `NodePort` orchestrator, and wiring Splunk webhooks).

### AWS EKS (Amazon Bedrock)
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
| `GET /` | Air-gapped 3-tab Executive SOC UI (`Live SOC`, `Agent Factory`, `Webhooks & Sync`) |
| `GET /docs` | Interactive OpenAPI / Swagger documentation |
| `GET /livez`, `GET /readyz`, `GET /health` | Liveness, readiness, and topology health probes |
| `GET /metrics` | Prometheus metrics (`ai_netsecops_webhooks_*`, advisories, dynamic agents) |
| `POST /webhook/splunk` | Auto-routed Splunk Alert Webhook receiver (`202 Accepted`, HMAC-authenticated) |
| `POST /webhook/splunk/{ttp_id}` | Explicit Splunk Alert Webhook receiver for a built-in or dynamic agent |
| `POST /alerts/sync?dry_run=true` | Preview or execute Approach 1 Splunk REST API alert webhook sync |
| `POST /agents/synthesize` | Synthesize and live-validate a new read-only agent from a Talos/TTP advisory |
| `POST /agents/dynamic/{ttp_id}/activate` | Approve and activate a synthesized dynamic agent without rebuilding images |
| `POST /scan` / `POST /scan/{ttp_id}` | Trigger an on-demand distributed scan across all active agents or a single TTP |
