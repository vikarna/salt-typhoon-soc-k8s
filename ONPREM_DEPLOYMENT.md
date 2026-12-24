# On-Premise Kubernetes Deployment Guide (Air-Gapped Ready)

Deploy all **20 AI-NetSecOps Agents** (17 real-time event-driven agents + 3 autonomous multi-device Threat Hunters `UC-27`–`UC-29` with bundled offline threat intelligence), the **Splunk Webhook Orchestrator**, and the **On-the-Fly Agent Factory** onto an on-premise Kubernetes cluster with **zero runtime internet access**.

---

## 1. Prerequisites

### Kubernetes & Compute
- On-premise Kubernetes `1.28+` cluster with persistent storage (`StorageClass` PVC or durable `hostPath` at `/var/lib/ai-netsecops/data`) and `kubectl` access.
- CPU workers: at least `2 vCPU / 4 GiB RAM` free for the 17 agent pods (`50m CPU / 128Mi RAM` request each) + `orchestrator-ui`.
- On-prem GPU node (1x H100 or equivalent) serving an OpenAI-compatible vLLM endpoint (e.g., `fdtn-ai/Foundation-Sec-8B-Instruct` on `/v1`).

### Splunk Enterprise / ES
- Official **Splunk MCP Server `2.0.0`** enabled on the Splunk Search Head (`https://<SPLUNK_SH_IP>:8089/services/mcp`).
- Splunk REST management API reachable on `https://<SPLUNK_SH_IP>:8089` (used both for automatic read-only REST export fallback and Approach 1 Alert Auto-Sync).
- Indexes populated with device telemetry (`index=*` for `UC-27`–`UC-29`; `network`, `netflow`, `aci`, `firewall`, `dns`, `threat_activity` for the 17 targeted agents).
- Optional Splunk CSV lookups in `$SPLUNK_HOME/etc/apps/search/lookups/`: `network_devices.csv`, `approved_infra.csv`, `ip_intel.csv`, `domain_intel.csv`.

### Network / Firewall Rules
- **K8s Worker Nodes → Splunk:** TCP `8089` (MCP + REST API).
- **K8s Worker Nodes → On-Prem GPU vLLM:** TCP `<VLLM_PORT>` (e.g., `8000` or NodePort `30959`).
- **Splunk Search Head → K8s Orchestrator NodePort / Ingress:** TCP `<NODEPORT>` (e.g., `30235`) for event-driven Alert Webhooks.

---

## 2. Mirror or Build the 2 Universal Docker Images

You only mirror **2 images** (`linux/amd64`) into your on-prem registry (Harbor, Nexus, or Artifactory).

> **Important:** Always use **`orchestrator-ui-onprem`** (built from `Dockerfile.orchestrator.onprem`), **not** `Dockerfile.orchestrator`. Only `Dockerfile.orchestrator.onprem` bakes in the dark 5-tab production SOC UI (`index_onprem.html`) with the **Threat Hunter** and **Incident History** tabs.

### Option A — Mirror from AWS ECR
```bash
SRC_REG="867169974147.dkr.ecr.ap-south-1.amazonaws.com/salt-typhoon"
DST_REG="<YOUR_ONPREM_REGISTRY>/ai-netsecops"

docker pull --platform linux/amd64 "${SRC_REG}/orchestrator-ui-onprem:2.7.4"
docker tag  "${SRC_REG}/orchestrator-ui-onprem:2.7.4" "${DST_REG}/orchestrator-ui-onprem:2.7.4"
docker push "${DST_REG}/orchestrator-ui-onprem:2.7.4"

docker pull --platform linux/amd64 "${SRC_REG}/netsecops-agent:2.5.3"
docker tag  "${SRC_REG}/netsecops-agent:2.5.3" "${DST_REG}/netsecops-agent:2.5.3"
docker push "${DST_REG}/netsecops-agent:2.5.3"
```

### Option B — Build Locally (Optional Offline Threat Intel Refresh First)
On an internet-connected build machine, refresh the bundled open-source threat-intel feeds before building:
```bash
python3 scripts/refresh_offline_threat_intel.py

docker build --platform linux/amd64 -f Dockerfile.orchestrator.onprem \
  -t "${DST_REG}/orchestrator-ui-onprem:2.7.4" .

docker build --platform linux/amd64 -f Dockerfile.agent \
  -t "${DST_REG}/netsecops-agent:2.5.3" .

docker push "${DST_REG}/orchestrator-ui-onprem:2.7.4"
docker push "${DST_REG}/netsecops-agent:2.5.3"
```

Update the `image:` references in `k8s/agents-deployments.yaml` and `k8s/orchestrator-onprem-nodeport.yaml` to point to `${DST_REG}` (and configure `imagePullSecrets` from `k8s/ecr-pull-secret-template.yaml` if required).

---

## 3. Configure On-Prem Endpoints & Secrets

### 3.1 Edit `k8s/configmap-onprem-jio.yaml`
Set these keys accurately:
- `DEPLOYMENT_PHASE`: `"PHASE_1_ADVISORY_ONLY"`
- `LLM_PROVIDER`: `"openai_compatible"`
- `LLM_BASE_URL`: `"http://<GPU_NODE_IP>:<VLLM_PORT>/v1"`
- `LLM_MODEL`: `"fdtn-ai/Foundation-Sec-8B-Instruct"` *(must match vLLM's served model ID)*
- `SPLUNK_MCP_URL`: `"https://<SPLUNK_SH_IP>:8089/services/mcp"` *(management port `8089`, **no trailing slash**; do not use Splunk Web port `:8000`)*
- `SPLUNK_MGMT_URL`: `"https://<SPLUNK_SH_IP>:8089"` *(used for REST export fallback & Alert Auto-Sync)*
- `SPLUNK_MCP_VERIFY_SSL`: `"false"` *(set `"true"` once an internal CA bundle is mounted)*
- `WEBHOOK_BASE_URL`: `"http://<K8S_NODE_OR_INGRESS_IP>:<NODEPORT>"`
- `SIMULATOR_URL`: `""` *(keep empty in production)*

### 3.2 Create Namespace & Secret
```bash
kubectl apply -f k8s/namespace.yaml

kubectl -n ai-netsecops create secret generic ai-netsecops-secrets \
  --from-literal=SPLUNK_TOKEN="<OFFICIAL_SPLUNK_MCP_JWT>" \
  --from-literal=SPLUNK_REST_TOKEN="<SPLUNK_REST_JWT_OR_SAME_AS_SPLUNK_TOKEN>" \
  --from-literal=LLM_API_KEY="EMPTY" \
  --from-literal=WEBHOOK_SECRET="<RANDOM_SHARED_WEBHOOK_SECRET>"
```

---

## 4. Deploy to On-Prem Kubernetes

```bash
# 1. Apply On-Prem ConfigMap (do NOT apply configmap-aws-eks.yaml)
kubectl apply -f k8s/configmap-onprem-jio.yaml

# 2. Deploy all 17 independent real-time agent Deployments + Services
kubectl apply -f k8s/agents-deployments.yaml

# 3. Deploy Orchestrator UI + persistent /data volume + NodePort Service
kubectl apply -f k8s/orchestrator-onprem-nodeport.yaml

# 4. Verify all pods and services are healthy
kubectl -n ai-netsecops get pods,svc -o wide
```

Find your assigned `NodePort`:
```bash
kubectl -n ai-netsecops get svc orchestrator-ui -o jsonpath='{.spec.ports[0].nodePort}'; echo
```

Access the **100% air-gapped 5-tab Production SOC UI**:
- **Dashboard:** `http://<ANY_K8S_NODE_IP>:<NODEPORT>/`
- **Swagger / OpenAPI:** `http://<ANY_K8S_NODE_IP>:<NODEPORT>/docs`
- **Health / Readiness:** `http://<ANY_K8S_NODE_IP>:<NODEPORT>/readyz`
- **Prometheus Metrics:** `http://<ANY_K8S_NODE_IP>:<NODEPORT>/metrics`

---

## 5. Rolling Out Image Updates (Zero Data Loss)

All advisories (`/data/advisories.sqlite`) and threat-hunt jobs/schedules (`/data/hunt_jobs.sqlite`) are stored on the persistent `/data` volume, so rolling updates preserve all history:

```bash
kubectl -n ai-netsecops set image deployment/orchestrator-ui \
  orchestrator=867169974147.dkr.ecr.ap-south-1.amazonaws.com/salt-typhoon/orchestrator-ui-onprem:2.7.4

kubectl -n ai-netsecops rollout status deployment/orchestrator-ui
```

---

## 6. Using the Autonomous Threat Hunter (`UC-27`, `UC-28`, `UC-29`)

The Threat Hunter runs directly inside `orchestrator-ui` (no extra pod needed) and is tuned for a **single H100 GPU**:
1. Open the **Threat Hunter** tab in the UI.
2. **On-Demand Run:** Select agents (`UC-27`, `UC-28`, `UC-29`), lookback window (`6h`–`168h`), and slice size (`1h`–`6h`), then click **Start Hunt**. Use **Stop Hunt** anytime to halt cleanly after the active GPU slice.
3. **Daily Automated Run:** Enabled by default at **`02:00 IST`** once every day. Adjust the IST hour, lookback window, or pause/resume in the **Daily Automated Schedule** card and click **Save Schedule**.
4. **Offline Threat Intel:** Verify the loaded feed counts (Feodo C2, Spamhaus DROP, ET Compromised, Tor Exits, CISA KEV, Jio Prefixes, MITRE Rules) directly on the status strip in the **Threat Hunter** tab.
5. *(Optional)* If you prefer a dedicated continuous background worker pod instead of running hunts in the orchestrator, deploy `k8s/agent-threat-hunter.yaml`.

---

## 7. Enable Event-Driven Splunk Alert Webhooks (17 Real-Time Agents)

- **Option A — Automatic via UI / REST API (Approach 1):**
  Open the **Agent Coverage** tab, click **Preview Sync**, then click **Sync Alerts to Splunk**.
- **Option B — Manual / GitOps `savedsearches.conf`:**
  ```bash
  WEBHOOK_BASE_URL="http://<K8S_NODE_OR_INGRESS_IP>:<NODEPORT>" \
    python3 scripts/generate_savedsearches.py
  ```
  Copy the generated `splunk/savedsearches.conf` to `$SPLUNK_HOME/etc/apps/search/local/savedsearches.conf` and reload Splunk.

---

## 8. Quick Verification Checklist

```bash
NODE_URL="http://<K8S_NODE_IP>:<NODEPORT>"

# 1. Verify orchestrator, LLM, and Splunk config
curl -s "${NODE_URL}/health"

# 2. Verify air-gapped offline threat intel bundle is loaded
curl -s "${NODE_URL}/threat-intel/status"

# 3. Verify Threat Hunter status & daily IST schedule
curl -s "${NODE_URL}/hunt/overview"

# 4. Test event-driven webhook ingestion (expects 202 Accepted)
curl -i -X POST "${NODE_URL}/webhook/splunk/ST-TTP-1" \
  -H "Content-Type: application/json" \
  -H "X-Webhook-Secret: <RANDOM_SHARED_WEBHOOK_SECRET>" \
  -d '{"sid":"poc_smoke_001","search_name":"AI_NetSecOps_ST-TTP-1","result":{"device":"pe-router-mum-01","user":"poc_sim_admin"}}'
```
