# On-Premise Kubernetes Deployment Guide (Air-Gapped Ready)

Deploy all **17 AI-NetSecOps Agents** (7 Salt Typhoon TTPs + 9 RJIL Customer Use Cases + Aegis Cisco Talos/MISP), the **Event-Driven Splunk Webhook Orchestrator**, and the **On-the-Fly Agent Factory** onto an on-premise Kubernetes cluster (e.g., Reliance Jio VLAN 792 PoC) with **zero code changes or Docker image rebuilds**.

---

## 1. Prerequisites

### Kubernetes & Compute
- On-premise Kubernetes `1.28+` cluster with default `StorageClass` (for the `2Gi` orchestrator PVC) and `kubectl` access.
- CPU workers: at least `2 vCPU / 4 GiB RAM` free for all 18 pods (17 individual agent pods at `50m CPU / 128Mi RAM` request each + `orchestrator-ui`).
- On-prem GPU node running an OpenAI-compatible LLM server (e.g., **vLLM** serving `Qwen/Qwen2.5-7B-Instruct` or `Llama-3.3-70B-Instruct` on `:8000/v1`).

### Splunk Enterprise / ES
- Official **Splunk MCP Server `2.0.0`** installed and enabled on the Splunk Search Head / Heavy Forwarder (`:8089/services/mcp`).
- Indexes created: `network`, `netflow`, `aci`, `firewall`, `dns`, `threat_activity`.
- CSV lookups uploaded to `$SPLUNK_HOME/etc/apps/search/lookups/` (or `SplunkEnterpriseSecuritySuite/lookups/`):
  - `network_devices.csv` (`ip,hostname,device_role,site`)
  - `approved_infra.csv` (`ip,hostname,role`)
  - `ip_intel.csv` (`ip,threat_key,description`)
  - `domain_intel.csv` (`domain,threat_key,description`)

### Network / Firewall Rules
- **K8s Worker Nodes → Splunk MCP:** TCP `8089` (and `8089` REST API if using Approach 1 Alert Auto-Sync).
- **K8s Worker Nodes → On-Prem GPU vLLM:** TCP `8000`.
- **Splunk Search Head → K8s Orchestrator NodePort / Ingress:** TCP `<NodePort>` (for event-driven Alert Webhooks).

---

## 2. Mirror the 2 Universal Docker Images

All 17 agents share a single non-root (`UID 10001`) universal image parameterized by `AGENT_TTP_ID`, so you only mirror **2 images** to your on-prem registry (Harbor, Nexus, or Artifactory):

```bash
SRC_REG="867169974147.dkr.ecr.ap-south-1.amazonaws.com/salt-typhoon"
DST_REG="<YOUR_ONPREM_REGISTRY>/ai-netsecops"
TAG="2.4.1"

for img in netsecops-agent orchestrator-ui; do
  docker pull --platform linux/amd64 "${SRC_REG}/${img}:${TAG}"
  docker tag  "${SRC_REG}/${img}:${TAG}" "${DST_REG}/${img}:${TAG}"
  docker push "${DST_REG}/${img}:${TAG}"
done
```

*(Alternatively, build locally from this repo with `docker build -f Dockerfile.agent -t ${DST_REG}/netsecops-agent:${TAG} .` and `Dockerfile.orchestrator`.)*

Update the `image:` references in `k8s/agents-deployments.yaml` and `k8s/orchestrator-onprem-nodeport.yaml` to point to `${DST_REG}`:

```bash
sed -i.bak "s|867169974147.dkr.ecr.ap-south-1.amazonaws.com/salt-typhoon|${DST_REG}|g" \
  k8s/agents-deployments.yaml k8s/orchestrator-onprem-nodeport.yaml
```

*(If your internal registry requires authentication, create a `docker-registry` pull secret in namespace `ai-netsecops` and add `imagePullSecrets` to the Deployment specs.)*

---

## 3. Configure On-Prem Endpoints & Secrets

### 3.1 Edit `k8s/configmap-onprem-jio.yaml`
Update these keys in `k8s/configmap-onprem-jio.yaml`:
- `LLM_PROVIDER`: `"openai_compatible"`
- `LLM_BASE_URL`: `"http://<GPU_NODE_IP>:8000/v1"`
- `LLM_MODEL`: `"Qwen/Qwen2.5-7B-Instruct"` (must match the model name served by vLLM)
- `SPLUNK_MCP_URL`: `"https://<SPLUNK_HF_OR_SH_IP>:8089/services/mcp"`
- `SPLUNK_MGMT_URL`: `"https://<SPLUNK_SH_IP>:8089"` *(optional, for Approach 1 Alert Auto-Sync)*
- `SPLUNK_MCP_VERIFY_SSL`: `"false"` *(set `"true"` once internal CA bundle is mounted)*
- `WEBHOOK_BASE_URL`: `"http://<K8S_NODE_OR_INGRESS_IP>:<NODEPORT>"`
- `SIMULATOR_URL`: `""` *(keep empty in production)*

### 3.2 Create Namespace & Secret
```bash
kubectl apply -f k8s/namespace.yaml

kubectl -n ai-netsecops create secret generic ai-netsecops-secrets \
  --from-literal=SPLUNK_TOKEN="<OFFICIAL_SPLUNK_MCP_JWT>" \
  --from-literal=SPLUNK_REST_TOKEN="<SPLUNK_SAVEDSEARCH_SYNC_JWT_OPTIONAL>" \
  --from-literal=LLM_API_KEY="EMPTY" \
  --from-literal=WEBHOOK_SECRET="<RANDOM_SHARED_WEBHOOK_SECRET>"
```

---

## 4. Deploy to On-Prem Kubernetes

```bash
# 1. Apply On-Prem ConfigMap (do NOT apply configmap-aws-eks.yaml)
kubectl apply -f k8s/configmap-onprem-jio.yaml

# 2. Deploy all 17 independent agent Deployments + ClusterIP Services
kubectl apply -f k8s/agents-deployments.yaml

# 3. Deploy Orchestrator UI + 2Gi PersistentVolumeClaim (/data) + NodePort Service
kubectl apply -f k8s/orchestrator-onprem-nodeport.yaml

# 4. Verify all 18 pods and PVC are healthy
kubectl -n ai-netsecops get pvc,pods,svc -o wide
```

Find your assigned `NodePort`:
```bash
kubectl -n ai-netsecops get svc orchestrator-ui -o jsonpath='{.spec.ports[0].nodePort}'; echo
```

Open the **100% air-gapped Executive SOC Dashboard** (zero external CDNs):
- **Dashboard:** `http://<ANY_K8S_NODE_IP>:<NODEPORT>/`
- **Swagger / OpenAPI:** `http://<ANY_K8S_NODE_IP>:<NODEPORT>/docs`
- **Health / Readiness:** `http://<ANY_K8S_NODE_IP>:<NODEPORT>/readyz`
- **Prometheus Metrics:** `http://<ANY_K8S_NODE_IP>:<NODEPORT>/metrics`

---

## 5. Enable Event-Driven Splunk Alert Webhooks

Choose either option to register all 17 scheduled Splunk Alert Webhooks:

- **Option A — Automatic via UI / REST API (Approach 1):**
  Open the **Webhooks & Sync** tab in the dashboard, click **Preview Sync (Dry-Run)**, then click **Push Live to Splunk** (requires `SPLUNK_MGMT_URL` and `SPLUNK_REST_TOKEN`).
- **Option B — Manual / GitOps `savedsearches.conf`:**
  Generate the file with your actual NodePort or Ingress URL and copy it to `$SPLUNK_HOME/etc/apps/search/local/savedsearches.conf`, then reload Splunk:
  ```bash
  WEBHOOK_BASE_URL="http://<K8S_NODE_OR_INGRESS_IP>:<NODEPORT>" \
    python3 scripts/generate_savedsearches.py
  ```

---

## 6. On-the-Fly Agent Factory (New TTPs & Cisco Talos Feeds)

1. Open the **Agent Factory** tab in the dashboard.
2. Paste a new Cisco Talos advisory, CVE, or customer TTP description and click **Synthesize Agent + Validate SPL via Live Splunk MCP**.
3. Verify the read-only SPL query and green **`MCP SPL VALIDATED`** badge.
4. Click **Approve & Activate** to put the agent live immediately (no Docker rebuild) and sync its Splunk Alert Webhook.

---

## 7. Quick Verification Checklist

```bash
NODE_URL="http://<K8S_NODE_IP>:<NODEPORT>"

# 1. Verify orchestrator & LLM/Splunk config
curl -s "${NODE_URL}/health"

# 2. Test event-driven webhook ingestion (expects 202 Accepted)
curl -i -X POST "${NODE_URL}/webhook/splunk/ST-TTP-1" \
  -H "Content-Type: application/json" \
  -H "X-Webhook-Secret: <RANDOM_SHARED_WEBHOOK_SECRET>" \
  -d '{"sid":"poc_smoke_001","search_name":"AI_NetSecOps_ST-TTP-1","result":{"device":"pe-router-mum-01","user":"poc_sim_admin"}}'

# 3. Check webhook audit trail & stored advisories
curl -s "${NODE_URL}/webhooks?limit=5"
curl -s "${NODE_URL}/advisories?limit=5"
```
