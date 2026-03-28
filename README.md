# Red team Security/Incident Scanner

> Ingest the official Kubernetes CVE feed/company wide production issues in realtime into HydraDB and use an LLM (Kimi-K2.5 on GMI Cloud) to automatically review infrastructure PRs for known vulnerabilities/issues.

---

## How It Works

```
Kubernetes CVE Feed (index.json)
        │
        ▼
hydradb-k8s-cve-ingest.py / .js in [Dify](https://cloud.dify.ai)
        │  Parses OSV blocks, extracts CVSS, affected packages,
        │  fixed versions, and upserts into HydraDB
        ▼
  HydraDB Knowledge Base
  (collection: k8s_official_cves, production incidents records of organization)
        │
        ▼
pr-scanner-llm.py  ←  infra YAML files (PR diff)
        │  Semantic recall from HydraDB + Kimi-K2.5 LLM
        ▼
  PR Review Comment (Markdown)
  with severity badges, CVE table, fix versions, merge recommendation
```

---

## Files

| File | Description |
|------|-------------|
| `hydradb-k8s-cve-ingest.py` | Python ingest script — fetches CVE feed, upserts into HydraDB |
| `hydradb-k8s-cve-ingest.js` | JavaScript equivalent (Node 18+, no npm deps) |
| `pr-scanner-llm.py` | LLM-powered PR scanner — queries HydraDB + calls Kimi-K2.5 |
| `pr-scanner.py` | Regex-based PR scanner (no LLM, faster, offline-friendly) |
| `sample-vulnerable-infra.yaml` | Sample Kubernetes manifests with intentionally vulnerable versions |

---

## Prerequisites

- Python 3.6+ **or** Node.js 18+ (for ingest)
- Python 3.9+ (for PR scanner)
- [HydraDB](https://hydradb.com) account — API key + tenant ID
- [GMI Cloud](https://console.gmicloud.ai) account — API key (for LLM scanner)
- [Dify](https://cloud.dify.ai) — for running the ingest workflow via the Dify platform

---

## Setup

Clone / copy the files, no `pip install` needed — everything uses stdlib only.

### 1. Configure credentials

Open `hydradb-k8s-cve-ingest.py` (or `.js`) and set at the top:

```python
HYDRADB_API_KEY  = "sk_live_..."
HYDRADB_TENANT_ID = "your-tenant-id"
```

Open `pr-scanner-llm.py` and set:

```python
HYDRADB_API_KEY = "sk_live_..."
HYDRADB_TENANT_ID = "your-tenant-id"
GMI_API_KEY     = "your-gmi-api-key"
```

---

## Step 1 — Ingest the CVE Feed

Fetches the [official Kubernetes CVE feed](https://kubernetes.io/docs/reference/issues-security/official-cve-feed/) and upserts structured records into HydraDB.

**Python:**
```bash
python3 hydradb-k8s-cve-ingest.py
```

**Node.js:**
```bash
node hydradb-k8s-cve-ingest.js
```

**Output:**
```json
{ "ok": true, "ingested": 50, "feed_count": 89 }
```

Each CVE is stored with:
- `summary` — short vulnerability description (used for embeddings)
- `content.text` — structured header + full advisory body
- `document_metadata` — CVSS score, severity label, affected packages, fixed versions, ecosystems

**Config knobs** (top of the ingest script):

| Variable | Default | Description |
|----------|---------|-------------|
| `MAX_ITEMS` | `50` | Limit CVEs for POC. Set `None` for all |
| `BATCH_SIZE` | `20` | CVEs per API call |
| `HYDRADB_BASE` | `https://api.hydradb.com` | API base URL |

---

## Step 2 — Scan a PR

Pass any Kubernetes YAML files (Helm values, manifests, etc.) that changed in a PR:

```bash
python3 pr-scanner-llm.py sample-vulnerable-infra.yaml
```

```bash
# Multiple files (real PR scenario)
python3 pr-scanner-llm.py helm/values.yaml k8s/deployment.yaml
```

### What it does

1. **Reads** all provided YAML files
2. **Queries HydraDB** with 6 targeted semantic recalls — broad scan + one per detected component name
3. **Builds a CVE context block** from the top-scoring chunks
4. **Calls Kimi-K2.5** via GMI Cloud with the infra YAML + CVE context
5. **Prints** a full Markdown PR review comment

### Sample output

```markdown
## 🔴 Security Review: Critical Vulnerabilities Detected
**Status:** BLOCK — Do not merge until remediated

| Severity | Count |
|----------|-------|
| 🟠 High   | 2     |
| 🟡 Medium | 2     |

### 🟠 ingress-nginx Controller v1.11.0
| CVE            | Severity | Description |
|----------------|----------|-------------|
| CVE-2026-24512 | 🟠 High  | RCE + cluster-wide Secret disclosure |
| CVE-2025-24514 | 🟠 High  | RCE via annotation injection |

✅ Fix: upgrade to v1.15.1

...

## Merge Recommendation: 🔴 BLOCK
```

---

## Step 2 (alternative) — PR Scanner Agent (Kimi-K2.5 via Dify)

Run the agentic version powered by [Kimi-K2.5 on GMI Cloud](https://console.gmicloud.ai), orchestrated via [Dify](https://cloud.dify.ai):

```bash
python3 pr-scanner-agent.py sample-vulnerable-infra.yaml
```

```bash
# Multiple files
python3 pr-scanner-agent.py helm/values.yaml k8s/deployment.yaml
```

### What the agent does

1. **Reads** all provided YAML files
2. **Runs a broad HydraDB recall** — targets `ingress-nginx`, `csi-driver`, `secrets-store`, and similar Kubernetes components
3. **Runs per-component targeted recalls** — extracts image/chart names from the YAML and fires individual semantic queries
4. **Deduplicates CVE chunks** — keeps the highest-scoring chunk per CVE ID
5. **Calls Kimi-K2.5** with the infra YAML + CVE context, acting as a senior Kubernetes security reviewer
6. **Prints** a structured Markdown PR review comment

### Sample output

```
[scanner] Read 1 file(s), 3842 chars
[scanner] Fetching CVE context from HydraDB...
  [recall] broad query → 8 unique CVE(s)
  [recall] 'ingress-nginx' → 5 CVE(s)
  [recall] 'secrets-store' → 3 CVE(s)
  [recall] 'csi-driver' → 2 CVE(s)

[scanner] Generating PR review comment via LLM...
```

```markdown
## 🔴 Security Review — Critical Vulnerabilities Detected

**Reviewer:** Kimi-K2.5 (GMI Cloud H200) via HydraDB CVE Knowledge Base  
**Status:** 🔴 BLOCK — Do not merge until all Critical/High items are remediated

| Severity   | Count |
|------------|-------|
| 🔴 Critical | 1     |
| 🟠 High     | 3     |
| 🟡 Medium   | 2     |

---

### 🔴 ingress-nginx Controller — v1.11.0

| CVE            | CVSS | Description                                              | Fix        |
|----------------|------|----------------------------------------------------------|------------|
| CVE-2025-1974  | 9.8  | Unauthenticated RCE via admission webhook (cluster-wide) | v1.11.3+   |
| CVE-2025-24514 | 8.8  | RCE via `auth-url` annotation injection                  | v1.11.3+   |
| CVE-2026-24512 | 8.8  | Cluster-wide Secret disclosure via misconfigured nginx   | v1.15.1+   |

✅ **Fix:** upgrade `controller.image.tag` to `v1.15.1` in `helm/values.yaml`

---

### 🟠 secrets-store-csi-driver — v1.3.1

| CVE            | CVSS | Description                                              | Fix        |
|----------------|------|----------------------------------------------------------|------------|
| CVE-2023-48703 | 7.5  | Token disclosure via symlink attack on projected volumes | v1.4.2+    |

✅ **Fix:** bump `image.tag` to `v1.4.2`

---

### 🟡 kube-apiserver — v1.28.0

| CVE            | CVSS | Description                                                         | Fix       |
|----------------|------|---------------------------------------------------------------------|-----------|
| CVE-2023-44487 | 7.5  | HTTP/2 Rapid Reset — DoS via stream cancellation flood              | v1.28.4+  |
| CVE-2024-0193  | 6.5  | etcd client cert validation bypass under specific RBAC config       | v1.28.6+  |

✅ **Fix:** upgrade cluster control plane to `v1.28.6` or pin to `v1.29.x`

---

## Summary

| Component           | Current  | Required  | Severity   |
|---------------------|----------|-----------|------------|
| ingress-nginx       | v1.11.0  | ≥ v1.15.1 | 🔴 Critical |
| secrets-store-csi   | v1.3.1   | ≥ v1.4.2  | 🟠 High     |
| kube-apiserver      | v1.28.0  | ≥ v1.28.6 | 🟡 Medium   |

## Merge Recommendation: 🔴 BLOCK

Upgrade all flagged components before merging. Re-run the scanner after patching to confirm no remaining CVEs.
```

---

## Step 2 (alternative) — Regex Scanner (no LLM)

If you want a fast, offline scan without an LLM API call:

```bash
python3 pr-scanner.py sample-vulnerable-infra.yaml
```

Outputs the same Markdown format using regex-based CVSS and version extraction from the HydraDB recall chunks.

---

## CVE Data Model

Each record stored in HydraDB contains:

```json
{
  "id": "CVE-2026-4342",
  "content": {
    "text": "CVE: CVE-2026-4342\nSeverity: HIGH (CVSS 8.8)\nSummary: ...\nAffected Package: ingress-nginx (Kubernetes) | Fixed in: v1.13.9, v1.14.5, v1.15.1\n\n---\n\n<full advisory body>"
  },
  "document_metadata": {
    "cve_id": "CVE-2026-4342",
    "severity": "high",
    "cvss_score": 8.8,
    "cvss_vector": "CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H",
    "summary": "ingress-nginx comment-based nginx configuration injection",
    "affected_packages": [
      {
        "ecosystem": "Kubernetes",
        "package_name": "ingress-nginx",
        "vulnerable_from": ["0"],
        "fixed_in": ["v1.13.9", "v1.14.5", "v1.15.1"]
      }
    ],
    "package_names": ["ingress-nginx"],
    "fixed_versions": ["v1.13.9", "v1.14.5", "v1.15.1"],
    "ecosystems": ["Kubernetes"],
    "external_url": "https://www.cve.org/CVERecord?id=CVE-2026-4342",
    "github_issue_url": "https://github.com/kubernetes/kubernetes/issues/137893"
  }
}
```

---

## Architecture

```
┌─────────────────────────────────────────────────────────┐
│                   Data Ingestion                        │
│                                                         │
│  Kubernetes CVE Feed (JSON)                             │
│       ↓ fetch + parse OSV blocks                        │
│  Structured Records                                     │
│  (CVSS, affected pkgs, fixed versions, full advisory)   │
│       ↓ multipart POST /ingestion/upload_knowledge      │
│  HydraDB  (collection: k8s_official_cves)               │
└─────────────────────────────────────────────────────────┘

┌─────────────────────────────────────────────────────────┐
│                    PR Scanning                          │
│                                                         │
│  PR YAML files                                          │
│       ↓ extract component names                         │
│  HydraDB Recall  (semantic search, 6 queries)           │
│       ↓ top CVE chunks                                  │
│  Kimi-K2.5 on GMI Cloud H200                            │
│       ↓ structured reasoning                            │
│  Markdown PR Review Comment                             │
│  (severity table, fix versions, BLOCK/APPROVE)          │
└─────────────────────────────────────────────────────────┘
```

---

## Supported Infrastructure File Types

The scanner parses component names and versions from:
- Kubernetes `Deployment` / `DaemonSet` / `StatefulSet` manifests
- Helm chart `values.yaml` (controller image tags)
- `HelmChart` CRDs (Rancher/Fleet)
- `docker-compose.yml`
- Any YAML with `image: name:version` or `tag: vX.Y.Z` patterns

---

## Feed Source

[Kubernetes Official CVE Feed](https://kubernetes.io/docs/reference/issues-security/official-cve-feed/)  
JSON: `https://k8s.io/docs/reference/issues-security/official-cve-feed/index.json`  
Re-run the ingest script periodically (or on a cron) to keep the knowledge base up to date.
