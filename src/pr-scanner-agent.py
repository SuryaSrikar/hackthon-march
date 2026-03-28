"""
PR Scanner (LLM edition) — Kubernetes Infrastructure CVE Checker
=================================================================
1. Reads infrastructure YAML files (simulating a PR diff).
2. Queries HydraDB to retrieve the most relevant CVE advisories.
3. Feeds everything to an LLM (OpenAI GPT-4o-mini) which acts as a
   Kubernetes security reviewer and writes the full PR comment.

No regex parsing — the LLM understands context, versions, and risk.

Usage:
    python3 pr-scanner-llm.py sample-vulnerable-infra.yaml
    python3 pr-scanner-llm.py helm-values.yaml deployment.yaml
"""

import json
import sys
import urllib.request
import urllib.error

# ---------------------------------------------------------------------------
# Configuration — hardcode your keys here
# ---------------------------------------------------------------------------

HYDRADB_API_KEY  = "<>"
HYDRADB_TENANT_ID = "hackthon"
HYDRADB_BASE     = "https://api.hydradb.com"

GMI_API_KEY      = "<>"       # ← replace with your GMI Cloud key
GMI_MODEL        = "moonshotai/Kimi-K2.5"
GMI_BASE         = "https://api.gmi-serving.com/v1"

# HydraDB recall settings
RECALL_TOP_K     = 15
MIN_RELEVANCY    = 0.85

# ---------------------------------------------------------------------------
# HydraDB recall
# ---------------------------------------------------------------------------

def _post_json(url: str, payload: dict, headers: dict, timeout: int = 20) -> dict:
    data = json.dumps(payload).encode()
    req = urllib.request.Request(url, data=data, method="POST", headers=headers)
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            return json.loads(resp.read())
    except urllib.error.HTTPError as e:
        raise RuntimeError(f"HTTP {e.code}: {e.read().decode()[:400]}")


def hydra_recall(query: str) -> list[dict]:
    """
    Query HydraDB full_recall and return de-duplicated best chunks per CVE.
    Prefers chunk_0 (contains our stored JSON with full advisory text).
    """
    url = f"{HYDRADB_BASE.rstrip('/')}/recall/full_recall"
    headers = {
        "Authorization": f"Bearer {HYDRADB_API_KEY}",
        "Content-Type": "application/json",
        "Accept": "application/json",
        "User-Agent": "Mozilla/5.0 (compatible; k8s-pr-scanner-llm/1.0)",
    }
    try:
        resp = _post_json(url, {
            "query": query,
            "tenant_id": HYDRADB_TENANT_ID,
            "sub_tenant_id": "",
            "alpha": 0.8,
            "recency_bias": 0,
            "top_k": RECALL_TOP_K,
        }, headers)
    except Exception as e:
        print(f"  [warn] HydraDB recall failed for '{query}': {e}", file=sys.stderr)
        return []

    best: dict[str, dict] = {}
    for chunk in resp.get("chunks", []):
        sid = chunk.get("source_id", "")
        if not sid.startswith("CVE-"):
            continue
        if chunk.get("relevancy_score", 0) < MIN_RELEVANCY:
            continue
        uuid = chunk.get("chunk_uuid", "")
        content = chunk.get("chunk_content", "")
        is_meta = uuid.endswith("_chunk_0") or content.lstrip().startswith('{"id":')
        existing = best.get(sid)
        if not existing or is_meta or chunk["relevancy_score"] > existing["relevancy_score"]:
            best[sid] = chunk

    return sorted(best.values(), key=lambda c: c["relevancy_score"], reverse=True)


def fetch_cve_context(infra_text: str) -> str:
    """
    Run a broad recall query based on the full infra text, then per-component
    targeted queries.  Returns a compact CVE context block for the LLM prompt.
    """
    # Broad query — catches obvious component names from the YAML
    broad = hydra_recall("Kubernetes vulnerability ingress-nginx csi-driver secrets-store")
    print(f"  [recall] broad query → {len(broad)} unique CVE(s)", file=sys.stderr)

    # Extract image/chart names from infra text for targeted queries
    import re
    names = re.findall(
        r'(?:image|chart|name):\s*["\']?(?:[^\s/"\':]+/)*([a-z][a-z0-9._-]{2,})["\']?',
        infra_text,
    )
    names = list(dict.fromkeys(n for n in names if len(n) > 3))[:6]

    all_chunks: dict[str, dict] = {c["source_id"]: c for c in broad}
    for name in names:
        targeted = hydra_recall(f"{name} vulnerability affected version fix")
        print(f"  [recall] '{name}' → {len(targeted)} CVE(s)", file=sys.stderr)
        for chunk in targeted:
            sid = chunk["source_id"]
            existing = all_chunks.get(sid)
            if not existing or chunk["relevancy_score"] > existing["relevancy_score"]:
                all_chunks[sid] = chunk

    if not all_chunks:
        return "No CVEs found in the knowledge base for the components in this file."

    # Build a compact context block: one entry per CVE
    lines = []
    for chunk in sorted(all_chunks.values(), key=lambda c: c["relevancy_score"], reverse=True):
        sid = chunk["source_id"]
        content = chunk.get("chunk_content", "")
        # If chunk_0 JSON is available, extract the description field
        description = ""
        if content.lstrip().startswith('{"id":'):
            try:
                stored = json.loads(content)
                description = stored.get("description", "")[:800]
            except Exception:
                description = content[:800]
        else:
            description = content[:800]

        lines.append(f"### {sid}\n{description}\n")

    return "\n".join(lines)


# ---------------------------------------------------------------------------
# LLM call (OpenAI chat completions)
# ---------------------------------------------------------------------------

SYSTEM_PROMPT = """You are a senior Kubernetes security engineer reviewing a pull request.
Your task:
1. Read the infrastructure YAML files in the PR.
2. Use the CVE advisories from the knowledge base to identify which components and versions are affected.
3. Write a detailed, actionable GitHub PR review comment in Markdown.

The comment must include:
- A header with severity badge counts (Critical / High / Medium / Low).
- For each affected component: the vulnerable version, which CVEs apply, the risk description, and the exact version to upgrade to.
- A summary table at the end.
- A clear merge recommendation (BLOCK / APPROVE WITH CAUTION).

Be precise and concise. Use emoji sparingly for severity (🔴 Critical, 🟠 High, 🟡 Medium, 🟢 Low).
If a CVE does not clearly apply to the specific component + version in the PR, skip it.
"""


def call_llm(infra_text: str, cve_context: str) -> str:
    if not GMI_API_KEY or GMI_API_KEY == "YOUR_GMI_API_KEY":
        raise RuntimeError(
            "Set GMI_API_KEY at the top of pr-scanner-llm.py before running."
        )

    user_message = f"""## Infrastructure Files (PR diff)

```yaml
{infra_text[:6000]}
```

## CVE Knowledge Base — Relevant Advisories

{cve_context[:8000]}
"""

    payload = {
        "model": GMI_MODEL,
        "messages": [
            {"role": "system", "content": SYSTEM_PROMPT},
            {"role": "user",   "content": user_message},
        ],
        "temperature": 0.2,
        "max_tokens": 2000,
    }

    url = f"{GMI_BASE}/chat/completions"
    headers = {
        "Authorization": f"Bearer {GMI_API_KEY}",
        "Content-Type": "application/json",
        "User-Agent": "Mozilla/5.0 (compatible; k8s-pr-scanner/1.0)",
    }

    print(f"[llm] Calling GMI Cloud ({GMI_MODEL})...", file=sys.stderr)
    resp = _post_json(url, payload, headers, timeout=120)
    return resp["choices"][0]["message"]["content"]


# ---------------------------------------------------------------------------
# Main
# ---------------------------------------------------------------------------

def scan(paths: list[str]) -> None:
    # Read all infra files
    combined = ""
    for path in paths:
        try:
            with open(path) as f:
                combined += f"# --- {path} ---\n" + f.read() + "\n"
        except OSError as e:
            print(f"[error] Cannot read {path}: {e}", file=sys.stderr)
            sys.exit(1)

    print(f"[scanner] Read {len(paths)} file(s), {len(combined)} chars", file=sys.stderr)
    print("[scanner] Fetching CVE context from HydraDB...", file=sys.stderr)

    cve_context = fetch_cve_context(combined)

    print("\n[scanner] Generating PR review comment via LLM...\n", file=sys.stderr)
    comment = call_llm(combined, cve_context)
    print(comment)


if __name__ == "__main__":
    if len(sys.argv) < 2:
        print(f"Usage: python3 {sys.argv[0]} <infra-file> [<infra-file> ...]")
        sys.exit(1)
    scan(sys.argv[1:])
