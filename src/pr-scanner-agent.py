"""
PR Scanner Agent — Kubernetes Infrastructure CVE Checker
=========================================================
A true agentic loop: Kimi-K2.5 drives all HydraDB queries itself.

The LLM:
  1. Reads the PR YAML files.
  2. Decides which components need investigation.
  3. Calls `hydra_recall` as many times as it wants with its own queries.
  4. Observes the results and decides whether to query more.
  5. When satisfied, writes the final PR review comment.

Usage:
    python3 pr-scanner-agent.py sample-vulnerable-infra.yaml
    python3 pr-scanner-agent.py helm/values.yaml k8s/deployment.yaml
"""

import json
import os
import sys
import urllib.request
import urllib.error

# ---------------------------------------------------------------------------
# Configuration — set via environment variables or hardcode for local dev
# ---------------------------------------------------------------------------

HYDRADB_API_KEY   = os.getenv("HYDRADB_API_KEY",  "sk_live_N3lKGvEkxlVv.GRoIc19vY3x-ytWketHMfbIJiIhI-JN9C2XSWC6fncU")
HYDRADB_TENANT_ID = os.getenv("HYDRADB_TENANT_ID", "hackthon")
HYDRADB_BASE      = "https://api.hydradb.com"

GMI_API_KEY       = os.getenv("GMI_API_KEY", "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJpZCI6IjcyYTAxMGJkLTZjYzQtNDJkYy1iZTBmLTIzMTYzMDEzNDNmOSIsInNjb3BlIjoiaWVfbW9kZWwiLCJjbGllbnRJZCI6IjAwMDAwMDAwLTAwMDAtMDAwMC0wMDAwLTAwMDAwMDAwMDAwMCJ9.L0JvtIROW3q-zO__FIXyA0zvkeSlEpxOUAHZv6gEZuo")
GMI_MODEL         = "moonshotai/Kimi-K2.5"
GMI_BASE          = "https://api.gmi-serving.com/v1"

RECALL_TOP_K      = 15
MIN_RELEVANCY     = 0.85
MAX_AGENT_TURNS   = 10   # safety cap on tool-call iterations

# ---------------------------------------------------------------------------
# Tool: hydra_recall — exposed to the LLM
# ---------------------------------------------------------------------------

TOOLS = [
    {
        "type": "function",
        "function": {
            "name": "hydra_recall",
            "description": (
                "Search the HydraDB CVE knowledge base for Kubernetes vulnerability advisories. "
                "Call this with a specific query (e.g. component name + version, or CVE ID) "
                "to retrieve the most relevant CVE records. "
                "Call it multiple times with different queries to cover all components in the PR."
            ),
            "parameters": {
                "type": "object",
                "properties": {
                    "query": {
                        "type": "string",
                        "description": (
                            "Natural-language search query. Examples: "
                            "'ingress-nginx v1.11.0 vulnerability', "
                            "'secrets-store-csi-driver affected versions', "
                            "'kube-apiserver CVE 2025'"
                        ),
                    }
                },
                "required": ["query"],
            },
        },
    }
]

SYSTEM_PROMPT = """\
You are a senior Kubernetes security engineer performing an automated PR security review.

You have access to a tool called `hydra_recall` that searches a live CVE knowledge base.

Your workflow:
1. Read the infrastructure YAML files provided.
2. Identify every distinct component and its version (images, charts, operators, etc.).
3. Call `hydra_recall` for each component with a targeted query. Be specific — include the
   component name and version in your query so you get the most relevant advisories.
4. If a recall returns CVEs that mention related components you haven't checked yet, query those too.
5. Once you are confident you have covered all components, write the final GitHub PR review comment.

The final comment must be in Markdown and include:
- A severity summary table (Critical / High / Medium / Low counts).
- Per-component sections with: vulnerable version, applicable CVEs, risk description, exact fix version.
- A final summary table across all affected components.
- A clear merge recommendation: 🔴 BLOCK or 🟡 APPROVE WITH CAUTION or 🟢 APPROVE.

Use emoji sparingly: 🔴 Critical, 🟠 High, 🟡 Medium, 🟢 Low.
Only include CVEs that clearly apply to the specific component + version in the PR.
"""

# ---------------------------------------------------------------------------
# HTTP helper
# ---------------------------------------------------------------------------

def _post_json(url: str, payload: dict, headers: dict, timeout: int = 30) -> dict:
    data = json.dumps(payload).encode()
    req = urllib.request.Request(url, data=data, method="POST", headers=headers)
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            return json.loads(resp.read())
    except urllib.error.HTTPError as e:
        raise RuntimeError(f"HTTP {e.code}: {e.read().decode()[:400]}")


# ---------------------------------------------------------------------------
# Tool implementation
# ---------------------------------------------------------------------------

def hydra_recall(query: str) -> str:
    """Execute a HydraDB semantic recall and return a formatted CVE summary string."""
    print(f"  [tool] hydra_recall({query!r})", file=sys.stderr)

    url = f"{HYDRADB_BASE.rstrip('/')}/recall/full_recall"
    headers = {
        "Authorization": f"Bearer {HYDRADB_API_KEY}",
        "Content-Type": "application/json",
        "Accept": "application/json",
        "User-Agent": "Mozilla/5.0 (compatible; k8s-pr-scanner-agent/2.0)",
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
        return f"[error] HydraDB recall failed: {e}"

    # Deduplicate: keep best chunk per CVE ID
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

    if not best:
        return "No CVEs found above the relevancy threshold for this query."

    lines = [f"Found {len(best)} CVE(s):\n"]
    for chunk in sorted(best.values(), key=lambda c: c["relevancy_score"], reverse=True):
        sid = chunk["source_id"]
        score = chunk["relevancy_score"]
        content = chunk.get("chunk_content", "")

        if content.lstrip().startswith('{"id":'):
            try:
                stored = json.loads(content)
                description = stored.get("description", content)[:800]
            except Exception:
                description = content[:800]
        else:
            description = content[:800]

        lines.append(f"### {sid} (relevancy: {score:.2f})\n{description}\n")

    print(f"  [tool] → {len(best)} CVE(s) returned", file=sys.stderr)
    return "\n".join(lines)


# ---------------------------------------------------------------------------
# Tool dispatcher
# ---------------------------------------------------------------------------

TOOL_MAP = {
    "hydra_recall": lambda args: hydra_recall(args["query"]),
}

def dispatch_tool(name: str, arguments: str) -> str:
    try:
        args = json.loads(arguments)
    except json.JSONDecodeError as e:
        return f"[error] Invalid tool arguments: {e}"
    fn = TOOL_MAP.get(name)
    if not fn:
        return f"[error] Unknown tool: {name}"
    return fn(args)


# ---------------------------------------------------------------------------
# Agent loop
# ---------------------------------------------------------------------------

def run_agent(infra_text: str) -> str:
    """
    Drive the Kimi-K2.5 agent loop.
    The LLM calls hydra_recall as many times as it needs, then writes the PR comment.
    """
    llm_headers = {
        "Authorization": f"Bearer {GMI_API_KEY}",
        "Content-Type": "application/json",
        "User-Agent": "Mozilla/5.0 (compatible; k8s-pr-scanner-agent/2.0)",
    }
    url = f"{GMI_BASE}/chat/completions"

    messages = [
        {"role": "system", "content": SYSTEM_PROMPT},
        {
            "role": "user",
            "content": (
                "Please review the following infrastructure YAML files for security vulnerabilities. "
                "Use `hydra_recall` to look up CVEs for each component you find, "
                "then write the final PR review comment.\n\n"
                f"## Infrastructure Files (PR diff)\n\n```yaml\n{infra_text[:8000]}\n```"
            ),
        },
    ]

    turn = 0
    while turn < MAX_AGENT_TURNS:
        turn += 1
        print(f"[agent] Turn {turn} — calling Kimi-K2.5...", file=sys.stderr)

        payload = {
            "model": GMI_MODEL,
            "messages": messages,
            "tools": TOOLS,
            "tool_choice": "auto",
            "temperature": 0.2,
            "max_tokens": 4096,
        }

        resp = _post_json(url, payload, llm_headers, timeout=120)
        choice = resp["choices"][0]
        message = choice["message"]

        # Append the assistant message (may contain tool_calls)
        messages.append(message)

        finish_reason = choice.get("finish_reason", "")

        # No tool calls → LLM is done, return the final content
        if finish_reason == "stop" or not message.get("tool_calls"):
            print(f"[agent] Done after {turn} turn(s).", file=sys.stderr)
            return message.get("content", "")

        # Execute each tool call and feed results back
        tool_calls = message["tool_calls"]
        print(f"[agent] LLM requested {len(tool_calls)} tool call(s).", file=sys.stderr)

        for tc in tool_calls:
            tool_name = tc["function"]["name"]
            tool_args = tc["function"]["arguments"]
            result = dispatch_tool(tool_name, tool_args)

            messages.append({
                "role": "tool",
                "tool_call_id": tc["id"],
                "content": result,
            })

    return "[error] Agent exceeded maximum turns without producing a final response."


# ---------------------------------------------------------------------------
# Main
# ---------------------------------------------------------------------------

def scan(paths: list[str]) -> None:
    combined = ""
    for path in paths:
        try:
            with open(path) as f:
                combined += f"# --- {path} ---\n" + f.read() + "\n"
        except OSError as e:
            print(f"[error] Cannot read {path}: {e}", file=sys.stderr)
            sys.exit(1)

    print(f"[scanner] Read {len(paths)} file(s), {len(combined)} chars", file=sys.stderr)
    print("[scanner] Starting agent loop...\n", file=sys.stderr)

    comment = run_agent(combined)
    print(comment)


if __name__ == "__main__":
    if len(sys.argv) < 2:
        print(f"Usage: python3 {sys.argv[0]} <infra-file> [<infra-file> ...]")
        sys.exit(1)
    scan(sys.argv[1:])
