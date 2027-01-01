# Nullplane Examples

## 1. Validate a Sovereign Policy (`policy.conf`)

Verify [`examples/policy.conf`](policy.conf) locally with zero network access:

```bash
nullplane doctor --policy examples/policy.conf
```

## 2. Run the 20-Second Indirect Prompt Injection & Scan Proof

Execute [`scripts/demo-hijack.sh`](../scripts/demo-hijack.sh) against a compiled `nullplane` binary to observe:
1. `nullplane scan` grading an exposed MCP configuration (`Grade F`, secrets redacted).
2. `nullplane mcp-wrap` blocking a live clean-prose indirect prompt injection exfiltration via CaMeL provenance.
3. `nullplane verify-audit` verifying the SHA-256 hash-chained audit ledger offline.
4. Re-scanning the wrapped configuration (`Grade A`, `100/100`).

```bash
cargo build --release --offline -j 4
bash scripts/demo-hijack.sh
```

## 3. Wrap an MCP Server with Sovereign Policy & Tamper-Evident Audit Log

```bash
nullplane init claude-code \
  --policy examples/policy.conf \
  --audit-log ./nullplane-audit.jsonl \
  -- npx -y @modelcontextprotocol/server-filesystem@0.6.2 /srv/workspace
```

## 4. Enforce Outbound HTTPS Egress Without MITM CA Certificates (`nullplane egress`)

```bash
nullplane egress \
  --listen 127.0.0.1:8443 \
  --policy examples/policy.conf \
  --mode enforce \
  --audit-log ./nullplane-egress-audit.jsonl

# Route agent CLI / curl / SDK outbound traffic through Nullplane:
HTTPS_PROXY=http://127.0.0.1:8443 HTTP_PROXY=http://127.0.0.1:8443 curl -fsS https://api.github.com/zen
```
