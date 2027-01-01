# Safe YOLO Mode (`nullplane run`)

`nullplane run` wraps any local AI coding agent (`claude`, `codex`, `openclaw`, `gemini`, or any custom command) behind ephemeral loopback egress and database firewalls in one line, with zero policy files required.

```sh
nullplane run -- claude
nullplane run --preset readonly -- codex
nullplane run --preset strict --allow-host api.stripe.com -- claude
```

## What `nullplane run` Does Automatically

1. **Ephemeral HTTPS / TLS-SNI Egress Proxy (`127.0.0.1:<port>`):**
   - Inspects `CONNECT` host/port and the TLS `ClientHello` SNI (including fragmented post-quantum `X25519MLKEM768` ClientHellos up to 16.7 KiB) pre-dial without MITM CA certificates.
   - Blocks domain fronting (SNI mismatch), RFC 9849 ECH/ESNI (`0xfe0d`), non-TLS tunneling, and resolve-once pinned-IP SSRF to cloud metadata (`169.254.169.254`, Azure WireServer `168.63.129.16`), loopback, RFC 1918, NAT64, Teredo, 6to4, and ULA ranges.
   - Automatically merges user-allowed domains from `~/.nullplane/policy.conf` and `~/.nullplane/rules.conf` (added via `nullplane allow host <domain>`).
   - Injects `HTTPS_PROXY`, `HTTP_PROXY`, `NODE_USE_ENV_PROXY=1` (required for Node.js 22+ built-in `fetch`), and pins `NO_PROXY=localhost,127.0.0.1,::1,[::1]` in Enforce mode (never inheriting ambient `NO_PROXY=*` from the parent shell, and never setting `ALL_PROXY` so non-HTTP SOCKS clients do not break).
2. **Automatic Local Database Interception (Fail-Closed on Cloud TLS DBs):**
   - Detects plaintext `DATABASE_URL`, `POSTGRES_URL`, `POSTGRESQL_URL`, `REDIS_URL`, and `MYSQL_URL` in the environment, spawns local loopback proxies (`127.0.0.1:<port>`), and rewrites the child URL to point at Nullplane.
   - Rejects or strips PostgreSQL `libpq` `?host=` and `?hostaddr=` override parameters and multi-host URLs so clients cannot bypass loopback interception.
   - **Fail-closed in Enforce/Readonly mode:** Refuses to silently pass raw TLS-only cloud database URLs (`rediss://`, `?sslmode=require|verify-ca|verify-full`, `PGSSLMODE`) or raw `PGHOST`/`PGHOSTADDR` bypass variables through to the agent. Either bridge upstream TLS via an audited external terminator (Envoy, stunnel, or WireGuard) in front of standalone `nullplane postgres`/`redis`, pass `--no-db` to strip DB env vars, or opt in explicitly with `--allow-unproxied-db`.
3. **SHA-256 Hash-Chained Audit Receipts:**
   - Writes every verdict to `~/.nullplane/audit.jsonl` (or `--audit-log <path>`), failing closed if the audit directory or file is a symlink or has a broken hash chain. Verify offline anytime with `nullplane verify-audit ~/.nullplane/audit.jsonl`.

## Built-In Presets

| Preset | Default Mode | Allowed Egress Scope | Database Policy |
| :--- | :--- | :--- | :--- |
| `vibe` *(default)* | `enforce` | Model APIs (`anthropic.com`, `openai.com`, `googleapis.com`, `x.ai`), package registries (`registry.npmjs.org`, `nodejs.org`, `pypi.org`, `crates.io`), GitHub (`github.com`, `api.github.com`), Supabase API | Blocks destructive DDL, RCE (`COPY PROGRAM`, `INTO OUTFILE`, `DISCARD ALL`), `pg_shadow`, Redis `CONFIG`/`EVAL`/`FLUSHALL` |
| `readonly` | `enforce` | Strict model APIs only (ports `443` only, no port `80`) | Enforces `--readonly` across PostgreSQL, MySQL, and Redis |
| `strict` | `enforce` | Strict model APIs only (ports `443` only, no port `80`); add explicit project hosts via `--allow-host <domain>` | Strict rule profile blocking destructive DDL, RCE, and catalogs (combine with `--preset readonly` if read-only DB enforcement is needed) |

Inspect the resolved plan without launching the agent:

```sh
nullplane run --dry-run --preset strict --allow-host api.stripe.com -- claude
```

## 2-Tier Threat Model & OS-Level Containment

| Deployment Tier | Protected Threat Classes | Containment Mechanism | Out of Scope Without Next Tier |
| :--- | :--- | :--- | :--- |
| **Tier 1: Developer Laptop Guardrail** (`nullplane run` + `protect --all`) | Indirect prompt injection, MCP tool rug-pulls, accidental `DROP`/`FLUSHALL`, credential DLP leaks, agent tampering with `~/.claude.json` or `~/.nullplane/` | Rootless loopback proxy env vars, stdio/HTTP MCP wrapping, fail-closed cloud DB check, unconditional MCP self-protection | Actively hostile shell scripts running `env -u HTTPS_PROXY curl` or opening raw TCP sockets directly |
| **Tier 2: Hard Infrastructure Isolation** (Container / K8s Sidecar / `nftables` / `pf`) | Actively malicious code or compromised shell attempting direct raw-socket egress or upstream DB bypass | Kernel network isolation allowing egress **only** to `127.0.0.1:<nullplane_port>` + zero raw upstream DB credentials in agent env | Local host root / kernel compromise |

### Kubernetes Sidecar Isolation

See the hardened non-root (`UID 65532`, `readOnlyRootFilesystem: true`, `capabilities.drop: [ALL]`) sidecar manifest in [`deploy/k8s-sidecar.yaml`](../deploy/k8s-sidecar.yaml).

### Linux (Docker / Podman container network isolation)

Run Nullplane on the host (or sidecar) and launch the agent inside a container with `--network=none` plus a mounted Unix domain socket or host-proxy bridge that reaches **only** `127.0.0.1:<nullplane_port>`.

### Linux (`nftables` per-UID egress lock)

Run the coding agent under a dedicated local UID (for example `agent`) and restrict that UID to loopback only so direct outbound sockets fail at the kernel:

```nft
table inet nullplane_agent {
  chain output {
    type filter hook output priority 0; policy accept;
    meta skuid "agent" oifname "lo" accept
    meta skuid "agent" reject with icmp type admin-prohibited
  }
}
```

### Production Credential Isolation

In staging and production, keep raw database passwords completely outside the agent process environment. Point the agent exclusively at a standalone `nullplane postgres` / `nullplane mysql` / `nullplane redis` loopback or Unix socket endpoint with least-privilege database roles (and `pg_allow_local_roles` for transactional `SET LOCAL ROLE` RLS).
