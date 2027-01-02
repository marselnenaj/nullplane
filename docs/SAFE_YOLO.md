# Safe YOLO Mode (`nullplane run`)

`nullplane run` wraps any local AI coding agent (`claude`, `codex`, `openclaw`, `gemini`, or any custom command) behind ephemeral loopback egress and database firewalls, automatic AI telemetry blocking, and optional kernel-enforced OS sandboxing (`--sandbox`) in one command, with zero policy files required.

```sh
nullplane run -- claude
nullplane run --sandbox -- claude                # kernel-enforced Linux bwrap / macOS Seatbelt isolation
nullplane run --hide-secrets -- claude           # OS-cloaks .env/.env.* & ~/.ssh/~/.aws (keeps .env.example readable)
nullplane run --preset readonly -- codex
nullplane run --preset strict --allow-host api.stripe.com -- claude
```

## What `nullplane run` Does Automatically

1. **Ephemeral HTTPS / TLS-SNI Egress Proxy (`127.0.0.1:<port>`):**
   - Inspects `CONNECT` host/port and the TLS `ClientHello` SNI (including fragmented post-quantum `X25519MLKEM768` ClientHellos up to 16.7 KiB) pre-dial without MITM CA certificates.
   - Blocks domain fronting (SNI mismatch), RFC 9849 ECH/ESNI (`0xfe0d`), non-TLS tunneling, raw IP destinations when a denylist is active, and resolve-once pinned-IP SSRF to cloud metadata (`169.254.169.254`, Azure WireServer `168.63.129.16`), loopback, RFC 1918, NAT64, Teredo, 6to4, and ULA ranges.
   - **Automatic AI Telemetry Blocking:** Blocks **56 known telemetry/analytics hosts** across Anthropic, OpenAI, and Google (e.g. `s-cdn.anthropic.com`, `a-cdn.anthropic.com`, `statsig.anthropic.com`, `ab.chatgpt.com`, `play.googleapis.com`, `firebaselogging-pa.googleapis.com`) and injects 25 standard opt-out env vars (`CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC=1`, `DISABLE_TELEMETRY=1`, `DO_NOT_TRACK=1`, etc.). Opt out with `--allow-telemetry`.
   - Automatically merges user-allowed and user-denied domains from `~/.nullplane/policy.conf` (`egress_allow_domains`, `egress_deny_domains`) and `~/.nullplane/rules.conf` (added via `nullplane allow host <domain>`).
   - Injects `HTTPS_PROXY`, `HTTP_PROXY`, `NODE_USE_ENV_PROXY=1` (required for Node.js 22+ built-in `fetch`), and pins `NO_PROXY=localhost,127.0.0.1,::1,[::1]` in Enforce mode.
2. **Automatic Local Database Interception (Fail-Closed on Cloud TLS DBs):**
   - Detects plaintext `DATABASE_URL`, `POSTGRES_URL`, `POSTGRESQL_URL`, `REDIS_URL`, and `MYSQL_URL` in the environment, spawns local loopback proxies (`127.0.0.1:<port>`), and rewrites the child URL to point at Nullplane.
   - Rejects or strips PostgreSQL `libpq` `?host=`, `?hostaddr=`, `?port=`, `?service=` overrides, libpq keyword/value conninfo strings, `%40` userinfo tricks, and multi-host URLs so clients cannot bypass loopback interception.
   - **Fail-closed in Enforce/Readonly mode:** Refuses to silently pass raw TLS-only cloud database URLs (`rediss://`, `?sslmode=require|verify-ca|verify-full`, `PGSSLMODE`), raw `PGHOST`/`PGHOSTADDR` bypass variables, or unsupported protocols (`mongodb://`, `amqp://`, `clickhouse://`) through to the agent. Either bridge upstream TLS via an audited external terminator (Envoy, stunnel, or WireGuard) in front of standalone `nullplane postgres`/`redis`, pass `--no-db` to strip DB env vars, or opt in explicitly with `--allow-unproxied-db`.
3. **SHA-256 Hash-Chained Audit Receipts:**
   - Writes every verdict to `~/.nullplane/audit.jsonl` (or `--audit-log <path>`; pass `--audit-log none` to disable), failing closed if the audit directory or file is a symlink or has a broken hash chain. Verify offline anytime with `nullplane verify-audit ~/.nullplane/audit.jsonl`.

## Kernel-Enforced OS Sandbox (`--sandbox`)

Add `--sandbox` to enforce isolation directly in the OS kernel (blocking `env -u HTTPS_PROXY curl`, raw TCP/IMDS bypasses, host `$HOME` reads, host IPC/socket escapes, and persistence writes):

- **Linux (`bubblewrap` / `bwrap >= 0.8.0`):**
  - Default-deny read-only OS (`--ro-bind / /`), size-capped `--tmpfs` over `$HOME` (512 MiB), `/tmp` (1 GiB), `/var/tmp` (256 MiB), `/run` (64 MiB), `/dev/shm` (64 MiB).
  - Network, PID, IPC, UTS, and User namespace isolation (`--unshare-all --unshare-user --disable-userns --new-session --cap-drop ALL --die-with-parent`), bridging **only** the local Nullplane proxy ports over a private `0700` Unix domain socket (`_netns-bridge`).
  - Only `$PWD` (plus explicit `--rw-path <dir>`) is writable on the host. Agent runtime dirs (`~/.claude`, `~/.codex`, `~/.gemini`, `~/.openclaw`) and `.git` run in ephemeral `--tmp-overlay` (`~/.claude.json` is staged read-only into sandbox `$HOME` tmpfs), with `.git/hooks`, config files, and host IPC sockets explicitly masked/read-only.
  - Read-only toolchain binds include `~/.local/bin`, `~/.cargo/bin`, `~/.cargo/registry`, `~/.cargo/git` (never `~/.cargo/credentials.toml`), `~/.rustup`, `~/.nvm`, `~/.local/share/mise`, `~/.local/share/pnpm`, etc.
- **macOS (`sandbox-exec` Seatbelt):**
  - `(deny network*)` allowing **only** exact localhost Nullplane proxy TCP ports and a scoped `0700` sandbox tmpdir AF_UNIX socket.
  - `(deny job-creation)` (blocks `launchctl bootstrap`), default-deny `(deny mach-lookup)` with a minimal 17-entry allowlist (blocks `nsurlsessiond`, `ocspd`, `secd`, `coreservicesd`, `diskarbitrationd`, LaunchServices, AppleEvents, Pasteboard), default-deny `(deny user-preference-read)` / `(deny user-preference-write)`, global `(deny file-link)` and `(deny file-clone)`.
  - Default-deny `$HOME` and `/Volumes` reads, full-path case-insensitive APFS regexes + `/System/Volumes/Data` firmlink aliases, writable-root rename/unlink locks, and RO locks on `~/.claude.json`, `.git/hooks`, and workspace configs.
- **Zero-Data-Loss Workspace Persistence Guard:**
  - Snapshots protected workspace config paths (`.git`, `core.hooksPath`, `.mcp.json`, `.claude`, `.vscode`, `.husky`, `.npmrc`, `.envrc`, `mise.toml`, etc.) before launch and verifies them read-only on exit (`lstat` without following symlinks). Alerts loudly and exits non-zero if tampering is detected — **never automatically deletes or `chmod`s any user file**.
- **Windows:**
  - Native kernel sandboxing (`--sandbox`) is currently Linux & macOS; on Windows, run inside WSL2 (Linux `bwrap`) or a container with `--network=none`.

### Honest Operational Caveats (Read Before Daily Use)

- **Linux `.git` & OAuth Ephemeral Overlay:** Because `.git` and `~/.claude`/`~/.codex`/`~/.gemini` run in `--tmp-overlay` on Linux, **working-tree edits persist**, while `git commit`/`git branch` changes inside `--sandbox` reset on exit (commit from your normal host shell after reviewing the agent's diff). Likewise, if an agent uses single-use rotating OAuth refresh tokens during a multi-hour session, a rotation inside the ephemeral overlay will not write back to the host file — for long unattended sessions, prefer API keys (`ANTHROPIC_API_KEY`, `OPENAI_API_KEY`, `GEMINI_API_KEY`).
- **macOS Claude Code Keychain OAuth:** Because macOS Seatbelt blocks `~/Library/Keychains` and `com.apple.secd` (preventing credential theft from Login Keychain), Claude Code OAuth stored in macOS Keychain cannot be read inside `--sandbox`. Set `ANTHROPIC_API_KEY` when running Claude Code with `--sandbox` on macOS.
- **macOS Agent State Directories:** Unlike Linux `--tmp-overlay`, macOS Seatbelt has no ephemeral copy-on-write filesystem layer, so agent state directories (`~/.claude`, `~/.codex`, `~/.gemini`) are writable on the host with RO overlays protecting hooks, plugins, skills, and config files (`~/.claude.json`, `settings.json`, `config.toml`).
- **Allowed HTTPS Domains & No MITM:** Because Nullplane ships zero MITM CA certificates, traffic inside **allowed** TLS hosts is not payload-inspected. In `--preset vibe` (`github.com`, `api.github.com`, package registries allowed), a compromised prompt with an attacker token could still POST workspace contents or the agent's own API/OAuth token to an allowed host. Use `--preset strict` when you want egress restricted strictly to model API endpoints (`api.anthropic.com`, `api.openai.com`, `generativelanguage.googleapis.com`, `api.x.ai`).
- **Scaffolding / `/init`:** Creating protected workspace config files (`.mcp.json`, `.vscode/tasks.json`, `.claude/*`, `.npmrc`) inside `--sandbox` triggers the read-only persistence alert on exit (Linux) or `EPERM` (macOS). Run project scaffolding from your host shell, then launch the coding agent inside `--sandbox`.

## Built-In Presets

| Preset | Default Mode | Allowed Egress Scope | Database Policy |
| :--- | :--- | :--- | :--- |
| `vibe` *(default)* | `enforce` | Model APIs + OAuth (`api.anthropic.com`, `claude.ai`, `api.openai.com`, `chatgpt.com`, `auth.openai.com`, `generativelanguage.googleapis.com`, `oauth2.googleapis.com`, `cloudcode-pa.googleapis.com`, `cloudaicompanion.googleapis.com`, `api.x.ai`), package registries (`registry.npmjs.org`, `nodejs.org`, `pypi.org`, `crates.io`), GitHub (`github.com`, `api.github.com`), Supabase API — minus 56 blocked telemetry hosts | Blocks destructive DDL, RCE (`COPY PROGRAM`, `INTO OUTFILE`, `DISCARD ALL`), `pg_shadow`, Redis `CONFIG`/`EVAL`/`FLUSHALL` |
| `readonly` | `enforce` | Strict model APIs only (ports `443` only, no port `80`; API-key mode) | Enforces `--readonly` across PostgreSQL, MySQL, and Redis |
| `strict` | `enforce` | Strict model APIs only (ports `443` only, no port `80`; API-key mode); add explicit project hosts via `--allow-host <domain>` | Strict rule profile blocking destructive DDL, RCE, and catalogs |

Inspect the resolved plan without launching the agent:

```sh
nullplane run --dry-run --sandbox --hide-secrets --preset strict --allow-host api.stripe.com -- claude
```

## 3-Tier Threat Model & OS-Level Containment

| Deployment Tier | Protected Threat Classes | Containment Mechanism | Out of Scope Without Next Tier |
| :--- | :--- | :--- | :--- |
| **Tier 1: Rootless Proxy Guardrail** (`nullplane run` + `protect --all`) | Indirect prompt injection, MCP tool rug-pulls, accidental `DROP`/`FLUSHALL`, credential DLP leaks, telemetry, self-tampering (`~/.claude.json`, `~/.nullplane/`) | Loopback proxy env vars, stdio/HTTP MCP wrapping, fail-closed cloud DB check, unconditional MCP self-protection | Actively hostile shell scripts running `env -u HTTPS_PROXY curl` or opening raw TCP sockets directly |
| **Tier 2: Kernel-Enforced Local Sandbox** (`nullplane run --sandbox --hide-secrets`) | Hostile shell bypassing proxy env vars (`env -u HTTPS_PROXY`, raw TCP, IMDS), reading `$HOME`/`.env`/`.ssh`/`.aws`, host Unix socket / D-Bus / Docker / LaunchAgent escapes, `.git/hooks` & `~/.bashrc` persistence | Linux `bwrap` (`--unshare-all --disable-userns`, ephemeral overlays) / macOS Seatbelt (`deny network*`, `deny mach-lookup`, `deny job-creation`), Zero-Data-Loss persistence guard | Host kernel compromise, payload exfiltration through explicitly allowlisted HTTPS APIs (no MITM) |
| **Tier 3: Hard Infrastructure Isolation** (Container / K8s Sidecar / Dedicated VM) | Multi-tenant production agents, zero host-OS sharing, full network segmentation | Kubernetes non-root sidecar ([`deploy/k8s-sidecar.yaml`](../deploy/k8s-sidecar.yaml)) or container `--network=none` + standalone least-privilege DB proxy | Local host root / hypervisor compromise |

### Production Credential Isolation

In staging and production, keep raw database passwords completely outside the agent process environment. Point the agent exclusively at a standalone `nullplane postgres` / `nullplane mysql` / `nullplane redis` loopback or Unix socket endpoint with least-privilege database roles (and `pg_allow_local_roles` for transactional `SET LOCAL ROLE` RLS).
