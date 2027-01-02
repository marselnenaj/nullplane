<div align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="docs/assets/nullplane-mark-dark.svg">
    <source media="(prefers-color-scheme: light)" srcset="docs/assets/nullplane-mark-light.svg">
    <img alt="Nullplane" src="docs/assets/nullplane-mark-dark.svg" width="44" height="44">
  </picture>

  <h1>Nullplane</h1>

  <p>
    <strong>The local firewall for AI agents.</strong><br>
    Hard local rules across 7 protocols in <code>8.4 - 12.9 µs</code> live DB/Redis proxy overhead (<code>0.15 - 70.7 µs</code> in-process P50). Zero external crates, <code>#![forbid(unsafe_code)]</code>, zero cloud egress, Apache-2.0.
  </p>

  <p>
    <a href="https://nullplane.dev">Website</a> ·
    <a href="https://nullplane.dev/docs.html">Docs</a> ·
    <a href="docs/SAFE_YOLO.md">Safe YOLO</a> ·
    <a href="docs/ARCHITECTURE.md">Architecture</a> ·
    <a href="desktop/README.md">Desktop App</a> ·
    <a href="SECURITY.md">Security</a>
  </p>
</div>

---

Prompts can be jailbroken, and MCP-only wrappers go blind the moment a coding agent opens bash and runs `psql`, `mysql`, `redis-cli`, or `curl` directly. Nullplane runs locally on `127.0.0.1` as a single `4.2 MiB` Rust stdlib binary with zero custom encryption and blocks unauthorized tool calls, SQL/Redis abuse, leaked credentials, and HTTPS domain fronting before bytes leave localhost.

<div align="center">
  <img src="docs/assets/readme-architecture.png" alt="Nullplane local architecture across 7 protocols" width="100%">
</div>

---

## Install & 2-Second Offline Demo

- **Windows Desktop + CLI:** Download `Nullplane-Setup-0.9.2-x64.exe` from [GitHub Releases](https://github.com/marselnenaj/nullplane/releases/latest) (per-user installer, no admin UAC)
- **macOS Desktop + CLI (Apple Silicon):** Download `Nullplane-0.9.2-arm64.dmg` from [GitHub Releases](https://github.com/marselnenaj/nullplane/releases/latest)

```sh
# macOS & Linux CLI (SHA-256 verified)
curl -fsSL https://nullplane.dev/install.sh | sh

# Homebrew / Cargo / zero-dep npx / offline source build (0 external crates)
brew install marselnenaj/tap/nullplane
cargo install nullplane
npx -y nullplane scan
cargo build --release --offline

# Live 4-protocol attack containment proof in 3 ms (100% offline, 127.0.0.1, 0 B leaked)
nullplane demo
```

<details>
<summary>Windows PowerShell CLI alternative</summary>

```powershell
irm https://nullplane.dev/install.ps1 | iex
```

</details>

---

## Quickstart

### 1. Run any coding agent in Safe YOLO Mode (`nullplane run`)

Wraps Claude Code, Codex CLI, OpenClaw, or Gemini CLI with automatic HTTPS TLS-SNI egress allowlists and local database interception (failing closed on cloud TLS DB URLs unless `--allow-unproxied-db` or `--no-db` is set):

```sh
nullplane run -- claude
nullplane run --sandbox -- claude        # kernel-enforced Linux bwrap / macOS Seatbelt + ephemeral overlays + 56 blocked AI telemetry hosts + zero-data-loss guard
nullplane run --hide-secrets -- claude   # OS-cloaks .env/.env.* & ~/.ssh/~/.aws (keeps .env.example readable)
nullplane run --preset strict --allow-host api.stripe.com -- claude
```

### 2. Audit & protect all local MCP configs (`scan` · `protect --all`)

```sh
# 3-second offline exposure audit (Claude Code, Claude Desktop, Codex, OpenClaw, Grok, VS Code, Antigravity)
nullplane scan

# Wrap all unwrapped local stdio MCP servers across all clients (automatic 0600 .bak backup)
nullplane protect --all
nullplane protect --all --mode shadow --exclude local-notes-mcp   # non-blocking Shadow Mode check

# Escape hatches: unwrap a single server, restore latest backup, or allow a host/tool/table
nullplane unprotect claude-code --server local-notes-mcp
nullplane unprotect codex --restore
nullplane allow host api.stripe.com
```

> [!NOTE]
> **Threat Model & `--sandbox`:** Without `--sandbox`, `nullplane run` / `protect --all` provides rootless defense against prompt-injected agents, tool rug-pulls, secret leaks, and self-tampering (`~/.claude.json`, `~/.nullplane/`). Add **`--sandbox`** for kernel-enforced containment on Linux (`bwrap` `--unshare-all --disable-userns`, default-deny `$HOME`, ephemeral `.git` & agent state overlays) and macOS (`sandbox-exec` default-deny network, Mach IPC, `$HOME` reads, and `launchctl`), blocking raw TCP/IMDS bypasses and host persistence with zero auto-deletion of user files. Because Nullplane ships zero MITM CA certificates, payload bodies inside allowed HTTPS APIs are not inspected (use `--preset strict` to restrict egress to model APIs only). See [`docs/SAFE_YOLO.md`](docs/SAFE_YOLO.md) and [`deploy/k8s-sidecar.yaml`](deploy/k8s-sidecar.yaml) for full OS caveats and container/sidecar deployment.

<details>
<summary>GitHub Actions PR Gate (SARIF 2.1.0), Kubernetes Sidecar & standalone Shadow -> Enforce</summary>

```yaml
- name: Scan MCP & AI Agent Configs
  uses: marselnenaj/nullplane@v0.9.2
  with:
    path: '.'
    fail-on: 'high'
    sarif-output: 'nullplane.sarif'
```

```sh
# Standalone PostgreSQL & HTTPS egress proxies (zero MITM CA certificates)
nullplane postgres --bind 127.0.0.1:5433 --upstream 127.0.0.1:5432 --policy examples/policy.conf --mode shadow
nullplane egress --listen 127.0.0.1:8443 --policy examples/policy.conf --mode enforce --audit-log egress.jsonl
nullplane verify-audit egress.jsonl
```

</details>

---

## Desktop Companion

Native C++20/Qt6 menubar & system tray app (`0 B` cloud egress, fail-closed QML network blocker) with 1-click **Protect All AI Agents**, `Balanced | Read-Only | Strict` modes, 1-click **Test Shield** (`3 ms` offline attack check), background MCP Autopilot, and live SHA-256 Flight Recorder with `+ Allow` exception controls. Source lives in [`desktop/`](desktop/README.md).

<div align="center">
  <img src="docs/assets/readme-desktop-showcase.png" alt="Nullplane Desktop native Qt6 companion" width="100%">
</div>

---

## 7 Protocols & Reproducible Benchmarks

Measured locally on Linux x86_64 (`--release`, `0` external crates, `#![forbid(unsafe_code)]`): **Tier 1** exercises the full parser + policy + DLP pipeline over a 4-payload heterogeneous corpus (128 B to 4 KiB benign + adversarial, `N = 10,000`). **Tier 2** measures real `127.0.0.1` `TCP_NODELAY` loopback overhead (`proxy_P50 - direct_P50`, `N = 500`, persistent sessions for DB/Redis and fresh TCP handshakes for HTTP/MCP/A2A/PQ-TLS-SNI).

| Protocol | Command | Key Protections | Tier-1 In-Process P50 | Tier-2 Live TCP Added P50 | Live TCP Req/s |
| :--- | :--- | :--- | ---: | ---: | ---: |
| **MCP (stdio & HTTP)** | `mcp-wrap` / `mcp` | SHA-256 rug-pull pin (`-32003`), self-protection, CaMeL, DLP | `8.10 µs` | `192.3 µs` *(new TCP)* | `4,790/s` |
| **PostgreSQL v3.0** | `postgres` | Native SQL AST, `pg_shadow`/`COPY PROGRAM` (`42501`), RLS, DataRow DLP | `21.46 µs` | `12.9 µs` *(pooled)* | `38,867/s` |
| **MySQL / MariaDB** | `mysql` | `LOCAL INFILE`/`INTO OUTFILE` (`42000`), cross-DB allowlists, Binary DLP | `5.83 µs` | `8.4 µs` *(pooled)* | `38,397/s` |
| **Redis / Valkey** | `redis` | RESP2/3 `CONFIG`/`EVAL`/`FLUSHALL` (`-NOPERM`), key prefixes, bi-DLP | `0.63 µs` | `8.5 µs` *(pooled)* | `42,261/s` |
| **HTTP / Envoy** | `proxy` / `envoy` | RFC 9112 smuggling rejection, 2-4 KiB WAF + stream DLP, PROXYv2 | `70.72 µs` | `148.6 µs` *(new TCP)* | `6,029/s` |
| **Google A2A** | `a2a-proxy` | Agent Card SHA-256 TOFU, outbound/B64 SSRF & DLP, CaMeL context | `17.34 µs` | `166.4 µs` *(new TCP)* | `5,451/s` |
| **HTTPS / TLS-SNI** | `egress` | 1.9 KB PQ ClientHello SNI match, ECH block, resolve-once pinned-IP SSRF | `0.15 µs` | `103.0 µs` *(new TCP+PQ)* | `8,508/s` |

Verified in CI (`v0.9.2`): **356+ Rust tests** (`335` unit + `4` FIPS 180-4 / PROXYv2 offload / PQ-SNI conformance + `16` live 7-protocol TCP/stdio torture suites + live Linux `bwrap` kernel escape suite [`tests/sandbox_linux.rs`](tests/sandbox_linux.rs) + live Apple Silicon macOS Seatbelt escape test), **10 npm** wrapper tests, **7 Kani bounded proofs** (HTTP/1.1 smuggling, TLS `ClientHello` SNI & PROXYv2 in [`src/proofs.rs`](src/proofs.rs)), **18,000+ fuzzed inputs/run**, and **5,928+ PostgreSQL 16 soak queries (`0 FP`)**.

```sh
# Reproduce Tier-1 (in-process 4-payload corpus) and Tier-2 (live 127.0.0.1 TCP direct vs proxy)
cargo test --release --offline --lib bench_protocol_latency -- --ignored --nocapture
cargo test --release --offline --test benchmark_e2e_suite -- --ignored --nocapture

# Reproduce the 4-protocol live attack demo or full indirect prompt injection hijack script
./target/release/nullplane demo
bash scripts/demo-hijack.sh --bin ./target/release/nullplane
```

---

## Security, Signing & License

- **Zero External Crates & Safe Rust:** `0` third-party sources in [`Cargo.lock`](Cargo.lock), `#![forbid(unsafe_code)]`, audited by `scripts/check-licenses.sh`.
- **Apache-2.0 Open Source:** Nullplane CLI, all 7 protocol parsers, CaMeL taint engine, SHA-256 audit ledger, and the Qt6 Desktop companion source are open source under [Apache-2.0](LICENSE).
- **Zero Custom Encryption & External TLS Offload:** Nullplane ships **zero lines of custom encryption, TLS, AEAD, or asymmetric cryptography** — only keyless NIST FIPS 180-4 `SHA-256` / `SHA-512` hashing ([`src/hash.rs`](src/hash.rs)) for tamper-evident audit chains, MCP/A2A schema pinning, and SBOM integrity. Bind Nullplane on loopback/WireGuard, or terminate external/FIPS 140-3 TLS 1.3 & mTLS at Envoy, Caddy, Nginx, or HAProxy with `--tls-offload` (`PROXY Protocol v2` over a `0600` Unix domain socket, [`src/transport.rs`](src/transport.rs)).
- **Code Signing & Vulnerabilities:** Release Apple Silicon `.dmg` builds support Apple Developer ID signing & notarization; Windows `.exe` builds follow [`docs/CODE_SIGNING_POLICY.md`](docs/CODE_SIGNING_POLICY.md) (reproducible GitHub Actions builds with Sigstore provenance attestations and SignPath Foundation open-source signing preparation). Vulnerability disclosure & security policy: [`SECURITY.md`](SECURITY.md).
- **License & Notices:** Core source is licensed under [Apache-2.0](LICENSE). The desktop companion dynamically links Qt 6 (`GNU LGPLv3`) and bundles `Geist`, `Geist Mono`, and `Nullplane Display` (`SIL OFL 1.1`). See [`NOTICE`](NOTICE), [`THIRD_PARTY_NOTICES.md`](THIRD_PARTY_NOTICES.md), [`TRADEMARKS.md`](TRADEMARKS.md), [`CLA.md`](CLA.md), and [`CONTRIBUTING.md`](CONTRIBUTING.md).
