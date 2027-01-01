# Security Policy & Coordinated Vulnerability Disclosure (`Nullplane`)

**Nullplane** treats security vulnerabilities in its protocol parsers, HTTPS CONNECT / TLS-SNI egress proxy, CaMeL information-flow engine, keyless SHA-256/SHA-512 hashing, PROXY Protocol v2 `--tls-offload` transport boundary, audit hash-chaining, and release tooling with highest priority. This policy defines Coordinated Vulnerability Disclosure (CVD) for Nullplane.

---

## 1. Reporting a Vulnerability Privately

**Do not disclose security vulnerabilities in public GitHub Issues, Discussions, or Pull Requests.**

Report vulnerabilities privately through either channel:

1. **GitHub Private Vulnerability Reporting (Preferred):**
   https://github.com/marselnenaj/nullplane/security/advisories/new
2. **Direct Security Contact Email:**
   [security@nullplane.dev](mailto:security@nullplane.dev)

Please include:
- Affected component (`src/mcp.rs`, `src/postgres.rs`, `src/mysql.rs`, `src/redis.rs`, `src/egress.rs`, `src/camel.rs`, `src/server.rs`, `src/a2a.rs`, `src/hash.rs`, `src/transport.rs`, `src/proxy_v2.rs`, `src/scan.rs`, `deploy/install.sh`, `action.yml`, `Dockerfile`, etc.) and release tag / commit SHA.
- Reproduction steps, minimal proof-of-concept payload, or failing test case.
- Expected fail-closed behavior vs. observed behavior and estimated impact.

---

## 2. Voluntary CVD Response Targets

| Milestone | Best-Effort Target |
| :--- | :--- |
| **Critical Vulnerability Acknowledgment** | Within **24 hours** (`<= 24h`) |
| **Standard Receipt Acknowledgment** | Within **48 hours** (`<= 48h`) |
| **Initial Triage & Severity Classification (CVSS v3.1 / v4.0)** | Within **5 business days** |
| **Critical / Actively Exploited Fix or Mitigation Advisory** | Priority hotfix targeted within **7 days** (or immediate mitigation guidance) |
| **High-Severity Fix Target** | Within **30 days** |
| **Medium / Low-Severity Fix Target** | Next scheduled release (target **<= 90 days**) |
| **Coordinated Public Disclosure** | Upon patch availability, or default **90 days** after report unless mutually extended |

For confirmed severe vulnerabilities affecting released Nullplane binaries, maintainers publish a GitHub Security Advisory (GHSA), request a CVE identifier, and ship updated SHA-256 checksums and CycloneDX 1.6 / SPDX 2.3 SBOMs.

---

## 3. Supported Versions & Security Scope

| Version | Security Support Status |
| :--- | :--- |
| `0.9.x` (current release line) | Actively supported with security fixes |
| `< 0.9.0` | Unsupported - upgrade to the latest `0.9.x` release |

**In-Scope Attack Surface:**
- Protocol parsers and fail-closed enforcement for MCP HTTP/SSE, `mcp-wrap` / `mcp-stdio`, PostgreSQL v3.0, MySQL v10, Redis RESP2/3, HTTP/1.1 reverse proxy, Envoy `ext_authz`, Google A2A proxy, and HTTPS CONNECT / TLS-SNI forward egress (`nullplane egress`).
- CaMeL information-flow provenance isolation, cross-turn secret taint tracking, `scan` (including `--html` / `--sarif` XSS/redaction/symlink safety), `console`, and offline `verify-audit` hash-chain verification.
- Keyless NIST FIPS 180-4 `SHA-256` / `SHA-512` integrity hashing (`src/hash.rs`) and PROXY Protocol v2 `--tls-offload` identity parsing (`src/proxy_v2.rs`, `src/transport.rs`).
- `deploy/install.sh`, `action.yml`, `Dockerfile`, and release CI/SBOM integrity.

**Out of Scope:**
- Attacks requiring local root/host-kernel compromise.
- Volumetric network DDoS beyond configured `--max-conns` / OS firewall limits.
- Misconfigurations explicitly disabling enforcement (e.g., `--mode shadow` or `--camel-mode off`).

---

## 4. Cryptography & Production TLS Notice

- **Zero Custom Encryption Boundary:** Nullplane `v0.9.0` contains **zero lines of custom encryption, TLS, AEAD, or asymmetric cryptography**. Its only cryptographic primitives are keyless NIST FIPS 180-4 `SHA-256` and `SHA-512` (`src/hash.rs`) used for tamper-evident audit chains, MCP/A2A schema pinning, and SBOM hashing. All external TLS 1.3, mTLS, and FIPS 140-3 transport termination is delegated to battle-tested, independently audited terminators (Envoy, Caddy, Nginx, HAProxy) via `--tls-offload` (PROXY Protocol v2 over a `0600` Unix domain socket) or OS-level WireGuard/loopback isolation. Removed built-in TLS/keygen CLI flags fail closed with explicit offload guidance.
- **No Warranty:** Nullplane is provided "AS IS" without warranty under [`LICENSE`](LICENSE) (`Apache-2.0`, Sections 7-8).

---

## 5. Open-Source Distribution Scope & Supply-Chain Artifacts

Nullplane `v0.9.0` is distributed strictly as free, non-commercial open-source software under [`LICENSE`](LICENSE) (`Apache-2.0`), outside commercial activity (EU Cyber Resilience Act Recital 18 / Article 2(1) non-commercial open-source scope). Every tagged release includes reproducible CycloneDX 1.6 and SPDX 2.3 SBOMs (`nullplane sbom`), canonical `SHA256SUMS`, and Sigstore / GitHub Actions build provenance attestations (`gh attestation verify`).

---

## 6. Safe Harbor

Good-faith security researchers conducting testing strictly on their own local instances, avoiding access to third-party data or service disruption, and reporting findings privately via the channels above will not face legal action from Nullplane maintainers.
