# Security Policy & Coordinated Vulnerability Disclosure (`Nullplane`)

**Nullplane** treats security vulnerabilities in its protocol parsers, HTTPS CONNECT / TLS-SNI egress proxy, CaMeL information-flow engine, keyless SHA-256/SHA-512 hashing, PROXY Protocol v2 `--tls-offload` transport boundary, audit hash-chaining, and release tooling with highest priority. This policy defines Coordinated Vulnerability Disclosure (CVD) aligned with **EU Cyber Resilience Act (CRA) Article 14** practices.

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

## 2. Voluntary CVD Response Targets (Non-Binding in Stage 1)

| Milestone | Best-Effort Target |
| :--- | :--- |
| **Critical Vulnerability Acknowledgment** | Within **24 hours** (`<= 24h`) |
| **Standard Receipt Acknowledgment** | Within **48 hours** (`<= 48h`) |
| **Initial Triage & Severity Classification (CVSS v3.1 / v4.0)** | Within **5 business days** |
| **Critical / Actively Exploited Fix or Mitigation Advisory** | Priority hotfix targeted within **7 days** (or immediate mitigation guidance) |
| **High-Severity Fix Target** | Within **30 days** |
| **Medium / Low-Severity Fix Target** | Next scheduled release (target **<= 90 days**) |
| **Coordinated Public Disclosure** | Upon patch availability, or default **90 days** after report unless mutually extended |

For confirmed severe vulnerabilities affecting released Nullplane binaries, maintainers publish a GitHub Security Advisory (GHSA), request a CVE identifier, and ship updated SHA-256 checksums and CycloneDX 1.6 / SPDX 2.3 SBOMs. Once Stage 2 commercial EU market placement begins, actively exploited vulnerabilities bypass the standard 5-business-day triage window above and immediately activate the 24/7 24-hour CRA Article 14 ENISA SRP / CERT.at Early Warning clock (see Section 5).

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
- **No Warranty:** Nullplane Open Core is provided "AS IS" without warranty under [`LICENSE`](LICENSE) (`Apache-2.0`, Sections 7-8).

---

## 5. EU Cyber Resilience Act (CRA) Scope, Stage 1 vs. Stage 2 & Article 14 Reporting

### Stage 1 (Current `v0.9.0`) vs. Stage 2 (Commercial EU Market Placement)

- **Stage 1 (`v0.9.0`, Non-Commercial Open-Source Software):** `v0.9.0` is distributed strictly as non-commercial Apache-2.0 open-source software outside commercial activity, falling under the **CRA Recital 18 / Article 2(1)** open-source scope. Voluntary CVD handling follows Section 2 above, and every tagged release ships reproducible CycloneDX 1.6 and SPDX 2.3 SBOMs (`nullplane sbom`).
- **Stage 2 (Commercial EU Market Placement):** Statutory **CRA Article 14** commercial reporting obligations (in force since **11 September 2026**) activate immediately upon Stage 2 commercial EU market placement (including commercial `Desktop Pro`, `Teams`, `Compliance`, or `Nullplane OS` distributions). Upon Stage 2 activation, any actively exploited vulnerability or severe security incident **bypasses the standard 5-business-day triage window** in Section 2 and immediately starts the **24/7 24-hour ENISA Single Reporting Platform (SRP) / CERT.at Early Warning** clock, together with **CRA Article 14(8)** affected-user notification without undue delay.

### Statutory CRA Article 14 Reporting Schedule (Active Immediately on Stage 2 Commercial Placement)

| Statutory Milestone (CRA Art. 14) | Deadline | Reporting Channel |
| :--- | :--- | :--- |
| **Early Warning (Actively Exploited Vulnerability or Severe Incident)** | Within **24 hours (24/7, bypasses 5-business-day triage)** of becoming aware | **ENISA Single Reporting Platform (SRP)** & Austrian designated CSIRT (**CERT.at**) |
| **Vulnerability / Incident Notification** | Within **72 hours** of becoming aware | **ENISA SRP** & **CERT.at** (initial severity, exploitation scope, and user mitigation guidance) |
| **Affected-User Notification (CRA Art. 14(8))** | Without undue delay after becoming aware | Direct customer advisory, GHSA, and release security notice (risk impact and corrective or mitigating measures) |
| **Final Report (Actively Exploited Vulnerability)** | Within **14 days** after a corrective or mitigating measure becomes available | **ENISA SRP** & **CERT.at** (root cause, affected versions, patch SHA-256 & SBOM, remediation) |
| **Final Report (Severe Security Incident)** | Within **1 month** after the 72-hour notification | **ENISA SRP** & **CERT.at** |

### CRA Annex III Class II Classification & Article 32(5) FOSS Self-Assessment Path

- **CRA Annex III Class II Classification (Full Applicability: December 11, 2027):** Standalone network security and firewall products fall under **CRA Annex III Class II (point 2: firewalls, intrusion detection and prevention systems; and point 1 for Wave 2 hypervisors/container runtime systems)**, with full conformity assessment, vulnerability-handling, and technical documentation obligations taking full effect on **December 11, 2027** (following Article 14 reporting obligations active since **11 September 2026**).
- **CRA Article 32(5) FOSS Self-Assessment Path:** For commercialized Apache-2.0 free and open-source software distributions of Annex III important products, **CRA Article 32(5)** permits conformity assessment via **Module A (internal production control, Annex VIII)** without mandatory third-party notified-body examination, provided the manufacturer makes the complete **Article 31 / Annex VII Technical Documentation** publicly available alongside the source code. Nullplane structures its public repository, deterministic build provenance, CycloneDX 1.6 / SPDX 2.3 SBOMs (`nullplane sbom`), security architecture documentation, and test suites to support this public Article 31 / Annex VII Technical Documentation package for Stage 2 commercial distributions.

---

## 6. Safe Harbor

Good-faith security researchers conducting testing strictly on their own local instances, avoiding access to third-party data or service disruption, and reporting findings privately via the channels above will not face legal action from Nullplane maintainers.
