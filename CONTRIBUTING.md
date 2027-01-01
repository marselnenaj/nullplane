# Contributing to Nullplane

Thank you for contributing to **Nullplane** (deterministic local Agent Egress Firewall for AI agents).

---

## 1. Apache-2.0 License & Contributor License Agreement (CLA)

Nullplane Open Core is licensed under the **Apache License, Version 2.0 (`Apache-2.0`)** - see [`LICENSE`](LICENSE).

To maintain a clean, auditable chain of title across Apache-2.0 open-source releases and commercial team/enterprise editions, contributions submitted to this repository are governed by [`CLA.md`](CLA.md) (`Nullplane-CLA-v1`):

- Contributors retain full copyright in their Contributions.
- Contributors grant the project maintainer a perpetual, worldwide, non-exclusive, royalty-free copyright and patent license under both `Apache-2.0` and commercial license terms.
- Contributions are provided "AS IS" without warranty.

If you prefer not to agree to [`CLA.md`](CLA.md), please do not open a Pull Request against this repository (you remain free to fork and redistribute Nullplane under [`LICENSE`](LICENSE) `Apache-2.0`).

### Pull Request Sign-Off (`Signed-off-by:` & `CLA-Accepted:`)

Include both sign-off trailers in your **pull request description** (verified automatically by CI; also sign off commits with `git commit -s`):

```text
Signed-off-by: Your Name <you@example.com>
CLA-Accepted: Nullplane-CLA-v1
```

---

## 2. Clean-Room Engineering Invariants (Mandatory CI Gates)

All Pull Requests must preserve Nullplane's core invariants:

1. **Zero Third-Party Rust Crates (`Cargo.lock`):**
   `src/`, `tests/`, `Cargo.toml`, and `Cargo.lock` must contain **0 external dependencies** from `crates.io`, Git, or external registries. Only the Rust standard library (`std`) is permitted.
2. **Compiler-Enforced `#![forbid(unsafe_code)]`:**
   Zero `unsafe` blocks, `unsafe fn`, `unsafe extern`, or Rust 2024 `#[unsafe(...)]` attributes anywhere in `src/` or `tests/`.
3. **Zero Hand-Rolled Encryption / TLS:**
   Nullplane intentionally keeps strictly keyless NIST FIPS 180-4 `SHA-256`/`SHA-512` hashing (`src/hash.rs`) and delegates external or FIPS 140-3 TLS termination to audited proxies (`--tls-offload` PROXYv2) or WireGuard. Do not introduce custom TLS, AEAD, or asymmetric cryptography.
4. **Fail-Closed Parsers & No Panics on Untrusted Network Input:**
   All protocol parsers (MCP JSON-RPC/SSE, PostgreSQL v3.0, MySQL v10, Redis RESP2/3, HTTP/1.1, Google A2A, HTTPS CONNECT / PQ TLS ClientHello SNI & ECH, PROXY Protocol v2) must reject malformed, truncated, smuggling, or ambiguous inputs fail-closed without panicking, integer overflow, or unbounded allocation.

---

## 3. Pre-Submission Verification Checklist

Run the offline verification suite before opening a Pull Request:

```bash
# 1. Clean-room license, zero-crate, and zero-unsafe audit gate
bash scripts/check-licenses.sh

# 2. Full offline Rust test suite (bounded parallelism)
cargo test --offline -j 4

# 3. Release build & end-to-end hijack demo
cargo build --release --offline -j 4
bash scripts/demo-hijack.sh

# 4. POSIX installer syntax & dry-run check
sh -n deploy/install.sh
bash -n deploy/install.sh
sh deploy/install.sh --dry-run
```

---

## 4. Reporting Security Vulnerabilities

Do **not** open a public Pull Request or Issue for undisclosed security vulnerabilities. Follow [`SECURITY.md`](SECURITY.md) to report privately via GitHub Private Vulnerability Reporting or [security@nullplane.dev](mailto:security@nullplane.dev).
