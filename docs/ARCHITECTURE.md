# Nullplane Architecture & Verification

Nullplane is a single `~4.2 MiB` zero-dependency Rust binary (`#![forbid(unsafe_code)]`, `0` external crates in `Cargo.lock`, `0` lines of custom encryption) that sits locally on `127.0.0.1` or a `0600` Unix domain socket between AI agents and local/remote infrastructure — with optional OS kernel isolation (`nullplane run --sandbox` via Linux `bwrap` / macOS Seatbelt).

## High-Level Data Flow

![Nullplane Local Architecture](assets/readme-architecture.png)

## Core Security Invariants

1. **Zero Supply-Chain Footprint:** `Cargo.lock` contains zero external crate sources (enforced in CI by `deny.toml` and `scripts/check-licenses.sh`). Builds compile 100% offline with `cargo build --release --offline`.
2. **Memory Safety Without Escape Hatches:** `#![forbid(unsafe_code)]` across library, binary, and integration tests, enforced with `RUSTFLAGS="-D warnings -F unsafe-code"`.
3. **Fail-Closed Protocol Parsing:**
   - **MCP (`src/mcp.rs`, `src/mcp_wrap.rs`):** Enforces unconditional MCP self-protection (blocking writes/exec teardown against `~/.nullplane/` and agent MCP configs even under `--allow-write`), shared SHA-256 `tools/list` schema pinning across stdio & HTTP (`-32003` on rug pull), CaMeL taint provenance (`SECRET_STORE` -> `Exec`, `EXTERNAL_API` -> `NetworkEgress`), hidden Unicode Tag blocking, and bidirectional DLP.
   - **PostgreSQL v3.0 (`src/postgres.rs`):** Native SQL lexer/AST parser covering Simple and Extended Query protocols (`Flush`/`Sync`/Portal FSM, `GSSENCRequest -> 'N'`), blocking `COPY PROGRAM`, `pg_shadow`, `DISCARD ALL`, `SET ROLE` / `RESET ROLE`, CTE/TVF table escapes, and 16 KiB rolling DataRow DLP, while supporting opt-in transactional `SET LOCAL ROLE <allowlisted>` via `pg_allow_local_roles` for Row-Level Security (hard-denying cloud admin roles).
   - **MySQL / MariaDB v10 (`src/mysql.rs`):** Blocks `LOCAL INFILE`, `INTO OUTFILE`, `LOAD_FILE`, `ROLES_GRAPHML`, `ENGINE=CONNECT/FEDERATED`, multi-statement DDL, `ANSI_QUOTES`, and `JOIN..USING` bypasses; strips `CLIENT_LOCAL_FILES`; enforces cross-DB `mysql_allow_databases`; runs 16 KiB rolling DLP on both Text and Binary ResultSets.
   - **Redis / Valkey RESP2/3 (`src/redis.rs`):** Blocks `FLUSHALL`, `CONFIG`, `EVAL`, `MODULE`, `SLAVEOF` (`-NOPERM`), closes connections immediately on pipelined `MULTI`/`WATCH` blocks, parses RESP3 streamed strings/aggregates (`$?`/`*?`/`%?`/`~?`), enforces key-prefix & ACL user allowlists, and runs 32 KiB overlapping bidirectional DLP with binary-blob safety.
   - **HTTP / Envoy `ext_authz` (`src/server.rs`, `src/proxy_v2.rs`, `deploy/envoy.yaml`):** Strict RFC 9112 smuggling rejection (bare CR/LF, obs-fold, abs-form targets, duplicate `Host`/`Content-Length`, `CL+TE`, 64 KiB/128 header `431` cap), raw binary multipart bodies, `HEAD`/`103`/`Expect: 100-continue`/keep-alive compliance, streaming SSE/JSON DLP, and `--tls-offload` via PROXY Protocol v2 over `0600` Unix domain sockets.
   - **Google A2A (`src/a2a.rs`):** Per-path Agent Card SHA-256 TOFU pinning, outbound task & Base64 `file.bytes` SSRF/DLP, real-time chunked SSE rolling DLP, RFC 9421 header forwarding, A2A v0.2/v0.3 parity, and CaMeL `contextId` taint isolation across agent hops.
   - **HTTPS CONNECT / TLS-SNI (`src/egress.rs`, `deploy/k8s-sidecar.yaml`):** Pre-DNS enforce short-circuit, resolve-once pinned-IP dialing blocking IPv4/IPv6 SSRF/IMDS/Azure WireServer `168.63.129.16`/NAT64/Teredo/SRv6/6to4/ULA, 64-record / 16.7 KiB PQ `X25519MLKEM768` fragmented TLS `ClientHello` SNI == `CONNECT` anti-domain-fronting, Happy-Eyeballs dialing, active-stream-safe relay, and default RFC 9849 ECH (`0xfe0d`) blocking with TLS fatal alerts and zero MITM CA certificates.
4. **Tamper-Evident Local Receipts (`src/audit.rs`):** Every verdict appends a SHA-256 hash-chained JSONL receipt verifiable offline via `nullplane verify-audit`.

## Verification Suite (`v0.9.2`)

| Verification Layer | Ground Truth | Command |
| :--- | :--- | :--- |
| Automated Rust Tests | **356 passed** (`335` lib unit + `4` FIPS 180-4 / PROXYv2 offload / PQ-SNI conformance + `16` live 7-protocol TCP/stdio torture suites + live Linux `bwrap` kernel escape suite [`tests/sandbox_linux.rs`](../tests/sandbox_linux.rs) + live Apple Silicon macOS Seatbelt escape test in CI) | `cargo test --offline -j 4` |
| Bounded Formal Proofs | **7 Kani bounded proofs** covering HTTP/1.1 smuggling (`5`), HTTPS TLS `ClientHello` SNI (`1`) & PROXYv2 `--tls-offload` (`1`) in [`src/proofs.rs`](../src/proofs.rs) | `cargo kani` |
| Deterministic Fuzzing | **18,000+ fuzzed inputs/run** in [`src/fuzz_tests.rs`](../src/fuzz_tests.rs) | `cargo test --release --offline fuzz` |
| Tier-1 In-Process Corpus Benchmark | **0.15 - 70.72 µs P50** (4-payload heterogeneous 128 B-4 KiB corpus, `N=10,000` each) | `cargo test --release --offline --lib bench_protocol_latency -- --ignored --nocapture` |
| Tier-2 Live Loopback TCP Benchmark | **8.4 - 12.9 µs** pooled DB/Redis added P50 (`38k-42k req/s`); **103.0 - 192.3 µs** new-TCP HTTP/MCP/A2A/PQ-TLS-SNI (`N=500`) | `cargo test --release --offline --test benchmark_e2e_suite -- --ignored --nocapture` |
| Clean-Room & Safety Gate | `0` crates, `0` unsafe constructs, `0` custom encryption, `0` warnings (`~1.1 MiB` `.crate`) | `bash scripts/check-licenses.sh` |
| Live Offline Attack Proofs | 4/4 blocked in `3.0 ms` (`nullplane demo`) + Grade F -> CaMeL Block -> `verify-audit` Valid -> Grade A | `./target/release/nullplane demo && bash scripts/demo-hijack.sh` |

## Zero Custom Encryption, External TLS Offload & Signing

Nullplane deliberately ships **zero custom encryption, TLS, AEAD, or asymmetric cryptography** — its only cryptographic primitives are keyless NIST FIPS 180-4 `SHA-256` and `SHA-512` hashing ([`src/hash.rs`](../src/hash.rs)) for tamper-evident audit chains, MCP/A2A schema pinning, and CycloneDX/SPDX SBOM integrity. Removed built-in TLS and keygen flags fail closed with explicit offload guidance.

For internet-facing deployments, mutual TLS, or FIPS 140-3 validated cryptography, bind Nullplane on loopback/WireGuard or terminate external TLS on Envoy, Caddy, Nginx, or HAProxy using `--tls-offload` (`PROXY Protocol v2` over a `0600` Unix socket, [`src/transport.rs`](../src/transport.rs)). Release artifact signing, Sigstore `cosign` / `gh attestation` provenance, and binary verification are documented in [`docs/CODE_SIGNING_POLICY.md`](CODE_SIGNING_POLICY.md).
