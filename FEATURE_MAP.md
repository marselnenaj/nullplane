# Nullplane - Executable Feature Map (`v0.9.2`)

Single concise map of every protocol, CLI surface, security invariant, and its exact verification command.

## Core Invariants (Fail-Closed)
- **Zero External Crates:** `0` third-party sources in [Cargo.lock](Cargo.lock) (`grep -Eq '^[[:space:]]*source[[:space:]]*=' Cargo.lock` must exit `1`).
- **100% Safe Rust:** `#![forbid(unsafe_code)]` across every module (`bash scripts/check-licenses.sh`).
- **Zero Hand-Rolled Encryption / TLS:** Zero custom encryption, TLS, AEAD, or asymmetric crypto inside the binary — strictly keyless NIST FIPS 180-4 `SHA-256`/`SHA-512` ([src/hash.rs](src/hash.rs)) and loopback/WireGuard or external audited TLS termination via `--tls-offload` PROXYv2 ([src/transport.rs](src/transport.rs)).
- **Deterministic Offline Build & Crate Gate:** `< 1.5 MiB` (`1,572,864` B) `.crate` tarball via `cargo package --offline --locked -j 4`, `~4.2 MiB` pure safe Rust stdlib release binary.
- **Dual Debug + Release O(N) Enforcement:** `cargo test --offline -j 4 && cargo test --release --offline -j 4` (**`356`** automated Rust tests: `335` lib unit + `4` FIPS 180-4 / PROXYv2 offload / PQ-SNI conformance + `16` live 7-protocol TCP/stdio torture suites + `1` live Linux `bwrap` kernel escape suite [tests/sandbox_linux.rs](tests/sandbox_linux.rs); plus live Apple Silicon macOS Seatbelt test, `10` npm wrapper tests, and `2` ignored release benchmarks).

## 7 Protected Protocols & Subcommands

| # | Protocol | CLI Command | Source | Core Invariants | Done-Check |
| :-: | :--- | :--- | :--- | :--- | :--- |
| 01 | **MCP (stdio & HTTP/SSE)** | `nullplane mcp-wrap`, `nullplane mcp` | [src/mcp_wrap.rs](src/mcp_wrap.rs), [src/mcp.rs](src/mcp.rs), [src/camel.rs](src/camel.rs) | Unconditional MCP self-protection (`~/.claude.json`, `~/.nullplane/`), shared SHA-256 tool rug-pull pin (`-32003`), CaMeL provenance (`SECRET_STORE`/`EXTERNAL_API`), `--readonly`, Unicode Tag block, bidirectional DLP | `cargo test --offline -j 4 mcp` |
| 02 | **PostgreSQL v3.0** | `nullplane postgres` | [src/postgres.rs](src/postgres.rs) | Native SQL AST (CTE/TVF/Op/EXPLAIN accuracy), `COPY PROGRAM`/RCE/catalog block, `--readonly`, `pg_allow_tables`, `pg_allow_local_roles` (transactional RLS only), Extended Query `Flush`/`Sync`/Portal FSM, `GSSENCRequest -> 'N'`, 16 KiB rolling DataRow DLP | `cargo test --offline -j 4 postgres` |
| 03 | **MySQL / MariaDB v10** | `nullplane mysql` | [src/mysql.rs](src/mysql.rs) | `LOCAL INFILE`/`INTO OUTFILE`/`LOAD_FILE`/`ROLES_GRAPHML` block, `CLIENT_LOCAL_FILES` strip, `JOIN..USING`, cross-DB `mysql_allow_databases`, `--readonly`, MariaDB `WAIT`, Text & Binary ResultSet 16 KiB rolling DLP | `cargo test --offline -j 4 mysql` |
| 04 | **Redis / Valkey RESP2/3** | `nullplane redis` | [src/redis.rs](src/redis.rs) | `FLUSHALL`/`CONFIG`/`EVAL`/`MODULE`/`SLAVEOF` block, pipelined `MULTI`/`WATCH` close, RESP3 streaming (`$?`/`*?`/`%?`/`~?`), bidirectional 32 KiB overlapping DLP, binary-safe data values, `ioredis`/BullMQ handshakes, key-prefix & ACL user allowlists | `cargo test --offline -j 4 redis` |
| 05 | **HTTP / Envoy `ext_authz`** | `nullplane proxy`, `nullplane envoy` | [src/server.rs](src/server.rs), [src/proxy_v2.rs](src/proxy_v2.rs), [src/features.rs](src/features.rs), [deploy/envoy.yaml](deploy/envoy.yaml) | Strict RFC 9112 smuggling rejection (`CL+TE`, bare CR, abs-form, 64 KiB/128 hdr cap `431`), raw binary multipart bodies, verbatim headers, `HEAD`/`103`/`Expect: 100-continue`/keep-alive, SSE/JSON streaming DLP, PROXYv2 `--tls-offload` (`0600` UDS) | `cargo test --offline -j 4 server` |
| 06 | **Google A2A** | `nullplane a2a-proxy` | [src/a2a.rs](src/a2a.rs) | Per-path Agent Card SHA-256 TOFU pinning, outbound task & Base64 `file.bytes` SSRF/DLP, real-time chunked SSE rolling DLP, CaMeL `contextId` binding, RFC 9421 headers, A2A v0.2/v0.3 parity | `cargo test --offline -j 4 a2a` |
| 07 | **HTTPS CONNECT / TLS-SNI** | `nullplane egress` | [src/egress.rs](src/egress.rs), [deploy/k8s-sidecar.yaml](deploy/k8s-sidecar.yaml) | Zero-MITM-CA `HTTPS_PROXY`/`HTTP_PROXY`, 64-rec/16.7 KiB PQ ClientHello SNI == CONNECT anti-domain-fronting, ECH block (`0xfe0d`, TLS fatal alerts), resolve-once pinned-IP SSRF (IPv4 + IPv6 `2000::/3`/NAT64/Teredo/Azure WireServer), Happy Eyeballs, active-stream relay | `cargo test --offline -j 4 egress` |

## Operational, Crypto & Compliance Surfaces

| Feature | Command / File | Done-Check |
| :--- | :--- | :--- |
| **Built-In Live 4-Protocol Attack Demo** | `nullplane demo [--json]` ([src/demo.rs](src/demo.rs)) | `./target/release/nullplane demo --json` |
| **Safe YOLO Agent Wrapper & Kernel Sandbox (`--sandbox`)** | `nullplane run` ([src/run.rs](src/run.rs), [tests/sandbox_linux.rs](tests/sandbox_linux.rs)) | `cargo test --offline -j 4 run::tests && cargo test --offline -j 4 --test sandbox_linux` |
| **MCP Config Generator (incl. VS Code JSONC)** | `nullplane init` ([src/mcp_wrap.rs](src/mcp_wrap.rs)) | `cargo test --offline -j 4 test_r3b_plus_init` |
| **Safe In-Place MCP Config Protector (`--all`, `--exclude`, `shadow`)** | `nullplane protect`, `nullplane unprotect` ([src/mcp_wrap.rs](src/mcp_wrap.rs), [src/console.rs](src/console.rs)) | `cargo test --offline -j 4 protect` |
| **Safe False-Positive Policy Exception Helper (`0600` `.bak` + atomic)** | `nullplane allow <host\|tool\|pg-table\|redis-prefix>` ([src/policy_file.rs](src/policy_file.rs)) | `cargo test --offline -j 4 allow` |
| **Config Scanner (3s offline, SARIF 2.1.0)** | `nullplane scan` ([src/scan.rs](src/scan.rs)) | `cargo test --offline -j 4 scan` |
| **Policy Engine & Doctor** | `nullplane doctor --policy examples/policy.conf` ([src/policy_file.rs](src/policy_file.rs), [src/doctor.rs](src/doctor.rs)) | `./target/release/nullplane doctor --policy examples/policy.conf` |
| **Tamper-Evident SHA-256 Audit Chain** | `nullplane verify-audit <audit.jsonl>` ([src/audit.rs](src/audit.rs)) | `cargo test --offline -j 4 audit` |
| **Keyless FIPS 180-4 Hashing & External TLS Offload** | [src/hash.rs](src/hash.rs), [src/transport.rs](src/transport.rs), [tests/hash_and_offload_conformance.rs](tests/hash_and_offload_conformance.rs) | `cargo test --offline -j 4 --test hash_and_offload_conformance` |
| **Live 7-Protocol TCP/stdio Torture Suite (16 Suites)** | [tests/protocol_torture_suite.rs](tests/protocol_torture_suite.rs) | `cargo test --offline -j 4 --test protocol_torture_suite` |
| **Formal Kani Proofs & Fuzz Suite** | [src/proofs.rs](src/proofs.rs) (`7` bounded HTTP/1.1, TLS ClientHello SNI & PROXYv2 proofs), [src/fuzz_tests.rs](src/fuzz_tests.rs) | `cargo test --offline -j 4 fuzz_tests` |
| **Tier-1 & Tier-2 Scientific Benchmarks** | `bench_protocol_latency` ([src/lib.rs](src/lib.rs)), [tests/benchmark_e2e_suite.rs](tests/benchmark_e2e_suite.rs) | `cargo test --release --offline -j 4 --lib bench_protocol_latency -- --ignored --nocapture && cargo test --release --offline -j 4 --test benchmark_e2e_suite -- --ignored --nocapture` |
| **SBOM, Signing Policy & Hijack E2E Demo** | `nullplane sbom`, [docs/CODE_SIGNING_POLICY.md](docs/CODE_SIGNING_POLICY.md), [scripts/demo-hijack.sh](scripts/demo-hijack.sh) | `bash scripts/demo-hijack.sh --bin ./target/release/nullplane` |
| **Native C++20/Qt6 Desktop Companion** | [desktop/](desktop/README.md) | `cmake --build desktop/build -j 4` |
| **Static `FROM scratch` Container & K8s Sidecar** | [Dockerfile](Dockerfile), [deploy/k8s-sidecar.yaml](deploy/k8s-sidecar.yaml) | `docker build -t nullplane:ci-scratch .` |

## Full Local Verification Suite
```sh
bash scripts/check-licenses.sh
cargo test --offline -j 4
cargo test --release --offline -j 4
RUSTFLAGS='-D warnings -F unsafe-code' cargo build --release --offline -j 4
cargo package --offline --locked -j 4
sh -n deploy/install.sh && sh deploy/install.sh --dry-run
```
