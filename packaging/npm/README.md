# nullplane (npx wrapper)

Zero-dependency `npx` launcher for [Nullplane](https://nullplane.dev), the local Agent Egress Firewall for AI agents.

## Quickstart

Audit local AI agent and MCP configurations offline in 3 seconds (0 network calls after binary cache):

```sh
npx nullplane scan
```

Run an AI coding agent behind Nullplane local egress protection:

```sh
npx nullplane run -- claude
```

Inspect resolved platform asset, cache location, and HTTPS download URLs without network calls:

```sh
npx nullplane --wrapper-dry-run
```

## Security Guarantees

- **Zero external npm dependencies:** uses only Node.js built-in modules (`>= 18`).
- **HTTPS TLS 1.2+ only:** downloads release assets and `SHA256SUMS` strictly over HTTPS and rejects non-HTTPS redirects fail-closed.
- **Fail-closed SHA-256 verification:** verifies every downloaded and cached binary against canonical `SHA256SUMS` using `node:crypto` before executing.
- **Direct execution (`shell: false`):** spawns the verified native Rust binary directly, forwarding stdio, arguments, signals, and exact exit codes.

## Supported Platforms

| OS | Architecture | Release Asset |
| :--- | :--- | :--- |
| Linux | `x64` | `nullplane-linux-x86_64-musl` |
| Linux | `arm64` | `nullplane-linux-aarch64-musl` |
| macOS | `arm64` | `nullplane-darwin-arm64` |
| macOS | `x64` | `nullplane-darwin-x86_64` |
| Windows | `x64` | `nullplane-windows-x86_64.exe` |

## Environment Variables

- `NULLPLANE_VERSION`: pin a specific release tag (default: package version, e.g. `v0.9.2`).
- `NULLPLANE_CACHE_DIR`: override the local binary cache directory (defaults to `~/.cache/nullplane` on Unix or `%LOCALAPPDATA%\Nullplane\cache` on Windows).
- `NULLPLANE_BIN`: execute an existing local `nullplane` binary directly instead of downloading.

## License

Apache-2.0. See [https://github.com/marselnenaj/nullplane](https://github.com/marselnenaj/nullplane).
