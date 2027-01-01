# syntax=docker/dockerfile:1
# Nullplane - Zero-OS-Package-CVE, Zero-Third-Party-Crate Static Musl Container Image
#
# Reproducible multi-arch build (`linux/amd64` and `linux/arm64`):
#   Stage 1 (builder): verifies 0 external crates in `Cargo.lock`, compiles a 100% statically
#                      linked native `$(uname -m)-unknown-linux-musl` binary offline with
#                      compiler-enforced `-F unsafe-code`, and verifies static linkage via
#                      `readelf`/`ldd`.
#   Stage 2 (scratch): contains ONLY `/nullplane` (mode 0555, owned by 0:0),
#                      `/usr/share/licenses/nullplane/` (LICENSE, NOTICE, THIRD_PARTY_NOTICES.md,
#                      LICENSES/Apache-2.0.txt), `/etc/nullplane` (65532:65532), and writable
#                      `/var/lib/nullplane` (65532:65532) - 0 shared libc / 0 OS packages
#                      (musl statically linked from pinned rust:1.100.1-alpine), 0 OpenSSL,
#                      0 custom TLS/encryption, 0 Python, 0 shell.
#
# Build:
#   docker build -t nullplane:scratch .

ARG RUST_VERSION=1.100.1
FROM rust:${RUST_VERSION}-alpine AS builder

WORKDIR /build

# Copy only the zero-dependency manifests and source tree (omits rust-toolchain.toml so any
# pinned Rust musl builder compiles 100% offline without triggering rustup network downloads).
COPY Cargo.toml Cargo.lock ./
COPY src ./src

ENV RUSTFLAGS="-C target-feature=+crt-static -F unsafe-code"
RUN set -eu \
    && if grep -Eq '^[[:space:]]*source[[:space:]]*=' Cargo.lock; then \
         echo "ERROR: External crate source detected in Cargo.lock" >&2; \
         exit 1; \
       fi \
    && MUSL_TARGET="$(uname -m)-unknown-linux-musl" \
    && cargo build --release --offline --locked --target "${MUSL_TARGET}" \
    && cp "target/${MUSL_TARGET}/release/nullplane" /out-nullplane \
    && chmod 0555 /out-nullplane \
    && if command -v readelf >/dev/null 2>&1 && readelf -l /out-nullplane | grep -q 'INTERP'; then \
         echo "ERROR: /out-nullplane has PT_INTERP (not statically linked)!" >&2; \
         exit 1; \
       fi \
    && if ldd /out-nullplane 2>&1 | grep -q '=>'; then \
         echo "ERROR: /out-nullplane is dynamically linked!" >&2; \
         exit 1; \
       fi \
    && mkdir -p /out-etc/nullplane /out-var/lib/nullplane \
    && chown -R 65532:65532 /out-etc/nullplane /out-var/lib/nullplane \
    && chmod 0700 /out-etc/nullplane /out-var/lib/nullplane

FROM scratch

LABEL org.opencontainers.image.title="nullplane" \
      org.opencontainers.image.description="Deterministic local Agent Egress Firewall for AI agents (MCP, PostgreSQL, MySQL, Redis, HTTP/Envoy, A2A, HTTPS CONNECT/TLS-SNI) in zero-dependency safe Rust with zero hand-rolled encryption" \
      org.opencontainers.image.licenses="Apache-2.0"

COPY --from=builder --chown=0:0 /out-nullplane /nullplane
COPY --from=builder --chown=65532:65532 /out-etc/nullplane /etc/nullplane
COPY --from=builder --chown=65532:65532 /out-var/lib/nullplane /var/lib/nullplane
COPY --chown=0:0 LICENSE NOTICE THIRD_PARTY_NOTICES.md /usr/share/licenses/nullplane/
COPY --chown=0:0 LICENSES/Apache-2.0.txt /usr/share/licenses/nullplane/LICENSES/

USER 65532:65532
EXPOSE 8080

ENTRYPOINT ["/nullplane"]
