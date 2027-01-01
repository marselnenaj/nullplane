#!/bin/sh
# Nullplane - Zero-Dependency POSIX SHA-256-Verified Binary Installer (Linux & macOS)
#
# Usage:
#   curl -fsSL https://nullplane.dev/install.sh | sh
#   curl -fsSL https://raw.githubusercontent.com/marselnenaj/nullplane/main/deploy/install.sh | sh
#   sh deploy/install.sh [--version v0.9.0] [--prefix /usr/local/bin] [--dry-run]
#
# Security guarantees:
#   - Strictly POSIX sh (`dash`/`sh`/`bash`/`zsh` compatible - no bashisms)
#   - HTTPS TLS 1.2+ only (`--proto '=https' --proto-redir '=https' --tlsv1.2`)
#   - Fail-closed SHA-256 verification against release SHA256SUMS (never runs `sha256sum -c` on untrusted filenames)
#   - Atomic install (`0755`) into target prefix; zero package manager or root dependency when installing to ~/.local/bin

set -eu

VERSION="${NULLPLANE_VERSION:-v0.9.0}"
PREFIX=""
DRY_RUN=0

usage() {
  cat <<'EOF'
Nullplane Binary Installer (Apache-2.0, 0 External Crates, Linux & macOS)
Usage:
  install.sh [--version <vX.Y.Z>] [--prefix <dir>] [--dry-run] [-h|--help]

Options:
  --version <tag>   Release tag to install (default: v0.9.0)
  --prefix <dir>    Install directory (default: /usr/local/bin if writable, else ~/.local/bin)
  --dry-run         Validate OS, architecture, URLs, and target directory without downloading or installing
  -h, --help        Show this help message
EOF
}

while [ "$#" -gt 0 ]; do
  case "$1" in
    --version)
      if [ "$#" -lt 2 ]; then
        echo "ERROR: --version requires an argument" >&2
        exit 1
      fi
      VERSION="$2"
      shift 2
      ;;
    --prefix)
      if [ "$#" -lt 2 ]; then
        echo "ERROR: --prefix requires an argument" >&2
        exit 1
      fi
      PREFIX="$2"
      shift 2
      ;;
    --dry-run)
      DRY_RUN=1
      shift
      ;;
    -h|--help)
      usage
      exit 0
      ;;
    *)
      echo "ERROR: Unknown option '$1'" >&2
      usage >&2
      exit 1
      ;;
  esac
done

# Strict single-line release tag validation (POSIX awk, no bash =~)
if ! printf '%s\n' "${VERSION}" | awk 'BEGIN{ok=0} NR==1 && /^v[0-9]+\.[0-9]+\.[0-9]+([.-][0-9A-Za-z._-]+)?$/ {ok=1} NR>1 {ok=0} END{exit(ok ? 0 : 1)}'; then
  echo "ERROR: Invalid release tag '${VERSION}'." >&2
  exit 1
fi

OS="$(uname -s)"
ARCH="$(uname -m)"
case "${OS}" in
  Linux)
    case "${ARCH}" in
      x86_64|amd64) ASSET="nullplane-linux-x86_64-musl" ;;
      aarch64|arm64) ASSET="nullplane-linux-aarch64-musl" ;;
      *)
        echo "ERROR: Unsupported Linux architecture '${ARCH}' (expected x86_64 or aarch64)." >&2
        exit 1
        ;;
    esac
    ;;
  Darwin)
    case "${ARCH}" in
      arm64|aarch64) ASSET="nullplane-darwin-arm64" ;;
      x86_64|amd64) ASSET="nullplane-darwin-x86_64" ;;
      *)
        echo "ERROR: Unsupported macOS architecture '${ARCH}' (expected arm64 or x86_64)." >&2
        exit 1
        ;;
    esac
    ;;
  *)
    echo "ERROR: Unsupported OS '${OS}' (expected Linux or Darwin/macOS). Build from source with: cargo build --release --offline --locked" >&2
    exit 1
    ;;
esac

if [ -z "${PREFIX}" ]; then
  if [ -w "/usr/local/bin" ]; then
    PREFIX="/usr/local/bin"
  else
    if [ -z "${HOME:-}" ]; then
      echo "ERROR: /usr/local/bin is not writable and HOME is unset; pass --prefix <dir> explicitly." >&2
      exit 1
    fi
    PREFIX="${HOME}/.local/bin"
  fi
fi

# Strip trailing slashes (preserving root '/') before symlink & target checks
while [ "${PREFIX}" != "/" ] && [ "${PREFIX%/}" != "${PREFIX}" ]; do
  PREFIX="${PREFIX%/}"
done

# Validate --prefix strictly (reject leading '-', control chars, newlines, or empty)
case "${PREFIX}" in
  ""|-*)
    echo "ERROR: Invalid --prefix '${PREFIX}' (must be non-empty and must not start with '-')." >&2
    exit 1
    ;;
esac
if ! printf '%s\n' "${PREFIX}" | awk 'BEGIN{ok=0} NR==1 && !/[[:cntrl:]]/ {ok=1} NR>1 {ok=0} END{exit(ok ? 0 : 1)}'; then
  echo "ERROR: Invalid --prefix '${PREFIX}' (contains control characters or newlines)." >&2
  exit 1
fi

BASE_URL="https://github.com/marselnenaj/nullplane/releases/download/${VERSION}"
BIN_URL="${BASE_URL}/${ASSET}"
SUM_URL="${BASE_URL}/SHA256SUMS"

if [ "${DRY_RUN}" -eq 1 ]; then
  echo "[dry-run] os      : ${OS}"
  echo "[dry-run] arch    : ${ARCH}"
  echo "[dry-run] version : ${VERSION}"
  echo "[dry-run] asset   : ${ASSET}"
  echo "[dry-run] bin_url : ${BIN_URL}"
  echo "[dry-run] sum_url : ${SUM_URL}"
  echo "[dry-run] target  : ${PREFIX}/nullplane"
  echo "[dry-run] OK (no files downloaded or modified)"
  exit 0
fi

if ! command -v curl >/dev/null 2>&1; then
  echo "ERROR: curl is required." >&2
  exit 1
fi

compute_sha256() {
  if command -v sha256sum >/dev/null 2>&1; then
    sha256sum "$1" | awk '{print tolower($1)}'
  elif command -v shasum >/dev/null 2>&1; then
    shasum -a 256 "$1" | awk '{print tolower($1)}'
  else
    echo "ERROR: sha256sum or shasum is required for fail-closed checksum verification." >&2
    return 1
  fi
}

if ! command -v sha256sum >/dev/null 2>&1 && ! command -v shasum >/dev/null 2>&1; then
  echo "ERROR: sha256sum or shasum is required." >&2
  exit 1
fi

TMP_DIR="$(mktemp -d "${TMPDIR:-/tmp}/nullplane-install.XXXXXX")"
STAGE_TMP=""
cleanup() {
  if [ -n "${STAGE_TMP}" ] && [ -e "${STAGE_TMP}" ]; then
    rm -f -- "${STAGE_TMP}"
  fi
  if [ -n "${TMP_DIR}" ] && [ -d "${TMP_DIR}" ]; then
    rm -rf -- "${TMP_DIR}"
  fi
}
trap cleanup EXIT
trap 'cleanup; exit 130' INT
trap 'cleanup; exit 143' TERM
trap 'cleanup; exit 129' HUP

echo "Downloading Nullplane ${VERSION} (${ASSET})..."
curl -fsSL --proto '=https' --proto-redir '=https' --tlsv1.2 --connect-timeout 15 --max-time 120 "${BIN_URL}" -o "${TMP_DIR}/${ASSET}"
curl -fsSL --proto '=https' --proto-redir '=https' --tlsv1.2 --connect-timeout 15 --max-time 120 "${SUM_URL}" -o "${TMP_DIR}/SHA256SUMS"

# Fail-closed explicit hash lookup (trim CR, require exact 2 fields and count == 1; never pass untrusted filenames to sha256sum -c)
EXPECTED_SHA="$(awk -v target="${ASSET}" '
  {
    sub(/\r$/, "", $0)
    if (NF != 2) next
    f = $2
    sub(/^\*/, "", f)
    if (f == target && length($1) == 64 && $1 ~ /^[0-9a-fA-F]+$/) {
      count++
      sha = tolower($1)
    }
  }
  END {
    if (count == 1) {
      print sha
    }
  }
' "${TMP_DIR}/SHA256SUMS")"

if [ -z "${EXPECTED_SHA}" ]; then
  echo "ERROR: No valid SHA-256 entry for '${ASSET}' in SHA256SUMS (aborting fail-closed)." >&2
  exit 1
fi

ACTUAL_SHA="$(compute_sha256 "${TMP_DIR}/${ASSET}")"
if [ "${ACTUAL_SHA}" != "${EXPECTED_SHA}" ]; then
  echo "ERROR: SHA-256 checksum mismatch for ${ASSET}!" >&2
  echo "  expected: ${EXPECTED_SHA}" >&2
  echo "  actual  : ${ACTUAL_SHA}" >&2
  exit 1
fi

if [ -L "${PREFIX}" ]; then
  echo "ERROR: Refusing symlink install directory '${PREFIX}' (fail-closed)." >&2
  exit 1
fi
mkdir -p -- "${PREFIX}"
if [ -L "${PREFIX}/nullplane" ]; then
  echo "ERROR: Refusing to overwrite symlink target '${PREFIX}/nullplane' (fail-closed)." >&2
  exit 1
fi
if [ -d "${PREFIX}/nullplane" ]; then
  echo "ERROR: Refusing to overwrite directory target '${PREFIX}/nullplane' (fail-closed)." >&2
  exit 1
fi
STAGE_TMP="$(mktemp "${PREFIX}/.nullplane.XXXXXX")"
chmod 0755 -- "${STAGE_TMP}"
cp -- "${TMP_DIR}/${ASSET}" "${STAGE_TMP}"
chmod 0755 -- "${STAGE_TMP}"
if [ -L "${PREFIX}/nullplane" ] || [ -d "${PREFIX}/nullplane" ]; then
  echo "ERROR: Refusing to overwrite symlink or directory target '${PREFIX}/nullplane' (fail-closed)." >&2
  exit 1
fi
mv -f -- "${STAGE_TMP}" "${PREFIX}/nullplane"
STAGE_TMP=""

echo "Installed ${PREFIX}/nullplane (SHA-256 verified: ${ACTUAL_SHA})"

case ":${PATH:-}:" in
  *":${PREFIX}:"*) ;;
  *)
    echo ""
    echo "NOTE: '${PREFIX}' is not on your PATH. Add it to your shell profile:"
    if [ -n "${HOME:-}" ] && [ "${PREFIX}" = "${HOME}/.local/bin" ]; then
      echo '  export PATH="$HOME/.local/bin:$PATH"'
    else
      echo "  export PATH=\"${PREFIX}:\$PATH\""
    fi
    ;;
esac

echo ""
echo "Next step - run the 3-second offline read-only AI agent & MCP exposure scan (0 network calls):"
echo "  ${PREFIX}/nullplane scan"
