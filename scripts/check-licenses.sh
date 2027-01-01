#!/usr/bin/env bash
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT"

echo "=== [1/4] Clean-Room Dependency & License Check ==="
if grep -Eq '^[[:space:]]*source[[:space:]]*=' Cargo.lock; then
  echo "ERROR: External crate source detected in Cargo.lock!"
  exit 1
fi
command -v cargo-deny >/dev/null 2>&1 || {
  echo "ERROR: cargo-deny is required and not found in PATH."
  exit 1
}
cargo deny --offline check licenses bans sources

echo "=== [2/4] Verifying #![forbid(unsafe_code)] and zero Rust 2024 unsafe syntax in src/ & tests/ ==="
REQUIRED_FORBID_FILES=(src/main.rs src/lib.rs)
if [[ -d tests ]]; then
  while IFS= read -r tfile; do
    REQUIRED_FORBID_FILES+=("$tfile")
  done < <(find tests -maxdepth 1 -name "*.rs" | sort)
fi
for root_rs in "${REQUIRED_FORBID_FILES[@]}"; do
  grep -q '^[[:space:]]*#!\[forbid(unsafe_code)\]' "$root_rs" || {
    echo "ERROR: ${root_rs} must declare #![forbid(unsafe_code)]!"
    exit 1
  }
done

UNSAFE_FOUND=0
SCAN_DIRS=(src)
[[ -d tests ]] && SCAN_DIRS+=(tests)
while IFS= read -r file; do
  # Fail closed on ANY Rust 2024 unsafe construct outside comments / string literals / #![forbid(unsafe_code)]:
  #   unsafe {, unsafe fn, unsafe impl, unsafe trait, unsafe extern,
  #   #[unsafe(naked)], #[unsafe(no_mangle)], #[unsafe(link_section = ...)],
  #   #[unsafe(export_name = ...)], any #[unsafe(...)], or standalone unsafe keyword.
  awk '
    {
      code = $0
      if (in_block_comment) {
        if (code ~ /\*\//) {
          sub(/^.*\*\//, "", code)
          in_block_comment = 0
        } else {
          next
        }
      }
      while (code ~ /\/\*.*\*\//) {
        gsub(/\/\*[^*]*\*+([^/*][^*]*\*+)*\//, "", code)
      }
      if (code ~ /\/\*/) {
        sub(/\/\*.*$/, "", code)
        in_block_comment = 1
      }
      sub(/\/\/.*$/, "", code)
      # Strip single-line standard string literals (with escapes) so test payloads mentioning "unsafe" do not false-positive
      gsub(/"([^"\\]|\\.)*"/, "\"\"", code)
      if (code ~ /^[[:space:]]*$/) {
        next
      }
      # Allow crate-level #![forbid(unsafe_code)] attribute only
      if (code ~ /^[[:space:]]*#!\[forbid\(unsafe_code\)\][[:space:]]*$/) {
        next
      }
      if (code ~ /#\[[[:space:]]*unsafe[[:space:]]*\([[:space:]]*(naked|no_mangle|link_section|export_name|[[:alnum:]_]+)/ \
          || code ~ /(^|[^[:alnum:]_])unsafe[[:space:]]*(\{|fn([^[:alnum:]_]|$)|impl([^[:alnum:]_]|$)|trait([^[:alnum:]_]|$)|extern([^[:alnum:]_]|$))/ \
          || code ~ /(^|[^[:alnum:]_])unsafe([^[:alnum:]_]|$)/) {
        printf("FORBIDDEN unsafe construct in nullplane: %s:%d: %s\n", FILENAME, NR, $0)
        bad = 1
      }
    }
    END { exit bad }
  ' "$file" || UNSAFE_FOUND=1
done < <(find "${SCAN_DIRS[@]}" -name "*.rs" | sort)

if [[ "$UNSAFE_FOUND" -ne 0 ]]; then
  echo "ERROR: Unexpected Rust 2024 unsafe syntax found in nullplane!"
  exit 1
fi
echo "Zero unsafe constructs in nullplane (#![forbid(unsafe_code)] + Rust 2024 audit verified)."

echo "=== [3/4] Compiler-enforced RUSTFLAGS='-F unsafe-code' check across lib, bin & integration tests ==="
RUSTFLAGS="-F unsafe-code" cargo check --tests --offline -j 4

echo "=== [4/4] Checking for forbidden todo!/unimplemented! placeholders ==="
if grep -rnE '\b(todo!|unimplemented!)\s*\(' src/ 2>/dev/null; then
  echo "ERROR: Found placeholder macros."
  exit 1
fi
echo "Clean-Room & Safety audit PASSED."
