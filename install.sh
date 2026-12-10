#!/bin/sh
set -eu

REPO="${MONAA_GUARD_REPO:-monaa-research/monaa-guard}"
DEFAULT_VERSION="v0.2.0"
INSTALL_DIR="${MONAA_GUARD_INSTALL_DIR:-$HOME/.local/bin}"

resolve_latest_version() {
  effective_url=$(curl -fsSLI -o /dev/null -w '%{url_effective}' "https://github.com/${REPO}/releases/latest" 2>/dev/null || true)
  latest_tag=${effective_url##*/}
  case "$latest_tag" in
    v[0-9]*)
      printf '%s\n' "$latest_tag"
      ;;
    *)
      printf '%s\n' "$DEFAULT_VERSION"
      ;;
  esac
}

if [ -n "${MONAA_GUARD_VERSION:-}" ] && [ "${MONAA_GUARD_VERSION}" != "latest" ]; then
  VERSION="${MONAA_GUARD_VERSION}"
elif [ -n "${MONAA_GUARD_BASE_URL:-}" ]; then
  VERSION="$DEFAULT_VERSION"
elif command -v curl >/dev/null 2>&1; then
  VERSION=$(resolve_latest_version)
else
  VERSION="$DEFAULT_VERSION"
fi

BASE_URL="${MONAA_GUARD_BASE_URL:-https://github.com/${REPO}/releases/download/${VERSION}}"

detect_target() {
  os=$(uname -s)
  arch=$(uname -m)
  case "$os" in
    Darwin) os_part="apple-darwin" ;;
    Linux) os_part="unknown-linux-musl" ;;
    *)
      echo "[monaa-guard] Unsupported OS: $os" >&2
      return 1
      ;;
  esac
  case "$arch" in
    arm64|aarch64) arch_part="aarch64" ;;
    x86_64|amd64) arch_part="x86_64" ;;
    *)
      echo "[monaa-guard] Unsupported architecture: $arch" >&2
      return 1
      ;;
  esac
  printf '%s-%s\n' "$arch_part" "$os_part"
}

sha256_file() {
  file_path="$1"
  if command -v shasum >/dev/null 2>&1; then
    shasum -a 256 "$file_path" | awk '{print $1}'
  elif command -v sha256sum >/dev/null 2>&1; then
    sha256sum "$file_path" | awk '{print $1}'
  else
    echo "[monaa-guard] Error: shasum or sha256sum is required for checksum verification." >&2
    return 1
  fi
}

install_binary_atomic() {
  src_path="$1"
  dst_path="${INSTALL_DIR}/monaa-guard"
  tmp_dest="${INSTALL_DIR}/.monaa-guard.tmp.$$"
  mkdir -p "$INSTALL_DIR"
  cp "$src_path" "$tmp_dest"
  chmod 0755 "$tmp_dest"
  mv -f "$tmp_dest" "$dst_path"
  printf '%s\n' "$dst_path"
}

verify_installed_version() {
  bin_path="$1"
  expected_semver="${VERSION#v}"
  actual_line=$("$bin_path" --version 2>/dev/null || true)
  case "$actual_line" in
    *"$expected_semver"*)
      return 0
      ;;
    *)
      echo "[monaa-guard] Error: stale or mismatched binary version at ${bin_path} (expected ${expected_semver}, got '${actual_line}')." >&2
      return 1
      ;;
  esac
}

install_from_local_source() {
  if [ -f "crates/monaa-guard/Cargo.toml" ] && command -v cargo >/dev/null 2>&1; then
    echo "[monaa-guard] Falling back to local cargo install --path crates/monaa-guard --locked..."
    cargo install --path "crates/monaa-guard" --locked --root "${TMP_DIR}/cargo_root" --force >/dev/null
    installed_bin=$(install_binary_atomic "${TMP_DIR}/cargo_root/bin/monaa-guard")
    verify_installed_version "$installed_bin"
    return 0
  fi
  return 1
}

write_default_mcp_json() {
  if [ ! -f ".mcp.json" ]; then
    cat > ".mcp.json" <<'EOF'
{
  "mcpServers": {
    "guarded-tools": {
      "command": "monaa-guard",
      "args": [
        "proxy",
        "--upstream",
        "npx -y @modelcontextprotocol/server-filesystem ."
      ]
    }
  }
}
EOF
    echo "[monaa-guard] Created .mcp.json wired to monaa-guard proxy."
  else
    echo "[monaa-guard] Existing .mcp.json preserved."
  fi
}

echo "[monaa-guard] Installing Apache-2.0 Pure-Rust MCP firewall & local token compactor (${VERSION})..."

TARGET=$(detect_target)
ARCHIVE="monaa-guard-${VERSION}-${TARGET}.tar.gz"
TMP_DIR=$(mktemp -d)
cleanup() {
  rm -rf "$TMP_DIR"
}
trap cleanup EXIT HUP INT TERM

installed_bin=""
if [ "${MONAA_GUARD_FROM_SOURCE:-0}" != "1" ] && command -v curl >/dev/null 2>&1; then
  if curl -fsSL "${BASE_URL}/${ARCHIVE}" -o "${TMP_DIR}/${ARCHIVE}" 2>/dev/null \
    && curl -fsSL "${BASE_URL}/SHA256SUMS.txt" -o "${TMP_DIR}/SHA256SUMS.txt" 2>/dev/null; then
    expected_sum=$(awk -v f="$ARCHIVE" '$2 == f || $2 == ("./" f) {print $1; exit}' "${TMP_DIR}/SHA256SUMS.txt")
    if [ -z "$expected_sum" ]; then
      echo "[monaa-guard] Error: checksum entry for ${ARCHIVE} missing in SHA256SUMS.txt." >&2
      exit 1
    fi
    actual_sum=$(sha256_file "${TMP_DIR}/${ARCHIVE}")
    if [ "$expected_sum" != "$actual_sum" ]; then
      echo "[monaa-guard] Error: SHA-256 mismatch for ${ARCHIVE} (expected ${expected_sum}, got ${actual_sum})." >&2
      exit 1
    fi
    tar -xzf "${TMP_DIR}/${ARCHIVE}" -C "$TMP_DIR"
    src_bin=""
    if [ -f "${TMP_DIR}/monaa-guard" ]; then
      src_bin="${TMP_DIR}/monaa-guard"
    elif [ -f "${TMP_DIR}/monaa-guard-${VERSION}-${TARGET}/monaa-guard" ]; then
      src_bin="${TMP_DIR}/monaa-guard-${VERSION}-${TARGET}/monaa-guard"
    fi
    if [ -z "$src_bin" ]; then
      echo "[monaa-guard] Error: monaa-guard binary missing from ${ARCHIVE}." >&2
      exit 1
    fi
    installed_bin=$(install_binary_atomic "$src_bin")
    verify_installed_version "$installed_bin"
    echo "[monaa-guard] Verified SHA-256 (${actual_sum}) + version (${VERSION}) -> ${installed_bin}"
  fi
fi

if [ -z "$installed_bin" ]; then
  if ! install_from_local_source; then
    echo "[monaa-guard] Error: release download failed (${BASE_URL}/${ARCHIVE}) and local cargo source was unavailable." >&2
    exit 1
  fi
  echo "[monaa-guard] Installed verified local source build (${VERSION}) -> ${installed_bin}"
fi

write_default_mcp_json

case ":${PATH}:" in
  *:"${INSTALL_DIR}":*) ;;
  *)
    if [ -n "$installed_bin" ]; then
      echo "[monaa-guard] Note: add ${INSTALL_DIR} to PATH (export PATH=\"${INSTALL_DIR}:\$PATH\")."
    fi
    ;;
esac

echo ""
echo "[monaa-guard] Ready (100% BYOK · Unlimited free local compactor active):"
echo "  1. Benchmark wire shield: monaa-guard doctor"
echo "  2. View compacted tokens: monaa-guard savings"
echo "  3. Start 7-day M-PrefixLock Cloud KV-Prefix alignment trial (17.8x billing ratio ref) + MONAA Native AI Model Day-1 priority:"
echo "       monaa-guard trial <you@company.com> --github <github_id>"
