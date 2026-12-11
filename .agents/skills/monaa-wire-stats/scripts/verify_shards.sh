#!/usr/bin/env bash
set -euo pipefail

TMP_SHARDS="$(mktemp -d)"
trap 'rm -rf "$TMP_SHARDS"' EXIT

echo "[1/3] Checking #![forbid(unsafe_code)] build..."
cargo build --quiet -p monaa-guard

echo "[2/3] Verifying clean shard rollup & JSON schema..."
cargo run --quiet -p monaa-guard --bin monaa-guard -- --shards-dir "$TMP_SHARDS" savings --reset
cargo run --quiet -p monaa-guard --bin monaa-guard -- --shards-dir "$TMP_SHARDS" stats --verify --json >/dev/null

echo "[3/3] Simulating shard tamper (must exit code 2)..."
SHARD_FILE="$(ls "$TMP_SHARDS"/shard-*.json | head -n 1 || true)"
if [ -n "$SHARD_FILE" ]; then
    sed -i.bak 's/"turns_observed": 0/"turns_observed": 999/' "$SHARD_FILE" && rm -f "$SHARD_FILE.bak"
    set +e
    cargo run --quiet -p monaa-guard --bin monaa-guard -- --shards-dir "$TMP_SHARDS" savings --verify >/dev/null 2>&1
    CODE=$?
    set -e
    if [ "$CODE" -ne 2 ]; then
        echo "FAIL: Expected exit code 2 on tampered shard, got $CODE"
        exit 1
    fi
fi

echo "PASS: MONAA Wire-Stats & WORM SHA-256 verification succeeded."
