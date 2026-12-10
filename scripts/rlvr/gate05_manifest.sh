#!/usr/bin/env bash
set -euo pipefail

JSON_MODE=0
EVIDENCE_DIR=""
EXPECTED_MANIFEST_SHA="105b97f60de7635c2b0e5f12384071798fffaff5b7a74182066b3ce750a82a39"

while [[ $# -gt 0 ]]; do
  case "$1" in
    --json) JSON_MODE=1; shift ;;
    --evidence-dir) EVIDENCE_DIR="${2:-}"; shift 2 ;;
    *) echo "unknown arg: $1" >&2; exit 2 ;;
  esac
done

if [[ ! -f benchmarks/claims/manifest.json ]]; then
  echo "missing benchmarks/claims/manifest.json" >&2
  exit 2
fi

if [[ -n "$EVIDENCE_DIR" ]]; then
  mkdir -p "$EVIDENCE_DIR"
  OUT_JSON="$EVIDENCE_DIR/gate05-manifest.json"
  LOG_FILE="$EVIDENCE_DIR/gate05-manifest.txt"
else
  TMP_DIR="$(mktemp -d)"
  trap 'rm -rf "$TMP_DIR"' EXIT
  OUT_JSON="$TMP_DIR/gate05-manifest.json"
  LOG_FILE="$TMP_DIR/gate05-manifest.txt"
fi

set +e
NO_PROXY=127.0.0.1,localhost no_proxy=127.0.0.1,localhost \
  cargo run --release -p monaa-guard --bin monaa_bench --locked -- --manifest benchmarks/claims/manifest.json --out "$OUT_JSON" > "$LOG_FILE" 2>&1
RC=$?
set -e

PAYLOAD="$(python3 - "$RC" "$OUT_JSON" "$EXPECTED_MANIFEST_SHA" "$LOG_FILE" <<'PY'
import json, pathlib, sys
rc = int(sys.argv[1])
out_path = pathlib.Path(sys.argv[2])
expected_sha = sys.argv[3]
log_path = sys.argv[4]

if rc != 0 or not out_path.is_file():
    print(json.dumps({"gate":"gate05_manifest","status":"FAIL","exit_code":1,"reason":"monaa_bench --manifest failed","log_path":log_path}))
    sys.exit(0)

d = json.loads(out_path.read_text(encoding="utf-8"))
msha = d.get("corpus_manifest_sha256", "")
clean_pct = float(d.get("clean_suite_aggregate", {}).get("reduction_pct", 0.0))
clean_x = float(d.get("clean_suite_aggregate", {}).get("ratio_x", 0.0))
noisy_pct = float(d.get("noisy_suite_aggregate", {}).get("reduction_pct", 0.0))
adv = float(d.get("policy_adversarial_block_rate_pct", 0.0))
fp = float(d.get("policy_benign_false_positive_pct", 100.0))

ok = (
    msha == expected_sha
    and clean_pct >= 75.0
    and noisy_pct >= 95.0
    and fp == 0.0
    and adv == 100.0
)

print(json.dumps({
    "gate": "gate05_manifest",
    "status": "PASS" if ok else "FAIL",
    "exit_code": 0 if ok else 1,
    "corpus_manifest_sha256": msha,
    "clean_reduction_pct": clean_pct,
    "clean_ratio_x": clean_x,
    "noisy_reduction_pct": noisy_pct,
    "adversarial_block_rate_pct": adv,
    "benign_false_positive_pct": fp,
    "out_json": str(out_path),
}))
PY
)"

if [[ $JSON_MODE -eq 1 ]]; then
  printf '%s\n' "$PAYLOAD"
else
  cat "$LOG_FILE"
  printf '%s\n' "$PAYLOAD"
fi

EXIT_CODE="$(python3 -c 'import json,sys; print(json.loads(sys.argv[1])["exit_code"])' "$PAYLOAD")"
exit "$EXIT_CODE"
