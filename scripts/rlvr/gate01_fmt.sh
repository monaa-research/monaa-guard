#!/usr/bin/env bash
set -euo pipefail

JSON_MODE=0
EVIDENCE_DIR=""

while [[ $# -gt 0 ]]; do
  case "$1" in
    --json) JSON_MODE=1; shift ;;
    --evidence-dir) EVIDENCE_DIR="${2:-}"; shift 2 ;;
    *) echo "unknown arg: $1" >&2; exit 2 ;;
  esac
done

LOG_FILE=""
if [[ -n "$EVIDENCE_DIR" ]]; then
  mkdir -p "$EVIDENCE_DIR"
  LOG_FILE="$EVIDENCE_DIR/gate01-fmt.txt"
else
  LOG_FILE="$(mktemp)"
  trap 'rm -f "$LOG_FILE"' EXIT
fi

set +e
cargo fmt --all -- --check > "$LOG_FILE" 2>&1
RC=$?
set -e

if [[ $RC -eq 0 ]]; then
  STATUS="PASS"
  EXIT_CODE=0
else
  STATUS="FAIL"
  EXIT_CODE=1
fi

if [[ $JSON_MODE -eq 1 ]]; then
  python3 - "$STATUS" "$EXIT_CODE" "$LOG_FILE" <<'PY'
import json, sys
print(json.dumps({
    "gate": "gate01_fmt",
    "status": sys.argv[1],
    "exit_code": int(sys.argv[2]),
    "log_path": sys.argv[3],
}))
PY
else
  cat "$LOG_FILE"
  echo "gate01_fmt $STATUS"
fi
exit $EXIT_CODE
