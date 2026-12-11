#!/usr/bin/env bash
set -euo pipefail

JSON_MODE=0
EVIDENCE_DIR=""
OUT_JSON=""

while [[ $# -gt 0 ]]; do
  case "$1" in
    --json) JSON_MODE=1; shift ;;
    --evidence-dir) EVIDENCE_DIR="${2:-}"; shift 2 ;;
    --out) OUT_JSON="${2:-}"; shift 2 ;;
    *) echo "unknown arg: $1" >&2; exit 2 ;;
  esac
done

if [[ -n "$EVIDENCE_DIR" ]]; then
  mkdir -p "$EVIDENCE_DIR"
  LOG_FILE="$EVIDENCE_DIR/gate03-tests.txt"
else
  LOG_FILE="$(mktemp)"
  trap 'rm -f "$LOG_FILE"' EXIT
fi

set +e
NO_PROXY=127.0.0.1,localhost no_proxy=127.0.0.1,localhost \
  cargo test --workspace --all-targets --locked --no-fail-fast > "$LOG_FILE" 2>&1
RC=$?
set -e

PAYLOAD="$(python3 - "$RC" "$LOG_FILE" <<'PY'
import json, pathlib, re, sys
rc = int(sys.argv[1])
txt = pathlib.Path(sys.argv[2]).read_text(errors="replace")
matches = re.findall(r'(\d+) passed; (\d+) failed; (\d+) ignored', txt)
passed = sum(int(x[0]) for x in matches)
failed = sum(int(x[1]) for x in matches)
ignored = sum(int(x[2]) for x in matches)
ok = (rc == 0 and failed == 0 and len(matches) > 0)
print(json.dumps({
    "gate": "gate03_test",
    "status": "PASS" if ok else "FAIL",
    "exit_code": 0 if ok else 1,
    "passed": passed,
    "failed": failed,
    "ignored": ignored,
    "runners_reported": len(matches),
    "log_path": sys.argv[2],
}))
PY
)"

if [[ -n "$OUT_JSON" ]]; then
  mkdir -p "$(dirname "$OUT_JSON")"
  printf '%s\n' "$PAYLOAD" > "$OUT_JSON"
fi

if [[ $JSON_MODE -eq 1 ]]; then
  printf '%s\n' "$PAYLOAD"
else
  cat "$LOG_FILE"
  printf '%s\n' "$PAYLOAD"
fi

EXIT_CODE="$(python3 -c 'import json,sys; print(json.loads(sys.argv[1])["exit_code"])' "$PAYLOAD")"
exit "$EXIT_CODE"
