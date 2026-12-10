#!/usr/bin/env bash
set -euo pipefail

JSON_MODE=0
EVIDENCE_DIR=""
STATE_FILE=".agents/rlvr/state.json"

while [[ $# -gt 0 ]]; do
  case "$1" in
    --json) JSON_MODE=1; shift ;;
    --evidence-dir) EVIDENCE_DIR="${2:-}"; shift 2 ;;
    --state) STATE_FILE="${2:-}"; shift 2 ;;
    *) echo "unknown arg: $1" >&2; exit 2 ;;
  esac
done

if [[ -n "$EVIDENCE_DIR" ]]; then
  mkdir -p "$EVIDENCE_DIR"
  OUT_JSON="$EVIDENCE_DIR/gate04-bench.json"
  LOG_FILE="$EVIDENCE_DIR/gate04-bench.txt"
else
  TMP_DIR="$(mktemp -d)"
  trap 'rm -rf "$TMP_DIR"' EXIT
  OUT_JSON="$TMP_DIR/gate04-bench.json"
  LOG_FILE="$TMP_DIR/gate04-bench.txt"
fi

set +e
NO_PROXY=127.0.0.1,localhost no_proxy=127.0.0.1,localhost \
  cargo run --release -p monaa-guard --bin monaa_bench --locked -- --out "$OUT_JSON" > "$LOG_FILE" 2>&1
RC=$?
set -e

PAYLOAD="$(python3 - "$RC" "$OUT_JSON" "$STATE_FILE" "$LOG_FILE" <<'PY'
import json, pathlib, sys
rc = int(sys.argv[1])
out_path = pathlib.Path(sys.argv[2])
state_path = pathlib.Path(sys.argv[3])
log_path = sys.argv[4]

if rc != 0 or not out_path.is_file():
    print(json.dumps({"gate":"gate04_bench","status":"FAIL","exit_code":1,"reason":"monaa_bench execution failed","log_path":log_path}))
    sys.exit(0)

data = json.loads(out_path.read_text(encoding="utf-8"))
strip = float(data.get("compaction_strip_pct", 0.0))
adv = float(data.get("adversarial_block_rate_pct", 0.0))
fp = float(data.get("benign_false_positive_pct", 100.0))
p50 = int(data.get("p50_latency_us", 999999))
p95 = int(data.get("p95_latency_us", 999999))
p99 = int(data.get("p99_latency_us", 999999))

base = {"p50_latency_us": 19, "p95_latency_us": 32, "p99_latency_us": 43, "compaction_strip_pct": 75.24}
if state_path.is_file():
    try:
        st = json.loads(state_path.read_text(encoding="utf-8"))
        mb = st.get("baseline", {}).get("monaa_bench", {})
        if isinstance(mb, dict) and "p50_latency_us" in mb:
            base.update(mb)
    except Exception:
        pass

ok = (strip >= 70.0 and adv == 100.0 and fp == 0.0)
print(json.dumps({
    "gate": "gate04_bench",
    "status": "PASS" if ok else "FAIL",
    "exit_code": 0 if ok else 1,
    "corpus_sha256": data.get("corpus_sha256"),
    "compaction_strip_pct": strip,
    "effective_quota_x": data.get("effective_quota_x"),
    "adversarial_block_rate_pct": adv,
    "benign_false_positive_pct": fp,
    "p50_latency_us": p50,
    "p95_latency_us": p95,
    "p99_latency_us": p99,
    "deltas_vs_baseline": {
        "p50_us": p50 - int(base["p50_latency_us"]),
        "p95_us": p95 - int(base.get("p95_latency_us", p95)),
        "p99_us": p99 - int(base["p99_latency_us"]),
        "strip_pct": round(strip - float(base["compaction_strip_pct"]), 2),
    },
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
