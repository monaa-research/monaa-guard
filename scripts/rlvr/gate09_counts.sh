#!/usr/bin/env bash
set -euo pipefail

export NO_PROXY="${NO_PROXY:-127.0.0.1,localhost}"
export no_proxy="${no_proxy:-127.0.0.1,localhost}"

REPORT_PATH=""
GATE03_JSON=""
JSON_MODE=0

usage() {
  cat <<'EOF' >&2
Usage: gate09_counts.sh --report FILE --gate03-json FILE [--json]
Parses "N passed", "N failed", "N ignored", breakdown sums, and ambiguous
"N/M ign" shorthand in the report or STOP BLOCK draft, and verifies all counts
match the authoritative gate03_test JSON output.
Exits 0 on pass, 1 on mismatch/ambiguity, 2 on config/missing-input error.
EOF
  exit 2
}

while [[ $# -gt 0 ]]; do
  case "$1" in
    --report)
      [[ $# -ge 2 ]] || usage
      REPORT_PATH="$2"
      shift 2
      ;;
    --gate03-json)
      [[ $# -ge 2 ]] || usage
      GATE03_JSON="$2"
      shift 2
      ;;
    --json)
      JSON_MODE=1
      shift
      ;;
    -h|--help)
      usage
      ;;
    *)
      echo "Unknown argument: $1" >&2
      usage
      ;;
  esac
done

if [[ -z "$REPORT_PATH" ]] || [[ -z "$GATE03_JSON" ]] || [[ ! -f "$REPORT_PATH" ]] || [[ ! -f "$GATE03_JSON" ]]; then
  if [[ "$JSON_MODE" -eq 1 ]]; then
    printf '{"gate":"gate09_counts","status":"ERROR","exit_code":2,"error":"--report and --gate03-json must exist"}\n'
  else
    echo "gate09_counts: --report ($REPORT_PATH) and --gate03-json ($GATE03_JSON) must exist" >&2
  fi
  exit 2
fi

python3 - "$REPORT_PATH" "$GATE03_JSON" "$JSON_MODE" <<'PY'
import json
import re
import sys

report_path = sys.argv[1]
gate03_path = sys.argv[2]
json_mode = sys.argv[3] == "1"

try:
    with open(gate03_path, "r", encoding="utf-8") as fh:
        g3 = json.load(fh)
except Exception as exc:
    payload = {"gate": "gate09_counts", "status": "ERROR", "exit_code": 2, "error": str(exc)}
    print(json.dumps(payload, indent=2) if json_mode else f"gate09_counts: ERROR {exc}")
    sys.exit(2)

# Support both flat keys or nested totals/counts dict
src = g3
for k in ("totals", "counts", "summary"):
    if isinstance(g3.get(k), dict):
        src = g3[k]
        break

if not all(k in src for k in ("passed", "failed", "ignored")):
    payload = {"gate": "gate09_counts", "status": "ERROR", "exit_code": 2, "error": "gate03 json missing passed/failed/ignored"}
    print(json.dumps(payload, indent=2) if json_mode else "gate09_counts: ERROR gate03 json missing passed/failed/ignored")
    sys.exit(2)

exp_passed = int(src["passed"])
exp_failed = int(src["failed"])
exp_ignored = int(src["ignored"])
exp_total_executed = exp_passed + exp_failed
exp_total_with_ignored = exp_passed + exp_failed + exp_ignored

with open(report_path, "r", encoding="utf-8") as fh:
    report_lines = fh.read().splitlines()

RE_PASSED = re.compile(r"\b(\d+)\s+passed\b", re.IGNORECASE)
RE_FAILED = re.compile(r"\b(\d+)\s+failed\b", re.IGNORECASE)
RE_IGNORED = re.compile(r"\b(\d+)\s+ignored\b", re.IGNORECASE)
RE_RAN_TESTS = re.compile(r"\bRan\s+(\d+)\s+tests?\b", re.IGNORECASE)
RE_TOTAL_TESTS = re.compile(r"(?:workspace|full[- ]suite|total)\s+tests?\s*[:=]\s*(\d+)\b", re.IGNORECASE)
RE_AMBIG_IGN = re.compile(r"\b(\d+)/(\d+)\s+ign\b", re.IGNORECASE)
RE_SUM_EXPR = re.compile(r"\b(\d+(?:\s*\+\s*\d+){1,})\s*=\s*(\d+)\b")

mismatches = []
checked_claims = 0

for lineno, line in enumerate(report_lines, start=1):
    for m in RE_PASSED.finditer(line):
        val = int(m.group(1))
        checked_claims += 1
        if val != exp_passed:
            mismatches.append({"line": lineno, "kind": "passed", "claimed": val, "expected": exp_passed, "text": line.strip()[:160]})
    for m in RE_FAILED.finditer(line):
        val = int(m.group(1))
        checked_claims += 1
        if val != exp_failed:
            mismatches.append({"line": lineno, "kind": "failed", "claimed": val, "expected": exp_failed, "text": line.strip()[:160]})
    for m in RE_IGNORED.finditer(line):
        val = int(m.group(1))
        checked_claims += 1
        if val != exp_ignored:
            mismatches.append({"line": lineno, "kind": "ignored", "claimed": val, "expected": exp_ignored, "text": line.strip()[:160]})
    for m in RE_RAN_TESTS.finditer(line):
        val = int(m.group(1))
        checked_claims += 1
        if val not in (exp_total_executed, exp_total_with_ignored):
            mismatches.append({"line": lineno, "kind": "ran_tests", "claimed": val, "expected": exp_total_executed, "text": line.strip()[:160]})
    for m in RE_TOTAL_TESTS.finditer(line):
        val = int(m.group(1))
        checked_claims += 1
        if val not in (exp_total_executed, exp_total_with_ignored):
            mismatches.append({"line": lineno, "kind": "total_tests", "claimed": val, "expected": exp_total_executed, "text": line.strip()[:160]})
    for m in RE_AMBIG_IGN.finditer(line):
        checked_claims += 1
        mismatches.append({
            "line": lineno,
            "kind": "ambiguous_ignored_shorthand",
            "claimed": m.group(0),
            "expected": f"{exp_passed} passed; {exp_ignored} ignored",
            "text": line.strip()[:160],
        })
    for m in RE_SUM_EXPR.finditer(line):
        terms = [int(t.strip()) for t in m.group(1).split("+")]
        claimed_sum = int(m.group(2))
        actual_sum = sum(terms)
        checked_claims += 1
        if actual_sum != claimed_sum:
            mismatches.append({
                "line": lineno,
                "kind": "arithmetic_sum",
                "claimed": claimed_sum,
                "expected": actual_sum,
                "text": line.strip()[:160],
            })

passed = len(mismatches) == 0
exit_code = 0 if passed else 1
payload = {
    "gate": "gate09_counts",
    "status": "PASS" if passed else "FAIL",
    "exit_code": exit_code,
    "expected": {
        "passed": exp_passed,
        "failed": exp_failed,
        "ignored": exp_ignored,
        "total_executed": exp_total_executed,
    },
    "checked_claims": checked_claims,
    "mismatch_count": len(mismatches),
    "mismatches": mismatches,
}

if json_mode:
    print(json.dumps(payload, indent=2))
else:
    print(
        f"gate09_counts: {payload['status']} "
        f"(expected={exp_passed} passed/{exp_failed} failed/{exp_ignored} ignored, "
        f"checked={checked_claims}, mismatches={len(mismatches)})"
    )
    for mm in mismatches:
        print(f"  MISMATCH L{mm['line']} [{mm['kind']}]: claimed={mm['claimed']} expected={mm['expected']} | {mm['text']}")

sys.exit(exit_code)
PY
