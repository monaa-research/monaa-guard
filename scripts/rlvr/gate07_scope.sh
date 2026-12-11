#!/usr/bin/env bash
set -euo pipefail

export NO_PROXY="${NO_PROXY:-127.0.0.1,localhost}"
export no_proxy="${no_proxy:-127.0.0.1,localhost}"

STATE_PATH=".agents/rlvr/state.json"
REPO_ROOT="."
JSON_MODE=0

usage() {
  cat <<'EOF' >&2
Usage: gate07_scope.sh [--state FILE] [--repo DIR] [--json]
Compares git status against declared_scope in state.json and proves Gate 0
dirty/audit files remain byte-identical unless declared in scope.
Exits 0 on pass, 1 on out-of-scope or integrity failure, 2 on config error.
EOF
  exit 2
}

while [[ $# -gt 0 ]]; do
  case "$1" in
    --state)
      [[ $# -ge 2 ]] || usage
      STATE_PATH="$2"
      shift 2
      ;;
    --repo)
      [[ $# -ge 2 ]] || usage
      REPO_ROOT="$2"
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

if [[ ! -f "$STATE_PATH" ]] || [[ ! -d "$REPO_ROOT" ]]; then
  if [[ "$JSON_MODE" -eq 1 ]]; then
    printf '{"gate":"gate07_scope","status":"ERROR","exit_code":2,"error":"state file or repo missing"}\n'
  else
    echo "gate07_scope: state file ($STATE_PATH) or repo ($REPO_ROOT) missing" >&2
  fi
  exit 2
fi

python3 - "$STATE_PATH" "$REPO_ROOT" "$JSON_MODE" <<'PY'
import hashlib
import json
import os
import subprocess
import sys

state_path = sys.argv[1]
repo_root = os.path.abspath(sys.argv[2])
json_mode = sys.argv[3] == "1"

try:
    with open(state_path, "r", encoding="utf-8") as fh:
        state = json.load(fh)
except Exception as exc:
    payload = {"gate": "gate07_scope", "status": "ERROR", "exit_code": 2, "error": str(exc)}
    print(json.dumps(payload, indent=2) if json_mode else f"gate07_scope: ERROR {exc}")
    sys.exit(2)

if not isinstance(state, dict) or state.get("schema") != "rlvr-state-v1":
    payload = {"gate": "gate07_scope", "status": "ERROR", "exit_code": 2, "error": "invalid schema"}
    print(json.dumps(payload, indent=2) if json_mode else "gate07_scope: ERROR invalid schema")
    sys.exit(2)

declared_scope = {
    os.path.normpath(p).replace(os.sep, "/")
    for p in state.get("declared_scope", [])
    if isinstance(p, str) and p.strip()
}
gate0_hashes = {
    os.path.normpath(k).replace(os.sep, "/"): v
    for k, v in state.get("gate0_sha256", {}).items()
    if isinstance(k, str) and isinstance(v, str)
}

def file_sha256(abs_path: str):
    if not os.path.isfile(abs_path):
        return None
    h = hashlib.sha256()
    with open(abs_path, "rb") as fh:
        for chunk in iter(lambda: fh.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()

def is_rlvr_runtime(rel: str) -> bool:
    norm = os.path.normpath(rel).replace(os.sep, "/")
    if norm in (
        ".agents/rlvr/state.json",
        ".agents/rlvr/state.run.json",
        ".agents/rlvr/last-stop-block.txt",
    ):
        return True
    if norm.startswith(".agents/rlvr/runs/"):
        return True
    if norm.startswith(".agents/rlvr/") and (norm.endswith(".log") or norm.endswith(".tmp")):
        return True
    return False

integrity_mismatches = []
for rel, expected in sorted(gate0_hashes.items()):
    if rel in declared_scope or is_rlvr_runtime(rel):
        continue
    actual = file_sha256(os.path.join(repo_root, rel))
    if actual != expected:
        integrity_mismatches.append({
            "file": rel,
            "expected_sha256": expected,
            "actual_sha256": actual,
            "reason": "gate0 baseline file modified or missing outside declared_scope",
        })

# Query git status for tracked/untracked changes
proc = subprocess.run(
    ["git", "-C", repo_root, "status", "--porcelain", "-uall"],
    capture_output=True,
    text=True,
    check=False,
)
if proc.returncode != 0:
    payload = {"gate": "gate07_scope", "status": "ERROR", "exit_code": 2, "error": proc.stderr.strip()}
    print(json.dumps(payload, indent=2) if json_mode else f"gate07_scope: ERROR {proc.stderr.strip()}")
    sys.exit(2)

status_paths = []
for raw_line in proc.stdout.splitlines():
    if len(raw_line) < 4:
        continue
    entry = raw_line[3:]
    if " -> " in entry:
        entry = entry.split(" -> ", 1)[1]
    if entry.startswith('"') and entry.endswith('"'):
        entry = entry[1:-1]
    rel = os.path.normpath(entry).replace(os.sep, "/")
    status_paths.append(rel)

out_of_scope = []
in_scope_changed = []
baseline_dirty_unchanged = []

for rel in sorted(set(status_paths)):
    if is_rlvr_runtime(rel):
        continue
    if rel in declared_scope:
        in_scope_changed.append(rel)
        continue
    if rel in gate0_hashes:
        actual = file_sha256(os.path.join(repo_root, rel))
        if actual == gate0_hashes[rel]:
            baseline_dirty_unchanged.append(rel)
            continue
    out_of_scope.append({
        "file": rel,
        "reason": "modified or untracked file not listed in declared_scope",
    })

passed = (len(integrity_mismatches) == 0) and (len(out_of_scope) == 0)
exit_code = 0 if passed else 1
payload = {
    "gate": "gate07_scope",
    "status": "PASS" if passed else "FAIL",
    "exit_code": exit_code,
    "declared_scope": sorted(declared_scope),
    "in_scope_changed": in_scope_changed,
    "baseline_dirty_unchanged_count": len(baseline_dirty_unchanged),
    "checked_gate0_files": len(gate0_hashes),
    "out_of_scope": out_of_scope,
    "integrity_mismatches": integrity_mismatches,
}

if json_mode:
    print(json.dumps(payload, indent=2))
else:
    print(
        f"gate07_scope: {payload['status']} "
        f"(checked_gate0={len(gate0_hashes)}, in_scope={len(in_scope_changed)}, "
        f"out_of_scope={len(out_of_scope)}, integrity_mismatches={len(integrity_mismatches)})"
    )
    for item in integrity_mismatches:
        print(f"  INTEGRITY FAIL {item['file']}: expected={item['expected_sha256']} actual={item['actual_sha256']}")
    for item in out_of_scope:
        print(f"  OUT OF SCOPE {item['file']}")

sys.exit(exit_code)
PY
