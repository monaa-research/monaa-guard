#!/usr/bin/env bash
set -euo pipefail

# Gate 0: Snapshot git HEAD, status, diffs, dirty/declared SHA-256s, and audit/ backup outside repo.
EVIDENCE_DIR=""
STATE_FILE=".agents/rlvr/state.json"
TASK_ID="cycle-task"
CYCLE_ID="$(date -u +%Y%m%dT%H%M%SZ)"
SCOPE_CSV=""
JSON_MODE=0

while [[ $# -gt 0 ]]; do
  case "$1" in
    --evidence-dir) EVIDENCE_DIR="${2:-}"; shift 2 ;;
    --state) STATE_FILE="${2:-}"; shift 2 ;;
    --task-id) TASK_ID="${2:-}"; shift 2 ;;
    --cycle-id) CYCLE_ID="${2:-}"; shift 2 ;;
    --scope) SCOPE_CSV="${2:-}"; shift 2 ;;
    --json) JSON_MODE=1; shift ;;
    *) echo "unknown arg: $1" >&2; exit 2 ;;
  esac
done

if ! git rev-parse --is-inside-work-tree >/dev/null 2>&1; then
  echo "not inside a git repository" >&2
  exit 2
fi

if [[ -z "$EVIDENCE_DIR" ]]; then
  EVIDENCE_DIR="/tmp/monaa-rlvr-cycle-${CYCLE_ID}"
fi

mkdir -p "$EVIDENCE_DIR"
git rev-parse HEAD > "$EVIDENCE_DIR/git-head.txt"
git branch --show-current > "$EVIDENCE_DIR/git-branch.txt"
git status --short > "$EVIDENCE_DIR/initial-status.txt"
git diff > "$EVIDENCE_DIR/pre-existing-working-tree.patch"
git diff --cached > "$EVIDENCE_DIR/pre-existing-index.patch"

if [[ -d audit ]]; then
  rm -rf "$EVIDENCE_DIR/audit-backup"
  cp -R audit "$EVIDENCE_DIR/audit-backup"
else
  echo "missing required audit/ directory" >&2
  exit 2
fi

python3 - "$STATE_FILE" "$EVIDENCE_DIR" "$TASK_ID" "$CYCLE_ID" "$SCOPE_CSV" "$JSON_MODE" <<'PY'
import hashlib, json, os, pathlib, subprocess, sys

state_path = pathlib.Path(sys.argv[1])
ev_dir = pathlib.Path(sys.argv[2])
task_id = sys.argv[3]
cycle_id = sys.argv[4]
scope_csv = sys.argv[5]
json_mode = sys.argv[6] == "1"

declared_scope = [s.strip() for s in scope_csv.split(",") if s.strip()]

def sha256_file(p: pathlib.Path) -> str:
    return hashlib.sha256(p.read_bytes()).hexdigest()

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

status_out = subprocess.check_output(["git", "status", "--porcelain", "-uall"], text=True)
dirty_files = []
for line in status_out.splitlines():
    if not line.strip():
        continue
    rel = line[3:].strip()
    if " -> " in rel:
        rel = rel.split(" -> ", 1)[1].strip()
    if rel.startswith('"') and rel.endswith('"'):
        rel = rel[1:-1]
    if is_rlvr_runtime(rel):
        continue
    dirty_files.append(rel)

to_hash = sorted(set(dirty_files + declared_scope + [
    "README.md", "AGENTS.md", "CLAUDE.md",
    ".agents/rules/monaa-invariants.md",
    ".agents/skills/monaa-bench-ci/SKILL.md",
    ".agents/rlvr/SPEC.md",
    ".agents/rlvr/state.schema.json",
    ".agents/rlvr/state.seed.json",
    ".agents/rlvr/claims-allowlist.txt",
    ".agents/rlvr/.gitignore",
]))

sha_map = {}
sha_lines = []
for rel in to_hash:
    p = pathlib.Path(rel)
    if p.is_file():
        digest = sha256_file(p)
        sha_map[rel] = digest
        sha_lines.append(f"{digest}  {rel}")

(ev_dir / "initial-sha256.txt").write_text("\n".join(sha_lines) + ("\n" if sha_lines else ""), encoding="utf-8")

head = subprocess.check_output(["git", "rev-parse", "HEAD"], text=True).strip()
branch = subprocess.check_output(["git", "branch", "--show-current"], text=True).strip()

state = {
    "schema": "rlvr-state-v1",
    "cycle_id": cycle_id,
    "task_id": task_id,
    "phase": "REASON",
    "iteration": 0,
    "risk_score": 0,
    "risk_band": "low",
    "declared_scope": declared_scope,
    "gate0_sha256": sha_map,
    "baseline": {
        "head": head,
        "branch": branch,
        "evidence_dir": str(ev_dir),
        "audit_backup": str(ev_dir / "audit-backup"),
        "preexisting_dirty_files": sorted(dirty_files),
        "monaa_bench": {"p50_latency_us": 19, "p95_latency_us": 32, "p99_latency_us": 43, "compaction_strip_pct": 75.24},
        "test_counts": {"passed": 86, "failed": 0, "ignored": 2},
    },
    "gates": {},
    "learn_digest_history": [],
    "escalations": [],
    "stop_conditions_triggered": [],
}

state_path.parent.mkdir(parents=True, exist_ok=True)
state_path.write_text(json.dumps(state, indent=2) + "\n", encoding="utf-8")

out = {
    "gate": "gate00_preserve",
    "status": "PASS",
    "exit_code": 0,
    "evidence_dir": str(ev_dir),
    "head": head,
    "hashed_files": len(sha_map),
    "audit_files": len(list((ev_dir / "audit-backup").glob("*"))),
}
if json_mode:
    print(json.dumps(out))
else:
    print(f"gate00_preserve PASS head={head[:12]} hashed={len(sha_map)} evidence={ev_dir}")
PY
