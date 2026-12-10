#!/usr/bin/env bash
set -euo pipefail

export NO_PROXY="${NO_PROXY:-127.0.0.1,localhost}"
export no_proxy="${no_proxy:-127.0.0.1,localhost}"

STATE_PATH=".agents/rlvr/state.json"
REPO_ROOT="."
EVIDENCE_DIR=""
REPORT_PATH=""
RECOMMENDATION="A. Code-embedded claims cleanup (fix remaining C01/C02/C03/C07 literals in mcp.rs, compactor.rs, license.rs, main.rs, guard_tdd.rs, and install scripts detected by gate06_claims.sh)."
JSON_MODE=0
COMPUTE_RISK_ONLY=0
NO_WRITE_STATE=0

# Optional synthetic overrides for deterministic unit tests (rlvr_engine_tdd)
OVR_DIFF_LINES=""
OVR_FILES_TOUCHED=""
OVR_TOUCHES_CRITICAL=""
OVR_CLAIM_STRINGS=""
OVR_TEST_DELTA=""

usage() {
  cat <<'EOF' >&2
Usage: rlvr_run.sh [OPTIONS]
Options:
  --state FILE             Path to state.json (default: .agents/rlvr/state.json)
  --repo DIR               Repository root (default: .)
  --evidence-dir DIR       Directory for raw gate artifacts
  --report FILE            Audit report / STOP BLOCK draft for gate09_counts
  --recommendation TEXT    Next cycle recommendation string for STOP BLOCK
  --compute-risk-only      Compute 5-signal risk score/band and exit 0
  --no-write-state         Do not update state.json
  --json                   Emit machine-readable JSON + stop_block text
  --diff-lines N           Override diff_lines metric (testing)
  --files-touched N        Override files_touched metric (testing)
  --touches-critical 0|1|2 Override touches_critical signal (testing)
  --claim-strings 0|1|2    Override claim_strings_changed signal (testing)
  --test-count-delta N     Override test_count_delta (testing)
Exits 0 on all required gates PASS, 1 on any gate FAIL or stop condition, 2 on error.
EOF
  exit 2
}

while [[ $# -gt 0 ]]; do
  case "$1" in
    --state) [[ $# -ge 2 ]] || usage; STATE_PATH="$2"; shift 2 ;;
    --repo) [[ $# -ge 2 ]] || usage; REPO_ROOT="$2"; shift 2 ;;
    --evidence-dir) [[ $# -ge 2 ]] || usage; EVIDENCE_DIR="$2"; shift 2 ;;
    --report) [[ $# -ge 2 ]] || usage; REPORT_PATH="$2"; shift 2 ;;
    --recommendation) [[ $# -ge 2 ]] || usage; RECOMMENDATION="$2"; shift 2 ;;
    --compute-risk-only) COMPUTE_RISK_ONLY=1; shift ;;
    --no-write-state) NO_WRITE_STATE=1; shift ;;
    --json) JSON_MODE=1; shift ;;
    --diff-lines) [[ $# -ge 2 ]] || usage; OVR_DIFF_LINES="$2"; shift 2 ;;
    --files-touched) [[ $# -ge 2 ]] || usage; OVR_FILES_TOUCHED="$2"; shift 2 ;;
    --touches-critical) [[ $# -ge 2 ]] || usage; OVR_TOUCHES_CRITICAL="$2"; shift 2 ;;
    --claim-strings) [[ $# -ge 2 ]] || usage; OVR_CLAIM_STRINGS="$2"; shift 2 ;;
    --test-count-delta) [[ $# -ge 2 ]] || usage; OVR_TEST_DELTA="$2"; shift 2 ;;
    -h|--help) usage ;;
    *) echo "Unknown argument: $1" >&2; usage ;;
  esac
done

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"

SEED_PATH=".agents/rlvr/state.seed.json"
if [[ ! -f "$STATE_PATH" ]]; then
  if [[ "$STATE_PATH" == ".agents/rlvr/state.json" ]] && [[ -f "$SEED_PATH" ]]; then
    if [[ "$COMPUTE_RISK_ONLY" -eq 1 ]] || [[ "$NO_WRITE_STATE" -eq 1 ]]; then
      STATE_PATH="$SEED_PATH"
    else
      mkdir -p "$(dirname "$STATE_PATH")"
      cp "$SEED_PATH" "$STATE_PATH"
    fi
  else
    echo "rlvr_run: state file not found: $STATE_PATH (seed path $SEED_PATH unavailable or non-default --state)" >&2
    exit 2
  fi
fi

if [[ -z "$EVIDENCE_DIR" ]]; then
  EVIDENCE_DIR="$(mktemp -d "${TMPDIR:-/tmp}/monaa-rlvr-run.XXXXXX")"
else
  mkdir -p "$EVIDENCE_DIR"
fi

python3 - "$STATE_PATH" "$REPO_ROOT" "$SCRIPT_DIR" "$EVIDENCE_DIR" "$REPORT_PATH" \
  "$RECOMMENDATION" "$COMPUTE_RISK_ONLY" "$NO_WRITE_STATE" "$JSON_MODE" \
  "$OVR_DIFF_LINES" "$OVR_FILES_TOUCHED" "$OVR_TOUCHES_CRITICAL" \
  "$OVR_CLAIM_STRINGS" "$OVR_TEST_DELTA" <<'PY'
import json
import os
import re
import subprocess
import sys

(
    state_path, repo_root, script_dir, evidence_dir, report_path,
    recommendation, compute_risk_only_s, no_write_state_s, json_mode_s,
    ovr_diff_lines, ovr_files_touched, ovr_touches_critical,
    ovr_claim_strings, ovr_test_delta,
) = sys.argv[1:15]

compute_risk_only = compute_risk_only_s == "1"
no_write_state = no_write_state_s == "1"
json_mode = json_mode_s == "1"
repo_root = os.path.abspath(repo_root)

try:
    with open(state_path, "r", encoding="utf-8") as fh:
        state = json.load(fh)
except Exception as exc:
    print(json.dumps({"status": "ERROR", "exit_code": 2, "error": str(exc)}))
    sys.exit(2)

if state.get("schema") != "rlvr-state-v1":
    print(json.dumps({"status": "ERROR", "exit_code": 2, "error": "invalid state schema"}))
    sys.exit(2)

declared_scope = [
    os.path.normpath(p).replace(os.sep, "/")
    for p in state.get("declared_scope", [])
    if isinstance(p, str) and p.strip()
]

# Gather live scope metrics if not overridden
CRITICAL_SRC_BASENAMES = {"policy.rs", "compactor.rs", "hook.rs", "mcp.rs"}
HIGH_VIS_CLAIM_FILES = {
    "README.md", "llms.txt", "llms-full.txt", "install.sh", "install.ps1",
    "server.json", "glama.json", ".github/workflows/release.yml",
    "crates/monaa-guard/src/mcp.rs",
}
INTERNAL_CLAIM_DOCS = {"AGENTS.md", "CLAUDE.md", "benchmarks/claims/README.md"}

def extract_patch_chunks(patch_text):
    chunks = {}
    cur = None
    buf = []
    for line in patch_text.splitlines():
        if line.startswith("diff --git a/"):
            if cur is not None:
                chunks[cur] = buf
            parts = line.split(" b/", 1)
            cur = os.path.normpath(parts[1]).replace(os.sep, "/") if len(parts) == 2 else None
            buf = [line]
        elif cur is not None:
            buf.append(line)
    if cur is not None:
        chunks[cur] = buf
    return chunks

def compute_git_diff_metrics():
    import difflib
    if not declared_scope:
        return 0, 0
    base_chunks = {}
    base_ev = state.get("baseline", {}).get("evidence_dir", "")
    patch_path = os.path.join(base_ev, "pre-existing-working-tree.patch") if base_ev else ""
    if patch_path and os.path.isfile(patch_path):
        with open(patch_path, "r", encoding="utf-8", errors="replace") as fh:
            base_chunks = extract_patch_chunks(fh.read())

    total_lines = 0
    touched = set()
    p = subprocess.run(
        ["git", "-C", repo_root, "diff", "HEAD", "--"] + declared_scope,
        capture_output=True, text=True, check=False,
    )
    now_chunks = extract_patch_chunks(p.stdout if p.returncode == 0 else "")
    for f in declared_scope:
        norm_f = os.path.normpath(f).replace(os.sep, "/")
        if norm_f in now_chunks or norm_f in base_chunks:
            b_lines = base_chunks.get(norm_f, [])
            n_lines = now_chunks.get(norm_f, [])
            if b_lines:
                delta = [
                    l for l in difflib.unified_diff(b_lines, n_lines, n=0)
                    if (l.startswith("+") or l.startswith("-"))
                    and not l.startswith(("+++", "---"))
                    and not l[1:].startswith(("@@", "diff ", "index "))
                ]
                changed = len(delta)
            else:
                changed = sum(
                    1 for l in n_lines
                    if (l.startswith("+") or l.startswith("-")) and not l.startswith(("+++", "---"))
                )
            total_lines += changed
            if changed > 0:
                touched.add(norm_f)
        else:
            # New untracked file in declared_scope not present at baseline
            abs_p = os.path.join(repo_root, norm_f)
            if os.path.isfile(abs_p) and norm_f not in state.get("gate0_sha256", {}):
                with open(abs_p, "r", encoding="utf-8", errors="replace") as fh:
                    cnt = len(fh.read().splitlines())
                total_lines += cnt
                touched.add(norm_f)
    return total_lines, len(touched) if touched else len(declared_scope)

live_diff_lines, live_files_touched = compute_git_diff_metrics()
diff_lines = int(ovr_diff_lines) if ovr_diff_lines else live_diff_lines
files_touched = int(ovr_files_touched) if ovr_files_touched else live_files_touched

sig_diff = 0 if diff_lines < 50 else (1 if diff_lines <= 200 else 2)
sig_files = 0 if files_touched <= 1 else (1 if files_touched <= 5 else 2)

if ovr_touches_critical:
    sig_crit = int(ovr_touches_critical)
else:
    sig_crit = 0
    for f in declared_scope:
        base = os.path.basename(f)
        if f.startswith("crates/monaa-guard/src/") and base in CRITICAL_SRC_BASENAMES:
            sig_crit = max(sig_crit, 2)
        elif f.startswith("crates/") or f.startswith("benchmarks/") or f in ("bench.sh", ".github/workflows/ci.yml"):
            sig_crit = max(sig_crit, 1)

if ovr_claim_strings:
    sig_claims = int(ovr_claim_strings)
else:
    sig_claims = 0
    for f in declared_scope:
        if f in HIGH_VIS_CLAIM_FILES:
            sig_claims = max(sig_claims, 2)
        elif f in INTERNAL_CLAIM_DOCS or f.startswith("audit/") or f.startswith("docs/"):
            sig_claims = max(sig_claims, 1)

if ovr_test_delta:
    test_delta = int(ovr_test_delta)
else:
    test_delta = 1 if any("tests/" in f for f in declared_scope) else 0
sig_tests = 0 if test_delta > 0 else (1 if test_delta == 0 else 2)

risk_score = sig_diff + sig_files + sig_crit + sig_claims + sig_tests
if risk_score <= 2:
    risk_band = "low"
    max_iters = 3
    human_checkpoint = False
elif risk_score <= 5:
    risk_band = "medium"
    max_iters = 5
    human_checkpoint = True
elif risk_score <= 8:
    risk_band = "high"
    max_iters = 7
    human_checkpoint = True
else:
    risk_band = "critical"
    max_iters = 2
    human_checkpoint = True

BAND_GATES = {
    "low": ["gate07_scope", "gate01_fmt", "gate02_clippy", "gate03_test", "gate04_bench", "gate08_safety"],
    "medium": ["gate07_scope", "gate01_fmt", "gate02_clippy", "gate03_test", "gate04_bench", "gate05_manifest", "gate06_claims", "gate08_safety"],
    "high": ["gate07_scope", "gate01_fmt", "gate02_clippy", "gate03_test", "gate04_bench", "gate05_manifest", "gate06_claims", "gate08_safety", "bench_sh"],
    "critical": ["gate07_scope", "gate01_fmt", "gate02_clippy", "gate03_test", "gate04_bench", "gate05_manifest", "gate06_claims", "gate08_safety", "bench_sh"],
}
required_gates = list(BAND_GATES[risk_band])
if report_path:
    required_gates.append("gate09_counts")

risk_payload = {
    "risk_score": risk_score,
    "risk_band": risk_band,
    "max_iterations": max_iters,
    "human_checkpoint_required": human_checkpoint,
    "signals": {
        "diff_lines": {"raw": diff_lines, "score": sig_diff},
        "files_touched": {"raw": files_touched, "score": sig_files},
        "touches_critical": {"score": sig_crit},
        "claim_strings_changed": {"score": sig_claims},
        "test_count_delta": {"raw": test_delta, "score": sig_tests},
    },
    "required_gates": required_gates,
}

if compute_risk_only:
    out = {"status": "OK", "exit_code": 0, **risk_payload}
    print(json.dumps(out, indent=2))
    sys.exit(0)

# Stop conditions pre-check (thrash / budget)
stops = []
hist = state.get("learn_digest_history", [])
if len(hist) >= 2 and hist[-1] == hist[-2]:
    stops.append("thrash")
iteration = int(state.get("iteration", 0))
if iteration > max_iters:
    stops.append("budget")

gate_results = {}
overall_pass = True

def run_gate_cmd(gate_name, cmd, extra_env=None):
    env = os.environ.copy()
    env.setdefault("NO_PROXY", "127.0.0.1,localhost")
    env.setdefault("no_proxy", "127.0.0.1,localhost")
    if extra_env:
        env.update(extra_env)
    proc = subprocess.run(cmd, cwd=repo_root, env=env, capture_output=True, text=True, check=False)
    out_file = os.path.join(evidence_dir, f"{gate_name}.json")
    with open(out_file, "w", encoding="utf-8") as fh:
        fh.write(proc.stdout or proc.stderr)
    parsed = None
    try:
        parsed = json.loads(proc.stdout)
    except Exception:
        parsed = {"raw_tail": (proc.stdout + "\n" + proc.stderr).strip()[-400:]}
    return proc.returncode, parsed, out_file

gate03_json_path = ""

if not stops:
    for gname in required_gates:
        if gname == "gate07_scope":
            rc, data, path = run_gate_cmd(gname, [os.path.join(script_dir, "gate07_scope.sh"), "--state", state_path, "--repo", repo_root, "--json"])
            if rc != 0:
                if isinstance(data, dict) and data.get("out_of_scope"):
                    stops.append("safety")
                if isinstance(data, dict) and data.get("integrity_mismatches"):
                    stops.append("integrity")
        elif gname == "gate01_fmt":
            rc, data, path = run_gate_cmd(gname, [os.path.join(script_dir, "gate01_fmt.sh"), "--evidence-dir", evidence_dir, "--json"])
        elif gname == "gate02_clippy":
            rc, data, path = run_gate_cmd(gname, [os.path.join(script_dir, "gate02_clippy.sh"), "--evidence-dir", evidence_dir, "--json"])
        elif gname == "gate03_test":
            rc, data, path = run_gate_cmd(gname, [os.path.join(script_dir, "gate03_test.sh"), "--evidence-dir", evidence_dir, "--json"])
            gate03_json_path = path
        elif gname == "gate04_bench":
            rc, data, path = run_gate_cmd(gname, [os.path.join(script_dir, "gate04_bench.sh"), "--evidence-dir", evidence_dir, "--state", state_path, "--json"])
        elif gname == "gate05_manifest":
            rc, data, path = run_gate_cmd(gname, [os.path.join(script_dir, "gate05_manifest.sh"), "--evidence-dir", evidence_dir, "--json"])
        elif gname == "gate06_claims":
            rc, data, path = run_gate_cmd(gname, [os.path.join(script_dir, "gate06_claims.sh"), "--root", repo_root, "--json"])
        elif gname == "gate08_safety":
            rc, data, path = run_gate_cmd(gname, [os.path.join(script_dir, "gate08_safety.sh"), "--repo", repo_root, "--json"])
        elif gname == "bench_sh":
            rc, data, path = run_gate_cmd(gname, ["bash", "./bench.sh"])
        elif gname == "gate09_counts":
            if not gate03_json_path or not report_path:
                rc, data, path = 2, {"status": "ERROR", "error": "missing gate03 json or report"}, ""
            else:
                rc, data, path = run_gate_cmd(gname, [os.path.join(script_dir, "gate09_counts.sh"), "--report", report_path, "--gate03-json", gate03_json_path, "--json"])
        else:
            rc, data, path = 2, {"status": "ERROR", "error": f"unknown gate {gname}"}, ""

        status = "PASS" if rc == 0 else ("ERROR" if rc == 2 else "FAIL")
        gate_results[gname] = {"status": status, "exit_code": rc, "artifact": path, "summary": data}
        if rc != 0:
            overall_pass = False
            break
else:
    overall_pass = False

if overall_pass and not stops:
    stops.append("success")

state["risk_score"] = risk_score
state["risk_band"] = risk_band
state["gates"] = {k: {"status": v["status"], "exit_code": v["exit_code"]} for k, v in gate_results.items()}
state["stop_conditions_triggered"] = sorted(set(stops))
if overall_pass and not human_checkpoint:
    state["phase"] = "NEXT"
elif not overall_pass:
    state["phase"] = "REFINE"

if not no_write_state:
    with open(state_path, "w", encoding="utf-8") as fh:
        json.dump(state, fh, indent=2)
        fh.write("\n")

head_proc = subprocess.run(["git", "-C", repo_root, "rev-parse", "HEAD"], capture_output=True, text=True, check=False)
head_sha = head_proc.stdout.strip() or "UNKNOWN"

fmt_status = gate_results.get("gate01_fmt", {}).get("status", "NOT_RUN")
clippy_status = gate_results.get("gate02_clippy", {}).get("status", "NOT_RUN")

g3_sum = gate_results.get("gate03_test", {}).get("summary", {})
if isinstance(g3_sum, dict) and "passed" in g3_sum:
    test_line = f"{g3_sum['passed']} passed, {g3_sum['failed']} failed, {g3_sum['ignored']} ignored"
else:
    test_line = "NOT_RUN"

scope_res = gate_results.get("gate07_scope", {})
scope_sum = scope_res.get("summary", {}) if isinstance(scope_res.get("summary"), dict) else {}
dirty_preserved = "YES" if scope_res.get("status") == "PASS" else ("NO" if scope_res.get("status") == "FAIL" else "NOT_RUN")

safety_res = gate_results.get("gate08_safety", {})
safety_sum = safety_res.get("summary", {}) if isinstance(safety_res.get("summary"), dict) else {}
viols = safety_sum.get("code_violations", []) if isinstance(safety_sum, dict) else []
rules_hit = {v.get("rule") for v in viols if isinstance(v, dict)}
weakened = "YES" if "ignore_test" in rules_hit else "NO"
unsafe_flag = "YES" if "unsafe" in rules_hit else "NO"
unwrap_flag = "YES" if "unwrap_expect_prod" in rules_hit else "NO"
allow_flag = "YES" if "allow_lint" in rules_hit else "NO"
secret_scan = "PASS" if (safety_res.get("status") == "PASS" and not safety_sum.get("secret_hits")) else ("FAIL" if safety_res.get("status") == "FAIL" else "NOT_RUN")

prod_files = [f for f in declared_scope if f.startswith("crates/monaa-guard/src/")]
test_files = [f for f in declared_scope if not f.startswith("crates/monaa-guard/src/")]
starting_head = state.get("baseline", {}).get("head", head_sha)

stop_block = "\n".join([
    "STOP BLOCK",
    f"- Starting HEAD / Ending HEAD: {starting_head} / {head_sha}",
    f"- cargo fmt / clippy: {fmt_status} / {clippy_status}",
    f"- full suite: {test_line}",
    f"- Production files changed: {', '.join(prod_files) if prod_files else 'NONE'}",
    f"- Tests changed: {', '.join(test_files) if test_files else 'NONE'}",
    f"- Pre-existing dirty files preserved: {dirty_preserved}",
    f"- Tests weakened, deleted or ignored: {weakened}",
    f"- Unsafe / unwrap outside tests / lint suppressions added: {unsafe_flag}, {unwrap_flag}, {allow_flag}",
    f"- Secret-pattern scan: {secret_scan}",
    f"- Evidence directory: {evidence_dir}",
    f"- Report path: {report_path or 'N/A'}",
    f"- Next cycle recommendation: {recommendation}",
    '- AWAITING my "NEXT"',
])

final_exit = 0 if overall_pass else (2 if any(v["exit_code"] == 2 for v in gate_results.values()) else 1)
if json_mode:
    print(json.dumps({
        "status": "PASS" if overall_pass else "FAIL",
        "exit_code": final_exit,
        "evidence_dir": evidence_dir,
        **risk_payload,
        "gates": gate_results,
        "stop_conditions_triggered": state["stop_conditions_triggered"],
        "stop_block": stop_block,
    }, indent=2))
else:
    print(stop_block)

sys.exit(final_exit)
PY
