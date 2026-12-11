#!/usr/bin/env bash
set -euo pipefail

export NO_PROXY="${NO_PROXY:-127.0.0.1,localhost}"
export no_proxy="${no_proxy:-127.0.0.1,localhost}"

REPO_ROOT="."
DIFF_FILE=""
JSON_MODE=0

usage() {
  cat <<'EOF' >&2
Usage: gate08_safety.sh [--repo DIR] [--diff-file FILE] [--json]
Scans git diff and new untracked files for:
  - unsafe blocks/fns/impls/traits, unwrap()/expect() outside tests, #[allow(], #[ignore]
  - secret patterns (private keys, AWS keys, ghp_, sk-, Bearer, assignments)
Exits 0 on pass, 1 on safety hit, 2 on config error.
EOF
  exit 2
}

while [[ $# -gt 0 ]]; do
  case "$1" in
    --repo)
      [[ $# -ge 2 ]] || usage
      REPO_ROOT="$2"
      shift 2
      ;;
    --diff-file)
      [[ $# -ge 2 ]] || usage
      DIFF_FILE="$2"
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

if [[ ! -d "$REPO_ROOT" ]]; then
  echo "gate08_safety: repo directory not found: $REPO_ROOT" >&2
  exit 2
fi
if [[ -n "$DIFF_FILE" ]] && [[ ! -f "$DIFF_FILE" ]]; then
  echo "gate08_safety: diff file not found: $DIFF_FILE" >&2
  exit 2
fi

python3 - "$REPO_ROOT" "$DIFF_FILE" "$JSON_MODE" <<'PY'
import json
import os
import re
import subprocess
import sys

repo_root = os.path.abspath(sys.argv[1])
diff_file = sys.argv[2]
json_mode = sys.argv[3] == "1"

RE_UNSAFE_CODE = re.compile(r"(?<![A-Za-z0-9_])unsafe\s*(?:\{|fn\b|impl\b|trait\b|extern\b)")
RE_ALLOW_ATTR = re.compile(r"#!?\[allow\(")
RE_IGNORE_ATTR = re.compile(r"#\[ignore(?:\s*\(|\]|\s*=)")
RE_UNWRAP_EXPECT = re.compile(r"\.(?:unwrap|expect)\s*\(")

# Construct secret regexes dynamically so this script's own source never matches itself.
SECRET_PATTERNS = [
    ("PRIVATE_KEY_HEADER", re.compile("-----BEGIN [A-Z0-9 ]*PRIVATE " + "KEY-----")),
    ("AWS_ACCESS_KEY", re.compile(r"\b(?:" + "AK" + "IA|" + "AS" + r"IA)[0-9A-Z]{16}\b")),
    ("GITHUB_PAT", re.compile(r"\b" + "ghp" + r"_[A-Za-z0-9]{20,}\b|\bgithub_pat_[A-Za-z0-9_]{20,}\b")),
    ("SK_API_KEY", re.compile(r"\b" + "sk" + r"-(?:proj-|live-|test-)?[A-Za-z0-9]{20,}\b")),
    ("BEARER_LITERAL", re.compile(r"\bBearer\s+[A-Za-z0-9\-._~+/]{16,}=*\b")),
    ("ASSIGNED_SECRET", re.compile(
        r"""(?:api_key|apikey|secret_key|webhook_secret|access_token|password|private_key)\s*[:=]\s*["'][A-Za-z0-9/+_=\-]{16,}["']""",
        re.IGNORECASE,
    )),
]

SKIP_DIFF_FILES = {
    "scripts/rlvr/gate08_safety.sh",
    ".agents/rlvr/claims-allowlist.txt",
}

def is_test_path(rel: str) -> bool:
    norm = rel.replace("\\", "/")
    return "/tests/" in norm or norm.startswith("tests/") or norm.endswith("_test.rs")

def in_cfg_test_line(abs_path: str, target_lineno: int) -> bool:
    if is_test_path(abs_path):
        return True
    if not os.path.isfile(abs_path):
        return False
    try:
        with open(abs_path, "r", encoding="utf-8", errors="replace") as fh:
            lines = fh.readlines()
    except OSError:
        return False
    cfg_pending = False
    in_test_mod = False
    brace_depth = 0
    for idx, line in enumerate(lines, start=1):
        stripped = line.strip()
        if "#[cfg(test)]" in stripped:
            cfg_pending = True
        if cfg_pending and ("mod " in stripped or "fn " in stripped or "{" in stripped):
            in_test_mod = True
            brace_depth = 0
            cfg_pending = False
        if in_test_mod:
            brace_depth += line.count("{") - line.count("}")
            if idx == target_lineno:
                return True
            if brace_depth <= 0 and "}" in line:
                in_test_mod = False
        elif idx == target_lineno:
            return False
    return False

code_violations = []
secret_hits = []
files_checked = set()

def check_line(rel: str, lineno: int, text: str, check_rust: bool):
    stripped = text.strip()
    is_comment = stripped.startswith("//") or stripped.startswith("# ")
    if rel in SKIP_DIFF_FILES:
        return
    if check_rust and rel.endswith(".rs") and not is_comment:
        if RE_UNSAFE_CODE.search(text):
            code_violations.append({"file": rel, "line": lineno, "rule": "unsafe", "snippet": stripped[:160]})
        if RE_ALLOW_ATTR.search(text):
            code_violations.append({"file": rel, "line": lineno, "rule": "allow_lint", "snippet": stripped[:160]})
        if RE_IGNORE_ATTR.search(text):
            code_violations.append({"file": rel, "line": lineno, "rule": "ignore_test", "snippet": stripped[:160]})
        if RE_UNWRAP_EXPECT.search(text):
            abs_path = os.path.join(repo_root, rel)
            if not is_test_path(rel) and not in_cfg_test_line(abs_path, lineno):
                code_violations.append({"file": rel, "line": lineno, "rule": "unwrap_expect_prod", "snippet": stripped[:160]})

    # Skip documentation/test prose placeholders for secret scan? Keep strict outside gate08_safety.sh itself
    if not (rel.startswith("scripts/rlvr/") or rel.startswith(".agents/rlvr/")):
        for sname, spat in SECRET_PATTERNS:
            if spat.search(text):
                secret_hits.append({"file": rel, "line": lineno, "pattern": sname})

if diff_file:
    with open(diff_file, "r", encoding="utf-8", errors="replace") as fh:
        diff_text = fh.read()
else:
    p = subprocess.run(
        ["git", "-C", repo_root, "diff", "-U0", "HEAD"],
        capture_output=True,
        text=True,
        check=False,
    )
    diff_text = p.stdout if p.returncode == 0 else ""

cur_file = None
cur_lineno = 0
for raw in diff_text.splitlines():
    if raw.startswith("+++ b/"):
        cur_file = raw[6:].strip()
        files_checked.add(cur_file)
        cur_lineno = 0
    elif raw.startswith("@@ "):
        # Format: @@ -a,b +c,d @@
        plus_part = raw.split("+")[1].split(" ")[0]
        cur_lineno = int(plus_part.split(",")[0])
    elif raw.startswith("+") and not raw.startswith("+++") and cur_file:
        check_line(cur_file, cur_lineno, raw[1:], check_rust=True)
        cur_lineno += 1

# Also inspect untracked files when no explicit --diff-file was given
if not diff_file:
    st = subprocess.run(
        ["git", "-C", repo_root, "status", "--porcelain", "-uall"],
        capture_output=True,
        text=True,
        check=False,
    )
    for line in st.stdout.splitlines():
        if not line.startswith("?? "):
            continue
        rel = line[3:].strip()
        if rel.startswith('"') and rel.endswith('"'):
            rel = rel[1:-1]
        abs_path = os.path.join(repo_root, rel)
        if not os.path.isfile(abs_path) or rel in SKIP_DIFF_FILES:
            continue
        if rel.startswith(".agents/rlvr/runs/"):
            continue
        files_checked.add(rel)
        try:
            with open(abs_path, "rb") as fh:
                data = fh.read()
            if b"\x00" in data:
                continue
            text = data.decode("utf-8", errors="replace")
        except OSError:
            continue
        for idx, fline in enumerate(text.splitlines(), start=1):
            check_line(rel, idx, fline, check_rust=True)

passed = (len(code_violations) == 0) and (len(secret_hits) == 0)
exit_code = 0 if passed else 1
payload = {
    "gate": "gate08_safety",
    "status": "PASS" if passed else "FAIL",
    "exit_code": exit_code,
    "files_checked": len(files_checked),
    "code_violations": code_violations,
    "secret_hits": secret_hits,
}

if json_mode:
    print(json.dumps(payload, indent=2))
else:
    print(f"gate08_safety: {payload['status']} (files={len(files_checked)}, code_violations={len(code_violations)}, secret_hits={len(secret_hits)})")
    for v in code_violations:
        print(f"  VIOLATION {v['file']}:{v['line']} [{v['rule']}] {v['snippet']}")
    for s in secret_hits:
        print(f"  SECRET HIT {s['file']}:{s['line']} [{s['pattern']}]")

sys.exit(exit_code)
PY
