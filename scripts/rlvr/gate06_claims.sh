#!/usr/bin/env bash
set -euo pipefail

export NO_PROXY="${NO_PROXY:-127.0.0.1,localhost}"
export no_proxy="${no_proxy:-127.0.0.1,localhost}"

ROOT="."
ALLOWLIST=""
JSON_MODE=0

usage() {
  cat <<'EOF' >&2
Usage: gate06_claims.sh [--root DIR] [--allowlist FILE] [--json]
Scans the repository (excluding .git/, audit/, target/, .vscode/, node_modules/)
for retired Cycle 11 claims. Exits 0 on clean pass, 1 on hits or invalid allowlist,
2 on configuration/usage error.
EOF
  exit 2
}

while [[ $# -gt 0 ]]; do
  case "$1" in
    --root)
      [[ $# -ge 2 ]] || usage
      ROOT="$2"
      shift 2
      ;;
    --allowlist)
      [[ $# -ge 2 ]] || usage
      ALLOWLIST="$2"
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

if [[ ! -d "$ROOT" ]]; then
  if [[ "$JSON_MODE" -eq 1 ]]; then
    printf '{"gate":"gate06_claims","status":"ERROR","exit_code":2,"error":"root directory not found: %s"}\n' "$ROOT"
  else
    echo "gate06_claims: root directory not found: $ROOT" >&2
  fi
  exit 2
fi

if [[ -z "$ALLOWLIST" ]]; then
  if [[ -f "$ROOT/.agents/rlvr/claims-allowlist.txt" ]]; then
    ALLOWLIST="$ROOT/.agents/rlvr/claims-allowlist.txt"
  fi
elif [[ ! -f "$ALLOWLIST" ]]; then
  if [[ "$JSON_MODE" -eq 1 ]]; then
    printf '{"gate":"gate06_claims","status":"ERROR","exit_code":2,"error":"allowlist file not found: %s"}\n' "$ALLOWLIST"
  else
    echo "gate06_claims: allowlist file not found: $ALLOWLIST" >&2
  fi
  exit 2
fi

python3 - "$ROOT" "$ALLOWLIST" "$JSON_MODE" <<'PY'
import json
import os
import re
import sys

root = os.path.abspath(sys.argv[1])
allowlist_path = sys.argv[2]
json_mode = sys.argv[3] == "1"

SKIP_DIRS = {".git", "audit", "target", ".vscode", "node_modules"}
SKIP_REL_PREFIXES = (".agents/rlvr/runs/",)
SKIP_EXACT_REL = {".agents/rlvr/claims-allowlist.txt"}

allowlist = {}
invalid_allowlist = []

if allowlist_path and os.path.exists(allowlist_path):
    with open(allowlist_path, "r", encoding="utf-8") as fh:
        raw = fh.read()
    lines = raw.splitlines() if raw else []
    for idx, raw_line in enumerate(lines, start=1):
        stripped = raw_line.strip()
        if not stripped:
            invalid_allowlist.append({
                "allowlist_line": idx,
                "raw": raw_line,
                "reason": "empty allowlist entry is forbidden; remove blank lines or add '#' comment",
            })
            continue
        if stripped.startswith("#"):
            continue
        m = re.match(r"^([^:\s]+):(\d+)\s*\|\s*(.*)$", stripped)
        if not m:
            # Also accept whitespace separation only if non-empty reason follows file:line
            m2 = re.match(r"^([^:\s]+):(\d+)\s+(.+)$", stripped)
            if not m2:
                invalid_allowlist.append({
                    "allowlist_line": idx,
                    "raw": raw_line,
                    "reason": "expected 'file:line | one-line justification'",
                })
                continue
            rel, lineno, reason = m2.group(1), int(m2.group(2)), m2.group(3).strip()
        else:
            rel, lineno, reason = m.group(1), int(m.group(2)), m.group(3).strip()
        if not reason:
            invalid_allowlist.append({
                "allowlist_line": idx,
                "raw": raw_line,
                "reason": "empty justification on allowlist entry",
            })
            continue
        norm_rel = os.path.normpath(rel).replace(os.sep, "/")
        allowlist[(norm_rel, lineno)] = reason

# Cycle 11 Claim ID patterns for retired strings
PATTERNS = [
    ("C01_76_4_PCT", re.compile(r"76\.4")),
    ("C02_4_24_X", re.compile(r"4\.24\s*x", re.IGNORECASE)),
    ("C03_6_9_US", re.compile(r"6\s*[-\u2013]\s*9\s*(?:us|\u00b5s|\u03bcs|microseconds?)", re.IGNORECASE)),
    ("C04_3_5_3_7_TURNS", re.compile(r"3\.[57]\s*x", re.IGNORECASE)),
    ("C05_DOLLAR_7_81", re.compile(r"\$7\.81")),
    ("C06_DOLLAR_13_39", re.compile(r"\$13\.39")),
    ("C08_27_HOOK_PRETOOL", re.compile(r"(?:\b27\b.{0,80}hook[\s_-]+pre-?tool|hook[\s_-]+pre-?tool.{0,80}\b27\b)", re.IGNORECASE)),
]
RE_17_8X = re.compile(r"17\.8\s*x", re.IGNORECASE)
RE_17_8X_QUALIFIER = re.compile(r"(?:billing|kv-prefix|kv[\s_-]+prefix|kv[\s_-]+cache)", re.IGNORECASE)

TEXT_EXT_SKIP = {
    ".png", ".jpg", ".jpeg", ".gif", ".webp", ".ico", ".woff", ".woff2",
    ".ttf", ".eot", ".wasm", ".bin", ".exe", ".dll", ".so", ".dylib",
    ".a", ".rlib", ".rmeta", ".zip", ".gz", ".tar", ".pdf",
}

hits = []
allowlisted_hits = []
files_scanned = 0

for dirpath, dirnames, filenames in os.walk(root):
    dirnames[:] = sorted(d for d in dirnames if d not in SKIP_DIRS)
    for fname in sorted(filenames):
        fpath = os.path.join(dirpath, fname)
        rel = os.path.relpath(fpath, root).replace(os.sep, "/")
        if any(rel.startswith(pref) for pref in SKIP_REL_PREFIXES):
            continue
        if rel in SKIP_EXACT_REL:
            continue
        _, ext = os.path.splitext(fname.lower())
        if ext in TEXT_EXT_SKIP:
            continue
        try:
            with open(fpath, "rb") as fh:
                chunk = fh.read()
        except OSError:
            continue
        if b"\x00" in chunk:
            continue
        try:
            text = chunk.decode("utf-8")
        except UnicodeDecodeError:
            text = chunk.decode("utf-8", errors="replace")

        files_scanned += 1
        for lineno, line in enumerate(text.splitlines(), start=1):
            matched_ids = []
            for cid, pat in PATTERNS:
                if pat.search(line):
                    matched_ids.append(cid)
            if RE_17_8X.search(line) and not RE_17_8X_QUALIFIER.search(line):
                matched_ids.append("C07_UNQUALIFIED_17_8X")
            if not matched_ids:
                continue

            entry = {
                "file": rel,
                "line": lineno,
                "claims": matched_ids,
                "snippet": line.strip()[:180],
            }
            reason = allowlist.get((rel, lineno))
            if reason:
                entry["allowlist_reason"] = reason
                allowlisted_hits.append(entry)
            else:
                hits.append(entry)

passed = (len(hits) == 0) and (len(invalid_allowlist) == 0)
exit_code = 0 if passed else 1
payload = {
    "gate": "gate06_claims",
    "status": "PASS" if passed else "FAIL",
    "exit_code": exit_code,
    "root": root,
    "allowlist": allowlist_path,
    "files_scanned": files_scanned,
    "hit_count": len(hits),
    "allowlisted_count": len(allowlisted_hits),
    "invalid_allowlist_count": len(invalid_allowlist),
    "hits": hits,
    "allowlisted": allowlisted_hits,
    "invalid_allowlist": invalid_allowlist,
}

if json_mode:
    print(json.dumps(payload, indent=2))
else:
    print(f"gate06_claims: {payload['status']} (scanned={files_scanned}, hits={len(hits)}, allowlisted={len(allowlisted_hits)}, invalid_allowlist={len(invalid_allowlist)})")
    for err in invalid_allowlist:
        print(f"  INVALID ALLOWLIST L{err['allowlist_line']}: {err['reason']} -> {err['raw']!r}")
    for h in hits:
        print(f"  HIT {h['file']}:{h['line']} [{','.join(h['claims'])}] {h['snippet']}")

sys.exit(exit_code)
PY
