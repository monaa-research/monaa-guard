#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
cd "$ROOT_DIR"

BIN="${MONAA_GUARD_BIN:-$ROOT_DIR/target/release/monaa-guard}"
if [ ! -x "$BIN" ]; then
  echo "[bench] building release binary..."
  CARGO_TARGET_DIR="${CARGO_TARGET_DIR:-$ROOT_DIR/target}" cargo build --release -j 2 -p monaa-guard --bin monaa-guard
  BIN="${CARGO_TARGET_DIR:-$ROOT_DIR/target}/release/monaa-guard"
fi

NO_PROXY=127.0.0.1,localhost no_proxy=127.0.0.1,localhost python3 - "$BIN" <<'PY'
import json
import os
import pathlib
import re
import subprocess
import sys

bin_path = sys.argv[1]

try:
    import tiktoken
    enc = tiktoken.get_encoding("o200k_base")
    tok_mode = "tiktoken (o200k_base)"
    def count_tokens(text: str) -> int:
        return len(enc.encode(text))
except Exception:
    tok_mode = "pure-regex fallback"
    tok_re = re.compile(r"[A-Za-z0-9_]{1,4}|[^\sA-Za-z0-9_]+")
    def count_tokens(text: str) -> int:
        return len(tok_re.findall(text))

def call_mcp(req: dict) -> tuple[dict, str]:
    proc = subprocess.run(
        [bin_path, "mcp"],
        input=json.dumps(req) + "\n",
        text=True,
        capture_output=True,
        check=True,
    )
    line = proc.stdout.strip().splitlines()[0]
    return json.loads(line), line

tl_resp, tl_line = call_mcp({"jsonrpc": "2.0", "id": 1, "method": "tools/list"})
schema_tokens = count_tokens(tl_line)

readme_plus_server = (
    pathlib.Path("README.md").read_text(encoding="utf-8")
    + "\n"
    + pathlib.Path("server.json").read_text(encoding="utf-8")
)
git_diff_n5 = subprocess.check_output(["git", "log", "-p", "-n", "5"], text=True)
find_tree = subprocess.check_output(["find", ".", "-maxdepth", "4"], text=True)
cargo_test_env = os.environ.copy()
cargo_test_env["NO_PROXY"] = "127.0.0.1,localhost"
cargo_test_env["no_proxy"] = "127.0.0.1,localhost"
ctd = cargo_test_env.get("CARGO_TARGET_DIR", "").strip()
if ctd and os.path.basename(os.path.normpath(ctd)) != "target":
    cargo_test_env["CARGO_TARGET_DIR"] = os.path.join(ctd, "target")
cargo_test_log = subprocess.run(
    ["cargo", "test", "-p", "monaa-guard", "--all-targets", "-v"],
    text=True,
    stdout=subprocess.PIPE,
    stderr=subprocess.STDOUT,
    env=cargo_test_env,
).stdout

clean_cases = [
    ("Cargo.lock", pathlib.Path("Cargo.lock").read_text(encoding="utf-8")),
    ("crates/monaa-guard/src/mcp.rs", pathlib.Path("crates/monaa-guard/src/mcp.rs").read_text(encoding="utf-8")),
    ("README.md + server.json", readme_plus_server),
    ("git log -p -n 5", git_diff_n5),
]
noisy_cases = [
    ("find .", find_tree),
    ("cargo test log", cargo_test_log),
]

def run_case(label: str, raw: str) -> dict:
    resp, _ = call_mcp({
        "jsonrpc": "2.0",
        "id": 2,
        "method": "tools/call",
        "params": {"name": "monaa_compact_payload", "arguments": {"payload": raw, "record_savings": False}},
    })
    comp = resp["result"]["content"][0]["text"]
    raw_tok = count_tokens(raw)
    comp_tok = count_tokens(comp)
    pct = ((raw_tok - comp_tok) * 100.0 / raw_tok) if raw_tok > 0 else 0.0
    return {
        "label": label,
        "raw_tok": raw_tok,
        "comp_tok": comp_tok,
        "pct": pct,
        "raw_text": raw,
        "comp_text": comp,
    }

clean_results = [run_case(name, data) for name, data in clean_cases]
noisy_results = [run_case(name, data) for name, data in noisy_cases]
all_results = clean_results + noisy_results

print(f"MONAA-guard Reproducible Benchmark ({tok_mode})")
print(f"Binary       : {bin_path}")
print(f"tools/list   : {schema_tokens} tokens ({len(tl_line)} bytes, zero-cap TDQS mode)")
print("\n[Clean Code / Diff / Lockfile Suite]")
for r in clean_results:
    print(f"  {r['label']:<30s} {r['raw_tok']:>7,d} -> {r['comp_tok']:>6,d} tok ({r['pct']:>5.1f}% cut)")

clean_raw_sum = sum(r["raw_tok"] for r in clean_results)
clean_comp_sum = sum(r["comp_tok"] for r in clean_results)
clean_pct = (clean_raw_sum - clean_comp_sum) * 100.0 / clean_raw_sum if clean_raw_sum else 0.0
mult = clean_raw_sum / max(1, clean_comp_sum)
net_pct = (clean_raw_sum - (clean_comp_sum + schema_tokens)) * 100.0 / clean_raw_sum if clean_raw_sum else 0.0

print(f"  TOTAL CLEAN                  {clean_raw_sum:>7,d} -> {clean_comp_sum:>6,d} tok ({clean_pct:>5.1f}%, {mult:.2f}x | net w/ schema: {net_pct:.1f}%)")

print("\n[Noisy Workspace Logs (Reported Separately)]")
for r in noisy_results:
    print(f"  {r['label']:<30s} {r['raw_tok']:>7,d} -> {r['comp_tok']:>6,d} tok ({r['pct']:>5.1f}% cut)")

raw_8k = sum(1 for r in all_results if r["raw_tok"] <= 8000)
comp_8k = sum(1 for r in all_results if r["comp_tok"] <= 8000)
print(f"\n8,000-Token Cap Survival : {comp_8k}/6 compacted vs {raw_8k}/6 raw")

doc_res = next(r for r in clean_results if r["label"] == "README.md + server.json")
assert doc_res["comp_tok"] <= doc_res["raw_tok"] and doc_res["comp_text"] == doc_res["raw_text"], (
    f"Non-inflation failed on README.md + server.json: raw={doc_res['raw_tok']}, comp={doc_res['comp_tok']}"
)
for tool in tl_resp["result"]["tools"]:
    assert isinstance(tool.get("description"), str) and tool["description"].strip(), f"Missing tool description: {tool.get('name')}"
    for pname, pschema in tool.get("inputSchema", {}).get("properties", {}).items():
        assert isinstance(pschema.get("description"), str) and pschema["description"].strip(), f"Missing description for {tool.get('name')}.{pname}"
assert comp_8k == 6, f"Expected 6/6 <= 8000 tokens, got {comp_8k}/6"
print(f"PASS: 6/6 8,000-token cap survival, 0.0% doc non-inflation, 100% param descriptions verified ({schema_tokens}-tok zero-cap schema).")
PY
