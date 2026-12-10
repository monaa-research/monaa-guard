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
import hashlib
import json
import pathlib
import subprocess
import sys

bin_path = sys.argv[1]

try:
    import tiktoken
except ImportError as exc:
    print(
        f"ERROR: tiktoken is required for bench.sh ({exc}); install tiktoken with o200k_base encoding.",
        file=sys.stderr,
    )
    sys.exit(1)

enc = tiktoken.get_encoding("o200k_base")
tok_mode = "tiktoken (o200k_base)"
assert tok_mode == "tiktoken (o200k_base)", f"Unexpected tokenizer mode: {tok_mode}"

def count_tokens(text: str) -> int:
    return len(enc.encode(text))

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

git_head = subprocess.check_output(["git", "rev-parse", "HEAD"], text=True).strip()
bin_sha256 = hashlib.sha256(pathlib.Path(bin_path).read_bytes()).hexdigest()

manifest_path = pathlib.Path("benchmarks/claims/manifest.json")
manifest_bytes = manifest_path.read_bytes()
manifest_sha256 = hashlib.sha256(manifest_bytes).hexdigest()
manifest = json.loads(manifest_bytes.decode("utf-8"))
assert manifest.get("schema_version") == "monaa-claims-manifest-v1", (
    f"Unsupported manifest schema_version: {manifest.get('schema_version')}"
)

def load_verified_fixture(fx: dict) -> str:
    fpath = pathlib.Path(fx["path"])
    assert fpath.is_file(), f"Missing manifest fixture: {fpath}"
    raw_bytes = fpath.read_bytes()
    assert len(raw_bytes) == fx["bytes"], (
        f"Byte length mismatch for {fpath}: {len(raw_bytes)} != {fx['bytes']}"
    )
    actual_sha = hashlib.sha256(raw_bytes).hexdigest()
    assert actual_sha == fx["sha256"], (
        f"SHA-256 mismatch for {fpath}: {actual_sha} != {fx['sha256']}"
    )
    return raw_bytes.decode("utf-8")

tl_resp, tl_line = call_mcp({"jsonrpc": "2.0", "id": 1, "method": "tools/list"})
schema_tokens = count_tokens(tl_line)

clean_cases = []
noisy_cases = []
doc_case = None

for fx in manifest.get("fixtures", []):
    if fx.get("kind") != "text":
        continue
    if fx.get("id") == "clean_doc_non_inflation":
        doc_case = (fx["id"], load_verified_fixture(fx))
        continue
    if fx.get("claim_scope") != "public_claim":
        continue
    cat = fx.get("category")
    if cat in ("clean_code", "diff", "lockfile"):
        clean_cases.append((fx["id"], load_verified_fixture(fx)))
    elif cat in ("noisy_build_log", "tree_log"):
        noisy_cases.append((fx["id"], load_verified_fixture(fx)))

assert clean_cases, "Manifest yielded no clean_cases"
assert noisy_cases, "Manifest yielded no noisy_cases"
assert doc_case is not None, "Manifest missing clean_doc_non_inflation fixture"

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
doc_res = run_case(doc_case[0], doc_case[1])
all_results = clean_results + noisy_results + [doc_res]
total_cases = len(all_results)

print(f"MONAA-guard Reproducible Benchmark ({tok_mode})")
assert tok_mode == "tiktoken (o200k_base)"
print(f"HEAD         : {git_head}")
print(f"Binary       : {bin_path}")
print(f"Binary SHA   : {bin_sha256}")
print(f"Manifest SHA : {manifest_sha256}")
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

print("\n[Non-Inflation Control (Excluded from Suites)]")
print(f"  {doc_res['label']:<30s} {doc_res['raw_tok']:>7,d} -> {doc_res['comp_tok']:>6,d} tok ({doc_res['pct']:>5.1f}% cut)")

raw_8k = sum(1 for r in all_results if r["raw_tok"] <= 8000)
comp_8k = sum(1 for r in all_results if r["comp_tok"] <= 8000)
print(f"\n8,000-Token Cap Survival : {comp_8k}/{total_cases} compacted vs {raw_8k}/{total_cases} raw")

_doc_comp = doc_res["comp_text"]
_doc_raw  = doc_res["raw_text"]
_doc_comp_tok = doc_res["comp_tok"]
_doc_raw_tok  = doc_res["raw_tok"]
_doc_ok = (
    len(_doc_comp) <= len(_doc_raw)
    and _doc_comp_tok <= _doc_raw_tok
    and _doc_comp.rstrip("\n") == _doc_raw.rstrip("\n")
)
assert _doc_ok, (
    f"Non-inflation failed on {doc_res['label']}: "
    f"raw={_doc_raw_tok} tok / {len(_doc_raw)} bytes, "
    f"comp={_doc_comp_tok} tok / {len(_doc_comp)} bytes"
)
for tool in tl_resp["result"]["tools"]:
    assert isinstance(tool.get("description"), str) and tool["description"].strip(), f"Missing tool description: {tool.get('name')}"
    for pname, pschema in tool.get("inputSchema", {}).get("properties", {}).items():
        assert isinstance(pschema.get("description"), str) and pschema["description"].strip(), f"Missing description for {tool.get('name')}.{pname}"
assert comp_8k == total_cases, f"Expected {total_cases}/{total_cases} <= 8000 tokens, got {comp_8k}/{total_cases}"
print(f"PASS: {comp_8k}/{total_cases} 8,000-token cap survival, 0.0% doc non-inflation, 100% param descriptions verified ({schema_tokens}-tok zero-cap schema).")
PY
