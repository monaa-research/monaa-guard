#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
cd "$ROOT_DIR"

BIN_PATH="${1:-${MONAA_GUARD_BIN:-$ROOT_DIR/target/release/monaa-guard}}"
if [[ ! -x "$BIN_PATH" ]]; then
  echo "gate25: binary not executable at $BIN_PATH; building release..." >&2
  cargo build --release --locked
  BIN_PATH="$ROOT_DIR/target/release/monaa-guard"
fi

VER_OUT="$("$BIN_PATH" --version)"
if [[ "$VER_OUT" != "monaa-guard 0.3.3" ]]; then
  echo "gate25 FAIL: expected 'monaa-guard 0.3.3', got '$VER_OUT'" >&2
  exit 1
fi

# Verify gate00..gate24 immutability against repo-local .gate00_24_baseline.sha256 when present
BASELINE_SHA="$ROOT_DIR/scripts/rlvr/.gate00_24_baseline.sha256"
if [[ -f "$BASELINE_SHA" ]]; then
  (cd "$ROOT_DIR" && shasum -a 256 -c "$BASELINE_SHA" >/dev/null)
fi

python3 - "$ROOT_DIR" "$BIN_PATH" <<'PY'
import json
import pathlib
import re
import subprocess
import sys

root = pathlib.Path(sys.argv[1])
bin_path = sys.argv[2]

# Static safety invariant
for entry in ("crates/monaa-guard/src/lib.rs", "crates/monaa-guard/src/main.rs"):
    txt = (root / entry).read_text(encoding="utf-8")
    for req in (
        "#![forbid(unsafe_code)]",
        "#![deny(clippy::unwrap_used)]",
        "#![deny(clippy::expect_used)]",
    ):
        assert req in txt, f"{entry} missing {req}"

for rs in sorted((root / "crates").rglob("*.rs")):
    if "/tests/" in str(rs):
        continue
    prod = rs.read_text(encoding="utf-8").split("#[cfg(test)]", 1)[0]
    assert "#![allow(" not in prod and "#[allow(" not in prod, f"forbidden allow attr in {rs}"
    for line in prod.splitlines():
        st = line.strip()
        if st.startswith("//") or st.startswith('"'):
            continue
        assert not re.match(r"^(?:pub(?:\([^)]*\))?\s+)?unsafe\s+(?:fn|impl|trait|mod|\{)", st), f"unsafe block in {rs}: {st}"
    assert ".unwrap(" not in prod and ".expect(" not in prod, f"unwrap/expect in non-test code {rs}"

def run_mcp(extra_args=()):
    p = subprocess.Popen(
        [bin_path, "mcp", *extra_args],
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
        bufsize=1,
    )
    def rpc(req):
        p.stdin.write(json.dumps(req) + "\n")
        p.stdin.flush()
        line = p.stdout.readline()
        if not line:
            raise RuntimeError(f"MCP EOF: {p.stderr.read()}")
        return json.loads(line)
    init = rpc({
        "jsonrpc": "2.0",
        "id": 1,
        "method": "initialize",
        "params": {"protocolVersion": "2024-11-05", "capabilities": {}, "clientInfo": {"name": "gate25", "version": "0.3.3"}},
    })
    assert init["result"]["serverInfo"]["version"] == "0.3.3"
    p.stdin.write(json.dumps({"jsonrpc": "2.0", "method": "notifications/initialized"}) + "\n")
    p.stdin.flush()
    return p, rpc

# 1. Verify --compact-schema exposes pattern, context_lines, max_lines within <= 4,500 B
proc_c, rpc_c = run_mcp(["--compact-schema"])
list_c = rpc_c({"jsonrpc": "2.0", "id": 2, "method": "tools/list"})
list_c_bytes = len(json.dumps(list_c, separators=(",", ":")))
assert len(json.dumps(list_c)) <= 4500 or list_c_bytes <= 4500
rec_c = next(t for t in list_c["result"]["tools"] if t["name"] == "monaa_recover_lines")
rec_c_props = rec_c["inputSchema"]["properties"]
for required_prop in ("recovery_id", "start_line", "limit", "contains", "pattern", "context_lines", "max_lines"):
    assert required_prop in rec_c_props, f"--compact-schema monaa_recover_lines missing {required_prop}"
proc_c.stdin.close()
proc_c.wait(timeout=5)

# 2. Live stdio session tests
proc, rpc = run_mcp()
req_id = 10

def call_tool(name, arguments):
    global req_id
    resp = rpc({"jsonrpc": "2.0", "id": req_id, "method": "tools/call", "params": {"name": name, "arguments": arguments}})
    req_id += 1
    assert not resp["result"].get("isError", False), f"{name} returned isError: {resp}"
    return resp

# 2a. 1:1 roundtrip on CRLF multi-file diff + brace code (>20KB)
diff_payload = (
    "diff --git a/crates/a.rs b/crates/a.rs\r\n"
    "index 1111111..2222222 100644\r\n"
    "--- a/crates/a.rs\r\n"
    "+++ b/crates/a.rs\r\n"
    "@@ -1,42 +1,42 @@\r\n"
    + "".join(f" let unchanged_a_{i} = {i};\r\n" for i in range(36))
    + "+let termA_sentinel = \"token_a_99\";\r\n"
    + "diff --git a/crates/b.rs b/crates/b.rs\r\n"
    + "index 3333333..4444444 100644\r\n"
    + "--- a/crates/b.rs\r\n"
    + "+++ b/crates/b.rs\r\n"
    + "@@ -100,120 +100,120 @@\r\n"
    + "".join(f" let unchanged_b_{i} = {i * 2};\r\n" for i in range(170))
    + "+let termB_sentinel = \"token_b_42\";\r\n"
)
raw_lines = diff_payload.splitlines()

for q_arg in (None, "what changed in crates/b.rs?"):
    args = {"payload": diff_payload, "record_savings": False}
    if q_arg is not None:
        args["query"] = q_arg
    comp_resp = call_tool("monaa_compact_payload", args)
    comp_text = comp_resp["result"]["content"][0]["text"]
    assert len(comp_text.encode("utf-8")) <= len(diff_payload.encode("utf-8")), "non-inflation violated on diff"
    rid = comp_resp["result"]["_meta"]["recovery_id"]

    marker_matches = re.findall(r"\[folded (\d+)L \(L(\d+)\.\.L(\d+)\)[^\]]*\]", comp_text)
    assert marker_matches, f"expected [folded ...] markers in output:\n{comp_text[:500]}"
    for cnt_s, s_s, e_s in marker_matches:
        cnt, s, e = int(cnt_s), int(s_s), int(e_s)
        assert e - s + 1 == cnt
        chunks = []
        cur_s = s
        rem = cnt
        while rem > 0:
            rec = call_tool("monaa_recover_lines", {"recovery_id": rid, "start_line": cur_s, "limit": min(rem, 120)})
            sc = rec["result"]["structuredContent"]
            chunks.append(sc["content"])
            got = sc["returned_lines"]
            assert got > 0
            cur_s += got
            rem -= got
        recovered_all = "\n".join(chunks)
        expected = "\n".join(raw_lines[s - 1 : e])
        assert recovered_all == expected, f"1:1 diff mismatch at L{s}..L{e}:\nGOT: {recovered_all[:160]}\nEXP: {expected[:160]}"

# Also test large (>20KB) Rust code skeleton `[body folded: lines X..Y]` 1:1 roundtrip
big_rust_lines = []
for fn_i in range(45):
    big_rust_lines.append(f"pub fn worker_fn_{fn_i}(x: usize) -> usize {{")
    for b_i in range(25):
        big_rust_lines.append(f"    let step_{fn_i}_{b_i} = x.wrapping_add({b_i});")
    big_rust_lines.append("    x")
    big_rust_lines.append("}")
big_rust = "\n".join(big_rust_lines) + "\n"
assert len(big_rust) > 20_500
comp_code = call_tool("monaa_compact_payload", {"payload": big_rust, "record_savings": False})
code_text = comp_code["result"]["content"][0]["text"]
assert len(code_text.encode("utf-8")) <= len(big_rust.encode("utf-8"))
code_rid = comp_code["result"]["_meta"]["recovery_id"]
code_markers = re.findall(r"\[body folded: lines (\d+)\.\.(\d+)\]", code_text)
assert len(code_markers) >= 10
rust_raw_lines = big_rust.splitlines()
for s_s, e_s in code_markers[:5]:
    s, e = int(s_s), int(e_s)
    rec = call_tool("monaa_recover_lines", {"recovery_id": code_rid, "start_line": s, "limit": e - s + 1})
    assert rec["result"]["structuredContent"]["content"] == "\n".join(rust_raw_lines[s - 1 : e])

# 2b. Pattern recovery test: buried needles across 200+ line diff in <= 25 lines with exact matches=K
comp_d = call_tool("monaa_compact_payload", {"payload": diff_payload, "record_savings": False})
diff_rid = comp_d["result"]["_meta"]["recovery_id"]
pat_resp = call_tool("monaa_recover_lines", {
    "recovery_id": diff_rid,
    "pattern": "termA_sentinel|termB_sentinel",
    "context_lines": 3,
    "max_lines": 40,
})
pat_sc = pat_resp["result"]["structuredContent"]
assert pat_sc["matched_lines"] == 2, pat_sc
assert pat_sc["truncated"] is False
assert pat_sc["returned_lines"] <= 25
assert "matches=2" in pat_sc["content"]
assert "matches=2" in pat_resp["result"]["content"][0]["text"]
term_a_lno = next(i + 1 for i, l in enumerate(raw_lines) if "termA_sentinel" in l)
term_b_lno = next(i + 1 for i, l in enumerate(raw_lines) if "termB_sentinel" in l)
assert f"L{term_a_lno}: +let termA_sentinel = \"token_a_99\";" in pat_sc["content"]
assert f"L{term_b_lno}: +let termB_sentinel = \"token_b_42\";" in pat_sc["content"]
assert len(pat_sc["content"].splitlines()) <= 25

# Verify matches=K reports pre-truncation count even when max_lines caps output
trunc_resp = call_tool("monaa_recover_lines", {
    "recovery_id": diff_rid,
    "pattern": "unchanged_b_",
    "context_lines": 0,
    "max_lines": 5,
})
trunc_sc = trunc_resp["result"]["structuredContent"]
assert trunc_sc["matched_lines"] == 170
assert trunc_sc["returned_lines"] == 5
assert trunc_sc["truncated"] is True
assert "matches=170" in trunc_sc["content"]

# 2c. Deterministic CI log summary metadata + non-inflation check
ci_lines = [f"2026-12-18T10:09:{i % 60:02d}.100Z test mod_ok::t_{i} ... ok (3ms)" for i in range(42)]
ci_lines += [f"2026-12-18T10:10:{i % 60:02d}.200Z test mod_bad::f_{i} ... fail (8ms)" for i in range(5)]
ci_lines.append("2026-12-18T10:10:55.000Z ##[error]Process completed with exit code 1.")
ci_raw = "\n".join(ci_lines) + "\n"
for q_arg in (None, "test fail exit code"):
    args = {"payload": ci_raw, "record_savings": False}
    if q_arg is not None:
        args["query"] = q_arg
    ci_comp = call_tool("monaa_compact_payload", args)
    ci_txt = ci_comp["result"]["content"][0]["text"]
    assert ci_txt.startswith("[log summary: 48 lines | error=1 | fail=5 | ok=42]"), ci_txt[:120]
    assert len(ci_txt.encode("utf-8")) <= len(ci_raw.encode("utf-8"))

# 2d. 0.0% non-inflation across tricky short payloads
for p in ("", "x", "a: 1\n", "diff --git a/x b/x\n--- a/x\n+++ b/x\n@@ -1 +1 @@\n-1\n+2\n"):
    r_noq = call_tool("monaa_compact_payload", {"payload": p, "record_savings": False})
    assert len(r_noq["result"]["content"][0]["text"].encode("utf-8")) <= len(p.encode("utf-8"))
    r_qry = call_tool("monaa_compact_payload", {"payload": p, "query": "missing_anchor", "token_budget": 10, "record_savings": False})
    assert len(r_qry["result"]["content"][0]["text"].encode("utf-8")) <= len(p.encode("utf-8"))

proc.stdin.close()
proc.wait(timeout=5)
print("[GATE25-PASS] pattern recovery, 1:1 folded line roundtrip, CI log summary, 0.0% non-inflation, safety, and PRE_GATES immutability verified.")
PY
