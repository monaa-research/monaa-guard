#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
cd "$ROOT_DIR"

BIN_PATH="${1:-${MONAA_GUARD_BIN:-${CARGO_TARGET_DIR:-$ROOT_DIR/target}/release/monaa-guard}}"
if [[ ! -x "$BIN_PATH" ]]; then
  echo "gate26: binary not executable at $BIN_PATH; building release..." >&2
  cargo build --release --locked
  BIN_PATH="${CARGO_TARGET_DIR:-$ROOT_DIR/target}/release/monaa-guard"
fi

VER_OUT="$("$BIN_PATH" --version)"
if [[ "$VER_OUT" != "monaa-guard 0.3.3" ]]; then
  echo "gate26 FAIL: expected 'monaa-guard 0.3.3', got '$VER_OUT'" >&2
  exit 1
fi

python3 - "$ROOT_DIR" "$BIN_PATH" <<'PY'
import json
import pathlib
import re
import subprocess
import sys
import tempfile
import tiktoken

root = pathlib.Path(sys.argv[1])
bin_path = sys.argv[2]
enc = tiktoken.get_encoding("o200k_base")

# 1. Static safety lint invariant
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

def open_mcp(extra_args=()):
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
        "params": {"protocolVersion": "2024-11-05", "capabilities": {}, "clientInfo": {"name": "gate26", "version": "0.3.3"}},
    })
    assert init["result"]["serverInfo"]["version"] == "0.3.3"
    p.stdin.write(json.dumps({"jsonrpc": "2.0", "method": "notifications/initialized"}) + "\n")
    p.stdin.flush()
    return p, rpc

# 2. Schema checks: bare `mcp` keeps Standard 21,452 B result.tools; `--compact-schema` <= 4,500 B w/ pattern/context_lines/max_lines
p_std, rpc_std = open_mcp()
list_std = rpc_std({"jsonrpc": "2.0", "id": 2, "method": "tools/list"})
std_tools_bytes = len(json.dumps(list_std["result"]["tools"], separators=(",", ":")))
assert std_tools_bytes == 21452, f"Standard tools/list result.tools expected 21452 B, got {std_tools_bytes} B"
rec_std = next(t for t in list_std["result"]["tools"] if t["name"] == "monaa_recover_lines")
assert sorted(rec_std["inputSchema"]["properties"].keys()) == ["contains", "limit", "recovery_id", "start_line"]

p_cmp, rpc_cmp = open_mcp(["--compact-schema"])
list_cmp = rpc_cmp({"jsonrpc": "2.0", "id": 2, "method": "tools/list"})
cmp_full_bytes = len(json.dumps(list_cmp, separators=(",", ":")))
cmp_tools_bytes = len(json.dumps(list_cmp["result"]["tools"], separators=(",", ":")))
assert cmp_full_bytes <= 4500 and cmp_tools_bytes <= 4500, f"--compact-schema exceeded 4500 B: full={cmp_full_bytes}, tools={cmp_tools_bytes}"
rec_cmp = next(t for t in list_cmp["result"]["tools"] if t["name"] == "monaa_recover_lines")
for prop in ("recovery_id", "start_line", "limit", "contains", "pattern", "context_lines", "max_lines"):
    assert prop in rec_cmp["inputSchema"]["properties"], f"--compact-schema missing {prop}"
p_cmp.stdin.close()
p_cmp.wait(timeout=5)

req_id = 10
def call_tool(name, arguments):
    global req_id
    resp = rpc_std({"jsonrpc": "2.0", "id": req_id, "method": "tools/call", "params": {"name": name, "arguments": arguments}})
    req_id += 1
    assert not resp["result"].get("isError", False), resp
    return resp

# 3. NOQ < 20 KB unified diff: 100% changed +/- non-lockfile code lines + manifest + headers + >3 context collapse + 0.0% inflation
small_diff = (
    "diff --git a/src/auth/token.rs b/src/auth/token.rs\n"
    "index 1111111..2222222 100644\n"
    "--- a/src/auth/token.rs\n"
    "+++ b/src/auth/token.rs\n"
    "@@ -10,50 +10,52 @@ pub fn verify_session() {\n"
    + "".join(f"     let unchanged_ctx_{i} = verify_step({i});\n" for i in range(42))
    + "-    let old_retry_token = 3;\n"
    + "+    let alpha_retry_token = 12;\n"
    + "@@ -90,5 +92,6 @@ pub fn refresh_session() {\n"
    + "     let keep_refresh = true;\n"
    + "-    let old_ttl = 60;\n"
    + "+    let new_ttl = 300;\n"
    + "diff --git a/src/net/legacy.rs b/src/net/breaker.rs\n"
    + "rename from src/net/legacy.rs\n"
    + "rename to src/net/breaker.rs\n"
    + "index 3333333..4444444 100644\n"
    + "--- a/src/net/legacy.rs\n"
    + "+++ b/src/net/breaker.rs\n"
    + "@@ -40,42 +40,43 @@ pub fn open_circuit() {\n"
    + "".join(f"     let filler_net_{i} = state.read({i});\n" for i in range(38))
    + "+    let beta_circuit_breaker = \"strict_half_open\";\n"
    + "+node_modules/noise/a.js\n"
    + "+node_modules/noise/b.js\n"
    + "diff --git a/src/tls/policy.rs b/src/tls/policy.rs\n"
    + "copy from src/tls/base.rs\n"
    + "copy to src/tls/policy.rs\n"
    + "new file mode 100644\n"
    + "--- /dev/null\n"
    + "+++ b/src/tls/policy.rs\n"
    + "@@ -0,0 +1,28 @@\n"
    + "".join(f"+    let padding_cipher_{i} = \"CIPHER_RULE_{i}\";\n" for i in range(26))
    + "+    let gamma_tls_cipher = \"TLS_AES_256_GCM_SHA384\";\n"
    + "diff --git a/Cargo.lock b/Cargo.lock\n"
    + "index 5555555..6666666 100644\n"
    + "--- a/Cargo.lock\n"
    + "+++ b/Cargo.lock\n"
    + "@@ -1,6 +1,6 @@\n"
    + "-[[package]]\n-name = \"old-dep\"\n-version = \"0.1.0\"\n"
    + "+[[package]]\n+name = \"new-dep\"\n+version = \"0.2.0\"\n"
    + "diff --git a/assets/old_banner.png b/assets/old_banner.png\n"
    + "deleted file mode 100644\n"
    + "Binary files a/assets/old_banner.png and /dev/null differ\n"
)
assert 512 <= len(small_diff.encode()) <= 20_000, len(small_diff.encode())
small_noq_resp = call_tool("monaa_compact_payload", {"payload": small_diff, "record_savings": False})
small_noq = small_noq_resp["result"]["content"][0]["text"]
assert len(small_noq.encode()) <= len(small_diff.encode()), "NOQ <20KB inflated"

expected_small_hdrs = [
    "Files changed (5): src/auth/token.rs, src/net/breaker.rs, src/tls/policy.rs, Cargo.lock, assets/old_banner.png",
    "diff --git a/src/auth/token.rs b/src/auth/token.rs",
    "--- a/src/auth/token.rs",
    "+++ b/src/auth/token.rs",
    "rename from src/net/legacy.rs",
    "rename to src/net/breaker.rs",
    "copy from src/tls/base.rs",
    "copy to src/tls/policy.rs",
    "new file mode 100644",
    "deleted file mode 100644",
    "Binary files a/assets/old_banner.png and /dev/null differ",
]
for h in expected_small_hdrs:
    assert h in small_noq, f"NOQ <20KB missing header/manifest: {h}"

expected_changed_code = [
    "-    let old_retry_token = 3;",
    "+    let alpha_retry_token = 12;",
    "-    let old_ttl = 60;",
    "+    let new_ttl = 300;",
    "+    let beta_circuit_breaker = \"strict_half_open\";",
    "+    let gamma_tls_cipher = \"TLS_AES_256_GCM_SHA384\";",
] + [f"+    let padding_cipher_{i} = \"CIPHER_RULE_{i}\";" for i in range(26)]
for ln in expected_changed_code:
    assert ln in small_noq, f"NOQ <20KB dropped changed +/- code line: {ln}"

assert "[compacted 2 build/vendor lines (node_modules/target/.git)]" in small_noq
assert "-old-dep@0.1.0" in small_noq and "+new-dep@0.2.0" in small_noq
small_markers = re.findall(r"\[folded (\d+)L \(L(\d+)\.\.L(\d+)\)[^\]]*\]", small_noq)
assert len(small_markers) >= 2, f"NOQ <20KB failed to collapse >3 unchanged context runs:\n{small_noq}"
small_rid = small_noq_resp["result"]["_meta"]["recovery_id"]
small_raw_lines = small_diff.splitlines()
for cnt_s, s_s, e_s in small_markers:
    cnt, s, e = int(cnt_s), int(s_s), int(e_s)
    rec = call_tool("monaa_recover_lines", {"recovery_id": small_rid, "start_line": s, "limit": cnt})
    assert rec["result"]["structuredContent"]["content"] == "\n".join(small_raw_lines[s - 1 : e])

# 4. NOQ > 20 KB unified diff: retains >= 65% reduction with [folded ...] + manifest + mandatory headers
huge_diff = small_diff + (
    "diff --git a/src/gen/big_table.rs b/src/gen/big_table.rs\n"
    "index 8888888..9999999 100644\n"
    "--- a/src/gen/big_table.rs\n"
    "+++ b/src/gen/big_table.rs\n"
    "@@ -1,500 +1,500 @@\n"
    + "".join(f"+pub const BIG_CONST_{i}: usize = {i * 13};\n" for i in range(460))
)
assert len(huge_diff.encode()) > 20_000
huge_noq = call_tool("monaa_compact_payload", {"payload": huge_diff, "record_savings": False})["result"]["content"][0]["text"]
assert "Files changed (6):" in huge_noq
for h in expected_small_hdrs[1:]:
    assert h in huge_noq, f"NOQ >20KB missing header: {h}"
assert "[folded " in huge_noq and "monaa_recover_lines" in huge_noq
huge_byte_cut = 1.0 - len(huge_noq.encode()) / len(huge_diff.encode())
huge_tok_cut = 1.0 - len(enc.encode(huge_noq)) / len(enc.encode(huge_diff))
assert huge_byte_cut >= 0.65 and huge_tok_cut >= 0.65, f"NOQ >20KB cut too low: bytes={huge_byte_cut:.3f}, o200k={huge_tok_cut:.3f}"

# 5. QRY >= 512 B unified diff: retains >= 65% reduction with [folded ...] + manifest + mandatory headers + queried anchors
qry_diff = call_tool(
    "monaa_compact_payload",
    {
        "payload": small_diff,
        "query": "What are alpha_retry_token, beta_circuit_breaker, and gamma_tls_cipher?",
        "record_savings": False,
    },
)["result"]["content"][0]["text"]
for h in expected_small_hdrs:
    assert h in qry_diff, f"QRY diff missing header: {h}"
for anchor in ("alpha_retry_token = 12", "beta_circuit_breaker", "TLS_AES_256_GCM_SHA384"):
    assert anchor in qry_diff, f"QRY diff missing anchor: {anchor}"
assert "[folded " in qry_diff and "monaa_recover_lines" in qry_diff
qry_byte_cut = 1.0 - len(qry_diff.encode()) / len(small_diff.encode())
qry_tok_cut = 1.0 - len(enc.encode(qry_diff)) / len(enc.encode(small_diff))
assert qry_byte_cut >= 0.65 and qry_tok_cut >= 0.65, f"QRY diff cut too low: bytes={qry_byte_cut:.3f}, o200k={qry_tok_cut:.3f}"

p_std.stdin.close()
p_std.wait(timeout=5)

# 6. CLI `monaa-guard setup --project` writes `--compact-schema` across auto-wired configs and `--undo` removes cleanly
with tempfile.TemporaryDirectory() as tmp:
    sb = pathlib.Path(tmp)
    home = sb / "home"
    proj = sb / "proj"
    (home / ".config/goose").mkdir(parents=True)
    (proj / ".vscode").mkdir(parents=True)
    (proj / ".zed").mkdir(parents=True)
    (proj / ".roo").mkdir(parents=True)
    (proj / ".continue/mcpServers").mkdir(parents=True)
    (proj / ".qwen").mkdir(parents=True)
    (proj / ".gemini").mkdir(parents=True)

    (proj / ".vscode/mcp.json").write_text('{"servers":{"sib":{"type":"stdio","command":"node"}}}\n')
    (proj / ".zed/settings.json").write_text('{"context_servers":{"sib":{"command":{"path":"npx","args":[]}}}}\n')
    (proj / "opencode.json").write_text('{"mcp":{"sib":{"type":"local","command":["echo"],"enabled":true}}}\n')
    (proj / ".qwen/settings.json").write_text('{"mcpServers":{"sib":{"command":"node"}}}\n')
    (proj / ".gemini/settings.json").write_text('{"theme":"Default"}\n')
    (home / ".config/goose/config.yaml").write_text("provider: anthropic\nextensions:\n  sib:\n    type: stdio\n    cmd: echo\n")

    env = {"PATH": "/usr/bin:/bin:/usr/local/bin", "HOME": str(home), "MONAA_SETUP_HOME_OVERRIDE": str(home)}
    subprocess.run([bin_path, "setup", "--project"], cwd=proj, env=env, check=True, capture_output=True, text=True)

    assert json.loads((proj / ".vscode/mcp.json").read_text())["servers"]["monaa-guard"]["args"] == ["mcp", "--compact-schema"]
    assert json.loads((proj / ".zed/settings.json").read_text())["context_servers"]["monaa-guard"]["command"]["args"] == ["mcp", "--compact-schema"]
    assert json.loads((proj / ".roo/mcp.json").read_text())["mcpServers"]["monaa-guard"]["args"] == ["mcp", "--compact-schema"]
    assert json.loads((proj / "opencode.json").read_text())["mcp"]["monaa-guard"]["command"][-2:] == ["mcp", "--compact-schema"]
    assert json.loads((proj / ".qwen/settings.json").read_text())["mcpServers"]["monaa-guard"]["args"] == ["mcp", "--compact-schema"]
    assert json.loads((proj / ".gemini/settings.json").read_text())["mcpServers"]["monaa-guard"]["args"] == ["mcp", "--compact-schema"]
    cont_txt = (proj / ".continue/mcpServers/monaa-guard.yaml").read_text()
    assert "- mcp\n      - --compact-schema" in cont_txt, cont_txt
    goose_txt = (home / ".config/goose/config.yaml").read_text()
    assert 'args: ["mcp", "--compact-schema"]' in goose_txt, goose_txt

    subprocess.run([bin_path, "setup", "--undo", "--project"], cwd=proj, env=env, check=True, capture_output=True, text=True)
    assert "monaa-guard" not in json.loads((proj / ".vscode/mcp.json").read_text())["servers"]
    assert "monaa-guard" not in json.loads((proj / ".zed/settings.json").read_text())["context_servers"]
    assert "monaa-guard" not in json.loads((proj / ".roo/mcp.json").read_text())["mcpServers"]
    assert "monaa-guard" not in json.loads((proj / "opencode.json").read_text())["mcp"]
    assert "monaa-guard" not in json.loads((proj / ".qwen/settings.json").read_text())["mcpServers"]
    assert "monaa-guard" not in json.loads((proj / ".gemini/settings.json").read_text()).get("mcpServers", {})
    assert "monaa-guard" not in (proj / ".continue/mcpServers/monaa-guard.yaml").read_text()
    assert "monaa-guard" not in (home / ".config/goose/config.yaml").read_text()

print(
    f"[GATE26-PASS] NOQ<20KB 100% changed +/- preserved (0% inflation, 1:1 context recovery), "
    f"NOQ>20KB cut={100*huge_byte_cut:.1f}%/{100*huge_tok_cut:.1f}%, "
    f"QRY cut={100*qry_byte_cut:.1f}%/{100*qry_tok_cut:.1f}%, "
    f"Std schema={std_tools_bytes}B / Compact={cmp_tools_bytes}B, "
    f"setup --compact-schema + --undo verified."
)
PY
