#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
cd "$ROOT_DIR"

BIN_PATH="${1:-${MONAA_GUARD_BIN:-$ROOT_DIR/target/release/monaa-guard}}"
if [[ ! -x "$BIN_PATH" ]]; then
  echo "gate24: binary not executable at $BIN_PATH; building release..." >&2
  cargo build --release --locked
  BIN_PATH="$ROOT_DIR/target/release/monaa-guard"
fi

VER_OUT="$("$BIN_PATH" --version)"
if [[ "$VER_OUT" != "monaa-guard 0.3.3" ]]; then
  echo "gate24 FAIL: expected 'monaa-guard 0.3.3', got '$VER_OUT'" >&2
  exit 1
fi

python3 - "$ROOT_DIR" "$BIN_PATH" <<'PY'
import json
import pathlib
import re
import subprocess
import sys
import tiktoken

root = pathlib.Path(sys.argv[1])
bin_path = sys.argv[2]
enc = tiktoken.get_encoding("o200k_base")

# 1. Static safety lint invariant: #![forbid(unsafe_code)], zero #[allow(], zero non-test unwrap/expect/unsafe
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
    src = rs.read_text(encoding="utf-8")
    prod = src.split("#[cfg(test)]", 1)[0]
    assert "#![allow(" not in prod and "#[allow(" not in prod, f"forbidden allow attr in {rs}"
    for line in prod.splitlines():
        st = line.strip()
        if st.startswith("//") or st.startswith('"'):
            continue
        assert not re.match(r"^(?:pub(?:\([^)]*\))?\s+)?unsafe\s+(?:fn|impl|trait|mod|\{)", st), f"unsafe block in {rs}: {st}"
    assert ".unwrap(" not in prod and ".expect(" not in prod, f"unwrap/expect in non-test code {rs}"

proc = subprocess.Popen(
    [bin_path, "mcp"],
    stdin=subprocess.PIPE,
    stdout=subprocess.PIPE,
    stderr=subprocess.PIPE,
    text=True,
    bufsize=1,
)

def rpc(req):
    proc.stdin.write(json.dumps(req) + "\n")
    proc.stdin.flush()
    line = proc.stdout.readline()
    if not line:
        raise RuntimeError(f"MCP EOF: {proc.stderr.read()}")
    return json.loads(line)

init = rpc({
    "jsonrpc": "2.0",
    "id": 1,
    "method": "initialize",
    "params": {"protocolVersion": "2024-11-05", "capabilities": {}, "clientInfo": {"name": "gate24", "version": "0.3.3"}},
})
assert init["result"]["serverInfo"]["version"] == "0.3.3", init
proc.stdin.write(json.dumps({"jsonrpc": "2.0", "method": "notifications/initialized"}) + "\n")
proc.stdin.flush()

req_id = 2
def compact(payload, query=None, budget=None):
    global req_id
    args = {"payload": payload, "record_savings": False}
    if query is not None:
        args["query"] = query
    if budget is not None:
        args["token_budget"] = budget
    resp = rpc({"jsonrpc": "2.0", "id": req_id, "method": "tools/call", "params": {"name": "monaa_compact_payload", "arguments": args}})
    req_id += 1
    return resp["result"]["content"][0]["text"]

# 2. Two-tier multi-file diff: Tier A (<20KB NOQ preservation) + Tier B (>20KB NOQ skeleton) + multi-anchor QRY retention
diff_parts = []
diff_parts.append(
    "diff --git a/src/auth/token.rs b/src/auth/token.rs\n"
    "index 1111111..2222222 100644\n"
    "--- a/src/auth/token.rs\n"
    "+++ b/src/auth/token.rs\n"
    "@@ -10,59 +10,60 @@ pub fn verify_session() {\n"
    + "".join(f"     let unchanged_ctx_{i} = verify_step({i});\n" for i in range(49))
    + "+    let alpha_retry_token = 12;\n"
    + "-    let old_retry_token = 3;\n"
)
diff_parts.append(
    "diff --git a/src/net/legacy.rs b/src/net/breaker.rs\n"
    "rename from src/net/legacy.rs\n"
    "rename to src/net/breaker.rs\n"
    "index 3333333..4444444 100644\n"
    "--- a/src/net/legacy.rs\n"
    "+++ b/src/net/breaker.rs\n"
    "@@ -40,45 +40,46 @@ pub fn open_circuit() {\n"
    + "".join(f"     let filler_net_{i} = state.read({i});\n" for i in range(40))
    + "+    let beta_circuit_breaker = \"strict_half_open\";\n"
)
diff_parts.append(
    "diff --git a/src/tls/policy.rs b/src/tls/policy.rs\n"
    "copy from src/tls/base.rs\n"
    "copy to src/tls/policy.rs\n"
    "new file mode 100644\n"
    "--- /dev/null\n"
    "+++ b/src/tls/policy.rs\n"
    "@@ -0,0 +1,45 @@\n"
    + "".join(f"+    let padding_cipher_{i} = \"UNUSED_{i}\";\n" for i in range(38))
    + "+    let gamma_tls_cipher = \"TLS_AES_256_GCM_SHA384\";\n"
)
diff_parts.append(
    "diff --git a/assets/old_banner.png b/assets/old_banner.png\n"
    "deleted file mode 100644\n"
    "Binary files a/assets/old_banner.png and /dev/null differ\n"
)
big_diff = "".join(diff_parts)

expected_hdrs = [
    "Files changed (4): src/auth/token.rs, src/net/breaker.rs, src/tls/policy.rs, assets/old_banner.png",
    "diff --git a/src/auth/token.rs b/src/auth/token.rs",
    "--- a/src/auth/token.rs",
    "+++ b/src/auth/token.rs",
    "diff --git a/src/net/legacy.rs b/src/net/breaker.rs",
    "rename from src/net/legacy.rs",
    "rename to src/net/breaker.rs",
    "diff --git a/src/tls/policy.rs b/src/tls/policy.rs",
    "copy from src/tls/base.rs",
    "copy to src/tls/policy.rs",
    "new file mode 100644",
    "--- /dev/null",
    "diff --git a/assets/old_banner.png b/assets/old_banner.png",
    "deleted file mode 100644",
    "Binary files a/assets/old_banner.png and /dev/null differ",
]

# Tier A: < 20 KB NOQ diff preserves 100% headers, manifest, and changed +/- lines while folding >3-line context runs
assert len(big_diff.encode("utf-8")) < 20_000, f"expected Tier A <20KB, got {len(big_diff.encode('utf-8'))}"
noq_diff = compact(big_diff)
for h in expected_hdrs:
    assert h in noq_diff, f"NOQ Tier A diff missing header: {h}"
assert "[folded " in noq_diff and "monaa_recover_lines" in noq_diff
for kept_change in (
    "alpha_retry_token = 12",
    "old_retry_token = 3",
    "beta_circuit_breaker",
    "padding_cipher_0",
    "padding_cipher_37",
    "TLS_AES_256_GCM_SHA384",
):
    assert kept_change in noq_diff, f"NOQ Tier A diff dropped changed line: {kept_change}"
noq_byte_cut = 1.0 - len(noq_diff.encode()) / len(big_diff.encode())
noq_tok_cut = 1.0 - len(enc.encode(noq_diff)) / len(enc.encode(big_diff))
assert noq_byte_cut >= 0.50, f"NOQ Tier A diff byte cut {noq_byte_cut:.3f} < 0.50"
assert noq_tok_cut >= 0.50, f"NOQ Tier A diff o200k cut {noq_tok_cut:.3f} < 0.50"

# Tier B: > 20 KB NOQ diff skeleton retains manifest, all diff --git headers, [folded ...] recovery markers, and >=65% cut
large_diff_headers = []
large_diff_parts = []
for f_idx in range(5):
    fpath = f"crates/pkg_{f_idx}/src/handler_{f_idx}.rs"
    hdr = f"diff --git a/{fpath} b/{fpath}"
    large_diff_headers.append(hdr)
    large_diff_parts.append(
        f"{hdr}\n"
        f"index {f_idx:07x}..{(f_idx + 10):07x} 100644\n"
        f"--- a/{fpath}\n"
        f"+++ b/{fpath}\n"
        f"@@ -1,120 +1,120 @@ pub fn process_{f_idx}() {{\n"
        + "".join(f"     let unchanged_large_{f_idx}_{i} = compute_state_{f_idx}({i});\n" for i in range(45))
        + "".join(f"+    let added_large_{f_idx}_{i} = apply_policy_{f_idx}({i});\n" for i in range(45))
    )
large_diff = "".join(large_diff_parts)
assert len(large_diff.encode("utf-8")) > 22_000, f"expected Tier B >22KB, got {len(large_diff.encode('utf-8'))}"
large_noq_diff = compact(large_diff)
assert "Files changed (" in large_noq_diff, "NOQ Tier B diff missing Files changed manifest"
for hdr in large_diff_headers:
    assert hdr in large_noq_diff, f"NOQ Tier B diff missing header: {hdr}"
assert "[folded " in large_noq_diff and "monaa_recover_lines" in large_noq_diff
large_noq_byte_cut = 1.0 - len(large_noq_diff.encode()) / len(large_diff.encode())
large_noq_tok_cut = 1.0 - len(enc.encode(large_noq_diff)) / len(enc.encode(large_diff))
assert large_noq_byte_cut >= 0.65, f"NOQ Tier B diff byte cut {large_noq_byte_cut:.3f} < 0.65"
assert large_noq_tok_cut >= 0.65, f"NOQ Tier B diff o200k cut {large_noq_tok_cut:.3f} < 0.65"

qry_diff = compact(big_diff, query="What are alpha_retry_token, beta_circuit_breaker, and gamma_tls_cipher?")
for h in expected_hdrs:
    assert h in qry_diff, f"QRY diff missing header: {h}"
for anchor in ("alpha_retry_token = 12", "beta_circuit_breaker", "TLS_AES_256_GCM_SHA384"):
    assert anchor in qry_diff, f"QRY diff starved anchor: {anchor}"
assert len(qry_diff.encode()) < len(big_diff.encode())

# 3a. Non-brace TOML with inline tables + dotted headers
toml_doc = (
    "[workspace]\nmembers = [\"crates/*\"]\n\n"
    "[workspace.package]\nedition = \"2024\"\nrust-version = \"1.98\"\n\n"
    "[workspace.dependencies]\n"
    + "".join(f"crate_pad_{i} = {{ version = \"0.1.{i}\", default-features = false }}\n" for i in range(90))
    + "\n[profile.release]\ncodegen-units = 16\nlto = \"thin\"\n"
    + "\n[profile.minimal-size]\ncodegen-units = 1\n"
)
toml_qry = compact(toml_doc, query="What edition, profile.release codegen-units, and profile.minimal-size settings are in Cargo.toml?")
for term in ("edition = \"2024\"", "[profile.release]", "codegen-units = 16", "[profile.minimal-size]", "codegen-units = 1"):
    assert term in toml_qry, f"TOML missing {term}:\n{toml_qry}"
assert len(toml_qry.encode()) <= int(len(toml_doc.encode()) * 0.45)

# 3b. Non-brace YAML config
yaml_doc = (
    "static_resources:\n  listeners:\n  - name: listener_0\n    address:\n      port_value: 8080\n"
    + "".join(f"  cluster_pad_{i}:\n    connect_timeout: {i}s\n    lb_policy: ROUND_ROBIN\n" for i in range(60))
    + "admin:\n  address:\n    socket_address:\n      port_value: 9901\n"
    + "rate_limit:\n  burst_tokens: 450\n"
)
yaml_qry = compact(yaml_doc, query="What admin port_value and rate_limit burst_tokens are configured?")
for term in ("admin:", "port_value: 9901", "rate_limit:", "burst_tokens: 450"):
    assert term in yaml_qry, f"YAML missing {term}"
assert len(yaml_qry.encode()) <= int(len(yaml_doc.encode()) * 0.45)

# 3c. JSON multi-anchor + long description excerpt + array items
json_doc = (
    "{\n"
    "  \"ghsa_id\": \"GHSA-test-v033\",\n"
    "  \"severity\": \"high\",\n"
    "  \"description\": \"" + ("padding words explaining context " * 30) + " overflow triggers above 4294967294 elements in array.\",\n"
    "  \"dependencies\": {\n"
    + "".join(f"    \"pad-dep-{i}\": \"1.0.{i}\",\n" for i in range(45))
    + "    \"core-crypto\": \"4.2.1\"\n  },\n"
    "  \"credits\": [\n"
    "    {\"user\": {\"login\": \"alice-sec\", \"avatar_url\": \"https://example.com/a\"}, \"type\": \"reporter\"},\n"
    "    {\"user\": {\"login\": \"bob-audit\", \"avatar_url\": \"https://example.com/b\"}, \"type\": \"analyst\"}\n"
    "  ]\n"
    "}\n"
)
json_qry = compact(json_doc, query="What core-crypto version, 4294967294 threshold, and credited logins are listed?")
for term in ("core-crypto", "4.2.1", "4294967294", "alice-sec", "bob-audit"):
    assert term in json_qry, f"JSON missing {term}"
assert len(json_qry.encode()) < len(json_doc.encode())

# 4. ID 92 regression: distinct numeric KV lines (+ default: "100" vs + default: "1000") & repeated structural lines
id92_payload = (
    "# Action Inputs\n\n"
    + "".join(
        f"### step_{i}\n+ description: 'Threshold {i}'\n+ required: false\n+ default: \"100\"\n\n"
        for i in range(5)
    )
    + "### step_retries\n+ description: 'Retry delay'\n+ required: false\n+ default: \"1000\"\n"
)
id92_noq = compact(id92_payload)
assert '+ default: "100"' in id92_noq, "ID92 regression: dropped + default: \"100\""
assert '+ default: "1000"' in id92_noq, "ID92 regression: dropped + default: \"1000\""
assert id92_noq.count("+ required: false") == 6, "ID92 regression: collapsed structural KV lines"

# 5. 0.0% non-inflation guarantee on short & tricky payloads in BOTH modes
tricky = [
    "",
    "a",
    "key: value\n",
    "{\"ok\":true}",
    "diff --git a/x b/x\n--- a/x\n+++ b/x\n@@ -1 +1 @@\n-1\n+2\n",
    "line1\nline2\nline3\n",
]
for p in tricky:
    pb = len(p.encode("utf-8"))
    o_noq = compact(p)
    assert len(o_noq.encode("utf-8")) <= pb, f"NOQ inflation on {p!r}"
    o_qry1 = compact(p, query="nonexistent_anchor_xyz", budget=10)
    assert len(o_qry1.encode("utf-8")) <= pb, f"QRY inflation (miss) on {p!r}"
    o_qry2 = compact(p, query="key value ok line1", budget=10)
    assert len(o_qry2.encode("utf-8")) <= pb, f"QRY inflation (hit) on {p!r}"

proc.stdin.close()
proc.wait(timeout=5)
print(
    f"[GATE24-PASS] v0.3.3 verified: "
    f"NOQ TierA(<20KB) cut={100*noq_byte_cut:.1f}% bytes / {100*noq_tok_cut:.1f}% o200k, "
    f"NOQ TierB(>20KB) cut={100*large_noq_byte_cut:.1f}% bytes / {100*large_noq_tok_cut:.1f}% o200k, "
    "headers+manifest=100%, multi-anchor diff/TOML/YAML/JSON=PASS, ID92=PASS, 0.0% inflation=PASS, safety=PASS."
)
PY
