# Critical Regression & Fix Cycle (`MG-02`, `MG-04`, `MG-07`) — `monaa-guard`

**Cycle Type:** Controlled `RED -> GREEN` Security Engineering Cycle (`BUILD -> TEST -> VERIFY -> FIX -> NEXT`)  
**Cycle Date:** `2026-12-10`  
**Repository Root:** `/Users/aniruddharoy/Desktop/monaa-guard`  
**Audited Baseline `HEAD`:** `41d172ef99f7813b84828d84cf5994649b0b4b0b` (`main`)  
**Ending `HEAD`:** `41d172ef99f7813b84828d84cf5994649b0b4b0b` *(local working tree only; zero commits/pushes/tags)*  
**External Evidence Directory:** `/tmp/monaa-security-cycle-20261210T044551Z`  
**Audit Input Reference:** [`audit/08_attack_surface_and_gap_inventory.md`](file:///Users/aniruddharoy/Desktop/monaa-guard/audit/08_attack_surface_and_gap_inventory.md)

---

## 1. Starting Git State & Preservation Proof

- **Starting `HEAD` & Branch:** `41d172ef99f7813b84828d84cf5994649b0b4b0b` (`main`)
- **Pre-existing Uncommitted Working Tree Delta (preserved byte-for-byte unless explicitly updated for Gate 4 matcher assertions):**
  - `M crates/monaa-guard/src/mcp.rs`
  - `M crates/monaa-guard/src/recovery.rs`
  - `M crates/monaa-guard/tests/guard_tdd.rs` *(pre-existing `monaa_connect` / tool-count edits retained verbatim; lines `84` and `2040` updated only for `PreToolUse` matcher `".*"`)*
  - `M crates/monaa-guard/tests/rlvr_output_quality_gate.rs`
  - `M crates/monaa-guard/tests/rlvr_tdqs_gate.rs`
  - `M crates/monaa-guard/tests/schema_pin_tdd.rs`
  - `?? .vscode/`
  - `?? audit/` (`audit/08_attack_surface_and_gap_inventory.md`)
- **Preservation Artifacts Outside Repo (`/tmp/monaa-security-cycle-20261210T044551Z`):**
  - `initial-status.txt`, `pre-existing-working-tree.patch`, `pre-existing-index.patch`, `initial-sha256.txt`
  - Pre-cycle SHA-256 digests (`initial-sha256.txt`):
    - `crates/monaa-guard/src/policy.rs`: `c799c9528d0d695e65f4cdae0b8358b527bf716ca8c77d4dba7f0a783eb0c3e7`
    - `crates/monaa-guard/src/hook.rs`: `fa7724a859476ea34523079d5eb2177956919cd0e390c778b89df04b5feebb16`
    - `crates/monaa-guard/src/compactor.rs`: `32ff14040891c224c1d46171d18e5cde079c179e38c78c70146e5c230408bd80`
    - `crates/monaa-guard/tests/guard_tdd.rs`: `a8642d0ec418782f23ffbecb5459c92f0b43baf787019775f7f21be3d76a4df1`
    - `crates/monaa-guard/tests/security_regressions.rs`: absent before cycle

---

## 2. Files Changed by This Cycle

| Category | Exact Paths | Final SHA-256 / Verification Status |
| :--- | :--- | :--- |
| **Pre-existing Modified Files (Untouched by Cycle)** | `crates/monaa-guard/src/mcp.rs`, `crates/monaa-guard/src/recovery.rs`, `crates/monaa-guard/tests/rlvr_output_quality_gate.rs`, `crates/monaa-guard/tests/rlvr_tdqs_gate.rs`, `crates/monaa-guard/tests/schema_pin_tdd.rs` | Byte-for-byte `git diff` match against `pre-existing-working-tree.patch` (`exact_pre_match=True`) |
| **Production Files Modified by This Cycle** | `crates/monaa-guard/src/policy.rs` (`84c1526d20820c78de5cb89dc8e31f79a9ff62878d886d0fe936fab3004ca8e2`)<br>`crates/monaa-guard/src/hook.rs` (`8f52a79d583761de2770d0a9f782e3889b8abf3d4900e67f795d5f31090c24fe`)<br>`crates/monaa-guard/src/compactor.rs` (`5578b321dedab6657434c474259b5bba95522a6103d65c3c72057e36343abb8b`)<br>`crates/monaa-guard/src/init.rs` (`9935f344ec37a9b919d31659d8902023956fcfa4a4d36004294eb4e0254673cc`) | Audited below; `0` `unsafe`, `0` production `unwrap()`/`expect()`, `0` lint suppressions |
| **Test Files Modified by This Cycle** | `crates/monaa-guard/tests/guard_tdd.rs` (`b738bcc2d8d89fe6d668ec6f8ed00f44607cd749d8c87278ab2c9b57a235addd`) | Only `t1` (`line 84`) and `t16` (`line 2040`) `PreToolUse` matcher expectations updated (`"Bash|Read|Edit|Write"` -> `".*"`) |
| **New Files Created by This Cycle** | `crates/monaa-guard/tests/security_regressions.rs` (`39189ab219a5f341311e8b6c0384a045893eacd5ce93a2fb859997dbe9a68a55`)<br>`audit/09_critical_regression_and_fix_cycle.md` | `11` passing regression tests; zero secret patterns; zero `#[ignore]` |
| **Explicitly Verified Unchanged** | `crates/monaa-guard/src/cloud_shim.rs`, `crates/monaa-guard/src/schema_pin.rs`, `crates/monaa-guard/src/bin/monaa_guard_http.rs`, `crates/monaa-guard/src/setup.rs`, `README.md`, `server.json`, `glama.json` | Empty diff (`exact_pre_match=True`, `now_len=0`) |

---

## 3. Security Fix Summary Table

| ID | RED reproduced? | Root cause | Production fix | Targeted GREEN | Full-suite status | Residual risk |
| :--- | :--- | :--- | :--- | :--- | :--- | :--- |
| `MG-02` | Yes (`mg02-red.txt`, exit `101`: all 4 required synthetic keys + space control bypassed) | `scan_json_leaves_with_signals` exempted `"origin"`, `"mcp_method"`, `"mcp_name"`, `"traceparent"` subtrees globally inside `params.arguments`; `scan_params_non_args_self_protection` also exempted them outside `_meta`; `"sudo "` literal trailing `0x20` missed `sudo\tid` | Removed key-name exemptions from `scan_json_leaves_with_signals` and `scan_params_self_protection`; scoped transport metadata exemption strictly to direct `Value::String` leaves under `params._meta`; added 1-to-1 `' ' \| '\t'` delimiter parity in `find_cmd_pattern_offset`/`find_command_pattern_span` | Pass (`4/4` `mg02_` tests in `0.01s`; `mg02-green-final.txt`) | Pass (`76 passed, 0 failed, 2 ignored`, exit `0`; `full-tests.txt`) | Full `MG-03` bypasses remain unaddressed (symlink `.env`, `.aws\credentials`, `/etc//shadow`, `rm -r -f`, `rm  -rf`, `sh -c`, base64, `find -delete`); non-`-32022` transport metadata smuggling outside `tools/call` |
| `MG-04` | Yes (`mg04-red.txt`, exit `101`: empty/whitespace stdin exited `0`, 6 unknown/nested keys exited `0`, `.claude/settings.json` matcher omitted non-core tools) | `process_pre_tool_stdin` returned `Ok(())` on empty stdin; `collect_pre_tool_check_args` only copied 7 keys + 2 arrays; `init.rs` wrote `"Bash|Read|Edit|Write"` matcher on `PreToolUse` | Fail closed (`exit 2`) on empty/whitespace stdin, non-object hooks, and missing `tool_input`; removed `PRE_TOOL_STR_KEYS` allowlist; delegated `tool_input` to bounded iterative Wire-Shield traversal (`depth<=16`, `nodes<=4096`, `bytes<=2MiB`); widened `PreToolUse` matcher to `".*"` | Pass (`5/5` `mg04_` tests in `0.36s` + `2` `hook::tests` + `1` `init::tests` + `2` `t1`/`t16` + `6` `setup_tdd`; `mg04-green-final.txt`) | Pass (`76 passed, 0 failed, 2 ignored`, exit `0`; `full-tests.txt`) | `Edit`/`MultiEdit` literal `"old_string"`/`"new_string"` scalar leaves skip `blocked_path_patterns` (while still checking commands & self-protection) to preserve `hook::tests::clean_edit`; `hook` still loads `<cwd>/monaa-guard.toml` rather than parent repo configs; client-specific hook support outside `.claude/settings.json` unverified |
| `MG-07` | Yes (`mg07-red.txt`, exit `101`: `MG-07a` panicked 3x at `compactor.rs:1215:33`; `MG-07b` panicked 3x at `compactor.rs:540:59`) | Direct byte-offset `&str` slicing (`&line[data_start..search_limit]` at `data_start + 80` and `&line[..19]`, plus `&line[1..line.len().min(42)]` in `skip_leading_timestamp`) without aligning to UTF-8 scalar boundaries | Added `floor_utf8_boundary(s, max_byte)` helper and checked `.get(...)` slicing in `fold_git_diff_skeleton`, `fold_inline_base64_data_uris`, `looks_like_scraped_html`, and `skip_leading_timestamp` | Pass (`2/2` `mg07_` tests covering 6 multibyte offsets + ASCII controls in `0.03s` + `6/6` `compactor::tests`; `mg07-green.txt`) | Pass (`76 passed, 0 failed, 2 ignored`, exit `0`; `full-tests.txt`) | Other string-indexing sites in `compactor.rs` not specifically audited in this cycle (`extract_*` / `strip_scraped_html` `tag_slice`) remain constrained only by existing tests; when a multibyte char crosses byte 80 *before* `;base64,`, folding stops scanning at `<=80` rather than scanning beyond 80 |

---

## 4. Detailed Finding Analysis & Evidence

### A. `MG-02` — Metadata-Named Argument Subtrees Bypass Wire-Shield Scanning

- **Exact Test Names (`crates/monaa-guard/tests/security_regressions.rs`):**
  - `mg02_inspect_outbound_request_blocks_metadata_named_argument_keys` (`line 76`)
  - `mg02_evaluate_local_wire_blocks_metadata_named_argument_keys` (`line 137`)
  - `mg02_valid_params_meta_envelope_with_benign_arguments_remains_allowed` (`line 163`)
  - `mg02_blocks_nested_metadata_keys_outside_params_meta_scalar` (`line 192`)
- **Exact Source Symbols Changed (`crates/monaa-guard/src/policy.rs`):**
  - `LocalWireGuard::scan_params_non_args_self_protection` (`line 466`)
  - `LocalWireGuard::scan_params_meta_self_protection` (`line 502`, new helper)
  - `LocalWireGuard::scan_params_self_protection` (`line 533`)
  - `LocalWireGuard::scan_string_with_signals` (`line 598`, new helper shared by key + leaf scans)
  - `LocalWireGuard::scan_json_leaves_with_signals` (`line 628`)
  - `LocalWireGuard::check_patterns_only` (`line 687`)
  - `find_cmd_pattern_offset` (`line 709`) and `find_command_pattern_span` (`line 121`, keeps `audit_command_safety` consistent)
- **Call Graph Confirmed Before Patch:**
  - `scan_json_leaves_with_signals` (`policy.rs:628`) has only one external caller: `evaluate_wire_value` / `evaluate_local_wire` (`policy.rs:263`).
  - `evaluate_local_wire` receives strictly tool argument JSON (`params.arguments` from `mcp.rs:193` and `mcp.rs:853`, `cmd`/`path` map from `audit_command_safety` at `policy.rs:322`, and `tool_input` via `evaluate_hook_tool_input` from `hook.rs:53`). It never receives `params._meta`.
- **RED Evidence (`/tmp/monaa-security-cycle-20261210T044551Z/mg02-red.txt`):**
  - Command: `NO_PROXY=127.0.0.1,localhost no_proxy=127.0.0.1,localhost cargo test -p monaa-guard mg02_ -- --nocapture`
  - Exit code: `101`
  - Failure output:
    - `mg02_evaluate_local_wire_blocks_metadata_named_argument_keys`: `Error: "MG-02: dangerous argument payloads bypassed evaluate_local_wire: [\"origin\", \"traceparent\", \"wrapper.mcp_name\", \"items[].mcp_method\"]"`
    - `mg02_inspect_outbound_request_blocks_metadata_named_argument_keys`: `Error: "MG-02: dangerous argument payloads incorrectly allowed by inspect_outbound_request: [\"origin\", \"traceparent\", \"wrapper.mcp_name\", \"items[].mcp_method\", \"items[].mcp_method(space)\"]"`
- **Incidental `MG-03` Observation During Fix Attempt #1 (`mg02-attempt1.txt`):**
  - Removing the key skip alone blocked `"origin"`, `"traceparent"`, `"wrapper.mcp_name"`, and `"items[].mcp_method"` with space (`"sudo id"`), while `"items[].mcp_method"` with tab (`"sudo\tid"`) still passed `check_patterns_only` (`exit 101` in Attempt 1) because `GuardPolicy::default().blocked_command_patterns` uses `"sudo "` (`0x20`).
  - Without altering `GuardPolicy::default()` schemas or redesigning command parsing (`MG-03`), `find_cmd_pattern_offset` / `find_command_pattern_span` added 1-to-1 horizontal tab equivalence (`b' '` in command patterns matches `b' ' | b'\t'`).
- **GREEN Evidence (`/tmp/monaa-security-cycle-20261210T044551Z/mg02-green-final.txt`, `/tmp/monaa-security-cycle-20261210T044551Z/mg02-green.txt`):**
  - All 4 `mg02_` tests passed (`4 passed; 0 failed` in `0.01s`), blocking all four required synthetic inputs and nested/non-`_meta` smuggling with `ERR_POLICY_DENIED` (`-32022`), while preserving clean `params._meta` + benign argument requests.
  - Existing `--lib` (`30/30`), `guard_tdd` (`20/20`), and `schema_pin_tdd` (`4/4`) passed (`EXIT_CODE=0`).
- **Compatibility & Residual Limitations:**
  - Any MCP client sending legitimate non-`_meta` string arguments under `"origin"`, `"mcp_method"`, `"mcp_name"`, or `"traceparent"` now undergoes normal Wire-Shield checks (so URLs or short span IDs remain allowed, while strings containing `.env`, `/etc/shadow`, `rm -rf`, `sudo `, or `monaa-billing` block `-32022`). Multi-space (`rm  -rf`), split flags (`rm -r -f`), symlinks, and wrappers remain open as `MG-03`.

---

### B. `MG-04` — `PreToolUse` Key Allowlist, Empty-Stdin Fail-Open, and Narrow Hook Matcher

- **Exact Test Names (`crates/monaa-guard/tests/security_regressions.rs` & updated config assertions):**
  - `mg04_empty_and_whitespace_stdin_fail_closed` (`security_regressions.rs:274`, exercises both `process_pre_tool_stdin` and `monaa-guard hook pre-tool` subprocess)
  - `mg04_unrecognized_and_nested_tool_input_keys_block_dangerous_inputs` (`security_regressions.rs:298`, exercises all 6 nested/unrecognized cases across both in-process and subprocess CLI)
  - `mg04_limit_exhaustion_fails_closed_on_depth_and_node_bounds` (`security_regressions.rs:367`)
  - `mg04_generated_hook_matcher_covers_non_bash_read_edit_write_tools` (`security_regressions.rs:393`)
  - `mg04_benign_inputs_remain_allowed` (`security_regressions.rs:469`)
  - Updated existing generated-config matcher expectations: `init.rs:282` (`init::tests`), `guard_tdd.rs:84` (`t1`), `guard_tdd.rs:2040` (`t16`).
- **Exact Source Symbols Changed:**
  - `crates/monaa-guard/src/hook.rs`: removed `PRE_TOOL_STR_KEYS`, `insert_non_empty_str`, `collect_pre_tool_check_args`; updated `evaluate_pre_tool_json` (`line 37`) and `process_pre_tool_stdin` (`line 60`).
  - `crates/monaa-guard/src/policy.rs`: added `LocalWireGuard::evaluate_hook_tool_input` (`line 274`) and `LocalWireGuard::evaluate_wire_value` (`line 284`); converted `scan_json_leaves_with_signals` (`line 628`) into a bounded iterative stack traversal enforcing `MAX_WIRE_SCAN_DEPTH = 16`, `MAX_WIRE_SCAN_NODES = 4_096`, `MAX_WIRE_SCAN_STRING_BYTES = 2_097_152` with zero string cloning.
  - `crates/monaa-guard/src/init.rs`: `upsert_claude_hook_entry` (`line 53`) and `build_claude_settings_json` (`line 99`) changed `"PreToolUse"` matcher to `".*"` and upgrade legacy `"Bash|Read|Edit|Write"` entries for `"monaa-guard hook pre-tool"` while preserving custom user hooks.
- **RED Evidence (`/tmp/monaa-security-cycle-20261210T044551Z/mg04-red.txt`):**
  - Exit code: `101` (`1 passed; 3 failed`)
  - Exact failures before fix:
    - Empty stdin and whitespace-only stdin returned `Ok(())` in `process_pre_tool_stdin` and exit `0` from `monaa-guard hook pre-tool`.
    - All 6 dangerous unrecognized/nested inputs (`Grep` `directory=".env"` + `pattern="safe"`, `Glob` `pattern=".env"`, `Bash` `script="rm -rf /tmp/synthetic-target"`, `mcp__example__tool` `options.path="/etc/shadow"`, `MultiEdit` `files=[".aws/credentials"]`, `NotebookEdit` `nested.deep.command="sudo\tid"`) returned `Ok(())` and exit `0`.
    - Generated `.claude/settings.json` emitted `PreToolUse[0].matcher = "Bash|Read|Edit|Write"`.
- **GREEN Evidence (`/tmp/monaa-security-cycle-20261210T044551Z/mg04-green-final.txt`, `/tmp/monaa-security-cycle-20261210T044551Z/mg04-green.txt`):**
  - `mg04_`: `5 passed; 0 failed` (`0.36s`), blocking empty/whitespace stdin (`exit 2`), missing `tool_input` / non-object JSON (`exit 2`), depth `>16`, node count `>4096`, and all 6 dangerous key shapes (`Grep`, `Glob`, `Bash`, `mcp__example__tool`, `MultiEdit`, `NotebookEdit`) while allowing benign `Read`, `Grep`, `Bash`, and `hook::tests`'s `clean_edit`.
  - Targeted existing suite: `hook::tests` `2/2`, `init::tests` `1/1`, `guard_tdd` (`t1`, `t16`) `3/3` filtered tests, `setup_tdd` `6/6` (`EXIT_CODE=0`).
- **Compatibility & Residual Limitations:**
  - `setup.rs` only wraps MCP server commands in IDE configs (`mcpServers`/`mcp_servers`) and does not generate `PreToolUse` hook settings.
  - Claude Code `.claude/settings.json` treats `"matcher"` as a regular expression (matching prior `"Bash|Read|Edit|Write"` alternation syntax), so `".*"` matches `Grep`, `Glob`, `NotebookEdit`, `MultiEdit`, `mcp__*`, and built-in tools cleanly in regex-based hook runners; other clients that do not implement regex matchers in `.claude/settings.json` are unverified by local unit tests.
  - When `tool_name` is `"Edit"` or `"MultiEdit"`, top-level/element `old_string`/`new_string` string values skip `blocked_path_patterns` (while still checking `blocked_command_patterns` and MONAA self-protection) so prose mentions like `"/// Keep .env secrets out of git"` in `hook::tests:346` remain allowed.
  - Parent-directory traversal for `monaa-guard.toml` in `resolve_hook_policy` remains out of scope (`<cwd>/monaa-guard.toml` and `./monaa-guard.toml` only).

---

### C. `MG-07` — UTF-8 Char-Boundary Panics in `compactor.rs`

- **Exact Test Names (`crates/monaa-guard/tests/security_regressions.rs`):**
  - `mg07_inline_data_uri_multibyte_boundaries_do_not_panic_and_ascii_control_stays_valid` (`line 514`)
  - `mg07_git_diff_commit_truncation_multibyte_boundaries_do_not_panic_and_ascii_control_works` (`line 556`)
- **Exact Source Symbols Changed (`crates/monaa-guard/src/compactor.rs`):**
  - `floor_utf8_boundary` (`line 376`, new boundary helper)
  - `fold_git_diff_skeleton` (`line 403`, panic was at prior `line 540`)
  - `looks_like_scraped_html` (`line 942`, simplified to share `floor_utf8_boundary`)
  - `fold_inline_base64_data_uris` (`line 1202`, panic was at prior `line 1215`)
  - `skip_leading_timestamp` (`line 1279`, hardened `line[1..line.len().min(42)]` via `floor_utf8_boundary` + `.get(...)`)
- **RED Evidence (`/tmp/monaa-security-cycle-20261210T044551Z/mg07-red.txt`):**
  - Exit code: `101` (`0 passed; 2 failed`)
  - Both suspected sites reproduced independently across 3 multibyte UTF-8 offsets each (`'·'` 2B, `'€'` 3B, `'🦀'` 4B):
    - **`MG-07a` (`compactor.rs:1215:33`, `fold_inline_base64_data_uris`):**
      - `end byte index 80 is not a char boundary; it is inside '·' (bytes 79..81 of string)`
      - `end byte index 80 is not a char boundary; it is inside '€' (bytes 78..81 of string)`
      - `end byte index 80 is not a char boundary; it is inside '🦀' (bytes 77..81 of string)`
    - **`MG-07b` (`compactor.rs:540:59`, `fold_git_diff_skeleton`):**
      - `end byte index 19 is not a char boundary; it is inside '·' (bytes 18..20 of string)`
      - `end byte index 19 is not a char boundary; it is inside '€' (bytes 17..20 of string)`
      - `end byte index 19 is not a char boundary; it is inside '🦀' (bytes 16..20 of string)`
- **GREEN Evidence (`/tmp/monaa-security-cycle-20261210T044551Z/mg07-green.txt`):**
  - Final non-`catch_unwind` tests call `compact_text_payload` directly across all 6 multibyte fixtures + early-`;base64,` variants + ASCII controls, asserting determinism (`out1 == out2`), byte-cap preservation, and zero panics: `2 passed; 0 failed` (`0.03s`).
  - Existing `compactor::tests` (`6/6`), `guard_tdd` (`20/20`), and `net_token_bench` (`1/1`) passed (`EXIT_CODE=0`).
- **Residual Limitations:**
  - `floor_utf8_boundary` rounds down (`<= cap`) so caps are never exceeded; for an ultra-long multibyte MIME prefix before `;base64,` that pushes `;base64,` past byte 80, truncation backs up safely and leaves that `data:` URI unfolded rather than panicking.

---

## 5. Complete Quality Gate & Proxy Comparison

| Exact Command | Exit Code | Duration | Counts (`passed / failed / ignored`) | First Actionable Error / Raw File |
| :--- | :--- | :--- | :--- | :--- |
| `cargo fmt --all -- --check` | `0` | `0.42s` | Clean | None (`/tmp/monaa-security-cycle-20261210T044551Z/fmt.txt`) |
| `NO_PROXY=127.0.0.1,localhost no_proxy=127.0.0.1,localhost cargo clippy --workspace --all-targets --all-features --locked -- -D warnings` | `0` | `2.69s` | Zero warnings | None (`/tmp/monaa-security-cycle-20261210T044551Z/clippy.txt`) |
| `NO_PROXY=127.0.0.1,localhost no_proxy=127.0.0.1,localhost cargo test --workspace --all-targets --locked --no-fail-fast` | `0` | `~16.2s` test exec (`29s` batch) | **`76 passed, 0 failed, 2 ignored`** (`--lib` `30/0/0`, `guard_tdd` `20/0/0`, `live_model_eval` `1/0/1`, `mt_bench` `1/0/1`, `net_token_bench` `1/0/0`, `rlvr_output_quality_gate` `1/0/0`, `rlvr_tdqs_gate` `1/0/0`, `schema_pin_tdd` `4/0/0`, `security_regressions` `11/0/0`, `setup_tdd` `6/0/0`) | None (`/tmp/monaa-security-cycle-20261210T044551Z/full-tests.txt`) |
| `NO_PROXY=127.0.0.1,localhost no_proxy=127.0.0.1,localhost cargo run --release -p monaa-guard --bin monaa_bench --locked -- --out /tmp/monaa-security-cycle-20261210T044551Z/bench-ci.json` | `0` | `9.14s` | `1000` iters: `p50=6us p95=18us p99=33us`, `100.0%` adversarial block, `0.0%` benign FP, `75.24%` strip (`4.04x`) | None (`/tmp/monaa-security-cycle-20261210T044551Z/benchmark.txt`) |

- **Proxy-Sensitive Baseline Comparison:** During `08_attack_surface_and_gap_inventory.md`, `guard_tdd::t6`, `t9`, `t10`, and `t11` failed with `CloudUnavailable("cloud returned HTTP 400 Bad Request")` because `HTTP_PROXY`/`HTTPS_PROXY` in the host shell intercepted loopback `127.0.0.1` test mocks. Under `NO_PROXY=127.0.0.1,localhost no_proxy=127.0.0.1,localhost`, all four (`guard_tdd` `20/20`) passed cleanly without touching `cloud_shim.rs`, confirming those four were environment-sensitive baseline failures rather than product fixes in this cycle.
- **Security & Diff Invariants Verified:**
  - `git diff --check`: exit `0`.
  - Production diffs across `policy.rs`, `hook.rs`, `compactor.rs`, and `init.rs`: `0` `unsafe` additions, `0` `.unwrap()`/`.expect()` additions, `0` `allow(...)` lint suppressions.
  - `crates/monaa-guard/tests/security_regressions.rs`: `0` `#[ignore]` attributes; `0` hits across private-key headers, AWS access-key shapes, `ghp_` / `sk-` / real `Bearer` tokens, or credential-style assignments.

---

## 6. Security Guarantees Added & Remaining Scope Limitations

**Guarantees verified directly by passing tests in this cycle:**
1. Wire-Shield `evaluate_local_wire` and `inspect_outbound_request` inspect `"origin"`, `"mcp_method"`, `"mcp_name"`, and `"traceparent"` keys/subtrees inside `params.arguments` and inside non-`_meta` `params` keys, while exempting direct `Value::String` leaves only under `params._meta/{origin,mcp_method,mcp_name,traceparent}` (`4/4` `mg02_` tests passing).
2. Command pattern checks treat `' '` and `'\t'` equivalently on a single-character basis, blocking `sudo\tid` when supplied under any scanned argument or hook key (`mg02_` + `mg04_`).
3. `monaa-guard hook pre-tool` (`process_pre_tool_stdin` and CLI subprocess) fails closed (`exit 2`) on empty stdin, whitespace-only stdin, invalid JSON, non-object hook payloads, missing `tool_input`, and traversal exhaustion (`depth > 16`, `nodes > 4_096`, `bytes > 2 MiB`), while recursively inspecting arbitrary nested keys inside `tool_input` (`Grep`, `Glob`, `Bash`, `MultiEdit`, `NotebookEdit`, `mcp__example__tool`) (`5/5` `mg04_` tests passing).
4. `monaa-guard init` installs `"matcher": ".*"` for `"PreToolUse"` (`monaa-guard hook pre-tool`), upgrades existing narrow `"Bash|Read|Edit|Write"` MONAA entries cleanly, and preserves custom user hooks (`mg04_generated_hook_matcher_covers_non_bash_read_edit_write_tools`, `t1`, `t16`, `init::tests`).
5. `compact_text_payload` no longer panics across tested multibyte UTF-8 scalar boundary offsets in `fold_inline_base64_data_uris` (byte `80`) or `fold_git_diff_skeleton` (byte `19`), and `skip_leading_timestamp` aligns its `42`-byte search bound on valid UTF-8 boundaries (`2/2` `mg07_` tests + `6/6` `compactor::tests` passing).

**Remaining Limitations (not claiming full product security):**
- All unaddressed findings from [`audit/08_attack_surface_and_gap_inventory.md`](file:///Users/aniruddharoy/Desktop/monaa-guard/audit/08_attack_surface_and_gap_inventory.md) remain open (`MG-01`, `MG-03` outside `sudo\t`, `MG-05`, `MG-06`, `MG-08`..`MG-19`).

---

## 7. Next-Cycle Recommendation

**Recommended Next Cycle:** **`A. MG-03 path canonicalisation and shell-wrapper bypasses`**  
Fixing `MG-02` and `MG-04` eliminated key-name and hook-input blind spots so arbitrary tool arguments actually reach `LocalWireGuard`, which exposed `check_patterns_only` (`MG-03`) as the immediate bottleneck: `sudo\tid` only passed once `' '` gained `'\t'` parity, while symlinks/hard-links to `.env`, backslashes (`.aws\credentials`), dot-segments (`/etc//shadow`), split flags (`rm -r -f`), multi-space commands (`rm  -rf`), and `sh -c`/base64 wrappers still bypass Wire-Shield across both proxy and hook surfaces.
