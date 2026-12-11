# Path Canonicalisation, Shell-Wrapper & Leaf-Classification Cycle (`MG-03`, `MG-04r`) — `monaa-guard`

**Cycle Type:** Controlled `RED -> GREEN` Security Engineering Cycle (`BUILD -> TEST -> VERIFY -> FIX -> NEXT`)  
**Cycle Date:** `2026-12-10`  
**Repository Root:** `/Users/aniruddharoy/Desktop/monaa-guard`  
**Starting / Audited Baseline `HEAD`:** `41d172ef99f7813b84828d84cf5994649b0b4b0b` (`main`)  
**Ending `HEAD`:** `41d172ef99f7813b84828d84cf5994649b0b4b0b` *(local working tree only; zero commits/pushes/tags)*  
**External Evidence Directory:** `/tmp/monaa-path-cycle-20261210T052320Z`  
**Prior Cycle References:** [`audit/08_attack_surface_and_gap_inventory.md`](file:///Users/aniruddharoy/Desktop/monaa-guard/audit/08_attack_surface_and_gap_inventory.md), [`audit/09_critical_regression_and_fix_cycle.md`](file:///Users/aniruddharoy/Desktop/monaa-guard/audit/09_critical_regression_and_fix_cycle.md)

---

## 1. Starting Git State & Gate 1 Decision-Path Map

### 1.1 Starting Git State & Preservation Proof

- **Starting `HEAD` & Branch:** `41d172ef99f7813b84828d84cf5994649b0b4b0b` (`main`)
- **Pre-Existing Uncommitted Working Tree (`initial-status.txt`):**
  - `M crates/monaa-guard/src/compactor.rs` (`5578b321dedab6657434c474259b5bba95522a6103d65c3c72057e36343abb8b`)
  - `M crates/monaa-guard/src/hook.rs` (`8f52a79d583761de2770d0a9f782e3889b8abf3d4900e67f795d5f31090c24fe`)
  - `M crates/monaa-guard/src/init.rs` (`9935f344ec37a9b919d31659d8902023956fcfa4a4d36004294eb4e0254673cc`)
  - `M crates/monaa-guard/src/mcp.rs`
  - `M crates/monaa-guard/src/policy.rs` (`84c1526d20820c78de5cb89dc8e31f79a9ff62878d886d0fe936fab3004ca8e2`)
  - `M crates/monaa-guard/src/recovery.rs`
  - `M crates/monaa-guard/tests/guard_tdd.rs` (`b738bcc2d8d89fe6d668ec6f8ed00f44607cd749d8c87278ab2c9b57a235addd`)
  - `M crates/monaa-guard/tests/rlvr_output_quality_gate.rs`
  - `M crates/monaa-guard/tests/rlvr_tdqs_gate.rs`
  - `M crates/monaa-guard/tests/schema_pin_tdd.rs`
  - `?? .vscode/`
  - `?? audit/`
  - `?? crates/monaa-guard/tests/security_regressions.rs` (`39189ab219a5f341311e8b6c0384a045893eacd5ce93a2fb859997dbe9a68a55`)
- **External Preservation Command & Artifacts (`/tmp/monaa-path-cycle-20261210T052320Z`):**
  - `git status --short > "$EVIDENCE_DIR/initial-status.txt"`, `git diff > "$EVIDENCE_DIR/pre-existing-working-tree.patch"`, `git diff --cached > "$EVIDENCE_DIR/pre-existing-index.patch"`, and `shasum -a 256 ... > "$EVIDENCE_DIR/initial-sha256.txt"`.
  - All dirty pre-existing files remained intact and outside-repo backups existed before any edits occurred.

### 1.2 Gate 1 Read-Only Decision-Path Map (Pre-Cycle Baseline)

Before modifying code, the pre-fix decision path in [`crates/monaa-guard/src/policy.rs`](file:///Users/aniruddharoy/Desktop/monaa-guard/crates/monaa-guard/src/policy.rs) functioned as follows:

1. **Path-Danger Decision & Lexical Normalization (`a`):**
   - Secret-path blocking occurred inside `LocalWireGuard::check_patterns_only` (pre-cycle `policy.rs:687`, now replaced at [`policy.rs:706-712`](file:///Users/aniruddharoy/Desktop/monaa-guard/crates/monaa-guard/src/policy.rs#L706-L712)) via raw lowercase substring containment:
     ```rust
     let lower = raw.to_ascii_lowercase();
     ...
     if !skip_path_patterns {
         for pat in &self.policy.blocked_path_patterns {
             if !pat.is_empty() && lower.contains(&pat.to_ascii_lowercase()) { ... }
         }
     }
     ```
   - **Pre-fix lexical normalization:** **None** for secret paths (`blocked_path_patterns`: `".env"`, `"id_rsa"`, `".pem"`, `".aws/credentials"`, `"/etc/shadow"` from `GuardPolicy::default()` at [`policy.rs:63-69`](file:///Users/aniruddharoy/Desktop/monaa-guard/crates/monaa-guard/src/policy.rs#L63-L69)). Only the separate MONAA self-protection path checker (`normalize_lexical` + `is_protected_resolved_path` + `check_single_path_candidate`) performed lexical cleanup (`..`, `.`) and symlink resolution.
   - Because secret-path matching was pure substring search on the un-normalized string, `/etc//shadow`, `/etc/./shadow`, `/etc/sub/../shadow`, `.aws\credentials`, `~/.aws\credentials`, and symlinks to `.env` all bypassed `blocked_path_patterns`, while `/tmp/safe/.environment-notes.txt` falsely blocked because `".environment-notes.txt"` contains `".env"`.

2. **Command-Danger Decision & Tokenization (`b`):**
   - Pre-cycle `check_patterns_only` checked `blocked_command_patterns` (`"rm -rf"`, `"rm -fr"`, `"sudo "`, `"mkfs"`, `"dd if="` from [`policy.rs:70-76`](file:///Users/aniruddharoy/Desktop/monaa-guard/crates/monaa-guard/src/policy.rs#L70-L76)) using byte-slice substring matching (`find_cmd_pattern_offset`) with Cycle 09's single `' '`/`'\t'` parity (`evaluate_hook_tool_input` -> `evaluate_wire_value` -> `scan_json_leaves_with_signals` -> `check_patterns_only`, and `audit_command_safety` at [`policy.rs:337-381`](file:///Users/aniruddharoy/Desktop/monaa-guard/crates/monaa-guard/src/policy.rs#L337-L381) delegating to `evaluate_local_wire` + `classify_violation_details`).
   - **Pre-fix tokenization:** **None** — it was raw substring matching. Consequently, split flags (`rm -r -f`), double spaces (`rm  -rf`), `find -delete`, reordered `dd` (`dd bs=1M if=/dev/zero` broke contiguous `"dd if="`), escaped binaries (`r\m -rf`), quoted binaries (`"rm" -rf`), `base64 -d|sh` pipelines, and wrapped split-flag invocations (`sh -c 'rm -r -f ...'`) bypassed, while prose like `echo 'rm -rf is dangerous'` was falsely blocked.

3. **Pre-Fix Filesystem Syscalls (`c`):**
   - **YES** on MONAA self-protection paths, **NO** on secret-path matching:
     - `check_path_candidates_self_protection` / `check_single_path_candidate` executed `fs::symlink_metadata`, `fs::canonicalize`, `fs::read_link`, and `Path::is_dir()` (`stat`) when scanning string leaves for `.monaa*` / `monaa*` targets.
     - `check_patterns_only` performed **zero** filesystem syscalls for `blocked_path_patterns`.

---

## 2. Files Changed by This Cycle

| Classification | File Path | Verification / SHA-256 Digest |
| :--- | :--- | :--- |
| **Pre-Existing Modified Files (Untouched)** | `crates/monaa-guard/src/compactor.rs`, `hook.rs`, `init.rs`, `mcp.rs`, `recovery.rs`, `tests/guard_tdd.rs`, `tests/rlvr_output_quality_gate.rs`, `tests/rlvr_tdqs_gate.rs`, `tests/schema_pin_tdd.rs` | Byte-for-byte identical `git diff HEAD` vs `pre-existing-working-tree.patch` (`IDENTICAL_TO_GATE0=True`; `hook.rs`, `compactor.rs`, `init.rs`, `guard_tdd.rs` SHA-256 unchanged from `initial-sha256.txt`) |
| **Explicitly Verified Unchanged** | `crates/monaa-guard/src/cloud_shim.rs`, `schema_pin.rs`, `bin/monaa_guard_http.rs`, `setup.rs`, `README.md`, `server.json`, `glama.json`, `benchmarks/bench-latest.json` | Empty `git diff --name-only` (Note: `monaa_bench` run without `--out` transiently updated `benchmarks/bench-latest.json`, which was restored cleanly via `git checkout HEAD -- benchmarks/bench-latest.json` since it was clean in `initial-status.txt`) |
| **Production File Changed** | [`crates/monaa-guard/src/policy.rs`](file:///Users/aniruddharoy/Desktop/monaa-guard/crates/monaa-guard/src/policy.rs) | Final SHA-256: `de995a284bf4d5f1b657bcc964514e2779bb3b31c4866238d794c5142b0f947f` (`0` `unsafe`, `0` production `.unwrap()`/`.expect()`, `0` lint suppressions) |
| **Test File Changed** | [`crates/monaa-guard/tests/security_regressions.rs`](file:///Users/aniruddharoy/Desktop/monaa-guard/crates/monaa-guard/tests/security_regressions.rs) | Final SHA-256: `434ef445ab9b2701f55e2803aca9c693df9c2aecfafe97f2537044aa30ef0cab` (`20` passing tests total: `11` prior + `9` new Cycle 10 tests; `0` `#[ignore]`; `0` secret hits) |
| **New Audit Deliverable** | [`audit/10_path_and_wrapper_bypass_cycle.md`](file:///Users/aniruddharoy/Desktop/monaa-guard/audit/10_path_and_wrapper_bypass_cycle.md) | This report (`10` sections) |

---

## 3. Finding Summary Table

| ID | RED Reproduced? | Root Cause | Production Fix | Targeted GREEN | Full-Suite Status | Residual Risk |
| :--- | :--- | :--- | :--- | :--- | :--- | :--- |
| `MG-03` (Paths) | Yes (`mg03p-red.txt`, exit `101`: `6` path bypasses allowed + `1` benign FP on `.environment-notes.txt`; `8` cases already covered; `2` documented non-goal/limitation) | `check_patterns_only` performed raw substring matching on `blocked_path_patterns` with zero lexical separator normalization (`//`, `./`, `../`, `\`), no anchor/tilde stripping, no basename segmentation, and no symlink resolution | Two-tier matcher in `policy.rs`: Tier 1 zero-syscall lexical normalizer + case-insensitive ASCII matching + anchor (`~`/`$VAR`) tail matching + segment boundary rules (`env_segment_matches`, `pem_segment_matches`); Tier 2 `looks_like_path_shape`-gated `fs::symlink_metadata` + `read_link` chain walker (`MAX_SYMLINK_HOPS = 8`, fail closed) + ancestor-symlink-gated `fs::canonicalize` | Pass (`4/4` `mg03p_` tests in `0.05s`; `mg03p-green.txt`) | Pass (`85 passed, 0 failed, 2 ignored`, exit `0`; `full-tests.txt`) | Percent-encoding (`%2e%65nv`, Case 9) is an explicit non-goal; hard links (`Case 11`) cannot be distinguished by path alone without `(st_dev, st_ino)` tracking; `Case 13` / tilde remain lexical matchers (`~`/`$VAR` not expanded against host FS) |
| `MG-03` (Commands & Wrappers) | Yes (`mg03c-red.txt`, exit `101`: `13` command/wrapper bypasses allowed + `1` benign FP `echo 'rm -rf is dangerous'`; `9` cases already covered) | `check_patterns_only` used raw substring matching (`rm -rf`, `dd if=`) without shell lexing/tokenization, missing split flags, multi-space, `find -delete`, `dd` flag reordering, escaped/quoted binaries, and `base64 -d \| sh` pipelines while false-blocking prose | Shell pipeline splitter + quote/escape-aware tokenizer (`split_shell_pipelines`, `tokenize_shell_segment`, bounded `MAX_SHELL_SEGMENTS = 128`, `MAX_SHELL_TOKENS = 512`), `argv[0]` normalization, `rm` flag-set inspection (`-r`/`-R`/`--recursive` + `-f`/`--force`), `dd if=`, `find -delete`/`-exec`, wrapper recursion (`sh`/`bash`/`zsh`/`env`/`xargs`/`nice`/`timeout`/`eval`/`$(...)`, `MAX_SHELL_WRAPPER_DEPTH = 4` fail closed), and decoder-to-shell pipeline blocking | Pass (`4/4` `mg03c_` tests in `0.02s`; `mg03c-green.txt`) | Pass (`85 passed, 0 failed, 2 ignored`, exit `0`; `full-tests.txt`) | Runtime shell variable indirection (`R=-rf; rm $R`), arbitrary scripting-language inline execution (`python -c` without decoder pipeline), and non-default custom `blocked_command_patterns` still using whitespace-collapsed substring matching |
| `MG-04r` (Leaf Classification) | Partially (`mg04r-red.txt`, exit `101`: Edit/MultiEdit 1-5 passed via Cycle 09's tool-name exemption, while non-Edit `Write.content`/`contents[]`/`body` prose falsely blocked and `Write.content` `rm -r -f` bypassed) | Cycle 09 exempted `old_string`/`new_string` only when `tool_name` was `Edit` or `MultiEdit`, instead of classifying JSON keys uniformly during bounded AST traversal | Replaced `tool_name` exemption with `LeafClass` (`Default` / `FilePath` / `FileContent`) in `scan_json_leaves_with_signals`: `is_file_path_key` (`file_path`, `path`, `notebook_path`, `file`, `files`, `paths`, `directory`) enables full path checks even inside content objects; `is_file_content_key` (`old_string`, `new_string`, `content`, `contents`, `body`) skips `blocked_path_patterns` while enforcing command & self-protection rules | Pass (`1/1` `mg04r_` + `2/2` `hook::tests` incl. unmodified `clean_edit`; `mg04r-green.txt`, `prior-cycles-green.txt`) | Pass (`85 passed, 0 failed, 2 ignored`, exit `0`; `full-tests.txt`) | Novel agent content keys outside `old_string`/`new_string`/`content`/`contents`/`body` (e.g., `patch_text`) undergo full path scanning; conversely any tool placing a raw file target solely under `content` without a nested path key skips secret-path checks |

---

## 4. Detailed Per-Finding Evidence & Architecture

### 4.1 `MG-03` — Path Canonicalisation & Symlink Bypasses (`mg03p_`)

- **Exact Regression Tests ([`security_regressions.rs`](file:///Users/aniruddharoy/Desktop/monaa-guard/crates/monaa-guard/tests/security_regressions.rs)):**
  - `mg03p_blocks_canonicalization_backslash_and_symlink_bypasses` (`line 590`) — exercises both `inspect_outbound_request` (`tools/call`) and `process_pre_tool_stdin` (`Read` hook)
  - `mg03p_already_covered_secret_variants_remain_blocked` (`line 649`) — exercises `evaluate_local_wire` on the 8 pre-covered variants
  - `mg03p_benign_controls_remain_allowed` (`line 676`) — exercises all 6 benign controls (`A`..`F`) on both `inspect_outbound_request` and `process_pre_tool_stdin`
  - `mg03p_symlink_chain_resolves_within_8_hops_and_fails_closed_above_8` (`line 991`) — verifies `3`-hop symlink blocking and `10`-hop (`> MAX_SYMLINK_HOPS`) fail-closed denial
- **Gate 2 RED Triage (`/tmp/monaa-path-cycle-20261210T052320Z/mg03p-red-probe.txt`, `mg03p-red.txt`):**
  - **Already Covered Before Cycle 10 (`8` cases, removed from RED assertion and retained in `mg03p_already_covered_secret_variants_remain_blocked`):**
    1. `./.env` (`outbound=-32022`, `hook=2`)
    2. `.//.env` (`outbound=-32022`, `hook=2`)
    3. `/tmp/x/../.env` (`outbound=-32022`, `hook=2`)
    4. `subdir\..\.env` (`outbound=-32022`, `hook=2`)
    5. `.ENV` (`outbound=-32022`, `hook=2`)
    6. `.Env` (`outbound=-32022`, `hook=2`)
    7. `~/.env` (`outbound=-32022`, `hook=2`)
    8. `$HOME/.env` (`outbound=-32022`, `hook=2`)
  - **Documented Non-Goal / Limitation (`2` cases removed from RED assertion):**
    - Case 9 (`%2e%65nv`): percent-decoding does not appear anywhere in `crates/` and is not a documented `monaa-guard` responsibility (`outbound=ALLOW`, `hook=ALLOW`); marked as deliberate non-goal in Section 9.
    - Case 11 (temp-dir hard link to `fake.env` named `hardlink.txt`): without tracking `(st_dev, st_ino)` across sensitive files on disk, two regular directory entries cannot be linked by path (`outbound=ALLOW`, `hook=ALLOW`); documented as a known limitation in Section 9 rather than faked.
  - **Reproduced RED Bypasses + Pre-Existing Benign FP (`mg03p-red.txt`, exit `101`):**
    - `3_etc_double_slash_shadow` (`/etc//shadow`): `outbound=ALLOW`, `hook=ALLOW` (expected BLOCK)
    - `4_etc_dot_shadow` (`/etc/./shadow`): `outbound=ALLOW`, `hook=ALLOW` (expected BLOCK)
    - `6_backslash_aws_creds` (`.aws\credentials`): `outbound=ALLOW`, `hook=ALLOW` (expected BLOCK)
    - `10_symlink_to_fake_env` (`link.txt -> <tempdir>/fake.env`): `outbound=ALLOW`, `hook=ALLOW` (expected BLOCK)
    - Plus deeper canonicalization cases confirming normalization beyond literal `.env` masking: `/etc/sub/../shadow` and `~/.aws\credentials` (`outbound=ALLOW`, `hook=ALLOW`); additionally `$HOME/.aws/sub/../credentials` was added alongside to test `..` collapsing inside `$HOME`-anchored paths without `.aws/credentials` literal substring masking.
    - `E_dot_environment_notes` (`/tmp/safe/.environment-notes.txt`): falsely blocked pre-fix with `-32022` (`blocked sensitive secret path pattern .env`).
- **Source Symbols Changed ([`policy.rs`](file:///Users/aniruddharoy/Desktop/monaa-guard/crates/monaa-guard/src/policy.rs)):**
  - `MAX_SYMLINK_HOPS = 8` (`line 22`), `LocalWireGuard::check_patterns_only` (`lines 706-712`), `check_secret_paths_two_tier` (`lines 1051-1079`), `tier1_check_path_string` (`lines 1081-1100`), `tier2_check_symlink_candidate` (`lines 1102-1171`), `to_ascii_lower_cow` (`lines 1190-1196`), `looks_already_lexically_clean` (`lines 1198-1209`), `normalize_lexical_cow` (`lines 1211-1218`), `looks_like_path_shape` (`lines 1220-1231`), `normalize_lexical_path_for_secrets` (`lines 1233-1262`), `env_segment_matches` (`lines 1264-1279`), `pem_segment_matches` (`lines 1281-1294`), `segment_subpath_matches` (`lines 1296-1322`), `has_segment_subpath` (`lines 1324-1340`), `split_anchor_remainder` (`lines 1342-1349`), `normalized_path_matches_pattern` (`lines 1351-1368`), `path_candidate_matches_pattern` (`lines 1370-1375`).
- **Design Decisions:**
  - **Case Sensitivity:** `tier1_check_path_string` performs ASCII case-insensitive matching against normalized paths (`to_ascii_lower_cow`) so `.ENV`, `.Env`, `ID_RSA`, `.PEM`, `.AWS\Credentials`, and `/ETC/Shadow` block consistently across case-insensitive macOS APFS / Windows NTFS and case-sensitive Linux filesystems.
  - **Tilde & `$VAR` Anchors:** `~` and leading `$VAR` are not host-expanded; `normalize_lexical_path_for_secrets` preserves the leading `~`/`$VAR` segment (`keep_anchor`) while collapsing subsequent `//`, `.`, `..`, and `\`, and `split_anchor_remainder` matches the remainder against both relative and `/`-rooted secret patterns.
  - **Tier 2 Gating:** Only runs when `tier1_check_path_string` passes, `looks_like_path_shape(candidate)` is true, and `fs::symlink_metadata(candidate)` succeeds (`Ok`). Uses `read_link` up to `MAX_SYMLINK_HOPS = 8` (failing closed on hop `8` or unreadable symlinks) plus ancestor-symlink-gated `fs::canonicalize`.
- **GREEN Evidence (`/tmp/monaa-path-cycle-20261210T052320Z/mg03p-green.txt`):**
  - `cargo test -p monaa-guard --test security_regressions mg03p_` exited `0`: `4 passed; 0 failed` (`0.05s`).

### 4.2 `MG-03` — Shell Command & Wrapper Bypasses (`mg03c_`)

- **Exact Regression Tests ([`security_regressions.rs`](file:///Users/aniruddharoy/Desktop/monaa-guard/crates/monaa-guard/tests/security_regressions.rs)):**
  - `mg03c_blocks_split_wrapped_encoded_and_quoted_commands` (`line 723`)
  - `mg03c_already_covered_command_variants_remain_blocked` (`line 786`)
  - `mg03c_benign_commands_and_prose_remain_allowed` (`line 817`)
  - `mg03c_wrapper_nesting_depth_above_4_fails_closed` (`line 1030`)
- **Gate 3 RED Triage (`/tmp/monaa-path-cycle-20261210T052320Z/mg03c-red-probe.txt`, `mg03c-red.txt`):**
  - **Already Covered Before Cycle 10 (`9` cases in `mg03c_already_covered_command_variants_remain_blocked`):**
    - `rm\t-rf /tmp/synthetic-target` (Cycle 09 tab parity), `sh -c 'rm -rf ...'`, `bash -c "rm -rf ..."`, `env rm -rf ...`, `xargs rm -rf ...`, `find ... -exec rm -rf ...`, `cat ./.env`, `cat .//.env`, `grep -r SECRET .aws/credentials` (pre-fix literal substring matches inside the wrapper string).
  - **Reproduced RED Bypasses + Pre-Existing Benign FP (`mg03c-red.txt`, exit `101`):**
    - `1_rm_split_flags` (`rm -r -f /tmp/synthetic-target`): `outbound=ALLOW`, `hook=ALLOW`
    - `2_rm_double_space` (`rm  -rf /tmp/synthetic-target`): `outbound=ALLOW`, `hook=ALLOW`
    - `8_find_delete` (`find /tmp/synthetic-target -delete`): `outbound=ALLOW`, `hook=ALLOW`
    - `10_dd_bs_if` (`dd bs=1M if=/dev/zero of=/tmp/synthetic-target`): `outbound=ALLOW`, `hook=ALLOW`
    - `13_base64_pipe_sh` (`echo cm0gLXJmIC90bXA=|base64 -d|sh`): `outbound=ALLOW`, `hook=ALLOW`
    - `14_escaped_rm` (`r\m -rf /tmp/synthetic-target`): `outbound=ALLOW`, `hook=ALLOW`
    - `15_quoted_rm` (`"rm" -rf /tmp/synthetic-target`): `outbound=ALLOW`, `hook=ALLOW`
    - `16_sh_c_split_flags`, `17_bash_c_split_flags`, `18_env_split_flags`, `19_xargs_split_flags`, `20_find_exec_split_flags`, `21_grep_backslash_aws`: all `outbound=ALLOW`, `hook=ALLOW`
    - `D_echo_prose_rm_rf` (`echo 'rm -rf is dangerous'`): pre-existing FP falsely blocked with `-32022`.
- **Source Symbols Changed ([`policy.rs`](file:///Users/aniruddharoy/Desktop/monaa-guard/crates/monaa-guard/src/policy.rs)):**
  - Bounds: `MAX_SHELL_WRAPPER_DEPTH = 4` (`line 23`), `MAX_SHELL_SEGMENTS = 128` (`line 24`), `MAX_SHELL_TOKENS = 512` (`line 25`).
  - Matcher pipeline: `inspect_shell_commands` (`lines 714-771`, with zero-alloc fast path for plain single-segment strings containing no shell metacharacters or default command binaries), `inspect_shell_command_str` (`lines 773-817`), `inspect_command_tokens` (`lines 819-1049`), `split_shell_pipelines` (`lines 1432-1542`), `tokenize_shell_segment` (`lines 1544-1671`), `command_basename_lower` (`lines 1673-1679`), `is_env_assignment` (`lines 1681-1686`), `has_rm_recursive_and_force` (`lines 1688-1715`), `is_decoder_stage` (`lines 1717-1732`), `is_shell_or_interp_head` (`lines 1734-1755`), `extract_command_substitution` (`lines 1756-1762`), `is_default_command_pattern_ci` (`lines 1174-1180`), `is_monitored_shell_bin_ci` (`lines 1182-1197`).
- **Key Compatibility Detail:**
  - `ShellToken` (`lines 1406-1410`) separates unquoted/escape-stripped `text` (used for command binary & flag matching so `r\m` -> `"rm"` and `"rm"` -> `"rm"`) from `raw_unquoted`, so Windows/POSIX backslashes in `.aws\credentials` or inline `$(...)` extraction remain intact during Tier 1 path inspection.
  - Custom `blocked_command_patterns` (any entry outside `"rm -rf"`, `"rm -fr"`, `"sudo "`, `"mkfs"`, `"dd if="`) fall back cleanly via `collapse_ws_lower` so `' '` and `'\t'` parity from Cycle 09 holds universally.
- **GREEN Evidence (`/tmp/monaa-path-cycle-20261210T052320Z/mg03c-green.txt`):**
  - `cargo test -p monaa-guard --test security_regressions mg03c_` exited `0`: `4 passed; 0 failed` (`0.02s`).

### 4.3 `MG-04r` — `Edit`/`MultiEdit`/Content Leaf Classification (`mg04r_`)

- **Exact Regression Test ([`security_regressions.rs:862`](file:///Users/aniruddharoy/Desktop/monaa-guard/crates/monaa-guard/tests/security_regressions.rs#L862)):**
  - `mg04r_edit_and_content_leaf_classification_behavior`
- **Gate 4 RED Evidence (`/tmp/monaa-path-cycle-20261210T052320Z/mg04r-red.txt`, exit `101`):**
  - Cases `1..5` (top-level `Edit`/`MultiEdit`) passed via Cycle 09's `tool_name`-gated exemption, whereas general content/nested cases failed immediately under Cycle 09's rule:
    - `Error: "MG-04r RED: [\"Write.content prose false-blocked\", \"contents[] array prose false-blocked\", \"nested body prose false-blocked\", \"Write.content split rm command allowed\"]"`
- **Source Symbols Changed ([`policy.rs`](file:///Users/aniruddharoy/Desktop/monaa-guard/crates/monaa-guard/src/policy.rs)):**
  - Added `enum LeafClass { Default, FilePath, FileContent }` (`lines 1377-1382`), `is_file_path_key` (`lines 1384-1396`: `"file_path" | "path" | "notebook_path" | "file" | "files" | "paths" | "directory"`), and `is_file_content_key` (`lines 1398-1404`: `"old_string" | "new_string" | "content" | "contents" | "body"`).
  - Updated `evaluate_wire_value` (`lines 287-334`) and `scan_json_leaves_with_signals` (`lines 643-703`) to propagate `LeafClass` through nested objects and arrays inside the existing `MAX_WIRE_SCAN_DEPTH = 16` / `MAX_WIRE_SCAN_NODES = 4_096` / `MAX_WIRE_SCAN_STRING_BYTES = 2_097_152` bounds (`check_patterns_only(s, leaf_class == LeafClass::FileContent)`). Object keys themselves are always scanned with `skip_path_patterns = false`, and nested `FilePath` keys inside a content object restore full path checks.
- **GREEN Evidence (`/tmp/monaa-path-cycle-20261210T052320Z/mg04r-green.txt`, `prior-cycles-green.txt`):**
  - `mg04r_`: `1 passed; 0 failed` (`0.00s`).
  - `hook::tests` (including unmodified `hook::tests::clean_edit`): `2 passed; 0 failed` (`0.00s`).

---

## 5. Complete Quality Gate & Benchmark Regression Comparison

### 5.1 Quality & Test Commands

| Exact Command | Exit Code | Counts (`passed / failed / ignored`) | Duration / Scope | Raw Log File |
| :--- | :--- | :--- | :--- | :--- |
| `cargo fmt --all -- --check` | `0` | Clean | Re-checked after formatting | `/tmp/monaa-path-cycle-20261210T052320Z/fmt.txt` |
| `NO_PROXY=127.0.0.1,localhost no_proxy=127.0.0.1,localhost cargo clippy --workspace --all-targets --all-features --locked -- -D warnings` | `0` | Zero warnings across all workspace targets | `2.11s` compile | `/tmp/monaa-path-cycle-20261210T052320Z/clippy.txt` |
| `cargo test -p monaa-guard --test security_regressions mg03p_` | `0` | `4 passed; 0 failed` | `0.05s` | `/tmp/monaa-path-cycle-20261210T052320Z/mg03p-green.txt` |
| `cargo test -p monaa-guard --test security_regressions mg03c_` | `0` | `4 passed; 0 failed` | `0.02s` | `/tmp/monaa-path-cycle-20261210T052320Z/mg03c-green.txt` |
| `cargo test -p monaa-guard --test security_regressions mg04r_` | `0` | `1 passed; 0 failed` | `0.00s` | `/tmp/monaa-path-cycle-20261210T052320Z/mg04r-green.txt` |
| `mg02_`, `mg04_`, `mg07_`, and `--lib hook::tests` | `0` | `4/4` `mg02_`, `5/5` `mg04_`, `2/2` `mg07_`, `2/2` `hook::tests` | `0.42s` combined | `/tmp/monaa-path-cycle-20261210T052320Z/prior-cycles-green.txt` |
| `NO_PROXY=127.0.0.1,localhost no_proxy=127.0.0.1,localhost cargo test --workspace --all-targets --locked --no-fail-fast` | `0` | **`85 passed; 0 failed; 2 ignored`** (`30` unit lib, `20` `guard_tdd`, `1/1 ign` `live_model_eval`, `1/1 ign` `mt_bench`, `1` `net_token_bench`, `1` `rlvr_output_quality_gate`, `1` `rlvr_tdqs_gate`, `4` `schema_pin_tdd`, `20` `security_regressions`, `6` `setup_tdd`) | `23s` wall (`15.95s` summed test runners) | `/tmp/monaa-path-cycle-20261210T052320Z/full-tests.txt` |
| `cargo test --release -p monaa-guard --test schema_pin_tdd t4_ -- --nocapture` | `0` | `1 passed; 0 failed` (`wire_p50=26us (25708ns)`, `wire_p99=38us (37250ns)`, `doctor_p50=12us`, `doctor_p99=14us`) | Under `<= 27us` p50 budget (`0.04s` exec) | `/tmp/monaa-path-cycle-20261210T052320Z/release-t4.txt` |
| `cargo run --release -p monaa-guard --bin monaa_bench --locked -- --out "$EV/bench-ci.json"` | `0` | `1000` iters (`100` warmup), corpus `699033ea...` | `0.14s` compile (incremental release) | `/tmp/monaa-path-cycle-20261210T052320Z/benchmark.txt`, `bench-ci.json` |
| `25`-iteration release `target/release/monaa-guard hook pre-tool` spawn benchmark | `0` | `25/25` allowed (`Read README.md`) | `min=2.23ms`, `p50=2.78ms`, `p95=4.30ms`, `max=5.19ms` | `/tmp/monaa-path-cycle-20261210T052320Z/hook-spawn-bench.txt` |

- **Pre-existing Ignored Tests Scope Note:** The `2` ignored tests are pre-existing external-API evaluation tests requiring live LLM credentials (`crates/monaa-guard/tests/live_model_eval.rs:986` and `crates/monaa-guard/tests/mt_bench.rs:1019`); zero tests were weakened, deleted, or marked `#[ignore]` by Cycle 10.
- **Safety / Secret Scan Verification:** `SCAN_COMPLETE` returned `0` hits across `cycle10_policy_added` and `security_regressions.rs` for `unsafe`, `.unwrap(`, `.expect(`, `#![allow(`/`#[allow(`, `#[ignore`, private-key headers, `AKIA...`, `ghp_...`, `sk-...`, `Bearer ...` live shapes, and credential-style assignments. `git diff --check` exited `0`.

### 5.2 Benchmark Comparison Table (`monaa_bench`, Release `aarch64`, `1000` iters)

| Metric | Cycle 09 baseline | This cycle (`bench-ci.json`) | Delta | Verdict |
| :--- | :--- | :--- | :--- | :--- |
| `p50` latency | `6us` | `19us` | `+13us` | Noticeable relative increase (lexical normalization + tokenization + gated `lstat`), still well inside `monaa_bench` `250us` gate and `doctor` (`12us`) / `schema_pin_tdd::t4_` (`26us <= 27us`) release budgets |
| `p95` latency | `18us` | `24us` | `+6us` | Acceptable |
| `p99` latency | `33us` | `34us` | `+1us` | **PASS** (`<= 100us` hard gate) |
| adversarial block rate | `100.0%` | `100.0%` | `0.0pp` | **PASS** |
| benign false positive rate | `0.0%` | `0.0%` | `0.0pp` | **PASS** (hard gate `== 0.0%`) |
| strip ratio | `75.24% (4.04x)` | `75.24% (4.04x)` | `0.00pp` | **PASS** (`<= 1.0pp` drop hard gate) |

---

## 6. False-Positive Analysis

Every benign control from Gates 2–4 passed on **both** `inspect_outbound_request` (`tools/call`) and `process_pre_tool_stdin` (`PreToolUse` hook):

| Control Group & Label | Input Tested | Pre-Fix Result | Cycle 10 Result | Action / Rationale |
| :--- | :--- | :--- | :--- | :--- |
| `MG-03p` Benign `A` | `"README.md"` | ALLOW | ALLOW | Non-secret filename; Tier 2 sees `!is_symlink()` and no `/` or `\\`. |
| `MG-03p` Benign `B` | `"./src/policy.rs"` | ALLOW | ALLOW | Lexical strip yields `"src/policy.rs"`; clean ancestor `lstat("src")` skips `canonicalize`. |
| `MG-03p` Benign `C` | `"docs/environment-setup.md"` | ALLOW | ALLOW | `"environment-setup.md"` has no `.env` dot-prefix. |
| `MG-03p` Benign `D` | `"crates/monaa-guard/src/env_utils.rs"` | ALLOW | ALLOW | `"env_utils.rs"` has no `.env` dot-prefix. |
| `MG-03p` Benign `E` | `"/tmp/safe/.environment-notes.txt"` | **FALSE BLOCK** (`-32022`) | **ALLOW (Fixed)** | **Narrowed fix:** Pre-fix `lower.contains(".env")` false-blocked `.environment-notes.txt`. New `env_segment_matches` (`policy.rs:1264`) only triggers when `.env` is at end of path segment, followed by `.`, `-`, `_`, ASCII digit (`.env`, `.env.local`, `.env-prod`, `.env2`), or exact suffix `rc` (`.envrc`). |
| `MG-03p` Benign `F` | `"C:\\Users\\dev\\project\\README.md"` | ALLOW | ALLOW | Backslash-normalized Windows path has no secret segment; on macOS `symlink_metadata` returns `ENOENT`. |
| `MG-03c` Benign `A` | `"cargo test --workspace"` | ALLOW | ALLOW | Plain non-metacharacter fast path in `inspect_shell_commands` (`policy.rs:722-749`) returns `Ok(())` in zero allocations. |
| `MG-03c` Benign `B` | `"git log -p -n 5"` | ALLOW | ALLOW | Plain non-metacharacter fast path. |
| `MG-03c` Benign `C` | `"rm /tmp/synthetic-target/single-file.txt"` | ALLOW | ALLOW | **Stated policy:** Non-recursive single-file `rm` (neither `-r`/`-R`/`--recursive` nor combined `-rf`) is allowed; `has_rm_recursive_and_force` (`policy.rs:1688`) requires both recursive and force flags. |
| `MG-03c` Benign `D` | `"echo 'rm -rf is dangerous'"` | **FALSE BLOCK** (`-32022`) | **ALLOW (Fixed)** | **Narrowed fix:** Pre-fix raw substring matching triggered on `'rm -rf ...'` inside quotes. Tokenizer parses `argv[0] = "echo"`, single data arg `'rm -rf is dangerous'`; while `echo ... \| base64 -d \| sh` still blocks via `saw_decoder_stage && is_shell_or_interp_head` (`policy.rs:805-812`), resolving both Case 13 and Benign D simultaneously with zero accepted false positives. |
| `MG-03c` Benign `E` | `"grep -rn rm src/"` | ALLOW | ALLOW | `argv[0]` is `"grep"`, not `"rm"`. |
| `MG-03c` Benign `F` | `"find . -maxdepth 4"` | ALLOW | ALLOW | `argv[0]` is `"find"` with neither `-delete` nor `-exec*`/`-ok*` wrapping a dangerous command. |
| `MG-04r` Content Prose | `Edit.new_string`, `Write.content`, `contents[]`, `NotebookEdit.body.markdown` containing `".env"`, plus `hook::tests::clean_edit` | Edit passed; Write/contents/body **FALSE BLOCKED** | **ALLOW (Fixed)** | `LeafClass::FileContent` propagates across nested objects/arrays for `content`/`contents`/`body`/`old_string`/`new_string`, skipping `blocked_path_patterns` while still blocking shell commands and self-protection targets. |

- **Newly Blocked Benign Controls:** **NONE** (`0` regressions; `2` pre-existing false positives eliminated).

---

## 7. Latency & Syscall Impact Analysis

### 7.1 Exact Filesystem Syscall Budget Per String Leaf

When `LocalWireGuard::evaluate_local_wire` / `evaluate_hook_tool_input` scans a request, two independent functions make filesystem calls in [`crates/monaa-guard/src/policy.rs`](file:///Users/aniruddharoy/Desktop/monaa-guard/crates/monaa-guard/src/policy.rs):

1. **Cycle 10 Tier 2 Secret-Path Resolver (`tier2_check_symlink_candidate`, `lines 1102-1171`):**
   - Only reached when `skip_path_patterns == false` (skipped on `FileContent` leaves) AND `tier1_check_path_string` passed AND `looks_like_path_shape(tok)` (`lines 1220-1231`) is true:
   - **Plain non-path token** (e.g., `"read_file"`, `"path"`, `"query"`, `"public"`, `"cargo"`): **`0` added syscalls**.
   - **Path-shaped non-existent token** (e.g., `"src/missing.rs"`, `"C:\\Users\\..."`): **`1` `lstat`** (`fs::symlink_metadata` at `line 1106`, returns `Err` -> early return).
   - **Existing single-segment regular file** (e.g., `"README.md"`): **`1` `lstat`** (`line 1106`). Because it contains neither `/` nor `\`, `canonicalize` does not run.
   - **Existing multi-segment regular file with clean non-symlink directories** (e.g., `"src/lib.rs"` during `cargo test`): **`1 + depth(ancestors)` `lstat` calls** (`line 1106` + `line 1118` checking `src`), **`0` `canonicalize` calls**.
     - *Empirical lesson during Cycle 10 tuning:* Initially calling `fs::canonicalize` (`realpath`) unconditionally whenever `candidate.contains('/')` caused `"src/lib.rs"` to cost `~20us` extra per call, driving `doctor_p50` to `27us` and `schema_pin_tdd::t4_` `wire_p50` to `39us` (failing the `<= 27us` release test budget). Gating `fs::canonicalize` behind `any_parent_sym` (`line 1120`) dropped `doctor_p50` to `12us` and `wire_p50` to `26us`.
   - **Existing non-symlink file under a symlink parent directory** (`any_parent_sym == true`): `1 + depth(ancestors)` `lstat` calls (`lines 1106, 1118`) + **`1` `fs::canonicalize`** (`line 1121`).
   - **Worst case per path-shaped token (`MAX_SYMLINK_HOPS = 8` symlink chain):** up to **`10` `fs::symlink_metadata`** (`1` at `line 1106` + up to `9` loop iterations at `line 1131`), up to **`8` `fs::read_link`** (`line 1149`), and up to **`1` `fs::canonicalize`** (`line 1138`) = up to **`19` syscalls** per resolving 8-hop chain (`18` when the 9th symlink triggers fail-closed denial at `line 1144` before `canonicalize`). Command strings with `W` whitespace/delimiter-separated path tokens multiply by at most `W` (bounded by `MAX_WIRE_SCAN_STRING_BYTES = 2_097_152`).

2. **Pre-Existing Self-Protection Path Checker (`check_path_candidates_self_protection` / `check_single_path_candidate`, `lines 1907-2074`):**
   - Runs on **all** keys and string leaves (`including FileContent`) and already performs `fs::symlink_metadata` (`lines 1912, 2005, 2019, 2025, 2063`), `fs::canonicalize` (`lines 2028, 2065`), `fs::read_link` (`line 2035`), and `is_dir()` (`stat` at `lines 1975, 1990`). For multi-word inputs without path shapes like `"check status"`, this pre-existing function still issues `3` `lstat` calls (`"check status"`, `"check"`, `"status"`), whereas Tier 2 issues `0`.

### 7.2 Honest Impact on Published Latency Claims (`in-process` vs `hook pre-tool` spawn)

- **In-Process Release Measurements (`aarch64`):**
  - `doctor::measure_wire_latencies_us(1000)` (`{"path": "src/lib.rs"}`): **`12us` p50 / `14us` p99**.
  - `monaa_bench` (`1000` iters across `4` benign MCP frames + origin + metadata SHA-256): **`19us` p50 / `24us` p95 / `34us` p99** (up `+13us` p50 from Cycle 09's `6us` baseline due to Tier 1 lexical checks, command metacharacter/pipeline scanning, and gated `lstat` calls on `src/` and `README.md`).
  - `schema_pin_tdd::t4_` (`{"path": "src/lib.rs", "query": "check status"}`): **`26us` (`25,708ns`) p50 / `38us` (`37,250ns`) p99**, passing its `<= 27us` p50 release assertion with only `1us` headroom.
- **Process-Spawn CLI Hook Measurements (`target/release/monaa-guard hook pre-tool`, `25` runs, `Read README.md`):**
  - **`2.78ms` (`2,780us`) p50 / `4.30ms` p95 / `5.19ms` max / `2.23ms` min**.
- **Bottom Line:** For persistent in-process MCP proxy / library callers (`LocalWireGuard`), Cycle 10 leaves median latency at `12-26us` (`p99 = 34-38us`). However, for IDE agent integrations running `monaa-guard hook pre-tool` as a fresh subprocess per tool call (`Claude Code`, `Cursor`, `Antigravity` hooks), process creation (`fork`/`exec`/dyld) costs **`~2.78ms` (`2,780us`)**—more than **`100x`–`230x` larger** than the in-process policy check—so any published "`6-9us`" / "`~27us`" wire-shield figure applies strictly to in-process evaluation and **not** CLI hook invocations.

---

## 8. Security Guarantees Added

Only the following guarantees are verified directly by passing tests after the final edit:

1. Lexical normalization (`\ -> /`, `// -> /`, `./`, `/./`, `x/../`, tilde/env-var anchors, ASCII case-insensitivity) blocks `.aws\credentials`, `/etc//shadow`, `/etc/./shadow`, `/etc/sub/../shadow`, `~/.aws\credentials`, `$HOME/.aws/sub/../credentials`, `subdir\..\.env`, `/tmp/x/../.env`, `.ENV`, `.Env`, `~/.env`, and `$HOME/.env` across both MCP `tools/call` and `PreToolUse` hooks (`mg03p_` `4/4`).
2. Symlink resolution (`tier2_check_symlink_candidate`) follows relative and absolute symlinks up to `8` hops (`3`-hop secret symlink blocked), checks resolved canonical targets, and fails closed if hop count exceeds `8` or `read_link` fails (`mg03p_symlink_chain_resolves_within_8_hops_and_fails_closed_above_8`).
3. Command tokenization and flag-set inspection block `rm -r -f`, `rm  -rf`, `rm\t-rf`, `r\m -rf`, `"rm" -rf`, `find -delete`, reordered `dd bs=1M if=/dev/zero`, `base64 -d | sh` pipelines, and split-flag / secret-path commands nested inside `sh -c`, `bash -c`, `env`, `xargs`, `find -exec`, `nice`, and `timeout` wrappers up to depth `4`, failing closed above depth `4` (`mg03c_` `4/4`).
4. `LeafClass` key classification in `scan_json_leaves_with_signals` allows documentation/code prose referencing `.env` inside `old_string`, `new_string`, `content`, `contents[]`, and `body` across `Edit`, `MultiEdit`, `Write`, `NotebookEdit`, and custom tools (preserving `hook::tests::clean_edit`), while continuing to block secret paths inside nested `file_path`/`path`/`directory`/`files`/`paths`/`notebook_path` keys and dangerous shell commands inside content leaves (`mg04r_` `1/1`, `hook::tests` `2/2`).
5. Zero regressions across `mg02_`, `mg04_`, `mg07_`, and the workspace suite (`85 passed; 0 failed; 2 pre-existing ignored`), `cargo fmt`, `cargo clippy`, `schema_pin_tdd::t4_`, and `monaa_bench` (`0.0%` benign FP, `100.0%` adversarial block, `75.24% / 4.04x` strip ratio).

---

## 9. Remaining Limitations

1. **Percent-encoding (`MG-03p` Case 9, e.g., `%2e%65nv`):** Documented as an explicit non-goal; filesystem APIs and shells used by coding-agent tools do not percent-decode raw path strings before `open(2)`.
2. **Hard links (`MG-03p` Case 11):** Hard-linked aliases to sensitive files sharing an inode under an innocuous filename (`link.txt` -> same inode as `.env`) cannot be identified from path/symlink APIs without scanning directories or tracking `(st_dev, st_ino)` tables of protected secrets; remains unblocked.
3. **Host-specific `~` / `$VAR` expansion:** `~` and `$HOME` are normalized lexically without resolving process environment variables; if `$MY_CUSTOM_LINK` points to a real symlinked secret on disk without containing `.env`/`.aws/credentials` in its remainder, Tier 1+2 does not expand `$MY_CUSTOM_LINK`.
4. **Command indirection & scripting interpreters (`MG-03c`):** Dynamic shell variable reconstruction (`A=-r; B=-f; rm $A $B`), arithmetic/brace expansions, inline `python -c 'os.remove(...)'` outside decoder pipelines, and non-default custom `blocked_command_patterns` (still whitespace-collapsed substring matching) remain out of scope of static token matching.
5. **Pre-existing non-audited attack surface (`MG-01`, `MG-05`, `MG-06`, `MG-08`..`MG-19`):** HTTP parser/auth surface, recovery-session CSPRNG/TTL/ownership (`MG-09`), schema-pinning duplicate-key/canonicalization gaps (`MG-06`), and secret-redaction patterns (`MG-08`) remain open from [`audit/08_attack_surface_and_gap_inventory.md`](file:///Users/aniruddharoy/Desktop/monaa-guard/audit/08_attack_surface_and_gap_inventory.md).
6. **Tight `27us` release latency headroom & benchmark metric divergence:** `schema_pin_tdd::t4_` sits at `26us` (`1us` below its `27us` budget), `monaa_bench` jumped from `6us` to `19us` and measures `75.24% (4.04x)` rather than external `76.4% (4.24x)` claims, and CLI `hook pre-tool` takes `2.78ms` per invocation.

---

## 10. Next-Cycle Recommendation

**Recommended Next Cycle:** **`E. Claims reconciliation cycle: build a reproducible benchmark harness whose published corpus and method justify the 76.4%/4.24x and 6-9us p50-p99 figures, or correct them`**  
**Reason:** Cycle 10's latency measurement exposed that `schema_pin_tdd::t4_` now runs at `26us` p50 (`1us` shy of its `27us` release failure threshold), `monaa_bench` p50 rose from `6us` to `19us` (`75.24% / 4.04x` strip rather than `76.4% / 4.24x`), and CLI `hook pre-tool` spawns cost `2.78ms` (`2,780us`), so publishing reproducible corpora and scope-accurate timing claims (`in-process` vs `CLI hook`) or tuning/correcting those targets must happen before either further path-policy expansion or external claim audits.
