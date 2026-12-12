# Cycle `20`: `MG-05A/B` Fail-Closed Policy Startup and Policy-Source Provenance (Clean-Baseline Replay)

- **Replay Status Distinction:** **Verified on a clean-baseline replay** inside an isolated local clone (`/tmp/monaa-mg05-clean-replay.nPV5Ig/repo`). Changes are **not** committed, staged, pushed, or released, and **not** retroactively treated as `gate00_preserve` for dirty `main`.

## 1. Starting Git State and Preservation Proof

- **Isolated Replay Checkout (`$W`):** `/tmp/monaa-mg05-clean-replay.nPV5Ig/repo`
- **HEAD / Branch:** `fe5f808d02a58a321789edc9250e2b16daccb30f` / detached `HEAD` (cloned from untouched revision `fe5f808d02a58a321789edc9250e2b16daccb30f` with empty clean status before edits)
- **Evidence directory (`$EV`):** `/tmp/monaa-mg05-clean-replay.nPV5Ig` (`Gate 0` in `/tmp/monaa-mg05-clean-replay.nPV5Ig/gate00`)
- **Fresh Cycle Checkpoint (`gate00_preserve.sh`):**
  - Command: `bash scripts/rlvr/gate00_preserve.sh --evidence-dir /tmp/monaa-mg05-clean-replay.nPV5Ig/gate00 --state /tmp/monaa-mg05-clean-replay.nPV5Ig/repo/.agents/rlvr/state.json --task-id mg05ab-clean-replay --cycle-id cycle-20-mg05ab-clean-replay --scope ... --json`
  - Result: `PASS` (`exit_code=0`, `head=fe5f808d02a58a321789edc9250e2b16daccb30f`, `hashed_files=14`, `audit_files=13` backed up to `/tmp/monaa-mg05-clean-replay.nPV5Ig/gate00/audit-backup`, `preexisting_dirty_files=[]`)
  - Pre-edit `gate0_sha256` baseline digests (`initial-sha256.txt`):
    - `crates/monaa-guard/src/bin/monaa_guard_http.rs`: `bad26afce7e3aced806b3c5558ea5eebd33cce21f93ae7836cd8f48484e68f36`
    - `crates/monaa-guard/src/mcp.rs`: `386054735360f3a37bd925e0a874f5df7003bfc046d4cacb4b3467209a4871c8`
    - `crates/monaa-guard/src/policy.rs`: `d4ffcc12d56cb20feed8f54f9bcf6044bedf8444f956f83299820c2f2a38dd4d`
    - `crates/monaa-guard/tests/guard_tdd.rs`: `6b1b2985d7ca5b3cbbdf9b1521910502b5d52c0a99f37a0068749781f36f6854`

## 2. Evidence / Attack-Surface / Scope Mapping

- **Combined Patch Replay (`SHA-256`):** `07bafc795d582a49e9ad3bf74bfeb69263537161c476fbb93a0509f8c63c81cc` (`/tmp/monaa-mg05-commit-review.nXrzIy/mg05a-b-from-head.patch`, byte-identical to `$EV/replayed-scoped.patch` and checked via `git diff --check`)
- **Declared Scope (`state.json`):**
  1. `crates/monaa-guard/src/bin/monaa_guard_http.rs` (`+4 / -5`)
  2. `crates/monaa-guard/src/mcp.rs` (`+77 / -9`)
  3. `crates/monaa-guard/src/policy.rs` (`+25 / -8`)
  4. `crates/monaa-guard/tests/guard_tdd.rs` (`+351 / -0`)
  5. `audit/20_mg05ab_fail_closed_and_policy_source_cycle.md` (this report)
- **Risk Assessment (`scripts/rlvr/rlvr_run.sh --compute-risk-only --no-write-state`):**
  - Pre-patch: `risk_score = 5` (`medium`: `diff_lines=0 -> 0`, `files_touched=5 -> 1`, `touches_critical=2`, `claim_strings_changed=2`, `test_count_delta=1 -> 0`)
  - Post-patch: **`risk_score = 7` (`high` band)**: `diff_lines=479 -> 2`, `files_touched=4 -> 1`, `touches_critical=2`, `claim_strings_changed=2`, `test_count_delta=1 -> 0`; `human_checkpoint_required=true`, requiring `gate01..09`, `./bench.sh`, and CLI `hook pre-tool` benign spawn check.

## 3. RED / Baseline Measurements

- **MG-05A:** Unpatched `run_standalone_mcp_server_with_options` masked `GuardPolicy::load_or_default(&PathBuf::from("monaa-guard.toml"))` errors via `.unwrap_or_default()`, failing open on malformed TOML.
- **MG-05B:** Unpatched `call_inspect_policy` re-checked `std::path::Path::new("monaa-guard.toml").exists()` live in CWD on every request rather than reporting session construction provenance, misreporting both absent-at-startup / removed-after-startup stdio sessions and built-in-default HTTP sessions when `monaa-guard.toml` existed in CWD.

## 4. Minimal Fix & Files Changed

- **Production files changed (`crates/monaa-guard/src/**`):**
  - `crates/monaa-guard/src/policy.rs`: added `pub(crate) enum PolicySource` (`monaa-guard.toml`, `built_in_defaults`, `caller_supplied`) and `GuardPolicy::load_or_default_with_source`; preserved `pub fn load_or_default` and `pub struct LocalWireGuard` layout.
  - `crates/monaa-guard/src/mcp.rs`: propagated startup policy error with `?` (`MG-05A`), added `pub struct BuiltInDefaultsMcpSession` and `handle_standalone_mcp_request_with_source`, updated `call_inspect_policy` to emit captured `policy_source`, and updated `monaa_inspect_policy` `outputSchema` description.
  - `crates/monaa-guard/src/bin/monaa_guard_http.rs`: switched HTTP MCP connections (`handle_conn_with_config` and `handle_post_mcp`) to `BuiltInDefaultsMcpSession`.
- **Tests / audit changed:**
  - `crates/monaa-guard/tests/guard_tdd.rs`: added `mg05a_standalone_mcp_rejects_malformed_policy`, stdio helpers (`Mg05bChildGuard`, `spawn_mg05b_mcp`, `mg05b_inspect_once`, `finish_mg05b_mcp`), and 5 `mg05b_*` regression/compatibility tests.
  - `audit/20_mg05ab_fail_closed_and_policy_source_cycle.md`: this clean-replay cycle report.

## 5. GREEN & Regression Verification

| Check | Exit | Status | Decisive Evidence | Log / Artifact |
| :--- | ---: | :--- | :--- | :--- |
| `gate00_preserve` | `0` | `PASS` | `head=fe5f808d...`, `hashed_files=14`, `audit_files=13` | `$EV/logs/gate00.json` |
| `gate01_fmt` | `0` | `PASS` | `cargo fmt --all -- --check` clean | `$EV/logs/gate01_fmt.log` |
| `gate02_clippy` | `0` | `PASS` | `cargo clippy --workspace --all-targets --all-features --locked -- -D warnings` clean | `$EV/logs/gate02_clippy.log` |
| `gate03_test` | `0` | `PASS` | `124 passed, 0 failed, 2 ignored` across `15` test runners | `$EV/logs/gate03.json` |
| `cargo build --release --locked` | `0` | `PASS` | Clone binary SHA-256 `ef2f34d25368cb04bcd93ff331bc2b8dc9089bc8f345153ecb1739049391b307` | `$EV/logs/release_sha.log` |
| `gate04_bench` | `0` | `PASS` | `strip_pct=75.24%` (`4.04x`), `adv=100.0%`, `FP=0.0%`, `p50=19us` | `$EV/logs/gate04-bench.json` |
| `gate05_manifest` | `0` | `PASS` | `clean=81.9%` (`5.52x`), `noisy=99.01%`, `adv=100.0%`, `FP=0.0%` | `$EV/logs/gate05-manifest.json` |
| `./bench.sh` | `0` | `PASS` | Uses clone binary SHA-256 `ef2f34d2...`; `6/6` cap survival; `0.0%` doc non-inflation | `$EV/logs/bench_sh.log` |
| `gate06_claims` | `0` | `PASS` | `files_scanned=90`, `hit_count=0`, `allowlisted_count=9`, `invalid_allowlist_count=0` | `$EV/logs/gate06_claims.log` |
| `gate07_scope` | `0` | `PASS` | `checked_gate0_files=14`, `out_of_scope=[]`, `integrity_mismatches=[]` | `$EV/logs/gate07_scope.log` |
| `gate08_safety` | `0` | `PASS` | `code_violations=[]`, `secret_hits=[]` | `$EV/logs/gate08_safety.log` |
| `hook pre-tool` spawn check | `0` | `PASS` | `25/25` allowed (`0` denied) on `Read README.md`; `min=2.244ms`, `p50=2.348ms`, `p95=2.409ms`, `p99=2.463ms`, `max=2.502ms` | `$EV/logs/hook_spawn_check.log` |

- **Confirmed in-suite test executions (`gate03-tests.txt`):** `mg05a_standalone_mcp_rejects_malformed_policy`, `mg05b_absent_policy_reports_built_in_defaults_and_ignores_later_file`, `mg05b_default_valued_file_reports_toml_even_after_removal`, `mg05b_default_value_distinguishes_caller_supplied_vs_built_in_session`, `mg05b_local_wire_guard_preserves_struct_literal_and_exhaustive_destructure`, `mg05b_http_server_reports_built_in_defaults_even_with_toml_in_cwd`, `t13_standalone_mcp_server_handshake_and_tools_call`, and `t14_inspect_policy_returns_public_rules_and_zero_secrets` all appear with `... ok` in `$EV/logs/gate03-tests.txt` (`guard_tdd.rs` runner reported `26` `ok`).

## 6. Benchmark & Claims Check

- **Token suite (`./bench.sh`, tokenizer `tiktoken (o200k_base)`, clone binary SHA-256 `ef2f34d25368cb04bcd93ff331bc2b8dc9089bc8f345153ecb1739049391b307`):**
  - `tools/list` schema overhead: `5,877` tokens (`26,300` bytes, zero-cap TDQS mode)
  - Clean suite: `clean_code_sample` `9,195 -> 1,291` tok (`86.0%`), `clean_git_diff_sample` `10,379 -> 3,515` tok (`66.1%`), `clean_cargo_lock_sample` `12,179 -> 2,098` tok (`82.8%`)
  - **`TOTAL CLEAN`:** `31,753 -> 6,904` tokens | schema `5,877` tokens | gross `78.3%` (`4.60x`) | one-schema net: `59.7%` (per-fixture net % not emitted)
  - Noisy logs (separate): `noisy_cargo_build` `7,324 -> 52` tok (`99.3%`), `noisy_tree_listing` `6,007 -> 42` tok (`99.3%`); non-inflation control `clean_doc_non_inflation` `453 -> 453` tok (`0.0%`)
- **Separate Byte / Latency Gates (`monaa_bench`):**
  - `gate04-bench.json`: `4,257 -> 1,054` bytes (`75.24%` strip, `4.04x`), `p50=19us / p95=24us / p99=32us`, `100.0%` adversarial block, `0.0%` benign FP.
  - `gate05-manifest.json` (`105b97f60de7635c2b0e5f12384071798fffaff5b7a74182066b3ce750a82a39`): `clean_suite_aggregate` `105,650 -> 19,126` bytes (`81.9%`, `5.52x`, `compaction_clean_suite_in_process`: `p50=152us / p95=227us / p99=255us`), `noisy_suite_aggregate` `33,334 -> 331` bytes (`99.01%`, `100.71x`), `wire_shield_benign_frames_in_process` `p50=9us / p95=17us / p99=25us`.

## 7. Safety, Scope & Secret Audit

- `gate07_scope`: `PASS` (`out_of_scope=[]`, `integrity_mismatches=[]`; all `14` baseline Gate 0 hashes verified, `baseline_dirty_unchanged_count=0`).
- `gate08_safety`: `PASS` (`code_violations=[]`, `secret_hits=[]`; zero `unsafe`, zero non-test `.unwrap()`/`.expect()`, zero `#[allow(`, zero `#[ignore]`).

## 8. Remaining Limitations & Follow-Ups

- **Test-quality follow-up A (blocking stdio read):** In `crates/monaa-guard/tests/guard_tdd.rs:2932-2937` (`mg05b_inspect_once`) and `guard_tdd.rs:2947-2951` (`finish_mg05b_mcp`), `stdout.read_line(&mut line)` and `child.wait_with_output()` (after `guard.child.take()`) have no internal Rust timeout; under ordinary `cargo test` or `.github/workflows/ci.yml:29` a silent child hang blocks until CI runner timeout (`Mg05bChildGuard::drop` only runs on unwind). Protected only externally by `$EV/run_bounded.py` during this replay.
- **Test-quality follow-up B (ignored HTTP `read_to_end` result):** In `crates/monaa-guard/tests/guard_tdd.rs:3160-3165`, `let _ = stream.read_to_end(&mut raw);` discards read errors despite `3s` `set_read_timeout`; truncated JSON fails `split_once` or `serde_json::from_str`, while post-body socket errors after receiving complete JSON would not surface.
- **Deferred policy metadata-error limitation:** `crates/monaa-guard/src/policy.rs:104` uses `!path.exists()`, so non-`NotFound` metadata errors (e.g., `EACCES`/`ENOTDIR`) continue to fall back to `PolicySource::BuiltInDefaults`.
- **Unverified external client compatibility:** Direct library callers via `handle_standalone_mcp_request(&mut LocalWireGuard::new(...))` emit `policy_source: "caller_supplied"` (`policy.rs:95`); acceptance by external MCP clients outside this repository is unverified.

## 9. Quality Gate Summary (`fmt`, `clippy`, `full suite`)

- `cargo fmt --all -- --check`: `PASS`
- `cargo clippy --workspace --all-targets --all-features --locked -- -D warnings`: `PASS`
- full suite: `124 passed, 0 failed, 2 ignored` across `15` test runners (`live_model_eval` `1` ignored; `mt_bench` `1` ignored).

## 10. Next-Cycle Recommendation

`Option A: After human review of this clean-baseline replay and STOP BLOCK, authorize either test follow-up cleanup (stdio read timeout + HTTP read_to_end error propagation) or clean-scope commit planning on the main checkout.`

STOP BLOCK
- Starting HEAD / Ending HEAD: `fe5f808d02a58a321789edc9250e2b16daccb30f` / `fe5f808d02a58a321789edc9250e2b16daccb30f`
- cargo fmt / clippy: `PASS / PASS`
- full suite: `124 passed, 0 failed, 2 ignored`
- Production files changed: `crates/monaa-guard/src/bin/monaa_guard_http.rs, crates/monaa-guard/src/mcp.rs, crates/monaa-guard/src/policy.rs`
- Tests changed: `crates/monaa-guard/tests/guard_tdd.rs, audit/20_mg05ab_fail_closed_and_policy_source_cycle.md`
- Pre-existing dirty files preserved: `YES`
- Tests weakened, deleted or ignored: `NO`
- Unsafe / unwrap outside tests / lint suppressions added: `NO, NO, NO`
- Secret-pattern scan: `PASS`
- Evidence directory: `/tmp/monaa-mg05-clean-replay.nPV5Ig`
- Report path: `audit/20_mg05ab_fail_closed_and_policy_source_cycle.md`
- Next cycle recommendation: `Option A: After human review of this clean-baseline replay and STOP BLOCK, authorize either test follow-up cleanup (stdio read timeout + HTTP read_to_end error propagation) or clean-scope commit planning on the main checkout.`
- AWAITING my "NEXT"
