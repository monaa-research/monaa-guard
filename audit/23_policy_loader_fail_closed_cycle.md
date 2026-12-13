# Cycle `23`: `Fail-Closed Non-NotFound Filesystem Errors in GuardPolicy Startup Loader`

## 1. Starting Git State and Preservation Proof

- **Repository:** `/tmp/monaa-policy-gates.NWheGF/repo` (isolated clone of `/Users/aniruddharoy/Desktop/monaa-guard`; draft staged at `/tmp/monaa-policy-audit23.Buna9s/audit/23_policy_loader_fail_closed_cycle.md`)
- **HEAD / Branch:** `2dd49ab69cdca341ee190c3215e312d605f484a7` / `(detached HEAD from refs/heads/review/group-b-version-mcp-docs-cycle22)`
- **Evidence directory:** `/tmp/monaa-policy-gates.NWheGF` (product gate bundle); `/tmp/monaa-policy-review.4ATfZ2` (non-author review bundle); `/tmp/monaa-policy-audit23.Buna9s` (audit draft + derived `gate03.json`)
- **Pre-existing dirty files / SHA-256 proof:** Clean baseline (`initial-status.txt` and `pre-existing-working-tree.patch` both empty, `0` bytes; `preexisting_dirty_files=[]` in `repo/.agents/rlvr/state.verify.json`). Gate 0 preservation recorded in `/tmp/monaa-policy-gates.NWheGF/05_gate00_preserve.json` (`PASS`, `exit_code=0`, `head=2dd49ab69cdca341ee190c3215e312d605f484a7`, `hashed_files=11`, `audit_files=16` in `audit-backup/`) and `initial-sha256.txt` (`crates/monaa-guard/src/policy.rs` baseline SHA-256 `2a76cb4e456a9d337c524a8a0ec7c49d0539f8ed8e5d655934f004c609e88db2`). Patch `/tmp/monaa-policy-gates.NWheGF/candidate.patch` verified (`01_patch_sha256.txt`, SHA-256 `1d2837992fd9b0ee5780711423f94d8b66631bb1d7a70c6b160b13eb7a1804d5`), yielding patched `crates/monaa-guard/src/policy.rs` SHA-256 `c3451a02102cadc978c61cb2bc737c051527b68811e815ca9800c6642ee47df2` (`07_policy_sha_after_apply.txt`, `20_policy_sha_final.txt`).

## 2. Evidence / Attack-Surface / Scope Mapping

- **Defect:** At `2dd49ab69cdca341ee190c3215e312d605f484a7`, `GuardPolicy::load_or_default_with_source` (`crates/monaa-guard/src/policy.rs:101-111`) used `if !path.exists()` (`line 104`), which calls `fs::metadata` and collapses all metadata errors (`NotADirectory`, parent `PermissionDenied`, `FilesystemLoop`, etc.) into `false`, returning `Ok((Self::default(), PolicySource::BuiltInDefaults))` instead of failing closed (`audit/20_mg05ab_fail_closed_and_policy_source_cycle.md:86`).
- **Callers & Propagation (`2dd49ab69cdca341ee190c3215e312d605f484a7`):**
  - Standalone MCP server (`crates/monaa-guard/src/mcp.rs:2405-2406`, `main.rs:343-349`): propagates `?` before entering the stdin request loop (`mcp.rs:2413`), logging `mcp server exited with error: {e}` and exiting `ExitCode::FAILURE`.
  - Proxy CLI (`crates/monaa-guard/src/main.rs:194-200`): calls `GuardPolicy::load_or_default(&config)` and exits `ExitCode::FAILURE` on `Err`.
  - Hook policy resolution (`crates/monaa-guard/src/hook.rs:16-34, 77-82`): calls `GuardPolicy::load_or_default` on `--config` and `"monaa-guard.toml"`, while `hook.rs:28-31` checks `candidate.exists()` on `input["cwd"]` (untouched here, tracked in Section 8).
- **Declared Scope (`05_gate00_preserve.json` / `10_gate07_scope.log`):** `["crates/monaa-guard/src/policy.rs"]` (single-file `FILE_SET`).
- **Risk Score (`/tmp/monaa-policy-gates.NWheGF/06_risk_compute.json`):** `risk_score=3` (`medium` band: `diff_lines=0 -> 0`, `files_touched=1 -> 0`, `touches_critical=2`, `claim_strings_changed=0`, `test_count_delta=0 -> 1`, `max_iterations=5`, `human_checkpoint_required=true`, owner checkpoint `After VERIFY` remains separate and open per `.agents/rlvr/SPEC.md:78`).

## 3. RED / Baseline Measurements

- At baseline `2dd49ab69cdca341ee190c3215e312d605f484a7`, `!path.exists()` at `policy.rs:104` treated non-`ErrorKind::NotFound` metadata failures as absent policy files returning `PolicySource::BuiltInDefaults`; no tracked rule distinguishes a dangling policy symlink from a missing policy file.
- Independent non-author runtime reproduction cases in `/tmp/monaa-policy-review.4ATfZ2` and `/tmp/monaa-cli-dirpolicy.xk8yeK` are kept strictly separate from the `129 passed, 0 failed, 2 ignored` product suite total (see Section 5).

## 4. Minimal Fix & Files Changed

- **Production files changed (`src/**`):** `crates/monaa-guard/src/policy.rs` (patch SHA-256 `1d2837992fd9b0ee5780711423f94d8b66631bb1d7a70c6b160b13eb7a1804d5`, patched SHA-256 `c3451a02102cadc978c61cb2bc737c051527b68811e815ca9800c6642ee47df2`). Replaced `if !path.exists() { ... } let raw = fs::read_to_string(path)?;` (`policy.rs:104-107`) with `match fs::read_to_string(path)`, selecting `PolicySource::BuiltInDefaults` strictly when `e.kind() == std::io::ErrorKind::NotFound`, returning `Err(GuardError::Io(e))` on all other read failures (preserving `GuardError::Io` OS error context without printing policy contents), and preserving `PolicySource::MonaaGuardToml` / `"invalid monaa-guard.toml: {e}"` (`MG-05A`) behavior for valid and malformed TOML files.
- **Tests / scripts / docs changed:** `audit/23_policy_loader_fail_closed_cycle.md` (draft staged in `/tmp/monaa-policy-audit23.Buna9s/audit/23_policy_loader_fail_closed_cycle.md` only; zero test or script files changed in the product candidate, and HTTP, setup, CLI, `README.md`, benchmarks, and `review/group-b-version-mcp-docs-cycle22` are untouched).

## 5. GREEN & Regression Verification

| Gate | Order | Exit | Status | Artifact in `/tmp/monaa-policy-gates.NWheGF` |
| :--- | :--- | ---: | :--- | :--- |
| `gate00_preserve` | Pre-edit | `0` | `PASS` | `05_gate00_preserve.json`, `06_risk_compute.json` (`risk_score=3`, `medium`) |
| `gate07_scope` | 1 (`07`) | `0` | `PASS` | `10_gate07_scope.log` (`checked_gate0_files=11`, `out_of_scope=[]`) |
| `gate01_fmt` | 2 (`01`) | `0` | `PASS` | `11_gate01_fmt.log`, `gate01-fmt.txt` |
| `gate02_clippy` | 3 (`02`) | `0` | `PASS` | `12_gate02_clippy.log`, `gate02-clippy.txt` |
| `gate03_test` | 4 (`03`) | `0` | `PASS` | `13_gate03_test.log`, `gate03-tests.txt` (`129 passed, 0 failed, 2 ignored`, `15` runners) |
| `gate04_bench` | 5 (`04`) | `0` | `PASS` | `14_gate04_bench.log`, `gate04-bench.json` |
| `gate05_manifest` | 6 (`05`) | `0` | `PASS` | `15_gate05_manifest.log`, `gate05-manifest.json` |
| `gate06_claims` | 7 (`06`) | `0` | `PASS` | `16_gate06_claims.log` (`files_scanned=90`, `hit_count=0`, `invalid_allowlist_count=0`) |
| `gate08_safety` | 8 (`08`) | `0` | `PASS` | `17_gate08_safety.log` (`files_checked=1`, `code_violations=[]`, `secret_hits=[]`) |
| `gate09_counts` | Pending | `NOT RUN` | `PENDING` | Prepared `/tmp/monaa-policy-audit23.Buna9s/gate03.json` (`13_gate03_test.log:2`, SHA-256 `17edf61d92e39634428074fb33e77de98497b8966a7dfb08d65ac75086b0e6cf`) |

- **Product `gate03` reconciliation:** `13_gate03_test.log:2` records `passed=129, failed=0, ignored=2, runners_reported=15` (`status="PASS"`, `exit_code=0`), matching the raw `test result:` sums across all `15` test binaries in `/tmp/monaa-policy-gates.NWheGF/gate03-tests.txt` (`L147: 34/0/0`, `L153: 0/0/0`, `L170: 11/0/0`, `L176: 0/0/0`, `L183: 1/0/0`, `L215: 26/0/0`, `L223: 1/0/1`, `L231: 1/0/1`, `L238: 1/0/0`, `L252: 8/0/0`, `L259: 1/0/0`, `L266: 1/0/0`, `L276: 4/0/0`, `L315: 33/0/0`, `L328: 7/0/0`, giving `34 + 0 + 11 + 0 + 1 + 26 + 1 + 1 + 1 + 8 + 1 + 1 + 4 + 33 + 7 = 129` passed, `0` failed, and `1 + 1 = 2` ignored).
- **Ignored tests (excluded by design — external live-model benchmarks, not policy behavior):**
  - `live_paired_ab_multi_model_eval` (`gate03-tests.txt:220`, `tests/live_model_eval.rs`: hits external live LLM API when `EVAL_BASE_URL` + `EVAL_API_KEY` + `EVAL_MODELS` are exported).
  - `run_4arm_multiturn_benchmark_live` (`gate03-tests.txt:228`, `tests/mt_bench.rs`: hits live DeepSeek API when `DEEPSEEK_API_KEY` is exported).
- **Separate non-author focused runtime cases (`/tmp/monaa-policy-review.4ATfZ2` & CLI checks; NOT added to `129/0/2`):**
  1. `mg05a_standalone_mcp_rejects_malformed_policy` — reviewer-reported focused pass (no saved focused transcript in `/tmp/monaa-policy-review.4ATfZ2`); also ran and passed inside full suite (`gate03-tests.txt:193`).
  2. `mg05b_default_valued_file_reports_toml_even_after_removal` — reviewer-reported focused pass (no saved focused transcript in `/tmp/monaa-policy-review.4ATfZ2`); also ran and passed inside full suite (`gate03-tests.txt:194`).
  3. `mg05b_absent_policy_reports_built_in_defaults_and_ignores_later_file` — reviewer-reported focused pass (no saved focused transcript in `/tmp/monaa-policy-review.4ATfZ2`); also ran and passed inside full suite (`gate03-tests.txt:195`).
  4. Directory-as-policy CLI read failure (`monaa-guard.toml` is a directory) — reviewer-reported nonzero exit (`1` expected via `ExitCode::FAILURE` in `main.rs:344-346`); `/tmp/monaa-cli-dirpolicy.xk8yeK/stderr.txt` records `mcp server exited with error: io failure: Is a directory (os error 21)` without a saved exit-code artifact (`/tmp/monaa-cli-dirpolicy.K7dcSi/stderr.txt` failed on missing `timeout` binary).
  5. Malformed CLI nonzero check — reviewer-reported without a saved CLI transcript in `/tmp/monaa-policy-review.4ATfZ2`.
  - Reviewer-owned fixture `/tmp/monaa-policy-review.4ATfZ2/repo/crates/monaa-guard/tests/review_loader_not_a_directory.rs` (and `/tmp/monaa-policy-review.4ATfZ2/loader_check.rs`) is excluded from the product run and not part of this audit's product test count or patch scope.

## 6. Benchmark & Claims Check

- **`gate04_bench` (`/tmp/monaa-policy-gates.NWheGF/14_gate04_bench.log`, `gate04-bench.json`):** Fixed `monaa-bench-v1` corpus (`corpus_sha256: 699033ea968a4876e0873b2d5a2b8de59e4bd0b72d3584c4c1e05af128c9306e`, `aarch64`, `100` warmup / `1,000` iters): `4,257 -> 1,054` bytes (`75.24%` strip, `4.04x` effective quota), `100.0%` adversarial block, `0.0%` benign FP, `p50=18us`, `p95=24us`, `p99=32us` (`deltas_vs_baseline: p50_us=-1, p95_us=-8, p99_us=-11, strip_pct=0.0`).
- **`gate05_manifest` (`/tmp/monaa-policy-gates.NWheGF/15_gate05_manifest.log`, `gate05-manifest.json`):** `corpus_manifest_sha256: 105b97f60de7635c2b0e5f12384071798fffaff5b7a74182066b3ce750a82a39`; `clean_suite_aggregate` `81.9%` (`5.52x`, `105,650 -> 19,126` B); `noisy_suite_aggregate` `99.01%` (`100.71x`, `33,334 -> 331` B); `100.0%` adversarial block; `0.0%` benign FP; `wire_shield_benign_frames_in_process` `p50=9us / p95=17us / p99=17us`; `compaction_all_public_in_process` `p50=156us / p95=225us / p99=253us`; `compaction_clean_suite_in_process` `p50=161us / p95=245us / p99=298us`; `doctor_in_process` `p50=6us / p99=15us`. Zero new benchmark claims added.
- **`gate06_claims` (`/tmp/monaa-policy-gates.NWheGF/16_gate06_claims.log`):** `files_scanned=90`, `hit_count=0`, `allowlisted_count=9`, `invalid_allowlist_count=0`.

## 7. Safety, Scope & Secret Audit

- **`gate07_scope` (`/tmp/monaa-policy-gates.NWheGF/10_gate07_scope.log`):** `PASS` (`exit_code=0`), single-path `FILE_SET` `declared_scope=["crates/monaa-guard/src/policy.rs"]`, `in_scope_changed=["crates/monaa-guard/src/policy.rs"]`, `baseline_dirty_unchanged_count=0`, `checked_gate0_files=11`, `out_of_scope=[]`, `integrity_mismatches=[]`.
- **`gate08_safety` (`/tmp/monaa-policy-gates.NWheGF/17_gate08_safety.log`):** `PASS` (`exit_code=0`, `files_checked=1`, `code_violations=[]`, `secret_hits=[]`). Invoked as `--repo "$W" --json`, scanning live `git diff -U0 HEAD` **added lines only** (`gate08_safety.sh:157-178`), never whole-file; `files_checked=1` does not emit the path name inside `17_gate08_safety.log` (`crates/monaa-guard/src/policy.rs` is recorded in `10_gate07_scope.log` and `21_git_status_final.txt`).

## 8. Remaining Limitations & Escalations

Follow-up items recorded without waiver; Cycle 22's own disposition remains separate and open, and this draft leaves the owner's `After VERIFY` checkpoint open (not a commit, merge, release, or Cycle 22 acceptance):
- `crates/monaa-guard/src/hook.rs:28-31` (`resolve_hook_policy`) still uses `if candidate.exists()` on JSON `input["cwd"]` before falling back to `"./monaa-guard.toml"`.
- Directory-I/O CLI exit code preservation lacks a saved exit-code artifact (`/tmp/monaa-cli-dirpolicy.xk8yeK/stderr.txt` captured stderr only; `/tmp/monaa-cli-dirpolicy.K7dcSi/stderr.txt` hit `timeout: command not found`).
- `MG-05B` `policy_source` labels vs private state roundtrip.
- Ordinary unbounded stdio reads in `guard_tdd.rs` (`mg05b_inspect_once` / `finish_mg05b_mcp`, `audit/20:84`).
- Ignored HTTP `read_to_end` result in `guard_tdd.rs` (`audit/20:85`).
- Dangling symlink handling: no tracked rule distinguishes a dangling `monaa-guard.toml` symlink from a missing file; `fs::read_to_string` maps `ENOENT` to `ErrorKind::NotFound` -> `PolicySource::BuiltInDefaults`.
- Cycle 22 (`2dd49ab69cdca341ee190c3215e312d605f484a7`) disposition and IVR-01 `07–08` coverage follow-up remain separate and open.

## 9. Quality Gate Summary (`fmt`, `clippy`, `full suite`)

- `cargo fmt --all -- --check`: `PASS` (`/tmp/monaa-policy-gates.NWheGF/11_gate01_fmt.log`)
- `cargo clippy --workspace --all-targets --all-features --locked -- -D warnings`: `PASS` (`/tmp/monaa-policy-gates.NWheGF/12_gate02_clippy.log`)
- full suite (`/tmp/monaa-policy-gates.NWheGF/13_gate03_test.log:2` & `gate03-tests.txt`): `129 passed, 0 failed, 2 ignored` across `15` test runners (`34 + 0 + 11 + 0 + 1 + 26 + 1 + 1 + 1 + 8 + 1 + 1 + 4 + 33 + 7 = 129`, `1 + 1 = 2`).

## 10. Next-Cycle Recommendation

`Option A: Run independent gate09_counts.sh against this audit/23 draft and derived /tmp/monaa-policy-audit23.Buna9s/gate03.json, leaving the uncommitted single-file policy.rs patch and Cycle 22 disposition open for the owner's separate After VERIFY checkpoint.`

STOP BLOCK
- Starting HEAD / Ending HEAD: `2dd49ab69cdca341ee190c3215e312d605f484a7` / `2dd49ab69cdca341ee190c3215e312d605f484a7`
- cargo fmt / clippy: `PASS / PASS`
- full suite: `129 passed, 0 failed, 2 ignored`
- Production files changed: `crates/monaa-guard/src/policy.rs`
- Tests changed: `audit/23_policy_loader_fail_closed_cycle.md`
- Pre-existing dirty files preserved: `YES` (`10_gate07_scope.log`: `out_of_scope=[]`, `integrity_mismatches=[]`, `checked_gate0_files=11`)
- Tests weakened, deleted or ignored: `NO` (`17_gate08_safety.log`: `code_violations=[]`; `13_gate03_test.log`: `129 passed, 0 failed, 2 ignored`)
- Unsafe / unwrap outside tests / lint suppressions added: `NO, NO, NO` (`17_gate08_safety.log`: `code_violations=[]` on added lines of `crates/monaa-guard/src/policy.rs`)
- Secret-pattern scan: `PASS` (`17_gate08_safety.log`: `secret_hits=[]`, `files_checked=1` added-line scan)
- Evidence directory: `/tmp/monaa-policy-gates.NWheGF`
- Report path: `audit/23_policy_loader_fail_closed_cycle.md`
- Next cycle recommendation: `Option A: Run independent gate09_counts.sh against this audit/23 draft and derived /tmp/monaa-policy-audit23.Buna9s/gate03.json, leaving the uncommitted single-file policy.rs patch and Cycle 22 disposition open for the owner's separate After VERIFY checkpoint.`
- AWAITING my "NEXT"
