# Cycle `21`: Group A — Antigravity Setup, `--undo`, and CLI `doctor` Verification Replay

- **Replay Status Distinction:** Verified on an isolated clean-baseline replay atop preserved Cycle 20 (`f7eb6df9559b0db2aeed1b2764b1e343db9aea56`) inside `/tmp/monaa-group-a-replay.RjP2ak/repo`. Changes remain **uncommitted** and **not** merged, pushed, or released; Groups B, C, and D were excluded.

## 1. Starting Git State and Preservation Proof

- **Replay Checkout (`$W`):** `/tmp/monaa-group-a-replay.RjP2ak/repo` (detached `HEAD` at `f7eb6df9559b0db2aeed1b2764b1e343db9aea56`)
- **Evidence Directory (`$EV`):** `/tmp/monaa-group-a-replay.RjP2ak` (`Gate 0` at `/tmp/monaa-group-a-replay.RjP2ak/gate00`)
- **Gate 0 Preservation (`gate00_preserve.sh`):**
  - `PASS` (`exit_code=0`, `cycle_id="cycle-21-group-a-setup"`, `task_id="group-a-setup-doctor"`, `head="f7eb6df9559b0db2aeed1b2764b1e343db9aea56"`, `hashed_files=13`, `audit_files=14`, `preexisting_dirty_files=[]`)
  - Pre-patch `gate0_sha256` target digests (`initial-sha256.txt`):
    - `crates/monaa-guard/src/main.rs`: `9c0bd416374ba5eaa0c9e8669436dfe07d45ec9e2f59320fe0bc6f08f0ee962b`
    - `crates/monaa-guard/src/setup.rs`: `60a14f16a08d21eeb52dac27311f88c37a31b58b7b706bf71e80864cee046598`
    - `crates/monaa-guard/tests/setup_tdd.rs`: `63d0f3063aa5b431ecbf36e232c9468d36470e3ed981b023af2f5abe2247a1fc`

## 2. Scope & Risk Assessment

- **Pinned Patch (`$EV/group-a.patch`, SHA-256):** `71af04fbe731110402cc43cca87782446be3175a946db419975edf4128c28109` (`replayed-group-a.patch` byte-identical, only the 3 authorized paths modified)
- **Declared Scope (`$W/.agents/rlvr/state.json`):**
  1. `crates/monaa-guard/src/main.rs`
  2. `crates/monaa-guard/src/setup.rs`
  3. `crates/monaa-guard/tests/setup_tdd.rs`
  4. `audit/21_group_a_antigravity_setup_and_doctor_cycle.md`
- **Risk Score (`rlvr_run.sh --compute-risk-only --no-write-state`):**
  - Pre-patch: `risk_score = 3` (`medium`: `diff_lines=0 -> 0`, `files_touched=4 -> 1`, `touches_critical=1`, `claim_strings_changed=1`, `test_count_delta=1 -> 0`)
  - Post-patch: `risk_score = 5` (`medium`: `diff_lines=231 -> 2`, `files_touched=3 -> 1`, `touches_critical=1`, `claim_strings_changed=1`, `test_count_delta=1 -> 0`; `human_checkpoint_required=true`, checkpoint `After VERIFY`, requiring `gate01..gate08` + `gate09_counts`)

## 3. Focused Tests & Isolated Disposable CLI Fixtures (`HOME="$EV/fake_home"`, `TMPDIR="$EV/tmp"`)

- **Six exact Cargo test verifications (`--exact --list` = `1` match each; `--exact` = `1/1` ok each; note `pre_tool_filter.py` injected `--quiet` during initial target listing):**
  1. `setup::antigravity_path_tests::resolves_existing_gemini_config_only` (`--lib`)
  2. `setup::antigravity_path_tests::resolves_existing_gemini_antigravity_only` (`--lib`)
  3. `setup::antigravity_path_tests::resolves_both_when_both_files_exist` (`--lib`)
  4. `setup::antigravity_path_tests::falls_back_to_primary_config_on_fresh_install` (`--lib`)
  5. `setup_handles_universal_antigravity_config_and_dual_paths_with_undo` (`--test setup_tdd`)
  6. `real_host_agent_configs_remain_untouched_by_setup_tests` (`--test setup_tdd`)
- **Disposable CLI fixture checks (zero real user configs touched):**
  - **Discovery (`setup --dry-run` & `doctor`):** `none` -> `no local agent MCP config files found.` / `[]`; `ag_dir_only` -> `no local agent MCP config files found.` / `[]`; `config_only` -> wraps & reports `[.../.gemini/config/mcp_config.json]`; `ag_only` -> wraps & reports `[.../.gemini/antigravity/mcp_config.json]`; `both` -> wraps & reports both.
  - **Distinguishable wrap & undo:** Wrapped distinct synthetic `alpha_srv` (`node alpha.js`) in `.gemini/config/mcp_config.json` and `beta_srv` (`python3 beta.py`) in `.gemini/antigravity/mcp_config.json`; `--undo` restored each file verbatim (`cmp` exit `0`) while unrelated `.gemini/unrelated_settings.json` and project `unrelated_proj.json` remained byte-identical.
  - **Backup-only `--undo` fallback (`setup.rs:509-525`):** Exercised with live `.gemini/config/mcp_config.json` present (unwrapped) and live `.gemini/antigravity/mcp_config.json` absent with only `.bak` present (`fix3a`), plus standalone single `.gemini/config/mcp_config.json.monaa-guard.bak` (`fix3b`); both restored the saved fixture byte-for-byte (`cmp` exit `0`) and deleted `.bak` without modifying the sibling unwrapped file.
  - **CLI `doctor` vs MCP `call_doctor`:** CLI `monaa-guard doctor` emits `"antigravity_mcp_configs"` matching existing files under `HOME`, whereas MCP `monaa_doctor` (`mcp.rs`) omits `"antigravity_mcp_configs"` (distinct surfaces). Also confirmed `resolve_antigravity_mcp_configs()` ignores `MONAA_SETUP_HOME_OVERRIDE` when `HOME` points elsewhere (`fix4_doctor_override_test.json` returned `[]`).

## 4. Minimal Fix & Files Changed

- **Production files changed (`crates/monaa-guard/src/**`):** `crates/monaa-guard/src/main.rs`, `crates/monaa-guard/src/setup.rs`
- **Tests / audit changed:** `crates/monaa-guard/tests/setup_tdd.rs`, `audit/21_group_a_antigravity_setup_and_doctor_cycle.md`

## 5. GREEN & Gate Verification (`medium` band)

| Gate | Exit | Status | Evidence |
| :--- | ---: | :--- | :--- |
| `gate00_preserve` | `0` | `PASS` | `$EV/logs/gate00.json` (`hashed_files=13`, `audit_files=14`) |
| `gate01_fmt` | `0` | `PASS` | `$EV/logs/gate01_fmt.log` |
| `gate02_clippy` | `0` | `PASS` | `$EV/logs/gate02_clippy.log` |
| `gate03_test` | `0` | `PASS` | `$EV/logs/gate03.json` (`129 passed, 0 failed, 2 ignored`, `15` runners) |
| `cargo build --release --locked` | `0` | `PASS` | Clone binary SHA-256 `1e50a8984735cc7e6709502858e6f71fb6ec61a4e3f3df10fe26ca279723fd16` (`$EV/logs/release_sha.log`) |
| `gate04_bench` | `0` | `PASS` | `$EV/logs/gate04_bench.log` (rebuilt clone binary regression gate only) |
| `gate05_manifest` | `0` | `PASS` | `$EV/logs/gate05_manifest.log` (`105b97f60de7635c...` regression gate only) |
| `gate06_claims` | `0` | `PASS` | `$EV/logs/gate06_claims.log` (`files_scanned=90`, `hit_count=0`, `invalid_allowlist_count=0`) |
| `gate07_scope` | `0` | `PASS` | `$EV/logs/gate07_scope.log` (`out_of_scope=[]`, `integrity_mismatches=[]`) |
| `gate08_safety` | `0` | `PASS` | `$EV/logs/gate08_safety.log` (`code_violations=[]`, `secret_hits=[]`) |

## 6. Benchmark & Claims Check

- `gate04_bench` (`strip_pct=75.24%`, `adversarial_block_rate_pct=100.0`, `benign_false_positive_pct=0.0`) and `gate05_manifest` (`clean=81.9%`, `noisy=99.01%`) executed solely to satisfy the `medium`-band regression gates and make no new public performance claims.

## 7. Safety, Scope & Secret Audit

- `gate07_scope`: `PASS` (`checked_gate0_files=13`, `out_of_scope=[]`, `integrity_mismatches=[]`).
- `gate08_safety`: `PASS` (`code_violations=[]`, `secret_hits=[]`; zero `unsafe`, zero non-test `.unwrap()`/`.expect()`, zero `#[allow(`, zero `#[ignore]`).

## 8. Remaining Limitations & Follow-Ups

- `resolve_antigravity_mcp_configs()` (`crates/monaa-guard/src/setup.rs:340-349`) reads `HOME`/`USERPROFILE` directly and does not honor `MONAA_SETUP_HOME_OVERRIDE` (unlike `resolve_home_dir` at `setup.rs:181-186`).
- MCP `call_doctor` (`crates/monaa-guard/src/mcp.rs:1918`) does not emit `antigravity_mcp_configs` (separate tool/scope).
- Windows `USERPROFILE`/`APPDATA` paths (`setup.rs:214-230,342`) were source-inspected only on macOS.
- `antigravity_path_tests` (`setup.rs:1700`) uses PID-based temp names and does not directly unit-test `parent().is_dir()` fallback (`setup.rs:322-328`) or isolated backup-only `--undo` without prior wrap (covered here via external CLI fixtures `fix1` and `fix3a`/`fix3b`).

## 9. Quality Gate Summary (`fmt`, `clippy`, `full suite`)

- `cargo fmt --all -- --check`: `PASS`
- `cargo clippy --workspace --all-targets --all-features --locked -- -D warnings`: `PASS`
- full suite: `129 passed, 0 failed, 2 ignored` across `15` test runners (`live_model_eval` `1` ignored; `mt_bench` `1` ignored).

## 10. Next-Cycle Recommendation

`Option A: Request commit review of verified Group A (setup + CLI doctor) or optionally address MONAA_SETUP_HOME_OVERRIDE handling in resolve_antigravity_mcp_configs() (setup.rs:340) as a small follow-up.`

STOP BLOCK
- Starting HEAD / Ending HEAD: `f7eb6df9559b0db2aeed1b2764b1e343db9aea56` / `f7eb6df9559b0db2aeed1b2764b1e343db9aea56`
- cargo fmt / clippy: `PASS / PASS`
- full suite: `129 passed, 0 failed, 2 ignored`
- Production files changed: `crates/monaa-guard/src/main.rs, crates/monaa-guard/src/setup.rs`
- Tests changed: `crates/monaa-guard/tests/setup_tdd.rs, audit/21_group_a_antigravity_setup_and_doctor_cycle.md`
- Pre-existing dirty files preserved: `YES`
- Tests weakened, deleted or ignored: `NO`
- Unsafe / unwrap outside tests / lint suppressions added: `NO, NO, NO`
- Secret-pattern scan: `PASS`
- Evidence directory: `/tmp/monaa-group-a-replay.RjP2ak`
- Report path: `audit/21_group_a_antigravity_setup_and_doctor_cycle.md`
- Next cycle recommendation: `Option A: Request commit review of verified Group A (setup + CLI doctor) or optionally address MONAA_SETUP_HOME_OVERRIDE handling in resolve_antigravity_mcp_configs() (setup.rs:340) as a small follow-up.`
- AWAITING my "NEXT"
