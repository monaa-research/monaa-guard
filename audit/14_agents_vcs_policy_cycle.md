# Cycle 14: .agents Version-Control Policy (Option C)

**Naming Invariant:** Always spell `RLVR` (`rlvr`); never transpose `L` and `V`.  
**Baseline `HEAD`:** `41d172ef99f7813b84828d84cf5994649b0b4b0b` (`main`)  
**Evidence Directory:** `/tmp/monaa-agents-policy-cycle-20261210T154459Z`  
**Audit Backup:** `/tmp/monaa-agents-policy-cycle-20261210T154459Z/gate0/audit-backup` (`6` files: `audit/08..13` backed up by Gate 0)

---

## 1. Starting Git State and Preservation Proof

- **Repository:** `/Users/aniruddharoy/Desktop/monaa-guard`
- **Starting / Ending `HEAD`:** `41d172ef99f7813b84828d84cf5994649b0b4b0b` / `41d172ef99f7813b84828d84cf5994649b0b4b0b` (`main`, uncommitted)
- **Pre-edit `git status --short` (`24` entries preserved in `$EV/status-before.txt`):**
  - Modified (`17`): `AGENTS.md`, `CLAUDE.md`, `README.md`, `crates/monaa-guard/src/bin/monaa_bench.rs`, `crates/monaa-guard/src/compactor.rs`, `crates/monaa-guard/src/hook.rs`, `crates/monaa-guard/src/init.rs`, `crates/monaa-guard/src/main.rs`, `crates/monaa-guard/src/mcp.rs`, `crates/monaa-guard/src/policy.rs`, `crates/monaa-guard/src/recovery.rs`, `crates/monaa-guard/tests/guard_tdd.rs`, `crates/monaa-guard/tests/rlvr_output_quality_gate.rs`, `crates/monaa-guard/tests/rlvr_tdqs_gate.rs`, `crates/monaa-guard/tests/schema_pin_tdd.rs`, `install.ps1`, `install.sh`
  - Untracked (`7`): `.vscode/`, `audit/`, `benchmarks/claims/`, `crates/monaa-guard/tests/claims_bench_tdd.rs`, `crates/monaa-guard/tests/rlvr_engine_tdd.rs`, `crates/monaa-guard/tests/security_regressions.rs`, `scripts/`
  - Note: Pre-edit `.agents/` (`16` files recorded in `$EV/agents-files-before.txt`) did not appear in `git status` because root `.gitignore:3` ignored `.agents/`. Post-edit `git status --short` reflects `26` entries (`18` Modified including `M .gitignore`, `8` Untracked including `?? .agents/`).
- **Dirty-File Preservation Policy & Gate 0 Proof (`$EV/gate0-preserve.json`, `$EV/gate0/initial-sha256.txt`):**
  - Pre-edit baseline snapshots (`HEAD`, branch, status, staged/unstaged diffs, numbered `.gitignore`, and `.agents/` file list) were saved under `$EV` prior to editing.
  - Authoritative Gate 0 run (`scripts/rlvr/gate00_preserve.sh --evidence-dir "$EV/gate0"`) exited `0` (`PASS`), hashing **`hashed_files=66`** tracked/untracked/deterministic `.agents/` files and backing up **`audit_files=6`** reports (`audit/08..13`) into `$EV/gate0/audit-backup`.
  - All `59` baseline dirty/untracked files outside declared scope (all production `crates/monaa-guard/src/**`, untouched tests, docs, installers, `benchmarks/claims/`, and `audit/08..13`) remained byte-identical (`gate07_scope`: `out_of_scope=[]`, `integrity_mismatches=[]`).

---

## 2. Problem Statement and Options

### Problem Statement

Root `.gitignore` previously ignored `.agents/` entirely (line `3`), hiding all RLVR specification, schema, allowlist, rule, and skill files from Git (`git ls-files .agents` empty). However:
1. `crates/monaa-guard/tests/rlvr_engine_tdd.rs` requires deterministic `.agents/` files on disk (`SPEC.md`, `state.schema.json`, `claims-allowlist.txt`, `.agents/rlvr/.gitignore`, `.agents/rules/monaa-invariants.md`, and `.agents/skills/monaa-rlvr/**`), and `scripts/rlvr/gate06_claims.sh` requires `.agents/rlvr/claims-allowlist.txt`. In a fresh clone or CI checkout, those files would be missing.
2. Conversely, `.agents/rlvr/state.json` is mutable runtime state containing machine-local `/tmp/...` paths, run-specific hashes, iteration counters, and timestamps updated during RLVR runs and must not be committed.

### Policy Options Evaluated

| Option | Policy | Fresh-Clone & CI Outcome | Risks & Trade-Offs | RLVR Compatibility |
| :--- | :--- | :--- | :--- | :--- |
| **Option A** | Track all of `.agents/` | Works at first commit, then dirties git immediately on every RLVR run | High risk of committing machine-specific `state.json`, `runs/`, local caches, or credentials | Violates clean runtime-state separation (`SPEC.md` §2) |
| **Option B** | Keep `.agents/` ignored and weaken/skip tests when absent | Requires loosening `rlvr_engine_tdd` checks and loses CI `claims-allowlist.txt` | High verification blind spot; CI loses RLVR self-checks and claims allowlist | Violates RLVR invariant `R9` (`monaa-invariants.md` #8) |
| **Option C (Chosen)** | Track deterministic `.agents/` configs, specs, skills, rules, templates, allowlist, and an idle `state.seed.json`; ignore mutable runtime state, caches, logs, sessions, and credentials | Fresh clone and CI compile and run `rlvr_engine_tdd` unchanged with zero tracked runtime churn | Minimal deny-by-default maintenance: explicit allowlist lines per tracked artifact; `.agents/rlvr/state.json` stays generated locally and ignored | **Fully compatible** with `SPEC.md` and `monaa-invariants.md` rules `5–9` |

Option C was chosen because it preserves full RLVR enforcement in fresh clones and CI while keeping runtime state (`state.json`), run directories, caches, logs, sessions, and credentials non-trackable.

---

## 3. Scope and Applied Changes

- **Production `crates/monaa-guard/src/**` changed:** `NONE`.
- **Untracked-vs-`HEAD` Note:** Six of the `7` declared-scope files (`.agents/rlvr/.gitignore`, `.agents/rlvr/state.seed.json`, `crates/monaa-guard/tests/rlvr_engine_tdd.rs`, `scripts/rlvr/rlvr_run.sh`, `scripts/rlvr/gate00_preserve.sh`, `scripts/rlvr/gate07_scope.sh`) are untracked (`??`) relative to `HEAD` (`41d172ef99f7813b84828d84cf5994649b0b4b0b`), so `$EV/scoped-policy-diff.patch` (`53` lines, `1580` bytes) shows the diff for tracked `.gitignore` only against `HEAD`.

| File Path | Change Type | Exact Nature of Change | Surface Type |
| :--- | :--- | :--- | :--- |
| `.gitignore` | `modified` | Replaced `.agents/` with explicit nested directory/file allowlists (`.agents/rlvr/*`, `.agents/rules/*`, `.agents/skills/*`) plus deny patterns for `.agents/**/*.log`, `.agents/**/*.tmp`, `.agents/**/credentials*`, `.agents/**/cache/`, and `.agents/**/sessions/` | `vcs-policy` |
| `.agents/rlvr/.gitignore` | `modified` | Switched from targeted ignores (`runs/`, `*.log`, `*.tmp`, `last-stop-block.txt`, `state.run.json`) to strict `*` allowlist permitting only `.gitignore`, `SPEC.md`, `state.schema.json`, `state.seed.json`, and `claims-allowlist.txt` | `vcs-policy` |
| `.agents/rlvr/state.seed.json` | `created` | Added clean idle `rlvr-state-v1` template (`cycle_id=""`, `task_id=""`, `phase="REASON"`, `iteration=0`, `risk_score=0`, `risk_band="low"`, empty `declared_scope`/`gate0_sha256`/`baseline`/`gates`/`learn_digest_history`/`escalations`/`stop_conditions_triggered`) | `seed` |
| `crates/monaa-guard/tests/rlvr_engine_tdd.rs` | `modified` | Strengthened `t1` with `validate_state_against_schema` to validate `.agents/rlvr/state.seed.json` (14 keys + clean defaults) unconditionally and `.agents/rlvr/state.json` optionally if present; updated `t2` deterministic artifact list from `state.json` to `state.seed.json` | `test` |
| `scripts/rlvr/rlvr_run.sh` | `modified` | Added `SEED_PATH=".agents/rlvr/state.seed.json"` fallback when default `.agents/rlvr/state.json` is absent: reads `state.seed.json` without creating `state.json` in `--compute-risk-only` / `--no-write-state` mode, copies seed in write mode, and exits `2` on non-default missing `--state` | `script` |
| `scripts/rlvr/gate00_preserve.sh` | `modified` | Added `is_rlvr_runtime` filter so Gate 0 skips only mutable runtime `.agents/rlvr/` files (`state.json`, `state.run.json`, `last-stop-block.txt`, `runs/`, `*.log`, `*.tmp`) while hashing deterministic config/seed/skill files into `initial-sha256.txt` | `script` |
| `scripts/rlvr/gate07_scope.sh` | `modified` | Added matching `is_rlvr_runtime` helper so mutable RLVR runtime files are excluded from `out_of_scope` while deterministic `.agents/` specs/seeds/allowlists remain protected by scope and SHA-256 checks | `script` |

---

## 4. Ignore Policy Proof

### Trackable Deterministic `.agents/` Files (`16/16` Exposed as `??` in `$EV/status-policy-files.txt`)

Verified via `git check-ignore -v` (`$EV/check-ignore-trackable.txt`):

| Trackable File Path | Matching Negation Rule |
| :--- | :--- |
| `.agents/rlvr/.gitignore` | `.agents/rlvr/.gitignore:2:!.gitignore` |
| `.agents/rlvr/SPEC.md` | `.agents/rlvr/.gitignore:3:!SPEC.md` |
| `.agents/rlvr/state.schema.json` | `.agents/rlvr/.gitignore:4:!state.schema.json` |
| `.agents/rlvr/state.seed.json` | `.agents/rlvr/.gitignore:5:!state.seed.json` |
| `.agents/rlvr/claims-allowlist.txt` | `.agents/rlvr/.gitignore:6:!claims-allowlist.txt` |
| `.agents/rules/monaa-invariants.md` | `.gitignore:13:!.agents/rules/monaa-invariants.md` |
| `.agents/skills/monaa-rlvr/SKILL.md` | `.gitignore:18:!.agents/skills/monaa-rlvr/SKILL.md` |
| `.agents/skills/monaa-rlvr/reference/gate-contract.md` | `.gitignore:21:!.agents/skills/monaa-rlvr/reference/gate-contract.md` |
| `.agents/skills/monaa-rlvr/reference/retired-claims.md` | `.gitignore:22:!.agents/skills/monaa-rlvr/reference/retired-claims.md` |
| `.agents/skills/monaa-rlvr/reference/risk-scoring.md` | `.gitignore:23:!.agents/skills/monaa-rlvr/reference/risk-scoring.md` |
| `.agents/skills/monaa-rlvr/reference/stop-block-schema.md` | `.gitignore:24:!.agents/skills/monaa-rlvr/reference/stop-block-schema.md` |
| `.agents/skills/monaa-rlvr/templates/cycle-report.md` | `.gitignore:27:!.agents/skills/monaa-rlvr/templates/cycle-report.md` |
| `.agents/skills/monaa-bench-ci/SKILL.md` | `.gitignore:30:!.agents/skills/monaa-bench-ci/SKILL.md` |
| `.agents/skills/monaa-cli-brand/SKILL.md` | `.gitignore:33:!.agents/skills/monaa-cli-brand/SKILL.md` |
| `.agents/skills/monaa-wire-stats/SKILL.md` | `.gitignore:36:!.agents/skills/monaa-wire-stats/SKILL.md` |
| `.agents/skills/monaa-wire-stats/scripts/verify_shards.sh` | `.gitignore:39:!.agents/skills/monaa-wire-stats/scripts/verify_shards.sh` |

### Ignored Runtime, Cache, Session, and Credential Paths (`8/8` Matched in `$EV/check-ignore-ignored.txt`)

Verified via `git check-ignore -v` against synthetic test paths (cleaned up immediately after check):

| Ignored Path | Matching Ignore Rule |
| :--- | :--- |
| `.agents/rlvr/state.json` | `.agents/rlvr/.gitignore:1:*` |
| `.agents/rlvr/runs/test.json` | `.agents/rlvr/.gitignore:1:*` |
| `.agents/rlvr/test.log` | `.agents/rlvr/.gitignore:1:*` |
| `.agents/rlvr/test.tmp` | `.agents/rlvr/.gitignore:1:*` |
| `.agents/cache/x` | `.gitignore:43:.agents/**/cache/` |
| `.agents/sessions/x` | `.gitignore:44:.agents/**/sessions/` |
| `.agents/credentials.json` | `.gitignore:42:.agents/**/credentials*` |
| `.agents/skills/monaa-rlvr/local-cache/x.tmp` | `.gitignore:17:.agents/skills/monaa-rlvr/*` |

---

## 5. Gate Results Table

| Gate / Check | Exit Code | Key Metrics & Evidence Artifact | Verdict |
| :--- | ---: | :--- | :--- |
| `gate00_preserve.sh` | `0` | `HEAD=41d172ef99f7813b84828d84cf5994649b0b4b0b`, `hashed_files=66`, `audit_files=6` (`$EV/gate0-preserve.json`) | `PASS` |
| `cargo fmt --all -- --check` + `bash -n` | `0` | Initial `fmt_check_exit=1` on `rlvr_engine_tdd.rs:98` wrap; ran `cargo fmt --all` -> `fmt_check_exit=0`; `bash -n` across 3 edited `.sh` scripts: `bash_n_exit=0` (`$EV/cargo-fmt-check-exit.txt`, `$EV/bash-n-exit.txt`) | `PASS` |
| `clippy` (`--workspace --all-targets --all-features --locked -D warnings`) | `0` | Zero compiler warnings/errors (`$EV/clippy.txt`, `$EV/clippy-exit.txt`) | `PASS` |
| `rlvr_engine_tdd` (`--test rlvr_engine_tdd`) | `0` | `8` tests ok (`0 failed`, `0.46s`, `$EV/rlvr-engine-tdd.txt`, `$EV/rlvr-engine-tdd-exit.txt`) | `PASS` |
| `gate03_test.sh` / full suite | `0` | `94 passed, 0 failed, 2 ignored` (`15` runners in `$EV/gate03-tests.json`; `16` output blocks incl. empty doc-tests in `$EV/full-tests.txt`) | `PASS` |
| `gate06_claims.sh` | `0` | `files_scanned=90`, `hit_count=0`, `allowlisted_count=9`, `invalid_allowlist_count=0` (`$EV/gate06-claims.json`, `$EV/gate06-exit.txt`) | `PASS` |
| `gate07_scope.sh` | `0` | `checked_gate0_files=66`, `baseline_dirty_unchanged_count=59`, `out_of_scope=[]`, `integrity_mismatches=[]` (`$EV/gate07-scope.json`, `$EV/gate07-exit.txt`) | `PASS` |
| `gate08_safety.sh` | `0` | `files_checked=64`, `code_violations=[]`, `secret_hits=[]` (`$EV/gate08-safety.json`, `$EV/gate08-exit.txt`) | `PASS` |
| `gate09_counts.sh` | `0` | Step 1 STOP BLOCK draft: `exit 0` (`checked_claims=3`, `mismatch_count=0`, `$EV/gate09-counts.txt`); verified final `audit/14` in `$EV/gate09-counts-final.txt` | `PASS` |

---

## 6. Fresh-Clone and Runtime-State Verification

1. **Fresh-Clone Simulation (`92` Copied Files Without `.agents/rlvr/state.json`):**
   - Copied all tracked plus intended-trackable files into an isolated temporary clone directory while omitting `.agents/rlvr/state.json`, `audit/`, `.vscode/`, and `target/` (`$EV/fresh-clone-precheck.txt` confirmed `state.json` absent).
   - `cargo test --test rlvr_engine_tdd` exited `0`: `t1..t8` (`8` tests ok, `0 failed`, `0.41s`, `$EV/fresh-clone-rlvr-engine-tdd.txt`).
   - `scripts/rlvr/rlvr_run.sh --compute-risk-only --no-write-state` exited `0` with `risk_score=1`, `risk_band="low"` (`$EV/fresh-clone-rlvr-run-risk.json`) and did **not** create `.agents/rlvr/state.json` (`$EV/fresh-clone-precheck.txt`).
2. **Runtime `state.json` Non-Trackable Proof:**
   - Running `scripts/rlvr/rlvr_run.sh --compute-risk-only` against the live repository exited `0` with `risk_score=3`, `risk_band="medium"` (`$EV/state-bootstrap-risk.json`).
   - `git status --short -- .agents/rlvr/state.json` returned empty (`$EV/state-json-git-status.txt`), and `git check-ignore -v .agents/rlvr/state.json` matched `.agents/rlvr/.gitignore:1:*	.agents/rlvr/state.json` (`$EV/state-json-check-ignore.txt`).

---

## 7. Test Suite Summary

- **Authoritative `gate03_test.sh` & full workspace suite (`$EV/gate03-tests.json`, `$EV/gate03-tests.txt`, `$EV/full-tests.txt`):** **`94 passed, 0 failed, 2 ignored`** (`15` runners reported by `gate03_test.sh --all-targets`; `16` output blocks including empty `Doc-tests monaa_guard` `0/0/0` in `$EV/full-tests.txt`):
  1. `src/lib.rs`: `30` (`0 failed`)
  2. `src/main.rs`: `0` (`0 failed`)
  3. `src/bin/monaa_guard_http.rs`: `0` (`0 failed`)
  4. `src/bin/monaa_bench.rs`: `0` (`0 failed`)
  5. `tests/claims_bench_tdd.rs`: `1` (`0 failed`)
  6. `tests/guard_tdd.rs`: `20` (`0 failed`)
  7. `tests/live_model_eval.rs`: `1` (`0 failed`, `ign=1` pre-existing live API)
  8. `tests/mt_bench.rs`: `1` (`0 failed`, `ign=1` pre-existing live API)
  9. `tests/net_token_bench.rs`: `1` (`0 failed`)
  10. `tests/rlvr_engine_tdd.rs`: `8` (`0 failed`, strengthened: validates `state.seed.json` unconditionally, `state.json` optionally)
  11. `tests/rlvr_output_quality_gate.rs`: `1` (`0 failed`)
  12. `tests/rlvr_tdqs_gate.rs`: `1` (`0 failed`)
  13. `tests/schema_pin_tdd.rs`: `4` (`0 failed`)
  14. `tests/security_regressions.rs`: `20` (`0 failed`)
  15. `tests/setup_tdd.rs`: `6` (`0 failed`)
- **Arithmetic sum:** `30 + 1 + 20 + 1 + 1 + 1 + 8 + 1 + 1 + 4 + 20 + 6 = 94`.
- **Integrity guarantees:** Zero tests weakened, deleted, or newly marked `#[ignore]`; zero `unsafe`, prod `unwrap`/`expect`, or lint suppressions added (`gate08_safety`: `PASS`).

---

## 8. STOP BLOCK

STOP BLOCK
• Starting HEAD / Ending HEAD: 41d172ef99f7813b84828d84cf5994649b0b4b0b / 41d172ef99f7813b84828d84cf5994649b0b4b0b
• cargo fmt / clippy: PASS / PASS
• full suite: 94 passed, 0 failed, 2 ignored
• Production files changed: NONE
• Tests changed: crates/monaa-guard/tests/rlvr_engine_tdd.rs (strengthened: validates state.seed.json unconditionally, state.json optionally)
• Pre-existing dirty files preserved: YES
• Tests weakened, deleted or ignored: NO
• Unsafe / unwrap outside tests / lint suppressions added: NO, NO, NO
• Secret-pattern scan: PASS
• Evidence directory: /tmp/monaa-agents-policy-cycle-20261210T154459Z
• Report path: audit/14_agents_vcs_policy_cycle.md
• Next cycle recommendation: Option D — Commit the accumulated Cycles 09–14 working tree to a dedicated branch (e.g. rlvr/engine-and-claims) now that .agents deterministic files are trackable, fresh clone passes, and runtime state stays ignored; defer the Cycle 15 MCP timing-string refresh (p50=18us -> gate04 p50=8us) until after the commit.
• AWAITING my "NEXT"
