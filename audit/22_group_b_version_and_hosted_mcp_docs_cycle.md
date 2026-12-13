# Cycle `22`: `Group B — Workspace Version Labels and server.json Hosted-MCP Documentation`

## 1. Starting Git State and Preservation Proof

- **Repository:** `/tmp/monaa-group-b-prep.7LQdYs/untouched-clone` (isolated replay of `/Users/aniruddharoy/Desktop/monaa-guard`)
- **HEAD / Branch:** `cf1e6e6130dbdc94a7825dbad35131538f619b6e` / `(detached HEAD)`
- **Evidence directory:** `/tmp/monaa-group-b-verify.f8xY6J` (`resume-space.ujo8mfcl`, `audit-continuation.canonical`)
- **Pre-existing dirty files / SHA-256 proof:** Clean baseline (`preexisting_dirty_files=[]`); Gate 0 hashed `10` baseline files and backed up `15` `audit/` files into `/tmp/monaa-group-b-verify.f8xY6J/gate00/initial-sha256.txt` and `audit-backup/` (`gate00.json`: `exit_code=0`, `PASS`) prior to applying `/tmp/monaa-group-b-prep.7LQdYs/group-b.patch` (`SHA-256: c57303542719fbbf6dfd4e4dfd55e1caecb5e7aa5dcae521a04943ee1a06e210`).

## 2. Evidence / Attack-Surface / Scope Mapping

- **Candidate Scope (`gate00.json` / `.agents/rlvr/state.json`):** `["AGENTS.md", "CLAUDE.md", "README.md", "audit/22_group_b_version_and_hosted_mcp_docs_cycle.md"]`.
- **Source Grounding (`cf1e6e6130dbdc94a7825dbad35131538f619b6e`):**
  - `AGENTS.md:1` and `CLAUDE.md:1` add `v0.2.2`, matching workspace package version `0.2.2` (`Cargo.toml:5-6`, `crates/monaa-guard/Cargo.toml:2,4`).
  - `README.md:139` lists the three Streamable HTTP remote URLs declared in `server.json:13-26` (`https://monaa.dev/mcp`, `https://monaa.tech/mcp`, `https://mcp.monaa.dev/mcp`) via relative link `./server.json`.
  - No release publication, live endpoint reachability, authentication behavior, or hosted tool count was verified. No Rust source, test, manifest, benchmark, or pricing text changed.
- **Risk Score (`rlvr_run.sh --compute-risk-only --no-write-state`):**
  - Pre-patch (`logs/risk-pre-patch.json`): `risk_score=4` (`medium`: `diff_lines=0 -> 0`, `files_touched=4 -> 1`, `touches_critical=0`, `claim_strings_changed=2`, `test_count_delta=0 -> 1`).
  - Post-patch (`logs/risk-post-patch.json`): `risk_score=4` (`medium`: `diff_lines=6 -> 0`, `files_touched=3 -> 1`, `touches_critical=0`, `claim_strings_changed=2`, `test_count_delta=0 -> 1`; `human_checkpoint_required=true`, `After VERIFY`). Note `.agents/rlvr/state.json` still records initial `0/low` because `--no-write-state` was used.

## 3. RED / Baseline Measurements

- Documentation-only cycle (zero defect-reproduction RED failure).
- **Pre-audit / Post-patch `gate07_pre.json`:** Ran after applying `group-b.patch` (`in_scope_changed=["AGENTS.md", "CLAUDE.md", "README.md"]`, `checked_gate0_files=10`, `out_of_scope=[]`, `integrity_mismatches=[]`, `exit_code=0`, `PASS`).
- **Initial `gate04_bench` failure (`logs/gate04_bench.json`, `logs/gate04-bench.txt`):** Exited `1` (`FAIL`) during `cargo run --release` due to `No space left on device (os error 28)` (`47Mi` free on `/dev/disk3s5`), producing no benchmark measurement.
- **Authorized disk recovery (`resume-space.ujo8mfcl/cleanup.log`):** Removed only two disposable, gitignored `target/debug` directories (`untouched-clone/target/debug` and `monaa-group-a-replay.RjP2ak/repo/target/debug`) after ownership, repository, `CACHEDIR.TAG`, and `lsof` checks, increasing free space from `269,225,984` to `2,354,343,936` bytes.

## 4. Minimal Fix & Files Changed

- **Production files changed (`src/**`):** `NONE`
- **Tests / scripts / docs changed:** `AGENTS.md` (blob `acb0e706bc083cad9a35034dcdb0dee8e313c8a5`), `CLAUDE.md` (blob `0f8c493cd752419998dd6856c53476f8d0735971`), `README.md` (blob `f9a39d610696ada0a03c36e0b2a3c8d255872621`), and `audit/22_group_b_version_and_hosted_mcp_docs_cycle.md` (documentation paths only; zero test or script files changed).

## 5. GREEN & Regression Verification

| Gate | Ordering | Exit | Status | Evidence |
| :--- | :--- | ---: | :--- | :--- |
| `gate00_preserve` | Pre-patch | `0` | `PASS` | `logs/gate00.json` (`hashed_files=10`, `audit_files=15`) |
| `gate07_scope` (`gate07_pre`) | Post-patch, pre-audit | `0` | `PASS` | `logs/gate07_pre.json` (`out_of_scope=[]`, `integrity_mismatches=[]`) |
| `gate01_fmt` | Post-patch | `0` | `PASS` | `logs/gate01_fmt.json` |
| `gate02_clippy` | Post-patch | `0` | `PASS` | `logs/gate02_clippy.json` |
| `gate03_test` | Post-patch (not rerun on retry) | `0` | `PASS` | `logs/gate03.json` (`129 passed, 0 failed, 2 ignored`, `15` runners) |
| `gate04_bench` (attempt 1) | Post-patch (pre-cleanup) | `1` | `FAIL` | `logs/gate04_bench.json`, `logs/gate04-bench.txt` (`No space left on device (os error 28)`) |
| `gate04_bench` (retry) | Post-cleanup | `0` | `PASS` | `resume-space.ujo8mfcl/gate04.log`, `gate04-bench.json` |
| `gate05_manifest` | Post-cleanup | `0` | `PASS` | `resume-space.ujo8mfcl/gate05.log`, `gate05-manifest.json` |
| `gate06_claims` | Post-cleanup | `0` | `PASS` | `resume-space.ujo8mfcl/gate06.log` (`files_scanned=90`, `hit_count=0`, `invalid_allowlist_count=0`) |
| `gate07_scope` (post-audit, draft copy) | Post-audit (no test rerun) | `0` | `PASS` | `audit-continuation.canonical/verify-draft-01/{07.exit,scope.json}` (`checked_gate0_files=10`, `baseline_dirty_unchanged_count=0`, `out_of_scope=[]`, `integrity_mismatches=[]` on draft `SHA-256: e7d370f3149079d91720b00c2bf8d89037016bcf52d6d7a8c03917d79f4024d2`) |
| `gate08_safety` (post-audit, draft copy) | Post-audit (no test rerun) | `0` | `PASS` | `audit-continuation.canonical/verify-draft-01/{08.exit,safety.json}` (`code_violations=[]`, `secret_hits=[]`, `files_checked=4` incl. untracked audit file; zero `.rs`, test, or script files changed) |
| `gate09_counts` (post-audit, draft copy) | Post-audit (no test rerun) | `0` | `PASS` | `audit-continuation.canonical/verify-draft-01/{09.exit,counts.json}` (`checked_claims=9`, `mismatch_count=0`, expected `129/0/2` — `129 passed, 0 failed, 2 ignored` — from `logs/gate03.json`) |

## 6. Benchmark & Claims Check

- **Retried `gate04_bench` (`resume-space.ujo8mfcl/gate04-bench.json`):** Verified unchanged code on fixed `monaa-bench-v1` corpus (`corpus_sha256: 699033ea968a4876e0873b2d5a2b8de59e4bd0b72d3584c4c1e05af128c9306e`, `aarch64`, `100` warmup / `1,000` iterations): `4,257 -> 1,054` bytes (`75.24%` byte reduction, `4.04x` effective quota), `100.0%` adversarial block, `0.0%` benign FP, `p50=12 us`, `p95=15 us`, `p99=16 us` (`deltas_vs_baseline: p50_us=-7, p95_us=-17, p99_us=-27, strip_pct=0.0`).
- **`gate05_manifest` (`resume-space.ujo8mfcl/gate05.log`, `gate05-manifest.json`):** `corpus_manifest_sha256: 105b97f60de7635c2b0e5f12384071798fffaff5b7a74182066b3ce750a82a39`; clean byte reduction `81.9%` (`5.52x`, `105,650 -> 19,126` B); noisy byte reduction `99.01%` (`100.71x`, `33,334 -> 331` B); `100.0%` adversarial block; `0.0%` benign FP. Byte measurements only, not token or billing claims.
- **`gate06_claims` (`resume-space.ujo8mfcl/gate06.log`):** `files_scanned=90`, `hit_count=0`, `allowlisted_count=9`, `invalid_allowlist_count=0`.

## 7. Safety, Scope & Secret Audit

- Pre-audit `gate07_pre.json`: `PASS` (`out_of_scope=[]`, `integrity_mismatches=[]` on the `3` doc changes before `audit/22`).
- Draft-copy post-audit `VERIFY` (`audit-continuation.canonical/verify-draft-01/` against draft `SHA-256: e7d370f3149079d91720b00c2bf8d89037016bcf52d6d7a8c03917d79f4024d2`; no test was rerun): `gate07_scope` exited `0` (`PASS`, `checked_gate0_files=10`, `baseline_dirty_unchanged_count=0`, `out_of_scope=[]`, `integrity_mismatches=[]`); `gate08_safety` exited `0` (`PASS`, `code_violations=[]`, `secret_hits=[]`, `files_checked=4` including the untracked audit file, zero `.rs`, test, or script files changed); `gate09_counts` exited `0` (`PASS`, `checked_claims=9`, `mismatch_count=0`, expected `129/0/2` — `129 passed, 0 failed, 2 ignored` — from saved `logs/gate03.json`).

## 8. Remaining Limitations & Escalations

- **External verification unexecuted:** Workspace version `v0.2.2` and `server.json` remote endpoints (`https://monaa.dev/mcp`, `https://monaa.tech/mcp`, `https://mcp.monaa.dev/mcp`) are backed by checked-in repository manifests only (`Cargo.toml:5-6`, `crates/monaa-guard/Cargo.toml:2,4`, `server.json:13-26`); live reachability, authentication, hosted tool count, and external release publication were not checked.
- **Draft vs. final audit verification separation:** Draft-copy post-audit `VERIFY` (`audit-continuation.canonical/verify-draft-01/`) exited `0` for `gate07_scope`, `gate08_safety`, and `gate09_counts` against draft `SHA-256: e7d370f3149079d91720b00c2bf8d89037016bcf52d6d7a8c03917d79f4024d2` with zero test reruns; `SPEC.md:29,32` and `SKILL.md:22` emit the final audit in `NEXT` while keeping any final-bytes checks separate under `audit-continuation.canonical/final-emit-01/`. Zero test or script files changed.
- Groups C (`README.md:50`) and D (`README.md:132`) remain separate and untouched. Nothing is staged or committed.

## 9. Quality Gate Summary (`fmt`, `clippy`, `full suite`)

- `cargo fmt --all -- --check`: `PASS` (`logs/gate01_fmt.json`)
- `cargo clippy --workspace --all-targets --all-features --locked -- -D warnings`: `PASS` (`logs/gate02_clippy.json`)
- full suite (`logs/gate03.json`, not rerun on retry): `129 passed, 0 failed, 2 ignored` across `15` test runners (`live_paired_ab_multi_model_eval` and `run_4arm_multiturn_benchmark_live` ignored).

## 10. Next-Cycle Recommendation

`Option A: Review and commit Cycle 22 Group B on a dedicated review branch after final-emit-01 gate checks, leaving Groups C (README.md:50) and D (README.md:132) separate and untouched as scoped in Section 8.`

STOP BLOCK
- Starting HEAD / Ending HEAD: `cf1e6e6130dbdc94a7825dbad35131538f619b6e` / `cf1e6e6130dbdc94a7825dbad35131538f619b6e`
- cargo fmt / clippy: `PASS / PASS`
- full suite: `129 passed, 0 failed, 2 ignored`
- Production files changed: `NONE`
- Tests changed: `AGENTS.md, CLAUDE.md, README.md, audit/22_group_b_version_and_hosted_mcp_docs_cycle.md`
- Pre-existing dirty files preserved: `YES` (`audit-continuation.canonical/verify-draft-01/scope.json`: `status=PASS`, `checked_gate0_files=10`, `baseline_dirty_unchanged_count=0`, `out_of_scope=[]`, `integrity_mismatches=[]`)
- Tests weakened, deleted or ignored: `NO` (`audit-continuation.canonical/verify-draft-01/safety.json`: `code_violations=[]`; saved `logs/gate03.json`: `129 passed, 0 failed, 2 ignored`, no test rerun)
- Unsafe / unwrap outside tests / lint suppressions added: `NO, NO, NO` (`audit-continuation.canonical/verify-draft-01/safety.json`: `code_violations=[]`; zero `.rs` files changed)
- Secret-pattern scan: `PASS` (`audit-continuation.canonical/verify-draft-01/safety.json`: `secret_hits=[]`, `files_checked=4` including the untracked audit file)
- Evidence directory: `/tmp/monaa-group-b-verify.f8xY6J`
- Report path: `audit/22_group_b_version_and_hosted_mcp_docs_cycle.md`
- Next cycle recommendation: `Option A: Review and commit Cycle 22 Group B on a dedicated review branch after final-emit-01 gate checks, leaving Groups C (README.md:50) and D (README.md:132) separate and untouched as scoped in Section 8.`
- AWAITING my "NEXT"
