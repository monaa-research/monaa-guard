# RLVR Script & Exit-Code Contract

All scripts live in `scripts/rlvr/`, use bash (`set -euo pipefail`) or Python 3 stdlib only, make zero network calls (`NO_PROXY=127.0.0.1,localhost`), accept `--json`, and never write outside `.agents/rlvr/` and `$EVIDENCE_DIR`.

## Exit Codes

- `0`: Gate PASSED.
- `1`: Gate FAILED (policy, format, lint, test, benchmark threshold, scope, claims ratchet, safety/secret hit, or count mismatch).
- `2`: CONFIGURATION / ENVIRONMENT ERROR (missing state/report/manifest, invalid CLI flag, schema mismatch).

## Script Inventory

| Script | Purpose | Key Flags |
| :--- | :--- | :--- |
| `gate00_preserve.sh` | Snapshot `HEAD`, diffs, dirty SHA-256s, copy `audit/` externally, write initial `state.json` | `--evidence-dir`, `--state`, `--scope`, `--task-id`, `--cycle-id`, `--json` |
| `gate01_fmt.sh` | `cargo fmt --all -- --check` | `--evidence-dir`, `--json` |
| `gate02_clippy.sh` | `cargo clippy --workspace --all-targets --all-features --locked -- -D warnings` | `--evidence-dir`, `--json` |
| `gate03_test.sh` | Workspace tests (`--locked --no-fail-fast`), aggregate `passed`/`failed`/`ignored` | `--evidence-dir`, `--out`, `--json` |
| `gate04_bench.sh` | Release `monaa_bench --out <ev>`, assert strip `>= 70%`, adv `== 100%`, FP `== 0%`, baseline deltas | `--evidence-dir`, `--state`, `--json` |
| `gate05_manifest.sh` | Release `monaa_bench --manifest benchmarks/claims/manifest.json --out <ev>`, verify manifest hash & suite floors | `--evidence-dir`, `--json` |
| `gate06_claims.sh` | Scan repo (excluding `.git/`, `audit/`, `target/`) for retired claims `C01..C08`; validate non-empty allowlist justifications | `--root`, `--allowlist`, `--json` |
| `gate07_scope.sh` | Verify `git status` subset of `declared_scope` and Gate 0 SHA-256 integrity | `--state`, `--repo`, `--json` |
| `gate08_safety.sh` | Diff & untracked scan for `unsafe`, prod `unwrap`/`expect`, `#[allow(`, `#[ignore]`, and secrets | `--repo`, `--diff-file`, `--json` |
| `gate09_counts.sh` | Cross-check report/STOP BLOCK counts and sums against `gate03` JSON; fail on `"N/M ign"` | `--report`, `--gate03-json`, `--json` |
| `rlvr_run.sh` | Orchestrate risk score, stop conditions, band gates, state update, and STOP BLOCK output | `--state`, `--repo`, `--evidence-dir`, `--report`, `--compute-risk-only`, `--json` |
