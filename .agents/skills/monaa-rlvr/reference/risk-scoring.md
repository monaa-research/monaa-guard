# RLVR 5-Signal Risk Scoring & Band Matrix

Computed deterministically by `scripts/rlvr/rlvr_run.sh` (`.agents/rlvr/SPEC.md` §4).

| Signal | `0` | `1` | `2` |
| :--- | :--- | :--- | :--- |
| `diff_lines` | `< 50` added+deleted | `50–200` lines | `> 200` lines |
| `files_touched` | `<= 1` file | `2–5` files | `> 5` files |
| `touches_critical` | `none` | `adjacent` (`src/bin/`, `tests/`, `benchmarks/`, `bench.sh`, `.github/`) | `policy.rs`, `compactor.rs`, `hook.rs`, or `mcp.rs` |
| `claim_strings_changed` | `none` | internal docs (`AGENTS.md`, `CLAUDE.md`, `audit/**`, `docs/**`) | `README.md`, `install.*`, `server.json`, `mcp.rs`, `release.yml` |
| `test_count_delta` | positive (`> 0`) | zero (`0`) | negative (`< 0`) |

| Score | Band | Max `REFINE` | Checkpoints | Required Band Gates |
| :--- | :--- | :--- | :--- | :--- |
| `0–2` | `low` | `3` | None | `gate01..gate04`, `gate07`, `gate08` (+ `gate09` with `--report`) |
| `3–5` | `medium` | `5` | After `VERIFY` | `low` + `gate05_manifest`, `gate06_claims` |
| `6–8` | `high` | `7` | Before `BUILD` & after `VERIFY` | `medium` + `./bench.sh` + hook spawn check |
| `9–10` | `critical` | `2` (human escalation) | Every phase boundary | All gates (`01..09` + `./bench.sh`), no auto-advance |
