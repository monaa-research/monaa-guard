# `monaa-guard` Repo-Local RLVR Engine Specification (`rlvr-state-v1`)

**Naming invariant:** Always spell `RLVR` (`rlvr`); never transpose the `L` and `V` letters.  
**Origin:** Extracted strictly from empirical events and failures in Cycles 09–11 ([`audit/09_critical_regression_and_fix_cycle.md`](../../audit/09_critical_regression_and_fix_cycle.md), [`audit/10_path_and_wrapper_bypass_cycle.md`](../../audit/10_path_and_wrapper_bypass_cycle.md), [`audit/11_claims_reconciliation_cycle.md`](../../audit/11_claims_reconciliation_cycle.md)).

---

## 1. Hard Separation Principle

- **Model role:** Reads code, hypothesizes defects or claim mismatches, authors minimal patches/tests/prose, and writes grounded explanations.
- **Script role:** Executes deterministic checks (`scripts/rlvr/gate*.sh`) and emits machine-readable `--json` outputs.
- **Zero-trust gate rule:** No gate verdict may originate from model judgement. Every gate is an executable script whose process exit code alone decides status:
  - `0`: PASS
  - `1`: FAIL (assertion, policy, format, lint, test, benchmark, scope, claim, secret, or count mismatch failed)
  - `2`: CONFIGURATION / ENVIRONMENT ERROR (missing state/schema, invalid flag, missing tool, missing baseline/manifest, corrupted preservation directory)
- **Pipe integrity rule (Cycle 10 `task-1244` lesson):** Every bash wrapper must run with `set -euo pipefail` so `| tee` never masks a failing Rust/Python exit code.

---

## 2. Canonical Cycle Phases

`REASON -> BUILD -> TEST -> VERIFY -> LEARN -> REFINE -> NEXT`

| Phase | Entry Condition | Allowed Actions | Forbidden Actions | Artifact Written | Exit Condition |
| :--- | :--- | :--- | :--- | :--- | :--- |
| **`REASON`** | Clean user task or active cycle initialized; `gate00_preserve.sh` not yet finalized for active cycle | Run `gate00_preserve.sh` (snapshot `HEAD`, status, diffs, SHA-256s, `audit/` backup outside repo); read target files; map call graph/thresholds; write initial `.agents/rlvr/state.json` (`declared_scope`, initial `risk_score`/`risk_band`) | Edit any Rust/test/doc file before Gate 0 SHA-256s and `$EVIDENCE_DIR` exist; broaden `declared_scope` silently | `$EVIDENCE_DIR/{initial-status.txt, pre-existing-working-tree.patch, pre-existing-index.patch, initial-sha256.txt, audit-backup/}`, `.agents/rlvr/state.json` | `gate00_preserve.sh` exits `0`; `HEAD`, `declared_scope`, and dirty-file SHA-256s recorded |
| **`BUILD`** | `REASON` complete (`phase == REASON`, high/critical checkpoint approved if `risk_score >= 6`); RED tests written or scoped patch planned | Write failing RED regression tests first (bugfix/security cycles) or corpus/spec fixtures (benchmark/docs cycles); implement minimal production/test/doc edit strictly inside `declared_scope` | Run `git reset --hard`, `git clean`, `git checkout .`, `git restore .`, `git stash`; modify production code before capturing RED failure output on defect cycles | `$EVIDENCE_DIR/<defect>-red.txt`, updated files in `declared_scope` | RED failure preserved (when fixing defect) or scoped build artifact saved on disk |
| **`TEST`** | `BUILD` edits complete | Run targeted GREEN tests + `rlvr_run.sh` band gates (`fmt`, `clippy`, `test`, `monaa_bench`, and band-required `manifest`/`claims`/`bench.sh`/`hook_spawn`) | Weaken/delete/`#[ignore]` tests to make green; pipe without `pipefail`; run un-flagged `monaa_bench` without `--out` (Cycle 10 `bench-latest.json` mutation); manually declare a gate passed | `$EVIDENCE_DIR/{fmt.txt, clippy.txt, test.json, bench.json, claims.json}` updated in `.agents/rlvr/state.json` | All band script exit codes equal `0` OR first failure captured for `LEARN` |
| **`VERIFY`** | `TEST` gates exited `0` (with `--out` & `--json` outputs persisted) | Run `gate07_scope.sh`, `gate08_safety.sh`, and `gate09_counts.sh` against STOP BLOCK + `audit/<NN>_*.md` draft; verify 100% numeric consistency and zero secret/safety/scope hits | Invent or extrapolate unprinted numbers; mark `"N/M ign"` ambiguous counts (`Cycle 11` lesson); advance past `medium`/`high`/`critical` checkpoint without review | `$EVIDENCE_DIR/{scope.json, safety.json, counts.json}`, `audit/<NN>_*.md`, STOP BLOCK draft | `gate07_scope.sh`, `gate08_safety.sh`, and `gate09_counts.sh` exit `0` |
| **`LEARN`** | Any gate failed in `TEST`/`VERIFY`, OR post-`VERIFY` reflection | Summarize first actionable failure (or benchmark regression/FP finding), append digest (`sha256(learn_entry)`) to `learn_digest_history` | Patch multiple unrelated modules at once; ignore a `20%+` benchmark delta without rerun (`Cycle 11` lesson) | Appended entry in `learn_digest_history` (`state.json`) & cycle audit log | Non-repeating root-cause diagnosis recorded; if `learn_N == learn_{N-1}`, trigger `thrash` stop condition |
| **`REFINE`** | `LEARN` completed with failure diagnosis and `iteration < band_max` | Apply single surgical fix for first actionable failure inside `declared_scope`, increment `iteration`, re-run narrowest failed gate then band gates | Exceed `band_max` refine iterations (`low:3`, `medium:5`, `high:7`, `critical:2`) or `3` per-gate fix attempts; widen scope to suppress failure | Updated file in `declared_scope` + `$EVIDENCE_DIR/refine-<iter>.txt` | Narrowest failed gate passes and transitions back through `TEST` -> `VERIFY`, or stop condition fires |
| **`NEXT`** | `success` stop condition reached (or halt report ready on `safety`/`thrash`/`budget`/`integrity`) | Emit script-generated STOP BLOCK verbatim, state next-cycle recommendation (`A..E` + 1-sentence evidence reason), leave working tree uncommitted and await `"NEXT"` | Start next cycle unprompted; commit/push/tag/deploy; declare overall pass if any gate failed | Final `audit/<NN>_*.md` + verbatim `STOP BLOCK` + `state.json` | User receives STOP BLOCK and `"AWAITING my \"NEXT\""` |

---

## 3. State Schema (`rlvr-state-v1`)

File: `.agents/rlvr/state.json` (formal JSON Schema in `.agents/rlvr/state.schema.json`).

Required top-level keys (`14` keys):

```json
{
  "schema": "rlvr-state-v1",
  "cycle_id": "",
  "task_id": "",
  "phase": "REASON",
  "iteration": 0,
  "risk_score": 0,
  "risk_band": "low",
  "declared_scope": [],
  "gate0_sha256": {},
  "baseline": {},
  "gates": {},
  "learn_digest_history": [],
  "escalations": [],
  "stop_conditions_triggered": []
}
```

---

## 4. Risk Scoring & Execution Bands

Risk score equals the integer sum of `5` deterministic signals (`0–2` each, range `0–10`):

| Signal | `0` Points | `1` Point | `2` Points |
| :--- | :--- | :--- | :--- |
| `diff_lines` (`added + deleted` in working delta for task) | `< 50` lines | `50–200` lines | `> 200` lines |
| `files_touched` (count in `declared_scope` or modified) | `<= 1` file | `2–5` files | `> 5` files |
| `touches_critical` | `none` (only audit/skills/rules/scratch docs) | `adjacent` (`crates/monaa-guard/src/**` non-critical bins/mods, `crates/monaa-guard/tests/**`, `benchmarks/**`, `.github/**`) | Any of `policy.rs`, `compactor.rs`, `hook.rs`, `mcp.rs` |
| `claim_strings_changed` | `none` | `internal docs` (`AGENTS.md`, `CLAUDE.md`, `audit/**`, `benchmarks/claims/README.md`) | `README.md`, MCP tool response strings, `install.sh`, `install.ps1`, `server.json`, `.github/workflows/release.yml` |
| `test_count_delta` | Positive (`> 0` net tests added) | Zero (`0` net tests added) | Negative (`< 0` tests removed — also triggers `gate08` review) |

| Score | Band | Max `REFINE` Iterations | Human Checkpoints | Required Band Gates | Always-On Safety/Count Invariants |
| :--- | :--- | :--- | :--- | :--- | :--- |
| `0–2` | `low` | `3` | None | `gate01_fmt`, `gate02_clippy`, `gate03_test`, `gate04_bench` | `gate07_scope`, `gate08_safety`, `gate09_counts` |
| `3–5` | `medium` | `5` | After `VERIFY` | `low` + `gate05_manifest`, `gate06_claims` | `gate07_scope`, `gate08_safety`, `gate09_counts` |
| `6–8` | `high` | `7` | Before `BUILD` and after `VERIFY` | `medium` + `./bench.sh` + CLI `hook pre-tool` spawn check + full diff audit | `gate07_scope`, `gate08_safety`, `gate09_counts` |
| `9–10` | `critical` | `2` (then mandatory human escalation) | Every phase boundary | All gates (`01..09` + `./bench.sh` + `hook pre-tool` spawn), no auto-advance | `gate07_scope`, `gate08_safety`, `gate09_counts` |

---

## 5. Stop Conditions (Terminate Loop Immediately)

1. **`success`:** All required gates for the active `risk_band` and all invariant checks (`gate07_scope`, `gate08_safety`, `gate09_counts`) exit `0`.
2. **`safety`:** `gate07_scope` detects a modified or newly untracked file outside `declared_scope` (excluding `.agents/rlvr/` state/run files and `$EVIDENCE_DIR`).
3. **`thrash`:** `sha256(learn_N) == sha256(learn_{N-1})` (identical failure signature/lesson repeated on consecutive iterations).
4. **`budget`:** `iteration > band_max` (or `3` consecutive fix failures on the same gate).
5. **`integrity`:** Untracked `audit/` or any pre-existing Gate 0 dirty file outside `declared_scope` changed SHA-256 unexpectedly (`gate07_scope` mismatch against `gate0_sha256`).

---

## 6. Canonical STOP BLOCK Schema (Cycles 09–11 Intersection)

Derived strictly from the field intersection across Cycles 09, 10, and 11 (`gate09_counts` + `rlvr_run.sh` machine-verify presence and exact values):

1. `Starting HEAD / Ending HEAD`
2. `cargo fmt / clippy` (`PASS/FAIL / PASS/FAIL`)
3. `full suite` (`<passed> passed, <failed> failed, <ignored> ignored`)
4. `Production files changed` (`<paths or NONE>`)
5. `Tests changed` (`<paths or NONE>`)
6. `Pre-existing dirty files preserved` (`YES/NO`)
7. `Tests weakened, deleted or ignored` (`NO` required)
8. `Unsafe / unwrap outside tests / lint suppressions added` (`NO, NO, NO` required)
9. `Secret-pattern scan` (`PASS/FAIL`)
10. `Evidence directory` (`<path outside repo>`)
11. `Report path` (`audit/<NN>_*.md`)
12. `Next cycle recommendation` (`<Option + 1-sentence evidence reason>`)
13. `AWAITING my "NEXT"` *(always the terminal bullet)*
