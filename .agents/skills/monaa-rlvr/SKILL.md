---
name: monaa-rlvr
description: Repo-local RLVR verification loop (REASON->BUILD->TEST->VERIFY->LEARN->REFINE->NEXT) grounded in Cycles 09-11. Enforces Gate 0 preservation, RED-before-fix, script-decided gates, claim ratchet, and count consistency.
---

# MONAA-GUARD Repo-Local RLVR Loop

Use this skill for every non-trivial edit in `/Users/aniruddharoy/Desktop/monaa-guard`.
Always spell `RLVR` (`rlvr`), never transpose `L` and `V`. Scripts decide pass/fail (`0`/`1`/`2`); the model reasons and edits.

## Lifecycle

```text
REASON -> BUILD -> TEST -> VERIFY -> LEARN -> REFINE -> NEXT
```

1. **REASON**: Run `scripts/rlvr/gate00_preserve.sh --evidence-dir "$EV" --scope "<comma-paths>"` BEFORE touching any file. Capture `HEAD`, `git status`, diffs, `audit/` backup, and SHA-256 hashes. Compute risk score (`0..=10`) with `scripts/rlvr/rlvr_run.sh --compute-risk-only`. Stop for human approval BEFORE `BUILD` if `risk_score >= 6` (`high`/`critical`).
2. **BUILD**: Write failing RED regression test first (security/bugfix) or scoped corpus/docs changes strictly inside `declared_scope`. Preserve raw `$EV/<defect>-red.txt`. Patch one defect class at a time.
3. **TEST**: Run `scripts/rlvr/rlvr_run.sh --evidence-dir "$EV" --report <audit-draft>` (runs band-required subset of `gate01..gate08` + `gate09_counts` with `NO_PROXY=127.0.0.1,localhost`). Never run `monaa_bench` without `--out`.
4. **VERIFY**: Confirm `gate07_scope.sh` (dirty files outside scope byte-identical), `gate08_safety.sh` (zero `unsafe`/prod-`unwrap`/`allow`/`ignore`/secrets), and `gate09_counts.sh` (exact `passed`/`failed`/`ignored` match against `gate03_test.sh`, zero `"N/M ign"` shorthand).
5. **LEARN & REFINE**: On first failing gate, summarize root cause, compute `sha256(learn_entry)`, append to `learn_digest_history`, apply one surgical fix inside `declared_scope`, increment `iteration`, and re-run (`thrash` fires if `sha256(learn_N) == sha256(learn_{N-1})`; `budget` fires past band max).
6. **NEXT**: Write `audit/<NN>_*.md`, verify it with `gate09_counts.sh`, emit the verbatim 13-bullet `STOP BLOCK`, leave changes uncommitted, and stop at `AWAITING my "NEXT"`.

## Worked Example (Cycle 10 `MG-03` Path & Wrapper Bypass)

- **Gate 0**: External `$EV` created, `audit/` backed up, SHA-256s captured (`policy.rs`, `hook.rs`, etc.).
- **RED**: Added `mg03p_` (traversal/backslash/symlink) and `mg03c_` (split flags/shell wrappers) tests + benign controls in `tests/security_regressions.rs`; ran `cargo test -p monaa-guard mg03` and saved raw failing output to `$EV/mg03p-red.txt` BEFORE editing `policy.rs`.
- **Two-tier fix & verification**: Implemented Tier 1 zero-syscall lexical normalization + Tier 2 symlink resolution in `policy.rs`; caught an actual `schema_pin_tdd::t4_` latency overshoot (`32-39 us` > `27 us`), refined `policy.rs` to hit `26 us`, proved `0.0%` benign FP and `100.0%` adversarial block via `monaa_bench --out "$EV/..."`, and restored accidentally dirtied `bench-latest.json`.

## Never Do This (Cycles 09-11 Failure Modes)

- Never run `git reset --hard`, `git clean`, `git checkout .`, `git restore .`, or `git stash`.
- Never pipe cargo/test output without `set -euo pipefail` (masks non-zero exit codes).
- Never run bare `monaa_bench` without `--out <external-json>` (mutates tracked `bench-latest.json`).
- Never reintroduce retired claims (`C01..C08`) or add empty entries to `.agents/rlvr/claims-allowlist.txt`.
- Never invent counts, use ambiguous `"1/1 ign"` shorthand in STOP BLOCKs, or leave dirty/audit files unverified.
- Never keep monaa-guard hooks/proxy active over Antigravity while editing monaa-guard itself.

## Canonical STOP BLOCK Template (Emit Verbatim)

```text
STOP BLOCK
- Starting HEAD / Ending HEAD: <sha> / <sha>
- cargo fmt / clippy: <PASS/FAIL> / <PASS/FAIL>
- full suite: <passed> passed, <failed> failed, <ignored> ignored
- Production files changed: <paths or NONE>
- Tests changed: <paths or NONE>
- Pre-existing dirty files preserved: <YES/NO>
- Tests weakened, deleted or ignored: NO
- Unsafe / unwrap outside tests / lint suppressions added: NO, NO, NO
- Secret-pattern scan: <PASS/FAIL>
- Evidence directory: <external path>
- Report path: audit/<NN>_*.md
- Next cycle recommendation: <Option A-E + 1-sentence evidence reason>
- AWAITING my "NEXT"
```

## Reference Files

- Stop block schema: [stop-block-schema.md](reference/stop-block-schema.md)
- Risk scoring & bands: [risk-scoring.md](reference/risk-scoring.md)
- Script exit-code & JSON contract: [gate-contract.md](reference/gate-contract.md)
- Retired vs verified claims table: [retired-claims.md](reference/retired-claims.md)
- Cycle report skeleton: [cycle-report.md](templates/cycle-report.md)
