# Canonical STOP BLOCK Schema (Cycles 09–11 Intersection)

Machine-checked by `scripts/rlvr/gate09_counts.sh` and emitted by `scripts/rlvr/rlvr_run.sh`.
Derived strictly from the field intersection across `audit/09`, `audit/10`, and `audit/11`:

1. `Starting HEAD / Ending HEAD` — Both commits shown in full (`40`-char SHA).
2. `cargo fmt / clippy` — Exact `PASS` or `FAIL` from `gate01_fmt.sh` and `gate02_clippy.sh`.
3. `full suite` — `<passed> passed, <failed> failed, <ignored> ignored` strictly matching `gate03_test.sh` totals. Never write `"N/M ign"` shorthand (`Cycle 11` L235 lesson).
4. `Production files changed` — Comma-separated paths under `crates/monaa-guard/src/**`, or `NONE`.
5. `Tests changed` — Comma-separated test/script/doc paths modified or added, or `NONE`.
6. `Pre-existing dirty files preserved` — `YES` only when `gate07_scope.sh` verifies every baseline Gate 0 dirty file and `audit/` file outside `declared_scope` has an identical SHA-256.
7. `Tests weakened, deleted or ignored` — Must be `NO`; verified by `gate08_safety.sh` + test count delta check.
8. `Unsafe / unwrap outside tests / lint suppressions added` — Must be `NO, NO, NO`; verified by `gate08_safety.sh`.
9. `Secret-pattern scan` — `PASS` or `FAIL` from `gate08_safety.sh`.
10. `Evidence directory` — External `$EVIDENCE_DIR` path outside the git repository.
11. `Report path` — Exact `audit/<NN>_*.md` path.
12. `Next cycle recommendation` — Single option (`A`–`E`) + one-sentence evidence-grounded rationale.
13. `AWAITING my "NEXT"` — Always the literal final line.
