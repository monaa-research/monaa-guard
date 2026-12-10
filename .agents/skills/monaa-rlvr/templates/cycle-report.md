# Cycle `<NN>`: `<Title>`

## 1. Starting Git State and Preservation Proof

- **Repository:** `/Users/aniruddharoy/Desktop/monaa-guard`
- **HEAD / Branch:** `<sha>` / `<branch>`
- **Evidence directory:** `<$EVIDENCE_DIR>`
- **Pre-existing dirty files / SHA-256 proof:** `<list + sha command>`

## 2. Evidence / Attack-Surface / Scope Mapping

`<Defect hypotheses, scope declaration, initial risk score/band>`

## 3. RED / Baseline Measurements

`<Command + raw exit code + raw output saved under $EVIDENCE_DIR>`

## 4. Minimal Fix & Files Changed

- **Production files changed (`src/**`):** `<paths or NONE>`
- **Tests / scripts / docs changed:** `<paths>`

## 5. GREEN & Regression Verification

`<Targeted test + gate01..gate09 results from JSON artifacts>`

## 6. Benchmark & Claims Check

`<gate04_bench, gate05_manifest, gate06_claims deltas against baseline>`

## 7. Safety, Scope & Secret Audit

`<gate07_scope and gate08_safety output>`

## 8. Remaining Limitations & Escalations

`<Known gaps, untracked issues, or deferrals>`

## 9. Quality Gate Summary (`fmt`, `clippy`, `full suite`)

`<Exact numbers matching gate03_test.sh and verified by gate09_counts.sh>`

## 10. Next-Cycle Recommendation

`<Single Option A-E + 1-sentence evidence reason>`

STOP BLOCK
- Starting HEAD / Ending HEAD: `<sha>` / `<sha>`
- cargo fmt / clippy: `<PASS/FAIL> / <PASS/FAIL>`
- full suite: `<passed> passed, <failed> failed, <ignored> ignored`
- Production files changed: `<paths or NONE>`
- Tests changed: `<paths or NONE>`
- Pre-existing dirty files preserved: `<YES/NO>`
- Tests weakened, deleted or ignored: `NO`
- Unsafe / unwrap outside tests / lint suppressions added: `NO, NO, NO`
- Secret-pattern scan: `<PASS/FAIL>`
- Evidence directory: `<$EVIDENCE_DIR>`
- Report path: `audit/<NN>_*.md`
- Next cycle recommendation: `<Option + 1-sentence reason>`
- AWAITING my "NEXT"
