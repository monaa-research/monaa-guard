# monaa-guard v0.3.2 — 20-Task Multi-Turn A/B Invoice & Diagnostic Parity Study

## Executive Summary

- **Corpus:** 20 distinct multi-turn OSS engineering & frontier-research tasks across 5 categories (60 total turns)
- **Tokenizer:** `tiktoken (o200k_base)`
- **Pricing Baseline:** Anthropic Sonnet standard ($3.00/1M input, $15.00/1M unthrottled output; 0 extra MCP schema overhead in hook/proxy mode)
- **Diagnostic Invariant Parity:** 20/20 raw -> 20/20 guarded (`100%` survival of compiler error codes, `file:line` anchors, CVEs, and JSON keys; `0` turn inflations)
- **Total Input Tokens:** `315,195` raw -> `64,114` guarded (**-79.7%**, `251,081` tokens saved)
- **Total Unthrottled Output Tokens:** `1,930` (held strictly equal across A and B arms)
- **Total API Invoice:** `$0.974535` raw -> `$0.221292` guarded (**$0.753243** saved)

## Per-Category Breakdown

| Category | Tasks | Raw Input Tok | Guarded Input Tok | Input Cut | Output Tok (Unthrottled) | Raw USD | Guarded USD | Parity |
|---|---:|---:|---:|---:|---:|---:|---:|---:|
| `ci_and_container_logs` | 4 | 64,302 | 7,175 | -88.8% | 396 | $0.198846 | $0.027465 | 4/4 |
| `dependency_and_lockfiles` | 4 | 81,118 | 29,766 | -63.3% | 401 | $0.249369 | $0.095313 | 4/4 |
| `git_pr_and_diff_review` | 4 | 46,031 | 9,246 | -79.9% | 384 | $0.143853 | $0.033498 | 4/4 |
| `rust_compile_and_test` | 4 | 64,841 | 8,631 | -86.7% | 436 | $0.201063 | $0.032433 | 4/4 |
| `web_docs_and_json_api` | 4 | 58,903 | 9,296 | -84.2% | 313 | $0.181404 | $0.032583 | 4/4 |

## Per-Task Ledger (20/20 Live-Verified)

| # | Task ID | Category | Turns | Raw Input Tok | Guarded Input Tok | Input Cut | Output Tok | Raw USD | Guarded USD | Invariants | Status |
|---:|---|---|---:|---:|---:|---:|---:|---:|---:|---:|---|
| 1 | `task_01` | `rust_compile_and_test` | 3 | 17,244 | 2,864 | -83.4% | 140 | $0.053832 | $0.010692 | 3/3 | PASS |
| 2 | `task_02` | `rust_compile_and_test` | 3 | 9,523 | 232 | -97.6% | 90 | $0.029919 | $0.002046 | 3/3 | PASS |
| 3 | `task_03` | `rust_compile_and_test` | 3 | 20,423 | 2,766 | -86.5% | 102 | $0.062799 | $0.009828 | 3/3 | PASS |
| 4 | `task_04` | `rust_compile_and_test` | 3 | 17,651 | 2,769 | -84.3% | 104 | $0.054513 | $0.009867 | 3/3 | PASS |
| 5 | `task_05` | `git_pr_and_diff_review` | 3 | 8,598 | 3,095 | -64.0% | 105 | $0.027369 | $0.010860 | 3/3 | PASS |
| 6 | `task_06` | `git_pr_and_diff_review` | 3 | 14,869 | 2,050 | -86.2% | 105 | $0.046182 | $0.007725 | 3/3 | PASS |
| 7 | `task_07` | `git_pr_and_diff_review` | 3 | 7,884 | 1,986 | -74.8% | 81 | $0.024867 | $0.007173 | 3/3 | PASS |
| 8 | `task_08` | `git_pr_and_diff_review` | 3 | 14,680 | 2,115 | -85.6% | 93 | $0.045435 | $0.007740 | 3/3 | PASS |
| 9 | `task_09` | `ci_and_container_logs` | 3 | 24,156 | 2,548 | -89.5% | 110 | $0.074118 | $0.009294 | 3/3 | PASS |
| 10 | `task_10` | `ci_and_container_logs` | 3 | 12,969 | 675 | -94.8% | 96 | $0.040347 | $0.003465 | 3/3 | PASS |
| 11 | `task_11` | `ci_and_container_logs` | 3 | 13,496 | 3,260 | -75.8% | 105 | $0.042063 | $0.011355 | 3/3 | PASS |
| 12 | `task_12` | `ci_and_container_logs` | 3 | 13,681 | 692 | -94.9% | 85 | $0.042318 | $0.003351 | 3/3 | PASS |
| 13 | `task_13` | `dependency_and_lockfiles` | 3 | 20,976 | 2,989 | -85.8% | 116 | $0.064668 | $0.010707 | 3/3 | PASS |
| 14 | `task_14` | `dependency_and_lockfiles` | 3 | 17,275 | 6,407 | -62.9% | 93 | $0.053220 | $0.020616 | 3/3 | PASS |
| 15 | `task_15` | `dependency_and_lockfiles` | 3 | 25,641 | 17,496 | -31.8% | 102 | $0.078453 | $0.054018 | 3/3 | PASS |
| 16 | `task_16` | `dependency_and_lockfiles` | 3 | 17,226 | 2,874 | -83.3% | 90 | $0.053028 | $0.009972 | 3/3 | PASS |
| 17 | `task_17` | `web_docs_and_json_api` | 3 | 15,316 | 2,615 | -82.9% | 90 | $0.047298 | $0.009195 | 3/3 | PASS |
| 18 | `task_18` | `web_docs_and_json_api` | 3 | 15,009 | 2,891 | -80.7% | 68 | $0.046047 | $0.009693 | 3/3 | PASS |
| 19 | `task_19` | `web_docs_and_json_api` | 3 | 15,114 | 446 | -97.0% | 83 | $0.046587 | $0.002583 | 3/3 | PASS |
| 20 | `task_20` | `web_docs_and_json_api` | 3 | 13,464 | 3,344 | -75.2% | 72 | $0.041472 | $0.011112 | 3/3 | PASS |

## Reproducibility

- **Git HEAD:** `ce12e11366a37272add366ac97cd359b37e24b5f`
- **Binary SHA-256:** `929089c169613c7f52e57de16f3b5757e97f6623436224301685dcbbdb7bfc82`
- **Reproduce Command:**
```bash
CARGO_TARGET_DIR=/tmp/monaa_v032_s2 cargo build --release --locked -j 2 -p monaa-guard --bin monaa-guard
python3 benchmarks/ab_20_study/run_ab_study.py --bin /tmp/monaa_v032_s2/release/monaa-guard
CARGO_TARGET_DIR=/tmp/monaa_v032_s2 bash scripts/rlvr/gate11_v032_ab20_study.sh
```
