# monaa-guard v0.3.2 — 20-Task Multi-Turn A/B Invoice & Diagnostic Parity Study

## Executive Summary

- **Corpus:** 20 distinct multi-turn OSS engineering & research tasks across 5 categories (60 total turns of 100%-verbatim disk & CLI artifacts: `monaa-guard/Cargo.lock`, `monaa-mayo-cinema/package-lock.json` & `.package-lock.json` SHA-512 graphs, `git show` diffs, Cargo/tsc compiler & test logs, and production HTML/JSON-RPC payloads)
- **Tokenizer:** `tiktoken (o200k_base)`
- **Diagnostic Invariant Parity:** 20/20 raw -> 20/20 guarded (`100%` survival of compiler error codes, `file:line` anchors, CVEs, and JSON keys; `0` turn inflations)
- **Total Direct Input Tokens:** `780,241` raw -> `240,482` guarded (**-69.2%**, `539,759` tokens saved)
- **Total Unthrottled Output Tokens:** `5,300` (held strictly equal across A and B arms)

## Side-by-Side Invoice Ledgers (Standard Uncached vs. Prompt-Cache-Aware)

| Billing Model | Rate Assumptions | Raw Total USD | Guarded Total USD | USD Saved | Invoice Cut |
|---|---|---:|---:|---:|---:|
| **Standard Uncached (Single-Pass)** | `$3.00/1M` input, `$15.00/1M` unthrottled output (`0` schema overhead in hook/proxy mode) | `$2.420223` | `$0.800946` | `$1.619277` | -66.9% |
| **Multi-Turn Prompt-Cache-Aware** | `$0.30/1M` `cache_read` on cumulative replayed history (`792,222` -> `217,887` tok), `$3.75/1M` `cache_write` on non-final turns, `$3.00/1M` final input, `$15.00/1M` output | `$3.104242` | `$0.981497` | `$2.122745` | -68.4% |

### Methodology Disclaimers

- All token counts are exact `tiktoken` (`o200k_base`) encodings computed live over outputs of the compiled `monaa-guard mcp` (`monaa_compact_payload`) release binary.
- Standard Uncached Ledger bills direct input tokens at $3.00/1M and unthrottled assistant output tokens at $15.00/1M (Claude Sonnet baseline), with 0 extra MCP schema overhead in hook/proxy mode.
- Multi-Turn Prompt-Cache-Aware Ledger models cumulative O(N^2) conversation replay at Anthropic's $0.30/1M `cache_read` rate, non-final new turn prefixes at $3.75/1M `cache_write`, final-turn new input at $3.00/1M, and unthrottled output at $15.00/1M.
- Assistant output tokens are held strictly equal and unthrottled between raw and guarded arms; monaa-guard never truncates or throttles model output.

## Per-Category Breakdown

| Category | Tasks | Raw In Tok | Guard In Tok | Input Cut | Output Tok | Uncached Raw USD | Uncached Guard USD | Cached Raw USD | Cached Guard USD | Parity |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| `ci_and_container_logs` | 4 | 60,766 | 40,289 | -33.7% | 908 | $0.195918 | $0.134487 | $0.250645 | $0.163140 | 4/4 |
| `dependency_and_lockfiles` | 4 | 430,117 | 107,252 | -75.1% | 918 | $1.304121 | $0.335526 | $1.687529 | $0.409657 | 4/4 |
| `git_pr_and_diff_review` | 4 | 107,707 | 31,817 | -70.5% | 1,311 | $0.342786 | $0.115116 | $0.425489 | $0.137712 | 4/4 |
| `rust_compile_and_test` | 4 | 84,820 | 24,667 | -70.9% | 1,213 | $0.272655 | $0.092196 | $0.347918 | $0.114136 | 4/4 |
| `web_docs_and_json_api` | 4 | 96,831 | 36,457 | -62.3% | 950 | $0.304743 | $0.123621 | $0.392661 | $0.156852 | 4/4 |

## Per-Task Ledger (20/20 Live-Verified)

| # | Task ID | Category | Turns | Min zlib Ratio | Raw In Tok | Guard In Tok | Input Cut | Output Tok | Uncached USD (Raw -> Guard) | Cached USD (Raw -> Guard) | Invariants | Status |
|---:|---|---|---:|---:|---:|---:|---:|---:|---|---|---:|---|
| 1 | `task_01` | `rust_compile_and_test` | 3 | 0.215 | 20,687 | 5,991 | -71.0% | 326 | $0.066951 -> $0.022863 | $0.085514 -> $0.027672 | 3/3 | PASS |
| 2 | `task_02` | `rust_compile_and_test` | 3 | 0.189 | 26,415 | 7,092 | -73.2% | 348 | $0.084465 -> $0.026496 | $0.105985 -> $0.032094 | 3/3 | PASS |
| 3 | `task_03` | `rust_compile_and_test` | 3 | 0.202 | 17,053 | 5,307 | -68.9% | 251 | $0.054924 -> $0.019686 | $0.071830 -> $0.026172 | 3/3 | PASS |
| 4 | `task_04` | `rust_compile_and_test` | 3 | 0.155 | 20,665 | 6,277 | -69.6% | 288 | $0.066315 -> $0.023151 | $0.084589 -> $0.028198 | 3/3 | PASS |
| 5 | `task_05` | `git_pr_and_diff_review` | 3 | 0.205 | 27,655 | 5,366 | -80.6% | 385 | $0.088740 -> $0.021873 | $0.110417 -> $0.024881 | 3/3 | PASS |
| 6 | `task_06` | `git_pr_and_diff_review` | 3 | 0.240 | 28,493 | 7,600 | -73.3% | 371 | $0.091044 -> $0.028365 | $0.113798 -> $0.036783 | 3/3 | PASS |
| 7 | `task_07` | `git_pr_and_diff_review` | 3 | 0.251 | 25,274 | 9,385 | -62.9% | 310 | $0.080472 -> $0.032805 | $0.099362 -> $0.038917 | 3/3 | PASS |
| 8 | `task_08` | `git_pr_and_diff_review` | 3 | 0.290 | 26,285 | 9,466 | -64.0% | 245 | $0.082530 -> $0.032073 | $0.101912 -> $0.037131 | 3/3 | PASS |
| 9 | `task_09` | `ci_and_container_logs` | 3 | 0.231 | 7,817 | 1,598 | -79.6% | 236 | $0.026991 -> $0.008334 | $0.034644 -> $0.008538 | 3/3 | PASS |
| 10 | `task_10` | `ci_and_container_logs` | 3 | 0.270 | 10,994 | 10,914 | -0.7% | 242 | $0.036612 -> $0.036372 | $0.048624 -> $0.048276 | 3/3 | PASS |
| 11 | `task_11` | `ci_and_container_logs` | 3 | 0.078 | 30,271 | 16,097 | -46.8% | 206 | $0.093903 -> $0.051381 | $0.123627 -> $0.062593 | 3/3 | PASS |
| 12 | `task_12` | `ci_and_container_logs` | 3 | 0.186 | 11,684 | 11,680 | -0.0% | 224 | $0.038412 -> $0.038400 | $0.043750 -> $0.043733 | 3/3 | PASS |
| 13 | `task_13` | `dependency_and_lockfiles` | 3 | 0.268 | 15,410 | 5,447 | -64.7% | 205 | $0.049305 -> $0.019416 | $0.061725 -> $0.023875 | 3/3 | PASS |
| 14 | `task_14` | `dependency_and_lockfiles` | 3 | 0.085 | 243,385 | 20,557 | -91.6% | 229 | $0.733590 -> $0.065106 | $0.977655 -> $0.074652 | 3/3 | PASS |
| 15 | `task_15` | `dependency_and_lockfiles` | 3 | 0.197 | 93,852 | 43,528 | -53.6% | 219 | $0.284841 -> $0.133869 | $0.331034 -> $0.155718 | 3/3 | PASS |
| 16 | `task_16` | `dependency_and_lockfiles` | 3 | 0.099 | 77,470 | 37,720 | -51.3% | 265 | $0.236385 -> $0.117135 | $0.317115 -> $0.155412 | 3/3 | PASS |
| 17 | `task_17` | `web_docs_and_json_api` | 3 | 0.233 | 48,291 | 15,304 | -68.3% | 254 | $0.148683 -> $0.049722 | $0.188929 -> $0.065438 | 3/3 | PASS |
| 18 | `task_18` | `web_docs_and_json_api` | 3 | 0.129 | 9,532 | 3,438 | -63.9% | 260 | $0.032496 -> $0.014214 | $0.042963 -> $0.017377 | 3/3 | PASS |
| 19 | `task_19` | `web_docs_and_json_api` | 3 | 0.263 | 20,519 | 8,391 | -59.1% | 231 | $0.065022 -> $0.028638 | $0.087162 -> $0.035417 | 3/3 | PASS |
| 20 | `task_20` | `web_docs_and_json_api` | 3 | 0.275 | 18,489 | 9,324 | -49.6% | 205 | $0.058542 -> $0.031047 | $0.073607 -> $0.038620 | 3/3 | PASS |

## Reproducibility

- **Git HEAD:** `567d6b40954af9d5326b87a85331d37ec7c6a0ec`
- **Binary SHA-256:** `e6ca13bd8ada4fd2460374be0b12bf8fd8237c78ec108e0005113b7eeefbcc9d`
- **Reproduce Command:**
```bash
CARGO_TARGET_DIR=/tmp/monaa_v032_s2b cargo build --release --locked -j 2 -p monaa-guard --bin monaa-guard
python3 benchmarks/ab_20_study/run_ab_study.py --bin /tmp/monaa_v032_s2b/release/monaa-guard
CARGO_TARGET_DIR=/tmp/monaa_v032_s2b bash scripts/rlvr/gate11_v032_ab20_study.sh
CARGO_TARGET_DIR=/tmp/monaa_v032_s2b bash scripts/rlvr/gate12_v032_authentic_corpus.sh
```
