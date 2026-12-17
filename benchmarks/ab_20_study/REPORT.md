# monaa-guard v0.3.2 — 20-Task Multi-Turn A/B Invoice & Diagnostic Parity Study

## Executive Summary

- **Corpus:** 20 distinct multi-turn OSS engineering & frontier-research tasks across 5 categories (60 total turns; real `Cargo.lock` graphs, `git log -p` unified diffs, `rustc`/CI logs, npm/pnpm lockfiles, and HTML/OpenAPI/K8s payloads)
- **Tokenizer:** `tiktoken (o200k_base)`
- **Diagnostic Invariant Parity:** 20/20 raw -> 20/20 guarded (`100%` survival of compiler error codes, `file:line` anchors, CVEs, and JSON keys; `0` turn inflations)
- **Total Direct Input Tokens:** `243,006` raw -> `33,048` guarded (**-86.4%**, `209,958` tokens saved)
- **Total Unthrottled Output Tokens:** `5,266` (held strictly equal across A and B arms)

## Side-by-Side Invoice Ledgers (Standard Uncached vs. Prompt-Cache-Aware)

| Billing Model | Rate Assumptions | Raw Total USD | Guarded Total USD | USD Saved | Invoice Cut |
|---|---|---:|---:|---:|---:|
| **Standard Uncached (Single-Pass)** | `$3.00/1M` input, `$15.00/1M` unthrottled output (`0` schema overhead in hook/proxy mode) | `$0.808008` | `$0.178134` | `$0.629874` | -78.0% |
| **Multi-Turn Prompt-Cache-Aware** | `$0.30/1M` `cache_read` on cumulative replayed history (`286,042` -> `50,074` tok), `$3.75/1M` `cache_write` on non-final turns, `$3.00/1M` final input, `$15.00/1M` output | `$1.025063` | `$0.213520` | `$0.811543` | -79.2% |

### Methodology Disclaimers

- All token counts are exact `tiktoken` (`o200k_base`) encodings computed live over outputs of the compiled `monaa-guard mcp` (`monaa_compact_payload`) release binary.
- Standard Uncached Ledger bills direct input tokens at $3.00/1M and unthrottled assistant output tokens at $15.00/1M (Claude Sonnet baseline), with 0 extra MCP schema overhead in hook/proxy mode.
- Multi-Turn Prompt-Cache-Aware Ledger models cumulative O(N^2) conversation replay at Anthropic's $0.30/1M `cache_read` rate, non-final new turn prefixes at $3.75/1M `cache_write`, final-turn new input at $3.00/1M, and unthrottled output at $15.00/1M.
- Assistant output tokens are held strictly equal and unthrottled between raw and guarded arms; monaa-guard never truncates or throttles model output.

## Per-Category Breakdown

| Category | Tasks | Raw In Tok | Guard In Tok | Input Cut | Output Tok | Uncached Raw USD | Uncached Guard USD | Cached Raw USD | Cached Guard USD | Parity |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| `ci_and_container_logs` | 4 | 39,833 | 4,586 | -88.5% | 1,054 | $0.135309 | $0.029568 | $0.170247 | $0.033030 | 4/4 |
| `dependency_and_lockfiles` | 4 | 71,854 | 9,517 | -86.8% | 1,037 | $0.231117 | $0.044106 | $0.309296 | $0.055802 | 4/4 |
| `git_pr_and_diff_review` | 4 | 39,971 | 7,487 | -81.3% | 1,074 | $0.136023 | $0.038571 | $0.175365 | $0.048173 | 4/4 |
| `rust_compile_and_test` | 4 | 55,200 | 5,191 | -90.6% | 1,181 | $0.183315 | $0.033288 | $0.217348 | $0.036765 | 4/4 |
| `web_docs_and_json_api` | 4 | 36,148 | 6,267 | -82.7% | 920 | $0.122244 | $0.032601 | $0.152807 | $0.039750 | 4/4 |

## Per-Task Ledger (20/20 Live-Verified)

| # | Task ID | Category | Turns | Min zlib Ratio | Raw In Tok | Guard In Tok | Input Cut | Output Tok | Uncached USD (Raw -> Guard) | Cached USD (Raw -> Guard) | Invariants | Status |
|---:|---|---|---:|---:|---:|---:|---:|---:|---|---|---:|---|
| 1 | `task_01` | `rust_compile_and_test` | 3 | 0.260 | 13,727 | 1,284 | -90.6% | 317 | $0.045936 -> $0.008607 | $0.058602 -> $0.010043 | 3/3 | PASS |
| 2 | `task_02` | `rust_compile_and_test` | 3 | 0.260 | 13,818 | 1,287 | -90.7% | 322 | $0.046284 -> $0.008691 | $0.050492 -> $0.009021 | 3/3 | PASS |
| 3 | `task_03` | `rust_compile_and_test` | 3 | 0.258 | 13,887 | 1,296 | -90.7% | 276 | $0.045801 -> $0.008028 | $0.058612 -> $0.009446 | 3/3 | PASS |
| 4 | `task_04` | `rust_compile_and_test` | 3 | 0.261 | 13,768 | 1,324 | -90.4% | 266 | $0.045294 -> $0.007962 | $0.049642 -> $0.008255 | 3/3 | PASS |
| 5 | `task_05` | `git_pr_and_diff_review` | 3 | 0.211 | 8,853 | 2,859 | -67.7% | 259 | $0.030444 -> $0.012462 | $0.039017 -> $0.015813 | 3/3 | PASS |
| 6 | `task_06` | `git_pr_and_diff_review` | 3 | 0.189 | 10,870 | 2,091 | -80.8% | 256 | $0.036450 -> $0.010113 | $0.047104 -> $0.012939 | 3/3 | PASS |
| 7 | `task_07` | `git_pr_and_diff_review` | 3 | 0.220 | 8,101 | 2,011 | -75.2% | 266 | $0.028293 -> $0.010023 | $0.035985 -> $0.012721 | 3/3 | PASS |
| 8 | `task_08` | `git_pr_and_diff_review` | 3 | 0.194 | 12,147 | 526 | -95.7% | 293 | $0.040836 -> $0.005973 | $0.053259 -> $0.006700 | 3/3 | PASS |
| 9 | `task_09` | `ci_and_container_logs` | 3 | 0.182 | 16,099 | 1,299 | -91.9% | 263 | $0.052242 -> $0.007842 | $0.068031 -> $0.009262 | 3/3 | PASS |
| 10 | `task_10` | `ci_and_container_logs` | 3 | 0.184 | 5,685 | 842 | -85.2% | 280 | $0.021255 -> $0.006726 | $0.027657 -> $0.006962 | 3/3 | PASS |
| 11 | `task_11` | `ci_and_container_logs` | 3 | 0.158 | 9,137 | 1,918 | -79.0% | 269 | $0.031446 -> $0.009789 | $0.037840 -> $0.011364 | 3/3 | PASS |
| 12 | `task_12` | `ci_and_container_logs` | 3 | 0.187 | 8,912 | 527 | -94.1% | 242 | $0.030366 -> $0.005211 | $0.036719 -> $0.005442 | 3/3 | PASS |
| 13 | `task_13` | `dependency_and_lockfiles` | 3 | 0.260 | 13,817 | 1,236 | -91.1% | 302 | $0.045981 -> $0.008238 | $0.061276 -> $0.009893 | 3/3 | PASS |
| 14 | `task_14` | `dependency_and_lockfiles` | 3 | 0.223 | 20,689 | 3,427 | -83.4% | 239 | $0.065652 -> $0.013866 | $0.087882 -> $0.017955 | 3/3 | PASS |
| 15 | `task_15` | `dependency_and_lockfiles` | 3 | 0.191 | 23,572 | 3,611 | -84.7% | 244 | $0.074376 -> $0.014493 | $0.099620 -> $0.018787 | 3/3 | PASS |
| 16 | `task_16` | `dependency_and_lockfiles` | 3 | 0.259 | 13,776 | 1,243 | -91.0% | 252 | $0.045108 -> $0.007509 | $0.060518 -> $0.009167 | 3/3 | PASS |
| 17 | `task_17` | `web_docs_and_json_api` | 3 | 0.183 | 8,372 | 1,128 | -86.5% | 230 | $0.028566 -> $0.006834 | $0.035802 -> $0.008348 | 3/3 | PASS |
| 18 | `task_18` | `web_docs_and_json_api` | 3 | 0.174 | 9,267 | 2,893 | -68.8% | 224 | $0.031161 -> $0.012039 | $0.040067 -> $0.015219 | 3/3 | PASS |
| 19 | `task_19` | `web_docs_and_json_api` | 3 | 0.106 | 8,759 | 557 | -93.6% | 223 | $0.029622 -> $0.005016 | $0.037222 -> $0.005746 | 3/3 | PASS |
| 20 | `task_20` | `web_docs_and_json_api` | 3 | 0.117 | 9,750 | 1,689 | -82.7% | 243 | $0.032895 -> $0.008712 | $0.039716 -> $0.010437 | 3/3 | PASS |

## Reproducibility

- **Git HEAD:** `ceceb709625943e5507c8ad96fa9989a1ab183d7`
- **Binary SHA-256:** `97994d395cadd0a7943d181936f40d23171c5bb1664f7a4363c550c9dd590164`
- **Reproduce Command:**
```bash
CARGO_TARGET_DIR=/tmp/monaa_v032_s2b cargo build --release --locked -j 2 -p monaa-guard --bin monaa-guard
python3 benchmarks/ab_20_study/run_ab_study.py --bin /tmp/monaa_v032_s2b/release/monaa-guard
CARGO_TARGET_DIR=/tmp/monaa_v032_s2b bash scripts/rlvr/gate11_v032_ab20_study.sh
CARGO_TARGET_DIR=/tmp/monaa_v032_s2b bash scripts/rlvr/gate12_v032_authentic_corpus.sh
```
