# MONAA-guard v0.3.2 Paired 15-Task Closed-Loop Agent Evaluation

Paired (`Raw Baseline` vs. `monaa-guard` Guarded) `mini-swe-agent`-style linear bash evaluation across **15 real executable multi-file repositories** (5 Python `unittest`, 5 Node.js `node --test`, 5 Rust `rustc --test`). Every repository deterministically **fails** its held-out suite pre-patch and **passes** in milliseconds after applying `solution.patch`, while every bash observation replays live through `monaa-guard mcp` (`monaa_compact_payload` + 3-Zone BM25F + `monaa_recover_lines` billing).

## Headline Results

| Metric | Raw Arm | Guarded Arm (`monaa-guard`) | Delta / Outcome |
|---|---:|---:|---|
| Held-out unit-test `pass@1` | 15/15 (100%) | 15/15 (100%) | Parity maintained (`0` regressions) |
| Cumulative Effective Tokens (`ET = 1.0*I_new + 0.1*C_prefix + 4.0*O`) | 1,004,186.9 | 121,909.3 | **-87.9% ET** |
| Prompt-Cache-Aware Cumulative Invoice (`$3.00`/`$0.30`/`$15.00` per 1M) | $3.0341 | $0.3857 | **-87.3% USD** |
| `monaa_recover_lines` recovery rate (`3/105` turns) | — | **2.86%** | Tight-budget fault rate `< 8.0%` |
| `32,000`-token `/compact` context stalls | 13/15 | **0/15** | Stalls eliminated |

## By Runtime Language

| Language | Tasks | Raw ET | Guarded ET | ET Cut | Raw 32K Stalls | Guarded 32K Stalls |
|---|---:|---:|---:|---:|---:|---:|
| `python` | 5 | 294,226.9 | 41,668.6 | -85.8% | 4 | 0 |
| `node` | 5 | 425,325.7 | 41,598.9 | -90.2% | 5 | 0 |
| `rust` | 5 | 284,634.3 | 38,641.8 | -86.4% | 4 | 0 |

## Per-Task Verification Ledger

| Task | Lang | Turns | Pre/Post Exit | Raw ET | Guarded ET | ET Cut | Recoveries | Final Hist (Raw -> Guard) | 32K Stall |
|---|---|---:|---:|---:|---:|---:|---:|---:|---:|
| `task_01` (`py_gf256_rs_poly`) | python | 7 | `1` -> `0` | 38,933.8 | 10,392.7 | -73.31% | 0 | 28,908 -> 6,870 | no -> no |
| `task_02` (`py_yaml_indent`) | python | 7 | `1` -> `0` | 55,577.4 | 8,438.3 | -84.82% | 0 | 42,145 -> 5,704 | YES -> no |
| `task_03` (`py_lru_evict`) | python | 7 | `1` -> `0` | 90,600.6 | 8,319.2 | -90.82% | 1 | 69,073 -> 5,308 | YES -> no |
| `task_04` (`py_diff_hunk`) | python | 7 | `1` -> `0` | 55,274.7 | 7,520.0 | -86.4% | 0 | 41,854 -> 4,846 | YES -> no |
| `task_05` (`py_cron_matcher`) | python | 7 | `1` -> `0` | 53,840.4 | 6,998.4 | -87.0% | 0 | 39,354 -> 4,564 | YES -> no |
| `task_06` (`js_jsonc_strip`) | node | 7 | `1` -> `0` | 105,473.5 | 8,638.8 | -91.81% | 0 | 80,287 -> 5,770 | YES -> no |
| `task_07` (`js_http_chunked`) | node | 7 | `1` -> `0` | 104,060.4 | 8,931.7 | -91.42% | 0 | 79,498 -> 5,845 | YES -> no |
| `task_08` (`js_semver_range`) | node | 7 | `1` -> `0` | 104,960.6 | 9,414.8 | -91.03% | 0 | 75,716 -> 6,324 | YES -> no |
| `task_09` (`js_csv_rfc4180`) | node | 7 | `1` -> `0` | 61,910.1 | 7,974.5 | -87.12% | 1 | 46,127 -> 4,933 | YES -> no |
| `task_10` (`js_ansi_clean`) | node | 7 | `1` -> `0` | 48,921.1 | 6,639.1 | -86.43% | 0 | 36,369 -> 4,089 | YES -> no |
| `task_11` (`rs_window_agg`) | rust | 7 | `101` -> `0` | 45,221.3 | 7,460.5 | -83.5% | 0 | 33,135 -> 4,687 | YES -> no |
| `task_12` (`rs_nat64_cidr`) | rust | 7 | `101` -> `0` | 64,200.5 | 9,954.7 | -84.49% | 1 | 48,447 -> 6,090 | YES -> no |
| `task_13` (`rs_bm25f_idf`) | rust | 7 | `101` -> `0` | 24,736.9 | 6,972.9 | -71.81% | 0 | 18,005 -> 4,247 | no -> no |
| `task_14` (`rs_token_bucket`) | rust | 7 | `101` -> `0` | 96,603.3 | 6,814.7 | -92.95% | 0 | 73,026 -> 4,411 | YES -> no |
| `task_15` (`rs_path_sandbox`) | rust | 7 | `101` -> `0` | 53,872.3 | 7,439.0 | -86.19% | 0 | 40,606 -> 4,689 | YES -> no |

## Reproduce & Live-Agent Hook

```bash
# Deterministic paired evaluation (re-runs pre/post unit tests + live monaa-guard mcp):
python3 benchmarks/closed_loop_15/run_closed_loop_15.py

# Optional live mini-swe-agent run wrapped through monaa-guard loopback proxy:
python3 benchmarks/closed_loop_15/run_closed_loop_15.py --live-agent --agent-cmd mini-swe-agent
```

> **Disclosure:** `Assistant` reasoning outputs remain 100% unthrottled (`4.0x` ET weight) across both arms. On tight `token_budget` turns where a secondary line is omitted, `monaa_recover_lines` adds a real recovery turn penalty (`0.1 * C_prefix + 1.0 * rec_slice + 4.0 * 45`) directly into `guarded_effective_tokens`.
