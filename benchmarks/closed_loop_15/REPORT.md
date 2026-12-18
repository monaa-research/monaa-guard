# MONAA-guard v0.3.2 Paired 15-Task Closed-Loop Agent Evaluation

Paired (`Raw Baseline` vs. `monaa-guard` Guarded) `mini-swe-agent`-style linear bash evaluation across **15 real executable multi-file repositories** (5 Python `unittest`, 5 Node.js `node --test`, 5 Rust `rustc --test`). Every repository deterministically **fails** its held-out suite pre-patch and **passes** in milliseconds after applying `solution.patch`, while every bash observation replays live through `monaa-guard mcp` (`monaa_compact_payload` + 3-Zone BM25F + `monaa_recover_lines` billing).

## Headline Results

| Metric | Raw Arm | Guarded Arm (`monaa-guard`) | Delta / Outcome |
|---|---:|---:|---|
| Held-out unit-test `pass@1` | 15/15 (100%) | 15/15 (100%) | Parity maintained (`0` regressions) |
| Cumulative Effective Tokens (`ET = 1.0*I_new + 0.1*C_prefix + 4.0*O`) | 1,004,651.0 | 114,267.8 | **-88.6% ET** |
| Prompt-Cache-Aware Cumulative Invoice (`$3.00`/`$0.30`/`$15.00` per 1M) | $3.0355 | $0.3627 | **-88.1% USD** |
| `monaa_recover_lines` recovery rate (`3/105` turns) | — | **2.86%** | Tight-budget fault rate `< 8.0%` |
| `32,000`-token `/compact` context stalls | 13/15 | **0/15** | Stalls eliminated |

## By Runtime Language

| Language | Tasks | Raw ET | Guarded ET | ET Cut | Raw 32K Stalls | Guarded 32K Stalls |
|---|---:|---:|---:|---:|---:|---:|
| `python` | 5 | 294,028.4 | 39,006.7 | -86.7% | 4 | 0 |
| `node` | 5 | 425,622.9 | 40,292.8 | -90.5% | 5 | 0 |
| `rust` | 5 | 284,999.7 | 34,968.3 | -87.7% | 4 | 0 |

## Per-Task Verification Ledger

| Task | Lang | Turns | Pre/Post Exit | Raw ET | Guarded ET | ET Cut | Recoveries | Final Hist (Raw -> Guard) | 32K Stall |
|---|---|---:|---:|---:|---:|---:|---:|---:|---:|
| `task_01` (`py_gf256_rs_poly`) | python | 7 | `1` -> `0` | 38,957.2 | 10,169.7 | -73.9% | 0 | 28,924 -> 6,771 | no -> no |
| `task_02` (`py_yaml_indent`) | python | 7 | `1` -> `0` | 55,430.4 | 6,127.8 | -88.95% | 0 | 42,040 -> 3,997 | YES -> no |
| `task_03` (`py_lru_evict`) | python | 7 | `1` -> `0` | 90,600.6 | 7,966.8 | -91.21% | 1 | 69,073 -> 5,027 | YES -> no |
| `task_04` (`py_diff_hunk`) | python | 7 | `1` -> `0` | 55,319.4 | 8,444.1 | -84.74% | 0 | 41,887 -> 5,534 | YES -> no |
| `task_05` (`py_cron_matcher`) | python | 7 | `1` -> `0` | 53,720.8 | 6,298.3 | -88.28% | 0 | 39,262 -> 4,073 | YES -> no |
| `task_06` (`js_jsonc_strip`) | node | 7 | `1` -> `0` | 105,703.7 | 8,461.4 | -92.0% | 0 | 80,453 -> 5,574 | YES -> no |
| `task_07` (`js_http_chunked`) | node | 7 | `1` -> `0` | 104,052.4 | 9,504.7 | -90.87% | 0 | 79,493 -> 6,352 | YES -> no |
| `task_08` (`js_semver_range`) | node | 7 | `1` -> `0` | 104,963.8 | 9,075.6 | -91.35% | 0 | 75,718 -> 6,092 | YES -> no |
| `task_09` (`js_csv_rfc4180`) | node | 7 | `1` -> `0` | 62,134.1 | 7,279.0 | -88.29% | 1 | 46,314 -> 4,370 | YES -> no |
| `task_10` (`js_ansi_clean`) | node | 7 | `1` -> `0` | 48,768.9 | 5,972.1 | -87.75% | 0 | 36,260 -> 3,638 | YES -> no |
| `task_11` (`rs_window_agg`) | rust | 7 | `101` -> `0` | 45,221.3 | 6,751.3 | -85.07% | 0 | 33,135 -> 4,210 | YES -> no |
| `task_12` (`rs_nat64_cidr`) | rust | 7 | `101` -> `0` | 64,200.5 | 10,001.9 | -84.42% | 1 | 48,447 -> 6,136 | YES -> no |
| `task_13` (`rs_bm25f_idf`) | rust | 7 | `101` -> `0` | 25,102.3 | 6,513.8 | -74.05% | 0 | 18,266 -> 3,909 | no -> no |
| `task_14` (`rs_token_bucket`) | rust | 7 | `101` -> `0` | 96,603.3 | 5,732.4 | -94.07% | 0 | 73,026 -> 3,547 | YES -> no |
| `task_15` (`rs_path_sandbox`) | rust | 7 | `101` -> `0` | 53,872.3 | 5,968.9 | -88.92% | 0 | 40,606 -> 3,559 | YES -> no |

## Reproduce & Live-Agent Hook

```bash
# Deterministic paired evaluation (re-runs pre/post unit tests + live monaa-guard mcp):
python3 benchmarks/closed_loop_15/run_closed_loop_15.py

# Optional live mini-swe-agent run wrapped through monaa-guard loopback proxy:
python3 benchmarks/closed_loop_15/run_closed_loop_15.py --live-agent --agent-cmd mini-swe-agent
```

> **Disclosure:** `Assistant` reasoning outputs remain 100% unthrottled (`4.0x` ET weight) across both arms. On tight `token_budget` turns where a secondary line is omitted, `monaa_recover_lines` adds a real recovery turn penalty (`0.1 * C_prefix + 1.0 * rec_slice + 4.0 * 45`) directly into `guarded_effective_tokens`.
