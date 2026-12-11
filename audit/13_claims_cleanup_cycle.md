# Cycle 13: Code-Embedded Claims Cleanup

**Naming Invariant:** Always spell `RLVR` (`rlvr`); never transpose `L` and `V`.  
**Baseline `HEAD`:** `41d172ef99f7813b84828d84cf5994649b0b4b0b` (`main`)  
**Evidence Directory:** `/tmp/monaa-claims-cycle-20261210T151535Z`  
**Audit Backup:** `/tmp/monaa-claims-cycle-20261210T151535Z/audit-backup` (`5` files: `audit/08..12` backed up at Gate 0 before edits)

---

## 1. Starting Git State and Preservation Proof

- **Repository:** `/Users/aniruddharoy/Desktop/monaa-guard`
- **Starting / Ending `HEAD`:** `41d172ef99f7813b84828d84cf5994649b0b4b0b` / `41d172ef99f7813b84828d84cf5994649b0b4b0b` (`main`, uncommitted)
- **`git status --short` (`24` entries preserved across verification, identical before and after full suite):**
  - Modified (`17`): `AGENTS.md`, `CLAUDE.md`, `README.md`, `crates/monaa-guard/src/bin/monaa_bench.rs`, `crates/monaa-guard/src/compactor.rs`, `crates/monaa-guard/src/hook.rs`, `crates/monaa-guard/src/init.rs`, `crates/monaa-guard/src/main.rs`, `crates/monaa-guard/src/mcp.rs`, `crates/monaa-guard/src/policy.rs`, `crates/monaa-guard/src/recovery.rs`, `crates/monaa-guard/tests/guard_tdd.rs`, `crates/monaa-guard/tests/rlvr_output_quality_gate.rs`, `crates/monaa-guard/tests/rlvr_tdqs_gate.rs`, `crates/monaa-guard/tests/schema_pin_tdd.rs`, `install.ps1`, `install.sh`
  - Untracked (`7`): `.vscode/`, `audit/`, `benchmarks/claims/`, `crates/monaa-guard/tests/claims_bench_tdd.rs`, `crates/monaa-guard/tests/rlvr_engine_tdd.rs`, `crates/monaa-guard/tests/security_regressions.rs`, `scripts/`
  - Note: `.agents/` is excluded by `.gitignore:3` (`rlvr/`, `skills/monaa-rlvr/`, `rules/monaa-invariants.md`).
- **Pre-existing dirty file & SHA-256 preservation method:**
  - `scripts/rlvr/gate00_preserve.sh --evidence-dir "$EV" --cycle-id "cycle-13" --task-id "claims-cleanup" --scope "<6 files>" --json` snapshotted `HEAD`, `git status --short`, `git diff`, `git diff --cached`, `audit-backup/` (`5` files), and `50` baseline file SHA-256 digests into `$EV/initial-sha256.txt` prior to any edit (`gate00_preserve` exited `0`).
  - `crates/monaa-guard/src/{hook.rs,init.rs,policy.rs,recovery.rs,bin/monaa_bench.rs}`, all `5` untouched dirty test files, `README.md`, `AGENTS.md`, `CLAUDE.md`, and `audit/08..12` remained byte-identical (`gate07_scope`: `42` pre-existing dirty/untracked files outside scope unchanged; `0` integrity mismatches).

---

## 2. Cycle 12 Recommendation and Cycle 13 Scope

- **Exact Cycle 12 Recommendation ([`audit/12_rlvr_engine_cycle.md`](file:///Users/aniruddharoy/Desktop/monaa-guard/audit/12_rlvr_engine_cycle.md#L221-L235)):**
  > **Option A — Code-embedded claims cleanup:** Replace the `15` un-allowlisted retired literals (`76.4%`, `4.24x`, `6-9 us`, and unqualified `17.8x`) in `crates/monaa-guard/src/{mcp.rs,compactor.rs,main.rs}`, `crates/monaa-guard/tests/guard_tdd.rs`, `install.sh`, and `install.ps1` flagged by `scripts/rlvr/gate06_claims.sh` so the entire repository passes the claims ratchet cleanly.
- **Declared Cycle 13 Scope (`6` files):**
  1. `install.ps1` (`line 130` — installer text)
  2. `install.sh` (`line 190` — installer text)
  3. `crates/monaa-guard/src/compactor.rs` (`lines 2337, 2354, 2355, 2394, 2401` — user-facing receipt/reminder strings only; zero logic/compactor behavior modified)
  4. `crates/monaa-guard/src/main.rs` (`lines 256, 313` — CLI status strings only; zero logic modified)
  5. `crates/monaa-guard/src/mcp.rs` (`lines 2119, 2121, 2168, 2173, 2186` — `monaa_connect` response strings only; zero logic/schema/policy behavior modified)
  6. `crates/monaa-guard/tests/guard_tdd.rs` (`line 976` -> `976–978` formatted — test expectation updated to match `compactor.rs:2337`)
- **Production `src/**` scope clarification:** While `install.ps1` and `install.sh` are installer scripts and zero algorithmic, security-policy, or compactor logic changed in Cycle 13, the `3` edited Rust source files (`compactor.rs`, `main.rs`, `mcp.rs`) reside under `crates/monaa-guard/src/**` and were permanently updated for retired claim strings/card formatting only.
- **Pre-edit `gate06_claims.sh` Baseline (`$EV/gate06-before.json`, `exit 1`):** Confirmed **`15` un-allowlisted hits** (`89` files scanned, `9` allowlisted, `0` invalid allowlist entries) across the exact claim codes:
  - `C01_76_4_PCT` (`mcp.rs:2119, 2121, 2173, 2186`)
  - `C02_4_24_X` (`mcp.rs:2119, 2121, 2173, 2186`)
  - `C03_6_9_US` (`mcp.rs:2119, 2121, 2173, 2186`)
  - `C07_UNQUALIFIED_17_8X` (`install.ps1:130`, `install.sh:190`, `compactor.rs:2337, 2354, 2355, 2394, 2401`, `main.rs:256, 313`, `mcp.rs:2168`, `guard_tdd.rs:976`)

---

## 3. Risk Assessment

Derived strictly from `.agents/skills/monaa-rlvr/reference/risk-scoring.md` (`$EV/risk-assessment.txt`):

| Signal | Measured Value | Manual Score | `rlvr_run.sh` Score |
| :--- | :--- | ---: | ---: |
| `diff_lines` | `~34` changed lines across `15` target lines (`< 50`); `rlvr_run.sh` patch-diff heuristic counts `62` (`50–200`) | `0` | `1` |
| `files_touched` | `6` files (`> 5`) | `2` | `2` |
| `touches_critical` | Modifies `compactor.rs` and `mcp.rs` | `2` | `2` |
| `claim_strings_changed` | Modifies `install.ps1`, `install.sh`, and `mcp.rs` MCP strings | `2` | `2` |
| `test_count_delta` | `0` net tests added (`guard_tdd.rs:976` updated); `rlvr_run.sh` assigns `0` when `tests/` is in scope | `1` | `0` |
| **Total / Band** | **`7 / 10` (`high` band, `6–8`)** (`0 + 2 + 2 + 2 + 1 = 7`; `1 + 2 + 2 + 2 + 0 = 7`) | **`7`** | **`7`** |

- **Max `REFINE` iterations:** `7`
- **Human checkpoints:** Before `BUILD` and after `VERIFY`
- **Mandatory `high`-band gates:** `gate07_scope`, `gate01_fmt`, `gate02_clippy`, `gate03_test`, `gate04_bench`, `gate05_manifest`, `gate06_claims`, `./bench.sh`, `gate08_safety` (+ `gate09_counts` on this report).

---

## 4. Edit Plan and Applied Changes

| File Path | Line(s) | Claim Code(s) | Old Text | New Text (Exact Post-`cargo fmt`) | Reason for Replacement | Surface Type |
| :--- | :--- | :--- | :--- | :--- | :--- | :--- |
| `install.ps1` | `130` | `C07_UNQUALIFIED_17_8X` | `    Write-Host '  3. Start 7-day 17.8x cloud trial + MONAA Native AI Model Day-1 priority:'` | `    Write-Host '  3. Start 7-day M-PrefixLock Cloud KV-Prefix alignment trial (17.8x billing ratio ref) + MONAA Native AI Model Day-1 priority:'` | Qualifies `17.8x` under M-PrefixLock Cloud KV-Prefix billing ratio | Installer text |
| `install.sh` | `190` | `C07_UNQUALIFIED_17_8X` | `echo "  3. Start 7-day 17.8x cloud trial + MONAA Native AI Model Day-1 priority:"` | `echo "  3. Start 7-day M-PrefixLock Cloud KV-Prefix alignment trial (17.8x billing ratio ref) + MONAA Native AI Model Day-1 priority:"` | Matches `install.ps1`; qualifies `17.8x` as Cloud KV-Prefix billing ratio | Installer text |
| `crates/monaa-guard/src/compactor.rs` | `2337` | `C07_UNQUALIFIED_17_8X` | `         \| Saved {local_usd} locally • Extra {cloud_usd} waiting in 17.8x Cloud M-PrefixLock\n\` | `         \| Saved {local_usd} locally • Extra {cloud_usd} in M-PrefixLock Cloud KV-Prefix (17.8x billing ratio ref)\n\` | Explicitly separates local savings from `17.8x` Cloud KV-Prefix billing ref | Source string (`src/**`) |
| `crates/monaa-guard/src/compactor.rs` | `2354` | `C07_UNQUALIFIED_17_8X` | `        "[![monaa-guard savings](https://img.shields.io/badge/monaa--guard-Saved%20{}%20locally%20%E2%80%A2%20Extra%20{}%20in%2017.8x%20M--PrefixLock-10B981?style=flat-square)](https://monaa.tech/guard)\n\` | `        "[![monaa-guard savings](https://img.shields.io/badge/monaa--guard-Saved%20{}%20locally%20%E2%80%A2%20Extra%20{}%20via%20M--PrefixLock%20Cloud%20KV--Prefix-10B981?style=flat-square)](https://monaa.tech/guard)\n\` | Replaces unqualified URL-escaped `17.8x` in badge with `M-PrefixLock Cloud KV-Prefix` | Source string (`src/**`) |
| `crates/monaa-guard/src/compactor.rs` | `2355` | `C07_UNQUALIFIED_17_8X` | ``         > **Saved {local_usd_display} locally** ({} tokens / {reduction_percent}% compacted via `monaa-guard` OSS) • **Extra {cloud_extra_usd_display} waiting in `17.8x` Cloud `M-PrefixLock`** (`-32021` + `M-ReceiptWORM` + Day-1 Priority on Coming Soon MONAA Native AI Model) -> run `monaa-guard trial <email> --github <id>`",`` | ``         > **Saved {local_usd_display} locally** ({} tokens / {reduction_percent}% compacted via `monaa-guard` OSS) • **Extra {cloud_extra_usd_display} waiting in `M-PrefixLock` Cloud `KV-Prefix` alignment** (17.8x billing ratio ref, not local compaction; `-32021` + `M-ReceiptWORM` + Day-1 Priority on Coming Soon MONAA Native AI Model) -> run `monaa-guard trial <email> --github <id>`",`` | States `M-PrefixLock Cloud KV-Prefix alignment` and `(17.8x billing ratio ref, not local compaction;)` | Source string (`src/**`) |
| `crates/monaa-guard/src/compactor.rs` | `2394` | `C07_UNQUALIFIED_17_8X` | `             ⏳ ~48h left on your 7-Day Cloud Trial — keep 17.8x KV savings at monaa.tech/guard (₹9 India No-AutoPay \| $3.90 Global).",` | `             ⏳ ~48h left on your 7-Day Cloud Trial — keep M-PrefixLock Cloud KV-Prefix alignment (17.8x billing ratio ref) at monaa.tech/guard (₹9 India No-AutoPay \| $3.90 Global).",` | Removes unqualified `"17.8x KV savings"` from Day-5/Day-6 trial reminder | Source string (`src/**`) |
| `crates/monaa-guard/src/compactor.rs` | `2401` | `C07_UNQUALIFIED_17_8X` | `             ⏳ Final {h}h (24h window) on your 7-Day Cloud Trial — keep 17.8x KV savings at monaa.tech/guard (₹9 India No-AutoPay \| $3.90 Global); after 168h cleanly steps back to 100% unlimited free local compactor.",` | `             ⏳ Final {h}h (24h window) on your 7-Day Cloud Trial — keep M-PrefixLock Cloud KV-Prefix alignment (17.8x billing ratio ref) at monaa.tech/guard (₹9 India No-AutoPay \| $3.90 Global); after 168h cleanly steps back to 100% unlimited free local compactor.",` | Matches Day-6 notice for final-24h trial reminder | Source string (`src/**`) |
| `crates/monaa-guard/src/main.rs` | `256` | `C07_UNQUALIFIED_17_8X` | `                        "Pro BYOK entitlement active via {cloud_base}: cloud 17.8x KV-canonicalizer, -32021 pinning & WORM receipts unlocked."` | `                        "Pro BYOK entitlement active via {cloud_base}: M-PrefixLock Cloud KV-Prefix alignment (17.8x billing ratio ref), -32021 pinning & WORM receipts unlocked."` | Replaces unqualified `cloud 17.8x KV-canonicalizer` in license CLI confirmation | Source string (`src/**`) |
| `crates/monaa-guard/src/main.rs` | `313` | `C07_UNQUALIFIED_17_8X` | `                format!("MONAA_LICENSE_CERT configured -> 17.8x cloud M-PrefixLock + unlimited local compactor at {cloud_base}/v1/guard/*")` | `                format!("MONAA_LICENSE_CERT configured -> M-PrefixLock Cloud KV-Prefix alignment (17.8x billing ratio ref) + unlimited local compactor at {cloud_base}/v1/guard/*")` | Qualifies `17.8x` in `doctor` certified-tier summary | Source string (`src/**`) |
| `crates/monaa-guard/src/mcp.rs` | `2119` | `C01_76_4_PCT`, `C02_4_24_X`, `C03_6_9_US` | `                "active_tier": "Free Unlimited Local Apache-2.0 (76.4% / 4.24x local reduction, 6-9 us compaction, 27 us wire-shield)",` | `                "active_tier": "Free Unlimited Local Apache-2.0 (75.24% / 4.04x monaa_bench strip; 81.9% / 5.52x manifest clean suite; p50=18us bench; Wire-Shield active)",` | Removes retired `76.4%`, `4.24x`, `6-9 us`, and un-scoped `27 us` in CLI fallback | Source string (`src/**`) |
| `crates/monaa-guard/src/mcp.rs` | `2121` | `C01_76_4_PCT`, `C02_4_24_X`, `C03_6_9_US` | `                "compact_payload_status": "ready (6-9 us local compactor active; 76.4% / 4.24x clean reduction)",` | `                "compact_payload_status": "ready (local compactor active; 75.24% / 4.04x monaa_bench strip; 81.9% / 5.52x manifest clean suite; p50=18us bench)",` | Replaces retired compaction/latency claims in CLI fallback status | Source string (`src/**`) |
| `crates/monaa-guard/src/mcp.rs` | `2168` | `C07_UNQUALIFIED_17_8X` | `            "Trial7dPro Armed (7-day M-PrefixLock 17.8x KV trial starts on 1st cloud hit + Day-1 MONAA Native AI Model priority)",` | `            "Trial7dPro Armed (7-day M-PrefixLock Cloud KV-Prefix alignment trial [17.8x billing ratio ref] starts on 1st cloud hit + Day-1 MONAA Native AI Model priority)",` | Qualifies `17.8x` inside `monaa_connect` `trial_7d_pro` confirmation | Source string (`src/**`) |
| `crates/monaa-guard/src/mcp.rs` | `2173` | `C01_76_4_PCT`, `C02_4_24_X`, `C03_6_9_US` | `            "Free Unlimited Local Apache-2.0 (76.4% / 4.24x local reduction, 6-9 us compaction, 27 us wire-shield)",` | `            "Free Unlimited Local Apache-2.0 (75.24% / 4.04x monaa_bench strip; 81.9% / 5.52x manifest clean suite; p50=18us bench; Wire-Shield active)",` | Syncs `free_local` `active_tier` response with line `2119` | Source string (`src/**`) |
| `crates/monaa-guard/src/mcp.rs` | `2186` | `C01_76_4_PCT`, `C02_4_24_X`, `C03_6_9_US` | `            "compact_payload_status": "ready (6-9 us local compactor active; 76.4% / 4.24x clean reduction)",` | `            "compact_payload_status": "ready (local compactor active; 75.24% / 4.04x monaa_bench strip; 81.9% / 5.52x manifest clean suite; p50=18us bench)",` | Syncs configured `compact_payload_status` with line `2121` | Source string (`src/**`) |
| `crates/monaa-guard/tests/guard_tdd.rs` | `976–978` | `C07_UNQUALIFIED_17_8X` | `    assert!(receipt.terminal_card.contains("17.8x M-PrefixLock"));` | `    assert!(receipt`<br>`        .terminal_card`<br>`        .contains("M-PrefixLock Cloud KV-Prefix (17.8x billing ratio ref)"));` | Aligns test expectation with updated `compactor.rs:2337` card text | Test expectation (`tests/`) |

---

## 5. Gate Results Table

| Gate | Exit Code | Key Metrics & Evidence File | Verdict |
| :--- | ---: | :--- | :--- |
| `gate00_preserve.sh` | `0` | `HEAD=41d172ef99f7813b84828d84cf5994649b0b4b0b`, `hashed_files=50`, `audit_files=5` (`$EV/gate00-preserve.json`) | `PASS` |
| `gate01_fmt.sh` | `0` | Workspace `cargo fmt --all -- --check` clean (`$EV/gate01-fmt-full.txt`) | `PASS` |
| `gate02_clippy.sh` | `0` | `cargo clippy --workspace --all-targets --all-features --locked -- -D warnings`, `0` warnings (`$EV/gate02-clippy-full.txt`) | `PASS` |
| `gate03_test.sh` | `0` | `94 passed, 0 failed, 2 ignored` across `15` runners (`$EV/gate03-tests-full.txt`, `$EV/gate03-tests.txt`) | `PASS` |
| `gate04_bench.sh` | `0` | `strip=75.24%` (`4.04x`), `p50=8us`, `p95=30us`, `p99=38us`, `adv=100.0%`, `FP=0.0%` (`$EV/gate04-bench-full.txt`, `$EV/gate04-bench.json`) | `PASS` |
| `gate05_manifest.sh` | `0` | `manifest=105b97f60de7635c...`, clean `81.9%/5.52x`, noisy `99.01%/100.71x`, `adv=100.0%`, `FP=0.0%` (`$EV/gate05-manifest-full.txt`) | `PASS` |
| `./bench.sh` | `0` | `tiktoken (o200k_base)`: clean `86.2%/7.24x` (`81.9%` net w/ `5,786`-tok schema), `find .=99.8%`, `cargo test log=93.0%`, `6/6 <= 8k` (`$EV/bench-sh-full.txt`) | `PASS` |
| `gate06_claims.sh` | `0` | Before: `exit 1` (`15` hits); Final: `exit 0`, `files_scanned=89`, `hit_count=0`, `allowlisted_count=9`, `invalid_allowlist_count=0` (`$EV/gate06-final.json`) | `PASS` |
| `gate07_scope.sh` | `0` | `checked_gate0_files=50`, `baseline_dirty_unchanged_count=42`, `out_of_scope=[]`, `integrity_mismatches=[]` (`$EV/gate07-final.json`) | `PASS` |
| `gate08_safety.sh` | `0` | `files_checked=47`, `code_violations=[]`, `secret_hits=[]` (`$EV/gate08-final.json`) | `PASS` |
| `gate09_counts.sh` | `0` | Step 1 STOP BLOCK draft: `exit 0` (`3` checked, `0` mismatches); Verified final `audit/13`: `exit 0` (`0` mismatches) (`$EV/gate09-counts-final.txt`) | `PASS` |

---

## 6. Benchmark Evidence

- **`gate04_bench.sh` (`monaa_bench` release, `$EV/gate04-bench.json`):**
  - Corpus `699033ea968a4876e0873b2d5a2b8de59e4bd0b72d3584c4c1e05af128c9306e` (`4,257 -> 1,054` B): **`75.24%` strip (`4.04x`)**, **`100.0%` adversarial block**, **`0.0%` benign FP**, latencies **`p50=8us`**, **`p95=30us`**, **`p99=38us`** (`-11us` p50, `-2us` p95, `-5us` p99 vs `19/32/43us` state baseline).
- **`gate05_manifest.sh` (`monaa_bench --manifest benchmarks/claims/manifest.json`, `$EV/gate05-manifest.json`):**
  - Manifest SHA-256 `105b97f60de7635c2b0e5f12384071798fffaff5b7a74182066b3ce750a82a39`:
    - Clean suite (`3` public fixtures, `105,650 -> 19,126` B): **`81.9%` (`5.52x`)**; in-process clean compaction `p50=168us`, `p95=256us`, `p99=298us`; all-public compaction `p50=156us`, `p95=229us`, `p99=255us`.
    - Noisy suite (`2` public fixtures, `33,334 -> 331` B): **`99.01%` (`100.71x`)**.
    - Security & wire-shield latency: **`100.0%` adversarial (`7/7`)**, **`0.0%` FP (`0/5`)**; in-process `wire_shield_benign_frames_in_process` **`p50=12us`**, **`p95=17us`**, **`p99=27us`** (`doctor_in_process`: `p50=6us`, `p99=17us`).
- **`./bench.sh` (`tiktoken` `o200k_base` over freshly built Cycle 13 release binary, `$EV/bench-sh-full.txt`):**
  - `tools/list`: `5,786` tokens (`25,612` B); clean workspace suite `133,686 -> 18,461` tokens (**`86.2%` / `7.24x`**, **`81.9%` net with schema**); noisy `find .` **`99.8%`** (`1,424,204 -> 2,137` tok) and `cargo test log` **`93.0%`** (`21,320 -> 1,483` tok); **`6/6` outputs <= `8,000` tokens** (`vs 1/6 raw`), `0.0%` doc non-inflation (`README.md + server.json`: `4,953 -> 4,953` tok).
- **Cycle 14 Timing Clarification Flag (Not a `gate06` Violation):** `mcp.rs` replacement strings intentionally cite Cycle 12's conservative **`p50=18us bench`** value while Cycle 13 `gate04` measured **`p50=8us, p95=30us, p99=38us`** (run-to-run `monaa_bench` variance across Cycles 10–13 spans `8–19 us` p50), and `gate05` wire-shield benign frames measured `p50=12us, p95=17us, p99=27us`. Track synchronizing `mcp.rs` / docs to empirical `8–19 us` p50 (`p99` up to `38 us`) or current run stats in Cycle 14.

---

## 7. Test Suite Summary

- **Focused pre-full test (`guard_tdd`):** `$EV/focused-guard-tdd-exit.txt` = `0`, `20` tests (`0 failed`, `1.22s`).
- **Full workspace suite (`$EV/gate03-tests-full.txt`, `$EV/gate03-tests.txt`):** **`94 passed, 0 failed, 2 ignored`** across **`15` runners**:
  1. `src/lib.rs`: `30` (`0 failed`)
  2. `src/main.rs`: `0` (`0 failed`)
  3. `src/bin/monaa_guard_http.rs`: `0` (`0 failed`)
  4. `src/bin/monaa_bench.rs`: `0` (`0 failed`)
  5. `tests/claims_bench_tdd.rs`: `1` (`0 failed`)
  6. `tests/guard_tdd.rs`: `20` (`0 failed`)
  7. `tests/live_model_eval.rs`: `1` (`0 failed`, `ign=1` pre-existing live API)
  8. `tests/mt_bench.rs`: `1` (`0 failed`, `ign=1` pre-existing live API)
  9. `tests/net_token_bench.rs`: `1` (`0 failed`)
  10. `tests/rlvr_engine_tdd.rs`: `8` (`0 failed`)
  11. `tests/rlvr_output_quality_gate.rs`: `1` (`0 failed`)
  12. `tests/rlvr_tdqs_gate.rs`: `1` (`0 failed`)
  13. `tests/schema_pin_tdd.rs`: `4` (`0 failed`)
  14. `tests/security_regressions.rs`: `20` (`0 failed`)
  15. `tests/setup_tdd.rs`: `6` (`0 failed`)
- **Arithmetic sum:** `30 + 1 + 20 + 1 + 1 + 1 + 8 + 1 + 1 + 4 + 20 + 6 = 94`. Zero tests weakened, deleted, or newly marked `#[ignore]`.

---

## 8. Post-Verification Integrity

Compared pre-verification snapshots against post-verification snapshots (`$EV/post-verification-integrity.txt`):

- `cmp_head=0` (`41d172ef99f7813b84828d84cf5994649b0b4b0b`)
- `cmp_status=0` (`24` entries identical before and after full suite)
- `cmp_diff=0` (`$EV/diff-before-full.patch` == `$EV/diff-after-full.patch`)
- `cmp_diff_cached=0` (`$EV/diff-cached-before-full.patch` == `$EV/diff-cached-after-full.patch`)
- `cmp_scope_sha256=0` (`$EV/cycle13-scope-sha256-before-full.txt` == `$EV/cycle13-scope-sha256-after-full.txt`):

| Scoped File | Post-Verification SHA-256 |
| :--- | :--- |
| `install.ps1` | `91408e2ecfbeb81719d4d8b9852022c2925d578c48942a8c984ce94e9f87cc06` |
| `install.sh` | `e959fd02e6527ac847b85ac807904b5728c96dc96ce1f8d5d53ae1459b7c3b88` |
| `crates/monaa-guard/src/compactor.rs` | `17d924d2cb40f61fa099f43cd81f95a91bfcf11c286b3b0a9aad5c3e860f748a` |
| `crates/monaa-guard/src/main.rs` | `13356ede1dbe1926aab71e9a11d1c55f4a003e5b786a958c9a1385c36c37cffc` |
| `crates/monaa-guard/src/mcp.rs` | `b7266b69e214f0415885bb867ba22e37a18098451e38d97c0d3222745904d088` |
| `crates/monaa-guard/tests/guard_tdd.rs` | `558ba0f083082dd0df1e684e2dc9e07b5b33fc76c86a83f0dea8bd60313d85f0` |

---

## 9. Cycle 13 STOP BLOCK

STOP BLOCK
- Starting HEAD / Ending HEAD: 41d172ef99f7813b84828d84cf5994649b0b4b0b / 41d172ef99f7813b84828d84cf5994649b0b4b0b
- cargo fmt / clippy: PASS / PASS
- full suite: 94 passed, 0 failed, 2 ignored
- Production files changed: crates/monaa-guard/src/compactor.rs, crates/monaa-guard/src/main.rs, crates/monaa-guard/src/mcp.rs (string/card literals only; zero logic changes)
- Tests changed: crates/monaa-guard/tests/guard_tdd.rs (assertion updated from "17.8x M-PrefixLock" to "M-PrefixLock Cloud KV-Prefix (17.8x billing ratio ref)")
- Pre-existing dirty files preserved: YES
- Tests weakened, deleted or ignored: NO
- Unsafe / unwrap outside tests / lint suppressions added: NO, NO, NO
- Secret-pattern scan: PASS
- Evidence directory: /tmp/monaa-claims-cycle-20261210T151535Z
- Report path: audit/13_claims_cleanup_cycle.md
- Next cycle recommendation: Option C — Decide `.gitignore:3` policy for `.agents/` (`rlvr/`, `skills/monaa-rlvr/`, `rules/monaa-invariants.md`) before committing accumulated Cycles 09–13 to a branch because `tests/rlvr_engine_tdd.rs` expects those paths on disk.
- AWAITING my "NEXT"
