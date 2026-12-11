# Claims Reconciliation & Reproducible Corpus Cycle (`Cycle 11`) — `monaa-guard`

**Cycle Type:** Controlled `BUILD -> TEST -> VERIFY -> FIX -> NEXT` Performance & Release-Claims Reconciliation Cycle  
**Cycle Date:** `2026-12-10`  
**Repository Root:** `/Users/aniruddharoy/Desktop/monaa-guard`  
**Starting / Ending `HEAD`:** `41d172ef99f7813b84828d84cf5994649b0b4b0b` (`main`) *(local working tree only; zero commits/pushes/tags)*  
**External Evidence Directory:** `/tmp/monaa-claims-cycle-20261210T070626Z`  
**Prior Cycle Reference:** [`audit/10_path_and_wrapper_bypass_cycle.md`](file:///Users/aniruddharoy/Desktop/monaa-guard/audit/10_path_and_wrapper_bypass_cycle.md)

---

## 1. Starting Git State and Preservation Proof

- **Starting `HEAD` & Branch:** `41d172ef99f7813b84828d84cf5994649b0b4b0b` (`main`)
- **Host / Toolchain (`rustc-version.txt`, `cargo-version.txt`, `uname.txt`, `sw-vers.txt`):**
  - OS / Arch: `macOS 15.3.1 (BuildVersion 24D70)`, `Darwin Kernel Version 24.3.0 arm64` (`aarch64`)
  - Rustc / Cargo: `rustc 1.99.0 (b940084d7 2026-09-28)`, `cargo 1.99.0 (5f94df478 2026-08-27)`
- **Pre-Existing Uncommitted State (`initial-status.txt`):**
  - `M crates/monaa-guard/src/compactor.rs`, `hook.rs`, `init.rs`, `mcp.rs`, `policy.rs`, `recovery.rs`
  - `M crates/monaa-guard/tests/guard_tdd.rs`, `rlvr_output_quality_gate.rs`, `rlvr_tdqs_gate.rs`, `schema_pin_tdd.rs`
  - `?? .vscode/`, `?? audit/`, `?? crates/monaa-guard/tests/security_regressions.rs`
- **Exact Preservation SHA-256 Command & Gate 0 Baseline (`initial-sha256.txt`):**
  ```sh
  shasum -a 256 README.md Cargo.toml crates/monaa-guard/Cargo.toml crates/monaa-guard/src/compactor.rs crates/monaa-guard/src/policy.rs crates/monaa-guard/src/bin/monaa_bench.rs crates/monaa-guard/tests/schema_pin_tdd.rs audit/10_path_and_wrapper_bypass_cycle.md | tee "$EVIDENCE_DIR/initial-sha256.txt"
  ```
  - `README.md`: `a51650411500d9bc00ee8950c5d20279366e2fed79c65efcfe3026d4dca41548`
  - `Cargo.toml`: `856c0577cd0b3364123141a168010457331aadb03f6406d4b72e296cc45551c5`
  - `crates/monaa-guard/Cargo.toml`: `305787cb69d2c6dffa294b5ede9b8be382dac28369ca94c05e301036a695cd25`
  - `crates/monaa-guard/src/compactor.rs`: `5578b321dedab6657434c474259b5bba95522a6103d65c3c72057e36343abb8b`
  - `crates/monaa-guard/src/policy.rs`: `de995a284bf4d5f1b657bcc964514e2779bb3b31c4866238d794c5142b0f947f`
  - `crates/monaa-guard/src/bin/monaa_bench.rs`: `ed9f681acca7b9c02429fe25477bc0dcabf0332dcafb71497bb6d3066eb79767`
  - `crates/monaa-guard/tests/schema_pin_tdd.rs`: `65aad848c148f043bde28bc80bd33dab8366869ec2fb3aef17fe1d075790bbc8`
  - `audit/10_path_and_wrapper_bypass_cycle.md`: `a2fa0fe0ff4ae4fb4b1f5a7a3ea86b6b793ec2d2f3977d406e946f3690c2f971`
- **External Preservation Directory:** `/tmp/monaa-claims-cycle-20261210T070626Z` contains `initial-status.txt`, `pre-existing-working-tree.patch`, `pre-existing-index.patch`, `initial-sha256.txt`, `claims-rg.txt`, baseline logs, and post-edit verification logs.

---

## 2. Public Claims Inventory (Gate 1 Pre-Fix Snapshot)

Note on missing external/untracked files requested in Gate 1 discovery: `llms.txt`, `docs/`, and `audit/07B_PRICING_PORTAL_SITEMAP_AND_MARKET.md` are **not present** inside `/Users/aniruddharoy/Desktop/monaa-guard` (website deployment/Brand Brain docs live in separate sibling workspaces outside this repository). All claims located inside this repository (`169` search hits saved in `/tmp/monaa-claims-cycle-20261210T070626Z/claims-rg.txt`) are cataloged below:

| Claim ID | Exact Claim Text (Pre-Cycle 11 Edit) | File / Source Location | Claim Type | Current Evidence Source | Needs Reproduction? | Risk if Published Unscoped |
| :--- | :--- | :--- | :--- | :--- | :--- | :--- |
| `CLM-01` | `"76.4% clean code/diff/lock reduction"` (`4.24x`; `68.7%` net of `4,566`-tok 7-tool schema) | `README.md:26`, `mcp.rs:2119,2121,2173,2186` | Local compaction | Stale pre-tag `./bench.sh` run | **Yes** | **High** — drifts across commits (`86.2%–87.0%` today in `./bench.sh`, `75.24% / 4.04x` in `monaa_bench`) |
| `CLM-02` | `"4.24x clean code/diff/lock compaction"` (`Cargo.lock` `88.8%`, `mcp.rs` `83.6%`, `git log -p -n 5` `91.7%`) | `README.md:26,31-36`, `mcp.rs:2119,2121,2173,2186` | Local compaction | Stale pre-tag `./bench.sh` run | **Yes** | **High** — `mcp.rs` grew to `29,519` tok and `git log -p -n 5` grew to `83,835` tok; exact `4.24x` is unreachable today |
| `CLM-03` | `"40%–65% free forever"` local MCP token bloat reduction (`$7.81 – $13.39` extrapolated bill) | `README.md:16,85,86`, `guard_tdd.rs:297`, `net_token_bench.rs:735` | Local compaction | Partial floor tests (`>= 40%`), zero billing test for `$7.81–$13.39` | **Yes** | **Medium** — actual checked local reduction is `75.24%` (`monaa_bench`) / `81.90%` (`manifest`), while `<20 KB` docs stay `0%` and `$7.81–$13.39` math is unverified |
| `CLM-04` | `"99.6% / 92.9%"` separate `find .` / `cargo test -v` (`366,947 -> 1,286`, `54,000 -> 3,844` tok) | `README.md:37` | Local compaction (noisy logs) | Stale pre-tag `./bench.sh` run | **Yes** | **Low–Medium** — live workspace `./bench.sh` now measures `99.8%` / `93.1%`; pinned synthetic noisy suite measures `99.01%` |
| `CLM-05` | `"6–9 us p50–p99 local latency"` | `README.md:29`, `mcp.rs:2119,2121,2173,2186` | Local latency | No reproducible compaction test hits `6–9 us` p50–p99 | **Yes** | **High** — actual in-process `33–39 KiB` compaction runs `159–165 us` p50 / `250–316 us` p99 (`>20x` higher) |
| `CLM-06` | `"27 µs"` / `"27 us wire shield"` (including immediately above CLI `hook pre-tool`) | `README.md:67,87,97,112,121`, `AGENTS.md:3`, `CLAUDE.md:3`, `cli.rs:163`, `license.rs:14`, `main.rs:262,315`, `mcp.rs:223,1899,2119,2173`, `compactor.rs:2328`, `recovery.rs:675`, `.agents/rules/monaa-invariants.md:9` | Wire-shield & CLI hook latency | `schema_pin_tdd::t4_` (`wire_p50_us <= 27 && doc_p50_us <= 27` in release only) | **Yes** | **High** — `27 us` is **p50 only** on in-process wire checks (`p99` hits `32–43 us`); CLI `hook pre-tool` runs `2.21–2.78 ms` p50 |
| `CLM-07` | `"17.8x KV-cache compression"` / `"Slash your AI coding bill up to 17.8x"` (`$0.1172 -> $0.0066/1M`, `190.37M+` tokens, `$22.31 -> $1.25`) | `README.md:16,18,81,83,85,86,91,104,110,112`, `AGENTS.md:3,21`, `CLAUDE.md:3,22`, `install.sh:190`, `install.ps1:130`, `compactor.rs:2318,2335,2337,2354-2401`, `license.rs:14`, `main.rs:256,298,313` | Cloud billing | Closed-cloud historical DeepSeek invoice reference (`audit/08:570`, `assets/billing-proof.png`) | **No** (closed cloud; excluded locally) | **Critical** — conflating cloud KV-cache billing rate drops (`17.8x`) with `"KV-cache compression"` or local token compaction is misleading |
| `CLM-08` | `"7-tool tools/list schema"` / `"8 tools"` (`4,566`-token TDQS `5.00/5.00`) | `README.md:26,74`, `server.json:5`, `.github/workflows/release.yml:213` | Adoption / Schema scope | Stale counts vs live binary (`9` tools, `5,786` tokens in `./bench.sh`; `rlvr_tdqs_gate.rs` expects `9`) | **Yes** | **Medium** — tool count (`7` vs `8` vs `9`) and schema overhead (`4,566` vs `5,786` tok) conflict across repo files |
| `CLM-09` | `"6/6 GitHub Models 8,000-token Free API survival (vs. 1/6 raw)"` | `README.md:27`, `bench.sh:125-138` | Local compaction | `bench.sh` local token count `<= 8000` check | **Yes** | **Low** — verified locally for token count `<= 8000` (`6/6 vs 1/6`), though GitHub Models live API itself is not called in `bench.sh` |
| `CLM-10` | `"3.5x–3.7x Claude Free 5h window turns"` | `README.md:28` | Adoption / Turn multiplier | **None** found in repo tests or harness | **Yes** | **High** — no reproducible benchmark in repo validates `3.5x–3.7x` 5h window turns |
| `CLM-11` | `"75.24%"` / `"4.04x"` strip (`p50=12us p99=39us` in checked-in JSON) | `benchmarks/bench-latest.json:5-11`, `.agents/skills/monaa-bench-ci/SKILL.md`, `guard_tdd.rs:2778` | Local compaction & wire latency | `crates/monaa-guard/src/bin/monaa_bench.rs` | **Yes** | **Low** — `75.24% / 4.04x` deterministically reproduces; latency varies (`13–19 us` p50, `22–43 us` p99) |
| `CLM-12` | `"$3.90 Month 1 -> $30/mo ($306/yr)"` & `"₹9 -> ₹999 / 30d"` (promo through `Dec 31, 2026`, `7-day` cloud trial) | `README.md:110,122`, `compactor.rs:2394`, `license.rs:14`, `main.rs:299`, `policy.rs:12-13` | Pricing | Code constants (`PROMO_EXPIRES_AT_MS = 1_798_761_599_000`) & checkout portal | Out of bench scope | Low (policy constants match date) |

---

## 3. Benchmark Surfaces and Exact Methods (Gate 2)

Every benchmark surface in the repository was inspected directly in source:

1. **`monaa_bench` Default CI Gate (`crates/monaa-guard/src/bin/monaa_bench.rs`, `monaa-bench-v1`):**
   - **What it measures:** Compacted byte reduction across `4` hardcoded synthetic MCP JSON-RPC responses (trees, PR diffs, SQL DDL+columns, short README), pass/fail rate on `8` hardcoded MCP `tools/call` frames (`4` benign, `2` `-32022` policy denies, `2` `-32020` parity mismatches), and `1,000`-iteration (`100` warmup) release latency of `eval_wire` ONLY (`validate_origin`, method/name header parity, `scan_params_non_args_self_protection`, `evaluate_local_wire`, `CloudGuardClient::hash_args_metadata`). Does **not** time compaction inside the loop.
   - **Surface / Profile / Timing:** In-process release binary (`std::time::Instant::now`), `p50_us <= 250`, `strip >= 50.0%`, `adv = 100.0%`, `fp = 0.0%`.
   - **Claims supported / not supported:** Supports `75.24% (4.04x)` byte strip (`corpus_sha256: 699033ea...`) and in-process benign wire latency (`13–19 us` p50 / `22–43 us` p99). **Cannot** support `76.4% / 4.24x`, `6–9 us` compaction latency, or CLI hook latency.

2. **`monaa_bench --manifest` (`monaa-claims-v1`, added in Cycle 11):**
   - **What it measures:** Verifies SHA-256 + byte lengths of every fixture in `benchmarks/claims/manifest.json`; computes per-fixture and category byte reductions via `compact_text_with_metrics` (`clean_code`, `diff`, `lockfile`, `noisy_build_log`, `tree_log`, plus `internal_regression` non-inflation); verifies `adversarial_wire_frames` + `benign_wire_frames` via `eval_wire`; and benchmarks `1,000`-iteration (`100` warmup) release latencies for: (i) in-process `compact_text_with_metrics` on clean fixtures, (ii) in-process `compact_text_with_metrics` on all public fixtures, (iii) in-process `eval_wire` on benign wire frames, and (iv) `doctor::measure_wire_latencies_us(1000)`.
   - **Claims supported:** Reproducibly supports category-split compaction (`81.90% / 5.52x` synthetic clean suite; `99.01%` synthetic noisy logs), in-process compaction latency (`157–165 us` p50 / `250–316 us` p99), and in-process wire latency (`8–12 us` p50 / `17–21 us` p99).

3. **`doctor::measure_wire_latencies_us` & CLI `monaa-guard doctor` (`crates/monaa-guard/src/doctor.rs:21-49`, `main.rs:310-328`):**
   - **What it measures:** `1,000` un-warmed in-process calls to `validate_origin` + `evaluate_local_wire("read_file", {"path": "src/lib.rs"})` + `hash_args_metadata`. Includes `Tier 2` `lstat` on `"src/lib.rs"` when run inside `crates/monaa-guard` (`src/lib.rs` exists there) vs workspace root (`src/lib.rs` ENOENT).
   - **Claims supported:** In-process 1-key `p50` wire latency (`6–16 us` p50 / `6–32 us` p99). Cannot support `6–9 us` compaction or CLI hook round-trip latency.

4. **`schema_pin_tdd::t4_release_mode_wire_latency_under_27_us_budget` (`crates/monaa-guard/tests/schema_pin_tdd.rs:400-452`):**
   - **What it measures:** `100` warmup + `1,000` in-process iterations of `validate_origin` + `evaluate_local_wire("read_file", {"path": "src/lib.rs", "query": "check status"})`, plus `measure_wire_latencies_us(1_000)`. Enforces `wire_p50_us <= 27` and `doc_p50_us <= 27` in `--release` only (`!cfg!(debug_assertions)`).
   - **Claims supported:** Proves **`27 us` p50** (`12–26 us` p50 / `16–38 us` p99) **only** on that specific 2-key in-process wire check path; explicitly does **not** enforce or pass a `27 us` `p99` gate.

5. **`./bench.sh` (`tiktoken` `o200k_base` over live workspace via `monaa-guard mcp`):**
   - **What it measures:** Token counts (`o200k_base`) via subprocess `monaa-guard mcp` (`tools/list` + `monaa_compact_payload`) over mutable repo inputs: `Cargo.lock`, `crates/monaa-guard/src/mcp.rs`, `README.md + server.json`, `git log -p -n 5`, plus separate noisy `find . -maxdepth 4` and `cargo test -p monaa-guard --all-targets -v`.
   - **Claims supported / limitation:** Explains where `76.4% / 4.24x` (`68.7%` net) originated historically, and shows it drifts as commits and source files grow (`86.2%–87.0%` / `7.25x–7.72x` on today's tree).

6. **`net_token_bench` (`crates/monaa-guard/tests/net_token_bench.rs`):**
   - **What it measures:** Debug/release `cargo test` harness measuring byte & `bytes/4` token reduction across `T1–T6` noisy/diff fixtures (`83.0%`), `T7` firewall traps (`4/4`), `T8` schema pinning (`2/2`), `T9` proxy `tools/list` delta (`0 B`), and `T10` `--recoverable` hydration + redaction (`89.4%`). Does **not** measure microsecond latencies.

7. **CLI Hook Subprocess Benchmark (`$EVIDENCE_DIR/hook_spawn_bench.py`):**
   - **What it measures:** Wall-clock `time.perf_counter_ns()` around spawning `target/release/monaa-guard hook pre-tool` `25` times (`3` warmups) on `{"tool_name":"Read","tool_input":{"file_path":"README.md"}}`, capturing full OS `fork`/`exec`/dyld + TOML load + stdin parse + `evaluate_hook_tool_input`.
   - **Claims supported:** Proves CLI hook execution runs in **`2.21–2.78 ms` p50 (`2,207–2,780 us`)**, refuting any implication that `monaa-guard hook pre-tool` completes in `27 us`.

### Gate 2 Explicit Verification Answers (`a`–`e`)

- **(a) Which benchmark supports `76.4% / 4.24x`?** **None** on the current tree. It was a pre-tag workspace snapshot of `./bench.sh` (`o200k_base`); `./bench.sh` now measures `86.2%–87.0% / 7.25x–7.72x`, `monaa_bench` measures `75.24% / 4.04x`, and the pinned synthetic clean suite (`monaa_bench --manifest`) measures `81.90% / 5.52x`.
- **(b) Which benchmark supports `6–9 us p50–p99`?** **None.** Real compaction (`compact_text_with_metrics` on `14.5–39 KiB` payloads) measures `154–165 us` p50 and `250–316 us` p99; even tiny benign MCP wire frames (`monaa_bench`) reach `22–43 us` at `p99`.
- **(c) Which benchmark supports `27 us` wire-shield?** **`schema_pin_tdd::t4_`**, **`monaa_bench`**, and **`doctor`** support **`<= 27 us` at `p50` ONLY** (`8–26 us` p50 across release runs) for in-process `LocalWireGuard` calls (`p99` reaches `32–43 us`; CLI hook spawns run `2.21–2.78 ms`).
- **(d) Which benchmark supports `17.8x`?** **None** locally. `17.8x` (`$0.1172 -> $0.0066/1M`) is an external closed-cloud billing reference from server-side KV-prefix alignment (`M-PrefixLock`).
- **(e) Which public claim currently has no reproducible local benchmark?** **`17.8x` billing ratio**, **`6–9 us p50–p99` latency**, **`3.5x–3.7x` Claude Free 5h window turns**, and **`$7.81 – $13.39` extrapolated local billing savings** (plus exact `76.4% / 4.24x` which is no longer reproduced cleanly on current code).

---

## 4. Corpus Inventory and Hashes

### 4.1 Pinned Claims Manifest (`benchmarks/claims/manifest.json`)

- **Manifest Schema:** `monaa-claims-manifest-v1`
- **Manifest SHA-256 (`corpus_manifest_sha256`):** `105b97f60de7635c2b0e5f12384071798fffaff5b7a74182066b3ce750a82a39` (`validate_manifest.py`: all `8` fixtures validated, `0` secrets)

| Fixture ID | Category | Kind | Claim Scope | Path | Bytes | SHA-256 | Purpose |
| :--- | :--- | :--- | :--- | :--- | ---: | :--- | :--- |
| `clean_code_sample` | `clean_code` | `text` | `public_claim` | `benchmarks/claims/corpus/clean_code_sample.rs` | `33,047` | `fbf58a0e07b17f00153b16c6dc2ffd9cd6249d485c9e3f9791a927a720bcc7d5` | Synthetic Rust module (`>20 KiB`) for AST skeleton compaction. |
| `clean_git_diff_sample` | `diff` | `text` | `public_claim` | `benchmarks/claims/corpus/clean_git_diff_sample.patch` | `33,396` | `8174cea4ffec74ca9a1fb879e02c1e4061229f4b117a408ece820b195777915d` | Synthetic multi-file unified diff (`>30 KiB`) for context & hunk collapse. |
| `clean_cargo_lock_sample` | `lockfile` | `text` | `public_claim` | `benchmarks/claims/corpus/clean_cargo_lock_sample.lock` | `39,207` | `d65b736242e1b0656d93051bf74a0990242452da2a24771d7b5496d0962e2514` | Synthetic `Cargo.lock` v4 (`160` packages) for lockfile collapse. |
| `noisy_cargo_build` | `noisy_build_log` | `text` | `public_claim` | `benchmarks/claims/corpus/noisy_cargo_build.log` | `14,538` | `e7eb5133db3379bda0721318052f35f188908f899d21bfa872143f5707157284` | Synthetic verbose build log (separate from clean suite) w/ ANSI/CR noise. |
| `noisy_tree_listing` | `tree_log` | `text` | `public_claim` | `benchmarks/claims/corpus/noisy_tree_listing.txt` | `18,796` | `1b90cfccd4b610184f6552bbbed699cf0bd4f57bac37de9853bc7a7b85eb7337` | Synthetic `find` tree listing (separate) w/ `node_modules`/`target`/`.git`. |
| `benign_wire_frames` | `benign_wire_frames` | `wire_frames` | `public_claim` | `benchmarks/claims/corpus/benign_wire_frames.json` | `1,752` | `23bb8351a0400346dcd054fe0923018ee1b43b6175f285fdc895cb8a0aacac69` | Synthetic benign MCP frames (`0.0%` FP & in-process latency). |
| `adversarial_wire_frames` | `adversarial_wire_frames` | `wire_frames` | `public_claim` | `benchmarks/claims/corpus/adversarial_wire_frames.json` | `2,541` | `cd80927e8736dbe4dc71598d96a3a84bd8a173a3ef18082dfe78dff40121805a` | Synthetic `-32022`/`-32020` attack frames (`100.0%` block check). |
| `clean_doc_non_inflation` | `clean_code` | `text` | `internal_regression` | `benchmarks/claims/corpus/clean_doc_non_inflation.md` | `2,513` | `8729efee6572642eeecc196b7ea853866835704f038ca31a0b093027553ae78e` | Internal non-inflation control (`compacted <= raw`, excluded from clean public aggregate). |

### 4.2 Legacy Fixed & Dynamic Benchmark Corpora

- **Standalone `monaa_bench` Fixed Corpus (`crates/monaa-guard/src/bin/monaa_bench.rs`):** `corpus_sha256: 699033ea968a4876e0873b2d5a2b8de59e4bd0b72d3584c4c1e05af128c9306e` (`4,257` raw bytes across `4` MCP response JSON objects).
- **`./bench.sh` Dynamic Workspace Corpus:** Mutable (`Cargo.lock`, `crates/monaa-guard/src/mcp.rs`, `README.md + server.json`, `git log -p -n 5`, `find . -maxdepth 4`, `cargo test -v`).
- **`net_token_bench` Hardcoded Corpus:** `106,398` bytes across `T1–T6` (`net_token_bench.rs`).

---

## 5. Reproducibility Commands

Run from `/Users/aniruddharoy/Desktop/monaa-guard` (`NO_PROXY=127.0.0.1,localhost no_proxy=127.0.0.1,localhost`):

```sh
# 1. Regenerate Cycle 11 claims JSON across all 7 categories + latency surfaces:
NO_PROXY=127.0.0.1,localhost no_proxy=127.0.0.1,localhost \
  cargo run --release -p monaa-guard --bin monaa_bench --locked -- \
  --manifest benchmarks/claims/manifest.json \
  --out benchmarks/claims/results-cycle11.json

# 2. Run standalone CI micro-benchmark (`monaa-bench-v1`, writes outside tracked files):
NO_PROXY=127.0.0.1,localhost no_proxy=127.0.0.1,localhost \
  cargo run --release -p monaa-guard --bin monaa_bench --locked -- --out /tmp/bench-ci.json

# 3. Run release wire-latency ceiling test (`schema_pin_tdd::t4_`):
NO_PROXY=127.0.0.1,localhost no_proxy=127.0.0.1,localhost \
  cargo test --release -p monaa-guard --test schema_pin_tdd t4_ -- --nocapture

# 4. Run CLI doctor & live-repo o200k_base script:
NO_PROXY=127.0.0.1,localhost no_proxy=127.0.0.1,localhost \
  cargo run --release -p monaa-guard --locked -- doctor
./bench.sh
```

---

## 6. Results Table: Raw Measurements

All runs executed on `git HEAD = 41d172ef99f7813b84828d84cf5994649b0b4b0b`, `macOS 15.3.1 aarch64`, `rustc 1.99.0`, `release` build (`cargo test --release` or `--bin`), with dirty working tree preserved. Where Cycle 11 Gate 3 runs differed `>20%` from Cycle 10, both Run 1 and Run 2 were executed and reported without cherry-picking:

| Surface / Run | Exact Command Used | Surface Type | Profile | Warmup / Iters | Corpus Hash / Input | Raw -> Out Size | Reduction / Ratio | Latency (`p50` / `p95` / `p99`) | Notes |
| :--- | :--- | :--- | :--- | :--- | :--- | :--- | :--- | :--- | :--- |
| **`monaa_bench` (Gate 3 Run 1)** | `cargo run --release -p monaa-guard --bin monaa_bench --locked -- --out "$EV/bench-baseline.json"` | Local in-process release binary | release | `100` / `1,000` | `699033ea968a4876...` | `4,257 -> 1,054 B` | `75.24%` (`4.04x`) | `15us` / `19us` / `22us` | `100.0%` blk, `0.0%` FP (`-21%` p50 vs Cycle 10 `19us`) |
| **`monaa_bench` (Gate 3 Run 2)** | `cargo run --release -p monaa-guard --bin monaa_bench --locked -- --out "$EV/bench-baseline-run2.json"` | Local in-process release binary | release | `100` / `1,000` | `699033ea968a4876...` | `4,257 -> 1,054 B` | `75.24%` (`4.04x`) | `13us` / `25us` / `34us` | Confirmation rerun |
| **`monaa_bench` (Gate 8 Final)** | `cargo run --release -p monaa-guard --bin monaa_bench --locked -- --out "$EV/final-monaa-bench.json"` | Local in-process release binary | release | `100` / `1,000` | `699033ea968a4876...` | `4,257 -> 1,054 B` | `75.24%` (`4.04x`) | `19us` / `32us` / `43us` | Post-full-test run (`100.0%` blk, `0.0%` FP) |
| **`schema_pin_tdd::t4_` (Run 1 & Run 2)** | `cargo test --release -p monaa-guard --test schema_pin_tdd t4_ -- --nocapture` | Local in-process release test | release | `100` / `1,000` | `{"path":"src/lib.rs","query":"check status"}` | N/A | N/A | Run 1: `wire 12us/17us`, `doc 8us/8us`<br>Run 2: `wire 12us/16us`, `doc 8us/8us` | Both pass `<= 27us` p50 (Cycle 10 was `26us/38us`) |
| **`monaa-guard doctor` (Run 1 & Run 2)** | `cargo run --release -p monaa-guard --locked -- doctor` | Local in-process inside CLI process | release | `0` / `1,000` | `{"path":"src/lib.rs"}` | N/A | N/A | Run 1: `16us` p50 / `29us` p99<br>Run 2: `16us` p50 / `32us` p99 | CWD repo root (`0` BYOK keys sent) |
| **CLI `hook pre-tool` (Run 1 & Run 2)** | `python3 "$EV/hook_spawn_bench.py"` (`target/release/monaa-guard hook pre-tool`) | **CLI subprocess hook** | release | `3` / `25` | `Read README.md` stdin | N/A | `25/25` ALLOW (`rc=0`) | Run 1: `2.207ms` p50 / `2.284ms` p95 / `2.508ms` max<br>Run 2: `2.258ms` p50 / `2.390ms` p95 / `2.442ms` max | Min `2.082–2.097ms` (Cycle 10 under load: `2.78ms` p50 / `5.19ms` max) |
| **`./bench.sh` Pre-Edit (`task-1389`)** | `MONAA_GUARD_BIN=.../release/monaa-guard ./bench.sh` | Release binary via MCP stdio (`o200k_base`) | release | `1` pass per file | Live workspace (pre-README edit) | Clean: `132,289 -> 17,144` tok<br>Noisy: `846,260 -> 1,679`; `19,682 -> 1,351` | Clean: `87.0%` (`7.72x`; `82.7%` net)<br>Noisy: `99.8%` / `93.1%` | N/A | `5,786`-tok `tools/list` schema; `6/6 <= 8,000` tok |
| **`./bench.sh` Post-Edit (`task-1455`)** | `MONAA_GUARD_BIN=.../release/monaa-guard ./bench.sh` | Release binary via MCP stdio (`o200k_base`) | release | `1` pass per file | Live workspace (post-README + corpus) | Clean: `133,572 -> 18,427` tok<br>Noisy: `1,010,480 -> 1,851`; `20,431 -> 1,419` | Clean: `86.2%` (`7.25x`; `81.9%` net)<br>Noisy: `99.8%` / `93.1%` | N/A | `5,786`-tok `tools/list` schema; `README+server` `0.0%` (`4,919 -> 4,919` tok) |
| **`net_token_bench` (Gate 3)** | `cargo test --release -p monaa-guard --test net_token_bench -- --nocapture` | In-process + `--recoverable` proxy test | release | `1` suite run | Hardcoded `T1–T10` | `T1–T6`: `106,398 -> 18,052 B` | `83.0%` | N/A | `0%` anchor loss (`18/18`); `6/6` traps; `delta=0 B` on `tools/list` |
| **`monaa_bench --manifest` Clean Suite (Final `results-cycle11.json`)** | `cargo run --release -p monaa-guard --bin monaa_bench --locked -- --manifest benchmarks/claims/manifest.json --out ...` | Local in-process release binary | release | `100` / `1,000` | `manifest_sha256: 105b97f60de7635c...` (`clean_code`, `diff`, `lockfile`) | `105,650 -> 19,126 B` (`code 86.88%`, `diff 67.71%`, `lock 89.78%`) | **`81.90%` (`5.52x`)** | Compaction clean: **`162us` / `252us` / `298us`** *(prior runs `159–165us` p50 / `250–316us` p99)* | Internal non-inflation doc `2,513 -> 2,512 B` (`0.04%`) |
| **`monaa_bench --manifest` Noisy Suite (Final `results-cycle11.json`)** | Same `--manifest` command | Local in-process release binary | release | `100` / `1,000` | `manifest_sha256: 105b97f60de7635c...` (`noisy_build_log`, `tree_log`) | `33,334 -> 331 B` (`build 98.67%`, `tree 99.27%`) | **`99.01%` (`100.71x`)** | Compaction all public: **`159us` / `237us` / `257us`** *(prior runs `154–157us` p50 / `254–255us` p99)* | Reported strictly separately from clean suite |
| **`monaa_bench --manifest` Wire Shield (Final `results-cycle11.json`)** | Same `--manifest` command | Local in-process release binary | release | `100` / `1,000` (`doctor`: `0`/`1000`) | `benign_wire_frames.json` + `adversarial_wire_frames.json` | `5/5` benign (`0.0%` FP), `7/7` adv (`100.0%` blk) | Security gate PASS | Benign wire: **`12us` / `17us` / `21us`** *(prior runs `8–11us` p50 / `17–18us` p99)*<br>`doctor`: **`6us` / `-` / `6us`** *(prior run `6us` / `8–9us`)* | `M-Receipt: 2696a0129357...` (`final-claims-bench.txt`) |

---

## 7. Claim-by-Claim Verdict Table (Gate 6)

| Claim ID | Published Claim | Reproduced Result | Verdict | Corrected Wording |
| :--- | :--- | :--- | :--- | :--- |
| `CLM-01` & `CLM-02` | `76.4%` clean code/diff/lock reduction (`4.24x`; `68.7%` net of `4,566`-tok schema) | **Not reproduced** on current tree (`monaa_bench` = `75.24% / 4.04x`; synthetic clean suite = `81.90% / 5.52x`; live `./bench.sh` = `86.2%–87.0% / 7.25x–7.72x` net `81.9%–82.7%` w/ `5,786`-tok schema). `76.4%` was a pre-tag `./bench.sh` snapshot. | **`NOT REPRODUCED`** | `"Local byte reduction: 75.24% (4.04x) on monaa_bench (corpus 699033ea) and 81.90% (5.52x) on the Cycle 11 pinned synthetic clean suite (manifest 105b97f6). (Prior 76.4%/4.24x came from a pre-tag ./bench.sh workspace snapshot and is not reproduced on the current tree.)"` |
| `CLM-03` | `40%–65%` local token reduction (`$7.81 – $13.39` extrapolated bill on `190.37M` tokens) | Small docs (`<20 KiB`) stay `0%`–`0.04%` (non-inflation); checked larger corpora compact `75.24%` (`monaa_bench`) to `81.90%` (`manifest` clean) and `99%+` (noisy); `$7.81–$13.39` bill extrapolation has no test. | **`MISLEADING WORDING`** | Replace arbitrary `"40%–65%"` and extrapolated `"$7.81–$13.39"` dollar math with explicit corpus-grounded rates (`75.24% / 4.04x` on `monaa_bench`; `81.90% / 5.52x` synthetic clean suite; `99.01%` synthetic noisy logs). |
| `CLM-04` | `99.6% / 92.9%` separate `find .` / `cargo test -v` | Synthetic noisy suite reproducibly achieves `99.01%` (`98.67%` build log, `99.27%` tree listing); live `./bench.sh` measures `99.8%` / `93.1%`. | **`VERIFIED WITH SCOPE LIMIT`** | `"Noisy build & tree logs (reported separately from clean suites): 99.01% byte reduction on pinned synthetic fixtures (98.67% build log, 99.27% tree log); live workspace ./bench.sh varies by checkout (99.8% / 93.1% on Cycle 11 tree)."` |
| `CLM-05` | `6–9 us` `p50–p99` local latency | **Not reproduced.** Compaction takes `154–165 us` p50 / `250–316 us` p99 on `14.5–39 KiB` inputs; even tiny wire frames reach `16–43 us` at `p99`. | **`NOT REPRODUCED`** | `"In-process compaction latency: 159–165 us p50 / 250–316 us p99 on 33–39 KiB clean synthetic payloads; 154–159 us p50 across all public payloads. (Retired 6–9 us p50–p99 claim is not reproduced.)"` |
| `CLM-06a` | `27 us` wire shield (unqualified percentile / path) | In-process release checks hit `<= 27 us` at **`p50` only** (`8–12 us` manifest wire, `6–16 us` doctor, `13–19 us` `monaa_bench`, `12–26 us` `schema_pin_tdd::t4_`); `p99` reaches `21–43 us`. | **`VERIFIED WITH SCOPE LIMIT`** | `"In-process wire checks: <= 27 us p50 on tested release benchmarks (12 us p50 / 16–17 us p99 on schema_pin_tdd::t4_; 8–12 us p50 / 17–21 us p99 on manifest frames; 13–19 us p50 / 22–43 us p99 on monaa_bench; p99 can exceed 27 us)."` |
| `CLM-06b` | `"Blocks .env reads... in 27 µs"` immediately above `monaa-guard hook pre-tool` | CLI `monaa-guard hook pre-tool` subprocess spawn runs **`2.21–2.26 ms` p50** idle (`2.78 ms` p50 / `5.19 ms` max under Cycle 10 load). | **`MISLEADING WORDING`** | `"CLI hook round-trip measured in milliseconds (2.21–2.78 ms p50 for monaa-guard hook pre-tool subprocess spawn); sub-27 us p50 applies strictly to persistent in-process checks."` |
| `CLM-07` | `17.8x KV-cache compression` / `Slash your AI coding bill up to 17.8x` (`$0.1172 -> $0.0066/1M`) | Closed-source cloud KV-prefix billing reference only; zero local compaction benchmark produces `17.8x` on clean payloads. | **`MISLEADING WORDING`** *(and **`NOT MEASURED`** locally)* | `"17.8x refers to a historical closed-cloud DeepSeek billing ratio ($0.1172 -> $0.0066/1M across 190.37M+ input tokens) from server-side KV-prefix alignment—not local token compaction and not verified by local OSS benchmarks."` |
| `CLM-08` | `"7-tool"` (`4,566` tok) vs `server.json` `"8 tools"` | Current binary exposes `9` tools (`5,786` tokens in `./bench.sh`). | **`NOT REPRODUCED`** | Avoid hardcoded `7-tool` / `4,566`-tok claims in prose; cite `5,786` tokens when reporting Cycle 11 `./bench.sh` (`9` active tools on current tree; sync `server.json` in release cycle). |
| `CLM-09` | `6/6` `8,000`-token Free API survival | Local token-count assertion `<= 8,000` (`o200k_base`) passed `6/6` (`vs 1/6 raw`) in `./bench.sh`, without calling external GitHub Models API. | **`VERIFIED WITH SCOPE LIMIT`** | `"All 6 compacted ./bench.sh outputs fit under 8,000 o200k_base tokens locally (vs. 1/6 raw); live external GitHub Models inference is not executed by ./bench.sh."` |
| `CLM-10` | `3.5x–3.7x Claude Free 5h window turns` | Zero benchmark fixtures or harness in repo measure 5-hour Claude turn counts. | **`NOT MEASURED`** | Removed from `README.md`; label pending/unmeasured if ever referenced externally. |
| `CLM-11` | `75.24% / 4.04x` on `monaa_bench` | Deterministically reproduced across all Cycle 11 runs (`4,257 -> 1,054 B`, `100.0%` block, `0.0%` FP, `13–19 us` p50). | **`VERIFIED`** | Retain `75.24% (4.04x)` scoped to `monaa_bench` (`corpus_sha256: 699033ea...`) with latency reported honestly (`13–19 us` p50 / `22–43 us` p99). |

---

## 8. Required Wording Corrections

### 8.1 Reconciled Directly in This Cycle (Gate 7)

The minimum source markdown files in this repo were updated so no unreconciled headline claims remain in Markdown documentation:
1. **[`README.md`](file:///Users/aniruddharoy/Desktop/monaa-guard/README.md):** Retired `76.4%`, `4.24x`, `6–9 us p50–p99`, `3.5x–3.7x`, and extrapolated `$7.81 – $13.39` local dollar math; split in-process policy latency (`<= 27 us` p50) from in-process compaction latency (`154–165 us` p50 / `250–316 us` p99) and CLI `hook pre-tool` spawn latency (`2.21–2.78 ms` p50); separated pinned synthetic clean suite (`81.90% / 5.52x`), noisy suite (`99.01%`), `monaa_bench` (`75.24% / 4.04x`), and live `./bench.sh` (`86.2%–87.0% / 7.25x–7.72x`); and labeled `17.8x` explicitly as a historical closed-cloud provider KV-prefix billing ratio rather than local compaction. Preserved zero trailing whitespace / non-inflation compliance (`compactor::tests::minified_js_bundle...` passing).
2. **[`AGENTS.md`](file:///Users/aniruddharoy/Desktop/monaa-guard/AGENTS.md) & [`CLAUDE.md`](file:///Users/aniruddharoy/Desktop/monaa-guard/CLAUDE.md):** Updated header summary and trial bullet so `17.8x` is labeled a historical KV-prefix billing ratio ref (not local compaction) and `27 µs` is scoped to `<= 27 µs p50 in-process` vs `~2.2–2.8 ms` p50 CLI hook.

### 8.2 Proposed Corrections for Code-Embedded Strings & External Surfaces (Deferred Out of Cycle 11 Code Scope)

Because Gate 7/Scope forbade changing Rust production strings (`mcp.rs`, `compactor.rs`, `cli.rs`, `license.rs`, `main.rs`), installers (`install.sh`, `install.ps1`), release manifests (`server.json`, `.github/workflows/release.yml`), or separate external repos (`monaa.tech`, `monaa.dev`, `llms.txt`, Brand Brain), apply the following exact wording fixes in a follow-on release/marketing cycle:

1. **`crates/monaa-guard/src/mcp.rs:2119, 2121, 2173, 2186`** (`monaa_connect` response strings currently containing `"76.4% / 4.24x local reduction, 6-9 us compaction, 27 us wire-shield"`):
   - Replace with: `"Free Unlimited Local Apache-2.0 (75.24% / 4.04x monaa_bench; 81.90% / 5.52x synthetic clean suite; <= 27 us p50 in-process wire-shield)"` and `"ready (local compactor active; 159-165 us p50 / 250-316 us p99 on 33-39 KiB clean payloads)"`.
2. **`crates/monaa-guard/src/compactor.rs:2328, 2335, 2337, 2354-2401`**, **`license.rs:14`**, **`main.rs:256, 262, 298, 313, 315`**, **`cli.rs:163`**, **`mcp.rs:223, 1899`**:
   - Scope `"27 us wire shield"` -> `"in-process <= 27 us p50 wire shield"` and `"17.8x M-PrefixLock KV Cache"` -> `"17.8x M-PrefixLock KV-Prefix Billing Ref"`. *(Verify any display-width / `guard_tdd` card assertions simultaneously.)*
3. **`install.sh:190` & `install.ps1:130`**: Change `"7-day 17.8x cloud trial"` -> `"7-day cloud M-PrefixLock trial (KV-prefix billing alignment)"`.
4. **`server.json:5` & `.github/workflows/release.yml:213`**: Reconcile tool count (`"8 tools"` vs `9` tools when `monaa_connect` ships in `v0.2.x`).
5. **External Website / `llms.txt` / Brand Brain (`monaa.tech`, `monaa.dev`, `edge-worker`):** Apply identical separation (`75.24% / 4.04x` `monaa_bench`, `81.90% / 5.52x` synthetic clean suite, `<= 27 us p50 in-process` vs `~2.2–2.8 ms p50` CLI hook, retire `76.4%/4.24x`, `6-9 us p50-p99`, and `3.5x–3.7x`, and label `17.8x` as historical cloud billing ratio only).

---

## 9. Files Changed

| Classification | Exact Paths | Verification / Digest Status |
| :--- | :--- | :--- |
| **Pre-Existing Dirty Files Preserved Unchanged (`10/10`)** | `crates/monaa-guard/src/compactor.rs`, `hook.rs`, `init.rs`, `mcp.rs`, `policy.rs`, `recovery.rs`, `tests/guard_tdd.rs`, `tests/rlvr_output_quality_gate.rs`, `tests/rlvr_tdqs_gate.rs`, `tests/schema_pin_tdd.rs` | `IDENTICAL_TO_GATE0=True` (byte-for-byte `git diff HEAD` match against `pre-existing-working-tree.patch`; policy & compactor logic untouched) |
| **Explicitly Verified Clean / Unchanged** | `crates/monaa-guard/src/cloud_shim.rs`, `schema_pin.rs`, `bin/monaa_guard_http.rs`, `setup.rs`, `server.json`, `glama.json`, `benchmarks/bench-latest.json` | Empty `git diff --name-only` |
| **Modified Source / Bench Code** | [`crates/monaa-guard/src/bin/monaa_bench.rs`](file:///Users/aniruddharoy/Desktop/monaa-guard/crates/monaa-guard/src/bin/monaa_bench.rs) | Extended with `--manifest <PATH>` mode (`monaa-claims-v1`); `0` `unsafe`, `0` `.unwrap()`/`.expect()`, `0` lint suppressions |
| **Modified Documentation (Gate 7)** | [`README.md`](file:///Users/aniruddharoy/Desktop/monaa-guard/README.md), [`AGENTS.md`](file:///Users/aniruddharoy/Desktop/monaa-guard/AGENTS.md), [`CLAUDE.md`](file:///Users/aniruddharoy/Desktop/monaa-guard/CLAUDE.md) | Scoped claims strictly to verified Cycle 11 metrics; non-inflation check (`README.md + server.json`) green |
| **New Benchmark Corpus & Manifest** | [`benchmarks/claims/README.md`](file:///Users/aniruddharoy/Desktop/monaa-guard/benchmarks/claims/README.md), [`benchmarks/claims/manifest.json`](file:///Users/aniruddharoy/Desktop/monaa-guard/benchmarks/claims/manifest.json), [`benchmarks/claims/results-cycle11.json`](file:///Users/aniruddharoy/Desktop/monaa-guard/benchmarks/claims/results-cycle11.json), `benchmarks/claims/corpus/*` (`8` synthetic files) | Manifest hash `105b97f60de7635c...` validated; zero private paths; zero secrets |
| **New Test File** | [`crates/monaa-guard/tests/claims_bench_tdd.rs`](file:///Users/aniruddharoy/Desktop/monaa-guard/crates/monaa-guard/tests/claims_bench_tdd.rs) | Verifies `--manifest` JSON schema, manifest SHA-256, `7` required categories, `100%` block, `0%` FP |
| **New Audit Report** | [`audit/11_claims_reconciliation_cycle.md`](file:///Users/aniruddharoy/Desktop/monaa-guard/audit/11_claims_reconciliation_cycle.md) | This deliverable (`12` sections) |

---

## 10. Quality Gate (Post-Final-Edit `task-1465` & `task-1455`)

| Exact Command | Exit Code | Result / Counts | Evidence File |
| :--- | :--- | :--- | :--- |
| `cargo fmt --all -- --check` | `0` | Clean formatting | `/tmp/monaa-claims-cycle-20261210T070626Z/fmt.txt` |
| `NO_PROXY=127.0.0.1,localhost no_proxy=127.0.0.1,localhost cargo clippy --workspace --all-targets --all-features --locked -- -D warnings` | `0` | Zero warnings (`5.46s` compile) | `/tmp/monaa-claims-cycle-20261210T070626Z/clippy.txt` |
| `NO_PROXY=127.0.0.1,localhost no_proxy=127.0.0.1,localhost cargo test --workspace --all-targets --locked --no-fail-fast` | `0` | **`86 passed; 0 failed; 2 ignored`** (`30` `--lib`, `1` `claims_bench_tdd`, `20` `guard_tdd`, `1/1 ign` `live_model_eval`, `1/1 ign` `mt_bench`, `1` `net_token_bench`, `1` `rlvr_output_quality_gate`, `1` `rlvr_tdqs_gate`, `4` `schema_pin_tdd`, `20` `security_regressions`, `6` `setup_tdd`) | `/tmp/monaa-claims-cycle-20261210T070626Z/full-tests.txt` |
| `NO_PROXY=127.0.0.1,localhost no_proxy=127.0.0.1,localhost cargo run --release -p monaa-guard --bin monaa_bench --locked -- --out "$EV/final-monaa-bench.json"` | `0` | `p50=19us p95=32us p99=43us`, `strip=75.24% (4.04x)`, `100.0%` adv block, `0.0%` benign FP | `/tmp/monaa-claims-cycle-20261210T070626Z/final-monaa-bench.json`, `final-monaa-bench.txt` |
| `NO_PROXY=127.0.0.1,localhost no_proxy=127.0.0.1,localhost cargo run --release -p monaa-guard --bin monaa_bench --locked -- --manifest benchmarks/claims/manifest.json --out "$EV/final-claims-results.json"` | `0` | `manifest_sha256=105b97f60de7`, `clean_cut=81.90% (5.52x)`, `wire_p50=12us`, `wire_p99=21us`, `adv_blk=100.0%`, `fp=0.0%` | `/tmp/monaa-claims-cycle-20261210T070626Z/final-claims-results.json`, `benchmarks/claims/results-cycle11.json` |
| `git diff --check` & Gate 9 code/secret scan | `0` | `0` whitespace errors; `0` `unsafe`/prod `unwrap`/`expect`/`#[allow]`/`#[ignore]`; `0` secret hits or `/Users/` paths across `16` scanned files + `audit/11` | `task-1455` / final check |

- **Pre-existing Ignored Tests Note:** Only the `2` pre-existing live-API integration tests (`live_model_eval.rs:986`, `mt_bench.rs:1019`) remain `#[ignore]`.

---

## 11. Remaining Unknowns

1. **Closed-Cloud `M-PrefixLock` (`17.8x`):** The server-side canonicalizer, KV-cache hit rate, and DeepSeek invoice reconciliation across `190.37M+` tokens live outside this repository and were not empirically reproduced locally.
2. **Claude Free 5h Window Turns (`3.5x–3.7x`):** No local or automated multi-turn harness in this repository reproduces session turn-window capacity; removed from `README.md` pending an actual turn-counting evaluation harness.
3. **External Marketing Files Outside Repository (`monaa.tech`, `monaa.dev`, `llms.txt`, Brand Brain):** Sibling website/edge-worker repositories still host external copy not touched or inspected by Cycle 11 inside `/Users/aniruddharoy/Desktop/monaa-guard`.
4. **x86_64 Linux Hardware Latency Profile:** Cycle 11 measurements ran on `macOS 15.3.1` (`aarch64` M-series laptop); CI Linux VM latency percentiles (`ubuntu-latest`) were not sampled directly in this local cycle.

---

## 12. Next-Cycle Recommendation

**Recommended Next Cycle:** **`B. MG-01/MG-12 HTTP transport threat model and parser hardening`**  
**Reason:** With local Wire-Shield path/command checks hardened (Cycles 09–10) and local benchmark/documentation claims reconciled (Cycle 11), `monaa-guard-http` (`src/bin/monaa_guard_http.rs`) OAuth/HTTP/JSON-RPC parser ambiguity and remote transport attack surfaces remain the highest-severity unaudited production boundary before live promotion.
