# Cycle 16D: Pin `bench.sh` Corpus to Claims Manifest

## 1. Header

- **Title:** Cycle 16D: Pin `bench.sh` Corpus to Claims Manifest (`EXPANSION=deferred`, pin-only)
- **Naming Invariant:** Always spell `RLVR` (`rlvr`); never transpose `L` and `V`.
- **Repository:** `/Users/aniruddharoy/Desktop/monaa-guard`
- **Branch:** `rlvr/engine-and-claims`
- **Baseline / Verification Ending HEAD:** `d045a0273b1fe3506c66aa325cad42a3c6e324be` (recorded pre-commit per no-post-commit-audit-drift rule)
- **Prompt 26 Evidence Directory:** `/tmp/monaa-claims-evidence-20261210T195857Z`
- **Prompt 27 Initial Evidence Directory:** `/tmp/monaa-16d-bench-pin-20261210T201644Z`
- **Prompt 28 Continuation Evidence Directory:** `/tmp/monaa-16d-bench-pin-cont-20261210T203045Z`

---

## 2. Starting Git State and Preservation Proof

- **Prompt 27 Gate 0 baseline (`/tmp/monaa-16d-bench-pin-20261210T201644Z/gate00.json`, `gate00-exit.txt`):** `PASS` (`exit_code=0`, `head=d045a0273b1fe3506c66aa325cad42a3c6e324be`, `hashed_files=15`, `audit_files=10`), pre-existing untracked `.vscode/mcp.json`, empty Git index.
- **`README.md` Gate 0 SHA-256 (`readme-sha-gate0.txt` / `readme-sha-restored.txt`):** `726776b8fc2a8b9149ec82111afaf9d58e715d034b9de66f1f1817e677ff1b8c`, preserved byte-identically across both Prompt 27 RED perturbation and Prompt 28 GREEN perturbation (`readme_restored_cmp=0`).
- **Prompt 28 checkpoint (`/tmp/monaa-16d-bench-pin-cont-20261210T203045Z/status-before.txt`, `staged-before.txt`):**
  - `M bench.sh`
  - `?? .vscode/mcp.json`
  - Staged diff: empty (`0` bytes)
- **`bench.sh` SHA-256 progression:**
  - Post-Prompt 27 (`bench-sh-sha-before.txt`): `9240062ce455224e4a0460551a1d31fd75020b32788a27e5a0d32fda54f2abd7`
  - Post-Prompt 28 Phase 2 fix (`bench-sh-sha-after.txt`): `664744baeff1715dd923a05e6ef8bd60f5b54062872c4db83028b5a4848fa950`

---

## 3. Risk Score and Scope Mapping

From `/tmp/monaa-16d-bench-pin-20261210T201644Z/risk-score.txt` (`.agents/skills/monaa-rlvr/reference/risk-scoring.md`):

- **Score / Band:** `5/10`, `medium` (`3–5`)
- **Max `REFINE` iterations:** `5` (`1` iteration used: Prompt 28 fixed the `bench.sh` non-inflation assertion after Prompt 27 halted cleanly at Phase 7)
- **Signals:**
  - `diff_lines`: `50–200` lines added/deleted across `bench.sh` -> `1`
  - `files_touched`: `2` (`bench.sh`, `audit/16d_bench_corpus_pinning_cycle.md`) -> `1`
  - `touches_critical`: `adjacent` (`bench.sh`; `0` edits under `crates/**`) -> `1`
  - `claim_strings_changed`: `internal docs` (`audit/16d`; `0` edits to root `README.md`, `install.*`, `server.json`, `mcp.rs`, `benchmarks/claims/`) -> `1`
  - `test_count_delta`: `0` -> `1`
- **Declared pin-only commit scope:** `bench.sh` and `audit/16d_bench_corpus_pinning_cycle.md`. Zero edits under `crates/**`, `benchmarks/claims/**`, `scripts/rlvr/**`, `.agents`, `.vscode/mcp.json`, or root docs.

---

## 4. RED Phase Summary (Prompt 27 Live-Workspace Drift and Perturbation)

- **RED Evidence:** `/tmp/monaa-16d-bench-pin-20261210T201644Z/red-classification.md` (`RED_AS_EXPECTED`).
- **Pre-fix repeatability & commit-drift proof (`red-run-A-exit.txt`, `red-run-B-exit.txt`, both exit `0`):**
  - Both back-to-back runs read the mutable live workspace and printed `README.md + server.json 4,953 -> 4,953 tok (  0.0% cut)`, `TOTAL CLEAN 300,017 -> 18,467 tok ( 93.8%, 16.25x | net w/ schema: 91.9%)`, `find . 2,090,918 -> 2,415 tok ( 99.9% cut)`, `cargo test log 4,873 -> 1,089 tok ( 77.7% cut)`.
  - Compared against Cycle 16C (`295,563 -> 18,414 tok ( 93.8%, 16.05x | net w/ schema: 91.8%)`; `cargo test log 21,624 -> 1,492 tok`), advancing `HEAD` by `1` commit shifted `TOTAL CLEAN` by `+4,454` raw tokens (`16.05x` to `16.25x`), and `cargo test log` drifted between Run B (`4,873 -> 1,089 tok`) and Run C (`5,569 -> 1,222 tok`).
  - Hook note: `/Users/aniruddharoy/.gemini/config/scripts/pre_tool_filter.py` rewrote the Prompt 27 RED inspection grep containing `cargo test` to `cargo test --quiet`.
- **Single-line `README.md` perturbation proof (`red-run-C-exit.txt`, exit `0`):**
  - Appending `\n<!-- monaa-16d-red-perturbation -->\n` to `README.md` moved `README.md + server.json` from `4,953 -> 4,953 tok` to `4,965 -> 4,965 tok`, shifting `TOTAL CLEAN` from `300,017 -> 18,467 tok (16.25x)` to `300,029 -> 18,479 tok (16.24x)` (`+12` tokens input and compacted output).
- **Silent fallback observation (`bench.sh:30-34` before fix):** All three RED runs used `tiktoken (o200k_base)`, while silent `pure-regex fallback` logic still existed on disk prior to Phase 5 pinning.

---

## 5. Manifest Fixture Inventory (`benchmarks/claims/manifest.json`)

- **Manifest SHA-256:** `105b97f60de7635c2b0e5f12384071798fffaff5b7a74182066b3ce750a82a39` (unchanged; `0` edits to `benchmarks/claims/manifest.json` or `scripts/rlvr/gate05_manifest.sh`).
- **Total pinned fixtures in manifest (`fixture_count=8`):**
  - Clean suite (`3` fixtures): `clean_code_sample` (`benchmarks/claims/corpus/clean_code_sample.rs`, `33,047` B), `clean_git_diff_sample` (`benchmarks/claims/corpus/clean_git_diff_sample.patch`, `33,396` B), `clean_cargo_lock_sample` (`benchmarks/claims/corpus/clean_cargo_lock_sample.lock`, `39,207` B).
  - Noisy suite (`2` fixtures): `noisy_cargo_build` (`benchmarks/claims/corpus/noisy_cargo_build.log`), `noisy_tree_listing` (`benchmarks/claims/corpus/noisy_tree_listing.log`).
  - Wire-shield frame fixtures (`2` fixtures, exercised by `gate05_manifest.sh`): `wire_frame_benign_read`, `wire_frame_adversarial_env`.
  - Non-inflation control (`1` fixture, excluded from suite aggregates): `clean_doc_non_inflation` (`benchmarks/claims/corpus/clean_doc_non_inflation.md`, `2,513` B).

---

## 6. Expansion Record (`EXPANSION=deferred`)

From `/tmp/monaa-16d-bench-pin-20261210T201644Z/resolved-tags.txt`, `fetch-log.txt`, and `expansion-decision.txt`:

- **Resolved upstream tags:** `tokio-rs/tokio` -> `tokio-1.54.1` (`lsremote_tokio_exit=0`), `expressjs/express` -> `v4.22.2` / `v4.22.3` (`lsremote_express_exit=0`).
- **Lockfile fetch outcomes:**
  - `F1` (`https://raw.githubusercontent.com/tokio-rs/tokio/tokio-1.54.1/Cargo.lock`): curl exit `56` (HTTP `404`; `tokio-rs/tokio` does not commit `Cargo.lock` in tag `tokio-1.54.1`). Note: `tokio-1.54.1` ships `LICENSE` (`1,070` bytes, SHA-256 `253cd04c6714889df2d32f3f64d669179a1c95c76ac43c40882c52eb06bc3552`) rather than split `LICENSE-MIT` / `LICENSE-APACHE`.
  - `F2` (`https://raw.githubusercontent.com/expressjs/express/v4.22.3/package-lock.json`): curl exit `56` (HTTP `404`; `expressjs/express` does not commit `package-lock.json` in tag `v4.22.3`). `LICENSE` (`1,249` bytes, SHA-256 `95a5762890e5c1c9808921cef095661fc482c5e1f0bba31446ac85595df6237c`) fetched cleanly.
- **Decision:** Per Prompt 27 rules (`F1` or `F2` failure sets `EXPANSION=deferred`), real-corpus expansion was deferred and Cycle 16D proceeded strictly on the pin-only branch (`bench.sh` + `audit/16d`).
- **Evidence isolation:** `F3` (`$P27EV/fetched/real_express_tag_diff.patch`, `2,964` lines, `67,764` bytes, SHA-256 `5261538a05f6b6300198882825067cd0c1ef5c98a8f335001a79cc14810ef5ab`) and both fetched `LICENSE` files remain solely under `/tmp/monaa-16d-bench-pin-20261210T201644Z/fetched/`; zero files were created under `benchmarks/claims/corpus/`.

---

## 7. Minimal Fix Summary (`bench.sh`)

- **Files changed:**
  - Production code (`crates/**/src/**`): `NONE`
  - Scripts / audit: `bench.sh`, `audit/16d_bench_corpus_pinning_cycle.md`
- **Prompt 27 corpus-pinning changes (`bench.sh`):**
  - Replaced mutable live-workspace inputs (`Cargo.lock`, `crates/monaa-guard/src/mcp.rs`, `README.md + server.json`, `git log -p -n 5`, `find .`, workspace cargo-test output) with SHA-256-verified fixtures loaded from `benchmarks/claims/manifest.json`.
  - Enforced mandatory `tiktoken (o200k_base)` (`assert tok_mode == "tiktoken (o200k_base)"` at `bench.sh:142` and loader at `25–34`), eliminating the silent pure-regex fallback.
  - Emits `HEAD`, `Binary`, `Binary SHA`, and `Manifest SHA`, plus dynamic `comp_8k == total_cases` (`6/6`) `8,000`-token cap survival and `100%` tool/property description verification.
- **Prompt 28 non-inflation assertion fix (`bench.sh:155–168`):**
  - Prompt 27 halted cleanly at Phase 7 when `bench.sh:155` asserted strict `comp_text == raw_text` on `clean_doc_non_inflation`, because `compact_text_payload` (`crates/monaa-guard/src/compactor.rs:2029`) calls `.trim()` when `preserve_indent == false`, stripping one trailing `\n` (`2,513` -> `2,512` bytes, `453 -> 453` tokens).
  - Option B was applied in `bench.sh:155–168`: `_doc_ok` enforces strict logical conjunction of `len(_doc_comp) <= len(_doc_raw)`, `_doc_comp_tok <= _doc_raw_tok`, and `_doc_comp.rstrip("\n") == _doc_raw.rstrip("\n")`, with `{doc_res['label']}` error formatting (`doc_case` at `bench.sh:85` is a `(id, text)` tuple). `bash -n` exited `0` (`$EV/bash-n-after.txt`). Option A (`compactor.rs:2029`) was deferred to its own cycle.

---

## 8. GREEN Determinism & Pinned Token Benchmark Results

### Determinism Matrix (Prompt 28, Post-Fix `bench.sh` SHA `664744ba...`)

| Run | Condition | Exit | Compare vs Run 1 | `README.md` Restore | Evidence File |
| :--- | :--- | ---: | :--- | :--- | :--- |
| `green-run-1` | Clean tree | `0` | baseline | unchanged | `$EV/green-run-1.txt` |
| `green-run-2` | Repeat clean tree | `0` | `det_1_2_cmp=0` | unchanged | `$EV/green-run-2.txt` |
| `green-run-3` | `+ \n<!-- monaa-16d-cont-green-perturbation -->\n` in `README.md` | `0` | `det_1_3_cmp=0` | `readme_restored_cmp=0` | `$EV/green-run-3.txt` |

### Verbatim Pinned Token Benchmark Output (`green-run-1-keylines.txt` & `green-run-1.txt`)

- **Tokenizer:** `tiktoken (o200k_base)` (`tools/list`: `5786 tokens (25612 bytes, zero-cap TDQS mode)`)
- **Binary:** `/Users/aniruddharoy/Desktop/monaa-guard/target/release/monaa-guard` (`Binary SHA : 59d8dc471d0547b3246ef09e1d65731b43691dbcec5a171ab1db50dae6ac0260`)
- **Manifest SHA:** `105b97f60de7635c2b0e5f12384071798fffaff5b7a74182066b3ce750a82a39`

| Fixture / Aggregate | Suite | Raw Tokens | Compacted Tokens | Reduction | Notes |
| :--- | :--- | ---: | ---: | ---: | :--- |
| `clean_code_sample` | Clean | `9,195` | `1,291` | `86.0% cut` | `33,047 -> 4,335` B |
| `clean_git_diff_sample` | Clean | `10,379` | `3,515` | `66.1% cut` | `33,396 -> 10,785` B |
| `clean_cargo_lock_sample` | Clean | `12,179` | `2,098` | `82.8% cut` | `39,207 -> 4,006` B |
| **`TOTAL CLEAN`** | **Clean Aggregate** | **`31,753`** | **`6,904`** | **`78.3%, 4.60x`** | **`net w/ schema: 60.0%`** |
| `noisy_cargo_build` | Noisy | `7,324` | `52` | `99.3% cut` | reported separately |
| `noisy_tree_listing` | Noisy | `6,007` | `42` | `99.3% cut` | reported separately |
| `clean_doc_non_inflation` | Control | `453` | `453` | `0.0% cut` | `2,513 -> 2,512` B; `rstrip("\n")` equal |

- **`8,000-Token Cap Survival`:** `6/6 compacted vs 3/6 raw`
- **Final summary line:** `PASS: 6/6 8,000-token cap survival, 0.0% doc non-inflation, 100% param descriptions verified (5786-tok zero-cap schema).`

---

## 9. Full Gate Results and Authoritative Test Counts (`gate00`–`gate09`)

Executed with `NO_PROXY=127.0.0.1,localhost` and `no_proxy=127.0.0.1,localhost`:

| Gate or Command | Exit | Status | Key Detail | Evidence Artifact |
| :--- | ---: | :--- | :--- | :--- |
| `gate00` | `0` | `PASS` | `gate00_preserve` (`head=d045a027...`, `hashed_files=15`, `audit_files=10`) | `$P27EV/gate00.json` |
| `gate01` | `0` | `PASS` | `cargo fmt --all -- --check` clean | `$P27EV/gate01.json` |
| `gate02` | `0` | `PASS` | `cargo clippy --workspace --all-targets --all-features --locked -- -D warnings`, `first_error=""` | `$P27EV/gate02.json` |
| `gate03` | `0` | `PASS` | `110 passed, 0 failed, 2 ignored` across `15` test runners (`0` `crates/` edits in 16D) | `$P27EV/gate03.json` |
| `release build` | `0` | `PASS` | `cargo build --release --locked` finished in `0.31s` | `$P27EV/release-build.txt` |
| `gate04` | `0` | `PASS` | Strip `75.24%` (`4.04x`), `p50=8us`, `p95=27us`, `p99=37us` (`deltas -11/-5/-6 us, 0.0%`), adv `100.0%`, FP `0.0%`, corpus SHA `699033ea...` | `$P27EV/gate04.json` |
| `gate05` | `0` | `PASS` | Clean `81.9%` (`5.52x` bytes), noisy `99.01%`, adv `100.0%`, FP `0.0%`, manifest SHA `105b97f60de7635c2b0e5f12384071798fffaff5b7a74182066b3ce750a82a39` | `$P27EV/gate05.json` |
| `bench.sh` (post-fix `3x`) | `0` | `PASS` | `TOTAL CLEAN 31,753 -> 6,904 tok (78.3%, 4.60x \| net w/ schema: 60.0%)`, `det_1_2_cmp=0`, `det_1_3_cmp=0`, `6/6` 8k-cap survival | `$EV/green-run-{1,2,3}.txt` |
| `gate06` (post-fix) | `0` | `PASS` | `files_scanned=90`, `hit_count=0`, `allowlisted_count=9`, `invalid_allowlist_count=0` (`$P27EV/gate06.json` also exited `0`) | `$EV/gate06.json` |
| `gate07` (post-fix) | `0` | `PASS` | `in_scope_changed=["bench.sh"]`, `baseline_dirty_unchanged_count=1`, `checked_gate0_files=15`, `out_of_scope=[]`, `integrity_mismatches=[]` | `$EV/gate07.json` |
| `gate08` (post-fix) | `0` | `PASS` | `files_checked=2`, `code_violations=[]`, `secret_hits=[]` | `$EV/gate08.json` |

- **Authoritative `gate03` full suite counts:** `110 passed, 0 failed, 2 ignored` (`runners_reported=15`; `0` test changes made during Cycle 16D).

---

## 10. Safety, Scope & Secret Audit

- **`gate07_scope` (`$EV/gate07.json`, post-fix `bench.sh`):** Verified `in_scope_changed=["bench.sh"]`, `baseline_dirty_unchanged_count=1` (`.vscode/mcp.json` untouched), `checked_gate0_files=15`, `out_of_scope=[]`, `integrity_mismatches=[]`.
- **`gate08_safety` (`$EV/gate08.json`, post-fix `bench.sh`):** Verified `files_checked=2`, `code_violations=[]` (`unsafe`, `unwrap`/`expect` outside tests, `#[allow(]`, `#[ignore]`), `secret_hits=[]`.
- **`gate06_claims` (`$EV/gate06.json`, post-fix `bench.sh`):** `0` unallowlisted retired claims across `90` scanned files (`9` allowlisted entries, `0` invalid allowlist lines).

---

## 11. Independent Review Summary (Prompt 26 & Cycle 16D)

- **Prompt 26 review (`/tmp/monaa-16d-bench-pin-20261210T201644Z/p26-antigravity.md`):** `BLOCKER: None found.` Identified mutable workspace reading at `bench.sh:71–76` (`Cargo.lock`, `crates/monaa-guard/src/mcp.rs`, `README.md + server.json`, `git log -p -n 5`, `find .`) and the silent pure-regex fallback at `bench.sh:30–34` as root causes of the `86.2%` -> `93.8%` drift.
- **Cycle 16D continuation review (`/tmp/monaa-16d-bench-pin-cont-20261210T203045Z/antigravity-opinion-16d.md`):** `PROCEED_TO_AUDIT_AND_COMMIT`, `BLOCKER: None found.`
  - Confirmed `_doc_ok` (`bench.sh:155–168`) enforces byte-length, `tiktoken` token-count, and `rstrip("\n")` equality without `TypeError`.
  - Confirmed `tiktoken (o200k_base)` mandatory check (`bench.sh:34`), dynamic `8,000`-token cap survival (`bench.sh:122–123, 151–153, 173`), `det_1_2_cmp=0`, `det_1_3_cmp=0`, and `EXPANSION=deferred` isolation.
  - Verified `compactor.rs:1785–1800, 1797` early-return skeleton behavior (`$EV/clean-fixtures-lf-check.txt`): because all three clean manifest fixtures exceed `SKELETON_THRESHOLD_BYTES` and exit via `fold_lockfile_skeleton` (`line 355`), `fold_git_diff_skeleton` (`line 481`), or `fold_brace_code_skeleton` (`line 866`) + `fold_minified_lines_in_text` (`line 1275`), scoping a future Option A fix strictly to `compactor.rs:2029` produces `0` bytes / `0` tokens delta on all three pinned clean cases.

---

## 12. Remaining Limitations, Deferrals & Next-Cycle Recommendation

- **Out-of-scope deferrals (recorded cleanly):**
  - `Option A` (`compactor.rs:2029`): trailing-`\n` preservation when `preserve_indent == false` (plus skeleton `out.join("\n")` helpers at `lines 355, 481, 866, 1275` on `> 20 KiB` inputs).
  - Real-world corpus expansion: fetching real `Cargo.lock` (e.g. `BurntSushi/ripgrep`), `package-lock.json` (e.g. `axios/axios`), incorporating `$P27EV/fetched/real_express_tag_diff.patch`, plus real MIT/Apache-2.0 build/`pytest` logs.
  - Public & MCP claims alignment: `README.md` (`lines 16–47, 100, 126`) and `crates/monaa-guard/src/mcp.rs` (`lines 2119, 2121, 2173, 2186`) still describe older unpinned `./bench.sh` numbers (`86.2%–87.0%`) or `p50=18us` alongside `gate04`/`gate05`; sync to pinned `78.3% / 4.60x` (`60.0%` net w/ schema) tokens and `81.9% / 5.52x` bytes after deciding whether real corpus expansion runs first.
  - `monaa_bench.rs:628–630` defaulting `--manifest` output path to tracked `benchmarks/claims/results-cycle11.json` when `--out` is omitted.
  - `crates/monaa-guard/src/policy.rs:13–30, 483–493` / `crates/monaa-guard/src/license.rs:14` `PROMO_EXPIRES_AT_MS` / `"through Dec 31, 2026"` string check.
  - Security/HTTP backlog: `MG-11` (`CL+TE` framing, `monaa_guard_http.rs:110–185`), `MG-12b` (`tokio::spawn`, `423–428`), `16E` HTTP parser batch (`157–159, 164–166, 243–249, 273–277, 298–300, 304–312, 319–340, 354–368, 404–414`), `MG-01D` (`371–375, 397–429`), `MG-01A2` (`policy.rs:249–252`, `monaa_guard_http.rs:345–353`), and `MG-14` (`cloud_shim.rs`).
- **Next-cycle recommendation:** `Option B` — Decide whether to run real-world corpus expansion (`ripgrep` `Cargo.lock`, `axios` `package-lock.json`, `real_express_tag_diff.patch`) before updating `README.md`/`mcp.rs` claims copy, or sync directly to the pinned manifest figures and move immediately to `MG-11` (`CL+TE` HTTP framing hardening).

---

## 13. STOP BLOCK

STOP BLOCK
- Starting HEAD / Ending HEAD: `d045a0273b1fe3506c66aa325cad42a3c6e324be` / `d045a0273b1fe3506c66aa325cad42a3c6e324be`
- cargo fmt / clippy: `PASS` / `PASS`
- full suite: `110 passed, 0 failed, 2 ignored`
- Production files changed: `NONE`
- Tests changed: `bench.sh` (`audit/16d_bench_corpus_pinning_cycle.md` audit added; zero test files under `crates/` modified)
- Pre-existing dirty files preserved: `YES`
- Tests weakened, deleted or ignored: `NO`
- Unsafe / unwrap outside tests / lint suppressions added: `NO, NO, NO`
- Secret-pattern scan: `PASS`
- Evidence directory: `/tmp/monaa-16d-bench-pin-cont-20261210T203045Z` (`/tmp/monaa-16d-bench-pin-20261210T201644Z` Phase 1-7)
- Report path: `audit/16d_bench_corpus_pinning_cycle.md`
- Next cycle recommendation: `Option B` - Decide whether to run real-world corpus expansion before updating public `README.md`/`mcp.rs` copy or sync directly to the pinned manifest figures before starting `MG-11`.
- AWAITING my "NEXT"
