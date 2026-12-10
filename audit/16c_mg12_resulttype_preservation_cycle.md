# Cycle 16C: MCP HTTP `resultType` Preservation (MG-12)

## 1. Header

- **Title:** Cycle 16C: MCP HTTP resultType Preservation (MG-12)
- **Naming Invariant:** Always spell `RLVR` (`rlvr`); never transpose `L` and `V`.
- **Baseline HEAD:** `61fa7c74011ed70b0d254e7d80da45d99105f77e`
- **Verification Ending HEAD:** `61fa7c74011ed70b0d254e7d80da45d99105f77e`
- **Full Verification Evidence Directory:** `/tmp/monaa-mg12-full-20261210T194443Z`
- **Fix Evidence Directory:** `/tmp/monaa-mg12-fixr-20261210T193755Z`
- **RED Evidence Directory:** `/tmp/monaa-mg12-red-20261210T192759Z`

---

## 2. Starting Git State and Preservation Proof

- **Repository:** `/Users/aniruddharoy/Desktop/monaa-guard`
- **Branch:** `rlvr/engine-and-claims`
- **HEAD before / after full gates:** `61fa7c74011ed70b0d254e7d80da45d99105f77e` / `61fa7c74011ed70b0d254e7d80da45d99105f77e` (`head-before.txt`, `head-after-gates.txt`)
- **Pre-gate `git status --short -uall` (`status-before.txt`):**
  - `M crates/monaa-guard/src/bin/monaa_guard_http.rs`
  - `?? .vscode/mcp.json`
- **Gate 0 result (`gate00-full.json`, `gate00-full-exit.txt`):** `PASS` (`exit_code=0`, `hashed_files=12`, `audit_files=9`, declared scope `crates/monaa-guard/src/bin/monaa_guard_http.rs`)
- **Scope file SHA-256 and byte count before / after gates (`scope-sha256-before.txt`, `scope-sha256-after-gates.txt`, `scope-sha-cmp.txt`):**
  - `1cbb6a784df5f6e54180580b2719f0d2528dd06b279f34c6e0ac6c5f5604830c` (`34185` bytes) both before and after gates (`scope_sha_cmp=0`)
  - Test-module SHA-256 (`#[cfg(test)]` lines `431–1022` to EOF) verified unchanged at `9a08094e2b31d4f12b595e3464242613b53113e522b92e8ccdfff12d725f2918` (`tests_sha_before_exit=0`, `tests_sha_after_gates_exit=0`)
- **Staged state:** Empty through the entire verification pipeline (`staged-before.txt` and `staged-after-gates.txt` both empty)

---

## 3. Risk Score

From `/tmp/monaa-mg12-fixr-20261210T193755Z/risk-score.txt` (`.agents/skills/monaa-rlvr/reference/risk-scoring.md`):

- **Score / Band:** `2/10`, `low` (`0–2`)
- **Max REFINE iterations:** `3`
- **Signals:**
  - `files_touched`: `1` (`crates/monaa-guard/src/bin/monaa_guard_http.rs`, `<= 1`) -> `0`
  - `touches_critical`: `adjacent` (`src/bin/monaa_guard_http.rs`) -> `1`
  - `claim_strings_changed`: `none` (`0`) -> `0`
  - `test_count_delta`: `0` vs pre-fix -> `1` (cumulative vs `HEAD`: `+2` -> `0`)
  - `diff_lines`: `1` line changed (`< 50` incremental) -> `0` (cumulative vs `HEAD`: ~`94` lines `50–200` -> `1`)
- **REFINE iterations:** `0`

---

## 4. RED Phase Summary

- **RED Evidence:** `/tmp/monaa-mg12-red-20261210T192759Z/red-classification.md`
- **Two HTTP regression tests added in Prompt 23 (`crates/monaa-guard/src/bin/monaa_guard_http.rs:931–1021`):**
  1. `tests::http_mg12_preserves_input_required_result_type_through_http` (`lines 931–972`)
  2. `tests::http_mg12_complete_connect_result_stays_complete_through_http` (`lines 974–1021`)
- **RED Classification:**
  - `http_mg12_preserves_input_required_result_type_through_http`: `RED_AS_EXPECTED` (`exit=101`)
  - `http_mg12_complete_connect_result_stays_complete_through_http`: `GREEN_AS_EXPECTED` (`exit=0`)
- **Defect evidence:** `http_mg12_preserves_input_required_result_type_through_http` panicked at `crates/monaa-guard/src/bin/monaa_guard_http.rs:958:9` with `left: Some(String("complete"))`, `right: Some(String("inputRequired"))`, while the response body still carried `"method":"elicitation/create"` and `"requestedSchema"` (`red-input-required.txt`). That proved `handle_post_mcp` (`monaa_guard_http.rs:307`) overwrote `"inputRequired"` produced by `call_monaa_connect` (`crates/monaa-guard/src/mcp.rs:2079`).
- **Test-module post-`fmt` SHA-256 (`#[cfg(test)]` to EOF):** `9a08094e2b31d4f12b595e3464242613b53113e522b92e8ccdfff12d725f2918`

---

## 5. Fix Phase Summary

- **File changed:** `crates/monaa-guard/src/bin/monaa_guard_http.rs`
- **Exact one-line production change at `crates/monaa-guard/src/bin/monaa_guard_http.rs:307` (`one-line-diff-proof.txt`):**
  - before: `res.insert("resultType".into(), json!("complete"));`
  - after: `res.entry("resultType").or_insert_with(|| json!("complete"));`
- **File size delta (`apply-fix.txt`):** `bytes_before=34175`, `bytes_after=34185`
- **Post-fix whole-file SHA-256:** `1cbb6a784df5f6e54180580b2719f0d2528dd06b279f34c6e0ac6c5f5604830c`
- **Test-module byte-identical proof after fix:** `tests_identical_after_fmt=True` (`one-line-diff-proof.txt`); SHA-256 from `#[cfg(test)]` (`line 431`) to EOF (`line 1022`) matches `9a08094e2b31d4f12b595e3464242613b53113e522b92e8ccdfff12d725f2918`.
- **Behavioral proof:** In `handle_post_mcp` (`monaa_guard_http.rs:304–312`), `res.entry("resultType").or_insert_with(|| json!("complete"))` leaves an `Entry::Occupied` `"resultType"` untouched — preserving `"inputRequired"` emitted by `call_monaa_connect` Case A (`mcp.rs:2075–2109`, line `2079`) and `"complete"` emitted by Cases B/C (`mcp.rs:2042–2057`, line `2048`) — while filling `"complete"` on `Entry::Vacant` responses (`tools/list` at `mcp.rs:2252–2258` and ordinary `tools/call` handlers at `mcp.rs:2259–2295`) that omit top-level `"resultType"`.
- **`_meta` insertion:** Line `308` (`res.insert("_meta".into(), meta_obj());`) remains unconditional and unchanged for `tools/list` and `tools/call`.

---

## 6. Full Gate Results Table

Executed with `NO_PROXY=127.0.0.1,localhost` and `no_proxy=127.0.0.1,localhost`:

| Gate or Command | Exit | Status | Key Detail |
| :--- | ---: | :--- | :--- |
| `gate00` | `0` | `PASS` | `gate00_preserve` (`head=61fa7c74...`, `hashed_files=12`, `audit_files=9`, `gate00-full.json`) |
| `gate01` | `0` | `PASS` | `cargo fmt --all -- --check` clean (`gate01.json`) |
| `gate02` | `0` | `PASS` | `cargo clippy --workspace --all-targets --all-features --locked -- -D warnings`, `first_error=""` (`gate02.json`) |
| `gate03` | `0` | `PASS` | `110 passed, 0 failed, 2 ignored` across `15` test runners (`gate03.json`) |
| `release build` | `0` | `PASS` | `cargo build --release --locked` finished in `13.22s` (`release-build.txt`) |
| `gate04` | `0` | `PASS` | Strip `75.24%` (`4.04x`), `p50=18us`, `p95=35us`, `p99=48us`, adv `100.0%`, FP `0.0%`, corpus SHA `699033ea...` (`gate04.json`) |
| `bench.sh` | `0` | `PASS` | `tools/list` `5786` tokens (`25612` bytes), clean `93.8%` (`16.05x`, net w/ schema `91.8%`), noisy `find.` `99.9%` / `cargo test log` `93.1%`, `6/6` 8k-cap survival, `0` tracked edits (`bench-sh.txt`) |
| `gate05` | `0` | `PASS` | Clean `81.9%` (`5.52x`), noisy `99.01%`, adv `100.0%`, FP `0.0%`, manifest SHA `105b97f60de7635c2b0e5f12384071798fffaff5b7a74182066b3ce750a82a39` (`gate05.json`) |
| `gate06` | `0` | `PASS` | `files_scanned=90`, `hit_count=0`, `allowlisted_count=9`, `invalid_allowlist_count=0` (`gate06.json`) |
| `gate07` | `0` | `PASS` | `in_scope_changed=["crates/monaa-guard/src/bin/monaa_guard_http.rs"]`, `baseline_dirty_unchanged_count=1`, `checked_gate0_files=12`, `out_of_scope=[]`, `integrity_mismatches=[]` (`gate07.json`) |
| `gate08` | `0` | `PASS` | `files_checked=2`, `code_violations=[]`, `secret_hits=[]` (`gate08.json`) |

---

## 7. Full Test Suite Counts

- **Authoritative `gate03` counts (`gate03.json`, `gate03-count-summary.txt`):** `110 passed, 0 failed, 2 ignored` across `15` test runners.
- **Expected count note:** Matches the expected Cycle 16C total (`+2` new MG-12 HTTP tests appended in Prompt 23 over Cycle 16B's `108` passing / `0` failing / `2` ignored baseline).
- **Focused Prompt 24R controls:** `11/11` HTTP tests passing in `monaa_guard_http.rs`; `8/8` `lib mcp::` tests passing (`0` failing, `22` filtered out), preserving `monaa_connect` Cases A/B/C without change.

---

## 8. Antigravity Independent Review Summary

- **Fix review (`/tmp/monaa-mg12-fixr-20261210T193755Z/antigravity-opinion-fix.md`):** `PROCEED_TO_FULL_VERIFY`, no blockers.
- **Full verification review (`/tmp/monaa-mg12-full-20261210T194443Z/antigravity-opinion-full.md`):** `PROCEED_TO_AUDIT_AND_COMMIT`, BLOCKER: `None found.`
- **Key follow-ups kept out of scope (deferred cleanly):**
  - `MG-12b` unbounded `tokio::spawn` (`crates/monaa-guard/src/bin/monaa_guard_http.rs:423-428`)
  - missing-`id` / `notifications/*` `202` branch (`crates/monaa-guard/src/bin/monaa_guard_http.rs:298-300`)
  - `OPTIONS` path scope (`crates/monaa-guard/src/bin/monaa_guard_http.rs:354-368`)
  - trimmed vs untrimmed `method` / `params.name` (`crates/monaa-guard/src/bin/monaa_guard_http.rs:243-249, 273-277, 304` vs `crates/monaa-guard/src/mcp.rs:2220, 2260`)
  - implicit `None` fallback (`crates/monaa-guard/src/bin/monaa_guard_http.rs:304-312`)
  - dead `Err(431)` (`crates/monaa-guard/src/bin/monaa_guard_http.rs:157-159, 319-340`)
  - duplicate headers (`crates/monaa-guard/src/bin/monaa_guard_http.rs:164-166`)
  - `CL+TE` (`crates/monaa-guard/src/bin/monaa_guard_http.rs:110-133, 168-183`)
  - trailing CLI flag (`crates/monaa-guard/src/bin/monaa_guard_http.rs:404-414`)
  - `MG-01D` (`crates/monaa-guard/src/bin/monaa_guard_http.rs:371-375, 397-429`)
  - `MG-01A2` (`crates/monaa-guard/src/policy.rs:249-252`, `crates/monaa-guard/src/bin/monaa_guard_http.rs:345-353`)
  - `MG-14` ambient proxy workaround (`audit/08_attack_surface_and_gap_inventory.md:409`)

---

## 9. Post-Verification Git State

- **HEAD unchanged before commit (`head-after-gates.txt`):** `61fa7c74011ed70b0d254e7d80da45d99105f77e` on branch `rlvr/engine-and-claims`
- **Nothing staged before audit write (`staged-after-gates.txt`):** empty (`0` bytes)
- **Post-gate `git status --short -uall` (`status-after-gates.txt`):**
  - `M crates/monaa-guard/src/bin/monaa_guard_http.rs`
  - `?? .vscode/mcp.json`
- **Audit file creation:** `audit/16c_mg12_resulttype_preservation_cycle.md` created only after all verification gates passed (recording pre-commit `HEAD` per the no-post-commit-audit-drift rule; `.vscode/mcp.json` and ignored `.agents/rlvr/state.json` remain uncommitted).

---

## 10. STOP BLOCK

STOP BLOCK
• Starting HEAD / Verification Ending HEAD: 61fa7c74011ed70b0d254e7d80da45d99105f77e / 61fa7c74011ed70b0d254e7d80da45d99105f77e
• cargo fmt / clippy: PASS / PASS
• full suite: 110 passed, 0 failed, 2 ignored
• Production files changed: crates/monaa-guard/src/bin/monaa_guard_http.rs
• Tests changed: crates/monaa-guard/src/bin/monaa_guard_http.rs (2 MG-12 HTTP regression tests added in Cycle 16C RED phase)
• Risk: 2/10, low
• MG-12: HTTP wrapper now preserves an existing resultType such as inputRequired while still defaulting absent resultType to complete
• Verification: release build, gate04 bench, bench.sh, gate05 manifest, gate06 claims, gate07 scope and gate08 safety passed
• Deferred: MG-12b, missing-id/notifications handling, OPTIONS path scope, dead Err(431), duplicate headers, CL+TE, trailing CLI flag, MG-01D, MG-01A2, MG-14
