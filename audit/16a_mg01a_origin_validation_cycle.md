# Cycle 16A: MG-01A Exact Origin Authority Validation

## 1. Naming Invariant

Always spell `RLVR` (`rlvr`); never transpose `L` and `V`.

## 2. Baseline and Scope

- **Repository:** `/Users/aniruddharoy/Desktop/monaa-guard`
- **Branch / `HEAD`:** `rlvr/engine-and-claims` / `d3b01fc64104c7b04d139e92397a3b0036e412f5`
- **Evidence directories:**
  - **RED phase (`RED_EV`):** `/tmp/monaa-mg01a-cycle-20261210T164455Z` (`/tmp/monaa-mg01a-cycle-20261210T164455Z/red-classification.md`)
  - **Fix and verification (`EV`):** `/tmp/monaa-mg01a-fix-20261210T165533Z`
- **Declared scope (`gate07-verify.json`):**
  - `crates/monaa-guard/src/bin/monaa_guard_http.rs`
  - `crates/monaa-guard/src/policy.rs`
  - `crates/monaa-guard/tests/security_regressions.rs`
- **Runtime-vs-test split:** Production runtime logic changed **only** in `crates/monaa-guard/src/policy.rs` (`validate_origin` and private helpers at lines `248–441`). `crates/monaa-guard/src/bin/monaa_guard_http.rs` changed **only** by appending a `#[cfg(test)] mod tests` module (`lines 344–447`, zero runtime handler changes), and `crates/monaa-guard/tests/security_regressions.rs` changed **only** by appending helper `mg01a_guard_with_origins` plus five `mg01a_` tests (`lines 1049–1246`).

## 3. Problem Statement

- `MG-01A` was split out of the broader `MG-01` HTTP/Origin finding (`/tmp/monaa-mg01-reason-cycle-20261210T162805Z/mg01-split-map.md`) as the first policy-independent security defect.
- Prior `LocalWireGuard::validate_origin` logic in `crates/monaa-guard/src/policy.rs:248–264` relied on ASCII-lowercased prefix matching (`lower.starts_with(&prefix.to_ascii_lowercase())`), accepting attacker-controlled authorities that shared a prefix with `http://localhost`, `http://127.0.0.1`, `vscode-webview://`, or `cursor://` (such as subdomain/suffix spoofs, `@` userinfo confusion, injected paths/queries/fragments, comma/whitespace lists, and malformed ports).
- Absent (`None`) and empty (`Some("")`, or whitespace trimmed to empty) `Origin` headers intentionally remain allowed in Cycle 16A because `MG-01A2` non-browser client policy is deferred.
- Webview host identity remains a known policy limitation: default `allowed_origins` entries `"vscode-webview://"` and `"cursor://"` carry opaque host IDs, so Cycle 16A enforced strict structural authority syntax (`[A-Za-z0-9-._]+` without paths, userinfo, or whitespace) rather than editor-origin identity verification.

## 4. RED Test Evidence

Every RED result is recorded in `/tmp/monaa-mg01a-cycle-20261210T164455Z/red-classification.md` (`2,218` bytes, `sha256: bb9f87d3d8654c2a0a48ac36e678c0c4ab3c554bd0a7c7f80314ab961e5c6b52`), and every post-fix result is recorded in `/tmp/monaa-mg01a-fix-20261210T165533Z/green-classification.md`.

| File | Test Name | RED Phase | Post-Fix (`REFINE #2`) | Summary |
| :--- | :--- | :--- | :--- | :--- |
| `crates/monaa-guard/tests/security_regressions.rs` | `mg01a_validate_origin_rejects_authority_spoofs` | Expected RED (`exit=101`) | GREEN (`exit=0`) | Reproduced all `19/19` default-policy spoofed authorities; all rejected after fix |
| `crates/monaa-guard/tests/security_regressions.rs` | `mg01a_custom_pinned_port_rejects_suffix_spoofs` | Expected RED (`exit=101`) | GREEN (`exit=0`) | Reproduced `2/2` pinned-port suffix spoofs (`:8443.evil`, `:8443/x`); both rejected after fix |
| `crates/monaa-guard/tests/security_regressions.rs` | `mg01a_already_blocked_regression_guards` | Expected GREEN (`exit=0`) | GREEN (`exit=0`) | Remained GREEN (`null`, `https://evil.attacker.example`, wrong/missing pinned port rejected) |
| `crates/monaa-guard/tests/security_regressions.rs` | `mg01a_benign_origins_remain_allowed` | Expected GREEN (`exit=0`) | GREEN (`exit=0`) | Remained GREEN (`None`, `Some("")`, localhost/127.0.0.1 variants, `HTTP://LOCALHOST:8188`, webview IDs, pinned `:8443`) |
| `crates/monaa-guard/tests/security_regressions.rs` | `mg01a_inspect_outbound_rejects_spoofed_origin` | Expected RED (`exit=101`) | GREEN (`exit=0`) | Reproduced `http://localhost.evil.test` bypass on both `McpHeaders.origin` and `params._meta.origin`; both return `PolicyDenied` (`-32022`) after fix |
| `crates/monaa-guard/src/bin/monaa_guard_http.rs` | `tests::http_mg01a_spoofed_origins_get_403` | Expected RED (`exit=101`) | GREEN (`exit=0`) | Reproduced HTTP `200 OK` bypass on all `19/19` spoofs via `handle_conn` `POST /mcp`; all return `HTTP/1.1 403` + `-32022` after fix |
| `crates/monaa-guard/src/bin/monaa_guard_http.rs` | `tests::http_mg01a_benign_origins_not_403` | Expected GREEN (`exit=0`) | GREEN (`exit=0`) | Remained GREEN (`HTTP/1.1 200 OK` on absent `Origin`, `http://localhost:3000`, `http://127.0.0.1:8188`, `vscode-webview://0a1b2c3d-ext-host`) |

In Cycle 16A RED (`/tmp/monaa-mg01a-cycle-20261210T164455Z/red-classification.md`), `mg01a_validate_origin_rejects_authority_spoofs` and `tests::http_mg01a_spoofed_origins_get_403` reproduced all `19` default-policy spoofs (`http://localhost.evil.test`, `http://LOCALHOST.EVIL.TEST`, `http://localhost.attacker.example:8188`, `http://127.0.0.1.nip.io`, `http://127.0.0.1.evil.test:3000`, `http://localhost@evil.example`, `http://localhost/evil`, `http://localhost?next=https://evil.example`, `http://localhost#frag`, `http://localhost:`, `http://localhost:abc`, `http://localhost:70000`, `http://localhost http://evil.test`, `http://localhost,http://evil.test`, `vscode-webview://evil.example/path`, `vscode-webview://bad host`, `vscode-webview://user@evil`, `cursor://evil/path`, `cursor://`), `mg01a_custom_pinned_port_rejects_suffix_spoofs` reproduced both `:8443.evil` and `:8443/x`, and `mg01a_inspect_outbound_rejects_spoofed_origin` reproduced both `McpHeaders.origin` and `params._meta.origin` paths. Append-only diffs for both test files were verified before and after `cargo fmt --all` in `/tmp/monaa-mg01a-cycle-20261210T164455Z/append-only-check.txt` (`PASS`, `fmt_check_exit=0`).

## 5. Minimal Fix

Implemented strict structural `Origin` authority validation in `crates/monaa-guard/src/policy.rs:248–441` (`/tmp/monaa-mg01a-fix-20261210T165533Z/policy-fix.patch`, `217` diff lines across 1 hunk, `+188 / -10` lines in `git diff --numstat`):

- **Structural parsing (`parse_origin_value`, `origin_matches_entry`):** Splits non-empty trimmed `Origin` strictly as `scheme://authority` (validating RFC-style scheme `[A-Za-z][A-Za-z0-9+-.]*`) without heap allocations on accepted requests.
- **Rejected authority syntax:** Rejects userinfo (`@`), paths (`/`), queries (`?`), fragments (`#`), whitespace, commas (`,`), empty hosts, leading/trailing/double dots, malformed ports (`:`, non-numeric ports, port `0`, or ports `> 65535`; ports require `1..=5` ASCII digits parsing to `1..=65535`).
- **Case sensitivity:** Compares `scheme` and `host` ASCII-case-insensitively (`eq_ignore_ascii_case`).
- **Portless vs pinned-port entries:** An allowlist entry **with** a port requires exact `(scheme, host, port)` equality (`port == Some(expected)`). An allowlist entry **without** a port allows the same `(scheme, host)` with either no port or any valid port (`1..=65535`).
- **Webview schemes:** `vscode-webview://` and `cursor://` require a non-empty ASCII host consisting strictly of letters, digits, `-`, `.`, and `_` (rejecting paths, userinfo, whitespace, and empty hosts such as incoming `cursor://`). Bare-scheme entries permit any valid non-empty webview host; host-pinned entries match ASCII-case-insensitively.
- **Preserved contracts & safety:** `"null"` and unparsable origins remain rejected; rejections emit `GuardError::PolicyDenied(format!("disallowed Origin `{raw}` blocked by local MCP wire policy"))` (JSON-RPC `-32022`); `GuardPolicy::default().allowed_origins` is unchanged (no `[::1]` or new defaults); zero new dependencies, regexes, `unsafe`, `unwrap` outside tests, `expect` outside tests, or lint suppressions were added (`gate08_safety`: PASS).

## 6. Focused Verification

Evidence archived in `/tmp/monaa-mg01a-fix-20261210T165533Z/green-classification.md`:

- **Targeted tests:** `7/7` new tests GREEN (`exit=0`, zero failures).
- **`REFINE` iterations:** `2` of `5` (`REFINE #1`: rewrote IPv6 `:port` branch using `?` for `clippy::question_mark`; `REFINE #2`: switched to single-pass byte validation, eliminated allowlist re-parsing, collapsed `if let`, and added `#[inline]` / `#[cold]` after pre-refine `t4_` Run 1 measured `28us (27042ns)`).
- **Frozen test integrity:** `cmp` on `monaa_guard_http.rs` and `security_regressions.rs` SHA-256 digests before vs after `policy.rs` edits exited `0` (`frozen_tests_cmp=0` in `/tmp/monaa-mg01a-fix-20261210T165533Z/frozen-tests-cmp.txt`).
- **Regression controls:** `guard_tdd` `t2` and `t14` exited `0` (`1` passing / `19` filtered out each); `cargo test -p monaa-guard --locked --lib -- --nocapture` exited `0` (`30` passing, `0` failed, `0` ignored).
- **Static checks:** `cargo fmt --all -- --check` exited `0` (`-- -v --check` emitted `3,995` bytes); `cargo clippy --workspace --all-targets --all-features --locked -- -D warnings` exited `0`.
- **Fix-phase release latency (`schema_pin_tdd::t4_`):** Ran twice after `REFINE #2`, printing `wire_p50=25us (24375ns)` (`doctor_p50=12us`) and `wire_p50=12us (11583ns)` (`doctor_p50=8us`), both `<= 27us`.
- **Risk score (`/tmp/monaa-mg01a-fix-20261210T165533Z/risk-score.txt`):** `5 / 10` (`medium` band: `diff_lines=503` -> `2`, `files_touched=3` -> `1`, `touches_critical=policy.rs` -> `2`, `claim_strings_changed=0`, `test_count_delta=+7` -> `0`).

## 7. Full Verification Gate Table

Executed with `NO_PROXY=127.0.0.1,localhost` and `no_proxy=127.0.0.1,localhost` (`/tmp/monaa-mg01a-fix-20261210T165533Z/verification-env.txt`):

| Gate | Exit | Key Observed Metrics | Verdict |
| :--- | ---: | :--- | :--- |
| `gate01_fmt` | `0` | `cargo fmt --all -- --check` clean; verbose `-- -v --check` = `3,995` B (`gate01-fmt-verbose.txt`) | `PASS` |
| `gate02_clippy` | `0` | Zero `-D warnings` errors across workspace (`gate02-verify.txt`) | `PASS` |
| `gate03_test` | `0` | `101 passed`, `0 failed`, `2 ignored` across `15` runners (`gate03-verify.json`, `gate03-runners.txt`) | `PASS` |
| `gate04_bench` | `0` | Strip `75.24%`, `4.04x`, `p50/p95/p99 = 18/35/53us`, adversarial `100.0%`, FP `0.0%` (`gate04-bench.json`) | `PASS` |
| `gate05_manifest` | `0` | Clean `81.9%`/`5.52x`, noisy `99.01%`/`100.71x`, wire `13/18/20us`, adv `100.0%`, FP `0.0%` (`gate05-manifest.json`) | `PASS` |
| `./bench.sh` | `0` | `6/6` compacted under `8k` cap (`totals clean 280,980 -> 18,603 tok`, `93.4%, 15.10x | net w/ schema: 91.3%`) (`bench-sh-verify.txt`) | `PASS` |
| `gate06_claims` | `0` | `files_scanned=90`, `hit_count=0`, `allowlisted_count=9`, `invalid_allowlist_count=0` (`gate06-verify.json`) | `PASS` |
| `gate07_scope` | `0` | `in_scope_changed=[monaa_guard_http.rs, policy.rs, security_regressions.rs]`, `baseline_dirty_unchanged_count=1`, `out_of_scope=[]`, `integrity_mismatches=[]` (`gate07-verify.json`) | `PASS` |
| `gate08_safety` | `0` | `files_checked=4`, `code_violations=[]`, `secret_hits=[]` (`gate08-verify.json`) | `PASS` |
| `gate09_counts` *(pre-audit)* | `0` | `checked_claims=3`, `mismatch_count=0` on `stop-block-16a-draft.md` (`gate09-counts-pre-audit.txt`) | `PASS` |

## 8. Test Suite Delta

- **Baseline before Cycle 16A:** `passed=94`, `failed=0`, `ignored=2` (`94/0/2`, across `15` runners).
- **Current full suite (`gate03-verify.json` / `gate03-runners.txt`):** `101 passed`, `0 failed`, `2 ignored` across `15` runners.
- **Delta:** `+7` passing tests (`94 + 2 + 5 = 101`):
  - `unittests src/bin/monaa_guard_http.rs`: `+2` (`0 -> 2` passing).
  - `tests/security_regressions.rs`: `+5` (`20 -> 25` passing; baseline confirmed via `git show d3b01fc64104c7b04d139e92397a3b0036e412f5:crates/monaa-guard/tests/security_regressions.rs` showing `20` `#[test]`/`#[tokio::test]` attributes (`11` literal `#[test]`) vs `25` (`15` literal `#[test]`) currently in `security-regressions-delta.txt`).
  - All other `13` runners unchanged (`src/lib.rs`: `30`, `src/main.rs`: `0`, `src/bin/monaa_bench.rs`: `0`, `claims_bench_tdd`: `1`, `guard_tdd`: `20`, `live_model_eval`: `1` passing with `1` pre-existing ignored, `mt_bench`: `1` passing with `1` pre-existing ignored, `net_token_bench`: `1`, `rlvr_engine_tdd`: `8`, `rlvr_output_quality_gate`: `1`, `rlvr_tdqs_gate`: `1`, `schema_pin_tdd`: `4`, `setup_tdd`: `6`).

## 9. Benchmark and Latency Drift

- **`gate04` drift vs Cycle 13 (`gate04-drift.txt`):**
  - `compaction_strip_pct`: `75.24%` (`0.00` unchanged).
  - `effective_quota_x`: `4.04x` (`0.00` unchanged).
  - `p50_latency_us`: `18us` (`+10us` vs Cycle 13 `8us`; `-1us` vs `state.json` baseline `19us`).
  - `p95_latency_us`: `35us` (`+5us` vs `30us`).
  - `p99_latency_us`: `53us` (`+15us` vs `38us`).
  - `adversarial_block_rate_pct` (`100.0%`) and `benign_false_positive_pct` (`0.0%`) unchanged.
- **`gate05` drift vs Cycle 13 (`gate05-drift.txt`):**
  - Clean suite (`81.9% / 5.52x`), noisy suite (`99.01% / 100.71x`), policy adversarial block (`100.0%`), and benign FP (`0.0%`) unchanged.
  - Wire-shield in-process benign frames: `p50=13us (12,042ns)`, `p95=18us (17,500ns)`, `p99=20us (19,833ns)` — drift **`+1 / +1 / -7 us`** vs Cycle 13 `12 / 17 / 27us`.
  - **Contract note (`scripts/rlvr/gate05_manifest.sh:57–63`):** `gate05_manifest.sh` imposes **no** `p50` or `p99` bound; it checks only manifest SHA-256 (`105b97f60de7635c2b0e5f12384071798fffaff5b7a74182066b3ce750a82a39`), `clean_pct >= 75.0`, `noisy_pct >= 95.0`, `fp == 0.0`, and `adv == 100.0`.
- **Release `schema_pin_tdd::t4_` latency margin (`latency-margin-summary.md`):**
  - Fix Run 1 (post-`REFINE #2`): `wire_p50=25us (24,375ns)`, `wire_p99=64us (63,208ns)` (`doctor 12us/14us`).
  - Fix Run 2: `wire_p50=12us (11,583ns)`, `wire_p99=17us (16,333ns)` (`doctor 8us/12us`).
  - Verify Run 1 (`latency-verify-run1.txt`): `wire_p50=13us (12,250ns)`, `wire_p99=22us (21,084ns)` (`doctor 8us/10us`).
  - Verify Run 2 (`latency-verify-run2.txt`): `wire_p50=13us (12,708ns)`, `wire_p99=23us (22,334ns)` (`doctor 8us/10us`).
  - **Worst post-fix `p50` headroom vs `27us` (`27,000ns`) cap:** `2us = 7.41%` (integer `div_ceil` metric) / `2,625ns = 9.72%` (raw sub-microsecond metric).
  - *Note:* Fix Run 1 prior to `REFINE #2` initially measured `28us (27,042ns)` (`42ns` over `27us`) and triggered `REFINE #2`; all four post-`REFINE #2` runs pass within cap (`wire_p50` spread `12–25us`, `wire_p99` spread `17–64us`).

## 10. Integrity and Preservation Proof

- All seven post-verification `cmp` checks (`/tmp/monaa-mg01a-fix-20261210T165533Z/integrity-verify-summary.txt`) exited **`0`**:
  - `cmp_head=0`
  - `cmp_branch=0`
  - `cmp_status=0`
  - `cmp_diff=0`
  - `cmp_diff_cached=0`
  - `cmp_scope_sha256=0`
  - `cmp_bench_latest_sha256=0`
- All five Prompt 16 pre-flight `cmp` checks against Prompt 14 `*-after-verify` snapshots (`head`, `status`, `diff`, `diff_cached`, `scope_sha256`) also exited **`0`**.
- `benchmarks/bench-latest.json` hash (`dbd25eee750b3b4ca15bb07e6d1f033dfe92b77c03ac7e7c1d5367a1986b3ec3`) remained byte-identical after `./bench.sh` (`bench_latest_cmp_after_bench_sh=0`).
- `.vscode/mcp.json` (`sha256: fea3482cbca5bd9b60f44696d4d3366f07dfc132b9460d6dcb9971f1c734ca98`) remained the only untracked file and was untouched.
- Nothing was staged or committed.
- `gate09_counts` was not run during the verification prompt, only during this audit-writing prompt.

## 11. Residual Risks and Deferred Work

- **`MG-01B` / `MG-01C` (Cycle 16B):** Wildcard `Access-Control-Allow-Origin: *` (`crates/monaa-guard/src/bin/monaa_guard_http.rs:27`) and strict `Content-Type: application/json` enforcement on `POST /mcp` remain open for Cycle 16B.
- **`MG-01D` non-loopback bind policy:** Remains blocked awaiting human policy selection (`local-only`, explicit-token self-hosting, OAuth self-hosting, or disabled non-loopback).
- **`MG-11` duplicate header handling:** Multiple separate `Origin:` HTTP header lines overwrite prior entries in `monaa_guard_http.rs:211` `HashMap::insert` before reaching `validate_origin`; deferred.
- **`MG-14` proxy-env interference:** Remains an open finding; all verification runs explicitly set `NO_PROXY=127.0.0.1,localhost` and `no_proxy=127.0.0.1,localhost`.
- **Webview opaque host identity & `MG-01A2`:** Bare `"vscode-webview://"` / `"cursor://"` defaults cannot distinguish extension host IDs from valid `[A-Za-z0-9-._]+` webview authorities by syntax alone, and absent/empty `Origin` (`None` / `Some("")`) stays allowed pending policy choice.
- **`p50=18us` wording refresh:** Deferred outside Cycle 16A.

## 12. STOP BLOCK

STOP BLOCK
• Starting HEAD / Ending HEAD: d3b01fc64104c7b04d139e92397a3b0036e412f5 / d3b01fc64104c7b04d139e92397a3b0036e412f5
• cargo fmt / clippy: PASS / PASS
• full suite: 101 passed, 0 failed, 2 ignored
• Production files changed: crates/monaa-guard/src/policy.rs (runtime Origin validation logic); crates/monaa-guard/src/bin/monaa_guard_http.rs (test-only #[cfg(test)] module appended; no runtime handler change)
• Tests changed: crates/monaa-guard/tests/security_regressions.rs (5 mg01a integration tests appended); crates/monaa-guard/src/bin/monaa_guard_http.rs (2 mg01a HTTP handler unit tests appended)
• Pre-existing dirty files preserved: YES
• Tests weakened, deleted or ignored: NO
• Unsafe / unwrap outside tests / lint suppressions added: NO, NO, NO
• Secret-pattern scan: PASS
• Evidence directory: /tmp/monaa-mg01a-fix-20261210T165533Z
• Report path: audit/16a_mg01a_origin_validation_cycle.md
• Next cycle recommendation: Cycle 16B — MG-01B/MG-01C read-and-RED-test planning for CORS Access-Control-Allow-Origin wildcard and JSON-RPC Content-Type enforcement; keep MG-01D non-loopback bind policy deferred until the human chooses local-only, explicit-token self-hosting, OAuth self-hosting, or disabled non-loopback.
• AWAITING my "NEXT"
