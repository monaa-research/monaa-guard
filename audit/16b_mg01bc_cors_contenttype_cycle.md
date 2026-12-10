# Cycle 16B: CORS Wildcard Removal and Content-Type Enforcement

- **Naming Invariant:** Always spell `RLVR` (`rlvr`); never transpose `L` and `V`.
- **Baseline HEAD:** `cffaea95c3fde5818d69f03ba7745fd30d51945a`
- **Fix Evidence Directory:** `/tmp/monaa-mg01bc-fix-20261210T185756Z`
- **RED Evidence Directory:** `/tmp/monaa-mg01bc-red-20261210T181900Z`
- **Full Verification Evidence Directory:** `/tmp/monaa-mg01bc-full-20261210T190736Z`

---

## 1. Starting Git State and Preservation Proof

- **Repository:** `/Users/aniruddharoy/Desktop/monaa-guard`
- **Branch:** `rlvr/engine-and-claims`
- **HEAD (before verification and pre-commit):** `cffaea95c3fde5818d69f03ba7745fd30d51945a`
- **Pre-verification `git status --short -uall` (`status-before.txt`):**
  - `M crates/monaa-guard/src/bin/monaa_guard_http.rs`
  - `?? .vscode/mcp.json`
- **Pre-verification staged files (`staged-before.txt`):** none (`0` bytes)
- **Preservation method & Gate 0 results (`gate00_preserve.sh`):**
  - RED phase Gate 0 (`/tmp/monaa-mg01bc-red-20261210T181900Z/gate00-red.txt`): `PASS` (`exit=0`, `hashed_files=12`, `audit_files=8`, declared scope `crates/monaa-guard/src/bin/monaa_guard_http.rs`)
  - Fix phase Gate 0 (`/tmp/monaa-mg01bc-fix-20261210T185756Z/gate00-fix.txt`): `PASS` (`exit=0`, `hashed_files=12`, `audit_files=8`, `red_classification=PRESENT`)
  - Full verification Gate 0 (`/tmp/monaa-mg01bc-full-20261210T190736Z/gate00.txt`): `PASS` (`exit=0`, `hashed_files=12`, `audit_files=8`)

---

## 2. Risk Score

Computed from `.agents/skills/monaa-rlvr/reference/risk-scoring.md` (`/tmp/monaa-mg01bc-fix-20261210T185756Z/risk-score.txt`):

- **Band:** `medium` (`3–5`)
- **Score:** `3/10` incremental (`3–4/10` cumulative vs `HEAD`)
- **Signals:**
  - `files_touched`: `1` (`crates/monaa-guard/src/bin/monaa_guard_http.rs`, `<= 1`) -> `0`
  - `touches_critical`: `adjacent` (`src/bin/monaa_guard_http.rs`) -> `1`
  - `claim_strings_changed`: `none` -> `0`
  - `test_count_delta`: `0` vs pre-fix (`+7` vs `HEAD`) -> `1` (or `0` vs `HEAD`)
  - `diff_lines`: `50–200` incremental -> `1` (`> 200` cumulative vs `HEAD` -> `2`)
- **Max `REFINE` iterations:** `5`

---

## 3. RED Phase Summary

- **RED Evidence Directory:** `/tmp/monaa-mg01bc-red-20261210T181900Z` (`/tmp/monaa-mg01bc-red-20261210T181900Z/red-classification.md`)
- **File edited in RED phase:** `crates/monaa-guard/src/bin/monaa_guard_http.rs` (append-only inside `#[cfg(test)] mod tests`, lines `449–843`; verified identical pre/post-`fmt` with `cargo fmt --all -- --check` exit `0`)
- **7 New Test Classifications (`5 RED_AS_EXPECTED`, `2 GREEN_AS_EXPECTED`):**

| Test Name | Expected | Actual | Classification | Evidence Summary |
| :--- | :--- | :--- | :--- | :--- |
| `tests::http_mg01b_cors_reflects_valid_origin_without_wildcard` | fail | fail (`exit=101`) | `RED_AS_EXPECTED` | `monaa_guard_http.rs:571:9`; `200 OK` returned `Access-Control-Allow-Origin: *` instead of `["http://localhost:3000"]` |
| `tests::http_mg01b_no_origin_omits_cors_headers` | fail | fail (`exit=101`) | `RED_AS_EXPECTED` | `monaa_guard_http.rs:611:9`; `200 OK` without `Origin` emitted all `4` `Access-Control-*` headers |
| `tests::http_mg01b_rejected_origin_403_omits_cors_headers` | fail | fail (`exit=101`) | `RED_AS_EXPECTED` | `monaa_guard_http.rs:651:9`; `403 Forbidden` (`-32022`) emitted all `4` `Access-Control-*` headers |
| `tests::http_mg01b_options_validates_origin_and_omits_wildcard` | fail | fail (`exit=101`) | `RED_AS_EXPECTED` | `monaa_guard_http.rs:672:9`; `OPTIONS 204 No Content` emitted `Access-Control-Allow-Origin: *` instead of `["http://localhost:3000"]` |
| `tests::http_mg01c_rejects_missing_and_non_json_content_type` | fail | fail (`exit=101`) | `RED_AS_EXPECTED` | `monaa_guard_http.rs:776:9`; all `6` non-JSON / missing `Content-Type` cases returned `200 OK` instead of `415 Unsupported Media Type` |
| `tests::http_mg01c_accepts_json_content_type_with_parameters` | pass | pass (`exit=0`) | `GREEN_AS_EXPECTED` | JSON `Content-Type` case and `; charset=utf-8` variants accepted (`1` passing) |
| `tests::http_mg01c_origin_rejection_precedes_content_type_rejection` | pass | pass (`exit=0`) | `GREEN_AS_EXPECTED` | Spoofed `Origin` + `text/plain` returned `403` with `-32022` (`1` passing) |

---

## 4. Fix Phase Summary

- **File edited:** `crates/monaa-guard/src/bin/monaa_guard_http.rs` only (`policy.rs`, `error.rs`, `mcp.rs`, `security_regressions.rs` unchanged)
- **Changes by region (`crates/monaa-guard/src/bin/monaa_guard_http.rs`):**
  1. **CORS helper & media-type parser (`lines 27–108`):** Replaced global wildcard `const CORS` (`Access-Control-Allow-Origin: *`) with `CORS_TAIL` (including `Vary: Origin\r\n`) + `cors_block(origin: Option<&str>)` (rejecting empty/CR/LF strings and omitting all CORS headers when `origin` is `None`), plus `is_json_content_type(raw: Option<&str>)` (`application/json` case-insensitive before `;`). Refactored `send_http`, `send_json`, and `send_err` to take `origin: Option<&str>`.
  2. **`handle_post_mcp` (`lines 187–313`):** Accepts pre-validated `wg: &mut LocalWireGuard` and `origin: Option<&str>`. Enforces `is_json_content_type` strictly after `traceparent` (`195–208`) and before `serde_json::from_slice` (`220`), returning `415 Unsupported Media Type` with JSON-RPC `-32600` and `"Unsupported Media Type: Content-Type must be application/json"` (`209–219`). Passes `origin` through all response/error branches (`220–312`).
  3. **`handle_conn` (`lines 315–395`):** Constructs `LocalWireGuard::new(GuardPolicy::default(), now_epoch_ms())` once per parsed HTTP request (`344`), evaluates `wg.validate_origin(raw_origin)` (`345–348`), normalizes `origin = raw_origin.map(str::trim).filter(|o| !o.is_empty())` only when `origin_rejection.is_none()` (`349–353`), rejects spoofed `Origin` on `OPTIONS` (`355–357`) and `POST /mcp`/`/mcp/` (`378–380`) with `403 Forbidden` (`-32022`, zero CORS headers), and passes validated `origin` (or `None`) into `204` (`358–368`), `GET /health` (`370`), `GET /.well-known/oauth-protected-resource` (`375`), `405` (`383`), and `404` (`386–393`). Pre-routing `413` / `400` errors pass `None` (`320–340`).
- **`apply-fix` result (`/tmp/monaa-mg01bc-fix-20261210T185756Z/apply-fix.txt`):** `PASS: fix applied`, `exit=0`, `bytes_before=28668`, `bytes_after=30953`
- **Test-module SHA-256 proof (`/tmp/monaa-mg01bc-fix-20261210T185756Z/test-module-proof.txt`):**
  - `tests_identical_after_fmt=True` (`exit=0`)
  - `pre_sha = cur_sha = 6e4516ec7d4f35b2000e32f51d432fe4a6a242a3095570806fbe00e2f6f1f797`
- **`REFINE` iterations:** `0` of `5` (all `9` `monaa-guard-http` tests, `2` `mg01a_` controls, and `30` library tests passed on first run)

---

## 5. Full Gate Results Table

Executed under `NO_PROXY=127.0.0.1,localhost` and `no_proxy=127.0.0.1,localhost`:

| Gate | Exit | Status | Key Detail |
| :--- | ---: | :--- | :--- |
| `gate01` (`gate01_fmt`) | `0` | `PASS` | `cargo fmt --all -- --check` clean |
| `gate02` (`gate02_clippy`) | `0` | `PASS` | Workspace `--all-targets --all-features --locked -- -D warnings` zero errors |
| `gate03` (`gate03_test`) | `0` | `PASS` | `108 passed, 0 failed, 2 ignored` across `15` runners (`gate03.json`) |
| `release build` (`cargo build --release --locked`) | `0` | `PASS` | Compiled release profile in `13.13s` (`release-build.txt`) |
| `gate04` (`gate04_bench`) | `0` | `PASS` | Strip `75.24%` (`4.04x`), `p50=8us`, `p95=33us`, `p99=41us`, adv `100.0%`, FP `0.0%` (`gate04-bench.json`) |
| `gate05` (`gate05_manifest`) | `0` | `PASS` | Clean `81.9%` (`5.52x`), noisy `99.01%`, adv `100.0%`, FP `0.0%`, manifest SHA `105b97f60de7635c2b0e5f12384071798fffaff5b7a74182066b3ce750a82a39` (`gate05-manifest.json`) |
| `gate06` (`gate06_claims`) | `0` | `PASS` | `files_scanned=90`, `hit_count=0`, `allowlisted_count=9`, `invalid_allowlist_count=0` (`gate06.json`) |
| `gate07` (`gate07_scope`) | `0` | `PASS` | `in_scope_changed=["crates/monaa-guard/src/bin/monaa_guard_http.rs"]`, `baseline_dirty_unchanged_count=1`, `checked_gate0_files=12`, `out_of_scope=[]`, `integrity_mismatches=[]` (`gate07.json`) |
| `gate08` (`gate08_safety`) | `0` | `PASS` | `files_checked=2`, `code_violations=[]`, `secret_hits=[]` (`gate08.json`) |

---

## 6. Full Test Suite Counts

- **Authoritative `gate03.json` totals:** `108 passed, 0 failed, 2 ignored` across `15` test runners (`test-counts.txt`, `gate03-tests.txt`).
- **Breakdown (`39` unit tests + `69` integration tests = `108` passing total):**
  - **Library tests (`src/lib.rs`):** `30` passing (`0` failing, `10.09s`)
  - **HTTP binary tests (`src/bin/monaa_guard_http.rs`):** `9` passing (`+7` new `MG-01B`/`MG-01C` tests alongside `2` `MG-01A` tests; `0.01s`)
  - **Other binary unit runners (`src/main.rs`, `src/bin/monaa_bench.rs`):** `0` / `0`
  - **Integration tests (`11` runners, `69` passing, `2` pre-existing live-API ignores):**
    - `claims_bench_tdd`: `1` passing
    - `guard_tdd`: `20` passing
    - `live_model_eval`: `1` passing, `1` live-API skip (`live_paired_ab_multi_model_eval`, requires `EVAL_BASE_URL` + `EVAL_API_KEY` + `EVAL_MODELS`)
    - `mt_bench`: `1` passing, `1` live-API skip (`run_4arm_multiturn_benchmark_live`, requires `DEEPSEEK_API_KEY`)
    - `net_token_bench`: `1` passing
    - `rlvr_engine_tdd`: `8` passing
    - `rlvr_output_quality_gate`: `1` passing
    - `rlvr_tdqs_gate`: `1` passing
    - `schema_pin_tdd`: `4` passing
    - `security_regressions`: `25` passing
    - `setup_tdd`: `6` passing

---

## 7. Antigravity Independent Review Summary

Recorded in `/tmp/monaa-mg01bc-fix-20261210T185756Z/antigravity-opinion-fix.md`:

- **Recommendation:** `PROCEED_TO_FULL_VERIFY`
- **BLOCKER:** None found.
- **Key `FOLLOW_UP` items:**
  - `MG-01A2`: `policy.rs:249-252` permits absent/empty `Origin`; `monaa_guard_http.rs:349-353` emits no CORS headers for `Some("")`.
  - `read_request` duplicate headers & EOF `431`->`400` (`monaa_guard_http.rs:157-166, 330-339`).
  - `MG-01D` non-loopback bind & OAuth metadata (`monaa_guard_http.rs:371-375, 397-428`).
  - `MG-11` (`CL+TE` / `read_chunked` lines `110-133, 168-183`) & `MG-12` (`monaa_connect` `resultType` overwrite lines `304-312`).
  - `MG-14` ambient proxy workaround (`NO_PROXY=127.0.0.1,localhost`).
- **Key `OPINION` findings:**
  1. Private `handle_post_mcp` (`187-313`) has a single callsite at `handle_conn` line `381`, strictly gated by `wg.validate_origin` (`345-348`) and early `403` return (`378-380`).
  2. Refuted Infinall's prose statement claiming `Origin: ""` is rejected by `validate_origin` today (`policy.rs:249-252` and `security_regressions.rs:1155-1170` explicitly allow `Some("")`), while confirming `handle_conn` lines `345-353` normalize only post-validation and safely suppress empty CORS headers.
  3. Confirmed un-gated `200 OK` on `GET /health` (`369-370`) and `/.well-known/oauth-protected-resource` (`371-375`) with validated-only CORS prevents cross-origin reads (`cors_block(None)`) without breaking plain probes.
  4. Confirmed `Origin` header reflection (`line 35`) cannot inject CRLF headers across `read_request` (`154-166`), `parse_origin_value` (`policy.rs:287-395`), and `cors_block` (`34`).
  5. Confirmed `415 Unsupported Media Type` + `-32600` (`209-219`), zero client regressions (`ct-compat-grep.txt`, `vscode-mcp-redacted.txt`), read-only `LocalWireGuard::new` (`policy.rs:225-241`), and single audit/commit scope.

---

## 8. Post-Verification Git State

- **HEAD pre-commit:** `cffaea95c3fde5818d69f03ba7745fd30d51945a` (unchanged through Phases 1–11)
- **Staged state pre-commit (`staged-after-gates.txt`):** empty (`0` bytes)
- **`monaa_guard_http.rs` SHA-256 after gates (`scope-sha256-after-gates.txt`):**
  - `f60451edca646f8450279946a72cd8cdf3e16ef780c0d17b990e7be7bfd933a3`
  - `before_full_vs_after_gates_cmp=0` (unchanged across full gates); `pre_fix_vs_after_gates_cmp=1` (differs from pre-fix as expected)
- **Untracked `.vscode/mcp.json`:** preserved untouched (`sha256` unchanged across all gates)

---

## 9. STOP BLOCK

STOP BLOCK
• Starting HEAD / Ending HEAD: cffaea95c3fde5818d69f03ba7745fd30d51945a / e28d568ebf52f8788b4b6cd441bfe216a98c6ced
• cargo fmt / clippy: PASS / PASS
• full suite: 108 passed, 0 failed, 2 ignored
• Production files changed: crates/monaa-guard/src/bin/monaa_guard_http.rs
• Tests changed: crates/monaa-guard/src/bin/monaa_guard_http.rs (7 MG-01B/C tests appended to mod tests)
• Pre-existing dirty files preserved: YES
• Tests weakened, deleted or ignored: NO
• Unsafe / unwrap outside tests / lint suppressions added: NO, NO, NO
• Secret-pattern scan: PASS
• Risk: 3/10, medium
• MG-01B: Access-Control-Allow-Origin wildcard removed; ACAO reflects validated Origin only; Vary: Origin present; OPTIONS enforces Origin gate
• MG-01C: missing or non-JSON Content-Type rejected 415 Unsupported Media Type with JSON-RPC -32600
• Deferred: MG-01D, MG-11, MG-12, MG-14, read_request duplicate header handling
• Evidence directory: /tmp/monaa-mg01bc-full-20261210T190736Z
• Report path: audit/16b_mg01bc_cors_contenttype_cycle.md
• Next cycle recommendation: Option B — triage MG-11 (CL+TE / read_chunked framing) and MG-12 (monaa_connect resultType overwrite) separately from the deferred MG-01D human policy decision on non-loopback HTTP auth.
• AWAITING my "NEXT"
