# Cycle `16E-2`: `MG-14` Ambient Proxy, TLS/Scheme Hardening, & Asymmetric Outage Policy

## 1. Starting Git State and Preservation Proof

- **Repository:** `/Users/aniruddharoy/Desktop/monaa-guard`
- **HEAD / Branch:** `27758a10e65764610e4b278c1cb5744e4cc8addd` / `rlvr/engine-and-claims`
- **Evidence directory:** `/tmp/monaa-16e2-mg14-20261211T084857Z`
- **Gate 0 preservation (`gate00_preserve.sh`):** Executed prior to any file edits (`cycle_id: "cycle-16e2-mg14-transport-tls"`, `task_id: "mg14-transport-tls"`, `hashed_files=16`, `audit_files=12`, empty `pre-existing-index.patch` and `pre-existing-working-tree.patch`).
- **Pre-existing dirty files / SHA-256 proof (`initial-sha256.txt`):**
  - `?? .vscode/mcp.json`: initial SHA-256 `fea3482cbca5bd9b60f44696d4d3366f07dfc132b9460d6dcb9971f1c734ca98` (preserved byte-for-byte after verification: `fea3482cbca5bd9b60f44696d4d3366f07dfc132b9460d6dcb9971f1c734ca98`).
  - `crates/monaa-guard/src/policy.rs`: untouched (`git diff HEAD -- crates/monaa-guard/src/policy.rs` is empty).
  - Baseline SHA-256 hashes of modified target files from `initial-sha256.txt`:
    - `85fabae707620a8aabe5bac546591d245ca0f09a26d14f5f2847272bcaa0c1be  crates/monaa-guard/src/license.rs`
    - `16a9ac06e31e18b8f46fb6b977857c7ca20dfdc5c06680d893f72a7b6df35e17  crates/monaa-guard/src/cloud_shim.rs`
    - `b7266b69e214f0415885bb867ba22e37a18098451e38d97c0d3222745904d088  crates/monaa-guard/src/mcp.rs`
    - `e5da2d19ad8b1957d4b19bde68fff2a8671e12459341737409af6fc2accfd81e  crates/monaa-guard/src/bin/monaa_guard_http.rs`
    - `8ffddd049905a48845efad7ae3798f5ac19b4a08feba0562943c881f8efa7a7c  crates/monaa-guard/tests/security_regressions.rs`

## 2. Evidence / Attack-Surface / Scope Mapping

- **Hardened anchors (`MG-14`):**
  - **`MG-14a` No ambient proxy & zero redirects (`cloud_shim.rs`):** Shared `build_cloud_http_client()` enforces `.no_proxy()` by default (explicit opt-in ONLY via `MONAA_GUARD_ALLOW_ENV_PROXY=1`), `.redirect(reqwest::redirect::Policy::none())` (blocking `3xx` `Authorization: Bearer` leaks), `.connect_timeout(Duration::from_secs(3))`, and `.timeout(Duration::from_secs(10))` across both `CloudGuardClient::new` and `request_cloud_trial`; `3xx` redirects fail closed as `GuardError::CloudUnavailable` across `verify_entitlement_remote`, `canonicalize_and_verify`, and `request_cloud_trial`.
  - **`MG-14b` TLS >= 1.2, HTTPS-only remote cloud URL, & plaintext remote bind notice (`license.rs`, `cloud_shim.rs`, `monaa_guard_http.rs`):** `.min_tls_version(reqwest::tls::Version::TLS_1_2)` enforced on the shared `reqwest` builder; `validate_cloud_base_url` (called by `CloudGuardClient::new`, `CloudGuardClient::request_cloud_trial`, and `resolve_validated_cloud_base_url`) rejects remote `http://`, non-HTTP schemes, userinfo (`@`), percent-encoded authorities, IPv4-mapped IPv6 (`[::ffff:127.0.0.1]`), malformed ports, queries/fragments, and control/whitespace characters with `GuardError::Config`, permitting plaintext `http://` strictly for `127.0.0.1`, `localhost`, and `[::1]`; `monaa-guard-http` emits an explicit stderr plaintext/TLS-terminator security warning on `!is_loopback` startup and derives `.well-known/oauth-protected-resource` scheme strictly from `--tls-terminated` (never trusting `X-Forwarded-Proto`).
  - **`MG-14c` Asymmetric `CloudUnavailable` outage policy (`mcp.rs`):** Shared `handle_cloud_verify_error` handles all three cloud verification call sites (`inspect_outbound_request`, `inspect_upstream_response`, and `inspect_upstream_message_with_vault`): `GuardError::CloudRugPull` (`-32021`) always fails closed; `GuardError::CloudUnavailable` fails closed for financial calls (`is_financial` / `financial_metadata.is_some()`), while non-financial `tools/call` and `tools/list` log `[monaa-guard] cloud unreachable; degrading to local wire-shield` and continue locally.
- **Declared scope:**
  - `crates/monaa-guard/src/cloud_shim.rs`
  - `crates/monaa-guard/src/license.rs`
  - `crates/monaa-guard/src/mcp.rs`
  - `crates/monaa-guard/src/bin/monaa_guard_http.rs`
  - `crates/monaa-guard/tests/security_regressions.rs`
  - `audit/16e2_mg14_transport_tls_cycle.md`
- **Risk assessment (`rlvr_run.sh`):** `7/10`, `high` (`diff_lines=893 -> 2`, `files_touched=5 -> 1`, `touches_critical=2`, `claim_strings_changed=2`, `test_count_delta=1 -> 0`; `human_checkpoint_required=true`).

## 3. RED / Baseline Measurements

- **RED command:** `NO_PROXY=127.0.0.1,localhost no_proxy=127.0.0.1,localhost cargo test -p monaa-guard --locked --test security_regressions mg14 -- --nocapture`
- **Raw exit code & log (`/tmp/monaa-16e2-mg14-20261211T084857Z/mg14-red.txt`):** `RED_EXIT=101` (`0/3` MG-14 checks succeeded before production fixes; note `pre_tool_filter.py` appended `--quiet` to the command):
  1. `mg14b_rejects_non_loopback_plaintext_cloud_url_and_allows_loopback`: panicked at `security_regressions.rs:2213` because `CloudGuardClient::new("http://monaa.tech", ...)` returned `Ok(...)` (and also showed ambient `http://127.0.0.1:59888/` proxy matcher active in `reqwest::Client`).
  2. `mg14a_ignores_poisoned_ambient_proxy_and_blocks_redirects`: returned `Err(CloudUnavailable("invalid JSON from cloud: error decoding response body"))` because `CloudGuardClient` routed through poisoned `HTTP_PROXY` returning `502`.
  3. `mg14c_cloud_unavailable_degrades_non_financial_but_fails_closed_financial_and_rugpull`: returned `Err(CloudUnavailable(...))` on non-financial `read_file` at unpatched `mcp.rs:227` instead of degrading to local wire-shield.

## 4. Minimal Fix & Files Changed

- **Production files changed (`src/**`):**
  - `crates/monaa-guard/src/license.rs` (`238` lines, `+137 / -0`, SHA-256 `908ae733adf5978fd67c658e785d69db12c56e498d5881ac461a684de18477fc`): added `parse_port_component`, `is_valid_hostname_chars`, `validate_cloud_base_url` (`L52`), and `resolve_validated_cloud_base_url` (`L156`).
  - `crates/monaa-guard/src/cloud_shim.rs` (`312` lines, `+41 / -10`, SHA-256 `58a20fe5d66c9ba5ef07553d8c9aee18326b5558eaf501a8484431a63c614715`): added `allow_env_proxy_opt_in` (`L100`) and shared `build_cloud_http_client` (`L106`) with `.no_proxy()` default, `.redirect(Policy::none())`, `.min_tls_version(Version::TLS_1_2)`, `3s` connect timeout, `10s` timeout; enforced `validate_cloud_base_url` and `status.is_redirection()` fail-closed checks across `CloudGuardClient::new`, `verify_entitlement_remote`, `canonicalize_and_verify`, and `request_cloud_trial`.
  - `crates/monaa-guard/src/mcp.rs` (`3034` lines, `+49 / -26`, SHA-256 `0065e0d9e88539a3808ffac7c7880e6d1d0e2f9a59244cf59cba4e9193d78256`): extracted `handle_cloud_verify_error` (`L84`) and wired all 3 cloud verification sites (`inspect_outbound_request`, `inspect_upstream_response`, `inspect_upstream_message_with_vault`).
  - `crates/monaa-guard/src/bin/monaa_guard_http.rs` (`1646` lines, `+20 / -1`, SHA-256 `bad26afce7e3aced806b3c5558ea5eebd33cce21f93ae7836cd8f48484e68f36`): added `HttpServerConfig::tls_terminated`, `--tls-terminated` CLI flag (`L930`), `.well-known` scheme derivation (`https` only with `--tls-terminated`, ignoring `X-Forwarded-Proto`), and remote `!is_loopback` stderr plaintext/TLS-terminator security warning (`L1014-1023`).
- **Tests / scripts / docs changed:**
  - `crates/monaa-guard/tests/security_regressions.rs` (`2575` lines, `+609 / -0`, SHA-256 `c8a41b962aa43567a04f0be815dc565234a5ccb5e17fe075088dc57074eb8bca`): added `MG14_ENV_LOCK`, `Mg14EnvRestore`, and `mg14a_ignores_poisoned_ambient_proxy_and_blocks_redirects`, `mg14b_rejects_non_loopback_plaintext_cloud_url_and_allows_loopback`, and `mg14c_cloud_unavailable_degrades_non_financial_but_fails_closed_financial_and_rugpull`.
  - `audit/16e2_mg14_transport_tls_cycle.md`: this Cycle `16E-2` report.

## 5. GREEN & Regression Verification

- **Focused post-final-edit GREEN (`/tmp/monaa-16e2-mg14-20261211T084857Z/mg14-green.txt`):**
  - `NO_PROXY=127.0.0.1,localhost no_proxy=127.0.0.1,localhost cargo test -p monaa-guard --locked --test security_regressions mg14 -- --nocapture`: `EXIT=0`, `3/3` MG-14 tests succeeded (`0.72s`), confirming ignored ambient proxy by default, `MONAA_GUARD_ALLOW_ENV_PROXY=1` opt-in, blocked `302`/`307` redirects across all 3 cloud endpoints, strict URL/loopback/TLS rules, remote plaintext startup warning + `--tls-terminated` `.well-known`, non-financial outage degradation in library and `monaa-guard proxy` stdio, financial outage fail-closed, and `-32021` `CloudRugPull` fail-closed.
  - Note: `.gemini` pre-tool hook `pre_tool_filter.py` rewrote test commands to inject `--quiet`.
- **RLVR Gate Suite (`rlvr_run.sh --report audit/16e2_mg14_transport_tls_cycle.md`):**
  - `gate01_fmt`: `PASS` (`exit=0`)
  - `gate02_clippy`: `PASS` (`exit=0`, zero warnings with `-- -D warnings`)
  - `gate03_test`: `PASS` (`exit=0`, `118 passed`, `0 failed`, `2 ignored` across `15` test runners)
  - `gate04_bench`: `PASS` (`exit=0`)
  - `gate05_manifest`: `PASS` (`exit=0`)
  - `gate06_claims`: `PASS` (`exit=0`, `files_scanned=90`, `hit_count=0`, `allowlisted_count=9`, `invalid_allowlist_count=0`)
  - `gate07_scope`: `PASS` (`exit=0`, `out_of_scope=[]`, `integrity_mismatches=[]`)
  - `gate08_safety`: `PASS` (`exit=0`, `files_checked=6`, `code_violations=[]`, `secret_hits=[]`)
  - `gate09_counts`: `PASS` (`exit=0`, `mismatch_count=0`)
  - `bench_sh`: `PASS` (`exit=0`, `6/6` 8,000-token cap survival, `0.0%` doc non-inflation)

## 6. Benchmark & Claims Check

- **`gate04_bench.json`:** `corpus_sha256=699033ea968a4876e0873b2d5a2b8de59e4bd0b72d3584c4c1e05af128c9306e`, `compaction_strip_pct=75.24`, `effective_quota_x=4.04`, `adversarial_block_rate_pct=100.0`, `benign_false_positive_pct=0.0`, `p50_latency_us=18`, `p95_latency_us=35`, `p99_latency_us=45` (`deltas_vs_baseline`: `p50_us=-1`, `p95_us=+3`, `p99_us=+2`, `strip_pct=0.0`).
- **`gate05_manifest.json`:** `corpus_manifest_sha256=105b97f60de7635c2b0e5f12384071798fffaff5b7a74182066b3ce750a82a39`, `clean_reduction_pct=81.9`, `clean_ratio_x=5.52`, `noisy_reduction_pct=99.01`, `adversarial_block_rate_pct=100.0`, `benign_false_positive_pct=0.0`.
- **Release latency gate (`release-t4.txt`):** `cargo test --release --locked -p monaa-guard --test schema_pin_tdd t4_ -- --nocapture` -> `WIRE_BENCHMARK release=true wire_p50=24us (23083ns) wire_p99=41us (40500ns) doctor_p50=14us doctor_p99=22us` (`wire_p50 <= 27us` satisfied after final edit).
- **`gate06_claims.json`:** `hit_count=0`, `allowlisted_count=9`, `invalid_allowlist_count=0`.

## 7. Safety, Scope & Secret Audit

- **`gate07_scope.json`:** `PASS` (`out_of_scope=[]`, `integrity_mismatches=[]`, `baseline_dirty_unchanged_count=1` for `.vscode/mcp.json`, `crates/monaa-guard/src/policy.rs` unchanged).
- **`gate08_safety.json`:** `PASS` (`code_violations=[]`, `secret_hits=[]`; zero `unsafe`, zero non-test `.unwrap()`/`.expect()`, zero `#[allow(`, zero `#[ignore]`, zero `.py` files added).
- **Pre-existing dirty file preservation:** `.vscode/mcp.json` remains untracked (`??`) and byte-identical (`fea3482cbca5bd9b60f44696d4d3366f07dfc132b9460d6dcb9971f1c734ca98`).

## 8. Remaining Limitations & Escalations

- **Independent Read-Only Verifier Subagent (`b0602181-17ee-4505-be49-a01cfcdaa504`):** Audited scope preservation, `MG-14a`, `MG-14b`, `MG-14c`, and static safety rules:
  - **In-scope follow-ups resolved after verifier review & re-verified:**
    1. Updated `validate_cloud_base_url` (`license.rs:57`) to reject all Unicode `is_control() || is_whitespace() || '\\'` characters across the full URL.
    2. Added `canonicalize_and_verify` HTTP `307` JSON-body redirect suppression test in `mg14a`.
    3. Added `MG14_ENV_LOCK` env isolation and expanded edge vectors (`[::ffff:127.0.0.1]`, `%40`, `:0`, `:65536`, decimal/octal IPv4, `?`, `#`, `\`, `resolve_validated_cloud_base_url`) in `mg14b`.
  - **Out-of-scope escalation flagged by verifier (`crates/monaa-guard/src/main.rs`):** `crates/monaa-guard/src/main.rs` was outside Cycle `16E-2` `declared_scope` (`gate07_scope`), so it was intentionally left untouched:
    1. `main.rs:147, 201-205`: `main.rs` calls unvalidated `resolve_cloud_base_url()` and `.ok()` on `CloudGuardClient::new`, so with `MONAA_GUARD_CLOUD_URL=http://monaa.tech` and a local cert present, `monaa-guard proxy` silently downgrades `cloud` to `None` without printing a config error or exiting non-zero (zero plaintext HTTP is sent and financial calls still fail closed; `trial` and `activate` fail closed with `GuardError::Config`).
    2. `main.rs:232-244`: `monaa-guard activate` persists `.monaa/license.json` before `CloudGuardClient::new` rejects an invalid `MONAA_GUARD_CLOUD_URL`.
    3. `mcp.rs:1904`: `call_doctor` still displays the raw `resolve_cloud_base_url()` string without config validation error formatting.

## 9. Quality Gate Summary (`fmt`, `clippy`, `full suite`)

- `cargo fmt --all -- --check`: `PASS` (`exit=0`)
- `cargo clippy --workspace --all-targets --all-features --locked -- -D warnings`: `PASS` (`exit=0`)
- Full suite (`gate03_test`): `118 passed, 0 failed, 2 ignored` across `15` test runners.

## 10. Next-Cycle Recommendation

`Option A: Review verified Cycle 16E-2 diff + STOP BLOCK and authorize either a tiny follow-up wiring resolve_validated_cloud_base_url() in main.rs or committing Cycle 16E-2 cleanly.`

STOP BLOCK
- Starting HEAD / Ending HEAD: `27758a10e65764610e4b278c1cb5744e4cc8addd` / `27758a10e65764610e4b278c1cb5744e4cc8addd`
- cargo fmt / clippy: `PASS / PASS`
- full suite: `118 passed, 0 failed, 2 ignored`
- Production files changed: `crates/monaa-guard/src/cloud_shim.rs, crates/monaa-guard/src/license.rs, crates/monaa-guard/src/mcp.rs, crates/monaa-guard/src/bin/monaa_guard_http.rs`
- Tests changed: `crates/monaa-guard/tests/security_regressions.rs, audit/16e2_mg14_transport_tls_cycle.md`
- Pre-existing dirty files preserved: `YES`
- Tests weakened, deleted or ignored: `NO`
- Unsafe / unwrap outside tests / lint suppressions added: `NO, NO, NO`
- Secret-pattern scan: `PASS`
- Evidence directory: `/tmp/monaa-16e2-mg14-20261211T084857Z`
- Report path: `audit/16e2_mg14_transport_tls_cycle.md`
- Next cycle recommendation: `Option A: Review verified Cycle 16E-2 diff + STOP BLOCK and authorize either a tiny follow-up wiring resolve_validated_cloud_base_url() in main.rs or committing Cycle 16E-2 cleanly.`
- AWAITING my "NEXT"
