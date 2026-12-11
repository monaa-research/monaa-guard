# Cycle `16E-1`: HTTP Transport, Framing, Auth, Concurrency & JSON-RPC Hardening (`MG-01D`, `MG-01A2`, `MG-11`, `MG-12b`, `16E`)

## 1. Starting Git State and Preservation Proof

- **Repository:** `/Users/aniruddharoy/Desktop/monaa-guard`
- **HEAD / Branch:** `b829558dd12d1a8f45517156731e1d54302ca319` / `rlvr/engine-and-claims`
- **Evidence directory:** `/tmp/monaa-16e1-http-hardening-20261211T080358Z`
- **Gate 0 preservation (`gate00_preserve.sh`):** Executed before edits into `/tmp/monaa-16e1-http-hardening-20261211T080358Z` (`cycle_id: "cycle-16e1-http-hardening"`, `task_id: "http-hardening"`, `hashed_files=13`, `audit-backup/` snapshot taken, empty `pre-existing-index.patch` and `pre-existing-working-tree.patch`).
- **Pre-existing dirty files / SHA-256 proof (`initial-sha256.txt`):**
  - `?? .vscode/mcp.json`: initial SHA-256 `fea3482cbca5bd9b60f44696d4d3366f07dfc132b9460d6dcb9971f1c734ca98` (preserved byte-for-byte after verification: `fea3482cbca5bd9b60f44696d4d3366f07dfc132b9460d6dcb9971f1c734ca98`).
  - Baseline SHA-256 of modified target files before Cycle `16E-1`:
    - `1cbb6a784df5f6e54180580b2719f0d2528dd06b279f34c6e0ac6c5f5604830c  crates/monaa-guard/src/bin/monaa_guard_http.rs`
    - `5c0c97ed26108acf55076e7299372ebe3de8c9aa5089d2d047a9fd0e8841bf22  crates/monaa-guard/tests/security_regressions.rs`

## 2. Evidence / Attack-Surface / Scope Mapping

- **Hardened findings & anchors:**
  - **MG-11 (HTTP framing & smuggling):** Strict single request-line (`HTTP/1.1`), header name/value syntax (rejecting bare obs-fold / invalid chars), duplicate sensitive header rejection (`host`, `origin`, `content-length`, `transfer-encoding`, `content-type`, `authorization`), `CL+TE` rejection (`400`), malformed `Content-Length` / `Transfer-Encoding` rejection (`400`), and `read_chunked` bounded by `MAX_BODY_BYTES` (`65_536` bytes, `413`).
  - **MG-01A2 (`Host` & `Origin` across all routes):** Mandatory `Host` authority validation (`validate_host_header`: missing/duplicate/invalid -> `400`, disallowed -> `403`); loopback accepts `127.0.0.1`, `localhost`, or `[::1]` with omitted or matching bound `:port`; empty `Origin` header (`Some("")`) rejected with `403` in `monaa_guard_http.rs` without altering `policy.rs`.
  - **MG-01D (Remote bind gate, `--allowed-host`, Bearer auth):** Non-loopback `--bind` fails closed unless `--allow-remote` AND non-empty `MONAA_GUARD_HTTP_TOKEN` are set; wildcard binds (`0.0.0.0`, `[::]`) additionally require `--allowed-host`; constant-time `Authorization: Bearer <token>` check (`constant_time_eq`, `401` + `WWW-Authenticate: Bearer`) plus dynamic RFC 9728 `/.well-known/oauth-protected-resource` metadata.
  - **MG-12b (Bounded concurrency & accept resilience):** `tokio::sync::Semaphore` (`MAX_CONCURRENT_CONNS = 128`) using `try_acquire_owned()` shedding `129+` concurrent connections cleanly, `5s` request read timeout, `15s` connection handler timeout, and `50ms` accept-error backoff.
  - **16E (Dead `431`, framing `411`, `/mcp/` `OPTIONS`, JSON-RPC strictness, CLI parser):** Reachable `431 Request Header Fields Too Large` (`> 16_384` header bytes), `411 Length Required` on unframed `POST`, `OPTIONS` scoped to `/mcp` and `/mcp/`, strict `notifications/*` (`202` without `id`, `400 -32600` with `id`), strict untrimmed `method`/`params.name`, explicit `None` `-32601` fallback, and fail-closed CLI flag parsing.
- **Declared scope:**
  - `crates/monaa-guard/src/bin/monaa_guard_http.rs`
  - `crates/monaa-guard/tests/security_regressions.rs`
  - `audit/16e1_http_hardening_cycle.md`
- **Risk assessment (`rlvr_run.sh`):**
  - Initial (`risk-initial.json`): `3/10`, `medium` (`max_iterations=5`, `human_checkpoint_required=true`).
  - Final (`rlvr-pre-report.json`): `5/10`, `medium` (`diff_lines=1491 -> 2`, `files_touched=2 -> 1`, `touches_critical -> 1`, `claim_strings_changed -> 1`, `test_count_delta=1 -> 0`).

## 3. RED / Baseline Measurements

- **RED command:** `CARGO_TARGET_DIR="/tmp/monaa_target_16e1" NO_PROXY=127.0.0.1,localhost cargo test --locked -p monaa-guard --test security_regressions http_ -- --nocapture`
- **Raw exit code (`16e1-red-exit.txt`):** `101` (`0/5` green; all 5 new tests reproduced unpatched defects, saved in `/tmp/monaa-16e1-http-hardening-20261211T080358Z/16e1-red.txt`):
  1. `http_mg01a2_host_and_origin_enforced_across_all_routes`: panicked at `security_regressions.rs:1487:9` (`missing Host on GET /health must return 400, got HTTP/1.1 200 OK`).
  2. `http_mg11_rejects_smuggling_duplicate_headers_obsfold_and_bad_chunked`: panicked at `security_regressions.rs:1361:5` (`CL+TE smuggling must return 400, got HTTP/1.1 200 OK`).
  3. `http_mg12b_semaphore_caps_concurrency_at_128_and_recovers`: panicked at `security_regressions.rs:1777:5` (`129th concurrent connection exceeded semaphore cap of 128 and still got 200 OK`).
  4. `http_16e_dead_431_framing_options_rpc_parity_and_cli_flags`: panicked at `security_regressions.rs:1823:5` (`>16 KiB headers must return 431, got HTTP/1.1 400 Bad Request`).
  5. `http_mg01d_non_loopback_gate_allowed_host_and_bearer_auth`: errored (`non-loopback bind without --allow-remote: process failed to exit non-zero within 2s (bound/hung instead of failing closed)`).

## 4. Minimal Fix & Files Changed

- **Production files changed (`src/**`):** `crates/monaa-guard/src/bin/monaa_guard_http.rs` (`1627` lines, `+688 / -83` vs `HEAD`, SHA-256 `e5da2d19ad8b1957d4b19bde68fff2a8671e12459341737409af6fc2accfd81e`).
  - `MAX_BODY_BYTES = 65_536` (`L25`), `MAX_CONCURRENT_CONNS = 128` (`L26`)
  - `jsonrpc_err` (`L100`), `send_status_err` (`L122`), `constant_time_eq` (`L142`)
  - `HttpServerConfig` (`L160`, test helper `loopback_default` gated behind `#[cfg(test)]`), `validate_host_header` (`L262`), `check_bearer_auth` (`L304`)
  - `read_chunked` (`L318`), `read_request` (`L382`), `handle_post_mcp` (`L481`), `handle_conn_with_config` (`L680`), `main` (`L888`)
- **Tests / scripts / docs changed:**
  - `crates/monaa-guard/tests/security_regressions.rs` (`1966` lines, `+720 / -0` vs `HEAD`, SHA-256 `8ffddd049905a48845efad7ae3798f5ac19b4a08feba0562943c881f8efa7a7c`): added `spawn_http_server` (`L1274`), `assert_cli_exits_nonzero_quickly` (`L1581`), and 5 HTTP hardening end-to-end integration tests (`L1353`–`L1966`, including explicit `--bind 127.0.0.1:0` malformed CLI checks in `http_16e_dead_431_framing_options_rpc_parity_and_cli_flags`).
  - `audit/16e1_http_hardening_cycle.md`: this Cycle `16E-1` report.

## 5. GREEN & Regression Verification

- **Focused GREEN (`16e1-green-focused.txt`):**
  - `cargo test --locked -p monaa-guard --bin monaa-guard-http -- --nocapture`: `BIN_EXIT=0` (`11/11` unit tests ok).
  - `cargo test --locked -p monaa-guard --test security_regressions -- --nocapture`: `SEC_EXIT=0` (`30/30` integration tests ok, zero warnings; note pre-tool hook `/Users/aniruddharoy/.gemini/config/scripts/pre_tool_filter.py` added `--quiet` to `cargo test` invocations).
- **RLVR Gate Suite (`rlvr-pre-report.json`, exit `0`):**
  - `gate01_fmt`: `PASS` (`exit=0`)
  - `gate02_clippy`: `PASS` (`exit=0`, `cargo clippy --workspace --all-targets --all-features --locked -- -D warnings`)
  - `gate03_test`: `PASS` (`exit=0`, `115 passed`, `0 failed`, `2 ignored` across `15` test runners)
  - `gate04_bench`: `PASS` (`exit=0`)
  - `gate05_manifest`: `PASS` (`exit=0`)
  - `gate06_claims`: `PASS` (`exit=0`, `files_scanned=90`, `hit_count=0`, `allowlisted_count=9`, `invalid_allowlist_count=0`)
  - `gate07_scope`: `PASS` (`exit=0`, `out_of_scope=[]`, `integrity_mismatches=[]`)
  - `gate08_safety`: `PASS` (`exit=0`, `files_checked=3`, `code_violations=[]`, `secret_hits=[]`)

## 6. Benchmark & Claims Check

- **`gate04_bench.json`:** `corpus_sha256=699033ea968a4876e0873b2d5a2b8de59e4bd0b72d3584c4c1e05af128c9306e`, `compaction_strip_pct=75.24`, `effective_quota_x=4.04`, `adversarial_block_rate_pct=100.0`, `benign_false_positive_pct=0.0`, `p50_latency_us=18`, `p95_latency_us=35`, `p99_latency_us=47` (`deltas_vs_baseline`: `p50_us=-1`, `p95_us=+3`, `p99_us=+4`, `strip_pct=0.0`).
- **`gate05_manifest.json`:** `corpus_manifest_sha256=105b97f60de7635c2b0e5f12384071798fffaff5b7a74182066b3ce750a82a39`, `clean_reduction_pct=81.9` (`5.52x`), `noisy_reduction_pct=99.01`, `adversarial_block_rate_pct=100.0`, `benign_false_positive_pct=0.0`.
- **Release latency gate (`release-t4.txt`):** `cargo test --release --locked -p monaa-guard --test schema_pin_tdd t4_ -- --nocapture` -> `RELEASE_T4_EXIT=0`, `WIRE_BENCHMARK release=true wire_p50=27us (26750ns) wire_p99=50us (49584ns) doctor_p50=12us doctor_p99=24us` (`wire_p50 <= 27us` satisfied).
- **`gate06_claims.json`:** `hit_count=0`, `allowlisted_count=9`, `invalid_allowlist_count=0`.

## 7. Safety, Scope & Secret Audit

- **`gate07_scope.json`:** `PASS` (`out_of_scope=[]`, `integrity_mismatches=[]`, `baseline_dirty_unchanged_count=1` for `.vscode/mcp.json`).
- **`gate08_safety.json`:** `PASS` (`code_violations=[]`, `secret_hits=[]`; zero `unsafe`, zero non-test `.unwrap()`/`.expect()`, zero `#[allow(`, zero `#[ignore]`).
- **Pre-existing dirty file preservation:** `.vscode/mcp.json` remains untracked (`??`) and byte-identical (`fea3482cbca5bd9b60f44696d4d3366f07dfc132b9460d6dcb9971f1c734ca98`). `.agents/rlvr/state.json` remains gitignored.

## 8. Remaining Limitations & Escalations

- **Independent Verifier Subagent (`ad768096-e633-4106-a4d7-1a9709dc4d9a`):** `VERDICT: PASS`, `BLOCKERS: None found`. Independently verified `git diff` across `monaa_guard_http.rs` + `security_regressions.rs`, confirmed `policy.rs` unchanged and `.vscode/mcp.json` byte-identical, verified all `MG-11`/`MG-01A2`/`MG-01D`/`MG-12b`/`16E` anchors and `$EV` artifacts, and re-ran `--bin monaa-guard-http` (`11/11`) + `--test security_regressions` (`30/30`) offline in its read-only sandbox.
- **Non-blocking observations noted by verifier & deferred out-of-scope items:**
  - `BufReader::read_line` buffers up to `\n` before checking `8_192`/`16_384`/`4_096` byte bounds, relying on the `5s` `read_request` timeout and `128`-connection cap against no-newline floods.
  - `OPTIONS /health` responds `405` with `Allow: POST, OPTIONS` even though `/health` serves `GET`.
  - When `MONAA_GUARD_HTTP_TOKEN` is configured (mandatory in remote mode), `GET /health` requires Bearer auth (`401` + `WWW-Authenticate: Bearer` otherwise); reverse-proxy/orchestrator HTTP health checks must include the token or use TCP probes.
  - Loopback IPv6 `Host` validation compares normalized `"[::1]"` literally rather than canonicalizing expanded aliases (`[0:0:0:0:0:0:0:1]`, fail-closed).
  - `MG-14` ambient proxy workaround (`audit/08_attack_surface_and_gap_inventory.md`).
  - Plain HTTP without native TLS on `monaa-guard-http` (`--allow-remote` assumes TLS termination at a reverse proxy/tunnel when exposed off-host).
  - Remaining historical audit/backlog items in `crates/monaa-guard/src/policy.rs` untouched by `16E-1`.

## 9. Quality Gate Summary (`fmt`, `clippy`, `full suite`)

- `cargo fmt --all -- --check`: `PASS` (`exit=0`)
- `cargo clippy --workspace --all-targets --all-features --locked -- -D warnings`: `PASS` (`exit=0`)
- Full suite (`gate03_test`): `115 passed, 0 failed, 2 ignored` across `15` test runners (`live_model_eval` `1` ignored; `mt_bench` `1` ignored).

## 10. Next-Cycle Recommendation

`Option B: Proceed to Cycle 16E-2 / remaining security backlog (MG-14 ambient proxy & transport TLS follow-up) or commit verified Cycle 16E-1 after human review.`

STOP BLOCK
- Starting HEAD / Ending HEAD: `b829558dd12d1a8f45517156731e1d54302ca319` / `b829558dd12d1a8f45517156731e1d54302ca319`
- cargo fmt / clippy: `PASS / PASS`
- full suite: `115 passed, 0 failed, 2 ignored`
- Production files changed: `crates/monaa-guard/src/bin/monaa_guard_http.rs`
- Tests changed: `crates/monaa-guard/tests/security_regressions.rs`
- Pre-existing dirty files preserved: `YES`
- Tests weakened, deleted or ignored: `NO`
- Unsafe / unwrap outside tests / lint suppressions added: `NO, NO, NO`
- Secret-pattern scan: `PASS`
- Evidence directory: `/tmp/monaa-16e1-http-hardening-20261211T080358Z`
- Report path: `audit/16e1_http_hardening_cycle.md`
- Next cycle recommendation: `Option B: Proceed to Cycle 16E-2 / remaining security backlog (MG-14 ambient proxy & transport TLS follow-up) or commit verified Cycle 16E-1 after human review.`
- AWAITING my "NEXT"
