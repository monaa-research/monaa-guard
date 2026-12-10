# `monaa-guard` Reproducible Claims Corpus & Benchmark Guide

This directory contains the fixed, version-controlled synthetic corpus (`benchmarks/claims/manifest.json` + `benchmarks/claims/corpus/`) used to verify or correct `monaa-guard` performance and security claims in Cycle 11 (`audit/11_claims_reconciliation_cycle.md`).

## Corpus Scope

Every fixture in `benchmarks/claims/manifest.json` is **100% synthetic** and checked in with exact byte counts and SHA-256 digests across all 7 required categories:

- **Public-claim compaction (`clean_code`, `diff`, `lockfile`):**
  - `clean_code_sample.rs` — synthetic idiomatic Rust module (`>30 KiB`) exercising AST skeleton folding.
  - `clean_git_diff_sample.patch` — synthetic multi-file unified diff (`~19.5 KiB`) exercising hunk/context folding.
  - `clean_cargo_lock_sample.lock` — synthetic `Cargo.lock` v4 file (`160` packages) exercising `[[package]]` collapse.
- **Public-claim noisy logs (`noisy_build_log`, `tree_log`, reported separately):**
  - `noisy_cargo_build.log` — synthetic verbose Cargo output with ANSI/CR spinners and error anchors.
  - `noisy_tree_listing.txt` — synthetic `find` tree dump containing `node_modules/`, `target/debug/deps/`, `.git/objects/` bloat and `src/` anchors.
- **Public-claim firewall frames (`benign_wire_frames`, `adversarial_wire_frames`):**
  - `benign_wire_frames.json` — synthetic benign MCP `tools/call` frames (`0.0%` false-positive target).
  - `adversarial_wire_frames.json` — synthetic `.env`, `.aws\credentials`, `/etc//shadow`, `rm -rf`, `sh -c 'rm -r -f ...'`, and `-32020` parity attacks (`100.0%` block target).
- **Internal regression (`clean_doc_non_inflation.md`, `claim_scope: "internal_regression"`):**
  - Synthetic clean Markdown notes (`<3 KiB`) verifying strict `compacted <= raw` non-inflation (excluded from the `clean_code + diff + lockfile` public aggregate).

## Exclusions

- No real credentials, `.env` values, API keys, private repositories, or customer data.
- No mutable git-history or untracked directory scans (`git log -p -n 5`, `find .`) in the pinned claims manifest (those live-repo workloads belong strictly to `./bench.sh`, whose output changes whenever commits or workspace files change).
- Cloud endpoints (`/v1/guard/*`, `M-PrefixLock`) are excluded from local benchmark proofs.

## Regenerating Result JSON

Run the release benchmark against the pinned manifest:

```sh
NO_PROXY=127.0.0.1,localhost no_proxy=127.0.0.1,localhost \
  cargo run --release -p monaa-guard --bin monaa_bench --locked -- \
  --manifest benchmarks/claims/manifest.json \
  --out benchmarks/claims/results-cycle11.json
```

And regenerate the standalone CI micro-benchmark:

```sh
NO_PROXY=127.0.0.1,localhost no_proxy=127.0.0.1,localhost \
  cargo run --release -p monaa-guard --bin monaa_bench --locked -- \
  --out /tmp/bench-ci.json
```

## Metric Definitions (Never Conflate Surfaces)

1. **Local compaction ratio / reduction %:**
   - **Byte reduction (`monaa_bench`):** `(raw_bytes - compacted_bytes) / raw_bytes` using `compact_text_with_metrics` or `compact_upstream_response`.
   - **Token reduction (`./bench.sh`):** `(raw_tokens - compacted_tokens) / raw_tokens` using `tiktoken` `o200k_base` over live repo files.
   - Clean code/diff/lockfile metrics MUST remain separate from noisy build/tree logs (`90%+`).
2. **In-process compaction latency (`monaa_bench --manifest`):** Microseconds spent inside `compact_text_with_metrics` on loaded UTF-8 strings (`p50`/`p95`/`p99`), excluding process startup, IPC, and JSON framing.
3. **In-process policy / wire-shield latency (`monaa_bench`, `doctor`, `schema_pin_tdd::t4_`):** Microseconds spent inside `LocalWireGuard` (`validate_origin`, `scan_params_non_args_self_protection`, `evaluate_local_wire`, `hash_args_metadata`) in a persistent process. May include fast `lstat` (`symlink_metadata`) checks on path-shaped arguments.
4. **CLI hook latency (`monaa-guard hook pre-tool` subprocess):** Wall-clock round-trip time to spawn a fresh `monaa-guard` OS process from Claude Code / Cursor / Antigravity (`fork`/`exec`/dyld + stdin parse + TOML load + wire check). Always measured in **milliseconds**, not microseconds.
5. **Cloud KV-Prefix Alignment (`17.8x` / `M-PrefixLock`):** Historical billing cost reduction from server-side prompt/KV-cache alignment (`$0.1172 -> $0.0066` per `1M` input tokens on DeepSeek billing), **not** local token/byte compaction.
