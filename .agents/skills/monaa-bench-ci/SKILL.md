---
name: monaa-bench-ci
description: "Deterministic pure-Rust reproducible benchmark contract and fail-closed CI SLA gate for monaa-guard."
---

# `monaa-bench-ci` — Reproducible Benchmark Contract

1. **Zero-Network 5-Fixture Corpus (`corpus_sha256`)**: Fixed in-memory MCP JSON-RPC 2.0 suite covering (a) filesystem tree bloat (`node_modules/`/`target/`), (b) GitHub PR diff JSON array, (c) Postgres schema dump, (d) benign `README.md` read, and (e) adversarial `.env`, `rm -rf /`, and `-32020` `Mcp-Method`/`Mcp-Name` mismatch frames.
2. **Latency Protocol**: `100` warmup frames followed by `1,000` measured iterations via monotonic `std::time::Instant` nanoseconds (`p50_us` / `p50_latency_us`, `p95_us` / `p95_latency_us`, `p99_us` / `p99_latency_us`).
3. **Compaction & Firewall Metrics**: Reports `raw_bytes`, `compacted_bytes`, `compaction_strip_pct` (`strip_pct`), `effective_quota_x`, `adversarial_block_rate_pct` (`100%` across `-32020` & `-32022`), and `benign_false_positive_pct` (`0%`).
4. **Canonical Receipt & Fail-Closed Gates**: Emits `benchmarks/bench-latest.json` (`schema_version: "monaa-bench-v1"`) plus a canonical `SHA-256` receipt (`M-Receipt  sha256:<64-hex>`); exits `1` if `adversarial_block_rate_pct < 100.0`, `benign_false_positive_pct > 0.0`, `compaction_strip_pct < 50.0`, or `p50_latency_us > 250`.
5. **Run Command**: `cargo run --release -p monaa-guard --bin monaa_bench -- --out benchmarks/bench-latest.json`.
