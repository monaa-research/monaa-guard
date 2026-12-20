## What does this change and why?

<!-- Give a short, plain-English summary of what changed and the problem it solves. -->

## Linked Issue

<!-- Example: Closes #123 (or "N/A") -->

## Pre-Merge Checklist

- [ ] **Pure Safe Rust:** No `unsafe`, `unwrap()`, or `expect()` (`#![forbid(unsafe_code)]`, `#![deny(clippy::unwrap_used)]`, `#![deny(clippy::expect_used)]`)
- [ ] **Formatting:** `cargo fmt --check` passes
- [ ] **Lints:** `cargo clippy --all-targets --locked -- -D warnings` passes
- [ ] **Tests:** `cargo test --all-targets --locked -- --nocapture` passes
- [ ] **Zero new benign false positives:** Rule changes include both blocked adversarial cases and allowed benign cases (`0.0%` benign FP)
- [ ] **Benchmark / token impact noted:** If compaction or wire-shield paths changed, before/after results are listed below (sub-15 µs p50 in-process wire budget; `compacted <= raw`)
- [ ] **No secrets:** No real `.env` values, API keys, tokens, or private source code in code, fixtures, or screenshots

## Benchmark / Token Impact (if applicable)

<!-- If this PR touches compaction, benchmarks, or wire-shield paths, paste before/after numbers (otherwise write "N/A").
     Note in-process latency separately from CLI hook subprocess spawn time. -->

- **Bytes / `o200k_base` tokens:**
- **In-process wire latency (`p50` / `p99` µs):**
- **Windows GNU check (`cargo check --target x86_64-pc-windows-gnu --locked`):**
