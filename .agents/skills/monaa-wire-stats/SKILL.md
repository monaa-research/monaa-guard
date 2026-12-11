---
name: monaa-wire-stats
description: Use this skill to implement, extend, or verify monaa-guard's lock-free per-PID wire-delta token counter, SHA-256 WORM receipts, and `monaa-guard savings --verify` / `stats --verify` CLI commands.
---

# MONAA Wire-Delta Telemetry & Receipt Verification Workflow

## Architecture Requirements

1. **Command Naming:** Expose `savings` as the primary `clap` subcommand with `#[command(visible_alias = "stats")]` so both `monaa-guard savings --verify` and `monaa-guard stats --verify` work identically. Support `--verify`, `--json`, `--shards` (per-server breakdown), and `--reset`.
2. **Zero-Alloc Fast Estimator (`src/stats.rs`):** Keep `WireStats::estimate_tokens_fast(&[u8]) -> u64` allocation-free using `AtomicU64` counters (`Ordering::Relaxed`) and `O(N²)` remaining-horizon replay calculation: `remaining_replays = horizon.saturating_sub(turn_idx).saturating_add(1)`.
3. **Lock-Free Per-PID Shards (`src/cli.rs`):**
   - Write each running MCP proxy process to `~/.monaa/shards/shard-<pid>-<boot_ms>.json` via `.json.tmp` + `fs::File::sync_all()` + `fs::rename()`.
   - Canonical digest format: `monaa-wire-v1|turns={turns}|raw_b={raw_b}|comp_b={comp_b}|raw_t={raw_t}|comp_t={comp_t}|replay_saved={replay_saved}|blocked={blocked}`
   - On `savings --verify`, validate every individual shard's SHA-256 before summing. Exit with status code `2` if any shard fails integrity verification.
4. **Visual Formatting:** Pair with the `monaa-cli-brand` skill to render the folded-ribbon `M` crest, `WIRE-PULSE` bar (`#8AB4F2` `█` vs `#741822` `▒`), and borderless `M-ReceiptWORM` footer.
5. **Verification Step:** After editing `src/stats.rs` or `src/cli.rs`, run `bash .agents/skills/monaa-wire-stats/scripts/verify_shards.sh` to confirm compilation, valid `--verify --json` output, and exit-code `2` tamper rejection.
