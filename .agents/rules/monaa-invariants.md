---
trigger: always_on
description: Core Rust safety, latency, and zero-box CLI invariants for monaa-guard
---

# MONAA-GUARD Crate Invariants

1. Every Rust module MUST start with `#![forbid(unsafe_code)]`.
2. Never add cross-process file locks (`flock`/`Mutex` over shared files) to the 27 µs MCP stdio hot path; use per-PID atomic temp-rename shards (`~/.monaa/shards/shard-<pid>-<epoch_ms>.json`).
3. Never store raw user prompts, code, or PII in telemetry shards—persist integer counters and canonical SHA-256 digests only.
4. Never use closed 4-wall Unicode boxes (`╭──╮`) in CLI output; right-hand borders break copy-paste of SHA-256 receipts and wrap poorly on 80-col split panes.

## RLVR Verification Loop Invariants (Cycles 09–12)

5. Always execute `scripts/rlvr/gate00_preserve.sh` (backing up untracked `audit/` + SHA-256 digests to an external `$EVIDENCE_DIR`) BEFORE any edit, and preserve pre-existing dirty files byte-for-byte unless explicitly declared in scope.
6. Fix defect cycles strictly `RED -> GREEN`: capture failing regression output in `$EVIDENCE_DIR` before changing production code, and patch one defect class at a time while preserving `0.0%` benign false positives.
7. Never let model judgement replace script exit codes: every gate verdict must come from `scripts/rlvr/gate*.sh` (`0` pass, `1` fail, `2` config error) with `set -euo pipefail`, `NO_PROXY=127.0.0.1,localhost`, and explicit `monaa_bench --out <path>` artifacts (never mutate tracked files via un-flagged runs).
8. Never run destructive git cleanup (`git reset --hard`, `git clean`, `git checkout .`, `git restore .`, `git stash`), weaken or `#[ignore]` existing tests, introduce `unsafe`/`unwrap`/`expect` outside tests/`#[allow(`, or publish retired claim strings rejected by `gate06_claims.sh`.
9. Every cycle report MUST pass `scripts/rlvr/gate09_counts.sh` against authoritative `gate03_test.sh` JSON counts (no `"N/M ign"` shorthand) and end with the canonical `STOP BLOCK` awaiting explicit `"NEXT"`.

