# CLAUDE.md — Claude Code Instructions for `monaa-guard v0.3.2`

> **Optional cloud KV-prefix alignment (`M-PrefixLock`) + local wire shield (`8–12 µs` p50 / `23–37 µs` p99 in-process; `2.21–2.78 ms` CLI hook; `0.0%` benign FP; `100% BYOK`).**

## Install & Pair With Claude Code CLI

```bash
./install.sh
claude mcp add guarded-tools -- monaa-guard proxy --upstream "npx -y @modelcontextprotocol/server-filesystem ."
```

## Non-Negotiables
- Crate lint invariants: `#![forbid(unsafe_code)]`, `#![deny(clippy::unwrap_used)]`, `#![deny(clippy::expect_used)]` across Rust crates.
- Never inspect `.env`, `secret_key`, `~/.monaa*`, or bypass `-32020`/`-32022`/`-32023` firewall checks.
- Progressive memory & DAG safety: keep `CLAUDE.md <= 200` lines (`monaa-guard audit --fix` or `monaa-guard skill-graph compile`) and scan multi-hop links via `monaa-guard skill-graph scan --fail-on-toxic`.
- Verify everything cleanly with:
  ```bash
  cargo test --all-targets --locked
  cargo clippy --all-targets --locked -- -D warnings
  monaa-guard doctor
  monaa-guard audit --since 30d
  monaa-guard ci
  ```
- To activate the 7-day `M-PrefixLock` (cloud KV-prefix alignment + `-32021` + `M-ReceiptWORM` + Day-1 Native Model priority):
  ```bash
  monaa-guard trial <email> --github <github_id>
  ```
