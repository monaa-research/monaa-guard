# CLAUDE.md — Claude Code Instructions for `monaa-guard`

> **Optional cloud KV-prefix billing alignment (`17.8x` historical billing ratio ref: `$0.1172 -> $0.0066/1M`, not local compaction) + local wire shield (`<= 27 µs` p50 in-process; `~2.2–2.8 ms` p50 CLI hook) (`100% BYOK`).**

## Install & Pair With Claude Code CLI

```bash
./install.sh
claude mcp add guarded-tools -- monaa-guard proxy --upstream "npx -y @modelcontextprotocol/server-filesystem ."
```

## Non-Negotiables
- Crate lint invariants: `#![forbid(unsafe_code)]`, `#![deny(clippy::unwrap_used)]`, `#![deny(clippy::expect_used)]`, zero Python files.
- Never inspect `.env`, `secret_key`, `~/.monaa*`, or bypass `-32020`/`-32022`/`-32023` firewall checks.
- Verify everything cleanly with:
  ```bash
  cargo test --all-targets
  cargo clippy --all-targets -- -D warnings
  monaa-guard doctor
  monaa-guard savings
  ```
- To activate the 7-day `M-PrefixLock` (`17.8x` historical KV billing ratio ref + `-32021` + `M-ReceiptWORM` + Day-1 Native Model priority):
  ```bash
  monaa-guard trial <email> --github <github_id>
  ```
