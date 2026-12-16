---
name: savings
description: Display local MONAA-Guard token compaction metrics, M-ReceiptWORM SHA-256 verification status, and estimated API cost avoided.
---

# MONAA-Guard Savings (`/monaa-guard:savings`)

Inspect cumulative local wire-shield compaction metrics and WORM SHA-256 receipts without transmitting prompts or API keys.

## Instructions

1. Run the local CLI report (preferring an installed binary, falling back to `npx` zero-postinstall launcher):
   ```sh
   command -v monaa-guard >/dev/null 2>&1 && monaa-guard savings --shards || npx -y monaa-guard savings --shards
   ```
   Or invoke the `monaa_savings_report` MCP tool if the `monaa-guard` MCP server is active in the session.
2. Report the observed `total_session_saved_tokens`, `effective_quota_multiplier`, `reduction_percent`, `threats_blocked`, `verified` status, and `worm_receipt` verbatim from the command/tool output.
3. If the user asks to verify tamper integrity explicitly, run `monaa-guard savings --verify --json`.
