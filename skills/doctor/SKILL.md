---
name: doctor
description: Benchmark local MONAA-Guard wire-firewall latency (us), verify 100% BYOK key custody, and inspect local MCP setup health.
---

# MONAA-Guard Doctor (`/monaa-guard:doctor`)

Run a deterministic local diagnostic check of the MONAA-Guard wire firewall and BYOK key-custody guarantees.

## Instructions

1. Run the local diagnostic check (preferring an installed binary, falling back to `npx` zero-postinstall launcher):
   ```sh
   command -v monaa-guard >/dev/null 2>&1 && monaa-guard doctor || npx -y monaa-guard doctor
   ```
   Or invoke the `monaa_doctor` MCP tool with `iterations: 1000` if the `monaa-guard` MCP server is active in the session.
2. Present the exact JSON metrics observed (`p50_latency_us`, `p99_latency_us`, `byok_key_custody_local_only`, `outbound_llm_keys_transmitted`, `metadata_only_cloud_shim`, `cloud_endpoint`, and detected MCP config paths).
3. Never modify user credentials, `.env` files, or API keys; report any discrepancy verbatim.
