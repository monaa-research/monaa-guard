# Security Policy

## Supported Versions

| Version | Security Support | Distribution |
| --- | --- | --- |
| `0.2.1` (latest) | Active | GitHub Releases (`SHA256SUMS.txt`), `crates.io`, MCP Registry (`0.2.1`) |
| `< 0.2.1` | Upgrade to `0.2.1` | GitHub Releases (`v0.2.1` `.mcpb` & tarballs) |

---

## Security Architecture & Custody Guarantees

- **Pure Safe Memory Profile:** Compiled with crate-wide `#![forbid(unsafe_code)]`, `#![deny(clippy::unwrap_used)]`, and `#![deny(clippy::expect_used)]` ([lib.rs](./crates/monaa-guard/src/lib.rs)).
- **100% BYOK Key Custody:** `monaa-guard` **never** transmits or escrows user LLM API keys (`ANTHROPIC_API_KEY`, `OPENAI_API_KEY`, `DEEPSEEK_API_KEY`, etc.). Verify locally anytime with `monaa-guard doctor`.
- **Fail-Closed MCP Wire Firewall (`2026-07-28`):**
  - Blocks secret file paths (`.env`, `id_rsa`, `.pem`, `.aws/credentials`, `/etc/shadow`) and destructive shell patterns (`rm -rf`, `sudo`, `mkfs`, `dd if=`) locally with JSON-RPC `-32022`.
  - Enforces strict `Origin`, `MCP-Protocol-Version`, and W3C `traceparent` checks (`-32020`), post-handshake tool/schema rug-pull detection (`-32021`), and notional/account guardrails (`-32023`).
- **Least-Privilege MCP Surface:** Six of seven standalone tools exposed by `monaa-guard mcp` and all read-only stateless Cloudflare Edge tools (`https://monaa.tech/mcp`) declare `readOnlyHint: true`, `destructiveHint: false`, `idempotentHint: true`, and `openWorldHint: false`; `monaa_compact_payload` honestly declares `readOnlyHint: false` / `idempotentHint: false` because `record_savings: true` persists metrics to the local host savings ledger (side-effect-free when `false`/omitted).
- **Zero-Persistence Edge Endpoint:** `https://monaa.tech/mcp` runs 100% statelessly in Cloudflare Edge RAM (`0` persistent storage, `<= 64 KB` request body cap, edge rate guard, and RFC 9728 public metadata at `https://monaa.tech/.well-known/oauth-protected-resource`).
- **Cryptographic Supply-Chain Verification:** Both [install.sh](./install.sh) and [install.ps1](./install.ps1) verify archive SHA-256 digests against release `SHA256SUMS.txt` before execution.

---

## Reporting a Vulnerability

Please **do not** report security vulnerabilities through public GitHub issues.

Report vulnerabilities privately via:
1. **GitHub Security Advisories:** https://github.com/monaa-research/monaa-guard/security/advisories/new
2. **Email:** `security@monaa.tech` (or `contact@monaa.tech`)

Include affected version (`monaa-guard --version`), reproduction steps, and minimal JSON-RPC/wire trace. We acknowledge reports within **48 hours** and coordinate remediation before public disclosure.
