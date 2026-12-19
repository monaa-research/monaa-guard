# Security Policy

## Supported Versions

| Version | Security Support | Distribution |
| --- | --- | --- |
| `0.3.3` (latest) | Active | GitHub Releases (`SHA256SUMS.txt`), `crates.io`, `npm`, MCP Registry (`0.3.3`) |
| `< 0.3.3` | Upgrade to `0.3.3` | GitHub Releases (`v0.3.3` `.mcpb` & tarballs) |

---

## Security Architecture & Custody Guarantees

- **Pure Safe Memory Profile:** Compiled with crate-wide `#![forbid(unsafe_code)]`, `#![deny(clippy::unwrap_used)]`, and `#![deny(clippy::expect_used)]` ([lib.rs](./crates/monaa-guard/src/lib.rs)).
- **100% BYOK Key Custody:** `monaa-guard` **never** transmits or escrows user LLM API keys (`ANTHROPIC_API_KEY`, `OPENAI_API_KEY`, `DEEPSEEK_API_KEY`, etc.). Verify locally anytime with `monaa-guard doctor`.
- **Fail-Closed MCP Wire Firewall (`2026-07-28`):**
  - Blocks secret file paths (`.env`, `id_rsa`, `.pem`, `.aws/credentials`, `/etc/shadow`) and destructive shell patterns (`rm -rf`, `sudo`, `mkfs`, `dd if=`) locally with JSON-RPC `-32022`.
  - Enforces strict `Origin`, `MCP-Protocol-Version`, and W3C `traceparent` checks (`-32020`), post-handshake tool/schema rug-pull detection (`-32021`), and notional/account guardrails (`-32023`).
- **Least-Privilege MCP Surface:** All 11 standalone tools exposed by `monaa-guard mcp`, `https://monaa.dev/mcp`, and `https://monaa.tech/mcp` declare `readOnlyHint: true`, `destructiveHint: false`, and `idempotentHint: true` (9 local tools set `openWorldHint: false`; `monaa_compact_github_pr` and `monaa_compact_url_or_gist` set `openWorldHint: true` over SSRF-hardened HTTPS port 443 with NAT64/private-IP blocking, DNS pinning, `<= 3` validated redirects, `2 MiB` RAM cap, and secret scrubbing). CLI telemetry (`monaa-guard telemetry`) defaults strictly to `OFF` (`0` packets unless explicitly opted in).
- **Zero-Retention Hosted Endpoint & Tiered Rate Lanes:** Hosted `/mcp` (`https://monaa.dev/mcp` and unified `https://monaa.tech/mcp`) runs with zero disk payload persistence, strips internal headers at Cloudflare Edge, enforces `60 req/min` (`12` concurrent) Free IP / `300 req/min` (`24` concurrent) Trial/Pro Ed25519 outbound URL limits, and exposes RFC 9728 metadata at `/.well-known/oauth-protected-resource`.
- **Cryptographic Supply-Chain Verification:** Both [install.sh](./install.sh) and [install.ps1](./install.ps1) verify archive SHA-256 digests against release `SHA256SUMS.txt` before execution.

---

## Reporting a Vulnerability

Please **do not** report security vulnerabilities through public GitHub issues.

Report vulnerabilities privately via:
1. **GitHub Security Advisories:** https://github.com/monaa-research/monaa-guard/security/advisories/new
2. **Email:** `security@monaa.tech` (or `contact@monaa.tech`)

Include affected version (`monaa-guard --version`), reproduction steps, and minimal JSON-RPC/wire trace. We acknowledge reports within **48 hours** and coordinate remediation before public disclosure.
