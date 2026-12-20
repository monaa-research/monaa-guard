# Support — `monaa-guard`

Need help setting up `monaa-guard` (`v0.3.4`, `Apache-2.0`), troubleshooting a hook, or talking to **MONAA Systems & Research** about org policies? Start below so your question reaches the right place fast.

## Instant 0-Install Self-Serve Checks

Before opening a ticket, you can verify most setups in seconds:

- **Browser Workbench (0-install):** Test `80.1%` clean token compaction (`-87.9%` closed-loop ET) and `8–12 µs` (`~10 µs`) wire checks live at **[https://monaa.tech/workbench/](https://monaa.tech/workbench/)**.
- **Remote Streamable HTTP MCP (US / EU / IN):** Point your MCP client at **`https://monaa.dev/mcp`** or **`https://monaa.tech/mcp`** (`11` read-only tools, zero local install).
- **Local Diagnostics:** Run **`npx -y monaa-guard doctor`** (or `monaa-guard doctor`). It prints plain JSON diagnostics (`p50_latency_us`, `p99_latency_us`, `byok_key_custody_local_only`, `outbound_llm_keys_transmitted`), is `NO_COLOR`-safe, and writes zero files.

---

## Where to Go

| What you need | Where to go |
| --- | --- |
| **Bug, CLI, or hook issue** across any of the 36 supported agents (Antigravity, Claude Code, Cursor, VS Code, Codex CLI, etc.) | [Bug Report Issue Form](https://github.com/monaa-research/monaa-guard/issues/new?template=01-bug-report.yml) |
| **Blocked benign command (`0.0%` FP target)** or new Wire-Shield / `SKILL.md` DAG rule | [Rule or False Positive Form](https://github.com/monaa-research/monaa-guard/issues/new?template=02-rule-or-false-positive.yml) |
| **New agent integration, SDK, or `.wasm` request** | [Feature or Integration Form](https://github.com/monaa-research/monaa-guard/issues/new?template=03-feature-integration.yml) |
| **Security vulnerability or firewall bypass** (do **not** file a public issue) | [GitHub Private Vulnerability Reporting](https://github.com/monaa-research/monaa-guard/security/advisories/new) or **`security@monaa.tech`** (see [SECURITY.md](./SECURITY.md)) |
| **Accessibility barrier** (no screenshots or disability disclosure required) | **`contact@monaa.tech`** or public issue (see [ACCESSIBILITY.md](./ACCESSIBILITY.md)) |
| **Enterprise policies, sovereign reasoning early access, or partnerships** | **[https://monaa.dev/](https://monaa.dev/)**, **[https://monaa.tech/](https://monaa.tech/)**, or **`contact@monaa.tech`** |

For community conduct reports, email **`contact@monaa.tech`** privately (see [CODE_OF_CONDUCT.md](./CODE_OF_CONDUCT.md)). For updates and releases, follow **[@MONAAResearch](https://x.com/MONAAResearch)** on X.

---

## Secret Hygiene

Never paste live `.env` values, API keys, bearer tokens, private SSH keys, or proprietary source code into GitHub issues or support emails. Replace sensitive values with placeholders such as `REDACTED_TOKEN` before sharing logs or payloads.
