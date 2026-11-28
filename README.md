# monaa-guard

> **Slash Your AI Coding Bill up to `17.8x` (`$0.1172 -> $0.0066/1M`) While Blocking `.env` Leaks in `27 µs`.**

`monaa-guard` pairs a **100% Unlimited Free Local Token Compactor + `<50 µs` (`27 µs` p99 M2) MCP `2026-07-28` Firewall (`Apache-2.0`)** with an optional **7-Day Activation-Stamped Cloud `M-PrefixLock` Trial** (`17.8x` KV-cache canonicalizer + `-32021` schema rug-pull pinning + `M-ReceiptWORM` + **Day-1 Priority on Coming Soon MONAA Native AI Model**). `100% BYOK`: zero LLM API keys ever leave your machine.

---

## 15-Second Quickstart

```bash
# 1. One-shot install & .mcp.json setup (SHA-256 verified, zero Python dependencies)
curl -fsSL https://raw.githubusercontent.com/monaa-research/monaa-guard/main/install.sh | sh
# Or from a local clone: chmod +x install.sh && ./install.sh

# 2. Generate SPEC.md, TASKS.md, SKILL.md, & .mcp.json for any idea
monaa-guard init "Real-time invoice schema validator CLI"

# 3. Wrap any MCP stdio server (100% unlimited free local compaction + 27 us wire shield)
monaa-guard proxy --upstream "npx -y @modelcontextprotocol/server-filesystem ."

# 4. Print your screenshot-ready token savings receipt & 17.8x cloud multiplier preview
monaa-guard savings

# 5. Audit wire latency (<50 us) & verify 0 LLM keys leave your machine
monaa-guard doctor
```

> Agent onboarding instructions are included in `AGENTS.md` and `CLAUDE.md`.

---

## Open-Core Split (`100% BYOK` Metadata-Only Cloud Shim)

| Capability | Open-Source Local (`Apache-2.0`, Forever Free) | `monaa.tech` Cloud `M-PrefixLock` |
| --- | --- | --- |
| `monaa-guard init "<idea>"` Scaffold | **Unlimited** (`0` signup) | Included |
| `monaa-guard proxy` MCP `2026-07-28` `-32020`/`-32022` Wire Shield (`27 µs`) | **100% Unlimited Forever** (`0` daily call caps) | Included |
| Local `stdio` Token Compactor (`node_modules`/`target`/`.git` bloat, whitespace & loop echoes) | **Unlimited (`40%–65%` local token reduction)** | Stacks cleanly |
| `monaa-guard savings` Shareable Terminal Receipt & Markdown Badge | **Unlimited** (`~/.monaa-guard/savings.json`) | Shows extra `17.8x` delta |
| Closed `M-PrefixLock` KV-Prefix Canonicalizer (`$0.1172 -> $0.0066/1M`, `17.8x`) | — | **7-Day Cloud Trial / Pro** |
| `-32021` Post-Handshake Rug-Pull Pinning, `M-ReceiptWORM` & `$5,000` Multi-Asset Cap | — | **7-Day Cloud Trial / Pro** |
| **Day-1 Priority on Coming Soon MONAA Native AI Model** | — | **Included in 7-Day Trial & Pro** |
| **LLM Key & Source Code Custody** | **100% Local (`0` transmitted)** | **Metadata/hashes only** (`tools_list` / `args_sha256`) |

---

## Start Your 7-Day Cloud Trial (`monaa-guard trial`)

Your **7-day (`604_800_000` ms) full cloud trial (`Trial7dPro`)** starts only on your **first cloud call** — idle time after claiming burns zero days. (`0` card / KYC barrier: `$0` trial works immediately while paid Pro gateways finish KYC onboarding; Day-6 `~48h` & Day-7 `~24h` CLI reminders show cumulative USD/INR savings).

```bash
monaa-guard trial <your@email.com> --github <your_github_username>
```

On **Day 8**, `monaa-guard` cleanly steps back to your **100% unlimited free local token compactor + 27 µs wire shield** — never breaking your workspace — or upgrade once paid gateways open:

- **India (`INR`, Manual — Strictly No AutoPay):** `₹9` Intro until Dec 31, 2026 (30 days) -> `₹999` / 30d manual renewal (`₹999/mo` after Dec 31, 2026)
- **Global (`USD`, Lemon Squeezy MoR):** `$3.90` Month-1 Promo (`LAUNCH390`) until Dec 31, 2026 -> `$30/mo` AutoPay or `$306/yr` (`15%` off year-round)

You can also mint or manage certs visually at [monaa.tech/guard](https://monaa.tech/guard) and activate via `monaa-guard activate <MONAA_LICENSE_CERT>`.

---

## Works With Any CLI + Antigravity / Cursor / Claude Code

`100% BYOK` &mdash; `0` LLM API keys leave your local machine:

- **Antigravity (`~/.gemini/antigravity/mcp_config.json` or `.mcp.json`):**
  ```json
  {"mcpServers":{"guarded-tools":{"command":"monaa-guard","args":["proxy","--upstream","npx -y @modelcontextprotocol/server-filesystem ."]}}}
  ```
- **Claude Code CLI:**
  ```bash
  claude mcp add guarded-tools -- monaa-guard proxy --upstream "npx -y @modelcontextprotocol/server-filesystem ."
  ```
- **Cursor / VS Code (`.cursor/mcp.json` / `.vscode/mcp.json`):**
  ```json
  {"mcpServers":{"guarded-tools":{"command":"monaa-guard","args":["proxy","--upstream","<your-mcp-server-cmd>"]}}}
  ```
- **Gemini CLI / Hermes CLI / Any Terminal Agent:**
  ```bash
  monaa-guard init "My App Idea" && monaa-guard proxy --upstream "<your-mcp-server-cmd>"
  ```

### Simultaneous Dual-Agent Sync

- **Shared Spec & Collar Contract (`SPEC.md` + `monaa-guard.toml`):** Running Antigravity IDE alongside any terminal CLI (`Claude Code` / `Gemini CLI` / `Hermes`) against the same workspace locks every agent to identical deterministic file and command boundaries.
- **Identical `<50 µs` (`27 µs` p99 M2) Wire Protection:** Both agents route through the same stateless `-32020`/`-32022` circuit breaker, `W3C traceparent` header propagation, and optional `ProByok` `17.8x` KV-prefix canonicalizer + `-32021` pinning (`100% BYOK`).

