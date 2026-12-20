# MONAA-Guard

Pure-Rust MCP firewall and 80.1% / 5.02x token compactor

## Listing Metadata

| Field | Value |
| :--- | :--- |
| **Display Name** | MONAA-Guard |
| **Publisher** | MONAA Systems & Research |
| **Version** | `0.3.4` |
| **Server URL (Remote)** | `https://monaa.tech/mcp` (backup: `https://monaa.dev/mcp`, geo-routed: `https://mcp.monaa.dev/mcp`) |
| **npm Package** | `monaa-guard` (`npx -y monaa-guard mcp`) |
| **Crates.io Package** | `monaa-guard` (`cargo install monaa-guard`) |
| **PyPI Package** | *(not published on PyPI yet)* |
| **Transport** | Streamable HTTP (`MCP 2026-07-28`, 2-year HSTS preload, `serverInfo.version = "0.3.4"`) / stdio |
| **Auth** | None required for Free Local & public hosted endpoints (`Optional` `Authorization: Bearer <KEY>` or `?key=YOUR_KEY` for Cloud Pro / 7-day trial) |
| **Tools Count** | `11` (all `readOnlyHint: true`, `destructiveHint: false`, `idempotentHint: true`) |
| **Language** | Rust (`#![forbid(unsafe_code)]`, `#![deny(clippy::unwrap_used)]`, `#![deny(clippy::expect_used)]`) |
| **License** | `Apache-2.0` (Local CLI, Wire-Shield, Compactor, and SDKs free & unlimited forever) |
| **Category** | Security, Developer Tools, Context Management |
| **Website** | `https://monaa.tech/guard` |
| **Live Workbench** | `https://monaa.tech/workbench/` |
| **GitHub** | `https://github.com/monaa-research/monaa-guard` |
| **Contact** | `contact@monaa.tech` |

---

## Medium Description

MONAA-Guard (`v0.3.4`, `Apache-2.0`) is a Pure Safe Rust (`#![forbid(unsafe_code)]`) MCP wire firewall and deterministic input token compactor built by **MONAA Systems & Research**. It blocks `.env`/credential reads, symlink escapes, and destructive shell commands in **`8–12 µs` p50** in-process (**`0.0%` benign false positives**; CLI hook spawn measured separately at `2.21–2.78 ms`) while cutting clean `o200k_base` input bloat by **`80.1%` (`5.02x`)** locally (`98.85%–99.3%` on noisy build/tree logs) and `100%` BYOK (zero LLM API keys leave your machine). Supports **`36` auto-wired coding agents**, GitHub Actions CI governance (`monaa-research/monaa-guard@v0.3.4`), interactive zero-backend testing at `https://monaa.tech/workbench/`, and optional zero-config Ed25519 Cloud Pro activation (`npx -y monaa-guard activate --key YOUR_KEY`).

---

## Verified Benchmarks & Disclosures

- **Pinned Local Corpus (`./bench.sh`, `o200k_base`, Free Local core):** **`80.1% / 5.02x`** clean token reduction (`31,753 -> 6,320` tok; `64.7%` net with `4,881`-tok 11-tool schema; `--compact-schema` default is `4,324` B / `1,032` `o200k` tok), `99.0%` `noisy_cargo_build.log`, `99.3%` `noisy_tree_listing.txt`, `0.0%` non-inflation control, `6/6` `<= 8,000`-token cap survival.
- **20-Task Verbatim Multi-Turn Study (`benchmarks/ab_20_study/REPORT.md`):** **`-67.9%`** `o200k_base` input tokens (`780,241 -> 250,572`), `20/20` invariant & diagnostic parity.
- **15-Task Closed-Loop Bugfix Suite (`benchmarks/closed_loop_15/REPORT.md`):** `15/15` held-out unit-test `pass@1`, **`-87.9%`** Effective Tokens (`1,004,186.9 -> 121,909.3`), `2.86%` `monaa_recover_lines` fault rate.
- **100%-Real-OSS `3×125 = 375` Blinded Evaluation (`0` synthetic tasks, `deepseek-flash` + `claude-sonnet-4-6`, standalone CLI modes):** Optional **MONAA Cloud Pro** leads **`236/375` (`#1` solve rate, `-59.13%` API input tokens, `1.50 ms`/task, `$0.001914` DS / `$0.04361` `$3/$15` vs `RAW` `223/375` `$0.003406`, `RTK v1.4.0` `200/375` `$0.002833`, `Caveman bin-v5.1.0` `197/375` `$0.003635`)**, achieves **`125/125` (`100%`)** on Suite 1 Uncapped PRs (up to `264 KB`, `-83.0%` `$3/$15` `$/Solved` vs `RAW`), and reaches **`6/17` (`35.3%`, `3.0×` `RAW`/`Caveman` `2/17`) at `$0.1757` billed `$/Solved` (`-76.9%` vs `$0.7623`)** on the pre-registered `claude-sonnet-4-6` frontier slice (`max_tokens=4096`). Live interactive comparison & receipts: `https://monaa.tech/workbench/` and `https://monaa.tech/#marketShowdown`.
- **Workspace Safety & Tests (`v0.3.4`):** `199 passed; 0 failed; 2 ignored` (`Glama-Aligned RLVR TDQS Scorecard: 11 tools, avg=5.00/5.00`).
- **Independent Audits & Registry Listings:**
  - Official MCP Registry (`0.3.4`): `https://registry.modelcontextprotocol.io/?search=monaa-guard`
  - Jsonry (`#6 in Security · 100% Uptime · Docs Grade A`): `https://jsonry.com/s/io.github.monaa-research/monaa-guard`
  - BOTERNITY (`100/100 Audit · 97/100 Index (Grade A · 100% Uptime)` — `16/16` checks, `Claude · ChatGPT · Cursor · VS Code: ready`, `MCP 2026-07-28` `server/discover` verified `2026-12-20T20:00:53Z`): `https://boternity.com/mcp-index/server?name=io.github.monaa-research%2Fmonaa-guard`
  - MCP Marketplace (`10.0/10 Security · 0 CVEs`): `https://mcp-marketplace.io/server/io-github-monaa-research-monaa-guard`

---

## Setup Requirements

- **Account:** None required for Free Local CLI or public remote endpoints. Optional 7-day Cloud Pro trial (`$0`, no card) or Pro subscription via `https://monaa.tech/guard`.
- **API Key:** Zero LLM API keys are transmitted to MONAA (`100% BYOK`). Optional Cloud Pro certificate activates offline via Ed25519 signature (`60e7278f…4b2e9` pinned in `v0.3.4`): `npx -y monaa-guard activate --key YOUR_KEY` (override with `MONAA_LICENSE_PUBKEY_HEX` for air-gapped Enterprise deployments).
- **Quickstart (Local CLI — Zero Rust Toolchain):**
  ```sh
  npx -y monaa-guard doctor
  npx -y monaa-guard setup --project --seatbelt graphify
  npx -y monaa-guard audit --share
  npx -y monaa-guard activate --key YOUR_KEY   # Optional Cloud Pro activation
  ```
- **Direct Binaries & `.mcpb` Bundles (`v0.3.4`):** SHA-256 verified macOS (`arm64`/`x64`), Linux musl (`x64`/`arm64`), and Windows (`x64`) assets at `https://github.com/monaa-research/monaa-guard/releases/tag/v0.3.4`.
- **GitHub Actions CI Gate (`action.yml`):** `uses: monaa-research/monaa-guard@v0.3.4` (enforces Effective Token budgets, credential exposure checks, and 3-hop `SKILL.md` ToxicSkill DAG scans).
- **Environment Variables (Optional):** `MONAA_LICENSE_PUBKEY_HEX` (custom Enterprise verifying key), `MONAA_RECOVERABLE` (volatile RAM recovery spooling).

---

## Supported Clients

- Claude Web / Mobile & Claude Desktop (Streamable HTTP `https://monaa.tech/mcp` or 1-click `.mcpb`)
- Claude Code (`/plugin marketplace add monaa-research/monaa-guard` → `/plugin install monaa-guard@monaa-research`, or `npx -y monaa-guard setup --project`)
- Cursor (`.cursor/mcp.json`), VS Code Copilot (`.vscode/mcp.json`), Windsurf, Zed, Goose, OpenCode, Cline, Roo Code, Kilo Code, Continue.dev, Codex CLI, Gemini CLI, Qwen, Antigravity, Amazon Q, Amp, LM Studio (`36` auto-wired agents via `monaa-guard setup --list-agents`)
- ChatGPT Web / Mobile and any `MCP 2026-07-28` Streamable HTTP or stdio client

---

## Example Connection Config

### Remote Streamable HTTP (Zero Install)

```json
{
  "mcpServers": {
    "monaa-guard": {
      "url": "https://monaa.tech/mcp"
    }
  }
}
```

### Local stdio (`npx`, Zero Rust Toolchain)

```json
{
  "mcpServers": {
    "monaa-guard": {
      "command": "npx",
      "args": ["-y", "monaa-guard", "mcp", "--compact-schema"]
    }
  }
}
```

### GitHub Actions CI Governance

```yaml
- uses: monaa-research/monaa-guard@v0.3.4
  with:
    max-effective-tokens: "250000"
    fail-on-exposure: "true"
```

---

## Features & Core Tools (`11` Read-Only Tools)

All tools declare `readOnlyHint: true`, `destructiveHint: false`, `idempotentHint: true` (`openWorldHint: false` on local tools; `openWorldHint: true` on SSRF-hardened `monaa_compact_github_pr` and `monaa_compact_url_or_gist`).

* **`monaa_check_command_safety`**: Evaluates a tool call command or path locally against MONAA wire-firewall rules (`-32022` on block).
* **`monaa_compact_payload`**: Compacts logs, code, diffs, `Cargo.lock`, JSON, or HTML while preserving errors, indentation, and optional `query`/`token_budget` BM25F anchors.
* **`monaa_savings_report`**: Retrieves cumulative local compaction metrics, WORM shard rollup, quota multiplier, and estimated USD savings.
* **`monaa_doctor`**: Benchmarks local wire-firewall inspection latency (`µs`) and verifies zero-egress BYOK key custody.
* **`monaa_inspect_policy`**: Inspects active firewall patterns, RPC codes, origin allowlists, and compactor policy configuration.
* **`monaa_route_effort`**: Classifies task effort deterministically (`<10 µs`) into `low | medium | high` model tiers and token budgets.
* **`monaa_evict_history`**: Evicts oldest stale middle turns while preserving system, pinned, error/security, and recent turns.
* **`monaa_recover_lines`**: Retrieves exact 1-indexed line slices (or bounded `pattern` grep windows) from the volatile-RAM pre-compaction recovery ring with secret redaction.
* **`monaa_connect`**: Configures optional free / 7-day cloud trial onboarding via MCP elicitation without touching LLM API keys.
* **`monaa_compact_github_pr`**: Compacts a public GitHub PR or commit diff over SSRF-hardened HTTPS `:443` in volatile RAM.
* **`monaa_compact_url_or_gist`**: Compacts a public HTTPS Gist, raw file, build log, or webpage over SSRF-hardened HTTPS `:443` in volatile RAM.
