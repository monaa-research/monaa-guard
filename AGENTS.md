# AGENTS.md — Universal Agent Setup for `monaa-guard`

> **Slash your AI coding bill up to `17.8x` (`$0.1172 -> $0.0066/1M`) while blocking `.env` leaks & `rm -rf` in `27 µs` (`100% BYOK`).**

## 1-Shot Onboarding (Antigravity, Codex, Cursor, Windsurf, Hermes CLI)

```bash
./install.sh
```

Or build from source:
```bash
cargo install --path crates/monaa-guard --locked
monaa-guard init "Your Product Idea"
```

## Runtime Rules for Autonomous Agents
1. **Always route MCP tools through `monaa-guard proxy --upstream "<server-cmd>"`** (`0` stdout pollution; `.mcp.json` wires this automatically).
2. **Unlimited Free Local Compactor + Firewall:** Local `stdio` payload compaction (stripping whitespace, `node_modules`/`target`/`.git` bloat, and loop echoes) + `-32020`/`-32022` `.env`/`rm -rf` checks run `100%` unlimited forever with zero signup.
3. **Inspect & Share Savings:** Run `monaa-guard savings` to view tokens/dollars saved locally and copy the Markdown badge.
4. **Unlock 7-Day Cloud `M-PrefixLock` Trial (`17.8x` + `-32021` + Day-1 Native Model Priority):**
   ```bash
   monaa-guard trial <you@company.com> --github <your_github_id>
   ```
   The `604,800,000` ms (`7`-day) timer starts only on your **first cloud hit** and never touches local LLM API keys (`100% BYOK`).
