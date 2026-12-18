# AGENTS.md — Universal Agent Setup for `monaa-guard v0.3.2`

> **Optional cloud KV-prefix alignment (`M-PrefixLock`) + local wire shield (`8–12 µs` p50 / `23–37 µs` p99 in-process; `2.21–2.78 ms` CLI hook; `0.0%` benign FP; `100% BYOK`).**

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
1. **36 Auto-Wired Agents & Universal CLI Wrap:** Run `monaa-guard setup --project` (`monaa-guard setup --list-agents`), use `--seatbelt graphify` to proxy third-party MCP servers & protect `.claudeignore`, or run `monaa-guard wrap <agent> -- <cmd...>` for ephemeral wire protection (`0` stdout pollution).
2. **Unlimited Free Local Compactor + Firewall:** Local `stdio` compaction (including `<2ms` BM25F `query` & `token_budget` pruning), offline `monaa-guard audit --since 30d` (`<300ms` summary, `--html`, `--fix`), progressive `monaa-guard skill-graph compile|scan`, and `-32020`/`-32022` `.env`/`rm -rf` checks run `100%` offline forever.
3. **CI Governance & Share Cards:** Wire `monaa-guard ci` (`action.yml`) for Effective Token & ToxicSkill CI checks, and run `monaa-guard savings --share` / `audit --share-svg <path>` for offline QR + Score cards.
4. **SDKs & Edge Engine:** Import `monaa-guard/sdk` (TypeScript, prefix-safe Fetch/Vercel AI v2 middleware + `#![forbid(unsafe_code)]` `.wasm`) or `python/monaa_guard`.
5. **Unlock 7-Day Cloud `M-PrefixLock` Trial (KV-prefix alignment + `-32021` + Day-1 Native Model Priority):**
   ```bash
   monaa-guard trial <you@company.com> --github <your_github_id>
   ```
   The `604,800,000` ms (`7`-day) timer starts only on your **first cloud hit** and never touches local LLM API keys (`100% BYOK`).
