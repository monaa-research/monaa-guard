# MONAA-Guard — Stop Claude Code & Cursor Burning Tokens on `node_modules`

[![CI Passing](https://github.com/monaa-research/monaa-guard/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/monaa-research/monaa-guard/actions/workflows/ci.yml)
[![Crates.io](https://img.shields.io/crates/v/monaa-guard.svg?style=flat-square)](https://crates.io/crates/monaa-guard) [![npm](https://img.shields.io/npm/v/monaa-guard.svg?style=flat-square)](https://www.npmjs.com/package/monaa-guard)
[![docs.rs](https://img.shields.io/docsrs/monaa-guard?style=flat-square)](https://docs.rs/monaa-guard)
[![Official MCP Registry](https://img.shields.io/badge/MCP%20Registry-v0.3.4%20%C2%B7%2011%20tools-141413?style=flat-square)](https://registry.modelcontextprotocol.io/?search=monaa-guard)
[![BOTERNITY MCP Index](https://boternity.com/mcp-index/badge.svg?name=io.github.monaa-research%2Fmonaa-guard)](https://boternity.com/mcp-index/server?name=io.github.monaa-research%2Fmonaa-guard)
[![Jsonry Security Rank](https://img.shields.io/badge/Jsonry-%236%20of%203%2C222%20Security%20%C2%B7%20Docs%20A-10B981?style=flat-square)](https://jsonry.com/s/io.github.monaa-research/monaa-guard)
[![MCP Marketplace](https://img.shields.io/badge/MCP%20Marketplace-10.0%2F10%20Security-10B981?style=flat-square)](https://mcp-marketplace.io/server/io-github-monaa-research-monaa-guard)
[![Glama MCP Server](https://glama.ai/mcp/servers/monaa-research/monaa-guard/badges/score.svg)](https://glama.ai/mcp/servers/monaa-research/monaa-guard)
[![M8ven Verified](https://m8ven.ai/badge/mcp/monaa-research/monaa-guard?variant=verified)](https://m8ven.ai/mcp/monaa-research/monaa-guard?s=readme)
[![Monaa Guard MCP on mcprush](https://mcprush.com/badge/monaa-guard-mcp/score.svg)](https://mcprush.com/to/monaa-guard-mcp?ref=badge)
[![monaa-guard — listed on Serverdex](https://serverdex.io/brand/badge-light.svg)](https://serverdex.io/server/io-github-monaa-research-monaa-guard?utm_source=badge)
[![Release v0.3.4](https://img.shields.io/badge/release-v0.3.4-0EA5E9?style=flat-square)](https://github.com/monaa-research/monaa-guard/releases/tag/v0.3.4)
[![License Apache-2.0](https://img.shields.io/badge/license-Apache--2.0-10B981?style=flat-square)](./LICENSE)
[![Pure Safe Rust](https://img.shields.io/badge/Pure%20Safe%20Rust-forbid%20unsafe__code-F97316?style=flat-square)](./crates/monaa-guard/src/lib.rs)
[![100% BYOK](https://img.shields.io/badge/100%25%20BYOK-0%20Keys%20Sent-10B981?style=flat-square)](#free-local-vs-cloud)

<a href="https://jsonry.com/s/io.github.monaa-research/monaa-guard?ref=widget">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="https://jsonry.com/widget/io.github.monaa-research/monaa-guard.svg?theme=dark">
    <img src="https://jsonry.com/widget/io.github.monaa-research/monaa-guard.svg?theme=light" alt="MONAA-Guard on Jsonry" width="440" height="188">
  </picture>
</a>

**Stop Claude Code, Cursor & Antigravity from flooding context with `node_modules`, leaking `.env`, or running destructive shell commands.**
Cut local MCP payload bloat free forever (**`80.1%` / `5.02x`** clean `o200k_base` tokens, **`64.7%`** net w/ `4,881`-tok 11-tool schema on [`./bench.sh`](./bench.sh), or `4,324` B / `1,032` `o200k` tok via `--compact-schema` default; **`84.48%` / `6.44x`** clean bytes; **`98.85%–99.3%`** on noisy build/tree logs; **`8–12 µs` p50 / `19–37 µs` p99** in-process wire checks with **`0.0%`** benign false positives) — or pair with optional cloud KV-prefix alignment (`M-PrefixLock`).

![monaa-guard demo: blocking .env leaks, rm -rf, and cutting local payload bloat with optional cloud KV-prefix alignment](./assets/demo.gif)

---

## Verified Local Benchmarks (`Cycle 16D`, Pinned Manifest & Method)

All local measurements below were executed in release mode against the pinned manifest [`benchmarks/claims/manifest.json`](./benchmarks/claims/manifest.json) (`corpus_manifest_sha256: 105b97f60de7635c2b0e5f12384071798fffaff5b7a74182066b3ce750a82a39`) and recorded in [`audit/16d_bench_corpus_pinning_cycle.md`](./audit/16d_bench_corpus_pinning_cycle.md):

1. **Pinned Synthetic Claims Corpus (`cargo run --release -p monaa-guard --bin monaa_bench --locked -- --manifest benchmarks/claims/manifest.json`):**
   - **Clean code, diff & lockfile (`3` public fixtures):** **`84.48%` clean byte reduction (`6.44x`)** (`105,650 -> 16,402` B); **`80.1%` / `5.02x`** clean `o200k_base` tokens (`64.7%` net w/ `4,881`-tok 11-tool schema) via [`./bench.sh`](./bench.sh) *(smaller `<20 KiB` clean prose stays un-folded with strict `compacted <= raw` non-inflation)*.
   - **Noisy build & tree logs (reported separately, `2` public fixtures):** **`98.85%` byte reduction** (`33,334 -> 383` B) and **`99.0%–99.3%`** `o200k_base` token reduction.
   - **Wire-firewall policy enforcement (`12` checked frames):** **`100.0%` adversarial block (`7/7`)**, **`0.0%` benign false positives (`0/5`)**, in-process wire check latency **`8–12 µs` p50 / `19–37 µs` p99**.

| Pinned Synthetic Fixture (`manifest.json`) | Category / Scope | Raw Bytes | Compacted Bytes | Reduction | Multiplier |
| --- | --- | ---: | ---: | ---: | ---: |
| `clean_code_sample.rs` | `clean_code` (`public_claim`) | `33,047` | `4,335` | **`86.88%`** | **`7.62x`** |
| `clean_git_diff_sample.patch` | `diff` (`public_claim`) | `33,396` | `8,061` | **`75.86%`** | **`4.14x`** |
| `clean_cargo_lock_sample.lock` | `lockfile` (`public_claim`) | `39,207` | `4,006` | **`89.78%`** | **`9.79x`** |
| **Clean Suite Aggregate** | **`clean_code + diff + lockfile`** | **`105,650`** | **`16,402`** | **`84.48%`** | **`6.44x`** |
| `noisy_cargo_build.log` (separate) | `noisy_build_log` (`public_claim`) | `14,538` | `246` | **`98.31%`** | **`59.10x`** |
| `noisy_tree_listing.txt` (separate) | `tree_log` (`public_claim`) | `18,796` | `137` | **`99.27%`** | **`137.20x`** |
| `clean_doc_non_inflation.md` | Non-inflation (`internal_regression`) | `2,513` | `2,512` | **`0.04%`** | **`1.00x`** |

2. **CI Smoke Benchmark (`cargo run --release -p monaa-guard --bin monaa_bench --locked`):**
   - Fixed MCP response corpus (`corpus_sha256: 699033ea968a4876e0873b2d5a2b8de59e4bd0b72d3584c4c1e05af128c9306e`): **`75.24%` byte reduction (`4.04x`)** (`4,257 -> 1,054` B), `100.0%` adversarial block, `0.0%` benign FP.
   - In-process benign wire-frame latency across Cycle 16D+ release runs (`1,000` iters): **`8–12 us` p50 / `19–37 us` p99**.

3. **Pinned Corpus `./bench.sh` (`tiktoken` `o200k_base` over `benchmarks/claims/manifest.json`):**
   - `v0.3.4` deterministic runs (`monaa-guard mcp`): **`80.1%` / `5.02x` clean `o200k_base` token reduction (`64.7%` net w/ `4,881`-tok 11-tool `tools/list` schema; `--compact-schema` default via `setup` is `4,324` B / `1,032` `o200k` tok)** (`clean_code_sample.rs` `86.0%`, `clean_git_diff_sample.patch` `71.8%`, `clean_cargo_lock_sample.lock` `82.8%`, `clean_doc_non_inflation.md` `0.0%` non-inflation); separate noisy logs `noisy_cargo_build.log` (`99.0%`) and `noisy_tree_listing.txt` (`99.3%`); **`6/6` outputs `<= 8,000` tokens (`vs 3/6 raw`)**.
   - *Historical note:* Prior `README` figures (`76.4%` / `4.24x` clean, `68.7%` net of `4,566`-tok 7-tool schema) came from an older pre-tag `./bench.sh` snapshot and are not reproduced on the current tree.

4. **Latency Scope (`In-Process` vs. `CLI Subprocess Hook` — never conflated):**
   - **In-process `LocalWireGuard` policy check (`8–12 µs` p50 / `23–37 µs` p99):** Measured across `gate04`/`monaa_bench` and `schema_pin_tdd::t4_` in persistent process mode (`0.0%` benign false positives).
   - **In-process payload compaction:** **`154–165 us` p50 / `250–316 us` p99** on `14.5–39 KiB` workloads *(retired `"6–9 us p50–p99"` claim was not reproduced)*.
   - **CLI subprocess hook (`monaa-guard hook pre-tool`):** **`2.21–2.78 ms` CLI hook spawn** (fresh OS process startup runs in **milliseconds**, not microseconds).

5. **20-Task 100%-Verbatim Multi-Turn A/B Study ([`benchmarks/ab_20_study/REPORT.md`](./benchmarks/ab_20_study/REPORT.md)):**
   - Verified across 20 genuine multi-turn engineering fixtures (`Cargo.lock`, `package-lock.json`, real `git show` diffs, compiler/CI outputs) replayed through live `monaa-guard mcp`: **`780,241 -> 250,572` `o200k_base` input tokens (`-67.9%`)**, **`20/20` invariant & diagnostic parity**, `$3.10 -> $1.02` cumulative `$0.30/1M` prompt-cache-aware USD (`-67.1%`) across `5,300` unthrottled output tokens (`$2.42 -> $0.83` standard uncached single-pass USD, `-65.7%`).

6. **15-Task Paired `mini-swe-agent` Closed-Loop Suite ([`benchmarks/closed_loop_15/REPORT.md`](./benchmarks/closed_loop_15/REPORT.md)):**
   - Executed across 15 isolated multi-file repositories (5 Python `unittest`, 5 Node `node --test`, 5 Rust `rustc --test`; `105` linear bash turns): **`15/15` held-out unit-test `pass@1`** (`0` regressions), **`1,004,186.9 -> 121,909.3` cumulative Effective Tokens (`-87.9% ET`)**, **`$3.03 -> $0.39` USD (`-87.3%`)**, **`2.86%` `monaa_recover_lines` fault rate** (`3/105` turns, `< 8.0%`), and **`32K` `/compact` context stalls reduced `13/15 -> 0/15`**.

7. **Zero-Overlap Held-Out Generalization Suites (`MONAA-Real100-v4` & `MONAA-Real150-v5`, Strict Blind Scoring, `o200k_base`):**
   - **`MONAA-Real100-v4` (`100` fresh tasks, `0` overlap vs `v2`/`v3`):** `RAW` `98/100`, `QRY` `60/100`, **`QRY+REC` `95/100` strict solved** (`--compact-schema`: `-62.35%` `o200k`, `-50.79%` `$/solved`; CLI 0-schema: `-66.37%` `o200k`, `-54.43%` `$/solved`).
   - **`MONAA-Real150-v5` (`150` fresh tasks, `0` overlap vs `v2`/`v3`/`v4`):** `NOQ` **`146/150` (`97.33%`)** with **`75/75` PR diffs** (`37/37` `pr_diff_multianchor`) and **`QRY+REC` `140/150` (`93.33%`)** (`--compact-schema`: `-63.00%` `o200k`, `-51.15%` `$/solved`; CLI 0-schema: `-66.74%` `o200k`, `-54.61%` `$/solved`).
   - **Workspace Release Tests (`v0.3.4`):** `199 passed; 0 failed; 2 ignored` (`#![forbid(unsafe_code)]`, `#![deny(clippy::unwrap_used)]`, `#![deny(clippy::expect_used)]`).

8. **100%-Real-OSS `3×125 = 375` Blinded Evaluation (`0` Synthetic Tasks, `deepseek-flash` + `claude-sonnet-4-6`):**
   - Full standalone comparison across Suite 1 (`125` uncapped real PR diffs, up to `264 KB`), Suite 2 (`125` real multi-file bugfix PRs, `46` repos), and Suite 3 Organic (`125` real cloned OSS commits, `45` repos, offline `unittest`/`node`/`cargo test`): optional **MONAA Cloud Pro** leads **`236/375` (`#1`, `-59.13%` API input tokens, `1.50 ms`/task, `$0.001914` DS / `$0.04361` `$3/$15` vs `RAW` `223/375` `$0.003406`, `RTK v1.4.0` `200/375` `$0.002833`, `Caveman bin-v5.1.0` `197/375` `$0.003635`)**, hits **`125/125` (`100%`)** on Suite 1 Uncapped PRs (`-83.0%` `$3/$15` `$/Solved` vs `RAW`), and reaches **`6/17` (`35.3%`, `3.0×` `RAW`/`Caveman` `2/17`) at `$0.1757` billed `$/Solved` (`-76.9%` vs `$0.7623`)** on the pre-registered `claude-sonnet-4-6` frontier slice (`max_tokens=4096`; full receipts & disclosures at [monaa.tech/#marketShowdown](https://monaa.tech/#marketShowdown)).

---

## What's New in `v0.3.4`

- **Zero-Config Ed25519 License Activation (`npx -y monaa-guard activate`):** Adds the clean Apache-2.0 Pro-policy trait seam, `pro_bridge.rs` (secret-guarded, non-inflation-checked MCP routing for `monaa_compact_payload`, `monaa_compact_github_pr`, and `monaa_compact_url_or_gist`), offline Ed25519 verification with pinned production verifying key `60e7278f…4b2e9` (overridable via `MONAA_LICENSE_PUBKEY_HEX`), and fail-open fallback to the unchanged Apache-2.0 `v0.3.3` local baseline (`hook post-tool` remains zero-network `<3ms` local).
- **Verified Trust & `3×125 = 375` Real-OSS Disclosures:** Embeds live Jsonry trust widget (`#6 of 3,222 in Security · 100% Uptime · Docs Grade A`) and links full receipts for the `100%`-real-OSS `3×125` evaluation (`236/375` `#1`, `125/125` uncapped PRs, `3.0×` Claude Sonnet 4.6 fixes at `-76.9%` `$/Solved`).

## What's New in `v0.3.3`

### 3-Step Cold-Start Quickstart (`<300ms`, 0 Config Guesswork)

```sh
npx -y monaa-guard doctor                               # 1. Verify ~10 µs Wire-Shield & 0 outbound LLM keys (0 writes)
npx -y monaa-guard setup --project --seatbelt graphify  # 2. Auto-wire 36 agents + Graphify .claudeignore seatbelt
npx -y monaa-guard audit --share                        # 3. Audit 30d waste & export Score + QR card (fresh hosts hit 95+/100 after Step 2)
```

- **3-Second Offline Audit, Interactive HTML Topology & AST-Protected `--fix`:**
  ```sh
  npx -y monaa-guard audit --since 30d      # <300ms offline token-waste & .env exposure scan across local logs
  monaa-guard audit --share                 # Side-by-side Score + offline scannable QR + copy-prompt card
  monaa-guard audit --share-svg card.svg    # 1200x630 editorial vector card w/ embedded MONAA logo & offline QR
  monaa-guard audit --html topology.html    # Zero-CDN interactive #FAF9F5 SVG/HTML wire & SKILL.md topology
  monaa-guard audit --fix --dry-run         # AST-protected memory diet (trims filler; keeps code & NEVER rules)
  ```
- **36 Auto-Wired Agents, Graphify Seatbelt & Ephemeral `wrap` Proxy:** `monaa-guard setup --list-agents` (`--project`, VS Code `.vscode/mcp.json`, JSONC-preserving Zed, Goose YAML, OpenCode `"mcp"`, Kilo/Roo/Cline `"alwaysAllow"`, Continue.dev, Gemini/Qwen/Amp/Amazon Q/LM Studio), `monaa-guard setup --project --seatbelt graphify` (wraps `uvx graphifyy mcp` inside `monaa-guard proxy` + adds `graphify-out/` to `.claudeignore`), and `monaa-guard wrap <agent> -- <cmd...>` loopback proxy.
- **Progressive `SKILL.md` DAG Compiler & Multi-Hop ToxicSkill Scanner:** `monaa-guard skill-graph compile --yes` splits monolithic `CLAUDE.md` into a `<= 90`-line root hub linked to `.claude/skills/*/SKILL.md` & `.agents/skills/*/SKILL.md`; `monaa-guard skill-graph scan --fail-on-toxic --json` detects DAG cycles and 1..3-hop script exfiltration / credential-read payloads.
- **`<2ms` 3-Zone BM25F Pruning & Effective Token CI Action:** Optional `query` and `token_budget` on `monaa_compact_payload`, plus `monaa-guard ci` (`action.yml`) computing `ET = m * (1.0*I + 0.1*C + 4.0*O)` with `$GITHUB_STEP_SUMMARY` and `::error` annotations.
- **TypeScript (`monaa-guard/sdk`), Safe-Rust `.wasm` & Python SDKs:** Persistent warm stdio pipe, prefix-cache-safe `createGuardedFetch`, Vercel AI SDK v2 `vercelMiddleware()`, offline `#![forbid(unsafe_code)]` `.wasm` (`npm/monaa-guard/wasm/monaa_guard_wasm.wasm`), and `python/monaa_guard`.

---

## 1-Line Install

**macOS / Linux (`sh`):**
```sh
curl -fsSL https://raw.githubusercontent.com/monaa-research/monaa-guard/main/install.sh | sh
```

**Windows (`PowerShell`, no WSL required):**
```powershell
irm https://raw.githubusercontent.com/monaa-research/monaa-guard/main/install.ps1 | iex
```

**Zero-Postinstall `npx`:**
```sh
npx -y monaa-guard doctor && npx -y monaa-guard setup --project --seatbelt graphify && npx -y monaa-guard audit --share
```

**Claude Code Plugin (`/plugin`):**
```text
/plugin install monaa-guard --marketplace monaa-research/monaa-guard
```

**Rust (`crates.io`):**
```sh
cargo install monaa-guard
```

**Or paste this repo URL directly into Cursor / Claude Code / Antigravity chat:**

```text
Install and set up https://github.com/monaa-research/monaa-guard in this project, wrap our MCP servers with monaa-guard proxy, and run monaa-guard doctor.
```

What happens in ~10 seconds:
1. Resolves the latest release (`v0.3.4`) and downloads the **SHA-256 verified** Rust binary for macOS, Linux, or Windows (`x86_64` / `arm64`, zero Python dependencies).
2. Wires `.mcp.json` and `.claude/settings.json` (`PreToolUse` / `PostToolUse` hooks) — your LLM API keys stay `100%` on your machine (`0` keys transmitted).
3. Blocks `.env` reads, `.aws\credentials`, symlink escapes (`<= 8` hops), `rm -r -f` / shell wrapper bypasses, and reverse-engineering attempts (**`8–12 µs` p50 / `23–37 µs` p99 in-process** in persistent MCP proxy mode; **`2.21–2.78 ms`** per CLI hook subprocess spawn).

```sh
monaa-guard init "Real-time invoice schema validator CLI" --output-mode terse  # SPEC.md, TASKS.md, SKILL.md, CLAUDE.md, .mcp.json, .claude/settings.json (`normal|terse|ultra`)
monaa-guard hook pre-tool | post-tool                                         # Native Claude Code / Cursor hook firewall & compactor (ms process-spawn RTT)
monaa-guard savings                                                           # Print your local token savings card + share badge
monaa-guard doctor                                                            # Benchmark in-process local wire latency (us) & key custody
monaa-guard mcp                                                               # Run standalone MCP stdio server
```

---

## Cloud KV-Prefix Alignment (`M-PrefixLock`) & Feature Comparison

| What Changes | Unprotected Coding Agent | `monaa-guard` Free Local (`Apache-2.0`) | `monaa-guard` + Cloud Trial (`M-PrefixLock`) |
| --- | --- | --- | --- |
| **Token Bloat (`node_modules`, `target/`, loops)** | Full raw dump into context | **`80.1%` (`5.02x`) clean `o200k_base` tokens (`64.7%` net w/ `4,881`-tok 11-tool schema; `--compact-schema` default via `setup`: `4,324` B / `1,032` `o200k` tok); `84.48%` (`6.44x`) clean bytes; `98.85%–99.3%` noisy logs** (unlimited, free forever) | Adds closed-cloud KV-prefix alignment (`M-PrefixLock`) |
| **`.env` Leaks & `rm -rf` Mistakes** | Depends on prompt luck | **In-process `8–12 µs` p50 / `23–37 µs` p99 (`2.21–2.78 ms` CLI hook)**, **`0.0%` benign FP**, deterministically before run | Blocked + signed execution audit trail (`M-ReceiptWORM`) |
| **Mid-Build Tool / Schema Drift** | Silent tool/schema changes | Shared `SPEC.md` + `monaa-guard.toml` lock | Strict post-handshake schema pinning (`-32021`) |
| **LLM API Key Custody** | Depends on proxy | **100% local (`0` keys leave host)** | **100% BYOK (`0` keys leave host)** — hashes only |

### Track Local Savings (`monaa-guard savings`, illustrative card)

```text
+----------------------------------------------------------------------+
| monaa-guard // Free Local Token Compactor & Fail-Closed Wire Shield  |
+----------------------------------------------------------------------+
| Responses Compacted : 142                                            |
| Tokens Saved Local  : 1,840,200                                      |
| Payload Reduction   : 80% (o200k_base clean suite; mix-dependent)    |
| Bloat / Loops Cut   : 9,410 bloat lines · 312 echoes                 |
| Est. Local Savings  : $0.22                                          |
| Cloud Ref Waiting   : M-PrefixLock Cloud KV-Prefix Alignment         |
+----------------------------------------------------------------------+
```

---

## Start Your Free 7-Day Cloud Trial

The **local token compactor & wire firewall stay free and unlimited forever** (`8–12 µs` p50 / `23–37 µs` p99 in-process; `2.21–2.78 ms` CLI hook spawn; zero daily caps, zero credit card). When you want **cloud KV-prefix alignment** (`M-PrefixLock`), strict schema pinning, and **Day-1 priority on the upcoming MONAA Native AI Model**:

```sh
monaa-guard trial <you@company.com> --github <your_github_username>
npx -y monaa-guard activate --key <YOUR_PRO_KEY>   # Activate Cloud Pro offline-verified Ed25519 cert
npx -y monaa-guard activate --status               # Check active tier & remaining validity
npx -y monaa-guard activate --deactivate           # Remove local cert & revert to Free Apache-2.0
```
*(Production Ed25519 verifying key `60e7278f…4b2e9` is pinned by default in `v0.3.4` so `activate` works zero-config; override with `MONAA_LICENSE_PUBKEY_HEX` for air-gapped Enterprise deployments.)*

Or claim your pass visually at **[monaa.tech/guard](https://monaa.tech/guard)**!

- **No wasted clock:** Your 7 full days begin only on your **first cloud request**—claiming early burns zero time.
- **No surprise lockouts:** After Day 7, `monaa-guard` cleanly keeps your **unlimited free local compactor & wire firewall** active.
- **Upgrade pricing:** `₹9` for 30 days in India (manual UPI/card, strictly no AutoPay) -> `₹999` / 30d; or `$3.90` Month 1 globally -> `$25/mo` (`$255/yr`).

---

<a id="free-local-vs-cloud"></a>
## Connect Any IDE or Terminal Agent

- **Try Live in Browser (`0` Install, `0` Keys):** [https://monaa.tech/workbench/](https://monaa.tech/workbench/)
- **Hosted Streamable HTTP MCP (`0` install):** `https://monaa.tech/mcp` (`11` read-only tools; `60 req/min` Free IP · `300 req/min*` Pro hosted URL burst lane) · `https://monaa.dev/mcp` · `https://mcp.monaa.dev/mcp`
  - *\*`300 req/min` hosted URL fetch burst applies to verified `Trial7dPro` / `Pro` Ed25519 certificates via `Authorization: Bearer` or `?key=`; Free local CLI (`11` tools, telemetry strictly default-OFF via `monaa-guard telemetry`) and local wire checks remain unlimited offline. `monaa-guard setup --project` defaults stdio entries to `--compact-schema` (`4,324` B / `1,032` `o200k` tok vs `21,452` B / `4,865` `o200k` tok full Glama TDQS lock on bare `mcp`).*
- **Claude Code:**
  ```sh
  claude mcp add guarded-tools -- monaa-guard proxy --upstream "npx -y @modelcontextprotocol/server-filesystem ."
  ```
- **Cursor / VS Code / Antigravity (`.mcp.json`):**
  ```json
  {"mcpServers":{"monaa-guard":{"command":"npx","args":["-y","monaa-guard","mcp","--compact-schema"]},"guarded-tools":{"command":"monaa-guard","args":["proxy","--upstream","npx -y @modelcontextprotocol/server-filesystem ."]}}}
  ```
- **Agent guides:** See [AGENTS.md](./AGENTS.md) and [CLAUDE.md](./CLAUDE.md). Built in Pure Safe Rust (`#![forbid(unsafe_code)]`, `#![deny(clippy::unwrap_used)]`, `#![deny(clippy::expect_used)]`).
- **MCP Registry:** `mcp-name: io.github.monaa-research/monaa-guard`

<!-- mcp-name: io.github.monaa-research/monaa-guard -->
