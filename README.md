# MONAA-guard — Stop Claude Code & Cursor Burning Tokens on `node_modules`

[![CI Passing](https://github.com/monaa-research/monaa-guard/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/monaa-research/monaa-guard/actions/workflows/ci.yml)
[![Crates.io](https://img.shields.io/crates/v/monaa-guard.svg?style=flat-square)](https://crates.io/crates/monaa-guard)
[![docs.rs](https://img.shields.io/docsrs/monaa-guard?style=flat-square)](https://docs.rs/docsrs)
[![Glama MCP Server](https://glama.ai/mcp/servers/monaa-research/monaa-guard/badges/score.svg)](https://glama.ai/mcp/servers/monaa-research/monaa-guard)
[![M8ven Verified](https://m8ven.ai/badge/mcp/monaa-research/monaa-guard?variant=verified)](https://m8ven.ai/mcp/monaa-research/monaa-guard?s=readme)
[![Monaa Guard MCP on mcprush](https://mcprush.com/badge/monaa-guard-mcp/score.svg)](https://mcprush.com/to/monaa-guard-mcp?ref=badge)
[![monaa-guard — listed on Serverdex](https://serverdex.io/brand/badge-light.svg)](https://serverdex.io/server/io-github-monaa-research-monaa-guard?utm_source=badge)
[![Release v0.2.0](https://img.shields.io/badge/release-v0.2.0-0EA5E9?style=flat-square)](https://github.com/monaa-research/monaa-guard/releases/tag/v0.2.0)
[![License Apache-2.0](https://img.shields.io/badge/license-Apache--2.0-10B981?style=flat-square)](./LICENSE)
[![Pure Safe Rust](https://img.shields.io/badge/Pure%20Safe%20Rust-forbid%20unsafe__code-F97316?style=flat-square)](./crates/monaa-guard/src/lib.rs)
[![100% BYOK](https://img.shields.io/badge/100%25%20BYOK-0%20Keys%20Sent-10B981?style=flat-square)](#free-local-vs-178x-cloud)

**Stop Claude Code, Cursor & Antigravity from flooding context with `node_modules`, leaking `.env`, or running destructive shell commands.**
Cut local MCP payload bloat free forever (**`75.24%` / `4.04x`** on [`monaa_bench`](./crates/monaa-guard/src/bin/monaa_bench.rs); **`81.90%` / `5.52x`** on the [pinned synthetic clean suite](./benchmarks/claims/manifest.json); **`99%+`** on noisy build/tree logs) — or pair with optional cloud KV-prefix billing alignment (historical **`17.8x`** DeepSeek billing ratio, not local token compaction).

![monaa-guard demo: blocking .env leaks, rm -rf, and cutting local payload bloat with optional cloud KV-prefix billing alignment](./assets/demo.gif)

---

## Verified Local Benchmarks (`Cycle 11`, Scoped by Method)

All local measurements below were executed in release mode on `macOS arm64` (`rustc 1.99.0`) and recorded in [`benchmarks/claims/results-cycle11.json`](./benchmarks/claims/results-cycle11.json) (`corpus_manifest_sha256: 105b97f60de7635c2b0e5f12384071798fffaff5b7a74182066b3ce750a82a39`) and [`audit/11_claims_reconciliation_cycle.md`](./audit/11_claims_reconciliation_cycle.md):

1. **Pinned Synthetic Claims Corpus (`cargo run --release -p monaa-guard --bin monaa_bench --locked -- --manifest benchmarks/claims/manifest.json`):**
   - **Clean code, diff & lockfile (`3` public fixtures):** **`81.90%` byte reduction (`5.52x`)** (`105,650 -> 19,126` B); in-process compaction latency **`159–165 us` p50 / `250–316 us` p99** on `33–39 KiB` inputs *(note: smaller `<20 KiB` clean prose stays un-folded at `0%`–`0.04%` with strict `compacted <= raw` non-inflation)*.
   - **Noisy build & tree logs (reported separately, `2` public fixtures):** **`99.01%` byte reduction (`100.71x`)** (`33,334 -> 331` B; ANSI/CR build log `98.67%`, `node_modules`/`target`/`.git` listing `99.27%`).
   - **Wire-firewall policy enforcement (`12` checked frames):** **`100.0%` adversarial block (`7/7`)**, **`0.0%` benign false positives (`0/5`)**, in-process frame check latency **`8–11 us` p50 / `17–18 us` p99**.

| Pinned Synthetic Fixture (`manifest.json`) | Category / Scope | Raw Bytes | Compacted Bytes | Reduction | Multiplier |
| --- | --- | ---: | ---: | ---: | ---: |
| `clean_code_sample.rs` | `clean_code` (`public_claim`) | `33,047` | `4,335` | **`86.88%`** | **`7.62x`** |
| `clean_git_diff_sample.patch` | `diff` (`public_claim`) | `33,396` | `10,785` | **`67.71%`** | **`3.10x`** |
| `clean_cargo_lock_sample.lock` | `lockfile` (`public_claim`) | `39,207` | `4,006` | **`89.78%`** | **`9.79x`** |
| **Clean Suite Aggregate** | **`clean_code + diff + lockfile`** | **`105,650`** | **`19,126`** | **`81.90%`** | **`5.52x`** |
| `noisy_cargo_build.log` (separate) | `noisy_build_log` (`public_claim`) | `14,538` | `194` | **`98.67%`** | **`74.94x`** |
| `noisy_tree_listing.txt` (separate) | `tree_log` (`public_claim`) | `18,796` | `137` | **`99.27%`** | **`137.20x`** |
| `clean_doc_non_inflation.md` | Non-inflation (`internal_regression`) | `2,513` | `2,512` | **`0.04%`** | **`1.00x`** |

2. **CI Smoke Benchmark (`cargo run --release -p monaa-guard --bin monaa_bench --locked`):**
   - Fixed MCP response corpus (`corpus_sha256: 699033ea968a4876e0873b2d5a2b8de59e4bd0b72d3584c4c1e05af128c9306e`): **`75.24%` byte reduction (`4.04x`)** (`4,257 -> 1,054` B), `100.0%` adversarial block, `0.0%` benign FP.
   - In-process benign wire-frame latency across Cycle 11 release runs (`1,000` iters): **`13–15 us` p50 / `22–34 us` p99** (`19 us` p50 / `34 us` p99 in Cycle 10).

3. **Live Workspace `./bench.sh` (`tiktoken` `o200k_base` over live repo files — varies with commits and files):**
   - Cycle 11 runs on this working tree (`monaa-guard mcp`): **`86.2%–87.0%` clean token reduction (`7.25x–7.72x`; `81.9%–82.7%` net of `5,786`-tok `tools/list` schema)** (`Cargo.lock` `88.8%`, `mcp.rs` `83.6%`, `README.md + server.json` `0.0%` non-inflation, `git log -p -n 5` `91.7%`); separate noisy logs `find .` (`99.8%`) and `cargo test -v` (`93.1%`); `6/6` outputs `<= 8,000` tokens (`vs 1/6 raw`).
   - *Historical note:* Prior `README` figures (`76.4%` / `4.24x` clean, `68.7%` net of `4,566`-tok 7-tool schema) came from an older pre-tag `./bench.sh` snapshot and are not reproduced on the current tree.

4. **Latency Scope (`In-Process` vs. `CLI Subprocess Hook` — never conflated):**
   - **In-process `LocalWireGuard` policy check (`<= 27 us` p50 only):** Release `schema_pin_tdd::t4_` measures **`12 us` p50 / `16–17 us` p99** (`26 us` p50 / `38 us` p99 under Cycle 10 load), `monaa_bench --manifest` benign frames measure **`8–11 us` p50 / `17–18 us` p99**, and `monaa-guard doctor` measures **`6–16 us` p50 / `8–32 us` p99** depending on working directory and CPU state. Wait-free `p99` exceeds `27 us` on some paths.
   - **In-process payload compaction:** **`154–165 us` p50 / `250–316 us` p99** on `14.5–39 KiB` workloads *(retired `"6–9 us p50–p99"` claim was not reproduced)*.
   - **CLI subprocess hook (`monaa-guard hook pre-tool`):** **`2.21–2.26 ms` p50 (`2.08–2.51 ms` min–max)** in idle Cycle 11 runs (`2.78 ms` p50 in Cycle 10) — fresh OS process startup runs in **milliseconds**, not microseconds.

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

**Rust (`crates.io`):**
```sh
cargo install monaa-guard
```

**Or paste this repo URL directly into Cursor / Claude Code / Antigravity chat:**

```text
Install and set up https://github.com/monaa-research/monaa-guard in this project, wrap our MCP servers with monaa-guard proxy, and run monaa-guard doctor.
```

What happens in ~10 seconds:
1. Resolves the latest release (`v0.2.0`) and downloads the **SHA-256 verified** Rust binary for macOS, Linux, or Windows (`x86_64` / `arm64`, zero Python dependencies).
2. Wires `.mcp.json` and `.claude/settings.json` (`PreToolUse` / `PostToolUse` hooks) — your LLM API keys stay `100%` on your machine (`0` keys transmitted).
3. Blocks `.env` reads, `.aws\credentials`, symlink escapes (`<= 8` hops), `rm -r -f` / shell wrapper bypasses, and reverse-engineering attempts (**`<= 27 µs` p50 in-process** in persistent MCP proxy mode; **`~2.2–2.8 ms` p50** per CLI hook subprocess spawn).

```sh
monaa-guard init "Real-time invoice schema validator CLI" --output-mode terse  # SPEC.md, TASKS.md, SKILL.md, CLAUDE.md, .mcp.json, .claude/settings.json (`normal|terse|ultra`)
monaa-guard hook pre-tool | post-tool                                         # Native Claude Code / Cursor hook firewall & compactor (ms process-spawn RTT)
monaa-guard savings                                                           # Print your local token savings card + share badge
monaa-guard doctor                                                            # Benchmark in-process local wire latency (us) & key custody
monaa-guard mcp                                                               # Run standalone MCP stdio server
```

---

## Cloud KV-Prefix Alignment Billing Ratio (Historical Closed-Cloud Reference — Not Locally Measured)

In an external closed-cloud DeepSeek billing reference across **190.37M+ historical input tokens**, deterministic prompt/KV-prefix alignment corresponded to **`$22.31` -> `$1.25`** (`$0.1172 -> $0.0066` per `1M` tokens, a **`17.8x` provider billing ratio** — **not** raw local token compaction and not verified by local OSS benchmarks):

| What Changes | Unprotected Coding Agent | `monaa-guard` Free Local (`Apache-2.0`) | `monaa-guard` + Cloud Trial (`M-PrefixLock`) |
| --- | --- | --- | --- |
| **Token Bloat (`node_modules`, `target/`, loops)** | Full raw dump into context | **`75.24%` (`4.04x`) on `monaa_bench`; `81.90%` (`5.52x`) clean suite; `99%+` noisy logs** (unlimited, free forever) | Adds closed-cloud KV-prefix alignment *(billing ratio ref: historical `17.8x`, not local compaction)* |
| **`.env` Leaks & `rm -rf` Mistakes** | Depends on prompt luck | **In-process `<= 27 µs` p50 (`2.2–2.8 ms` p50 CLI hook)** deterministically before run | Blocked + signed execution audit trail |
| **Mid-Build Tool / Schema Drift** | Silent tool/schema changes | Shared `SPEC.md` + `monaa-guard.toml` lock | Strict post-handshake schema pinning |
| **LLM API Key Custody** | Depends on proxy | **100% local (`0` keys leave host)** | **100% BYOK (`0` keys leave host)** — hashes only |

![Historical DeepSeek billing reference: $0.1172 down to $0.0066 per 1M tokens across 190.37M+ tokens (external billing ratio, pending independent local verification)](./assets/billing-proof.png)

### Track Local Savings (`monaa-guard savings`, illustrative card)

```text
+----------------------------------------------------------------------+
| monaa-guard // Free Local Token Compactor & In-Process Wire Shield   |
+----------------------------------------------------------------------+
| Responses Compacted : 142                                            |
| Tokens Saved Local  : 1,840,200                                      |
| Payload Reduction   : 75% (illustrative; depends on payload mix)     |
| Bloat / Loops Cut   : 9,410 bloat lines · 312 echoes                 |
| Est. Local Savings  : $0.22                                          |
| Cloud Ref Waiting   : $20.35 (17.8x Billing Ratio Ref, Not Local)    |
+----------------------------------------------------------------------+
```

---

## Start Your Free 7-Day Cloud Trial

The **local token compactor & wire firewall stay free and unlimited forever** (`<= 27 µs` p50 in-process; `~2.2–2.8 ms` p50 CLI hook spawn; zero daily caps, zero credit card). When you want **cloud KV-prefix alignment** (historical **`17.8x`** provider billing ratio, not local token compaction), strict schema pinning, and **Day-1 priority on the upcoming MONAA Native AI Model**:

```sh
monaa-guard trial <you@company.com> --github <your_github_username>
```

Or claim your pass visually at **[monaa.tech/guard](https://monaa.tech/guard)**!

- **No wasted clock:** Your 7 full days begin only on your **first cloud request**—claiming early burns zero time.
- **No surprise lockouts:** After Day 7, `monaa-guard` cleanly keeps your **unlimited free local compactor & wire firewall** active.
- **Launch pricing when you upgrade (through Dec 31, 2026):** `₹9` for 30 days in India (manual UPI/card, strictly no AutoPay) -> `₹999` / 30d; or `$3.90` Month 1 globally -> `$30/mo` (`$306/yr`).

---

<a id="free-local-vs-178x-cloud"></a>
## Connect Any IDE or Terminal Agent

- **Hosted Read-Only Edge MCP (`0` install · Streamable HTTP):** `https://mcp.monaa.dev/mcp` (fallback: `https://monaa.tech/mcp`)
- **Claude Code:**
  ```sh
  claude mcp add guarded-tools -- monaa-guard proxy --upstream "npx -y @modelcontextprotocol/server-filesystem ."
  ```
- **Cursor / VS Code / Antigravity (`.mcp.json`):**
  ```json
  {"mcpServers":{"guarded-tools":{"command":"monaa-guard","args":["proxy","--upstream","npx -y @modelcontextprotocol/server-filesystem ."]}}}
  ```
- **Agent guides:** See [AGENTS.md](./AGENTS.md) and [CLAUDE.md](./CLAUDE.md). Built in Pure Safe Rust (`#![forbid(unsafe_code)]`, `#![deny(clippy::unwrap_used)]`, `#![deny(clippy::expect_used)]`).
- **MCP Registry:** `mcp-name: io.github.monaa-research/monaa-guard`

<!-- mcp-name: io.github.monaa-research/monaa-guard -->
