# Contributing to `monaa-guard`

Thank you for helping make AI coding agents safer, leaner, and faster. `monaa-guard` (`v0.3.4`) is an open-source `Apache-2.0` project maintained by **MONAA Systems & Research** (see [LICENSE](./LICENSE) and [NOTICE](./NOTICE)).

## Try Before You Contribute (3-Line Quickstart)

1. Connect the 0-install hosted MCP server (`11` read-only tools): **`https://monaa.dev/mcp`** (or **`https://monaa.tech/mcp`**)
2. Test live wire checks and token compaction in your browser: **`https://monaa.tech/workbench/`**
3. Wire up your local project in one command: **`npx -y monaa-guard setup --project`**

---

## Ways to Contribute

You do not need to be a Rust expert to make a valuable contribution. Here are our main lanes:

- **Firewall rules & false-positive fixes:** Report blocked safe commands or add rules that catch secret-file leaks (`.env`, keys, credentials) and destructive shell patterns without triggering on everyday dev work.
- **Token compaction benchmarks & fixtures:** Contribute redacted, reproducible fixtures (code, git diffs, lockfiles, noisy build logs), run `o200k_base` token measurements with `./bench.sh`, or help keep compaction output strictly smaller than raw input.
- **IDE & coding-agent integrations:** Improve setup, hook wiring, or docs for **Antigravity**, **Claude Code**, **Cursor**, **Codex CLI**, **VS Code**, and other MCP clients.
- **SDKs, WASM & accessibility:** Improve the TypeScript SDK (`monaa-guard/sdk`), Python package (`python/monaa_guard`), `crates/monaa-guard-wasm`, or plain-text and keyboard accessibility across our CLI and docs (see [ACCESSIBILITY.md](./ACCESSIBILITY.md)).

For larger features or new policy rules, open an issue first using our [issue templates](./.github/ISSUE_TEMPLATE/) so we can align on scope early.

> **Security & privacy note:** Never commit real API keys, `.env` files, or private source code. For vulnerabilities or live firewall bypasses, report privately via [SECURITY.md](./SECURITY.md) instead of opening a public issue or PR.

---

## Non-Negotiable Rust Guardrails

Every change to `crates/monaa-guard` and `crates/monaa-guard-wasm` must preserve these invariants (enforced in source files and CI):

- **Pure Safe Rust:** `#![forbid(unsafe_code)]` across library, binary, WASM, and test crates.
- **No panic shortcuts:** `#![deny(clippy::unwrap_used)]` and `#![deny(clippy::expect_used)]` — return `Result`, propagate with `?`, or handle `Option` values explicitly.
- **Zero benign false positives (`0.0%` benign FP):** Every new wire-shield rule must include tests for both blocked unsafe inputs and allowed everyday commands/paths.
- **Sub-15 µs p50 in-process wire budget:** Keep persistent-process policy checks fast (measured at `8–12 µs` p50 / `19–37 µs` p99 in-process in `v0.3.3`). Do not conflate in-process latency with CLI subprocess hook startup (`monaa-guard hook pre-tool`, measured separately at `2.21–2.78 ms`).
- **Compaction non-inflation:** Compacted output must stay `<=` raw input (`compacted <= raw`), preserving critical code, diff, and error anchors.
- **100% local BYOK key custody:** Never read, log, escrow, or transmit user LLM API keys.

---

## Local Setup & Exact Verification Commands

Install Rust `stable` with `rustfmt` and `clippy`. Before opening a pull request, run the exact checks used by [`.github/workflows/ci.yml`](./.github/workflows/ci.yml):

```sh
cargo fmt --check
cargo clippy --all-targets --locked -- -D warnings
cargo test --all-targets --locked -- --nocapture
cargo run --release -p monaa-guard --bin monaa_bench --locked -- --out /tmp/bench-ci.json
cargo check --target x86_64-pc-windows-gnu --locked
```

> **Windows target note:** Cross-checking `x86_64-pc-windows-gnu` on Linux/macOS requires the target (`rustup target add x86_64-pc-windows-gnu`) and MinGW-w64 (`gcc-mingw-w64-x86-64` on Ubuntu). If you cannot install MinGW locally, note that in your PR and CI will run it automatically.

When touching **compaction, benchmarks, or wire-shield latency**, also run:

```sh
cargo run --release -p monaa-guard --bin monaa_bench --locked -- --manifest benchmarks/claims/manifest.json
./bench.sh
monaa-guard doctor
```

---

## Pull Request Flow

1. Fork the repo and create a focused branch from `main`.
2. Keep changes small, well-tested, and formatted with `cargo fmt`.
3. Run the verification commands above and note any benchmark or token-reduction deltas.
4. Open a PR using [`.github/PULL_REQUEST_TEMPLATE.md`](./.github/PULL_REQUEST_TEMPLATE.md).

## Licensing & Conduct

- Participation in this repo is covered by our [Code of Conduct](./CODE_OF_CONDUCT.md).
- Open-source contributions to `monaa-guard` are licensed under the **Apache License, Version 2.0** ([LICENSE](./LICENSE)). Optional hosted Cloud Pro services (`M-PrefixLock`, schema pinning, and Ed25519 licensing infrastructure) are separately governed proprietary services; see [NOTICE](./NOTICE).
- Questions about custom guardrails, partnerships, or enterprise policies? Reach out via **`https://monaa.tech/`** or **`contact@monaa.tech`**.
