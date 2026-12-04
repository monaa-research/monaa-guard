# Privacy Policy — `monaa-guard`

Effective Date: December 4, 2026  
Full Hosted Policy & Terms: [https://monaa.tech](https://monaa.tech)

---

## 1. 100% Local `stdio` & BYOK Architecture

`monaa-guard` operates as a **100% local `stdio` MCP firewall, payload compactor, and BYOK security shim**:

- **Zero LLM Keys Transmitted (`0` Keys Leave Host):** `monaa-guard` **never** reads, escrows, logs, or transmits your model provider API keys (`ANTHROPIC_API_KEY`, `OPENAI_API_KEY`, `DEEPSEEK_API_KEY`, etc.). Verify key custody anytime with `monaa-guard doctor`.
- **Zero Source Files Uploaded:** File reads, repository paths, and tool payloads inspected by local wire checks (`monaa-guard proxy` / `monaa-guard mcp`) remain strictly in local process memory.
- **Local Savings Ledger Only:** Cumulative token compaction counters (`responses_compacted`, byte/token totals) are written locally only to `~/.monaa-guard/savings.json` (or `MONAA_GUARD_SAVINGS_PATH`, file mode `0600`) when local compaction persistence is enabled.

---

## 2. Stateless Public Edge MCP (`https://monaa.tech/mcp`)

When using the optional public hosted read-only MCP endpoint at `https://monaa.tech/mcp`:

- All tool executions (`monaa_check_command_safety`, `monaa_compact_payload`, `monaa_inspect_policy`) run **100% statelessly in volatile edge memory** with zero persistent payload storage, zero origin filesystem access, and zero outbound host execution.
- Only minimal diagnostic request metadata (pathname, HTTP method, truncated User-Agent, JSON-RPC method, and HTTP status) is emitted for abuse/rate-limit telemetry (`0` tool arguments, `0` payloads, and `0` secrets logged).

---

## 3. Optional 7-Day Cloud Trial (`MONAA_LICENSE_CERT`)

Opting into the optional cloud trial or Pro tier (`monaa-guard trial <email> --github <github_id>` or `https://monaa.tech/guard`) is strictly explicit and consent-driven under the **Digital Personal Data Protection Act, 2023 (India DPDP Act § 6)** and **EU GDPR Art. 7**:

- **Metadata-Only Verification:** When `MONAA_LICENSE_CERT` is configured, only tool schema metadata, cryptographic SHA-256 argument digests (`args_sha256`), and sanitized financial risk metadata (when applicable) are processed transiently in volatile RAM—never raw source code or BYOK model keys.
- **Trial Issuance Minimality:** GitHub identifiers and email addresses submitted during trial onboarding are converted via one-way SHA-256 hashing (`github_id_hash`, `email_hash`) for duplicate-claim prevention and tamper-evident audit receipts; plaintext emails are not leaked in API responses or verification receipts.

---

## 4. Security & Privacy Inquiries

For privacy requests, consent withdrawal, or data deletion under DPDP Act 2023 / GDPR, contact: `contact@monaa.tech` (or see [SECURITY.md](./SECURITY.md) for vulnerability disclosure).
