# Retired vs Verified Public Claims Reference (`gate06_claims.sh`)

Enforced by `scripts/rlvr/gate06_claims.sh` (Cycle 11 claims reconciliation + Cycle 12 ratchet).

| Claim ID | Pattern Enforced by Ratchet | Verified Measured Replacement |
| :--- | :--- | :--- |
| `C01` | Literal `76.4` (`%`) | `monaa_bench` stripped savings `75.24%`; `manifest.json` clean suite `81.90%`, noisy suite `99.01%` |
| `C02` | Literal `4.24x` | `monaa_bench` compaction ratio `4.04x`; `manifest.json` clean suite `5.52x` |
| `C03` | `6-9 us` / `6–9 µs` latency claim | Local in-process `monaa_bench` `13-19 us` p50 / `22-43 us` p99; compaction pass `154-165 us` p50 / `250-316 us` p99 |
| `C04` | `3.5x-3.7x` effective turns | Cite measured token compaction (`75.24% / 4.04x` on `monaa_bench` or `81.90% / 5.52x` clean suite) only |
| `C05` | Unreproduced `$7.81` per-session dollar figure | Cite token percentages & ratios from `manifest.json` rather than synthetic dollar claims |
| `C06` | Unreproduced `$13.39` per-session dollar figure | Cite token percentages & ratios from `manifest.json` rather than synthetic dollar claims |
| `C07` | `17.8x` without `billing` or `KV-prefix` on the same line | Historical cloud KV-prefix billing ratio only — never conflate with local token compaction |
| `C08` | `27` (us) adjacent to `hook pre-tool` | `<= 27 us` p50 applies strictly to in-process wire-shield framing (`schema_pin_tdd::t4_`); CLI `hook pre-tool` spawn is `2.21-2.78 ms` p50 |

Allowed historical references outside `audit/` MUST carry a `file:line | one-line justification` entry in `.agents/rlvr/claims-allowlist.txt`. Empty entries or missing justifications fail `gate06_claims.sh`.
