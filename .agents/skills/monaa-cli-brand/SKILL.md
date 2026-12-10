---
name: monaa-cli-brand
description: Use this skill whenever creating, reviewing, or updating CLI output, ANSI terminal UI, logos, progress bars, or visual formatting for monaa-guard (savings, stats, doctor, proxy).
---

# MONAA Sovereign CLI Brand & Visual Grammar (v2 HUD)

## 1. 24-Bit TrueColor Palette & Contrast Hierarchy

Auto-disable ANSI codes whenever `!stdout.is_terminal()` or `NO_COLOR` is set (allow `CLICOLOR_FORCE=1` when `NO_COLOR` is unset for forced-color inspection).
Never paint everything the same brightness—enforce strict 5-tier contrast:

- **Cardinal Red** (`#CB171E` / `\x1b[38;2;203;23;30m`): Outer diagonal beams of the `M` crest, active threat counts (`> 0` blocks), and `TAMPER DETECTED` alerts.
- **Deep Burgundy** (`#741822` / `\x1b[38;2;116;24;34m`): Inner 3D shadow fold of the `M` crest and stripped bloat track (`░`) in bars.
- **Tech Sky Blue** (`#8AB4F2` / `\x1b[38;2;138;180;242m`): Hero multiplier (`3.20× QUOTA`), clean signal fill (`█`) in bars, section headers, and `● WORM VERIFIED` / `✓` status.
- **Crisp White Bold** (`\x1b[1;38;2;244;247;252m`): Primary hero numbers (`2.71M TOKENS SAVED`, `$1.29–$8.13 AVOIDED`) and primary metric values.
- **Muted Slate** (`\x1b[38;2;110;120;136m`): Labels, units, arrows (`→`), and receipt prefixes—keep labels quiet so numbers dominate.

## 2. Seamless Quadrant-Block Folded `M` Crest (Staggered Diagonal Lean)

NEVER use `◢`/`◥` triangles (they leave font gaps) and NEVER vertically stack the left leg without staggering. Use Unicode quadrant blocks (`▟ █ ▛ ▜ ▙`) with exact `+2 / +1 / 0` space diagonal stagger:

- **3-Line Report Crest (`savings`, `stats`):**
  - Line 1: `    ▟██▛   ▟▛▜██▙    ` (`▟██▛` = `#CB171E`, `▟▛` = `#741822`, `▜██▙` = `#CB171E`)
  - Line 2: `   ▟██▛   ▟██▛▜██▙   ` (`▟██▛` = `#CB171E`, `▟██▛` = `#741822`, `▜██▙` = `#CB171E`)
  - Line 3: `  ▟██▛    ▜█▛  ▜██▙  ` (`▟██▛` = `#CB171E`, `▜█▛` = `#741822`, `▜██▙` = `#CB171E`)
- **2-Line Compact Crest (`proxy` startup on `stderr`):**
  - Line 1: `   ▟█▛  ▟▛▜█▙  ` (`▟█▛` = `#CB171E`, `▟▛` = `#741822`, `▜█▙` = `#CB171E`)
  - Line 2: `  ▟█▛   ▜▛ ▜█▙ ` (`▟█▛` = `#CB171E`, `▜▛` = `#741822`, `▜█▙` = `#CB171E`)

## 3. Hero-First, Zero-Clutter HUD Layout

1. **No ASCII cages, colons, or dashed fences:** Do NOT render `╭─╮` boxes, `╌╌╌` horizontal dividers, `▏` vertical rails, `: ` key-value colons, or noisy temp directory paths in default output (only show shard directory path on tamper error or `--shards` debug footer).
2. **Hero Payoff Headline:** Directly beneath the header metadata, render a bold 3-part headline using cumulative session savings (`total_session_saved = direct_saved + replay_saved`; cached = `direct * $3.75/1M + replay * $0.30/1M`; uncached = `total_session_saved * $3.00/1M`):
   `<multiplier>× QUOTA  ·  <compact_total_saved> TOKENS SAVED  ·  $<cached>–$<uncached> AVOIDED`
3. **Dual-Line `WIRE DENSITY` Bar:** 40-cell bar (`█` in `#8AB4F2` for clean signal, `░` in `#741822` for bloat stripped) with percentage stripped on line 1 and compact counts (`63.4k clean signal · 139.4k raw noise cut`) in Muted Slate on line 2.
4. **Whitespace-Aligned 2-Column HUD:** `CONTEXT COMPACTION` (left) and `THREAT & REPLAY SHIELD` (right) using pure tabular column padding, compact human units (`k` / `M`, `KiB` / `MiB`), and Cardinal Red highlight when `Active Blocks > 0`.
5. **Per-Server Micro-Bars (`--shards` or whenever `>= 1` named server shard exists):** Render a 16-cell `█`/`░` ratio bar per server (`server-filesystem   ████░░░░░░░░░░░░  -72.6%   130.2k → 35.7k   2 blk   ✓ 676f2795`).
6. **Copy-Safe Bottom Receipt:** Single clean bottom line: `M-ReceiptWORM  sha256:<64-hex>`.
