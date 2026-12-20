use std::ffi::OsStr;
use std::io::IsTerminal;
use std::path::{Path, PathBuf};
use std::process::ExitCode;

use crate::audit::detect_current_setup_score;
use crate::compactor::{default_savings_path, load_savings_ledger, render_savings_receipt};
use crate::doctor::measure_wire_latencies_us;
use crate::now_epoch_ms;
use crate::share_card::{
    render_terminal_qr_share_card, write_share_card_svg, ShareCardData, ShareCardSummary,
};
use crate::stats::{reset_shards, verify_and_rollup, RollupReport, ShardBreakdown};

const CARDINAL_RED: &str = "\x1b[38;2;203;23;30m";
const BURGUNDY_CRIMSON: &str = "\x1b[38;2;116;24;34m";
const TECH_SKY_BLUE: &str = "\x1b[38;2;138;180;242m";
const CRISP_WHITE_BOLD: &str = "\x1b[1;38;2;244;247;252m";
const MUTED_SLATE: &str = "\x1b[38;2;110;120;136m";
const BOLD: &str = "\x1b[1m";
const RESET: &str = "\x1b[0m";

const DENSITY_BAR_WIDTH: usize = 40;
const MICRO_BAR_WIDTH: usize = 16;
const LEFT_HUD_WIDTH: usize = 38;
const HUD_COL_GUTTER: usize = 3;

/// Options controlling `monaa-guard savings` / `stats` execution and rendering.
#[derive(Debug, Clone, Default)]
pub struct SavingsCliOptions {
    pub verify: bool,
    pub json: bool,
    pub shards: bool,
    pub reset: bool,
    pub share: bool,
    pub share_svg: Option<PathBuf>,
}

/// Checks whether 24-bit TrueColor ANSI escapes should be emitted on `stdout`.
pub fn stdout_colors_enabled() -> bool {
    colors_enabled(std::io::stdout().is_terminal())
}

/// Checks whether 24-bit TrueColor ANSI escapes should be emitted on `stderr`.
pub fn stderr_colors_enabled() -> bool {
    colors_enabled(std::io::stderr().is_terminal())
}

/// Auto-disables ANSI escapes whenever `!is_tty` or `NO_COLOR` is set, unless `CLICOLOR_FORCE=1` (with `NO_COLOR` unset).
pub fn colors_enabled(is_tty: bool) -> bool {
    colors_enabled_with_env(
        is_tty,
        std::env::var_os("NO_COLOR").as_deref(),
        std::env::var_os("CLICOLOR_FORCE").as_deref(),
    )
}

fn colors_enabled_with_env(
    is_tty: bool,
    no_color: Option<&OsStr>,
    clicolor_force: Option<&OsStr>,
) -> bool {
    if no_color.is_some() {
        return false;
    }
    let forced = clicolor_force.is_some_and(|v| !v.is_empty() && v != "0");
    is_tty || forced
}

fn paint(use_color: bool, ansi: &str, text: &str) -> String {
    if use_color {
        format!("{ansi}{text}{RESET}")
    } else {
        text.to_string()
    }
}

fn paint_bold(use_color: bool, ansi: &str, text: &str) -> String {
    if use_color {
        format!("{BOLD}{ansi}{text}{RESET}")
    } else {
        text.to_string()
    }
}

fn paint_white(use_color: bool, text: &str) -> String {
    if use_color {
        format!("{CRISP_WHITE_BOLD}{text}{RESET}")
    } else {
        text.to_string()
    }
}

fn format_commas(n: u64) -> String {
    let s = n.to_string();
    let mut out = String::with_capacity(s.len() + s.len() / 3);
    for (idx, ch) in s.bytes().rev().enumerate() {
        if idx > 0 && idx % 3 == 0 {
            out.push(',');
        }
        out.push(ch as char);
    }
    out.chars().rev().collect()
}

fn format_compact_tokens(tokens: u64) -> String {
    if tokens >= 1_000_000 {
        format!("{:.2}M", (tokens as f64) / 1_000_000.0)
    } else if tokens >= 1_000 {
        format!("{:.1}k", (tokens as f64) / 1_000.0)
    } else {
        tokens.to_string()
    }
}

fn format_bytes_compact(bytes: u64) -> String {
    if bytes >= 1_048_576 {
        format!("{:.1} MiB", (bytes as f64) / 1_048_576.0)
    } else if bytes >= 102_400 {
        format!("{:.0} KiB", (bytes as f64) / 1_024.0)
    } else if bytes >= 1_024 {
        format!("{:.1} KiB", (bytes as f64) / 1_024.0)
    } else {
        format!("{bytes} B")
    }
}

/// Renders the 3-line staggered (`+2 / +1 / 0`) quadrant-block folded-ribbon `M` crest.
pub fn render_report_crest_lines(use_color: bool) -> [String; 3] {
    let line1 = format!(
        "{}   {}{}    ",
        paint(use_color, CARDINAL_RED, "    ▟██▛"),
        paint(use_color, BURGUNDY_CRIMSON, "▟▛"),
        paint(use_color, CARDINAL_RED, "▜██▙"),
    );
    let line2 = format!(
        "{}   {}{}   ",
        paint(use_color, CARDINAL_RED, "   ▟██▛"),
        paint(use_color, BURGUNDY_CRIMSON, "▟██▛"),
        paint(use_color, CARDINAL_RED, "▜██▙"),
    );
    let line3 = format!(
        "{}    {}  {}  ",
        paint(use_color, CARDINAL_RED, "  ▟██▛"),
        paint(use_color, BURGUNDY_CRIMSON, "▜█▛"),
        paint(use_color, CARDINAL_RED, "▜██▙"),
    );
    [line1, line2, line3]
}

/// Renders the 2-line compact quadrant-block folded `M` crest for `proxy` startup on `stderr`.
pub fn render_proxy_startup_crest(upstream: &str, use_color: bool) -> String {
    let l1 = format!(
        "{}  {}{}  ",
        paint(use_color, CARDINAL_RED, "   ▟█▛"),
        paint(use_color, BURGUNDY_CRIMSON, "▟▛"),
        paint(use_color, CARDINAL_RED, "▜█▙"),
    );
    let l2 = format!(
        "{}   {} {} ",
        paint(use_color, CARDINAL_RED, "  ▟█▛"),
        paint(use_color, BURGUNDY_CRIMSON, "▜▛"),
        paint(use_color, CARDINAL_RED, "▜█▙"),
    );
    let title = paint_white(use_color, "MONAA-GUARD");
    let sub = paint(
        use_color,
        MUTED_SLATE,
        &format!("8–12 µs p50 wire shield · {upstream}"),
    );
    format!("{l1}{title}\n{l2}{sub}")
}

fn render_ratio_bar(raw: u64, compacted: u64, width: usize, use_color: bool) -> String {
    if raw == 0 {
        return paint(use_color, MUTED_SLATE, &"░".repeat(width));
    }
    let kept_ratio = ((compacted as f64) / (raw as f64)).clamp(0.0, 1.0);
    let mut kept_cells = (kept_ratio * (width as f64)).round() as usize;
    if compacted > 0 && kept_cells == 0 {
        kept_cells = 1;
    }
    kept_cells = kept_cells.min(width);
    let bloat_cells = width.saturating_sub(kept_cells);

    format!(
        "{}{}",
        paint(use_color, TECH_SKY_BLUE, &"█".repeat(kept_cells)),
        paint(use_color, BURGUNDY_CRIMSON, &"░".repeat(bloat_cells)),
    )
}

fn render_wire_density_block(rollup: &RollupReport, use_color: bool) -> [String; 2] {
    let heading = paint_bold(use_color, TECH_SKY_BLUE, "WIRE DENSITY");
    let bar = render_ratio_bar(
        rollup.raw_bytes_in,
        rollup.compacted_bytes_out,
        DENSITY_BAR_WIDTH,
        use_color,
    );
    let pct_val = paint_white(use_color, &format!("{:.1}%", rollup.reduction_percent));
    let pct_lbl = paint(use_color, MUTED_SLATE, "bloat stripped");
    let line1 = format!("  {heading}   {bar}  {pct_val} {pct_lbl}");

    let clean_txt = paint_white(
        use_color,
        &format_compact_tokens(rollup.compacted_tokens_out),
    );
    let cut_txt = paint_white(
        use_color,
        &format_compact_tokens(rollup.direct_saved_tokens),
    );
    let line2 = format!(
        "                 {clean_txt} {} {cut_txt} {}",
        paint(use_color, MUTED_SLATE, "clean signal ·"),
        paint(use_color, MUTED_SLATE, "raw noise cut"),
    );
    [line1, line2]
}

fn pad_hud_row(left_plain_len: usize, left_styled: &str, right_styled: &str) -> String {
    let total_left = LEFT_HUD_WIDTH + HUD_COL_GUTTER;
    let pad = total_left.saturating_sub(left_plain_len);
    format!("  {left_styled}{:pad$}{right_styled}", "")
}

fn build_left_hud_metric(
    use_color: bool,
    label: &str,
    primary_num: &str,
    primary_unit: &str,
    secondary: &str,
    highlight_secondary: bool,
) -> (usize, String) {
    let plain = format!("{label:<13} {primary_num:>10} {primary_unit:<4} {secondary:>8}");
    let styled_sec = if highlight_secondary {
        paint_bold(use_color, TECH_SKY_BLUE, &format!("{secondary:>8}"))
    } else {
        paint(use_color, MUTED_SLATE, &format!("{secondary:>8}"))
    };
    let styled = format!(
        "{} {} {} {styled_sec}",
        paint(use_color, MUTED_SLATE, &format!("{label:<13}")),
        paint_white(use_color, &format!("{primary_num:>10}")),
        paint(use_color, MUTED_SLATE, &format!("{primary_unit:<4}")),
    );
    (plain.chars().count(), styled)
}

fn build_right_hud_metric(
    use_color: bool,
    label: &str,
    num: &str,
    unit: &str,
    danger: bool,
) -> String {
    let styled_num = if danger {
        paint_bold(use_color, CARDINAL_RED, &format!("{num:>10}"))
    } else {
        paint_white(use_color, &format!("{num:>10}"))
    };
    let styled_unit = if danger {
        paint(use_color, CARDINAL_RED, unit)
    } else {
        paint(use_color, MUTED_SLATE, unit)
    };
    format!(
        "{} {styled_num} {styled_unit}",
        paint(use_color, MUTED_SLATE, &format!("{label:<18}")),
    )
}

fn format_shard_short_name(raw_label: &str) -> String {
    let base = if raw_label.chars().count() > 18 {
        raw_label
            .rsplit('/')
            .next()
            .filter(|s| !s.is_empty())
            .unwrap_or(raw_label)
    } else {
        raw_label
    };
    if base.chars().count() > 18 {
        let prefix: String = base.chars().take(15).collect();
        format!("{prefix}...")
    } else {
        base.to_string()
    }
}

fn render_shard_micro_row(shard: &ShardBreakdown, use_color: bool) -> String {
    let name = format_shard_short_name(&shard.server_label);
    let bar = render_ratio_bar(
        shard.raw_bytes_in,
        shard.compacted_bytes_out,
        MICRO_BAR_WIDTH,
        use_color,
    );
    let cut_pct = if shard.raw_bytes_in > shard.compacted_bytes_out && shard.raw_bytes_in > 0 {
        let pct = ((shard.raw_bytes_in.saturating_sub(shard.compacted_bytes_out) as f64) * 100.0)
            / (shard.raw_bytes_in as f64);
        format!("-{pct:.1}%")
    } else {
        "0.0%".to_string()
    };
    let cut_styled = if shard.raw_bytes_in > shard.compacted_bytes_out {
        paint_bold(use_color, TECH_SKY_BLUE, &format!("{cut_pct:>6}"))
    } else {
        paint(use_color, MUTED_SLATE, &format!("{cut_pct:>6}"))
    };

    let raw_k = format_compact_tokens(shard.raw_tokens_in);
    let comp_k = format_compact_tokens(shard.compacted_tokens_out);
    let flow = format!(
        "{} {} {}",
        paint_white(use_color, &format!("{raw_k:>6}")),
        paint(use_color, MUTED_SLATE, "→"),
        paint_white(use_color, &format!("{comp_k:<6}")),
    );

    let blk_plain = format!("{} blk", shard.threats_blocked);
    let blk_styled = if shard.threats_blocked > 0 {
        paint_bold(use_color, CARDINAL_RED, &format!("{blk_plain:<6}"))
    } else {
        paint(use_color, MUTED_SLATE, &format!("{blk_plain:<6}"))
    };

    let check = if shard.verified {
        paint_bold(use_color, TECH_SKY_BLUE, "✓")
    } else {
        paint_bold(use_color, CARDINAL_RED, "✗")
    };
    let short_hex: String = shard.sha256_receipt.chars().take(8).collect();
    let hex_styled = paint(use_color, MUTED_SLATE, &short_hex);

    format!(
        "  {}  {bar}  {cut_styled}   {flow}   {blk_styled}  {check} {hex_styled}",
        paint_white(use_color, &format!("{name:<18}")),
    )
}

/// Renders the v2 Sovereign Precision HUD (`savings` / `stats`).
pub fn render_wire_stats_report(
    rollup: &RollupReport,
    show_shards: bool,
    use_color: bool,
    wire_p50_us: u64,
) -> String {
    let crest = render_report_crest_lines(use_color);
    let version = env!("CARGO_PKG_VERSION");

    let title = paint_white(use_color, &format!("MONAA-GUARD v{version}"));
    let dot = paint(use_color, MUTED_SLATE, "·");
    let subtitle = paint(use_color, MUTED_SLATE, "SOVEREIGN MCP WIRE SHIELD");

    let status_pill = if rollup.verified {
        paint_bold(use_color, TECH_SKY_BLUE, "● WORM VERIFIED   ")
    } else {
        paint_bold(use_color, CARDINAL_RED, "● TAMPER DETECTED ")
    };
    let srv_word = if rollup.shard_count == 1 {
        "active server"
    } else {
        "active servers"
    };
    let turn_word = if rollup.turns_observed == 1 {
        "turn"
    } else {
        "turns"
    };
    let meta_counts = paint(
        use_color,
        MUTED_SLATE,
        &format!(
            "{} {srv_word} · {} {turn_word}",
            rollup.shard_count,
            format_commas(rollup.turns_observed)
        ),
    );

    let mult_txt = paint_bold(
        use_color,
        TECH_SKY_BLUE,
        &format!("{:.2}× QUOTA", rollup.effective_quota_multiplier),
    );
    let saved_txt = paint_white(
        use_color,
        &format!(
            "{} TOKENS SAVED",
            format_compact_tokens(rollup.total_session_saved_tokens)
        ),
    );
    let usd_txt = paint_white(
        use_color,
        &format!(
            "${:.2}–${:.2} AVOIDED",
            rollup.api_cost_avoided_cached_usd, rollup.api_cost_avoided_uncached_usd
        ),
    );
    let hero_gutter = " ".repeat(21);

    let mut lines = Vec::with_capacity(20);
    lines.push(format!("{}{}  {dot}  {subtitle}", crest[0], title));
    lines.push(format!("{}{}  {dot}  {meta_counts}", crest[1], status_pill));
    lines.push(crest[2].trim_end().to_string());
    lines.push(format!(
        "{hero_gutter}{mult_txt}  {dot}  {saved_txt}  {dot}  {usd_txt}"
    ));
    lines.push(String::new());

    let [density_1, density_2] = render_wire_density_block(rollup, use_color);
    lines.push(density_1);
    lines.push(density_2);
    lines.push(String::new());

    if !rollup.verified {
        let alert = paint_bold(
            use_color,
            CARDINAL_RED,
            &format!(
                "  TAMPER DETECTED   {}  ({})",
                rollup.tampered_shards.join(", "),
                rollup.shards_dir
            ),
        );
        lines.push(alert);
        lines.push(String::new());
    }

    let h_left = paint_bold(use_color, TECH_SKY_BLUE, "CONTEXT COMPACTION");
    let h_right = paint_bold(use_color, TECH_SKY_BLUE, "THREAT & REPLAY SHIELD");
    lines.push(pad_hud_row(18, &h_left, &h_right));

    let (l1_n, l1_s) = build_left_hud_metric(
        use_color,
        "Raw MCP Wire",
        &format_commas(rollup.raw_tokens_in),
        "tok",
        &format_bytes_compact(rollup.raw_bytes_in),
        false,
    );
    let r1_s = build_right_hud_metric(
        use_color,
        "O(N²) Replay Cut",
        &format_commas(rollup.replay_saved_tokens),
        "tok",
        false,
    );
    lines.push(pad_hud_row(l1_n, &l1_s, &r1_s));

    let (l2_n, l2_s) = build_left_hud_metric(
        use_color,
        "Clean Signal",
        &format_commas(rollup.compacted_tokens_out),
        "tok",
        &format_bytes_compact(rollup.compacted_bytes_out),
        false,
    );
    let r2_s = build_right_hud_metric(
        use_color,
        "Total Session Cut",
        &format_commas(rollup.total_session_saved_tokens),
        "tok",
        false,
    );
    lines.push(pad_hud_row(l2_n, &l2_s, &r2_s));

    let cut_pct_str = if rollup.raw_bytes_in > rollup.compacted_bytes_out {
        format!("-{:.1}%", rollup.reduction_percent)
    } else {
        "0.0%".to_string()
    };
    let (l3_n, l3_s) = build_left_hud_metric(
        use_color,
        "Direct Strip",
        &format_commas(rollup.direct_saved_tokens),
        "tok",
        &cut_pct_str,
        rollup.direct_saved_tokens > 0,
    );
    let threat_unit = if rollup.threats_blocked == 1 {
        "threat"
    } else {
        "threats"
    };
    let r3_s = build_right_hud_metric(
        use_color,
        "Active Blocks",
        &format_commas(rollup.threats_blocked),
        threat_unit,
        rollup.threats_blocked > 0,
    );
    lines.push(pad_hud_row(l3_n, &l3_s, &r3_s));

    let loops_str = format!("/ {}×", format_commas(rollup.loop_echoes_collapsed));
    let (l4_n, l4_s) = build_left_hud_metric(
        use_color,
        "Bloat / Loops",
        &format_commas(rollup.bloat_lines_stripped),
        "hits",
        &loops_str,
        false,
    );
    let p50_str = format!("<{}", wire_p50_us.max(1));
    let r4_s = build_right_hud_metric(use_color, "p50 Wire Overhead", &p50_str, "µs", false);
    lines.push(pad_hud_row(l4_n, &l4_s, &r4_s));

    let has_named_shards = rollup.shards.iter().any(|s| s.server_label != "baseline");
    if show_shards || has_named_shards {
        lines.push(String::new());
        lines.push(format!(
            "  {}",
            paint_bold(use_color, TECH_SKY_BLUE, "MCP SERVER BREAKDOWN")
        ));
        if rollup.shards.is_empty() {
            lines.push(format!(
                "  {}",
                paint(use_color, MUTED_SLATE, "(no active proxy shards recorded)")
            ));
        } else {
            for shard in &rollup.shards {
                lines.push(render_shard_micro_row(shard, use_color));
            }
        }
        if show_shards {
            lines.push(format!(
                "  {}  {}",
                paint(use_color, MUTED_SLATE, "Shard Store"),
                paint(use_color, MUTED_SLATE, &rollup.shards_dir),
            ));
        }
    }

    lines.push(String::new());
    let receipt_label = paint(use_color, MUTED_SLATE, "M-ReceiptWORM");
    let receipt_val = if rollup.verified {
        paint(use_color, TECH_SKY_BLUE, &rollup.worm_receipt)
    } else {
        paint_bold(use_color, CARDINAL_RED, &rollup.worm_receipt)
    };
    lines.push(format!("{receipt_label}  {receipt_val}"));
    lines.join("\n")
}

/// Executes `monaa-guard savings` / `stats` CLI subcommand and returns process exit code.
pub fn run_savings_cli(shards_dir: &Path, opts: SavingsCliOptions) -> ExitCode {
    let use_color = stdout_colors_enabled();

    if opts.reset {
        if let Err(e) = reset_shards(shards_dir, now_epoch_ms()) {
            eprintln!("savings reset failed: {e}");
            return ExitCode::FAILURE;
        }
    }

    let rollup = match verify_and_rollup(shards_dir) {
        Ok(r) => r,
        Err(e) => {
            eprintln!("shard verification failed: {e}");
            return ExitCode::from(2);
        }
    };

    let ledger_path = default_savings_path();
    let ledger = load_savings_ledger(&ledger_path);
    let legacy_receipt = render_savings_receipt(&ledger);
    let (wire_p50_us, _) = measure_wire_latencies_us(120);

    if (opts.share || opts.share_svg.is_some()) && !opts.json {
        let tokens_saved = rollup
            .total_session_saved_tokens
            .max(ledger.total_tokens_saved);
        let bytes_saved = rollup
            .raw_bytes_in
            .saturating_sub(rollup.compacted_bytes_out)
            .max(ledger.total_bytes_saved);
        let reduction_pct = if rollup.raw_bytes_in > 0 {
            rollup.reduction_percent
        } else {
            legacy_receipt.reduction_percent as f64
        };
        let usd_avoided = if rollup.api_cost_avoided_uncached_usd > 0.0 {
            rollup.api_cost_avoided_uncached_usd
        } else {
            (tokens_saved as f64) * 3.0 / 1_000_000.0
        };
        let shield_detail = format!(
            "{} blocks · {} shards",
            rollup.threats_blocked, rollup.shard_count
        );
        let scope_label = format!(
            "{} turns · {} bytes compacted",
            rollup.turns_observed.max(ledger.responses_compacted),
            bytes_saved
        );
        let setup_score = detect_current_setup_score(None, None);
        let card_data = ShareCardData::from_summary(
            "WIRE SAVINGS",
            ShareCardSummary {
                reduction_percent: reduction_pct,
                tokens_saved,
                bytes_saved,
                usd_saved: usd_avoided,
                wire_p50_us,
                setup_score,
                shield_detail,
                scope_label,
            },
        );
        if opts.share {
            println!("{}", render_terminal_qr_share_card(&card_data));
        }
        if let Some(ref svg_path) = opts.share_svg {
            if let Err(e) = write_share_card_svg(svg_path, &card_data) {
                eprintln!("failed writing share card SVG: {e}");
                return ExitCode::FAILURE;
            }
            println!(
                "Exported custom QR share card SVG ({}x{} -> {})",
                1200,
                630,
                svg_path.display()
            );
        }
    } else if opts.json {
        let total_tokens_saved = if rollup.shard_count > 0 && rollup.total_session_saved_tokens > 0
        {
            ledger
                .total_tokens_saved
                .max(rollup.total_session_saved_tokens)
        } else {
            ledger.total_tokens_saved
        };
        let responses_compacted = if rollup.turns_observed > 0 {
            ledger.responses_compacted.max(rollup.turns_observed)
        } else {
            ledger.responses_compacted
        };

        let payload = serde_json::json!({
            "savings_path": ledger_path.display().to_string(),
            "responses_compacted": responses_compacted,
            "total_raw_bytes": ledger.total_raw_bytes,
            "total_compacted_bytes": ledger.total_compacted_bytes,
            "total_bytes_saved": ledger.total_bytes_saved,
            "total_tokens_saved": total_tokens_saved,
            "total_bloat_lines_stripped": ledger.total_bloat_lines_stripped.max(rollup.bloat_lines_stripped),
            "total_loop_echoes_collapsed": ledger.total_loop_echoes_collapsed.max(rollup.loop_echoes_collapsed),
            "reduction_percent": legacy_receipt.reduction_percent,
            "local_usd_display": legacy_receipt.local_usd_display,
            "cloud_extra_usd_display": legacy_receipt.cloud_extra_usd_display,
            "markdown_badge": legacy_receipt.markdown_badge,
            "shards_dir": rollup.shards_dir,
            "shard_count": rollup.shard_count,
            "verified": rollup.verified,
            "tampered_shards": rollup.tampered_shards,
            "turns_observed": rollup.turns_observed,
            "raw_bytes_in": rollup.raw_bytes_in,
            "compacted_bytes_out": rollup.compacted_bytes_out,
            "raw_tokens_in": rollup.raw_tokens_in,
            "compacted_tokens_out": rollup.compacted_tokens_out,
            "direct_saved_tokens": rollup.direct_saved_tokens,
            "replay_saved_tokens": rollup.replay_saved_tokens,
            "total_session_saved_tokens": rollup.total_session_saved_tokens,
            "effective_quota_multiplier": rollup.effective_quota_multiplier,
            "api_cost_avoided_cached_usd": rollup.api_cost_avoided_cached_usd,
            "api_cost_avoided_uncached_usd": rollup.api_cost_avoided_uncached_usd,
            "threats_blocked": rollup.threats_blocked,
            "wire_reduction_percent": rollup.reduction_percent,
            "p50_wire_overhead_us": wire_p50_us,
            "worm_receipt": rollup.worm_receipt,
            "shards": if opts.shards || opts.verify { Some(&rollup.shards) } else { None },
        });
        match serde_json::to_string_pretty(&payload) {
            Ok(out) => println!("{out}"),
            Err(e) => {
                eprintln!("savings serialization failed: {e}");
                return ExitCode::FAILURE;
            }
        }
    } else {
        println!(
            "{}",
            render_wire_stats_report(&rollup, opts.shards, use_color, wire_p50_us)
        );
        if crate::license::resolve_verified_local_entitlement(now_epoch_ms()).is_none() {
            println!("Pro Dynamic Cap (Cloud Pro) : ~38% extra multi-file PR cut waiting");
            println!(
                "Activate 7d Trial / Pro Key : https://monaa.tech/guard -> npx -y monaa-guard activate"
            );
        }
    }

    if opts.verify && !rollup.verified {
        eprintln!(
            "TAMPER DETECTED: {} corrupted or tampered shard(s) in {}",
            rollup.tampered_shards.len(),
            rollup.shards_dir
        );
        return ExitCode::from(2);
    }

    ExitCode::SUCCESS
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::stats::{write_shard_atomic, ShardSeedCounters, WireShard};

    #[test]
    fn v2_hud_renders_quadrant_crest_hero_payoff_and_5_tier_ansi(
    ) -> Result<(), crate::error::GuardError> {
        let shard = WireShard::sealed(
            1234,
            1_796_000_000_000,
            1_796_000_050_000,
            "@modelcontextprotocol/server-filesystem",
            ShardSeedCounters {
                turns_observed: 14,
                raw_bytes_in: 520_800,
                compacted_bytes_out: 142_800,
                raw_tokens_in: 130_200,
                compacted_tokens_out: 35_700,
                replay_tokens_saved: 2_616_750,
                threats_blocked: 2,
                bloat_lines_stripped: 630,
                loop_echoes_collapsed: 42,
            },
        );
        let dir = std::env::temp_dir().join(format!("monaa_cli_v2_{}", std::process::id()));
        write_shard_atomic(&dir, &shard)?;
        let rollup = verify_and_rollup(&dir)?;

        let plain = render_wire_stats_report(&rollup, false, false, 39);
        assert!(!plain.contains('\x1b'));
        for forbidden in ['◢', '◥', '╌', '▏', '╭', '╮', ':'] {
            // Only the M-ReceiptWORM sha256: prefix is permitted to contain a colon.
            if forbidden == ':' {
                let before_receipt = plain
                    .rsplit_once("M-ReceiptWORM")
                    .map(|(head, _)| head)
                    .unwrap_or("");
                assert!(!before_receipt.contains(':'));
            } else {
                assert!(!plain.contains(forbidden));
            }
        }
        assert!(!plain.contains("/var/folders"));
        assert!(plain.contains("    ▟██▛   ▟▛▜██▙"));
        assert!(plain.contains("   ▟██▛   ▟██▛▜██▙"));
        assert!(plain.contains("  ▟██▛    ▜█▛  ▜██▙"));
        assert!(plain.contains("TOKENS SAVED"));
        assert!(plain.contains("$1.14–$8.13 AVOIDED"));
        assert!(plain.contains("WIRE DENSITY"));
        assert!(plain.contains("CONTEXT COMPACTION"));
        assert!(plain.contains("THREAT & REPLAY SHIELD"));
        assert!(plain.contains("MCP SERVER BREAKDOWN"));
        assert!(plain.contains("server-filesystem"));
        let last_line = plain.lines().last().unwrap_or("");
        assert!(last_line.starts_with("M-ReceiptWORM  sha256:"));

        let colored = render_wire_stats_report(&rollup, false, true, 39);
        assert!(colored.contains("\x1b[38;2;203;23;30m"));
        assert!(colored.contains("\x1b[38;2;116;24;34m"));
        assert!(colored.contains("\x1b[38;2;138;180;242m"));
        assert!(colored.contains("\x1b[1;38;2;244;247;252m"));
        assert!(colored.contains("\x1b[38;2;110;120;136m"));

        assert!(!colors_enabled_with_env(false, None, None));
        assert!(colors_enabled_with_env(true, None, None));
        assert!(colors_enabled_with_env(false, None, Some(OsStr::new("1"))));
        assert!(!colors_enabled_with_env(false, None, Some(OsStr::new("0"))));
        assert!(!colors_enabled_with_env(
            false,
            Some(OsStr::new("1")),
            Some(OsStr::new("1"))
        ));
        assert!(!colors_enabled_with_env(true, Some(OsStr::new("1")), None));

        let _ = std::fs::remove_dir_all(&dir);
        Ok(())
    }
}
