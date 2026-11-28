use std::collections::HashMap;
use std::fs::{self, OpenOptions};
use std::io::Write;
#[cfg(unix)]
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::error::GuardError;

const BLOAT_PATH_MARKERS: &[&str] = &[
    "/node_modules/",
    "node_modules/",
    "node_modules\\",
    "/target/debug/",
    "/target/release/",
    "target/debug/",
    "target/release/",
    "/.git/objects/",
    "/.git/logs/",
    ".git/objects/",
    ".git/",
    "/__pycache__/",
    "__pycache__/",
    "/.next/",
    "/.venv/",
];

const BYTES_PER_TOKEN: u64 = 4;

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct CompactionMetrics {
    pub raw_bytes: u64,
    pub compacted_bytes: u64,
    pub bytes_saved: u64,
    pub tokens_saved: u64,
    pub bloat_lines_stripped: u64,
    pub loop_echoes_collapsed: u64,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct SavingsLedger {
    pub responses_compacted: u64,
    pub total_raw_bytes: u64,
    pub total_compacted_bytes: u64,
    pub total_bytes_saved: u64,
    pub total_tokens_saved: u64,
    pub total_bloat_lines_stripped: u64,
    pub total_loop_echoes_collapsed: u64,
    pub updated_at_ms: u64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SavingsReceiptOutput {
    pub reduction_percent: u64,
    pub local_usd_display: String,
    pub cloud_extra_usd_display: String,
    pub terminal_card: String,
    pub markdown_badge: String,
}

pub fn default_savings_path() -> PathBuf {
    if let Ok(explicit) = std::env::var("MONAA_GUARD_SAVINGS_PATH") {
        let trimmed = explicit.trim();
        if !trimmed.is_empty() {
            return PathBuf::from(trimmed);
        }
    }
    if let Some(home) = std::env::var_os("HOME")
        .filter(|h| !h.is_empty())
        .or_else(|| std::env::var_os("USERPROFILE").filter(|h| !h.is_empty()))
    {
        return PathBuf::from(home)
            .join(".monaa-guard")
            .join("savings.json");
    }
    PathBuf::from(".monaa-guard").join("savings.json")
}

pub fn load_savings_ledger(path: &Path) -> SavingsLedger {
    fs::read_to_string(path)
        .ok()
        .and_then(|raw| serde_json::from_str::<SavingsLedger>(&raw).ok())
        .unwrap_or_default()
}

pub fn record_local_savings(
    path: &Path,
    metrics: &CompactionMetrics,
    now_ms: u64,
) -> Result<SavingsLedger, GuardError> {
    if metrics.raw_bytes == 0 {
        return Ok(load_savings_ledger(path));
    }
    let mut ledger = load_savings_ledger(path);
    ledger.responses_compacted = ledger.responses_compacted.saturating_add(1);
    ledger.total_raw_bytes = ledger.total_raw_bytes.saturating_add(metrics.raw_bytes);
    ledger.total_compacted_bytes = ledger
        .total_compacted_bytes
        .saturating_add(metrics.compacted_bytes);
    ledger.total_bytes_saved = ledger.total_bytes_saved.saturating_add(metrics.bytes_saved);
    ledger.total_tokens_saved = ledger
        .total_tokens_saved
        .saturating_add(metrics.tokens_saved);
    ledger.total_bloat_lines_stripped = ledger
        .total_bloat_lines_stripped
        .saturating_add(metrics.bloat_lines_stripped);
    ledger.total_loop_echoes_collapsed = ledger
        .total_loop_echoes_collapsed
        .saturating_add(metrics.loop_echoes_collapsed);
    ledger.updated_at_ms = ledger.updated_at_ms.max(now_ms);

    if let Some(parent) = path.parent() {
        if !parent.as_os_str().is_empty() {
            fs::create_dir_all(parent)?;
        }
    }
    let bytes = serde_json::to_vec_pretty(&ledger)
        .map_err(|e| GuardError::Config(format!("failed serializing savings.json: {e}")))?;
    let mut f = OpenOptions::new()
        .create(true)
        .write(true)
        .truncate(true)
        .open(path)?;

    #[cfg(unix)]
    {
        if let Ok(meta) = f.metadata() {
            let mut perms = meta.permissions();
            if (perms.mode() & 0o777) != 0o600 {
                perms.set_mode(0o600);
                let _ = fs::set_permissions(path, perms);
            }
        }
    }

    f.write_all(&bytes)?;
    f.flush()?;
    f.sync_all()?;
    Ok(ledger)
}

fn is_bloat_line(line: &str) -> bool {
    let lower = line.to_ascii_lowercase();
    BLOAT_PATH_MARKERS.iter().any(|m| lower.contains(m))
}

fn collapse_horizontal_spaces(line: &str) -> String {
    let trimmed_end = line.trim_end_matches([' ', '\t', '\r']);
    if trimmed_end.is_empty() {
        return String::new();
    }
    // Preserve short leading indent (up to 2 spaces) and collapse long whitespace runs inside logs/prose.
    let leading_spaces = trimmed_end
        .bytes()
        .take_while(|&b| b == b' ' || b == b'\t')
        .count();
    let indent = if leading_spaces > 2 {
        "  "
    } else if leading_spaces == 1 {
        " "
    } else {
        ""
    };
    let rest = &trimmed_end[leading_spaces..];
    let mut out = String::with_capacity(indent.len() + rest.len());
    out.push_str(indent);
    let mut prev_space = false;
    for ch in rest.chars() {
        if ch == ' ' || ch == '\t' {
            if !prev_space {
                out.push(' ');
                prev_space = true;
            }
        } else {
            out.push(ch);
            prev_space = false;
        }
    }
    out
}

/// Deterministically compacts verbose text blocks (bloat paths, loop echoes, redundant whitespace).
pub fn compact_text_payload(raw: &str) -> (String, u64, u64) {
    if raw.len() < 48 {
        return (raw.to_string(), 0, 0);
    }

    let mut out_lines: Vec<String> = Vec::new();
    let mut bloat_run: u64 = 0;
    let mut bloat_total: u64 = 0;
    let mut loop_collapsed: u64 = 0;
    let mut prev_line: Option<String> = None;
    let mut repeat_run: u64 = 0;
    let mut seen_counts: HashMap<String, u64> = HashMap::new();
    let mut blank_run: u64 = 0;

    let flush_bloat = |out: &mut Vec<String>, run: &mut u64| {
        if *run > 0 {
            out.push(format!(
                "[compacted {} build/vendor lines (node_modules/target/.git)]",
                *run
            ));
            *run = 0;
        }
    };

    let flush_repeats = |out: &mut Vec<String>, rep: &mut u64| {
        if *rep > 0 {
            out.push(format!("[compacted {} repeated loop echo lines]", *rep));
            *rep = 0;
        }
    };

    for raw_line in raw.lines() {
        if is_bloat_line(raw_line) {
            flush_repeats(&mut out_lines, &mut repeat_run);
            bloat_run = bloat_run.saturating_add(1);
            bloat_total = bloat_total.saturating_add(1);
            continue;
        }
        flush_bloat(&mut out_lines, &mut bloat_run);

        let cleaned = collapse_horizontal_spaces(raw_line);
        if cleaned.is_empty() {
            blank_run = blank_run.saturating_add(1);
            if blank_run > 1 {
                continue;
            }
            flush_repeats(&mut out_lines, &mut repeat_run);
            out_lines.push(String::new());
            prev_line = None;
            continue;
        }
        blank_run = 0;

        if prev_line.as_deref() == Some(cleaned.as_str()) {
            repeat_run = repeat_run.saturating_add(1);
            loop_collapsed = loop_collapsed.saturating_add(1);
            continue;
        }
        flush_repeats(&mut out_lines, &mut repeat_run);

        let count = seen_counts.entry(cleaned.clone()).or_insert(0);
        *count = count.saturating_add(1);
        if *count > 2 && cleaned.len() >= 16 {
            loop_collapsed = loop_collapsed.saturating_add(1);
            continue;
        }

        prev_line = Some(cleaned.clone());
        out_lines.push(cleaned);
    }

    flush_bloat(&mut out_lines, &mut bloat_run);
    flush_repeats(&mut out_lines, &mut repeat_run);

    let joined = out_lines.join("\n").trim().to_string();
    if joined.len() >= raw.len() {
        (raw.to_string(), 0, 0)
    } else {
        (joined, bloat_total, loop_collapsed)
    }
}

fn compact_json_value(val: &mut Value, bloat_stripped: &mut u64, loop_collapsed: &mut u64) {
    match val {
        Value::String(s) => {
            if is_bloat_line(s) && !s.contains('\n') {
                *s = "[compacted build/vendor path]".to_string();
                *bloat_stripped = bloat_stripped.saturating_add(1);
                return;
            }
            let (compacted, b, l) = compact_text_payload(s);
            if compacted.len() < s.len() {
                *s = compacted;
                *bloat_stripped = bloat_stripped.saturating_add(b);
                *loop_collapsed = loop_collapsed.saturating_add(l);
            }
        }
        Value::Array(items) => {
            let mut next_items: Vec<Value> = Vec::with_capacity(items.len());
            let mut bloat_arr: u64 = 0;
            let mut dup_counts: HashMap<String, u64> = HashMap::new();
            for mut item in items.drain(..) {
                if let Value::String(ref s) = item {
                    if is_bloat_line(s) {
                        bloat_arr = bloat_arr.saturating_add(1);
                        *bloat_stripped = bloat_stripped.saturating_add(1);
                        continue;
                    }
                }
                compact_json_value(&mut item, bloat_stripped, loop_collapsed);
                let key = serde_json::to_string(&item).unwrap_or_default();
                let count = dup_counts.entry(key).or_insert(0);
                *count = count.saturating_add(1);
                if *count > 2 && item.as_str().is_none_or(|s| s.len() >= 12) {
                    *loop_collapsed = loop_collapsed.saturating_add(1);
                    continue;
                }
                next_items.push(item);
            }
            if bloat_arr > 0 {
                next_items.push(Value::String(format!(
                    "[compacted {bloat_arr} bloat entries (node_modules/target/.git)]"
                )));
            }
            *items = next_items;
        }
        Value::Object(map) => {
            for (k, v) in map.iter_mut() {
                if matches!(k.as_str(), "jsonrpc" | "id" | "method" | "_meta") {
                    continue;
                }
                compact_json_value(v, bloat_stripped, loop_collapsed);
            }
        }
        _ => {}
    }
}

/// Locally compacts verbose upstream MCP stdio payloads without modifying JSON-RPC envelopes or invoking cloud endpoints.
pub fn compact_upstream_response(body: &mut Value) -> CompactionMetrics {
    if body.pointer("/result/tools").is_some() || body.get("tools").is_some() {
        // Tool lists remain cleanly untouched by local compactor (closed-cloud M-PrefixLock handles schema canonicalization).
        return CompactionMetrics::default();
    }
    let Some(result) = body.get_mut("result") else {
        return CompactionMetrics::default();
    };
    let raw_bytes =
        u64::try_from(serde_json::to_vec(result).map(|v| v.len()).unwrap_or(0)).unwrap_or(0);
    if raw_bytes == 0 {
        return CompactionMetrics::default();
    }

    let mut bloat_lines_stripped = 0u64;
    let mut loop_echoes_collapsed = 0u64;
    let mut candidate = result.clone();
    compact_json_value(
        &mut candidate,
        &mut bloat_lines_stripped,
        &mut loop_echoes_collapsed,
    );

    let compacted_bytes =
        u64::try_from(serde_json::to_vec(&candidate).map(|v| v.len()).unwrap_or(0))
            .unwrap_or(raw_bytes);

    if compacted_bytes >= raw_bytes {
        return CompactionMetrics {
            raw_bytes,
            compacted_bytes: raw_bytes,
            bytes_saved: 0,
            tokens_saved: 0,
            bloat_lines_stripped: 0,
            loop_echoes_collapsed: 0,
        };
    }

    *result = candidate;
    let bytes_saved = raw_bytes.saturating_sub(compacted_bytes);
    let tokens_saved = bytes_saved.div_ceil(BYTES_PER_TOKEN);
    CompactionMetrics {
        raw_bytes,
        compacted_bytes,
        bytes_saved,
        tokens_saved,
        bloat_lines_stripped,
        loop_echoes_collapsed,
    }
}

fn format_usd_from_tokens_micro_per_1m(tokens: u64, usd_per_1m_micro: u64) -> String {
    // `usd_per_1m_micro` is millionths of $1 per 1M tokens (e.g. $0.1172/1M = 117_200 micro-USD / 1M).
    let micro_usd = u128::from(tokens).saturating_mul(u128::from(usd_per_1m_micro)) / 1_000_000;
    let whole_dollars = micro_usd / 1_000_000;
    let cents = (micro_usd % 1_000_000) / 10_000;
    if whole_dollars == 0 && cents == 0 && micro_usd > 0 {
        let ten_thousandths = micro_usd / 100;
        return format!("$0.{ten_thousandths:04}");
    }
    format!("${whole_dollars}.{cents:02}")
}

fn format_inr_from_tokens_micro_per_1m(tokens: u64, usd_per_1m_micro: u64) -> String {
    const INR_PER_USD: u128 = 84;
    let micro_usd = u128::from(tokens).saturating_mul(u128::from(usd_per_1m_micro)) / 1_000_000;
    let paise = micro_usd.saturating_mul(INR_PER_USD) / 10_000;
    let rupees = paise / 100;
    let rem_paise = paise % 100;
    format!("₹{rupees}.{rem_paise:02}")
}

/// Renders a screenshot-ready terminal card and Markdown shareable badge from persistent local compaction telemetry.
pub fn render_savings_receipt(ledger: &SavingsLedger) -> SavingsReceiptOutput {
    let reduction_percent = ledger
        .total_bytes_saved
        .saturating_mul(100)
        .checked_div(ledger.total_raw_bytes)
        .unwrap_or(0);

    // Uncached BYOK reference: $0.1172 / 1M (117_200 micro-USD) vs closed-cloud M-PrefixLock KV-cached: $0.0066 / 1M (delta $0.1106 / 1M = 110_600 micro-USD).
    let local_usd_display = format_usd_from_tokens_micro_per_1m(ledger.total_tokens_saved, 117_200);
    let remaining_tokens = ledger
        .total_compacted_bytes
        .div_ceil(BYTES_PER_TOKEN)
        .max(ledger.total_tokens_saved);
    let cloud_extra_usd_display = format_usd_from_tokens_micro_per_1m(remaining_tokens, 110_600);

    let terminal_card = format!(
        "+----------------------------------------------------------------------+\n\
         | monaa-guard // Free Local Token Compactor & 27 us Wire Shield        |\n\
         +----------------------------------------------------------------------+\n\
         | Responses Compacted : {responses:<46} |\n\
         | Tokens Saved Local  : {tokens:<46} |\n\
         | Payload Reduction   : {pct}%{pad:<43}|\n\
         | Bloat / Loops Cut   : {bloat} bloat lines · {loops} echoes{tail:<22}|\n\
         | Est. Local Savings  : {local_usd:<46} |\n\
         | Extra Cloud Waiting : {cloud_usd} (17.8x M-PrefixLock KV Cache){p2:<12}|\n\
         +----------------------------------------------------------------------+\n\
         | Saved {local_usd} locally • Extra {cloud_usd} waiting in 17.8x Cloud M-PrefixLock\n\
         | Unlock 7-day Cloud Trial + MONAA Native Model Day-1 Priority:       |\n\
         |   monaa-guard trial <your@email.com> --github <github_username>      |\n\
         +----------------------------------------------------------------------+",
        responses = ledger.responses_compacted,
        tokens = ledger.total_tokens_saved,
        pct = reduction_percent,
        pad = "",
        bloat = ledger.total_bloat_lines_stripped,
        loops = ledger.total_loop_echoes_collapsed,
        tail = "",
        local_usd = local_usd_display,
        cloud_usd = cloud_extra_usd_display,
        p2 = "",
    );

    let markdown_badge = format!(
        "[![monaa-guard savings](https://img.shields.io/badge/monaa--guard-Saved%20{}%20locally%20%E2%80%A2%20Extra%20{}%20in%2017.8x%20M--PrefixLock-10B981?style=flat-square)](https://monaa.tech/guard)\n\
         > **Saved {local_usd_display} locally** ({} tokens / {reduction_percent}% compacted via `monaa-guard` OSS) • **Extra {cloud_extra_usd_display} waiting in `17.8x` Cloud `M-PrefixLock`** (`-32021` + `M-ReceiptWORM` + Day-1 Priority on Coming Soon MONAA Native AI Model) -> run `monaa-guard trial <email> --github <id>`",
        local_usd_display.replace('$', "%24"),
        cloud_extra_usd_display.replace('$', "%24"),
        ledger.total_tokens_saved,
    );

    SavingsReceiptOutput {
        reduction_percent,
        local_usd_display,
        cloud_extra_usd_display,
        terminal_card,
        markdown_badge,
    }
}

/// Formats zero-plaintext-email Day-6/Day-7 soft trial reminder banner + MCP `notifications/message` JSON-RPC line.
pub fn format_trial_reminder_notification(
    stage: &str,
    remaining_ms: Option<u64>,
    ledger: &SavingsLedger,
) -> Option<(String, Value)> {
    let clean_stage = stage.trim().to_ascii_lowercase();
    if !matches!(clean_stage.as_str(), "day6" | "day7") {
        return None;
    }

    let remaining_tokens = ledger
        .total_compacted_bytes
        .div_ceil(BYTES_PER_TOKEN)
        .max(ledger.total_tokens_saved);
    let local_usd = format_usd_from_tokens_micro_per_1m(ledger.total_tokens_saved, 117_200);
    let local_inr = format_inr_from_tokens_micro_per_1m(ledger.total_tokens_saved, 117_200);
    let cloud_usd = format_usd_from_tokens_micro_per_1m(remaining_tokens, 110_600);
    let cloud_inr = format_inr_from_tokens_micro_per_1m(remaining_tokens, 110_600);
    let hours_left = remaining_ms.map(|ms| ms.div_ceil(3_600_000).max(1));

    let card = if clean_stage == "day6" {
        format!(
            "[M-PrefixLock Cumulative Saved: {cloud_usd} ({cloud_inr}) cloud KV + {local_usd} ({local_inr}) local across {} tokens]\n\
             ⏳ ~48h left on your 7-Day Cloud Trial — keep 17.8x KV savings at monaa.tech/guard (₹9 India No-AutoPay | $3.90 Global).",
            ledger.total_tokens_saved
        )
    } else {
        let h = hours_left.unwrap_or(24);
        format!(
            "[M-PrefixLock Cumulative Saved: {cloud_usd} ({cloud_inr}) cloud KV + {local_usd} ({local_inr}) local across {} tokens]\n\
             ⏳ Final {h}h (24h window) on your 7-Day Cloud Trial — keep 17.8x KV savings at monaa.tech/guard (₹9 India No-AutoPay | $3.90 Global); after 168h cleanly steps back to 100% unlimited free local compactor.",
            ledger.total_tokens_saved
        )
    };

    let notification = serde_json::json!({
        "jsonrpc": "2.0",
        "method": "notifications/message",
        "params": {
            "level": "info",
            "logger": "monaa-guard",
            "data": card
        }
    });
    Some((card, notification))
}
