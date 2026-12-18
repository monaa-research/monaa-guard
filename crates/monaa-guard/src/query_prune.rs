use std::collections::{BTreeMap, BTreeSet};

const BM25F_K1: f64 = 1.2;
const BM25F_B: f64 = 0.75;
const WEIGHT_ZONE_A: f64 = 3.5;
const WEIGHT_ZONE_B: f64 = 4.0;
const WEIGHT_ZONE_C: f64 = 1.0;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum LineZone {
    SignatureHeader,
    ErrorDiagnostic,
    Body,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct BlockSpan {
    start: usize,
    end: usize,
    sig_end: usize,
}

/// Output produced by 3-Zone BM25F enclosing-block query pruning.
#[derive(Debug, Clone, PartialEq)]
pub struct QueryPruneOutput {
    pub compacted_text: String,
    pub blocks_considered: usize,
    pub blocks_kept: usize,
    pub omitted_ranges: Vec<(usize, usize)>,
    pub raw_lines: usize,
    pub kept_lines: usize,
    pub estimated_tokens: usize,
}

/// Splits source identifiers (`camelCase`, `snake_case`, `::`, `/`) into lowercase ASCII search terms.
pub fn tokenize_identifiers(text: &str) -> Vec<String> {
    let mut out = Vec::new();
    let bytes = text.as_bytes();
    let len = bytes.len();
    let mut i = 0usize;

    while i < len {
        while i < len && !bytes[i].is_ascii_alphanumeric() {
            i += 1;
        }
        if i >= len {
            break;
        }
        let seg_start = i;
        while i < len && bytes[i].is_ascii_alphanumeric() {
            i += 1;
        }
        let seg = &bytes[seg_start..i];
        let mut word_start = 0usize;
        for pos in 1..seg.len() {
            let prev = seg[pos - 1];
            let curr = seg[pos];
            let next = seg.get(pos + 1).copied();
            let camel_up =
                (prev.is_ascii_lowercase() || prev.is_ascii_digit()) && curr.is_ascii_uppercase();
            let acronym_boundary = prev.is_ascii_uppercase()
                && curr.is_ascii_uppercase()
                && next.is_some_and(|n| n.is_ascii_lowercase());
            if camel_up || acronym_boundary {
                push_lower_token(&mut out, &seg[word_start..pos]);
                word_start = pos;
            }
        }
        push_lower_token(&mut out, &seg[word_start..]);
    }
    out
}

fn push_lower_token(out: &mut Vec<String>, raw: &[u8]) {
    if raw.len() < 2 {
        return;
    }
    let mut tok = String::with_capacity(raw.len());
    for &b in raw {
        tok.push((b as char).to_ascii_lowercase());
    }
    out.push(tok);
}

fn classify_line_zone(line: &str) -> LineZone {
    let trimmed = line.trim();
    if trimmed.is_empty() {
        return LineZone::Body;
    }
    let is_diag = trimmed.contains("error[")
        || trimmed.contains("error:")
        || trimmed.contains("Error:")
        || trimmed.contains("Err(")
        || trimmed.contains("panic!")
        || trimmed.contains("PANIC")
        || trimmed.contains("FAILED")
        || trimmed.contains("Exception")
        || trimmed.contains("Traceback")
        || trimmed.contains("--> ")
        || trimmed.contains("ERR_")
        || trimmed.contains("WIRE_")
        || trimmed.contains("-3202");
    if is_diag {
        return LineZone::ErrorDiagnostic;
    }

    let sig_prefixes = [
        "fn ",
        "pub fn ",
        "pub(crate) fn ",
        "pub(super) fn ",
        "async fn ",
        "pub async fn ",
        "struct ",
        "pub struct ",
        "enum ",
        "pub enum ",
        "trait ",
        "pub trait ",
        "impl ",
        "impl<",
        "mod ",
        "pub mod ",
        "type ",
        "pub type ",
        "const ",
        "static ",
        "class ",
        "def ",
        "async def ",
        "export ",
        "function ",
        "interface ",
        "diff --git ",
        "--- a/",
        "+++ b/",
        "@@ ",
        "# ",
        "## ",
        "### ",
    ];
    if sig_prefixes.iter().any(|p| trimmed.starts_with(p))
        || (trimmed.contains("fn ") && trimmed.contains('('))
    {
        return LineZone::SignatureHeader;
    }

    LineZone::Body
}

fn estimate_line_tokens(line: &str) -> usize {
    // Conservative o200k_base estimate (~3 bytes/tok on symbol-dense source code)
    line.len().div_ceil(3).max(1)
}

fn scan_brace_delta(line: &str, in_str: &mut bool) -> (usize, usize) {
    let bytes = line.as_bytes();
    let mut opens = 0usize;
    let mut closes = 0usize;
    let mut i = 0usize;
    while i < bytes.len() {
        let b = bytes[i];
        if *in_str {
            if b == b'\\' {
                i = i.saturating_add(2);
                continue;
            }
            if b == b'"' {
                *in_str = false;
            }
            i += 1;
            continue;
        }
        if b == b'/' && bytes.get(i + 1) == Some(&b'/') {
            break;
        }
        match b {
            b'"' => *in_str = true,
            b'{' => opens += 1,
            b'}' => closes += 1,
            _ => {}
        }
        i += 1;
    }
    (opens, closes)
}

fn extract_enclosing_blocks(lines: &[&str]) -> Vec<BlockSpan> {
    if lines.is_empty() {
        return Vec::new();
    }
    let mut blocks = Vec::new();
    let mut depth = 0usize;
    let mut in_str = false;
    let mut pending_start: Option<usize> = None;
    let mut active_start: Option<usize> = None;
    let mut active_sig_end: Option<usize> = None;

    for (idx, &line) in lines.iter().enumerate() {
        let trimmed = line.trim();
        let (opens, closes) = scan_brace_delta(line, &mut in_str);

        if depth == 0 && active_start.is_none() {
            if pending_start.is_none() && !trimmed.is_empty() {
                if trimmed.starts_with("///")
                    || trimmed.starts_with("#[")
                    || classify_line_zone(line) == LineZone::SignatureHeader
                {
                    pending_start = Some(idx);
                }
            } else if trimmed.is_empty() && opens == 0 {
                pending_start = None;
            }
        }

        if opens > 0 && depth == 0 && active_start.is_none() {
            let start = pending_start.unwrap_or(idx);
            active_start = Some(start);
            active_sig_end = Some(idx);
            pending_start = None;
        }

        depth = depth.saturating_add(opens);
        if depth <= closes {
            depth = 0;
            if let (Some(start), Some(sig_end)) = (active_start.take(), active_sig_end.take()) {
                blocks.push(BlockSpan {
                    start,
                    end: idx,
                    sig_end,
                });
            }
        } else {
            depth -= closes;
        }
    }

    if let (Some(start), Some(sig_end)) = (active_start, active_sig_end) {
        blocks.push(BlockSpan {
            start,
            end: lines.len() - 1,
            sig_end,
        });
    }

    if blocks.len() >= 2 {
        return blocks;
    }

    // Fallback: indent/header or 8-line chunks for non-brace logs, diffs, or Python modules
    let mut fallback = Vec::new();
    let mut cur_start = 0usize;
    let chunk_size = 8usize;
    for (idx, &line) in lines.iter().enumerate() {
        let zone = classify_line_zone(line);
        let at_boundary = idx > cur_start
            && ((zone == LineZone::SignatureHeader && !line.starts_with(' '))
                || (idx - cur_start >= chunk_size));
        if at_boundary {
            fallback.push(BlockSpan {
                start: cur_start,
                end: idx - 1,
                sig_end: cur_start,
            });
            cur_start = idx;
        }
    }
    if cur_start < lines.len() {
        fallback.push(BlockSpan {
            start: cur_start,
            end: lines.len() - 1,
            sig_end: cur_start,
        });
    }
    fallback
}

/// Applies 3-Zone BM25F (`k1=1.2, b=0.75`) + O(N) enclosing-block knapsack pruning within `token_budget`.
pub fn prune_payload_with_query(
    raw: &str,
    query: &str,
    token_budget: usize,
    recovery_handle: Option<&str>,
) -> QueryPruneOutput {
    let lines: Vec<&str> = raw.lines().collect();
    let raw_tokens_est: usize = lines.iter().map(|l| estimate_line_tokens(l)).sum();
    if lines.is_empty() || raw_tokens_est <= token_budget || token_budget == 0 {
        return QueryPruneOutput {
            compacted_text: raw.to_string(),
            blocks_considered: 1,
            blocks_kept: 1,
            omitted_ranges: Vec::new(),
            raw_lines: lines.len(),
            kept_lines: lines.len(),
            estimated_tokens: raw_tokens_est,
        };
    }

    let query_terms_vec = tokenize_identifiers(query);
    let mut query_terms: Vec<String> = Vec::new();
    let mut seen_q = BTreeSet::new();
    for t in query_terms_vec {
        if seen_q.insert(t.clone()) {
            query_terms.push(t);
        }
    }
    if query_terms.is_empty() {
        return head_tail_budget_slice(&lines, token_budget, recovery_handle);
    }

    let blocks = extract_enclosing_blocks(&lines);
    let n_blocks = blocks.len().max(1);

    let line_zones: Vec<LineZone> = lines.iter().map(|l| classify_line_zone(l)).collect();
    let line_tokens: Vec<Vec<String>> = lines.iter().map(|l| tokenize_identifiers(l)).collect();
    let line_costs: Vec<usize> = lines.iter().map(|l| estimate_line_tokens(l)).collect();

    let mut block_tf_a: Vec<BTreeMap<&str, usize>> = vec![BTreeMap::new(); blocks.len()];
    let mut block_tf_b: Vec<BTreeMap<&str, usize>> = vec![BTreeMap::new(); blocks.len()];
    let mut block_tf_c: Vec<BTreeMap<&str, usize>> = vec![BTreeMap::new(); blocks.len()];
    let mut block_len_a = vec![0usize; blocks.len()];
    let mut block_len_b = vec![0usize; blocks.len()];
    let mut block_len_c = vec![0usize; blocks.len()];
    let mut block_costs = vec![0usize; blocks.len()];

    let q_set: BTreeSet<&str> = query_terms.iter().map(String::as_str).collect();
    let mut df: BTreeMap<&str, usize> = BTreeMap::new();

    for (bi, blk) in blocks.iter().enumerate() {
        let mut seen_in_blk: BTreeSet<&str> = BTreeSet::new();
        for li in blk.start..=blk.end {
            block_costs[bi] = block_costs[bi].saturating_add(line_costs[li]);
            let zone = line_zones[li];
            let toks = &line_tokens[li];
            match zone {
                LineZone::SignatureHeader => {
                    block_len_a[bi] = block_len_a[bi].saturating_add(toks.len());
                }
                LineZone::ErrorDiagnostic => {
                    block_len_b[bi] = block_len_b[bi].saturating_add(toks.len());
                }
                LineZone::Body => {
                    block_len_c[bi] = block_len_c[bi].saturating_add(toks.len());
                }
            }
            for t in toks {
                if let Some(&qt) = q_set.get(t.as_str()) {
                    seen_in_blk.insert(qt);
                    let map = match zone {
                        LineZone::SignatureHeader => &mut block_tf_a[bi],
                        LineZone::ErrorDiagnostic => &mut block_tf_b[bi],
                        LineZone::Body => &mut block_tf_c[bi],
                    };
                    *map.entry(qt).or_insert(0) += 1;
                }
            }
        }
        for qt in seen_in_blk {
            *df.entry(qt).or_insert(0) += 1;
        }
    }

    let avg_a = (block_len_a.iter().sum::<usize>() as f64 / n_blocks as f64).max(1.0);
    let avg_b = (block_len_b.iter().sum::<usize>() as f64 / n_blocks as f64).max(1.0);
    let avg_c = (block_len_c.iter().sum::<usize>() as f64 / n_blocks as f64).max(1.0);

    let mut scored: Vec<(usize, f64, usize)> = Vec::with_capacity(blocks.len());
    for (bi, _) in blocks.iter().enumerate() {
        let mut total_score = 0.0f64;
        let mut distinct_hits = 0usize;

        for &qt in &q_set {
            let tf_a = *block_tf_a[bi].get(qt).unwrap_or(&0) as f64;
            let tf_b = *block_tf_b[bi].get(qt).unwrap_or(&0) as f64;
            let tf_c = *block_tf_c[bi].get(qt).unwrap_or(&0) as f64;
            if tf_a == 0.0 && tf_b == 0.0 && tf_c == 0.0 {
                continue;
            }
            distinct_hits += 1;

            let df_t = *df.get(qt).unwrap_or(&0) as f64;
            let n_f = n_blocks as f64;
            let idf = (((n_f - df_t + 0.5) / (df_t + 0.5)) + 1.0).ln().max(0.1);

            let norm_a = (1.0 - BM25F_B) + BM25F_B * (block_len_a[bi] as f64 / avg_a);
            let norm_b = (1.0 - BM25F_B) + BM25F_B * (block_len_b[bi] as f64 / avg_b);
            let norm_c = (1.0 - BM25F_B) + BM25F_B * (block_len_c[bi] as f64 / avg_c);

            let w_tf = (WEIGHT_ZONE_A * tf_a / norm_a.max(0.25))
                + (WEIGHT_ZONE_B * tf_b / norm_b.max(0.25))
                + (WEIGHT_ZONE_C * tf_c / norm_c.max(0.25));

            let bm25 = idf * ((w_tf * (BM25F_K1 + 1.0)) / (w_tf + BM25F_K1));
            total_score += bm25;
        }

        if distinct_hits > 0 {
            total_score += (distinct_hits * distinct_hits) as f64 * 0.25;
        }
        scored.push((bi, total_score, block_costs[bi]));
    }

    scored.sort_by(|a, b| {
        b.1.total_cmp(&a.1)
            .then_with(|| a.2.cmp(&b.2))
            .then_with(|| a.0.cmp(&b.0))
    });

    // Reserve tokens for `[... lines A..B omitted — call monaa_recover_lines(...) ...]` markers
    let marker_reserve = 56usize.min(token_budget / 3);
    let content_budget = token_budget.saturating_sub(marker_reserve).max(40);
    let mut used_tokens = 0usize;
    let mut kept_line_flags = vec![false; lines.len()];
    let mut kept_block_count = 0usize;

    for &(bi, score, cost) in &scored {
        if score <= 0.0 && kept_block_count > 0 {
            break;
        }
        let blk = blocks[bi];
        if used_tokens + cost <= content_budget {
            for flag in &mut kept_line_flags[blk.start..=blk.end] {
                *flag = true;
            }
            used_tokens += cost;
            kept_block_count += 1;
        } else if kept_block_count == 0 {
            // Single enclosing block exceeds total budget: always promote signature + closing brace
            // plus highest-scoring inner lines that fit remaining budget.
            for li in blk.start..=blk.sig_end {
                kept_line_flags[li] = true;
                used_tokens = used_tokens.saturating_add(line_costs[li]);
            }
            if blk.end > blk.sig_end {
                kept_line_flags[blk.end] = true;
                used_tokens = used_tokens.saturating_add(line_costs[blk.end]);
            }
            let mut inner: Vec<(usize, f64)> = Vec::new();
            for li in (blk.sig_end + 1)..blk.end {
                let lscore = score_single_line(&line_tokens[li], line_zones[li], &q_set);
                if lscore > 0.0 {
                    inner.push((li, lscore));
                }
            }
            inner.sort_by(|a, b| b.1.total_cmp(&a.1).then_with(|| a.0.cmp(&b.0)));
            for (li, _) in inner {
                let c = line_costs[li];
                if used_tokens + c <= content_budget {
                    kept_line_flags[li] = true;
                    used_tokens += c;
                }
            }
            kept_block_count += 1;
            break;
        }
    }

    if kept_block_count == 0 {
        return head_tail_budget_slice(&lines, token_budget, recovery_handle);
    }

    emit_with_recovery_markers(
        &lines,
        &kept_line_flags,
        blocks.len(),
        kept_block_count,
        used_tokens,
        recovery_handle,
    )
}

fn score_single_line(tokens: &[String], zone: LineZone, q_set: &BTreeSet<&str>) -> f64 {
    let mut hits = 0usize;
    for t in tokens {
        if q_set.contains(t.as_str()) {
            hits += 1;
        }
    }
    if hits == 0 {
        return 0.0;
    }
    let zw = match zone {
        LineZone::SignatureHeader => WEIGHT_ZONE_A,
        LineZone::ErrorDiagnostic => WEIGHT_ZONE_B,
        LineZone::Body => WEIGHT_ZONE_C,
    };
    (hits as f64) * zw
}

fn head_tail_budget_slice(
    lines: &[&str],
    token_budget: usize,
    recovery_handle: Option<&str>,
) -> QueryPruneOutput {
    let mut kept = vec![false; lines.len()];
    let marker_reserve = 32usize.min(token_budget / 3);
    let cap = token_budget.saturating_sub(marker_reserve).max(20);
    let mut used = 0usize;
    for (idx, &line) in lines.iter().enumerate() {
        let c = estimate_line_tokens(line);
        if used + c > cap && idx > 0 {
            break;
        }
        kept[idx] = true;
        used += c;
    }
    emit_with_recovery_markers(lines, &kept, 1, 1, used, recovery_handle)
}

fn emit_with_recovery_markers(
    lines: &[&str],
    kept_flags: &[bool],
    blocks_considered: usize,
    blocks_kept: usize,
    estimated_tokens: usize,
    recovery_handle: Option<&str>,
) -> QueryPruneOutput {
    let handle = recovery_handle.unwrap_or("stateless");
    let mut out_lines = Vec::new();
    let mut omitted_ranges = Vec::new();
    let mut kept_lines_cnt = 0usize;
    let mut i = 0usize;

    while i < lines.len() {
        if kept_flags[i] {
            out_lines.push(lines[i].to_string());
            kept_lines_cnt += 1;
            i += 1;
        } else {
            let omit_start_1 = i + 1;
            while i < lines.len() && !kept_flags[i] {
                i += 1;
            }
            let omit_end_1 = i;
            let omitted_len = omit_end_1 - omit_start_1 + 1;
            omitted_ranges.push((omit_start_1, omit_end_1));
            out_lines.push(format!(
                "[... lines {omit_start_1}..{omit_end_1} omitted — call monaa_recover_lines(\"{handle}\", {omit_start_1}, {omitted_len}) ...]"
            ));
        }
    }

    QueryPruneOutput {
        compacted_text: out_lines.join("\n"),
        blocks_considered,
        blocks_kept,
        omitted_ranges,
        raw_lines: lines.len(),
        kept_lines: kept_lines_cnt,
        estimated_tokens,
    }
}
