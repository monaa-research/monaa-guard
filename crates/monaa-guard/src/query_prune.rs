use std::collections::BTreeSet;

use crate::compactor::{
    format_ci_log_summary, format_diff_manifest, is_actionable_anchor_line, is_unified_diff,
    parse_unified_diff,
};

const BM25F_K1: f64 = 1.2;
const BM25F_B: f64 = 0.75;
const WEIGHT_ZONE_A: f64 = 3.5;
const WEIGHT_ZONE_B: f64 = 4.0;
const WEIGHT_ZONE_C: f64 = 1.0;
const LARGE_BLOCK_LINE_THRESHOLD: usize = 20;

const STOPWORDS: &[&str] = &[
    "what", "which", "where", "when", "who", "whom", "whose", "why", "how", "many", "much", "does",
    "did", "are", "was", "were", "been", "being", "have", "has", "had", "the", "and", "for",
    "with", "from", "into", "onto", "upon", "this", "that", "these", "those", "there", "their",
    "they", "them", "its", "you", "your", "our", "can", "could", "would", "should", "will",
    "shall", "may", "might", "must", "about", "above", "below", "under", "over", "between",
    "among", "through", "during", "before", "after", "across", "against", "within", "without",
    "both", "each", "every", "some", "such", "also", "than", "then", "but", "not", "only", "nor",
    "yes", "no", "diff", "file", "files", "lines", "line", "shown", "appear", "appears", "listed",
    "report", "answer", "format", "exact", "vs", "or", "in", "on", "at", "to", "of", "by", "as",
    "is", "it", "be", "an", "all", "any",
];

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
    is_brace_block: bool,
}

#[derive(Debug, Clone)]
struct QueryAnchor {
    raw_lower: String,
    sub_terms: Vec<String>,
    stem: Option<String>,
    is_diff_boilerplate: bool,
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

fn is_stopword(term: &str) -> bool {
    STOPWORDS.contains(&term)
}

fn compute_light_stem(term: &str) -> Option<String> {
    if term.len() < 5
        || !term
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
    {
        return None;
    }
    if let Some((head, _)) = term.split_once('-') {
        if head.len() >= 5 {
            return Some(head.to_string());
        }
    }
    let stripped = if let Some(s) = term.strip_suffix("ies") {
        s
    } else if let Some(s) = term.strip_suffix("ing") {
        s
    } else if let Some(s) = term.strip_suffix("ed") {
        s
    } else if let Some(s) = term.strip_suffix("es") {
        s
    } else if let Some(s) = term.strip_suffix('s') {
        s
    } else {
        return Some(term[..term.len().min(6)].to_string());
    };
    if stripped.len() >= 4 {
        Some(stripped.to_string())
    } else {
        None
    }
}

fn extract_query_anchors(query: &str) -> (Vec<QueryAnchor>, Vec<String>) {
    let mut anchors = Vec::new();
    let mut seen_raw = BTreeSet::new();
    let mut flat_terms = Vec::new();
    let mut seen_flat = BTreeSet::new();

    for raw_piece in query.split(|c: char| {
        c.is_whitespace() || matches!(c, '?' | ',' | ';' | '(' | ')' | '"' | '\'' | '<' | '>')
    }) {
        let cleaned = raw_piece
            .trim_matches(|c: char| matches!(c, '.' | ':' | '`' | '[' | ']' | '{' | '}' | '!'));
        if cleaned.len() < 2 {
            continue;
        }
        let raw_lower = cleaned.to_ascii_lowercase();
        if is_stopword(&raw_lower) {
            continue;
        }
        let sub_terms_all = tokenize_identifiers(cleaned);
        let mut sub_terms = Vec::new();
        let mut seen_sub = BTreeSet::new();
        for t in sub_terms_all {
            if !is_stopword(&t) && seen_sub.insert(t.clone()) {
                if seen_flat.insert(t.clone()) {
                    flat_terms.push(t.clone());
                }
                sub_terms.push(t);
            }
        }
        if sub_terms.is_empty() && raw_lower.len() < 2 {
            continue;
        }
        if seen_raw.insert(raw_lower.clone()) {
            let is_diff_boilerplate = matches!(
                raw_lower.as_str(),
                "--git" | "+++" | "---" | "b/" | "a/" | "changed"
            );
            let stem = compute_light_stem(&raw_lower);
            anchors.push(QueryAnchor {
                raw_lower,
                sub_terms,
                stem,
                is_diff_boilerplate,
            });
        }
    }

    if anchors.is_empty() {
        for t in tokenize_identifiers(query) {
            if seen_flat.insert(t.clone()) {
                flat_terms.push(t.clone());
                anchors.push(QueryAnchor {
                    raw_lower: t.clone(),
                    sub_terms: vec![t],
                    stem: None,
                    is_diff_boilerplate: false,
                });
            }
        }
    }

    (anchors, flat_terms)
}

fn contains_word_bounded(haystack_lower: &str, needle: &str) -> bool {
    let hb = haystack_lower.as_bytes();
    let nb = needle.as_bytes();
    if nb.is_empty() || nb.len() > hb.len() {
        return false;
    }
    let mut start = 0usize;
    while let Some(rel) = haystack_lower[start..].find(needle) {
        let abs = start + rel;
        let before_ok = abs == 0 || (!hb[abs - 1].is_ascii_alphanumeric() && hb[abs - 1] != b'_');
        let after_idx = abs + nb.len();
        let after_ok = after_idx >= hb.len()
            || (!hb[after_idx].is_ascii_alphanumeric() && hb[after_idx] != b'_');
        if before_ok && after_ok {
            return true;
        }
        start = abs + 1;
    }
    false
}

fn score_anchor_on_line(anchor: &QueryAnchor, line_lower: &str, line_tokens: &[String]) -> f64 {
    let has_punct_or_long = anchor.raw_lower.len() >= 5
        || anchor
            .raw_lower
            .bytes()
            .any(|b| matches!(b, b'_' | b'.' | b'-' | b'/' | b':' | b'#'));
    if has_punct_or_long {
        if line_lower.contains(&anchor.raw_lower) {
            return 3.0;
        }
    } else if contains_word_bounded(line_lower, &anchor.raw_lower)
        || line_tokens.iter().any(|t| t == &anchor.raw_lower)
    {
        return 3.0;
    }

    if !anchor.sub_terms.is_empty() {
        let mut hits = 0usize;
        for st in &anchor.sub_terms {
            if line_tokens.iter().any(|lt| {
                lt == st
                    || (st.len() >= 5 && lt.starts_with(st.as_str()))
                    || (lt.len() >= 5 && st.starts_with(lt.as_str()))
            }) {
                hits += 1;
            }
        }
        if hits == anchor.sub_terms.len() || (hits >= 2 && hits * 10 >= anchor.sub_terms.len() * 6)
        {
            return 2.0 * (hits as f64 / anchor.sub_terms.len() as f64);
        }
    }

    if let Some(ref stem) = anchor.stem {
        if line_tokens.iter().any(|lt| {
            lt.starts_with(stem.as_str()) || (lt.len() >= 5 && stem.starts_with(lt.as_str()))
        }) {
            return 1.0;
        }
    }

    0.0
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
        || trimmed.contains(" ... fail")
        || trimmed.contains(" ... FAILED")
        || trimmed.contains("--- FAIL:")
        || trimmed.contains("##[error]")
        || trimmed.contains("Coverage failure:")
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
        "resource ",
        "module ",
        "data ",
        "locals ",
        "provider ",
        "diff --git ",
        "--- a/",
        "+++ b/",
        "@@ ",
        "# ",
        "## ",
        "### ",
        "#### ",
    ];
    if sig_prefixes.iter().any(|p| trimmed.starts_with(p))
        || (trimmed.starts_with('[') && trimmed.ends_with(']') && !trimmed.contains(':'))
        || (trimmed.ends_with(':') && !trimmed.starts_with('-'))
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

fn leading_indent_width(line: &str) -> usize {
    line.bytes()
        .take_while(|&b| b == b' ' || b == b'\t')
        .map(|b| if b == b'\t' { 4 } else { 1 })
        .sum()
}

fn is_markdown_heading_line(line: &str, treat_single_hash_as_md: bool) -> Option<usize> {
    let trimmed = line.trim_end();
    if trimmed.starts_with("#### ") {
        Some(4)
    } else if trimmed.starts_with("### ") {
        Some(3)
    } else if trimmed.starts_with("## ") {
        Some(2)
    } else if treat_single_hash_as_md && trimmed.starts_with("# ") {
        Some(1)
    } else {
        None
    }
}

fn is_toml_section_header(line: &str) -> bool {
    let t = line.trim();
    if t.starts_with("[[") && t.ends_with("]]") && t.len() > 4 {
        let inner = &t[2..t.len() - 2];
        return !inner.contains(' ')
            && !inner.contains(':')
            && !inner.contains('"')
            && !inner.contains('\'');
    }
    t.starts_with('[')
        && t.ends_with(']')
        && t.len() > 2
        && !t[1..t.len() - 1].contains(' ')
        && !t[1..t.len() - 1].contains(':')
        && !t[1..t.len() - 1].contains('"')
        && !t[1..t.len() - 1].contains('\'')
}

fn detect_markdown_doc(lines: &[&str]) -> bool {
    let mut multi_hash = 0usize;
    let mut config_semi_or_eq = 0usize;
    let mut in_fence = false;
    for l in lines {
        let t = l.trim_start();
        if t.starts_with("```") {
            in_fence = !in_fence;
            continue;
        }
        if in_fence {
            continue;
        }
        if t.starts_with("## ") || t.starts_with("### ") || t.starts_with("#### ") {
            multi_hash += 1;
        }
        if (t.ends_with(';') || t.ends_with('{')) && !t.starts_with('#') {
            config_semi_or_eq += 1;
        }
    }
    multi_hash >= 1 && config_semi_or_eq < 5
}

struct StructuralContext {
    ancestors: Vec<Vec<usize>>,
    md_headings: Vec<usize>,
    treat_single_hash_as_md: bool,
}

fn build_structural_context(lines: &[&str]) -> StructuralContext {
    let treat_single_hash_as_md = detect_markdown_doc(lines);
    let mut ancestors: Vec<Vec<usize>> = vec![Vec::new(); lines.len()];
    let mut md_headings = Vec::new();

    let mut md_stack: Vec<(usize, usize)> = Vec::new();
    let mut current_toml_sec: Option<usize> = None;
    let mut yaml_stack: Vec<(usize, usize)> = Vec::new();
    let mut in_fence = false;

    for (idx, &line) in lines.iter().enumerate() {
        let trimmed = line.trim();
        if trimmed.starts_with("```") {
            in_fence = !in_fence;
            continue;
        }
        if !in_fence {
            if let Some(level) = is_markdown_heading_line(line, treat_single_hash_as_md) {
                while md_stack.last().is_some_and(|(lv, _)| *lv >= level) {
                    md_stack.pop();
                }
                md_headings.push(idx);
                for &(_, h_idx) in &md_stack {
                    ancestors[idx].push(h_idx);
                }
                md_stack.push((level, idx));
                yaml_stack.clear();
                continue;
            }
        }

        if trimmed == "---" {
            yaml_stack.clear();
            continue;
        }

        if is_toml_section_header(line) {
            current_toml_sec = Some(idx);
            yaml_stack.clear();
            continue;
        }

        for &(_, h_idx) in &md_stack {
            ancestors[idx].push(h_idx);
        }
        if let Some(t_idx) = current_toml_sec {
            ancestors[idx].push(t_idx);
        }

        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }

        let indent = leading_indent_width(line);
        let is_yaml_list_item = trimmed.starts_with("- ");
        while let Some(&(w, prev_idx)) = yaml_stack.last() {
            if w > indent {
                yaml_stack.pop();
            } else if w == indent {
                let prev_t = lines[prev_idx].trim();
                if is_yaml_list_item || !prev_t.starts_with("- ") {
                    yaml_stack.pop();
                } else {
                    break;
                }
            } else {
                break;
            }
        }

        for &(_, y_idx) in &yaml_stack {
            ancestors[idx].push(y_idx);
        }

        let is_yaml_parent = trimmed.ends_with(':')
            || (is_yaml_list_item && trimmed.contains(": "))
            || ((trimmed == "kind: Role" || trimmed == "kind: ClusterRole") && indent == 0);
        if is_yaml_parent {
            yaml_stack.push((indent, idx));
        }
    }

    StructuralContext {
        ancestors,
        md_headings,
        treat_single_hash_as_md,
    }
}

fn extract_enclosing_blocks(lines: &[&str], ctx: &StructuralContext) -> Vec<BlockSpan> {
    if lines.is_empty() {
        return Vec::new();
    }
    let has_toml = lines.iter().filter(|l| is_toml_section_header(l)).count() >= 2;
    let has_md = ctx.md_headings.len() >= 2;

    if !has_toml && !has_md {
        let mut brace_blocks = Vec::new();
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
                    brace_blocks.push(BlockSpan {
                        start,
                        end: idx,
                        sig_end,
                        is_brace_block: true,
                    });
                }
            } else {
                depth -= closes;
            }
        }

        if let (Some(start), Some(sig_end)) = (active_start, active_sig_end) {
            brace_blocks.push(BlockSpan {
                start,
                end: lines.len() - 1,
                sig_end,
                is_brace_block: true,
            });
        }

        if brace_blocks.len() >= 2 {
            // Fill any top-level depth-0 gaps (such as `worker_rlimit_nofile` in nginx.conf or `locals` / imports)
            // so depth-0 lines between brace blocks remain visible and searchable!
            let mut combined = Vec::new();
            let mut cursor = 0usize;
            for blk in brace_blocks {
                if cursor < blk.start {
                    append_non_brace_chunks(lines, cursor, blk.start - 1, &mut combined);
                }
                combined.push(blk);
                cursor = blk.end + 1;
            }
            if cursor < lines.len() {
                append_non_brace_chunks(lines, cursor, lines.len() - 1, &mut combined);
            }
            return combined;
        }
    }

    // Non-brace configs / Markdown / TOML / YAML / CI logs: split cleanly on section/heading/indent boundaries
    let mut blocks = Vec::new();
    let mut cur_start = 0usize;
    let max_chunk = if has_md || has_toml { 48usize } else { 14usize };

    for (idx, &line) in lines.iter().enumerate() {
        if idx <= cur_start {
            continue;
        }
        let is_md_h = is_markdown_heading_line(line, ctx.treat_single_hash_as_md).is_some();
        let is_toml_h = is_toml_section_header(line);
        let is_yaml_top = !has_md
            && !has_toml
            && leading_indent_width(line) == 0
            && !line.trim().is_empty()
            && !line.trim_start().starts_with('#')
            && (line.trim_end().ends_with(':') || line.trim() == "---");
        let is_ci_group = line.contains("##[group]");

        let at_boundary = is_md_h
            || is_toml_h
            || is_yaml_top
            || is_ci_group
            || (idx - cur_start >= max_chunk && line.trim().is_empty())
            || (idx - cur_start >= max_chunk + 8);
        if at_boundary {
            blocks.push(BlockSpan {
                start: cur_start,
                end: idx - 1,
                sig_end: cur_start,
                is_brace_block: false,
            });
            cur_start = idx;
        }
    }
    if cur_start < lines.len() {
        blocks.push(BlockSpan {
            start: cur_start,
            end: lines.len() - 1,
            sig_end: cur_start,
            is_brace_block: false,
        });
    }
    blocks
}

fn append_non_brace_chunks(lines: &[&str], start: usize, end: usize, out: &mut Vec<BlockSpan>) {
    let mut cur = start;
    while cur <= end {
        while cur <= end && lines[cur].trim().is_empty() {
            cur += 1;
        }
        if cur > end {
            break;
        }
        let chunk_end = (cur + 11).min(end);
        out.push(BlockSpan {
            start: cur,
            end: chunk_end,
            sig_end: cur,
            is_brace_block: false,
        });
        cur = chunk_end + 1;
    }
}

fn add_line_with_ancestors(
    li: usize,
    kept_flags: &mut [bool],
    ancestors: &[Vec<usize>],
    line_costs: &[usize],
    used_tokens: &mut usize,
) {
    for &anc in &ancestors[li] {
        if !kept_flags[anc] {
            kept_flags[anc] = true;
            *used_tokens = used_tokens.saturating_add(line_costs[anc]);
        }
    }
    if !kept_flags[li] {
        kept_flags[li] = true;
        *used_tokens = used_tokens.saturating_add(line_costs[li]);
    }
}

struct WindowTarget {
    center: usize,
    blk: BlockSpan,
    radius: usize,
    budget_cap: usize,
}

fn mark_compact_window(
    target: WindowTarget,
    kept_flags: &mut [bool],
    ancestors: &[Vec<usize>],
    line_costs: &[usize],
    used_tokens: &mut usize,
) {
    let blk = target.blk;
    let budget_cap = target.budget_cap;
    for sig_i in blk.start..=blk.sig_end {
        if !kept_flags[sig_i] && *used_tokens + line_costs[sig_i] <= budget_cap {
            add_line_with_ancestors(sig_i, kept_flags, ancestors, line_costs, used_tokens);
        }
    }
    if blk.is_brace_block
        && blk.end > blk.sig_end
        && !kept_flags[blk.end]
        && *used_tokens + line_costs[blk.end] <= budget_cap
    {
        kept_flags[blk.end] = true;
        *used_tokens = used_tokens.saturating_add(line_costs[blk.end]);
    }

    let lo = target.center.saturating_sub(target.radius).max(blk.start);
    let hi = (target.center + target.radius).min(blk.end);
    if !kept_flags[target.center] {
        add_line_with_ancestors(
            target.center,
            kept_flags,
            ancestors,
            line_costs,
            used_tokens,
        );
    }
    for li in lo..=hi {
        if li == target.center || kept_flags[li] {
            continue;
        }
        if *used_tokens + line_costs[li] <= budget_cap {
            add_line_with_ancestors(li, kept_flags, ancestors, line_costs, used_tokens);
        }
    }
}

/// Applies 3-Zone BM25F (`k1=1.2, b=0.75`) + Multi-Anchor Budget Partitioning within `token_budget`.
pub fn prune_payload_with_query(
    raw: &str,
    query: &str,
    token_budget: usize,
    recovery_handle: Option<&str>,
) -> QueryPruneOutput {
    let lines: Vec<&str> = raw.lines().collect();
    let raw_tokens_est: usize = lines.iter().map(|l| estimate_line_tokens(l)).sum();
    if lines.is_empty() || token_budget == 0 {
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

    let is_diff = is_unified_diff(raw);
    if is_diff && raw_tokens_est > token_budget {
        let diff_out = prune_unified_diff_with_query(raw, query, token_budget, recovery_handle);
        if diff_out.compacted_text.len() <= raw.len() {
            return diff_out;
        }
    }

    if raw_tokens_est <= token_budget {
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

    let (anchors, query_terms) = extract_query_anchors(query);
    if anchors.is_empty() || query_terms.is_empty() {
        let out = head_tail_budget_slice(&lines, token_budget, recovery_handle);
        return enforce_non_inflation(raw, &lines, out);
    }

    let trimmed_start = raw.trim_start();
    let is_toml_doc = lines
        .iter()
        .take(60)
        .filter(|l| is_toml_section_header(l))
        .count()
        >= 1;
    if !is_toml_doc && (trimmed_start.starts_with('{') || trimmed_start.starts_with('[')) {
        let json_out = prune_json_with_query(
            raw,
            &lines,
            &anchors,
            &query_terms,
            token_budget,
            recovery_handle,
        );
        return enforce_non_inflation(raw, &lines, json_out);
    }

    let general_out = prune_general_with_query(
        &lines,
        &anchors,
        &query_terms,
        token_budget,
        recovery_handle,
    );
    enforce_non_inflation(raw, &lines, general_out)
}

fn enforce_non_inflation(raw: &str, lines: &[&str], out: QueryPruneOutput) -> QueryPruneOutput {
    if out.compacted_text.len() <= raw.len() {
        return out;
    }
    let raw_tokens_est: usize = lines.iter().map(|l| estimate_line_tokens(l)).sum();
    QueryPruneOutput {
        compacted_text: raw.to_string(),
        blocks_considered: out.blocks_considered,
        blocks_kept: out.blocks_considered,
        omitted_ranges: Vec::new(),
        raw_lines: lines.len(),
        kept_lines: lines.len(),
        estimated_tokens: raw_tokens_est,
    }
}

fn prune_unified_diff_with_query(
    raw: &str,
    query: &str,
    token_budget: usize,
    recovery_handle: Option<&str>,
) -> QueryPruneOutput {
    let diff = parse_unified_diff(raw);
    let raw_lines_cnt = diff.lines.len();
    if diff.files.is_empty() {
        return QueryPruneOutput {
            compacted_text: raw.to_string(),
            blocks_considered: 1,
            blocks_kept: 1,
            omitted_ranges: Vec::new(),
            raw_lines: raw_lines_cnt,
            kept_lines: raw_lines_cnt,
            estimated_tokens: diff.lines.iter().map(|l| estimate_line_tokens(l)).sum(),
        };
    }

    let manifest = format_diff_manifest(&diff.manifest_paths);
    let (anchors, query_terms) = extract_query_anchors(query);
    let lines_lower: Vec<String> = diff.lines.iter().map(|l| l.to_ascii_lowercase()).collect();
    let line_tokens: Vec<Vec<String>> =
        diff.lines.iter().map(|l| tokenize_identifiers(l)).collect();
    let line_costs: Vec<usize> = diff
        .lines
        .iter()
        .map(|l| {
            let est = estimate_line_tokens(l);
            if raw.len() > 2_000 && l.len() > 260 {
                est.min(78)
            } else {
                est
            }
        })
        .collect();

    let mut kept_flags = vec![false; raw_lines_cnt];
    let manifest_tokens = manifest.as_ref().map_or(0, |m| estimate_line_tokens(m));
    let marker_reserve = 56usize.min(token_budget / 3);
    let raw_tokens_est: usize = line_costs.iter().sum();

    let mut hunk_items: Vec<DiffHunkItem> = Vec::new();
    for (fi, file) in diff.files.iter().enumerate() {
        let path_lower = file.path.to_ascii_lowercase();
        let path_tokens = tokenize_identifiers(&file.path);
        let file_matched_anchors = anchors
            .iter()
            .filter(|a| {
                !a.is_diff_boilerplate && score_anchor_on_line(a, &path_lower, &path_tokens) > 0.0
            })
            .count();

        for hunk in &file.hunks {
            let mut anchor_hits = Vec::new();
            let mut best_line_per_anchor = Vec::new();
            let mut distinct_hits = 0usize;
            let mut score = 0.0f64;

            let hdr_lower = &lines_lower[hunk.header_idx];
            let hdr_toks = &line_tokens[hunk.header_idx];

            for (ai, anchor) in anchors.iter().enumerate() {
                if anchor.is_diff_boilerplate {
                    continue;
                }
                let path_sc = score_anchor_on_line(anchor, &path_lower, &path_tokens) * 1.4;
                let hdr_sc = score_anchor_on_line(anchor, hdr_lower, hdr_toks) * 1.3;
                let mut best_sc = path_sc.max(hdr_sc);
                let mut best_is_changed = false;
                let mut best_li = hunk.header_idx;
                let mut body_hits = 0usize;

                for &li in &hunk.body_indices {
                    let sc = score_anchor_on_line(anchor, &lines_lower[li], &line_tokens[li]);
                    if sc > 0.0 {
                        body_hits += 1;
                        let is_changed =
                            diff.lines[li].starts_with('+') || diff.lines[li].starts_with('-');
                        if (sc > best_sc)
                            || ((sc - best_sc).abs() < 1e-9 && is_changed && !best_is_changed)
                        {
                            best_sc = sc;
                            best_is_changed = is_changed;
                            best_li = li;
                        }
                    }
                }
                if best_sc > 0.0 {
                    distinct_hits += 1;
                    let tf_boost = 1.0 + (body_hits.min(4) as f64) * 0.2;
                    let total_a = best_sc * tf_boost;
                    score += total_a;
                    anchor_hits.push((ai, total_a));
                    best_line_per_anchor.push((ai, best_li));
                }
            }

            if distinct_hits > 0 {
                score += (distinct_hits * distinct_hits) as f64 * 0.5;
            }
            let has_diag = hunk
                .body_indices
                .iter()
                .any(|&li| classify_line_zone(diff.lines[li]) == LineZone::ErrorDiagnostic);
            if has_diag && distinct_hits > 0 {
                score += 1.5;
            }

            hunk_items.push(DiffHunkItem {
                file_idx: fi,
                header_idx: hunk.header_idx,
                body_indices: hunk.body_indices.clone(),
                bm25: score,
                anchor_hits,
                best_line_per_anchor,
                file_matched_anchors,
            });
        }
    }

    let has_specific_hits = hunk_items.iter().any(|h| h.bm25 > 0.0)
        && anchors.iter().any(|a| {
            !a.is_diff_boilerplate
                && !matches!(a.raw_lower.as_str(), "b" | "a")
                && hunk_items.iter().any(|h| {
                    h.anchor_hits
                        .iter()
                        .any(|(ai, _)| anchors[*ai].raw_lower == a.raw_lower)
                })
        });

    let min_hunk_floor = if has_specific_hits {
        140usize.min(raw_tokens_est / 3).min(token_budget)
    } else {
        0
    };

    let mut file_has_hit = vec![false; diff.files.len()];
    for h in &hunk_items {
        if h.file_matched_anchors > 0 || !h.anchor_hits.is_empty() {
            file_has_hit[h.file_idx] = true;
        }
    }
    let total_file_hdr_tokens: usize = diff
        .files
        .iter()
        .flat_map(|f| f.header_indices.iter())
        .map(|&idx| line_costs[idx])
        .sum();
    let total_preamble_tokens_4: usize = diff
        .preamble_indices
        .iter()
        .filter(|&&idx| !diff.lines[idx].trim().is_empty())
        .take(4)
        .map(|&idx| line_costs[idx])
        .sum();
    let all_mandatory_tokens = manifest_tokens
        .saturating_add(total_preamble_tokens_4)
        .saturating_add(total_file_hdr_tokens);

    // Tight-budget guard: only defer verbose headers of unmatched zero-hit files when keeping every
    // file header would consume > 35% of `token_budget` AND starve the minimum hunk window floor.
    let defer_unmatched_headers = has_specific_hits
        && total_file_hdr_tokens.saturating_mul(100) > token_budget.saturating_mul(35)
        && all_mandatory_tokens
            .saturating_add(marker_reserve)
            .saturating_add(min_hunk_floor)
            > token_budget;

    let mut mandatory_tokens = manifest_tokens;
    let max_preamble = if defer_unmatched_headers { 1 } else { 4 };
    let mut pre_kept = 0usize;
    for &idx in &diff.preamble_indices {
        if !diff.lines[idx].trim().is_empty() && pre_kept < max_preamble {
            kept_flags[idx] = true;
            mandatory_tokens = mandatory_tokens.saturating_add(line_costs[idx]);
            pre_kept += 1;
        }
    }
    for (fi, file) in diff.files.iter().enumerate() {
        if defer_unmatched_headers && !file_has_hit[fi] {
            continue;
        }
        for &idx in &file.header_indices {
            if !kept_flags[idx] {
                kept_flags[idx] = true;
                mandatory_tokens = mandatory_tokens.saturating_add(line_costs[idx]);
            }
        }
    }

    let base_hunk_budget = token_budget
        .saturating_sub(mandatory_tokens)
        .saturating_sub(marker_reserve);
    let hunk_budget = base_hunk_budget.max(min_hunk_floor);
    let mut used_hunk_tokens = 0usize;

    let mut selected_hunks = vec![false; hunk_items.len()];
    let mut covered_files = vec![false; diff.files.len()];

    if has_specific_hits && hunk_budget >= 20 && !query_terms.is_empty() {
        let mut anchor_df = vec![0usize; anchors.len()];
        for h in &hunk_items {
            for &(ai, _) in &h.anchor_hits {
                anchor_df[ai] += 1;
            }
        }
        let mut anchor_order: Vec<usize> = (0..anchors.len())
            .filter(|&ai| !anchors[ai].is_diff_boilerplate && anchor_df[ai] > 0)
            .collect();
        anchor_order.sort_by_key(|&ai| {
            (
                anchor_df[ai],
                std::cmp::Reverse(anchors[ai].raw_lower.len()),
            )
        });

        let mut covered_anchors = vec![false; anchors.len()];
        let pass1_per_hunk_cap = (hunk_budget / anchor_order.len().max(1)).clamp(50, 140);

        let mut rctx = DiffRetentionCtx {
            lines: &diff.lines,
            lines_lower: &lines_lower,
            line_tokens: &line_tokens,
            anchors: &anchors,
            line_costs: &line_costs,
            kept_flags: &mut kept_flags,
            used_tokens: &mut used_hunk_tokens,
            hunk_budget,
        };

        // Phase 1: Multi-Anchor Budget Partitioning — guarantee every matched anchor / file gets compact window
        for &ai in &anchor_order {
            let mut candidates: Vec<usize> = hunk_items
                .iter()
                .enumerate()
                .filter(|(_, h)| h.anchor_hits.iter().any(|&(hai, _)| hai == ai))
                .map(|(hi, _)| hi)
                .collect();
            candidates.sort_by(|&a, &b| {
                let ha = &hunk_items[a];
                let hb = &hunk_items[b];
                let unc_a = usize::from(!covered_files[ha.file_idx]);
                let unc_b = usize::from(!covered_files[hb.file_idx]);
                hb.bm25
                    .total_cmp(&ha.bm25)
                    .then_with(|| hb.file_matched_anchors.cmp(&ha.file_matched_anchors))
                    .then_with(|| unc_b.cmp(&unc_a))
                    .then_with(|| a.cmp(&b))
            });

            let distinct_files_for_a: BTreeSet<usize> = candidates
                .iter()
                .map(|&hi| hunk_items[hi].file_idx)
                .collect();
            let max_files_to_cover = if distinct_files_for_a.len() <= 3 && anchor_df[ai] <= 6 {
                distinct_files_for_a.len()
            } else if covered_anchors[ai] {
                0
            } else {
                1
            };

            let mut files_covered_now = BTreeSet::new();
            for &hi in &candidates {
                if files_covered_now.len() >= max_files_to_cover {
                    break;
                }
                let h = &hunk_items[hi];
                if covered_anchors[ai] && covered_files[h.file_idx] {
                    continue;
                }
                if !files_covered_now.insert(h.file_idx) {
                    continue;
                }

                let hunk_cap = (*rctx.used_tokens + pass1_per_hunk_cap).min(hunk_budget);
                retain_diff_hunk_windows(h, &mut rctx, hunk_cap);
                selected_hunks[hi] = true;
                covered_files[h.file_idx] = true;
                for &(hai, _) in &h.anchor_hits {
                    covered_anchors[hai] = true;
                }
            }
        }

        // Phase 2: Spend remaining hunk_budget on highest-BM25F hunks (uncovered files first), then top up selected hunks
        let mut rem_order: Vec<usize> = (0..hunk_items.len())
            .filter(|&hi| hunk_items[hi].bm25 > 0.0 && !selected_hunks[hi])
            .collect();
        rem_order.sort_by(|&a, &b| {
            let ha = &hunk_items[a];
            let hb = &hunk_items[b];
            let unc_a = usize::from(!covered_files[ha.file_idx]);
            let unc_b = usize::from(!covered_files[hb.file_idx]);
            unc_b
                .cmp(&unc_a)
                .then_with(|| hb.bm25.total_cmp(&ha.bm25))
                .then_with(|| a.cmp(&b))
        });

        for hi in rem_order {
            if mandatory_tokens
                + estimate_tokens_with_gap_markers(&diff.lines, rctx.kept_flags, &line_costs, 19)
                >= token_budget
            {
                break;
            }
            let h = &hunk_items[hi];
            retain_diff_hunk_windows(h, &mut rctx, hunk_budget);
            selected_hunks[hi] = true;
            covered_files[h.file_idx] = true;
        }
        // Top up selected hunks if budget still remains
        let mut sel_order: Vec<usize> = (0..hunk_items.len())
            .filter(|&hi| selected_hunks[hi])
            .collect();
        sel_order.sort_by(|&a, &b| hunk_items[b].bm25.total_cmp(&hunk_items[a].bm25));
        for hi in sel_order {
            if mandatory_tokens
                + estimate_tokens_with_gap_markers(&diff.lines, rctx.kept_flags, &line_costs, 19)
                >= token_budget
            {
                break;
            }
            retain_diff_hunk_windows(&hunk_items[hi], &mut rctx, hunk_budget);
        }
    } else if hunk_budget > 0 {
        for h in &hunk_items {
            if used_hunk_tokens + line_costs[h.header_idx] <= hunk_budget {
                kept_flags[h.header_idx] = true;
                used_hunk_tokens += line_costs[h.header_idx];
            }
        }
    }

    let handle = recovery_handle.unwrap_or("stateless");
    let mut out_lines = Vec::new();
    if let Some(m) = manifest {
        out_lines.push(m);
    }

    let mut omitted_ranges = Vec::new();
    let mut kept_cnt = 0usize;
    let mut i = 0usize;
    while i < raw_lines_cnt {
        if kept_flags[i] {
            let line = diff.lines[i];
            if raw.len() > 2_000
                && line.len() > 260
                && !line.starts_with("diff ")
                && !line.starts_with("+++ ")
                && !line.starts_with("--- ")
            {
                out_lines.push(excerpt_oversized_line(line, &anchors, 220));
            } else {
                out_lines.push(line.to_string());
            }
            kept_cnt += 1;
            i += 1;
        } else {
            let omit_start_0 = i;
            let mut omitted_bytes = 0usize;
            let mut only_index_or_blank = true;
            while i < raw_lines_cnt && !kept_flags[i] {
                if !diff.lines[i].starts_with("index ") && !diff.lines[i].trim().is_empty() {
                    only_index_or_blank = false;
                }
                omitted_bytes = omitted_bytes.saturating_add(diff.lines[i].len() + 1);
                i += 1;
            }
            if only_index_or_blank {
                continue;
            }
            let omit_start_1 = omit_start_0 + 1;
            let omit_end_1 = i;
            let omitted_len = omit_end_1 - omit_start_0;
            let marker = format!(
                "[folded {omitted_len}L (L{omit_start_1}..L{omit_end_1}) — monaa_recover_lines(\"{handle}\", {omit_start_1}, {omitted_len})]"
            );
            if omitted_bytes <= marker.len() {
                for line in diff.lines.iter().skip(omit_start_0).take(omitted_len) {
                    if !line.starts_with("index ") {
                        out_lines.push((*line).to_string());
                        kept_cnt += 1;
                    }
                }
            } else {
                omitted_ranges.push((omit_start_1, omit_end_1));
                out_lines.push(marker);
            }
        }
    }

    let compacted_text = out_lines.join("\n");
    let blocks_kept = selected_hunks.iter().filter(|&&b| b).count().max(1);
    QueryPruneOutput {
        compacted_text,
        blocks_considered: hunk_items.len().max(1),
        blocks_kept,
        omitted_ranges,
        raw_lines: raw_lines_cnt,
        kept_lines: kept_cnt,
        estimated_tokens: mandatory_tokens + used_hunk_tokens,
    }
}

struct DiffHunkItem {
    file_idx: usize,
    header_idx: usize,
    body_indices: Vec<usize>,
    bm25: f64,
    anchor_hits: Vec<(usize, f64)>,
    best_line_per_anchor: Vec<(usize, usize)>,
    file_matched_anchors: usize,
}

struct DiffRetentionCtx<'a> {
    lines: &'a [&'a str],
    lines_lower: &'a [String],
    line_tokens: &'a [Vec<String>],
    anchors: &'a [QueryAnchor],
    line_costs: &'a [usize],
    kept_flags: &'a mut [bool],
    used_tokens: &'a mut usize,
    hunk_budget: usize,
}

fn retain_diff_hunk_windows(
    hunk: &DiffHunkItem,
    ctx: &mut DiffRetentionCtx<'_>,
    local_budget_cap: usize,
) {
    let cap = local_budget_cap.min(ctx.hunk_budget);
    if !ctx.kept_flags[hunk.header_idx] {
        let hdr_cost = ctx.line_costs[hunk.header_idx];
        if *ctx.used_tokens == 0 || *ctx.used_tokens + hdr_cost <= cap {
            ctx.kept_flags[hunk.header_idx] = true;
            *ctx.used_tokens = ctx.used_tokens.saturating_add(hdr_cost);
        } else {
            return;
        }
    }
    if hunk.body_indices.is_empty() {
        return;
    }

    let mut matched_positions = Vec::new();
    for (pos, &li) in hunk.body_indices.iter().enumerate() {
        let has_hit = ctx.anchors.iter().any(|a| {
            !a.is_diff_boilerplate
                && score_anchor_on_line(a, &ctx.lines_lower[li], &ctx.line_tokens[li]) > 0.0
        });
        if has_hit {
            matched_positions.push(pos);
        }
    }

    // 1) Guarantee best line per distinct anchor hit inside this hunk body (specific anchors first)
    let mut best_sorted = hunk.best_line_per_anchor.clone();
    best_sorted.sort_by_key(|&(ai, _)| std::cmp::Reverse(ctx.anchors[ai].raw_lower.len()));
    for &(_, best_li) in &best_sorted {
        if best_li == hunk.header_idx || ctx.kept_flags[best_li] {
            continue;
        }
        let cost = ctx.line_costs[best_li];
        if *ctx.used_tokens + cost <= cap.max(ctx.hunk_budget.min(*ctx.used_tokens + cost))
            && *ctx.used_tokens + cost <= ctx.hunk_budget
        {
            ctx.kept_flags[best_li] = true;
            *ctx.used_tokens = ctx.used_tokens.saturating_add(cost);
        }
    }

    // 2) Expand compact windows around up to 2-3 scattered matched clusters
    if !matched_positions.is_empty() {
        let max_clusters = if hunk.body_indices.len() > 20 || ctx.hunk_budget < 700 {
            2
        } else {
            3
        };
        let mut clusters: Vec<usize> = Vec::new();
        for pos in matched_positions {
            if clusters.last().is_none_or(|&prev| pos > prev + 4) {
                clusters.push(pos);
                if clusters.len() >= max_clusters {
                    break;
                }
            }
        }
        let radius = if hunk.body_indices.len() > 20 || ctx.hunk_budget < 700 {
            1
        } else {
            2
        };
        for pos in clusters {
            let center_li = hunk.body_indices[pos];
            if !ctx.kept_flags[center_li] && *ctx.used_tokens + ctx.line_costs[center_li] <= cap {
                ctx.kept_flags[center_li] = true;
                *ctx.used_tokens = ctx.used_tokens.saturating_add(ctx.line_costs[center_li]);
            }
            let lo = pos.saturating_sub(radius);
            let hi = (pos + radius).min(hunk.body_indices.len() - 1);
            // Prioritize + / - lines first, then context lines
            for &pass_changed in &[true, false] {
                let span_len = hi.saturating_sub(lo).saturating_add(1);
                for &li in hunk.body_indices.iter().skip(lo).take(span_len) {
                    if ctx.kept_flags[li] {
                        continue;
                    }
                    let is_changed =
                        ctx.lines[li].starts_with('+') || ctx.lines[li].starts_with('-');
                    if is_changed != pass_changed {
                        continue;
                    }
                    let cost = ctx.line_costs[li];
                    if *ctx.used_tokens + cost <= cap {
                        ctx.kept_flags[li] = true;
                        *ctx.used_tokens = ctx.used_tokens.saturating_add(cost);
                    }
                }
            }
        }
    } else {
        // Query matched the file path or @@ header rather than body text: retain up to 5 changed/actionable lines
        let mut added = 0usize;
        for &li in &hunk.body_indices {
            if ctx.kept_flags[li] {
                continue;
            }
            let is_changed = ctx.lines[li].starts_with('+') || ctx.lines[li].starts_with('-');
            if (is_changed || is_actionable_anchor_line(ctx.lines[li]))
                && *ctx.used_tokens + ctx.line_costs[li] <= cap
            {
                ctx.kept_flags[li] = true;
                *ctx.used_tokens = ctx.used_tokens.saturating_add(ctx.line_costs[li]);
                added += 1;
                if added >= 5 {
                    break;
                }
            }
        }
    }
}

fn extract_json_line_key(trimmed: &str) -> Option<&str> {
    if !trimmed.starts_with('"') {
        return None;
    }
    let rest = &trimmed[1..];
    let mut escaped = false;
    let mut end_rel = None;
    for (i, ch) in rest.char_indices() {
        if escaped {
            escaped = false;
            continue;
        }
        if ch == '\\' {
            escaped = true;
            continue;
        }
        if ch == '"' {
            end_rel = Some(i);
            break;
        }
    }
    let q_end = end_rel?;
    let after = rest[q_end + 1..].trim_start();
    if after.starts_with(':') {
        Some(&rest[..q_end])
    } else {
        None
    }
}

fn is_json_bloat_key(key: &str) -> bool {
    let lower = key.to_ascii_lowercase();
    lower.ends_with("_url")
        || matches!(
            lower.as_str(),
            "url"
                | "node_id"
                | "gravatar_id"
                | "user_view_type"
                | "site_admin"
                | "references"
                | "integrity"
                | "resolved"
                | "shasum"
                | "tarball"
        )
}

fn excerpt_oversized_line(line: &str, anchors: &[QueryAnchor], max_bytes: usize) -> String {
    if line.len() <= max_bytes || max_bytes < 80 {
        return line.to_string();
    }
    let line_lower = line.to_ascii_lowercase();
    let mut best_pos: Option<usize> = None;
    let mut best_rank: (bool, usize) = (false, 0);
    for a in anchors {
        if let Some(pos) = line_lower.find(&a.raw_lower) {
            let has_digit = a.raw_lower.bytes().any(|b| b.is_ascii_digit());
            let rank = (has_digit, a.raw_lower.len());
            if best_pos.is_none() || rank > best_rank {
                best_rank = rank;
                best_pos = Some(pos);
            }
        }
    }
    let floor_char = |s: &str, mut idx: usize| -> usize {
        idx = idx.min(s.len());
        while idx > 0 && !s.is_char_boundary(idx) {
            idx -= 1;
        }
        idx
    };
    let ceil_char = |s: &str, mut idx: usize| -> usize {
        idx = idx.min(s.len());
        while idx < s.len() && !s.is_char_boundary(idx) {
            idx += 1;
        }
        idx
    };

    if let Some(hit) = best_pos {
        let prefix_budget = 96.min(max_bytes / 3);
        let prefix_end = floor_char(line, prefix_budget);
        let win_budget = max_bytes.saturating_sub(prefix_end).saturating_sub(24);
        let win_lo = floor_char(line, hit.saturating_sub(win_budget / 2));
        let win_hi = ceil_char(line, (win_lo + win_budget).min(line.len()));
        if win_lo <= prefix_end + 12 {
            let cut = floor_char(line, max_bytes.saturating_sub(4));
            return format!("{}...", &line[..cut]);
        }
        let tail = if win_hi < line.len() { "..." } else { "" };
        let res = format!(
            "{} ... {}{}",
            &line[..prefix_end],
            &line[win_lo..win_hi],
            tail
        );
        if res.len() < line.len() {
            return res;
        }
    }
    let cut = floor_char(line, max_bytes.saturating_sub(4));
    format!("{}...", &line[..cut])
}

#[derive(Clone)]
struct JsonOpenFrame {
    key: Option<String>,
    open_line: usize,
    is_array: bool,
    elem_start: Option<usize>,
}

fn prune_json_with_query(
    raw: &str,
    lines: &[&str],
    anchors: &[QueryAnchor],
    query_terms: &[String],
    token_budget: usize,
    recovery_handle: Option<&str>,
) -> QueryPruneOutput {
    if lines.len() <= 4 {
        if lines.len() == 1 && raw.len() > token_budget * 3 {
            let excerpt = excerpt_oversized_line(raw, anchors, (token_budget * 3).max(160));
            return QueryPruneOutput {
                compacted_text: excerpt,
                blocks_considered: 1,
                blocks_kept: 1,
                omitted_ranges: Vec::new(),
                raw_lines: 1,
                kept_lines: 1,
                estimated_tokens: token_budget,
            };
        }
        return head_tail_budget_slice(lines, token_budget, recovery_handle);
    }

    let n = lines.len();
    let mut ancestors: Vec<Vec<usize>> = vec![Vec::new(); n];
    let mut key_paths: Vec<String> = vec![String::new(); n];
    let mut key_names: Vec<Option<String>> = vec![None; n];
    let mut is_bloat: Vec<bool> = vec![false; n];
    let mut matching_close: Vec<Option<usize>> = vec![None; n];
    let mut blocks: Vec<BlockSpan> = Vec::new();
    let mut stack: Vec<JsonOpenFrame> = Vec::new();

    for (li, &line) in lines.iter().enumerate() {
        let trimmed = line.trim();
        let line_key = extract_json_line_key(trimmed);
        key_names[li] = line_key.map(str::to_string);

        // Compute active key path + enclosing open lines BEFORE popping close on this line
        let mut path_parts: Vec<&str> = stack.iter().filter_map(|f| f.key.as_deref()).collect();
        if let Some(k) = line_key {
            path_parts.push(k);
        }
        key_paths[li] = path_parts.join(".");
        for f in &stack {
            ancestors[li].push(f.open_line);
        }

        if let Some(k) = line_key {
            let queried_bloat = anchors.iter().any(|a| {
                a.raw_lower == k.to_ascii_lowercase()
                    || a.sub_terms.iter().any(|s| s == &k.to_ascii_lowercase())
            });
            if !queried_bloat && is_json_bloat_key(k) {
                is_bloat[li] = true;
            }
        }

        // Track depth-2 array elements or depth-1 scalars/objects
        let mut in_str = false;
        let mut escape = false;
        let mut first_open_char: Option<char> = None;
        let mut opens = 0usize;
        let mut closes = 0usize;
        for ch in trimmed.chars() {
            if in_str {
                if escape {
                    escape = false;
                } else if ch == '\\' {
                    escape = true;
                } else if ch == '"' {
                    in_str = false;
                }
                continue;
            }
            if ch == '"' {
                in_str = true;
                continue;
            }
            if ch == '{' || ch == '[' {
                if first_open_char.is_none() {
                    first_open_char = Some(ch);
                }
                opens += 1;
            } else if ch == '}' || ch == ']' {
                closes += 1;
            }
        }

        if opens == closes && (stack.len() == 1 || stack.last().is_some_and(|p| p.is_array)) {
            // Top-level scalar/inline line inside root object or element inside a JSON array
            blocks.push(BlockSpan {
                start: li,
                end: li,
                sig_end: li,
                is_brace_block: opens > 0,
            });
        }

        if opens > closes {
            let is_arr = first_open_char == Some('[');
            if stack.last().is_some_and(|parent| parent.is_array) && stack.len() <= 2 {
                // Element object/array inside a top-level or depth-1 array (e.g. vulnerabilities[i], credits[i])
                if let Some(parent) = stack.last_mut() {
                    parent.elem_start = Some(li);
                }
            }
            stack.push(JsonOpenFrame {
                key: line_key.map(str::to_string),
                open_line: li,
                is_array: is_arr,
                elem_start: None,
            });
        } else if closes > opens {
            let net_close = closes - opens;
            for _ in 0..net_close {
                if let Some(popped) = stack.pop() {
                    matching_close[popped.open_line] = Some(li);
                    let span_len = li.saturating_sub(popped.open_line) + 1;
                    if stack.last().is_some_and(|parent| parent.is_array) && stack.len() <= 2 {
                        blocks.push(BlockSpan {
                            start: popped.open_line,
                            end: li,
                            sig_end: popped.open_line,
                            is_brace_block: true,
                        });
                    } else if stack.len() == 1 && !popped.is_array && span_len >= 2 {
                        // Top-level object e.g. "dependencies": { ... } or "scripts": { ... }
                        if span_len <= 12 {
                            blocks.push(BlockSpan {
                                start: popped.open_line,
                                end: li,
                                sig_end: popped.open_line,
                                is_brace_block: true,
                            });
                        } else {
                            // Split large depth-1 object into compact chunks so matching keys don't pull 80 lines!
                            let mut cur = popped.open_line + 1;
                            while cur < li {
                                let chunk_end = (cur + 6).min(li - 1);
                                blocks.push(BlockSpan {
                                    start: cur,
                                    end: chunk_end,
                                    sig_end: cur,
                                    is_brace_block: false,
                                });
                                cur = chunk_end + 1;
                            }
                        }
                    }
                }
            }
        }
    }

    if blocks.is_empty() {
        return prune_general_with_query(
            lines,
            anchors,
            query_terms,
            token_budget,
            recovery_handle,
        );
    }
    blocks.sort_by_key(|b| (b.start, b.end));

    // Precompute tokens & per-line costs
    let lines_lower: Vec<String> = lines.iter().map(|l| l.to_ascii_lowercase()).collect();
    let line_tokens: Vec<Vec<String>> = lines
        .iter()
        .enumerate()
        .map(|(li, l)| {
            let mut t = tokenize_identifiers(l);
            if !key_paths[li].is_empty() {
                t.extend(tokenize_identifiers(&key_paths[li]));
            }
            t
        })
        .collect();
    let line_costs: Vec<usize> = lines
        .iter()
        .map(|l| {
            let est = estimate_line_tokens(l);
            if l.len() > 450 {
                est.min(72) // oversized line will be excerpted if kept
            } else {
                est
            }
        })
        .collect();

    // Score each JSON block with 3-Zone BM25F + anchor hits (ignoring bloat-only lines unless queried)
    struct JsonBlockScore {
        bm25: f64,
        own_anchors: Vec<usize>,
        best_line_per_anchor: Vec<(usize, usize)>,
    }
    let mut b_scores = Vec::with_capacity(blocks.len());
    for blk in &blocks {
        let mut own_anchors = Vec::new();
        let mut best_line_per_anchor = Vec::new();
        let mut score = 0.0f64;

        for (ai, a) in anchors.iter().enumerate() {
            let mut best_sc = 0.0f64;
            let mut best_li = blk.start;
            let mut hits = 0usize;
            for li in blk.start..=blk.end {
                if is_bloat[li] {
                    continue;
                }
                let mut sc = score_anchor_on_line(a, &lines_lower[li], &line_tokens[li]);
                // Boost parent key match slightly less than direct leaf key/value match
                let kp_lower = key_paths[li].to_ascii_lowercase();
                if sc == 0.0 && !kp_lower.is_empty() {
                    let kp_toks = tokenize_identifiers(&kp_lower);
                    sc = score_anchor_on_line(a, &kp_lower, &kp_toks) * 0.7;
                }
                if sc > 0.0 {
                    hits += 1;
                    let is_depth1_hdr = key_names[li].is_some() && ancestors[li].len() <= 2;
                    let mult = if is_depth1_hdr { 1.35 } else { 1.0 };
                    if sc * mult > best_sc {
                        best_sc = sc * mult;
                        best_li = li;
                    }
                }
            }
            if best_sc > 0.0 {
                own_anchors.push(ai);
                best_line_per_anchor.push((ai, best_li));
                score += best_sc * (1.0 + (hits.min(4) as f64) * 0.25);
            }
        }
        if own_anchors.len() > 1 {
            score += (own_anchors.len() * own_anchors.len()) as f64 * 0.6;
        }
        b_scores.push(JsonBlockScore {
            bm25: score,
            own_anchors,
            best_line_per_anchor,
        });
    }

    let mut kept_flags = vec![false; n];
    kept_flags[0] = true;
    kept_flags[n - 1] = true;
    let mut used_tokens = line_costs[0] + line_costs[n - 1];

    // Keep compact core advisory/manifest depth-1 scalars (e.g. ghsa_id, cve_id, severity, summary, name, version)
    for (li, &line) in lines.iter().enumerate() {
        if li == 0 || li + 1 == n || ancestors[li].len() != 1 || is_bloat[li] {
            continue;
        }
        if let Some(ref k) = key_names[li] {
            let kl = k.to_ascii_lowercase();
            let is_core_meta = matches!(
                kl.as_str(),
                "ghsa_id"
                    | "cve_id"
                    | "summary"
                    | "severity"
                    | "published_at"
                    | "updated_at"
                    | "name"
                    | "version"
                    | "main"
            );
            if is_core_meta && line.len() <= 260 && used_tokens + line_costs[li] <= token_budget / 3
            {
                kept_flags[li] = true;
                used_tokens += line_costs[li];
            }
        }
    }

    let marker_reserve = 24usize.min(token_budget / 8);
    let budget_cap = token_budget
        .saturating_sub(marker_reserve)
        .max(used_tokens + 40);

    let mut anchor_df = vec![0usize; anchors.len()];
    for bs in &b_scores {
        for &ai in &bs.own_anchors {
            anchor_df[ai] += 1;
        }
    }
    let mut anchor_order: Vec<usize> = (0..anchors.len()).filter(|&ai| anchor_df[ai] > 0).collect();
    anchor_order.sort_by_key(|&ai| {
        (
            anchor_df[ai],
            std::cmp::Reverse(anchors[ai].raw_lower.len()),
        )
    });

    let mut selected_blocks = vec![false; blocks.len()];
    let mut covered_anchors = vec![false; anchors.len()];
    let pass1_per_anchor_cap =
        (budget_cap.saturating_sub(used_tokens) / anchor_order.len().max(1)).clamp(50, 160);

    let retain_json_block =
        |bi: usize, expand_siblings: bool, cap: usize, kept: &mut [bool], used: &mut usize| {
            let blk = blocks[bi];
            let bs = &b_scores[bi];
            // Add ancestors + closing braces
            if let Some(&first_anc) = ancestors[blk.start].last() {
                add_line_with_ancestors(first_anc, kept, &ancestors, &line_costs, used);
                if let Some(close_li) = matching_close[first_anc] {
                    if !kept[close_li] && *used + line_costs[close_li] <= cap {
                        kept[close_li] = true;
                        *used += line_costs[close_li];
                    }
                }
            }
            // Always add matched lines inside block first (allowing oversized lines up to budget_cap)
            for &(_, best_li) in &bs.best_line_per_anchor {
                if !kept[best_li] && (*used + line_costs[best_li] <= budget_cap || *used == 0) {
                    add_line_with_ancestors(best_li, kept, &ancestors, &line_costs, used);
                    if let Some(close_li) = matching_close[best_li] {
                        if !kept[close_li] && *used + line_costs[close_li] <= budget_cap {
                            kept[close_li] = true;
                            *used += line_costs[close_li];
                        }
                    }
                }
            }
            if !expand_siblings && !blk.is_brace_block {
                return;
            }
            // Retain non-bloat core lines inside compact array objects (or Pass 2 chunk expansion)
            for li in blk.start..=blk.end {
                if kept[li] || is_bloat[li] {
                    continue;
                }
                if lines[li].len() > 450 {
                    // Only keep oversized description/text if directly matched by a specific anchor
                    let direct_hit = anchors.iter().any(|a| {
                        a.raw_lower != "description"
                            && score_anchor_on_line(a, &lines_lower[li], &line_tokens[li]) > 0.0
                    });
                    if !direct_hit {
                        continue;
                    }
                }
                if *used + line_costs[li] <= cap {
                    add_line_with_ancestors(li, kept, &ancestors, &line_costs, used);
                    if let Some(close_li) = matching_close[li] {
                        if !kept[close_li] && *used + line_costs[close_li] <= cap {
                            kept[close_li] = true;
                            *used += line_costs[close_li];
                        }
                    }
                }
            }
        };

    // Pass 1: Cover distinct anchors across all matching JSON blocks/array items!
    for &ai in &anchor_order {
        let mut cands: Vec<usize> = (0..blocks.len())
            .filter(|&bi| b_scores[bi].own_anchors.contains(&ai))
            .collect();
        cands.sort_by(|&a, &b| {
            b_scores[b]
                .bm25
                .total_cmp(&b_scores[a].bm25)
                .then_with(|| a.cmp(&b))
        });

        let max_blocks_for_a = if cands.len() <= 6 {
            cands.len()
        } else if covered_anchors[ai] {
            0
        } else {
            2
        };
        for (added_now, &bi) in cands.iter().enumerate() {
            if added_now >= max_blocks_for_a || used_tokens >= budget_cap {
                break;
            }
            let local_cap = (used_tokens + pass1_per_anchor_cap).min(budget_cap);
            retain_json_block(bi, false, local_cap, &mut kept_flags, &mut used_tokens);
            selected_blocks[bi] = true;
            for &oa in &b_scores[bi].own_anchors {
                covered_anchors[oa] = true;
            }
        }
    }

    // Pass 2: Remaining BM25F top-up
    let mut rem: Vec<usize> = (0..blocks.len())
        .filter(|&bi| !selected_blocks[bi] && b_scores[bi].bm25 > 0.0)
        .collect();
    rem.sort_by(|&a, &b| {
        b_scores[b]
            .bm25
            .total_cmp(&b_scores[a].bm25)
            .then_with(|| a.cmp(&b))
    });
    for bi in rem {
        if used_tokens >= budget_cap
            || estimate_tokens_with_gap_markers(lines, &kept_flags, &line_costs, 19) >= token_budget
        {
            break;
        }
        retain_json_block(bi, true, budget_cap, &mut kept_flags, &mut used_tokens);
        selected_blocks[bi] = true;
    }

    // Also close any kept opening container braces cleanly
    let snapshot = kept_flags.clone();
    for (li, &k) in snapshot.iter().enumerate() {
        if k {
            if let Some(cl) = matching_close[li] {
                kept_flags[cl] = true;
            }
        }
    }

    // Build output lines (excerption for >450 byte single-line fields + JSON key count omission labels)
    let mut owned_lines: Vec<String> = Vec::with_capacity(n);
    for (li, &line) in lines.iter().enumerate() {
        if kept_flags[li] && line.len() > 450 {
            let max_b = (token_budget * 3 / 2).clamp(200, 360);
            owned_lines.push(excerpt_oversized_line(line, anchors, max_b));
        } else {
            owned_lines.push(line.to_string());
        }
    }
    let slice_refs: Vec<&str> = owned_lines.iter().map(String::as_str).collect();
    let json_item_counts: Vec<bool> = key_names.iter().map(Option::is_some).collect();
    emit_with_recovery_markers(
        &slice_refs,
        &kept_flags,
        &json_item_counts,
        "JSON keys",
        EmitCounts {
            blocks_considered: blocks.len(),
            blocks_kept: selected_blocks.iter().filter(|&&b| b).count().max(1),
            estimated_tokens: used_tokens,
        },
        recovery_handle,
    )
}

fn prune_general_with_query(
    lines: &[&str],
    anchors: &[QueryAnchor],
    query_terms: &[String],
    token_budget: usize,
    recovery_handle: Option<&str>,
) -> QueryPruneOutput {
    if lines.len() <= 2 {
        if lines.len() == 1 && lines[0].len() > token_budget * 3 {
            let excerpt = excerpt_oversized_line(lines[0], anchors, (token_budget * 3).max(160));
            return QueryPruneOutput {
                compacted_text: excerpt,
                blocks_considered: 1,
                blocks_kept: 1,
                omitted_ranges: Vec::new(),
                raw_lines: lines.len(),
                kept_lines: lines.len(),
                estimated_tokens: token_budget,
            };
        }
        return head_tail_budget_slice(lines, token_budget, recovery_handle);
    }

    let n = lines.len();
    let raw_bytes_est: usize = lines.iter().map(|l| l.len() + 1).sum();
    let ci_summary = format_ci_log_summary(lines);
    let summary_reserve = if ci_summary.is_some() { 18 } else { 0 };
    let ctx = build_structural_context(lines);
    let blocks = extract_enclosing_blocks(lines, &ctx);
    if blocks.is_empty() {
        return head_tail_budget_slice(lines, token_budget, recovery_handle);
    }

    let lines_lower: Vec<String> = lines.iter().map(|l| l.to_ascii_lowercase()).collect();
    let line_tokens: Vec<Vec<String>> = lines.iter().map(|l| tokenize_identifiers(l)).collect();
    let line_zones: Vec<LineZone> = lines.iter().map(|l| classify_line_zone(l)).collect();
    let line_costs: Vec<usize> = lines
        .iter()
        .map(|l| {
            let est = estimate_line_tokens(l);
            if l.len() > 500 {
                est.min(110)
            } else {
                est
            }
        })
        .collect();

    // Compute BM25F IDF over blocks for flat query_terms
    let num_blocks = blocks.len() as f64;
    let avg_dl = blocks
        .iter()
        .map(|b| b.end.saturating_sub(b.start) + 1)
        .sum::<usize>() as f64
        / num_blocks.max(1.0);

    let mut term_df = vec![0usize; query_terms.len()];
    let mut blk_anchor_hits: Vec<Vec<(usize, f64)>> = Vec::with_capacity(blocks.len());
    let mut blk_best_lines: Vec<Vec<(usize, usize)>> = Vec::with_capacity(blocks.len());
    let mut blk_bm25 = vec![0.0f64; blocks.len()];

    // Precompute doc frequency of flat terms across blocks
    for (ti, term) in query_terms.iter().enumerate() {
        for blk in &blocks {
            let matched = (blk.start..=blk.end).any(|li| {
                line_tokens[li].iter().any(|lt| {
                    lt == term
                        || (term.len() >= 5 && lt.starts_with(term.as_str()))
                        || (lt.len() >= 5 && term.starts_with(lt.as_str()))
                })
            });
            if matched {
                term_df[ti] += 1;
            }
        }
    }

    for (bi, blk) in blocks.iter().enumerate() {
        let dl = (blk.end.saturating_sub(blk.start) + 1) as f64;
        let len_norm = 1.0 - BM25F_B + BM25F_B * (dl / avg_dl.max(1.0));
        let mut score = 0.0f64;

        // Standard 3-Zone BM25F over query_terms
        for (ti, term) in query_terms.iter().enumerate() {
            let mut tf_weighted = 0.0f64;
            for li in blk.start..=blk.end {
                let cnt = line_tokens[li]
                    .iter()
                    .filter(|lt| {
                        *lt == term
                            || (term.len() >= 5 && lt.starts_with(term.as_str()))
                            || (lt.len() >= 5 && term.starts_with(lt.as_str()))
                    })
                    .count();
                if cnt > 0 {
                    let zw = match line_zones[li] {
                        LineZone::SignatureHeader => WEIGHT_ZONE_A,
                        LineZone::ErrorDiagnostic => WEIGHT_ZONE_B,
                        LineZone::Body => WEIGHT_ZONE_C,
                    };
                    tf_weighted += cnt as f64 * zw;
                }
            }
            if tf_weighted > 0.0 {
                let df = term_df[ti] as f64;
                let idf = ((num_blocks - df + 0.5) / (df + 0.5) + 1.0).ln().max(0.1);
                let tf_norm = tf_weighted / len_norm.max(0.25);
                score += idf * (tf_norm * (BM25F_K1 + 1.0)) / (tf_norm + BM25F_K1);
            }
        }

        // Exact / compound QueryAnchor scoring across lines in this block
        let mut own_hits = Vec::new();
        let mut best_lines = Vec::new();
        for (ai, anchor) in anchors.iter().enumerate() {
            let mut best_sc = 0.0f64;
            let mut best_li = blk.start;
            let mut cnt = 0usize;
            for li in blk.start..=blk.end {
                let sc = score_anchor_on_line(anchor, &lines_lower[li], &line_tokens[li]);
                if sc > 0.0 {
                    cnt += 1;
                    let zw = match line_zones[li] {
                        LineZone::SignatureHeader => 1.35,
                        LineZone::ErrorDiagnostic => 1.45,
                        LineZone::Body => 1.0,
                    };
                    if sc * zw >= best_sc {
                        best_sc = sc * zw;
                        best_li = li;
                    }
                }
            }
            if best_sc > 0.0 {
                own_hits.push((ai, best_sc));
                best_lines.push((ai, best_li));
                score += best_sc * (1.0 + (cnt.min(4) as f64) * 0.2);
            }
        }

        // Check Zone B diagnostics presence for boost when block has query hits
        if !own_hits.is_empty()
            && (blk.start..=blk.end).any(|li| line_zones[li] == LineZone::ErrorDiagnostic)
        {
            score += 1.2;
        }
        if own_hits.len() > 1 {
            score += (own_hits.len() * own_hits.len()) as f64 * 0.5;
        }

        blk_anchor_hits.push(own_hits);
        blk_best_lines.push(best_lines);
        blk_bm25[bi] = score;
    }

    let any_anchor_hit = blk_anchor_hits.iter().any(|h| !h.is_empty());
    if !any_anchor_hit {
        let mut out = head_tail_budget_slice(lines, token_budget, recovery_handle);
        if let Some(hdr) = ci_summary {
            if !out.omitted_ranges.is_empty()
                && hdr
                    .len()
                    .saturating_add(1)
                    .saturating_add(out.compacted_text.len())
                    < raw_bytes_est
            {
                out.compacted_text = format!("{hdr}\n{}", out.compacted_text);
            }
        }
        return out;
    }

    let marker_reserve = 24usize.min(token_budget / 8);
    let budget_cap = token_budget
        .saturating_sub(marker_reserve)
        .saturating_sub(summary_reserve)
        .max(40);
    let mut kept_flags = vec![false; n];
    let mut used_tokens = 0usize;
    let mut selected_blocks = vec![false; blocks.len()];

    let mut anchor_df = vec![0usize; anchors.len()];
    for hits in &blk_anchor_hits {
        for &(ai, _) in hits {
            anchor_df[ai] += 1;
        }
    }
    let mut anchor_order: Vec<usize> = (0..anchors.len()).filter(|&ai| anchor_df[ai] > 0).collect();
    anchor_order.sort_by_key(|&ai| {
        (
            anchor_df[ai],
            std::cmp::Reverse(anchors[ai].raw_lower.len()),
        )
    });

    let mut covered_anchors = vec![false; anchors.len()];
    let pass1_per_anchor_cap = (budget_cap / anchor_order.len().max(1)).clamp(55, 145);

    let mark_block_portion = |bi: usize,
                              focus_anchor: Option<usize>,
                              cap: usize,
                              kept: &mut [bool],
                              used: &mut usize| {
        let blk = blocks[bi];
        let blk_len = blk.end.saturating_sub(blk.start) + 1;
        if blk_len <= LARGE_BLOCK_LINE_THRESHOLD {
            // Check full block fits or mark compactly if oversized
            let block_cost: usize = (blk.start..=blk.end)
                .filter(|&li| !kept[li])
                .map(|li| line_costs[li])
                .sum();
            if *used + block_cost <= cap || *used == 0 {
                for li in blk.start..=blk.end {
                    if !kept[li] && (*used + line_costs[li] <= cap || *used == 0) {
                        add_line_with_ancestors(li, kept, &ctx.ancestors, &line_costs, used);
                    }
                }
                // If heading was kept, preserve direct child headings (### subsections under ## Heading)
                if let Some(lvl) =
                    is_markdown_heading_line(lines[blk.start], ctx.treat_single_hash_as_md)
                {
                    let mut child_cnt = 0usize;
                    for &h_idx in &ctx.md_headings {
                        if h_idx <= blk.start {
                            continue;
                        }
                        if let Some(h_lvl) =
                            is_markdown_heading_line(lines[h_idx], ctx.treat_single_hash_as_md)
                        {
                            if h_lvl <= lvl {
                                break;
                            }
                            if h_lvl == lvl + 1 && !kept[h_idx] && *used + line_costs[h_idx] <= cap
                            {
                                add_line_with_ancestors(
                                    h_idx,
                                    kept,
                                    &ctx.ancestors,
                                    &line_costs,
                                    used,
                                );
                                child_cnt += 1;
                                if child_cnt >= 8 {
                                    break;
                                }
                            }
                        }
                    }
                }
                return;
            }
        }

        // Large block (> 20 lines): NEVER dump full body; extract signature/header + compact +-2 windows
        let mut matched_centers = Vec::new();
        if let Some(fai) = focus_anchor {
            for li in blk.start..=blk.end {
                if score_anchor_on_line(&anchors[fai], &lines_lower[li], &line_tokens[li]) > 0.0 {
                    matched_centers.push(li);
                }
            }
        }
        if matched_centers.is_empty() {
            for &(_, best_li) in &blk_best_lines[bi] {
                matched_centers.push(best_li);
            }
        }
        if matched_centers.is_empty() {
            matched_centers.push(blk.start);
        }

        // Cluster scattered hits (>= 5 lines apart), keep up to 4 compact windows inside large block
        let mut clusters: Vec<usize> = Vec::new();
        for c in matched_centers {
            if clusters.last().is_none_or(|&prev| c > prev + 4) {
                clusters.push(c);
                if clusters.len() >= 2 {
                    break;
                }
            }
        }
        let radius = if clusters.len() >= 2 { 1 } else { 2 };
        for center in clusters {
            if *used >= cap && *used > 0 {
                break;
            }
            mark_compact_window(
                WindowTarget {
                    center,
                    blk,
                    radius,
                    budget_cap: cap.max(if *used == 0 {
                        line_costs[center] + 10
                    } else {
                        0
                    }),
                },
                kept,
                &ctx.ancestors,
                &line_costs,
                used,
            );
        }
    };

    // Pass 1: Multi-Anchor Budget Partitioning across rare anchors first
    for &ai in &anchor_order {
        let mut cands: Vec<usize> = (0..blocks.len())
            .filter(|&bi| blk_anchor_hits[bi].iter().any(|&(hai, _)| hai == ai))
            .collect();
        cands.sort_by(|&a, &b| {
            let sel_a = usize::from(!selected_blocks[a]);
            let sel_b = usize::from(!selected_blocks[b]);
            sel_b
                .cmp(&sel_a)
                .then_with(|| blk_bm25[b].total_cmp(&blk_bm25[a]))
                .then_with(|| a.cmp(&b))
        });

        let max_blocks_for_a = if anchor_df[ai] <= 4 {
            cands.len().min(3)
        } else if covered_anchors[ai] {
            0
        } else {
            1
        };

        for (covered_now, &bi) in cands.iter().enumerate() {
            if covered_now >= max_blocks_for_a || used_tokens >= budget_cap {
                break;
            }
            let local_cap = (used_tokens + pass1_per_anchor_cap).min(budget_cap);
            mark_block_portion(bi, Some(ai), local_cap, &mut kept_flags, &mut used_tokens);
            selected_blocks[bi] = true;
            for &(hai, _) in &blk_anchor_hits[bi] {
                covered_anchors[hai] = true;
            }
        }
    }

    // Pass 2: Remaining token_budget spent on highest-BM25F blocks (> 0.0 only!)
    let mut rem_order: Vec<usize> = (0..blocks.len())
        .filter(|&bi| !selected_blocks[bi] && blk_bm25[bi] > 0.0)
        .collect();
    rem_order.sort_by(|&a, &b| blk_bm25[b].total_cmp(&blk_bm25[a]).then_with(|| a.cmp(&b)));

    for bi in rem_order {
        if used_tokens >= budget_cap
            || estimate_tokens_with_gap_markers(lines, &kept_flags, &line_costs, 19) >= token_budget
        {
            break;
        }
        mark_block_portion(bi, None, budget_cap, &mut kept_flags, &mut used_tokens);
        selected_blocks[bi] = true;
    }

    // Also expand already-selected large blocks if substantial budget remains
    if estimate_tokens_with_gap_markers(lines, &kept_flags, &line_costs, 19) * 100
        < token_budget * 70
    {
        let mut sel_order: Vec<usize> = (0..blocks.len())
            .filter(|&bi| selected_blocks[bi])
            .collect();
        sel_order.sort_by(|&a, &b| blk_bm25[b].total_cmp(&blk_bm25[a]));
        for bi in sel_order {
            if used_tokens >= budget_cap
                || estimate_tokens_with_gap_markers(lines, &kept_flags, &line_costs, 19)
                    >= token_budget
            {
                break;
            }
            mark_block_portion(bi, None, budget_cap, &mut kept_flags, &mut used_tokens);
        }
    }

    // Handle single oversized lines cleanly if kept
    let mut owned_lines: Vec<String> = Vec::with_capacity(n);
    for (li, &line) in lines.iter().enumerate() {
        if kept_flags[li] && line.len() > 500 {
            let max_b = (token_budget * 2).clamp(240, 480);
            owned_lines.push(excerpt_oversized_line(line, anchors, max_b));
        } else {
            owned_lines.push(line.to_string());
        }
    }
    let slice_refs: Vec<&str> = owned_lines.iter().map(String::as_str).collect();
    let bullet_flags: Vec<bool> = lines
        .iter()
        .map(|l| {
            let t = l.trim_start();
            t.starts_with("- ") || t.starts_with("* ")
        })
        .collect();

    let mut out = emit_with_recovery_markers(
        &slice_refs,
        &kept_flags,
        &bullet_flags,
        "list items",
        EmitCounts {
            blocks_considered: blocks.len(),
            blocks_kept: selected_blocks.iter().filter(|&&b| b).count().max(1),
            estimated_tokens: used_tokens,
        },
        recovery_handle,
    );
    if let Some(hdr) = ci_summary {
        if kept_flags.iter().any(|&k| !k)
            && hdr
                .len()
                .saturating_add(1)
                .saturating_add(out.compacted_text.len())
                < raw_bytes_est
        {
            out.compacted_text = format!("{hdr}\n{}", out.compacted_text);
        }
    }
    out
}

fn head_tail_budget_slice(
    lines: &[&str],
    token_budget: usize,
    recovery_handle: Option<&str>,
) -> QueryPruneOutput {
    let n = lines.len();
    if n == 0 {
        return QueryPruneOutput {
            compacted_text: String::new(),
            blocks_considered: 1,
            blocks_kept: 1,
            omitted_ranges: Vec::new(),
            raw_lines: 0,
            kept_lines: 0,
            estimated_tokens: 0,
        };
    }

    let marker_reserve = 40usize.min(token_budget / 5);
    let cap = token_budget.saturating_sub(marker_reserve).max(20);
    let head_cap = (cap * 60) / 100;
    let mut kept_flags = vec![false; n];
    let mut used = 0usize;

    for (li, &line) in lines.iter().enumerate() {
        let c = estimate_line_tokens(line);
        if used + c > head_cap && used > 0 {
            break;
        }
        kept_flags[li] = true;
        used += c;
    }
    for li in (0..n).rev() {
        if kept_flags[li] {
            break;
        }
        let c = estimate_line_tokens(lines[li]);
        if used + c > cap {
            break;
        }
        kept_flags[li] = true;
        used += c;
    }

    let empty_items = vec![false; n];
    emit_with_recovery_markers(
        lines,
        &kept_flags,
        &empty_items,
        "items",
        EmitCounts {
            blocks_considered: 1,
            blocks_kept: 1,
            estimated_tokens: used,
        },
        recovery_handle,
    )
}

struct EmitCounts {
    blocks_considered: usize,
    blocks_kept: usize,
    estimated_tokens: usize,
}

fn estimate_tokens_with_gap_markers(
    lines: &[&str],
    kept_flags: &[bool],
    line_costs: &[usize],
    marker_tokens: usize,
) -> usize {
    let mut total = 0usize;
    let mut i = 0usize;
    let n = lines.len();
    while i < n {
        if kept_flags[i] {
            total = total.saturating_add(line_costs[i]);
            i += 1;
        } else {
            let mut has_non_blank = false;
            let mut span_bytes = 0usize;
            while i < n && !kept_flags[i] {
                if !lines[i].trim().is_empty() && !lines[i].starts_with("index ") {
                    has_non_blank = true;
                }
                span_bytes = span_bytes.saturating_add(lines[i].len() + 1);
                i += 1;
            }
            if has_non_blank {
                if span_bytes > 74 {
                    total = total.saturating_add(marker_tokens);
                } else {
                    total = total.saturating_add(span_bytes.div_ceil(3));
                }
            }
        }
    }
    total
}

fn emit_with_recovery_markers(
    lines: &[&str],
    kept_flags: &[bool],
    item_flags: &[bool],
    item_label: &str,
    counts: EmitCounts,
    recovery_handle: Option<&str>,
) -> QueryPruneOutput {
    let n = lines.len();
    let handle = recovery_handle.unwrap_or("stateless");
    let mut out_lines = Vec::new();
    let mut omitted_ranges = Vec::new();
    let mut kept_cnt = 0usize;
    let mut i = 0usize;

    while i < n {
        if kept_flags[i] {
            out_lines.push(lines[i].to_string());
            kept_cnt += 1;
            i += 1;
        } else {
            let omit_start_0 = i;
            let mut omitted_bytes = 0usize;
            let mut item_cnt = 0usize;
            let mut all_blank = true;
            while i < n && !kept_flags[i] {
                if !lines[i].trim().is_empty() {
                    all_blank = false;
                }
                omitted_bytes = omitted_bytes.saturating_add(lines[i].len() + 1);
                if item_flags.get(i).copied().unwrap_or(false) {
                    item_cnt += 1;
                }
                i += 1;
            }
            if all_blank {
                if !out_lines.is_empty() && i < n {
                    out_lines.push(String::new());
                }
                continue;
            }
            let omit_start_1 = omit_start_0 + 1;
            let omit_end_1 = i;
            let omitted_len = omit_end_1 - omit_start_0;
            let marker = if item_cnt >= 2 {
                format!(
                    "[... L{omit_start_1}..L{omit_end_1} ({omitted_len}L, {item_cnt} {item_label}) — monaa_recover_lines(\"{handle}\", {omit_start_1}, {omitted_len})]"
                )
            } else {
                format!(
                    "[... L{omit_start_1}..L{omit_end_1} ({omitted_len}L) — monaa_recover_lines(\"{handle}\", {omit_start_1}, {omitted_len})]"
                )
            };

            if omitted_bytes <= marker.len() {
                for &line in &lines[omit_start_0..i] {
                    out_lines.push(line.to_string());
                    kept_cnt += 1;
                }
            } else {
                omitted_ranges.push((omit_start_1, omit_end_1));
                out_lines.push(marker);
            }
        }
    }

    QueryPruneOutput {
        compacted_text: out_lines.join("\n"),
        blocks_considered: counts.blocks_considered.max(1),
        blocks_kept: counts.blocks_kept.max(1),
        omitted_ranges,
        raw_lines: n,
        kept_lines: kept_cnt,
        estimated_tokens: counts.estimated_tokens,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn multianchor_diff_preserves_headers_manifest_and_distant_hunks() {
        let mut diff = String::new();
        for f in ["alpha/first.rs", "beta/second.rs", "gamma/third.rs"] {
            diff.push_str(&format!(
                "diff --git a/{f} b/{f}\nindex 1111111..2222222 100644\n--- a/{f}\n+++ b/{f}\n"
            ));
            diff.push_str("@@ -1,45 +1,45 @@\n");
            for i in 0..40 {
                diff.push_str(&format!(" unchanged_context_line_{i}();\n"));
            }
            if f == "alpha/first.rs" {
                diff.push_str("+let alpha_anchor = \"retry_limit_12\";\n");
            } else if f == "beta/second.rs" {
                diff.push_str("-let old_port = 8080;\n+let new_port = 9443;\n");
            } else {
                diff.push_str("+let gamma_flag = \"strict_tls_mode\";\n");
            }
        }

        let pruned = prune_payload_with_query(
            &diff,
            "what are alpha_anchor and new_port and gamma_flag in this diff?",
            420,
            Some("d_test"),
        );
        assert!(pruned
            .compacted_text
            .contains("Files changed (3): alpha/first.rs, beta/second.rs, gamma/third.rs"));
        assert!(pruned
            .compacted_text
            .contains("diff --git a/alpha/first.rs b/alpha/first.rs"));
        assert!(pruned.compacted_text.contains("+++ b/beta/second.rs"));
        assert!(pruned.compacted_text.contains("--- a/gamma/third.rs"));
        assert!(pruned.compacted_text.contains("retry_limit_12"));
        assert!(pruned.compacted_text.contains("9443"));
        assert!(pruned.compacted_text.contains("strict_tls_mode"));
        assert!(pruned.compacted_text.len() < diff.len());
    }

    #[test]
    fn non_brace_yaml_toml_config_retains_ancestors_across_sections() {
        let mut yaml =
            String::from("apiVersion: v1\nkind: ConfigMap\nmetadata:\n  name: prod-gw\n");
        for i in 0..60 {
            yaml.push_str(&format!(
                "noise_section_{i}:\n  key_{i}: \"filler_{i}_padding_text\"\n"
            ));
        }
        yaml.push_str("ingress:\n  tls:\n    cipher_suite: TLS_AES_256_GCM_SHA384\nrate_limit:\n  burst_tokens: 450\n");

        let pruned = prune_payload_with_query(
            &yaml,
            "what cipher_suite and burst_tokens are configured?",
            260,
            Some("y_test"),
        );
        assert!(pruned.compacted_text.contains("ingress:"));
        assert!(pruned
            .compacted_text
            .contains("cipher_suite: TLS_AES_256_GCM_SHA384"));
        assert!(pruned.compacted_text.contains("rate_limit:"));
        assert!(pruned.compacted_text.contains("burst_tokens: 450"));
        assert!(pruned.compacted_text.len() < yaml.len());
    }

    #[test]
    fn json_multianchor_retains_scattered_dependencies_and_advisory_credits() {
        let mut json =
            String::from("{\n  \"ghsa_id\": \"GHSA-test-1234\",\n  \"severity\": \"high\",\n");
        json.push_str("  \"description\": \"Buffer overflow in parser; fixed via max_frame_bytes=65536 validation check.\",\n");
        json.push_str("  \"dependencies\": {\n");
        for i in 0..35 {
            json.push_str(&format!("    \"dep-pad-{i}\": \"1.0.{i}\",\n"));
        }
        json.push_str("    \"core-crypto\": \"4.2.1\"\n  },\n");
        json.push_str("  \"credits\": [\n    {\n      \"user\": {\n        \"login\": \"alice-sec\",\n        \"avatar_url\": \"https://avatars.githubusercontent.com/u/1\",\n        \"node_id\": \"MDQ6VXNlcjE=\"\n      },\n      \"type\": \"reporter\"\n    },\n    {\n      \"user\": {\n        \"login\": \"bob-audit\",\n        \"avatar_url\": \"https://avatars.githubusercontent.com/u/2\"\n      },\n      \"type\": \"analyst\"\n    }\n  ]\n}\n");

        let pruned = prune_payload_with_query(
            &json,
            "what core-crypto version and who is credited in credits?",
            350,
            Some("j_test"),
        );
        assert!(pruned.compacted_text.contains("\"dependencies\": {"));
        assert!(pruned.compacted_text.contains("\"core-crypto\": \"4.2.1\""));
        assert!(pruned.compacted_text.contains("alice-sec"));
        assert!(pruned.compacted_text.contains("bob-audit"));
        assert!(pruned.compacted_text.len() < json.len());
    }

    #[test]
    fn focus_query_never_inflates_short_payloads() {
        let tiny = "key: value\n";
        let pruned = prune_payload_with_query(tiny, "nonexistent_term_xyz", 5, Some("s_test"));
        assert!(pruned.compacted_text.len() <= tiny.len());
    }

    #[test]
    fn ci_log_pruning_emits_summary_with_exact_failure_and_error_counts() {
        let mut log = String::new();
        for i in 0..50 {
            log.push_str(&format!(
                "2026-12-18T10:09:{:02}.100Z test compat::t_{i} ... ok (2ms)\n",
                i % 60
            ));
        }
        for i in 0..4 {
            log.push_str(&format!(
                "2026-12-18T10:10:{:02}.200Z test compat::broken_{i} ... fail (11ms)\n",
                i % 60
            ));
        }
        log.push_str("2026-12-18T10:10:55.000Z ##[error]Process completed with exit code 1.\n");
        let pruned = prune_payload_with_query(&log, "test fail exit code", 280, Some("ci_test"));
        assert!(
            pruned
                .compacted_text
                .starts_with("[log summary: 55 lines | error=1 | fail=4 | ok=50]"),
            "missing log summary header: {}",
            pruned.compacted_text
        );
        assert!(pruned.compacted_text.len() <= log.len());
    }

    #[test]
    fn tight_budget_diff_preserves_manifest_and_matched_signatures_without_unmatched_header_starvation(
    ) {
        let mut diff = String::new();
        for i in 0..12 {
            let path = format!("crates/svc_{i}/src/module_{i}/handler_{i}.rs");
            diff.push_str(&format!(
                "diff --git a/{path} b/{path}\n\
                 rename from crates/old_{i}/src/module_{i}/handler_{i}.rs\n\
                 rename to {path}\n\
                 index 1111111..2222222 100644\n\
                 --- a/{path}\n\
                 +++ b/{path}\n\
                 @@ -10,20 +10,22 @@ pub fn run_worker_{i}() {{\n"
            ));
            for j in 0..14 {
                diff.push_str(&format!(
                    "     let padding_state_{i}_{j} = state.get({j});\n"
                ));
            }
            if i == 3 {
                diff.push_str("-pub fn verify_digest_v1(buf: &[u8]) -> bool {\n");
                diff.push_str("+pub fn verify_digest_v2(buf: &[u8], tag: u64) -> bool {\n");
            } else if i == 9 {
                diff.push_str("-pub fn throttle_limit(cap: usize) -> usize {\n");
                diff.push_str(
                    "+pub fn throttle_limit_burst(cap: usize, burst: usize) -> usize {\n",
                );
            } else {
                diff.push_str(&format!("+    let unrelated_step_{i} = {i};\n"));
            }
        }

        // Tight budget (600 tokens): 12 verbose 6-line headers exceed 35% of budget.
        let tight = prune_payload_with_query(
            &diff,
            "verify_digest_v2 throttle_limit_burst",
            600,
            Some("tb_test"),
        );
        assert!(tight.compacted_text.contains("Files changed (12):"));
        assert!(tight.compacted_text.contains("pub fn verify_digest_v2("));
        assert!(tight
            .compacted_text
            .contains("pub fn throttle_limit_burst("));
        assert!(tight
            .compacted_text
            .contains("diff --git a/crates/svc_3/src/module_3/handler_3.rs"));
        assert!(tight
            .compacted_text
            .contains("--- a/crates/svc_3/src/module_3/handler_3.rs"));
        assert!(tight
            .compacted_text
            .contains("+++ b/crates/svc_3/src/module_3/handler_3.rs"));
        assert!(tight
            .compacted_text
            .contains("diff --git a/crates/svc_9/src/module_9/handler_9.rs"));
        assert!(
            !tight
                .compacted_text
                .contains("+++ b/crates/svc_0/src/module_0/handler_0.rs"),
            "unmatched file header should fold under tight budget:\n{}",
            tight.compacted_text
        );
        assert!(tight.compacted_text.len() <= diff.len());

        // Headroom budget (4000 tokens): all 12 file headers survive identically.
        let roomy = prune_payload_with_query(
            &diff,
            "verify_digest_v2 throttle_limit_burst",
            4000,
            Some("rm_test"),
        );
        for i in 0..12 {
            assert!(
                roomy.compacted_text.contains(&format!(
                    "diff --git a/crates/svc_{i}/src/module_{i}/handler_{i}.rs"
                )),
                "roomy budget dropped header for file {i}"
            );
        }
        assert!(roomy.compacted_text.len() <= diff.len());

        // Small unified diff already fitting within explicit budget must not drop lines.
        let small_diff = "--- a/src/util.py\n+++ b/src/util.py\n@@ -1,6 +1,7 @@\n def parse(x):\n-    return x\n+    while len(x) > 1:\n+        x = x[1:]\n+    return x\n";
        let kept = prune_payload_with_query(small_diff, "parse", 700, Some("sm_test"));
        assert_eq!(kept.compacted_text, small_diff);
    }
}
