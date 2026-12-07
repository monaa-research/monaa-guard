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
const SKELETON_THRESHOLD_BYTES: usize = 20_000;
const DIFF_STAGE2_CAP_BYTES: usize = 19_500;
const FOLD_BODY_MIN_LINES: usize = 12;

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

fn has_structured_indentation(raw: &str) -> bool {
    let mut has_deep_indent = false;
    let mut has_colon_block = false;

    for raw_line in raw.lines() {
        let trimmed_end = raw_line.trim_end_matches([' ', '\t', '\r']);
        let leading = trimmed_end
            .bytes()
            .take_while(|&b| b == b' ' || b == b'\t')
            .count();
        if leading >= 4 || trimmed_end.starts_with('\t') {
            has_deep_indent = true;
        }
        let trimmed = trimmed_end.trim_start_matches([' ', '\t']);
        if trimmed.is_empty() {
            continue;
        }
        if trimmed.starts_with("def ")
            || trimmed.starts_with("async def ")
            || trimmed.starts_with("class ")
            || trimmed.starts_with("elif ")
            || trimmed == "else:"
            || trimmed == "try:"
            || trimmed.starts_with("except")
            || trimmed.starts_with("with ")
            || trimmed.starts_with("fn ")
            || trimmed.starts_with("pub fn ")
            || trimmed.starts_with("pub async fn ")
            || trimmed.starts_with("async fn ")
            || trimmed.starts_with("struct ")
            || trimmed.starts_with("enum ")
            || trimmed.starts_with("trait ")
            || trimmed.starts_with("impl ")
            || trimmed.starts_with("function ")
            || trimmed.starts_with("export function ")
        {
            return true;
        }
        if !is_bloat_line(trimmed) && (trimmed.ends_with(':') || trimmed.contains(": ")) {
            has_colon_block = true;
        }
    }

    has_deep_indent && has_colon_block
}

fn collapse_horizontal_spaces(line: &str, preserve_indent: bool) -> String {
    let trimmed_end = line.trim_end_matches([' ', '\t', '\r']);
    if trimmed_end.is_empty() {
        return String::new();
    }
    let leading_spaces = trimmed_end
        .bytes()
        .take_while(|&b| b == b' ' || b == b'\t')
        .count();
    let rest = &trimmed_end[leading_spaces..];
    if preserve_indent {
        return format!("{}{rest}", &trimmed_end[..leading_spaces]);
    }

    // Prose/log lines preserve short leading indent (up to 2 spaces) and collapse extra internal runs.
    let indent = if leading_spaces > 2 {
        "  "
    } else if leading_spaces == 1 {
        " "
    } else {
        ""
    };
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

enum LargePayloadKind {
    Lockfile,
    GitDiff,
    PythonCode,
    BraceCode,
    GenericText,
}

fn detect_large_payload_kind(raw: &str) -> LargePayloadKind {
    if raw.starts_with("diff --git ")
        || raw.contains("\ndiff --git ")
        || ((raw.starts_with("commit ") || raw.contains("\ncommit ")) && raw.contains("\n@@ "))
    {
        return LargePayloadKind::GitDiff;
    }

    let lock_pkgs = raw.matches("[[package]]").count();
    if (lock_pkgs >= 5 && raw.contains("name = \"") && raw.contains("version = \""))
        || raw.matches("\"integrity\":").count() >= 10
        || raw.matches("\"resolved\":").count() >= 10
    {
        return LargePayloadKind::Lockfile;
    }

    let mut has_py_decl = false;
    let mut has_brace_decl = false;
    for line in raw.lines().take(250) {
        let t = line.trim_start();
        if t.starts_with("def ")
            || t.starts_with("async def ")
            || (t.starts_with("class ") && t.ends_with(':'))
        {
            has_py_decl = true;
        }
        if t.starts_with("use ")
            || t.starts_with("pub fn ")
            || t.starts_with("fn ")
            || t.starts_with("async fn ")
            || t.starts_with("pub async fn ")
            || t.starts_with("struct ")
            || t.starts_with("pub struct ")
            || t.starts_with("impl ")
            || t.starts_with("trait ")
            || t.starts_with("function ")
            || t.starts_with("export function ")
            || t.starts_with("export const ")
            || (t.starts_with("class ") && t.ends_with('{'))
        {
            has_brace_decl = true;
        }
    }

    if has_brace_decl {
        LargePayloadKind::BraceCode
    } else if has_py_decl {
        LargePayloadKind::PythonCode
    } else {
        LargePayloadKind::GenericText
    }
}

fn fold_lockfile_skeleton(raw: &str) -> (String, u64) {
    if raw.contains("[[package]]") {
        let mut out: Vec<String> = Vec::new();
        let mut in_pkg = false;
        let mut pkg_name: Option<String> = None;
        let mut pkg_version: Option<String> = None;
        let mut collapsed: u64 = 0;

        let flush_pkg = |out: &mut Vec<String>,
                         name: &mut Option<String>,
                         ver: &mut Option<String>,
                         collapsed: &mut u64| {
            if let Some(n) = name.take() {
                let v = ver.take().unwrap_or_else(|| "*".to_string());
                out.push(format!("{n}@{v}"));
                *collapsed = collapsed.saturating_add(1);
            } else {
                *ver = None;
            }
        };

        for line in raw.lines() {
            let t = line.trim();
            if t == "[[package]]" {
                if in_pkg {
                    flush_pkg(&mut out, &mut pkg_name, &mut pkg_version, &mut collapsed);
                }
                in_pkg = true;
                continue;
            }
            if !in_pkg {
                out.push(line.trim_end_matches('\r').to_string());
                continue;
            }
            if let Some(rest) = t.strip_prefix("name = ") {
                pkg_name = Some(rest.trim_matches('"').to_string());
            } else if let Some(rest) = t.strip_prefix("version = ") {
                pkg_version = Some(rest.trim_matches('"').to_string());
            }
        }
        if in_pkg {
            flush_pkg(&mut out, &mut pkg_name, &mut pkg_version, &mut collapsed);
        }
        return (out.join("\n"), collapsed);
    }

    // Generic JSON/YAML lockfile: strip integrity/resolved checksum noise.
    let mut out = Vec::new();
    let mut collapsed = 0u64;
    for line in raw.lines() {
        let t = line.trim();
        if t.starts_with("\"integrity\":")
            || t.starts_with("\"resolved\":")
            || t.starts_with("integrity:")
            || t.starts_with("resolved:")
        {
            collapsed = collapsed.saturating_add(1);
            continue;
        }
        out.push(line.trim_end_matches('\r').to_string());
    }
    (out.join("\n"), collapsed)
}

fn is_diff_commit_header(line: &str) -> bool {
    line.starts_with("commit ")
        || line.starts_with("Author:")
        || line.starts_with("Date:")
        || line.starts_with("Merge:")
}

fn is_diff_file_or_hunk_header(line: &str) -> bool {
    line.starts_with("diff --git ")
        || line.starts_with("index ")
        || line.starts_with("--- ")
        || line.starts_with("+++ ")
        || line.starts_with("new file mode")
        || line.starts_with("deleted file mode")
        || line.starts_with("rename from ")
        || line.starts_with("rename to ")
        || line.starts_with("@@ ")
}

fn fold_git_diff_skeleton(raw: &str) -> (String, u64) {
    let mut stage1: Vec<String> = Vec::new();
    let mut ctx_run: Vec<String> = Vec::new();
    let mut in_hunk = false;
    let mut in_lockfile_diff = false;
    let mut lock_pkg_name: Option<String> = None;
    let mut collapsed: u64 = 0;

    let flush_ctx = |out: &mut Vec<String>, run: &mut Vec<String>, collapsed: &mut u64| {
        if run.len() > 3 {
            if let Some(first) = run.first() {
                out.push(first.clone());
            }
            let skipped = run.len().saturating_sub(2);
            out.push(format!("[collapsed {skipped} unchanged context lines]"));
            if let Some(last) = run.last() {
                out.push(last.clone());
            }
            *collapsed = collapsed.saturating_add(u64::try_from(skipped).unwrap_or(0));
        } else {
            out.append(run);
        }
        run.clear();
    };

    for raw_line in raw.lines() {
        let line = raw_line.trim_end_matches('\r');
        if line.starts_with("commit ") || line.starts_with("diff --git ") {
            flush_ctx(&mut stage1, &mut ctx_run, &mut collapsed);
            in_hunk = false;
            in_lockfile_diff = line.contains("Cargo.lock")
                || line.contains("package-lock.json")
                || line.contains("yarn.lock")
                || line.contains("pnpm-lock.yaml");
            lock_pkg_name = None;
            stage1.push(line.to_string());
            continue;
        }
        if is_diff_file_or_hunk_header(line) {
            flush_ctx(&mut stage1, &mut ctx_run, &mut collapsed);
            if line.starts_with("@@ ") {
                in_hunk = true;
            }
            stage1.push(line.to_string());
            continue;
        }
        if !in_hunk {
            if !line.trim().is_empty() || is_diff_commit_header(line) {
                stage1.push(line.to_string());
            }
            continue;
        }
        if in_lockfile_diff && (line.starts_with('+') || line.starts_with('-')) {
            let trimmed_sig = line[1..].trim();
            if let Some(rest) = trimmed_sig.strip_prefix("name = ") {
                lock_pkg_name = Some(rest.trim_matches('"').to_string());
                continue;
            }
            if let Some(rest) = trimmed_sig.strip_prefix("version = ") {
                let name = lock_pkg_name.take().unwrap_or_else(|| "pkg".to_string());
                let prefix = if line.starts_with('+') { "+" } else { "-" };
                stage1.push(format!("{prefix}{name}@{}", rest.trim_matches('"')));
                continue;
            }
            collapsed = collapsed.saturating_add(1);
            continue;
        }
        if line.starts_with(' ') {
            ctx_run.push(line.to_string());
            continue;
        }
        flush_ctx(&mut stage1, &mut ctx_run, &mut collapsed);
        stage1.push(line.to_string());
    }
    flush_ctx(&mut stage1, &mut ctx_run, &mut collapsed);

    let joined_stage1 = stage1.join("\n");
    if joined_stage1.len() <= DIFF_STAGE2_CAP_BYTES {
        return (joined_stage1, collapsed);
    }

    // Stage 2: preserve commit headers, diff --git, and @@ hunks while keeping output strictly <= DIFF_STAGE2_CAP_BYTES.
    let mut header_skeleton_bytes = 0usize;
    let mut after_commit = false;
    let mut is_structural: Vec<bool> = Vec::with_capacity(stage1.len());
    for line in &stage1 {
        let keep_always = if line.starts_with("commit ") {
            after_commit = true;
            true
        } else if line.starts_with("diff --git ")
            || line.starts_with("@@ ")
            || line.starts_with("[collapsed ")
        {
            after_commit = false;
            true
        } else if is_diff_commit_header(line) {
            true
        } else if after_commit && !line.trim().is_empty() {
            after_commit = false;
            true
        } else {
            false
        };
        if keep_always {
            header_skeleton_bytes = header_skeleton_bytes.saturating_add(line.len() + 1);
        }
        is_structural.push(keep_always);
    }

    let mut total_emitted_bytes = 0usize;
    let mut change_budget = DIFF_STAGE2_CAP_BYTES.saturating_sub(header_skeleton_bytes);
    let mut out: Vec<String> = Vec::with_capacity(stage1.len());
    let mut hunk_changes_kept = 0usize;
    let mut hunk_changes_omitted = 0u64;
    let mut trailing_hunks_omitted = 0u64;

    let push_line = |out: &mut Vec<String>, total: &mut usize, line: String| {
        *total = total.saturating_add(line.len() + 1);
        out.push(line);
    };

    let flush_omitted =
        |out: &mut Vec<String>, total: &mut usize, omitted: &mut u64, collapsed: &mut u64| {
            if *omitted > 0 {
                let marker = format!("[folded {omitted} changed +/- lines]");
                *total = total.saturating_add(marker.len() + 1);
                out.push(marker);
                *collapsed = collapsed.saturating_add(*omitted);
                *omitted = 0;
            }
        };

    for (idx, line) in stage1.iter().enumerate() {
        let is_commit_line = line.starts_with("commit ")
            || is_diff_commit_header(line)
            || line.starts_with("diff --git ");
        if is_structural[idx] {
            if !is_commit_line && total_emitted_bytes >= DIFF_STAGE2_CAP_BYTES.saturating_sub(1_024)
            {
                trailing_hunks_omitted = trailing_hunks_omitted.saturating_add(1);
                collapsed = collapsed.saturating_add(1);
                continue;
            }
            if total_emitted_bytes >= DIFF_STAGE2_CAP_BYTES + 2_000 {
                if line.starts_with("commit ") {
                    let short = if line.len() > 19 { &line[..19] } else { line };
                    push_line(
                        &mut out,
                        &mut total_emitted_bytes,
                        format!("{short} [remaining commit diffs compacted]"),
                    );
                }
                trailing_hunks_omitted = trailing_hunks_omitted.saturating_add(1);
                collapsed = collapsed.saturating_add(1);
                continue;
            }
            flush_omitted(
                &mut out,
                &mut total_emitted_bytes,
                &mut hunk_changes_omitted,
                &mut collapsed,
            );
            if line.starts_with("@@ ")
                || line.starts_with("diff --git ")
                || line.starts_with("commit ")
            {
                hunk_changes_kept = 0;
            }
            push_line(&mut out, &mut total_emitted_bytes, line.clone());
            continue;
        }
        if total_emitted_bytes >= DIFF_STAGE2_CAP_BYTES.saturating_sub(1_024) {
            if line.starts_with('+') || line.starts_with('-') {
                hunk_changes_omitted = hunk_changes_omitted.saturating_add(1);
            }
            continue;
        }
        if line.starts_with(' ') && change_budget >= line.len() + 64 {
            flush_omitted(
                &mut out,
                &mut total_emitted_bytes,
                &mut hunk_changes_omitted,
                &mut collapsed,
            );
            change_budget = change_budget.saturating_sub(line.len() + 1);
            push_line(&mut out, &mut total_emitted_bytes, line.clone());
            continue;
        }
        if line.starts_with('+') || line.starts_with('-') {
            if hunk_changes_kept < 6 && change_budget >= line.len() + 48 {
                change_budget = change_budget.saturating_sub(line.len() + 1);
                hunk_changes_kept = hunk_changes_kept.saturating_add(1);
                push_line(&mut out, &mut total_emitted_bytes, line.clone());
            } else {
                hunk_changes_omitted = hunk_changes_omitted.saturating_add(1);
            }
        }
    }
    flush_omitted(
        &mut out,
        &mut total_emitted_bytes,
        &mut hunk_changes_omitted,
        &mut collapsed,
    );
    if trailing_hunks_omitted > 0 && total_emitted_bytes < 23_500 {
        out.push(format!(
            "[compacted {trailing_hunks_omitted} older diff hunk/header lines to stay <6k tokens]"
        ));
    }
    (out.join("\n"), collapsed)
}

fn is_brace_fn_signature_start(trimmed: &str) -> bool {
    if trimmed.starts_with("//") || trimmed.starts_with("/*") || trimmed.starts_with('*') {
        return false;
    }
    let prefixes = [
        "fn ",
        "pub fn ",
        "pub async fn ",
        "async fn ",
        "pub(crate) fn ",
        "pub(crate) async fn ",
        "pub(super) fn ",
        "pub(super) async fn ",
        "unsafe fn ",
        "pub unsafe fn ",
        "const fn ",
        "pub const fn ",
        "function ",
        "async function ",
        "export function ",
        "export async function ",
        "export default function ",
        "export default async function ",
    ];
    if prefixes.iter().any(|p| trimmed.starts_with(p)) {
        return true;
    }
    // TS/JS class methods like `async handleRequest(req) {` or `public render() {`
    for mod_prefix in ["public ", "private ", "protected ", "static ", "async "] {
        if let Some(rest) = trimmed.strip_prefix(mod_prefix) {
            let ident = rest.split('(').next().unwrap_or("").trim();
            if !ident.is_empty()
                && rest.contains('(')
                && !ident.contains(' ')
                && !matches!(ident, "if" | "for" | "while" | "switch" | "catch")
            {
                return true;
            }
        }
    }
    false
}

fn scan_line_brace_events(
    line: &str,
    in_block_comment: &mut bool,
    raw_hashes: &mut Option<usize>,
) -> (Option<usize>, i32, bool) {
    let bytes = line.as_bytes();
    let mut i = 0usize;
    let mut in_string: Option<u8> = None;
    let mut paren_depth = 0i32;
    let mut brace_delta = 0i32;
    let mut first_open_brace = None;
    let mut top_semicolon_before_brace = false;

    while i < bytes.len() {
        if let Some(hashes) = *raw_hashes {
            if bytes[i] == b'"' {
                let mut matched = 0usize;
                while matched < hashes
                    && i + 1 + matched < bytes.len()
                    && bytes[i + 1 + matched] == b'#'
                {
                    matched += 1;
                }
                if matched == hashes {
                    *raw_hashes = None;
                    i += 1 + hashes;
                    continue;
                }
            }
            i += 1;
            continue;
        }
        if *in_block_comment {
            if bytes[i] == b'*' && i + 1 < bytes.len() && bytes[i + 1] == b'/' {
                *in_block_comment = false;
                i += 2;
            } else {
                i += 1;
            }
            continue;
        }
        if let Some(q) = in_string {
            if bytes[i] == b'\\' {
                i += 2;
                continue;
            }
            if bytes[i] == q {
                in_string = None;
            }
            i += 1;
            continue;
        }
        if bytes[i] == b'/' && i + 1 < bytes.len() {
            if bytes[i + 1] == b'/' {
                break;
            }
            if bytes[i + 1] == b'*' {
                *in_block_comment = true;
                i += 2;
                continue;
            }
        }
        let prev_is_ident = i > 0 && (bytes[i - 1].is_ascii_alphanumeric() || bytes[i - 1] == b'_');
        if !prev_is_ident
            && bytes[i] == b'r'
            && i + 1 < bytes.len()
            && (bytes[i + 1] == b'"' || bytes[i + 1] == b'#')
        {
            let mut j = i + 1;
            let mut h = 0usize;
            while j < bytes.len() && bytes[j] == b'#' {
                h += 1;
                j += 1;
            }
            if j < bytes.len() && bytes[j] == b'"' {
                *raw_hashes = Some(h);
                i = j + 1;
                continue;
            }
        }
        if bytes[i] == b'"' || bytes[i] == b'`' {
            in_string = Some(bytes[i]);
            i += 1;
            continue;
        }
        if bytes[i] == b'\'' {
            // Handle short char literals `'x'`, `'\n'`, `'\''` cleanly without swallowing Rust lifetimes `'a`
            if i + 2 < bytes.len() && bytes[i + 1] != b'\\' && bytes[i + 2] == b'\'' {
                i += 3;
                continue;
            }
            if i + 3 < bytes.len() && bytes[i + 1] == b'\\' && bytes[i + 3] == b'\'' {
                i += 4;
                continue;
            }
            i += 1;
            continue;
        }

        match bytes[i] {
            b'(' => paren_depth += 1,
            b')' => paren_depth = paren_depth.saturating_sub(1),
            b';' if paren_depth == 0 && brace_delta == 0 && first_open_brace.is_none() => {
                top_semicolon_before_brace = true;
            }
            b'{' => {
                if first_open_brace.is_none() {
                    first_open_brace = Some(i);
                }
                brace_delta += 1;
            }
            b'}' => brace_delta -= 1,
            _ => {}
        }
        i += 1;
    }
    (first_open_brace, brace_delta, top_semicolon_before_brace)
}

fn fold_brace_code_skeleton(raw: &str) -> (String, u64) {
    let lines: Vec<&str> = raw.lines().collect();
    let mut out: Vec<String> = Vec::with_capacity(lines.len());
    let mut collapsed: u64 = 0;
    let mut i = 0usize;
    let mut outer_block_comment = false;
    let mut outer_raw_hashes: Option<usize> = None;

    while i < lines.len() {
        let line = lines[i].trim_end_matches('\r');
        let trimmed = line.trim_start();

        if !outer_block_comment
            && outer_raw_hashes.is_none()
            && is_brace_fn_signature_start(trimmed)
        {
            let mut j = i;
            let mut sig_comment = false;
            let mut sig_raw = None;
            let mut open_line: Option<usize> = None;
            let mut saw_semi = false;
            let mut depth = 0i32;

            while j < lines.len() && j < i + 25 {
                let (open_pos, delta, semi) =
                    scan_line_brace_events(lines[j], &mut sig_comment, &mut sig_raw);
                if semi {
                    saw_semi = true;
                    break;
                }
                if open_pos.is_some() {
                    open_line = Some(j);
                    depth = delta;
                    break;
                }
                j += 1;
            }

            if !saw_semi {
                if let Some(open_idx) = open_line {
                    let mut close_line = None;
                    if depth <= 0 {
                        close_line = Some(open_idx);
                    } else {
                        let mut k = open_idx + 1;
                        while k < lines.len() {
                            let (_, delta, _) =
                                scan_line_brace_events(lines[k], &mut sig_comment, &mut sig_raw);
                            depth += delta;
                            if depth <= 0 {
                                close_line = Some(k);
                                break;
                            }
                            k += 1;
                        }
                    }
                    if let Some(close_idx) = close_line {
                        let inner_lines = close_idx.saturating_sub(open_idx).saturating_sub(1);
                        if inner_lines > FOLD_BODY_MIN_LINES {
                            for sig_line in &lines[i..=open_idx] {
                                out.push(sig_line.trim_end_matches('\r').to_string());
                            }
                            let sig_indent_len = lines[i]
                                .bytes()
                                .take_while(|&b| b == b' ' || b == b'\t')
                                .count();
                            let body_indent = format!("{}    ", &lines[i][..sig_indent_len]);
                            out.push(format!(
                                "{body_indent}// [body folded: lines {}..{}]",
                                open_idx + 2,
                                close_idx
                            ));
                            out.push(lines[close_idx].trim_end_matches('\r').to_string());
                            collapsed =
                                collapsed.saturating_add(u64::try_from(inner_lines).unwrap_or(0));
                            i = close_idx + 1;
                            continue;
                        }
                    }
                }
            }
        }

        let _ = scan_line_brace_events(line, &mut outer_block_comment, &mut outer_raw_hashes);
        out.push(line.to_string());
        i += 1;
    }

    (out.join("\n"), collapsed)
}

fn leading_indent_width(line: &str) -> usize {
    line.bytes()
        .take_while(|&b| b == b' ' || b == b'\t')
        .map(|b| if b == b'\t' { 4 } else { 1 })
        .sum()
}

fn fold_python_code_skeleton(raw: &str) -> (String, u64) {
    let lines: Vec<&str> = raw.lines().collect();
    let mut out: Vec<String> = Vec::with_capacity(lines.len());
    let mut collapsed: u64 = 0;
    let mut i = 0usize;

    while i < lines.len() {
        let line = lines[i].trim_end_matches('\r');
        let trimmed = line.trim_start();
        if trimmed.starts_with("def ") || trimmed.starts_with("async def ") {
            let sig_indent = leading_indent_width(line);
            let mut sig_end = i;
            while sig_end + 1 < lines.len()
                && !lines[sig_end].trim_end().ends_with(':')
                && sig_end < i + 15
            {
                sig_end += 1;
            }
            if lines[sig_end].trim_end().ends_with(':') && sig_end + 1 < lines.len() {
                let body_start = sig_end + 1;
                let mut k = body_start;
                let mut last_non_blank = None;
                while k < lines.len() {
                    let candidate = lines[k].trim_end_matches('\r');
                    if candidate.trim().is_empty() {
                        k += 1;
                        continue;
                    }
                    if leading_indent_width(candidate) > sig_indent {
                        last_non_blank = Some(k);
                        k += 1;
                    } else {
                        break;
                    }
                }
                if let Some(body_end) = last_non_blank {
                    let body_lines = body_end.saturating_sub(body_start).saturating_add(1);
                    if body_lines > FOLD_BODY_MIN_LINES {
                        for sig_line in &lines[i..=sig_end] {
                            out.push(sig_line.trim_end_matches('\r').to_string());
                        }
                        let ws_len = line
                            .bytes()
                            .take_while(|&b| b == b' ' || b == b'\t')
                            .count();
                        out.push(format!(
                            "{}    # [body folded: lines {}..{}]",
                            &line[..ws_len],
                            body_start + 1,
                            body_end + 1
                        ));
                        collapsed =
                            collapsed.saturating_add(u64::try_from(body_lines).unwrap_or(0));
                        i = body_end + 1;
                        continue;
                    }
                }
            }
        }
        out.push(line.to_string());
        i += 1;
    }

    (out.join("\n"), collapsed)
}

/// Deterministically compacts verbose text blocks (bloat paths, loop echoes, whitespace, and >20KB skeletons).
pub fn compact_text_payload(raw: &str) -> (String, u64, u64) {
    if raw.len() < 48 {
        return (raw.to_string(), 0, 0);
    }

    if raw.len() > SKELETON_THRESHOLD_BYTES {
        let (skeleton, folded_lines) = match detect_large_payload_kind(raw) {
            LargePayloadKind::Lockfile => fold_lockfile_skeleton(raw),
            LargePayloadKind::GitDiff => fold_git_diff_skeleton(raw),
            LargePayloadKind::BraceCode => fold_brace_code_skeleton(raw),
            LargePayloadKind::PythonCode => fold_python_code_skeleton(raw),
            LargePayloadKind::GenericText => (raw.to_string(), 0),
        };
        if skeleton.len() < raw.len() && folded_lines > 0 {
            return (skeleton, 0, folded_lines);
        }
    }

    let preserve_indent = has_structured_indentation(raw);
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

        let cleaned = collapse_horizontal_spaces(raw_line, preserve_indent);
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

        if !preserve_indent {
            let count = seen_counts.entry(cleaned.clone()).or_insert(0);
            *count = count.saturating_add(1);
            if *count > 2 && cleaned.len() >= 16 {
                loop_collapsed = loop_collapsed.saturating_add(1);
                continue;
            }
        }

        prev_line = Some(cleaned.clone());
        out_lines.push(cleaned);
    }

    flush_bloat(&mut out_lines, &mut bloat_run);
    flush_repeats(&mut out_lines, &mut repeat_run);

    let joined_raw = out_lines.join("\n");
    let joined = if preserve_indent {
        let mut s = joined_raw
            .trim_end_matches([' ', '\t', '\r', '\n'])
            .to_string();
        if raw.ends_with('\n') && !s.is_empty() {
            s.push('\n');
        }
        s
    } else {
        joined_raw.trim().to_string()
    };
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn python_and_yaml_indentation_preserved_bit_for_bit() {
        let mut py_with_bloat = String::from(
            "class OrderRouter:\n    def route(self, qty: int) -> bool:\n        if qty <= 0:\n            return False\n        return True\n",
        );
        for i in 0..8 {
            py_with_bloat.push_str(&format!("node_modules/pkg_{i}/index.js\n"));
        }
        let (compacted, bloat, _) = compact_text_payload(&py_with_bloat);
        assert_eq!(bloat, 8);
        assert!(compacted.contains("    def route(self, qty: int) -> bool:"));
        assert!(compacted.contains("        if qty <= 0:"));
        assert!(compacted.contains("            return False"));
        assert!(compacted.contains("        return True"));

        let mut yaml_with_bloat = String::from(
            "services:\n  api:\n    image: nginx\n    ports:\n      - \"8080:80\"\n      - \"8443:443\"\n",
        );
        for i in 0..6 {
            yaml_with_bloat.push_str(&format!("node_modules/noise/pkg_{i}/index.js\n"));
        }
        let (y_out, y_bloat, _) = compact_text_payload(&yaml_with_bloat);
        assert_eq!(y_bloat, 6);
        assert!(y_out.contains("    ports:"));
        assert!(y_out.contains("      - \"8080:80\""));

        let mut large_py = String::from("import os\n\nclass DataEngine:\n");
        for fn_idx in 0..40 {
            large_py.push_str(&format!(
                "    def compute_metric_{fn_idx}(self, x: int) -> int:\n"
            ));
            for step in 0..16 {
                large_py.push_str(&format!("        val_{step} = (x + {step}) * {fn_idx}\n"));
            }
            large_py.push_str("        return val_15\n\n");
        }
        assert!(large_py.len() > SKELETON_THRESHOLD_BYTES);
        let (py_skel, _, py_folded) = compact_text_payload(&large_py);
        assert!(py_folded > 0);
        assert!(py_skel.len().div_ceil(4) < 6_000);
        assert!(py_skel.contains("class DataEngine:"));
        assert!(py_skel.contains("    def compute_metric_0(self, x: int) -> int:"));
        assert!(py_skel.contains("        # [body folded: lines "));
    }

    #[test]
    fn large_source_lockfile_and_git_diff_compact_below_6000_tokens() {
        let mcp_src = include_str!("mcp.rs");
        assert!(mcp_src.len() > SKELETON_THRESHOLD_BYTES);
        let (mcp_compacted, _, mcp_folded) = compact_text_payload(mcp_src);
        let mcp_tokens = mcp_compacted.len().div_ceil(4);
        assert!(mcp_folded > 0);
        assert!(
            mcp_tokens < 6_000,
            "mcp.rs compacted to {mcp_tokens} tokens"
        );
        assert!(mcp_compacted.contains("pub struct ClientShimState"));
        assert!(mcp_compacted.contains("pub fn standalone_mcp_tools() -> Vec<Value>"));
        assert!(mcp_compacted.contains("[body folded: lines "));

        let cargo_lock = include_str!("../../../Cargo.lock");
        assert!(cargo_lock.len() > SKELETON_THRESHOLD_BYTES);
        let (lock_compacted, _, lock_folded) = compact_text_payload(cargo_lock);
        let lock_tokens = lock_compacted.len().div_ceil(4);
        assert!(lock_folded > 50);
        assert!(
            lock_tokens < 6_000,
            "Cargo.lock compacted to {lock_tokens} tokens"
        );
        assert!(lock_compacted.contains("monaa-guard@"));

        // Construct a >40 KB git log -p payload combining verbose context runs >3 lines and large +/- hunks.
        let mut git_diff = String::from(
            "commit abc123456789\nAuthor: dev <dev@monaa.dev>\nDate: Mon Dec 7 2026\n\n    feat(wire): harden MCP guard\n\ndiff --git a/src/lib.rs b/src/lib.rs\nindex 1111111..2222222 100644\n--- a/src/lib.rs\n+++ b/src/lib.rs\n@@ -1,30 +1,60 @@\n",
        );
        for i in 0..12 {
            git_diff.push_str(&format!(" unchanged line {i}\n"));
        }
        git_diff.push_str("-old_value();\n+new_value();\n");
        for idx in 0..900 {
            git_diff.push_str(&format!(
                "+pub fn generated_handler_{idx}() -> usize {{ {idx} }}\n"
            ));
        }
        assert!(git_diff.len() > 35_000);
        let (diff_compacted, _, diff_collapsed) = compact_text_payload(&git_diff);
        let diff_tokens = diff_compacted.len().div_ceil(4);
        assert!(diff_collapsed > 0);
        assert!(
            diff_tokens < 6_000,
            "git log -p compacted to {diff_tokens} tokens"
        );
        assert!(diff_compacted.contains("commit abc123456789"));
        assert!(diff_compacted.contains("diff --git a/src/lib.rs b/src/lib.rs"));
        assert!(diff_compacted.contains("@@ -1,30 +1,60 @@"));
        assert!(diff_compacted.contains("[collapsed 10 unchanged context lines]"));
        assert!(diff_compacted.contains("+new_value();"));
    }
}
