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
const DIFF_SKELETON_MIN_BYTES: usize = 512;
const STRUCTURED_BLOB_THRESHOLD_BYTES: usize = 8_000;
const MINIFIED_LINE_THRESHOLD_BYTES: usize = 2_000;
const JSON_ARRAY_FOLD_THRESHOLD: usize = 10;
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
    #[serde(default)]
    pub preserved_anchors_count: u64,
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
    let build_progress_hits = raw
        .lines()
        .take(250)
        .filter(|l| is_build_progress_boilerplate_line(l.trim_start()))
        .count();
    if build_progress_hits >= 3 {
        return LargePayloadKind::GenericText;
    }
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

fn floor_utf8_boundary(s: &str, max_byte: usize) -> usize {
    let mut end = s.len().min(max_byte);
    while end > 0 && !s.is_char_boundary(end) {
        end -= 1;
    }
    end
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
        || line.starts_with("old mode ")
        || line.starts_with("new mode ")
        || line.starts_with("similarity index ")
        || line.starts_with("dissimilarity index ")
        || line.starts_with("rename from ")
        || line.starts_with("rename to ")
        || line.starts_with("copy from ")
        || line.starts_with("copy to ")
        || line.starts_with("Binary files ")
        || line.starts_with("@@ ")
}

/// Returns `true` for mandatory unified-diff file header lines that must never be evicted.
pub(crate) fn is_diff_mandatory_header(line: &str) -> bool {
    line.starts_with("diff --git ")
        || line.starts_with("--- a/")
        || line == "--- /dev/null"
        || line.starts_with("+++ b/")
        || line == "+++ /dev/null"
        || line.starts_with("rename from ")
        || line.starts_with("rename to ")
        || line.starts_with("copy from ")
        || line.starts_with("copy to ")
        || line.starts_with("new file mode")
        || line.starts_with("deleted file mode")
        || line.starts_with("old mode ")
        || line.starts_with("new mode ")
        || line.starts_with("similarity index ")
        || line.starts_with("dissimilarity index ")
        || line.starts_with("Binary files ")
}

/// Detects whether `raw` is a unified diff (`git diff`, `git log -p`, or `diff -u`).
pub(crate) fn is_unified_diff(raw: &str) -> bool {
    if raw.starts_with("diff --git ") || raw.contains("\ndiff --git ") {
        return true;
    }
    let has_old = raw.starts_with("--- ") || raw.contains("\n--- ");
    let has_new = raw.starts_with("+++ ") || raw.contains("\n+++ ");
    let has_hunk = raw.starts_with("@@ ") || raw.contains("\n@@ ");
    if has_old && has_new && has_hunk {
        return true;
    }
    (raw.starts_with("commit ") || raw.contains("\ncommit ")) && has_hunk
}

#[derive(Debug, Clone)]
pub(crate) struct DiffHunk {
    pub header_idx: usize,
    pub body_indices: Vec<usize>,
}

#[derive(Debug, Clone)]
pub(crate) struct DiffFileSection {
    pub header_indices: Vec<usize>,
    pub path: String,
    pub is_lockfile: bool,
    pub hunks: Vec<DiffHunk>,
}

#[derive(Debug, Clone)]
pub(crate) struct ParsedDiff<'a> {
    pub lines: Vec<&'a str>,
    pub preamble_indices: Vec<usize>,
    pub files: Vec<DiffFileSection>,
    pub manifest_paths: Vec<String>,
}

fn unquote_diff_path(raw: &str) -> &str {
    let trimmed = raw.trim();
    trimmed
        .strip_prefix('"')
        .and_then(|s| s.strip_suffix('"'))
        .unwrap_or(trimmed)
}

fn parse_diff_git_b_path(line: &str) -> Option<String> {
    let rest = line.strip_prefix("diff --git ")?.trim();
    if rest.starts_with('"') {
        // Quoted paths: `"a/foo bar" "b/foo bar"`
        let (_, rhs) = rest.rsplit_once("\" \"")?;
        let cleaned = unquote_diff_path(rhs.trim_start_matches('"'));
        return Some(cleaned.strip_prefix("b/").unwrap_or(cleaned).to_string());
    }
    if let Some(after_a) = rest.strip_prefix("a/") {
        if after_a.len() >= 3 && (after_a.len() - 3).is_multiple_of(2) {
            let mid = (after_a.len() - 3) / 2;
            if after_a.get(mid..mid + 3) == Some(" b/") && after_a[..mid] == after_a[mid + 3..] {
                return Some(after_a[mid + 3..].to_string());
            }
        }
        if let Some((_, rhs)) = after_a.rsplit_once(" b/") {
            return Some(rhs.to_string());
        }
    }
    rest.rsplit_once(" b/").map(|(_, rhs)| rhs.to_string())
}

fn extract_diff_file_path(lines: &[&str], header_indices: &[usize]) -> Option<String> {
    for &idx in header_indices {
        let l = lines[idx];
        if let Some(p) = l
            .strip_prefix("rename to ")
            .or_else(|| l.strip_prefix("copy to "))
        {
            let clean = unquote_diff_path(p);
            if !clean.is_empty() {
                return Some(clean.to_string());
            }
        }
    }
    for &idx in header_indices {
        let l = lines[idx];
        if let Some(rest) = l.strip_prefix("+++ ") {
            let clean = unquote_diff_path(rest.split('\t').next().unwrap_or(rest));
            if clean != "/dev/null" && !clean.is_empty() {
                return Some(clean.strip_prefix("b/").unwrap_or(clean).to_string());
            }
        }
    }
    for &idx in header_indices {
        let l = lines[idx];
        if let Some(rest) = l.strip_prefix("--- ") {
            let clean = unquote_diff_path(rest.split('\t').next().unwrap_or(rest));
            if clean != "/dev/null" && !clean.is_empty() {
                return Some(clean.strip_prefix("a/").unwrap_or(clean).to_string());
            }
        }
    }
    for &idx in header_indices {
        let l = lines[idx];
        if l.starts_with("diff --git ") {
            if let Some(p) = parse_diff_git_b_path(l) {
                return Some(p);
            }
        }
        if let Some(rest) = l.strip_prefix("Binary files ") {
            if let Some((_, rhs)) = rest.rsplit_once(" and ") {
                let target = rhs.strip_suffix(" differ").unwrap_or(rhs).trim();
                let clean = unquote_diff_path(target);
                if clean != "/dev/null" && !clean.is_empty() {
                    return Some(clean.strip_prefix("b/").unwrap_or(clean).to_string());
                }
            }
        }
    }
    None
}

fn is_lockfile_path(path: &str) -> bool {
    path.ends_with("Cargo.lock")
        || path.ends_with("package-lock.json")
        || path.ends_with("yarn.lock")
        || path.ends_with("pnpm-lock.yaml")
}

/// Parses unified diff text into preamble, per-file header sections, and `@@` hunks while retaining exact 0-based line indices.
pub(crate) fn parse_unified_diff(raw: &str) -> ParsedDiff<'_> {
    let lines: Vec<&str> = raw.lines().map(|l| l.trim_end_matches('\r')).collect();
    let has_diff_git = lines.iter().any(|l| l.starts_with("diff --git "));
    let mut preamble_indices = Vec::new();
    let mut files: Vec<DiffFileSection> = Vec::new();

    let mut cur_headers: Vec<usize> = Vec::new();
    let mut cur_hunks: Vec<DiffHunk> = Vec::new();
    let mut cur_hunk: Option<DiffHunk> = None;
    let mut in_file = false;
    let mut in_hunk = false;

    let flush_file = |cur_headers: &mut Vec<usize>,
                      cur_hunks: &mut Vec<DiffHunk>,
                      cur_hunk: &mut Option<DiffHunk>,
                      files: &mut Vec<DiffFileSection>,
                      lines: &[&str]| {
        if let Some(h) = cur_hunk.take() {
            cur_hunks.push(h);
        }
        if cur_headers.is_empty() && cur_hunks.is_empty() {
            return;
        }
        let path = extract_diff_file_path(lines, cur_headers).unwrap_or_default();
        let is_lock = is_lockfile_path(&path);
        files.push(DiffFileSection {
            header_indices: std::mem::take(cur_headers),
            path,
            is_lockfile: is_lock,
            hunks: std::mem::take(cur_hunks),
        });
    };

    for (idx, &line) in lines.iter().enumerate() {
        let starts_git_file = line.starts_with("diff --git ");
        let starts_plain_u_file = !has_diff_git
            && line.starts_with("--- ")
            && lines.get(idx + 1).is_some_and(|n| n.starts_with("+++ "));

        if starts_git_file || starts_plain_u_file {
            if in_file {
                flush_file(
                    &mut cur_headers,
                    &mut cur_hunks,
                    &mut cur_hunk,
                    &mut files,
                    &lines,
                );
            }
            in_file = true;
            in_hunk = false;
            cur_headers.push(idx);
            continue;
        }

        if !in_file {
            preamble_indices.push(idx);
            continue;
        }

        if line.starts_with("@@ ") {
            if let Some(h) = cur_hunk.take() {
                cur_hunks.push(h);
            }
            in_hunk = true;
            cur_hunk = Some(DiffHunk {
                header_idx: idx,
                body_indices: Vec::new(),
            });
            continue;
        }

        if !in_hunk {
            if line.starts_with("index ") {
                // Skip pure `index sha..sha` metadata lines to save tokens without losing paths or modes.
                continue;
            }
            if is_diff_mandatory_header(line)
                || line.starts_with("--- ")
                || line.starts_with("+++ ")
                || !line.trim().is_empty()
            {
                cur_headers.push(idx);
            }
            continue;
        }

        // Inside hunk body: keep mandatory headers if git concatenated a Binary/rename line without `diff --git`
        if line.starts_with("Binary files ") {
            cur_headers.push(idx);
            continue;
        }

        if let Some(ref mut h) = cur_hunk {
            h.body_indices.push(idx);
        }
    }

    if in_file {
        flush_file(
            &mut cur_headers,
            &mut cur_hunks,
            &mut cur_hunk,
            &mut files,
            &lines,
        );
    }

    let manifest_paths: Vec<String> = files
        .iter()
        .filter(|f| !f.path.is_empty())
        .map(|f| f.path.clone())
        .collect();

    ParsedDiff {
        lines,
        preamble_indices,
        files,
        manifest_paths,
    }
}

/// Formats the deterministic 1-line diff file manifest.
pub(crate) fn format_diff_manifest(paths: &[String]) -> Option<String> {
    if paths.is_empty() {
        return None;
    }
    Some(format!(
        "Files changed ({}): {}",
        paths.len(),
        paths.join(", ")
    ))
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum DiffCtxCollapseMode {
    RecoverableFoldedMarker,
    CollapsedSummaryMarker,
}

#[derive(Debug, Clone)]
enum DiffBodyEntry {
    OrigLine {
        idx: usize,
        text: String,
    },
    SyntheticMarker {
        text: String,
        start_idx: usize,
        end_idx: usize,
    },
}

fn preprocess_diff_hunk_body(
    diff: &ParsedDiff<'_>,
    file: &DiffFileSection,
    hunk: &DiffHunk,
    ctx_mode: DiffCtxCollapseMode,
) -> (Vec<DiffBodyEntry>, u64) {
    let mut entries: Vec<DiffBodyEntry> = Vec::new();
    let mut ctx_run: Vec<usize> = Vec::new();
    let mut build_buf: Vec<usize> = Vec::new();
    let mut bloat_span: Option<(usize, usize, u64)> = None;
    let mut lock_pkg_name: Option<String> = None;
    let mut collapsed: u64 = 0;

    let flush_ctx = |entries: &mut Vec<DiffBodyEntry>,
                     run: &mut Vec<usize>,
                     collapsed: &mut u64,
                     lines: &[&str]| {
        if run.is_empty() {
            return;
        }
        if run.len() > 3 {
            let first_idx = run[0];
            let last_idx = run[run.len() - 1];
            let skipped = run.len().saturating_sub(2);
            let start_idx = run[1];
            let end_idx = run[run.len() - 2];
            match ctx_mode {
                DiffCtxCollapseMode::CollapsedSummaryMarker => {
                    entries.push(DiffBodyEntry::OrigLine {
                        idx: first_idx,
                        text: lines[first_idx].to_string(),
                    });
                    entries.push(DiffBodyEntry::SyntheticMarker {
                        text: format!("[collapsed {skipped} unchanged context lines]"),
                        start_idx,
                        end_idx,
                    });
                    entries.push(DiffBodyEntry::OrigLine {
                        idx: last_idx,
                        text: lines[last_idx].to_string(),
                    });
                    *collapsed = collapsed.saturating_add(u64::try_from(skipped).unwrap_or(0));
                }
                DiffCtxCollapseMode::RecoverableFoldedMarker => {
                    let contiguous = end_idx.saturating_sub(start_idx).saturating_add(1) == skipped;
                    let span_bytes: usize = run[1..run.len() - 1]
                        .iter()
                        .map(|&li| lines[li].len() + 1)
                        .sum();
                    let marker = format_folded_hunk_marker(start_idx + 1, skipped);
                    if contiguous && span_bytes > marker.len() + 1 {
                        entries.push(DiffBodyEntry::OrigLine {
                            idx: first_idx,
                            text: lines[first_idx].to_string(),
                        });
                        entries.push(DiffBodyEntry::SyntheticMarker {
                            text: marker,
                            start_idx,
                            end_idx,
                        });
                        entries.push(DiffBodyEntry::OrigLine {
                            idx: last_idx,
                            text: lines[last_idx].to_string(),
                        });
                        *collapsed = collapsed.saturating_add(u64::try_from(skipped).unwrap_or(0));
                    } else {
                        for &idx in run.iter() {
                            entries.push(DiffBodyEntry::OrigLine {
                                idx,
                                text: lines[idx].to_string(),
                            });
                        }
                    }
                }
            }
        } else {
            for &idx in run.iter() {
                entries.push(DiffBodyEntry::OrigLine {
                    idx,
                    text: lines[idx].to_string(),
                });
            }
        }
        run.clear();
    };

    let flush_build = |entries: &mut Vec<DiffBodyEntry>,
                       buf: &mut Vec<usize>,
                       collapsed: &mut u64,
                       lines: &[&str]| {
        if buf.len() >= 2 {
            let n = buf.len();
            let start_idx = buf[0];
            let end_idx = buf[n - 1];
            entries.push(DiffBodyEntry::SyntheticMarker {
                text: format!("[compacted {n} build progress lines]"),
                start_idx,
                end_idx,
            });
            *collapsed = collapsed.saturating_add(u64::try_from(n).unwrap_or(0));
            buf.clear();
        } else if let Some(single) = buf.pop() {
            entries.push(DiffBodyEntry::OrigLine {
                idx: single,
                text: lines[single].to_string(),
            });
        }
    };

    let flush_bloat = |entries: &mut Vec<DiffBodyEntry>,
                       span: &mut Option<(usize, usize, u64)>,
                       collapsed: &mut u64| {
        if let Some((start_idx, end_idx, cnt)) = span.take() {
            entries.push(DiffBodyEntry::SyntheticMarker {
                text: format!("[compacted {cnt} build/vendor lines (node_modules/target/.git)]"),
                start_idx,
                end_idx,
            });
            *collapsed = collapsed.saturating_add(cnt);
        }
    };

    for &idx in &hunk.body_indices {
        let line = diff.lines[idx];
        let anchor_protected = is_actionable_anchor_line(line);

        if file.is_lockfile && (line.starts_with('+') || line.starts_with('-')) {
            flush_ctx(&mut entries, &mut ctx_run, &mut collapsed, &diff.lines);
            flush_build(&mut entries, &mut build_buf, &mut collapsed, &diff.lines);
            flush_bloat(&mut entries, &mut bloat_span, &mut collapsed);
            let trimmed_sig = line[1..].trim();
            if let Some(rest) = trimmed_sig.strip_prefix("name = ") {
                lock_pkg_name = Some(rest.trim_matches('"').to_string());
                continue;
            }
            if let Some(rest) = trimmed_sig.strip_prefix("version = ") {
                let name = lock_pkg_name.take().unwrap_or_else(|| "pkg".to_string());
                let prefix = if line.starts_with('+') { "+" } else { "-" };
                entries.push(DiffBodyEntry::OrigLine {
                    idx,
                    text: format!("{prefix}{name}@{}", rest.trim_matches('"')),
                });
                continue;
            }
            collapsed = collapsed.saturating_add(1);
            continue;
        }

        if !anchor_protected && is_bloat_line(line) {
            flush_ctx(&mut entries, &mut ctx_run, &mut collapsed, &diff.lines);
            flush_build(&mut entries, &mut build_buf, &mut collapsed, &diff.lines);
            match &mut bloat_span {
                Some((_, end_idx, cnt)) => {
                    *end_idx = idx;
                    *cnt = cnt.saturating_add(1);
                }
                None => {
                    bloat_span = Some((idx, idx, 1));
                }
            }
            continue;
        }
        flush_bloat(&mut entries, &mut bloat_span, &mut collapsed);

        if is_build_progress_boilerplate_line(line.trim_start()) {
            flush_ctx(&mut entries, &mut ctx_run, &mut collapsed, &diff.lines);
            build_buf.push(idx);
            continue;
        }
        flush_build(&mut entries, &mut build_buf, &mut collapsed, &diff.lines);

        if line.starts_with(' ') && !anchor_protected {
            ctx_run.push(idx);
            continue;
        }
        flush_ctx(&mut entries, &mut ctx_run, &mut collapsed, &diff.lines);
        entries.push(DiffBodyEntry::OrigLine {
            idx,
            text: line.to_string(),
        });
    }

    flush_ctx(&mut entries, &mut ctx_run, &mut collapsed, &diff.lines);
    flush_build(&mut entries, &mut build_buf, &mut collapsed, &diff.lines);
    flush_bloat(&mut entries, &mut bloat_span, &mut collapsed);

    (entries, collapsed)
}

fn is_low_priority_diff_line(text: &str) -> bool {
    let body = text
        .strip_prefix('+')
        .or_else(|| text.strip_prefix('-'))
        .unwrap_or(text)
        .trim();
    body.is_empty() || body.starts_with("//") || body.starts_with("# ") || body == "#"
}

fn format_folded_hunk_marker(start_1based: usize, count: usize) -> String {
    format!(
        "[folded {count}L (L{start_1based}..L{}) — call monaa_recover_lines({start_1based}, {count})]",
        start_1based + count - 1
    )
}

fn fold_multi_commit_diff_skeleton(raw: &str) -> (String, u64) {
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
            in_lockfile_diff = is_lockfile_path(line);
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
    if raw.len() <= SKELETON_THRESHOLD_BYTES || joined_stage1.len() <= DIFF_STAGE2_CAP_BYTES {
        return (joined_stage1, collapsed);
    }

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
                    let short_end = floor_utf8_boundary(line, 19);
                    let short = line.get(..short_end).unwrap_or(line);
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

fn fold_git_diff_skeleton(raw: &str) -> (String, u64) {
    let commit_count = raw.lines().filter(|l| l.starts_with("commit ")).count();
    if commit_count >= 5 && raw.len() > DIFF_STAGE2_CAP_BYTES + 2_000 {
        return fold_multi_commit_diff_skeleton(raw);
    }

    let diff = parse_unified_diff(raw);
    if diff.files.is_empty() || diff.manifest_paths.is_empty() {
        return fold_multi_commit_diff_skeleton(raw);
    }

    let manifest = format_diff_manifest(&diff.manifest_paths);
    let mut preamble_lines: Vec<String> = Vec::new();
    for &idx in &diff.preamble_indices {
        let l = diff.lines[idx];
        if !l.trim().is_empty() || is_diff_commit_header(l) {
            preamble_lines.push(l.to_string());
        }
    }

    let large_diff = raw.len() > SKELETON_THRESHOLD_BYTES;
    let ctx_mode = if large_diff {
        DiffCtxCollapseMode::CollapsedSummaryMarker
    } else {
        DiffCtxCollapseMode::RecoverableFoldedMarker
    };
    let mut preprocessed: Vec<Vec<Vec<DiffBodyEntry>>> = Vec::with_capacity(diff.files.len());
    let mut collapsed: u64 = 0;

    for file in &diff.files {
        let mut fhunks = Vec::with_capacity(file.hunks.len());
        for hunk in &file.hunks {
            let (entries, c) = preprocess_diff_hunk_body(&diff, file, hunk, ctx_mode);
            collapsed = collapsed.saturating_add(c);
            fhunks.push(entries);
        }
        preprocessed.push(fhunks);
    }

    if !large_diff {
        let mut out: Vec<String> = Vec::new();
        if let Some(m) = manifest {
            out.push(m);
        }
        out.extend(preamble_lines);
        for (fi, file) in diff.files.iter().enumerate() {
            for &idx in &file.header_indices {
                out.push(diff.lines[idx].to_string());
            }
            for (hi, hunk) in file.hunks.iter().enumerate() {
                out.push(diff.lines[hunk.header_idx].to_string());
                for e in &preprocessed[fi][hi] {
                    let line_s = match e {
                        DiffBodyEntry::OrigLine { text, .. } => text,
                        DiffBodyEntry::SyntheticMarker { text, .. } => text,
                    };
                    out.push(line_s.clone());
                }
            }
        }
        let joined = out.join("\n");
        if joined.len() >= raw.len() {
            return (raw.to_string(), 0);
        }
        return (joined, collapsed);
    }

    // Target <= 24% of raw bytes (>= 75% reduction) while never dropping mandatory file headers or manifest.
    let target_cap = (raw.len().saturating_mul(24) / 100).clamp(240, DIFF_STAGE2_CAP_BYTES);
    let mut file_hdr_bytes = manifest.as_ref().map_or(0, |m| m.len() + 1);
    for l in &preamble_lines {
        file_hdr_bytes = file_hdr_bytes.saturating_add(l.len() + 1);
    }
    for file in &diff.files {
        for &idx in &file.header_indices {
            file_hdr_bytes = file_hdr_bytes.saturating_add(diff.lines[idx].len() + 1);
        }
    }
    let hunk_hdr_bytes: usize = diff
        .files
        .iter()
        .flat_map(|f| f.hunks.iter())
        .map(|h| diff.lines[h.header_idx].len() + 1)
        .sum();
    let total_hunks: usize = diff
        .files
        .iter()
        .map(|f| f.hunks.len())
        .sum::<usize>()
        .max(1);

    let per_file_collapse = !diff.files.is_empty()
        && raw.len() <= DIFF_STAGE2_CAP_BYTES
        && file_hdr_bytes + hunk_hdr_bytes + total_hunks * 68 > target_cap;

    let mut remaining_body_budget = if per_file_collapse {
        target_cap.saturating_sub(file_hdr_bytes)
    } else {
        target_cap.saturating_sub(file_hdr_bytes + hunk_hdr_bytes)
    };
    let mut remaining_hunks = total_hunks;
    let mut remaining_files = diff
        .files
        .iter()
        .filter(|f| !f.hunks.is_empty())
        .count()
        .max(1);

    let mut out: Vec<String> = Vec::new();
    if let Some(m) = manifest {
        out.push(m);
    }
    out.extend(preamble_lines);

    for (fi, file) in diff.files.iter().enumerate() {
        for &idx in &file.header_indices {
            out.push(diff.lines[idx].to_string());
        }
        if file.hunks.is_empty() {
            continue;
        }

        if per_file_collapse {
            let file_budget = remaining_body_budget / remaining_files.max(1);
            remaining_files = remaining_files.saturating_sub(1);

            let first_hunk = &file.hunks[0];
            let first_hdr = diff.lines[first_hunk.header_idx];
            out.push(first_hdr.to_string());
            let mut file_used = first_hdr.len() + 1;

            let file_first_line = first_hunk
                .body_indices
                .first()
                .copied()
                .unwrap_or(first_hunk.header_idx + 1);
            let file_last_line = file
                .hunks
                .last()
                .and_then(|h| h.body_indices.last().copied().or(Some(h.header_idx)))
                .unwrap_or(file_first_line);

            let reserve_marker = 70usize;
            let usable = file_budget.saturating_sub(reserve_marker);
            let mut file_kept = vec![false; diff.lines.len()];
            let mut kept_cnt = 0usize;
            let mut actionable_cnt = 0usize;
            let mut saw_unkept_prefix = false;

            for &idx in &first_hunk.body_indices {
                let text = diff.lines[idx];
                let is_redacted = text.contains("[REDACTED_BY_MONAA_GUARD]");
                let is_actionable = is_actionable_anchor_line(text);
                let critical = is_redacted || (is_actionable && actionable_cnt < 4);
                let changed = (text.starts_with('+') || text.starts_with('-'))
                    && !is_low_priority_diff_line(text);
                let allow_non_critical = !saw_unkept_prefix && changed && kept_cnt < 2;
                let cap = if critical {
                    file_budget.max(600)
                } else {
                    usable.saturating_sub(if saw_unkept_prefix { reserve_marker } else { 0 })
                };
                if (critical || allow_non_critical)
                    && file_used.saturating_add(text.len() + 1) <= cap
                {
                    file_kept[idx] = true;
                    file_used = file_used.saturating_add(text.len() + 1);
                    kept_cnt += 1;
                    if is_actionable {
                        actionable_cnt += 1;
                    }
                } else {
                    saw_unkept_prefix = true;
                }
            }

            let mut cur_li = file_first_line;
            while cur_li <= file_last_line {
                if file_kept[cur_li] {
                    out.push(diff.lines[cur_li].to_string());
                    cur_li += 1;
                } else {
                    let span_start = cur_li;
                    let mut span_bytes = 0usize;
                    while cur_li <= file_last_line && !file_kept[cur_li] {
                        span_bytes = span_bytes.saturating_add(diff.lines[cur_li].len() + 1);
                        cur_li += 1;
                    }
                    let span_end = cur_li - 1;
                    let count = span_end.saturating_sub(span_start) + 1;
                    let marker = format_folded_hunk_marker(span_start + 1, count);
                    if span_bytes > marker.len() {
                        out.push(marker.clone());
                        file_used = file_used.saturating_add(marker.len() + 1);
                        collapsed = collapsed.saturating_add(u64::try_from(count).unwrap_or(0));
                    } else {
                        for line in diff.lines.iter().skip(span_start).take(count) {
                            out.push((*line).to_string());
                            file_used = file_used.saturating_add(line.len() + 1);
                        }
                    }
                }
            }
            remaining_body_budget = remaining_body_budget.saturating_sub(file_used);
            continue;
        }

        for (hi, hunk) in file.hunks.iter().enumerate() {
            out.push(diff.lines[hunk.header_idx].to_string());
            let entries = &preprocessed[fi][hi];
            let hunk_share = remaining_body_budget / remaining_hunks.max(1);
            remaining_hunks = remaining_hunks.saturating_sub(1);

            let entries_bytes: usize = entries
                .iter()
                .map(|e| match e {
                    DiffBodyEntry::OrigLine { text, .. } => text.len() + 1,
                    DiffBodyEntry::SyntheticMarker { text, .. } => text.len() + 1,
                })
                .sum();

            if entries_bytes <= hunk_share {
                for e in entries {
                    let line_s = match e {
                        DiffBodyEntry::OrigLine { text, .. } => text,
                        DiffBodyEntry::SyntheticMarker { text, .. } => text,
                    };
                    out.push(line_s.clone());
                    remaining_body_budget = remaining_body_budget.saturating_sub(line_s.len() + 1);
                }
                continue;
            }

            // Budget-constrained hunk folding: keep leading actionable/redacted/changed lines up to hunk_share,
            // coalescing the rest into a single compact recovery marker.
            let mut keep_flags = vec![false; entries.len()];
            let mut hunk_used = 0usize;
            let reserve_for_marker = 70usize;
            let usable_share = hunk_share.saturating_sub(reserve_for_marker);

            let mut actionable_kept = 0usize;
            for (ei, e) in entries.iter().enumerate() {
                if let DiffBodyEntry::OrigLine { text, .. } = e {
                    if text.contains("[REDACTED_BY_MONAA_GUARD]")
                        || (is_actionable_anchor_line(text)
                            && actionable_kept < 4
                            && hunk_used.saturating_add(text.len() + 1) <= hunk_share.max(600))
                    {
                        keep_flags[ei] = true;
                        hunk_used = hunk_used.saturating_add(text.len() + 1);
                        if is_actionable_anchor_line(text) {
                            actionable_kept += 1;
                        }
                    }
                }
            }
            for (ei, e) in entries.iter().enumerate() {
                if keep_flags[ei] {
                    continue;
                }
                if let DiffBodyEntry::SyntheticMarker { text, .. } = e {
                    if hunk_used.saturating_add(text.len() + 1) <= usable_share {
                        keep_flags[ei] = true;
                        hunk_used = hunk_used.saturating_add(text.len() + 1);
                    }
                }
            }

            if file.is_lockfile {
                // Fold lockfile hunk bodies directly by raw index so markers never drop checksum/name offsets.
                let mut lf_kept = vec![false; hunk.body_indices.len()];
                let mut lf_used = 0usize;
                for (bi, &raw_li) in hunk.body_indices.iter().enumerate() {
                    let line_txt = diff.lines[raw_li];
                    if (line_txt.contains("[REDACTED_BY_MONAA_GUARD]")
                        || is_actionable_anchor_line(line_txt))
                        && lf_used.saturating_add(line_txt.len() + 1) <= usable_share.max(120)
                    {
                        lf_kept[bi] = true;
                        lf_used = lf_used.saturating_add(line_txt.len() + 1);
                    }
                }
                let mut bi = 0usize;
                while bi < hunk.body_indices.len() {
                    if lf_kept[bi] {
                        let s = diff.lines[hunk.body_indices[bi]].to_string();
                        remaining_body_budget = remaining_body_budget.saturating_sub(s.len() + 1);
                        out.push(s);
                        bi += 1;
                    } else {
                        let span_start_raw = hunk.body_indices[bi];
                        let mut span_bytes = 0usize;
                        let span_start_bi = bi;
                        while bi < hunk.body_indices.len() && !lf_kept[bi] {
                            span_bytes = span_bytes
                                .saturating_add(diff.lines[hunk.body_indices[bi]].len() + 1);
                            bi += 1;
                        }
                        let span_end_raw = hunk.body_indices[bi - 1];
                        let count = span_end_raw.saturating_sub(span_start_raw) + 1;
                        let marker = format_folded_hunk_marker(span_start_raw + 1, count);
                        if span_bytes > marker.len() {
                            remaining_body_budget =
                                remaining_body_budget.saturating_sub(marker.len() + 1);
                            out.push(marker);
                            collapsed = collapsed.saturating_add(u64::try_from(count).unwrap_or(0));
                        } else {
                            for k in span_start_bi..bi {
                                let s = diff.lines[hunk.body_indices[k]].to_string();
                                remaining_body_budget =
                                    remaining_body_budget.saturating_sub(s.len() + 1);
                                out.push(s);
                            }
                        }
                    }
                }
                continue;
            }

            for (ei, e) in entries.iter().enumerate() {
                if keep_flags[ei] {
                    continue;
                }
                let DiffBodyEntry::OrigLine { text, .. } = e else {
                    continue;
                };
                if text.starts_with(' ') || is_low_priority_diff_line(text) {
                    continue;
                }
                if hunk_used.saturating_add(text.len() + 1) <= usable_share {
                    keep_flags[ei] = true;
                    hunk_used = hunk_used.saturating_add(text.len() + 1);
                }
            }

            let mut ei = 0usize;
            while ei < entries.len() {
                if keep_flags[ei] {
                    let s = match &entries[ei] {
                        DiffBodyEntry::OrigLine { text, .. } => text.clone(),
                        DiffBodyEntry::SyntheticMarker { text, .. } => text.clone(),
                    };
                    remaining_body_budget = remaining_body_budget.saturating_sub(s.len() + 1);
                    out.push(s);
                    ei += 1;
                } else {
                    let span_start = ei;
                    let mut span_bytes = 0usize;
                    let mut first_orig_idx: Option<usize> = None;
                    let mut last_orig_idx: Option<usize> = None;
                    while ei < entries.len() && !keep_flags[ei] {
                        match &entries[ei] {
                            DiffBodyEntry::OrigLine { idx, text } => {
                                span_bytes = span_bytes.saturating_add(text.len() + 1);
                                if first_orig_idx.is_none() {
                                    first_orig_idx = Some(*idx);
                                }
                                last_orig_idx = Some(*idx);
                            }
                            DiffBodyEntry::SyntheticMarker {
                                text,
                                start_idx,
                                end_idx,
                            } => {
                                span_bytes = span_bytes.saturating_add(text.len() + 1);
                                if first_orig_idx.is_none() {
                                    first_orig_idx = Some(*start_idx);
                                }
                                last_orig_idx = Some(*end_idx);
                            }
                        }
                        ei += 1;
                    }
                    if let (Some(s0), Some(e0)) = (first_orig_idx, last_orig_idx) {
                        let start_1 = s0 + 1;
                        let count = e0.saturating_sub(s0) + 1;
                        let marker = format_folded_hunk_marker(start_1, count);
                        if span_bytes > marker.len() {
                            remaining_body_budget =
                                remaining_body_budget.saturating_sub(marker.len() + 1);
                            out.push(marker);
                            collapsed = collapsed.saturating_add(u64::try_from(count).unwrap_or(0));
                        } else {
                            for entry in &entries[span_start..ei] {
                                match entry {
                                    DiffBodyEntry::OrigLine { text, .. } => {
                                        remaining_body_budget =
                                            remaining_body_budget.saturating_sub(text.len() + 1);
                                        out.push(text.clone());
                                    }
                                    DiffBodyEntry::SyntheticMarker {
                                        start_idx, end_idx, ..
                                    } => {
                                        let span_len =
                                            end_idx.saturating_sub(*start_idx).saturating_add(1);
                                        for line in
                                            diff.lines.iter().skip(*start_idx).take(span_len)
                                        {
                                            let t = (*line).to_string();
                                            remaining_body_budget =
                                                remaining_body_budget.saturating_sub(t.len() + 1);
                                            out.push(t);
                                        }
                                    }
                                }
                            }
                        }
                    }
                }
            }
        }
    }

    let joined = out.join("\n");
    if joined.len() >= raw.len() {
        return (raw.to_string(), 0);
    }
    (joined, collapsed)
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

fn looks_like_scraped_html(trimmed_start: &str) -> bool {
    let bytes = trimmed_start.as_bytes();
    if bytes.len() < 2 || bytes[0] != b'<' {
        return false;
    }
    let next = bytes[1];
    if !(next.is_ascii_alphabetic() || next == b'!' || next == b'/') {
        return false;
    }
    let safe_end = floor_utf8_boundary(trimmed_start, 512);
    let head_lower = trimmed_start[..safe_end].to_ascii_lowercase();
    head_lower.starts_with("<!doctype")
        || head_lower.starts_with("<html")
        || head_lower.contains("<script")
        || head_lower.contains("<style")
        || head_lower.contains("<svg")
        || head_lower.contains("<noscript")
        || head_lower.contains("<!--")
        || head_lower.contains("<body")
        || head_lower.contains("<div")
}

fn find_matching_quote(bytes: &[u8], start: usize, quote: u8) -> usize {
    let mut i = start;
    while i < bytes.len() {
        if bytes[i] == quote {
            return i + 1;
        }
        i += 1;
    }
    bytes.len()
}

fn strip_html_tag_attributes(tag: &str, stripped_count: &mut u64) -> String {
    let bytes = tag.as_bytes();
    if bytes.len() <= 2 || bytes[1] == b'/' || bytes[1] == b'!' || bytes[1] == b'?' {
        return tag.to_string();
    }
    let mut out = String::with_capacity(tag.len());
    let mut i = 1usize;
    out.push('<');

    // Copy tag name verbatim.
    while i < bytes.len() && !bytes[i].is_ascii_whitespace() && bytes[i] != b'>' && bytes[i] != b'/'
    {
        i += 1;
    }
    out.push_str(&tag[1..i]);

    while i < bytes.len() {
        if bytes[i] == b'>' {
            out.push('>');
            break;
        }
        if bytes[i] == b'/' {
            out.push('/');
            i += 1;
            continue;
        }
        let ws_start = i;
        while i < bytes.len() && bytes[i].is_ascii_whitespace() {
            i += 1;
        }
        if i >= bytes.len() {
            break;
        }
        if bytes[i] == b'>' {
            out.push('>');
            break;
        }
        if bytes[i] == b'/' {
            out.push('/');
            i += 1;
            continue;
        }

        let name_start = i;
        while i < bytes.len()
            && !bytes[i].is_ascii_whitespace()
            && bytes[i] != b'='
            && bytes[i] != b'>'
            && bytes[i] != b'/'
        {
            i += 1;
        }
        let attr_name = &tag[name_start..i];
        let mut val_end = i;

        let mut scan = i;
        while scan < bytes.len() && bytes[scan].is_ascii_whitespace() {
            scan += 1;
        }
        if scan < bytes.len() && bytes[scan] == b'=' {
            scan += 1;
            while scan < bytes.len() && bytes[scan].is_ascii_whitespace() {
                scan += 1;
            }
            if scan < bytes.len() && (bytes[scan] == b'"' || bytes[scan] == b'\'') {
                val_end = find_matching_quote(bytes, scan + 1, bytes[scan]);
            } else {
                while scan < bytes.len()
                    && !bytes[scan].is_ascii_whitespace()
                    && bytes[scan] != b'>'
                {
                    scan += 1;
                }
                val_end = scan;
            }
        }

        if attr_name.eq_ignore_ascii_case("class") || attr_name.eq_ignore_ascii_case("style") {
            *stripped_count = stripped_count.saturating_add(1);
            i = val_end;
            continue;
        }

        if ws_start < name_start {
            out.push(' ');
        }
        out.push_str(&tag[name_start..val_end]);
        i = val_end;
    }

    out
}

fn find_tag_close_gt(bytes: &[u8], start: usize) -> Option<usize> {
    let mut i = start;
    let mut in_quote: Option<u8> = None;
    while i < bytes.len() {
        let b = bytes[i];
        if let Some(q) = in_quote {
            if b == q {
                in_quote = None;
            }
        } else if b == b'"' || b == b'\'' {
            in_quote = Some(b);
        } else if b == b'>' {
            return Some(i);
        }
        i += 1;
    }
    None
}

fn strip_scraped_html(raw: &str) -> (String, u64) {
    let lower = raw.to_ascii_lowercase();
    let lower_bytes = lower.as_bytes();
    let mut stage1 = String::with_capacity(raw.len() / 2);
    let mut stripped: u64 = 0;
    let mut i = 0usize;

    while i < raw.len() {
        if lower_bytes[i] != b'<' {
            let next_lt = lower[i..]
                .find('<')
                .map_or(raw.len(), |rel| i.saturating_add(rel));
            stage1.push_str(&raw[i..next_lt]);
            i = next_lt;
            continue;
        }

        if lower[i..].starts_with("<!--") {
            stripped = stripped.saturating_add(1);
            if let Some(end_rel) = lower[i + 4..].find("-->") {
                i = i + 4 + end_rel + 3;
            } else {
                break;
            }
            continue;
        }

        let mut matched_block: Option<(&str, usize)> = None;
        for (tag_prefix, close_tag) in [
            ("<script", "</script>"),
            ("<style", "</style>"),
            ("<svg", "</svg>"),
            ("<noscript", "</noscript>"),
        ] {
            if lower[i..].starts_with(tag_prefix) {
                let after = i + tag_prefix.len();
                let next_ok = lower_bytes
                    .get(after)
                    .is_some_and(|&b| b.is_ascii_whitespace() || b == b'>' || b == b'/');
                if next_ok {
                    matched_block = Some((close_tag, after));
                    break;
                }
            }
        }

        if let Some((close_tag, after_name)) = matched_block {
            stripped = stripped.saturating_add(1);
            if let Some(open_gt) = find_tag_close_gt(lower_bytes, after_name) {
                let mut before_gt = open_gt;
                while before_gt > after_name && lower_bytes[before_gt - 1].is_ascii_whitespace() {
                    before_gt -= 1;
                }
                if before_gt > after_name && lower_bytes[before_gt - 1] == b'/' {
                    i = open_gt + 1;
                    continue;
                }
                if let Some(end_rel) = lower[open_gt + 1..].find(close_tag) {
                    i = open_gt + 1 + end_rel + close_tag.len();
                    continue;
                }
            }
            break;
        }

        if let Some(gt) = find_tag_close_gt(lower_bytes, i + 1) {
            let tag_slice = &raw[i..=gt];
            stage1.push_str(&strip_html_tag_attributes(tag_slice, &mut stripped));
            i = gt + 1;
        } else {
            stage1.push_str(&raw[i..]);
            break;
        }
    }

    let mut out_lines: Vec<String> = Vec::new();
    let mut blank_run = 0usize;
    for raw_line in stage1.lines() {
        let cleaned = collapse_horizontal_spaces(raw_line, false);
        if cleaned.is_empty() {
            blank_run += 1;
            if blank_run > 1 {
                continue;
            }
            out_lines.push(String::new());
            continue;
        }
        blank_run = 0;
        out_lines.push(cleaned);
    }

    let joined = out_lines.join("\n").trim().to_string();
    let (final_html, b64_folded) = fold_inline_base64_data_uris(&joined);
    (final_html, stripped.saturating_add(b64_folded))
}

fn is_minified_bundle_line(raw_line: &str) -> bool {
    let trimmed = raw_line.trim_end_matches('\r');
    if trimmed.len() <= 600 {
        return false;
    }
    let ws_count = trimmed.bytes().filter(|b| b.is_ascii_whitespace()).count();
    if trimmed.len() > MINIFIED_LINE_THRESHOLD_BYTES
        && ws_count.saturating_mul(100) < trimmed.len().saturating_mul(3)
    {
        return true;
    }
    let semi_count = trimmed.bytes().filter(|&b| b == b';').count();
    semi_count >= 10 && ws_count.saturating_mul(100) < trimmed.len().saturating_mul(5)
}

fn is_base64_char(b: u8) -> bool {
    b.is_ascii_alphanumeric() || matches!(b, b'+' | b'/' | b'=')
}

fn fold_inline_base64_data_uris(line: &str) -> (String, u64) {
    if !line.contains(";base64,") {
        return (line.to_string(), 0);
    }
    let bytes = line.as_bytes();
    let mut out = String::with_capacity(line.len());
    let mut i = 0usize;
    let mut folded = 0u64;

    while i < line.len() {
        let Some(rel_data) = line[i..].find("data:") else {
            out.push_str(&line[i..]);
            break;
        };
        let data_start = i + rel_data;
        out.push_str(&line[i..data_start]);

        let search_limit = floor_utf8_boundary(line, data_start.saturating_add(80));
        let prefix_slice = line.get(data_start..search_limit).unwrap_or("");
        if let Some(rel_b64) = prefix_slice.find(";base64,") {
            let mime = &prefix_slice[5..rel_b64];
            let valid_mime = !mime.is_empty()
                && mime.bytes().all(|b| {
                    !b.is_ascii_whitespace() && !matches!(b, b';' | b'"' | b'\'' | b'<' | b'>')
                });
            let b64_start = data_start + rel_b64 + ";base64,".len();
            let mut b64_end = b64_start;
            while b64_end < bytes.len() && is_base64_char(bytes[b64_end]) {
                b64_end += 1;
            }
            if valid_mime && b64_end.saturating_sub(b64_start) >= 256 {
                let blob_len = b64_end.saturating_sub(data_start);
                out.push_str(&format!("[minified/base64 blob omitted: {blob_len} bytes]"));
                folded = folded.saturating_add(1);
                i = b64_end;
                continue;
            }
        }
        out.push_str("data:");
        i = data_start + "data:".len();
    }

    (out, folded)
}

fn fold_minified_lines_in_text(raw: &str) -> (String, u64) {
    let mut out: Vec<String> = Vec::new();
    let mut folded = 0u64;
    let mut changed = false;

    for line in raw.lines() {
        let trimmed = line.trim_end_matches('\r');
        if is_minified_bundle_line(trimmed) {
            out.push(format!(
                "[minified/base64 blob omitted: {} bytes]",
                trimmed.len()
            ));
            folded = folded.saturating_add(1);
            changed = true;
            continue;
        }
        let (b64_line, b64_count) = fold_inline_base64_data_uris(trimmed);
        if b64_count > 0 && b64_line.len() < trimmed.len() {
            out.push(b64_line);
            folded = folded.saturating_add(b64_count);
            changed = true;
        } else {
            out.push(trimmed.to_string());
        }
    }
    if !changed {
        (raw.to_string(), 0)
    } else {
        (out.join("\n"), folded)
    }
}

fn skip_leading_timestamp(line: &str) -> Option<(usize, usize)> {
    let bytes = line.as_bytes();
    if bytes.is_empty() {
        return None;
    }
    if bytes[0] == b'[' {
        let search_end = floor_utf8_boundary(line, 42);
        let close = line.get(1..search_end)?.find(']')?;
        let inner = line.get(1..1 + close)?;
        if inner.contains(':')
            && inner.bytes().any(|b| b.is_ascii_digit())
            && inner.bytes().all(|b| {
                b.is_ascii_digit()
                    || matches!(b, b':' | b'-' | b'.' | b'T' | b'Z' | b'+' | b' ' | b'/')
            })
        {
            return Some((0, 1 + close + 1));
        }
    }
    // Google glog: `[IWEF]MMDD HH:MM:SS.uuuuuu <thread_id>` (retains `[IWEF]` severity bit in dedup key).
    if bytes.len() >= 18
        && matches!(bytes[0], b'I' | b'W' | b'E' | b'F')
        && bytes[1..5].iter().all(u8::is_ascii_digit)
        && bytes[5] == b' '
        && bytes[6..8].iter().all(u8::is_ascii_digit)
        && bytes[8] == b':'
        && bytes[9..11].iter().all(u8::is_ascii_digit)
        && bytes[11] == b':'
        && bytes[12..14].iter().all(u8::is_ascii_digit)
    {
        let mut idx = 14;
        if bytes.get(idx) == Some(&b'.') {
            idx += 1 + bytes[idx + 1..]
                .iter()
                .take_while(|b| b.is_ascii_digit())
                .count();
        }
        idx += bytes[idx..].iter().take_while(|&&b| b == b' ').count();
        idx += bytes[idx..]
            .iter()
            .take_while(|b| b.is_ascii_digit())
            .count();
        return Some((1, idx));
    }
    let has_iso_date = bytes.len() >= 19
        && bytes[0..4].iter().all(u8::is_ascii_digit)
        && bytes[4] == b'-'
        && bytes[5..7].iter().all(u8::is_ascii_digit)
        && bytes[7] == b'-'
        && bytes[8..10].iter().all(u8::is_ascii_digit)
        && (bytes[10] == b' ' || bytes[10] == b'T')
        && bytes[11..13].iter().all(u8::is_ascii_digit)
        && bytes[13] == b':'
        && bytes[14..16].iter().all(u8::is_ascii_digit)
        && bytes[16] == b':'
        && bytes[17..19].iter().all(u8::is_ascii_digit);
    if has_iso_date {
        let mut idx = 19;
        if idx < bytes.len() && (bytes[idx] == b'.' || bytes[idx] == b',') {
            idx += 1;
            while idx < bytes.len() && bytes[idx].is_ascii_digit() {
                idx += 1;
            }
        }
        if idx < bytes.len() && bytes[idx] == b'Z' {
            idx += 1;
        } else if idx + 6 <= bytes.len()
            && (bytes[idx] == b'+' || bytes[idx] == b'-')
            && bytes[idx + 1..idx + 3].iter().all(u8::is_ascii_digit)
            && bytes[idx + 3] == b':'
            && bytes[idx + 4..idx + 6].iter().all(u8::is_ascii_digit)
        {
            idx += 6;
        }
        return Some((0, idx));
    }
    let has_hms = bytes.len() >= 8
        && bytes[0..2].iter().all(u8::is_ascii_digit)
        && bytes[2] == b':'
        && bytes[3..5].iter().all(u8::is_ascii_digit)
        && bytes[5] == b':'
        && bytes[6..8].iter().all(u8::is_ascii_digit);
    if has_hms {
        let mut idx = 8;
        if idx < bytes.len() && (bytes[idx] == b'.' || bytes[idx] == b',') {
            idx += 1;
            while idx < bytes.len() && bytes[idx].is_ascii_digit() {
                idx += 1;
            }
        }
        return Some((0, idx));
    }
    None
}

fn is_token_boundary(bytes: &[u8], idx: Option<usize>) -> bool {
    match idx {
        None => true,
        Some(pos) => !bytes[pos].is_ascii_alphanumeric() && bytes[pos] != b'_',
    }
}

fn is_uuid_at(bytes: &[u8], pos: usize) -> Option<usize> {
    if pos + 36 > bytes.len() {
        return None;
    }
    let s = &bytes[pos..pos + 36];
    let hyphens = [8, 13, 18, 23];
    for (idx, &b) in s.iter().enumerate() {
        if hyphens.contains(&idx) {
            if b != b'-' {
                return None;
            }
        } else if !b.is_ascii_hexdigit() {
            return None;
        }
    }
    if is_token_boundary(bytes, pos.checked_sub(1))
        && is_token_boundary(bytes, (pos + 36 < bytes.len()).then_some(pos + 36))
    {
        Some(pos + 36)
    } else {
        None
    }
}

pub(crate) fn is_protected_error_or_warn_line(line: &str) -> bool {
    let trimmed = line.trim_start();
    let bytes = trimmed.as_bytes();
    let is_glog_wef = bytes.len() >= 14
        && matches!(bytes[0], b'W' | b'E' | b'F')
        && bytes[1..5].iter().all(u8::is_ascii_digit)
        && bytes[5] == b' '
        && bytes[6..8].iter().all(u8::is_ascii_digit)
        && bytes[8] == b':'
        && bytes[9..11].iter().all(u8::is_ascii_digit);
    if is_glog_wef {
        return true;
    }
    [
        "ERROR",
        "WARN",
        "FATAL",
        "PANIC",
        "Traceback",
        "Exception",
        "FAILED",
        "exit status",
    ]
    .iter()
    .any(|kw| line.contains(kw))
}

fn has_file_line_col_span(line: &str) -> bool {
    const EXTS: &[&str] = &[
        "rs", "py", "ts", "tsx", "js", "jsx", "mjs", "cjs", "go", "c", "cc", "cpp", "h", "hpp",
        "java", "kt", "swift", "rb", "toml", "yaml", "yml", "json", "sh", "sql",
    ];
    let bytes = line.as_bytes();
    for (idx, &b) in bytes.iter().enumerate() {
        if b != b'.' || idx + 1 >= bytes.len() {
            continue;
        }
        let Some(colon1_rel) = bytes[idx + 1..].iter().position(|&c| c == b':') else {
            continue;
        };
        if colon1_rel == 0 || colon1_rel > 6 {
            continue;
        }
        let ext = &line[idx + 1..idx + 1 + colon1_rel];
        if !EXTS.iter().any(|&e| ext.eq_ignore_ascii_case(e)) {
            continue;
        }
        let mut p = idx + 1 + colon1_rel + 1;
        let line_digits_start = p;
        while p < bytes.len() && bytes[p].is_ascii_digit() {
            p += 1;
        }
        if p == line_digits_start || p >= bytes.len() || bytes[p] != b':' {
            continue;
        }
        p += 1;
        let col_digits_start = p;
        while p < bytes.len() && bytes[p].is_ascii_digit() {
            p += 1;
        }
        if p > col_digits_start {
            return true;
        }
    }
    false
}

/// Returns `true` when `line` contains an actionable error, panic, stack frame, `file:line:col` span, or failing test anchor.
pub fn is_actionable_anchor_line(line: &str) -> bool {
    if is_protected_error_or_warn_line(line) {
        return true;
    }
    let trimmed = line.trim_start();
    let lower = trimmed.to_ascii_lowercase();
    if lower.starts_with("error[e")
        || lower.starts_with("error:")
        || lower.contains(": error:")
        || lower.contains(" ... fail")
        || lower.contains(" ... failed")
        || lower.contains("--- fail:")
        || lower.starts_with("coverage failure:")
        || line.contains("##[error]")
        || lower.contains("panicked at")
        || lower.starts_with("caused by:")
        || trimmed.starts_with("--> ")
        || lower.starts_with("failures:")
        || (lower.starts_with("test ") && trimmed.ends_with("FAILED"))
        || (trimmed.starts_with("File \"") && line.contains(", line "))
        || (lower.starts_with("at ") && line.contains(':') && line.contains('('))
    {
        return true;
    }
    has_file_line_col_span(trimmed)
}

fn contains_ci_word(lower: &str, needle: &str) -> bool {
    let lb = lower.as_bytes();
    let nb = needle.as_bytes();
    if nb.is_empty() || nb.len() > lb.len() {
        return false;
    }
    let is_word_char = |b: u8| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-');
    let mut start = 0usize;
    while let Some(rel) = lower[start..].find(needle) {
        let abs = start + rel;
        let before_ok = abs == 0 || !is_word_char(lb[abs - 1]);
        let after_idx = abs + nb.len();
        let after_ok = after_idx >= lb.len() || !is_word_char(lb[after_idx]);
        if before_ok && after_ok {
            return true;
        }
        start = abs + 1;
    }
    false
}

/// Emits a deterministic 1-line CI/test log summary header retaining exact raw/error/fail/pass counts when `lines` looks like a CI or test log (`>= 25` lines).
pub(crate) fn format_ci_log_summary(lines: &[&str]) -> Option<String> {
    if lines.len() < 25 || lines.iter().any(|l| l.starts_with("diff --git ")) {
        return None;
    }
    let first_non_empty = lines.iter().map(|l| l.trim()).find(|l| !l.is_empty())?;
    if first_non_empty.starts_with('{')
        || first_non_empty.starts_with('[')
        || first_non_empty == "---"
        || first_non_empty.starts_with('#')
    {
        return None;
    }

    let mut ci_signals = 0usize;
    let mut error_lines = 0usize;
    let mut failed_lines = 0usize;
    let mut passed_lines = 0usize;

    for &raw_line in lines {
        let trimmed = raw_line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let lower = trimmed.to_ascii_lowercase();
        let has_gh_ts = skip_leading_timestamp(trimmed).is_some()
            || trimmed.contains("##[group]")
            || trimmed.contains("##[error]");
        let is_test_line = lower.contains(" ... ok")
            || lower.contains(" ... fail")
            || lower.contains("--- fail:")
            || lower.contains("--- pass:")
            || is_build_progress_boilerplate_line(trimmed);
        if has_gh_ts || is_test_line {
            ci_signals += 1;
        }

        if lower.contains("error:")
            || lower.contains("error[")
            || trimmed.contains("##[error]")
            || contains_ci_word(&lower, "error")
        {
            error_lines += 1;
        }
        if lower.contains(" ... fail")
            || lower.contains(" ... failed")
            || lower.contains("--- fail:")
            || trimmed.contains("\tFAIL")
            || trimmed.starts_with("FAIL ")
            || lower.starts_with("failures:")
            || contains_ci_word(&lower, "failed")
            || contains_ci_word(&lower, "fail")
        {
            failed_lines += 1;
        }
        if lower.contains(" ... ok")
            || lower.contains("--- pass:")
            || contains_ci_word(&lower, "passed")
        {
            passed_lines += 1;
        }
    }

    if ci_signals < 3 {
        return None;
    }

    Some(format!(
        "[log summary: {} lines | error={error_lines} | fail={failed_lines} | ok={passed_lines}]",
        lines.len()
    ))
}

/// Counts actionable anchor lines (`error[E...]`, stack frames, `file:line:col` spans, failing tests, protected severities).
pub fn count_preserved_anchors(text: &str) -> u64 {
    u64::try_from(
        text.lines()
            .filter(|l| is_actionable_anchor_line(l))
            .count(),
    )
    .unwrap_or(u64::MAX)
}

fn strip_ansi_and_cr_progress(raw: &str) -> String {
    let mut ansi_clean = String::with_capacity(raw.len());
    let bytes = raw.as_bytes();
    let mut i = 0usize;
    while i < bytes.len() {
        if bytes[i] == 0x1b {
            if i + 1 < bytes.len() && bytes[i + 1] == b'[' {
                // CSI sequence: `\x1b[` + parameter bytes `0x30..=0x3F` + intermediate `0x20..=0x2F` + final `0x40..=0x7E`
                let mut j = i + 2;
                while j < bytes.len() && !(0x40..=0x7e).contains(&bytes[j]) {
                    j += 1;
                }
                i = if j < bytes.len() { j + 1 } else { bytes.len() };
                continue;
            }
            if i + 1 < bytes.len() && bytes[i + 1] == b']' {
                // OSC sequence terminated by BEL (`\x07`) or ST (`\x1b\\`)
                let mut j = i + 2;
                while j < bytes.len() {
                    if bytes[j] == 0x07 {
                        j += 1;
                        break;
                    }
                    if bytes[j] == 0x1b && j + 1 < bytes.len() && bytes[j + 1] == b'\\' {
                        j += 2;
                        break;
                    }
                    j += 1;
                }
                i = j;
                continue;
            }
            // Short 2-byte ESC sequence
            i = (i + 2).min(bytes.len());
            continue;
        }
        let ch_len = raw[i..].chars().next().map_or(1, char::len_utf8);
        ansi_clean.push_str(&raw[i..i + ch_len]);
        i += ch_len;
    }

    if !ansi_clean.contains('\r') {
        return ansi_clean;
    }
    // Resolve terminal `\r` spinner overwrites inside single lines while keeping `\r\n` intact.
    let mut lines_out = Vec::new();
    for seg in ansi_clean.split('\n') {
        let no_tail_cr = seg.strip_suffix('\r').unwrap_or(seg);
        if let Some((_, last_frame)) = no_tail_cr.rsplit_once('\r') {
            lines_out.push(last_frame.to_string());
        } else {
            lines_out.push(no_tail_cr.to_string());
        }
    }
    let mut joined = lines_out.join("\n");
    if ansi_clean.ends_with('\n') && !joined.ends_with('\n') {
        joined.push('\n');
    }
    joined
}

fn is_build_progress_boilerplate_line(trimmed: &str) -> bool {
    if is_actionable_anchor_line(trimmed) {
        return false;
    }
    let body = skip_leading_timestamp(trimmed)
        .and_then(|(_, end)| trimmed.get(end..))
        .unwrap_or(trimmed)
        .trim_start();
    [
        "Compiling ",
        "Checking ",
        "Downloading ",
        "Downloaded ",
        "Fetching ",
        "Updating crates.io",
        "Fresh ",
        "Locking ",
        "Blocking waiting for file lock",
    ]
    .iter()
    .any(|prefix| body.starts_with(prefix))
        || (body.starts_with("test ") && (body.ends_with(" ... ok") || body.contains(" ... ok (")))
}

fn match_duration_at(bytes: &[u8], pos: usize) -> Option<usize> {
    if !is_token_boundary(bytes, pos.checked_sub(1)) || !bytes[pos].is_ascii_digit() {
        return None;
    }
    let mut j = pos;
    while j < bytes.len() && bytes[j].is_ascii_digit() {
        j += 1;
    }
    if j + 1 < bytes.len() && bytes[j] == b'.' && bytes[j + 1].is_ascii_digit() {
        j += 1;
        while j < bytes.len() && bytes[j].is_ascii_digit() {
            j += 1;
        }
    }
    for unit in [
        b"ms".as_slice(),
        b"us".as_slice(),
        b"ns".as_slice(),
        b"s".as_slice(),
    ] {
        if j + unit.len() <= bytes.len()
            && &bytes[j..j + unit.len()] == unit
            && is_token_boundary(
                bytes,
                (j + unit.len() < bytes.len()).then_some(j + unit.len()),
            )
        {
            return Some(j + unit.len());
        }
    }
    None
}

fn is_structural_or_kv_line(line: &str) -> bool {
    let trimmed = line.trim();
    if trimmed.is_empty() {
        return false;
    }
    if trimmed.starts_with('#')
        && !trimmed.starts_with("##[debug]")
        && !trimmed.starts_with("##[endgroup]")
        && !trimmed.starts_with("##[group]")
    {
        return true;
    }
    if trimmed.starts_with("+ ")
        || trimmed.starts_with("- ")
        || trimmed.starts_with("* ")
        || trimmed.starts_with("> ")
        || trimmed.starts_with('|')
        || trimmed.starts_with('<')
        || trimmed.starts_with("@@ ")
        || trimmed.starts_with("diff --git ")
        || trimmed.starts_with("--- ")
        || trimmed.starts_with("+++ ")
        || trimmed == "---"
        || trimmed == "{"
        || trimmed == "}"
        || trimmed == "},"
        || trimmed == "["
        || trimmed == "]"
        || trimmed == "],"
    {
        return true;
    }
    if (trimmed.starts_with('+') || trimmed.starts_with('-'))
        && trimmed.len() > 1
        && !trimmed.starts_with("--")
    {
        return true;
    }
    if trimmed.starts_with('[') && trimmed.ends_with(']') {
        return true;
    }
    if trimmed.ends_with(':')
        || trimmed.ends_with('{')
        || trimmed.ends_with('}')
        || trimmed.ends_with(';')
    {
        return true;
    }
    if let Some((k, _)) = trimmed.split_once(": ") {
        let key = k.trim();
        let is_clean_key = !key.is_empty()
            && !key.contains(char::is_whitespace)
            && !key.contains(']')
            && !key.contains('/')
            && key.bytes().all(|c| {
                c.is_ascii_alphanumeric() || matches!(c, b'_' | b'-' | b'.' | b'"' | b'\'')
            });
        let is_log_prefix = matches!(
            key.to_ascii_lowercase().as_str(),
            "url" | "trace" | "info" | "warn" | "error" | "debug"
        );
        if is_clean_key && !is_log_prefix {
            return true;
        }
    }
    if trimmed.contains(" = ") {
        return true;
    }
    let mut digits_end = 0usize;
    let b = trimmed.as_bytes();
    while digits_end < b.len() && b[digits_end].is_ascii_digit() {
        digits_end += 1;
    }
    digits_end > 0
        && b.get(digits_end).is_some_and(|&c| c == b'.' || c == b')')
        && b.get(digits_end + 1) == Some(&b' ')
}

fn looks_like_untagged_log_line(trimmed: &str) -> bool {
    trimmed.contains("INFO")
        || trimmed.contains("DEBUG")
        || trimmed.contains("TRACE")
        || trimmed.contains("pid=")
        || trimmed.contains("req_id=")
        || trimmed.contains("trace=")
        || trimmed.contains("latency=")
        || trimmed.contains("dur=")
}

fn normalize_log_dedup_key(cleaned_line: &str, allow_hex_without_ts: bool) -> (String, bool, bool) {
    let bytes = cleaned_line.as_bytes();
    let trimmed_start = cleaned_line.trim_start();
    let ts_span = skip_leading_timestamp(cleaned_line);
    let has_ts = ts_span.is_some();

    let post_ts = ts_span
        .and_then(|(_, end)| cleaned_line.get(end..))
        .unwrap_or(trimmed_start)
        .trim_start();

    let ts_protected = post_ts.starts_with('{')
        || post_ts.starts_with('"')
        || post_ts.starts_with("+ ")
        || post_ts.starts_with("- ");
    if (has_ts && ts_protected) || (!has_ts && is_structural_or_kv_line(post_ts)) {
        return (cleaned_line.to_string(), false, false);
    }

    if !has_ts
        && (!allow_hex_without_ts
            || !looks_like_untagged_log_line(trimmed_start)
            || trimmed_start.starts_with('"')
            || trimmed_start.starts_with('{'))
    {
        return (cleaned_line.to_string(), false, false);
    }

    let mut out = String::with_capacity(cleaned_line.len());
    let mut normalized = false;
    let mut i = 0usize;

    if let Some((start, end)) = ts_span {
        out.push_str(&cleaned_line[..start]);
        out.push_str("<TS>");
        i = end;
        normalized = true;
    }

    while i < bytes.len() {
        if let Some(uuid_end) = is_uuid_at(bytes, i) {
            out.push_str("<HEX>");
            i = uuid_end;
            normalized = true;
            continue;
        }
        if is_token_boundary(bytes, i.checked_sub(1))
            && i + 3 <= bytes.len()
            && bytes[i] == b'0'
            && (bytes[i + 1] == b'x' || bytes[i + 1] == b'X')
            && bytes[i + 2].is_ascii_hexdigit()
        {
            let mut j = i + 2;
            while j < bytes.len() && bytes[j].is_ascii_hexdigit() {
                j += 1;
            }
            if j >= i + 8 && is_token_boundary(bytes, (j < bytes.len()).then_some(j)) {
                out.push_str("<HEX>");
                i = j;
                normalized = true;
                continue;
            }
        }
        if let Some(dur_end) = match_duration_at(bytes, i) {
            out.push_str("<DUR>");
            i = dur_end;
            normalized = true;
            continue;
        }
        if is_token_boundary(bytes, i.checked_sub(1)) && bytes[i].is_ascii_digit() {
            let mut j = i;
            while j < bytes.len() && bytes[j].is_ascii_digit() {
                j += 1;
            }
            if j - i >= 3 && is_token_boundary(bytes, (j < bytes.len()).then_some(j)) {
                out.push_str("<NUM>");
                i = j;
                normalized = true;
                continue;
            }
        }
        if is_token_boundary(bytes, i.checked_sub(1)) && bytes[i].is_ascii_hexdigit() {
            let mut j = i;
            let mut has_digit = false;
            let mut has_alpha = false;
            while j < bytes.len() && bytes[j].is_ascii_hexdigit() {
                if bytes[j].is_ascii_digit() {
                    has_digit = true;
                } else {
                    has_alpha = true;
                }
                j += 1;
            }
            let hex_len = j - i;
            if is_token_boundary(bytes, (j < bytes.len()).then_some(j))
                && ((hex_len >= 8 && has_digit && has_alpha) || hex_len >= 12)
            {
                out.push_str("<HEX>");
                i = j;
                normalized = true;
                continue;
            }
        }

        let ch_len = cleaned_line[i..].chars().next().map_or(1, char::len_utf8);
        out.push_str(&cleaned_line[i..i + ch_len]);
        i += ch_len;
    }

    (out, normalized, has_ts)
}

fn json_discriminant(val: &Value) -> u8 {
    match val {
        Value::Null => 0,
        Value::Bool(_) => 1,
        Value::Number(_) => 2,
        Value::String(_) => 3,
        Value::Array(_) => 4,
        Value::Object(_) => 5,
    }
}

fn is_homogeneous_json_array(items: &[Value]) -> bool {
    if items.len() <= JSON_ARRAY_FOLD_THRESHOLD {
        return false;
    }
    let mut counts = [0usize; 6];
    for item in items {
        counts[usize::from(json_discriminant(item))] += 1;
    }
    let max_kind = counts.into_iter().max().unwrap_or(0);
    max_kind.saturating_mul(10) >= items.len().saturating_mul(8)
}

/// Deterministically compacts verbose text blocks (bloat paths, ANSI noise, build boilerplate, HTML, JSON arrays, minified bundles, log timestamps, and >20KB skeletons).
pub fn compact_text_payload(raw_input: &str) -> (String, u64, u64) {
    if raw_input.len() < 48 && !raw_input.contains('\x1b') {
        return (raw_input.to_string(), 0, 0);
    }

    let cleaned_cow: std::borrow::Cow<'_, str> =
        if raw_input.contains('\x1b') || raw_input.contains('\r') {
            std::borrow::Cow::Owned(strip_ansi_and_cr_progress(raw_input))
        } else {
            std::borrow::Cow::Borrowed(raw_input)
        };
    let raw = cleaned_cow.as_ref();
    if raw.len() < 48 {
        return (raw.to_string(), 0, 0);
    }

    let trimmed_start = raw.trim_start();
    if raw.len() > STRUCTURED_BLOB_THRESHOLD_BYTES && looks_like_scraped_html(trimmed_start) {
        let (html_cleaned, html_stripped) = strip_scraped_html(raw);
        if html_stripped > 0 && html_cleaned.len() < raw_input.len() {
            return (html_cleaned, html_stripped, 0);
        }
    }

    if raw.len() > STRUCTURED_BLOB_THRESHOLD_BYTES
        && (trimmed_start.starts_with('[') || trimmed_start.starts_with('{'))
    {
        if let Ok(mut parsed_json) = serde_json::from_str::<Value>(raw) {
            let mut b = 0u64;
            let mut l = 0u64;
            compact_json_value(&mut parsed_json, &mut b, &mut l);
            let serialized = if raw.contains('\n') {
                serde_json::to_string_pretty(&parsed_json)
            } else {
                serde_json::to_string(&parsed_json)
            };
            if let Ok(s) = serialized {
                if (b > 0 || l > 0) && s.len() < raw_input.len() {
                    return (s, b, l);
                }
            }
        }
    }

    if raw.len() >= DIFF_SKELETON_MIN_BYTES && is_unified_diff(raw) {
        let build_hits = raw
            .lines()
            .take(250)
            .filter(|l| is_build_progress_boilerplate_line(l.trim_start()))
            .count();
        if raw.starts_with("diff --git ") || build_hits < 3 {
            let (diff_skel, diff_folded) = fold_git_diff_skeleton(raw);
            if diff_skel.len() < raw_input.len() && (diff_folded > 0 || diff_skel != raw) {
                return (diff_skel, 0, diff_folded);
            }
        }
    }

    if raw.len() > SKELETON_THRESHOLD_BYTES {
        let (skeleton, folded_lines) = match detect_large_payload_kind(raw) {
            LargePayloadKind::Lockfile => fold_lockfile_skeleton(raw),
            LargePayloadKind::GitDiff => fold_git_diff_skeleton(raw),
            LargePayloadKind::BraceCode => fold_brace_code_skeleton(raw),
            LargePayloadKind::PythonCode => fold_python_code_skeleton(raw),
            LargePayloadKind::GenericText => (raw.to_string(), 0),
        };
        if folded_lines > 0 {
            let (final_skel, min_folded) = fold_minified_lines_in_text(&skeleton);
            let total_folded = folded_lines.saturating_add(min_folded);
            if final_skel.len() < raw_input.len() {
                return (final_skel, 0, total_folded);
            }
        }
    }

    let preserve_indent = has_structured_indentation(raw);
    let mut out_lines: Vec<String> = Vec::new();
    let mut bloat_run: u64 = 0;
    let mut build_boilerplate_buf: Vec<String> = Vec::new();
    let mut bloat_total: u64 = 0;
    let mut loop_collapsed: u64 = 0;
    let mut prev_line: Option<String> = None;
    let mut prev_dedup_key: Option<String> = None;
    let mut exact_repeat_run: u64 = 0;
    let mut similar_repeat_run: u64 = 0;
    let mut similar_start_line: usize = 0;
    let mut similar_end_line: usize = 0;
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

    let flush_build_boilerplate =
        |out: &mut Vec<String>, buf: &mut Vec<String>, b_tot: &mut u64| {
            if buf.len() >= 2 {
                let n = buf.len();
                out.push(format!("[compacted {n} build progress lines]"));
                *b_tot = b_tot.saturating_add(u64::try_from(n).unwrap_or(0));
                buf.clear();
            } else if let Some(single) = buf.pop() {
                out.push(single);
            }
        };

    let flush_repeats = |out: &mut Vec<String>,
                         exact_rep: &mut u64,
                         sim_rep: &mut u64,
                         sim_start: usize,
                         sim_end: usize| {
        if *exact_rep > 0 {
            out.push(format!(
                "[compacted {} repeated loop echo lines]",
                *exact_rep
            ));
            *exact_rep = 0;
        }
        if *sim_rep > 0 {
            out.push(format!(
                "[repeated {} healthy INFO lines] (lines {sim_start}..{sim_end})",
                *sim_rep
            ));
            *sim_rep = 0;
        }
    };

    for (line_idx, raw_line) in raw.lines().enumerate() {
        let line_no = line_idx + 1;
        let anchor_protected = is_actionable_anchor_line(raw_line);
        if !anchor_protected && is_bloat_line(raw_line) {
            flush_build_boilerplate(&mut out_lines, &mut build_boilerplate_buf, &mut bloat_total);
            flush_repeats(
                &mut out_lines,
                &mut exact_repeat_run,
                &mut similar_repeat_run,
                similar_start_line,
                similar_end_line,
            );
            bloat_run = bloat_run.saturating_add(1);
            bloat_total = bloat_total.saturating_add(1);
            continue;
        }
        flush_bloat(&mut out_lines, &mut bloat_run);

        let trimmed_line = raw_line.trim_end_matches('\r');
        if is_build_progress_boilerplate_line(trimmed_line.trim_start()) {
            flush_repeats(
                &mut out_lines,
                &mut exact_repeat_run,
                &mut similar_repeat_run,
                similar_start_line,
                similar_end_line,
            );
            build_boilerplate_buf.push(collapse_horizontal_spaces(trimmed_line, preserve_indent));
            prev_line = None;
            prev_dedup_key = None;
            continue;
        }
        flush_build_boilerplate(&mut out_lines, &mut build_boilerplate_buf, &mut bloat_total);

        if !anchor_protected && is_minified_bundle_line(trimmed_line) {
            flush_repeats(
                &mut out_lines,
                &mut exact_repeat_run,
                &mut similar_repeat_run,
                similar_start_line,
                similar_end_line,
            );
            out_lines.push(format!(
                "[minified/base64 blob omitted: {} bytes]",
                trimmed_line.len()
            ));
            loop_collapsed = loop_collapsed.saturating_add(1);
            prev_line = None;
            prev_dedup_key = None;
            continue;
        }

        let (b64_folded_line, b64_count) = fold_inline_base64_data_uris(raw_line);
        let effective_line = if b64_count > 0 && b64_folded_line.len() < raw_line.len() {
            loop_collapsed = loop_collapsed.saturating_add(b64_count);
            b64_folded_line
        } else {
            raw_line.to_string()
        };

        let cleaned = collapse_horizontal_spaces(&effective_line, preserve_indent);
        if cleaned.is_empty() {
            blank_run = blank_run.saturating_add(1);
            if blank_run > 1 {
                continue;
            }
            flush_repeats(
                &mut out_lines,
                &mut exact_repeat_run,
                &mut similar_repeat_run,
                similar_start_line,
                similar_end_line,
            );
            out_lines.push(String::new());
            prev_line = None;
            prev_dedup_key = None;
            continue;
        }
        blank_run = 0;

        if is_actionable_anchor_line(&cleaned) {
            flush_repeats(
                &mut out_lines,
                &mut exact_repeat_run,
                &mut similar_repeat_run,
                similar_start_line,
                similar_end_line,
            );
            prev_line = None;
            prev_dedup_key = None;
            out_lines.push(cleaned);
            continue;
        }

        let (dedup_key, has_log_norm, has_ts) = normalize_log_dedup_key(&cleaned, !preserve_indent);
        let structural_protected = if has_ts {
            let pt = skip_leading_timestamp(&cleaned)
                .and_then(|(_, end)| cleaned.get(end..))
                .unwrap_or(cleaned.as_str())
                .trim_start();
            pt.starts_with('{')
                || pt.starts_with('"')
                || pt.starts_with("+ ")
                || pt.starts_with("- ")
        } else {
            is_structural_or_kv_line(&cleaned)
        };
        if !structural_protected && prev_line.as_deref() == Some(cleaned.as_str()) {
            if similar_repeat_run > 0 {
                flush_repeats(
                    &mut out_lines,
                    &mut exact_repeat_run,
                    &mut similar_repeat_run,
                    similar_start_line,
                    similar_end_line,
                );
            }
            exact_repeat_run = exact_repeat_run.saturating_add(1);
            loop_collapsed = loop_collapsed.saturating_add(1);
            continue;
        }
        if !structural_protected
            && has_log_norm
            && prev_dedup_key.as_deref() == Some(dedup_key.as_str())
        {
            if exact_repeat_run > 0 {
                flush_repeats(
                    &mut out_lines,
                    &mut exact_repeat_run,
                    &mut similar_repeat_run,
                    similar_start_line,
                    similar_end_line,
                );
            }
            if similar_repeat_run == 0 {
                similar_start_line = line_no;
            }
            similar_end_line = line_no;
            similar_repeat_run = similar_repeat_run.saturating_add(1);
            loop_collapsed = loop_collapsed.saturating_add(1);
            continue;
        }
        flush_repeats(
            &mut out_lines,
            &mut exact_repeat_run,
            &mut similar_repeat_run,
            similar_start_line,
            similar_end_line,
        );

        if has_ts && !structural_protected {
            let count = seen_counts.entry(dedup_key.clone()).or_insert(0);
            *count = count.saturating_add(1);
            if *count > 2 && cleaned.len() >= 16 {
                loop_collapsed = loop_collapsed.saturating_add(1);
                continue;
            }
        }

        prev_line = Some(cleaned.clone());
        prev_dedup_key = Some(dedup_key);
        out_lines.push(cleaned);
    }

    flush_build_boilerplate(&mut out_lines, &mut build_boilerplate_buf, &mut bloat_total);
    flush_bloat(&mut out_lines, &mut bloat_run);
    flush_repeats(
        &mut out_lines,
        &mut exact_repeat_run,
        &mut similar_repeat_run,
        similar_start_line,
        similar_end_line,
    );

    let raw_lines_vec: Vec<&str> = raw.lines().collect();
    let ci_summary = if bloat_total > 0 || loop_collapsed > 0 {
        format_ci_log_summary(&raw_lines_vec)
    } else {
        None
    };

    let joined_raw = out_lines.join("\n");
    let mut joined = if preserve_indent {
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
    if let Some(hdr) = ci_summary {
        if hdr.len().saturating_add(1).saturating_add(joined.len()) < raw_input.len() {
            joined = format!("{hdr}\n{joined}");
        }
    }
    if joined.len() >= raw_input.len() {
        (raw_input.to_string(), 0, 0)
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
            if is_homogeneous_json_array(&next_items) {
                let total = next_items.len();
                let omitted = total.saturating_sub(4);
                let end_idx = total.saturating_sub(1);
                let mut folded: Vec<Value> = Vec::with_capacity(5);
                folded.extend(next_items.iter().take(3).cloned());
                let marker = if let Some(Value::Object(first_map)) = next_items.first() {
                    let mut keys: Vec<&str> = first_map.keys().map(String::as_str).collect();
                    keys.sort_unstable();
                    format!(
                        "[... {omitted} items omitted (indices 3..{end_idx}); exact keys: {{{}}}]",
                        keys.join(", ")
                    )
                } else {
                    format!("[... {omitted} similar items omitted (indices 3..{end_idx})]")
                };
                folded.push(Value::String(marker));
                if let Some(last) = next_items.last() {
                    folded.push(last.clone());
                }
                next_items = folded;
                *loop_collapsed =
                    loop_collapsed.saturating_add(u64::try_from(omitted).unwrap_or(0));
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

/// Discrete legacy compaction tier preserved for backwards-compatible preference migration.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub enum CompactionTier {
    /// Unentitled, expired, or unverified cert: exact v0.3.3 Apache-2.0 baseline.
    #[default]
    FreeLocal,
    /// Cryptographically verified active `Trial7dPro`, `Pro`, or `ProByok` Ed25519 cert.
    ProVerified,
}

impl From<Option<&crate::license::VerifiedCertEntitlement>> for CompactionTier {
    fn from(verified: Option<&crate::license::VerifiedCertEntitlement>) -> Self {
        match verified {
            Some(_) => Self::ProVerified,
            None => Self::FreeLocal,
        }
    }
}

/// Normalized compaction preference produced by a `PreferenceMigrator` and consumed by a
/// `CompactionPolicy` implementation (open Apache-2.0 extension seam).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CompactionPreference {
    pub tier: CompactionTier,
    pub schema_version: String,
    pub explicit_token_budget: Option<usize>,
    pub query: Option<String>,
    pub recovery_handle: Option<String>,
}

/// Output produced by a `CompactionPolicy` implementation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PolicyCompactionOutput {
    pub compacted_text: String,
    pub blocks_kept: u64,
    pub lines_dropped: u64,
    pub query_pruned: bool,
}

/// Open Apache-2.0 extension seam allowing external crates (e.g. private closed-cloud engines)
/// to supply custom budgeting and pruning strategies without modifying core `monaa-guard`.
pub trait CompactionPolicy: Send + Sync {
    fn name(&self) -> &'static str;

    fn compact_with_preference(
        &self,
        raw: &str,
        pref: &CompactionPreference,
    ) -> Option<PolicyCompactionOutput>;
}

/// Open Apache-2.0 seam for migrating legacy discrete `CompactionTier` and config preferences
/// into a normalized `CompactionPreference`.
pub trait PreferenceMigrator: Send + Sync {
    fn migrate(&self, tier: CompactionTier, explicit_budget: Option<usize>)
        -> CompactionPreference;
}

/// Default immutable Apache-2.0 Free policy implementing exact v0.3.3 baseline behavior.
#[derive(Debug, Clone, Copy, Default)]
pub struct Apache2FreePolicy;

impl PreferenceMigrator for Apache2FreePolicy {
    fn migrate(
        &self,
        _tier: CompactionTier,
        explicit_budget: Option<usize>,
    ) -> CompactionPreference {
        CompactionPreference {
            tier: CompactionTier::FreeLocal,
            schema_version: "apache2-free-v1".to_string(),
            explicit_token_budget: explicit_budget,
            query: None,
            recovery_handle: None,
        }
    }
}

impl CompactionPolicy for Apache2FreePolicy {
    fn name(&self) -> &'static str {
        "apache2-free-v0.3.3"
    }

    fn compact_with_preference(
        &self,
        raw: &str,
        pref: &CompactionPreference,
    ) -> Option<PolicyCompactionOutput> {
        let q = pref.query.as_deref()?;
        let budget = pref.explicit_token_budget.unwrap_or_else(|| {
            let est = raw.len().div_ceil(3);
            (est.saturating_mul(24) / 100).clamp(180, 1_300)
        });
        let pruned = crate::query_prune::prune_payload_with_query(
            raw,
            q,
            budget,
            pref.recovery_handle.as_deref(),
        );
        Some(PolicyCompactionOutput {
            compacted_text: pruned.compacted_text,
            blocks_kept: u64::try_from(pruned.blocks_kept).unwrap_or(1),
            lines_dropped: u64::try_from(pruned.raw_lines.saturating_sub(pruned.kept_lines))
                .unwrap_or(0),
            query_pruned: true,
        })
    }
}

/// Compacts raw text without ever inflating byte length and computes deterministic token savings and preserved anchor metrics.
pub fn compact_text_with_metrics(raw: &str) -> (String, CompactionMetrics) {
    let raw_bytes = u64::try_from(raw.len()).unwrap_or(u64::MAX);
    let (candidate, bloat, loops) = compact_text_payload(raw);
    let (final_text, bloat_lines_stripped, loop_echoes_collapsed) = if candidate.len() >= raw.len()
    {
        (raw.to_string(), 0, 0)
    } else {
        (candidate, bloat, loops)
    };
    let compacted_bytes = u64::try_from(final_text.len()).unwrap_or(raw_bytes);
    let bytes_saved = raw_bytes.saturating_sub(compacted_bytes);
    let tokens_saved = bytes_saved.div_ceil(BYTES_PER_TOKEN);
    let preserved_anchors_count = count_preserved_anchors(&final_text);
    let metrics = CompactionMetrics {
        raw_bytes,
        compacted_bytes,
        bytes_saved,
        tokens_saved,
        bloat_lines_stripped,
        loop_echoes_collapsed,
        preserved_anchors_count,
    };
    (final_text, metrics)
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
            preserved_anchors_count: 0,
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
        preserved_anchors_count: 0,
    }
}

/// Extracts a human-readable snapshot from an MCP `result` object for volatile RAM recovery spooling.
pub fn extract_result_snapshot_text(result: &Value) -> String {
    if let Some(items) = result.get("content").and_then(Value::as_array) {
        let texts: Vec<&str> = items
            .iter()
            .filter_map(|item| item.get("text").and_then(Value::as_str))
            .collect();
        if !texts.is_empty() {
            return texts.join("\n");
        }
    }
    serde_json::to_string_pretty(result).unwrap_or_default()
}

/// Appends the 1-line compact recovery footer to a compacted MCP `result` payload.
pub fn append_recovery_footer_to_result(
    result: &mut Value,
    n_lines: usize,
    m_lines: usize,
    recovery_id: &str,
) {
    let footer = format!(
        "[monaa-guard: compacted {n_lines}->{m_lines} lines | recover via monaa_recover_lines(recovery_id=\"{recovery_id}\")]"
    );
    if let Some(items) = result.get_mut("content").and_then(Value::as_array_mut) {
        if let Some(text_val) = items
            .iter_mut()
            .rev()
            .find(|item| item.get("text").is_some_and(Value::is_string))
        {
            if let Some(existing) = text_val.get("text").and_then(Value::as_str) {
                let updated = if existing.is_empty() || existing.ends_with('\n') {
                    format!("{existing}{footer}")
                } else {
                    format!("{existing}\n{footer}")
                };
                if let Some(obj) = text_val.as_object_mut() {
                    obj.insert("text".to_string(), Value::String(updated));
                }
                return;
            }
        }
    }
    if let Some(obj) = result.as_object_mut() {
        let meta = obj
            .entry("_meta")
            .or_insert_with(|| Value::Object(serde_json::Map::new()));
        if let Some(meta_obj) = meta.as_object_mut() {
            meta_obj.insert("_monaa_recovery_footer".to_string(), Value::String(footer));
        }
    }
}

/// Compacts an upstream response and, when `vault` is `Some`, spools the pre-compaction payload in RAM and appends the recovery footer.
pub fn compact_upstream_response_with_recovery(
    body: &mut Value,
    vault: Option<&mut crate::recovery::EphemeralRecoveryVault>,
) -> (CompactionMetrics, Option<crate::recovery::SpoolReceipt>) {
    let Some(vault) = vault else {
        return (compact_upstream_response(body), None);
    };
    if body.pointer("/result/tools").is_some() || body.get("tools").is_some() {
        return (CompactionMetrics::default(), None);
    }
    let Some(raw_snapshot) = body.get("result").map(extract_result_snapshot_text) else {
        return (CompactionMetrics::default(), None);
    };
    let mut metrics = compact_upstream_response(body);
    if metrics.bytes_saved == 0 || raw_snapshot.is_empty() {
        return (metrics, None);
    }
    let Some(compacted_snapshot) = body.get("result").map(extract_result_snapshot_text) else {
        return (metrics, None);
    };
    let Ok(receipt) = vault.spool(&raw_snapshot) else {
        return (metrics, None);
    };
    let n_lines = raw_snapshot.lines().count();
    let m_lines = compacted_snapshot.lines().count();
    if let Some(res) = body.get_mut("result") {
        append_recovery_footer_to_result(res, n_lines, m_lines, &receipt.recovery_id);
        if let Ok(vec) = serde_json::to_vec(res) {
            let new_compacted = u64::try_from(vec.len()).unwrap_or(metrics.compacted_bytes);
            metrics.compacted_bytes = new_compacted;
            metrics.bytes_saved = metrics.raw_bytes.saturating_sub(new_compacted);
            metrics.tokens_saved = metrics.bytes_saved.div_ceil(BYTES_PER_TOKEN);
        }
    }
    (metrics, Some(receipt))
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

    // Uncached vs closed-cloud M-PrefixLock KV-Prefix alignment reference pricing deltas.
    let local_usd_display = format_usd_from_tokens_micro_per_1m(ledger.total_tokens_saved, 117_200);
    let remaining_tokens = ledger
        .total_compacted_bytes
        .div_ceil(BYTES_PER_TOKEN)
        .max(ledger.total_tokens_saved);
    let cloud_extra_usd_display = format_usd_from_tokens_micro_per_1m(remaining_tokens, 110_600);

    let terminal_card = format!(
        "+----------------------------------------------------------------------+\n\
         | monaa-guard // Free Local Token Compactor & Fail-Closed Wire Shield  |\n\
         +----------------------------------------------------------------------+\n\
         | Responses Compacted : {responses:<46} |\n\
         | Tokens Saved Local  : {tokens:<46} |\n\
         | Payload Reduction   : {pct}%{pad:<43}|\n\
         | Bloat / Loops Cut   : {bloat} bloat lines · {loops} echoes{tail:<22}|\n\
         | Est. Local Savings  : {local_usd:<46} |\n\
         | Extra Cloud Waiting : {cloud_usd} (M-PrefixLock Cloud KV-Prefix){p2:<12}|\n\
         +----------------------------------------------------------------------+\n\
         | Saved {local_usd} locally • Extra {cloud_usd} in M-PrefixLock Cloud KV-Prefix\n\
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
        "[![monaa-guard savings](https://img.shields.io/badge/monaa--guard-Saved%20{}%20locally%20%E2%80%A2%20Extra%20{}%20via%20M--PrefixLock%20Cloud%20KV--Prefix-10B981?style=flat-square)](https://monaa.tech/guard)\n\
         > **Saved {local_usd_display} locally** ({} tokens / {reduction_percent}% compacted via `monaa-guard` OSS) • **Extra {cloud_extra_usd_display} waiting in `M-PrefixLock` Cloud `KV-Prefix` alignment** (cloud KV-prefix alignment, not local compaction; `-32021` + `M-ReceiptWORM` + Day-1 Priority on Coming Soon MONAA Native AI Model) -> run `monaa-guard trial <email> --github <id>`",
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
             ⏳ ~48h left on your 7-Day Cloud Trial — keep M-PrefixLock Cloud KV-Prefix alignment at monaa.tech/guard (₹9 India No-AutoPay | $3.90 Global).",
            ledger.total_tokens_saved
        )
    } else {
        let h = hours_left.unwrap_or(24);
        format!(
            "[M-PrefixLock Cumulative Saved: {cloud_usd} ({cloud_inr}) cloud KV + {local_usd} ({local_inr}) local across {} tokens]\n\
             ⏳ Final {h}h (24h window) on your 7-Day Cloud Trial — keep M-PrefixLock Cloud KV-Prefix alignment at monaa.tech/guard (₹9 India No-AutoPay | $3.90 Global); after 168h cleanly steps back to 100% unlimited free local compactor.",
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

    #[test]
    fn scraped_html_strips_scripts_styles_svg_comments_and_attrs_preserving_links() {
        let mut html = String::from(
            "<!DOCTYPE html>\n<html>\n<head>\n<script>const x = 1; console.log('huge');</script>\n<style>.btn { color: red; }</style>\n<!-- verbose comment block -->\n</head>\n<body>\n<h1 class=\"hero-title text-4xl\" style=\"margin:0\">MONAA Guard</h1>\n<svg class=\"icon\" viewBox=\"0 0 24 24\"><path d=\"M0 0h24v24\"/></svg>\n<noscript>Please enable JS</noscript>\n<a href=\"https://monaa.tech/guard\" class=\"cta-btn primary\" style=\"background:#000\">Start Trial</a>\n",
        );
        for idx in 0..120 {
            html.push_str(&format!(
                "<div class=\"card p-4 shadow-md border\" style=\"padding:12px;color:#111\"><!-- item {idx} --><p class=\"copy\">Row {idx} telemetry check</p></div>\n"
            ));
        }
        html.push_str("</body>\n</html>\n");
        assert!(html.len() > STRUCTURED_BLOB_THRESHOLD_BYTES);

        let (compacted, stripped, _) = compact_text_payload(&html);
        assert!(stripped > 100);
        assert!(compacted.len() < html.len());
        assert!(!compacted.contains("<script"));
        assert!(!compacted.contains("<style"));
        assert!(!compacted.contains("<svg"));
        assert!(!compacted.contains("<noscript"));
        assert!(!compacted.contains("verbose comment block"));
        assert!(!compacted.contains("class=\""));
        assert!(!compacted.contains("style=\""));
        assert!(compacted.contains("<h1>MONAA Guard</h1>"));
        assert!(compacted.contains("<a href=\"https://monaa.tech/guard\">Start Trial</a>"));
        assert!(compacted.contains("Row 0 telemetry check"));
    }

    #[test]
    fn homogeneous_json_array_folds_value_and_raw_string_above_threshold() {
        let items: Vec<Value> = (0..18)
            .map(|i| {
                serde_json::json!({
                    "id": i,
                    "service": "monaa-guard",
                    "payload": "x".repeat(520)
                })
            })
            .collect();
        let raw_arr = serde_json::to_string_pretty(&items).unwrap_or_default();
        assert!(raw_arr.len() > STRUCTURED_BLOB_THRESHOLD_BYTES);

        let (comp_str, _, folded_count) = compact_text_payload(&raw_arr);
        assert_eq!(folded_count, 14);
        assert!(comp_str.contains(
            "[... 14 items omitted (indices 3..17); exact keys: {id, payload, service}]"
        ));
        assert!(comp_str.len() < raw_arr.len());
        let parsed: Value = serde_json::from_str(&comp_str).unwrap_or(Value::Null);
        let arr = parsed.as_array();
        assert_eq!(arr.map(Vec::len), Some(5));
        assert_eq!(
            arr.and_then(|a| a.first()).and_then(|v| v["id"].as_u64()),
            Some(0)
        );
        assert_eq!(
            arr.and_then(|a| a.last()).and_then(|v| v["id"].as_u64()),
            Some(17)
        );

        let mut upstream = serde_json::json!({
            "jsonrpc": "2.0",
            "id": 9,
            "result": {
                "rows": (0..12).map(|i| serde_json::json!({"row": i, "msg": "row entry"})).collect::<Vec<_>>()
            }
        });
        let metrics = compact_upstream_response(&mut upstream);
        assert!(metrics.loop_echoes_collapsed >= 8);
        let rows = upstream.pointer("/result/rows").and_then(Value::as_array);
        assert_eq!(rows.map(Vec::len), Some(5));
        assert_eq!(
            rows.and_then(|r| r.get(3)).and_then(Value::as_str),
            Some("[... 8 items omitted (indices 3..11); exact keys: {msg, row}]")
        );
    }

    #[test]
    fn minified_js_bundle_line_and_timestamp_log_dedup_work_without_inflating() {
        let mut js_chunk = String::from("(self.webpackChunk=self.webpackChunk||[]).push([[123],{");
        for i in 0..220 {
            js_chunk.push_str(&format!("{i}:(e,t,r)=>{{e.exports=r({i})+t;}},"));
        }
        js_chunk.push_str("}]);\n");
        let semicolon_dense = format!(
            "const a=1;let b=2;{}\n",
            (0..80).map(|i| format!("x{i}=y{i}+1;")).collect::<String>()
        );
        assert!(semicolon_dense.trim_end().len() > 600);
        let inline_b64 = format!(
            "<img src=\"data:image/png;base64,{}\">\n",
            "QUJDREVGR0hJSktMTU5PUFFSU1RVVldYWVowMTIzNDU2Nzg5+/==".repeat(6)
        );
        let spaced_long_line = "word ".repeat(450);
        let payload = format!(
            "header: app build\n{js_chunk}{semicolon_dense}{inline_b64}{spaced_long_line}\nfooter: ok\n"
        );
        let (min_out, _, min_loops) = compact_text_payload(&payload);
        assert_eq!(min_loops, 3);
        assert!(min_out.contains(&format!(
            "[minified/base64 blob omitted: {} bytes]",
            js_chunk.trim_end().len()
        )));
        assert!(min_out.contains(&format!(
            "[minified/base64 blob omitted: {} bytes]",
            semicolon_dense.trim_end().len()
        )));
        assert!(min_out.contains("[minified/base64 blob omitted:"));
        assert!(!min_out.contains("QUJDREVGR0hJSktMTU5PUFFSU1RVVldYWVowMTIzNDU2Nzg5"));
        assert!(min_out.contains("word word"));
        assert!(min_out.contains("footer: ok"));

        let logs = [
            "2026-12-08 02:14:01.102 INFO daemon heartbeat ok pid=4821 port=8080 bytes=4096 latency=12.4ms req_id=0xdeadbeef0001",
            "2026-12-08 02:14:02.215 INFO daemon heartbeat ok pid=4822 port=8081 bytes=8192 latency=18.9ms req_id=0xdeadbeef0002",
            "2026-12-08 02:14:03.330 INFO daemon heartbeat ok pid=4823 port=8082 bytes=16384 latency=9.1ms req_id=0xdeadbeef0003",
            "2026-12-08 02:14:04.445 INFO daemon heartbeat ok pid=4824 port=8083 bytes=32768 latency=104.2ms req_id=0xdeadbeef0004",
            "[12:34:56] INFO socket poll trace=a1b2c3d4e5f60718 port=9001 ok",
            "[12:34:57] INFO socket poll trace=ff00112233445566 port=9002 ok",
        ]
        .join("\n");
        let (log_out, _, log_loops) = compact_text_payload(&logs);
        assert_eq!(log_loops, 4);
        assert!(log_out.contains("req_id=0xdeadbeef0001"));
        assert!(log_out.contains("[repeated 3 healthy INFO lines] (lines 2..4)"));
        assert!(log_out.contains("trace=a1b2c3d4e5f60718"));
        assert!(log_out.contains("[repeated 1 healthy INFO lines] (lines 6..6)"));

        // Non-inflation guard stays strict even for short structured text and server.json SHA-256 digests.
        let short_clean = "def ping():\n    return \"ok\"";
        let (short_out, b, l) = compact_text_payload(short_clean);
        assert_eq!(short_out, short_clean);
        assert_eq!((b, l), (0, 0));

        let readme_server = format!(
            "{}\n{}",
            include_str!("../../../README.md"),
            include_str!("../../../server.json")
        );
        let (doc_out, doc_b, doc_l) = compact_text_payload(&readme_server);
        assert_eq!(doc_out, readme_server);
        assert_eq!((doc_b, doc_l), (0, 0));
    }

    #[test]
    fn google_glog_info_collapses_while_errors_warns_and_tracebacks_stay_verbatim() {
        let glogs = [
            "I1128 00:15:30.843856  378519 http_helpers.go:787] URL: https://api.monaa.dev/v1/tick port=18188 dur=11.2ms Trace: 0x3a90a9389e39f036",
            "I1128 00:15:31.102441  378520 http_helpers.go:787] URL: https://api.monaa.dev/v1/tick port=18189 dur=14.8ms Trace: 0x4b81b049af40a147",
            "I1128 00:15:32.220190  378521 http_helpers.go:787] URL: https://api.monaa.dev/v1/tick port=18190 dur=19.5ms Trace: 0x5c92c150ba51b258",
            "E1129 00:15:33.100001  378522 router.go:99] failed upstream handshake trace=0xaaaabbbbccccdddd",
            "E1129 00:15:34.200002  378523 router.go:99] failed upstream handshake trace=0x1111222233334444",
            "2026-12-08 02:20:01.100 ERROR connection reset by peer req=0xdeadbeef0001",
            "2026-12-08 02:20:02.200 ERROR connection reset by peer req=0xdeadbeef0002",
            "2026-12-08 02:20:03.300 WARN slow disk flush queue=120ms",
            "2026-12-08 02:20:04.400 WARN slow disk flush queue=240ms",
            "2026-12-08 02:20:05.500 Traceback (most recent call last): File \"app.py\", line 12",
            "2026-12-08 02:20:06.600 Traceback (most recent call last): File \"app.py\", line 12",
        ]
        .join("\n");
        let (out, _, collapsed) = compact_text_payload(&glogs);
        assert_eq!(collapsed, 2);
        assert!(out.contains("Trace: 0x3a90a9389e39f036"));
        assert!(out.contains("[repeated 2 healthy INFO lines] (lines 2..3)"));
        assert!(!out.contains("0x4b81b049af40a147"));
        // Every warning, error, E-glog, and traceback must remain 100% verbatim.
        assert!(out.contains("trace=0xaaaabbbbccccdddd"));
        assert!(out.contains("trace=0x1111222233334444"));
        assert!(out.contains("req=0xdeadbeef0001"));
        assert!(out.contains("req=0xdeadbeef0002"));
        assert!(out.contains("queue=120ms"));
        assert!(out.contains("queue=240ms"));
        assert_eq!(out.matches("Traceback (most recent call last)").count(), 2);
    }

    #[test]
    fn noq_diff_preserves_headers_manifest_and_achieves_high_reduction() {
        let mut diff = String::new();
        for (idx, path) in [
            "crates/core/auth.rs",
            "crates/core/old_router.rs",
            "assets/logo.png",
        ]
        .iter()
        .enumerate()
        {
            diff.push_str(&format!(
                "diff --git a/{path} b/{path}\nindex 1111111..2222222 100644\n"
            ));
            if idx == 1 {
                diff.push_str("rename from crates/core/legacy_router.rs\nrename to crates/core/old_router.rs\n");
            }
            if idx == 2 {
                diff.push_str(
                    "new file mode 100644\nBinary files /dev/null and b/assets/logo.png differ\n",
                );
                continue;
            }
            diff.push_str(&format!(
                "--- a/{path}\n+++ b/{path}\n@@ -10,42 +10,45 @@ fn handler() {{\n"
            ));
            for i in 0..38 {
                diff.push_str(&format!(
                    "     let unchanged_step_{i} = config.step({i});\n"
                ));
            }
            diff.push_str("+    let enforced_limit = 256;\n-    let old_limit = 64;\n");
        }
        let (out, metrics) = compact_text_with_metrics(&diff);
        assert!(out.contains(
            "Files changed (3): crates/core/auth.rs, crates/core/old_router.rs, assets/logo.png"
        ));
        assert!(out.contains("diff --git a/crates/core/auth.rs b/crates/core/auth.rs"));
        assert!(out.contains("rename from crates/core/legacy_router.rs"));
        assert!(out.contains("rename to crates/core/old_router.rs"));
        assert!(out.contains("new file mode 100644"));
        assert!(out.contains("Binary files /dev/null and b/assets/logo.png differ"));
        assert!(out.contains("[folded "));
        assert_eq!(out.matches("+    let enforced_limit = 256;").count(), 2);
        assert_eq!(out.matches("-    let old_limit = 64;").count(), 2);
        assert!(
            metrics.compacted_bytes * 100 <= metrics.raw_bytes * 35,
            "expected >=65% reduction, got {} / {}",
            metrics.compacted_bytes,
            metrics.raw_bytes
        );

        // >20 KB NOQ diff still engages budget folding >=65% reduction while preserving manifest and headers.
        let mut large_diff = diff.clone();
        large_diff.push_str(
            "diff --git a/crates/core/generated_table.rs b/crates/core/generated_table.rs\n\
             index 4444444..5555555 100644\n\
             --- a/crates/core/generated_table.rs\n\
             +++ b/crates/core/generated_table.rs\n\
             @@ -1,450 +1,450 @@\n",
        );
        for idx in 0..450 {
            large_diff.push_str(&format!(
                "+pub const GENERATED_ENTRY_{idx}: usize = {};\n",
                idx * 17
            ));
        }
        assert!(large_diff.len() > SKELETON_THRESHOLD_BYTES);
        let (large_out, large_metrics) = compact_text_with_metrics(&large_diff);
        assert!(large_out.contains(
            "Files changed (4): crates/core/auth.rs, crates/core/old_router.rs, assets/logo.png, crates/core/generated_table.rs"
        ));
        assert!(large_out.contains("diff --git a/crates/core/auth.rs b/crates/core/auth.rs"));
        assert!(large_out.contains("rename from crates/core/legacy_router.rs"));
        assert!(large_out.contains("new file mode 100644"));
        assert!(large_out.contains("Binary files /dev/null and b/assets/logo.png differ"));
        assert!(large_out.contains("[folded "));
        assert!(
            large_metrics.compacted_bytes * 100 <= large_metrics.raw_bytes * 35,
            "expected >=65% reduction on >20KB NOQ diff, got {} / {}",
            large_metrics.compacted_bytes,
            large_metrics.raw_bytes
        );
    }

    #[test]
    fn id92_markdown_runbook_kv_numbers_never_deduped() {
        let mut md = String::from("# Policy Action Inputs\n\n");
        for i in 0..5 {
            md.push_str(&format!(
                "### input_{i}\n+ description: 'Timeout threshold {i}'\n+ required: false\n+ default: \"100\"\n\n"
            ));
        }
        md.push_str("### input_retries\n+ description: 'Max backoff ms'\n+ required: false\n+ default: \"1000\"\n");
        let (out, _) = compact_text_with_metrics(&md);
        assert!(out.contains("+ default: \"100\""));
        assert!(out.contains("+ default: \"1000\""));
        assert_eq!(out.matches("+ required: false").count(), 6);
    }

    #[test]
    fn folded_diff_markers_roundtrip_1_to_1_and_ci_log_summary_matches_exact_counts() {
        let mut diff = String::new();
        for f in ["src/a.rs", "src/b.rs", "src/c.rs"] {
            diff.push_str(&format!(
                "diff --git a/{f} b/{f}\nindex 1111111..2222222 100644\n--- a/{f}\n+++ b/{f}\n@@ -1,40 +1,40 @@\n"
            ));
            for i in 0..30 {
                diff.push_str(&format!(" let ctx_line_{i} = {i};\n"));
            }
            diff.push_str("+let changed_line = 99;\n");
        }
        let raw_lines: Vec<&str> = diff.lines().collect();
        let (compacted, _) = compact_text_with_metrics(&diff);
        let mut vault = crate::recovery::EphemeralRecoveryVault::new();
        let receipt = vault.spool(&diff).ok();
        assert!(receipt.is_some());
        let rid = receipt.map(|r| r.recovery_id).unwrap_or_default();

        let mut checked_markers = 0usize;
        for line in compacted.lines() {
            if let Some(rest) = line.strip_prefix("[folded ") {
                if let Some(coord_part) = rest.split("monaa_recover_lines(").nth(1) {
                    let nums: Vec<usize> = coord_part
                        .trim_end_matches(")]")
                        .split(',')
                        .filter_map(|s| s.trim().parse::<usize>().ok())
                        .collect();
                    assert_eq!(nums.len(), 2, "bad marker args: {line}");
                    let (start_line, limit) = (nums[0], nums[1]);
                    let rec = vault.recover_lines(&rid, start_line, limit, None).ok();
                    assert!(rec.is_some());
                    let content = rec.map(|r| r.content).unwrap_or_default();
                    let expected = raw_lines[start_line - 1..start_line - 1 + limit].join("\n");
                    assert_eq!(content, expected, "1:1 mismatch on {line}");
                    checked_markers += 1;
                }
            }
        }
        assert!(checked_markers >= 3);

        let mut ci_log = String::new();
        for i in 0..40 {
            ci_log.push_str(&format!(
                "2026-12-18T10:09:{:02}.100Z test suite::unit_{i} ... ok (4ms)\n",
                i % 60
            ));
        }
        for i in 0..5 {
            ci_log.push_str(&format!(
                "2026-12-18T10:10:{:02}.200Z test suite::bad_{i} ... fail (9ms)\n",
                i % 60
            ));
        }
        ci_log.push_str("2026-12-18T10:10:59.000Z error: process exited with status 1\n");
        let (ci_out, _) = compact_text_with_metrics(&ci_log);
        assert!(ci_out.starts_with("[log summary: 46 lines | error=1 | fail=5 | ok=40]"));
        assert_eq!(ci_out.matches(" ... fail").count(), 5);
    }

    #[test]
    fn noq_diff_under_20kb_preserves_all_changed_code_lines_and_folds_only_context_lock_bloat() {
        let mut diff = String::new();
        // File 1: 2 hunks with multiple real +/- code changes (must NOT be collapsed by per_file_collapse)
        diff.push_str(
            "diff --git a/src/router.rs b/src/router.rs\n\
             index 1111111..2222222 100644\n\
             --- a/src/router.rs\n\
             +++ b/src/router.rs\n\
             @@ -10,6 +10,7 @@ pub fn route_a() {\n\
              let keep_a = 1;\n\
             -let timeout_ms = 500;\n\
             +let timeout_ms = 1250;\n\
              let keep_b = 2;\n\
             @@ -80,8 +81,9 @@ pub fn route_b() {\n\
              let keep_c = 3;\n\
             -let max_retries = 2;\n\
             +let max_retries = 5;\n\
             +let jitter_pct = 15;\n",
        );
        // File 2: >3 unchanged context lines + changed +/- lines + vendor bloat
        diff.push_str(
            "diff --git a/src/cache.rs b/src/cache.rs\n\
             index 3333333..4444444 100644\n\
             --- a/src/cache.rs\n\
             +++ b/src/cache.rs\n\
             @@ -1,20 +1,22 @@ pub fn warm_cache() {\n",
        );
        for i in 0..16 {
            diff.push_str(&format!(" let ctx_cache_{i} = slot({i});\n"));
        }
        diff.push_str(
            "-let cache_ttl_secs = 60;\n\
             +let cache_ttl_secs = 300;\n\
             +node_modules/left-pad/index.js\n\
             +node_modules/left-pad/package.json\n",
        );
        // File 3: 24 changed '+' lines (must all survive <20KB without 24% target_cap eviction)
        diff.push_str(
            "diff --git a/src/policy.rs b/src/policy.rs\n\
             index 5555555..6666666 100644\n\
             --- a/src/policy.rs\n\
             +++ b/src/policy.rs\n\
             @@ -1,3 +1,27 @@\n",
        );
        for i in 0..24 {
            diff.push_str(&format!("+pub const POLICY_RULE_{i}: u32 = {};\n", 100 + i));
        }
        // File 4: Cargo.lock changes still fold to +pkg@ver
        diff.push_str(
            "diff --git a/Cargo.lock b/Cargo.lock\n\
             index 7777777..8888888 100644\n\
             --- a/Cargo.lock\n\
             +++ b/Cargo.lock\n\
             @@ -100,6 +100,6 @@\n\
             -[[package]]\n\
             -name = \"old-crate\"\n\
             -version = \"0.1.0\"\n\
             +[[package]]\n\
             +name = \"new-crate\"\n\
             +version = \"0.2.3\"\n",
        );

        assert!(diff.len() >= DIFF_SKELETON_MIN_BYTES);
        assert!(diff.len() <= SKELETON_THRESHOLD_BYTES);

        let (out, metrics) = compact_text_with_metrics(&diff);
        assert!(metrics.compacted_bytes <= metrics.raw_bytes);
        assert!(out
            .contains("Files changed (4): src/router.rs, src/cache.rs, src/policy.rs, Cargo.lock"));
        assert!(out.contains("diff --git a/src/router.rs b/src/router.rs"));
        assert!(out.contains("diff --git a/src/policy.rs b/src/policy.rs"));

        // 100% of real changed +/- non-lockfile code lines preserved across ALL files & hunks
        for expected_line in [
            "-let timeout_ms = 500;",
            "+let timeout_ms = 1250;",
            "-let max_retries = 2;",
            "+let max_retries = 5;",
            "+let jitter_pct = 15;",
            "-let cache_ttl_secs = 60;",
            "+let cache_ttl_secs = 300;",
        ] {
            assert!(
                out.contains(expected_line),
                "lost changed code line `{expected_line}` in <20KB NOQ diff:\n{out}"
            );
        }
        for i in 0..24 {
            let needle = format!("+pub const POLICY_RULE_{i}: u32 = {};", 100 + i);
            assert!(
                out.contains(&needle),
                "lost changed line `{needle}` in <20KB NOQ diff:\n{out}"
            );
        }

        // Unchanged >3 context run folded 1:1 recoverably, bloat folded, lockfile folded
        assert!(
            out.contains("[folded 14L (L"),
            "expected folded context run:\n{out}"
        );
        assert!(out.contains("[compacted 2 build/vendor lines (node_modules/target/.git)]"));
        assert!(out.contains("-old-crate@0.1.0"));
        assert!(out.contains("+new-crate@0.2.3"));
    }

    #[test]
    fn apache2_free_policy_and_plugin_seam_preserve_non_inflation_and_fail_closed_defaults() {
        let free = Apache2FreePolicy;
        assert_eq!(free.name(), "apache2-free-v0.3.3");
        let migrated = free.migrate(CompactionTier::ProVerified, None);
        assert_eq!(migrated.tier, CompactionTier::FreeLocal);
        assert_eq!(migrated.schema_version, "apache2-free-v1");

        // No-query preference defers cleanly (`None`) to standard local compactor.
        assert!(free
            .compact_with_preference("hello world", &migrated)
            .is_none());

        // Custom external plugin seam smoke test (no closed Pro heuristics in public crate).
        struct DummyPolicy;
        impl CompactionPolicy for DummyPolicy {
            fn name(&self) -> &'static str {
                "dummy-seam-test"
            }

            fn compact_with_preference(
                &self,
                raw: &str,
                pref: &CompactionPreference,
            ) -> Option<PolicyCompactionOutput> {
                let text = raw
                    .lines()
                    .take(pref.explicit_token_budget.unwrap_or(1))
                    .collect::<Vec<_>>()
                    .join("\n");
                Some(PolicyCompactionOutput {
                    compacted_text: text,
                    blocks_kept: 1,
                    lines_dropped: u64::try_from(raw.lines().count().saturating_sub(1))
                        .unwrap_or(0),
                    query_pruned: true,
                })
            }
        }
        let custom_pref = CompactionPreference {
            tier: CompactionTier::ProVerified,
            schema_version: "custom-v1".to_string(),
            explicit_token_budget: Some(1),
            query: Some("q".to_string()),
            recovery_handle: None,
        };
        let seam_out = DummyPolicy.compact_with_preference("line1\nline2\nline3", &custom_pref);
        assert_eq!(
            seam_out.as_ref().map(|o| o.compacted_text.as_str()),
            Some("line1")
        );
        assert_eq!(CompactionTier::from(None), CompactionTier::FreeLocal);
    }
}
