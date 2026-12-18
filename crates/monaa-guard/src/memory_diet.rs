use std::collections::BTreeSet;
use std::fs::{self, File};
use std::io::{self, IsTerminal, Write};
use std::path::{Path, PathBuf};

use crate::error::GuardError;
use crate::setup::backup_path_for;

/// Canonical project memory files targeted by `monaa-guard audit --fix`.
pub const MEMORY_FILE_CEILINGS: &[(&str, usize)] = &[
    ("CLAUDE.md", 200),
    ("AGENTS.md", 150),
    (".cursorrules", 150),
    (".windsurfrules", 150),
    (".github/copilot-instructions.md", 150),
];

/// Options controlling `monaa-guard audit --fix`.
#[derive(Debug, Clone, Default)]
pub struct AuditFixOptions {
    pub dry_run: bool,
    pub yes: bool,
    pub project_dir: Option<PathBuf>,
}

/// Result summary for a single memory file processed by `audit --fix`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MemoryFileDietResult {
    pub rel_path: String,
    pub path: PathBuf,
    pub original_lines: usize,
    pub final_lines: usize,
    pub original_tokens: usize,
    pub final_tokens: usize,
    pub protected_lines_kept: usize,
    pub backup_path: Option<PathBuf>,
    pub applied: bool,
}

#[derive(Debug, Clone)]
struct ClassifiedLine {
    text: String,
    protected: bool,
    is_blank: bool,
    is_heading: bool,
    heading_level: usize,
}

fn is_fence_delimiter(trimmed: &str) -> Option<&'static str> {
    if trimmed.starts_with("```") {
        Some("```")
    } else if trimmed.starts_with("~~~") {
        Some("~~~")
    } else {
        None
    }
}

fn has_at_import(line: &str) -> bool {
    for tok in line.split_whitespace() {
        let clean =
            tok.trim_matches(|c: char| matches!(c, '`' | '\'' | '"' | '(' | ')' | ',' | ';'));
        if let Some(rest) = clean.strip_prefix('@') {
            if !rest.is_empty() && (rest.contains('/') || rest.contains('.')) {
                return true;
            }
        }
    }
    false
}

fn has_code_or_file_path(line: &str) -> bool {
    if line.contains('`') || line.contains("http://") || line.contains("https://") {
        return true;
    }
    if line.contains("#![") || line.contains("::") || line.contains("->") {
        return true;
    }
    for tok in line.split_whitespace() {
        let clean = tok.trim_matches(|c: char| {
            matches!(c, '`' | '\'' | '"' | '(' | ')' | ',' | ';' | ':' | '.')
        });
        if clean.contains('/') && clean.len() >= 3 {
            return true;
        }
        if [
            ".rs", ".sh", ".py", ".ts", ".tsx", ".js", ".toml", ".yaml", ".yml", ".json", ".md",
            ".env",
        ]
        .iter()
        .any(|ext| clean.contains(ext))
        {
            return true;
        }
    }
    false
}

fn has_hard_negation(line: &str) -> bool {
    let upper = line.to_ascii_uppercase();
    [
        "NEVER",
        "STRICTLY FORBIDDEN",
        "MUST NOT",
        "DO NOT",
        "DON'T",
        "FORBIDDEN",
        "PROHIBITED",
        "ALWAYS RUN",
        "ZERO TOLERANCE",
    ]
    .iter()
    .any(|kw| upper.contains(kw))
}

fn is_decorative_divider(trimmed: &str, idx: usize) -> bool {
    if idx < 12 && trimmed == "---" {
        return false;
    }
    if trimmed.len() < 4 {
        return false;
    }
    let bytes = trimmed.as_bytes();
    let first = bytes[0];
    matches!(first, b'=' | b'-' | b'*' | b'_' | b'~')
        && bytes.iter().all(|&b| b == first || b == b' ')
}

fn is_soft_filler_platitude(trimmed: &str) -> bool {
    let lower = trimmed
        .trim_start_matches(['-', '*', '>', ' '])
        .to_ascii_lowercase();
    let filler_phrases = [
        "clean, maintainable, modular",
        "clean, idiomatic, readable code",
        "industry best practices",
        "following best practices",
        "think carefully",
        "helpful, polite, thorough",
        "well-structured in every single response",
        "strive for excellence, clarity, modularity",
        "good software craftsmanship",
        "consider edge cases thoughtfully",
        "please always consider writing",
        "please remember to write clean",
        "in your daily work",
        "as an expert software",
        "take pride in",
    ];
    filler_phrases.iter().any(|p| lower.contains(p))
}

fn parse_heading(trimmed: &str) -> Option<usize> {
    let hashes = trimmed.bytes().take_while(|&b| b == b'#').count();
    if (1..=6).contains(&hashes) && trimmed.as_bytes().get(hashes) == Some(&b' ') {
        Some(hashes)
    } else {
        None
    }
}

/// Applies the AST-protected memory diet to `raw`, keeping fenced code, backticks, `@path`, URLs, and negations intact.
pub fn diet_memory_markdown(raw: &str, max_lines: usize) -> (String, usize) {
    let raw_lines: Vec<&str> = raw.lines().collect();
    let mut in_fence: Option<&'static str> = None;
    let mut kept: Vec<ClassifiedLine> = Vec::with_capacity(raw_lines.len());
    let mut seen_unprotected: BTreeSet<String> = BTreeSet::new();

    for (idx, &line) in raw_lines.iter().enumerate() {
        let trimmed = line.trim();
        if let Some(delim) = in_fence {
            if trimmed.starts_with(delim) {
                in_fence = None;
            }
            kept.push(ClassifiedLine {
                text: line.to_string(),
                protected: true,
                is_blank: trimmed.is_empty(),
                is_heading: false,
                heading_level: 0,
            });
            continue;
        }
        if let Some(delim) = is_fence_delimiter(trimmed) {
            in_fence = Some(delim);
            kept.push(ClassifiedLine {
                text: line.to_string(),
                protected: true,
                is_blank: false,
                is_heading: false,
                heading_level: 0,
            });
            continue;
        }

        if trimmed.is_empty() {
            if kept.last().is_some_and(|l| !l.is_blank) {
                kept.push(ClassifiedLine {
                    text: String::new(),
                    protected: false,
                    is_blank: true,
                    is_heading: false,
                    heading_level: 0,
                });
            }
            continue;
        }

        let protected =
            has_hard_negation(line) || has_at_import(line) || has_code_or_file_path(line);
        if !protected && (is_decorative_divider(trimmed, idx) || is_soft_filler_platitude(trimmed))
        {
            continue;
        }

        let heading_level = parse_heading(trimmed).unwrap_or(0);
        let is_heading = heading_level > 0;
        if !protected && !is_heading {
            let norm = trimmed.to_ascii_lowercase();
            if !seen_unprotected.insert(norm) {
                continue;
            }
        }

        kept.push(ClassifiedLine {
            text: line.to_string(),
            protected,
            is_blank: false,
            is_heading,
            heading_level,
        });
    }

    // Remove empty/orphan unprotected headings (and duplicate empty headings) bottom-up.
    let mut cleaned: Vec<ClassifiedLine> = Vec::with_capacity(kept.len());
    for item in kept.into_iter().rev() {
        if item.is_heading && !item.protected {
            let has_body_underneath = cleaned
                .iter()
                .rev()
                .find(|next| !next.is_blank)
                .is_some_and(|next| !next.is_heading || next.heading_level > item.heading_level);
            if !has_body_underneath {
                continue;
            }
        }
        cleaned.push(item);
    }
    cleaned.reverse();

    // Trim trailing/consecutive blank lines cleanly
    let mut final_lines: Vec<ClassifiedLine> = Vec::with_capacity(cleaned.len());
    for item in cleaned {
        if item.is_blank {
            if !final_lines.is_empty() && final_lines.last().is_some_and(|l| !l.is_blank) {
                final_lines.push(item);
            }
        } else {
            final_lines.push(item);
        }
    }
    while final_lines.last().is_some_and(|l| l.is_blank) {
        final_lines.pop();
    }

    // If still above max_lines, compact blanks between unprotected bullets then trim longest unprotected prose
    if final_lines.len() > max_lines {
        let mut compacted = Vec::with_capacity(final_lines.len());
        for (i, item) in final_lines.iter().enumerate() {
            if item.is_blank
                && !item.protected
                && final_lines
                    .get(i.saturating_add(1))
                    .is_some_and(|n| n.text.trim_start().starts_with('-'))
            {
                continue;
            }
            compacted.push(item.clone());
        }
        final_lines = compacted;
    }

    while final_lines.len() > max_lines {
        let drop_pos = final_lines
            .iter()
            .enumerate()
            .rev()
            .find(|(_, l)| !l.protected && !l.is_heading)
            .map(|(idx, _)| idx);
        let Some(idx) = drop_pos else {
            break;
        };
        final_lines.remove(idx);
    }

    let protected_kept = final_lines.iter().filter(|l| l.protected).count();
    let mut out = final_lines
        .into_iter()
        .map(|l| l.text)
        .collect::<Vec<_>>()
        .join("\n");
    if !out.is_empty() {
        out.push('\n');
    }
    (out, protected_kept)
}

fn write_atomic_text(path: &Path, content: &str) -> Result<(), GuardError> {
    let parent = path.parent().unwrap_or_else(|| Path::new("."));
    let file_name = path
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("memory.md");
    let tmp_path = parent.join(format!(".{file_name}.monaa.tmp.{}", std::process::id()));
    let mut f = File::create(&tmp_path)?;
    f.write_all(content.as_bytes())?;
    f.sync_all()?;
    drop(f);
    fs::rename(&tmp_path, path)?;
    Ok(())
}

/// Scans project memory files (`CLAUDE.md`, `AGENTS.md`, etc.) and shrinks filler while preserving protected blocks.
pub fn run_audit_fix(options: &AuditFixOptions) -> Result<Vec<MemoryFileDietResult>, GuardError> {
    let project_dir = match &options.project_dir {
        Some(p) => p.clone(),
        None => std::env::current_dir()?,
    };

    let mut results = Vec::new();
    for &(rel_path, ceiling) in MEMORY_FILE_CEILINGS {
        let full_path = project_dir.join(rel_path);
        if !full_path.is_file() {
            continue;
        }
        let raw = fs::read_to_string(&full_path)?;
        let orig_lines = raw.lines().count();
        let orig_tokens = raw.len().div_ceil(4);

        let (diet_text, protected_lines_kept) = diet_memory_markdown(&raw, ceiling);
        let final_lines = diet_text.lines().count();
        let final_tokens = diet_text.len().div_ceil(4);
        let changed = diet_text != raw;

        let mut backup_path = None;
        let mut applied = false;

        if changed && !options.dry_run {
            let confirmed = if options.yes {
                true
            } else if io::stdin().is_terminal() {
                print!(
                    "Apply memory diet to {rel_path} ({orig_lines} -> {final_lines} lines, {orig_tokens} -> {final_tokens} tok)? [y/N] "
                );
                let _ = io::stdout().flush();
                let mut answer = String::new();
                io::stdin().read_line(&mut answer)?;
                matches!(answer.trim().to_ascii_lowercase().as_str(), "y" | "yes")
            } else {
                false
            };

            if confirmed {
                let bak = backup_path_for(&full_path);
                if !bak.exists() {
                    write_atomic_text(&bak, &raw)?;
                }
                write_atomic_text(&full_path, &diet_text)?;
                backup_path = Some(bak);
                applied = true;
            }
        }

        results.push(MemoryFileDietResult {
            rel_path: rel_path.to_string(),
            path: full_path,
            original_lines: orig_lines,
            final_lines,
            original_tokens: orig_tokens,
            final_tokens,
            protected_lines_kept,
            backup_path,
            applied,
        });
    }

    Ok(results)
}

/// Formats human-readable summary lines for `monaa-guard audit --fix`.
pub fn render_audit_fix_summary(results: &[MemoryFileDietResult], dry_run: bool) -> String {
    if results.is_empty() {
        return "monaa-guard audit --fix: no CLAUDE.md, AGENTS.md, .cursorrules, .windsurfrules, or copilot-instructions.md found.".to_string();
    }
    let mut lines = Vec::new();
    let mode_tag = if dry_run { "dry-run" } else { "fix" };
    lines.push(format!(
        "monaa-guard audit --{mode_tag}: scanned {} memory file(s):",
        results.len()
    ));
    for r in results {
        let state = if r.applied {
            "APPLIED (.bak saved)"
        } else if r.original_lines != r.final_lines || r.original_tokens != r.final_tokens {
            if dry_run {
                "WOULD SHRINK"
            } else {
                "SKIPPED (pass --yes to write)"
            }
        } else {
            "CLEAN"
        };
        lines.push(format!(
            "  - {:<32} {} -> {} lines ({} -> {} tok, {} protected lines intact) [{}]",
            r.rel_path,
            r.original_lines,
            r.final_lines,
            r.original_tokens,
            r.final_tokens,
            r.protected_lines_kept,
            state
        ));
    }
    lines.join("\n")
}
